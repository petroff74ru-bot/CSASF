from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Callable, Protocol


class QuarantineError(RuntimeError):
    """Base error for the OICP Stage 4 quarantine boundary."""


class QuarantinePolicyError(QuarantineError):
    pass


class QuarantineNotConfigured(QuarantineError):
    pass


class QuarantineConflict(QuarantineError):
    pass


class QuarantineSanitizer(Protocol):
    """Adapter contract. Production adapter must enforce the OICP isolated-runner boundary."""

    def sanitize(self, normalized_text: str, *, metadata: dict, boundary: str) -> str:
        """Return sanitized text with embedded instructions isolated by marker."""
        ...


BoundaryResolver = Callable[[dict], str]
_SHA256_RE = re.compile(r"^[a-f0-9]{64}$")
_COORDINATE_RE = re.compile(r"\[(?:page: \d+|slide: \d+|sheet: [^\]\r\n]{1,200})\]")
_REQUIRED_METADATA = ("source_id", "sha256", "origin_uri", "captured_at", "author", "trust_tier", "origin_records", "immutable_metadata_sha256")


@dataclass(frozen=True)
class QuarantineResult:
    status: str
    clean_path: str
    source_id: str
    source_sha256: str
    normalized_sha256: str
    clean_sha256: str
    boundary: str


class OICPQuarantineService:
    """Fail-closed OICP Stage 4 gate for normalized documents.

    This class validates provenance and writes the clean artifact atomically. It
    deliberately has no default LLM adapter or trust-tier mapping: production
    sanitization remains blocked until both are explicitly configured.
    """

    def __init__(self, raw_root: Path, buffer_root: Path, *,
                 boundary_resolver: BoundaryResolver | None = None,
                 sanitizer: QuarantineSanitizer | None = None,
                 max_normalized_bytes: int = 20_000_000,
                 max_clean_bytes: int = 20_000_000):
        raw_candidate = Path(raw_root).expanduser()
        buffer_candidate = Path(buffer_root).expanduser()
        if raw_candidate.is_symlink() or buffer_candidate.is_symlink():
            raise QuarantinePolicyError("Raw Vault and buffer roots must not be symlinks")
        self.raw_root = raw_candidate.resolve(strict=True)
        self.buffer_root = buffer_candidate.resolve(strict=True)
        if not self.raw_root.is_dir() or not self.buffer_root.is_dir():
            raise QuarantinePolicyError("Raw Vault and buffer roots must be existing directories")
        if stat.S_IMODE(self.raw_root.stat().st_mode) & 0o077:
            raise QuarantinePolicyError("Immutable Raw Vault root must not be accessible to group/other users")
        if stat.S_IMODE(self.buffer_root.stat().st_mode) & 0o077:
            raise QuarantinePolicyError("Quarantine buffer must be private to its owner")
        self.boundary_resolver = boundary_resolver
        self.sanitizer = sanitizer
        self.max_normalized_bytes = int(max_normalized_bytes)
        self.max_clean_bytes = int(max_clean_bytes)
        if self.max_normalized_bytes < 1 or self.max_clean_bytes < 1:
            raise ValueError("Quarantine size limits must be positive")

    def process(self, raw_path: Path, normalized_path: Path) -> QuarantineResult:
        raw = self._contained_regular_file(raw_path, self.raw_root, "raw original")
        normalized = self._contained_regular_file(normalized_path, self.buffer_root, "normalized input")
        sidecar = self._contained_regular_file(Path(str(raw) + ".meta.json"), self.raw_root, "metadata sidecar")

        raw_stat = raw.stat()
        if stat.S_IMODE(raw_stat.st_mode) & 0o222:
            raise QuarantinePolicyError("Immutable Raw Vault original is writable; refusing quarantine")
        if stat.S_IMODE(sidecar.stat().st_mode) & 0o022:
            raise QuarantinePolicyError("Metadata sidecar must not be group/other writable")
        directory = raw.parent
        while True:
            if stat.S_IMODE(directory.stat().st_mode) & 0o022:
                raise QuarantinePolicyError("Raw Vault directories must not be group/other writable")
            if directory == self.raw_root:
                break
            if self.raw_root not in directory.parents:
                raise QuarantinePolicyError("Raw original escaped the approved Raw Vault directory tree")
            directory = directory.parent
        source_sha256 = self._sha256_file(raw)
        if sidecar.stat().st_size > 1_000_000:
            raise QuarantinePolicyError("Metadata sidecar exceeds configured size limit")
        if normalized.stat().st_size > self.max_normalized_bytes:
            raise QuarantinePolicyError("Normalized document exceeds configured size limit")

        try:
            metadata = json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise QuarantinePolicyError("Metadata sidecar is unreadable or invalid JSON") from exc
        if not isinstance(metadata, dict):
            raise QuarantinePolicyError("Metadata sidecar root must be an object")
        missing = [key for key in _REQUIRED_METADATA if key not in metadata]
        if missing:
            raise QuarantinePolicyError(f"Metadata sidecar is missing required fields: {', '.join(missing)}")
        if metadata.get("sha256") != source_sha256 or not _SHA256_RE.fullmatch(str(metadata.get("sha256", ""))):
            raise QuarantinePolicyError("Metadata SHA-256 does not match the immutable raw original")
        origin_records = metadata.get("origin_records")
        if not isinstance(origin_records, list) or not origin_records:
            raise QuarantinePolicyError("origin_records must contain at least one source observation")
        for origin_record in origin_records:
            if not isinstance(origin_record, dict) or not all(
                isinstance(origin_record.get(field), str) and origin_record[field].strip()
                for field in ("origin_uri", "captured_at", "trust_tier")
            ):
                raise QuarantinePolicyError("origin_records contains an invalid source observation")
        fields = ("source_id", "sha256", "origin_uri", "captured_at", "author", "trust_tier",
                  "original_name", "media_type", "parent_source_id", "parent_source_ids", "origin_records")
        immutable = {key: metadata[key] for key in fields if key in metadata}
        fingerprint = hashlib.sha256(json.dumps(immutable, ensure_ascii=False, sort_keys=True,
                                                 separators=(",", ":")).encode("utf-8")).hexdigest()
        if metadata.get("immutable_metadata_sha256") != fingerprint:
            raise QuarantinePolicyError("Immutable metadata fingerprint mismatch")
        for key in ("source_id", "origin_uri", "captured_at", "author", "trust_tier"):
            if not isinstance(metadata.get(key), str) or len(metadata[key]) > 4096:
                raise QuarantinePolicyError(f"Metadata field {key} must be a bounded string")
        if not metadata["source_id"].strip() or not metadata["origin_uri"].strip() or not metadata["trust_tier"].strip():
            raise QuarantinePolicyError("source_id, origin_uri and trust_tier must be non-empty")
        try:
            captured = datetime.fromisoformat(metadata["captured_at"].replace("Z", "+00:00"))
        except ValueError as exc:
            raise QuarantinePolicyError("captured_at must be an ISO-8601 timestamp") from exc
        if captured.tzinfo is None:
            raise QuarantinePolicyError("captured_at must include a timezone")

        expected_norm_name = f"{source_sha256}.norm.md"
        if normalized.name != expected_norm_name:
            raise QuarantinePolicyError("Normalized filename must be <raw-sha256>.norm.md")
        normalized_bytes = normalized.read_bytes()
        try:
            normalized_text = normalized_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise QuarantinePolicyError("Normalized document must be UTF-8") from exc
        normalized_sha256 = hashlib.sha256(normalized_bytes).hexdigest()

        if self.boundary_resolver is None:
            raise QuarantineNotConfigured("OICP boundary policy is not configured; private/public classification is blocked")
        boundary = self.boundary_resolver(dict(metadata))
        if boundary not in {"private", "public"}:
            raise QuarantinePolicyError("Boundary resolver must return exactly 'private' or 'public'")
        if self.sanitizer is None:
            raise QuarantineNotConfigured("Isolated OICP sanitizer adapter is not configured; clean artifact will not be created")

        try:
            clean_text = self.sanitizer.sanitize(normalized_text, metadata=dict(metadata), boundary=boundary)
        except Exception as exc:
            raise QuarantineError(f"OICP sanitizer failed: {type(exc).__name__}: {exc}") from exc
        if not isinstance(clean_text, str) or not clean_text.strip():
            raise QuarantinePolicyError("Sanitizer returned empty or non-text content")
        clean_body = clean_text.rstrip() + "\n"
        clean_bytes = clean_body.encode("utf-8")
        if len(clean_bytes) > self.max_clean_bytes or b"\x00" in clean_bytes:
            raise QuarantinePolicyError("Sanitizer output is invalid or exceeds configured size limit")
        self._validate_coordinates(normalized_text, clean_body)

        clean_sha256 = hashlib.sha256(clean_bytes).hexdigest()
        header = {
            "source_id": metadata["source_id"],
            "source_sha256": source_sha256,
            "normalized_sha256": normalized_sha256,
            "clean_content_sha256": clean_sha256,
            "origin_uri": metadata["origin_uri"],
            "captured_at": metadata["captured_at"],
            "author": metadata["author"],
            "trust_tier": metadata["trust_tier"],
            "boundary": boundary,
        }
        header_text = "---\n" + "".join(
            f"{key}: {json.dumps(value, ensure_ascii=False)}\n" for key, value in header.items()
        ) + "---\n\n"
        artifact = (header_text + clean_body).encode("utf-8")
        output = self.buffer_root / f"{source_sha256}.clean.md"
        if output.is_symlink():
            raise QuarantinePolicyError("Refusing to overwrite a symlinked clean artifact")
        if output.exists():
            existing = output.read_bytes()
            if existing == artifact:
                return QuarantineResult("already_quarantined", str(output), metadata["source_id"],
                                        source_sha256, normalized_sha256,
                                        hashlib.sha256(existing).hexdigest(), boundary)
            raise QuarantineConflict("A different clean artifact already exists for this raw source hash")
        self._atomic_create(output, artifact)
        return QuarantineResult("quarantined", str(output), metadata["source_id"], source_sha256,
                                normalized_sha256, hashlib.sha256(artifact).hexdigest(), boundary)

    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _contained_regular_file(path: Path, root: Path, label: str) -> Path:
        candidate = Path(path).expanduser()
        if candidate.is_symlink():
            raise QuarantinePolicyError(f"{label} must not be a symlink")
        try:
            resolved = candidate.resolve(strict=True)
            resolved.relative_to(root)
        except (OSError, ValueError) as exc:
            raise QuarantinePolicyError(f"{label} is missing or outside its approved root") from exc
        current = candidate.absolute()
        while current != root and current != current.parent:
            if current.is_symlink():
                raise QuarantinePolicyError(f"{label} path traverses a symlink")
            current = current.parent
        if not resolved.is_file() or not stat.S_ISREG(resolved.stat().st_mode):
            raise QuarantinePolicyError(f"{label} must be a regular file")
        return resolved

    @staticmethod
    def _validate_coordinates(normalized_text: str, clean_text: str) -> None:
        expected = _COORDINATE_RE.findall(normalized_text)
        actual = _COORDINATE_RE.findall(clean_text)
        cursor = 0
        for anchor in expected:
            try:
                cursor = actual.index(anchor, cursor) + 1
            except ValueError as exc:
                raise QuarantinePolicyError(f"Sanitizer removed or reordered source coordinate {anchor}") from exc

    @staticmethod
    def _atomic_create(destination: Path, content: bytes) -> None:
        fd, temp_name = tempfile.mkstemp(prefix=".quarantine-", suffix=".tmp", dir=destination.parent)
        temp_path = Path(temp_name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb", closefd=True) as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temp_path, destination, follow_symlinks=False)
            except FileExistsError as exc:
                raise QuarantineConflict("Clean artifact was concurrently created") from exc
            dir_fd = os.open(destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
            os.chmod(destination, 0o600)
        finally:
            try:
                temp_path.unlink()
            except FileNotFoundError:
                pass
