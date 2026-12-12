from __future__ import annotations

import base64
import errno
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import unicodedata
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import quote

from .locking import InterProcessLock


class OICPIngestionError(RuntimeError):
    pass


class RawVaultIntegrityError(OICPIngestionError):
    pass


@dataclass(frozen=True)
class DropzoneItem:
    path: str
    relative_path: str
    origin_uri: str
    size_bytes: int
    mtime_ns: int
    selection_token: str


@dataclass(frozen=True)
class DropzoneSkipped:
    relative_path: str
    reason: str


@dataclass(frozen=True)
class DropzoneScan:
    items: tuple[DropzoneItem, ...]
    skipped: tuple[DropzoneSkipped, ...]


@dataclass(frozen=True)
class RawIngestResult:
    status: str
    source_id: str
    sha256: str
    raw_path: str
    sidecar_path: str
    metadata: dict[str, Any]


def _dropzone_selection_token(relative_path: str, info: os.stat_result) -> str:
    """Bind a scan selection to the path and stable filesystem identity metadata."""
    payload = {
        "relative_path": relative_path, "device": int(info.st_dev), "inode": int(info.st_ino),
        "size_bytes": int(info.st_size), "mtime_ns": int(info.st_mtime_ns),
        "ctime_ns": int(info.st_ctime_ns),
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class DropzoneCollector:
    """Read-only local Dropzone collector. It never moves, edits or deletes input files."""

    def __init__(self, dropzone_root: Path, *, max_file_bytes: int = 100_000_000,
                 allowed_extensions: tuple[str, ...] | None = None):
        candidate = Path(dropzone_root).expanduser()
        RawVault._reject_any_symlink_components(candidate)
        if candidate.is_symlink():
            raise OICPIngestionError("Dropzone root must not be a symlink")
        self.root = candidate.resolve(strict=True)
        if not self.root.is_dir():
            raise OICPIngestionError("Dropzone root must be an existing directory")
        self.max_file_bytes = int(max_file_bytes)
        if self.max_file_bytes < 1:
            raise ValueError("max_file_bytes must be positive")
        self.allowed_extensions = ({x.lower() for x in allowed_extensions} if allowed_extensions
                                   else {".pdf", ".pptx", ".html", ".htm", ".eml", ".xlsx", ".csv", ".txt", ".md"})

    def collect(self) -> DropzoneScan:
        items: list[DropzoneItem] = []
        skipped: list[DropzoneSkipped] = []
        stack = [self.root]
        while stack:
            directory = stack.pop()
            try:
                entries = sorted(os.scandir(directory), key=lambda entry: entry.name.casefold(), reverse=True)
            except OSError as exc:
                relative = directory.relative_to(self.root).as_posix() or "."
                skipped.append(DropzoneSkipped(relative, f"directory_unreadable:{type(exc).__name__}"))
                continue
            for entry in entries:
                path = Path(entry.path)
                relative = path.relative_to(self.root).as_posix()
                try:
                    if entry.is_symlink():
                        skipped.append(DropzoneSkipped(relative, "symlink_rejected"))
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(path)
                        continue
                    if not entry.is_file(follow_symlinks=False):
                        skipped.append(DropzoneSkipped(relative, "not_regular_file"))
                        continue
                    suffix = path.suffix.lower()
                    if suffix not in self.allowed_extensions:
                        skipped.append(DropzoneSkipped(relative, "unsupported_extension"))
                        continue
                    info = entry.stat(follow_symlinks=False)
                    if info.st_size > self.max_file_bytes:
                        skipped.append(DropzoneSkipped(relative, "file_too_large"))
                        continue
                    items.append(DropzoneItem(
                        path=str(path), relative_path=relative,
                        origin_uri="dropzone://" + quote(relative, safe="/"),
                        size_bytes=info.st_size, mtime_ns=info.st_mtime_ns,
                        selection_token=_dropzone_selection_token(relative, info),
                    ))
                except OSError as exc:
                    skipped.append(DropzoneSkipped(relative, f"stat_failed:{type(exc).__name__}"))
        items.sort(key=lambda item: item.relative_path.casefold())
        skipped.sort(key=lambda item: item.relative_path.casefold())
        return DropzoneScan(tuple(items), tuple(skipped))


class RawVault:
    """Deterministic Stage 2 raw registration with content-addressed deduplication."""

    INDEX_VERSION = 1
    MAX_METADATA_BYTES = 1_000_000

    def __init__(self, raw_root: Path, *, index_path: Path, lock_path: Path,
                 max_source_bytes: int = 100_000_000):
        raw_candidate = Path(raw_root).expanduser()
        if raw_candidate.is_symlink() or raw_candidate.parent.is_symlink():
            raise OICPIngestionError("Raw Vault root and parent must not be symlinks")
        raw_candidate.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        if stat.S_IMODE(raw_candidate.parent.stat().st_mode) & 0o077:
            raise OICPIngestionError("Raw Vault parent directory must be owner-private")
        raw_candidate.mkdir(exist_ok=True, mode=0o700)
        self.raw_root = raw_candidate.resolve(strict=True)
        if not self.raw_root.is_dir():
            raise OICPIngestionError("Raw Vault root must be a directory")
        os.chmod(self.raw_root, 0o700)
        self.index_path = Path(index_path).expanduser()
        self.lock_path = Path(lock_path).expanduser()
        if self.index_path.is_symlink() or self.lock_path.is_symlink():
            raise OICPIngestionError("Raw Vault index and lock paths must not be symlinks")
        try:
            self.index_path.absolute().relative_to(self.raw_root)
            raise OICPIngestionError("Mutable Raw Vault index must be outside the immutable raw directory")
        except ValueError:
            pass
        try:
            self.lock_path.absolute().relative_to(self.raw_root)
            raise OICPIngestionError("Raw Vault lock must be outside the immutable raw directory")
        except ValueError:
            pass
        self.max_source_bytes = int(max_source_bytes)
        if self.max_source_bytes < 1:
            raise ValueError("max_source_bytes must be positive")
        for path in (self.index_path.parent, self.lock_path.parent):
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            if path.is_symlink() or stat.S_IMODE(path.stat().st_mode) & 0o077:
                raise OICPIngestionError("Raw Vault index and lock directories must be owner-private")
        self.lock = InterProcessLock(self.lock_path)
        self.transaction_journal_path = self.index_path.with_name(f".{self.index_path.name}.transaction.json")
        if self.transaction_journal_path.is_symlink():
            raise OICPIngestionError("Raw Vault transaction journal must not be a symlink")
        self.index_path.touch(mode=0o600, exist_ok=True)
        self.lock_path.touch(mode=0o600, exist_ok=True)
        os.chmod(self.index_path, 0o600)
        os.chmod(self.lock_path, 0o600)
        with self.lock.acquire():
            self._recover_transaction_locked()

    def ingest_dropzone_item(self, dropzone_root: Path, relative_path: str, *,
                             selection_token: str, trust_tier: str, author: str = "",
                             captured_at: str | None = None) -> RawIngestResult:
        """Safely ingest one relative Dropzone item using descriptor-relative no-follow opens.

        The caller never supplies an absolute path or origin URI. Every path component is
        opened beneath the configured Dropzone root with O_NOFOLLOW, preventing symlink
        traversal and avoiding the scan-to-ingest pathname race.
        """
        if not isinstance(relative_path, str) or not relative_path or len(relative_path) > 1024:
            raise OICPIngestionError("relative_path must be a non-empty bounded path")
        if not isinstance(selection_token, str) or not re.fullmatch(r"[a-f0-9]{64}", selection_token):
            raise OICPIngestionError("selection_token must be a SHA-256 token returned by Dropzone scan")
        if "\\" in relative_path or "\x00" in relative_path or any(ord(ch) < 32 for ch in relative_path):
            raise OICPIngestionError("relative_path contains forbidden characters")
        rel = PurePosixPath(relative_path)
        if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
            raise OICPIngestionError("relative_path must be a normalized relative POSIX path")
        if rel.as_posix() != relative_path:
            raise OICPIngestionError("relative_path must use canonical POSIX separators")

        root_candidate = Path(dropzone_root).expanduser()
        self._reject_any_symlink_components(root_candidate)
        if root_candidate.is_symlink():
            raise OICPIngestionError("Dropzone root must not be a symlink")
        root = root_candidate.resolve(strict=True)
        if not root.is_dir():
            raise OICPIngestionError("Dropzone root must be a directory")

        directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        file_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        opened_dirs: list[int] = []
        file_fd: int | None = None
        try:
            current_fd = os.open(root, directory_flags)
            opened_dirs.append(current_fd)
            for component in rel.parts[:-1]:
                current_fd = os.open(component, directory_flags, dir_fd=current_fd)
                opened_dirs.append(current_fd)
            file_fd = os.open(rel.parts[-1], file_flags, dir_fd=current_fd)
            before = os.fstat(file_fd)
            if not stat.S_ISREG(before.st_mode):
                raise OICPIngestionError("Dropzone item must be a regular file")
            if _dropzone_selection_token(rel.as_posix(), before) != selection_token:
                raise RawVaultIntegrityError("Dropzone item changed since scan; rescan before ingest")
            if before.st_size > self.max_source_bytes:
                raise OICPIngestionError("Dropzone item exceeds configured Raw Vault size limit")
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(file_fd, min(1024 * 1024, self.max_source_bytes + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > self.max_source_bytes:
                    raise OICPIngestionError("Dropzone item exceeds configured Raw Vault size limit")
            after = os.fstat(file_fd)
            if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise RawVaultIntegrityError("Dropzone item changed while it was being ingested")
            if total != before.st_size:
                raise RawVaultIntegrityError("Dropzone item size changed while it was being ingested")
            content = b"".join(chunks)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise OICPIngestionError("Dropzone path contains a symlink") from exc
            raise OICPIngestionError(f"Unable to securely open Dropzone item: {type(exc).__name__}") from exc
        finally:
            if file_fd is not None:
                os.close(file_fd)
            for descriptor in reversed(opened_dirs):
                os.close(descriptor)

        origin_uri = "dropzone://" + quote(rel.as_posix(), safe="/")
        return self.ingest_bytes(content, original_name=rel.name, origin_uri=origin_uri,
                                 trust_tier=trust_tier, author=author, captured_at=captured_at)

    @contextmanager
    def transaction(self, source_paths: list[Path] | tuple[Path, ...], *,
                    rollback_paths: tuple[Path, ...] = ()):
        """Provide rollback-safe, restart-recoverable multi-object import semantics.

        The writer lock spans the caller's full operation. A private journal is
        fsynced before mutations; if the process exits unexpectedly, the next
        RawVault initialization restores the pre-transaction index/sidecars and
        removes files created by the interrupted operation.
        """
        with self.lock.acquire():
            if self.transaction_journal_path.exists():
                self._recover_transaction_locked()
            index_existed = self.index_path.exists()
            index_before = self.index_path.read_bytes() if index_existed else b""
            files_before = {path for path in self.raw_root.rglob("*") if path.is_file() or path.is_symlink()}
            dirs_before = {path for path in self.raw_root.rglob("*") if path.is_dir() and not path.is_symlink()}
            sidecars_before: dict[Path, tuple[bytes, int]] = {}
            index = self._load_index()
            for source_path in source_paths:
                source = Path(source_path)
                self._reject_any_symlink_components(source)
                if not source.is_file() or not stat.S_ISREG(source.stat().st_mode):
                    raise OICPIngestionError("Transactional source must be a regular file")
                digest = self._sha256_file(source)
                existing = self._find_existing(digest, index)
                if existing:
                    sidecar = Path(existing["sidecar_path"])
                    if sidecar not in sidecars_before:
                        sidecars_before[sidecar] = (sidecar.read_bytes(), stat.S_IMODE(sidecar.stat().st_mode))

            cleanup_paths: list[Path] = []
            for candidate in rollback_paths:
                candidate = Path(candidate).absolute()
                self._reject_any_symlink_components(candidate.parent)
                if candidate.parent.is_symlink() or not candidate.parent.is_dir() or stat.S_IMODE(candidate.parent.stat().st_mode) & 0o077:
                    raise OICPIngestionError("Transaction rollback target parent must be a real owner-private directory")
                if candidate.is_symlink():
                    raise OICPIngestionError("Transaction rollback target must not be a symlink")
                if not candidate.exists():
                    cleanup_paths.append(candidate)

            journal = {
                "schema_version": 1,
                "index_existed": index_existed,
                "index_before_b64": base64.b64encode(index_before).decode("ascii"),
                "files_before": [path.relative_to(self.raw_root).as_posix() for path in sorted(files_before)],
                "dirs_before": [path.relative_to(self.raw_root).as_posix() for path in sorted(dirs_before)],
                "sidecars_before": [
                    {"path": path.relative_to(self.raw_root).as_posix(),
                     "payload_b64": base64.b64encode(payload).decode("ascii"), "mode": mode}
                    for path, (payload, mode) in sorted(sidecars_before.items())
                ],
                "rollback_paths": [str(path) for path in cleanup_paths],
            }
            self._atomic_write_json(self.transaction_journal_path, journal, mode=0o600)
            try:
                yield
            except BaseException as original_error:
                try:
                    self._rollback_transaction_locked(journal)
                    self.transaction_journal_path.unlink(missing_ok=True)
                    self._fsync_dir(self.transaction_journal_path.parent)
                except Exception as rollback_error:
                    raise RawVaultIntegrityError(
                        "Raw Vault transaction failed; recovery journal retained: "
                        f"{type(rollback_error).__name__}"
                    ) from original_error
                raise
            else:
                try:
                    self.transaction_journal_path.unlink(missing_ok=True)
                    self._fsync_dir(self.transaction_journal_path.parent)
                except Exception as commit_error:
                    try:
                        self._rollback_transaction_locked(journal)
                        self.transaction_journal_path.unlink(missing_ok=True)
                        self._fsync_dir(self.transaction_journal_path.parent)
                    except Exception as rollback_error:
                        raise RawVaultIntegrityError(
                            "Raw Vault transaction commit finalization failed; recovery journal retained: "
                            f"{type(rollback_error).__name__}"
                        ) from commit_error
                    raise

    def _recover_transaction_locked(self) -> None:
        if not self.transaction_journal_path.exists():
            return
        if self.transaction_journal_path.is_symlink() or self.transaction_journal_path.stat().st_size > 100_000_000:
            raise RawVaultIntegrityError("Raw Vault transaction journal is unsafe or oversized")
        try:
            journal = json.loads(self.transaction_journal_path.read_text(encoding="utf-8"))
            if not isinstance(journal, dict) or journal.get("schema_version") != 1:
                raise ValueError("unsupported journal schema")
            self._rollback_transaction_locked(journal)
            self.transaction_journal_path.unlink()
            self._fsync_dir(self.transaction_journal_path.parent)
        except Exception as exc:
            raise RawVaultIntegrityError("Interrupted Raw Vault transaction could not be recovered") from exc

    def _rollback_transaction_locked(self, journal: dict[str, Any]) -> None:
        def raw_path(relative: str) -> Path:
            relative_path = Path(relative)
            if relative_path.is_absolute() or not relative_path.parts or ".." in relative_path.parts:
                raise RawVaultIntegrityError("Transaction journal contains an unsafe Raw Vault path")
            candidate = (self.raw_root / relative_path).absolute()
            try:
                candidate.relative_to(self.raw_root)
            except ValueError as exc:
                raise RawVaultIntegrityError("Transaction journal contains an escaped Raw Vault path") from exc
            return candidate

        files_before = {raw_path(item) for item in journal.get("files_before", [])}
        dirs_before = {raw_path(item) for item in journal.get("dirs_before", [])}
        current_files = {path for path in self.raw_root.rglob("*") if path.is_file() or path.is_symlink()}
        for path in sorted(current_files - files_before, key=lambda item: len(item.parts), reverse=True):
            if path.is_symlink():
                path.unlink()
            elif path.is_file():
                path.unlink()

        for item in journal.get("sidecars_before", []):
            sidecar = raw_path(item["path"])
            payload = base64.b64decode(item["payload_b64"], validate=True)
            mode = int(item["mode"])
            if mode & 0o077:
                raise RawVaultIntegrityError("Transaction journal sidecar permissions are unsafe")
            self._atomic_write_bytes(sidecar, payload, mode=mode)

        if journal.get("index_existed") is True:
            index_before = base64.b64decode(journal["index_before_b64"], validate=True)
            self._atomic_write_bytes(self.index_path, index_before, mode=0o600)
        else:
            self.index_path.unlink(missing_ok=True)

        for item in journal.get("rollback_paths", []):
            candidate = Path(item).absolute()
            self._reject_any_symlink_components(candidate.parent)
            if candidate.is_symlink():
                raise RawVaultIntegrityError("Transaction rollback target became a symlink")
            if candidate.exists():
                if not candidate.is_file():
                    raise RawVaultIntegrityError("Transaction rollback target is not a regular file")
                candidate.unlink()
                self._fsync_dir(candidate.parent)

        current_dirs = {path for path in self.raw_root.rglob("*") if path.is_dir() and not path.is_symlink()}
        for directory in sorted(current_dirs - dirs_before, key=lambda item: len(item.parts), reverse=True):
            try:
                directory.rmdir()
            except OSError:
                pass
        self._fsync_dir(self.raw_root)

    def ingest_path(self, source_path: Path, *, origin_uri: str, trust_tier: str,
                    author: str = "", captured_at: str | None = None,
                    parent_source_id: str | None = None) -> RawIngestResult:
        source = Path(source_path).expanduser()
        self._reject_any_symlink_components(source)
        try:
            source = source.resolve(strict=True)
        except OSError as exc:
            raise OICPIngestionError("Source file is missing") from exc
        if not source.is_file() or not stat.S_ISREG(source.stat().st_mode):
            raise OICPIngestionError("Source must be a regular file")
        if source.stat().st_size > self.max_source_bytes:
            raise OICPIngestionError("Source exceeds configured Raw Vault size limit")
        return self._ingest_stream(source, source.name, origin_uri=origin_uri, trust_tier=trust_tier,
                                   author=author, captured_at=captured_at, parent_source_id=parent_source_id)

    def ingest_bytes(self, content: bytes, *, original_name: str, origin_uri: str,
                     trust_tier: str, author: str = "", captured_at: str | None = None,
                     parent_source_id: str | None = None) -> RawIngestResult:
        if not isinstance(content, bytes):
            raise TypeError("content must be bytes")
        if len(content) > self.max_source_bytes:
            raise OICPIngestionError("Attachment exceeds configured Raw Vault size limit")
        staging = self.raw_root / ".staging"
        if staging.is_symlink():
            raise OICPIngestionError("Raw Vault staging directory must not be a symlink")
        staging.mkdir(mode=0o700, exist_ok=True)
        os.chmod(staging, 0o700)
        fd, name = tempfile.mkstemp(prefix="attachment-", suffix=".tmp", dir=staging)
        temp = Path(name)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            return self._ingest_stream(temp, original_name, origin_uri=origin_uri, trust_tier=trust_tier,
                                       author=author, captured_at=captured_at, parent_source_id=parent_source_id)
        finally:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass

    def _ingest_stream(self, source: Path, original_name: str, *, origin_uri: str,
                       trust_tier: str, author: str, captured_at: str | None,
                       parent_source_id: str | None) -> RawIngestResult:
        if not isinstance(origin_uri, str) or not origin_uri.strip() or len(origin_uri) > 4096:
            raise OICPIngestionError("origin_uri must be a non-empty bounded string")
        if not isinstance(trust_tier, str) or not trust_tier.strip() or len(trust_tier) > 256:
            raise OICPIngestionError("trust_tier must be a non-empty bounded string")
        if not isinstance(author, str) or len(author) > 4096:
            raise OICPIngestionError("author must be a bounded string")
        timestamp = captured_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
        try:
            captured = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except ValueError as exc:
            raise OICPIngestionError("captured_at must be an ISO-8601 timestamp") from exc
        if captured.tzinfo is None:
            raise OICPIngestionError("captured_at must include a timezone")
        source_hash = self._sha256_file(source)
        with self.lock.acquire():
            index = self._load_index()
            existing = self._find_existing(source_hash, index)
            if existing:
                sidecar_file = Path(existing["sidecar_path"])
                sidecar_metadata = json.loads(sidecar_file.read_text(encoding="utf-8"))
                parent_ids = list(sidecar_metadata.get("parent_source_ids", []))
                if parent_source_id and parent_source_id not in parent_ids:
                    parent_ids.append(parent_source_id)
                sidecar_metadata["parent_source_ids"] = parent_ids
                origin_record = {"origin_uri": origin_uri, "captured_at": timestamp,
                                 "author": author, "trust_tier": trust_tier}
                if parent_source_id:
                    origin_record["parent_source_id"] = parent_source_id
                origin_records = list(sidecar_metadata.get("origin_records", []))
                if origin_record not in origin_records:
                    origin_records.append(origin_record)
                sidecar_metadata["origin_records"] = origin_records
                sidecar_metadata["immutable_metadata_sha256"] = self._metadata_fingerprint(sidecar_metadata)
                self._atomic_write_json(sidecar_file, sidecar_metadata, mode=0o600)
                existing = {**sidecar_metadata, "raw_path": existing["raw_path"],
                            "sidecar_path": existing["sidecar_path"], "parent_source_ids": parent_ids}
                index.setdefault("sources", {})[source_hash] = existing
                self._atomic_write_json(self.index_path, index, mode=0o600)
                return RawIngestResult("duplicate", existing["source_id"], source_hash,
                                       existing["raw_path"], existing["sidecar_path"], existing)

            day_dir = self.raw_root / captured.date().isoformat()
            day_dir.mkdir(mode=0o700, exist_ok=True)
            if day_dir.is_symlink() or stat.S_IMODE(day_dir.stat().st_mode) & 0o077:
                raise OICPIngestionError("Raw Vault date directory must be owner-private")
            safe_name = self._safe_filename(original_name)
            raw_path = day_dir / f"{source_hash}_{safe_name}"
            sidecar_path = Path(str(raw_path) + ".meta.json")
            if raw_path.is_symlink() or sidecar_path.is_symlink() or raw_path.exists() or sidecar_path.exists():
                raise RawVaultIntegrityError("Raw Vault path collision without a matching index record")

            fd, temp_name = tempfile.mkstemp(prefix=".raw-", suffix=".tmp", dir=day_dir)
            temp_path = Path(temp_name)
            try:
                os.fchmod(fd, 0o600)
                digest = hashlib.sha256()
                with source.open("rb") as src, os.fdopen(fd, "wb") as dst:
                    while True:
                        chunk = src.read(1024 * 1024)
                        if not chunk:
                            break
                        digest.update(chunk)
                        dst.write(chunk)
                    dst.flush()
                    os.fsync(dst.fileno())
                if digest.hexdigest() != source_hash:
                    raise RawVaultIntegrityError("Source changed while being copied; raw registration aborted")
                os.chmod(temp_path, 0o444)
                os.replace(temp_path, raw_path)
                self._fsync_dir(day_dir)
            finally:
                try:
                    temp_path.unlink()
                except FileNotFoundError:
                    pass

            source_id = "src_" + uuid.uuid4().hex[:20]
            metadata = {
                "source_id": source_id,
                "sha256": source_hash,
                "origin_uri": origin_uri,
                "captured_at": timestamp,
                "author": author,
                "trust_tier": trust_tier,
                "original_name": self._safe_filename(original_name),
                "media_type": self._media_type(original_name),
            }
            origin_record = {"origin_uri": origin_uri, "captured_at": timestamp,
                             "author": author, "trust_tier": trust_tier}
            metadata["parent_source_ids"] = [parent_source_id] if parent_source_id else []
            if parent_source_id:
                metadata["parent_source_id"] = parent_source_id
                origin_record["parent_source_id"] = parent_source_id
            metadata["origin_records"] = [origin_record]
            metadata["immutable_metadata_sha256"] = self._metadata_fingerprint(metadata)
            self._atomic_write_json(sidecar_path, metadata, mode=0o600)
            record = {**metadata, "raw_path": str(raw_path), "sidecar_path": str(sidecar_path),
                      "parent_source_ids": [parent_source_id] if parent_source_id else []}
            index.setdefault("sources", {})[source_hash] = record
            self._atomic_write_json(self.index_path, index, mode=0o600)
            return RawIngestResult("ingested", source_id, source_hash, str(raw_path), str(sidecar_path), metadata)

    def acknowledge_dropzone_item(self, source_path: Path, result: RawIngestResult, *,
                                  dropzone_root: Path, confirm: bool = False) -> dict[str, str]:
        if confirm is not True:
            raise OICPIngestionError("Dropzone source deletion requires explicit confirm=True")
        if result.status not in {"ingested", "duplicate"}:
            raise OICPIngestionError("Only verified ingested/duplicate objects may be acknowledged")
        root_candidate = Path(dropzone_root).expanduser()
        if root_candidate.is_symlink():
            raise OICPIngestionError("Dropzone root must not be a symlink")
        root = root_candidate.resolve(strict=True)
        source = Path(source_path).expanduser()
        self._reject_symlink_components(source, root)
        source = source.resolve(strict=True)
        try:
            source.relative_to(root)
        except ValueError as exc:
            raise OICPIngestionError("Source deletion is restricted to the configured Dropzone") from exc
        with self.lock.acquire():
            index = self._load_index()
            record = self._find_existing(result.sha256, index)
            if not record or str(Path(record["raw_path"])) != result.raw_path:
                raise RawVaultIntegrityError("Raw Vault registration cannot be verified; Dropzone source retained")
            index.setdefault("sources", {})[result.sha256] = record
            self._atomic_write_json(self.index_path, index, mode=0o600)
            if not source.is_file() or self._sha256_file(source) != result.sha256:
                raise RawVaultIntegrityError("Dropzone source hash differs from the verified Raw Vault object")
            raw = Path(record["raw_path"])
            if raw.is_symlink() or not raw.is_file():
                raise RawVaultIntegrityError("Raw Vault object failed verification; Dropzone source retained")
            try:
                raw.resolve(strict=True).relative_to(self.raw_root)
            except ValueError as exc:
                raise RawVaultIntegrityError("Verified raw object is outside the Raw Vault") from exc
            if stat.S_IMODE(raw.stat().st_mode) & 0o222 or self._sha256_file(raw) != result.sha256:
                raise RawVaultIntegrityError("Raw Vault object failed verification; Dropzone source retained")
            source.unlink()
            self._fsync_dir(source.parent)
            return {"deleted_source": str(source), "verified_raw": str(raw), "sha256": result.sha256}

    def verify_object(self, raw_path: Path) -> dict[str, Any]:
        """Verify a committed immutable Raw Vault object and return its sidecar metadata."""
        candidate = Path(raw_path).expanduser()
        self._reject_any_symlink_components(candidate)
        try:
            raw = candidate.resolve(strict=True)
            raw.relative_to(self.raw_root)
        except (OSError, ValueError) as exc:
            raise RawVaultIntegrityError("Raw Vault object is missing or outside the vault") from exc
        if not raw.is_file() or stat.S_IMODE(raw.stat().st_mode) & 0o222:
            raise RawVaultIntegrityError("Raw Vault original is not a read-only regular file")
        with self.lock.acquire():
            index = self._load_index()
            digest = self._sha256_file(raw)
            record = self._find_existing(digest, index)
            if not record or Path(record["raw_path"]) != raw:
                raise RawVaultIntegrityError("Raw Vault object is not committed in the index")
            # Verification is deliberately read-only. Recovery of a missing
            # index record belongs to an explicit maintenance operation, not
            # to a parser that may run inside a restricted sandbox.
            return record

    def _load_index(self) -> dict[str, Any]:
        if not self.index_path.exists() or self.index_path.stat().st_size == 0:
            return {"schema_version": self.INDEX_VERSION, "sources": {}}
        if self.index_path.is_symlink() or self.index_path.stat().st_size > 50_000_000:
            raise RawVaultIntegrityError("Raw Vault index is symlinked or exceeds size limit")
        try:
            data = json.loads(self.index_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise RawVaultIntegrityError("Raw Vault index is invalid; refusing ingest") from exc
        if not isinstance(data, dict) or data.get("schema_version") != self.INDEX_VERSION or not isinstance(data.get("sources"), dict):
            raise RawVaultIntegrityError("Raw Vault index schema is invalid")
        return data

    def _find_existing(self, source_hash: str, index: dict[str, Any]) -> dict[str, Any] | None:
        record = index.get("sources", {}).get(source_hash)
        if record:
            return self._verify_index_record(source_hash, record)
        # Recover a crash between sidecar commit and index commit by scanning sidecars.
        for sidecar in self.raw_root.rglob("*.meta.json"):
            if sidecar.is_symlink() or not sidecar.is_file() or sidecar.stat().st_size > self.MAX_METADATA_BYTES:
                continue
            try:
                metadata = json.loads(sidecar.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            if not isinstance(metadata, dict) or metadata.get("sha256") != source_hash:
                continue
            raw = Path(str(sidecar)[:-len(".meta.json")])
            if raw.is_symlink() or not raw.is_file() or self._sha256_file(raw) != source_hash:
                raise RawVaultIntegrityError("Raw Vault sidecar references a missing or mismatched original")
            try:
                raw.resolve(strict=True).relative_to(self.raw_root)
            except ValueError as exc:
                raise RawVaultIntegrityError("Raw Vault sidecar points outside the Raw Vault") from exc
            if stat.S_IMODE(raw.stat().st_mode) & 0o222 or stat.S_IMODE(sidecar.stat().st_mode) & 0o022:
                raise RawVaultIntegrityError("Raw Vault original or sidecar permissions are unsafe")
            directory = raw.parent
            while True:
                if directory.is_symlink() or stat.S_IMODE(directory.stat().st_mode) & 0o077:
                    raise RawVaultIntegrityError("Raw Vault directories are not owner-private")
                if directory == self.raw_root:
                    break
                if self.raw_root not in directory.parents:
                    raise RawVaultIntegrityError("Raw Vault path escaped its root")
                directory = directory.parent
            expected_fingerprint = self._metadata_fingerprint(metadata)
            if metadata.get("immutable_metadata_sha256") != expected_fingerprint:
                raise RawVaultIntegrityError("Raw Vault immutable metadata fingerprint mismatch")
            parents = metadata.get("parent_source_ids")
            if not isinstance(parents, list):
                parents = [metadata["parent_source_id"]] if metadata.get("parent_source_id") else []
            return {**metadata, "raw_path": str(raw), "sidecar_path": str(sidecar),
                    "parent_source_ids": parents}
        return None

    def _verify_index_record(self, source_hash: str, record: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(record, dict):
            raise RawVaultIntegrityError("Raw Vault index record is invalid")
        raw = Path(str(record.get("raw_path", "")))
        sidecar = Path(str(record.get("sidecar_path", "")))
        if raw.is_symlink() or sidecar.is_symlink() or not raw.is_file() or not sidecar.is_file():
            raise RawVaultIntegrityError("Raw Vault index references missing or symlinked files")
        try:
            raw.resolve(strict=True).relative_to(self.raw_root)
            sidecar.resolve(strict=True).relative_to(self.raw_root)
        except ValueError as exc:
            raise RawVaultIntegrityError("Raw Vault index references a path outside the Raw Vault") from exc
        if stat.S_IMODE(raw.stat().st_mode) & 0o222 or stat.S_IMODE(sidecar.stat().st_mode) & 0o022:
            raise RawVaultIntegrityError("Raw Vault original or metadata sidecar permissions are unsafe")
        directory = raw.parent
        while True:
            if directory.is_symlink() or stat.S_IMODE(directory.stat().st_mode) & 0o077:
                raise RawVaultIntegrityError("Raw Vault directories are not owner-private")
            if directory == self.raw_root:
                break
            if self.raw_root not in directory.parents:
                raise RawVaultIntegrityError("Raw Vault path escaped its root")
            directory = directory.parent
        if self._sha256_file(raw) != source_hash:
            raise RawVaultIntegrityError("Raw Vault index original SHA-256 mismatch")
        try:
            metadata = json.loads(sidecar.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise RawVaultIntegrityError("Raw Vault sidecar is invalid") from exc
        if not isinstance(metadata, dict) or metadata.get("sha256") != source_hash or metadata.get("source_id") != record.get("source_id"):
            raise RawVaultIntegrityError("Raw Vault sidecar/index provenance mismatch")
        if metadata.get("immutable_metadata_sha256") != self._metadata_fingerprint(metadata):
            raise RawVaultIntegrityError("Raw Vault immutable metadata fingerprint mismatch")
        parents = metadata.get("parent_source_ids", record.get("parent_source_ids", []))
        if not isinstance(parents, list):
            parents = [metadata["parent_source_id"]] if metadata.get("parent_source_id") else []
        return {**metadata, "raw_path": str(raw), "sidecar_path": str(sidecar),
                "parent_source_ids": parents}

    @staticmethod
    def _reject_symlink_components(path: Path, root: Path) -> None:
        absolute = path.absolute()
        try:
            absolute.relative_to(root)
        except ValueError as exc:
            raise OICPIngestionError("Path is outside the configured Dropzone") from exc
        current = absolute
        while current != root:
            if current.is_symlink():
                raise OICPIngestionError("Path traverses a symlink")
            if current == current.parent:
                raise OICPIngestionError("Path escaped the configured Dropzone")
            current = current.parent

    @staticmethod
    def _reject_any_symlink_components(path: Path) -> None:
        current = Path(path).absolute()
        while True:
            if current.is_symlink():
                raise OICPIngestionError("Source path traverses a symlink")
            if current == current.parent:
                break
            current = current.parent

    @staticmethod
    def _metadata_fingerprint(metadata: dict[str, Any]) -> str:
        fields = ("source_id", "sha256", "origin_uri", "captured_at", "author", "trust_tier",
                  "original_name", "media_type", "parent_source_id", "parent_source_ids", "origin_records")
        payload = {key: metadata[key] for key in fields if key in metadata}
        encoded = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    @staticmethod
    def _sha256_file(path: Path) -> str:
        digest = hashlib.sha256()
        with Path(path).open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    @staticmethod
    def _safe_filename(name: str) -> str:
        base = unicodedata.normalize("NFKC", Path(name).name)
        base = re.sub(r"[^\w.()-]+", "_", base, flags=re.UNICODE).strip("._")
        if not base:
            base = "source.bin"
        return base[:120]

    @staticmethod
    def _media_type(name: str) -> str:
        import mimetypes
        return mimetypes.guess_type(name)[0] or "application/octet-stream"

    @staticmethod
    def _atomic_write_bytes(path: Path, payload: bytes, *, mode: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        temp = Path(temp_name)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "wb") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, path)
            os.chmod(path, mode)
            RawVault._fsync_dir(path.parent)
        finally:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass

    @staticmethod
    def _atomic_write_json(path: Path, value: dict[str, Any], *, mode: int) -> None:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        temp = Path(temp_name)
        try:
            os.fchmod(fd, mode)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(value, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, path)
            os.chmod(path, mode)
            RawVault._fsync_dir(path.parent)
        finally:
            try:
                temp.unlink()
            except FileNotFoundError:
                pass

    @staticmethod
    def _fsync_dir(path: Path) -> None:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
