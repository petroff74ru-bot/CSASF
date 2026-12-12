from __future__ import annotations

import hashlib
import re
import stat
from pathlib import Path

from .oicp_ingestion import RawVault
from .oicp_normalization import (
    DeterministicNormalizer, NormalizationConflict, NormalizationResult,
    NormalizedAttachment,
)
from .normalizer_sandbox import NormalizerSandboxError, NormalizerSandboxResult


class NormalizerImportError(RuntimeError):
    pass


class NormalizerResultImporter:
    """Trusted Control Plane-side importer for sandbox-produced Stage 3 artifacts.

    This is the only component that writes extracted child assets to canonical
    RawVault. The parser runner returns temporary files and never receives
    canonical RawVault write access.
    """

    def __init__(self, raw_vault: RawVault, buffer_root: Path, *, exchange_root: Path):
        self.raw_vault = raw_vault
        self.buffer_root = Path(buffer_root).expanduser().resolve(strict=True)
        self.exchange_root = Path(exchange_root).expanduser().resolve(strict=True)
        for path in (self.buffer_root, self.exchange_root):
            if path.is_symlink() or not path.is_dir() or stat.S_IMODE(path.stat().st_mode) & 0o077:
                raise NormalizerImportError("Normalizer importer roots must be real owner-private directories")

    def import_result(self, result: NormalizerSandboxResult) -> NormalizationResult:
        metadata = self.raw_vault.verify_object(Path(result.raw_path))
        if metadata["source_id"] != result.source_id or metadata["sha256"] != result.raw_sha256:
            raise NormalizerImportError("Sandbox result no longer matches the verified RawVault parent")
        run_candidate = Path(result.run_dir).absolute()
        try:
            relative_run = run_candidate.relative_to(self.exchange_root)
        except ValueError as exc:
            raise NormalizerImportError("Sandbox result directory is outside the configured exchange root") from exc
        current = self.exchange_root
        for part in relative_run.parts:
            current = current / part
            if current.is_symlink():
                raise NormalizerImportError("Sandbox run directory path contains a symlink")
        run_dir = run_candidate.resolve(strict=True)
        expected_normalized = run_dir / "output" / f"{result.raw_sha256}.norm.md"
        normalized_path = Path(result.normalized_path)
        if normalized_path.absolute() != expected_normalized.absolute():
            raise NormalizerImportError("Sandbox normalized artifact path does not match the expected output name")
        self._assert_safe_file(normalized_path, run_dir / "output")
        content_bytes = normalized_path.read_bytes()
        if hashlib.sha256(content_bytes).hexdigest() != result.normalized_sha256:
            raise NormalizerImportError("Normalized artifact SHA-256 changed after sandbox validation")
        content = content_bytes.decode("utf-8")

        origin_records = metadata.get("origin_records", [])
        if not isinstance(origin_records, list):
            raise NormalizerImportError("Parent provenance origin_records is invalid")
        if any(not isinstance(record, dict) or not isinstance(record.get("trust_tier"), str)
               or not record.get("trust_tier") for record in origin_records):
            raise NormalizerImportError("Parent provenance contains an incomplete origin record")
        parent_tiers = {record["trust_tier"] for record in origin_records}
        if result.attachments and origin_records and len(parent_tiers) != 1:
            raise NormalizerImportError("Mixed parent trust tiers require an explicit boundary policy")
        effective_trust_tier = next(iter(parent_tiers)) if len(parent_tiers) == 1 else metadata["trust_tier"]
        # Preflight the complete untrusted result before the first canonical RawVault write.
        # Otherwise a malformed later attachment (or a missing provenance marker) can
        # leave earlier child objects committed even though the parent import fails.
        validated_attachments: list[tuple[NormalizedAttachment, Path]] = []
        seen_source_ids: set[str] = set()
        assets_root = run_dir / "output" / "assets" / "raw"
        for attachment in result.attachments:
            if not re.fullmatch(r"src_[0-9a-f]{20}", attachment.source_id):
                raise NormalizerImportError("Sandbox attachment source ID is invalid")
            if attachment.source_id in seen_source_ids:
                raise NormalizerImportError("Sandbox attachment source ID is duplicated")
            seen_source_ids.add(attachment.source_id)
            if content.count(attachment.source_id) < 1:
                raise NormalizerImportError("Attachment provenance marker is missing from normalized output")
            if (not isinstance(attachment.original_name, str) or not attachment.original_name
                    or len(attachment.original_name) > 255
                    or Path(attachment.original_name).name != attachment.original_name
                    or "/" in attachment.original_name or "\\" in attachment.original_name
                    or any(ord(char) < 32 for char in attachment.original_name)):
                raise NormalizerImportError("Sandbox attachment filename is invalid")
            if not re.fullmatch(r"[0-9a-f]{64}", attachment.sha256):
                raise NormalizerImportError("Sandbox attachment SHA-256 is invalid")
            asset_path = Path(attachment.raw_path)
            try:
                relative_asset = asset_path.absolute().relative_to(assets_root.absolute())
            except ValueError as exc:
                raise NormalizerImportError("Sandbox attachment path escaped the asset vault") from exc
            if ".." in relative_asset.parts or not relative_asset.parts:
                raise NormalizerImportError("Sandbox attachment path is invalid")
            self._assert_safe_file(asset_path, assets_root)
            if RawVault._sha256_file(asset_path) != attachment.sha256:
                raise NormalizerImportError("Sandbox attachment SHA-256 changed before import")
            validated_attachments.append((attachment, asset_path))

        imported: list[NormalizedAttachment] = []
        replacements: dict[str, str] = {}
        destination = self.buffer_root / f"{result.raw_sha256}.norm.md"
        if destination.is_symlink():
            raise NormalizerImportError("Refusing to overwrite symlinked normalized artifact")
        # Hold the RawVault writer lock across child registration AND normalized
        # artifact publication. Any failure rolls back new children and provenance
        # updates to deduplicated objects before another writer can observe them.
        with self.raw_vault.transaction(
            [asset_path for _, asset_path in validated_attachments], rollback_paths=(destination,)
        ):
            for attachment, asset_path in validated_attachments:
                canonical = self.raw_vault.ingest_path(
                    asset_path,
                    origin_uri=f"attachment://{metadata['source_id']}/stage3/{attachment.sha256}/{attachment.original_name}",
                    trust_tier=effective_trust_tier, author=metadata.get("author", ""),
                    captured_at=metadata["captured_at"], parent_source_id=metadata["source_id"],
                )
                replacements[attachment.source_id] = canonical.source_id
                imported.append(NormalizedAttachment(
                    canonical.source_id, canonical.sha256, attachment.original_name,
                    canonical.raw_path, canonical.status,
                ))
            for old, new in replacements.items():
                content = content.replace(old, new)
            normalized_bytes = content.encode("utf-8")
            digest = hashlib.sha256(normalized_bytes).hexdigest()
            if destination.exists():
                if destination.read_bytes() != normalized_bytes:
                    raise NormalizationConflict("A different normalized artifact already exists for this raw SHA-256")
                status = "already_normalized"
            else:
                DeterministicNormalizer._atomic_create(destination, normalized_bytes)
                status = "normalized"
            return NormalizationResult(
                status=status, source_id=result.source_id, raw_sha256=result.raw_sha256,
                normalized_sha256=digest, normalized_path=str(destination), format=result.format,
                attachments=tuple(imported), external_asset_refs=result.external_asset_refs,
                warnings=result.warnings, normalizer_version=result.normalizer_version,
            )

    @staticmethod
    def _assert_safe_file(path: Path, root: Path) -> None:
        root = root.resolve(strict=True)
        candidate = path.absolute()
        try:
            relative = candidate.relative_to(root)
        except ValueError as exc:
            raise NormalizerImportError("Sandbox artifact path escaped its approved root") from exc
        current = root
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise NormalizerImportError("Sandbox artifact path contains a symlink")
        if not candidate.is_file() or not stat.S_ISREG(candidate.stat().st_mode):
            raise NormalizerImportError("Sandbox artifact is not a regular file")
