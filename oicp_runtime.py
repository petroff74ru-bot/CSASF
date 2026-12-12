from __future__ import annotations

import shutil
import re
from pathlib import Path
from typing import Any

from . import config
from .normalizer_importer import NormalizerResultImporter
from .normalizer_runtime_ipc import NormalizerRuntimeClient
from .oicp_ingestion import DropzoneCollector, OICPIngestionError, RawVault


class OICPStage3Error(RuntimeError):
    pass


class OICPIngestionRuntime:
    """Control Plane entry point for read-only Dropzone scan and explicit Raw Vault ingest."""

    def __init__(self, *, dropzone_root: Path | None = None, raw_vault: RawVault | None = None):
        self.dropzone_root = Path(dropzone_root or config.OICP_DROPZONE_HOME).expanduser()
        # Scanning must remain read-only and must not initialize Raw Vault state.
        self._raw_vault = raw_vault
        self.max_file_bytes = config.NORMALIZER_MAX_DOCUMENT_BYTES

    def _vault(self) -> RawVault:
        if self._raw_vault is None:
            self._raw_vault = OICPStage3Runtime._make_raw_vault()
        return self._raw_vault

    def scan_dropzone(self) -> dict[str, Any]:
        scan = DropzoneCollector(self.dropzone_root, max_file_bytes=self.max_file_bytes).collect()
        return {
            "status": "scanned",
            "items": [
                {"relative_path": item.relative_path, "origin_uri": item.origin_uri,
                 "size_bytes": item.size_bytes, "mtime_ns": item.mtime_ns,
                 "selection_token": item.selection_token}
                for item in scan.items
            ],
            "skipped": [
                {"relative_path": item.relative_path, "reason": item.reason}
                for item in scan.skipped
            ],
        }

    def ingest_dropzone_item(self, relative_path: str, *, selection_token: str,
                             trust_tier: str, author: str = "") -> dict[str, Any]:
        if not isinstance(trust_tier, str) or not trust_tier.strip():
            raise OICPIngestionError("trust_tier must be explicitly supplied; no default trust mapping exists")
        if not isinstance(author, str):
            raise OICPIngestionError("author must be a string")
        # Re-scan immediately before the descriptor-relative open. The collector determines
        # eligibility; RawVault independently prevents traversal, symlinks and path races.
        scan = DropzoneCollector(self.dropzone_root, max_file_bytes=self.max_file_bytes).collect()
        candidate = next((item for item in scan.items if item.relative_path == relative_path), None)
        if candidate is None:
            skipped = next((item for item in scan.skipped if item.relative_path == relative_path), None)
            reason = skipped.reason if skipped else "not_found_or_not_eligible"
            raise FileNotFoundError(f"Dropzone item is unavailable: {reason}")
        if candidate.selection_token != selection_token:
            raise OICPIngestionError("Dropzone item changed since scan; rescan before ingest")
        vault = self._vault()
        result = vault.ingest_dropzone_item(
            self.dropzone_root, relative_path, selection_token=selection_token,
            trust_tier=trust_tier, author=author)
        verified = vault.verify_object(Path(result.raw_path))
        if verified.get("source_id") != result.source_id or verified.get("sha256") != result.sha256:
            raise OICPStage3Error("Raw Vault object failed post-ingest provenance verification")
        return {
            "status": result.status, "source_id": result.source_id, "sha256": result.sha256,
            "origin_uri": verified["origin_uri"], "original_name": verified.get("original_name", ""),
            "trust_tier": verified["trust_tier"], "captured_at": verified["captured_at"],
            "duplicate": result.status == "duplicate",
        }


class OICPStage3Runtime:
    """Control Plane entry point for Stage 3: IPC runner -> trusted importer."""

    def __init__(self, *, raw_vault: RawVault | None = None, client: NormalizerRuntimeClient | None = None,
                 normalized_home: Path | None = None, import_exchange_home: Path | None = None):
        self.raw_vault = raw_vault or self._make_raw_vault()
        self.client = client or NormalizerRuntimeClient(
            config.NORMALIZER_SOCKET, config.NORMALIZER_EXCHANGE,
            timeout=config.NORMALIZER_TIMEOUT_SECONDS + 60,
            max_document_bytes=config.NORMALIZER_MAX_DOCUMENT_BYTES,
            max_output_bytes=config.NORMALIZER_MAX_OUTPUT_BYTES,
        )
        self.normalized_home = Path(normalized_home or config.OICP_NORMALIZED_HOME).expanduser()
        self.import_exchange_home = Path(import_exchange_home or config.OICP_IMPORT_EXCHANGE_HOME).expanduser()
        self._prepare_private_dir(self.normalized_home)
        self._prepare_private_dir(self.import_exchange_home)

    @staticmethod
    def _prepare_private_dir(path: Path) -> None:
        RawVault._reject_any_symlink_components(path)
        if path.is_symlink():
            raise OICPStage3Error("OICP Stage 3 directory must not be a symlink")
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if path.is_symlink() or not path.is_dir():
            raise OICPStage3Error("OICP Stage 3 directory is unsafe")
        path.chmod(0o700)

    @staticmethod
    def _make_raw_vault() -> RawVault:
        OICPStage3Runtime._prepare_private_dir(config.OICP_HOME)
        OICPStage3Runtime._prepare_private_dir(config.OICP_STATE_HOME)
        return RawVault(config.OICP_RAW_HOME,
                        index_path=config.OICP_STATE_HOME / "raw-index.json",
                        lock_path=config.OICP_STATE_HOME / "raw-vault.lock",
                        max_source_bytes=config.NORMALIZER_MAX_DOCUMENT_BYTES)

    def find_source(self, source_id: str) -> dict[str, Any]:
        if not isinstance(source_id, str) or not re.fullmatch(r"src_[0-9a-f]{20}", source_id):
            raise FileNotFoundError("Unknown OICP source ID")
        index = self.raw_vault._load_index()
        for record in index.get("sources", {}).values():
            if isinstance(record, dict) and record.get("source_id") == source_id:
                verified = self.raw_vault.verify_object(Path(record["raw_path"]))
                if verified.get("source_id") != source_id:
                    raise OICPStage3Error("Raw Vault source identity changed during verification")
                return verified
        raise FileNotFoundError("OICP source not found")

    def normalize_source(self, source_id: str) -> dict[str, Any]:
        metadata = self.find_source(source_id)
        result = self.client.normalize(self.raw_vault, Path(metadata["raw_path"]), self.import_exchange_home)
        importer = NormalizerResultImporter(
            self.raw_vault, self.normalized_home, exchange_root=self.import_exchange_home)
        try:
            imported = importer.import_result(result)
            return {
                "status": imported.status, "source_id": imported.source_id,
                "raw_sha256": imported.raw_sha256, "normalized_sha256": imported.normalized_sha256,
                "normalized_path": imported.normalized_path, "format": imported.format,
                "attachments": [
                    {"source_id": item.source_id, "sha256": item.sha256,
                     "original_name": item.original_name, "raw_path": item.raw_path}
                    for item in imported.attachments
                ],
                "external_asset_refs": list(imported.external_asset_refs),
                "warnings": list(imported.warnings),
                "normalizer_version": imported.normalizer_version,
            }
        finally:
            run_dir = Path(result.run_dir)
            try:
                run_dir.relative_to(self.import_exchange_home.resolve(strict=True))
            except ValueError as exc:
                raise OICPStage3Error("Refusing to remove importer artifacts outside its exchange root") from exc
            if run_dir.is_symlink():
                raise OICPStage3Error("Refusing to remove symlinked importer run directory")
            shutil.rmtree(run_dir, ignore_errors=True)
