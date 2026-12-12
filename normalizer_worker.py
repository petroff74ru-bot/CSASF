from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import tempfile
from dataclasses import asdict
from pathlib import Path

from .oicp_ingestion import RawVault
from .oicp_normalization import DeterministicNormalizer


def _write_json(path: Path, value: dict) -> None:
    data = json.dumps(value, ensure_ascii=False, sort_keys=True).encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def run(input_root: Path, output_root: Path) -> int:
    input_root = input_root.resolve(strict=True)
    output_root = output_root.resolve(strict=True)
    if input_root.is_symlink() or output_root.is_symlink():
        raise RuntimeError("Normalizer input/output roots must not be symlinks")
    if stat.S_IMODE(input_root.stat().st_mode) & 0o077:
        raise RuntimeError("Normalizer input root must be owner-private")
    if stat.S_IMODE(output_root.stat().st_mode) & 0o077:
        raise RuntimeError("Normalizer output root must be owner-private")
    source_candidates = [p for p in input_root.iterdir() if p.name != "source.meta.json"]
    if len(source_candidates) != 1:
        raise RuntimeError("Normalizer input must contain exactly one source object")
    source_input = source_candidates[0]
    metadata_input = input_root / "source.meta.json"
    if source_input.is_symlink() or metadata_input.is_symlink():
        raise RuntimeError("Normalizer input cannot contain symlinks")
    if not source_input.is_file() or not metadata_input.is_file():
        raise RuntimeError("Normalizer input object and metadata must be regular files")
    if stat.S_IMODE(source_input.stat().st_mode) & 0o222 or stat.S_IMODE(metadata_input.stat().st_mode) & 0o222:
        raise RuntimeError("Normalizer input files must be read-only")

    metadata = json.loads(metadata_input.read_text(encoding="utf-8"))
    if not isinstance(metadata, dict) or not isinstance(metadata.get("sha256"), str):
        raise RuntimeError("Normalizer metadata is invalid")

    # Build a one-object, disposable RawVault view inside the container. The
    # source mount remains read-only; extracted assets go to a separate output
    # vault mounted at /output/assets.
    with tempfile.TemporaryDirectory(prefix="csasf-normalizer-input-") as temp_name:
        temp_root = Path(temp_name)
        os.chmod(temp_root, 0o700)
        raw_root = temp_root / "raw"
        raw_root.mkdir(mode=0o700)
        raw_copy = raw_root / source_input.name
        shutil.copyfile(source_input, raw_copy)
        os.chmod(raw_copy, 0o400)
        sidecar_copy = Path(str(raw_copy) + ".meta.json")
        shutil.copyfile(metadata_input, sidecar_copy)
        os.chmod(sidecar_copy, 0o400)
        index_path = temp_root / "index.json"
        lock_path = temp_root / "index.lock"
        vault = RawVault(raw_root, index_path=index_path, lock_path=lock_path,
                         max_source_bytes=max(1, source_input.stat().st_size + 1))
        record = {
            "source_id": metadata["source_id"], "sha256": metadata["sha256"],
            "raw_path": str(raw_copy), "sidecar_path": str(sidecar_copy),
            "original_name": metadata.get("original_name", source_input.name),
        }
        RawVault._atomic_write_json(index_path, {"schema_version": RawVault.INDEX_VERSION,
                                                  "sources": {metadata["sha256"]: record}}, mode=0o600)

        assets_root = output_root / "assets"
        assets_root.mkdir(mode=0o700, exist_ok=True)
        attachment_vault = RawVault(
            assets_root / "raw", index_path=assets_root / "index.json",
            lock_path=assets_root / "index.lock", max_source_bytes=100_000_000,
        )
        normalizer = DeterministicNormalizer(vault, output_root, attachment_vault=attachment_vault)
        result = normalizer.normalize(raw_copy)
        _write_json(output_root / "result.json", asdict(result))
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(description="CSASF isolated OICP Stage 3 worker")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    raise SystemExit(run(args.input, args.output))


if __name__ == "__main__":
    main()
