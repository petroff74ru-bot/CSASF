from __future__ import annotations

import asyncio
import grp
import hashlib
import json
import os
import pwd
import shutil
import signal
import stat
from pathlib import Path
from typing import Any

from . import config
from .normalizer_runtime_ipc import NormalizerIPCError, NormalizerRuntimeServer
from .normalizer_sandbox import NormalizerSandbox, NormalizerSandboxConfig
from .oicp_ingestion import RawVault


def _build_private_vault(raw_source: Path, metadata: dict[str, Any], work_root: Path) -> tuple[RawVault, Path]:
    vault_root = work_root / "private-vault"
    state_root = work_root / "private-state"
    vault = RawVault(vault_root / "raw", index_path=state_root / "index.json",
                     lock_path=state_root / "lock", max_source_bytes=config.NORMALIZER_MAX_DOCUMENT_BYTES)
    # The IPC handoff filename is deliberately generic; restore the trusted
    # original extension before deterministic format dispatch inside the sandbox.
    source_candidate = Path(raw_source)
    if source_candidate.is_symlink() or not source_candidate.is_file():
        raise NormalizerIPCError("Handoff raw source is not a regular file")
    staging = work_root / "source-staging"
    staging.mkdir(mode=0o700)
    original_name = RawVault._safe_filename(str(metadata.get("original_name", "source.bin")))
    private_source = staging / original_name
    digest = hashlib.sha256()
    source_fd = os.open(source_candidate, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    target_fd = os.open(private_source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(source_fd, "rb") as src, os.fdopen(target_fd, "wb") as dst:
        for chunk in iter(lambda: src.read(1024 * 1024), b""):
            digest.update(chunk)
            dst.write(chunk)
        dst.flush()
        os.fsync(dst.fileno())
    if digest.hexdigest() != metadata.get("sha256"):
        raise NormalizerIPCError("Handoff raw source changed while staging private input")
    ingested = vault.ingest_path(
        private_source, origin_uri=metadata["origin_uri"], trust_tier=metadata["trust_tier"],
        author=metadata.get("author", ""), captured_at=metadata["captured_at"],
        parent_source_id=(metadata.get("parent_source_ids") or [None])[0],
    )
    raw_path, sidecar_path = Path(ingested.raw_path), Path(ingested.sidecar_path)
    # Preserve the canonical source identity and all origin records in the isolated one-object vault.
    canonical_meta = dict(metadata)
    if canonical_meta.get("sha256") != RawVault._sha256_file(raw_path):
        raise NormalizerIPCError("Private vault raw copy differs from the canonical source hash")
    canonical_meta["immutable_metadata_sha256"] = RawVault._metadata_fingerprint(canonical_meta)
    RawVault._atomic_write_json(sidecar_path, canonical_meta, mode=0o600)
    with vault.lock.acquire():
        index = vault._load_index()
        index.setdefault("sources", {})[canonical_meta["sha256"]] = {
            **canonical_meta, "raw_path": str(raw_path), "sidecar_path": str(sidecar_path),
            "parent_source_ids": canonical_meta.get("parent_source_ids", []),
        }
        RawVault._atomic_write_json(vault.index_path, index, mode=0o600)
    verified = vault.verify_object(raw_path)
    if verified["source_id"] != metadata["source_id"]:
        raise NormalizerIPCError("Private vault source identity preservation failed")
    return vault, raw_path


def _copy_result_file(source: Path, destination: Path, expected_hash: str) -> None:
    if source.is_symlink() or not source.is_file() or not stat.S_ISREG(source.stat().st_mode):
        raise NormalizerIPCError("Normalizer output is not a regular file")
    if RawVault._sha256_file(source) != expected_hash:
        raise NormalizerIPCError("Normalizer output hash changed before handoff")
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o770)
    shutil.copyfile(source, destination)
    os.chmod(destination, 0o440)


class NormalizerProcessor:
    def __init__(self):
        self.image = config.NORMALIZER_IMAGE
        self.expected_uid = os.getuid()

    def __call__(self, raw_source: Path, metadata: dict[str, Any], output_dir: Path) -> dict[str, Any]:
        work_root = config.NORMALIZER_HOME / "work" / ("run_" + os.urandom(12).hex())
        work_root.mkdir(parents=True, mode=0o700)
        os.chmod(work_root, 0o700)
        sandbox_result = None
        sandbox = None
        try:
            vault, private_raw = _build_private_vault(raw_source, metadata, work_root)
            buffer_root = work_root / "buffer"
            buffer_root.mkdir(mode=0o700)
            sandbox = NormalizerSandbox(
                vault, buffer_root,
                NormalizerSandboxConfig(
                    runtime=config.NORMALIZER_RUNTIME, image=self.image,
                    timeout_seconds=config.NORMALIZER_TIMEOUT_SECONDS,
                    memory_limit=config.NORMALIZER_MEMORY, cpu_limit=config.NORMALIZER_CPUS,
                    pids_limit=config.NORMALIZER_PIDS_LIMIT,
                    max_document_bytes=config.NORMALIZER_MAX_DOCUMENT_BYTES,
                    max_output_bytes=config.NORMALIZER_MAX_OUTPUT_BYTES,
                    expected_uid=self.expected_uid,
                ),
            )
            sandbox_result = sandbox.normalize(private_raw)
            output_name = f"{metadata['sha256']}.norm.md"
            normalized_target = output_dir / output_name
            _copy_result_file(Path(sandbox_result.normalized_path), normalized_target,
                              sandbox_result.normalized_sha256)
            attachments = []
            for attachment in sandbox_result.attachments:
                source_path = Path(attachment.raw_path)
                relative = source_path.relative_to(Path(sandbox_result.run_dir) / "output")
                if relative.is_absolute() or ".." in relative.parts:
                    raise NormalizerIPCError("Normalizer attachment escaped result output")
                _copy_result_file(source_path, output_dir / relative, attachment.sha256)
                attachments.append({
                    "source_id": attachment.source_id, "sha256": attachment.sha256,
                    "original_name": attachment.original_name, "relative_path": relative.as_posix(),
                    "status": attachment.status,
                })
            return {
                "normalized_sha256": sandbox_result.normalized_sha256,
                "format": sandbox_result.format, "attachments": attachments,
                "external_asset_refs": list(sandbox_result.external_asset_refs),
                "warnings": list(sandbox_result.warnings),
                "normalizer_version": sandbox_result.normalizer_version,
            }
        finally:
            if sandbox is not None and sandbox_result is not None:
                try:
                    sandbox.cleanup(sandbox_result)
                except Exception:
                    pass
            shutil.rmtree(work_root, ignore_errors=True)


async def _run() -> None:
    service_user = pwd.getpwnam("csasf-normalizer")
    control_uid = pwd.getpwnam("csasf").pw_uid
    if os.getuid() != service_user.pw_uid:
        raise RuntimeError("Normalizer service must run under dedicated csasf-normalizer UID")
    exchange_root = config.NORMALIZER_EXCHANGE
    exchange_root.mkdir(parents=True, exist_ok=True, mode=0o2770)
    if exchange_root.is_symlink() or not exchange_root.is_dir():
        raise RuntimeError("Normalizer exchange root must be a real directory")
    expected_gid = grp.getgrnam("csasf-normalizer").gr_gid
    info = exchange_root.stat()
    if info.st_uid != service_user.pw_uid or info.st_gid != expected_gid or stat.S_IMODE(info.st_mode) != 0o2770:
        raise RuntimeError("Normalizer exchange root ownership/mode must be csasf-normalizer:csasf-normalizer 2770")
    buffer = config.NORMALIZER_HOME / "buffer"
    buffer.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(buffer, 0o700)
    server = NormalizerRuntimeServer(
        config.NORMALIZER_SOCKET, exchange_root, control_uid, NormalizerProcessor(),
        max_document_bytes=config.NORMALIZER_MAX_DOCUMENT_BYTES, allowed_gid=expected_gid,
    )
    await server.start()
    expected_socket_gid = grp.getgrnam("csasf").gr_gid
    os.chown(config.NORMALIZER_SOCKET, service_user.pw_uid, expected_socket_gid)
    os.chmod(config.NORMALIZER_SOCKET, 0o660)
    socket_stat = config.NORMALIZER_SOCKET.stat()
    if socket_stat.st_uid != service_user.pw_uid or socket_stat.st_gid != expected_socket_gid or stat.S_IMODE(socket_stat.st_mode) != 0o660:
        await server.close()
        raise RuntimeError("Normalizer socket must be csasf-normalizer:csasf 0660")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass
    try:
        await stop.wait()
    finally:
        await server.close()


def main() -> None:
    asyncio.run(_run())


if __name__ == "__main__":
    main()
