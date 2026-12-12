from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import socket
import stat
import struct
import uuid
from pathlib import Path
from typing import Any

from .normalizer_sandbox import NormalizerSandboxResult
from .oicp_ingestion import RawVault
from .oicp_normalization import NormalizedAttachment

_MAX_MESSAGE = 1024 * 1024
_REQUEST_ID = re.compile(r"^nr_[0-9a-f]{24}$")
_SHA256 = re.compile(r"^[0-9a-f]{64}$")


class NormalizerIPCError(RuntimeError):
    pass


def peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    if not hasattr(socket, "SO_PEERCRED"):
        raise NormalizerIPCError("Unix peer credentials are unavailable; refusing IPC")
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)


def _safe_regular(path: Path, *, max_bytes: int) -> None:
    if path.is_symlink() or not path.is_file() or not stat.S_ISREG(path.stat().st_mode):
        raise NormalizerIPCError("Handoff artifact must be a regular non-symlink file")
    if path.stat().st_size > max_bytes:
        raise NormalizerIPCError("Handoff artifact exceeds configured size limit")


def _copy_verified(source: Path, destination: Path, expected_sha256: str, *, max_bytes: int) -> None:
    RawVault._reject_any_symlink_components(source)
    _safe_regular(source, max_bytes=max_bytes)
    digest = hashlib.sha256()
    destination.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd_in = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    fd_out = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    try:
        with os.fdopen(fd_in, "rb") as src, os.fdopen(fd_out, "wb") as dst:
            for chunk in iter(lambda: src.read(1024 * 1024), b""):
                digest.update(chunk)
                dst.write(chunk)
            dst.flush()
            os.fsync(dst.fileno())
    except Exception:
        destination.unlink(missing_ok=True)
        raise
    if digest.hexdigest() != expected_sha256:
        destination.unlink(missing_ok=True)
        raise NormalizerIPCError("Handoff artifact SHA-256 mismatch")
    os.chmod(destination, 0o440)


class NormalizerRuntimeServer:
    """Authenticated Control Plane -> dedicated Normalizer service IPC."""

    def __init__(self, socket_path: Path, exchange_root: Path, allowed_uid: int,
                 processor, *, max_document_bytes: int = 100_000_000, allowed_gid: int | None = None):
        self.socket_path = Path(socket_path).expanduser()
        RawVault._reject_any_symlink_components(self.socket_path.parent)
        exchange_candidate = Path(exchange_root).expanduser()
        RawVault._reject_any_symlink_components(exchange_candidate)
        self.exchange_root = exchange_candidate.resolve(strict=True)
        self.allowed_uid = int(allowed_uid)
        self.allowed_gid = int(allowed_gid) if allowed_gid is not None else None
        self.processor = processor
        self.max_document_bytes = int(max_document_bytes)
        self.server = None
        self._claimed: set[str] = set()
        if self.exchange_root.is_symlink() or not self.exchange_root.is_dir():
            raise NormalizerIPCError("Normalizer exchange root must be a real directory")

    async def start(self) -> None:
        import asyncio
        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        if self.socket_path.is_symlink():
            raise NormalizerIPCError("Normalizer socket path must not be a symlink")
        if self.socket_path.exists():
            if not self.socket_path.is_socket():
                raise NormalizerIPCError("Refusing to replace non-socket normalizer IPC path")
            self.socket_path.unlink()
        self.server = await asyncio.start_unix_server(self._handle, path=str(self.socket_path), limit=_MAX_MESSAGE)
        os.chmod(self.socket_path, 0o660)

    async def close(self) -> None:
        if self.server is not None:
            self.server.close()
            await self.server.wait_closed()
            self.server = None
        try:
            if self.socket_path.is_socket():
                self.socket_path.unlink()
        except FileNotFoundError:
            pass

    async def _handle(self, reader, writer) -> None:
        request_id = None
        try:
            raw = await reader.readline()
            if not raw or len(raw) > _MAX_MESSAGE or not raw.endswith(b"\n"):
                raise NormalizerIPCError("Invalid or oversized IPC request")
            request = json.loads(raw)
            if not isinstance(request, dict) or set(request) != {"id", "op", "args"}:
                raise NormalizerIPCError("IPC request envelope is invalid")
            request_id, op, args = request["id"], request["op"], request["args"]
            peer = writer.get_extra_info("socket")
            if peer is None or peer_credentials(peer)[1] != self.allowed_uid:
                raise NormalizerIPCError("IPC peer UID is not authorized")
            if not isinstance(request_id, str) or not re.fullmatch(r"[0-9a-f]{32}", request_id):
                raise NormalizerIPCError("IPC request ID is invalid")
            if op == "health" and args == {}:
                result = {"status": "ok", "service": "csasf-normalizer"}
            elif op == "normalize" and isinstance(args, dict) and set(args) == {"handoff_id"}:
                import asyncio
                result = await asyncio.to_thread(self._normalize, args["handoff_id"])
            else:
                raise NormalizerIPCError("IPC operation is not allowed")
            response = {"id": request_id, "ok": True, "result": result}
        except Exception as exc:
            response = {"id": request_id, "ok": False,
                        "error": {"type": type(exc).__name__, "message": str(exc)[:1500]}}
        try:
            payload = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
            writer.write(payload)
            await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass

    def _normalize(self, handoff_id: Any) -> dict[str, Any]:
        if not isinstance(handoff_id, str) or not _REQUEST_ID.fullmatch(handoff_id):
            raise NormalizerIPCError("Handoff ID is invalid")
        if handoff_id in self._claimed:
            raise NormalizerIPCError("Handoff request has already been consumed")
        self._claimed.add(handoff_id)
        request_dir = self.exchange_root / handoff_id
        if request_dir.is_symlink() or not request_dir.is_dir():
            raise NormalizerIPCError("Handoff request directory is missing or unsafe")
        try:
            request_dir.resolve(strict=True).relative_to(self.exchange_root)
        except ValueError as exc:
            raise NormalizerIPCError("Handoff request escaped exchange root") from exc
        claim_path = request_dir / ".claimed"
        try:
            claim_fd = os.open(claim_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
            os.close(claim_fd)
        except FileExistsError as exc:
            raise NormalizerIPCError("Handoff request has already been consumed") from exc
        request_stat = request_dir.stat()
        if request_stat.st_uid != self.allowed_uid or (self.allowed_gid is not None and request_stat.st_gid != self.allowed_gid):
            raise NormalizerIPCError("Handoff directory owner/group is not authorized")
        if stat.S_IMODE(request_stat.st_mode) != 0o2770:
            raise NormalizerIPCError("Handoff directory mode must be 2770")
        if {entry.name for entry in request_dir.iterdir()} != {"input", "request.json", ".claimed"}:
            raise NormalizerIPCError("Handoff directory contains unexpected entries")
        input_dir = request_dir / "input"
        output_dir = request_dir / "output"
        if input_dir.is_symlink() or not input_dir.is_dir() or output_dir.exists() or output_dir.is_symlink():
            raise NormalizerIPCError("Handoff input/output directories are unsafe")
        if {entry.name for entry in input_dir.iterdir()} != {"source.raw", "source.meta.json"}:
            raise NormalizerIPCError("Handoff input directory contains unexpected entries")
        input_stat = input_dir.stat()
        if input_stat.st_uid != self.allowed_uid or (self.allowed_gid is not None and input_stat.st_gid != self.allowed_gid):
            raise NormalizerIPCError("Handoff input directory owner/group is not authorized")
        if stat.S_IMODE(input_stat.st_mode) != 0o2750:
            raise NormalizerIPCError("Handoff input directory mode must be 2750")
        manifest_path = request_dir / "request.json"
        _safe_regular(manifest_path, max_bytes=64_000)
        for path in (manifest_path, input_dir / "source.raw", input_dir / "source.meta.json"):
            info = path.stat()
            if info.st_uid != self.allowed_uid or (self.allowed_gid is not None and info.st_gid != self.allowed_gid):
                raise NormalizerIPCError("Handoff file owner/group is not authorized")
            if stat.S_IMODE(info.st_mode) != 0o440:
                raise NormalizerIPCError("Handoff files must have mode 0440")
        request = json.loads(manifest_path.read_text(encoding="utf-8"))
        required = {"handoff_id", "source_id", "raw_sha256", "sidecar_sha256", "original_name"}
        if not isinstance(request, dict) or set(request) != required or request["handoff_id"] != handoff_id:
            raise NormalizerIPCError("Handoff manifest schema or identity is invalid")
        if not isinstance(request["source_id"], str) or not re.fullmatch(r"src_[0-9a-f]{20}", request["source_id"]):
            raise NormalizerIPCError("Handoff source ID is invalid")
        if not _SHA256.fullmatch(str(request["raw_sha256"])) or not _SHA256.fullmatch(str(request["sidecar_sha256"])):
            raise NormalizerIPCError("Handoff SHA-256 fields are invalid")
        original_name = request["original_name"]
        if not isinstance(original_name, str) or not original_name or Path(original_name).name != original_name or len(original_name) > 255:
            raise NormalizerIPCError("Handoff original filename is invalid")
        raw_path = input_dir / "source.raw"
        sidecar_path = input_dir / "source.meta.json"
        _safe_regular(raw_path, max_bytes=self.max_document_bytes)
        _safe_regular(sidecar_path, max_bytes=1_000_000)
        if RawVault._sha256_file(raw_path) != request["raw_sha256"] or RawVault._sha256_file(sidecar_path) != request["sidecar_sha256"]:
            raise NormalizerIPCError("Handoff content hash mismatch")
        metadata = json.loads(sidecar_path.read_text(encoding="utf-8"))
        if (not isinstance(metadata, dict) or metadata.get("source_id") != request["source_id"]
                or metadata.get("original_name") != request["original_name"]
                or metadata.get("sha256") != request["raw_sha256"]
                or metadata.get("immutable_metadata_sha256") != RawVault._metadata_fingerprint(metadata)):
            raise NormalizerIPCError("Handoff sidecar provenance or fingerprint is invalid")
        output_dir.mkdir(mode=0o2770)
        os.chmod(output_dir, 0o2770)
        result = self.processor(raw_path, metadata, output_dir)
        if not isinstance(result, dict):
            raise NormalizerIPCError("Normalizer processor returned an invalid result")
        result.update({"handoff_id": handoff_id, "source_id": request["source_id"],
                       "raw_sha256": request["raw_sha256"]})
        result_path = output_dir / "result.json"
        payload = json.dumps(result, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        if len(payload) > 1_000_000:
            raise NormalizerIPCError("Normalizer result manifest is oversized")
        fd = os.open(result_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        return {"handoff_id": handoff_id, "status": "normalized",
                "normalized_sha256": result["normalized_sha256"],
                "attachment_count": len(result.get("attachments", []))}


class NormalizerRuntimeClient:
    def __init__(self, socket_path: Path, exchange_root: Path, *, timeout: float = 660.0,
                 max_document_bytes: int = 100_000_000, max_output_bytes: int = 150_000_000):
        self.socket_path = Path(socket_path).expanduser()
        RawVault._reject_any_symlink_components(self.socket_path.parent)
        exchange_candidate = Path(exchange_root).expanduser()
        RawVault._reject_any_symlink_components(exchange_candidate)
        self.exchange_root = exchange_candidate.resolve(strict=True)
        self.timeout = float(timeout)
        self.max_document_bytes = int(max_document_bytes)
        self.max_output_bytes = int(max_output_bytes)

    def health(self) -> dict[str, Any]:
        return self._call("health", {})

    def normalize(self, raw_vault: RawVault, raw_path: Path, import_exchange_root: Path) -> NormalizerSandboxResult:
        metadata = raw_vault.verify_object(Path(raw_path))
        source = Path(metadata["raw_path"]).resolve(strict=True)
        sidecar = Path(metadata["sidecar_path"]).resolve(strict=True)
        if source.stat().st_size > self.max_document_bytes:
            raise NormalizerIPCError("Raw document exceeds configured IPC size limit")
        handoff_id = "nr_" + uuid.uuid4().hex[:24]
        request_dir = self.exchange_root / handoff_id
        if request_dir.exists() or request_dir.is_symlink():
            raise NormalizerIPCError("Generated handoff directory already exists")
        request_dir.mkdir(mode=0o2770)
        os.chmod(request_dir, 0o2770)
        input_dir = request_dir / "input"
        input_dir.mkdir(mode=0o2750)
        os.chmod(input_dir, 0o2750)
        local_run = None
        try:
            _copy_verified(source, input_dir / "source.raw", metadata["sha256"], max_bytes=self.max_document_bytes)
            sidecar_hash = RawVault._sha256_file(sidecar)
            _copy_verified(sidecar, input_dir / "source.meta.json", sidecar_hash, max_bytes=1_000_000)
            manifest = {"handoff_id": handoff_id, "source_id": metadata["source_id"],
                        "raw_sha256": metadata["sha256"], "sidecar_sha256": sidecar_hash,
                        "original_name": metadata["original_name"]}
            manifest_path = request_dir / "request.json"
            fd = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o440)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(manifest, stream, ensure_ascii=False, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(manifest_path, 0o440)
            response = self._call("normalize", {"handoff_id": handoff_id})
            if response.get("handoff_id") != handoff_id or response.get("status") != "normalized":
                raise NormalizerIPCError("Normalizer service returned a mismatched handoff response")
            result_dir = request_dir / "output"
            result_manifest = result_dir / "result.json"
            _safe_regular(result_manifest, max_bytes=1_000_000)
            payload = json.loads(result_manifest.read_text(encoding="utf-8"))
            if (payload.get("handoff_id") != handoff_id or payload.get("source_id") != metadata["source_id"]
                    or payload.get("raw_sha256") != metadata["sha256"]):
                raise NormalizerIPCError("Normalizer output provenance does not match request")
            normalized_name = f"{metadata['sha256']}.norm.md"
            normalized_shared = result_dir / normalized_name
            _safe_regular(normalized_shared, max_bytes=self.max_output_bytes)
            normalized_hash = RawVault._sha256_file(normalized_shared)
            if payload.get("normalized_sha256") != normalized_hash:
                raise NormalizerIPCError("Normalized artifact SHA-256 mismatch")
            local_candidate = Path(import_exchange_root).expanduser()
            RawVault._reject_any_symlink_components(local_candidate)
            local_root = local_candidate.resolve(strict=True)
            if stat.S_IMODE(local_root.stat().st_mode) & 0o077:
                raise NormalizerIPCError("Importer exchange root must be owner-private")
            local_run = local_root / handoff_id
            if local_run.exists() or local_run.is_symlink():
                raise NormalizerIPCError("Private importer run directory already exists")
            local_output = local_run / "output"
            (local_output / "assets" / "raw").mkdir(parents=True, mode=0o700)
            normalized_local = local_output / normalized_name
            shutil.copyfile(normalized_shared, normalized_local)
            os.chmod(normalized_local, 0o600)
            attachments: list[NormalizedAttachment] = []
            for item in payload.get("attachments", []):
                if not isinstance(item, dict) or set(item) != {"source_id", "sha256", "original_name", "relative_path", "status"}:
                    raise NormalizerIPCError("Normalizer attachment manifest is invalid")
                relative = Path(item["relative_path"])
                if relative.is_absolute() or ".." in relative.parts or not relative.parts:
                    raise NormalizerIPCError("Normalizer attachment relative path is unsafe")
                shared_asset = result_dir / relative
                _safe_regular(shared_asset, max_bytes=self.max_output_bytes)
                if RawVault._sha256_file(shared_asset) != item["sha256"]:
                    raise NormalizerIPCError("Normalizer attachment SHA-256 mismatch")
                local_asset = local_output / relative
                local_asset.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
                shutil.copyfile(shared_asset, local_asset)
                os.chmod(local_asset, 0o600)
                attachments.append(NormalizedAttachment(
                    item["source_id"], item["sha256"], item["original_name"], str(local_asset), item["status"]
                ))
            return NormalizerSandboxResult(
                run_id=handoff_id, run_dir=str(local_run), raw_path=str(source),
                source_id=metadata["source_id"], raw_sha256=metadata["sha256"],
                normalized_sha256=normalized_hash, normalized_path=str(normalized_local),
                format=str(payload.get("format", source.suffix.lstrip("."))),
                attachments=tuple(attachments), external_asset_refs=tuple(payload.get("external_asset_refs", [])),
                warnings=tuple(payload.get("warnings", [])), normalizer_version=str(payload.get("normalizer_version", "unknown")),
            )
        except Exception:
            if local_run is not None:
                shutil.rmtree(local_run, ignore_errors=True)
            shutil.rmtree(request_dir, ignore_errors=True)
            raise
        finally:
            # The service output is copied into the private Control Plane exchange before shared handoff removal.
            if request_dir.exists():
                shutil.rmtree(request_dir, ignore_errors=True)

    def _call(self, op: str, args: dict[str, Any]) -> dict[str, Any]:
        request_id = uuid.uuid4().hex
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(str(self.socket_path))
            payload = json.dumps({"id": request_id, "op": op, "args": args}, separators=(",", ":")).encode() + b"\n"
            if len(payload) > _MAX_MESSAGE:
                raise NormalizerIPCError("IPC request is oversized")
            sock.sendall(payload)
            chunks = bytearray()
            while len(chunks) <= _MAX_MESSAGE:
                block = sock.recv(65536)
                if not block:
                    break
                chunks.extend(block)
                if b"\n" in block:
                    break
            if len(chunks) > _MAX_MESSAGE or not chunks.endswith(b"\n"):
                raise NormalizerIPCError("Normalizer IPC response is invalid or oversized")
            response = json.loads(bytes(chunks).split(b"\n", 1)[0])
            if response.get("id") != request_id:
                raise NormalizerIPCError("Normalizer IPC response ID mismatch")
            if response.get("ok") is not True:
                error = response.get("error") or {}
                raise NormalizerIPCError(f"{error.get('type', 'NormalizerError')}: {error.get('message', 'request failed')}")
            result = response.get("result")
            if not isinstance(result, dict):
                raise NormalizerIPCError("Normalizer IPC result is not an object")
            return result
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            if isinstance(exc, NormalizerIPCError):
                raise
            raise NormalizerIPCError("Normalizer IPC exchange failed") from exc
        finally:
            sock.close()
