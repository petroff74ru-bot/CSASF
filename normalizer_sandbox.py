from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .oicp_ingestion import RawVault
from .oicp_normalization import NormalizedAttachment


class NormalizerSandboxError(RuntimeError):
    pass


@dataclass(frozen=True)
class NormalizerSandboxConfig:
    runtime: str = "podman"
    image: str = ""
    timeout_seconds: int = 600
    memory_limit: str = "1g"
    cpu_limit: str = "1.0"
    pids_limit: int = 128
    tmpfs_size: str = "256m"
    max_document_bytes: int = 100_000_000
    max_output_bytes: int = 150_000_000
    expected_uid: int | None = None


@dataclass(frozen=True)
class NormalizerSandboxResult:
    run_id: str
    run_dir: str
    raw_path: str
    source_id: str
    raw_sha256: str
    normalized_sha256: str
    normalized_path: str
    format: str
    attachments: tuple[NormalizedAttachment, ...]
    external_asset_refs: tuple[str, ...]
    warnings: tuple[str, ...]
    normalizer_version: str


class NormalizerSandbox:
    """Runs OICP Stage 3 in a pinned, rootless, networkless container.

    The host process is expected to run as the dedicated csasf-normalizer UID.
    Only a copied single raw object/sidecar and a private output directory are
    mounted into the container. This runner never writes canonical Raw Vault;
    a separate trusted Control Plane importer performs that operation.
    """

    IMAGE_RE = __import__("re").compile(r"^.+@sha256:[0-9a-f]{64}$")

    def __init__(self, raw_vault: RawVault, buffer_root: Path,
                 config: NormalizerSandboxConfig | None = None):
        self.raw_vault = raw_vault
        self.config = config or NormalizerSandboxConfig()
        candidate = Path(buffer_root).expanduser()
        RawVault._reject_any_symlink_components(candidate)
        candidate.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.buffer_root = candidate.resolve(strict=True)
        if stat.S_IMODE(self.buffer_root.stat().st_mode) & 0o077:
            raise NormalizerSandboxError("Normalizer buffer root must be owner-private")

    def runtime_status(self) -> dict[str, Any]:
        if not self.IMAGE_RE.fullmatch(self.config.image or ""):
            return {"available": False, "reason": "Normalizer image must be pinned by immutable @sha256 digest"}
        if self.config.expected_uid is None:
            return {"available": False, "reason": "Dedicated csasf-normalizer UID is not configured"}
        if os.getuid() != self.config.expected_uid:
            return {"available": False, "reason": "Normalizer runner is not executing under the dedicated csasf-normalizer UID"}
        executable = shutil.which(self.config.runtime)
        if not executable:
            return {"available": False, "reason": f"{self.config.runtime} executable not found"}
        try:
            info = subprocess.run([executable, "info", "--format", "json"], capture_output=True,
                                  text=True, timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"available": False, "reason": str(exc)}
        if info.returncode:
            return {"available": False, "reason": (info.stderr or info.stdout)[-1000:]}
        try:
            data = json.loads(info.stdout or "{}")
            rootless = data.get("host", {}).get("security", {}).get("rootless")
        except (json.JSONDecodeError, AttributeError):
            rootless = None
        if rootless is not True:
            return {"available": False, "reason": "Rootless Podman mode could not be positively confirmed"}
        image = subprocess.run([executable, "image", "exists", self.config.image],
                               capture_output=True, text=True, timeout=15, check=False)
        if image.returncode:
            return {"available": False, "reason": "Pinned normalizer image is not available locally"}
        return {"available": True, "runtime": self.config.runtime, "rootless": True,
                "image": self.config.image, "network": "none"}

    def normalize(self, raw_path: Path) -> NormalizationResult:
        metadata = self.raw_vault.verify_object(raw_path)
        source = Path(metadata["raw_path"]).resolve(strict=True)
        if source.stat().st_size > self.config.max_document_bytes:
            raise NormalizerSandboxError("Raw document exceeds configured sandbox size limit")
        sidecar = Path(metadata["sidecar_path"]).resolve(strict=True)
        status = self.runtime_status()
        if not status.get("available"):
            raise NormalizerSandboxError(f"Normalizer Sandbox unavailable: {status.get('reason', 'unknown reason')}")

        run_id = "normalizer_" + uuid.uuid4().hex[:12]
        run_root = self.buffer_root / ".normalizer-runs"
        run_root.mkdir(mode=0o700, exist_ok=True)
        if run_root.is_symlink() or stat.S_IMODE(run_root.stat().st_mode) & 0o077:
            raise NormalizerSandboxError("Normalizer run root has unsafe permissions")
        run_dir = run_root / run_id
        run_dir.mkdir(mode=0o700)
        input_dir = run_dir / "input"
        output_dir = run_dir / "output"
        input_dir.mkdir(mode=0o700)
        output_dir.mkdir(mode=0o700)
        container_name = "csasf-" + run_id
        executable = shutil.which(self.config.runtime) or self.config.runtime
        try:
            copied_source = input_dir / source.name
            copied_sidecar = input_dir / "source.meta.json"
            self._copy_verified_file(source, copied_source, metadata["sha256"])
            self._copy_verified_file(sidecar, copied_sidecar)
            copied_metadata = json.loads(copied_sidecar.read_text(encoding="utf-8"))
            if (copied_metadata.get("source_id") != metadata["source_id"]
                    or copied_metadata.get("sha256") != metadata["sha256"]
                    or copied_metadata.get("immutable_metadata_sha256") != metadata.get("immutable_metadata_sha256")
                    or copied_metadata.get("immutable_metadata_sha256") != RawVault._metadata_fingerprint(copied_metadata)):
                raise NormalizerSandboxError("Raw Vault sidecar changed while preparing the isolated input")
            os.chmod(input_dir, 0o500)
            cmd = [executable, "run", "--rm", "--name", container_name, "--pull=never",
                   "--network=none", "--read-only", "--cap-drop=ALL",
                   "--security-opt=no-new-privileges", "--userns=keep-id",
                   "--user", f"{os.getuid()}:{os.getgid()}",
                   "--pids-limit", str(self.config.pids_limit), "--memory", self.config.memory_limit,
                   "--cpus", self.config.cpu_limit, "--ipc=private", "--pid=private",
                   "--tmpfs", f"/tmp:rw,nosuid,nodev,size={self.config.tmpfs_size}",
                   "--volume", f"{input_dir}:/input:ro", "--volume", f"{output_dir}:/output:rw",
                   "--workdir", "/output", self.config.image,
                   "python", "-m", "csasf.normalizer_worker", "--input", "/input", "--output", "/output"]
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True,
                                      timeout=self.config.timeout_seconds, check=False,
                                      env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                           "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
            except subprocess.TimeoutExpired as exc:
                subprocess.run([executable, "stop", "--time", "2", container_name],
                               capture_output=True, text=True, timeout=10, check=False)
                raise NormalizerSandboxError("Normalizer container timed out") from exc
            if proc.returncode:
                raise NormalizerSandboxError("Normalizer container failed: " + (proc.stderr or proc.stdout)[-2000:])
            result_path = output_dir / "result.json"
            if result_path.is_symlink() or not result_path.is_file() or result_path.stat().st_size > 2_000_000:
                raise NormalizerSandboxError("Normalizer result manifest is missing, symlinked or oversized")
            payload = json.loads(result_path.read_text(encoding="utf-8"))
            if (not isinstance(payload, dict) or payload.get("source_id") != metadata["source_id"]
                    or payload.get("raw_sha256") != metadata["sha256"]):
                raise NormalizerSandboxError("Normalizer result provenance does not match the verified input")
            norm_name = f"{metadata['sha256']}.norm.md"
            normalized = output_dir / norm_name
            self._assert_safe_output_tree(output_dir, self.config.max_output_bytes)
            if normalized.is_symlink() or not normalized.is_file() or normalized.stat().st_size > self.config.max_output_bytes:
                raise NormalizerSandboxError("Normalized artifact is missing, symlinked or oversized")
            normalized_bytes = normalized.read_bytes()
            normalized_digest = hashlib.sha256(normalized_bytes).hexdigest()
            if payload.get("normalized_sha256") != normalized_digest:
                raise NormalizerSandboxError("Normalized output SHA-256 does not match worker manifest")
            normalized_bytes.decode("utf-8")
            local_attachments = payload.get("attachments", [])
            if not isinstance(local_attachments, list) or len(local_attachments) > 1000:
                raise NormalizerSandboxError("Normalizer attachment manifest is invalid or oversized")
            attachments: list[NormalizedAttachment] = []
            for item in local_attachments:
                if not isinstance(item, dict):
                    raise NormalizerSandboxError("Normalizer attachment entry is invalid")
                local_id = str(item.get("source_id", ""))
                if not re.fullmatch(r"src_[0-9a-f]{20}", local_id) or any(x.source_id == local_id for x in attachments):
                    raise NormalizerSandboxError("Normalizer attachment source ID is invalid or duplicated")
                local_path = Path(str(item.get("raw_path", "")))
                try:
                    relative = local_path.relative_to(Path("/output/assets/raw"))
                except ValueError as exc:
                    raise NormalizerSandboxError("Normalizer attachment path escaped output asset vault") from exc
                if ".." in relative.parts or not relative.parts:
                    raise NormalizerSandboxError("Normalizer attachment path is unsafe")
                asset_path = output_dir / "assets" / "raw" / relative
                self._assert_no_symlink_components(asset_path, output_dir / "assets" / "raw")
                if not asset_path.is_file() or not stat.S_ISREG(asset_path.stat().st_mode):
                    raise NormalizerSandboxError("Normalizer attachment is missing or not a regular file")
                expected_hash = str(item.get("sha256", ""))
                if not re.fullmatch(r"[0-9a-f]{64}", expected_hash) or RawVault._sha256_file(asset_path) != expected_hash:
                    raise NormalizerSandboxError("Normalizer attachment SHA-256 mismatch")
                original_name = str(item.get("original_name", asset_path.name))
                if not original_name or len(original_name) > 255 or Path(original_name).name != original_name:
                    raise NormalizerSandboxError("Normalizer attachment filename is unsafe")
                attachments.append(NormalizedAttachment(
                    local_id, expected_hash, original_name, str(asset_path), str(item.get("status", "exported")),
                ))
            external_refs = payload.get("external_asset_refs", [])
            warnings = payload.get("warnings", [])
            if (not isinstance(external_refs, list) or len(external_refs) > 10_000
                    or any(not isinstance(x, str) or len(x) > 4096 for x in external_refs)):
                raise NormalizerSandboxError("Normalizer external asset references are invalid")
            if (not isinstance(warnings, list) or len(warnings) > 10_000
                    or any(not isinstance(x, str) or len(x) > 4096 for x in warnings)):
                raise NormalizerSandboxError("Normalizer warnings are invalid")
            return NormalizerSandboxResult(
                run_id=run_id, run_dir=str(run_dir), raw_path=str(source),
                source_id=metadata["source_id"], raw_sha256=metadata["sha256"],
                normalized_sha256=normalized_digest, normalized_path=str(normalized),
                format=source.suffix.lstrip("."), attachments=tuple(attachments),
                external_asset_refs=tuple(external_refs), warnings=tuple(warnings),
                normalizer_version=str(payload.get("normalizer_version", "unknown")),
            )
        except Exception:
            shutil.rmtree(run_dir, ignore_errors=True)
            raise

    def cleanup(self, result: NormalizerSandboxResult) -> None:
        run_root_candidate = self.buffer_root / ".normalizer-runs"
        if run_root_candidate.is_symlink():
            raise NormalizerSandboxError("Refusing to clean through a symlinked normalizer run root")
        run_root = run_root_candidate.resolve(strict=True)
        run_candidate = Path(result.run_dir).absolute()
        try:
            relative = run_candidate.relative_to(run_root_candidate.absolute())
        except ValueError as exc:
            raise NormalizerSandboxError("Refusing to clean a run directory outside the normalizer run root") from exc
        current = run_root_candidate.absolute()
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise NormalizerSandboxError("Refusing to clean through a symlinked run path")
        run_dir = run_candidate.resolve(strict=True)
        try:
            run_dir.relative_to(run_root)
        except ValueError as exc:
            raise NormalizerSandboxError("Refusing to clean a run directory outside the normalizer run root") from exc
        if run_dir.is_symlink():
            raise NormalizerSandboxError("Refusing to clean a symlinked normalizer run directory")
        shutil.rmtree(run_dir)



    @staticmethod
    def _copy_verified_file(source: Path, destination: Path, expected_sha256: str | None = None) -> str:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        source_fd = os.open(source, flags)
        destination_fd = None
        digest = hashlib.sha256()
        try:
            info = os.fstat(source_fd)
            if not stat.S_ISREG(info.st_mode):
                raise NormalizerSandboxError("Raw Vault input changed to a non-regular file")
            destination_fd = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
            with os.fdopen(source_fd, "rb", closefd=True) as src, os.fdopen(destination_fd, "wb", closefd=True) as dst:
                source_fd = None
                destination_fd = None
                for chunk in iter(lambda: src.read(1024 * 1024), b""):
                    digest.update(chunk)
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            actual = digest.hexdigest()
            if expected_sha256 and actual != expected_sha256:
                destination.unlink(missing_ok=True)
                raise NormalizerSandboxError("Raw Vault object changed while preparing isolated input")
            return actual
        finally:
            if source_fd is not None:
                os.close(source_fd)
            if destination_fd is not None:
                os.close(destination_fd)

    @staticmethod
    def _assert_no_symlink_components(path: Path, root: Path) -> None:
        root = root.resolve(strict=True)
        candidate = path.absolute()
        try:
            relative = candidate.relative_to(root)
        except ValueError as exc:
            raise NormalizerSandboxError("Normalizer output path escaped its root") from exc
        current = root
        for part in relative.parts:
            current = current / part
            if current.is_symlink():
                raise NormalizerSandboxError("Normalizer output contains a symlink")

    @classmethod
    def _assert_safe_output_tree(cls, root: Path, max_bytes: int) -> None:
        total = 0
        count = 0
        for entry in root.iterdir():
            if entry.name == "result.json" or entry.name.endswith(".norm.md") or entry.name == "assets":
                continue
            raise NormalizerSandboxError(f"Normalizer created an unexpected top-level output: {entry.name}")
        for directory, dirs, files in os.walk(root, followlinks=False):
            base = Path(directory)
            for name in dirs:
                item = base / name
                if item.is_symlink() or not item.is_dir():
                    raise NormalizerSandboxError("Normalizer output contains an unsafe directory")
            for name in files:
                item = base / name
                if item.is_symlink() or not item.is_file() or not stat.S_ISREG(item.stat().st_mode):
                    raise NormalizerSandboxError("Normalizer output contains a symlink or special file")
                count += 1
                total += item.stat().st_size
                if count > 10_000 or total > max_bytes:
                    raise NormalizerSandboxError("Normalizer output exceeds configured file/size limits")
