from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Sequence


class SandboxError(RuntimeError):
    pass


@dataclass(frozen=True)
class SandboxConfig:
    runtime: str = "podman"
    image: str = ""  # Must be an immutable name@sha256:<64 hex> reference
    seccomp_profile: str = ""  # Empty means Podman default seccomp profile
    secret_canaries: tuple[str, ...] = ()
    timeout_seconds: int = 600
    memory_limit: str = "1g"
    cpu_limit: str = "1.0"
    pids_limit: int = 128
    tmpfs_size: str = "256m"
    max_output_bytes: int = 2_000_000
    max_workspace_bytes: int = 100_000_000
    max_patch_bytes: int = 10_000_000
    max_files: int = 10_000
    allowed_executables: tuple[str, ...] = ("python", "python3", "pytest", "ruff", "npm", "node", "git", "make")


class WorkerSandbox:
    """Runs argv-only worker commands in a rootless, network-disabled Podman container.

    The project is copied to a temporary workspace. Only that directory is mounted,
    writable, into the container. Results are exported as a patch artifact; the
    original project is never modified by this class.
    """

    SECRET_PARTS = {".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "secrets", "credentials"}
    SECRET_NAMES = {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519", "credentials.json", "secrets.json", ".npmrc", ".pypirc"}
    SECRET_PATTERNS = (
        re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        re.compile(rb"(?i)\bAKIA[0-9A-Z]{16}\b"),
        re.compile(rb"(?i)\bgh[pousr]_[A-Za-z0-9]{30,}\b"),
        re.compile(rb"(?i)\bsk-(?:proj-)?[A-Za-z0-9_-]{24,}\b"),
        re.compile(rb"(?i)\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
        re.compile(rb"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[^\s'\"]{12,}"),
    )
    IMAGE_DIGEST_RE = re.compile(r"^.+@sha256:[0-9a-f]{64}$")

    def __init__(self, artifacts_home: Path, config: SandboxConfig | None = None):
        self.artifacts_home = Path(artifacts_home).expanduser().resolve()
        self.config = config or SandboxConfig()

    def runtime_status(self) -> dict[str, Any]:
        if not self.IMAGE_DIGEST_RE.fullmatch(self.config.image or ""):
            return {"available": False, "runtime": self.config.runtime,
                    "reason": "Worker image must be pinned by immutable @sha256 digest"}
        if self.config.seccomp_profile:
            profile = Path(self.config.seccomp_profile).expanduser()
            if not profile.is_file() or profile.is_symlink():
                return {"available": False, "runtime": self.config.runtime,
                        "reason": "Configured seccomp profile is missing or is a symlink"}
            try:
                profile_data = json.loads(profile.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                return {"available": False, "runtime": self.config.runtime,
                        "reason": "Configured seccomp profile is not valid JSON"}
            if not isinstance(profile_data, dict) or not isinstance(profile_data.get("syscalls"), list) or not profile_data.get("defaultAction"):
                return {"available": False, "runtime": self.config.runtime,
                        "reason": "Configured seccomp profile lacks defaultAction/syscalls"}
        executable = shutil.which(self.config.runtime)
        if not executable:
            return {"available": False, "runtime": self.config.runtime,
                    "reason": f"{self.config.runtime} executable not found"}
        try:
            proc = subprocess.run([executable, "info", "--format", "json"], capture_output=True,
                                  text=True, timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"available": False, "runtime": self.config.runtime, "reason": str(exc)}
        if proc.returncode:
            return {"available": False, "runtime": self.config.runtime,
                    "reason": (proc.stderr or proc.stdout)[-1000:]}
        try:
            info = json.loads(proc.stdout or "{}")
        except json.JSONDecodeError:
            info = {}
        host = info.get("host", {}) if isinstance(info, dict) else {}
        security = host.get("security", {}) if isinstance(host, dict) else {}
        rootless = security.get("rootless") if isinstance(security, dict) else None
        if rootless is not True:
            return {"available": False, "runtime": self.config.runtime,
                    "rootless": rootless, "reason": "Podman rootless mode could not be positively confirmed"}
        try:
            image_check = subprocess.run([executable, "image", "exists", self.config.image],
                                         capture_output=True, text=True, timeout=15, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {"available": False, "runtime": self.config.runtime, "reason": str(exc)}
        if image_check.returncode:
            return {"available": False, "runtime": self.config.runtime,
                    "rootless": True, "reason": "Pinned Worker image is not present locally; pull/verify it before running"}
        return {"available": True, "runtime": self.config.runtime, "rootless": True,
                "image": self.config.image, "image_pull": "disabled (image must already exist locally)",
                "seccomp": "custom profile" if self.config.seccomp_profile else "Podman runtime default (not unconfined)"}

    def run(self, project_root: Path, command: Sequence[str], *, task: str = "") -> dict[str, Any]:
        project_root = Path(project_root).expanduser().resolve(strict=True)
        if not project_root.is_dir():
            raise ValueError("Project root must be a directory")
        argv = self._validate_command(command)
        status = self.runtime_status()
        if not status["available"]:
            raise SandboxError(f"Worker Sandbox unavailable: {status['reason']}")
        if not hasattr(os, "getuid") or not hasattr(os, "getgid"):
            raise SandboxError("Worker Sandbox requires a POSIX host with rootless Podman")
        run_id = "worker_" + uuid.uuid4().hex[:12]
        self.artifacts_home.mkdir(parents=True, exist_ok=True)
        run_dir = self.artifacts_home / run_id
        run_dir.mkdir(mode=0o700)
        workspace = run_dir / "workspace"
        workspace.mkdir(mode=0o700)
        started = time.monotonic()
        try:
            copied_bytes, copied_files = self._copy_workspace(project_root, workspace)
            container_name = "csasf-" + run_id
            runtime_executable = shutil.which(self.config.runtime) or self.config.runtime
            cmd = [runtime_executable, "run", "--rm", "--name", container_name, "--pull=never",
                   "--network=none", "--read-only", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                   "--userns=keep-id", "--user", f"{os.getuid()}:{os.getgid()}",
                   "--pids-limit", str(self.config.pids_limit), "--memory", self.config.memory_limit,
                   "--cpus", self.config.cpu_limit, "--ipc=private", "--pid=private",
                   "--tmpfs", f"/tmp:rw,nosuid,nodev,size={self.config.tmpfs_size}",
                   "--volume", f"{workspace}:/workspace:rw", "--workdir", "/workspace"]
            if self.config.seccomp_profile:
                cmd.extend(["--security-opt", f"seccomp={Path(self.config.seccomp_profile).expanduser().resolve()}"])
            cmd.extend([self.config.image, *argv])
            try:
                proc = subprocess.run(cmd, capture_output=True, text=True,
                                       timeout=self.config.timeout_seconds, check=False,
                                       env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                                            "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"})
                returncode = proc.returncode
                stdout = proc.stdout
                stderr = proc.stderr
                timed_out = False
            except subprocess.TimeoutExpired as exc:
                self._stop_container(runtime_executable, container_name)
                returncode = 124
                stdout = self._decode_output(exc.stdout)
                stderr = self._decode_output(exc.stderr) + "\nWorker command timed out; container stop/remove requested"
                timed_out = True
            stdout = stdout[-self.config.max_output_bytes:]
            stderr = stderr[-self.config.max_output_bytes:]
            self._audit_changed_workspace(workspace)
            patch = self._make_patch(project_root, workspace)
            patch_path = run_dir / "changes.patch"
            patch_path.write_text(patch, encoding="utf-8")
            result = {
                "run_id": run_id, "status": "timed_out" if timed_out else ("passed" if returncode == 0 else "failed"),
                "returncode": returncode, "command": argv, "task": task[:2000],
                "duration_seconds": round(time.monotonic() - started, 3),
                "workspace_files": copied_files, "workspace_bytes": copied_bytes,
                "stdout": stdout, "stderr": stderr,
                "patch": str(patch_path), "patch_sha256": hashlib.sha256(patch.encode("utf-8")).hexdigest(),
                "patch_bytes": len(patch.encode("utf-8")),
                "applied_to_project": False,
                "isolation": {"runtime": self.config.runtime, "rootless_required": True,
                              "network": "none", "root_filesystem": "read-only", "capabilities": "dropped",
                              "no_new_privileges": True, "host_mounts": ["temporary workspace only"],
                              "secrets_mounted": False, "image": self.config.image,
                              "image_digest_pinned": True,
                              "seccomp": "custom" if self.config.seccomp_profile else "podman-default"},
                "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            }
            (run_dir / "result.json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            return result
        except Exception:
            # Keep diagnostic directory only if a result artifact has been written.
            if not (run_dir / "result.json").exists():
                shutil.rmtree(run_dir, ignore_errors=True)
            raise


    @staticmethod
    def _stop_container(runtime_executable: str, container_name: str) -> None:
        # `subprocess.run(timeout=...)` terminates the CLI process, not necessarily
        # the container managed by the runtime. Explicitly stop and remove by name.
        for args in (("kill", container_name), ("rm", "-f", container_name)):
            try:
                subprocess.run([runtime_executable, *args],
                               capture_output=True, text=True, timeout=15, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass

    def _validate_command(self, command: Sequence[str]) -> list[str]:
        if isinstance(command, (str, bytes)) or not command:
            raise ValueError("command must be a non-empty argv list; shell strings are forbidden")
        argv = [str(part) for part in command]
        if len(argv) > 64 or any("\x00" in part or len(part) > 2000 for part in argv):
            raise ValueError("command arguments exceed limits")
        if "/" in argv[0] or "\\" in argv[0]:
            raise ValueError("Executable paths are forbidden; use an allowlisted command name")
        executable = argv[0]
        if executable not in self.config.allowed_executables:
            raise ValueError(f"Executable is not allowlisted: {executable}")
        return argv

    def _copy_workspace(self, source: Path, destination: Path) -> tuple[int, int]:
        total = 0
        count = 0
        for root, dirs, files in os.walk(source, topdown=True, followlinks=False):
            root_path = Path(root)
            relative_root = root_path.relative_to(source)
            dirs[:] = sorted(d for d in dirs if d not in self.SECRET_PARTS and not d.startswith(".env"))
            for dirname in list(dirs):
                p = root_path / dirname
                if p.is_symlink():
                    raise ValueError(f"Symlink directory is not allowed in worker workspace: {p}")
            target_dir = destination / relative_root
            target_dir.mkdir(parents=True, exist_ok=True)
            for filename in sorted(files):
                src = root_path / filename
                rel = src.relative_to(source)
                if filename in self.SECRET_NAMES or filename.startswith(".env") or any(part in self.SECRET_PARTS for part in rel.parts):
                    continue
                if src.is_symlink():
                    raise ValueError(f"Symlink file is not allowed in worker workspace: {src}")
                if not src.is_file():
                    continue
                size = src.stat().st_size
                total += size
                count += 1
                if total > self.config.max_workspace_bytes or count > self.config.max_files:
                    raise ValueError("Project exceeds Worker Sandbox workspace limits")
                self._scan_and_copy_file(src, target_dir / filename, expected_size=size,
                                         source_root=source, relative_path=rel)
        return total, count

    def _scan_and_copy_file(self, source: Path, destination: Path, *, expected_size: int,
                            source_root: Path | None = None, relative_path: Path | None = None) -> None:
        """Open every path component without following symlinks, scan, then copy those exact bytes."""
        if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
            raise SandboxError("Host filesystem lacks safe openat/O_NOFOLLOW support; workspace copy is unavailable")
        root = Path(source_root).resolve(strict=True) if source_root is not None else source.parent.resolve(strict=True)
        rel = Path(relative_path) if relative_path is not None else Path(source.name)
        if rel.is_absolute() or not rel.parts or any(part in {"", ".", ".."} for part in rel.parts):
            raise SandboxError("Workspace source path is not a safe relative path")
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
        opened_dirs: list[int] = []
        try:
            current_fd = os.open(root, directory_flags)
            opened_dirs.append(current_fd)
            for component in rel.parts[:-1]:
                current_fd = os.open(component, directory_flags, dir_fd=current_fd)
                opened_dirs.append(current_fd)
            flags = os.O_RDONLY | os.O_NOFOLLOW
            fd = os.open(rel.parts[-1], flags, dir_fd=current_fd)
        except OSError as exc:
            for opened in reversed(opened_dirs):
                try: os.close(opened)
                except OSError: pass
            raise SandboxError(f"Unable to safely open workspace file: {source.name}") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_size != expected_size:
                raise SandboxError(f"Workspace file changed during preparation: {source.name}")
            if info.st_size > 5_000_000:
                raise SandboxError(f"Workspace file is too large for secret scanning: {source.name}")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(5_000_001)
            if len(data) != info.st_size:
                raise SandboxError(f"Workspace file changed during preparation: {source.name}")
            if b"\x00" not in data:
                if any(pattern.search(data) for pattern in self.SECRET_PATTERNS):
                    raise SandboxError(f"Potential secret detected in worker input; file excluded: {source.name}")
                for canary in self.config.secret_canaries:
                    if canary and canary.encode("utf-8") in data:
                        raise SandboxError(f"Configured secret canary detected in worker input: {source.name}")
            destination.write_bytes(data)
            # Keep owner read/write and executable bit only; do not propagate broad source permissions.
            os.chmod(destination, 0o600 | (0o100 if info.st_mode & 0o111 else 0))
        except OSError as exc:
            raise SandboxError(f"Unable to safely copy workspace file: {source.name}") from exc
        finally:
            os.close(fd)
            for opened in reversed(opened_dirs):
                try: os.close(opened)
                except OSError: pass

    @staticmethod
    def _decode_output(value: str | bytes | None) -> str:
        if value is None:
            return ""
        return value.decode("utf-8", "replace") if isinstance(value, bytes) else value


    def _audit_changed_workspace(self, workspace: Path) -> None:
        total = 0
        count = 0
        for root, dirs, files in os.walk(workspace, topdown=True, followlinks=False):
            root_path = Path(root)
            for name in list(dirs) + list(files):
                path = root_path / name
                if path.is_symlink():
                    raise SandboxError("Worker created a symlink; artifact export refused")
                if path.is_file():
                    total += path.stat().st_size
                    count += 1
                    if total > self.config.max_workspace_bytes or count > self.config.max_files:
                        raise SandboxError("Worker output exceeds workspace limits; artifact export refused")

    def _make_patch(self, original: Path, changed: Path) -> str:
        out: list[str] = []
        all_paths = sorted({p.relative_to(original).as_posix() for p in original.rglob("*")
                            if p.is_file() and not p.is_symlink() and not self._excluded(p.relative_to(original))}
                           | {p.relative_to(changed).as_posix() for p in changed.rglob("*")
                              if p.is_file() and not p.is_symlink()})
        total_patch_bytes = 0
        for rel in all_paths:
            before_path, after_path = original / rel, changed / rel
            before_exists = before_path.is_file() and not before_path.is_symlink()
            after_exists = after_path.is_file() and not after_path.is_symlink()
            before_bytes = before_path.read_bytes() if before_exists else b""
            after_bytes = after_path.read_bytes() if after_exists else b""
            if before_exists == after_exists and before_bytes == after_bytes:
                continue
            if before_exists != after_exists and not before_bytes and not after_bytes:
                raise SandboxError(f"Empty-file creation/deletion cannot be represented safely as a text patch: {rel}")
            try:
                if b"\x00" in before_bytes or b"\x00" in after_bytes:
                    raise UnicodeDecodeError("utf-8", b"\x00", 0, 1, "NUL byte indicates binary content")
                before = before_bytes.decode("utf-8").splitlines(keepends=True)
                after = after_bytes.decode("utf-8").splitlines(keepends=True)
            except UnicodeDecodeError as exc:
                raise SandboxError(f"Binary file change cannot be represented as a text patch: {rel}") from exc
            diff = "".join(difflib.unified_diff(before, after,
                                                fromfile=f"a/{rel}" if before_exists else "/dev/null",
                                                tofile=f"b/{rel}" if after_exists else "/dev/null"))
            total_patch_bytes += len(diff.encode("utf-8"))
            if total_patch_bytes > self.config.max_patch_bytes:
                raise SandboxError("Worker patch exceeds configured export limit")
            out.append(diff)
        return "".join(out)

    def _excluded(self, rel: Path) -> bool:
        return (any(part in self.SECRET_PARTS for part in rel.parts)
                or rel.name in self.SECRET_NAMES or rel.name.startswith(".env"))
