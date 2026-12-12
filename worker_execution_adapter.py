"""Single fail-closed entry point for OS Worker process and container launches."""
from __future__ import annotations

import os
import subprocess
from pathlib import Path
from typing import Sequence, Any

from .privilege import validate_setuid_launcher


class WorkerLaunchError(RuntimeError):
    pass


class WorkerExecutionAdapter:
    """Routes CLI Workers through the dedicated UID launcher and container jobs through rootless Podman.

    The development-only direct mode is explicit (require_isolation=False); production
    systemd configuration must keep CSASF_REQUIRE_AGENT_ISOLATION=true.
    """

    @staticmethod
    def launch_cli(command: Sequence[str], *, project_dir: str | os.PathLike[str],
                   launcher: str | None, require_isolation: bool = True,
                   env: dict[str, str] | None = None, stdin: Any = subprocess.PIPE,
                   stdout: Any = subprocess.PIPE, stderr: Any = subprocess.STDOUT,
                   start_new_session: bool = True) -> tuple[subprocess.Popen, str]:
        if isinstance(command, (str, bytes)) or not command:
            raise WorkerLaunchError("Worker command must be a non-empty argv array; shell commands are forbidden")
        argv = [str(x) for x in command]
        if any("\x00" in x for x in argv):
            raise WorkerLaunchError("Worker command contains a NUL byte")
        root = Path(project_dir).resolve(strict=True)
        if not root.is_dir():
            raise WorkerLaunchError("Worker target workspace is not a directory")
        launch_env = dict(env or {})
        if launcher:
            try:
                helper = validate_setuid_launcher(launcher)
            except Exception as exc:
                raise WorkerLaunchError(f"Worker isolation launcher validation failed: {exc}") from exc
            launch_argv = [str(helper), str(root), "--", *argv]
            # The helper clears every inherited environment variable and open FD > 2.
            launch_env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8"}
            identity = "csasf-worker"
        elif require_isolation:
            raise WorkerLaunchError(
                "Worker launch refused: isolated UID csasf-worker is required, but the root-owned launcher is unavailable; "
                "no fallback to the csasf Control Plane UID is permitted"
            )
        else:
            launch_argv = argv
            identity = "UNISOLATED-DEV-ONLY"
        try:
            process = subprocess.Popen(
                launch_argv, cwd=root, env=launch_env, stdin=stdin, stdout=stdout,
                stderr=stderr, shell=False, bufsize=0, close_fds=True,
                start_new_session=start_new_session,
            )
        except (OSError, ValueError) as exc:
            raise WorkerLaunchError(f"Worker process could not be started: {exc}") from exc
        return process, identity

    @staticmethod
    def run_container(sandbox: Any, project_root: str | os.PathLike[str],
                      command: Sequence[str], *, task: str = "") -> dict:
        """All container Worker runs enter through this adapter; sandbox enforces rootless Podman."""
        try:
            status = sandbox.runtime_status()
        except Exception as exc:
            raise WorkerLaunchError(f"Worker container runtime status check failed: {exc}") from exc
        if status.get("available") is not True or status.get("rootless") is not True:
            raise WorkerLaunchError(f"Worker container launch refused: rootless Podman unavailable: {status}")
        return sandbox.run(Path(project_root), command, task=task)

    @staticmethod
    def container_status(sandbox: Any) -> dict:
        status = sandbox.runtime_status()
        if status.get("rootless") is not True:
            status = {**status, "available": False,
                      "reason": status.get("reason") or "Rootless Podman was not positively confirmed"}
        return status
