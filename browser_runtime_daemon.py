from __future__ import annotations

import asyncio
import os
import pwd
import signal
import stat
import grp
from pathlib import Path

from . import config
from .browser_actuation import BrowserActuationService, BrowserStateStore
from .browser_runtime_ipc import BrowserRuntimeServer


async def _run() -> None:
    browser_user = pwd.getpwnam("csasf-browser")
    control_plane_uid = pwd.getpwnam("csasf").pw_uid
    if os.getuid() != browser_user.pw_uid:
        raise RuntimeError("Browser Runtime must run under the dedicated csasf-browser UID")
    runtime_root = config.BROWSER_RUNTIME_HOME
    runtime_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    if runtime_root.is_symlink() or not runtime_root.is_dir():
        raise RuntimeError("Browser Runtime state root must be a real directory")
    os.chmod(runtime_root, 0o700)
    socket_dir = config.BROWSER_RUNTIME_SOCKET.parent
    if socket_dir.is_symlink() or not socket_dir.is_dir():
        raise RuntimeError("Browser Runtime socket directory must be pre-created by systemd-tmpfiles")
    socket_stat = socket_dir.stat()
    expected_gid = grp.getgrnam("csasf").gr_gid
    if (socket_stat.st_uid != browser_user.pw_uid or socket_stat.st_gid != expected_gid
            or stat.S_IMODE(socket_stat.st_mode) != 0o2750):
        raise RuntimeError("Browser Runtime socket directory ownership/mode must be csasf-browser:csasf 2750")
    state = BrowserStateStore(runtime_root / "state", allowed_hosts=config.BROWSER_ALLOWED_HOSTS)
    service = BrowserActuationService(
        state, headless_default=config.BROWSER_HEADLESS,
        navigation_timeout_ms=config.BROWSER_NAVIGATION_TIMEOUT_MS,
    )
    server = BrowserRuntimeServer(config.BROWSER_RUNTIME_SOCKET, service, control_plane_uid)
    await server.start()
    socket_stat = config.BROWSER_RUNTIME_SOCKET.stat()
    if (socket_stat.st_uid != browser_user.pw_uid or socket_stat.st_gid != expected_gid
            or stat.S_IMODE(socket_stat.st_mode) != 0o660):
        await server.close()
        raise RuntimeError("Browser Runtime socket ownership/mode must be csasf-browser:csasf 0660")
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
