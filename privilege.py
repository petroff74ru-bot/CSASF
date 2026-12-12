"""Linux Agent launcher validation for the Control Plane privilege boundary."""
from __future__ import annotations

import os
import stat
from pathlib import Path


class PrivilegeBoundaryError(RuntimeError):
    pass


def validate_setuid_launcher(path: str | os.PathLike[str]) -> Path:
    """Require a root-owned, non-writable, setuid-root regular executable."""
    if os.name != "posix" or not hasattr(os, "geteuid"):
        raise PrivilegeBoundaryError("Isolated Agent launcher is supported only on POSIX hosts")
    candidate = Path(path)
    if not candidate.is_absolute():
        raise PrivilegeBoundaryError("Agent launcher path must be absolute")
    try:
        resolved_parent = candidate.parent.resolve(strict=True)
        if resolved_parent != candidate.parent:
            raise PrivilegeBoundaryError("Agent launcher parent path must not contain symlinks")
        candidate = resolved_parent / candidate.name
        info = candidate.lstat()
    except OSError as exc:
        raise PrivilegeBoundaryError(f"Agent launcher is unavailable: {candidate}") from exc
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        raise PrivilegeBoundaryError("Agent launcher must be a regular file, not a symlink")
    if info.st_uid != 0:
        raise PrivilegeBoundaryError("Agent launcher must be owned by root")
    if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise PrivilegeBoundaryError("Agent launcher must not be group/world writable")
    if not info.st_mode & stat.S_ISUID:
        raise PrivilegeBoundaryError("Agent launcher must have the setuid-root bit")
    if not info.st_mode & stat.S_IXUSR:
        raise PrivilegeBoundaryError("Agent launcher must be executable")
    # Every parent directory must be protected against replacement by an untrusted user.
    for parent in candidate.parents:
        try:
            parent_info = parent.stat()
        except OSError as exc:
            raise PrivilegeBoundaryError("Agent launcher parent directory cannot be verified") from exc
        if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_uid != 0 or (parent_info.st_mode & (stat.S_IWGRP | stat.S_IWOTH)):
            raise PrivilegeBoundaryError("Agent launcher parent directories must be root-owned and not group/world writable")
        if parent == Path("/"):
            break
    return candidate
