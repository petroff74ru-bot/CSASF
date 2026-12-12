from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
from threading import RLock
import os


class InterProcessLock:
    """Re-entrant in-process mutex plus an OS-level exclusive file lock."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._thread_lock = RLock()
        self._depth = 0
        self._handle = None

    @contextmanager
    def acquire(self):
        with self._thread_lock:
            if self._depth == 0:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self._handle = self.path.open("a+b")
                try:
                    if os.name == "nt":
                        import msvcrt
                        self._handle.seek(0, os.SEEK_END)
                        if self._handle.tell() == 0:
                            self._handle.write(b"0")
                            self._handle.flush()
                        self._handle.seek(0)
                        msvcrt.locking(self._handle.fileno(), msvcrt.LK_LOCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(self._handle.fileno(), fcntl.LOCK_EX)
                except Exception:
                    self._handle.close()
                    self._handle = None
                    raise
            self._depth += 1
            try:
                yield
            finally:
                self._depth -= 1
                if self._depth == 0 and self._handle is not None:
                    try:
                        if os.name == "nt":
                            import msvcrt
                            self._handle.seek(0)
                            msvcrt.locking(self._handle.fileno(), msvcrt.LK_UNLCK, 1)
                        else:
                            import fcntl
                            fcntl.flock(self._handle.fileno(), fcntl.LOCK_UN)
                    finally:
                        self._handle.close()
                        self._handle = None
