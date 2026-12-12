from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


class BrowserActuationError(RuntimeError):
    pass


class BrowserPolicyError(BrowserActuationError):
    pass


class BrowserApprovalError(BrowserActuationError):
    pass


_PROFILE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_ACTIONS = {"click", "fill", "press", "select_option", "check", "uncheck"}


def _utc() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _safe_id(value: str) -> str:
    if not isinstance(value, str) or not _PROFILE_ID_RE.fullmatch(value):
        raise ValueError("profile_id must match [a-z0-9][a-z0-9_-]{0,62}")
    return value


def validate_browser_url(url: str, allowed_hosts: tuple[str, ...] = ()) -> str:
    """Allow HTTP(S) only; reject local/private targets unless explicitly allowlisted."""
    if not isinstance(url, str) or len(url) > 4096:
        raise BrowserPolicyError("URL is missing or too long")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        raise BrowserPolicyError("Malformed browser URL") from exc
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise BrowserPolicyError("Only absolute HTTP(S) URLs are allowed")
    if parsed.username is not None or parsed.password is not None:
        raise BrowserPolicyError("Credentials embedded in URLs are forbidden")
    host = parsed.hostname.rstrip(".").lower()
    host_port = f"{host}:{port}" if port else host
    allow = {x.strip().lower().rstrip(".") for x in allowed_hosts if x.strip()}
    if host_port in allow or (port in (None, 80, 443) and host in allow):
        return url
    if port not in (None, 80, 443):
        raise BrowserPolicyError("Non-standard ports require an explicit browser host allowlist entry")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        try:
            records = socket.getaddrinfo(host, port or (443 if parsed.scheme == "https" else 80),
                                         type=socket.SOCK_STREAM)
        except OSError as exc:
            raise BrowserPolicyError("DNS resolution failed; browser navigation is blocked") from exc
        addresses = {record[4][0].split("%", 1)[0] for record in records}
        if not addresses:
            raise BrowserPolicyError("DNS returned no addresses; browser navigation is blocked")
        for raw in addresses:
            try:
                ip = ipaddress.ip_address(raw)
            except ValueError as exc:
                raise BrowserPolicyError("DNS returned an invalid address") from exc
            if not ip.is_global:
                raise BrowserPolicyError("Private, local or reserved network targets are blocked")
    else:
        if not address.is_global:
            raise BrowserPolicyError("Private, local or reserved network targets are blocked")
    return url


class BrowserStateStore:
    """Small file-backed browser state with atomic writes and an inter-process lock."""

    def __init__(self, root: Path, allowed_hosts: tuple[str, ...] = (),
                 runtime_profiles_root: Path | None = None):
        from .locking import InterProcessLock

        self.root = Path(root).expanduser().resolve()
        self.profiles_root = self.root / "profiles"
        self.runtime_profiles_root = Path(runtime_profiles_root).expanduser().resolve() if runtime_profiles_root else self.profiles_root
        self.artifacts_root = self.root / "artifacts"
        self.state_path = self.root / "browser-state.json"
        self.lock = InterProcessLock(self.root / ".browser-state.lock")
        self.allowed_hosts = tuple(allowed_hosts)
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.profiles_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.artifacts_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.root, 0o700)
        os.chmod(self.profiles_root, 0o700)
        os.chmod(self.artifacts_root, 0o700)
        for path in (self.profiles_root, self.artifacts_root, self.state_path):
            if path.is_symlink():
                raise BrowserActuationError("Browser state paths must not be symlinks")
        with self.lock.acquire():
            if not self.state_path.exists():
                self._write_state({"schema_version": 1, "actions": {}, "gui_commands": {}, "observations": []})
            else:
                os.chmod(self.state_path, 0o600)

    def _read_state(self) -> dict[str, Any]:
        if self.state_path.is_symlink():
            raise BrowserActuationError("Browser state file must not be a symlink")
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise BrowserActuationError("Browser state file is unreadable or corrupt") from exc
        if not isinstance(data, dict) or data.get("schema_version") != 1:
            raise BrowserActuationError("Unsupported browser state schema")
        for key in ("actions", "gui_commands", "observations"):
            if key not in data:
                raise BrowserActuationError(f"Browser state is missing {key}")
        now = time.time()
        changed = False
        for collection in ("actions", "gui_commands"):
            for record in data[collection].values():
                status = record.get("status")
                if record.get("expires_at", now + 1) < now and status in {
                    "pending_approval", "approved", "executing"
                }:
                    record["status"] = "expired"
                    record["value_length"] = len(record.get("value", ""))
                    record["value"] = ""
                    changed = True
                elif status in {"executed", "completed", "failed", "expired"} and record.get("value"):
                    record["value_length"] = len(record.get("value", ""))
                    record["value"] = ""
                    changed = True
        if changed:
            self._write_state(data)
        return data

    def _write_state(self, data: dict[str, Any]) -> None:
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, name = tempfile.mkstemp(prefix=".browser-state-", suffix=".tmp", dir=self.root)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(data, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(name, 0o600)
            os.replace(name, self.state_path)
        finally:
            try:
                os.unlink(name)
            except FileNotFoundError:
                pass

    def create_profile(self, account_label: str, profile_id: str | None = None,
                       mode: str = "headless") -> dict[str, Any]:
        label = " ".join(str(account_label).split())
        if not label or len(label) > 100:
            raise ValueError("account_label must contain 1–100 characters")
        if mode not in {"headless", "gui_extension"}:
            raise ValueError("mode must be headless or gui_extension")
        if profile_id is None:
            slug = re.sub(r"[^a-z0-9_-]+", "-", label.lower()).strip("-_")[:32] or "account"
            profile_id = f"{slug}-{uuid.uuid4().hex[:8]}"
        profile_id = _safe_id(profile_id)
        profile_dir = self.profiles_root / profile_id
        with self.lock.acquire():
            if profile_dir.exists() or profile_dir.is_symlink():
                raise ValueError("Browser profile already exists")
            profile_dir.mkdir(mode=0o700)
            metadata = {
                "profile_id": profile_id, "account_label": label, "mode": mode,
                "created_at": _utc(),
                "user_data_dir": str(self.runtime_profiles_root / profile_id / "chromium") if mode == "headless" else None,
                "session_isolation": "dedicated persistent Chromium user-data directory" if mode == "headless"
                                    else "dedicated Chrome/Chromium GUI profile; extension profile_id binding",
            }
            (profile_dir / "profile.json").write_text(json.dumps(metadata, ensure_ascii=False, indent=2) + "\n",
                                                       encoding="utf-8")
            os.chmod(profile_dir / "profile.json", 0o600)
            return metadata

    def get_profile(self, profile_id: str) -> dict[str, Any]:
        profile_id = _safe_id(profile_id)
        profile_dir = self.profiles_root / profile_id
        path = profile_dir / "profile.json"
        if profile_dir.is_symlink() or path.is_symlink() or not path.is_file():
            raise FileNotFoundError("Browser profile not found")
        if profile_dir.resolve().parent != self.profiles_root.resolve():
            raise BrowserActuationError("Browser profile escaped its managed root")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise BrowserActuationError("Browser profile metadata is corrupt") from exc
        if data.get("profile_id") != profile_id:
            raise BrowserActuationError("Browser profile identity mismatch")
        expected_dir = str(self.runtime_profiles_root / profile_id / "chromium") if data.get("mode") == "headless" else None
        if data.get("user_data_dir") != expected_dir:
            raise BrowserActuationError("Browser profile data directory metadata is invalid")
        return data

    def list_profiles(self) -> list[dict[str, Any]]:
        result = []
        for path in sorted(self.profiles_root.iterdir()):
            if path.is_symlink() or not path.is_dir():
                continue
            try:
                result.append(self.get_profile(path.name))
            except (ValueError, FileNotFoundError, BrowserActuationError):
                continue
        return result

    def create_action(self, profile_id: str, session_id: str, action: str,
                      selector: str, value: str = "", expected_url: str = "",
                      expected_content_sha256: str = "", runtime_action_id: str | None = None) -> dict[str, Any]:
        _safe_id(profile_id)
        if action not in _ACTIONS:
            raise ValueError("Unsupported browser action")
        if not isinstance(selector, str) or not selector.strip() or len(selector) > 1000:
            raise ValueError("A bounded selector is required")
        if not isinstance(value, str) or len(value) > 10000:
            raise ValueError("Browser action value is too long")
        if not isinstance(session_id, str) or not re.fullmatch(r"bs_[a-f0-9]{16}", session_id):
            raise ValueError("Invalid browser session ID")
        if runtime_action_id is not None and (not isinstance(runtime_action_id, str) or not re.fullmatch(r"ba_[a-f0-9]{16}", runtime_action_id)):
            raise ValueError("Invalid Browser Runtime action binding")
        record = {
            "action_id": "ba_" + uuid.uuid4().hex[:16], "profile_id": profile_id,
            "session_id": session_id, "action": action, "selector": selector,
            "value": value, "expected_url": expected_url[:4096],
            "expected_content_sha256": expected_content_sha256, "runtime_action_id": runtime_action_id,
            "status": "pending_approval", "created_at": _utc(),
            "expires_at": time.time() + 600, "approved_by": None, "executed_at": None,
        }
        with self.lock.acquire():
            state = self._read_state()
            state["actions"][record["action_id"]] = record
            self._write_state(state)
        return {k: v for k, v in record.items() if k != "value"} | {"value_length": len(value)}

    def get_action(self, action_id: str) -> dict[str, Any]:
        with self.lock.acquire():
            state = self._read_state()
            record = state["actions"].get(action_id)
            if not record:
                raise FileNotFoundError("Browser action not found")
            return dict(record)

    def approve_action(self, action_id: str, approved: bool, actor: str = "user") -> dict[str, Any]:
        if approved is not True:
            raise BrowserApprovalError("Explicit approved=true is required")
        with self.lock.acquire():
            state = self._read_state()
            record = state["actions"].get(action_id)
            if not record:
                raise FileNotFoundError("Browser action not found")
            if record["status"] != "pending_approval" or record["expires_at"] < time.time():
                raise BrowserApprovalError("Action is no longer pending approval")
            record["status"] = "approved"
            record["approved_by"] = str(actor)[:80]
            record["approved_at"] = _utc()
            self._write_state(state)
            return {k: v for k, v in record.items() if k != "value"} | {"value_length": len(record.get("value", ""))}

    def mark_action(self, action_id: str, status: str, detail: str = "") -> dict[str, Any]:
        if status not in {"executing", "executed", "failed"}:
            raise ValueError("Invalid action status")
        with self.lock.acquire():
            state = self._read_state()
            record = state["actions"].get(action_id)
            if not record:
                raise FileNotFoundError("Browser action not found")
            if status == "executing":
                if record["status"] != "approved" or record["expires_at"] < time.time():
                    raise BrowserApprovalError("Action is not approved or has expired")
                record["status"] = "executing"
            elif record["status"] != "executing":
                raise BrowserApprovalError("Action is not in executing state")
            else:
                record["status"] = status
                record["executed_at"] = _utc()
                record["result"] = str(detail)[:2000]
                record["value_length"] = len(record.get("value", ""))
                record["value"] = ""
            self._write_state(state)
            return dict(record)

    def create_gui_command(self, profile_id: str, expected_origin: str, action: str,
                           selector: str, value: str = "") -> dict[str, Any]:
        _safe_id(profile_id)
        if action not in _ACTIONS:
            raise ValueError("Unsupported GUI browser action")
        if not selector.strip() or len(selector) > 1000 or len(value) > 10000:
            raise ValueError("GUI selector/value exceeds limits")
        validate_browser_url(expected_origin, self.allowed_hosts)
        parsed = urlsplit(expected_origin)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        if parsed.path not in {"", "/"} or parsed.query or parsed.fragment or origin != expected_origin.rstrip("/"):
            raise BrowserPolicyError("expected_origin must be an origin without path, query or fragment")
        profile = self.get_profile(profile_id)
        if profile["mode"] != "gui_extension":
            raise ValueError("GUI commands require a gui_extension browser profile")
        record = {
            "command_id": "bg_" + uuid.uuid4().hex[:16], "profile_id": profile_id,
            "expected_origin": origin, "action": action, "selector": selector,
            "value": value, "status": "pending_approval", "created_at": _utc(),
            "expires_at": time.time() + 600, "approved_by": None, "result": None,
        }
        with self.lock.acquire():
            state = self._read_state()
            state["gui_commands"][record["command_id"]] = record
            self._write_state(state)
        return {k: v for k, v in record.items() if k != "value"} | {"value_length": len(value)}

    def list_gui_commands(self, profile_id: str) -> list[dict[str, Any]]:
        _safe_id(profile_id)
        with self.lock.acquire():
            state = self._read_state()
            now = time.time()
            rows = [r for r in state["gui_commands"].values()
                    if r["profile_id"] == profile_id and r["status"] in {"pending_approval", "approved"}
                    and r["expires_at"] >= now]
            rows.sort(key=lambda r: r["created_at"])
            return [{k: v for k, v in r.items() if k != "value"} |
                    {"value_length": r.get("value_length", len(r.get("value", "")))} for r in rows[:20]]

    def claim_approved_gui_command(self, command_id: str, profile_id: str) -> dict[str, Any]:
        """Atomically consume approval before releasing the action value to the extension."""
        _safe_id(profile_id)
        with self.lock.acquire():
            state = self._read_state()
            record = state["gui_commands"].get(command_id)
            if not record or record["profile_id"] != profile_id:
                raise FileNotFoundError("GUI command not found for this browser profile")
            if record["status"] != "approved" or record["expires_at"] < time.time():
                raise BrowserApprovalError("Command is not approved, already claimed or expired")
            record["status"] = "executing"
            record["claimed_at"] = _utc()
            record["value_length"] = len(record.get("value", ""))
            self._write_state(state)
            return dict(record)

    def approve_gui_command(self, command_id: str, profile_id: str, approved: bool,
                            actor: str = "gui_extension_user") -> dict[str, Any]:
        if approved is not True:
            raise BrowserApprovalError("Explicit approved=true is required")
        with self.lock.acquire():
            state = self._read_state()
            record = state["gui_commands"].get(command_id)
            if not record or record["profile_id"] != profile_id:
                raise FileNotFoundError("GUI command not found for this browser profile")
            if record["status"] != "pending_approval" or record["expires_at"] < time.time():
                raise BrowserApprovalError("GUI command is no longer pending approval")
            record["status"] = "approved"
            record["approved_by"] = str(actor)[:80]
            record["approved_at"] = _utc()
            self._write_state(state)
            return {k: v for k, v in record.items() if k != "value"} | {"value_length": record.get("value_length", len(record.get("value", "")))}

    def complete_gui_command(self, command_id: str, profile_id: str, success: bool,
                             detail: str = "") -> dict[str, Any]:
        with self.lock.acquire():
            state = self._read_state()
            record = state["gui_commands"].get(command_id)
            if not record or record["profile_id"] != profile_id:
                raise FileNotFoundError("GUI command not found for this browser profile")
            if record["status"] != "executing" or record["expires_at"] < time.time():
                raise BrowserApprovalError("GUI command is not claimed or has expired")
            record["status"] = "completed" if success else "failed"
            record["result"] = str(detail)[:2000]
            record["completed_at"] = _utc()
            record["value_length"] = len(record.get("value", ""))
            record["value"] = ""
            self._write_state(state)
            return {k: v for k, v in record.items() if k != "value"} | {"value_length": record["value_length"]}

    def save_observation(self, profile_id: str, url: str, title: str, summary: str,
                         screenshot_data_url: str = "") -> dict[str, Any]:
        profile = self.get_profile(profile_id)
        if profile["mode"] != "gui_extension":
            raise ValueError("GUI observations require a gui_extension browser profile")
        validate_browser_url(url, self.allowed_hosts)
        screenshot_path = None
        if screenshot_data_url:
            match = re.fullmatch(r"data:image/(png|jpeg);base64,([A-Za-z0-9+/=]+)", screenshot_data_url)
            if not match:
                raise ValueError("Screenshot must be a PNG/JPEG data URL")
            raw = base64.b64decode(match.group(2), validate=True)
            if len(raw) > 4_000_000:
                raise ValueError("Screenshot exceeds 4 MB")
            ext = "png" if match.group(1) == "png" else "jpg"
            directory = self.artifacts_root / profile_id
            if directory.is_symlink():
                raise BrowserActuationError("Browser artifact profile directory must not be a symlink")
            directory.mkdir(parents=True, exist_ok=True, mode=0o700)
            path = directory / f"gui-{uuid.uuid4().hex[:12]}.{ext}"
            path.write_bytes(raw)
            os.chmod(path, 0o600)
            screenshot_path = str(path)
        record = {"observation_id": "bo_" + uuid.uuid4().hex[:16], "profile_id": profile_id,
                  "url": url[:4096], "title": title[:500], "summary": summary[:12000],
                  "screenshot_path": screenshot_path, "trust_level": "untrusted_external_page_content",
                  "created_at": _utc()}
        with self.lock.acquire():
            state = self._read_state()
            state["observations"].append(record)
            state["observations"] = state["observations"][-500:]
            self._write_state(state)
        return record

    def list_observations(self, profile_id: str) -> list[dict[str, Any]]:
        _safe_id(profile_id)
        with self.lock.acquire():
            state = self._read_state()
            return [dict(r) for r in state["observations"] if r["profile_id"] == profile_id][-100:]


@dataclass
class BrowserSession:
    session_id: str
    profile_id: str
    context: Any
    page: Any
    lock_handle: Any
    video_enabled: bool
    created_at: str


class BrowserActuationService:
    def __init__(self, state: BrowserStateStore, *, headless_default: bool = True,
                 navigation_timeout_ms: int = 30000):
        self.state = state
        self.headless_default = headless_default
        self.navigation_timeout_ms = navigation_timeout_ms
        self._playwright = None
        self._sessions: dict[str, BrowserSession] = {}
        self._profile_sessions: dict[str, str] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    async def open_session(self, profile_id: str, *, headless: bool | None = None,
                           record_video: bool = False) -> dict[str, Any]:
        profile = self.state.get_profile(profile_id)
        if profile["mode"] != "headless":
            raise BrowserActuationError("Playwright sessions require a headless profile")
        lock = self._locks.setdefault(profile_id, asyncio.Lock())
        async with lock:
            if profile_id in self._profile_sessions:
                raise BrowserActuationError("This browser profile already has an active session")
            try:
                from playwright.async_api import async_playwright
            except ImportError as exc:
                raise BrowserActuationError(
                    "Install the optional browser extra: pip install csasf-foundation[browser]"
                ) from exc
            managed_profile_dir = self.state.profiles_root / profile_id
            if managed_profile_dir.is_symlink() or managed_profile_dir.resolve().parent != self.state.profiles_root.resolve():
                raise BrowserActuationError("Browser profile directory is not safely contained")
            profile_dir = Path(profile["user_data_dir"])
            if profile_dir != managed_profile_dir / "chromium" or profile_dir.is_symlink():
                raise BrowserActuationError("Browser user-data directory is not safely contained")
            profile_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(profile_dir, 0o700)
            artifact_profile = self.state.artifacts_root / profile_id
            if artifact_profile.is_symlink():
                raise BrowserActuationError("Browser artifact profile directory must not be a symlink")
            artifact_profile.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(artifact_profile, 0o700)
            run_id = "bs_" + uuid.uuid4().hex[:16]
            video_dir = artifact_profile / "video" / run_id
            if record_video:
                video_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

            lock_path = managed_profile_dir / ".active.lock"
            flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            try:
                lock_fd = os.open(lock_path, flags, 0o600)
            except OSError as exc:
                raise BrowserActuationError("Unable to safely open browser profile lock") from exc
            lock_handle = os.fdopen(lock_fd, "a+b")
            context = None
            try:
                os.chmod(lock_path, 0o600)
                if os.name == "nt":
                    import msvcrt
                    lock_handle.seek(0)
                    msvcrt.locking(lock_handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                if self._playwright is None:
                    self._playwright = await async_playwright().start()
                context = await self._playwright.chromium.launch_persistent_context(
                    user_data_dir=str(profile_dir),
                    headless=self.headless_default if headless is None else bool(headless),
                    accept_downloads=False, service_workers="block",
                    record_video_dir=str(video_dir) if record_video else None,
                    viewport={"width": 1365, "height": 900},
                )
                page = context.pages[0] if context.pages else await context.new_page()
                page.set_default_timeout(self.navigation_timeout_ms)

                async def guard(route):
                    try:
                        validate_browser_url(route.request.url, self.state.allowed_hosts)
                        await route.continue_()
                    except BrowserPolicyError:
                        await route.abort()

                await context.route("**/*", guard)
                session = BrowserSession(run_id, profile_id, context, page, lock_handle,
                                         bool(record_video), _utc())
                self._sessions[run_id] = session
                self._profile_sessions[profile_id] = run_id
                return {"session_id": run_id, "profile_id": profile_id, "status": "open",
                        "headless": self.headless_default if headless is None else bool(headless),
                        "record_video": bool(record_video), "created_at": session.created_at}
            except Exception:
                if context is not None:
                    try:
                        await context.close()
                    except Exception:
                        pass
                try:
                    if os.name == "nt":
                        import msvcrt
                        lock_handle.seek(0)
                        msvcrt.locking(lock_handle.fileno(), msvcrt.LK_UNLCK, 1)
                    else:
                        import fcntl
                        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
                except OSError:
                    pass
                lock_handle.close()
                raise

    def _session(self, session_id: str) -> BrowserSession:
        session = self._sessions.get(session_id)
        if not session:
            raise FileNotFoundError("Browser session not found or already closed")
        return session

    async def navigate(self, session_id: str, url: str) -> dict[str, Any]:
        validate_browser_url(url, self.state.allowed_hosts)
        session = self._session(session_id)
        response = await session.page.goto(url, wait_until="domcontentloaded",
                                           timeout=self.navigation_timeout_ms)
        return {"session_id": session_id, "url": session.page.url,
                "title": await session.page.title(),
                "http_status": response.status if response else None,
                "trust_level": "untrusted_external_page_content"}

    async def screenshot(self, session_id: str, *, full_page: bool = True) -> dict[str, Any]:
        session = self._session(session_id)
        profile_artifacts = self.state.artifacts_root / session.profile_id
        if profile_artifacts.is_symlink():
            raise BrowserActuationError("Browser artifact profile directory must not be a symlink")
        directory = profile_artifacts / "screenshots"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / f"{session_id}-{uuid.uuid4().hex[:8]}.png"
        await session.page.screenshot(path=str(path), full_page=bool(full_page))
        os.chmod(path, 0o600)
        return {"session_id": session_id, "path": str(path),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "url": session.page.url, "title": await session.page.title(),
                "trust_level": "untrusted_external_page_content"}

    async def pdf(self, session_id: str) -> dict[str, Any]:
        session = self._session(session_id)
        profile_artifacts = self.state.artifacts_root / session.profile_id
        if profile_artifacts.is_symlink():
            raise BrowserActuationError("Browser artifact profile directory must not be a symlink")
        directory = profile_artifacts / "pdf"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / f"{session_id}-{uuid.uuid4().hex[:8]}.pdf"
        await session.page.pdf(path=str(path), print_background=True)
        os.chmod(path, 0o600)
        return {"session_id": session_id, "path": str(path),
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                "bytes": path.stat().st_size, "url": session.page.url,
                "trust_level": "untrusted_external_page_content"}

    async def preview_action(self, session_id: str, action: str, selector: str,
                             value: str = "") -> dict[str, Any]:
        session = self._session(session_id)
        if action == "fill":
            input_type = await session.page.locator(selector).get_attribute("type")
            if (input_type or "").lower() == "password":
                raise BrowserPolicyError("Automated password-field filling is forbidden; enter credentials manually")
        content = await session.page.content()
        content_sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
        preview = self.state.create_action(session.profile_id, session_id, action, selector, value,
                                           session.page.url, content_sha256)
        return preview | {"current_url": session.page.url,
                          "current_title": await session.page.title(),
                          "trust_level": "untrusted_external_page_content",
                          "approval_required": True}

    async def execute_approved_action(self, action_id: str) -> dict[str, Any]:
        record = self.state.get_action(action_id)
        if record["status"] != "approved":
            raise BrowserApprovalError("Browser action requires explicit user approval")
        session = self._session(record["session_id"])
        if record.get("expected_url") != session.page.url:
            raise BrowserApprovalError("Page URL changed after preview; create a new preview and approval")
        expected_content = record.get("expected_content_sha256")
        if expected_content:
            current_content = hashlib.sha256((await session.page.content()).encode("utf-8")).hexdigest()
            if current_content != expected_content:
                raise BrowserApprovalError("Page content changed after preview; create a new preview and approval")
        self.state.mark_action(action_id, "executing")
        try:
            locator = session.page.locator(record["selector"])
            action, value = record["action"], record.get("value", "")
            if action == "click":
                await locator.click()
            elif action == "fill":
                input_type = await locator.get_attribute("type")
                if (input_type or "").lower() == "password":
                    raise BrowserPolicyError("Automated password-field filling is forbidden; enter credentials manually")
                await locator.fill(value)
            elif action == "press":
                await locator.press(value)
            elif action == "select_option":
                await locator.select_option(value)
            elif action == "check":
                await locator.check()
            elif action == "uncheck":
                await locator.uncheck()
            detail = f"{action} completed on selector"
            result = self.state.mark_action(action_id, "executed", detail)
            return {k: v for k, v in result.items() if k != "value"} | {"value_length": len(value)}
        except Exception as exc:
            self.state.mark_action(action_id, "failed", f"{type(exc).__name__}: {exc}")
            raise

    async def close_session(self, session_id: str) -> dict[str, Any]:
        session = self._session(session_id)
        video_path = None
        video = None
        try:
            if session.video_enabled and session.page.video:
                video = session.page.video
            await session.context.close()
            if video:
                try:
                    video_path = await video.path()
                    if video_path and Path(video_path).is_file():
                        os.chmod(video_path, 0o600)
                except Exception:
                    video_path = None
        finally:
            self._sessions.pop(session_id, None)
            self._profile_sessions.pop(session.profile_id, None)
            try:
                if os.name == "nt":
                    import msvcrt
                    session.lock_handle.seek(0)
                    msvcrt.locking(session.lock_handle.fileno(), msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl
                    fcntl.flock(session.lock_handle.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
            session.lock_handle.close()
        return {"session_id": session_id, "status": "closed", "video_path": video_path}

    async def close_all(self) -> None:
        for session_id in list(self._sessions):
            try:
                await self.close_session(session_id)
            except Exception:
                pass
        if self._playwright is not None:
            await self._playwright.stop()
            self._playwright = None
