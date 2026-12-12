from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import struct
import uuid
from pathlib import Path
from typing import Any

from .browser_actuation import (
    BrowserActuationError,
    BrowserActuationService,
    BrowserApprovalError,
    BrowserStateStore,
)

_MAX_MESSAGE = 16 * 1024 * 1024
_ALLOWED_OPS = {
    "health", "ensure_profile", "open_session", "navigate", "screenshot",
    "pdf", "preview_action", "execute_action", "close_session", "close_all",
}


class BrowserRuntimeIPCError(BrowserActuationError):
    pass


def _peer_credentials(sock: socket.socket) -> tuple[int, int, int]:
    if not hasattr(socket, "SO_PEERCRED"):
        raise BrowserRuntimeIPCError("Unix peer credentials are unavailable; refusing IPC")
    raw = sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    return struct.unpack("3i", raw)


class BrowserRuntimeServer:
    """Private Unix-socket RPC endpoint. Only the Control Plane UID is trusted."""

    def __init__(self, socket_path: Path, service: BrowserActuationService,
                 allowed_uid: int, *, socket_mode: int = 0o660):
        self.socket_path = Path(socket_path)
        self.service = service
        self.allowed_uid = int(allowed_uid)
        self.socket_mode = socket_mode
        self._server: asyncio.AbstractServer | None = None

    async def start(self) -> None:
        self.socket_path.parent.mkdir(parents=True, exist_ok=True, mode=0o750)
        if self.socket_path.is_symlink():
            raise BrowserRuntimeIPCError("Browser Runtime socket path must not be a symlink")
        if self.socket_path.exists():
            if not self.socket_path.is_socket():
                raise BrowserRuntimeIPCError("Refusing to replace a non-socket IPC path")
            self.socket_path.unlink()
        self._server = await asyncio.start_unix_server(
            self._handle_client, path=str(self.socket_path), limit=_MAX_MESSAGE
        )
        os.chmod(self.socket_path, self.socket_mode)

    async def close(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None
        try:
            if self.socket_path.is_socket():
                self.socket_path.unlink()
        except FileNotFoundError:
            pass
        await self.service.close_all()

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        request_id = None
        try:
            raw = await reader.readline()
            if not raw or len(raw) > _MAX_MESSAGE or not raw.endswith(b"\n"):
                raise BrowserRuntimeIPCError("Invalid or oversized IPC request")
            try:
                request = json.loads(raw)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BrowserRuntimeIPCError("IPC request is not valid JSON") from exc
            if not isinstance(request, dict) or set(request) != {"id", "op", "args"}:
                raise BrowserRuntimeIPCError("IPC request envelope is invalid")
            request_id, op, args = request["id"], request["op"], request["args"]
            peer = writer.get_extra_info("socket")
            if peer is None:
                raise BrowserRuntimeIPCError("Unable to identify IPC peer")
            _pid, uid, _gid = _peer_credentials(peer)
            if uid != self.allowed_uid:
                raise BrowserRuntimeIPCError("IPC peer UID is not authorized")
            if not isinstance(request_id, str) or len(request_id) > 64:
                raise BrowserRuntimeIPCError("IPC request ID is invalid")
            if op not in _ALLOWED_OPS or not isinstance(args, dict):
                raise BrowserRuntimeIPCError("IPC operation is not allowed")
            result = await self._dispatch(op, args)
            response = {"id": request_id, "ok": True, "result": result}
        except Exception as exc:
            response = {
                "id": request_id,
                "ok": False,
                "error": {"type": type(exc).__name__, "message": str(exc)[:2000]},
            }
        try:
            payload = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
            if len(payload) > _MAX_MESSAGE:
                payload = json.dumps({"id": response.get("id"), "ok": False,
                                      "error": {"type": "BrowserRuntimeIPCError", "message": "IPC response too large"}}).encode() + b"\n"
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

    async def _dispatch(self, op: str, args: dict[str, Any]) -> dict[str, Any]:
        if op == "health":
            return {"status": "ok", "service": "csasf-browser-runtime"}
        if op == "ensure_profile":
            profile_id = args.get("profile_id")
            label = args.get("account_label")
            mode = args.get("mode", "headless")
            if mode != "headless":
                raise BrowserRuntimeIPCError("Isolated Browser Runtime accepts headless profiles only")
            try:
                profile = self.service.state.get_profile(profile_id)
                if profile.get("account_label") != label or profile.get("mode") != mode:
                    raise BrowserRuntimeIPCError("Existing Browser Runtime profile metadata differs")
                return profile
            except FileNotFoundError:
                return self.service.state.create_profile(label, profile_id, mode)
        if op == "open_session":
            if args.get("headless") is False:
                raise BrowserRuntimeIPCError("Isolated Browser Runtime is headless-only; use a gui_extension profile for desktop Chrome")
            return await self.service.open_session(args["profile_id"], headless=True,
                                                   record_video=bool(args.get("record_video", False)))
        if op == "navigate":
            return await self.service.navigate(args["session_id"], args["url"])
        if op == "screenshot":
            result = await self.service.screenshot(args["session_id"], full_page=bool(args.get("full_page", True)))
            path = Path(result["path"])
            import base64
            result["data_base64"] = base64.b64encode(path.read_bytes()).decode("ascii")
            result.pop("path", None)
            return result
        if op == "pdf":
            result = await self.service.pdf(args["session_id"])
            path = Path(result["path"])
            import base64
            result["data_base64"] = base64.b64encode(path.read_bytes()).decode("ascii")
            result.pop("path", None)
            return result
        if op == "preview_action":
            return await self.service.preview_action(args["session_id"], args["action"],
                                                    args["selector"], args.get("value", ""))
        if op == "execute_action":
            action_id = args["runtime_action_id"]
            self.service.state.approve_action(action_id, True, actor="control-plane-ipc")
            return await self.service.execute_approved_action(action_id)
        if op == "close_session":
            return await self.service.close_session(args["session_id"])
        if op == "close_all":
            await self.service.close_all()
            return {"status": "closed"}
        raise BrowserRuntimeIPCError("Unsupported operation")


class BrowserRuntimeClient:
    def __init__(self, socket_path: Path, *, timeout: float = 30.0):
        self.socket_path = Path(socket_path)
        self.timeout = float(timeout)

    async def call(self, op: str, **args: Any) -> dict[str, Any]:
        if op not in _ALLOWED_OPS:
            raise BrowserRuntimeIPCError("Client operation is not allowed")
        request_id = uuid.uuid4().hex
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_unix_connection(str(self.socket_path), limit=_MAX_MESSAGE),
                timeout=self.timeout,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise BrowserRuntimeIPCError("Browser Runtime is unavailable") from exc
        try:
            payload = json.dumps({"id": request_id, "op": op, "args": args},
                                 ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
            if len(payload) > _MAX_MESSAGE:
                raise BrowserRuntimeIPCError("IPC request is too large")
            writer.write(payload)
            await writer.drain()
            raw = await asyncio.wait_for(reader.readline(), timeout=self.timeout)
            if not raw or len(raw) > _MAX_MESSAGE:
                raise BrowserRuntimeIPCError("Browser Runtime returned an invalid response")
            response = json.loads(raw)
            if response.get("id") != request_id:
                raise BrowserRuntimeIPCError("Browser Runtime response ID mismatch")
            if response.get("ok") is not True:
                error = response.get("error") or {}
                kind, message = error.get("type", "BrowserRuntimeError"), error.get("message", "request failed")
                if kind in {"BrowserApprovalError", "BrowserPolicyError", "FileNotFoundError", "ValueError"}:
                    raise BrowserActuationError(f"{kind}: {message}")
                raise BrowserRuntimeIPCError(f"{kind}: {message}")
            result = response.get("result")
            if not isinstance(result, dict):
                raise BrowserRuntimeIPCError("Browser Runtime result is not an object")
            return result
        except (asyncio.TimeoutError, OSError, json.JSONDecodeError) as exc:
            raise BrowserRuntimeIPCError("Browser Runtime IPC exchange failed") from exc
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


class BrowserRuntimeProxy:
    """Control Plane facade: approval/state remain local; browser execution is remote."""

    def __init__(self, state: BrowserStateStore, client: BrowserRuntimeClient):
        self.state = state
        self.client = client
        self._sessions: dict[str, str] = {}

    async def ensure_profile(self, profile: dict[str, Any]) -> dict[str, Any]:
        runtime_profile = await self.client.call("ensure_profile", profile_id=profile["profile_id"],
                                                 account_label=profile["account_label"], mode=profile["mode"])
        if runtime_profile.get("user_data_dir") != profile.get("user_data_dir"):
            raise BrowserRuntimeIPCError("Control Plane and Browser Runtime profile roots do not match")
        return runtime_profile

    async def open_session(self, profile_id: str, *, headless: bool | None = None,
                           record_video: bool = False) -> dict[str, Any]:
        profile = self.state.get_profile(profile_id)
        if profile["mode"] != "headless":
            raise BrowserActuationError("Playwright sessions require a headless profile")
        if headless is False:
            raise BrowserActuationError("Isolated Browser Runtime is headless-only; use a gui_extension profile for desktop Chrome")
        await self.ensure_profile(profile)
        result = await self.client.call("open_session", profile_id=profile_id, headless=headless,
                                        record_video=record_video)
        self._sessions[result["session_id"]] = profile_id
        return result

    async def navigate(self, session_id: str, url: str) -> dict[str, Any]:
        return await self.client.call("navigate", session_id=session_id, url=url)

    async def screenshot(self, session_id: str, *, full_page: bool = True) -> dict[str, Any]:
        import base64
        result = await self.client.call("screenshot", session_id=session_id, full_page=full_page)
        data = base64.b64decode(result.pop("data_base64"), validate=True)
        profile_id = self._profile_for_session(session_id)
        directory = self.state.artifacts_root / profile_id / "screenshots"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / f"{session_id}-{uuid.uuid4().hex[:8]}.png"
        path.write_bytes(data)
        os.chmod(path, 0o600)
        result["path"] = str(path)
        return result

    async def pdf(self, session_id: str) -> dict[str, Any]:
        import base64
        result = await self.client.call("pdf", session_id=session_id)
        data = base64.b64decode(result.pop("data_base64"), validate=True)
        profile_id = self._profile_for_session(session_id)
        directory = self.state.artifacts_root / profile_id / "pdf"
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        path = directory / f"{session_id}-{uuid.uuid4().hex[:8]}.pdf"
        path.write_bytes(data)
        os.chmod(path, 0o600)
        result["path"] = str(path)
        return result

    async def preview_action(self, session_id: str, action: str, selector: str, value: str = "") -> dict[str, Any]:
        preview = await self.client.call("preview_action", session_id=session_id, action=action,
                                         selector=selector, value=value)
        runtime_action_id = preview.get("action_id")
        if not isinstance(runtime_action_id, str) or not re.fullmatch(r"ba_[a-f0-9]{16}", runtime_action_id):
            raise BrowserRuntimeIPCError("Browser Runtime preview did not return a valid action binding")
        local = self.state.create_action(preview["profile_id"], session_id, action, selector, value,
                                         preview.get("current_url", ""),
                                         preview.get("expected_content_sha256", ""),
                                         runtime_action_id=runtime_action_id)
        local = {k: v for k, v in local.items() if k != "runtime_action_id"}
        return local | {"current_url": preview.get("current_url", ""),
                        "current_title": preview.get("current_title", ""),
                        "trust_level": "untrusted_external_page_content", "approval_required": True}

    async def execute_approved_action(self, action_id: str) -> dict[str, Any]:
        record = self.state.get_action(action_id)
        if record.get("status") != "approved":
            raise BrowserApprovalError("Browser action requires explicit user approval")
        runtime_action_id = record.get("runtime_action_id")
        if not runtime_action_id:
            raise BrowserActuationError("Browser action is not bound to a runtime preview")
        self.state.mark_action(action_id, "executing")
        try:
            result = await self.client.call("execute_action", runtime_action_id=runtime_action_id)
            local = self.state.mark_action(action_id, "executed", "Browser Runtime execution completed")
            return {k: v for k, v in local.items() if k not in {"value", "runtime_action_id"}} | {
                "runtime_result": {k: v for k, v in result.items() if k not in {"value"}}
            }
        except Exception as exc:
            try:
                self.state.mark_action(action_id, "failed", f"{type(exc).__name__}: {exc}")
            except Exception:
                pass
            raise

    async def close_session(self, session_id: str) -> dict[str, Any]:
        result = await self.client.call("close_session", session_id=session_id)
        self._sessions.pop(session_id, None)
        return result

    async def close_all(self) -> None:
        try:
            await self.client.call("close_all")
        except BrowserRuntimeIPCError:
            pass
        self._sessions.clear()

    def _profile_for_session(self, session_id: str) -> str:
        profile_id = self._sessions.get(session_id)
        if not profile_id:
            raise BrowserActuationError("No Control Plane profile binding exists for this browser session")
        return profile_id
