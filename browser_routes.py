from fastapi import APIRouter, Header, HTTPException

from . import config
from .api_models import (
    BrowserProfileIn,
    BrowserSessionOpenIn,
    BrowserNavigateIn,
    BrowserActionPreviewIn,
    BrowserApprovalIn,
    BrowserGuiCommandIn,
    BrowserGuiCompleteIn,
    BrowserObservationIn,
)
from .browser_actuation import (
    BrowserStateStore,
    BrowserActuationError,
    BrowserApprovalError,
)
from .browser_runtime_ipc import BrowserRuntimeClient, BrowserRuntimeProxy, BrowserRuntimeIPCError

router = APIRouter()
def _auth(authorization: str | None) -> None:
    if config.API_TOKEN and authorization != f"Bearer {config.API_TOKEN}":
        raise HTTPException(401, "Bearer token required")


def _get_browser_state():
    # The state handles remain on csasf.main for backward compatibility with
    # existing integrations/tests; route ownership itself lives in this module.
    from . import main
    if main.browser_state is None:
        main.browser_state = BrowserStateStore(
            config.CSASF_HOME / "browser", allowed_hosts=config.BROWSER_ALLOWED_HOSTS,
            runtime_profiles_root=config.BROWSER_RUNTIME_HOME / "state" / "profiles"
        )
    return main.browser_state


def _get_browser_service():
    from . import main
    if main.browser_service is None:
        main.browser_service = BrowserRuntimeProxy(
            _get_browser_state(), BrowserRuntimeClient(config.BROWSER_RUNTIME_SOCKET)
        )
    return main.browser_service


async def close_browser_service() -> None:
    from . import main
    if main.browser_service is not None:
        await main.browser_service.close_all()


# Browser Actuation 1.1.0
@router.get("/api/browser/profiles")
def browser_list_profiles(authorization: str | None = Header(default=None)):
    _auth(authorization)
    return {"profiles": _get_browser_state().list_profiles()}

@router.post("/api/browser/profiles")
async def browser_create_profile(data: BrowserProfileIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    state = _get_browser_state()
    try:
        if data.profile_id:
            try:
                profile = state.get_profile(data.profile_id)
                if profile.get("account_label") != data.account_label or profile.get("mode") != data.mode:
                    raise ValueError("Existing profile metadata differs")
            except FileNotFoundError:
                profile = state.create_profile(data.account_label, data.profile_id, data.mode)
        else:
            profile = state.create_profile(data.account_label, data.profile_id, data.mode)
        if profile["mode"] == "headless":
            await _get_browser_service().ensure_profile(profile)
        return profile
    except BrowserActuationError as exc:
        raise HTTPException(503, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))

@router.post("/api/browser/sessions")
async def browser_open_session(data: BrowserSessionOpenIn, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return await _get_browser_service().open_session(data.profile_id, headless=data.headless,
                                                  record_video=data.record_video)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserActuationError as exc:
        raise HTTPException(503, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))

@router.post("/api/browser/sessions/{session_id}/navigate")
async def browser_navigate(session_id: str, data: BrowserNavigateIn,
                           authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return await _get_browser_service().navigate(session_id, data.url)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserRuntimeIPCError as exc:
        raise HTTPException(503, str(exc))
    except BrowserActuationError as exc:
        raise HTTPException(422, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"Browser navigation failed: {type(exc).__name__}: {exc}")

@router.post("/api/browser/sessions/{session_id}/screenshot")
async def browser_screenshot(session_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return await _get_browser_service().screenshot(session_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserRuntimeIPCError as exc:
        raise HTTPException(503, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"Screenshot failed: {type(exc).__name__}: {exc}")

@router.post("/api/browser/sessions/{session_id}/pdf")
async def browser_pdf(session_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return await _get_browser_service().pdf(session_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserRuntimeIPCError as exc:
        raise HTTPException(503, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"PDF export failed: {type(exc).__name__}: {exc}")

@router.post("/api/browser/sessions/{session_id}/close")
async def browser_close_session(session_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return await _get_browser_service().close_session(session_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserRuntimeIPCError as exc:
        raise HTTPException(503, str(exc))

@router.post("/api/browser/actions/preview")
async def browser_preview_action(data: BrowserActionPreviewIn,
                                 authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return await _get_browser_service().preview_action(data.session_id, data.action, data.selector, data.value)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserRuntimeIPCError as exc:
        raise HTTPException(503, str(exc))
    except (ValueError, BrowserActuationError) as exc:
        raise HTTPException(422, str(exc))

@router.post("/api/browser/actions/{action_id}/approve")
def browser_approve_action(action_id: str, data: BrowserApprovalIn,
                           authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return _get_browser_state().approve_action(action_id, data.approved, actor="control-plane-user")
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserApprovalError as exc:
        raise HTTPException(409, str(exc))

@router.post("/api/browser/actions/{action_id}/execute")
async def browser_execute_action(action_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return await _get_browser_service().execute_approved_action(action_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserApprovalError as exc:
        raise HTTPException(409, str(exc))
    except BrowserRuntimeIPCError as exc:
        raise HTTPException(503, str(exc))
    except Exception as exc:
        raise HTTPException(502, f"Browser action failed: {type(exc).__name__}: {exc}")

@router.post("/api/browser/gui/commands")
def browser_create_gui_command(data: BrowserGuiCommandIn,
                               authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return _get_browser_state().create_gui_command(data.profile_id, data.expected_origin,
                                                data.action, data.selector, data.value)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except (ValueError, BrowserActuationError) as exc:
        raise HTTPException(422, str(exc))

@router.get("/api/browser/gui/commands")
def browser_list_gui_commands(profile_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return {"commands": _get_browser_state().list_gui_commands(profile_id)}
    except ValueError as exc:
        raise HTTPException(422, str(exc))

@router.post("/api/browser/gui/commands/{command_id}/approve")
def browser_approve_gui_command(command_id: str, data: BrowserApprovalIn,
                                profile_id: str,
                                authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return _get_browser_state().approve_gui_command(command_id, profile_id, data.approved)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserApprovalError as exc:
        raise HTTPException(409, str(exc))

@router.post("/api/browser/gui/commands/{command_id}/claim")
def browser_claim_gui_command(command_id: str, profile_id: str,
                              authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return _get_browser_state().claim_approved_gui_command(command_id, profile_id)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserApprovalError as exc:
        raise HTTPException(409, str(exc))

@router.post("/api/browser/gui/commands/{command_id}/complete")
def browser_complete_gui_command(command_id: str, data: BrowserGuiCompleteIn,
                                 authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return _get_browser_state().complete_gui_command(command_id, data.profile_id, data.success, data.detail)
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except BrowserApprovalError as exc:
        raise HTTPException(409, str(exc))

@router.post("/api/browser/gui/observations")
def browser_save_gui_observation(data: BrowserObservationIn,
                                 authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return _get_browser_state().save_observation(data.profile_id, data.url, data.title,
                                              data.summary, data.screenshot_data_url)
    except (ValueError, BrowserActuationError) as exc:
        raise HTTPException(422, str(exc))

@router.get("/api/browser/gui/observations")
def browser_list_gui_observations(profile_id: str, authorization: str | None = Header(default=None)):
    _auth(authorization)
    try:
        return {"observations": _get_browser_state().list_observations(profile_id)}
    except ValueError as exc:
        raise HTTPException(422, str(exc))
