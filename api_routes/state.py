"""State integrity, recovery, backup and restore API routes.

The runtime dependencies are deliberately resolved from ``csasf.main`` at
request time. This preserves the established Control Plane handles and the
monkeypatch points used by tests and integrations while moving route ownership
out of the monolithic application module.
"""
from fastapi import APIRouter, Header, HTTPException
import re

from ..api_models import RestoreIn

router = APIRouter()


def state_integrity(authorization: str | None = Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    return ctx.store.integrity_report()


def state_recovery(authorization: str | None = Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    return ctx.store.recovery_report()


def create_state_backup(authorization: str | None = Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    try:
        return ctx.store.create_backup(ctx.config.CSASF_HOME / "backups")
    except Exception as exc:
        raise HTTPException(500, f"Backup failed: {exc}")


def restore_state_backup(data: RestoreIn, authorization: str | None = Header(default=None)):
    from .. import main as ctx
    ctx._auth(authorization)
    if not re.fullmatch(r"csasf_backup_[0-9]{8}T[0-9]{12}Z\.zip", data.backup):
        raise HTTPException(400, "Invalid backup name")
    try:
        return ctx.store.restore_backup(ctx.config.CSASF_HOME / "backups" / data.backup)
    except FileNotFoundError:
        raise HTTPException(404, "Backup not found")
    except Exception as exc:
        raise HTTPException(400, f"Restore failed: {exc}")


router.add_api_route("/api/state/integrity", state_integrity, methods=["GET"])
router.add_api_route("/api/state/recovery", state_recovery, methods=["GET"])
router.add_api_route("/api/state/backups", create_state_backup, methods=["POST"])
router.add_api_route("/api/state/restore", restore_state_backup, methods=["POST"])
