from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

TASK_ID_PATTERN = r"^TASK-[A-F0-9]{8}$"
TASK_STATUSES = {"queued", "in_progress", "blocked", "deferred", "failed", "completed", "cancelled"}
TRANSITIONS = {
    "queued": {"in_progress", "blocked", "deferred", "completed", "cancelled"},
    "in_progress": {"queued", "blocked", "deferred", "failed", "completed", "cancelled"},
    "blocked": {"queued", "deferred", "completed", "cancelled"},
    "deferred": {"queued", "blocked", "cancelled"},
    "failed": {"queued", "blocked", "deferred", "cancelled"},
    "completed": {"queued", "blocked", "deferred", "cancelled"},
    "cancelled": {"queued", "blocked", "deferred"},
}

def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")

def initial_record(project_id: str, task_id: str, title: str) -> dict[str, Any]:
    stamp = utc_now()
    return {
        "schema_version": "1.0", "project_id": project_id, "task_id": task_id,
        "title": title, "status": "queued", "version": 1,
        "created_at": stamp, "updated_at": stamp,
        "history": [{"version": 1, "from": None, "to": "queued",
                      "reason": "Task created", "timestamp": stamp}],
    }

def transition_record(record: dict[str, Any], target: str, reason: str, expected_version: int) -> dict[str, Any]:
    if target not in TASK_STATUSES:
        raise ValueError(f"Unknown task status: {target}")
    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 2000:
        raise ValueError("A transition reason of 1-2000 characters is required")
    if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
        raise ValueError("expected_version must be a positive integer")
    if record.get("version") != expected_version:
        raise RuntimeError("Task changed since it was read; refresh and retry")
    current = record.get("status")
    if target not in TRANSITIONS.get(current, set()):
        raise ValueError(f"Transition is not allowed: {current} -> {target}")
    updated = dict(record)
    stamp = utc_now()
    version = expected_version + 1
    updated.update({"status": target, "version": version, "updated_at": stamp})
    updated["history"] = list(record.get("history", [])) + [{
        "version": version, "from": current, "to": target,
        "reason": reason.strip(), "timestamp": stamp,
    }]
    return updated
