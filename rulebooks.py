from __future__ import annotations

import difflib
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path


class RulebookError(RuntimeError):
    pass


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load_rulebooks(store, project_id: str) -> dict:
    """Load user-owned rulebooks without creating or modifying either file."""
    global_path = store.home / "GLOBAL_RULEBOOK.md"
    project_path = store._project_file(project_id, "PROJECT_RULEBOOK.md")
    if not global_path.is_file():
        raise RulebookError(
            f"Global Rulebook отсутствует: {global_path}. Создайте и заполните его самостоятельно; "
            "CSASF не создаёт содержательные правила автоматически."
        )
    if not project_path.is_file():
        raise RulebookError(f"Project Rulebook отсутствует: {project_path}")
    def read(path: Path) -> dict:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 100_000:
            raise RulebookError(f"Rulebook недоступен или превышает лимит: {path}")
        content = path.read_text(encoding="utf-8")
        if not content.strip():
            raise RulebookError(f"Rulebook пуст: {path}")
        stat = path.stat()
        return {"path": str(path), "content": content, "sha256": _sha(content),
                "modified_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc).isoformat()}
    return {"global": read(global_path), "project": read(project_path)}


def preview_rulebook_update(path: Path, proposed_content: str) -> dict:
    path = Path(path)
    if path.is_symlink() or not path.is_file():
        raise RulebookError("Rulebook must already exist and cannot be a symlink")
    if len(proposed_content) > 100_000:
        raise RulebookError("Proposed rulebook exceeds 100 KB")
    current = path.read_text(encoding="utf-8")
    diff = "".join(difflib.unified_diff(current.splitlines(True), proposed_content.splitlines(True),
                                         fromfile="current", tofile="proposed"))
    return {"path": str(path), "current_sha256": _sha(current),
            "proposed_sha256": _sha(proposed_content), "diff": diff,
            "changed": current != proposed_content, "approval_required": True}


def apply_rulebook_update(path: Path, proposed_content: str, expected_sha256: str,
                          *, approved: bool, history_dir: Path) -> dict:
    if approved is not True:
        raise RulebookError("Explicit user approval is required")
    preview = preview_rulebook_update(path, proposed_content)
    if preview["current_sha256"] != expected_sha256:
        raise RulebookError("Rulebook changed after preview; generate a new diff")
    if not preview["changed"]:
        return {"updated": False, "reason": "no_changes"}
    history_dir.mkdir(parents=True, exist_ok=True)
    path = Path(path)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    backup = history_dir / f"{path.name}.{stamp}.{preview['current_sha256'][:12]}.bak"
    backup.write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    temp = path.with_name(f".{path.name}.{stamp}.tmp")
    try:
        with temp.open("w", encoding="utf-8", newline="\n") as stream:
            stream.write(proposed_content)
            stream.flush()
            import os
            os.fsync(stream.fileno())
        temp.replace(path)
    finally:
        temp.unlink(missing_ok=True)
    journal = history_dir / "changes.jsonl"
    with journal.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps({"at": datetime.now(timezone.utc).isoformat(), "path": str(path),
                                 "before": preview["current_sha256"], "after": preview["proposed_sha256"],
                                 "backup": backup.name}, ensure_ascii=False) + "\n")
    return {"updated": True, "backup": str(backup), "sha256": preview["proposed_sha256"]}
