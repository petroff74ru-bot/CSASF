from __future__ import annotations

import json
from importlib.resources import files
from typing import Any

_ALLOWED_ROLES = {"architect", "code_auditor", "security_auditor", "test_analyst", "independent_reviewer"}


def load_role_prompt(role: str) -> str:
    """Load the same versioned prompt file used by external audit agents."""
    if role not in _ALLOWED_ROLES:
        raise ValueError(f"Unknown PIAS role: {role}")
    return files("prompts").joinpath(role, "ROLE_PROMPT.md").read_text(encoding="utf-8")


def load_module_registry() -> dict[str, Any]:
    """Load the generated PIAS registry; JSON syntax is valid YAML 1.2."""
    raw = files("project_intelligence").joinpath("registry", "MODULE_REGISTRY.yaml").read_text(encoding="utf-8")
    value = json.loads(raw)
    if not isinstance(value, dict) or not isinstance(value.get("modules"), list):
        raise ValueError("PIAS module registry has an invalid structure")
    return value


def build_module_context(task: str, *, max_chars: int = 2400) -> str:
    """Return a compact, task-selected context; preliminary specs are labelled as such."""
    if not isinstance(task, str) or not task.strip():
        return ""
    registry = load_module_registry()
    words = {w.casefold() for w in task.replace("/", " ").replace(".", " ").replace("_", " ").split() if len(w) > 2}
    ranked = []
    for item in registry["modules"]:
        haystack = " ".join((item.get("module_id", ""), item.get("source_path", ""), item.get("purpose", ""))).casefold()
        score = sum(1 for word in words if word in haystack)
        if score:
            ranked.append((score, item))
    ranked.sort(key=lambda pair: (-pair[0], pair[1].get("module_id", "")))
    lines = [
        "PIAS CONTEXT (navigation metadata, not proof of implementation):",
        f"Registry source tree SHA-256: {registry.get('source_tree_sha256', 'unknown')}",
        "Use only the listed modules as starting points; inspect source and expand dependencies when needed.",
    ]
    if any(item.get("review_status") != "approved" for item in registry["modules"]):
        lines.append("ВНИМАНИЕ: карточки модулей предварительные; сверяйте описания с исходным кодом.")
    used = 0
    for _, item in ranked:
        status = item.get("review_status", "missing")
        line = f"- {item.get('module_id')} [{item.get('criticality', 'unclassified')}; {status}]: {item.get('purpose', '')} (source: {item.get('source_path')})"
        if used + len(line) > max_chars:
            break
        lines.append(line)
        used += len(line)
    if not ranked:
        lines.append("No module matched task terms; use PROJECT_INDEX and inspect the task scope before selecting files.")
    return "\n".join(lines)[:max_chars]


def is_csasf_project(store, project_id: str) -> bool:
    """Avoid injecting CSASF's own code map into unrelated user projects."""
    project = next((p for p in store.list_projects() if p.get("project_id") == project_id), None)
    if not project:
        return False
    return "csasf" in str(project.get("name", "")).casefold()
