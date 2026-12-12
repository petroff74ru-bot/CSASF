"""File-backed telemetry aggregation for the CSASF Command Center.

Project truth remains in Markdown/JSON/JSONL and local Git repositories. The
module keeps only short-lived process caches; it does not create a project DB.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import shutil
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

SECTIONS = ("Дальше", "Ждёт решения", "Позже", "Сделано")
TASK_RE = re.compile(r"^\s*-\s*\[(?P<done>[ xX])\]\s*(?:(?P<id>TASK-[A-F0-9]{8})\s*\|\s*)?(?P<text>.*?)\s*$")
_GIT_CACHE: dict[str, tuple[float, dict]] = {}
_GIT_CACHE_LOCK = threading.Lock()
_SUMMARY_PENDING: set[tuple[str, str]] = set()
_SUMMARY_LOCK = threading.Lock()
_SUMMARY_RETRY_SECONDS = 900
_SUMMARY_JOB_STALE_SECONDS = 120


def _read_text(path: Path, limit: int = 200_000) -> str:
    try:
        if path.is_file() and path.stat().st_size <= limit:
            return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        pass
    return ""


def parse_backlog(content: str) -> dict:
    result = {section: [] for section in SECTIONS}
    current = None
    for line in content.splitlines():
        heading = line.strip()
        if heading.startswith("## "):
            candidate = heading[3:].strip()
            current = candidate if candidate in result else None
            continue
        if current is None:
            continue
        match = TASK_RE.match(line)
        if match:
            result[current].append({
                "task_id": match.group("id"), "text": match.group("text"),
                "done": match.group("done").lower() == "x", "section": current,
            })
    return result


def _memory_metadata(path: Path, fallback_name: str) -> dict:
    content = _read_text(path, 50_000)
    name, category, description = fallback_name, "Не указана", ""
    for line in content.splitlines():
        if line.startswith("# ") and name == fallback_name:
            name = line[2:].strip() or fallback_name
        elif line.startswith("- Category:"):
            category = line.split(":", 1)[1].strip()
        elif line.startswith("- Description:"):
            description = line.split(":", 1)[1].strip()
    return {"name": name, "category": category, "description": description}


def _index_category(store, project_id: str) -> str | None:
    """The Global Index section is the canonical UI category when present."""
    current = None
    target = f"(project_{project_id}.md) `id: {project_id}`"
    try:
        for line in store.memory_index.read_text(encoding="utf-8").splitlines():
            if line.startswith("## "):
                current = line[3:].strip()
            elif target in line and line.lstrip().startswith("- ["):
                return current
    except OSError:
        pass
    return None


def _sessions(store, project_id: str) -> list[dict]:
    found = []
    try:
        files = list(store.sessions_dir.glob("session_*.json"))
    except OSError:
        return found
    for path in files:
        try:
            if path.stat().st_size > 32_000:
                continue
            item = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(item, dict) and item.get("project_id") == project_id:
                found.append(item)
        except (OSError, ValueError, TypeError):
            continue
    return sorted(found, key=lambda x: str(x.get("updated_at", "")), reverse=True)


def _latest_event(store, session: dict | None) -> dict | None:
    if not session:
        return None
    try:
        transcript = (store.home / session["transcript"]).resolve()
        base = store.transcripts_dir.resolve()
        if base not in transcript.parents or not transcript.is_file() or transcript.stat().st_size > 2_000_000:
            return None
        lines = transcript.read_text(encoding="utf-8", errors="replace").splitlines()
        for line in reversed(lines[-100:]):
            try:
                event = json.loads(line)
                if isinstance(event, dict):
                    return event
            except ValueError:
                continue
    except (OSError, KeyError, TypeError):
        return None
    return None


def _run(argv: list[str], *, timeout: float = 4.0, max_bytes: int = 1_000_000) -> subprocess.CompletedProcess:
    """Run a fixed argv without a shell; never expose stderr or credential-bearing URLs."""
    result = subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.DEVNULL, timeout=timeout, check=False)
    if len(result.stdout) > max_bytes:
        raise ValueError("command output exceeded telemetry limit")
    return result


def _github_remote(url: str) -> tuple[str, str] | None:
    """Accept only exact github.com hosts; never echo credentials from the URL."""
    value = url.strip()
    path = None
    if "://" in value:
        try:
            parsed = urlsplit(value)
            if parsed.hostname != "github.com":
                return None
            path = parsed.path
        except ValueError:
            return None
    else:
        # Git's scp-like syntax: git@github.com:owner/repository.git
        match = re.fullmatch(r"(?:[^@/:]+@)?github\.com:([^?#]+)", value)
        if match:
            path = "/" + match.group(1)
    if not path:
        return None
    parts = path.strip("/").split("/")
    if len(parts) != 2:
        return None
    owner, repo = parts
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", owner) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", repo):
        return None
    return owner, repo


def _git_telemetry_uncached(project_root: Path) -> dict:
    empty = {"status": "not_configured", "repository": False, "commits": [],
             "commit_count": None, "open_issues": None, "issues": [], "issues_truncated": False,
             "push_events_30d": None, "push_events_sampled": True, "push_events_max_events": 100,
             "remote_status": "not_configured"}
    git = shutil.which("git")
    if not git:
        return {**empty, "status": "git_unavailable"}
    try:
        top = _run([git, "-C", str(project_root), "rev-parse", "--show-toplevel"], timeout=2)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {**empty, "status": "error"}
    if top.returncode != 0:
        return empty
    try:
        repo_root = Path(top.stdout.decode("utf-8", "replace").strip()).resolve()
        root = project_root.resolve()
        if repo_root != root and root not in repo_root.parents:
            return {**empty, "status": "repository_outside_project"}
    except OSError:
        return {**empty, "status": "error"}
    commits = []
    try:
        log = _run([git, "-C", str(repo_root), "log", "-n", "10",
                    "--format=%H%x1f%h%x1f%an%x1f%aI%x1f%s"], timeout=3, max_bytes=200_000)
        if log.returncode == 0:
            for line in log.stdout.decode("utf-8", "replace").splitlines():
                parts = line.split("\x1f", 4)
                if len(parts) == 5:
                    commits.append({"sha": parts[0], "short_sha": parts[1],
                                    "author": parts[2][:100], "date": parts[3], "subject": parts[4][:240]})
    except (OSError, subprocess.TimeoutExpired, ValueError):
        pass
    base = {"status": "connected", "repository": True, "commits": commits,
            "commit_count": len(commits), "open_issues": None, "issues": [], "issues_truncated": False,
            "push_events_30d": None, "push_events_sampled": True, "push_events_max_events": 100,
            "remote_status": "not_configured"}
    try:
        remote = _run([git, "-C", str(repo_root), "remote", "get-url", "origin"], timeout=2, max_bytes=4096)
        parsed = _github_remote(remote.stdout.decode("utf-8", "replace")) if remote.returncode == 0 else None
    except (OSError, subprocess.TimeoutExpired, ValueError):
        parsed = None
    if not parsed:
        return base
    gh = shutil.which("gh")
    if not gh:
        return {**base, "remote_status": "gh_cli_unavailable"}
    try:
        auth = _run([gh, "auth", "status", "--hostname", "github.com"], timeout=5, max_bytes=16_000)
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return {**base, "remote_status": "auth_check_error"}
    if auth.returncode != 0:
        return {**base, "remote_status": "authentication_required"}
    owner, repo = parsed
    remote_status = "connected"
    issues, issue_count = [], None
    try:
        result = _run([gh, "issue", "list", "--repo", f"{owner}/{repo}", "--state", "open",
                       "--limit", "100", "--json", "number,title,updatedAt,url"], timeout=8, max_bytes=300_000)
        if result.returncode == 0:
            raw = json.loads(result.stdout.decode("utf-8", "replace"))
            if isinstance(raw, list):
                issues = [{"number": int(x["number"]), "title": str(x.get("title", ""))[:240],
                           "updated_at": x.get("updatedAt"), "url": x.get("url")}
                          for x in raw if isinstance(x, dict) and str(x.get("number", "")).isdigit()]
                issue_count = len(issues)
        else:
            remote_status = "issues_unavailable"
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError, KeyError):
        remote_status = "issues_unavailable"
    pushes = None
    try:
        events = _run([gh, "api", f"repos/{owner}/{repo}/events?per_page=100"], timeout=8, max_bytes=500_000)
        if events.returncode == 0:
            raw_events = json.loads(events.stdout.decode("utf-8", "replace"))
            cutoff = datetime.now(timezone.utc) - timedelta(days=30)
            pushes = 0
            if isinstance(raw_events, list):
                for event in raw_events:
                    if not isinstance(event, dict) or event.get("type") != "PushEvent":
                        continue
                    try:
                        when = datetime.fromisoformat(str(event.get("created_at", "")).replace("Z", "+00:00"))
                        if when >= cutoff:
                            pushes += 1
                    except ValueError:
                        continue
        else:
            remote_status = "push_events_unavailable" if remote_status == "connected" else remote_status
    except (OSError, subprocess.TimeoutExpired, ValueError, TypeError):
        remote_status = "push_events_unavailable" if remote_status == "connected" else remote_status
    return {**base, "open_issues": issue_count, "issues": issues,
            "issues_truncated": issue_count is not None and issue_count >= 100,
            "push_events_30d": pushes, "push_events_sampled": True,
            "push_events_max_events": 100, "remote_status": remote_status}


def git_telemetry(project_root: Path, project_id: str, ttl_seconds: float = 60.0) -> dict:
    now_mono = time.monotonic()
    with _GIT_CACHE_LOCK:
        cached = _GIT_CACHE.get(project_id)
        if cached and now_mono - cached[0] < ttl_seconds:
            return cached[1]
    result = _git_telemetry_uncached(project_root)
    with _GIT_CACHE_LOCK:
        _GIT_CACHE[project_id] = (now_mono, result)
    return result


def _timestamp(value: str | None):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (ValueError, TypeError):
        return None


def project_card(store, project_id: str) -> dict:
    with store._lock.acquire():
        card = _project_card_locked(store, project_id)
    return _enrich_card(store, card)


def _project_card_locked(store, project_id: str) -> dict:
    root = store.project_dir(project_id)
    backlog_text = _read_text(root / "BACKLOG.md")
    sections = parse_backlog(backlog_text)
    # Lifecycle state is stored separately from Backlog text; legacy tasks remain read-only/untracked.
    for items in sections.values():
        for task in items:
            try:
                record_path = store._task_record_path(project_id, task["task_id"])
                record = json.loads(record_path.read_text(encoding="utf-8")) if record_path.is_file() else None
                task["lifecycle_status"] = record.get("status", "state_error") if record else "untracked"
                task["lifecycle_version"] = record.get("version") if record else 0
            except (OSError, ValueError, json.JSONDecodeError):
                task["lifecycle_status"] = "state_error"
                task["lifecycle_version"] = None
    memory_path = store.memory_dir / f"project_{project_id}.md"
    memory = _memory_metadata(memory_path, project_id)
    index_category = _index_category(store, project_id)
    category_consistent = index_category is None or index_category == memory["category"]
    if index_category:
        memory["category"] = index_category
    sessions = _sessions(store, project_id)
    active = [s for s in sessions if s.get("status") == "active"]
    all_tasks = [task for values in sections.values() for task in values]
    memory_text = _read_text(memory_path, 100_000)
    linked_records = []
    for line in memory_text.splitlines():
        match = re.match(r"^\s*-\s*(MEM-[A-F0-9]{8})\s*\|\s*(TASK-[A-F0-9]{8})\s*\|\s*(.+)$", line)
        if match:
            memory_id, task_id, title = match.groups()
            task_exists = any(task.get("task_id") == task_id for task in all_tasks)
            linked_records.append({"memory_id": memory_id, "task_id": task_id,
                                   "title": title, "backlog_link_valid": task_exists})
    done_count = sum(1 for task in all_tasks if task["done"] or task["section"] == "Сделано")
    next_task = next((task["text"] for task in sections["Дальше"] if not task["done"]), "")
    latest_session = sessions[0] if sessions else None
    event = _latest_event(store, latest_session)
    last_change = ""
    if event:
        last_change = str(event.get("summary") or event.get("message") or event.get("content") or event.get("type") or "Событие записано")[:240]
    candidates = []
    for path in (root / "BACKLOG.md", memory_path):
        try:
            candidates.append(datetime.fromtimestamp(path.stat().st_mtime, timezone.utc))
        except OSError:
            pass
    for session in sessions:
        parsed = _timestamp(session.get("updated_at"))
        if parsed:
            candidates.append(parsed)
    updated_dt = max(candidates) if candidates else None
    updated = updated_dt.isoformat() if updated_dt else None
    read_at = store.project_read_state(project_id) if hasattr(store, "project_read_state") else None
    read_dt = _timestamp(read_at)
    age_days = max(0, (datetime.now(timezone.utc) - updated_dt).days) if updated_dt else None
    unread = bool(updated_dt and (read_dt is None or updated_dt > read_dt))
    queue_count = sum(1 for task in sections["Дальше"] if not task["done"])
    waiting_count = sum(1 for task in sections["Ждёт решения"] if not task["done"])
    return {
        "project_id": project_id, **memory, "category_consistent": category_consistent,
        "path": str(root),
        "status": "Активен" if active else ("Приостановлен" if sessions else "Не запускался"),
        "active_sessions": len(active), "session_count": len(sessions),
        "sessions": [{"session_id": s.get("session_id"), "status": s.get("status"),
                      "updated_at": s.get("updated_at"), "pid": s.get("pid"), "tty": s.get("tty")}
                     for s in sessions[:10]],
        "updated_at": updated, "last_change": last_change,
        "summary": "", "summary_cached": False, "summary_status": "missing",
        "unread": unread, "age_days": age_days,
        "stale": bool(age_days is not None and age_days > 14),
        "last_read_at": read_at, "next_task": next_task,
        "queue_count": queue_count, "waiting_count": waiting_count,
        "unpublished_articles": {"count": None, "status": "not_configured"},
        "open_issues": None, "push_events_30d": None,
        "git": {"status": "pending", "repository": False, "commits": [],
                "commit_count": None, "open_issues": None, "issues": [], "issues_truncated": False,
                "push_events_30d": None, "push_events_sampled": True,
                "push_events_max_events": 100, "remote_status": "not_configured"},
        "progress": {"done": done_count, "total": len(all_tasks),
                     "percent": round(done_count * 100 / len(all_tasks)) if all_tasks else 0},
        "backlog": sections, "linked_records": linked_records,
    }


def _enrich_card(store, card: dict) -> dict:
    """Attach external Git/hosting telemetry outside the State Store lock."""
    project_id = card["project_id"]
    git = git_telemetry(Path(card["path"]), project_id)
    card["git"] = git
    card["open_issues"] = git.get("open_issues")
    card["push_events_30d"] = git.get("push_events_30d")
    local_updated = _timestamp(card.get("updated_at"))
    commit_updated = _timestamp(git["commits"][0].get("date")) if git.get("commits") else None
    candidates = [x for x in (local_updated, commit_updated) if x]
    updated_dt = max(candidates) if candidates else None
    read_dt = _timestamp(card.get("last_read_at"))
    card["updated_at"] = updated_dt.isoformat() if updated_dt else None
    card["age_days"] = max(0, (datetime.now(timezone.utc) - updated_dt).days) if updated_dt else None
    card["stale"] = bool(card["age_days"] is not None and card["age_days"] > 14)
    card["unread"] = bool(updated_dt and (read_dt is None or updated_dt > read_dt))
    summary_cache = cached_summary(store, project_id)
    card["summary"] = summary_cache.get("summary", "")
    card["summary_cached"] = bool(summary_cache.get("summary"))
    card["summary_status"] = summary_cache.get("status", "missing")
    return card


def dashboard(store) -> dict:
    with store._lock.acquire():
        cards = []
        for item in store.list_projects():
            try:
                cards.append(_project_card_locked(store, item["project_id"]))
            except (OSError, ValueError, FileNotFoundError):
                continue
    # Git/hosting commands can take several seconds; never hold the global state lock
    # while performing external process or network work.
    cards = [_enrich_card(store, card) for card in cards]
    cards.sort(key=lambda x: (x.get("updated_at") or "", x["project_id"]), reverse=True)
    return {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "project_count": len(cards), "projects": cards}


def source_fingerprint(store, project_id: str) -> str:
    """Stable cache key over project memory, Backlog, recent transcript and Git HEAD."""
    digest = hashlib.sha256()
    root = store.project_dir(project_id)
    for path in (root / "BACKLOG.md", store.memory_dir / f"project_{project_id}.md"):
        try:
            digest.update(path.name.encode()); digest.update(path.read_bytes())
        except OSError:
            digest.update(b"<missing>")
    sessions = _sessions(store, project_id)
    if sessions:
        try:
            transcript = (store.home / sessions[0]["transcript"]).resolve()
            base = store.transcripts_dir.resolve()
            if base in transcript.parents and transcript.is_file():
                with transcript.open("rb") as stream:
                    stream.seek(max(0, transcript.stat().st_size - 200_000))
                    digest.update(stream.read(200_000))
        except (OSError, KeyError, TypeError):
            pass
    git = git_telemetry(root, project_id)
    if git.get("commits"):
        digest.update(str(git["commits"][0].get("sha", "")).encode())
    return digest.hexdigest()


def _summary_paths(store, project_id: str):
    key = hashlib.sha256(project_id.encode()).hexdigest()
    directory = store.state_home / "summary-cache"
    return directory / f"{key}.json", directory / f"{key}.job.json"


def cached_summary(store, project_id: str) -> dict:
    signature = source_fingerprint(store, project_id)
    cache_path, job_path = _summary_paths(store, project_id)
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        if data.get("source_sha256") == signature:
            return {"summary": data.get("summary", ""), "cached": True,
                    "source_sha256": signature, "status": "ready"}
    except (OSError, ValueError, TypeError):
        pass
    try:
        job = json.loads(job_path.read_text(encoding="utf-8"))
        if job.get("source_sha256") == signature:
            return {"summary": "", "cached": False, "source_sha256": signature,
                    "status": job.get("status", "pending"), "error": job.get("error", "")}
    except (OSError, ValueError, TypeError):
        pass
    return {"summary": "", "cached": False, "source_sha256": signature, "status": "missing"}


def save_summary(store, project_id: str, summary: str, expected_signature: str) -> dict:
    summary = " ".join(summary.split())
    if not summary or len(summary) > 500:
        raise ValueError("Summary must contain 1-500 characters")
    current = source_fingerprint(store, project_id)
    if current != expected_signature:
        raise RuntimeError("Project changed while summary was generated; discard stale summary")
    cache_path, job_path = _summary_paths(store, project_id)
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    store._atomic_write(cache_path, json.dumps({"project_id": project_id,
        "source_sha256": current, "summary": summary,
        "generated_at": datetime.now(timezone.utc).isoformat()}, ensure_ascii=False, indent=2) + "\n")
    try:
        job_path.unlink()
    except FileNotFoundError:
        pass
    return {"summary": summary, "cached": False, "source_sha256": current, "status": "ready"}


def _write_summary_job(store, project_id: str, signature: str, status: str, error: str = "") -> None:
    _, job_path = _summary_paths(store, project_id)
    job_path.parent.mkdir(parents=True, exist_ok=True)
    store._atomic_write(job_path, json.dumps({"project_id": project_id, "source_sha256": signature,
        "status": status, "updated_at": datetime.now(timezone.utc).isoformat(),
        "error": error[:240]}, ensure_ascii=False, indent=2) + "\n")


def schedule_summary(store, project_id: str, *, background_tasks) -> bool:
    """Queue one post-response LLM summary for the current project fingerprint."""
    from . import config
    if not config.LLM_CONFIGURED:
        return False
    cached = cached_summary(store, project_id)
    if cached.get("status") == "ready":
        return False
    signature = cached["source_sha256"]
    _, job_path = _summary_paths(store, project_id)
    try:
        job = json.loads(job_path.read_text(encoding="utf-8"))
        if job.get("source_sha256") == signature:
            status = job.get("status")
            updated = _timestamp(job.get("updated_at"))
            if status in {"queued", "running"}:
                age = (datetime.now(timezone.utc) - updated).total_seconds() if updated else _SUMMARY_JOB_STALE_SECONDS + 1
                if age < _SUMMARY_JOB_STALE_SECONDS:
                    return False
            if status == "failed" and updated and (datetime.now(timezone.utc) - updated).total_seconds() < _SUMMARY_RETRY_SECONDS:
                return False
    except (OSError, ValueError, TypeError):
        pass
    key = (str(store.state_home), project_id)
    with _SUMMARY_LOCK:
        if key in _SUMMARY_PENDING:
            return False
        _SUMMARY_PENDING.add(key)
    _write_summary_job(store, project_id, signature, "queued")
    background_tasks.add_task(run_summary_job, store, project_id, signature)
    return True


def run_summary_job(store, project_id: str, signature: str) -> None:
    key = (str(store.state_home), project_id)
    try:
        _write_summary_job(store, project_id, signature, "running")
        from . import config
        from .llm_gateway import LLMConfig, OpenAICompatibleGateway, LLMError
        if not config.LLM_CONFIGURED:
            raise LLMError("Cloud LLM is not configured")
        card = project_card(store, project_id)
        bounded_backlog = {section: [{"task_id": task["task_id"], "text": task["text"][:300],
                                     "done": task["done"]}
                                    for task in tasks[:12]]
                           for section, tasks in card["backlog"].items()}
        payload = {"project": card["name"], "category": card["category"],
                   "description": card["description"][:1000], "status": card["status"],
                   "next_task": card["next_task"][:500], "last_change": card["last_change"][:500],
                   "recent_commits": card["git"]["commits"][:8],
                   "progress": card["progress"], "backlog": bounded_backlog}
        gateway = OpenAICompatibleGateway(LLMConfig(base_url=config.LLM_BASE_URL,
            api_key=None, model=config.LLM_MODEL,
            timeout_seconds=min(config.LLM_TIMEOUT, 45), max_output_tokens=180))
        message = gateway.complete([
            {"role": "system", "content": "Составь точную сводку проекта на русском в 1-2 предложениях. Используй только переданные факты. Не выдумывай и не делай выводов о неподключённых источниках. Если данных мало, прямо скажи об этом."},
            {"role": "user", "content": json.dumps(payload, ensure_ascii=False)},
        ], [])
        content = message.get("content")
        if not isinstance(content, str) or not content.strip():
            raise LLMError("LLM returned an empty summary")
        save_summary(store, project_id, content, signature)
    except Exception as exc:
        try:
            _write_summary_job(store, project_id, signature, "failed", f"{type(exc).__name__}: {exc}")
        except OSError:
            pass
    finally:
        with _SUMMARY_LOCK:
            _SUMMARY_PENDING.discard(key)
