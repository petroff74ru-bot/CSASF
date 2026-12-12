from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import json
import os
import hashlib
import base64
import shutil
from difflib import SequenceMatcher
import re
import tempfile
import uuid

from .locking import InterProcessLock
from .state_integrity import (audit_integrity, create_backup, initialize_schema, restore_backup)

PROJECT_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,79}$")
SESSION_ID_RE = re.compile(r"^session_[a-f0-9]{12}$")


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def slugify(value: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9_-]+", "-", value.strip()).strip("-_").lower()
    return (value or "project")[:60]


class StoreError(RuntimeError):
    pass


class Store:
    """File-backed project state. Project data remains in Markdown/JSONL files."""

    def __init__(self, home: Path, projects_home: Path):
        self.home = Path(home).expanduser().resolve()
        self.projects_home = Path(projects_home).expanduser().resolve()
        # Mirrors the source layout: ~/.csasf/projects/<encoded-projects-home>/...
        raw_home = str(self.projects_home).replace("\\", "/").strip("/")
        self.home_key = "-" + re.sub(r"[^a-zA-Z0-9_-]+", "-", raw_home).strip("-_").lower()
        self.home.mkdir(parents=True, exist_ok=True)
        self._lock = InterProcessLock(self.state_home / ".state.lock")
        self.projects_home.mkdir(parents=True, exist_ok=True)
        self.sessions_dir.mkdir(parents=True, exist_ok=True)
        self.memory_dir.mkdir(parents=True, exist_ok=True)
        self.transcripts_dir.mkdir(parents=True, exist_ok=True)
        self.memory_index.touch(exist_ok=True)
        if self.memory_index.stat().st_size == 0:
            self._atomic_write(self.memory_index, "# MEMORY\n\n## Код\n\n## Инженер\n")
        with self._lock.acquire():
            self.last_recovery_report = self._recover_transactions()
            initialize_schema(self)

    @property
    def state_home(self) -> Path:
        return self.home / "projects" / self.home_key

    @property
    def memory_dir(self) -> Path:
        return self.state_home / "memory"

    @property
    def transcripts_dir(self) -> Path:
        return self.state_home / "transcripts"

    @property
    def sessions_dir(self) -> Path:
        return self.home / "sessions"

    @property
    def memory_index(self) -> Path:
        return self.memory_dir / "MEMORY.md"

    def _atomic_write(self, path: Path, content: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(content)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_name, path)
            try:
                dir_fd = os.open(path.parent, os.O_RDONLY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)
            except (OSError, AttributeError):
                pass
        except Exception:
            try:
                os.unlink(tmp_name)
            except FileNotFoundError:
                pass
            raise


    def _transaction_root(self, root_key: str) -> Path:
        if root_key == "state":
            return self.state_home.resolve()
        if root_key == "projects":
            return self.projects_home.resolve()
        if root_key == "sessions":
            return self.sessions_dir.resolve()
        raise StoreError("Unknown transaction root")

    def _transaction_target(self, root_key: str, relative: str) -> Path:
        root = self._transaction_root(root_key)
        raw = Path(relative)
        if raw.is_absolute() or not raw.parts or ".." in raw.parts:
            raise StoreError("Unsafe transaction path")
        target = root.joinpath(raw)
        cursor = root
        for part in raw.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise StoreError("Transaction path contains a symlink")
        resolved = target.resolve(strict=False)
        if resolved != root and root not in resolved.parents:
            raise StoreError("Transaction path escapes its root")
        return target

    def _rollback_transaction(self, manifest: dict) -> None:
        for item in manifest.get("files", []):
            target = self._transaction_target(item["root"], item["path"])
            if item.get("existed"):
                old_bytes = base64.b64decode(item["content_b64"], validate=True)
                if item.get("sha256_before") and hashlib.sha256(old_bytes).hexdigest() != item["sha256_before"]:
                    raise StoreError("Transaction snapshot checksum mismatch")
                content = old_bytes.decode("utf-8")
                self._atomic_write(target, content)
            else:
                try:
                    target.unlink()
                except FileNotFoundError:
                    pass
        for item in sorted(manifest.get("created_dirs", []),
                           key=lambda x: len(Path(x["path"]).parts), reverse=True):
            if item.get("existed", False):
                continue
            target = self._transaction_target(item["root"], item["path"])
            if target.is_symlink():
                raise StoreError("Refusing to remove symlink during transaction recovery")
            if target.exists():
                shutil.rmtree(target)

    def _recover_transactions(self) -> dict:
        root = self.state_home / "transactions"
        root.mkdir(parents=True, exist_ok=True)
        recovered = 0
        cleaned = 0
        for transaction_dir in sorted(root.iterdir()):
            if transaction_dir.is_symlink() or not transaction_dir.is_dir():
                raise StoreError("Unexpected entry in transaction journal")
            manifest_path = transaction_dir / "manifest.json"
            if not manifest_path.exists():
                shutil.rmtree(transaction_dir)
                cleaned += 1
                continue
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                if (manifest.get("format") != 1
                        or manifest.get("transaction_id") != transaction_dir.name
                        or manifest.get("status") not in {"prepared", "committed"}
                        or not isinstance(manifest.get("files"), list)
                        or not isinstance(manifest.get("created_dirs", []), list)):
                    raise ValueError("unsupported transaction manifest")
                if manifest.get("status") == "prepared":
                    self._rollback_transaction(manifest)
                    recovered += 1
                shutil.rmtree(transaction_dir)
            except Exception as exc:
                raise StoreError(f"Cannot recover state transaction {transaction_dir.name}: {exc}") from exc
        return {"recovered_rollbacks": recovered, "cleaned_transactions": cleaned,
                "checked_at": now()}

    def _commit_file_transaction(self, changes: dict[Path, str], *, operation: str,
                                 create_dirs: list[Path] | None = None) -> None:
        """Crash-recoverable multi-file commit; uncommitted work rolls back on startup."""
        if not changes:
            return
        tx_root = self.state_home / "transactions"
        tx_root.mkdir(parents=True, exist_ok=True)
        tx_dir = tx_root / uuid.uuid4().hex
        tx_dir.mkdir(mode=0o700)
        try:
            dir_fd = os.open(tx_root, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except (OSError, AttributeError):
            pass
        snapshots = []
        for path in changes:
            resolved_parent = path.parent.resolve()
            if resolved_parent == self.state_home.resolve() or self.state_home.resolve() in resolved_parent.parents:
                root_key, root = "state", self.state_home.resolve()
            elif resolved_parent == self.projects_home.resolve() or self.projects_home.resolve() in resolved_parent.parents:
                root_key, root = "projects", self.projects_home.resolve()
            elif resolved_parent == self.sessions_dir.resolve() or self.sessions_dir.resolve() in resolved_parent.parents:
                root_key, root = "sessions", self.sessions_dir.resolve()
            else:
                shutil.rmtree(tx_dir, ignore_errors=True)
                raise StoreError("Transaction target is outside allowed State Store roots")
            target = self._transaction_target(root_key, path.relative_to(root).as_posix())
            if target.exists() and not target.is_file():
                shutil.rmtree(tx_dir, ignore_errors=True)
                raise StoreError("Transaction target is not a regular file")
            old = target.read_bytes() if target.is_file() else None
            new_bytes = changes[path].encode("utf-8")
            snapshots.append({"root": root_key, "path": target.relative_to(root).as_posix(),
                              "existed": old is not None,
                              "sha256_before": hashlib.sha256(old).hexdigest() if old is not None else None,
                              "sha256_after": hashlib.sha256(new_bytes).hexdigest(),
                              "content_b64": base64.b64encode(old).decode("ascii") if old is not None else ""})
        dirs = []
        for path in create_dirs or []:
            resolved = path.resolve(strict=False)
            if self.projects_home.resolve() == resolved or self.projects_home.resolve() in resolved.parents:
                root_key, root = "projects", self.projects_home.resolve()
            elif self.state_home.resolve() == resolved or self.state_home.resolve() in resolved.parents:
                root_key, root = "state", self.state_home.resolve()
            else:
                shutil.rmtree(tx_dir, ignore_errors=True)
                raise StoreError("Transaction directory is outside allowed roots")
            if resolved == root:
                raise StoreError("Refusing to register a root directory for rollback")
            dirs.append({"root": root_key, "path": resolved.relative_to(root).as_posix(),
                         "existed": resolved.exists()})
        manifest = {"format": 1, "transaction_id": tx_dir.name, "operation": operation,
                    "status": "prepared", "created_at": now(),
                    "files": snapshots, "created_dirs": dirs}
        manifest_path = tx_dir / "manifest.json"
        self._atomic_write(manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
        try:
            for directory in sorted(create_dirs or [], key=lambda p: len(p.parts)):
                directory.mkdir(parents=True, exist_ok=True)
            for path, content in changes.items():
                self._atomic_write(path, content)
            manifest["status"] = "committed"
            manifest["committed_at"] = now()
            self._atomic_write(manifest_path, json.dumps(manifest, ensure_ascii=False, indent=2) + "\n")
            shutil.rmtree(tx_dir)
        except Exception:
            self._rollback_transaction(manifest)
            shutil.rmtree(tx_dir, ignore_errors=True)
            raise

    def validate_project_id(self, project_id: str) -> str:
        if not isinstance(project_id, str) or not PROJECT_ID_RE.fullmatch(project_id):
            raise FileNotFoundError("Invalid project id")
        return project_id

    def project_dir(self, project_id: str) -> Path:
        project_id = self.validate_project_id(project_id)
        base = self.projects_home.resolve()
        candidate = (base / project_id).resolve()
        if candidate.parent != base:
            raise FileNotFoundError("Invalid project path")
        return candidate

    def _project_file(self, project_id: str, filename: str) -> Path:
        root = self.project_dir(project_id)
        path = (root / filename).resolve()
        if path.parent != root:
            raise FileNotFoundError("Invalid project file path")
        return path

    def create_project(self, name: str, description: str = "", category: str = "Инженер") -> dict:
        category = category.strip()
        if not category or len(category) > 80 or any(ord(c) < 32 for c in category):
            raise ValueError("category must contain 1-80 printable characters")
        base_slug = slugify(name)
        created_at = now()
        with self._lock.acquire():
            while True:
                project_id = f"{base_slug}-{uuid.uuid4().hex[:6]}"
                p = self.project_dir(project_id)
                if not p.exists():
                    break
            memory_path = self.memory_dir / f"project_{project_id}.md"
            memory_content = (f"# {name}\n\n- ID: `{project_id}`\n- Category: {category}\n"
                f"- Created: {created_at}\n- Updated: {created_at}\n- Description: {description}\n\n"
                "## Decisions\n\n## Status\n\n## Next step\n")
            index_lines = self.memory_index.read_text(encoding="utf-8").splitlines()
            heading = f"## {category}"
            if heading not in index_lines:
                index_lines.extend(["", heading])
            section_start = index_lines.index(heading) + 1
            section_end = next((i for i in range(section_start, len(index_lines))
                                if index_lines[i].startswith("## ")), len(index_lines))
            index_lines.insert(section_end, f"- [{name}](project_{project_id}.md) `id: {project_id}`")
            changes = {
                p / "PROJECT_RULEBOOK.md": "# Project Rulebook\n\n## Project context\n\n## User-defined rules\n\n## Approved exceptions\n",
                p / "BACKLOG.md": "# BACKLOG\n\n## Дальше\n\n## Ждёт решения\n\n## Позже\n\n## Сделано\n",
                p / "SESSION_LOG.md": "# SESSION LOG\n",
                memory_path: memory_content,
                self.memory_index: "\n".join(index_lines).rstrip() + "\n",
            }
            self._commit_file_transaction(changes, operation="create_project",
                create_dirs=[p, p / "src", p / "tests", p / "docs"])
        return {"project_id": project_id, "name": name, "category": category,
                "path": str(p), "created_at": created_at}

    def _append_memory_index(self, name: str, project_id: str, category: str) -> None:
        lines = self.memory_index.read_text(encoding="utf-8").splitlines()
        heading = f"## {category}"
        if heading not in lines:
            lines.extend(["", heading])
        start = lines.index(heading) + 1
        end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")), len(lines))
        entry = f"- [{name}](project_{project_id}.md) `id: {project_id}`"
        lines.insert(end, entry)
        self._atomic_write(self.memory_index, "\n".join(lines).rstrip() + "\n")

    def list_projects(self) -> list[dict]:
        result = []
        for p in sorted(self.projects_home.iterdir()):
            if p.is_dir() and (p / "BACKLOG.md").is_file():
                result.append({"project_id": p.name, "name": p.name,
                               "path": str(p), "updated_at": datetime.fromtimestamp(
                                   (p / "BACKLOG.md").stat().st_mtime, timezone.utc).isoformat()})
        return result

    def read_project_memory(self, project_id: str, limit: int = 30000) -> str:
        self.validate_project_id(project_id)
        path = self.memory_dir / f"project_{project_id}.md"
        with self._lock.acquire():
            if not path.is_file():
                raise FileNotFoundError(project_id)
            if path.stat().st_size > limit:
                raise ValueError("Project memory exceeds read limit")
            return path.read_text(encoding="utf-8")

    def backlog(self, project_id: str) -> str:
        p = self._project_file(project_id, "BACKLOG.md")
        if not p.is_file():
            raise FileNotFoundError(project_id)
        return p.read_text(encoding="utf-8")

    @property
    def task_records_dir(self) -> Path:
        return self.state_home / "tasks"

    def _task_record_path(self, project_id: str, task_id: str) -> Path:
        self.validate_project_id(project_id)
        if not re.fullmatch(r"TASK-[A-F0-9]{8}", task_id or ""):
            raise FileNotFoundError("Invalid task id")
        return self.task_records_dir / project_id / f"{task_id}.json"

    def list_tasks(self, project_id: str) -> list[dict]:
        """List Backlog tasks and attach persisted lifecycle state without rewriting legacy items."""
        self.validate_project_id(project_id)
        content = self.backlog(project_id)
        tasks = []
        section = None
        pattern = re.compile(r"^\s*-\s*\[([ xX])\]\s*(TASK-[A-F0-9]{8})\s*\|\s*(.*?)\s*$")
        for line in content.splitlines():
            heading = line.strip()
            if heading.startswith("## "):
                section = heading[3:].strip()
            match = pattern.match(line)
            if match:
                task_id, title = match.group(2), match.group(3)
                record_path = self._task_record_path(project_id, task_id)
                record = None
                if record_path.is_file():
                    try:
                        record = json.loads(record_path.read_text(encoding="utf-8"))
                    except (OSError, json.JSONDecodeError):
                        record = {"status": "state_error", "version": None}
                tasks.append({"task_id": task_id, "title": title, "section": section,
                              "checked": match.group(1).lower() == "x",
                              "lifecycle": record or {"status": "untracked", "version": 0}})
        return tasks

    def get_task_lifecycle(self, project_id: str, task_id: str) -> dict:
        path = self._task_record_path(project_id, task_id)
        task = next((item for item in self.list_tasks(project_id) if item["task_id"] == task_id), None)
        if task is None:
            raise FileNotFoundError(task_id)
        if path.is_file():
            return json.loads(path.read_text(encoding="utf-8"))
        from .task_lifecycle import initial_record
        return {**initial_record(project_id, task_id, task["title"]), "status": "untracked", "version": 0, "history": []}

    @staticmethod
    def _rewrite_backlog_task_section(content: str, task_id: str, section: str) -> str:
        allowed = {"Дальше", "Ждёт решения", "Позже", "Сделано"}
        if section not in allowed:
            raise ValueError("Unknown backlog section")
        lines = content.splitlines()
        task_line = None
        for index, line in enumerate(lines):
            if re.match(rf"^\s*-\s*\[[ xX]\]\s*{re.escape(task_id)}\s*\|", line):
                task_line = (index, line)
                break
        if task_line is None:
            raise FileNotFoundError(task_id)
        index, line = task_line
        del lines[index]
        line = re.sub(r"^(\s*-\s*)\[[ xX]\]", r"\1[x]" if section == "Сделано" else r"\1[ ]", line)
        heading = f"## {section}"
        try:
            start = lines.index(heading)
        except ValueError:
            lines.extend(["", heading])
            start = len(lines) - 1
        insert_at = start + 1
        while insert_at < len(lines) and not lines[insert_at].strip().startswith("## "):
            insert_at += 1
        lines.insert(insert_at, line)
        return "\n".join(lines).rstrip() + "\n"

    def transition_task(self, project_id: str, task_id: str, target: str, reason: str, expected_version: int) -> dict:
        from .task_lifecycle import initial_record, transition_record
        self.validate_project_id(project_id)
        with self._lock.acquire():
            task = next((item for item in self.list_tasks(project_id) if item["task_id"] == task_id), None)
            if task is None:
                raise FileNotFoundError(task_id)
            path = self._task_record_path(project_id, task_id)
            if path.is_file():
                record = json.loads(path.read_text(encoding="utf-8"))
            else:
                if expected_version != 0 or target != "in_progress":
                    raise ValueError("Legacy task must first be started from version 0")
                record = initial_record(project_id, task_id, task["title"])
                expected_version = 1
            updated = transition_record(record, target, reason, expected_version)
            changes = {path: json.dumps(updated, ensure_ascii=False, indent=2) + "\n"}
            section_for_status = {"queued": "Дальше", "blocked": "Ждёт решения",
                                  "deferred": "Позже", "completed": "Сделано"}
            if target in section_for_status:
                backlog_path = self._project_file(project_id, "BACKLOG.md")
                old_backlog = backlog_path.read_text(encoding="utf-8")
                changes[backlog_path] = self._rewrite_backlog_task_section(
                    old_backlog, task_id, section_for_status[target])
            self._commit_file_transaction(changes, operation="transition_task", create_dirs=[path.parent])
            return updated

    def worker_artifacts_dir(self, project_id: str, task_id: str, worker_run_id: str) -> Path:
        self.validate_project_id(project_id)
        if not re.fullmatch(r"TASK-[A-F0-9]{8}", task_id) or not re.fullmatch(r"worker_[a-f0-9]{16}", worker_run_id):
            raise StoreError("Invalid Worker artifact identifier")
        base = self.state_home / "worker-artifacts" / project_id / task_id
        base.mkdir(parents=True, exist_ok=True)
        return base / worker_run_id

    def _worker_runs_dir(self, project_id: str, task_id: str) -> Path:
        self.validate_project_id(project_id)
        if not re.fullmatch(r"TASK-[A-F0-9]{8}", task_id):
            raise FileNotFoundError(task_id)
        return self.state_home / "worker-runs" / project_id / task_id

    def save_worker_run(self, project_id: str, task_id: str, result: dict) -> dict:
        run_id = result.get("worker_run_id", "")
        if not re.fullmatch(r"worker_[a-f0-9]{16}", run_id):
            raise StoreError("Invalid Worker run id")
        path = self._worker_runs_dir(project_id, task_id) / f"{run_id}.json"
        with self._lock.acquire():
            if path.exists() or path.is_symlink():
                raise StoreError("Worker run record already exists")
            self._commit_file_transaction({path: json.dumps(result, ensure_ascii=False, indent=2) + "\n"},
                                          operation="save_worker_run", create_dirs=[path.parent])
        return result

    def save_worker_workflow(self, project_id: str, task_id: str, record: dict) -> dict:
        run_id = record.get("workflow_run_id", "")
        if not re.fullmatch(r"wf_[a-f0-9]{16}", run_id):
            raise StoreError("Invalid Worker workflow id")
        path = self._worker_runs_dir(project_id, task_id) / f"{run_id}.workflow.json"
        with self._lock.acquire():
            if path.exists() or path.is_symlink():
                raise StoreError("Worker workflow record already exists")
            self._commit_file_transaction({path: json.dumps(record, ensure_ascii=False, indent=2) + "\n"},
                                          operation="save_worker_workflow", create_dirs=[path.parent])
        return record

    def list_worker_runs(self, project_id: str, task_id: str) -> dict:
        directory = self._worker_runs_dir(project_id, task_id)
        if not directory.is_dir() or directory.is_symlink():
            return {"project_id": project_id, "task_id": task_id, "runs": [], "workflows": []}
        with self._lock.acquire():
            runs = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob("worker_*.json")) if p.is_file() and not p.is_symlink()]
            workflows = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob("wf_*.workflow.json")) if p.is_file() and not p.is_symlink()]
        return {"project_id": project_id, "task_id": task_id, "runs": runs, "workflows": workflows}

    def _factory_runs_dir(self, project_id: str, task_id: str) -> Path:
        return self._worker_runs_dir(project_id, task_id) / "factory"

    def save_factory_workflow(self, project_id: str, task_id: str, record: dict) -> dict:
        run_id = record.get("factory_run_id", "")
        if not re.fullmatch(r"factory_[a-f0-9]{16}", run_id):
            raise StoreError("Invalid Factory workflow id")
        path = self._factory_runs_dir(project_id, task_id) / f"{run_id}.json"
        with self._lock.acquire():
            if path.exists() or path.is_symlink():
                raise StoreError("Factory workflow record already exists")
            self._commit_file_transaction({path: json.dumps(record, ensure_ascii=False, indent=2) + "\n"},
                                          operation="save_factory_workflow", create_dirs=[path.parent])
        return record

    def list_factory_workflows(self, project_id: str, task_id: str) -> dict:
        directory = self._factory_runs_dir(project_id, task_id)
        if not directory.is_dir() or directory.is_symlink():
            return {"project_id": project_id, "task_id": task_id, "factory_workflows": []}
        with self._lock.acquire():
            records = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob("factory_*.json"))
                       if p.is_file() and not p.is_symlink()]
        return {"project_id": project_id, "task_id": task_id, "factory_workflows": records}

    def _reviews_dir(self, project_id: str, task_id: str) -> Path:
        return self._worker_runs_dir(project_id, task_id) / "reviews"

    def save_review(self, project_id: str, task_id: str, record: dict) -> dict:
        review_id = record.get("review_id", "")
        if not re.fullmatch(r"review_[a-f0-9]{16}", review_id):
            raise StoreError("Invalid review id")
        path = self._reviews_dir(project_id, task_id) / f"{review_id}.json"
        with self._lock.acquire():
            if path.exists() or path.is_symlink():
                raise StoreError("Review record already exists")
            self._commit_file_transaction({path: json.dumps(record, ensure_ascii=False, indent=2) + "\n"},
                                          operation="save_review", create_dirs=[path.parent])
        return record

    def list_reviews(self, project_id: str, task_id: str) -> dict:
        directory = self._reviews_dir(project_id, task_id)
        if not directory.is_dir() or directory.is_symlink():
            return {"project_id": project_id, "task_id": task_id, "reviews": []}
        with self._lock.acquire():
            reviews = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob("review_*.json"))
                       if p.is_file() and not p.is_symlink()]
        return {"project_id": project_id, "task_id": task_id, "reviews": reviews}

    def _session_reviews_dir(self, project_id: str, task_id: str) -> Path:
        return self._worker_runs_dir(project_id, task_id) / "session-reviews"

    def save_session_review(self, project_id: str, task_id: str, record: dict) -> dict:
        review_id = record.get("session_review_id", "")
        if not re.fullmatch(r"session_review_[a-f0-9]{16}", review_id):
            raise StoreError("Invalid CLI session review id")
        if record.get("project_id") != project_id or record.get("task_id") != task_id:
            raise StoreError("CLI session review project/task identity mismatch")
        path = self._session_reviews_dir(project_id, task_id) / f"{review_id}.json"
        with self._lock.acquire():
            if path.exists() or path.is_symlink():
                raise StoreError("CLI session review record already exists")
            self._commit_file_transaction({path: json.dumps(record, ensure_ascii=False, indent=2) + "\n"},
                                          operation="save_session_review", create_dirs=[path.parent])
        return record

    def list_session_reviews(self, project_id: str, task_id: str) -> dict:
        directory = self._session_reviews_dir(project_id, task_id)
        if not directory.is_dir() or directory.is_symlink():
            return {"project_id": project_id, "task_id": task_id, "session_reviews": []}
        with self._lock.acquire():
            records = [json.loads(p.read_text(encoding="utf-8")) for p in sorted(directory.glob("session_review_*.json"))
                       if p.is_file() and not p.is_symlink()]
        return {"project_id": project_id, "task_id": task_id, "session_reviews": records}

    def _task_plan_path(self, project_id: str, task_id: str) -> Path:
        task_path = self._task_record_path(project_id, task_id)
        return self.task_records_dir / project_id / f"{task_id}.plan.json"

    def get_task_plan(self, project_id: str, task_id: str) -> dict:
        path = self._task_plan_path(project_id, task_id)
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(task_id)
        with self._lock.acquire():
            return json.loads(path.read_text(encoding="utf-8"))

    def save_task_plan(self, project_id: str, task_id: str, plan: dict) -> dict:
        path = self._task_plan_path(project_id, task_id)
        with self._lock.acquire():
            task = next((item for item in self.list_tasks(project_id) if item["task_id"] == task_id), None)
            if task is None:
                raise FileNotFoundError(task_id)
            lifecycle = self.get_task_lifecycle(project_id, task_id)
            if lifecycle["version"] != plan.get("task_version"):
                raise StoreError("Task changed while the plan was being generated; generate a new plan")
            if path.is_symlink():
                raise StoreError("Task plan path cannot be a symlink")
            previous = None
            if path.is_file():
                previous = json.loads(path.read_text(encoding="utf-8"))
            plan = dict(plan)
            plan["revision"] = int(previous.get("revision", 0)) + 1 if previous else 1
            plan["status"] = "draft"
            plan["approval"] = None
            self._commit_file_transaction({path: json.dumps(plan, ensure_ascii=False, indent=2) + "\n"},
                                           operation="save_task_plan", create_dirs=[path.parent])
            return plan

    def approve_task_plan(self, project_id: str, task_id: str, expected_revision: int,
                          expected_task_version: int) -> dict:
        path = self._task_plan_path(project_id, task_id)
        with self._lock.acquire():
            if not path.is_file() or path.is_symlink():
                raise FileNotFoundError(task_id)
            plan = json.loads(path.read_text(encoding="utf-8"))
            lifecycle = self.get_task_lifecycle(project_id, task_id)
            if plan.get("revision") != expected_revision or plan.get("task_version") != expected_task_version:
                raise StoreError("Plan revision or task version changed; refresh before approval")
            if lifecycle["version"] != expected_task_version:
                raise StoreError("Task changed after planning; generate a new plan")
            from .rulebooks import load_rulebooks
            current_rulebooks = load_rulebooks(self, project_id)
            if (plan.get("rulebooks", {}).get("global_sha256") != current_rulebooks["global"]["sha256"]
                    or plan.get("rulebooks", {}).get("project_sha256") != current_rulebooks["project"]["sha256"]):
                raise StoreError("Rulebook changed after planning; generate a new plan")
            if plan.get("status") != "draft":
                raise StoreError("Only a draft plan can be approved")
            from datetime import datetime, timezone
            plan["status"] = "approved"
            plan["approval"] = {"approved_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                "task_version": expected_task_version, "revision": expected_revision}
            self._commit_file_transaction({path: json.dumps(plan, ensure_ascii=False, indent=2) + "\n"},
                                           operation="approve_task_plan")
            return plan

    def add_task(self, project_id: str, description: str) -> dict:
        description = description.strip()
        if not description or len(description) > 2000:
            raise ValueError("Task description must contain 1-2000 characters")
        p = self._project_file(project_id, "BACKLOG.md")
        with self._lock.acquire():
            if not p.is_file():
                raise FileNotFoundError(project_id)
            content = p.read_text(encoding="utf-8")
            marker = "## Дальше"
            if marker not in content:
                content = content.rstrip() + "\n\n## Дальше\n"
            before, after = content.split(marker, 1)
            task_id = "TASK-" + uuid.uuid4().hex[:8].upper()
            from .task_lifecycle import initial_record
            record_path = self._task_record_path(project_id, task_id)
            record = initial_record(project_id, task_id, description)
            self._commit_file_transaction({
                p: before + marker + "\n- [ ] " + task_id + " | " + description + "\n" + after.lstrip("\n"),
                record_path: json.dumps(record, ensure_ascii=False, indent=2) + "\n",
            }, operation="create_task", create_dirs=[record_path.parent])
        return {"task_id": task_id, "description": description, "lifecycle_status": "queued"}

    def move_backlog_task(self, project_id: str, task_id: str, section: str) -> dict:
        from .task_lifecycle import initial_record, transition_record
        allowed = {"Дальше", "Ждёт решения", "Позже", "Сделано"}
        if section not in allowed:
            raise ValueError("Unknown backlog section")
        if not re.fullmatch(r"TASK-[A-F0-9]{8}", task_id):
            raise ValueError("Invalid task id")
        path = self._project_file(project_id, "BACKLOG.md")
        with self._lock.acquire():
            if not path.is_file():
                raise FileNotFoundError(project_id)
            old_backlog = path.read_text(encoding="utf-8")
            current = next((item for item in self.list_tasks(project_id) if item["task_id"] == task_id), None)
            if current is None:
                raise FileNotFoundError(task_id)
            new_backlog = self._rewrite_backlog_task_section(old_backlog, task_id, section)
            record_path = self._task_record_path(project_id, task_id)
            if record_path.is_file():
                record = json.loads(record_path.read_text(encoding="utf-8"))
            else:
                record = initial_record(project_id, task_id, current["title"])
            target_status = {"Дальше": "queued", "Ждёт решения": "blocked",
                             "Позже": "deferred", "Сделано": "completed"}[section]
            if record.get("status") != target_status:
                # Backlog movement is an explicit user-visible lifecycle action.
                updated = transition_record(record, target_status, f"Moved to Backlog section: {section}",
                                            record.get("version", 1))
            else:
                updated = record
            changes = {path: new_backlog,
                       record_path: json.dumps(updated, ensure_ascii=False, indent=2) + "\n"}
            self._commit_file_transaction(changes, operation="move_backlog_task", create_dirs=[record_path.parent])
        return {"task_id": task_id, "from": current["section"], "section": section,
                "lifecycle_status": updated["status"], "version": updated["version"]}

    @staticmethod
    def _sha256_file(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    def linked_item_snapshot(self, project_id: str) -> dict:
        """Read-before-write snapshot for a coordinated Memory/Backlog update."""
        self.validate_project_id(project_id)
        with self._lock.acquire():
            backlog = self._project_file(project_id, "BACKLOG.md")
            memory = self.memory_dir / f"project_{project_id}.md"
            if not backlog.is_file() or not memory.is_file():
                raise FileNotFoundError(project_id)
            b_text, m_text = backlog.read_text(encoding="utf-8"), memory.read_text(encoding="utf-8")
            return {
                "project_id": project_id,
                "backlog_sha256": hashlib.sha256(b_text.encode("utf-8")).hexdigest(),
                "memory_sha256": hashlib.sha256(m_text.encode("utf-8")).hexdigest(),
                "backlog_bytes": len(b_text.encode("utf-8")),
                "memory_bytes": len(m_text.encode("utf-8")),
            }

    def create_linked_item(self, project_id: str, title: str, detail: str,
                           expected_backlog_sha256: str, expected_memory_sha256: str,
                           approved: bool = False) -> dict:
        """Create one auditable Memory record + Backlog task as a coordinated update."""
        self.validate_project_id(project_id)
        title, detail = title.strip(), detail.strip()
        if not title or len(title) > 300 or len(detail) > 4000:
            raise ValueError("Title must be 1-300 chars and detail at most 4000 chars")
        if not approved:
            raise PermissionError("Explicit approval is required")
        if not re.fullmatch(r"[a-f0-9]{64}", expected_backlog_sha256 or "") or not re.fullmatch(r"[a-f0-9]{64}", expected_memory_sha256 or ""):
            raise ValueError("Valid read-before-write SHA-256 snapshots are required")
        backlog = self._project_file(project_id, "BACKLOG.md")
        memory = self.memory_dir / f"project_{project_id}.md"
        with self._lock.acquire():
            if not backlog.is_file() or not memory.is_file():
                raise FileNotFoundError(project_id)
            old_b = backlog.read_text(encoding="utf-8")
            old_m = memory.read_text(encoding="utf-8")
            hash_b = hashlib.sha256(old_b.encode("utf-8")).hexdigest()
            hash_m = hashlib.sha256(old_m.encode("utf-8")).hexdigest()
            if hash_b != expected_backlog_sha256 or hash_m != expected_memory_sha256:
                raise StoreError("Read-before-write conflict: project files changed; fetch a new snapshot")
            task_id = "TASK-" + uuid.uuid4().hex[:8].upper()
            memory_id = "MEM-" + uuid.uuid4().hex[:8].upper()
            backlog_marker = "## Дальше"
            if backlog_marker not in old_b:
                raise StoreError("Backlog is missing the required 'Дальше' section")
            new_b = old_b.replace(backlog_marker, backlog_marker + f"\n- [ ] {task_id} | {title} <!-- {memory_id} -->", 1)
            new_m = old_m.rstrip() + f"\n\n## Work records\n\n- {memory_id} | {task_id} | {title}\n  - Detail: {detail}\n  - Updated: {now()}\n"
            history = self.state_home / "transaction-history" / project_id
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
            journal = history / "transactions.jsonl"
            previous_journal = journal.read_text(encoding="utf-8") if journal.is_file() else ""
            record = {"memory_id": memory_id, "task_id": task_id, "title": title,
                      "timestamp": now(), "status": "committed"}
            from .task_lifecycle import initial_record
            task_record_path = self._task_record_path(project_id, task_id)
            task_record = initial_record(project_id, task_id, title)
            changes = {
                backlog: new_b,
                memory: new_m,
                history / f"{stamp}_{memory_id}_BACKLOG.md": old_b,
                history / f"{stamp}_{memory_id}_MEMORY.md": old_m,
                journal: previous_journal + json.dumps(record, ensure_ascii=False) + "\n",
                task_record_path: json.dumps(task_record, ensure_ascii=False, indent=2) + "\n",
            }
            self._commit_file_transaction(changes, operation="create_linked_item",
                                          create_dirs=[history, task_record_path.parent])
            return {"project_id": project_id, "memory_id": memory_id, "task_id": task_id,
                    "title": title, "status": "committed"}

    def list_categories(self) -> list[str]:
        """Return categories actually used by projects, plus empty headings in MEMORY.md."""
        categories = []
        try:
            for line in self.memory_index.read_text(encoding="utf-8").splitlines():
                if line.startswith("## "):
                    value = line[3:].strip()
                    if value and value not in categories:
                        categories.append(value)
        except OSError:
            pass
        for item in self.list_projects():
            try:
                memory = self.read_project_memory(item["project_id"])
                match = re.search(r"(?m)^- Category:\s*(.+?)\s*$", memory)
                value = match.group(1).strip() if match else "Не указана"
                if value and value not in categories:
                    categories.append(value)
            except (OSError, ValueError):
                continue
        return sorted(categories, key=str.casefold)

    def set_project_category(self, project_id: str, category: str) -> dict:
        category = category.strip()
        if not category or len(category) > 80 or any(ord(c) < 32 for c in category):
            raise ValueError("category must contain 1-80 printable characters")
        memory = self.memory_dir / f"project_{self.validate_project_id(project_id)}.md"
        with self._lock.acquire():
            if not memory.is_file():
                raise FileNotFoundError(project_id)
            old_memory = memory.read_text(encoding="utf-8")
            old_index = self.memory_index.read_text(encoding="utf-8")
            if not re.search(r"(?m)^- Category:", old_memory):
                raise ValueError("Project memory has no Category field")
            new_memory = re.sub(r"(?m)^- Category:.*$", f"- Category: {category}", old_memory, count=1)
            # Move only this project's index entry; preserve all unrelated lines and content.
            entry_re = re.compile(rf"(?m)^- \[.*?\]\(project_{re.escape(project_id)}\.md\) `id: {re.escape(project_id)}`\s*$")
            new_index = entry_re.sub("", old_index)
            lines = new_index.splitlines()
            heading = f"## {category}"
            if heading not in lines:
                if lines and lines[-1].strip():
                    lines.append("")
                lines.append(heading)
            start = lines.index(heading) + 1
            end = next((i for i in range(start, len(lines)) if lines[i].startswith("## ")), len(lines))
            project_name = next((line[2:].strip() for line in new_memory.splitlines() if line.startswith("# ")), project_id)
            lines.insert(end, f"- [{project_name}](project_{project_id}.md) `id: {project_id}`")
            self._commit_file_transaction({
                memory: new_memory,
                self.memory_index: "\n".join(lines).rstrip() + "\n",
            }, operation="set_project_category")
        return {"project_id": project_id, "category": category}

    def backlog_migration_preview(self, project_id: str) -> dict:
        """Preview legacy task-ID migration without modifying the user's Backlog."""
        path = self._project_file(project_id, "BACKLOG.md")
        if not path.is_file():
            raise FileNotFoundError(project_id)
        content = path.read_text(encoding="utf-8")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        task_re = re.compile(r"^(\s*-\s*\[[ xX]\]\s*)(?!(?:TASK-[A-F0-9]{8})\s*\|\s*)(.+?)\s*$")
        changes = []
        current_section = None
        allowed_sections = {"Дальше", "Ждёт решения", "Позже", "Сделано"}
        for number, line in enumerate(content.splitlines(), 1):
            heading = line.strip()
            if heading.startswith("## "):
                current_section = heading[3:].strip()
            if current_section in allowed_sections and task_re.match(line):
                changes.append({"line": number, "original": line, "proposed": None})
        return {"project_id": project_id, "backlog_sha256": digest, "legacy_task_count": len(changes),
                "changes": changes, "mutated": False, "requires_approval": True}

    def apply_backlog_migration(self, project_id: str, expected_sha256: str, approved: bool = False) -> dict:
        if not approved:
            raise PermissionError("Explicit approval is required")
        path = self._project_file(project_id, "BACKLOG.md")
        with self._lock.acquire():
            if not path.is_file():
                raise FileNotFoundError(project_id)
            original = path.read_text(encoding="utf-8")
            digest = hashlib.sha256(original.encode("utf-8")).hexdigest()
            if digest != expected_sha256:
                raise RuntimeError("Backlog changed since preview; create a new preview")
            task_re = re.compile(r"^(\s*-\s*\[[ xX]\]\s*)(?!(?:TASK-[A-F0-9]{8})\s*\|\s*)(.+?)\s*$")
            migrated = []
            output = []
            current_section = None
            allowed_sections = {"Дальше", "Ждёт решения", "Позже", "Сделано"}
            for number, line in enumerate(original.splitlines(), 1):
                heading = line.strip()
                if heading.startswith("## "):
                    current_section = heading[3:].strip()
                match = task_re.match(line) if current_section in allowed_sections else None
                if match:
                    task_id = "TASK-" + uuid.uuid4().hex[:8].upper()
                    output.append(f"{match.group(1)}{task_id} | {match.group(2)}")
                    migrated.append({"line": number, "task_id": task_id, "text": match.group(2)})
                else:
                    output.append(line)
            if not migrated:
                return {"project_id": project_id, "migrated": 0, "status": "no_changes"}
            backup_dir = self.home / "migration-history" / project_id
            backup_dir.mkdir(parents=True, exist_ok=True)
            backup = backup_dir / f"BACKLOG_{now().replace(':', '').replace('-', '')}_{uuid.uuid4().hex[:8]}.md"
            self._atomic_write(backup, original)
            updated_content = "\n".join(output) + ("\n" if original.endswith("\n") else "")
            try:
                self._atomic_write(path, updated_content)
                journal = backup_dir / "migration.jsonl"
                with journal.open("a", encoding="utf-8") as f:
                    f.write(json.dumps({"timestamp": now(), "backup": str(backup), "before_sha256": digest,
                                        "after_sha256": hashlib.sha256(updated_content.encode("utf-8")).hexdigest(),
                                        "migrated": migrated}, ensure_ascii=False) + "\n")
                    f.flush(); os.fsync(f.fileno())
            except Exception:
                self._atomic_write(path, original)
                raise
        return {"project_id": project_id, "migrated": len(migrated), "backup": str(backup), "tasks": migrated}

    def mark_project_read(self, project_id: str) -> dict:
        self.validate_project_id(project_id)
        with self._lock.acquire():
            path = self.state_home / "read_state.json"
            try:
                state = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
            except (OSError, ValueError):
                state = {}
            state[project_id] = now()
            self._atomic_write(path, json.dumps(state, ensure_ascii=False, indent=2) + "\n")
        return {"project_id": project_id, "last_read_at": state[project_id]}

    def project_read_state(self, project_id: str) -> str | None:
        path = self.state_home / "read_state.json"
        try:
            state = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}
            value = state.get(project_id)
            return value if isinstance(value, str) else None
        except (OSError, ValueError):
            return None

    def project_deduplication_preview(self, threshold: float = 0.86) -> dict:
        """Non-mutating duplicate-candidate report; never merges projects."""
        if not 0.5 <= threshold <= 1.0:
            raise ValueError("threshold must be between 0.5 and 1.0")
        projects = []
        for item in self.list_projects():
            try:
                memory = self.read_project_memory(item["project_id"])
                name = next((line[2:].strip() for line in memory.splitlines() if line.startswith("# ")), item["project_id"])
                projects.append({"project_id": item["project_id"], "name": name})
            except (OSError, ValueError):
                continue
        candidates = []
        for i, left in enumerate(projects):
            for right in projects[i + 1:]:
                score = SequenceMatcher(None, left["name"].casefold(), right["name"].casefold()).ratio()
                if score >= threshold:
                    candidates.append({"left": left, "right": right, "similarity": round(score, 4),
                                       "action": "manual_review_required", "merged": False})
        return {"mode": "dry_run", "threshold": threshold, "candidate_count": len(candidates),
                "candidates": candidates, "mutated": False}

    def append_session_log(self, project_id: str, entry: str) -> None:
        """Append a bounded, timestamped lifecycle record to SESSION_LOG.md."""
        if not isinstance(entry, str) or not entry.strip() or len(entry) > 8000:
            raise ValueError("Session log entry must contain 1-8000 characters")
        path = self._project_file(project_id, "SESSION_LOG.md")
        with self._lock.acquire():
            if not path.is_file():
                raise FileNotFoundError(project_id)
            current = path.read_text(encoding="utf-8")
            stamp = now()
            self._atomic_write(path, current.rstrip() + f"\n\n## {stamp}\n\n" + entry.strip() + "\n")

    def create_session(self, project_id: str, pid: int | None = None, tty: str | None = None) -> dict:
        root = self.project_dir(project_id)
        if not root.is_dir():
            raise FileNotFoundError(project_id)
        with self._lock.acquire():
            sid = "session_" + uuid.uuid4().hex[:12]
            transcript_dir = self.transcripts_dir / project_id
            transcript = transcript_dir / f"{sid}.jsonl"
            created_at = now()
            meta = {"session_id": sid, "project_id": project_id, "status": "active",
                    "pid": pid, "tty": tty, "created_at": created_at, "updated_at": created_at,
                    "transcript": str(transcript.relative_to(self.home))}
            self._commit_file_transaction({
                transcript: "",
                self.sessions_dir / f"{sid}.json": json.dumps(meta, ensure_ascii=False, indent=2) + "\n",
            }, operation="create_session", create_dirs=[transcript_dir])
            return meta

    def update_session_status(self, project_id: str, session_id: str, status: str,
                              *, exit_code: int | None = None) -> dict:
        allowed = {"active", "completed", "failed", "interrupted", "stopped"}
        self.validate_project_id(project_id)
        if not SESSION_ID_RE.fullmatch(session_id) or status not in allowed:
            raise ValueError("Invalid session identity or status")
        with self._lock.acquire():
            path = self.sessions_dir / f"{session_id}.json"
            if not path.is_file():
                raise FileNotFoundError(session_id)
            meta = json.loads(path.read_text(encoding="utf-8"))
            if meta.get("project_id") != project_id:
                raise FileNotFoundError("Session does not belong to project")
            current_status = meta.get("status")
            if current_status not in allowed:
                raise StoreError("Session has an invalid current lifecycle status")
            if current_status != "active" and status != current_status:
                raise StoreError("A terminal session cannot change status; use the explicit resume workflow")
            meta["status"] = status
            meta["updated_at"] = now()
            if status != "active":
                meta["pid"] = None
                meta["finished_at"] = now()
            if exit_code is not None:
                meta["exit_code"] = exit_code
            self._atomic_write(path, json.dumps(meta, ensure_ascii=False, indent=2) + "\n")
            return meta

    def append_event(self, project_id: str, session_id: str, event: dict) -> None:
        self.validate_project_id(project_id)
        if not SESSION_ID_RE.fullmatch(session_id):
            raise FileNotFoundError("Invalid session id")
        with self._lock.acquire():
            meta_path = self.sessions_dir / f"{session_id}.json"
            if not meta_path.is_file():
                raise FileNotFoundError(session_id)
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if meta.get("project_id") != project_id:
                raise FileNotFoundError("Session does not belong to project")
            transcript = (self.home / meta["transcript"]).resolve()
            base = self.transcripts_dir.resolve()
            if base not in transcript.parents or not transcript.is_file():
                raise FileNotFoundError("Invalid transcript path")
            event = dict(event)
            event.setdefault("timestamp", now())
            line = json.dumps(event, ensure_ascii=False) + "\n"
            with transcript.open("a", encoding="utf-8") as f:
                f.write(line)
                f.flush()
                os.fsync(f.fileno())
            meta["updated_at"] = now()
            self._atomic_write(meta_path, json.dumps(meta, ensure_ascii=False, indent=2) + "\n")

    def read_project_file(self, project_id: str, relative_path: str, limit: int = 500_000) -> str:
        root = self.project_dir(project_id)
        raw = Path(relative_path)
        if raw.is_absolute():
            raise ValueError("Absolute paths are forbidden")
        target = (root / raw).resolve()
        if target != root and root not in target.parents:
            raise ValueError("Path escapes project root")
        if any(part == ".git" or part.lower().startswith(".env") or part.lower() in {"id_rsa", "id_ed25519"}
               for part in raw.parts):
            raise ValueError("Access to secrets and VCS internals is forbidden")
        if not target.is_file():
            raise FileNotFoundError(relative_path)
        if target.stat().st_size > limit:
            raise ValueError("File exceeds read limit")
        return target.read_text(encoding="utf-8")

    def write_project_file(self, project_id: str, relative_path: str, content: str, limit: int = 200_000) -> dict:
        root = self.project_dir(project_id)
        raw = Path(relative_path)
        if raw.is_absolute() or not raw.parts:
            raise ValueError("A relative project path is required")
        target = (root / raw).resolve()
        if target == root or root not in target.parents:
            raise ValueError("Path escapes project root")
        if any(part == ".git" or part.lower().startswith(".env") or part.lower() in {"id_rsa", "id_ed25519"}
               for part in raw.parts):
            raise ValueError("Writing secrets and VCS internals is forbidden")
        if len(content.encode("utf-8")) > limit:
            raise ValueError("File exceeds write limit")
        with self._lock.acquire():
            self._atomic_write(target, content)
        return {"written": relative_path, "bytes": len(content.encode("utf-8"))}


    def recovery_report(self) -> dict:
        return dict(self.last_recovery_report)

    def integrity_report(self) -> dict:
        with self._lock.acquire():
            return audit_integrity(self)

    def create_backup(self, backup_dir: Path) -> dict:
        with self._lock.acquire():
            return create_backup(self, backup_dir)

    def restore_backup(self, backup_path: Path) -> dict:
        with self._lock.acquire():
            result = restore_backup(self, backup_path)
            self.last_recovery_report = self._recover_transactions()
            return result
