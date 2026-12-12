from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
import zipfile

SCHEMA_VERSION = 1
MAX_BACKUP_BYTES = 512 * 1024 * 1024
MAX_BACKUP_FILES = 20_000
MAX_BACKUP_FILE_BYTES = 128 * 1024 * 1024


class StateIntegrityError(RuntimeError):
    pass


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()



def is_sensitive_project_path(relative: Path) -> bool:
    parts = [part.lower() for part in relative.parts]
    if any(part == ".git" or part.startswith(".env") or part in {
        "id_rsa", "id_ed25519", ".npmrc", ".pypirc", "credentials", "secrets"
    } for part in parts):
        return True
    return any(part.endswith((".pem", ".key", ".p12", ".pfx")) for part in parts)


def initialize_schema(store) -> None:
    schema_file = store.state_home / "schema.json"
    if not schema_file.exists():
        store._atomic_write(schema_file, json.dumps({"schema_version": SCHEMA_VERSION,
            "created_at": datetime.now(timezone.utc).isoformat()}, indent=2) + "\n")
        return
    try:
        data = json.loads(schema_file.read_text(encoding="utf-8"))
        version = int(data["schema_version"])
    except Exception as exc:
        raise StateIntegrityError(f"Invalid schema metadata: {exc}") from exc
    if version > SCHEMA_VERSION:
        raise StateIntegrityError(f"State schema {version} is newer than supported {SCHEMA_VERSION}")
    if version < SCHEMA_VERSION:
        # Migrations are deliberately explicit and non-destructive.
        if version == 0:
            data["schema_version"] = 1
            data["migrated_at"] = datetime.now(timezone.utc).isoformat()
            store._atomic_write(schema_file, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        else:
            raise StateIntegrityError(f"No migration path from schema {version}")


def audit_integrity(store) -> dict:
    index_path = store.memory_index
    index = index_path.read_text(encoding="utf-8") if index_path.exists() else ""
    errors: list[dict] = []
    projects = []
    for root in sorted(store.projects_home.iterdir()):
        if root.is_symlink():
            errors.append({"project_id": root.name, "code": "project_directory_symlink"})
            continue
        if not root.is_dir() or not (root / "BACKLOG.md").is_file():
            continue
        pid = root.name
        try:
            store.validate_project_id(pid)
        except FileNotFoundError:
            errors.append({"project_id": pid, "code": "invalid_project_id"})
            continue
        memory_file = store.memory_dir / f"project_{pid}.md"
        if not memory_file.is_file():
            errors.append({"project_id": pid, "code": "missing_memory_record"})
            continue
        memory_text = memory_file.read_text(encoding="utf-8")
        if f"ID: `{pid}`" not in memory_text:
            errors.append({"project_id": pid, "code": "memory_id_mismatch"})
        category = next((line.split(":", 1)[1].strip() for line in memory_text.splitlines()
                         if line.startswith("- Category:")), None)
        entry_lines = index.splitlines()
        entries = [line for line in entry_lines if f"id: {pid}`" in line]
        if len(entries) == 1 and category:
            entry_position = entry_lines.index(entries[0])
            active_heading = next((line[3:].strip() for line in reversed(entry_lines[:entry_position])
                                   if line.startswith("## ")), None)
            if active_heading != category:
                errors.append({"project_id": pid, "code": "card_category_mismatch"})
        if len(entries) == 0:
            errors.append({"project_id": pid, "code": "missing_card_index_entry"})
        elif len(entries) > 1:
            errors.append({"project_id": pid, "code": "duplicate_card_index_entry"})
        if not (root / "PROJECT_RULEBOOK.md").is_file():
            errors.append({"project_id": pid, "code": "missing_project_rulebook"})
        backlog = root / "BACKLOG.md"
        content = backlog.read_text(encoding="utf-8")
        required = ["## Дальше", "## Ждёт решения", "## Позже", "## Сделано"]
        for heading in required:
            if heading not in content:
                errors.append({"project_id": pid, "code": "missing_backlog_section", "section": heading})
        backlog_links = re.findall(r"(?m)^\s*-\s*\[[ xX]\]\s*(TASK-[A-F0-9]{8})\s*\|.*?<!--\s*(MEM-[A-F0-9]{8})\s*-->", content)
        memory_links = re.findall(r"(?m)^\s*-\s*(MEM-[A-F0-9]{8})\s*\|\s*(TASK-[A-F0-9]{8})\s*\|", memory_text)
        if len(backlog_links) != len(set(backlog_links)):
            errors.append({"project_id": pid, "code": "duplicate_backlog_memory_link"})
        backlog_task_ids = [task_id for task_id, _ in backlog_links]
        backlog_memory_ids = [memory_id for _, memory_id in backlog_links]
        memory_record_ids = [memory_id for memory_id, _ in memory_links]
        memory_task_ids = [task_id for _, task_id in memory_links]
        if len(backlog_task_ids) != len(set(backlog_task_ids)):
            errors.append({"project_id": pid, "code": "duplicate_backlog_task_id"})
        if len(backlog_memory_ids) != len(set(backlog_memory_ids)):
            errors.append({"project_id": pid, "code": "duplicate_backlog_memory_id"})
        if len(memory_record_ids) != len(set(memory_record_ids)):
            errors.append({"project_id": pid, "code": "duplicate_memory_record_id"})
        if len(memory_task_ids) != len(set(memory_task_ids)):
            errors.append({"project_id": pid, "code": "duplicate_memory_task_id"})
        if len(memory_links) != len(set(memory_links)):
            errors.append({"project_id": pid, "code": "duplicate_memory_backlog_link"})
        backlog_pairs = {(memory_id, task_id) for task_id, memory_id in backlog_links}
        memory_pairs = set(memory_links)
        for memory_id, task_id in sorted(backlog_pairs - memory_pairs):
            errors.append({"project_id": pid, "code": "linked_task_missing_memory", "task_id": task_id, "memory_id": memory_id})
        for memory_id, task_id in sorted(memory_pairs - backlog_pairs):
            errors.append({"project_id": pid, "code": "linked_memory_missing_task", "task_id": task_id, "memory_id": memory_id})
        projects.append(pid)
    # Detect orphan memory records and broken session-to-transcript references.
    known_memory = {f"project_{pid}.md" for pid in projects}
    if store.memory_dir.exists():
        for memory_file in store.memory_dir.glob("project_*.md"):
            if memory_file.name not in known_memory:
                errors.append({"project_id": memory_file.stem.removeprefix("project_"),
                               "code": "orphan_memory_record"})
    session_count = 0
    referenced_transcripts: set[Path] = set()
    if store.sessions_dir.exists():
        for meta_file in store.sessions_dir.glob("session_*.json"):
            session_count += 1
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                if meta.get("session_id") != meta_file.stem or not meta_file.stem.startswith("session_"):
                    raise ValueError("Session id mismatch")
                status = meta.get("status")
                if status not in {"active", "completed", "failed", "interrupted", "stopped"}:
                    errors.append({"session_id": meta_file.stem, "code": "invalid_session_status"})
                if status in {"completed", "failed", "interrupted", "stopped"} and meta.get("pid") is not None:
                    errors.append({"session_id": meta_file.stem, "code": "invalid_terminal_session_metadata"})
                if not meta.get("created_at") or not meta.get("updated_at"):
                    errors.append({"session_id": meta_file.stem, "code": "missing_session_timestamps"})
                pid = store.validate_project_id(meta.get("project_id", ""))
                transcript = (store.home / meta["transcript"]).resolve()
                transcript_root = store.transcripts_dir.resolve()
                if transcript_root not in transcript.parents or not transcript.is_file() or transcript.parent.name != pid:
                    errors.append({"session_id": meta_file.stem, "code": "missing_or_unsafe_transcript"})
                else:
                    referenced_transcripts.add(transcript)
                    try:
                        with transcript.open("r", encoding="utf-8") as stream:
                            for line_number, line in enumerate(stream, 1):
                                if not line.strip():
                                    continue
                                event = json.loads(line)
                                if not isinstance(event, dict):
                                    raise ValueError(f"event on line {line_number} is not an object")
                    except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
                        errors.append({"session_id": meta_file.stem, "code": "invalid_transcript_jsonl"})
                if (meta.get("task_id") and meta.get("workspace_validation", {}).get("changed_paths")
                        and not meta.get("worker_bundle")):
                    errors.append({"session_id": meta_file.stem, "code": "missing_worker_bundle"})
                if (meta.get("task_type") in {"code", "test", "mechanical"}
                        and meta.get("integration", {}).get("status") == "imported"
                        and meta.get("runtime_verification", {}).get("status") != "passed"):
                    errors.append({"session_id": meta_file.stem, "code": "missing_runtime_verification"})
                if (meta.get("runtime_verification", {}).get("status") == "passed"
                        and meta.get("worker_bundle", {}).get("sha256")
                        and meta["runtime_verification"].get("worker_bundle_sha256") != meta["worker_bundle"]["sha256"]):
                    errors.append({"session_id": meta_file.stem, "code": "runtime_verification_bundle_mismatch"})
                bundle = meta.get("worker_bundle")
                if bundle is not None:
                    if (meta.get("workspace_validation", {}).get("changed_paths")
                            and sorted(set(bundle.get("changed_paths", [])))
                            != sorted(set(meta.get("workspace_validation", {}).get("changed_paths", [])))):
                        errors.append({"session_id": meta_file.stem, "code": "worker_bundle_changed_path_mismatch"})
                    rel = PurePosixPath(str(bundle.get("relative_path", "")))
                    if rel.is_absolute() or ".." in rel.parts or not rel.parts or rel.parts[0] != "sessions":
                        errors.append({"session_id": meta_file.stem, "code": "unsafe_worker_bundle_path"})
                    else:
                        bundle_candidate = store.home / rel
                        bundle_path = bundle_candidate.resolve()
                        sessions_root = store.sessions_dir.resolve()
                        if (bundle_candidate.is_symlink() or sessions_root not in bundle_path.parents
                                or not bundle_path.is_file()):
                            errors.append({"session_id": meta_file.stem, "code": "missing_or_unsafe_worker_bundle"})
                        else:
                            try:
                                if (sha256_file(bundle_path) != bundle.get("sha256")
                                        or bundle_path.stat().st_size != bundle.get("size_bytes")):
                                    errors.append({"session_id": meta_file.stem, "code": "worker_bundle_checksum_mismatch"})
                            except OSError:
                                errors.append({"session_id": meta_file.stem, "code": "worker_bundle_unreadable"})
                if pid not in projects:
                    errors.append({"session_id": meta_file.stem, "code": "session_project_missing"})
            except Exception:
                errors.append({"session_id": meta_file.stem, "code": "invalid_session_metadata"})
    if store.transcripts_dir.exists():
        for transcript_file in store.transcripts_dir.rglob("*.jsonl"):
            if transcript_file.resolve() not in referenced_transcripts:
                errors.append({"transcript": str(transcript_file.relative_to(store.transcripts_dir)),
                               "code": "orphan_transcript"})
    # Detect dangling index entries: card without both backing records.
    for line in index.splitlines():
        if line.startswith("- [") and "`id: " in line:
            pid = line.rsplit("`id: ", 1)[-1].rstrip("`").strip()
            if pid not in projects:
                errors.append({"project_id": pid, "code": "dangling_card_index_entry"})
    return {"ok": not errors, "schema_version": SCHEMA_VERSION,
            "project_count": len(projects), "session_count": session_count,
            "projects": projects, "errors": errors,
            "checked_at": datetime.now(timezone.utc).isoformat()}


def _validate_backup_session_state(store) -> None:
    if not store.sessions_dir.exists():
        return
    for meta_file in sorted(store.sessions_dir.glob("session_*.json")):
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
        except Exception as exc:
            raise StateIntegrityError(f"Backup refused: invalid session metadata {meta_file.name}: {exc}") from exc
        if meta.get("status") == "active":
            raise StateIntegrityError(f"Backup refused while Worker/session is active: {meta_file.name}")
        workspace_raw = meta.get("workspace_path")
        if workspace_raw and meta.get("workspace_manifest"):
            workspace_candidate = Path(workspace_raw)
            if workspace_candidate.is_symlink():
                raise StateIntegrityError(f"Backup refused: workspace path is a symlink: {workspace_raw}")
            try:
                workspace = workspace_candidate.resolve(strict=True)
            except OSError as exc:
                raise StateIntegrityError(f"Backup refused: Worker workspace is missing: {workspace_raw}") from exc
            if not re.fullmatch(r"ws_[0-9a-f]{16}", workspace.name):
                raise StateIntegrityError(f"Backup refused: invalid Worker workspace identity: {workspace}")
            root = workspace.parent
            if root.is_symlink() or not root.is_dir():
                raise StateIntegrityError(f"Backup refused: invalid Worker workspace root: {root}")
            root_mode = root.stat().st_mode
            if (root.stat().st_uid != os.getuid()
                    or (root_mode & (stat.S_IRGRP | stat.S_IWGRP | stat.S_IRWXO))
                    or not (root_mode & stat.S_IXGRP)):
                raise StateIntegrityError(f"Backup refused: Worker workspace root is not protected/non-listable: {root}")
            marker = root / f"{workspace.name}.marker"
            manifest_file = root / f"{workspace.name}.manifest.json"
            expected_marker = "read_only=true\n" if meta.get("workspace_manifest", {}).get("read_only") else "read_only=false\n"
            for path in (marker, manifest_file):
                if path.is_symlink() or not path.is_file() or path.stat().st_nlink > 1:
                    raise StateIntegrityError(f"Backup refused: missing or linked workspace metadata: {path}")
                if path.stat().st_mode & 0o222:
                    raise StateIntegrityError(f"Backup refused: writable workspace metadata: {path}")
            if marker.read_text(encoding="ascii") != expected_marker:
                raise StateIntegrityError(f"Backup refused: workspace permission marker mismatch: {marker}")
            if (workspace.stat().st_uid != os.getuid()
                    or workspace.stat().st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH | stat.S_IRWXO)):
                raise StateIntegrityError(f"Backup refused: Worker workspace root is not sealed: {workspace}")
            try:
                sidecar = json.loads(manifest_file.read_text(encoding="utf-8"))
            except Exception as exc:
                raise StateIntegrityError(f"Backup refused: invalid workspace manifest: {manifest_file}") from exc
            if (sidecar != meta.get("workspace_manifest")
                    or sidecar.get("workspace_path") != str(workspace)
                    or sidecar.get("manifest_path") != str(manifest_file)):
                raise StateIntegrityError(f"Backup refused: workspace manifest and session metadata disagree: {manifest_file}")
            for current, dirs, files in os.walk(workspace, followlinks=False):
                for name in dirs + files:
                    path = Path(current) / name
                    info = path.lstat()
                    if (stat.S_ISLNK(info.st_mode)
                            or (stat.S_ISREG(info.st_mode) and info.st_nlink > 1)
                            or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
                        raise StateIntegrityError(f"Backup refused: linked or special Worker workspace entry: {path}")
                    if info.st_mode & 0o222:
                        raise StateIntegrityError(f"Backup refused: Worker workspace is not sealed: {path}")
            if workspace.stat().st_mode & 0o222:
                raise StateIntegrityError(f"Backup refused: Worker workspace root is writable: {workspace}")
        if (meta.get("task_id") and meta.get("workspace_validation", {}).get("changed_paths")
                and not meta.get("worker_bundle")):
            raise StateIntegrityError(f"Backup refused: task session has changes but no preserved Worker bundle: {meta_file.name}")
        if (meta.get("task_id") and meta.get("workspace_validation", {}).get("status") == "failed"
                and not meta.get("worker_bundle")):
            raise StateIntegrityError(f"Backup refused: unvalidated Worker workspace has no preserved bundle: {meta_file.name}")
        bundle = meta.get("worker_bundle")
        if bundle:
            if (meta.get("workspace_validation", {}).get("changed_paths")
                    and sorted(set(bundle.get("changed_paths", [])))
                    != sorted(set(meta.get("workspace_validation", {}).get("changed_paths", [])))):
                raise StateIntegrityError(f"Backup refused: Worker bundle changed-path set mismatch: {meta_file.name}")
            rel = PurePosixPath(str(bundle.get("relative_path", "")))
            if rel.is_absolute() or ".." in rel.parts or not rel.parts or rel.parts[0] != "sessions":
                raise StateIntegrityError(f"Backup refused: unsafe Worker bundle reference in {meta_file.name}")
            candidate = store.home / rel
            resolved_bundle = candidate.resolve()
            if (candidate.is_symlink() or store.sessions_dir.resolve() not in resolved_bundle.parents
                    or not resolved_bundle.is_file() or sha256_file(resolved_bundle) != bundle.get("sha256")
                    or resolved_bundle.stat().st_size != bundle.get("size_bytes")):
                raise StateIntegrityError(f"Backup refused: Worker bundle is missing or has changed: {meta_file.name}")


def create_backup(store, backup_dir: Path) -> dict:
    with store._lock.acquire():
        _validate_backup_session_state(store)
        return _create_backup_locked(store, backup_dir)


def _create_backup_locked(store, backup_dir: Path) -> dict:
    backup_dir = Path(backup_dir).resolve()
    backup_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    destination = backup_dir / f"csasf_backup_{stamp}.zip"
    files: dict[str, str] = {}
    directories: list[str] = []
    roots = [(store.state_home, "state"), (store.sessions_dir, "sessions")]
    for root, prefix in roots:
        if root.exists():
            for path in sorted(root.rglob("*")):
                if path.is_symlink():
                    raise StateIntegrityError(f"Backup refused: symlink found at {path}")
                if path.is_dir():
                    directories.append(f"{prefix}/{path.relative_to(root).as_posix()}")
                if path.is_file() and path.name != ".state.lock":
                    rel = f"{prefix}/{path.relative_to(root).as_posix()}"
                    if path.stat().st_size > MAX_BACKUP_FILE_BYTES:
                        raise StateIntegrityError(f"Backup refused: file exceeds limit: {path}")
                    files[rel] = sha256_file(path)
    for root in sorted(store.projects_home.iterdir()):
        if root.is_symlink():
            raise StateIntegrityError(f"Backup refused: project directory is a symlink: {root}")
        if root.is_dir() and (root / "BACKLOG.md").is_file():
            for path in sorted(root.rglob("*")):
                if path.is_symlink():
                    raise StateIntegrityError(f"Backup refused: symlink found at {path}")
                relative = path.relative_to(root)
                if is_sensitive_project_path(relative):
                    continue
                if path.is_dir():
                    directories.append(f"projects/{root.name}/{relative.as_posix()}")
                if path.is_file():
                    rel = f"projects/{root.name}/{relative.as_posix()}"
                    if path.stat().st_size > MAX_BACKUP_FILE_BYTES:
                        raise StateIntegrityError(f"Backup refused: file exceeds limit: {path}")
                    files[rel] = sha256_file(path)
    if len(files) > MAX_BACKUP_FILES:
        raise StateIntegrityError("Backup refused: too many files")
    if len(files) + len(directories) > MAX_BACKUP_FILES:
        raise StateIntegrityError("Backup refused: too many files and directories")
    manifest = {"format": 1, "schema_version": SCHEMA_VERSION,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "files": files, "directories": directories}
    fd, tmp_name = tempfile.mkstemp(prefix=".backup-", suffix=".zip", dir=backup_dir)
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp_name, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            for rel in directories:
                archive.writestr(rel.rstrip("/") + "/", "")
            for rel in files:
                if rel.startswith("state/"):
                    source = store.state_home / PurePosixPath(rel).relative_to("state")
                elif rel.startswith("sessions/"):
                    source = store.sessions_dir / PurePosixPath(rel).relative_to("sessions")
                else:
                    source = store.projects_home / PurePosixPath(rel).relative_to("projects")
                archive.write(source, rel)
            archive.writestr("backup_manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
        with zipfile.ZipFile(tmp_name, "r") as verification_archive:
            for rel, expected_hash in files.items():
                actual_hash = hashlib.sha256(verification_archive.read(rel)).hexdigest()
                if actual_hash != expected_hash:
                    raise StateIntegrityError(f"Backup snapshot changed while being archived: {rel}")
        with open(tmp_name, "rb") as backup_file:
            os.fsync(backup_file.fileno())
        os.replace(tmp_name, destination)
        try:
            dir_fd = os.open(backup_dir, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except (OSError, AttributeError):
            pass
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return {"backup": destination.name, "path": str(destination), "files": len(files),
            "sha256": sha256_file(destination), "created_at": manifest["created_at"]}


def restore_backup(store, backup_path: Path) -> dict:
    backup_path = Path(backup_path).resolve()
    if not backup_path.is_file() or backup_path.suffix.lower() != ".zip":
        raise StateIntegrityError("Backup archive not found")
    if backup_path.stat().st_size > MAX_BACKUP_BYTES:
        raise StateIntegrityError("Backup exceeds maximum size")
    with tempfile.TemporaryDirectory(prefix="csasf-restore-", dir=store.home) as temp_name:
        stage = Path(temp_name)
        with zipfile.ZipFile(backup_path) as archive:
            infos = archive.infolist()
            if len(infos) > MAX_BACKUP_FILES + 1:
                raise StateIntegrityError("Backup contains too many entries")
            if any(item.file_size > MAX_BACKUP_FILE_BYTES for item in infos):
                raise StateIntegrityError("Backup contains an oversized file")
            total = sum(item.file_size for item in infos)
            if total > MAX_BACKUP_BYTES:
                raise StateIntegrityError("Expanded backup exceeds maximum size")
            names = [item.filename for item in infos]
            if len(names) != len(set(names)):
                raise StateIntegrityError("Duplicate paths in backup")
            for item in infos:
                name = PurePosixPath(item.filename)
                if name.is_absolute() or ".." in name.parts or not name.parts:
                    raise StateIntegrityError("Unsafe path in backup")
                if item.filename == "backup_manifest.json":
                    continue
                if name.parts[0] not in {"state", "sessions", "projects"} or ".state.lock" in name.parts:
                    raise StateIntegrityError("Unexpected backup content")
            try:
                manifest = json.loads(archive.read("backup_manifest.json"))
            except Exception as exc:
                raise StateIntegrityError("Missing or invalid backup manifest") from exc
            if (manifest.get("format") != 1 or not isinstance(manifest.get("files"), dict)
                    or not isinstance(manifest.get("directories", []), list)):
                raise StateIntegrityError("Unsupported backup format")
            expected = manifest["files"]
            expected_dirs = set(manifest.get("directories", []))
            actual_files = {item.filename for item in infos if not item.is_dir() and item.filename != "backup_manifest.json"}
            actual_dirs = {item.filename.rstrip("/") for item in infos if item.is_dir()}
            if actual_files != set(expected) or actual_dirs != expected_dirs:
                raise StateIntegrityError("Backup manifest path list mismatch")
            for directory in expected_dirs:
                (stage / PurePosixPath(directory)).mkdir(parents=True, exist_ok=True)
            for name in actual_files:
                data = archive.read(name)
                if hashlib.sha256(data).hexdigest() != expected[name]:
                    raise StateIntegrityError(f"Checksum mismatch: {name}")
                target = stage / PurePosixPath(name)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
        # Restore is intentionally limited to a clean installation. No overwrite/merge.
        existing_projects = [p for p in store.projects_home.iterdir()
                             if p.is_dir() and (p / "BACKLOG.md").is_file()]
        if existing_projects:
            raise StateIntegrityError("Restore requires an empty projects directory; move existing projects first")
        if any(store.sessions_dir.iterdir()):
            raise StateIntegrityError("Restore requires an empty sessions directory")
        memory_files = list(store.state_home.rglob("*"))
        meaningful = [p for p in memory_files if p.is_file() and p not in {
            store.memory_index, store.state_home / "schema.json", store.state_home / ".state.lock"}]
        if meaningful:
            raise StateIntegrityError("Restore requires an empty state store")
        staged_state = stage / "state"
        staged_sessions = stage / "sessions"
        staged_projects = stage / "projects"
        if not (staged_state / "memory" / "MEMORY.md").is_file():
            raise StateIntegrityError("Backup has no valid Global Index")

        # Validate all project and session references before touching the destination.
        project_dirs = []
        if staged_projects.exists():
            for project in staged_projects.iterdir():
                if project.is_symlink() or not project.is_dir() or not (project / "BACKLOG.md").is_file():
                    raise StateIntegrityError("Invalid project directory in backup")
                store.validate_project_id(project.name)
                for child in project.rglob("*"):
                    if child.is_symlink():
                        raise StateIntegrityError("Symlink in restored project")
                project_dirs.append(project)
        project_ids = {project.name for project in project_dirs}
        if staged_sessions.exists():
            for meta_file in staged_sessions.glob("session_*.json"):
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
                project_id = store.validate_project_id(meta.get("project_id", ""))
                if project_id not in project_ids:
                    raise StateIntegrityError("Session references a missing project")
                if meta.get("workspace_path") and meta.get("workspace_manifest"):
                    workspace_candidate = Path(meta["workspace_path"])
                    marker_candidate = workspace_candidate.parent / f"{workspace_candidate.name}.marker"
                    manifest_candidate = workspace_candidate.parent / f"{workspace_candidate.name}.manifest.json"
                    expected_marker = "read_only=true\n" if meta["workspace_manifest"].get("read_only") else "read_only=false\n"
                    workspace_valid = (not workspace_candidate.is_symlink() and workspace_candidate.is_dir()
                                       and not marker_candidate.is_symlink() and marker_candidate.is_file()
                                       and not manifest_candidate.is_symlink() and manifest_candidate.is_file())
                    if workspace_valid:
                        try:
                            workspace_valid = (marker_candidate.read_text(encoding="ascii") == expected_marker
                                               and json.loads(manifest_candidate.read_text(encoding="utf-8"))
                                               == meta["workspace_manifest"])
                        except Exception:
                            workspace_valid = False
                    if not workspace_valid:
                        meta["workspace_path"] = None
                        meta["workspace_unavailable_after_restore"] = True
                transcript_name = Path(meta.get("transcript", "")).name
                if not transcript_name.endswith(".jsonl") or "/" in transcript_name or "\\" in transcript_name:
                    raise StateIntegrityError("Invalid transcript reference in session metadata")
                staged_transcript = staged_state / "transcripts" / project_id / transcript_name
                if not staged_transcript.is_file():
                    raise StateIntegrityError("Session transcript is missing from backup")
                expected_transcript = store.transcripts_dir / project_id / transcript_name
                meta["transcript"] = str(expected_transcript.relative_to(store.home))
                meta_file.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

        # Commit the already-validated snapshot. On an I/O failure, return to a clean initialized state.
        created_projects: list[Path] = []
        try:
            for directory in (store.memory_dir, store.transcripts_dir):
                if directory.exists():
                    shutil.rmtree(directory)
            shutil.copytree(staged_state, store.state_home, dirs_exist_ok=True)
            if staged_sessions.exists():
                shutil.copytree(staged_sessions, store.sessions_dir, dirs_exist_ok=True)
            for project in project_dirs:
                destination = store.projects_home / project.name
                created_projects.append(destination)
                shutil.copytree(project, destination)
            report = audit_integrity(store)
            if not report["ok"]:
                raise StateIntegrityError(f"Restored data failed integrity audit: {report['errors']}")
            restored = len(project_dirs)
        except Exception:
            for project in created_projects:
                if project.exists():
                    shutil.rmtree(project, ignore_errors=True)
            for child in store.sessions_dir.iterdir():
                if child.is_file() or child.is_symlink():
                    child.unlink(missing_ok=True)
                elif child.is_dir():
                    shutil.rmtree(child, ignore_errors=True)
            shutil.rmtree(store.memory_dir, ignore_errors=True)
            shutil.rmtree(store.transcripts_dir, ignore_errors=True)
            (store.state_home / "schema.json").unlink(missing_ok=True)
            store.memory_dir.mkdir(parents=True, exist_ok=True)
            store.transcripts_dir.mkdir(parents=True, exist_ok=True)
            store._atomic_write(store.memory_index, "# MEMORY\n\n## Код\n\n## Инженер\n")
            initialize_schema(store)
            raise

    return {"restored_projects": restored, "integrity": report}
