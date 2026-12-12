"""Task-scoped disposable workspaces for isolated CLI Workers.

The Control Plane owns workspace creation and the base manifest. Workers receive
only a disposable copy; canonical project files are never mounted writable.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import uuid
from pathlib import Path, PurePosixPath
from typing import Iterable


class WorkspaceError(ValueError):
    pass

# Explicitly permitted source roots. A task may write only inside one of these.
_ALLOWED_ROOTS = (
    "src", "tests", "docs", "csasf", "deploy", "scripts", "prompts",
    "project_intelligence", "tools/pias",
)
_PROTECTED_NAMES = {
    "backlog.md", "global_rulebook.md", "project_rulebook.md", "memory.md",
    "session_log.md", "session_log.jsonl", "state_store", "state", "memory",
    "sessions", "worker-artifacts", "worker-runs", "credentials", "secrets",
    ".git", ".csasf", ".venv", "venv", "node_modules", "__pycache__",
    ".ssh", ".aws", ".gnupg", ".config", ".npmrc", ".pypirc", ".netrc",
    ".dockercfg", "id_rsa", "id_ed25519", "private_keys",
}
_PROTECTED_SUFFIXES = {".key", ".pem", ".p12", ".pfx", ".kdbx"}
_FILE_LIKE_SUFFIXES = {".py", ".md", ".json", ".yaml", ".yml", ".toml", ".sh", ".c", ".js", ".html", ".txt"}
_PROTECTED_PARTS = {"secret", "secrets", "credential", "credentials", "private_keys"}


def _is_protected(part: str) -> bool:
    lower = part.lower()
    credential_pattern = re.search(
        r"(^|[._-])(secret|secrets|credential|credentials|token|tokens|api[_-]?key|private[_-]?key)([._-]|$)",
        lower)
    return (lower in _PROTECTED_NAMES or lower in _PROTECTED_PARTS or credential_pattern is not None
            or (lower.startswith(".env") and lower != ".env.example")
            or Path(lower).suffix in _PROTECTED_SUFFIXES
            or Path(lower).suffix in {".sqlite", ".sqlite3", ".db", ".env"})


def validate_write_scope(write_scope: Iterable[str]) -> tuple[str, ...]:
    if isinstance(write_scope, (str, bytes)):
        raise WorkspaceError("write_scope must be a list of relative paths")
    values = list(write_scope)
    if len(values) > 100:
        raise WorkspaceError("write_scope contains too many paths")
    normalized: set[str] = set()
    for raw in values:
        if not isinstance(raw, str) or not raw or len(raw) > 500:
            raise WorkspaceError("write_scope contains an invalid path")
        if "\\" in raw or any(ord(c) < 32 for c in raw):
            raise WorkspaceError(f"Unsafe write_scope path: {raw!r}")
        path = PurePosixPath(raw)
        if path.is_absolute() or raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
            raise WorkspaceError(f"Absolute write_scope path is forbidden: {raw}")
        parts = path.parts
        if not parts or any(part in {"", ".", ".."} for part in parts):
            raise WorkspaceError(f"Traversal or empty component in write_scope: {raw}")
        if any(_is_protected(part) for part in parts):
            raise WorkspaceError(f"Protected path in write_scope: {raw}")
        if path.suffix.lower() in _FILE_LIKE_SUFFIXES:
            raise WorkspaceError(f"write_scope must name a directory, not a file path: {raw}")
        normalized_path = path.as_posix().rstrip("/")
        if not any(normalized_path == root or normalized_path.startswith(root + "/")
                   for root in _ALLOWED_ROOTS):
            raise WorkspaceError(f"Path is outside approved source roots: {raw}")
        normalized.add(normalized_path)
    # Collapse redundant child scopes; parent authorization already includes them.
    result: list[str] = []
    for item in sorted(normalized, key=lambda x: (x.count("/"), x)):
        if not any(item == parent or item.startswith(parent + "/") for parent in result):
            result.append(item)
    return tuple(result)


def _readonly_file_mode(path: Path) -> int:
    return 0o440 | (0o110 if path.stat().st_mode & 0o111 else 0)


def _writable_file_mode(path: Path) -> int:
    return 0o660 | (0o110 if path.stat().st_mode & 0o111 else 0)


def _hash_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _git_env() -> dict[str, str]:
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update({"GIT_NO_REPLACE_OBJECTS": "1", "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": os.devnull})
    return env


def _ensure_protected_git_excludes(source: Path) -> None:
    """Keep mutable Control Plane state out of the code repository without editing user .gitignore."""
    env = _git_env()
    git_entry = source / ".git"
    if git_entry.is_symlink():
        raise WorkspaceError("Canonical .git entry cannot be a symlink")
    tracked_result = subprocess.run(["git", "-C", str(source), "ls-files", "-z"],
                                    check=True, capture_output=True, timeout=10, env=env)
    mutable_protected = {"backlog.md", "session_log.md", "memory.md", "state", "state_store",
                         "sessions", "worker-artifacts", "worker-runs"}
    tracked_mutable = []
    for raw in tracked_result.stdout.split(b"\0"):
        if not raw:
            continue
        rel = raw.decode("utf-8", errors="surrogateescape")
        parts = PurePosixPath(rel).parts
        if any(part.lower() in mutable_protected or _is_protected(part)
               for part in parts if part.lower() != "project_rulebook.md"):
            tracked_mutable.append(rel)
    if tracked_mutable:
        raise WorkspaceError("Mutable protected state is tracked by canonical Git; untrack it before task execution: "
                             + ", ".join(tracked_mutable[:20]))
    git_dir_raw = subprocess.run(["git", "-C", str(source), "rev-parse", "--absolute-git-dir"],
                                 check=True, capture_output=True, text=True, timeout=10, env=env).stdout.strip()
    git_dir = Path(git_dir_raw).resolve(strict=True)
    info_dir = git_dir / "info"
    if info_dir.is_symlink() or (info_dir.exists() and not info_dir.is_dir()):
        raise WorkspaceError("Canonical Git info path must be a real directory")
    info_dir.mkdir(parents=True, exist_ok=True)
    exclude = info_dir / "exclude"
    if exclude.is_symlink() or (exclude.exists() and (not exclude.is_file() or exclude.stat().st_nlink > 1)):
        raise WorkspaceError("Canonical Git info/exclude must be a regular, non-linked file")
    patterns = ["# CSASF Control Plane mutable state (kept outside canonical code history)",
                "BACKLOG.md", "**/BACKLOG.md", "SESSION_LOG.md", "**/SESSION_LOG.md",
                "PROJECT_RULEBOOK.md", "**/PROJECT_RULEBOOK.md", "GLOBAL_RULEBOOK.md",
                "MEMORY.md", "**/MEMORY.md", ".env", ".env.*", "**/.env", "**/.env.*",
                "*.key", "*.pem", "*.p12", "*.pfx", "*.kdbx", "*.sqlite", "*.sqlite3",
                "*.db", ".csasf/", "**/.csasf/", "credentials/", "**/credentials/",
                "secrets/", "**/secrets/", "worker-artifacts/", "worker-runs/"]
    try:
        existing = exclude.read_text(encoding="utf-8", errors="replace") if exclude.exists() else ""
        additions = [item for item in patterns if item not in existing.splitlines()]
        if additions:
            with exclude.open("a", encoding="utf-8") as stream:
                stream.write("\n" + "\n".join(additions) + "\n")
    except OSError as exc:
        raise WorkspaceError(f"Could not update repository-local protected-state excludes: {exc}") from exc


def _canonical_git_snapshot(source: Path, *, required: bool = False) -> str | None:
    try:
        common = ["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                  "-c", "core.attributesFile=/dev/null", "-C", str(source)]
        top = subprocess.run([*common, "rev-parse", "--show-toplevel"],
                             check=True, capture_output=True, text=True, timeout=10, env=_git_env()).stdout.strip()
        head = subprocess.run([*common, "rev-parse", "--verify", "HEAD"],
                              check=True, capture_output=True, text=True, timeout=10, env=_git_env()).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        if required:
            raise WorkspaceError("Task-bound Worker workspace requires a local Git repository with an initial commit") from exc
        return None
    if Path(top).resolve() != source:
        raise WorkspaceError("Canonical project directory must be the root of its local Git repository")
    _ensure_protected_git_excludes(source)
    filters = subprocess.run(["git", "-C", str(source), "config", "--local", "--get-regexp", r"^filter\."],
                             capture_output=True, text=True, timeout=10, env=_git_env())
    if filters.returncode == 0 and filters.stdout.strip():
        raise WorkspaceError("Canonical Git repository has configured external filter drivers; task execution is blocked")
    if filters.returncode not in {0, 1}:
        raise WorkspaceError("Could not validate canonical Git filter configuration")
    try:
        status = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                                 "-c", "core.attributesFile=/dev/null", "-C", str(source),
                                 "status", "--porcelain", "--untracked-files=all"],
                                check=True, capture_output=True, text=True, timeout=10, env=_git_env()).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkspaceError(f"Could not verify canonical Git working tree: {exc}") from exc
    if status:
        raise WorkspaceError("Canonical Git checkout must be clean before creating a Worker workspace")
    return head


def _source_manifest(source: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    for current, dirs, files in os.walk(source, topdown=True, followlinks=False):
        current_path = Path(current)
        kept = []
        for name in sorted(dirs):
            child = current_path / name
            if name == ".git" and current_path != source:
                raise WorkspaceError(f"Nested Git repositories/submodules are not supported in Worker workspaces: {child}")
            if name == ".gitmodules":
                raise WorkspaceError(f"Git submodules are not supported in Worker workspaces: {child}")
            if _is_protected(name):
                continue
            info = child.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise WorkspaceError(f"Symlink or special directory entry is not allowed: {child}")
            kept.append(name)
        dirs[:] = kept
        for name in sorted(files):
            if name == ".git" and current_path != source:
                raise WorkspaceError(f"Nested Git metadata/submodules are not supported: {current_path / name}")
            if name == ".gitmodules":
                raise WorkspaceError(f"Git submodules are not supported in Worker workspaces: {current_path / name}")
            if _is_protected(name):
                continue
            path = current_path / name
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
                raise WorkspaceError(f"Symlink, hardlink or special file is not allowed: {path}")
            result[path.relative_to(source).as_posix()] = _hash_file(path)
    return result


def _source_executable_manifest(source: Path, file_manifest: dict[str, str]) -> dict[str, bool]:
    return {rel: bool((source / rel).stat().st_mode & 0o111) for rel in file_manifest}


def _copy_tree_filtered(source: Path, destination: Path) -> dict[str, str]:
    manifest: dict[str, str] = {}
    destination.mkdir(parents=True, exist_ok=False)
    os.chmod(destination, 0o2770)
    for current, dirs, files in os.walk(source, topdown=True, followlinks=False):
        current_path = Path(current)
        rel_dir = current_path.relative_to(source)
        kept_dirs = []
        for name in sorted(dirs):
            child = current_path / name
            if name == ".git" and current_path != source:
                raise WorkspaceError(f"Nested Git repositories/submodules are not supported in Worker workspaces: {child}")
            if name == ".gitmodules":
                raise WorkspaceError(f"Git submodules are not supported in Worker workspaces: {child}")
            if _is_protected(name):
                continue
            info = child.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise WorkspaceError(f"Symlink or special directory entry is not allowed: {child}")
            kept_dirs.append(name)
            target_dir = destination / rel_dir / name
            target_dir.mkdir(parents=True, exist_ok=True)
            os.chmod(target_dir, 0o2770)
        dirs[:] = kept_dirs
        for name in sorted(files):
            if name == ".git" and current_path != source:
                raise WorkspaceError(f"Nested Git metadata/submodules are not supported: {current_path / name}")
            if name == ".gitmodules":
                raise WorkspaceError(f"Git submodules are not supported in Worker workspaces: {current_path / name}")
            if _is_protected(name):
                continue
            src = current_path / name
            info = src.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode) or info.st_nlink > 1:
                raise WorkspaceError(f"Symlink, hardlink or special file is not allowed: {src}")
            rel = (rel_dir / name).as_posix()
            target = destination / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, target, follow_symlinks=False)
            os.chmod(target, _readonly_file_mode(target))
            manifest[rel] = _hash_file(target)
    return manifest


def _apply_scope_permissions(workspace: Path, scopes: tuple[str, ...]) -> None:
    # Everything is read-only first. Only directories/files within approved scopes
    # are group-writable; the importer still enforces the exact path allowlist.
    for current, dirs, files in os.walk(workspace, topdown=False, followlinks=False):
        for name in files:
            path = Path(current) / name
            if not path.is_symlink():
                os.chmod(path, _readonly_file_mode(path))
        for name in dirs:
            path = Path(current) / name
            if not path.is_symlink():
                os.chmod(path, 0o2550)
    for scope in scopes:
        target = workspace / scope
        if target.is_file():
            raise WorkspaceError(f"write_scope must contain directory roots, not individual files: {scope}")
        if not target.exists():
            parent = target.parent
            if not parent.is_dir():
                raise WorkspaceError(f"Cannot create scoped directory {scope}: parent directory does not exist")
            suffix = target.suffix.lower()
            if suffix in _FILE_LIKE_SUFFIXES:
                raise WorkspaceError(f"write_scope must name a directory, not a file-like path: {scope}")
            # Temporarily open the parent to create the directory, then close it
            # again. Worker receives write permission only inside the new scope.
            os.chmod(parent, 0o2770)
            target.mkdir(mode=0o2770)
            os.chmod(parent, 0o2550)
        if not target.is_dir() or target.is_symlink():
            raise WorkspaceError(f"write_scope target is not a safe directory: {scope}")
        for current, dirs, files in os.walk(target, followlinks=False):
            os.chmod(current, 0o2770)
            for name in files:
                p = Path(current) / name
                if not p.is_symlink():
                    os.chmod(p, _writable_file_mode(p))
            for name in dirs:
                p = Path(current) / name
                if not p.is_symlink():
                    os.chmod(p, 0o2770)


def initialize_workspace_git(workspace_path: str | Path, *, worker_writable: bool = True) -> str:
    """Initialize an isolated local repository and return its immutable base commit."""
    workspace = Path(workspace_path).resolve(strict=True)
    try:
        subprocess.run(["git", "init", "--quiet", "--template=", str(workspace)], check=True,
                       capture_output=True, text=True, timeout=20, env=_git_env())
        subprocess.run(["git", "-C", str(workspace), "config", "user.name", "CSASF Worker"],
                       check=True, capture_output=True, text=True, timeout=10, env=_git_env())
        subprocess.run(["git", "-C", str(workspace), "config", "user.email", "csasf-worker@localhost"],
                       check=True, capture_output=True, text=True, timeout=10, env=_git_env())
        subprocess.run(["git", "-C", str(workspace), "add", "--force", "--all"],
                       check=True, capture_output=True, text=True, timeout=60, env=_git_env())
        subprocess.run(["git", "-C", str(workspace), "-c", "commit.gpgsign=false",
                        "-c", "core.hooksPath=/dev/null", "commit", "--allow-empty", "--quiet",
                        "-m", "CSASF disposable workspace base"],
                       check=True, capture_output=True, text=True, timeout=60, env=_git_env())
        base = subprocess.run(["git", "-C", str(workspace), "rev-parse", "HEAD"],
                              check=True, capture_output=True, text=True, timeout=10, env=_git_env()).stdout.strip()
        git_dir = workspace / ".git"
        for current, dirs, files in os.walk(git_dir, topdown=False):
            for name in files:
                path = Path(current) / name
                if not path.is_symlink():
                    os.chmod(path, 0o660 if worker_writable else 0o440)
            for name in dirs:
                path = Path(current) / name
                if not path.is_symlink():
                    os.chmod(path, 0o2770 if worker_writable else 0o2550)
        os.chmod(git_dir, 0o2770 if worker_writable else 0o2550)
        return base
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkspaceError(f"Could not initialize isolated workspace Git repository: {exc}") from exc


def _git(cwd: Path, args: list[str], timeout: int = 30) -> str:
    try:
        result = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null",
                                 "-c", "core.attributesFile=/dev/null", "-C", str(cwd), *args],
                                check=True, capture_output=True, text=True, timeout=timeout, env=_git_env())
        return result.stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        detail = getattr(exc, "stderr", "")
        raise WorkspaceError(f"Git operation failed ({' '.join(args[:3])}): {str(detail or exc)[:1000]}") from exc


def _git_config_optional(cwd: Path, key: str) -> str:
    try:
        result = subprocess.run(["git", "-C", str(cwd), "config", "--local", "--get", key],
                                capture_output=True, text=True, timeout=10, env=_git_env())
        return result.stdout.strip() if result.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def _validate_workspace_git(workspace: Path) -> None:
    git_dir = workspace / ".git"
    if git_dir.is_symlink() or not git_dir.is_dir():
        raise WorkspaceError("Worker workspace Git metadata is missing or replaced")
    if _git(workspace, ["rev-parse", "--show-toplevel"]) != str(workspace):
        raise WorkspaceError("Worker workspace Git root does not match its workspace directory")
    branch = _git(workspace, ["symbolic-ref", "-q", "HEAD"])
    refs = _git(workspace, ["for-each-ref", "--format=%(refname)"]).splitlines()
    if not branch.startswith("refs/heads/") or refs != [branch]:
        raise WorkspaceError("Worker workspace must contain only its current branch ref; extra refs or detached HEAD are not allowed")
    common_dir = Path(_git(workspace, ["rev-parse", "--git-common-dir"]))
    if not common_dir.is_absolute():
        common_dir = (workspace / common_dir).resolve()
    else:
        common_dir = common_dir.resolve()
    if common_dir != git_dir.resolve():
        raise WorkspaceError("Worker Git repository must not use a shared or external common directory")
    for forbidden in (git_dir / "commondir", git_dir / "shallow", git_dir / "info" / "grafts",
                      git_dir / "objects" / "info" / "alternates",
                      git_dir / "objects" / "info" / "http-alternates"):
        if forbidden.exists() or forbidden.is_symlink():
            raise WorkspaceError(f"Worker Git metadata contains a forbidden external-history feature: {forbidden.name}")
    replace_refs = git_dir / "refs" / "replace"
    if replace_refs.is_symlink() or (replace_refs.exists() and any(replace_refs.rglob("*"))):
        raise WorkspaceError("Worker Git replace refs are not allowed")
    for current, dirs, files in os.walk(git_dir, followlinks=False):
        for name in dirs + files:
            path = Path(current) / name
            info = path.lstat()
            if (stat.S_ISLNK(info.st_mode)
                    or (stat.S_ISREG(info.st_mode) and info.st_nlink > 1)
                    or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode))):
                raise WorkspaceError(f"Worker Git metadata contains a linked or special file: {path.relative_to(git_dir)}")


def _workspace_tree_entry(workspace: Path, revision: str, rel: str) -> tuple[str, str] | None:
    try:
        result = subprocess.run(["git", "-C", str(workspace), "ls-tree", "-z", revision, "--", rel],
                                check=True, capture_output=True, timeout=20, env=_git_env())
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkspaceError(f"Could not inspect Worker commit tree for {rel}: {exc}") from exc
    if not result.stdout:
        return None
    records = [item for item in result.stdout.split(b"\0") if item]
    exact = []
    for record in records:
        try:
            metadata, path_bytes = record.split(b"\t", 1)
            mode, kind, object_id = metadata.decode("ascii").split()
            if os.fsdecode(path_bytes) == rel:
                exact.append((mode, kind, object_id))
        except (ValueError, UnicodeDecodeError):
            continue
    if len(exact) != 1 or exact[0][1] != "blob":
        return None
    return exact[0][0], exact[0][2]


def _validate_workspace_commit_matches_files(workspace: Path, head: str, changes: list[str]) -> None:
    for rel in changes:
        path = workspace / rel
        entry = _workspace_tree_entry(workspace, head, rel)
        if path.exists():
            if path.is_symlink() or not path.is_file() or entry is None:
                raise WorkspaceError(f"Worker commit tree does not contain the changed regular file: {rel}")
            blob = _git(workspace, ["hash-object", "--no-filters", "--", rel])
            if blob != entry[1]:
                raise WorkspaceError(f"Worker commit blob differs from the current workspace file: {rel}")
            committed_exec = entry[0] == "100755"
            workspace_exec = bool(path.stat().st_mode & 0o110)
            if committed_exec != workspace_exec:
                raise WorkspaceError(f"Worker commit executable mode differs from the workspace: {rel}")
        elif entry is not None:
            raise WorkspaceError(f"Worker commit still contains a file deleted from the workspace: {rel}")


def create_worker_bundle(manifest: dict, workspace_path: str | Path,
                         artifact_dir: str | Path, artifact_name: str) -> dict | None:
    """Preserve the isolated Worker base and commit chain as a local Git bundle."""
    workspace = Path(workspace_path).resolve(strict=True)
    changes = enforce_changed_paths(manifest, workspace)
    if not changes:
        return None
    _validate_workspace_git(workspace)
    base = manifest.get("workspace_git_base")
    head = _git(workspace, ["rev-parse", "HEAD"])
    branch = _git(workspace, ["symbolic-ref", "-q", "HEAD"])
    if not base or head == base:
        raise WorkspaceError("Worker bundle requires a committed change after the workspace base")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", artifact_name):
        raise WorkspaceError("Invalid Worker bundle artifact name")
    destination_dir = Path(artifact_dir).resolve()
    destination_dir.mkdir(parents=True, exist_ok=True)
    fd, temp_name = tempfile.mkstemp(prefix=".worker-bundle-", suffix=".bundle", dir=destination_dir)
    os.close(fd)
    os.unlink(temp_name)
    temp_path = Path(temp_name)
    destination = destination_dir / f"{artifact_name}.bundle"
    try:
        _git(workspace, ["bundle", "create", str(temp_path), "--all"], timeout=120)
        if not temp_path.is_file() or temp_path.stat().st_size > 128 * 1024 * 1024:
            raise WorkspaceError("Worker Git bundle is missing or exceeds the 128 MiB artifact limit")
        _git(workspace, ["bundle", "verify", str(temp_path)], timeout=60)
        bundle_refs = _git(workspace, ["bundle", "list-heads", str(temp_path)]).splitlines()
        if set(bundle_refs) != {f"{head} {branch}", f"{head} HEAD"}:
            raise WorkspaceError("Worker bundle refs changed during capture or contain unexpected refs")
        _git(workspace, ["merge-base", "--is-ancestor", base, head])
        digest = _hash_file(temp_path)
        os.chmod(temp_path, 0o400)
        os.replace(temp_path, destination)
        os.chmod(destination, 0o400)
        return {"filename": destination.name,
                "sha256": digest, "size_bytes": destination.stat().st_size,
                "base_commit": base, "worker_head": head, "changed_paths": changes}
    except Exception:
        temp_path.unlink(missing_ok=True)
        raise


def _validate_snapshot_scope(manifest: dict, snapshot: Path, changes: list[str]) -> tuple[str, ...]:
    scopes = validate_write_scope(manifest.get("write_scope", []))
    if manifest.get("read_only") and changes:
        raise WorkspaceError("Read-only Worker bundle contains changes")
    for rel in changes:
        if any(_is_protected(part) for part in PurePosixPath(rel).parts):
            raise WorkspaceError(f"Worker bundle changes a protected path: {rel}")
        if not any(rel == scope or rel.startswith(scope + "/") for scope in scopes):
            raise WorkspaceError(f"Worker bundle changes a path outside approved write_scope: {rel}")
    for scope in scopes:
        target = snapshot / scope
        if target.is_symlink() or not target.is_dir():
            raise WorkspaceError(f"Approved write_scope directory was removed or replaced: {scope}")
    return scopes


def _clone_worker_bundle(bundle_path: Path, destination: Path) -> Path:
    try:
        subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "clone", "--template=",
                        "--no-hardlinks", "--no-checkout", str(bundle_path), str(destination)],
                       check=True, capture_output=True, text=True, timeout=120, env=_git_env())
        branch = _git(destination, ["symbolic-ref", "-q", "HEAD"])
        if not branch.startswith("refs/heads/"):
            raise WorkspaceError("Worker bundle has no attached local branch")
        _git(destination, ["remote", "remove", "origin"])
        _git(destination, ["checkout", "--quiet", branch.removeprefix("refs/heads/")])
        _validate_workspace_git(destination)
        if _git(destination, ["status", "--porcelain", "--untracked-files=all"]):
            raise WorkspaceError("Cloned Worker bundle is not a clean committed snapshot")
        return destination
    except WorkspaceError:
        raise
    except (OSError, subprocess.SubprocessError) as exc:
        raise WorkspaceError(f"Could not materialize immutable Worker Git bundle: {getattr(exc, 'stderr', '') or exc}") from exc



def inspect_worker_bundle_for_review(store, manifest: dict, canonical_project: str | Path, *,
                                     worker_bundle_path: str | Path, worker_bundle_sha256: str,
                                     worker_bundle_head: str, expected_changed_paths: Iterable[str],
                                     verification_profile: Iterable[str] | None = None,
                                     verification_required: bool = False,
                                     verification_task: str = "") -> dict:
    """Validate a preserved Worker bundle and produce bounded evidence for independent review.

    This is deliberately read-only with respect to the canonical project. The importer
    repeats all mechanical checks and runtime verification immediately before commit.
    """
    bundle = Path(worker_bundle_path)
    if bundle.is_symlink() or not bundle.is_file() or bundle.stat().st_nlink > 1:
        raise WorkspaceError("Worker review requires a regular, non-linked Git bundle")
    if bundle.stat().st_size > 128 * 1024 * 1024 or _hash_file(bundle) != worker_bundle_sha256:
        raise WorkspaceError("Worker bundle size or SHA-256 validation failed before review")
    canonical = Path(canonical_project).resolve(strict=True)
    base_commit = manifest.get("canonical_git_base")
    workspace_base = manifest.get("workspace_git_base")
    if not base_commit or not workspace_base:
        raise WorkspaceError("Worker review requires captured canonical and workspace Git bases")
    if _git(canonical, ["rev-parse", "--show-toplevel"]) != str(canonical):
        raise WorkspaceError("Canonical project is not the Git repository root")
    if _git(canonical, ["rev-parse", "HEAD"]) != base_commit:
        raise WorkspaceError("Canonical Git HEAD changed after Worker execution; review is stale")
    if _git(canonical, ["status", "--porcelain", "--untracked-files=all"]):
        raise WorkspaceError("Canonical Git checkout is dirty; review is blocked")
    temp_root = Path(tempfile.mkdtemp(prefix="csasf-worker-review-", dir=store.home))
    try:
        snapshot = _clone_worker_bundle(bundle, temp_root / "snapshot")
        head = _git(snapshot, ["rev-parse", "HEAD"])
        if head != worker_bundle_head:
            raise WorkspaceError("Worker bundle HEAD does not match session metadata")
        _git(snapshot, ["cat-file", "-e", f"{workspace_base}^{{commit}}"])
        changes = changed_paths(manifest, snapshot)
        if sorted(set(expected_changed_paths)) != changes:
            raise WorkspaceError("Worker bundle changed-path set does not match the Control Plane session record")
        if not changes:
            raise WorkspaceError("No changed files exist to review")
        _validate_snapshot_scope(manifest, snapshot, changes)
        _validate_workspace_git(snapshot)
        if _git(snapshot, ["status", "--porcelain", "--untracked-files=all"]):
            raise WorkspaceError("Worker bundle snapshot is not clean")
        chain = _git(snapshot, ["rev-list", "--reverse", f"{workspace_base}..{head}"]).splitlines()
        if not chain:
            raise WorkspaceError("Worker bundle has no commit after its workspace base")
        previous = workspace_base
        committed_paths: set[str] = set()
        from .git_compliance import _trailers
        for commit in chain:
            parents = _git(snapshot, ["rev-list", "--parents", "-n", "1", commit]).split()
            if len(parents) != 2 or parents[1] != previous:
                raise WorkspaceError("Worker history is not a linear chain from the workspace base")
            message = _git(snapshot, ["show", "-s", "--format=%B", commit])
            signed, assisted = _trailers(message)
            if len(signed) != 1 or not signed[0] or assisted != ["LLM"]:
                raise WorkspaceError("Worker commit trailers failed validation")
            committed_paths.update(_git(snapshot, ["diff-tree", "--no-commit-id", "--name-only", "-r", commit]).splitlines())
            previous = commit
        if committed_paths != set(changes):
            raise WorkspaceError("Worker commit paths do not match independently computed bundle changes")
        _validate_workspace_commit_matches_files(snapshot, head, changes)
        diff = _git(snapshot, ["diff", "--binary", f"{workspace_base}..{head}"])
        if len(diff.encode("utf-8")) > 1_500_000:
            raise WorkspaceError("Worker diff exceeds the 1.5 MiB independent-review limit")
        runtime: dict = {"status": "not_required"}
        profile = list(verification_profile or [])
        if profile:
            from .worker_execution import WorkerExecutor
            result = WorkerExecutor._default_sandbox().run(snapshot, profile, task=verification_task)
            if not isinstance(result, dict) or result.get("status") != "passed" or result.get("returncode") != 0:
                detail = result.get("stderr", "") if isinstance(result, dict) else "invalid sandbox result"
                raise WorkspaceError(f"Isolated runtime verification failed before review: {str(detail)[-2000:]}")
            runtime = {key: result.get(key) for key in (
                "status", "returncode", "command", "duration_seconds", "stdout", "stderr",
                "patch_sha256", "patch_bytes", "isolation", "created_at") if key in result}
            runtime["profile_sha256"] = hashlib.sha256(
                json.dumps(profile, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            runtime["worker_bundle_sha256"] = worker_bundle_sha256
            runtime["verification_task"] = verification_task
        elif verification_required:
            raise WorkspaceError("Executable task type requires an operator-configured runtime verification profile")
        return {"worker_head": head, "base_commit": base_commit, "workspace_base": workspace_base,
                "changed_paths": changes, "commit_chain": chain, "diff": diff,
                "worker_bundle_sha256": worker_bundle_sha256, "runtime_verification": runtime,
                "runtime_profile_sha256": runtime.get("profile_sha256")}
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


def import_workspace_changes(store, manifest: dict, workspace_path: str | Path | None,
                             canonical_project: str | Path, *, approved: bool = False,
                             worker_bundle_path: str | Path | None = None,
                             worker_bundle_sha256: str | None = None,
                             worker_bundle_head: str | None = None,
                             expected_changed_paths: Iterable[str] | None = None,
                             verification_profile: Sequence[str] | None = None,
                             verification_required: bool = False,
                             verification_task: str = "") -> dict:
    """Import only the committed tree from a preserved Worker bundle.

    Live Worker workspaces are used only to create a bundle when one was not
    already preserved. The canonical importer clones the immutable bundle into
    a Control Plane-owned snapshot, validates it, and imports from that snapshot.
    """
    if approved is not True:
        raise WorkspaceError("Canonical import requires explicit user approval")
    if manifest.get("read_only"):
        raise WorkspaceError("Read-only Worker sessions cannot be imported")
    canonical = Path(canonical_project).resolve(strict=True)
    if Path(manifest.get("canonical_project", "")).resolve() != canonical:
        raise WorkspaceError("Workspace manifest does not belong to this canonical project")
    workspace: Path | None = None
    if workspace_path:
        candidate = Path(workspace_path)
        if candidate.is_symlink():
            raise WorkspaceError("Worker workspace root cannot be a symlink")
        workspace = candidate.resolve(strict=True)
        if manifest.get("workspace_path") and Path(manifest["workspace_path"]).resolve() != workspace:
            raise WorkspaceError("Workspace manifest path identity mismatch")
    if not manifest.get("canonical_git_base"):
        raise WorkspaceError("Canonical project has no captured Git HEAD; initialize local Git and create a new workspace")
    if _git(canonical, ["rev-parse", "--show-toplevel"]) != str(canonical):
        raise WorkspaceError("Canonical project directory must be the Git repository root")

    temp_root = Path(tempfile.mkdtemp(prefix="csasf-worker-import-", dir=store.home))
    temporary_bundle_dir: Path | None = None
    snapshot: Path | None = None
    worktree: Path | None = None
    try:
        if worker_bundle_path is None:
            if workspace is None:
                raise WorkspaceError("A preserved Worker Git bundle is required when the live workspace is unavailable")
            temporary_bundle_dir = temp_root / "bundle"
            temporary_bundle_dir.mkdir(mode=0o700)
            bundle_info = create_worker_bundle(manifest, workspace, temporary_bundle_dir, "worker")
            if bundle_info is None:
                return {"status": "no_changes", "changed_paths": [], "commit": None}
            bundle_path = temporary_bundle_dir / bundle_info["filename"]
            worker_bundle_head = bundle_info["worker_head"]
            worker_bundle_sha256 = bundle_info["sha256"]
        else:
            bundle_candidate = Path(worker_bundle_path)
            if bundle_candidate.is_symlink():
                raise WorkspaceError("Preserved Worker Git bundle cannot be a symlink")
            bundle_path = bundle_candidate.resolve(strict=True)
            if not bundle_path.is_file() or bundle_path.stat().st_nlink > 1:
                raise WorkspaceError("Preserved Worker Git bundle must be a regular, non-linked file")
            if bundle_path.stat().st_size > 128 * 1024 * 1024:
                raise WorkspaceError("Preserved Worker Git bundle exceeds the 128 MiB limit")
            if worker_bundle_sha256 and _hash_file(bundle_path) != worker_bundle_sha256:
                raise WorkspaceError("Preserved Worker Git bundle SHA-256 does not match session metadata")

        snapshot = temp_root / "worker-snapshot"
        _clone_worker_bundle(bundle_path, snapshot)
        worker_head = _git(snapshot, ["rev-parse", "HEAD"])
        if worker_bundle_head and worker_head != worker_bundle_head:
            raise WorkspaceError("Worker bundle HEAD does not match preserved session metadata")
        workspace_base = manifest.get("workspace_git_base")
        if not workspace_base:
            raise WorkspaceError("Workspace Git base commit is missing")
        try:
            _git(snapshot, ["cat-file", "-e", f"{workspace_base}^{{commit}}"])
        except WorkspaceError as exc:
            raise WorkspaceError("Worker bundle does not contain the immutable workspace base commit") from exc

        changes = changed_paths(manifest, snapshot)
        if expected_changed_paths is not None and sorted(set(expected_changed_paths)) != changes:
            raise WorkspaceError("Preserved Worker bundle changed-path set does not match the Control Plane session record")
        if not changes:
            return {"status": "no_changes", "changed_paths": [], "commit": None}
        scopes = _validate_snapshot_scope(manifest, snapshot, changes)
        base_commit = manifest["canonical_git_base"]
        if _git(canonical, ["rev-parse", "HEAD"]) != base_commit:
            raise WorkspaceError("Canonical Git HEAD changed after Worker workspace creation; rebase/replan required")
        if _git(canonical, ["status", "--porcelain", "--untracked-files=all"]):
            raise WorkspaceError("Canonical Git checkout is dirty; refusing to import over local changes")
        filters = subprocess.run(["git", "-C", str(canonical), "config", "--local", "--get-regexp", r"^filter\."],
                                 capture_output=True, text=True, timeout=10, env=_git_env())
        if filters.returncode == 0 and filters.stdout.strip():
            raise WorkspaceError("Canonical Git repository has configured external filter drivers; refusing privileged import")
        if filters.returncode not in {0, 1}:
            raise WorkspaceError("Could not validate canonical Git filter configuration")
        for rel in changes:
            source_hash = manifest.get("base_manifest", {}).get(rel)
            canonical_file = canonical / rel
            cursor = canonical
            for part in PurePosixPath(rel).parts:
                cursor = cursor / part
                if cursor.is_symlink():
                    raise WorkspaceError(f"Canonical target contains a symlink: {rel}")
            current_hash = _hash_file(canonical_file) if canonical_file.is_file() else None
            if current_hash != source_hash:
                raise WorkspaceError(f"Canonical file changed since workspace creation: {rel}")
            if not any(rel == scope or rel.startswith(scope + "/") for scope in scopes):
                raise WorkspaceError(f"Changed path is outside approved write_scope: {rel}")

        _validate_workspace_git(snapshot)
        if _git(snapshot, ["status", "--porcelain", "--untracked-files=all"]):
            raise WorkspaceError("Worker bundle snapshot contains uncommitted or untracked changes")
        commit_chain = _git(snapshot, ["rev-list", "--reverse", f"{workspace_base}..{worker_head}"]).splitlines()
        if not commit_chain:
            raise WorkspaceError("Worker bundle contains changed files but no Worker commit")
        previous = workspace_base
        committed_paths: set[str] = set()
        from .git_compliance import _trailers
        for commit in commit_chain:
            parents = _git(snapshot, ["rev-list", "--parents", "-n", "1", commit]).split()
            if len(parents) != 2 or parents[1] != previous:
                raise WorkspaceError("Worker history must be a linear sequence directly based on the immutable workspace base")
            message_for_commit = _git(snapshot, ["show", "-s", "--format=%B", commit])
            signed, assisted = _trailers(message_for_commit)
            if len(signed) != 1 or not signed[0] or assisted != ["LLM"]:
                raise WorkspaceError("Every Worker commit must end with exactly one Signed-off-by and one Assisted-by: LLM trailer")
            committed_paths.update(_git(snapshot, ["diff-tree", "--no-commit-id", "--name-only", "-r", commit]).splitlines())
            previous = commit
        if committed_paths != set(changes):
            raise WorkspaceError("Worker commit file set does not match the independently computed bundle changes")
        _validate_workspace_commit_matches_files(snapshot, worker_head, changes)
        runtime_verification: dict[str, Any] = {"status": "not_required"}
        if verification_profile:
            try:
                from .worker_execution import WorkerExecutor
                sandbox = WorkerExecutor._default_sandbox()
                result = sandbox.run(snapshot, verification_profile, task=verification_task)
            except Exception as exc:
                raise WorkspaceError(f"Isolated runtime verification could not run: {exc}") from exc
            if not isinstance(result, dict) or result.get("status") != "passed" or result.get("returncode") != 0:
                details = result.get("stderr", "") if isinstance(result, dict) else "invalid sandbox result"
                raise WorkspaceError(f"Isolated runtime verification failed: {str(details)[-2000:]}")
            runtime_verification = {key: result.get(key) for key in (
                "status", "returncode", "command", "duration_seconds", "stdout", "stderr",
                "patch_sha256", "patch_bytes", "isolation", "created_at") if key in result}
            runtime_verification["profile_sha256"] = hashlib.sha256(
                json.dumps(list(verification_profile), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            runtime_verification["worker_bundle_sha256"] = _hash_file(bundle_path)
            runtime_verification["verification_task"] = verification_task
        elif verification_required:
            raise WorkspaceError("Executable task type requires an operator-configured isolated runtime verification profile")

        with store._lock.acquire():
            if (_git(canonical, ["rev-parse", "HEAD"]) != base_commit
                    or _git(canonical, ["status", "--porcelain", "--untracked-files=all"])):
                raise WorkspaceError("Canonical checkout changed while waiting for the integration lock")
            worktree = Path(tempfile.mkdtemp(prefix="csasf-import-", dir=store.home)) / "repo"
            worktree.parent.mkdir(parents=True, exist_ok=True)
            try:
                _git(canonical, ["worktree", "add", "--quiet", "--detach", str(worktree), base_commit], timeout=60)
                for rel in changes:
                    src = snapshot / rel
                    dst = worktree / rel
                    if src.exists():
                        if src.is_symlink() or not src.is_file():
                            raise WorkspaceError(f"Only regular file changes are currently supported: {rel}")
                        existed = dst.is_file()
                        previous_mode = dst.stat().st_mode if existed else 0o644
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(src, dst, follow_symlinks=False)
                        worker_executable = bool(src.stat().st_mode & 0o110)
                        permission_bits = previous_mode & 0o666 if existed else 0o644
                        os.chmod(dst, permission_bits | (0o111 if worker_executable else 0))
                    elif dst.exists():
                        if dst.is_symlink() or not dst.is_file():
                            raise WorkspaceError(f"Only regular file deletions are currently supported: {rel}")
                        dst.unlink()
                _git(worktree, ["add", "--all", "--", *changes], timeout=60)
                worker_subject = _git(snapshot, ["show", "-s", "--format=%s", worker_head])
                author_name = (os.getenv("CSASF_GIT_AUTHOR_NAME", "").strip()
                               or _git_config_optional(canonical, "user.name") or "CSASF Control Plane")
                author_email = (os.getenv("CSASF_GIT_AUTHOR_EMAIL", "").strip()
                                or _git_config_optional(canonical, "user.email") or "csasf@localhost")
                if (not author_name or any(ord(ch) < 32 or ch in "<>" for ch in author_name)
                        or not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+", author_email)):
                    raise WorkspaceError("Canonical integration requires a valid CSASF_GIT_AUTHOR_NAME/EMAIL identity")
                worker_subject = re.sub(r"[\x00-\x1f\x7f]", " ", worker_subject).strip()[:160] or "Worker update"
                integration_message = (f"CSASF import: {worker_subject}\n\n"
                                       f"Imported from isolated Worker commit {worker_head[:12]}.\n\n"
                                       f"Signed-off-by: {author_name} <{author_email}>\nAssisted-by: LLM\n")
                subprocess.run(["git", "-C", str(worktree), "-c", f"user.name={author_name}",
                                "-c", f"user.email={author_email}", "-c", "commit.gpgsign=false",
                                "-c", "core.hooksPath=/dev/null", "commit", "--quiet", "-m", integration_message],
                               check=True, capture_output=True, text=True, timeout=60, env=_git_env())
                integrated_commit = _git(worktree, ["rev-parse", "HEAD"])
                _git(canonical, ["merge", "--ff-only", integrated_commit], timeout=60)
                return {"status": "imported", "changed_paths": changes,
                        "worker_commit": worker_head, "worker_commits": commit_chain,
                        "integrated_commit": integrated_commit, "base_commit": base_commit,
                        "worker_bundle_sha256": _hash_file(bundle_path),
                        "runtime_verification": runtime_verification}
            except (OSError, subprocess.SubprocessError) as exc:
                raise WorkspaceError(f"Canonical Git integration failed: {getattr(exc, 'stderr', '') or exc}") from exc
            finally:
                try:
                    subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-C", str(canonical),
                                    "worktree", "remove", "--force", str(worktree)],
                                   capture_output=True, text=True, timeout=30, env=_git_env())
                except Exception:
                    pass
                shutil.rmtree(worktree.parent, ignore_errors=True)
    finally:
        shutil.rmtree(temp_root, ignore_errors=True)


def create_task_workspace(project_root: str | Path, workspace_root: str | Path,
                          project_id: str, task_id: str, step_id: str,
                          write_scope: Iterable[str], *, read_only: bool = False,
                          require_canonical_git: bool = False) -> dict:
    source = Path(project_root).resolve(strict=True)
    root = Path(workspace_root).resolve()
    if not source.is_dir():
        raise WorkspaceError("Canonical project root is not a directory")
    if source == root or source in root.parents or root in source.parents:
        raise WorkspaceError("Workspace root must be separate from canonical project root")
    canonical_git_base = _canonical_git_snapshot(source, required=require_canonical_git and not read_only)
    scopes = () if read_only else validate_write_scope(write_scope)
    if not read_only and not scopes:
        raise WorkspaceError("A writable Worker workspace requires a non-empty approved write_scope")
    if not re.fullmatch(r"TASK-[A-F0-9]{8}", task_id or "") or not re.fullmatch(r"STEP-[0-9]{2}", step_id or ""):
        raise WorkspaceError("Invalid task or step identity")
    try:
        root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise WorkspaceError(f"Could not access dedicated Worker workspace root: {exc}") from exc
    workspace_id = "ws_" + uuid.uuid4().hex[:16]
    workspace = root / workspace_id
    try:
        base_manifest = _copy_tree_filtered(source, workspace)
        if _source_manifest(source) != base_manifest:
            raise WorkspaceError("Canonical project changed while the disposable workspace was being copied")
        base_executable = _source_executable_manifest(source, base_manifest)
        if _canonical_git_snapshot(source, required=require_canonical_git and not read_only) != canonical_git_base:
            raise WorkspaceError("Canonical Git HEAD changed while the disposable workspace was being copied")
        _apply_scope_permissions(workspace, scopes)
    except Exception:
        shutil.rmtree(workspace, ignore_errors=True)
        raise
    # The workspace root itself is never writable by the Worker. Only scoped
    # subdirectories and the private workspace .git metadata are group-writable.
    os.chmod(workspace, 0o2550)
    try:
        workspace_git_base = initialize_workspace_git(workspace, worker_writable=not read_only)
        marker = root / f"{workspace_id}.marker"
        marker.write_text("read_only=true\n" if read_only else "read_only=false\n", encoding="ascii")
        os.chmod(marker, 0o440)
        os.chmod(workspace, 0o2550)
    except Exception:
        shutil.rmtree(workspace, ignore_errors=True)
        (root / f"{workspace_id}.marker").unlink(missing_ok=True)
        raise
    manifest = {
        "schema_version": "1.0", "workspace_id": workspace_id,
        "project_id": project_id, "task_id": task_id, "step_id": step_id,
        "canonical_project": str(source), "workspace_path": str(workspace),
        "write_scope": list(scopes), "read_only": bool(read_only),
        "canonical_git_base": canonical_git_base,
        "workspace_git_base": workspace_git_base,
        "base_manifest": base_manifest, "base_executable": base_executable,
    }
    manifest_path = root / f"{workspace_id}.manifest.json"
    try:
        manifest_path.write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        os.chmod(manifest_path, 0o400)
    except OSError as exc:
        shutil.rmtree(workspace, ignore_errors=True)
        (root / f"{workspace_id}.marker").unlink(missing_ok=True)
        raise WorkspaceError(f"Could not persist Control Plane workspace manifest: {exc}") from exc
    return manifest


def seal_workspace(workspace_path: str | Path) -> None:
    """Remove Worker write permission after process completion; Control Plane retains ownership."""
    candidate = Path(workspace_path)
    if candidate.is_symlink():
        raise WorkspaceError("Worker workspace root cannot be a symlink")
    workspace = candidate.resolve(strict=True)
    for current, dirs, files in os.walk(workspace, topdown=False, followlinks=False):
        for name in files:
            path = Path(current) / name
            if path.is_symlink():
                raise WorkspaceError(f"Cannot seal workspace containing symlink: {path.relative_to(workspace)}")
            os.chmod(path, _readonly_file_mode(path))
        for name in dirs:
            path = Path(current) / name
            if path.is_symlink():
                raise WorkspaceError(f"Cannot seal workspace containing symlink: {path.relative_to(workspace)}")
            os.chmod(path, 0o2550)
    os.chmod(workspace, 0o2550)


def unseal_workspace(manifest: dict, workspace_path: str | Path) -> None:
    """Reopen only the originally authorized write scope for a controlled resume."""
    candidate = Path(workspace_path)
    if candidate.is_symlink():
        raise WorkspaceError("Worker workspace root cannot be a symlink")
    workspace = candidate.resolve(strict=True)
    if manifest.get("read_only"):
        raise WorkspaceError("Read-only workspace cannot be made writable")
    scopes = validate_write_scope(manifest.get("write_scope", []))
    _apply_scope_permissions(workspace, scopes)
    git_dir = workspace / ".git"
    if git_dir.is_symlink() or not git_dir.is_dir():
        raise WorkspaceError("Workspace Git metadata is missing or unsafe")
    for current, dirs, files in os.walk(git_dir, topdown=False, followlinks=False):
        for name in files:
            path = Path(current) / name
            if path.is_symlink():
                raise WorkspaceError("Workspace Git metadata contains a symlink")
            os.chmod(path, 0o660)
        for name in dirs:
            path = Path(current) / name
            if path.is_symlink():
                raise WorkspaceError("Workspace Git metadata contains a symlink")
            os.chmod(path, 0o2770)
    os.chmod(git_dir, 0o2770)
    os.chmod(workspace, 0o2550)


def changed_paths(manifest: dict, workspace_path: str | Path) -> list[str]:
    """Return changed/new/deleted paths against the Control Plane base manifest."""
    candidate = Path(workspace_path)
    if candidate.is_symlink():
        raise WorkspaceError("Worker workspace root cannot be a symlink")
    workspace = candidate.resolve(strict=True)
    base = manifest.get("base_manifest")
    if not isinstance(base, dict):
        raise WorkspaceError("Workspace base manifest is missing")
    current: dict[str, str] = {}
    current_executable: dict[str, bool] = {}
    for current_dir, dirs, files in os.walk(workspace, followlinks=False):
        if Path(current_dir) == workspace and ".git" in dirs:
            git_dir = workspace / ".git"
            if git_dir.is_symlink() or not git_dir.is_dir():
                raise WorkspaceError("Workspace Git metadata was replaced by a symlink or non-directory")
            dirs.remove(".git")
        for name in dirs:
            path = Path(current_dir) / name
            if path.is_symlink():
                raise WorkspaceError(f"Worker created a symlink: {path.relative_to(workspace)}")
        for name in files:
            path = Path(current_dir) / name
            info = path.lstat()
            if not stat.S_ISREG(info.st_mode) or path.is_symlink() or info.st_nlink > 1:
                raise WorkspaceError(f"Worker created a special or linked file: {path.relative_to(workspace)}")
            rel = path.relative_to(workspace).as_posix()
            current[rel] = _hash_file(path)
            current_executable[rel] = bool(info.st_mode & 0o110)
    base_executable = manifest.get("base_executable", {})
    return sorted(path for path in set(base) | set(current)
                  if base.get(path) != current.get(path)
                  or bool(base_executable.get(path, False)) != bool(current_executable.get(path, False)))


def enforce_changed_paths(manifest: dict, workspace_path: str | Path) -> list[str]:
    workspace = Path(workspace_path).resolve(strict=True)
    marker = workspace.parent / f"{workspace.name}.marker"
    expected_marker = "read_only=true\n" if manifest.get("read_only") else "read_only=false\n"
    try:
        marker_valid = (not marker.is_symlink() and marker.is_file()
                        and marker.read_text(encoding="ascii") == expected_marker)
    except (OSError, UnicodeError):
        marker_valid = False
    if not marker_valid:
        raise WorkspaceError("Control Plane workspace marker is missing or has been altered")
    changes = changed_paths(manifest, workspace)
    scopes = tuple(manifest.get("write_scope") or ())
    if manifest.get("read_only") and changes:
        raise WorkspaceError("Read-only Worker workspace was modified")
    unauthorized = [path for path in changes if not any(path == scope or path.startswith(scope + "/")
                                                        for scope in scopes)]
    if unauthorized:
        raise WorkspaceError("Worker changed paths outside approved write_scope: " + ", ".join(unauthorized[:20]))
    for path in changes:
        if any(_is_protected(part) for part in PurePosixPath(path).parts):
            raise WorkspaceError(f"Worker changed protected path: {path}")
    return changes
