"""Git compliance checks and hook installer for CSASF.

The local hooks provide early feedback. Strict enforcement requires a server-side
pre-receive hook or hosting-provider branch protection; local hooks are bypassable.
"""
from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

ZERO_SHA_RE = re.compile(r"^0+$")
TRAILER_RE = re.compile(r"^(Signed-off-by|Assisted-by):\s*(.*?)\s*$")


class GitComplianceError(RuntimeError):
    pass


@dataclass(frozen=True)
class GitPolicy:
    author_name: str
    author_email: str
    require_gpg: bool = False

    @classmethod
    def from_env(cls) -> "GitPolicy":
        return cls(
            author_name=os.getenv("CSASF_GIT_AUTHOR_NAME", "").strip(),
            author_email=os.getenv("CSASF_GIT_AUTHOR_EMAIL", "").strip(),
            require_gpg=os.getenv("CSASF_GIT_REQUIRE_GPG", "false").lower() in {"1", "true", "yes"},
        )

    def validate(self) -> None:
        if (not self.author_name or any(ord(ch) < 32 or ch in "<>" for ch in self.author_name)
                or not re.fullmatch(r"[^@\s<>]+@[^@\s<>]+", self.author_email)):
            raise GitComplianceError(
                "Set valid CSASF_GIT_AUTHOR_NAME and CSASF_GIT_AUTHOR_EMAIL before enabling Git compliance"
            )


def _git(repo: Path, *args: str, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess:
    try:
        result = subprocess.run(
            ["git", *args], cwd=repo, input=input_text, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
            timeout=30,
        )
    except FileNotFoundError as exc:
        raise GitComplianceError("Git executable was not found") from exc
    except subprocess.TimeoutExpired as exc:
        raise GitComplianceError("Git command timed out") from exc
    if check and result.returncode != 0:
        detail = result.stderr.strip() or result.stdout.strip() or f"exit {result.returncode}"
        raise GitComplianceError(f"git {' '.join(args)} failed: {detail}")
    return result


def repository_root(repo: Path) -> Path:
    repo = repo.expanduser().resolve()
    result = _git(repo, "rev-parse", "--show-toplevel")
    return Path(result.stdout.strip()).resolve()


def _commit_data(repo: Path, revision: str) -> tuple[str, str, str]:
    if not re.fullmatch(r"(?:HEAD(?:~[0-9]+)?|[0-9a-fA-F]{7,64})", revision):
        raise GitComplianceError("Invalid commit revision")
    raw = _git(repo, "show", "-s", "--format=%an%x00%ae%x00%B", revision).stdout
    parts = raw.split("\x00", 2)
    if len(parts) != 3:
        raise GitComplianceError(f"Cannot read commit metadata: {revision}")
    return parts[0].strip(), parts[1].strip(), parts[2].rstrip("\n")


def _trailers(message: str) -> tuple[list[str], list[str]]:
    """Read only the final contiguous trailer block, not examples in the body."""
    signed: list[str] = []
    assisted: list[str] = []
    lines = message.rstrip().splitlines()
    block: list[re.Match[str]] = []
    for line in reversed(lines):
        match = TRAILER_RE.match(line.strip())
        if match:
            block.append(match)
            continue
        if not line.strip() and block:
            break
        if line[:1].isspace() and block:
            continue
        break
    for match in block:
        if match.group(1) == "Signed-off-by":
            signed.append(match.group(2).strip())
        elif match.group(1) == "Assisted-by":
            assisted.append(match.group(2).strip())
    return signed, assisted


def validate_commit(repo: Path, revision: str, policy: GitPolicy | None = None) -> dict:
    policy = policy or GitPolicy.from_env()
    policy.validate()
    author_name, author_email, message = _commit_data(repo, revision)
    if (author_name, author_email) != (policy.author_name, policy.author_email):
        raise GitComplianceError(
            f"Commit {revision[:12]} author mismatch: got {author_name} <{author_email}>; "
            f"expected {policy.author_name} <{policy.author_email}>"
        )
    signed, assisted = _trailers(message)
    expected_signed = f"{policy.author_name} <{policy.author_email}>"
    expected_assisted = "LLM"
    if len(signed) != 1 or signed[0] != expected_signed:
        raise GitComplianceError(
            f"Commit {revision[:12]} must contain exactly one Signed-off-by: {expected_signed}"
        )
    if len(assisted) != 1 or assisted[0] != expected_assisted:
        raise GitComplianceError(
            f"Commit {revision[:12]} must contain exactly one Assisted-by: {expected_assisted}"
        )
    if policy.require_gpg:
        _git(repo, "verify-commit", revision)
    return {
        "commit": revision,
        "author": f"{author_name} <{author_email}>",
        "signed_off_by": signed[0],
        "assisted_by": assisted[0],
        "gpg_verified": policy.require_gpg,
        "compliant": True,
    }


def commits_between(repo: Path, old_sha: str, new_sha: str) -> list[str]:
    if ZERO_SHA_RE.fullmatch(old_sha):
        revs = _git(repo, "rev-list", new_sha).stdout
    else:
        revs = _git(repo, "rev-list", f"{old_sha}..{new_sha}").stdout
    return [line.strip() for line in revs.splitlines() if line.strip()]


def validate_range(repo: Path, old_sha: str, new_sha: str, policy: GitPolicy | None = None) -> dict:
    if ZERO_SHA_RE.fullmatch(new_sha):
        return {"checked": 0, "commits": [], "compliant": True, "deletion": True}
    commits = commits_between(repo, old_sha, new_sha)
    checked = [validate_commit(repo, rev, policy) for rev in commits]
    return {"checked": len(checked), "commits": checked, "compliant": True, "deletion": False}


def validate_push_input(repo: Path, stdin_text: str, policy: GitPolicy | None = None, *, server_side: bool = False) -> dict:
    updates = []
    for line in stdin_text.splitlines():
        fields = line.split()
        if not fields:
            continue
        if server_side:
            if len(fields) != 3:
                raise GitComplianceError("Malformed pre-receive update line")
            old_sha, new_sha, ref_name = fields
            result = validate_range(repo, old_sha, new_sha, policy)
            updates.append({"ref": ref_name, **result})
        else:
            if len(fields) != 4:
                raise GitComplianceError("Malformed pre-push update line")
            local_ref, local_sha, remote_ref, remote_sha = fields
            result = validate_range(repo, remote_sha, local_sha, policy)
            updates.append({"local_ref": local_ref, "remote_ref": remote_ref, **result})
    return {"updates": updates, "checked": sum(x["checked"] for x in updates), "compliant": True}


def _hook_script(hook_name: str) -> str:
    python = shlex.quote(sys.executable)
    module = "csasf.git_compliance"
    if hook_name == "commit-msg":
        return f"#!/bin/sh\nexec {python} -m {module} hook commit-msg \"$1\"\n"
    if hook_name == "pre-push":
        return f"#!/bin/sh\nexec {python} -m {module} hook pre-push\n"
    if hook_name == "pre-receive":
        return f"#!/bin/sh\nexec {python} -m {module} hook pre-receive\n"
    raise GitComplianceError(f"Unsupported hook: {hook_name}")


def install_local_hooks(repo: Path, policy: GitPolicy | None = None) -> dict:
    (policy or GitPolicy.from_env()).validate()
    root = repository_root(repo)
    configured_hooks = _git(root, "config", "--local", "core.hooksPath", check=False).stdout.strip()
    if configured_hooks and configured_hooks != ".csasf-hooks":
        raise GitComplianceError(
            f"Repository already uses custom core.hooksPath={configured_hooks!r}; refusing to replace it"
        )
    hooks_dir = root / ".csasf-hooks"
    hooks_dir.mkdir(mode=0o700, exist_ok=True)
    installed = []
    for name in ("commit-msg", "pre-push"):
        path = hooks_dir / name
        expected = _hook_script(name)
        if path.exists():
            if path.read_text(encoding="utf-8") == expected:
                installed.append(name)
                continue
            backup = path.with_name(path.name + ".pre-csasf")
            if backup.exists():
                raise GitComplianceError(f"Existing {name} hook and backup both exist; refusing to overwrite")
            path.replace(backup)
        path.write_text(expected, encoding="utf-8", newline="\n")
        path.chmod(0o700)
        installed.append(name)
    _git(root, "config", "--local", "core.hooksPath", ".csasf-hooks")
    return {"repository": str(root), "hooks_dir": str(hooks_dir), "installed": installed,
            "enforcement": "client-side; bypassable; configure server-side enforcement for strict policy"}


def install_server_hook(bare_repo: Path, policy: GitPolicy | None = None) -> dict:
    """Install a server-side pre-receive hook in a self-hosted bare repository."""
    (policy or GitPolicy.from_env()).validate()
    bare_repo = bare_repo.expanduser().resolve()
    is_bare = _git(bare_repo, "rev-parse", "--is-bare-repository").stdout.strip()
    if is_bare != "true":
        raise GitComplianceError("Server hook target must be a bare Git repository")
    hooks_dir = bare_repo / "hooks"
    hooks_dir.mkdir(parents=True, exist_ok=True)
    path = hooks_dir / "pre-receive"
    expected = _hook_script("pre-receive")
    if path.exists():
        if path.read_text(encoding="utf-8") == expected:
            return {"bare_repository": str(bare_repo), "hook": str(path),
                    "enforcement": "server-side for pushes received by this bare repository"}
        backup = hooks_dir / "pre-receive.pre-csasf"
        if backup.exists():
            raise GitComplianceError("Existing pre-receive hook and backup both exist; refusing to overwrite")
        path.replace(backup)
    path.write_text(expected, encoding="utf-8", newline="\n")
    path.chmod(0o700)
    return {"bare_repository": str(bare_repo), "hook": str(path),
            "enforcement": "server-side for pushes received by this bare repository"}


def validate_message_file(repo: Path, message_file: Path, policy: GitPolicy | None = None) -> dict:
    policy = policy or GitPolicy.from_env()
    policy.validate()
    # Validate configured Git identity before the commit is created.
    name = _git(repo, "config", "user.name", check=False).stdout.strip()
    email = _git(repo, "config", "user.email", check=False).stdout.strip()
    if (name, email) != (policy.author_name, policy.author_email):
        raise GitComplianceError(
            f"Git user.name/user.email must be {policy.author_name} <{policy.author_email}>"
        )
    message = message_file.read_text(encoding="utf-8")
    signed, assisted = _trailers(message)
    expected_signed = f"{policy.author_name} <{policy.author_email}>"
    expected_assisted = "LLM"
    if len(signed) != 1 or signed[0] != expected_signed:
        raise GitComplianceError(f"Commit message requires exactly one Signed-off-by: {expected_signed}")
    if len(assisted) != 1 or assisted[0] != expected_assisted:
        raise GitComplianceError(f"Commit message requires exactly one Assisted-by: {expected_assisted}")
    return {"compliant": True, "signed_off_by": signed[0], "assisted_by": assisted[0]}


def repository_status(repo: Path, policy: GitPolicy | None = None) -> dict:
    policy = policy or GitPolicy.from_env()
    root = repository_root(repo)
    branch = _git(root, "branch", "--show-current", check=False).stdout.strip()
    head = _git(root, "rev-parse", "HEAD", check=False).stdout.strip()
    hooks_path = _git(root, "config", "--local", "core.hooksPath", check=False).stdout.strip()
    configured = bool(policy.author_name and policy.author_email)
    return {"repository": str(root), "branch": branch or None, "head": head or None,
            "policy_configured": configured, "hooks_path": hooks_path or None,
            "local_hooks_installed": hooks_path == ".csasf-hooks",
            "gpg_required": policy.require_gpg,
            "enforcement_scope": "local hooks are bypassable; strict enforcement requires server-side hook or branch protection"}


def _hook_main(args: list[str]) -> int:
    if not args:
        raise GitComplianceError("Missing hook name")
    hook = args[0]
    cwd = Path.cwd()
    if hook == "commit-msg":
        if len(args) != 2:
            raise GitComplianceError("commit-msg hook expects message file")
        validate_message_file(repository_root(cwd), Path(args[1]).resolve())
        return 0
    if hook == "pre-push":
        data = sys.stdin.read()
        validate_push_input(repository_root(cwd), data, server_side=False)
        return 0
    if hook == "pre-receive":
        data = sys.stdin.read()
        validate_push_input(cwd.resolve(), data, server_side=True)
        return 0
    raise GitComplianceError(f"Unknown hook: {hook}")


def main(argv: Iterable[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CSASF Git compliance")
    sub = parser.add_subparsers(dest="command", required=True)
    install = sub.add_parser("install-hooks")
    install.add_argument("--repo", default=".")
    check = sub.add_parser("check-commit")
    check.add_argument("revision", nargs="?", default="HEAD")
    check.add_argument("--repo", default=".")
    check_range = sub.add_parser("check-range")
    check_range.add_argument("old_sha")
    check_range.add_argument("new_sha")
    check_range.add_argument("--repo", default=".")
    server = sub.add_parser("install-server-hook")
    server.add_argument("--repo", required=True)
    hook = sub.add_parser("hook")
    hook.add_argument("hook_args", nargs=argparse.REMAINDER)
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        if args.command == "install-hooks":
            result = install_local_hooks(Path(args.repo))
        elif args.command == "check-commit":
            result = validate_commit(repository_root(Path(args.repo)), args.revision)
        elif args.command == "check-range":
            result = validate_range(repository_root(Path(args.repo)), args.old_sha, args.new_sha)
        elif args.command == "install-server-hook":
            result = install_server_hook(Path(args.repo))
        else:
            return _hook_main(args.hook_args)
        print(result)
        return 0
    except GitComplianceError as exc:
        print(f"CSASF Git Compliance: BLOCKED: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
