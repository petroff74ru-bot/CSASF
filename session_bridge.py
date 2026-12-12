"""Managed agent process sessions with file-backed metadata and JSONL transcripts.

The bridge intentionally does not pretend it can reattach to arbitrary OS pipes after
restart. Resume is supported only through an explicitly configured agent CLI resume
command. Processes are launched without a shell and with a minimal environment.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import hashlib
import os
from pathlib import Path
import signal
import subprocess
import threading
from typing import Any

from .storage import SESSION_ID_RE


class SessionBridgeError(RuntimeError):
    pass


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class SessionBridge:
    def __init__(self, store, command: list[str] | None = None,
                 resume_command: list[str] | None = None, shutdown_grace: float = 5.0,
                 max_output_bytes: int = 10_000_000, agent_launcher: str | None = None,
                 require_agent_isolation: bool = True, workspaces_root: str | os.PathLike[str] | None = None):
        self.store = store
        self.command = command or []
        self.resume_command = resume_command or []
        self.shutdown_grace = max(0.1, float(shutdown_grace))
        self.max_output_bytes = max(1024, int(max_output_bytes))
        self.agent_launcher = agent_launcher
        self.require_agent_isolation = bool(require_agent_isolation)
        self.workspaces_root = Path(workspaces_root).resolve() if workspaces_root else (self.store.home / "worker-workspaces").resolve()
        self._processes: dict[str, subprocess.Popen] = {}
        self._lock = threading.RLock()

    @staticmethod
    def _process_identity(pid: int | None) -> str | None:
        """Return an OS-backed PID generation token where the platform exposes one.

        Linux combines boot_id and /proc starttime, preventing PID-reuse confusion.
        Windows uses process creation FILETIME. Unsupported platforms return None;
        callers must not treat a bare PID as a verified identity.
        """
        if not isinstance(pid, int) or pid <= 0:
            return None
        if os.name == "posix" and Path("/proc").is_dir():
            try:
                boot_id = Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
                stat = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
                # comm is parenthesized and may itself contain spaces or ')'.
                fields = stat[stat.rfind(")") + 2:].split()
                start_ticks = fields[19]  # field 22 in proc_pid_stat
                return f"linux:{boot_id}:{start_ticks}"
            except (OSError, IndexError, ValueError):
                return None
        if os.name == "nt":
            try:
                import ctypes
                from ctypes import wintypes
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
                kernel32.OpenProcess.restype = wintypes.HANDLE
                kernel32.GetProcessTimes.argtypes = [wintypes.HANDLE,
                    ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME),
                    ctypes.POINTER(wintypes.FILETIME), ctypes.POINTER(wintypes.FILETIME)]
                kernel32.GetProcessTimes.restype = wintypes.BOOL
                kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
                kernel32.CloseHandle.restype = wintypes.BOOL
                PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
                handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
                if not handle:
                    return None
                creation = wintypes.FILETIME()
                exit_time = wintypes.FILETIME()
                kernel_time = wintypes.FILETIME()
                user_time = wintypes.FILETIME()
                try:
                    ok = kernel32.GetProcessTimes(handle, ctypes.byref(creation),
                                                  ctypes.byref(exit_time), ctypes.byref(kernel_time),
                                                  ctypes.byref(user_time))
                    if not ok:
                        return None
                    ticks = (creation.dwHighDateTime << 32) | creation.dwLowDateTime
                    return f"windows:{ticks}"
                finally:
                    kernel32.CloseHandle(handle)
            except (AttributeError, OSError, ValueError):
                return None
        return None

    @classmethod
    def _identity_matches(cls, pid: int | None, expected: str | None) -> bool | None:
        if not expected or not isinstance(pid, int) or pid <= 0:
            return None
        actual = cls._process_identity(pid)
        if actual is None:
            return False
        return actual == expected

    @staticmethod
    def _render(template: list[str], values: dict[str, str]) -> list[str]:
        if not template or not all(isinstance(x, str) and x for x in template):
            raise SessionBridgeError("Agent command is not configured as a non-empty argv list")
        rendered = []
        for item in template:
            for key, value in values.items():
                item = item.replace("{" + key + "}", value)
            rendered.append(item)
        return rendered

    def _metadata_path(self, session_id: str) -> Path:
        if not isinstance(session_id, str) or not SESSION_ID_RE.fullmatch(session_id):
            raise FileNotFoundError("Invalid session id")
        path = self.store.sessions_dir / f"{session_id}.json"
        if not path.is_file():
            raise FileNotFoundError(session_id)
        return path

    def _read_meta(self, session_id: str) -> dict:
        path = self._metadata_path(session_id)
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("session_id") != session_id:
            raise SessionBridgeError("Session metadata identity mismatch")
        return data

    def _write_meta(self, meta: dict) -> None:
        path = self._metadata_path(meta["session_id"])
        self.store._atomic_write(path, json.dumps(meta, ensure_ascii=False, indent=2) + "\n")

    def _resolve_worker_bundle_path(self, relative_path: str) -> Path:
        if not isinstance(relative_path, str) or not relative_path:
            raise SessionBridgeError("Worker bundle path is missing")
        rel = Path(relative_path)
        if rel.is_absolute() or any(part in {"", ".", ".."} for part in rel.parts):
            raise SessionBridgeError("Worker bundle path is not a safe relative path")
        root = self.store.home.resolve(strict=True)
        candidate = root / rel
        cursor = root
        for part in rel.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise SessionBridgeError("Worker bundle path contains a symbolic link")
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise SessionBridgeError(f"Worker bundle is unavailable: {exc}") from exc
        if not resolved.is_relative_to(root) or not resolved.is_file() or resolved.stat().st_nlink > 1:
            raise SessionBridgeError("Worker bundle must be a regular file inside the CSASF state directory")
        return resolved

    def _preserve_worker_bundle(self, meta: dict) -> dict | None:
        from .task_workspace import create_worker_bundle
        bundle = create_worker_bundle(
            meta["workspace_manifest"], meta["workspace_path"],
            self.store.sessions_dir / meta["project_id"] / "worker-artifacts", meta["session_id"])
        if bundle:
            bundle["relative_path"] = (self.store.sessions_dir / meta["project_id"]
                                       / "worker-artifacts" / bundle.pop("filename")).relative_to(self.store.home).as_posix()
            meta["worker_bundle"] = bundle
            self._write_meta(meta)
        return bundle

    def _event(self, meta: dict, kind: str, **data: Any) -> None:
        self.store.append_event(meta["project_id"], meta["session_id"],
                                {"type": kind, "timestamp": _now(), **data})

    def _pump(self, session_id: str, proc: subprocess.Popen) -> None:
        output_bytes = 0
        truncation_recorded = False
        pending = bytearray()
        discard_long_line = False
        leader_exited = threading.Event()

        def reap_leader_and_stop_children() -> None:
            try:
                proc.wait()
            finally:
                leader_exited.set()
            # SessionBridge launches each CLI in a new process group. When the
            # leader exits, terminate same-group descendants so inherited pipes
            # cannot keep the transcript pump open indefinitely.
            if os.name == "posix" and proc.pid:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                except OSError:
                    pass

        reaper = threading.Thread(target=reap_leader_and_stop_children, daemon=True,
                                  name=f"csasf-session-reaper-{session_id}")
        reaper.start()

        def record_line(raw: bytes) -> None:
            try:
                meta = self._read_meta(session_id)
                message = raw.decode("utf-8", errors="replace").rstrip("\r")
                self._event(meta, "agent_output", stream="stdout", message=message[:12000])
            except (OSError, ValueError, SessionBridgeError):
                pass

        try:
            assert proc.stdout is not None
            while True:
                chunk = proc.stdout.read(65536)
                if not chunk:
                    break
                output_bytes += len(chunk)
                if output_bytes > self.max_output_bytes:
                    if not truncation_recorded:
                        try:
                            meta = self._read_meta(session_id)
                            self._event(meta, "agent_output_truncated", max_output_bytes=self.max_output_bytes)
                        except (OSError, ValueError, SessionBridgeError):
                            pass
                        truncation_recorded = True
                    pending.clear()
                    continue
                if discard_long_line:
                    newline_at = chunk.find(b"\n")
                    if newline_at < 0:
                        continue
                    chunk = chunk[newline_at + 1:]
                    discard_long_line = False
                pending.extend(chunk)
                while b"\n" in pending:
                    line, _, remainder = pending.partition(b"\n")
                    pending = bytearray(remainder)
                    record_line(bytes(line[:12000]))
                if len(pending) > 12000:
                    record_line(bytes(pending[:12000]) + b" [line truncated]")
                    pending.clear()
                    discard_long_line = True
            if pending and not truncation_recorded:
                record_line(bytes(pending[:12000]))
        finally:
            if not leader_exited.wait(timeout=1):
                try:
                    proc.terminate()
                except OSError:
                    pass
                if not leader_exited.wait(timeout=1):
                    try:
                        proc.kill()
                    except OSError:
                        pass
                    leader_exited.wait(timeout=1)
            reaper.join(timeout=1)
            code = proc.returncode
            with self._lock:
                self._processes.pop(session_id, None)
            try:
                meta = self._read_meta(session_id)
                workspace_validation = {"status": "not_run"}
                if meta.get("workspace_path"):
                    try:
                        from .task_workspace import seal_workspace
                        seal_workspace(meta["workspace_path"])
                    except Exception as seal_error:
                        code = 126
                        meta["workspace_seal_error"] = str(seal_error)[:2000]
                if meta.get("workspace_manifest") and meta.get("workspace_path"):
                    changes: list[str] = []
                    try:
                        from .task_workspace import enforce_changed_paths
                        changes = enforce_changed_paths(meta["workspace_manifest"], meta["workspace_path"])
                        workspace_validation = {"status": "passed", "changed_paths": changes}
                        if changes and meta.get("task_id"):
                            self._preserve_worker_bundle(meta)
                    except Exception as validation_error:
                        workspace_validation = {"status": "failed", "error": str(validation_error)[:2000],
                                                "changed_paths": changes}
                        if code == 0:
                            code = 126
                        meta["workspace_validation_error"] = workspace_validation["error"]
                meta["workspace_validation"] = workspace_validation
                meta["status"] = "stopped" if meta.get("stop_requested") else ("completed" if code == 0 else "failed")
                meta["exit_code"] = code
                meta["pid"] = None
                meta["finished_at"] = _now()
                meta["updated_at"] = _now()
                with self.store._lock.acquire():
                    self._write_meta(meta)
                self._event(meta, "process_finished", exit_code=code,
                            workspace_validation=workspace_validation)
                final_status = meta["status"]
                if final_status == "completed":
                    log_entry = (f"**Результат:** Session Bridge завершил сессию `{session_id}` успешно "
                                 f"(exit code {code}).\n\n**Следующий шаг:** проверить результат и определить дальнейшую работу.")
                elif final_status == "stopped":
                    log_entry = (f"**Результат:** сессия `{session_id}` остановлена пользователем "
                                 f"(exit code {code}).\n\n**Следующий шаг:** при необходимости возобновить сессию через настроенный CLI resume.")
                else:
                    detail = meta.get("workspace_validation_error") or "изучить transcript и устранить причину сбоя"
                    log_entry = (f"**Результат:** сессия `{session_id}` завершилась с ошибкой "
                                 f"(exit code {code}); проверка рабочей области: {detail}.\n\n"
                                 "**Следующий шаг:** устранить нарушение границ или причину сбоя; изменения не импортированы.")
                try:
                    self.store.append_session_log(meta["project_id"], log_entry)
                except Exception as log_exc:
                    self._event(meta, "session_log_write_failed", error=str(log_exc)[:500])
            except (OSError, ValueError, SessionBridgeError, FileNotFoundError):
                pass

    def _launch(self, meta: dict, argv: list[str], prompt: str = "") -> dict:
        def record_start_failure(message: str) -> None:
            if meta.get("workspace_path"):
                try:
                    from .task_workspace import seal_workspace
                    seal_workspace(meta["workspace_path"])
                except Exception:
                    pass
            meta["status"] = "failed"
            meta["pid"] = None
            meta["updated_at"] = _now()
            meta["finished_at"] = _now()
            meta["start_error"] = message[:1000]
            with self.store._lock.acquire():
                self._write_meta(meta)
            self._event(meta, "process_start_failed", error=message[:1000])

        root = Path(meta.get("workspace_path") or "").resolve(strict=True)
        if not root.is_dir():
            raise SessionBridgeError("Worker workspace is missing; canonical project directories are never passed to CLI Workers")
        env = {k: v for k, v in os.environ.items() if k in {
            "PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE",
            "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "TMPDIR"}}
        env["CSASF_SESSION_ID"] = meta["session_id"]
        env["CSASF_PROJECT_ID"] = meta["project_id"]
        env["CSASF_TRANSCRIPT"] = str((self.store.home / meta["transcript"]).resolve())
        try:
            from .worker_execution_adapter import WorkerExecutionAdapter, WorkerLaunchError
            proc, execution_identity = WorkerExecutionAdapter.launch_cli(
                argv, project_dir=root, launcher=self.agent_launcher,
                require_isolation=self.require_agent_isolation, env=env,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                start_new_session=(os.name != "nt"))
        except (OSError, ValueError, WorkerLaunchError) as exc:
            record_start_failure(str(exc))
            raise SessionBridgeError(f"Could not start isolated Worker: {exc}") from exc
        with self._lock:
            self._processes[meta["session_id"]] = proc
        meta["status"] = "active"
        meta["pid"] = proc.pid
        meta["process_identity"] = self._process_identity(proc.pid)
        meta["process_identity_verified"] = meta["process_identity"] is not None
        meta["command_name"] = Path(argv[0]).name
        meta["execution_identity"] = execution_identity
        meta["started_at"] = _now()
        meta["updated_at"] = _now()
        meta.pop("finished_at", None)
        meta["resume_supported"] = bool(self.resume_command)
        with self.store._lock.acquire():
            self._write_meta(meta)
        self._event(meta, "process_started", pid=proc.pid, command=Path(argv[0]).name)
        threading.Thread(target=self._pump, args=(meta["session_id"], proc), daemon=True,
                         name=f"csasf-session-{meta['session_id']}").start()
        if prompt:
            self.send_input(meta["session_id"], prompt + "\n")
        return self.status(meta["session_id"])

    def start(self, project_id: str, prompt: str = "", task_id: str | None = None,
              step_id: str | None = None) -> dict:
        if not self.command:
            raise SessionBridgeError("CSASF_AGENT_COMMAND is not configured")
        meta = self.store.create_session(project_id)
        from .task_workspace import create_task_workspace, WorkspaceError
        try:
            if task_id is None and step_id is not None:
                raise SessionBridgeError("step_id requires task_id")
            if task_id is not None:
                if step_id is None:
                    raise SessionBridgeError("Task-bound Worker sessions require step_id")
                plan_record = self.store.get_task_plan(project_id, task_id)
                if plan_record.get("status") != "approved":
                    raise SessionBridgeError("Task plan must be approved before starting a Worker session")
                approval = plan_record.get("approval") or {}
                if (approval.get("revision") != plan_record.get("revision")
                        or approval.get("task_version") != plan_record.get("task_version")):
                    raise SessionBridgeError("Task plan approval binding is missing or stale")
                from .rulebooks import load_rulebooks
                current_rulebooks = load_rulebooks(self.store, project_id)
                if (plan_record.get("rulebooks", {}).get("global_sha256") != current_rulebooks["global"]["sha256"]
                        or plan_record.get("rulebooks", {}).get("project_sha256") != current_rulebooks["project"]["sha256"]):
                    raise SessionBridgeError("Rulebook changed after plan approval; re-plan and approve before Worker launch")
                subtask = next((x for x in plan_record.get("plan", {}).get("subtasks", [])
                               if x.get("step_id") == step_id), None)
                if subtask is None:
                    raise SessionBridgeError("step_id is not present in the approved task plan")
                if plan_record.get("task_version") != self.store.get_task_lifecycle(project_id, task_id).get("version"):
                    raise SessionBridgeError("Task changed after plan approval; re-plan and approve before Worker launch")
                workspace_manifest = create_task_workspace(
                    self.store.project_dir(project_id), self.workspaces_root, project_id, task_id,
                    step_id, subtask.get("write_scope", []), require_canonical_git=True)
            else:
                # Legacy free-form sessions are retained as read-only snapshots, never
                # as writable access to the canonical project.
                workspace_manifest = create_task_workspace(
                    self.store.project_dir(project_id), self.workspaces_root, project_id,
                    "TASK-00000000", "STEP-00", [], read_only=True)
            meta.update({"task_id": task_id, "step_id": step_id,
                         "task_type": subtask.get("task_type", "other") if task_id is not None else "other",
                         "workspace_path": workspace_manifest["workspace_path"],
                         "workspace_id": workspace_manifest["workspace_id"],
                         "workspace_manifest": workspace_manifest})
            with self.store._lock.acquire():
                self._write_meta(meta)
        except SessionBridgeError:
            self.store.update_session_status(project_id, meta["session_id"], "failed")
            raise
        except Exception as exc:
            self.store.update_session_status(project_id, meta["session_id"], "failed")
            raise SessionBridgeError(f"Could not prepare task-scoped Worker workspace: {exc}") from exc
        try:
            self.store.append_session_log(project_id,
                f"**Цель:** запуск Agent CLI через Session Bridge; запрос: {prompt[:6000] or 'не задан'}.\n\n"
                "**Исходное состояние:** проект проверен; создана новая сессия и transcript.\n\n"
                "**План:** запустить CLI в пределах настроенной границы привилегий; записывать вывод в transcript; "
                "зафиксировать итог и следующий шаг после завершения.")
        except Exception:
            try:
                from .task_workspace import seal_workspace
                seal_workspace(meta["workspace_path"])
            except Exception:
                pass
            self.store.update_session_status(project_id, meta["session_id"], "failed")
            raise
        worker_prompt = prompt
        if task_id is not None:
            worker_prompt = (prompt.rstrip() + "\n\n" if prompt.strip() else "") + (
                "CSASF WORKSPACE CONTRACT: Work only in the supplied disposable workspace. "
                "Do not attempt to access canonical project paths, Rulebooks, Backlog, Memory, Session Log, "
                "State Store, credentials, or external network. Make changes only within the approved write_scope. "
                "Before finishing, commit the result as a linear sequence based on the existing workspace base commit. "
                "Every commit message must contain the trailers `Signed-off-by: CSASF Worker <worker@localhost>` "
                "and `Assisted-by: LLM`. Do not amend, rebase, or merge the base commit. Leave the workspace clean."
            )
        argv = self._render(self.command, {"project_dir": meta["workspace_path"],
                                           "session_id": meta["session_id"], "prompt": worker_prompt})
        self._event(meta, "session_created", prompt=prompt[:2000])
        try:
            return self._launch(meta, argv, worker_prompt if "{prompt}" not in " ".join(self.command) else "")
        except Exception as exc:
            try:
                self.store.append_session_log(project_id,
                    f"**Результат:** запуск сессии `{meta['session_id']}` не выполнен: {str(exc)[:1000]}.\n\n"
                    "**Следующий шаг:** проверить конфигурацию Agent CLI и границу привилегий.")
            except Exception:
                pass
            raise

    def review(self, session_id: str, gateway_factory) -> dict:
        """Run independent ReviewPanel against the immutable CLI Worker bundle."""
        meta = self._read_meta(session_id)
        if meta.get("status") != "completed" or meta.get("workspace_validation", {}).get("status") != "passed":
            raise SessionBridgeError("Independent review requires a completed session with passed workspace validation")
        if not meta.get("task_id") or not meta.get("step_id"):
            raise SessionBridgeError("Read-only or unbound sessions cannot enter canonical import review")
        changed_paths = meta.get("workspace_validation", {}).get("changed_paths", [])
        if not changed_paths:
            raise SessionBridgeError("Session has no changed files; independent import review is not applicable")
        plan_record = self.store.get_task_plan(meta["project_id"], meta["task_id"])
        approval = plan_record.get("approval") or {}
        if (plan_record.get("status") != "approved"
                or approval.get("revision") != plan_record.get("revision")
                or approval.get("task_version") != plan_record.get("task_version")):
            raise SessionBridgeError("Independent review requires the current approved task plan")
        lifecycle = self.store.get_task_lifecycle(meta["project_id"], meta["task_id"])
        if lifecycle.get("version") != plan_record.get("task_version"):
            raise SessionBridgeError("Task version changed after Worker execution; review is blocked")
        subtask = next((x for x in plan_record.get("plan", {}).get("subtasks", [])
                        if x.get("step_id") == meta["step_id"]), None)
        if subtask is None or subtask.get("task_type") != meta.get("task_type"):
            raise SessionBridgeError("Worker session no longer matches an approved task step")
        from .rulebooks import load_rulebooks, RulebookError
        try:
            rules = load_rulebooks(self.store, meta["project_id"])
        except RulebookError as exc:
            raise SessionBridgeError(f"Rulebook is unavailable; independent review is blocked: {exc}") from exc
        if (plan_record.get("rulebooks", {}).get("global_sha256") != rules["global"]["sha256"]
                or plan_record.get("rulebooks", {}).get("project_sha256") != rules["project"]["sha256"]):
            raise SessionBridgeError("Rulebook changed after Worker execution; independent review is blocked")
        if not meta.get("worker_bundle"):
            try:
                self._preserve_worker_bundle(meta)
            except Exception as exc:
                raise SessionBridgeError(f"Could not preserve Worker bundle for review: {exc}") from exc
        bundle_info = meta.get("worker_bundle") or {}
        try:
            bundle_path = self._resolve_worker_bundle_path(bundle_info.get("relative_path", ""))
            with bundle_path.open("rb") as handle:
                digest = hashlib.file_digest(handle, "sha256").hexdigest()
        except OSError as exc:
            raise SessionBridgeError(f"Worker bundle is unavailable for independent review: {exc}") from exc
        if (digest != bundle_info.get("sha256")
                or bundle_info.get("base_commit") != meta.get("workspace_manifest", {}).get("workspace_git_base")
                or bundle_info.get("changed_paths") != sorted(set(changed_paths))):
            raise SessionBridgeError("Worker bundle identity or changed-path binding is invalid")
        task_type = subtask.get("task_type")
        verification_required = task_type in {"code", "test", "mechanical"}
        try:
            from .worker_execution import WorkerExecutor
            profiles = WorkerExecutor._load_verification_profiles(None)
        except Exception as exc:
            raise SessionBridgeError(f"Worker runtime verification configuration is invalid: {exc}") from exc
        profile = profiles.get(task_type)
        if verification_required and not profile:
            raise SessionBridgeError(f"Runtime verification profile for {task_type} is not configured; review is blocked")
        from .task_workspace import inspect_worker_bundle_for_review, WorkspaceError
        try:
            evidence = inspect_worker_bundle_for_review(
                self.store, meta["workspace_manifest"], self.store.project_dir(meta["project_id"]),
                worker_bundle_path=bundle_path, worker_bundle_sha256=bundle_info["sha256"],
                worker_bundle_head=bundle_info["worker_head"], expected_changed_paths=changed_paths,
                verification_profile=profile, verification_required=verification_required,
                verification_task=f"{meta['task_id']} / {meta['step_id']} / {task_type}")
            from .review_panel import ReviewPanel
            record = ReviewPanel(self.store, gateway_factory).review_cli_session(meta, plan_record, evidence)
        except (WorkspaceError, OSError, ValueError, RuntimeError) as exc:
            raise SessionBridgeError(f"Independent CLI review failed closed: {exc}") from exc
        record_bytes = json.dumps(record, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        runtime = evidence.get("runtime_verification", {})
        meta["runtime_verification"] = runtime
        meta["session_review"] = {
            "session_review_id": record["session_review_id"],
            "record_sha256": hashlib.sha256(record_bytes).hexdigest(),
            "worker_bundle_sha256": bundle_info["sha256"],
            "plan_revision": plan_record["revision"],
            "task_version": plan_record["task_version"],
            "runtime_verification_sha256": record["runtime_verification_sha256"],
            "verdict": record["verdict"],
        }
        meta["updated_at"] = _now()
        with self.store._lock.acquire():
            self._write_meta(meta)
        self._event(meta, "independent_session_review_completed", review_id=record["session_review_id"],
                    verdict=record["verdict"], worker_bundle_sha256=bundle_info["sha256"])
        return record

    def integrate(self, session_id: str, *, approved: bool = False) -> dict:
        if approved is not True:
            raise SessionBridgeError("Canonical import requires explicit user approval")
        meta = self._read_meta(session_id)
        if meta.get("status") != "completed" or meta.get("workspace_validation", {}).get("status") != "passed":
            raise SessionBridgeError("Only a completed session with a passed workspace boundary check can be integrated")
        if not meta.get("workspace_path") and not meta.get("worker_bundle"):
            raise SessionBridgeError("Session has neither a live Worker workspace nor a preserved Worker Git bundle")
        if not meta.get("task_id") or not meta.get("step_id"):
            raise SessionBridgeError("Read-only or unbound sessions cannot be integrated")
        plan_record = self.store.get_task_plan(meta["project_id"], meta["task_id"])
        if plan_record.get("status") != "approved":
            raise SessionBridgeError("The task plan is no longer approved")
        approval = plan_record.get("approval") or {}
        if (approval.get("revision") != plan_record.get("revision")
                or approval.get("task_version") != plan_record.get("task_version")):
            raise SessionBridgeError("Task plan approval binding is missing or stale")
        lifecycle = self.store.get_task_lifecycle(meta["project_id"], meta["task_id"])
        if lifecycle.get("version") != plan_record.get("task_version"):
            raise SessionBridgeError("Task version changed after plan approval; integration is blocked")
        subtask = next((x for x in plan_record.get("plan", {}).get("subtasks", [])
                        if x.get("step_id") == meta["step_id"]), None)
        if subtask is None:
            raise SessionBridgeError("The integrated step is no longer present in the approved task plan")
        task_type = subtask.get("task_type")
        if task_type not in {"code", "test", "research", "analysis", "document", "design", "mechanical", "other"}:
            raise SessionBridgeError("Approved task step has no valid task_type; replan required")
        if task_type != meta.get("task_type", "other"):
            raise SessionBridgeError("Approved task type changed after Worker execution; replan required")
        has_changes = bool(meta.get("workspace_validation", {}).get("changed_paths"))
        verification_required = has_changes and task_type in {"code", "test", "mechanical"}
        try:
            from .worker_execution import WorkerExecutor
            verification_profiles = WorkerExecutor._load_verification_profiles(None)
        except Exception as exc:
            raise SessionBridgeError(f"Worker runtime verification configuration is invalid: {exc}") from exc
        verification_profile = verification_profiles.get(task_type)
        if verification_required and not verification_profile:
            raise SessionBridgeError(
                f"Runtime verification profile for task_type={task_type} is not configured; canonical import is blocked")
        from .task_workspace import validate_write_scope, WorkspaceError
        manifest = meta.get("workspace_manifest") or {}
        try:
            approved_scope = list(validate_write_scope(subtask.get("write_scope", [])))
        except WorkspaceError as exc:
            raise SessionBridgeError(f"Approved write_scope is invalid: {exc}") from exc
        if (manifest.get("project_id") != meta["project_id"]
                or manifest.get("task_id") != meta["task_id"]
                or manifest.get("step_id") != meta["step_id"]
                or manifest.get("write_scope") != approved_scope):
            raise SessionBridgeError("Worker workspace identity or write_scope does not match the approved task step")
        from .rulebooks import load_rulebooks, RulebookError
        try:
            current_rulebooks = load_rulebooks(self.store, meta["project_id"])
        except RulebookError as exc:
            raise SessionBridgeError(f"Rulebook is unavailable; integration is blocked: {exc}") from exc
        if (plan_record.get("rulebooks", {}).get("global_sha256") != current_rulebooks["global"]["sha256"]
                or plan_record.get("rulebooks", {}).get("project_sha256") != current_rulebooks["project"]["sha256"]):
            raise SessionBridgeError("Rulebook changed after plan approval; integration is blocked")
        from .task_workspace import import_workspace_changes
        try:
            if meta.get("workspace_validation", {}).get("changed_paths") and not meta.get("worker_bundle"):
                self._preserve_worker_bundle(meta)
            if meta.get("worker_bundle"):
                try:
                    bundle_path = self._resolve_worker_bundle_path(meta["worker_bundle"]["relative_path"])
                    with bundle_path.open("rb") as bundle_file:
                        bundle_hash = hashlib.file_digest(bundle_file, "sha256").hexdigest()
                except OSError:
                    bundle_hash = None
                if (bundle_hash != meta["worker_bundle"]["sha256"]):
                    raise WorkspaceError("Preserved Worker bundle is missing or has changed; integration is blocked")
                if has_changes:
                    review_ref = meta.get("session_review") or {}
                    review_records = self.store.list_session_reviews(meta["project_id"], meta["task_id"])["session_reviews"]
                    review_record = next((item for item in review_records
                                          if item.get("session_review_id") == review_ref.get("session_review_id")), None)
                    if review_record is None:
                        raise WorkspaceError("Independent ReviewPanel approval is required before canonical import")
                    review_bytes = json.dumps(review_record, sort_keys=True, ensure_ascii=False,
                                               separators=(",", ":")).encode("utf-8")
                    review_runtime_hash = hashlib.sha256(json.dumps(
                        meta.get("runtime_verification", {}), sort_keys=True, ensure_ascii=False,
                        separators=(",", ":")).encode("utf-8")).hexdigest()
                    current_profile_sha = (hashlib.sha256(json.dumps(list(verification_profile), ensure_ascii=False,
                        separators=(",", ":")).encode("utf-8")).hexdigest() if verification_profile else None)
                    if (hashlib.sha256(review_bytes).hexdigest() != review_ref.get("record_sha256")
                            or review_record.get("verdict") != "approve"
                            or review_record.get("session_id") != session_id
                            or review_record.get("project_id") != meta["project_id"]
                            or review_record.get("task_id") != meta["task_id"]
                            or review_record.get("step_id") != meta["step_id"]
                            or review_record.get("plan_revision") != plan_record.get("revision")
                            or review_record.get("task_version") != plan_record.get("task_version")
                            or review_record.get("global_rulebook_sha256") != plan_record.get("rulebooks", {}).get("global_sha256")
                            or review_record.get("project_rulebook_sha256") != plan_record.get("rulebooks", {}).get("project_sha256")
                            or review_record.get("runtime_profile_sha256") != current_profile_sha
                            or review_record.get("worker_bundle_sha256") != meta["worker_bundle"]["sha256"]
                            or review_record.get("worker_head") != meta["worker_bundle"].get("worker_head")
                            or review_record.get("runtime_verification_sha256") != review_runtime_hash
                            or review_ref.get("worker_bundle_sha256") != meta["worker_bundle"]["sha256"]
                            or review_ref.get("plan_revision") != plan_record.get("revision")
                            or review_ref.get("task_version") != plan_record.get("task_version")
                            or review_ref.get("verdict") != "approve"):
                        raise WorkspaceError("Independent ReviewPanel verdict is missing, stale or not bound to this exact CLI bundle and runtime evidence")
            bundle_path = (self._resolve_worker_bundle_path(meta["worker_bundle"]["relative_path"])
                           if meta.get("worker_bundle") else None)
            result = import_workspace_changes(
                self.store, meta["workspace_manifest"], meta.get("workspace_path"),
                self.store.project_dir(meta["project_id"]), approved=True,
                worker_bundle_path=bundle_path,
                worker_bundle_sha256=(meta.get("worker_bundle") or {}).get("sha256"),
                worker_bundle_head=(meta.get("worker_bundle") or {}).get("worker_head"),
                expected_changed_paths=meta.get("workspace_validation", {}).get("changed_paths", []),
                verification_profile=verification_profile,
                verification_required=verification_required,
                verification_task=f"{meta['task_id']} / {meta['step_id']} / {task_type}")
        except (WorkspaceError, OSError) as exc:
            self._event(meta, "workspace_import_rejected", error=str(exc)[:2000])
            raise SessionBridgeError(str(exc)) from exc
        meta["integration"] = result
        if result.get("runtime_verification"):
            meta["runtime_verification"] = result["runtime_verification"]
        meta["integrated_at"] = _now()
        with self.store._lock.acquire():
            self._write_meta(meta)
        self._event(meta, "workspace_imported", **result)
        try:
            self.store.append_session_log(meta["project_id"],
                f"**Результат:** рабочая копия сессии `{session_id}` интегрирована в локальный Git-проект; "
                f"статус `{result['status']}`, изменённые пути: {', '.join(result.get('changed_paths', [])) or 'нет'}. "
                f"Worker bundle: `{meta.get('worker_bundle', {}).get('sha256', 'не создавался')}`.\n\n"
                "**Следующий шаг:** проверить интеграционный commit и выполнить предусмотренные проверки проекта.")
        except Exception as log_exc:
            self._event(meta, "session_log_write_failed", error=str(log_exc)[:500])
        return {"session_id": session_id, **result}

    def resume(self, session_id: str, prompt: str = "") -> dict:
        if not self.resume_command:
            raise SessionBridgeError("CSASF_AGENT_RESUME_COMMAND is not configured; generic process reattachment is not possible")
        meta = self._read_meta(session_id)
        if meta.get("status") == "active" and self.is_alive(meta.get("pid")):
            raise SessionBridgeError("Session process is already active")
        if meta.get("task_id") and meta.get("status") == "completed":
            raise SessionBridgeError("A completed task-bound workspace is sealed; create a new approved step instead of resuming it")
        workspace_path = meta.get("workspace_path")
        if (not workspace_path or meta.get("workspace_unavailable_after_restore")
                or Path(workspace_path).is_symlink() or not Path(workspace_path).is_dir()):
            raise SessionBridgeError("Original Worker workspace is unavailable; resume cannot use canonical project directory")
        resume_prompt = prompt
        if meta.get("task_id"):
            plan_record = self.store.get_task_plan(meta["project_id"], meta["task_id"])
            approval = plan_record.get("approval") or {}
            if (plan_record.get("status") != "approved"
                    or approval.get("revision") != plan_record.get("revision")
                    or approval.get("task_version") != plan_record.get("task_version")):
                raise SessionBridgeError("Approved task plan is stale or no longer approved; Worker resume is blocked")
            lifecycle = self.store.get_task_lifecycle(meta["project_id"], meta["task_id"])
            if lifecycle.get("version") != plan_record.get("task_version"):
                raise SessionBridgeError("Task changed after plan approval; Worker resume is blocked")
            subtask = next((x for x in plan_record.get("plan", {}).get("subtasks", [])
                            if x.get("step_id") == meta.get("step_id")), None)
            if subtask is None:
                raise SessionBridgeError("The original task step is no longer present in the approved plan")
            from .rulebooks import load_rulebooks
            try:
                current_rulebooks = load_rulebooks(self.store, meta["project_id"])
            except Exception as exc:
                raise SessionBridgeError(f"Rulebook is unavailable; Worker resume is blocked: {exc}") from exc
            if (plan_record.get("rulebooks", {}).get("global_sha256") != current_rulebooks["global"]["sha256"]
                    or plan_record.get("rulebooks", {}).get("project_sha256") != current_rulebooks["project"]["sha256"]):
                raise SessionBridgeError("Rulebook changed after approval; Worker resume is blocked")
            from .task_workspace import validate_write_scope, unseal_workspace
            manifest = meta.get("workspace_manifest") or {}
            if (manifest.get("project_id") != meta["project_id"]
                    or manifest.get("task_id") != meta["task_id"]
                    or manifest.get("step_id") != meta.get("step_id")
                    or Path(manifest.get("workspace_path", "")).resolve() != Path(workspace_path).resolve()):
                raise SessionBridgeError("Original Worker workspace identity does not match the approved task step")
            if list(validate_write_scope(subtask.get("write_scope", []))) != manifest.get("write_scope"):
                raise SessionBridgeError("Approved write_scope no longer matches the original Worker workspace")
            try:
                unseal_workspace(meta["workspace_manifest"], workspace_path)
            except Exception as exc:
                raise SessionBridgeError(f"Could not reopen the approved write scope for resume: {exc}") from exc
            resume_prompt = (prompt.rstrip() + "\n\n" if prompt.strip() else "") + (
                "CSASF WORKSPACE CONTRACT: Continue only in the supplied disposable workspace. "
                "Do not access canonical project paths, Rulebooks, Backlog, Memory, Session Log, State Store, "
                "credentials, or external network. Modify only directories in the original approved write_scope. "
                "Commit any new changes as a linear continuation; every commit message must contain "
                "`Signed-off-by: CSASF Worker <worker@localhost>` and `Assisted-by: LLM`. "
                "Do not amend, rebase, or merge earlier commits. Leave the workspace clean."
            )
        argv = self._render(self.resume_command, {"project_dir": workspace_path,
                                                   "session_id": session_id, "prompt": resume_prompt})
        try:
            self.store.append_session_log(meta["project_id"],
                f"**Цель:** возобновить сессию `{session_id}`; запрос: {prompt[:6000] or 'не задан'}.\n\n"
            f"**Исходное состояние:** предыдущий статус — {meta.get('status', 'unknown')}; CLI-specific resume настроен.\n\n"
                "**План:** запустить настроенную команду resume; сохранить transcript и зафиксировать результат.")
        except Exception:
            if meta.get("task_id"):
                try:
                    from .task_workspace import seal_workspace
                    seal_workspace(workspace_path)
                except Exception:
                    pass
            raise
        meta["resume_count"] = int(meta.get("resume_count", 0)) + 1
        self._event(meta, "session_resume_requested", resume_count=meta["resume_count"])
        try:
            return self._launch(meta, argv, resume_prompt if "{prompt}" not in " ".join(self.resume_command) else "")
        except Exception as exc:
            try:
                self.store.append_session_log(meta["project_id"],
                    f"**Результат:** возобновление сессии `{session_id}` не выполнено: {str(exc)[:1000]}.\n\n"
                    "**Следующий шаг:** проверить CLI resume command и состояние transcript.")
            except Exception:
                pass
            raise

    def send_input(self, session_id: str, text: str) -> dict:
        if not isinstance(text, str) or not text or len(text) > 12000:
            raise ValueError("Input must contain 1-12000 characters")
        with self._lock:
            proc = self._processes.get(session_id)
        if proc is None or proc.poll() is not None or proc.stdin is None:
            raise SessionBridgeError("Session is not attached to a live process")
        try:
            proc.stdin.write(text.encode("utf-8"))
            proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise SessionBridgeError("Agent stdin is no longer available") from exc
        meta = self._read_meta(session_id)
        self._event(meta, "user_input", message=text[:12000])
        return {"session_id": session_id, "sent": True}

    def stop(self, session_id: str) -> dict:
        meta = self._read_meta(session_id)
        with self._lock:
            proc = self._processes.get(session_id)
        if proc is None:
            identity_match = self._identity_matches(meta.get("pid"), meta.get("process_identity"))
            if self.is_alive(meta.get("pid")) and identity_match is not False:
                raise SessionBridgeError("Process is alive but not attached to this Control Plane; it cannot be signalled safely without its original process handle")
            if meta.get("status") == "active":
                meta["status"] = "interrupted"
                meta["pid"] = None
                meta["finished_at"] = _now()
                meta["updated_at"] = _now()
                with self.store._lock.acquire():
                    self._write_meta(meta)
            return self.status(session_id)
        if proc.poll() is not None:
            return self.status(session_id)
        meta["stop_requested"] = True
        with self.store._lock.acquire():
            self._write_meta(meta)
        self._event(meta, "stop_requested")
        try:
            if os.name == "nt":
                proc.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=self.shutdown_grace)
        except subprocess.TimeoutExpired:
            if os.name == "nt":
                proc.kill()
            else:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            proc.wait(timeout=self.shutdown_grace)
        except OSError as exc:
            raise SessionBridgeError(f"Could not stop process: {exc}") from exc
        return self.status(session_id)

    @staticmethod
    def is_alive(pid: int | None) -> bool:
        if not isinstance(pid, int) or pid <= 0:
            return False
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return False

    def status(self, session_id: str) -> dict:
        meta = self._read_meta(session_id)
        with self._lock:
            proc = self._processes.get(session_id)
        if proc is not None:
            alive = proc.poll() is None
            identity_match = self._identity_matches(meta.get("pid"), meta.get("process_identity"))
        else:
            pid_alive = self.is_alive(meta.get("pid"))
            identity_match = self._identity_matches(meta.get("pid"), meta.get("process_identity"))
            alive = pid_alive and identity_match is not False
        return {**meta, "process_alive": alive,
                "process_identity_match": identity_match,
                "attached_in_this_control_plane": proc is not None}

    def list(self, project_id: str | None = None) -> list[dict]:
        result = []
        for path in sorted(self.store.sessions_dir.glob("session_*.json")):
            try:
                meta = json.loads(path.read_text(encoding="utf-8"))
                if project_id and meta.get("project_id") != project_id:
                    continue
                result.append(self.status(meta["session_id"]))
            except (OSError, ValueError, KeyError, SessionBridgeError):
                continue
        return sorted(result, key=lambda x: x.get("updated_at", ""), reverse=True)

    def reconcile(self) -> dict:
        """Mark stale active sessions interrupted; never kill unknown processes."""
        changed = 0
        for item in self.list():
            if item.get("status") == "active" and not item.get("process_alive"):
                meta = self._read_meta(item["session_id"])
                previous_pid = meta.get("pid")
                pid_still_exists = self.is_alive(previous_pid)
                reason = "process_identity_mismatch" if pid_still_exists else "process_not_found"
                meta["status"] = "interrupted"
                meta["pid"] = None
                meta["finished_at"] = _now()
                meta["updated_at"] = _now()
                with self.store._lock.acquire():
                    self._write_meta(meta)
                self._event(meta, "session_reconciled", reason=reason)
                changed += 1
        return {"reconciled": changed}
