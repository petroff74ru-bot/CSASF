"""SQLite-backed centralized token budget and invocation audit.

No prompts, responses, API keys, or raw provider errors are persisted here.
Only bounded metadata and SHA-256 fingerprints are recorded.
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import closing
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class BudgetExceeded(RuntimeError):
    pass


class InvocationControl:
    def __init__(self, database: Path, *, daily_token_limit: int = 150_000):
        self.database = Path(database)
        self.daily_token_limit = max(1, int(daily_token_limit))
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self):
        conn = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        conn.execute("PRAGMA busy_timeout=30000")
        return conn

    def _initialize(self):
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS budget_usage (day TEXT PRIMARY KEY, reserved INTEGER NOT NULL DEFAULT 0, used INTEGER NOT NULL DEFAULT 0)")
            db.execute("CREATE TABLE IF NOT EXISTS invocations (id TEXT PRIMARY KEY, created_at TEXT NOT NULL, provider TEXT NOT NULL, model TEXT NOT NULL, request_sha256 TEXT NOT NULL, status TEXT NOT NULL, reserved_tokens INTEGER NOT NULL, prompt_tokens INTEGER NOT NULL DEFAULT 0, completion_tokens INTEGER NOT NULL DEFAULT 0, total_tokens INTEGER NOT NULL DEFAULT 0, duration_ms INTEGER NOT NULL DEFAULT 0, error_class TEXT NOT NULL DEFAULT '')")
            # Recover reservations left behind by a crashed Control Plane. Normal
            # provider calls are bounded by the gateway timeout; 10 minutes is a
            # conservative stale threshold and never interrupts a live invocation.
            stale_before = (datetime.now(timezone.utc).timestamp() - 600)
            db.execute("BEGIN IMMEDIATE")
            stale = db.execute("SELECT id,created_at,reserved_tokens FROM invocations WHERE status='started'").fetchall()
            for invocation_id, created_at, reserved in stale:
                try:
                    created = datetime.fromisoformat(created_at).timestamp()
                except ValueError:
                    created = 0
                if created < stale_before:
                    day = created_at[:10]
                    db.execute("UPDATE budget_usage SET reserved=MAX(0,reserved-?) WHERE day=?", (reserved, day))
                    db.execute("UPDATE invocations SET status='abandoned',error_class='ProcessInterrupted' WHERE id=?", (invocation_id,))
            db.execute("COMMIT")
        try:
            os.chmod(self.database, 0o600)
        except OSError:
            pass

    @staticmethod
    def _day() -> str:
        return datetime.now(timezone.utc).date().isoformat()

    def begin(self, *, provider: str, model: str, request: Any, reserve_tokens: int) -> str:
        reserve_tokens = max(1, int(reserve_tokens))
        day = self._day()
        invocation_id = "inv_" + uuid.uuid4().hex
        fingerprint = hashlib.sha256(json.dumps(request, ensure_ascii=False, sort_keys=True, default=str).encode()).hexdigest()
        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT OR IGNORE INTO budget_usage(day,reserved,used) VALUES(?,0,0)", (day,))
            row = db.execute("SELECT reserved,used FROM budget_usage WHERE day=?", (day,)).fetchone()
            if row[0] + row[1] + reserve_tokens > self.daily_token_limit:
                db.execute("ROLLBACK")
                raise BudgetExceeded("Central daily token budget would be exceeded")
            db.execute("UPDATE budget_usage SET reserved=reserved+? WHERE day=?", (reserve_tokens, day))
            db.execute("INSERT INTO invocations(id,created_at,provider,model,request_sha256,status,reserved_tokens) VALUES(?,?,?,?,?,'started',?)",
                       (invocation_id, now, provider[:100], model[:160], fingerprint, reserve_tokens))
            db.execute("COMMIT")
            return invocation_id
        except Exception:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def finish(self, invocation_id: str, *, prompt_tokens: int = 0, completion_tokens: int = 0,
               duration_ms: int = 0, error: BaseException | None = None) -> None:
        prompt_tokens = max(0, int(prompt_tokens)); completion_tokens = max(0, int(completion_tokens))
        total = prompt_tokens + completion_tokens
        db = self._connect()
        try:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT created_at,reserved_tokens,status FROM invocations WHERE id=?", (invocation_id,)).fetchone()
            if not row or row[2] != "started":
                db.execute("ROLLBACK"); return
            day = row[0][:10]
            reserved = row[1]
            db.execute("UPDATE budget_usage SET reserved=MAX(0,reserved-?), used=used+? WHERE day=?", (reserved, total, day))
            db.execute("UPDATE invocations SET status=?,prompt_tokens=?,completion_tokens=?,total_tokens=?,duration_ms=?,error_class=? WHERE id=?",
                       ("failed" if error else "completed", prompt_tokens, completion_tokens, total,
                        max(0, int(duration_ms)), type(error).__name__ if error else "", invocation_id))
            db.execute("COMMIT")
        except Exception:
            if db.in_transaction: db.execute("ROLLBACK")
            raise
        finally:
            db.close()

    def snapshot(self) -> dict[str, int]:
        with closing(self._connect()) as db:
            row = db.execute("SELECT reserved,used FROM budget_usage WHERE day=?", (self._day(),)).fetchone()
        return {"reserved_tokens": int(row[0]) if row else 0, "used_tokens": int(row[1]) if row else 0,
                "daily_limit_tokens": self.daily_token_limit}
