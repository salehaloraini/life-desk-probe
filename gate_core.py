"""Approval-gate core for the Life Desk cloud probe.

Pure Python + SQLite, no Hermes imports, so it can be unit-tested on its own.
This is the seed of the real gate (Phase 1); the probe uses it with a fake
"send" action only.

Rules enforced here (AGENTS.md section 3):
- every proposal gets a random ID and a SHA-256 hash of its exact payload;
- execution needs: the owner's Telegram user ID, a pending record, not expired,
  never used, and the hash (prefix) the owner saw still matching the payload;
- the record is consumed atomically *before* the executor runs (single use);
- default deny on any failed check; every event is audit-logged without bodies.
"""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

DEFAULT_TTL_SECONDS = 24 * 3600
HASH_PREFIX_LEN = 8
ALLOWED_TYPES = frozenset({"fake.send"})  # the probe knows exactly one action type
REFUSED_TYPE_PREFIXES = ("payment", "purchase", "pay.", "buy.")


def canonical_hash(action_type: str, payload: dict) -> str:
    """SHA-256 over a canonical JSON form of (type, payload)."""
    blob = json.dumps(
        {"type": action_type, "payload": payload},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def redact_recipient(value: str) -> str:
    """'alice@example.com' -> '***@example.com#1a2b' (for logs only)."""
    if not isinstance(value, str) or not value:
        return ""
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:4]
    domain = value.split("@", 1)[1] if "@" in value else "?"
    return f"***@{domain}#{digest}"


@dataclass(frozen=True)
class Decision:
    ok: bool
    reason: str
    record: Optional[dict] = None


class GateStore:
    """SQLite-backed proposal store plus JSONL audit log."""

    def __init__(self, data_dir: Path, ttl_seconds: int = DEFAULT_TTL_SECONDS,
                 clock: Callable[[], float] = time.time) -> None:
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.data_dir, 0o700)
        except OSError:
            pass
        self.db_path = self.data_dir / "gate.sqlite3"
        self.audit_path = self.data_dir / "audit.jsonl"
        self.ttl_seconds = int(ttl_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        with self._connect() as db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS proposals (
                       action_id TEXT PRIMARY KEY,
                       type TEXT NOT NULL,
                       payload_json TEXT NOT NULL,
                       payload_sha256 TEXT NOT NULL,
                       summary TEXT NOT NULL,
                       created_at REAL NOT NULL,
                       expires_at REAL NOT NULL,
                       status TEXT NOT NULL,
                       decided_by TEXT,
                       decided_at REAL
                   )"""
            )
            db.execute(
                "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )

    # -- plumbing ---------------------------------------------------------
    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(self.db_path, timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        return db

    def audit(self, event: str, **fields: Any) -> None:
        now = self._clock()
        entry = {
            "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
            "ts_riyadh": time.strftime("%Y-%m-%dT%H:%M:%S+03:00", time.gmtime(now + 3 * 3600)),
            "event": event,
        }
        entry.update({k: v for k, v in fields.items() if v is not None})
        line = json.dumps(entry, ensure_ascii=False, sort_keys=True)
        with self._lock:
            with open(self.audit_path, "a", encoding="utf-8") as fh:
                fh.write(line + "\n")
        try:
            os.chmod(self.audit_path, 0o600)
        except OSError:
            pass

    def recent_audit(self, limit: int = 20) -> list[dict]:
        if not self.audit_path.exists():
            return []
        lines = self.audit_path.read_text(encoding="utf-8").splitlines()[-limit:]
        out = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return out

    def meta_get(self, key: str) -> Optional[str]:
        with self._connect() as db:
            row = db.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else None

    def meta_set(self, key: str, value: str) -> None:
        with self._connect() as db:
            db.execute("INSERT OR REPLACE INTO meta(key, value) VALUES (?, ?)", (key, value))

    # -- proposals --------------------------------------------------------
    def propose(self, action_type: str, payload: dict, summary: str) -> Decision:
        if not isinstance(action_type, str) or not action_type:
            self.audit("proposal_refused", reason="missing_type")
            return Decision(False, "missing action type")
        if action_type.lower().startswith(REFUSED_TYPE_PREFIXES):
            self.audit("proposal_refused", type=action_type, reason="payments_out_of_scope")
            return Decision(False, "payments and purchases are out of scope")
        if action_type not in ALLOWED_TYPES:
            self.audit("proposal_refused", type=action_type, reason="unknown_type")
            return Decision(False, f"unknown action type: {action_type}")
        if not isinstance(payload, dict) or not payload:
            self.audit("proposal_refused", type=action_type, reason="bad_payload")
            return Decision(False, "payload must be a non-empty object")
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)
        digest = canonical_hash(action_type, payload)
        action_id = secrets.token_hex(8)  # 64 bits, plus the hash check on approval
        now = self._clock()
        with self._connect() as db:
            db.execute(
                "INSERT INTO proposals(action_id, type, payload_json, payload_sha256, summary,"
                " created_at, expires_at, status) VALUES (?,?,?,?,?,?,?,'pending')",
                (action_id, action_type, payload_json, digest, summary[:500], now,
                 now + self.ttl_seconds),
            )
        record = self.get(action_id)
        self.audit("proposed", action_id=action_id, type=action_type,
                   hash8=digest[:HASH_PREFIX_LEN], to=redact_recipient(payload.get("to", "")))
        return Decision(True, "pending", record)

    def get(self, action_id: str) -> Optional[dict]:
        with self._connect() as db:
            row = db.execute("SELECT * FROM proposals WHERE action_id=?", (action_id,)).fetchone()
        return dict(row) if row else None

    def pending(self) -> list[dict]:
        self.expire_due()
        with self._connect() as db:
            rows = db.execute(
                "SELECT * FROM proposals WHERE status='pending' ORDER BY created_at"
            ).fetchall()
        return [dict(r) for r in rows]

    def expire_due(self) -> int:
        now = self._clock()
        with self._connect() as db:
            rows = db.execute(
                "SELECT action_id FROM proposals WHERE status='pending' AND expires_at<=?", (now,)
            ).fetchall()
            db.execute(
                "UPDATE proposals SET status='expired', decided_at=? "
                "WHERE status='pending' AND expires_at<=?", (now, now)
            )
        for r in rows:
            self.audit("expired", action_id=r["action_id"])
        return len(rows)

    def reject(self, action_id: str, user_id: int, owner_id: int) -> Decision:
        if owner_id <= 0 or int(user_id) != int(owner_id):
            self.audit("unauthorized_decision", action_id=action_id, user=str(user_id))
            return Decision(False, "not authorized")
        now = self._clock()
        with self._connect() as db:
            cur = db.execute(
                "UPDATE proposals SET status='rejected', decided_by=?, decided_at=? "
                "WHERE action_id=? AND status='pending'", (str(user_id), now, action_id)
            )
        if cur.rowcount != 1:
            return Decision(False, "not pending")
        self.audit("rejected", action_id=action_id)
        return Decision(True, "rejected", self.get(action_id))

    def approve_and_consume(self, action_id: str, hash8: str, user_id: int,
                            owner_id: int) -> Decision:
        """All checks, then atomically mark the record 'executing'. Default deny."""
        if owner_id <= 0:
            self.audit("approval_refused", action_id=action_id, reason="owner_not_configured")
            return Decision(False, "owner not configured")
        if int(user_id) != int(owner_id):
            self.audit("unauthorized_decision", action_id=action_id, user=str(user_id))
            return Decision(False, "not authorized")
        record = self.get(action_id)
        if record is None:
            self.audit("approval_refused", action_id=action_id, reason="unknown_id")
            return Decision(False, "unknown action")
        now = self._clock()
        if record["status"] != "pending":
            self.audit("approval_refused", action_id=action_id, reason=f"status_{record['status']}")
            return Decision(False, f"action is {record['status']}, not pending")
        if record["expires_at"] <= now:
            self.expire_due()
            self.audit("approval_refused", action_id=action_id, reason="expired")
            return Decision(False, "approval expired")
        recomputed = canonical_hash(record["type"], json.loads(record["payload_json"]))
        if recomputed != record["payload_sha256"]:
            self.audit("approval_refused", action_id=action_id, reason="payload_changed")
            return Decision(False, "payload changed after proposal; approval void")
        if not isinstance(hash8, str) or len(hash8) < HASH_PREFIX_LEN or \
                not recomputed.startswith(hash8.lower()):
            self.audit("approval_refused", action_id=action_id, reason="hash_mismatch")
            return Decision(False, "hash does not match the proposal")
        with self._connect() as db:
            cur = db.execute(
                "UPDATE proposals SET status='executing', decided_by=?, decided_at=? "
                "WHERE action_id=? AND status='pending' AND expires_at>? AND payload_sha256=?",
                (str(user_id), now, action_id, now, recomputed),
            )
        if cur.rowcount != 1:  # lost a race with another click, or state changed underneath
            self.audit("approval_refused", action_id=action_id, reason="race_or_changed")
            return Decision(False, "action no longer pending")
        self.audit("approved", action_id=action_id, hash8=recomputed[:HASH_PREFIX_LEN])
        return Decision(True, "approved", self.get(action_id))

    def finish(self, action_id: str, ok: bool, note: str = "") -> None:
        status = "executed" if ok else "failed"
        with self._connect() as db:
            db.execute(
                "UPDATE proposals SET status=? WHERE action_id=? AND status='executing'",
                (status, action_id),
            )
        self.audit(status, action_id=action_id, note=note[:200] or None)
