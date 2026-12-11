"""Persistent state shared by the gateway and the operator CLI (SQLite).

Holds things that must survive restarts: agent credentials (hashed), kill-switch
state, approval requests, pinned tool descriptions and call counters for budgets.
"""

from __future__ import annotations

import hashlib
import secrets
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS tokens(
  agent TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, created REAL NOT NULL, revoked REAL);
CREATE TABLE IF NOT EXISTS kills(
  agent TEXT PRIMARY KEY, killed REAL NOT NULL, reason TEXT NOT NULL, by TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS approvals(
  id TEXT PRIMARY KEY, req_hash TEXT NOT NULL, agent TEXT NOT NULL, server TEXT NOT NULL,
  tool TEXT NOT NULL, args_json TEXT NOT NULL, created REAL NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','approved','denied','used','expired')),
  decided_by TEXT, decided REAL, used REAL);
CREATE INDEX IF NOT EXISTS approvals_req ON approvals(req_hash, status);
CREATE TABLE IF NOT EXISTS pins(
  server TEXT NOT NULL, tool TEXT NOT NULL, hash TEXT NOT NULL, description TEXT,
  approved_by TEXT NOT NULL, approved REAL NOT NULL, PRIMARY KEY(server, tool));
CREATE TABLE IF NOT EXISTS calls(agent TEXT NOT NULL, server TEXT NOT NULL, tool TEXT NOT NULL, ts REAL NOT NULL);
CREATE INDEX IF NOT EXISTS calls_agent_ts ON calls(agent, ts);
"""

APPROVAL_TTL = 15 * 60  # an approval must be used within 15 minutes


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


@dataclass
class Approval:
    id: str
    req_hash: str
    agent: str
    server: str
    tool: str
    args_json: str
    created: float
    status: str
    decided_by: str | None
    decided: float | None
    used: float | None


class Store:
    def __init__(self, state_dir: Path, clock=time.time):
        state_dir.mkdir(parents=True, exist_ok=True)
        self.path = state_dir / "state.db"
        self.clock = clock
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    # ---- credentials (A6, A11)
    def new_token(self, agent: str) -> str:
        """Create a new credential for an agent. Only its hash is stored."""
        token = "nyt_" + secrets.token_urlsafe(32)
        self.db.execute("INSERT INTO tokens VALUES(?,?,?,NULL)", (agent, sha256(token), self.clock()))
        return token

    def token_agent(self, token: str) -> str | None:
        """Return the agent this token belongs to, or None if unknown or revoked."""
        row = self.db.execute(
            "SELECT agent FROM tokens WHERE token_hash=? AND revoked IS NULL", (sha256(token),)
        ).fetchone()
        return row[0] if row else None

    def revoke_tokens(self, agent: str) -> int:
        cur = self.db.execute(
            "UPDATE tokens SET revoked=? WHERE agent=? AND revoked IS NULL", (self.clock(), agent)
        )
        return cur.rowcount

    # ---- kill switch (A10, A13)
    def kill(self, agent: str, reason: str, by: str) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO kills VALUES(?,?,?,?)", (agent, self.clock(), reason, by)
        )

    def revive(self, agent: str) -> bool:
        return self.db.execute("DELETE FROM kills WHERE agent=?", (agent,)).rowcount > 0

    def killed(self, agent: str) -> tuple[str, str] | None:
        row = self.db.execute("SELECT reason, by FROM kills WHERE agent=?", (agent,)).fetchone()
        return (row[0], row[1]) if row else None

    def kills(self) -> list[tuple]:
        return self.db.execute("SELECT agent, killed, reason, by FROM kills ORDER BY killed").fetchall()

    # ---- approvals (A7)
    def _expire(self) -> None:
        cutoff = self.clock() - APPROVAL_TTL
        self.db.execute(
            "UPDATE approvals SET status='expired' WHERE status IN ('pending','approved') "
            "AND COALESCE(decided, created) < ?",
            (cutoff,),
        )

    def request_approval(self, req_hash: str, agent: str, server: str, tool: str, args_json: str) -> Approval:
        """Return the pending approval for this exact request, creating it if needed."""
        self._expire()
        row = self.db.execute(
            "SELECT * FROM approvals WHERE req_hash=? AND status='pending'", (req_hash,)
        ).fetchone()
        if row:
            return Approval(*row)
        aid = secrets.token_hex(4)
        self.db.execute(
            "INSERT INTO approvals VALUES(?,?,?,?,?,?,?, 'pending', NULL, NULL, NULL)",
            (aid, req_hash, agent, server, tool, args_json, self.clock()),
        )
        return self.get_approval(aid)  # type: ignore[return-value]

    def consume_approval(self, req_hash: str, verify=None) -> Approval | None:
        """Use an approved request exactly once. `verify(id)` must confirm the decision is genuine."""
        self._expire()
        rows = self.db.execute(
            "SELECT id FROM approvals WHERE req_hash=? AND status='approved' ORDER BY decided", (req_hash,)
        ).fetchall()
        for (aid,) in rows:
            if verify is not None and not verify(aid):
                continue
            cur = self.db.execute(
                "UPDATE approvals SET status='used', used=? WHERE id=? AND status='approved'", (self.clock(), aid)
            )
            if cur.rowcount == 1:
                return self.get_approval(aid)
        return None

    def recent_denial(self, req_hash: str) -> Approval | None:
        row = self.db.execute(
            "SELECT * FROM approvals WHERE req_hash=? AND status='denied' AND decided>=? ORDER BY decided DESC LIMIT 1",
            (req_hash, self.clock() - APPROVAL_TTL),
        ).fetchone()
        return Approval(*row) if row else None

    def pending_count(self, agent: str) -> int:
        self._expire()
        return self.db.execute("SELECT COUNT(*) FROM approvals WHERE agent=? AND status='pending'", (agent,)).fetchone()[0]

    def has_pending(self, req_hash: str) -> bool:
        return self.db.execute(
            "SELECT 1 FROM approvals WHERE req_hash=? AND status='pending'", (req_hash,)
        ).fetchone() is not None

    def decide(self, aid: str, approve: bool, by: str) -> Approval | None:
        self._expire()
        cur = self.db.execute(
            "UPDATE approvals SET status=?, decided_by=?, decided=? WHERE id=? AND status='pending'",
            ("approved" if approve else "denied", by, self.clock(), aid),
        )
        return self.get_approval(aid) if cur.rowcount == 1 else None

    def get_approval(self, aid: str) -> Approval | None:
        row = self.db.execute("SELECT * FROM approvals WHERE id=?", (aid,)).fetchone()
        return Approval(*row) if row else None

    def approvals(self, status: str | None = None) -> list[Approval]:
        self._expire()
        if status:
            rows = self.db.execute("SELECT * FROM approvals WHERE status=? ORDER BY created", (status,))
        else:
            rows = self.db.execute("SELECT * FROM approvals ORDER BY created")
        return [Approval(*r) for r in rows.fetchall()]

    # ---- tool description pins (M4, M6)
    def pin(self, server: str, tool: str, h: str, description: str | None, by: str) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO pins VALUES(?,?,?,?,?,?)", (server, tool, h, description, by, self.clock())
        )

    def pinned(self, server: str, tool: str) -> str | None:
        row = self.db.execute("SELECT hash FROM pins WHERE server=? AND tool=?", (server, tool)).fetchone()
        return row[0] if row else None

    def pins(self) -> list[tuple]:
        return self.db.execute("SELECT server, tool, hash, approved_by, approved FROM pins ORDER BY server, tool").fetchall()

    # ---- budgets (A5)
    def count_calls(self, agent: str, since: float, server: str | None = None, tool: str | None = None) -> int:
        if server is None:
            q, p = "SELECT COUNT(*) FROM calls WHERE agent=? AND ts>=?", (agent, since)
        else:
            q = "SELECT COUNT(*) FROM calls WHERE agent=? AND ts>=? AND server=? AND tool=?"
            p = (agent, since, server, tool)
        return self.db.execute(q, p).fetchone()[0]

    def record_call(self, agent: str, server: str, tool: str) -> None:
        self.db.execute("INSERT INTO calls VALUES(?,?,?,?)", (agent, server, tool, self.clock()))
