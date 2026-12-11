"""Tamper-evident, hash-chained audit log (CERT-In 9.7: A8, A9; logs: L1, L2).

Every entry stores the SHA-256 of the previous entry, so editing, deleting or
reordering any past entry breaks every hash after it, and `verify()` reports
exactly where. What a hash chain cannot stop: someone with write access
rewriting the *whole* chain. To catch that, publish the head hash somewhere
outside this machine (the evidence pack prints it; send it to your auditor or
commit it to a repository) and compare later.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

GENESIS = "0" * 64

SCHEMA = """
CREATE TABLE IF NOT EXISTS log(
  seq INTEGER PRIMARY KEY, ts TEXT NOT NULL, event TEXT NOT NULL,
  body TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
"""


def canonical(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def entry_hash(seq: int, ts: str, event: str, body: str, prev: str) -> str:
    return hashlib.sha256(canonical([seq, ts, event, body, prev]).encode("utf-8")).hexdigest()


def utc_now(clock=time.time) -> str:
    return datetime.fromtimestamp(clock(), timezone.utc).isoformat(timespec="milliseconds")


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    head: str
    first_ts: str | None
    last_ts: str | None
    problem: str | None = None


class AuditLog:
    def __init__(self, state_dir: Path, clock=time.time):
        state_dir.mkdir(parents=True, exist_ok=True)
        self.path = state_dir / "audit.db"
        self.clock = clock
        self.db = sqlite3.connect(self.path, timeout=10, isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    def close(self) -> None:
        self.db.close()

    def append(self, event: str, **fields: Any) -> str:
        """Append one entry atomically; returns its hash."""
        body = canonical(fields)
        ts = utc_now(self.clock)
        self.db.execute("BEGIN IMMEDIATE")  # one writer at a time across processes
        try:
            row = self.db.execute("SELECT seq, hash FROM log ORDER BY seq DESC LIMIT 1").fetchone()
            seq, prev = (row[0] + 1, row[1]) if row else (1, GENESIS)
            h = entry_hash(seq, ts, event, body, prev)
            self.db.execute("INSERT INTO log VALUES(?,?,?,?,?,?)", (seq, ts, event, body, prev, h))
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return h

    def entries(self) -> Iterator[dict[str, Any]]:
        for seq, ts, event, body, prev, h in self.db.execute("SELECT * FROM log ORDER BY seq"):
            yield {"seq": seq, "ts": ts, "event": event, **json.loads(body), "prev": prev, "hash": h}

    def verify(self) -> VerifyResult:
        prev, expected_seq, n = GENESIS, 1, 0
        first = last = None
        for seq, ts, event, body, p, h in self.db.execute("SELECT * FROM log ORDER BY seq"):
            if seq != expected_seq:
                return VerifyResult(False, n, prev, first, last, f"entry {expected_seq} is missing (next found: {seq})")
            if p != prev:
                return VerifyResult(False, n, prev, first, last, f"entry {seq} does not link to entry {seq - 1}")
            if entry_hash(seq, ts, event, body, p) != h:
                return VerifyResult(False, n, prev, first, last, f"entry {seq} was modified")
            prev, expected_seq, n = h, seq + 1, n + 1
            first = first or ts
            last = ts
        return VerifyResult(True, n, prev, first, last)

    def export_jsonl(self, out: Path) -> int:
        n = 0
        with out.open("w", encoding="utf-8", newline="\n") as f:
            for e in self.entries():
                f.write(canonical(e) + "\n")
                n += 1
        return n
