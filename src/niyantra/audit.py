"""Tamper-evident, hash-chained audit log (CERT-In 9.7: A8, A9; logs: L1, L2).

Every entry stores the SHA-256 of the previous entry, so editing, deleting or
reordering any past entry breaks every hash after it, and `verify()` reports
exactly where. A second file, audit.head, records the newest sequence number
and hash, so cutting entries off the end (or deleting the database) is also
reported. What this cannot stop: someone with write access to the state folder
rewriting the chain AND the head file. To catch that, copy the head hash
somewhere outside this machine regularly (`niyantra verify` prints it) and check
it later with `niyantra verify --anchor <hash>`.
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
        self.head_path = state_dir / "audit.head"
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
            tmp = self.head_path.with_suffix(".tmp")  # written while holding the write lock
            tmp.write_text(f"{seq} {h}\n", encoding="utf-8")
            tmp.replace(self.head_path)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return h

    def entries(self) -> Iterator[dict[str, Any]]:
        for seq, ts, event, body, prev, h in self.db.execute("SELECT * FROM log ORDER BY seq"):
            yield {"seq": seq, "ts": ts, "event": event, **json.loads(body), "prev": prev, "hash": h}

    def has_event(self, event: str, **fields: Any) -> bool:
        q, params = "SELECT 1 FROM log WHERE event=?", [event]
        for k, v in fields.items():
            q += f" AND json_extract(body, '$.{k}')=?"
            params.append(int(v) if isinstance(v, bool) else v)
        return self.db.execute(q + " LIMIT 1", params).fetchone() is not None

    def verify(self, anchor: str | None = None) -> VerifyResult:
        r = self._verify_chain()
        if not r.ok:
            return r
        if self.head_path.exists():
            try:
                hseq, hhash = self.head_path.read_text(encoding="utf-8").split()
                hseq = int(hseq)
            except ValueError:
                return VerifyResult(False, r.entries, r.head, r.first_ts, r.last_ts, "audit.head is unreadable")
            if hseq > r.entries:
                return VerifyResult(False, r.entries, r.head, r.first_ts, r.last_ts,
                                    f"entries {r.entries + 1}-{hseq} are missing from the end of the log")
            row = self.db.execute("SELECT hash FROM log WHERE seq=?", (hseq,)).fetchone()
            if hseq and (not row or row[0] != hhash):
                return VerifyResult(False, r.entries, r.head, r.first_ts, r.last_ts, f"entry {hseq} does not match audit.head")
        elif r.entries:
            return VerifyResult(False, r.entries, r.head, r.first_ts, r.last_ts, "audit.head is missing")
        if anchor and not self.db.execute("SELECT 1 FROM log WHERE hash=?", (anchor,)).fetchone():
            return VerifyResult(False, r.entries, r.head, r.first_ts, r.last_ts,
                                "the anchor hash you saved earlier is not in this log: history was rewritten or replaced")
        return r

    def _verify_chain(self) -> VerifyResult:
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
