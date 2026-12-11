"""Evidence pack: the files an auditor asks for, mapped to CERT-In checklist IDs."""

from __future__ import annotations

import csv
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .audit import AuditLog
from .config import Config
from .store import Store


def _iso(t: float | None) -> str:
    return datetime.fromtimestamp(t, timezone.utc).isoformat(timespec="seconds") if t else ""


def build(cfg: Config, store: Store, audit: AuditLog, out: Path, selftest_md: str | None) -> Path:
    out.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(cfg.path, out / "policy.toml")

    agents = [
        {
            "id": a.id, "owner": a.owner, "purpose": a.purpose, "max_calls_per_minute": a.max_calls_per_minute,
            "stopped": bool(store.killed(a.id)),
            "tools": [{"server": g.server, "tool": g.tool, "mode": g.mode, "max_per_day": g.max_per_day,
                       "argument_rules": {k: {kk: vv for kk, vv in vars(v).items() if vv is not None} for k, v in g.args.items()}}
                      for g in a.tools],
        }
        for a in cfg.agents.values()
    ]
    (out / "agents.json").write_text(json.dumps(agents, indent=2, default=list), encoding="utf-8")

    pins = {(s, t): (h, by, ts) for s, t, h, by, ts in store.pins()}
    inventory = [
        {"server": s.name, "command": s.command, "args": list(s.args), "env_keys": sorted(s.env), "owner": s.owner,
         "approved_by": s.approved_by, "approved_on": s.approved_on,
         "reviewed_tools": [{"tool": t, "fingerprint": h, "reviewed_by": by, "reviewed_at": _iso(ts)}
                            for (srv, t), (h, by, ts) in sorted(pins.items()) if srv == s.name]}
        for s in cfg.servers.values()
    ]
    (out / "connections.json").write_text(json.dumps(inventory, indent=2), encoding="utf-8")

    with (out / "approvals.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "agent", "server", "tool", "arguments", "requested_utc", "status", "decided_by", "decided_utc", "used_utc"])
        for a in store.approvals():
            w.writerow([a.id, a.agent, a.server, a.tool, a.args_json, _iso(a.created), a.status, a.decided_by or "", _iso(a.decided), _iso(a.used)])

    with (out / "stopped-agents.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["agent", "stopped_utc", "reason", "by"])
        for agent, t, reason, by in store.kills():
            w.writerow([agent, _iso(t), reason, by])

    n = audit.export_jsonl(out / "audit-log.jsonl")
    v = audit.verify()
    counts: dict[str, int] = {}
    for e in audit.entries():
        if e["event"] == "tool_call":
            counts[e.get("decision", "?")] = counts.get(e.get("decision", "?"), 0) + 1

    if selftest_md:
        (out / "selftest.md").write_text(selftest_md, encoding="utf-8")

    days = None
    if v.first_ts:
        days = (datetime.now(timezone.utc) - datetime.fromisoformat(v.first_ts)).days

    ok = "Yes" if v.ok else f"NO: {v.problem}"
    rows = [
        ("A1, A2, X1", "Agent identity, owner and purpose", "agents.json", f"{len(agents)} agents registered"),
        ("A3, A4, A5, M3", "Approved tools, argument limits, budgets", "agents.json, policy.toml", "per agent"),
        ("A6", "No automatic permission inheritance", "connections.json (env_keys)", "tool servers receive only listed variables"),
        ("A7", "Human approval for risky actions", "approvals.csv", f"{len(store.approvals())} approval records"),
        ("A8, M5, X8", "Every call and result logged", "audit-log.jsonl", f"{n} entries"),
        ("A9, L2", "Log protected against changes", "audit-log.jsonl + head hash below", f"chain verified: {ok}"),
        ("A10, A11, A13", "Emergency stop, credential revocation, no auto-restart", "stopped-agents.csv, audit-log.jsonl", "see kill/revoke events"),
        ("M1, M2, M6", "Approved inventory of tool connections, reviewed before use", "connections.json", f"{len(inventory)} servers, {len(pins)} reviewed tools"),
        ("M4", "Tool descriptions validated against what was reviewed", "connections.json (fingerprint)", "changed tools are hidden and refused"),
        ("L1", "Logs kept 180 days", "policy.toml", f"retention set to {cfg.retention_days} days; log covers {days if days is not None else 0} days so far"),
        ("10.4", "Agent security tests", "selftest.md" if selftest_md else "(run with --selftest)", "see report"),
    ]
    md = [
        "# AI agent controls: evidence pack",
        "",
        f"Generated (UTC): {datetime.now(timezone.utc).isoformat(timespec='seconds')} by niyantra {__version__}",
        "",
        "Mapped to CERT-In AI Security Auditing Guidelines v1.0 (CISG-2026-04, 4 Nov 2026), sections 9.7, 9.9 and 10.4.",
        "IDs refer to the niyantra checklist (docs/cert-in-checklist.md).",
        "",
        "| ID | Requirement | Evidence file | Status |",
        "|---|---|---|---|",
        *[f"| {a} | {b} | {c} | {d} |" for a, b, c, d in rows],
        "",
        "## Log integrity",
        "",
        f"- Entries: {v.entries}; first: {v.first_ts or '-'}; last: {v.last_ts or '-'}",
        f"- Chain verified: {ok}",
        f"- **Head hash: `{v.head}`**",
        "",
        "Record this head hash outside this machine (for example, email it to your auditor). A later pack whose",
        "log does not contain this hash means history was rewritten.",
        "",
        "## Tool-call decisions in this log",
        "",
        *[f"- {k}: {c}" for k, c in sorted(counts.items())],
        "",
        "## Not covered by this tool",
        "",
        "Risk tiering, model testing, RAG, data governance, incident reporting to CERT-In within 6 hours, and the",
        "organisational policies in sections 5-8 of the guidelines. This pack is evidence for an auditor; it is not",
        "a certificate of compliance.",
    ]
    (out / "SUMMARY.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    return out / "SUMMARY.md"
