"""Operator actions. Each one changes state AND writes an audit entry, so the log
is the record auditors rely on (and approvals only work if they were logged)."""

from __future__ import annotations

import getpass

from .audit import AuditLog
from .config import Config
from .store import Approval, Store


class OpError(Exception):
    pass


def operator() -> str:
    """The OS account running the command. Recorded as the approver; not self-declared."""
    return getpass.getuser()


def _agent(cfg: Config, agent: str) -> None:
    if agent not in cfg.agents:
        raise OpError(f"no agent named '{agent}' in the policy (agents: {', '.join(sorted(cfg.agents))})")


def decide(store: Store, audit: AuditLog, aid: str, approve: bool, by: str, note: str = "") -> Approval:
    a = store.decide(aid, approve, by)
    if a is None:
        raise OpError(f"no pending request '{aid}' (it may have expired after 15 minutes, or was already decided)")
    audit.append("approval_decided", id=a.id, agent=a.agent, server=a.server, tool=a.tool, args=a.args_json,
                 approved=approve, by=by, note=note)
    return a


def kill(cfg: Config, store: Store, audit: AuditLog, agent: str, reason: str, by: str) -> None:
    _agent(cfg, agent)
    store.kill(agent, reason, by)
    audit.append("agent_stopped", agent=agent, reason=reason, by=by)


def revive(cfg: Config, store: Store, audit: AuditLog, agent: str, by: str) -> None:
    _agent(cfg, agent)
    if not store.revive(agent):
        raise OpError(f"{agent} was not stopped")
    audit.append("agent_revived", agent=agent, by=by)


def revoke(cfg: Config, store: Store, audit: AuditLog, agent: str, by: str) -> int:
    _agent(cfg, agent)
    n = store.revoke_tokens(agent)
    store.kill(agent, "credentials revoked", by)
    audit.append("credentials_revoked", agent=agent, count=n, by=by)
    audit.append("agent_stopped", agent=agent, reason="credentials revoked", by=by)
    return n
