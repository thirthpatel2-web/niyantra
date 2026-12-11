"""The decision engine. Transport-agnostic, so it can be tested without MCP.

Order of checks for every tool call (first failure wins):
  1. kill switch           (A10, A13)
  2. tool is granted        (A3, M3)
  3. tool fingerprint       (M4 changed description, M6 not yet reviewed)
  4. argument boundaries    (A4)
  5. budgets                (A5)
  6. human approval gate    (A7)
Every decision, allowed or not, is written to the audit log (A8), together with
the hash of the policy file that was in force.
"""

from __future__ import annotations

import math
import posixpath
import re
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlsplit

from .audit import AuditLog, canonical
from .config import ArgRule, Config
from .store import Store, sha256

MAX_PENDING_PER_AGENT = 20

# Common credential formats, redacted wherever they appear inside logged values.
SECRET_PATTERNS = re.compile(
    r"(sk-[A-Za-z0-9_\-]{16,}|sk_live_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}"
    r"|nyt_[A-Za-z0-9_\-]{20,}|xox[abpr]-[A-Za-z0-9\-]{10,}|eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+"
    r"|(?i:bearer)\s+[A-Za-z0-9._\-]{16,})"
)


def tool_fingerprint(name: str, description: str | None, input_schema: dict[str, Any] | None) -> str:
    """Hash of everything the model reads about a tool. If any of it changes, the hash changes."""
    return sha256(canonical({"name": name, "description": description or "", "input_schema": input_schema or {}}))


@dataclass
class Decision:
    allowed: bool
    code: str
    reason: str
    approval_id: str | None = None


def _non_finite(obj: Any) -> bool:
    if isinstance(obj, float):
        return not math.isfinite(obj)
    if isinstance(obj, dict):
        return any(_non_finite(v) for v in obj.values())
    if isinstance(obj, list):
        return any(_non_finite(v) for v in obj)
    return False


def _is_number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


def _check_url(name: str, value: str, prefix: str) -> str | None:
    p, v = urlsplit(prefix), urlsplit(value)
    if v.username is not None or v.password is not None or "@" in v.netloc:
        return f"'{name}' may not contain a user name or '@'"
    if (v.scheme.lower(), (v.hostname or "").lower(), v.port) != (p.scheme.lower(), (p.hostname or "").lower(), p.port):
        return f"'{name}' must be on {p.scheme}://{p.netloc}"
    path = unquote(v.path)
    if any(seg in ("..", ".") for seg in path.split("/")):
        return f"'{name}' may not contain '..'"
    base = p.path or "/"
    if base != "/" and not (path == base.rstrip("/") or path.startswith(base.rstrip("/") + "/")):
        return f"'{name}' must start with {prefix}"
    return None


def _check_arg(name: str, value: Any, rule: ArgRule) -> str | None:
    if rule.one_of is not None and not any(type(v) is type(value) and v == value for v in rule.one_of):
        return f"'{name}' must be one of {list(rule.one_of)}"
    if rule.max is not None or rule.min is not None:
        if not _is_number(value) or (isinstance(value, float) and not math.isfinite(value)):
            return f"'{name}' must be a finite number"
        if rule.max is not None and value > rule.max:
            return f"'{name}' is above the limit of {rule.max}"
        if rule.min is not None and value < rule.min:
            return f"'{name}' is below the minimum of {rule.min}"
    if rule.max_length is not None:
        if not isinstance(value, str):
            return f"'{name}' must be text"
        if len(value) > rule.max_length:
            return f"'{name}' is longer than {rule.max_length} characters"
    if rule.prefix is not None:
        if not isinstance(value, str):
            return f"'{name}' must be text"
        if "://" in rule.prefix:
            return _check_url(name, value, rule.prefix)
        raw = value.replace("\\", "/")
        decoded = unquote(raw).replace("\\", "/")  # a tool may decode %2e%2e into ..
        if any(part == ".." for part in raw.split("/") + decoded.split("/")) or "\x00" in decoded:
            return f"'{name}' may not contain '..'"
        norm = posixpath.normpath(raw)
        base = posixpath.normpath(rule.prefix.replace("\\", "/"))
        if not (norm == base or norm.startswith(base.rstrip("/") + "/")):
            return f"'{name}' must be inside {rule.prefix}"
    return None


def redact(obj: Any, keys: tuple[str, ...]) -> Any:
    if isinstance(obj, dict):
        return {
            k: ("[redacted]" if any(r in str(k).lower() for r in keys) else redact(v, keys)) for k, v in obj.items()
        }
    if isinstance(obj, list):
        return [redact(v, keys) for v in obj]
    if isinstance(obj, str):
        return SECRET_PATTERNS.sub("[redacted]", obj)
    if isinstance(obj, float) and not math.isfinite(obj):
        return str(obj)
    return obj


class Engine:
    def __init__(self, config: Config, store: Store, audit: AuditLog, clock=time.time):
        self.cfg, self.store, self.audit, self.clock = config, store, audit, clock

    def _log_args(self, args: dict[str, Any]) -> Any:
        return redact(args, self.cfg.redact_keys) if self.cfg.log_arguments else {"sha256": sha256(canonical(args))}

    def check(
        self,
        agent_id: str,
        server: str,
        tool: str,
        args: dict[str, Any],
        live_fingerprint: str | None,
        session: str = "",
        live_schema: dict[str, Any] | None = None,
    ) -> Decision:
        try:
            d = self._decide(agent_id, server, tool, args, live_fingerprint, live_schema or {})
        except Exception as e:  # fail closed, and still leave a record
            d = Decision(False, "INTERNAL_ERROR", f"refused because the check failed: {type(e).__name__}")
        self.audit.append(
            "tool_call",
            agent=agent_id,
            server=server,
            tool=tool,
            args=self._log_args(args),
            decision=d.code,
            allowed=d.allowed,
            reason=d.reason,
            approval_id=d.approval_id,
            policy_sha256=self.cfg.sha256,
            session=session,
        )
        # Allowed calls and new approval requests both spend budget, so an agent
        # cannot flood the operator with approval requests.
        if d.allowed or d.code == "APPROVAL_REQUIRED":
            self.store.record_call(agent_id, server, tool)
        return d

    def _decide(self, agent_id, server, tool, args, live_fp, schema) -> Decision:
        agent = self.cfg.agents.get(agent_id)
        if agent is None:
            return Decision(False, "UNKNOWN_AGENT", f"agent '{agent_id}' is not registered")

        k = self.store.killed(agent_id)
        if k:
            return Decision(False, "KILLED", f"agent is stopped by {k[1]}: {k[0]}. An operator must run 'niyantra revive'.")

        grant = agent.grant(server, tool)
        if grant is None:
            return Decision(False, "NOT_GRANTED", f"{server}.{tool} is not on this agent's approved tool list")

        pinned = self.store.pinned(server, tool)
        if pinned is None:
            return Decision(False, "TOOL_UNPINNED", f"{server}.{tool} has not been reviewed yet (run 'niyantra pin')")
        if live_fp is None:
            return Decision(False, "TOOL_MISSING", f"{server}.{tool} is not offered by the server right now")
        if live_fp != pinned:
            return Decision(False, "TOOL_CHANGED", f"{server}.{tool} changed its description or inputs since it was reviewed")

        if _non_finite(args):
            return Decision(False, "ARG_BLOCKED", "arguments may not contain NaN or Infinity")
        # Refuse arguments the reviewed schema does not declare: they could carry the same
        # value under another name and slip past the limits below.
        props = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
        if schema.get("additionalProperties") is not True:
            extra = sorted(set(args) - set(props))
            if extra:
                return Decision(False, "ARG_BLOCKED", f"unexpected arguments {extra}")
        for name, rule in grant.args.items():
            if name not in args:  # fail closed: the tool's default might be outside the limit
                return Decision(False, "ARG_BLOCKED", f"'{name}' must be given explicitly (it has a limit)")
            problem = _check_arg(name, args[name], rule)
            if problem:
                return Decision(False, "ARG_BLOCKED", problem)

        now = self.clock()
        if self.store.count_calls(agent_id, now - 60) >= agent.max_calls_per_minute:
            return Decision(False, "RATE_LIMIT", f"more than {agent.max_calls_per_minute} calls in a minute")
        if grant.max_per_day is not None and self.store.count_calls(agent_id, now - 86400, server, tool) >= grant.max_per_day:
            return Decision(False, "DAILY_LIMIT", f"{server}.{tool} already used {grant.max_per_day} times in 24 hours")

        if grant.mode == "approve":
            req = sha256(canonical([agent_id, server, tool, args]))
            a = self.store.consume_approval(req, verify=self._decision_logged)
            if a:
                return Decision(True, "APPROVED", f"approved by {a.decided_by} (request {a.id})", a.id)
            denied = self.store.recent_denial(req)
            if denied:
                return Decision(False, "APPROVAL_DENIED", f"{denied.decided_by} denied this exact request ({denied.id}). Do not retry it.", denied.id)
            if self.store.pending_count(agent_id) >= MAX_PENDING_PER_AGENT and not self.store.has_pending(req):
                return Decision(False, "APPROVAL_QUEUE_FULL", f"{MAX_PENDING_PER_AGENT} requests are already waiting for a person")
            a = self.store.request_approval(req, agent_id, server, tool, canonical(redact(args, self.cfg.redact_keys)))
            return Decision(
                False,
                "APPROVAL_REQUIRED",
                f"held for human approval (request {a.id}). Ask the operator to run "
                f"'niyantra approve {a.id}', then try the same request again within 15 minutes.",
                a.id,
            )

        return Decision(True, "ALLOWED", "within policy")

    def _decision_logged(self, approval_id: str) -> bool:
        """An approval only counts if its decision was recorded in the audit log, so a row
        written straight into state.db is not enough to unlock an action."""
        return self.audit.has_event("approval_decided", id=approval_id, approved=True)

    def record_result(self, agent_id: str, server: str, tool: str, is_error: bool, output_text: str, session: str = "") -> None:
        self.audit.append(
            "tool_result",
            agent=agent_id,
            server=server,
            tool=tool,
            is_error=is_error,
            output_sha256=sha256(output_text),
            output_chars=len(output_text),
            session=session,
        )
