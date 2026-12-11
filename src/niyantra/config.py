"""Load and validate a niyantra policy file (TOML).

The policy file is the "documented" part of CERT-In section 9.7: agent identities,
objectives, approved tools, permission boundaries, action limits and the approved
inventory of tool-server connections all live here, in one reviewable file.
"""

from __future__ import annotations

import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MODES = ("allow", "approve")
SEP = "__"  # exposed tool name = <server>__<tool>


class ConfigError(ValueError):
    pass


@dataclass(frozen=True)
class ArgRule:
    prefix: str | None = None  # string must start with this (paths are normalised first)
    one_of: tuple[Any, ...] | None = None  # value must be one of these
    max: float | None = None  # number must be <= this
    max_length: int | None = None  # string length must be <= this


@dataclass(frozen=True)
class ToolGrant:
    server: str
    tool: str
    mode: str = "allow"  # allow | approve (pause for a human)
    max_per_day: int | None = None
    args: dict[str, ArgRule] = field(default_factory=dict)

    @property
    def exposed_name(self) -> str:
        return f"{self.server}{SEP}{self.tool}"


@dataclass(frozen=True)
class Agent:
    id: str
    owner: str
    purpose: str
    max_calls_per_minute: int
    tools: tuple[ToolGrant, ...]

    def grant(self, server: str, tool: str) -> ToolGrant | None:
        for g in self.tools:
            if g.server == server and g.tool == tool:
                return g
        return None


@dataclass(frozen=True)
class ServerConn:
    name: str
    command: str
    args: tuple[str, ...]
    env: dict[str, str]
    owner: str
    approved_by: str
    approved_on: str
    cwd: str | None = None


@dataclass(frozen=True)
class Config:
    path: Path
    state_dir: Path
    retention_days: int
    log_arguments: bool
    redact_keys: tuple[str, ...]
    servers: dict[str, ServerConn]
    agents: dict[str, Agent]
    raw_text: str


def _req(d: dict[str, Any], key: str, where: str) -> Any:
    if key not in d or d[key] in ("", None):
        raise ConfigError(f"{where}: '{key}' is required")
    return d[key]


def _arg_rule(d: dict[str, Any], where: str) -> ArgRule:
    unknown = set(d) - {"prefix", "one_of", "max", "max_length"}
    if unknown:
        raise ConfigError(f"{where}: unknown rule keys {sorted(unknown)}")
    one_of = d.get("one_of")
    return ArgRule(
        prefix=d.get("prefix"),
        one_of=tuple(one_of) if one_of is not None else None,
        max=d.get("max"),
        max_length=d.get("max_length"),
    )


def load(path: str | Path) -> Config:
    path = Path(path).resolve()
    text = path.read_text(encoding="utf-8")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path.name}: {e}") from e

    gw = data.get("gateway", {})
    state_dir = Path(gw.get("state_dir", ".niyantra"))
    if not state_dir.is_absolute():
        state_dir = path.parent / state_dir
    retention = int(gw.get("log_retention_days", 180))
    if retention < 180:
        raise ConfigError("gateway.log_retention_days must be at least 180 (CERT-In minimum)")

    servers: dict[str, ServerConn] = {}
    for name, s in data.get("servers", {}).items():
        where = f"servers.{name}"
        if SEP in name:
            raise ConfigError(f"{where}: server names may not contain '{SEP}'")
        servers[name] = ServerConn(
            name=name,
            command=str(_req(s, "command", where)).replace("{python}", sys.executable),
            args=tuple(s.get("args", [])),
            env=dict(s.get("env", {})),
            owner=_req(s, "owner", where),
            approved_by=_req(s, "approved_by", where),
            approved_on=str(_req(s, "approved_on", where)),
            cwd=s.get("cwd"),
        )

    agents: dict[str, Agent] = {}
    for aid, a in data.get("agents", {}).items():
        where = f"agents.{aid}"
        grants = []
        seen = set()
        for i, t in enumerate(a.get("tools", [])):
            tw = f"{where}.tools[{i}]"
            server, tool = _req(t, "server", tw), _req(t, "tool", tw)
            if server not in servers:
                raise ConfigError(f"{tw}: server '{server}' is not in the approved [servers] inventory")
            mode = t.get("mode", "allow")
            if mode not in MODES:
                raise ConfigError(f"{tw}: mode must be one of {MODES}")
            if (server, tool) in seen:
                raise ConfigError(f"{tw}: {server}.{tool} is granted twice")
            seen.add((server, tool))
            grants.append(
                ToolGrant(
                    server=server,
                    tool=tool,
                    mode=mode,
                    max_per_day=t.get("max_per_day"),
                    args={k: _arg_rule(v, f"{tw}.args.{k}") for k, v in t.get("args", {}).items()},
                )
            )
        agents[aid] = Agent(
            id=aid,
            owner=_req(a, "owner", where),
            purpose=_req(a, "purpose", where),
            max_calls_per_minute=int(a.get("max_calls_per_minute", 30)),
            tools=tuple(grants),
        )

    return Config(
        path=path,
        state_dir=state_dir,
        retention_days=retention,
        log_arguments=bool(gw.get("log_arguments", True)),
        redact_keys=tuple(k.lower() for k in gw.get("redact_keys", ["password", "token", "secret", "api_key", "otp"])),
        servers=servers,
        agents=agents,
        raw_text=text,
    )
