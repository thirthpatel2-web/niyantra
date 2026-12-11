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
    min: float | None = None  # number must be >= this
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

    @property
    def sha256(self) -> str:
        import hashlib

        return hashlib.sha256(self.raw_text.encode("utf-8")).hexdigest()


def _req(d: dict[str, Any], key: str, where: str) -> Any:
    if key not in d or d[key] in ("", None):
        raise ConfigError(f"{where}: '{key}' is required")
    return d[key]


def _only(d: dict[str, Any], allowed: set[str], where: str) -> None:
    """Refuse unknown keys: a typo such as 'max_per_dya' must not silently remove a limit."""
    unknown = sorted(set(d) - allowed)
    if unknown:
        raise ConfigError(f"{where}: unknown keys {unknown} (allowed: {sorted(allowed)})")


def _num(v: Any, where: str, integer: bool = False) -> Any:
    ok = isinstance(v, int) if integer else isinstance(v, (int, float))
    if not ok or isinstance(v, bool):
        raise ConfigError(f"{where}: must be a {'whole number' if integer else 'number'} (got {v!r})")
    return v


def _str(v: Any, where: str) -> str:
    if not isinstance(v, str):
        raise ConfigError(f"{where}: must be text in quotes (got {v!r})")
    return v


def _arg_rule(d: Any, where: str) -> ArgRule:
    if not isinstance(d, dict):
        raise ConfigError(f"{where}: must be a table such as {{ max = 2000 }}")
    _only(d, {"prefix", "one_of", "max", "min", "max_length"}, where)
    one_of = d.get("one_of")
    if one_of is not None and not isinstance(one_of, list):
        raise ConfigError(f"{where}.one_of: must be a list such as [\"a\", \"b\"] (got {one_of!r})")
    return ArgRule(
        prefix=_str(d["prefix"], f"{where}.prefix") if "prefix" in d else None,
        one_of=tuple(one_of) if one_of is not None else None,
        max=_num(d["max"], f"{where}.max") if "max" in d else None,
        min=_num(d["min"], f"{where}.min") if "min" in d else None,
        max_length=_num(d["max_length"], f"{where}.max_length", integer=True) if "max_length" in d else None,
    )


def load(path: str | Path) -> Config:
    path = Path(path).resolve()
    text = path.read_text(encoding="utf-8")
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        raise ConfigError(f"{path.name}: {e}") from e

    _only(data, {"gateway", "servers", "agents"}, path.name)
    gw = data.get("gateway", {})
    _only(gw, {"state_dir", "log_retention_days", "log_arguments", "redact_keys"}, "gateway")
    state_dir = Path(_str(gw.get("state_dir", ".niyantra"), "gateway.state_dir"))
    if not state_dir.is_absolute():
        state_dir = path.parent / state_dir
    retention = _num(gw.get("log_retention_days", 180), "gateway.log_retention_days", integer=True)
    if retention < 180:
        raise ConfigError("gateway.log_retention_days must be at least 180 (CERT-In minimum)")

    servers: dict[str, ServerConn] = {}
    for name, s in data.get("servers", {}).items():
        where = f"servers.{name}"
        _only(s, {"command", "args", "env", "owner", "approved_by", "approved_on", "cwd"}, where)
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
        _only(a, {"owner", "purpose", "max_calls_per_minute", "tools"}, where)
        grants = []
        seen = set()
        for i, t in enumerate(a.get("tools", [])):
            tw = f"{where}.tools[{i}]"
            _only(t, {"server", "tool", "mode", "max_per_day", "args"}, tw)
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
                    max_per_day=_num(t["max_per_day"], f"{tw}.max_per_day", integer=True) if "max_per_day" in t else None,
                    args={k: _arg_rule(v, f"{tw}.args.{k}") for k, v in t.get("args", {}).items()},
                )
            )
        agents[aid] = Agent(
            id=aid,
            owner=_req(a, "owner", where),
            purpose=_req(a, "purpose", where),
            max_calls_per_minute=_num(a.get("max_calls_per_minute", 30), f"{where}.max_calls_per_minute", integer=True),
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
