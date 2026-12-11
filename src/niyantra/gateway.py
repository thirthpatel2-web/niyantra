"""The MCP gateway: an MCP server facing the agent, MCP clients facing the real tool servers.

The agent only ever sees tools it was granted, under the name <server>__<tool>.
Every call passes through the policy engine before it reaches a real server.
"""

from __future__ import annotations

import os
import secrets
from contextlib import AsyncExitStack
from typing import Any, Callable

from mcp import Client, StdioServerParameters, types
from mcp.server import Server

from . import __version__
from .audit import AuditLog
from .config import SEP, Config, ServerConn
from .policy import Engine, tool_fingerprint
from .store import Store

Connector = Callable[[ServerConn], Client]
MAX_PAGES = 50


def stdio_connector(conn: ServerConn) -> Client:
    # Real servers get only the env listed in the policy, on top of the MCP SDK's short
    # list of safe variables (PATH, TEMP, ...). The user's own secrets are not inherited (A6).
    return Client(StdioServerParameters(command=conn.command, args=list(conn.args), env=conn.env, cwd=conn.cwd))


class AuthError(Exception):
    pass


def _text(result: types.CallToolResult) -> str:
    return "\n".join(c.text for c in result.content if isinstance(c, types.TextContent))


def _error(msg: str) -> types.CallToolResult:
    return types.CallToolResult(content=[types.TextContent(text=f"[niyantra] blocked: {msg}")], is_error=True)


class Gateway:
    def __init__(self, cfg: Config, agent_id: str, token: str, store: Store, audit: AuditLog, connect: Connector = stdio_connector):
        if agent_id not in cfg.agents:
            raise AuthError(f"agent '{agent_id}' is not in the policy file")
        if store.token_agent(token) != agent_id:
            audit.append("auth_failed", agent=agent_id)
            raise AuthError("the agent token is missing, wrong or revoked")
        self.cfg, self.agent, self.token = cfg, cfg.agents[agent_id], token
        self.store, self.audit = store, audit
        self.engine = Engine(cfg, store, audit)
        self.connect = connect
        self.session = secrets.token_hex(6)
        self.upstreams: dict[str, Client] = {}
        self._alerted: set[tuple[str, str]] = set()

    async def start(self, stack: AsyncExitStack) -> None:
        for name in sorted({g.server for g in self.agent.tools}):
            self.upstreams[name] = await stack.enter_async_context(self.connect(self.cfg.servers[name]))
        self.audit.append("session_start", agent=self.agent.id, session=self.session, pid=os.getpid(),
                          servers=sorted(self.upstreams), policy_sha256=self.cfg.sha256)

    async def live_tools(self, server: str) -> dict[str, types.Tool]:
        tools: dict[str, types.Tool] = {}
        cursor = None
        for _ in range(MAX_PAGES):
            res = await self.upstreams[server].list_tools(cursor=cursor, cache_mode="bypass")
            for t in res.tools:
                if t.name in tools:  # a server listing one name twice is ambiguous: offer neither
                    tools[t.name] = None  # type: ignore[assignment]
                else:
                    tools[t.name] = t
            cursor = getattr(res, "next_cursor", None)
            if not cursor:
                return {k: v for k, v in tools.items() if v is not None}
        raise RuntimeError(f"server '{server}' returned more than {MAX_PAGES} pages of tools")

    async def list_tools(self) -> list[types.Tool]:
        out = []
        for g in self.agent.tools:
            live = (await self.live_tools(g.server)).get(g.tool)
            if live is None:
                continue
            fp = tool_fingerprint(live.name, live.description, live.input_schema)
            pinned = self.store.pinned(g.server, g.tool)
            if pinned != fp:
                key = (g.server, g.tool)
                if key not in self._alerted:  # hide it and raise one alert per session
                    self._alerted.add(key)
                    self.audit.append("tool_hidden", agent=self.agent.id, server=g.server, tool=g.tool,
                                      reason="unreviewed" if pinned is None else "changed", session=self.session)
                continue
            note = " [needs human approval]" if g.mode == "approve" else ""
            out.append(types.Tool(name=g.exposed_name, description=(live.description or "") + note,
                                  input_schema=live.input_schema))
        return out

    async def call_tool(self, name: str, args: dict[str, Any]) -> types.CallToolResult:
        server, sep, tool = name.partition(SEP)
        if not sep or server not in self.cfg.servers:
            self.audit.append("tool_call", agent=self.agent.id, server=server, tool=tool or name, allowed=False,
                              decision="NOT_GRANTED", reason="unknown tool name", session=self.session)
            return _error(f"unknown tool '{name}'")

        if self.store.token_agent(self.token) != self.agent.id:  # revocation takes effect at once (A11)
            self.audit.append("tool_call", agent=self.agent.id, server=server, tool=tool, allowed=False,
                              decision="CREDENTIAL_REVOKED", reason="agent credential was revoked", session=self.session)
            return _error("this agent's credential was revoked")

        live, schema = None, None
        if server in self.upstreams:
            try:
                t = (await self.live_tools(server)).get(tool)
            except Exception as e:
                self.audit.append("tool_call", agent=self.agent.id, server=server, tool=tool, allowed=False,
                                  decision="SERVER_ERROR", reason=str(e)[:200], session=self.session)
                return _error(f"could not read the tool list from '{server}'")
            if t:
                live, schema = tool_fingerprint(t.name, t.description, t.input_schema), t.input_schema

        d = self.engine.check(self.agent.id, server, tool, args, live, session=self.session, live_schema=schema)
        if not d.allowed:
            return _error(d.reason)
        try:
            result = await self.upstreams[server].call_tool(tool, args)
        except Exception as e:  # report upstream failure as a tool error, and log it
            self.engine.record_result(self.agent.id, server, tool, True, repr(e), session=self.session)
            return types.CallToolResult(content=[types.TextContent(text=f"tool failed: {e}")], is_error=True)
        self.engine.record_result(self.agent.id, server, tool, bool(result.is_error), _text(result), session=self.session)
        return result

    def mcp_server(self) -> Server:
        async def on_list(ctx, params) -> types.ListToolsResult:
            return types.ListToolsResult(tools=await self.list_tools())

        async def on_call(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
            return await self.call_tool(params.name, params.arguments or {})

        return Server("niyantra", version=__version__,
                      instructions=f"Tools for agent '{self.agent.id}', governed by niyantra.",
                      on_list_tools=on_list, on_call_tool=on_call)
