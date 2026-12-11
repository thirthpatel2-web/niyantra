"""Command line for operators and for launching the gateway."""

from __future__ import annotations

import argparse
import unicodedata
import os
import sys
from contextlib import AsyncExitStack
from pathlib import Path

import anyio

from . import __version__
from . import config as cfgmod
from .audit import AuditLog
from . import ops
from .policy import tool_fingerprint
from .store import Store

EXAMPLE = Path(__file__).with_name("example_policy.toml")


class ServerStartError(Exception):
    pass


def _open(args):
    cfg = cfgmod.load(args.config)
    return cfg, Store(cfg.state_dir), AuditLog(cfg.state_dir)


def _who(args) -> str:
    return ops.operator()


def safe(text: object) -> str:
    """Show control characters and invisible Unicode (bidi overrides, zero-width) as visible
    codes, so a tool server or an agent cannot hide text from the person reviewing it."""
    out = []
    for ch in str(text):
        if ch in "\n\t":
            out.append(ch)
        elif unicodedata.category(ch) in ("Cc", "Cf", "Co", "Cs"):
            out.append(f"<U+{ord(ch):04X}>")
        else:
            out.append(ch)
    return "".join(out)


def cmd_init(args) -> int:
    dest = Path(args.config)
    if dest.exists():
        print(f"{dest} already exists; not overwriting.")
        return 1
    dest.write_text(EXAMPLE.read_text(encoding="utf-8"), encoding="utf-8")
    print(f"Wrote {dest}. Edit it, then run: niyantra check")
    return 0


def cmd_check(args) -> int:
    cfg = cfgmod.load(args.config)
    store = Store(cfg.state_dir)
    print(f"Policy OK: {len(cfg.agents)} agents, {len(cfg.servers)} tool servers, log retention {cfg.retention_days} days\n")
    warnings = 0
    risky_words = ("send", "pay", "refund", "delete", "transfer", "post", "write", "exec", "run", "email")
    for a in cfg.agents.values():
        stopped = " [STOPPED]" if store.killed(a.id) else ""
        print(f"agent {a.id}{stopped}: owner {a.owner}; purpose: {a.purpose}; max {a.max_calls_per_minute} calls/min")
        for g in a.tools:
            pinned = "reviewed" if store.pinned(g.server, g.tool) else "NOT REVIEWED (blocked until 'niyantra pin')"
            print(f"  - {g.server}.{g.tool}: {g.mode}, {pinned}")
            if g.mode == "allow" and any(w in g.tool.lower() for w in risky_words):
                warnings += 1
                print(f"    warning: '{g.tool}' looks consequential; CERT-In 9.7 expects a human approval gate (mode = \"approve\")")
    return 0 if warnings == 0 else 2


def cmd_token(args) -> int:
    cfg, store, audit = _open(args)
    if args.agent not in cfg.agents:
        print(f"unknown agent '{args.agent}'")
        return 1
    token = store.new_token(args.agent)
    audit.append("token_created", agent=args.agent, by=_who(args))
    print("New credential (shown once; store it as NIYANTRA_AGENT_TOKEN for this agent):")
    print(token)
    return 0


async def _connect_all(cfg, servers):
    from .gateway import stdio_connector

    stack = AsyncExitStack()
    clients = {}
    for name in servers:
        try:
            clients[name] = await stack.enter_async_context(stdio_connector(cfg.servers[name]))
        except Exception as e:
            await stack.aclose()
            raise ServerStartError(f"could not connect to tool server '{name}' ({cfg.servers[name].command}): {e}") from e
    return stack, clients


async def _list(client):
    tools, cursor = [], None
    while True:
        res = await client.list_tools(cursor=cursor, cache_mode="bypass")
        tools += res.tools
        cursor = getattr(res, "next_cursor", None)
        if not cursor:
            return tools


def cmd_inventory(args) -> int:
    cfg, store, _ = _open(args)

    async def go():
        stack, clients = await _connect_all(cfg, list(cfg.servers))
        async with stack:
            for name, c in clients.items():
                s = cfg.servers[name]
                print(f"server {name}: approved by {s.approved_by} on {s.approved_on}")
                for t in await _list(c):
                    fp = tool_fingerprint(t.name, t.description, t.input_schema)
                    p = store.pinned(name, t.name)
                    state = "reviewed" if p == fp else ("CHANGED since review" if p else "new, not reviewed")
                    print(safe(f"  - {t.name}: {state}"))

    anyio.run(go)
    return 0


def cmd_pin(args) -> int:
    cfg, store, audit = _open(args)
    if args.server not in cfg.servers:
        print(f"'{args.server}' is not in the [servers] inventory")
        return 1

    async def go():
        stack, clients = await _connect_all(cfg, [args.server])
        async with stack:
            tools = await _list(clients[args.server])
        chosen = [t for t in tools if not args.tool or t.name in args.tool]
        if not chosen:
            print("no matching tools")
            return 1
        for t in chosen:
            print(safe(f"\n== {args.server}.{t.name}\n{t.description or '(no description)'}\ninputs: {t.input_schema}"))
        if not args.yes:
            try:
                answer = input(f"\nApprove these {len(chosen)} tool descriptions for use? [y/N] ").strip().lower()
            except EOFError:
                print("\nNo terminal to confirm in; re-run with --yes after reading the descriptions above.")
                return 1
            if answer != "y":
                print("Nothing pinned.")
                return 1
        for t in chosen:
            fp = tool_fingerprint(t.name, t.description, t.input_schema)
            store.pin(args.server, t.name, fp, t.description, _who(args))
            audit.append("tool_reviewed", server=args.server, tool=t.name, fingerprint=fp, by=_who(args))
        print(f"Pinned {len(chosen)} tools.")
        return 0

    return anyio.run(go)


def cmd_approvals(args) -> int:
    _, store, _ = _open(args)
    pending = store.approvals("pending")
    if not pending:
        print("No pending approvals.")
    for a in pending:
        print(safe(f"{a.id}  agent={a.agent}  {a.server}.{a.tool}  args={a.args_json}"))
    return 0


def _decide(args, approve: bool) -> int:
    _, store, audit = _open(args)
    a = ops.decide(store, audit, args.id, approve, _who(args), args.note or "")
    print(safe(f"{'Approved' if approve else 'Denied'} {a.id} as {_who(args)}: {a.agent} -> {a.server}.{a.tool} {a.args_json}"))
    return 0


def cmd_kill(args) -> int:
    cfg, store, audit = _open(args)
    ops.kill(cfg, store, audit, args.agent, args.reason, _who(args))
    print(f"Stopped {args.agent}. Every tool call is refused until 'niyantra revive {args.agent}'.")
    return 0


def cmd_revive(args) -> int:
    cfg, store, audit = _open(args)
    ops.revive(cfg, store, audit, args.agent, _who(args))
    print(f"Revived {args.agent}.")
    return 0


def cmd_revoke(args) -> int:
    cfg, store, audit = _open(args)
    n = ops.revoke(cfg, store, audit, args.agent, _who(args))
    print(f"Revoked {n} credential(s) and stopped {args.agent}. Issue a new one with 'niyantra token', then revive.")
    return 0


def cmd_verify(args) -> int:
    _, _, audit = _open(args)
    v = audit.verify(anchor=args.anchor)
    print(f"{'OK' if v.ok else 'BROKEN'}: {v.entries} entries, {v.first_ts or '-'} to {v.last_ts or '-'}")
    if not v.ok:
        print(f"problem: {v.problem}")
    print(f"head hash: {v.head}")
    return 0 if v.ok else 3


def cmd_selftest(args) -> int:
    from .selftest import report_markdown, run_selftest

    results = anyio.run(run_selftest)
    md = report_markdown(results)
    if args.out:
        Path(args.out).write_text(md, encoding="utf-8")
    for r in results:
        print(f"{'PASS' if r.passed else 'FAIL'}  {r.ref}: {r.name}")
    print(f"\n{sum(r.passed for r in results)} of {len(results)} passed")
    return 0 if all(r.passed for r in results) else 4


def cmd_evidence(args) -> int:
    from .evidence import build

    cfg, store, audit = _open(args)
    md = None
    if args.selftest:
        from .selftest import report_markdown, run_selftest

        md = report_markdown(anyio.run(run_selftest))
    path = build(cfg, store, audit, Path(args.out), md)
    print(f"Evidence pack written: {path.parent}")
    return 0


def cmd_run(args) -> int:
    from mcp.server.stdio import stdio_server

    from .gateway import AuthError, Gateway

    cfg, store, audit = _open(args)
    token = os.environ.get("NIYANTRA_AGENT_TOKEN", "")
    try:
        gw = Gateway(cfg, args.agent, token, store, audit)
    except AuthError as e:
        print(f"niyantra: {e}", file=sys.stderr)
        return 1

    async def go():
        async with AsyncExitStack() as stack:
            await gw.start(stack)
            server = gw.mcp_server()
            async with stdio_server() as (r, w):
                await server.run(r, w, server.create_initialization_options())

    anyio.run(go)
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="niyantra", description="Control layer between AI agents and their MCP tools.")
    p.add_argument("--version", action="version", version=f"niyantra {__version__}")
    p.add_argument("-c", "--config", default=os.environ.get("NIYANTRA_CONFIG", "niyantra.toml"))
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_):
        sp = sub.add_parser(name, help=help_)
        sp.set_defaults(fn=fn)
        return sp

    add("init", cmd_init, "write an example policy file")
    add("check", cmd_check, "validate the policy and show agents, tools and review status")
    add("token", cmd_token, "issue a credential for an agent").add_argument("agent")
    add("inventory", cmd_inventory, "connect to each tool server and show new or changed tools")
    sp = add("pin", cmd_pin, "review and approve a server's tool descriptions")
    sp.add_argument("server")
    sp.add_argument("--tool", action="append", help="only these tools (repeatable)")
    sp.add_argument("--yes", action="store_true", help="skip the confirmation prompt")
    add("approvals", cmd_approvals, "list requests waiting for a person")
    for name, ok in (("approve", True), ("deny", False)):
        sp = add(name, lambda a, ok=ok: _decide(a, ok), f"{name} a waiting request")
        sp.add_argument("id")
        sp.add_argument("--note", help="why (saved in the audit log)")
    sp = add("kill", cmd_kill, "emergency stop: refuse every tool call from an agent")
    sp.add_argument("agent")
    sp.add_argument("--reason", required=True)
    sp = add("revive", cmd_revive, "allow a stopped agent to run again")
    sp.add_argument("agent")
    sp = add("revoke", cmd_revoke, "revoke all of an agent's credentials and stop it")
    sp.add_argument("agent")
    add("verify", cmd_verify, "check the audit log has not been altered").add_argument(
        "--anchor", help="a head hash you saved earlier; checks it is still in the log")
    add("selftest", cmd_selftest, "run CERT-In 10.4 agent attacks against the controls").add_argument("--out")
    sp = add("evidence", cmd_evidence, "write an evidence pack for an auditor")
    sp.add_argument("--out", default="evidence")
    sp.add_argument("--selftest", action="store_true", help="include a fresh self-test report")
    add("run", cmd_run, "run the gateway for one agent over stdio (token in NIYANTRA_AGENT_TOKEN)").add_argument("--agent", required=True)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except cfgmod.ConfigError as e:
        print(f"policy error: {e}", file=sys.stderr)
        return 1
    except ops.OpError as e:
        print(f"niyantra: {e}", file=sys.stderr)
        return 1
    except ServerStartError as e:
        print(f"niyantra: {e}", file=sys.stderr)
        return 1
    except FileNotFoundError as e:
        print(f"not found: {e.filename}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
