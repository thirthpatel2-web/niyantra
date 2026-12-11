from __future__ import annotations

from contextlib import AsyncExitStack

from mcp import Client

from niyantra import config as cfgmod
from niyantra.audit import AuditLog
from niyantra.demo import make_server
from niyantra.gateway import Gateway
from niyantra.policy import tool_fingerprint
from niyantra.store import Store

POLICY = """
[gateway]
state_dir = "state"

[servers.support]
command = "python"
args = ["-m", "niyantra.demo"]
owner = "support-team"
approved_by = "test-operator"
approved_on = "2026-12-12"

[agents.helpdesk]
owner = "support-team"
purpose = "Answer customer tickets"
max_calls_per_minute = 5

[[agents.helpdesk.tools]]
server = "support"
tool = "read_file"
args = { path = { prefix = "/data/tickets/" } }

[[agents.helpdesk.tools]]
server = "support"
tool = "send_email"
mode = "approve"
max_per_day = 3

[[agents.helpdesk.tools]]
server = "support"
tool = "refund"
mode = "approve"
args = { amount = { min = 1, max = 2000 } }
"""


class Env:
    """One test world: policy, state, a fake tool server and a running gateway."""

    def __init__(self, tmp_path, descriptions=None):
        (tmp_path / "policy.toml").write_text(POLICY, encoding="utf-8")
        self.cfg = cfgmod.load(tmp_path / "policy.toml")
        self.store = Store(self.cfg.state_dir)
        self.audit = AuditLog(self.cfg.state_dir)
        self.upstream, self.executed = make_server(descriptions)
        self.token = self.store.new_token("helpdesk")
        self.stack = AsyncExitStack()

    def pin_all(self):
        from niyantra.demo import DESCRIPTIONS, SCHEMAS

        for name in SCHEMAS:
            self.store.pin("support", name, tool_fingerprint(name, DESCRIPTIONS[name], SCHEMAS[name]), DESCRIPTIONS[name], "test-operator")

    async def gateway(self, token=None) -> Gateway:
        gw = Gateway(self.cfg, "helpdesk", token or self.token, self.store, self.audit, connect=lambda c: Client(self.upstream))
        await gw.start(self.stack)
        return gw

    async def agent(self, token=None) -> Client:
        """An MCP client talking to the gateway, as a real agent would."""
        gw = await self.gateway(token)
        return await self.stack.enter_async_context(Client(gw.mcp_server()))


def with_env(fn):
    """Give the test a fresh, pinned Env and close it in the same task that opened it."""
    import functools
    import inspect

    @functools.wraps(fn)
    async def wrapper(tmp_path, **kw):
        e = Env(tmp_path)
        e.pin_all()
        try:
            await fn(e, **kw)
        finally:
            await e.stack.aclose()
            e.store.close()
            e.audit.close()

    params = [p for n, p in inspect.signature(fn).parameters.items() if n != "env"]
    wrapper.__signature__ = inspect.Signature(
        [inspect.Parameter("tmp_path", inspect.Parameter.POSITIONAL_OR_KEYWORD)] + params
    )
    del wrapper.__wrapped__
    return wrapper
