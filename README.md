# niyantra

**A control layer between AI agents and their tools.** niyantra sits between an agent (Claude, Cursor,
your own LangGraph app, anything that speaks MCP) and the MCP tool servers it uses. Every tool call
passes through it, so you decide who the agent is, what it may touch, what needs a human, and you keep
a tamper-evident record of everything it did.

It is built to produce the evidence asked for in **CERT-In's AI Security Auditing Guidelines v1.0**
(CISG-2026-04, 4 Nov 2026), section 9.7 "Agentic AI Security", and the agent tests in section 10.4.

> Status: v0.1, early. Tested on Windows and Python 3.12 with the MCP Python SDK 2.3. Use it, break it, open issues.

## What it does

| Control | How | CERT-In 9.7 |
|---|---|---|
| Agent identity | Each agent has an owner, a purpose and its own credential | documented identities, objectives |
| Approved tools only | The agent sees and can call only the tools granted to it | approved tools |
| Permission limits | Folder limits, value lists, maximum amounts, length limits per argument | permission boundaries |
| Action budgets | Calls per minute per agent, uses per day per tool | action limits |
| No inherited permissions | Tool servers get only the environment variables you list | no automatic inheritance |
| Human approval | Risky tools pause; a person approves that exact request, once | approval gates |
| Tamper-evident log | Every decision and result in a SHA-256 hash chain, with secrets redacted | protected execution logs |
| Emergency stop | `niyantra kill` blocks a running agent at once and stays on after restarts | interruption, no auto-restart |
| Credential revocation | `niyantra revoke` cuts the agent off mid-session | credential revocation |
| Connection inventory | Only servers listed in the policy can be reached | approved inventory |
| Tool review and pinning | New tools are blocked until reviewed; a tool whose description changes later is hidden and refused | metadata validation, assessment before use |
| Evidence pack | `niyantra evidence` writes the files an auditor asks for, mapped to checklist IDs | - |
| Self-test | `niyantra selftest` runs the 10.4 agent attacks against the controls | section 10.4 |

## Quick start (5 minutes, uses a built-in fake tool server)

```bash
pip install git+https://github.com/thirthpatel2-web/niyantra   # or: pip install -e . from a clone
niyantra init                      # writes niyantra.toml, an example policy
niyantra token helpdesk            # prints the agent's credential once
niyantra pin support               # review the demo server's tools and approve them
niyantra check                     # shows agents, tools and warnings
niyantra selftest                  # runs the CERT-In 10.4 agent attacks
```

Connect an MCP client (for example Claude Desktop's `claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "helpdesk-tools": {
      "command": "niyantra",
      "args": ["-c", "C:/path/to/niyantra.toml", "run", "--agent", "helpdesk"],
      "env": { "NIYANTRA_AGENT_TOKEN": "nyt_..." }
    }
  }
}
```

Operator commands while it runs:

```bash
niyantra approvals                 # what is waiting for a person
niyantra approve 3f9c2a1b          # or: niyantra deny 3f9c2a1b
niyantra kill helpdesk --reason "sending odd emails"
niyantra revive helpdesk
niyantra revoke helpdesk           # revoke credentials and stop
niyantra verify                    # check the log was not altered
niyantra evidence --selftest --out evidence/
```

## The policy file

```toml
[servers.support]                  # approved connection
command = "{python}"
args = ["-m", "niyantra.demo"]
owner = "support-team"
approved_by = "asha"
approved_on = "2026-12-12"

[agents.helpdesk]                  # identity, owner, objective
owner = "support-team"
purpose = "Answer customer tickets"
max_calls_per_minute = 30

[[agents.helpdesk.tools]]
server = "support"
tool = "read_file"
args = { path = { prefix = "/data/tickets/" } }

[[agents.helpdesk.tools]]
server = "support"
tool = "refund"
mode = "approve"                   # a person must approve each request
args = { amount = { max = 2000 } }
```

Argument rules: `prefix` (paths are normalised and `..` is refused; URLs are matched as text),
`one_of`, `max`, `max_length`. An argument that has a rule must be given explicitly, and arguments
the tool's reviewed schema does not declare are refused.

## Honest limits (read before relying on it)

- **Not a certificate.** It gives an auditor evidence for section 9.7 controls. Risk tiering, model
  testing, data governance, 6-hour incident reporting and the organisational parts of the guidelines
  are yours to handle.
- **The log is tamper-evident, not tamper-proof.** Someone with write access to the state folder can
  rewrite the whole chain. Keep the state folder out of the agent's reach, and send the head hash
  (`niyantra verify`) to someone outside the machine regularly.
- **Run the agent as a different OS user from the state folder** if you can. If the agent can edit
  `niyantra.toml` or `.niyantra/`, it can change its own rules.
- **Tool outputs are not inspected.** Prompt injection arriving inside tool results is not filtered.
- **Path rules work on text**, not the real file system: they do not follow symlinks, and they are
  case-sensitive.
- **Approvals are exact-match** for 15 minutes and single-use.
- **Not built yet:** agent-to-agent delegation controls (9.9), rollback (9.7), HTTP transport, a web
  dashboard, alerts.

## Development

```bash
python -m venv .venv && .venv/Scripts/pip install -e ".[test]"   # Linux/macOS: .venv/bin/pip
pytest
```

The CERT-In requirement-to-feature mapping is in [docs/cert-in-checklist.md](docs/cert-in-checklist.md).

## License

Apache-2.0. Not affiliated with or endorsed by CERT-In.
