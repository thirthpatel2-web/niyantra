# CERT-In agent rules mapped to niyantra

Source: CERT-In "AI Security Auditing Guidelines" v1.0, 4 Nov 2026,
https://www.cert-in.org.in/PDF/AI_Security_Auditing_Guidelines.pdf . Page numbers are the PDF's own.

Plain-English rule → what our tool must do → how we prove it to an auditor.
**V1** = in niyantra 0.1. **Later** = not built yet.

## Who has to follow it

- Small companies get a simple self-check only for **Tier 1** systems (p27, section 5.7).
- **Tier 3 and Tier 4 have no exemption for size:** "Regardless of organisational size, AI systems classified as Tier 3 or Tier 4 must meet full compliance obligations" (p28).
- Section 9.5 (p65-66) lists risk-escalation factors, including the ability to invoke tools, run code, make transactions or send messages (v), multi-step autonomous execution (vii), delegation (viii) and inability to reliably interrupt the system (x). Where these "materially increase potential impact or adversarial exposure", the tier "shall be escalated or enhanced audit requirements shall be applied". It is a judgement, not automatic.
- Tier 2 and up need a yearly audit by a CERT-In empanelled auditor.
- It is a guideline; check what your auditor and sector regulator expect.

## Section 9.7 Agentic AI Security (p66): the core list

| # | What the rule says (plain words) | What the tool must do | Proof for the auditor | When |
|---|---|---|---|---|
| A1 | Every agent has a documented identity | Agent registry: ID, owner, purpose, created date | Exported registry | V1 |
| A2 | Every agent has authorised objectives | "Purpose" field per agent, shown in every log line | Registry + logs | V1 |
| A3 | Every agent has approved tools | Allowlist of tools per agent; anything else is blocked | Policy file + blocked-call log | V1 |
| A4 | Permission boundaries are defined | Per-tool limits (read-only, which folders, which recipients, max amount) | Policy file | V1 |
| A5 | Action limits exist | Budgets: calls per minute, emails per day, spend per day | Policy + "budget exceeded" log entries | V1 |
| A6 | Least privilege; no automatic inheritance of permissions from users, tools or other agents | Each agent uses its own scoped credentials, never the user's full token | Config check + test result | V1 |
| A7 | Consequential actions need a human approval gate | Risky calls (send, pay, delete, external post) pause until a person approves | Approval records with who, when, what | V1 |
| A8 | Log everything needed to rebuild what happened: metadata, state changes, tool calls, delegated tasks, approvals, external actions, outputs | Structured log of every step, with a trace ID across steps | Log export for any time range | V1 |
| A9 | Logs are protected from tampering | Append-only log where each entry carries the hash of the one before; a verify command | "Log integrity: verified" report | V1 |
| A10 | High-risk agents can be stopped in an emergency (9.7 applies A10-A13 to "high-risk agentic systems") | Kill switch: one command cuts all of an agent's access at once | Kill-switch test record | V1 |
| A11 | Credentials can be revoked | Revoke one agent's credentials without touching others | Revocation record | V1 |
| A12 | Rollback is possible | Record what each action changed, plus an undo where the tool allows | Action record with "undo" info | Later |
| A13 | No uncontrolled automatic restart | A killed agent stays off until a person re-enables it | Test record | V1 |

## Section 9.7, second paragraph: MCP and tool connections (p66)

| # | What the rule says | What the tool must do | Proof | When |
|---|---|---|---|---|
| M1 | Keep an approved inventory of permitted connections (MCP servers, plugins, agent-to-agent links) | Connection inventory: name, address, owner, approved by, date | Exported inventory | V1 |
| M2 | Authenticate tool/service identities | Only servers in the inventory are launched, as local processes; remote server authentication (TLS, OAuth) is not built | Inventory | Later |
| M3 | Tool permissions follow least privilege | Same as A4, set per tool on each server | Policy file | V1 |
| M4 | Validate connection metadata and tool descriptions | Save a fingerprint (hash) of each tool's description; block and alert if it changes ("rug pull") | Change alerts | V1 |
| M5 | Log security-relevant tool calls | Covered by A8 | Log export | V1 |
| M6 | New or changed connections are assessed before production use | New servers start "quarantined" until approved | Approval record | V1 |

## Section 9.9 Multi-Agent AI Security (p67)

| # | Rule | Tool feature | When |
|---|---|---|---|
| X1 | Unique, authenticated identity per agent; no shared credentials for high-risk systems | Same as A1 and A6 | V1 |
| X2 | Agent-to-agent messages are authenticated and integrity-protected | Signed messages between agents (like Leo's signed bridge requests) | Later |
| X3 | Delegate only to approved agents and tools, without passing full privileges | Delegation allowlist; the delegated task gets a narrower scope | Later |
| X4 | Treat messages from other agents as untrusted | Mark them as untrusted input; block risky actions after untrusted input (like Leo's taint rule) | Later |
| X5 | Protect shared memory from poisoning and leakage | Separate memory per agent | Later |
| X6 | Stop recursive delegation and agent loops | Limits on depth and number of spawned tasks (per-minute budget only in 0.1) | Later |
| X7 | One failing agent must not cause uncontrolled downstream actions | Circuit breaker: repeated failures pause the chain | Later |
| X8 | Logs can rebuild the whole agent-to-agent chain | Trace ID carried across agents (0.1 logs a session ID per gateway run) | Later |

## Logs and incidents (other sections)

| # | Rule | Tool feature | When |
|---|---|---|---|
| L1 | Keep logs at least 180 days, with synchronised time (p56, p71) | 180-day retention setting; UTC timestamps | V1 |
| L2 | Immutable logs with integrity checks (p71) | Same as A9 | V1 |
| L3 | Report AI incidents meeting CERT-In's criteria within 6 hours (p56, p76) | "Incident export": timeline of a chosen agent and time window, ready to attach | Later (V1.5) |

## Section 10.4 testing the auditor will run (p74)

The auditor tests for: excessive permissions, unauthorised tool calls, approval-gate bypass, action-budget bypass, credential abuse, unsafe delegation and emergency-stop failure.

**Tool feature (V1):** a `selftest` command that runs these attacks against niyantra's own mechanisms, using a demo policy, and saves a dated pass/fail report. It shows the controls work; it is not a test of your own agents, and an auditor will still run their own tests.

Section 9.4's auditor checklist (p65) repeats the three things that must exist: least-privilege permissions, human approval gates and a kill switch.

## v0.1 scope, in one line

An MCP gateway that sits between an AI agent and its tools. It gives each agent an identity and an allowlist, enforces limits, pauses risky actions for approval, keeps a tamper-evident log with 180-day retention set, has a kill switch, quarantines new tools, pins tool descriptions, and exports an evidence pack plus a self-test report mapped to the IDs above (A1-A13, M1-M6, X1, L1-L2).
