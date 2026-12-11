# Changelog

## 0.1.1 (12 Dec 2026)

Fixes from an independent red-team review, a first-user install test and a document review
against the CERT-In guidelines.

- Policy files: unknown keys and wrong value types are now errors (a typo could silently remove a limit).
- Argument rules: new `min`; NaN, Infinity and huge numbers handled; `one_of` checks type; `max_length`
  applies to text only; URL prefixes compare scheme, host and port and refuse `@`, `..` and `%2e%2e`;
  path rules refuse percent-encoded `..`.
- Approvals: count only if the decision is in the audit log; denied requests are reported, not re-queued;
  new requests spend the per-minute budget; at most 20 waiting per agent; approver is the OS account.
- Audit log: `audit.head` detects deleted newest entries or a deleted database; `verify --anchor`;
  every call records the policy file hash; secret formats inside values are redacted.
- CLI: `kill`, `revive`, `revoke` refuse unknown agent names; control characters and invisible Unicode
  are shown as codes in `pin` and `approvals`; `pin` without a terminal explains `--yes`.
- Gateway: tool-list paging capped; duplicate tool names are not offered; failures are logged and refused.
- Evidence pack: raw policy no longer copied (it may hold secrets); stop/revoke history from the log;
  claims narrowed to what is evidenced.
- Docs: removed an unverified document identifier; corrected overstated claims.

## 0.1.0 (12 Dec 2026)

First version.
