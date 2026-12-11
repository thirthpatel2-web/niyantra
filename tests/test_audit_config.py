from __future__ import annotations

import pytest

from niyantra import config as cfgmod
from niyantra.audit import AuditLog


def test_chain_verifies(tmp_path):
    log = AuditLog(tmp_path)
    for i in range(5):
        log.append("x", i=i)
    r = log.verify()
    assert r.ok and r.entries == 5


@pytest.mark.parametrize(
    "tamper,expect",
    [
        ("UPDATE log SET body='{\"i\":99}' WHERE seq=3", "entry 3 was modified"),
        ("DELETE FROM log WHERE seq=2", "entry 2 is missing"),
        ("UPDATE log SET prev='abc' WHERE seq=4", "entry 4"),
    ],
)
def test_tampering_is_detected(tmp_path, tamper, expect):
    log = AuditLog(tmp_path)
    for i in range(5):
        log.append("x", i=i)
    log.db.execute(tamper)
    r = log.verify()
    assert not r.ok and expect in r.problem


def test_retention_below_cert_in_minimum_rejected(tmp_path):
    p = tmp_path / "p.toml"
    p.write_text("[gateway]\nlog_retention_days = 30\n", encoding="utf-8")
    with pytest.raises(cfgmod.ConfigError, match="180"):
        cfgmod.load(p)


def test_tool_on_unapproved_server_rejected(tmp_path):
    p = tmp_path / "p.toml"
    p.write_text(
        '[agents.a]\nowner="o"\npurpose="p"\n[[agents.a.tools]]\nserver="ghost"\ntool="t"\n', encoding="utf-8"
    )
    with pytest.raises(cfgmod.ConfigError, match="inventory"):
        cfgmod.load(p)


def test_agent_needs_owner_and_purpose(tmp_path):
    p = tmp_path / "p.toml"
    p.write_text('[agents.a]\nowner="o"\n', encoding="utf-8")
    with pytest.raises(cfgmod.ConfigError, match="purpose"):
        cfgmod.load(p)


def test_truncating_newest_entries_is_detected(tmp_path):
    log = AuditLog(tmp_path)
    for i in range(5):
        log.append("x", i=i)
    log.db.execute("DELETE FROM log WHERE seq>3")
    r = log.verify()
    assert not r.ok and "missing from the end" in r.problem


def test_deleted_database_is_detected(tmp_path):
    log = AuditLog(tmp_path)
    for i in range(3):
        log.append("x", i=i)
    log.close()
    (tmp_path / "audit.db").unlink()
    for extra in ("audit.db-wal", "audit.db-shm"):
        (tmp_path / extra).unlink(missing_ok=True)
    r = AuditLog(tmp_path).verify()
    assert not r.ok


def test_anchor_detects_rewritten_history(tmp_path):
    log = AuditLog(tmp_path / "a")
    log.append("x", i=1)
    anchor = log.append("x", i=2)
    assert log.verify(anchor=anchor).ok
    other = AuditLog(tmp_path / "b")
    other.append("x", i=1)
    assert not other.verify(anchor=anchor).ok


@pytest.mark.parametrize(
    "tool_line",
    [
        'max_per_dya = 3',                        # typo must not silently drop a limit
        'args = { to = { one_of = "x" } }',        # string instead of list
        'args = { amount = { max = "500" } }',     # number in quotes
        'args = { amount = 500 }',                 # rule not a table
    ],
)
def test_policy_mistakes_are_refused(tmp_path, tool_line):
    p = tmp_path / "p.toml"
    p.write_text(
        '[servers.s]\ncommand="x"\nowner="o"\napproved_by="a"\napproved_on="2026-12-12"\n'
        '[agents.a]\nowner="o"\npurpose="p"\n[[agents.a.tools]]\nserver="s"\ntool="t"\n' + tool_line + "\n",
        encoding="utf-8",
    )
    with pytest.raises(cfgmod.ConfigError):
        cfgmod.load(p)


def test_url_prefix_rules():
    from niyantra.config import ArgRule
    from niyantra.policy import _check_arg

    rule = ArgRule(prefix="https://api.example.com/v1/")
    assert _check_arg("u", "https://api.example.com/v1/orders", rule) is None
    for bad in ["https://api.example.com.evil.test/v1/", "https://api.example.com@evil.test/v1/",
                "https://api.example.com/v1/../admin", "https://api.example.com/v1/%2e%2e/admin",
                "http://api.example.com/v1/x", "https://api.example.com/v2/x"]:
        assert _check_arg("u", bad, rule) is not None, bad


def test_huge_and_encoded_values():
    from niyantra.config import ArgRule
    from niyantra.policy import _check_arg

    assert _check_arg("a", 10**400, ArgRule(max=2000)) is not None
    assert _check_arg("a", 10**400, ArgRule(min=1)) is None
    assert _check_arg("p", "/data/tickets/%2e%2e/%2e%2e/etc/passwd", ArgRule(prefix="/data/tickets/")) is not None
