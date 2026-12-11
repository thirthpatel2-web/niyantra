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
