"""Regression test for the assets.json contract between the lab log collector
(lab/collect/collect_logs.ps1) and MiniSOC's report.

The lab collector writes assets.json as {ip: {"hostname": ..., "role": ...}}.
An earlier version wrote {ip: "hostname"}, which made report rendering crash with
`TypeError: string indices must be integers`. These tests pin the expected shape:
the documented nested-object format must render and label the entity, and a bare
string value must not raise (graceful, even if unlabeled).
"""

from datetime import datetime, timezone

from minisoc.report import _entity, render_html
from minisoc.engine import Alert


def _alert(ip="192.168.60.50"):
    now = datetime(2026, 12, 12, 16, 23, tzinfo=timezone.utc)
    return Alert(
        rule_id="MS-001", title="Web Directory Brute Force / Scanning",
        severity="medium", description="scan", mitre={"technique": "T1595.003"},
        first_seen=now, last_seen=now, entity={"src_ip": ip}, count=42,
    )


def test_entity_labels_with_nested_assets():
    # The format the collector actually writes (and simulate.py uses).
    assets = {"192.168.60.50": {"hostname": "kali", "role": "Attacker"}}
    label = _entity(_alert(), assets)
    assert "192.168.60.50" in label
    assert "kali" in label          # hostname is shown


def test_entity_ignores_unknown_ip():
    label = _entity(_alert("10.9.9.9"), {"192.168.60.50": {"hostname": "kali"}})
    assert "10.9.9.9" in label      # still shown, just not labeled


def test_report_renders_with_nested_assets():
    assets = {"192.168.60.50": {"hostname": "kali", "role": "Attacker"}}
    out = render_html([_alert()], [], [], assets)
    assert "MS-001" in out and "kali" in out


def test_entity_tolerates_string_assets():
    # The old, wrong shape must not crash the report (it just won't add a label).
    out = render_html([_alert()], [], [], {"192.168.60.50": "kali"})
    assert "MS-001" in out
