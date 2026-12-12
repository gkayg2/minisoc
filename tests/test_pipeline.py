"""End-to-end tests: parsers on real-format log lines, and the full simulated attack."""

import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from minisoc.engine import load_rules, run_rules
from minisoc.parsers import load_logs, parse_auth_log, parse_windows_jsonl, parse_access_log, parse_iso
from minisoc.simulate import generate

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules(ROOT / "rules")
DAY = datetime(2026, 11, 14, tzinfo=timezone.utc)
ALL_RULE_IDS = {r.id for r in RULES}


# ---------------------------------------------------------------- parsers

def test_parse_iso_handles_windows_precision():
    dt = parse_iso("2026-11-14T09:15:00.1234567Z")
    assert dt.year == 2026 and dt.microsecond == 123456 and dt.tzinfo is not None


def test_auth_log_both_timestamp_styles(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text(
        "Nov  4 02:40:01 web01 sshd[1234]: Failed password for invalid user admin from 203.0.113.66 port 5000 ssh2\n"
        "2026-11-14T02:41:00.123456+00:00 web01 sshd[99]: Accepted password for deploy from 203.0.113.66 port 5001 ssh2\n"
        "Nov 14 03:00:00 web01 CRON[5]: pam_unix(cron:session): session opened\n"   # ignored
    )
    evs = list(parse_auth_log(p, year=2026))
    assert [(e.outcome, e.user) for e in evs] == [("failure", "admin"), ("success", "deploy")]
    assert evs[0].timestamp.day == 4


def test_windows_parser_bom_and_sysmon(tmp_path):
    p = tmp_path / "windows.jsonl"
    rec = {"TimeCreated": "2026-11-14T09:20:41.0000000Z", "EventID": 1,
           "Channel": "Microsoft-Windows-Sysmon/Operational", "Computer": "WS-03.corp.local",
           "EventData": {"Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                         "ParentImage": "C:\\Program Files\\Microsoft Office\\root\\Office16\\WINWORD.EXE",
                         "CommandLine": "powershell -enc AAAA", "User": "CORP\\jsmith"}}
    p.write_text(json.dumps(rec) + "\n", encoding="utf-8-sig")   # PowerShell 5.1 writes a BOM
    (e,) = list(parse_windows_jsonl(p))
    assert e.host == "ws-03" and e.process == "powershell.exe" and e.parent_process == "winword.exe"


def test_access_log_decodes_url(tmp_path):
    p = tmp_path / "access.log"
    p.write_text('1.2.3.4 - - [14/Nov/2026:02:16:30 +0000] "GET /p?id=1%27%20OR%20%271%27=%271 HTTP/1.1" '
                 '500 12 "-" "sqlmap/1.8"\n')
    (e,) = list(parse_access_log(p))
    assert e.get("url_decoded") == "/p?id=1' OR '1'='1"
    assert e.status_code == 500 and e.outcome == "failure"


def test_ms012_correlates_backdoor_admin_by_sid(tmp_path):
    """Real Windows 4732 events on a workstation record the added member only as a
    SID (MemberName is "-"), so MS-012 must correlate create->admin by SID, not name.
    Regression for the backdoor-admin detection against live telemetry."""
    sid = "S-1-5-21-2161469020-398186129-2986553957-1002"
    recs = [
        {"TimeCreated": "2026-11-14T09:30:00.0000000Z", "EventID": 4720, "Channel": "Security",
         "Computer": "WS01", "EventData": {"SubjectUserName": "vagrant",
            "TargetUserName": "svc_backup", "TargetSid": sid}},
        {"TimeCreated": "2026-11-14T09:30:05.0000000Z", "EventID": 4732, "Channel": "Security",
         "Computer": "WS01", "EventData": {"SubjectUserName": "vagrant",
            "TargetUserName": "Administrators", "MemberName": "-", "MemberSid": sid}},
    ]
    p = tmp_path / "windows_ws01.jsonl"
    p.write_text("".join(json.dumps(r) + "\n" for r in recs), encoding="utf-8")
    alerts = run_rules(RULES, load_logs(tmp_path, year=2026))
    fired = {a.rule_id: a for a in alerts}
    assert "MS-012" in fired, "backdoor admin (create -> admin by SID) not correlated"
    assert fired["MS-012"].entity == {"account_key": sid}
    assert "MS-010" in fired and fired["MS-010"].entity.get("target_user") == "svc_backup"


# ---------------------------------------------------------------- end to end

@pytest.fixture(scope="module")
def attack_alerts(tmp_path_factory):
    d = tmp_path_factory.mktemp("attack")
    generate(d, day=DAY, seed=42, attacks=True)
    return run_rules(RULES, load_logs(d, year=2026))


def test_every_rule_catches_its_attack(attack_alerts):
    fired = {a.rule_id for a in attack_alerts}
    assert fired == ALL_RULE_IDS, f"missed: {ALL_RULE_IDS - fired}"


def test_attack_story_entities(attack_alerts):
    by_id = {}
    for a in attack_alerts:
        by_id.setdefault(a.rule_id, a)
    assert by_id["MS-005"].entity == {"src_ip": "203.0.113.66", "host": "web01"}
    assert by_id["MS-006"].details["distinct_user"] >= 10
    assert by_id["MS-014"].entity["dst_ip"] == "192.0.2.150"
    assert by_id["MS-012"].entity == {"account_key": "svc_backup2"}
    assert by_id["MS-003"].count == 28        # every sqlmap request, even URL-encoded ones


@pytest.mark.parametrize("seed", [1, 7, 42, 1234])
def test_benign_traffic_has_no_serious_alerts(tmp_path, seed):
    """False-positive test: a normal day should only yield the legit new-hire account."""
    generate(tmp_path, day=DAY, seed=seed, attacks=False)
    alerts = run_rules(RULES, load_logs(tmp_path, year=2026))
    assert [(a.rule_id, a.entity.get("target_user")) for a in alerts] == [("MS-010", "new.hire")]
