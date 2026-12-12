"""Unit tests for the rule engine: each rule type in isolation with tiny hand-built events."""

from datetime import datetime, timedelta, timezone

import pytest

from minisoc.engine import Rule, matches, parse_window, run_rules
from minisoc.event import Event

T0 = datetime(2026, 11, 14, 12, 0, tzinfo=timezone.utc)


def ev(sec, **kw):
    base = dict(source="linux_auth", host="web01", action="ssh_login", outcome="failure")
    base.update(kw)
    return Event(T0 + timedelta(seconds=sec), base.pop("source"), base.pop("host"),
                 base.pop("action"), base.pop("outcome"), **base)


def rule(**spec):
    spec.setdefault("id", "T-1")
    spec.setdefault("title", "test")
    spec.setdefault("severity", "high")
    return Rule.from_dict(spec)


# ---------------------------------------------------------------- filters

def test_parse_window():
    assert parse_window("90s") == timedelta(seconds=90)
    assert parse_window("5m") == timedelta(minutes=5)
    assert parse_window("2h") == timedelta(hours=2)
    with pytest.raises(ValueError):
        parse_window("five minutes")


def test_filter_modifiers():
    e = ev(0, process="powershell.exe", command_line="PowerShell -NoP -Enc SQBFAFgA", dst_ip="10.1.2.3")
    assert matches({"process": "POWERSHELL.EXE"}, e)                      # case-insensitive
    assert matches({"process": ["cmd.exe", "powershell.exe"]}, e)         # list = any
    assert matches({"command_line|contains": "-enc"}, e)
    assert matches({"command_line|contains_all": ["-nop", "-enc"]}, e)
    assert matches({"process|endswith": ".exe"}, e)
    assert matches({"command_line|regex": r"-enc\s+[A-Za-z0-9+/=]+"}, e)
    assert matches({"dst_ip|cidr": "10.0.0.0/8"}, e)
    assert not matches({"dst_ip|cidr": "192.168.0.0/16"}, e)
    assert matches({"process|not_equals": "cmd.exe"}, e)
    assert not matches({"user|exists": True}, e)
    assert not matches({"process": "powershell.exe", "outcome": "success"}, e)   # AND semantics


def test_exclude_list():
    r = rule(type="match", filter={"action": "connection"}, exclude=[{"dst_port": 123}], suppress="0s")
    evs = [ev(0, source="network", action="connection", outcome=None, dst_port=123),
           ev(1, source="network", action="connection", outcome=None, dst_port=443)]
    alerts = run_rules([r], evs)
    assert len(alerts) == 1 and alerts[0].evidence[0].dst_port == 443


# ---------------------------------------------------------------- match + suppression

def test_match_suppression_merges_bursts():
    r = rule(type="match", filter={"outcome": "failure"}, group_by=["src_ip"], suppress="5m")
    evs = [ev(i * 10, src_ip="1.2.3.4") for i in range(5)] + [ev(3600, src_ip="1.2.3.4")]
    alerts = run_rules([r], evs)
    assert [a.count for a in alerts] == [5, 1]   # burst merged; an hour later is a new alert


# ---------------------------------------------------------------- threshold

def test_threshold_fires_once_per_burst():
    r = rule(type="threshold", filter={"outcome": "failure"}, group_by=["src_ip"], threshold=10, window="5m")
    evs = [ev(i * 3, src_ip="6.6.6.6") for i in range(40)]
    alerts = run_rules([r], evs)
    assert len(alerts) == 1
    assert alerts[0].count == 40


def test_threshold_below_limit_is_silent():
    r = rule(type="threshold", filter={"outcome": "failure"}, group_by=["src_ip"], threshold=10, window="5m")
    # 20 failures, but spread over 20 hours: background noise, not an attack
    evs = [ev(i * 3600, src_ip="6.6.6.6") for i in range(20)]
    assert run_rules([r], evs) == []


def test_threshold_distinct_counts_unique_values():
    r = rule(type="threshold", filter={"outcome": "failure"}, group_by=["src_ip"],
             distinct="user", threshold=5, window="10m")
    same_user = [ev(i, src_ip="9.9.9.9", user="bob") for i in range(50)]
    assert run_rules([r], same_user) == []               # 50 tries, 1 user: not a spray
    spray = [ev(i * 5, src_ip="9.9.9.9", user=f"user{i}") for i in range(8)]
    alerts = run_rules([r], spray)
    assert len(alerts) == 1 and alerts[0].details["distinct_user"] == 8


# ---------------------------------------------------------------- sequence

SEQ = dict(type="sequence", group_by=["src_ip"], window="30m", steps=[
    {"name": "fail", "min_count": 5, "filter": {"outcome": "failure"}},
    {"name": "ok", "filter": {"outcome": "success"}},
])


def test_sequence_fires_on_fail_then_success():
    evs = [ev(i * 5, src_ip="5.5.5.5") for i in range(8)] + [ev(60, src_ip="5.5.5.5", outcome="success")]
    alerts = run_rules([rule(**SEQ)], evs)
    assert len(alerts) == 1
    assert alerts[0].count == 9            # all 8 failures + the success as evidence


def test_sequence_needs_correct_order():
    evs = [ev(0, src_ip="5.5.5.5", outcome="success")] + [ev(10 + i, src_ip="5.5.5.5") for i in range(8)]
    assert run_rules([rule(**SEQ)], evs) == []


def test_sequence_respects_window_and_entity():
    old_fails = [ev(i, src_ip="5.5.5.5") for i in range(8)]
    late_success = ev(7200, src_ip="5.5.5.5", outcome="success")          # 2h later
    other_ip_success = ev(30, src_ip="7.7.7.7", outcome="success")         # different attacker
    assert run_rules([rule(**SEQ)], old_fails + [late_success, other_ip_success]) == []


# ---------------------------------------------------------------- beacon

BEACON = dict(type="beacon", filter={"action": "connection"}, group_by=["src_ip", "dst_ip", "dst_port"],
              min_connections=20, max_jitter=0.15, min_interval="10s")


def conn(sec, dst="192.0.2.1"):
    return ev(sec, source="network", action="connection", outcome=None,
              src_ip="10.0.1.13", dst_ip=dst, dst_port=443)


def test_beacon_detects_regular_interval():
    import random
    rng = random.Random(1)
    evs, t = [], 0.0
    for _ in range(50):
        evs.append(conn(t))
        t += 60 + rng.uniform(-3, 3)
    alerts = run_rules([rule(**BEACON)], evs)
    assert len(alerts) == 1
    assert alerts[0].details["jitter_cv"] < 0.05


def test_beacon_ignores_human_browsing():
    import random
    rng = random.Random(2)
    evs, t = [], 0.0
    for _ in range(50):
        evs.append(conn(t))
        t += rng.expovariate(1 / 120)   # random, bursty gaps
    assert run_rules([rule(**BEACON)], evs) == []


def test_rule_validation():
    with pytest.raises(ValueError):
        Rule.from_dict({"id": "X", "title": "t", "type": "nonsense", "severity": "low"})
    with pytest.raises(ValueError):
        Rule.from_dict({"id": "X", "type": "match", "severity": "low"})
