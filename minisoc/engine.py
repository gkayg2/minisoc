"""Detection rule engine.

Rules are YAML files (see rules/). Four rule types, from simplest to fanciest:

  match      One event is suspicious on its own.         e.g. encoded PowerShell
  threshold  Too many matching events in a time window.  e.g. 10 failed SSH logins in 5 min
  sequence   Event A (n times) then event B, same actor. e.g. brute force THEN a successful login
  beacon     Connections at suspiciously regular times.  e.g. malware checking in every 60s

Filters use Sigma-style "field|modifier: value" syntax:
  process|endswith: powershell.exe
  command_line|contains_any: ["-enc", "frombase64string"]
  event_id: [4720, 4732]          (a list means "any of these")
"""

from __future__ import annotations

import re
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

import yaml

from .event import Event


SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


# ---------------------------------------------------------------- data classes

@dataclass
class Rule:
    id: str
    title: str
    type: str
    severity: str
    description: str
    mitre: dict
    spec: dict                      # the full YAML, for type-specific settings
    path: str = ""

    @classmethod
    def from_dict(cls, d: dict, path: str = "") -> "Rule":
        for key in ("id", "title", "type", "severity"):
            if key not in d:
                raise ValueError(f"{path}: rule missing required key '{key}'")
        if d["type"] not in ("match", "threshold", "sequence", "beacon"):
            raise ValueError(f"{path}: unknown rule type '{d['type']}'")
        return cls(d["id"], d["title"], d["type"], d["severity"].lower(),
                   d.get("description", "").strip(), d.get("mitre", {}), d, path)


@dataclass
class Alert:
    rule_id: str
    title: str
    severity: str
    description: str
    mitre: dict
    first_seen: datetime
    last_seen: datetime
    entity: dict                    # the group_by values, e.g. {"src_ip": "203.0.113.66"}
    count: int
    evidence: list[Event] = field(default_factory=list)
    details: dict = field(default_factory=dict)

    def to_dict(self, max_evidence: int = 10) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "description": self.description,
            "mitre": self.mitre,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "entity": self.entity,
            "count": self.count,
            "details": self.details,
            "evidence": [e.raw for e in self.evidence[:max_evidence]],
        }


# ---------------------------------------------------------------- loading

def load_rules(rules_dir: Path) -> list[Rule]:
    rules = []
    for path in sorted(Path(rules_dir).glob("*.y*ml")):
        with open(path, encoding="utf-8") as f:
            for doc in yaml.safe_load_all(f):   # safe_load: never execute YAML tags
                if doc:
                    rules.append(Rule.from_dict(doc, str(path)))
    ids = [r.id for r in rules]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate rule ids: {sorted(dupes)}")
    return rules


def parse_window(s: str | int) -> timedelta:
    """'90s' / '5m' / '2h' / '1d' -> timedelta"""
    if isinstance(s, int):
        return timedelta(seconds=s)
    m = re.fullmatch(r"(\d+)\s*([smhd])", str(s).strip())
    if not m:
        raise ValueError(f"bad window '{s}' (use e.g. 30s, 5m, 2h)")
    units = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}
    return timedelta(**{units[m[2]]: int(m[1])})


# ---------------------------------------------------------------- filter matching

def _norm(v: Any) -> Any:
    return v.lower() if isinstance(v, str) else v


def _check(value: Any, modifier: str, expected: Any) -> bool:
    if modifier == "exists":
        return (value is not None) == bool(expected)
    if value is None:
        return False

    v = _norm(value)
    exp_list = expected if isinstance(expected, list) else [expected]
    exp_list = [_norm(e) for e in exp_list]

    if modifier in ("", "equals"):
        return v in exp_list
    if modifier in ("contains", "contains_any"):
        return any(str(e) in str(v) for e in exp_list)
    if modifier == "contains_all":
        return all(str(e) in str(v) for e in exp_list)
    if modifier == "startswith":
        return any(str(v).startswith(str(e)) for e in exp_list)
    if modifier == "endswith":
        return any(str(v).endswith(str(e)) for e in exp_list)
    if modifier == "regex":
        return any(re.search(str(e), str(value), re.IGNORECASE) for e in exp_list)
    if modifier == "gte":
        return v >= exp_list[0]
    if modifier == "lte":
        return v <= exp_list[0]
    if modifier == "cidr":
        import ipaddress
        try:
            addr = ipaddress.ip_address(value)
        except ValueError:
            return False
        return any(addr in ipaddress.ip_network(str(e), strict=False) for e in exp_list)
    raise ValueError(f"unknown modifier '{modifier}'")


def matches(filt: dict | None, ev: Event) -> bool:
    """True if the event satisfies every condition in the filter (logical AND)."""
    if not filt:
        return True
    for key, expected in filt.items():
        fname, _, modifier = key.partition("|")
        negate = modifier.startswith("not_")
        if negate:
            modifier = modifier[4:]
        result = _check(ev.get(fname), modifier, expected)
        if result == negate:
            return False
    return True


def rule_selects(rule: Rule, ev: Event, filt: dict | None = None) -> bool:
    """Apply a filter plus the rule's optional `exclude` list (allowlisting / tuning)."""
    if not matches(filt if filt is not None else rule.spec.get("filter"), ev):
        return False
    for exc in rule.spec.get("exclude", []) or []:
        if matches(exc, ev):
            return False
    return True


def _group_key(ev: Event, fields: list[str]) -> tuple:
    return tuple(ev.get(f) for f in fields)


def _make_alert(rule: Rule, evs: list[Event], group_by: list[str], key: tuple, **details) -> Alert:
    return Alert(rule.id, rule.title, rule.severity, rule.description, rule.mitre,
                 evs[0].timestamp, evs[-1].timestamp,
                 dict(zip(group_by, key)), len(evs), list(evs), details)


# ---------------------------------------------------------------- rule types

def eval_match(rule: Rule, events: list[Event]) -> list[Alert]:
    """Single-event rule, with alert suppression.

    Without suppression, 50 SQL-injection requests = 50 alerts, which buries the
    analyst ("alert fatigue"). Hits from the same entity within `suppress` of
    each other are merged into one alert. Set suppress: 0s to disable.
    """
    group_by = rule.spec.get("group_by", ["host"])
    suppress = parse_window(rule.spec.get("suppress", "10m"))
    open_alerts: dict[tuple, Alert] = {}
    alerts: list[Alert] = []
    for e in events:
        if not rule_selects(rule, e):
            continue
        key = _group_key(e, group_by)
        cur = open_alerts.get(key)
        if cur and suppress and e.timestamp - cur.last_seen <= suppress:
            cur.evidence.append(e)
            cur.count += 1
            cur.last_seen = e.timestamp
        else:
            cur = _make_alert(rule, [e], group_by, key)
            open_alerts[key] = cur
            alerts.append(cur)
    return alerts


def eval_threshold(rule: Rule, events: list[Event]) -> list[Alert]:
    """Sliding window: alert when >= threshold events (or distinct values) fall in `window`.

    After alerting, we jump past that burst so one attack = one alert, not hundreds.
    """
    group_by = rule.spec.get("group_by", [])
    window = parse_window(rule.spec.get("window", "5m"))
    threshold = int(rule.spec["threshold"])
    distinct = rule.spec.get("distinct")       # e.g. "user" for password spraying

    groups: dict[tuple, list[Event]] = defaultdict(list)
    for e in events:
        if rule_selects(rule, e):
            groups[_group_key(e, group_by)].append(e)

    alerts = []
    for key, evs in groups.items():
        start = 0
        end = 0
        n = len(evs)
        while start < n:
            # grow the window as far as it can go
            while end < n and evs[end].timestamp - evs[start].timestamp <= window:
                end += 1
            in_window = evs[start:end]
            measure = len({e.get(distinct) for e in in_window}) if distinct else len(in_window)
            if measure >= threshold:
                # extend to swallow the rest of the burst so it's a single alert
                last = end
                while last < n and evs[last].timestamp - evs[last - 1].timestamp <= window:
                    last += 1
                burst = evs[start:last]
                details = {"threshold": threshold, "window": rule.spec.get("window")}
                if distinct:
                    vals = sorted({str(e.get(distinct)) for e in burst})
                    details[f"distinct_{distinct}"] = len(vals)
                    details[f"{distinct}_values"] = vals[:25]
                alerts.append(_make_alert(rule, burst, group_by, key, **details))
                start = end = last
            else:
                start += 1
    return alerts


def eval_sequence(rule: Rule, events: list[Event]) -> list[Alert]:
    """Ordered steps by the same entity within a window.

    When an event matches the LAST step, look back `window` and check that the
    earlier steps happened in order (each at least `min_count` times).
    """
    group_by = rule.spec.get("group_by", [])
    window = parse_window(rule.spec.get("window", "30m"))
    steps = rule.spec["steps"]

    groups: dict[tuple, list[Event]] = defaultdict(list)
    for e in events:
        if any(rule_selects(rule, e, s.get("filter")) for s in steps):
            groups[_group_key(e, group_by)].append(e)

    alerts = []
    for key, evs in groups.items():
        consumed_until: datetime | None = None
        for i, final in enumerate(evs):
            if not rule_selects(rule, final, steps[-1].get("filter")):
                continue
            if consumed_until and final.timestamp <= consumed_until:
                continue
            lookback = [e for e in evs[:i] if final.timestamp - e.timestamp <= window
                        and (consumed_until is None or e.timestamp > consumed_until)]
            # walk forward through steps[:-1] in order
            chain: list[Event] = []
            step_idx, count = 0, 0
            for e in lookback:
                if step_idx >= len(steps) - 1:
                    break
                if rule_selects(rule, e, steps[step_idx].get("filter")):
                    chain.append(e)
                    count += 1
                    if count >= int(steps[step_idx].get("min_count", 1)):
                        step_idx, count = step_idx + 1, 0
            if step_idx == len(steps) - 1:
                # evidence = every earlier-step event in the window, not just the minimum
                chain = [e for e in lookback
                         if any(rule_selects(rule, e, s.get("filter")) for s in steps[:-1])]
                chain.append(final)
                alerts.append(_make_alert(rule, chain, group_by, key,
                                          steps=[s.get("name", f"step{j+1}") for j, s in enumerate(steps)]))
                consumed_until = final.timestamp
    return alerts


def eval_beacon(rule: Rule, events: list[Event]) -> list[Alert]:
    """Find C2-style beaconing: many connections with very regular gaps.

    Humans browse in bursts; malware sleeps N seconds and calls home. We measure
    the coefficient of variation (stdev / mean) of the gaps between connections.
    Low CV = clockwork = suspicious.  Attackers add "jitter" to dodge this, so the
    max_jitter knob is a trade-off between catching them and false positives.
    """
    group_by = rule.spec.get("group_by", ["src_ip", "dst_ip", "dst_port"])
    min_conn = int(rule.spec.get("min_connections", 20))
    max_cv = float(rule.spec.get("max_jitter", 0.2))
    min_interval = parse_window(rule.spec.get("min_interval", "5s")).total_seconds()

    groups: dict[tuple, list[Event]] = defaultdict(list)
    for e in events:
        if rule_selects(rule, e):
            groups[_group_key(e, group_by)].append(e)

    alerts = []
    for key, evs in groups.items():
        if len(evs) < min_conn:
            continue
        gaps = [(b.timestamp - a.timestamp).total_seconds() for a, b in zip(evs, evs[1:])]
        mean = statistics.mean(gaps)
        if mean < min_interval:
            continue
        cv = statistics.pstdev(gaps) / mean if mean else 1.0
        if cv <= max_cv:
            alerts.append(_make_alert(rule, evs, group_by, key,
                                      connections=len(evs),
                                      mean_interval_s=round(mean, 1),
                                      jitter_cv=round(cv, 3),
                                      duration=str(evs[-1].timestamp - evs[0].timestamp)))
    return alerts


EVALUATORS = {
    "match": eval_match,
    "threshold": eval_threshold,
    "sequence": eval_sequence,
    "beacon": eval_beacon,
}


def run_rules(rules: Iterable[Rule], events: list[Event]) -> list[Alert]:
    events = sorted(events, key=lambda e: e.timestamp)
    alerts: list[Alert] = []
    for rule in rules:
        if rule.spec.get("enabled", True) is False:
            continue
        alerts.extend(EVALUATORS[rule.type](rule, events))
    alerts.sort(key=lambda a: (a.first_seen, -SEVERITY_ORDER.get(a.severity, 0)))
    return alerts
