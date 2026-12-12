"""Parsers: turn raw log files into normalized Event objects.

Supported inputs (auto-detected by file name):
  *auth.log*      Linux sshd/sudo syslog (classic "Nov 14 02:40:01" or RFC3339 timestamps)
  *.jsonl / *windows*   Windows Security + Sysmon events, one JSON object per line
  *access.log*    Apache/Nginx "combined" access log
  *.csv / *conn*  Network connection log (firewall / Zeek-style): ts,src_ip,src_port,dst_ip,dst_port,proto,bytes_out,bytes_in
"""

from __future__ import annotations

import csv
import json
import re
from urllib.parse import unquote_plus
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

from .event import Event


# ---------------------------------------------------------------- helpers

def parse_iso(ts: str) -> datetime:
    """Parse ISO-8601 timestamps, including Windows' 7-digit fractions and 'Z'."""
    ts = ts.strip().replace("Z", "+00:00")
    # Trim fractional seconds to 6 digits (Python's limit)
    ts = re.sub(r"(\.\d{6})\d+", r"\1", ts)
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _lower(v: Optional[str]) -> Optional[str]:
    return v.lower() if isinstance(v, str) else v


def _basename(path: Optional[str]) -> Optional[str]:
    """C:\\Windows\\System32\\cmd.exe -> cmd.exe"""
    if not path:
        return path
    return re.split(r"[\\/]", path)[-1].lower()


# ---------------------------------------------------------------- Linux auth.log

# "Nov 14 02:40:01 web01 sshd[1234]: message"   (classic BSD syslog)
_SYSLOG_CLASSIC = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s(?P<host>\S+)\s(?P<prog>[\w\-/.]+)(?:\[\d+\])?:\s(?P<msg>.*)$"
)
# "2026-11-14T02:40:01.123456+00:00 web01 sshd[1234]: message"   (Ubuntu 24.04+ default)
_SYSLOG_ISO = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\S+)\s(?P<host>\S+)\s(?P<prog>[\w\-/.]+)(?:\[\d+\])?:\s(?P<msg>.*)$"
)
_SSH_FAILED = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
_SSH_OK = re.compile(r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)")
_SUDO = re.compile(r"^\s*(?P<user>\S+) : .*COMMAND=(?P<cmd>.*)$")


def parse_auth_log(path: Path, year: Optional[int] = None) -> Iterator[Event]:
    now = datetime.now(timezone.utc)
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            m = _SYSLOG_CLASSIC.match(line)
            if m:
                # Classic syslog has no year. Use the one given, or assume the current
                # year unless that puts the event in the future (e.g. a Dec log read in Jan).
                y = year or now.year
                ts = datetime.strptime(f"{y} {m['ts']}", "%Y %b %d %H:%M:%S").replace(tzinfo=timezone.utc)
                if year is None and ts > now + timedelta(days=1):
                    ts = ts.replace(year=y - 1)
            else:
                m = _SYSLOG_ISO.match(line)
                if not m:
                    continue
                ts = parse_iso(m["ts"])

            host, prog, msg = m["host"], m["prog"], m["msg"]

            if prog == "sshd":
                if (s := _SSH_FAILED.search(msg)):
                    yield Event(ts, "linux_auth", host, "ssh_login", "failure",
                                user=s["user"], src_ip=s["ip"], raw=line)
                elif (s := _SSH_OK.search(msg)):
                    yield Event(ts, "linux_auth", host, "ssh_login", "success",
                                user=s["user"], src_ip=s["ip"], raw=line)
                elif (s := _SSH_INVALID.search(msg)):
                    yield Event(ts, "linux_auth", host, "ssh_invalid_user", "failure",
                                user=s["user"], src_ip=s["ip"], raw=line)
            elif prog == "sudo":
                if (s := _SUDO.match(msg)):
                    yield Event(ts, "linux_auth", host, "sudo", "success",
                                user=s["user"], command_line=s["cmd"].strip(), raw=line)


# ---------------------------------------------------------------- Windows (Security + Sysmon)

SYSMON_CHANNEL = "microsoft-windows-sysmon/operational"

# Security log event IDs we understand -> normalized action
_SECURITY_ACTIONS = {
    4624: ("logon", "success"),
    4625: ("logon", "failure"),
    4720: ("user_created", "success"),
    4732: ("group_member_added", "success"),   # local/domain-local group
    4728: ("group_member_added", "success"),   # global group
    4688: ("process_create", "success"),
    1102: ("audit_log_cleared", "success"),
}


def parse_windows_jsonl(path: Path) -> Iterator[Event]:
    # utf-8-sig strips the BOM that Windows PowerShell 5.1 adds
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            ev = _windows_record_to_event(rec, line)
            if ev:
                yield ev


def _windows_record_to_event(rec: dict, raw: str) -> Optional[Event]:
    eid = int(rec.get("EventID", 0))
    channel = str(rec.get("Channel", "")).lower()
    d = rec.get("EventData", {}) or {}
    ts = parse_iso(rec["TimeCreated"])
    host = str(rec.get("Computer", "unknown")).split(".")[0].lower()

    def ip(v):
        return None if v in (None, "-", "::1", "127.0.0.1") else v

    # Sysmon reuses small IDs (1 = process create, 3 = network connect), so check channel first.
    if channel == SYSMON_CHANNEL:
        if eid == 1:
            return Event(ts, "windows", host, "process_create", "success", event_id=1,
                         user=d.get("User"), process=_basename(d.get("Image")),
                         parent_process=_basename(d.get("ParentImage")),
                         command_line=d.get("CommandLine"), raw=raw,
                         extra={"channel": "sysmon"})
        if eid == 3:
            port = d.get("DestinationPort")
            return Event(ts, "network", host, "connection", None, event_id=3,
                         user=d.get("User"), process=_basename(d.get("Image")),
                         src_ip=d.get("SourceIp"), dst_ip=d.get("DestinationIp"),
                         dst_port=int(port) if port else None, raw=raw,
                         extra={"channel": "sysmon"})
        return None

    if eid not in _SECURITY_ACTIONS:
        return None
    action, outcome = _SECURITY_ACTIONS[eid]
    ev = Event(ts, "windows", host, action, outcome, event_id=eid, raw=raw, extra={"channel": "security"})

    if eid in (4624, 4625):
        ev.user = _lower(d.get("TargetUserName"))
        ev.src_ip = ip(d.get("IpAddress"))
        ev.extra["logon_type"] = d.get("LogonType")
    elif eid == 4720:
        ev.user = _lower(d.get("SubjectUserName"))      # who did it
        ev.target_user = _lower(d.get("TargetUserName"))  # account created
        # account_key correlates create->admin across events (MS-012). Real Windows
        # records the account's SID; prefer it, fall back to the name for simulated data.
        ev.extra["account_key"] = d.get("TargetSid") or ev.target_user
    elif eid in (4732, 4728):
        ev.user = _lower(d.get("SubjectUserName"))
        # The added member can arrive as a DN (CN=svc_backup2,CN=Users,...), a bare
        # name, a literal "-" placeholder (local groups on a workstation), or only a SID.
        member_name = d.get("MemberName")
        if member_name in (None, "", "-"):
            member_name = None
        cn = re.match(r"CN=([^,]+)", member_name) if member_name else None
        resolved = cn.group(1) if cn else member_name
        member_sid = d.get("MemberSid")
        ev.target_user = _lower(resolved) if resolved else (member_sid or "-")
        ev.group = d.get("TargetUserName")               # for 4732 this is the group name
        # Match MS-012 by SID when present (what real 4732 events carry), else by name.
        ev.extra["account_key"] = member_sid or _lower(resolved)
    elif eid == 4688:
        ev.user = _lower(d.get("SubjectUserName"))
        ev.process = _basename(d.get("NewProcessName"))
        ev.parent_process = _basename(d.get("ParentProcessName"))
        ev.command_line = d.get("CommandLine")
    elif eid == 1102:
        ev.user = _lower(d.get("SubjectUserName"))
    return ev


# ---------------------------------------------------------------- Web access log

_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S+) [^"]*" '
    r'(?P<status>\d{3}) (?P<size>\S+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)


def parse_access_log(path: Path, host: str = "web01") -> Iterator[Event]:
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.rstrip("\n")
            m = _COMBINED.match(line)
            if not m:
                continue
            ts = datetime.strptime(m["ts"], "%d/%b/%Y:%H:%M:%S %z").astimezone(timezone.utc)
            status = int(m["status"])
            yield Event(ts, "web", host, "http_request",
                        "failure" if status >= 400 else "success",
                        src_ip=m["ip"], http_method=m["method"], url=m["url"],
                        status_code=status, user_agent=m["ua"], raw=line,
                        # Attackers URL-encode payloads (%27 for ') to slip past naive
                        # string matching, so rules match on the decoded form. Decode
                        # twice to also catch double-encoding (%2527 -> %27 -> ').
                        extra={"url_decoded": unquote_plus(unquote_plus(m["url"]))})


# ---------------------------------------------------------------- Network connections

def parse_conn_csv(path: Path) -> Iterator[Event]:
    with open(path, encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            try:
                ts = parse_iso(row["ts"])
            except (KeyError, ValueError):
                continue
            yield Event(ts, "network", row.get("sensor", "fw01"), "connection", None,
                        src_ip=row["src_ip"], dst_ip=row["dst_ip"],
                        dst_port=int(row["dst_port"]),
                        raw=",".join(row.values()),
                        extra={"proto": row.get("proto"),
                               "bytes_out": int(row.get("bytes_out") or 0),
                               "bytes_in": int(row.get("bytes_in") or 0)})


# ---------------------------------------------------------------- dispatcher

def load_logs(log_dir: Path, year: Optional[int] = None) -> list[Event]:
    """Parse every recognized file in a directory and return events sorted by time."""
    events: list[Event] = []
    for path in sorted(Path(log_dir).iterdir()):
        name = path.name.lower()
        if "auth" in name and name.endswith(".log"):
            events.extend(parse_auth_log(path, year))
        elif "access" in name and name.endswith(".log"):
            events.extend(parse_access_log(path))
        elif name.endswith(".jsonl") or "windows" in name:
            events.extend(parse_windows_jsonl(path))
        elif name.endswith(".csv"):
            events.extend(parse_conn_csv(path))
    events.sort(key=lambda e: e.timestamp)
    return events
