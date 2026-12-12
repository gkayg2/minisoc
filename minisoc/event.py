"""The normalized event schema.

Every log source looks different (syslog text, Windows XML/JSON, Apache lines,
firewall CSV). Detection rules should not care about that, so each parser
converts its raw format into this one common shape. Real SIEMs do the same
thing: Elastic calls it ECS (Elastic Common Schema), Splunk calls it CIM.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Any, Optional


@dataclass
class Event:
    timestamp: datetime              # always timezone-aware UTC
    source: str                      # linux_auth | windows | web | network
    host: str                        # machine that produced the log
    action: str                      # what happened, e.g. ssh_login, logon, process_create
    outcome: Optional[str] = None    # success | failure | None

    # Identity / network context (filled in when the source has it)
    user: Optional[str] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None

    # Endpoint context (Sysmon / Windows)
    event_id: Optional[int] = None
    process: Optional[str] = None
    parent_process: Optional[str] = None
    command_line: Optional[str] = None
    target_user: Optional[str] = None   # account that was created/modified
    group: Optional[str] = None

    # Web context
    http_method: Optional[str] = None
    url: Optional[str] = None
    status_code: Optional[int] = None
    user_agent: Optional[str] = None

    raw: str = ""                       # original log line, kept as evidence
    extra: dict = field(default_factory=dict)

    def get(self, name: str) -> Any:
        """Look up a field by name (used by the rule engine)."""
        if hasattr(self, name):
            return getattr(self, name)
        return self.extra.get(name)

    def to_dict(self) -> dict:
        d = asdict(self)
        d["timestamp"] = self.timestamp.isoformat()
        return {k: v for k, v in d.items() if v not in (None, "", {})}
