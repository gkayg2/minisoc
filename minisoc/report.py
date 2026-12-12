"""Render alerts as a single self-contained HTML report (no internet needed to view it)."""

from __future__ import annotations

import html
import json
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path

from .engine import Alert, Rule, SEVERITY_ORDER
from .event import Event

TACTIC_ORDER = ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
                "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
                "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]

SEV_ICON = {"critical": "▲", "high": "◆", "medium": "●", "low": "○", "info": "·"}

CSS = """
.r{color-scheme:light;--bg:#fcfcfb;--card:#ffffff;--ink:#0b0b0b;--ink2:#52514e;--muted:#8a8984;
--line:#e1e0d9;--axis:#c3c2b7;--crit:#d03b3b;--high:#ec835a;--med:#fab219;--low:#a9a89f;--accent:#2a78d6}
@media (prefers-color-scheme:dark){.r{color-scheme:dark;--bg:#1a1a19;--card:#222221;--ink:#f0efec;--ink2:#c3c2b7;
--muted:#8f8e88;--line:#2c2c2a;--axis:#383835;--low:#6f6e69;--accent:#3987e5}}
*{box-sizing:border-box}body{margin:0}
.r{background:var(--bg);color:var(--ink);font:14px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:32px;min-height:100vh}
.wrap{max-width:1150px;margin:0 auto}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:36px 0 12px}
.sub{color:var(--ink2);margin:0 0 24px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px 16px}
.tile .k{color:var(--ink2);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.tile .v{font-size:28px;font-weight:650;font-variant-numeric:tabular-nums}
.sev{display:inline-flex;align-items:center;gap:6px;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.03em;white-space:nowrap}
.sev i{font-style:normal;font-size:13px}
.sev.critical i{color:var(--crit)}.sev.high i{color:var(--high)}.sev.medium i{color:var(--med)}.sev.low i,.sev.info i{color:var(--low)}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden}
th,td{text-align:left;padding:8px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:12px;color:var(--ink2);font-weight:600;text-transform:uppercase;letter-spacing:.03em}
tr:last-child td{border-bottom:none}
td.num{font-variant-numeric:tabular-nums;text-align:right}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12.5px}
a{color:var(--accent)}
.tl{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 16px}
.tl svg{width:100%;height:auto;display:block}
.tl text{fill:var(--ink2);font-size:11px}
.tl .grid{stroke:var(--line)}.tl .base{stroke:var(--axis)}
.tl circle{stroke:var(--card);stroke-width:2}
.tl circle.critical{fill:var(--crit)}.tl circle.high{fill:var(--high)}.tl circle.medium{fill:var(--med)}.tl circle.low{fill:var(--low)}
.legend{display:flex;gap:16px;margin-top:6px;color:var(--ink2);font-size:12px}
.kc{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px}
.kc div{border:1px solid var(--line);border-radius:8px;padding:8px 10px;background:var(--card);color:var(--muted);font-size:13px}
.kc div.hit{color:var(--ink);border-color:var(--ink2)}
.kc b{display:block;font-size:12px}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:8px 0;padding:10px 14px}
summary{cursor:pointer;display:flex;gap:12px;align-items:center;flex-wrap:wrap}
summary .t{font-weight:600}
summary .meta{color:var(--ink2);font-size:13px}
pre{background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:10px;overflow-x:auto;font-size:12px;line-height:1.45;white-space:pre-wrap;word-break:break-all}
.desc{color:var(--ink2);margin:8px 0}
dl{display:grid;grid-template-columns:max-content 1fr;gap:2px 14px;margin:8px 0;font-size:13px}dt{color:var(--ink2)}dd{margin:0}
.foot{color:var(--muted);font-size:12px;margin-top:40px}
"""


def _e(s) -> str:
    return html.escape(str(s), quote=True)


def _sev(sev: str) -> str:
    return f'<span class="sev {sev}"><i aria-hidden="true">{SEV_ICON.get(sev, "·")}</i>{_e(sev)}</span>'


def _entity(alert: Alert, assets: dict) -> str:
    parts = []
    for k, v in alert.entity.items():
        label = f"{k}={v}"
        a = assets.get(str(v))
        # assets entries should be {"hostname": ..., optional "owner"/"role"}.
        # Tolerate a bare string or a malformed entry instead of crashing the report.
        if isinstance(a, dict) and a.get("hostname"):
            extra = a["hostname"] + (f", {a['owner']}" if a.get("owner") else "")
            label += f" ({extra})"
        elif isinstance(a, str) and a:
            label += f" ({a})"
        parts.append(label)
    return ", ".join(parts)


def _technique_link(mitre: dict) -> str:
    tid = mitre.get("technique", "")
    if not tid:
        return ""
    url = "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"
    return f'<a href="{_e(url)}" target="_blank" rel="noopener">{_e(tid)}</a>'


def _timeline_svg(alerts: list[Alert]) -> str:
    if not alerts:
        return ""
    t0 = min(a.first_seen for a in alerts).replace(hour=0, minute=0, second=0, microsecond=0)
    W, H, L, R = 1000, 120, 40, 20
    lanes = ["critical", "high", "medium", "low"]
    lane_y = {s: 18 + i * 22 for i, s in enumerate(lanes)}

    def x(dt: datetime) -> float:
        hours = (dt - t0).total_seconds() / 3600
        return L + (W - L - R) * min(max(hours, 0), 24) / 24

    out = [f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="Alerts over 24 hours by severity">']
    for h in range(0, 25, 3):
        xx = x(t0 + timedelta(hours=h))
        out.append(f'<line class="grid" x1="{xx:.1f}" x2="{xx:.1f}" y1="8" y2="{H-22}"/>')
        out.append(f'<text x="{xx:.1f}" y="{H-6}" text-anchor="middle">{h:02d}:00</text>')
    for s, y in lane_y.items():
        out.append(f'<text x="{L-8}" y="{y+4}" text-anchor="end">{SEV_ICON[s]}</text>')
    out.append(f'<line class="base" x1="{L}" x2="{W-R}" y1="{H-22}" y2="{H-22}"/>')
    for a in alerts:
        if a.severity not in lane_y:
            continue
        tip = f"{a.first_seen:%H:%M:%S}  {a.rule_id} {a.title}"
        out.append(f'<circle class="{a.severity}" cx="{x(a.first_seen):.1f}" cy="{lane_y[a.severity]}" r="6">'
                   f'<title>{_e(tip)}</title></circle>')
    out.append("</svg>")
    return "".join(out)


def render_html(alerts: list[Alert], events: list[Event], rules: list[Rule], assets: dict | None = None,
                title: str = "MiniSOC Detection Report") -> str:
    assets = assets or {}
    sev_counts = Counter(a.severity for a in alerts)
    src_counts = Counter(e.source for e in events)
    span = f"{events[0].timestamp:%Y-%m-%d %H:%M} to {events[-1].timestamp:%Y-%m-%d %H:%M} UTC" if events else "no events"

    tiles = [("Events parsed", f"{len(events):,}"), ("Rules loaded", len(rules)), ("Alerts", len(alerts))]
    tiles += [(f"{SEV_ICON[s]} {s}", sev_counts.get(s, 0)) for s in ("critical", "high", "medium", "low")]
    tiles_html = "".join(f'<div class="tile"><div class="k">{_e(k)}</div><div class="v">{_e(v)}</div></div>' for k, v in tiles)

    # ATT&CK coverage: which tactics fired
    fired = defaultdict(list)
    for a in alerts:
        fired[a.mitre.get("tactic", "Other")].append(a.mitre.get("technique", ""))
    kc = "".join(
        f'<div class="{"hit" if t in fired else ""}"><b>{_e(t)}</b>'
        f'{_e(", ".join(sorted(set(fired[t])))) if t in fired else "—"}</div>'
        for t in TACTIC_ORDER)

    rows = "".join(
        f"<tr><td class='mono'>{a.first_seen:%H:%M:%S}</td><td>{_sev(a.severity)}</td>"
        f"<td><a href='#a{i}'>{_e(a.rule_id)}</a> {_e(a.title)}</td>"
        f"<td class='mono'>{_e(_entity(a, assets))}</td>"
        f"<td>{_e(a.mitre.get('tactic', ''))}<br>{_technique_link(a.mitre)}</td>"
        f"<td class='num'>{a.count}</td></tr>"
        for i, a in enumerate(alerts))

    details = []
    for i, a in enumerate(alerts):
        dl = "".join(f"<dt>{_e(k)}</dt><dd class='mono'>{_e(json.dumps(v) if isinstance(v, (list, dict)) else v)}</dd>"
                     for k, v in {"first seen": a.first_seen.isoformat(), "last seen": a.last_seen.isoformat(),
                                  "entity": _entity(a, assets), "events": a.count, **a.details}.items())
        # Show the start AND the end of long evidence lists: for sequences the
        # last event (e.g. the successful login) is the most important one.
        if len(a.evidence) > 15:
            head, tail = a.evidence[:10], a.evidence[-5:]
            ev_lines = ("\n".join(_e(e.raw) for e in head)
                        + f"\n… {len(a.evidence) - 15} more events …\n"
                        + "\n".join(_e(e.raw) for e in tail))
        else:
            ev_lines = "\n".join(_e(e.raw) for e in a.evidence)
        more = ""
        details.append(
            f'<details id="a{i}"><summary>{_sev(a.severity)}<span class="t">{_e(a.rule_id)} · {_e(a.title)}</span>'
            f'<span class="meta">{a.first_seen:%H:%M:%S} · {_e(_entity(a, assets))}</span></summary>'
            f'<p class="desc">{_e(a.description)}</p>'
            f'<dl><dt>ATT&amp;CK</dt><dd>{_e(a.mitre.get("tactic", ""))} · {_technique_link(a.mitre)} {_e(a.mitre.get("name", ""))}</dd>{dl}</dl>'
            f'<pre>{ev_lines}{more}</pre></details>')

    src_line = ", ".join(f"{k}: {v:,}" for k, v in sorted(src_counts.items()))
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_e(title)}</title><style>{CSS}</style></head>
<body><div class="r"><div class="wrap">
<h1>{_e(title)}</h1>
<p class="sub">Log window {_e(span)} · {_e(src_line)}</p>
<div class="tiles">{tiles_html}</div>

<h2>Alert timeline</h2>
<div class="tl">{_timeline_svg(alerts)}
<div class="legend">{"".join(f"<span>{_sev(s)}</span>" for s in ("critical", "high", "medium", "low"))}</div></div>

<h2>MITRE ATT&amp;CK tactics observed</h2>
<div class="kc">{kc}</div>

<h2>Alerts ({len(alerts)})</h2>
<table><thead><tr><th>Time (UTC)</th><th>Severity</th><th>Rule</th><th>Entity</th><th>ATT&amp;CK</th><th>Events</th></tr></thead>
<tbody>{rows or '<tr><td colspan=6>No alerts.</td></tr>'}</tbody></table>

<h2>Alert details &amp; evidence</h2>
{"".join(details)}
<p class="foot">Generated by MiniSOC · {datetime.now():%Y-%m-%d %H:%M}</p>
</div></div></body></html>"""


def write_outputs(out_dir: Path, alerts: list[Alert], events: list[Event], rules: list[Rule], assets: dict | None):
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "report.html").write_text(render_html(alerts, events, rules, assets), encoding="utf-8")
    with open(out_dir / "alerts.json", "w", encoding="utf-8") as f:
        json.dump([a.to_dict() for a in alerts], f, indent=2)
    # one JSON object per line, the format SIEMs like Splunk/Elastic ingest easily
    with open(out_dir / "alerts.jsonl", "w", encoding="utf-8") as f:
        for a in alerts:
            f.write(json.dumps(a.to_dict(max_evidence=3)) + "\n")
