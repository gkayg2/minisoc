"""Command-line interface.

  python -m minisoc generate --out data/            # simulate 24h of logs with an attack inside
  python -m minisoc analyze  --logs data/ --out output/
  python -m minisoc rules                           # list rules and their ATT&CK mapping
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from .engine import load_rules, run_rules, SEVERITY_ORDER
from .parsers import load_logs
from .report import write_outputs
from .simulate import generate

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES = ROOT / "rules"


def cmd_generate(args):
    day = datetime.strptime(args.date, "%Y-%m-%d").replace(tzinfo=timezone.utc) if args.date else None
    counts = generate(Path(args.out), day=day, seed=args.seed, attacks=not args.no_attacks)
    print(f"Wrote logs to {args.out}/")
    for name, n in counts.items():
        print(f"  {name:<14} {n:>6} lines")
    if args.no_attacks:
        print("  (benign traffic only - useful for measuring false positives)")


def cmd_analyze(args):
    t0 = time.perf_counter()
    rules = load_rules(Path(args.rules))
    events = load_logs(Path(args.logs), year=args.year)
    alerts = run_rules(rules, events)
    if args.min_severity:
        floor = SEVERITY_ORDER[args.min_severity]
        alerts = [a for a in alerts if SEVERITY_ORDER.get(a.severity, 0) >= floor]
    assets_path = Path(args.logs) / "assets.json"
    assets = json.loads(assets_path.read_text()) if assets_path.exists() else {}
    write_outputs(Path(args.out), alerts, events, rules, assets)
    elapsed = time.perf_counter() - t0

    print(f"Parsed {len(events):,} events, ran {len(rules)} rules in {elapsed:.2f}s -> {len(alerts)} alerts\n")
    for a in alerts:
        ent = ", ".join(f"{k}={v}" for k, v in a.entity.items())
        print(f"  {a.first_seen:%H:%M:%S}  {a.severity.upper():<8}  {a.rule_id}  {a.title:<46} {ent}")
    print(f"\nReport: {Path(args.out) / 'report.html'}")
    print(f"Alerts: {Path(args.out) / 'alerts.json'}")
    counts = Counter(a.severity for a in alerts)
    # non-zero exit when something serious fired, handy for automation / CI
    return 2 if counts.get("critical") or counts.get("high") else 0


def cmd_rules(args):
    for r in load_rules(Path(args.rules)):
        print(f"{r.id}  {r.severity:<8} {r.type:<9} {r.mitre.get('technique', ''):<10} {r.title}")


def main(argv=None):
    p = argparse.ArgumentParser(prog="minisoc", description="Lightweight log detection pipeline")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="simulate logs containing an attack")
    g.add_argument("--out", default="data")
    g.add_argument("--date", help="YYYY-MM-DD (default: yesterday)")
    g.add_argument("--seed", type=int, default=42)
    g.add_argument("--no-attacks", action="store_true", help="benign traffic only")
    g.set_defaults(func=cmd_generate)

    a = sub.add_parser("analyze", help="run detection rules over a log directory")
    a.add_argument("--logs", default="data")
    a.add_argument("--rules", default=str(DEFAULT_RULES))
    a.add_argument("--out", default="output")
    a.add_argument("--year", type=int, help="year for syslog lines without one")
    a.add_argument("--min-severity", choices=list(SEVERITY_ORDER))
    a.set_defaults(func=cmd_analyze)

    r = sub.add_parser("rules", help="list detection rules")
    r.add_argument("--rules", default=str(DEFAULT_RULES))
    r.set_defaults(func=cmd_rules)

    args = p.parse_args(argv)
    return args.func(args) or 0


if __name__ == "__main__":
    sys.exit(main())
