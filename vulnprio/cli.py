"""vulnprio: rank scanner findings by real-world exploit risk.

    python -m vulnprio.cli scan.nessus trivy.json --assets assets.csv --csv out.csv --md out.md
    python -m vulnprio.cli scan.nessus --ticket P1 --dry-run
"""

from __future__ import annotations

import argparse
import csv
import sys
from collections import Counter

from . import enrich, parsers, prioritize, servicenow


def to_csv(findings, path):
    cols = ["priority", "sla_days", "asset", "asset_criticality", "title", "cves", "cvss", "epss", "kev",
            "kev_due", "component", "fixed_in", "source", "reasons"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for f in findings:
            w.writerow([f.priority, f.sla_days, f.asset, f.asset_criticality, f.title, " ".join(f.cves), f.cvss,
                        f.epss, f.kev, f.kev_due, f.component, f.fixed_in, f.source, "; ".join(f.reasons)])


def to_markdown(findings, raw_count) -> str:
    by_p = Counter(f.priority for f in findings)
    by_sev = Counter(f.severity for f in findings)
    lines = [
        "# Vulnerability priorities", "",
        f"{raw_count} raw findings, {len(findings)} after de-duplication.", "",
        "| Priority | Count | Fix within |", "|---|---|---|",
    ]
    for p in prioritize.ORDER:
        lines.append(f"| {p} | {by_p.get(p, 0)} | {prioritize.SLA_DAYS[p]} days |")
    crit_high = by_sev.get("critical", 0) + by_sev.get("high", 0)
    urgent = by_p.get("P1", 0) + by_p.get("P2", 0)
    lines += ["", f"Scanner severity alone would put **{crit_high}** findings in the critical/high queue; "
                  f"exploit-informed ranking puts **{urgent}** in P1/P2.", "",
              "## P1 and P2", "", "| Priority | Asset | Finding | CVEs | CVSS | EPSS | KEV | Why |",
              "|---|---|---|---|---|---|---|---|"]
    for f in findings:
        if f.priority in ("P1", "P2"):
            epss = f"{f.epss:.3f}" if f.epss is not None else "-"
            lines.append(f"| {f.priority} | {f.asset} | {f.title} | {' '.join(f.cves) or '-'} | {f.cvss or '-'} | "
                         f"{epss} | {'yes' if f.kev else ''} | {'; '.join(f.reasons)} |")
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Rank Nessus/Trivy findings with CISA KEV and EPSS.")
    ap.add_argument("inputs", nargs="+", help=".nessus XML or Trivy JSON files")
    ap.add_argument("--assets", help="CSV with asset,criticality")
    ap.add_argument("--kev-file", help="Local KEV JSON (offline)")
    ap.add_argument("--epss-file", help="Local EPSS API response JSON (offline)")
    ap.add_argument("--csv", help="Write all findings to CSV")
    ap.add_argument("--md", help="Write a Markdown summary")
    ap.add_argument("--ticket", choices=prioritize.ORDER, help="Open ServiceNow incidents up to this priority")
    ap.add_argument("--dry-run", action="store_true", help="Show tickets without creating them")
    args = ap.parse_args(argv)

    raw = [f for path in args.inputs for f in parsers.load(path)]
    findings = parsers.dedupe(raw)
    cves = [c for f in findings for c in f.cves]
    kev = enrich.load_kev(args.kev_file)
    epss = enrich.load_epss(cves, args.epss_file)
    assets = enrich.load_assets(args.assets)
    findings = prioritize.apply(findings, kev, epss, assets)

    summary = to_markdown(findings, len(raw))
    print(summary)
    if args.csv:
        to_csv(findings, args.csv)
    if args.md:
        with open(args.md, "w", encoding="utf-8") as fh:
            fh.write(summary)

    if args.ticket:
        client = None if args.dry_run else servicenow.ServiceNow()
        for line in servicenow.open_tickets(findings, args.ticket, client, args.dry_run):
            print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
