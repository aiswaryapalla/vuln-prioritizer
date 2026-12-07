"""Risk-based priority: exploitation evidence first, then likelihood, then severity.

CVSS alone says how bad a flaw could be. It does not say whether anyone is
exploiting it. This policy ranks in that order:

    P1  known exploited (CISA KEV)                                   fix in 7 days
    P2  CVSS >= 9, or CVSS >= 7 with EPSS >= 0.10                    30 days
    P3  CVSS >= 7, or EPSS >= 0.01                                   90 days
    P4  everything else                                             180 days

A high-criticality asset moves a finding up one level (never above P1);
a low-criticality asset moves it down one (P1 never moves).
"""

from __future__ import annotations

from .parsers import Finding

SLA_DAYS = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}
ORDER = ["P1", "P2", "P3", "P4"]
SEVERITY_TO_CVSS = {"critical": 9.0, "high": 7.0, "medium": 5.0, "low": 2.0, "info": 0.0}


def base_priority(f: Finding) -> tuple[str, list[str]]:
    cvss = f.cvss if f.cvss is not None else SEVERITY_TO_CVSS.get(f.severity, 0.0)
    epss = f.epss or 0.0
    if f.kev:
        return "P1", [f"in CISA KEV (federal due date {f.kev_due or 'n/a'})"]
    if cvss >= 9.0:
        return "P2", [f"CVSS {cvss}"]
    if cvss >= 7.0 and epss >= 0.10:
        return "P2", [f"CVSS {cvss} with EPSS {epss:.2f}"]
    if cvss >= 7.0:
        return "P3", [f"CVSS {cvss}"]
    if epss >= 0.01:
        return "P3", [f"EPSS {epss:.3f} despite CVSS {cvss}"]
    return "P4", [f"CVSS {cvss}, EPSS {epss:.3f}"]


def apply(findings: list[Finding], kev: dict, epss: dict, assets: dict) -> list[Finding]:
    for f in findings:
        hits = [c for c in f.cves if c in kev]
        f.kev = bool(hits)
        f.kev_due = kev[hits[0]].get("dueDate", "") if hits else ""
        scores = [epss[c] for c in f.cves if c in epss]
        f.epss = max(scores) if scores else None
        f.asset_criticality = assets.get(f.asset, "medium")

        priority, reasons = base_priority(f)
        idx = ORDER.index(priority)
        if f.asset_criticality == "high" and idx > 0:
            idx -= 1
            reasons.append("raised: high-criticality asset")
        elif f.asset_criticality == "low" and 0 < idx < len(ORDER) - 1:
            idx += 1
            reasons.append("lowered: low-criticality asset")
        f.priority = ORDER[idx]
        f.sla_days = SLA_DAYS[f.priority]
        f.reasons = reasons

    findings.sort(key=lambda f: (ORDER.index(f.priority), -(f.epss or 0), -(f.cvss or 0)))
    return findings
