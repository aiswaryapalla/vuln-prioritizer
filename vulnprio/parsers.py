"""Turn scanner output into one normalized finding shape."""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

NESSUS_SEVERITY = {0: "info", 1: "low", 2: "medium", 3: "high", 4: "critical"}


@dataclass
class Finding:
    source: str            # "nessus" or "trivy"
    asset: str             # host name/IP, or image/target
    title: str
    cves: list[str]
    severity: str          # scanner's own rating: critical/high/medium/low/info
    cvss: float | None
    component: str = ""    # port/service or package@version
    fixed_in: str = ""
    plugin_id: str = ""
    # filled in by enrichment
    kev: bool = False
    kev_due: str = ""
    epss: float | None = None
    asset_criticality: str = "medium"
    priority: str = ""
    sla_days: int | None = None
    reasons: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        ident = ",".join(sorted(self.cves)) or self.plugin_id or self.title
        return f"{self.asset}|{ident}|{self.component}"


def _float(text: str | None) -> float | None:
    try:
        return float(text) if text not in (None, "") else None
    except ValueError:
        return None


def parse_nessus(path: Path) -> list[Finding]:
    root = ET.parse(path).getroot()
    findings = []
    for host in root.iter("ReportHost"):
        asset = host.get("name", "unknown")
        for item in host.iter("ReportItem"):
            sev = int(item.get("severity", "0"))
            if sev == 0:
                continue  # informational plugins are inventory, not vulnerabilities
            cves = [c.text.strip() for c in item.findall("cve") if c.text]
            cvss = _float(item.findtext("cvss3_base_score")) or _float(item.findtext("cvss_base_score"))
            port = item.get("port", "0")
            proto = item.get("protocol", "")
            findings.append(Finding(
                source="nessus",
                asset=asset,
                title=item.get("pluginName", "unknown"),
                cves=cves,
                severity=NESSUS_SEVERITY.get(sev, "low"),
                cvss=cvss,
                component=f"{port}/{proto}" if port != "0" else "",
                fixed_in=(item.findtext("solution") or "").strip()[:200],
                plugin_id=item.get("pluginID", ""),
            ))
    return findings


def parse_trivy(path: Path) -> list[Finding]:
    data = json.loads(Path(path).read_text())
    artifact = data.get("ArtifactName", path.stem)
    findings = []
    for result in data.get("Results", []) or []:
        target = result.get("Target", "")
        for v in result.get("Vulnerabilities", []) or []:
            cvss = None
            for src in ("nvd", "redhat", "ghsa"):
                score = (v.get("CVSS", {}).get(src) or {}).get("V3Score")
                if score is not None:
                    cvss = float(score)
                    break
            vid = v.get("VulnerabilityID", "")
            findings.append(Finding(
                source="trivy",
                asset=artifact,
                title=v.get("Title") or vid,
                cves=[vid] if vid.startswith("CVE-") else [],
                severity=(v.get("Severity") or "UNKNOWN").lower().replace("unknown", "low"),
                cvss=cvss,
                component=f"{v.get('PkgName', '')}@{v.get('InstalledVersion', '')} ({target})",
                fixed_in=v.get("FixedVersion", ""),
                plugin_id=vid,
            ))
    return findings


def load(path: str | Path) -> list[Finding]:
    p = Path(path)
    if p.suffix == ".nessus" or p.read_text(errors="ignore").lstrip().startswith("<"):
        return parse_nessus(p)
    return parse_trivy(p)


def dedupe(findings: list[Finding]) -> list[Finding]:
    """Same asset, same CVE set, same component: keep one, preferring the higher CVSS."""
    best: dict[str, Finding] = {}
    for f in findings:
        current = best.get(f.key)
        if current is None or (f.cvss or 0) > (current.cvss or 0):
            best[f.key] = f
    return list(best.values())
