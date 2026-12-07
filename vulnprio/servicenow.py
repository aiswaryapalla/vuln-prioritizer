"""Open ServiceNow incidents for prioritized findings, without duplicates.

Credentials come from the environment, never from arguments or files:

    SN_INSTANCE=dev12345  SN_USER=...  SN_PASSWORD=...

A free Personal Developer Instance (developer.servicenow.com) works for testing.
Each finding gets a stable correlation_id, so re-running the tool updates
nothing and opens nothing new for findings that already have a ticket.
"""

from __future__ import annotations

import hashlib
import os

import requests

from .parsers import Finding

URGENCY = {"P1": "1", "P2": "2", "P3": "2", "P4": "3"}
IMPACT = {"high": "1", "medium": "2", "low": "3"}


def correlation_id(f: Finding) -> str:
    return "vulnprio-" + hashlib.sha256(f.key.encode()).hexdigest()[:24]


def incident_body(f: Finding) -> dict:
    cves = ", ".join(f.cves) or "n/a"
    lines = [
        f"Asset: {f.asset}",
        f"Component: {f.component or 'n/a'}",
        f"CVEs: {cves}",
        f"CVSS: {f.cvss if f.cvss is not None else 'n/a'}  EPSS: {f.epss if f.epss is not None else 'n/a'}  "
        f"CISA KEV: {'yes' if f.kev else 'no'}",
        f"Priority {f.priority}, fix within {f.sla_days} days. Why: {'; '.join(f.reasons)}",
        f"Fix: {f.fixed_in or 'see scanner output'}",
        f"Source: {f.source}",
    ]
    return {
        "short_description": f"[{f.priority}] {f.title} on {f.asset}"[:160],
        "description": "\n".join(lines),
        "urgency": URGENCY[f.priority],
        "impact": IMPACT.get(f.asset_criticality, "2"),
        "category": "security",
        "correlation_id": correlation_id(f),
    }


class ServiceNow:
    def __init__(self, instance: str | None = None, user: str | None = None, password: str | None = None):
        instance = instance or os.environ.get("SN_INSTANCE", "")
        self.base = instance.rstrip("/") if instance.startswith(("https://", "http://")) else \
            f"https://{instance}.service-now.com"
        self.auth = (user or os.environ.get("SN_USER", ""), password or os.environ.get("SN_PASSWORD", ""))
        if not instance or not all(self.auth):
            raise RuntimeError("Set SN_INSTANCE, SN_USER and SN_PASSWORD")
        self.session = requests.Session()
        self.session.auth = self.auth
        self.session.headers.update({"Accept": "application/json", "Content-Type": "application/json"})

    def exists(self, corr: str) -> bool:
        resp = self.session.get(f"{self.base}/api/now/table/incident",
                                params={"sysparm_query": f"correlation_id={corr}", "sysparm_limit": 1,
                                        "sysparm_fields": "sys_id"}, timeout=30)
        resp.raise_for_status()
        return bool(resp.json().get("result"))

    def create(self, body: dict) -> str:
        resp = self.session.post(f"{self.base}/api/now/table/incident", json=body, timeout=30)
        resp.raise_for_status()
        return resp.json()["result"]["number"]


def open_tickets(findings: list[Finding], max_priority: str, client: ServiceNow | None, dry_run: bool) -> list[str]:
    order = ["P1", "P2", "P3", "P4"]
    limit = order.index(max_priority)
    log = []
    for f in findings:
        if order.index(f.priority) > limit:
            continue
        body = incident_body(f)
        if dry_run or client is None:
            log.append(f"DRY RUN would open: {body['short_description']}")
            continue
        if client.exists(body["correlation_id"]):
            log.append(f"exists: {body['short_description']}")
            continue
        log.append(f"opened {client.create(body)}: {body['short_description']}")
    return log
