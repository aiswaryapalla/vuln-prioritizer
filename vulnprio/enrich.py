"""Exploit intelligence: CISA KEV and FIRST EPSS, with a local cache."""

from __future__ import annotations

import csv
import json
import os
import time
from pathlib import Path

import requests

# Overridable for internal mirrors in air-gapped networks
KEV_URL = os.environ.get("VULNPRIO_KEV_URL",
                         "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
EPSS_URL = os.environ.get("VULNPRIO_EPSS_URL", "https://api.first.org/data/v1/epss")
CACHE_DIR = Path.home() / ".cache" / "vulnprio"
CACHE_TTL = 24 * 3600


def _cached_json(name: str, fetch) -> dict:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path = CACHE_DIR / name
    if path.exists() and time.time() - path.stat().st_mtime < CACHE_TTL:
        return json.loads(path.read_text())
    data = fetch()
    path.write_text(json.dumps(data))
    return data


def load_kev(local_file: str | None = None) -> dict[str, dict]:
    """Return {CVE: kev_record}. Uses a local copy when given (offline / tests)."""
    if local_file:
        data = json.loads(Path(local_file).read_text())
    else:
        data = _cached_json("kev.json", lambda: requests.get(KEV_URL, timeout=30).json())
    return {v["cveID"]: v for v in data.get("vulnerabilities", [])}


def load_epss(cves: list[str], local_file: str | None = None) -> dict[str, float]:
    """Return {CVE: probability of exploitation in the next 30 days}."""
    if local_file:
        rows = json.loads(Path(local_file).read_text()).get("data", [])
        return {r["cve"]: float(r["epss"]) for r in rows}
    scores: dict[str, float] = {}
    unique = sorted(set(cves))
    for i in range(0, len(unique), 100):  # the API accepts batches of CVEs
        batch = unique[i:i + 100]
        resp = requests.get(EPSS_URL, params={"cve": ",".join(batch)}, timeout=30)
        resp.raise_for_status()
        for r in resp.json().get("data", []):
            scores[r["cve"]] = float(r["epss"])
    return scores


def load_assets(path: str | None) -> dict[str, str]:
    """CSV with columns asset,criticality (high/medium/low)."""
    if not path:
        return {}
    with open(path, newline="", encoding="utf-8") as fh:
        return {row["asset"].strip(): row["criticality"].strip().lower() for row in csv.DictReader(fh)}
