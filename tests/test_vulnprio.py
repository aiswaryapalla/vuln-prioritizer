from pathlib import Path

import pytest

from vulnprio import enrich, parsers, prioritize, servicenow
from vulnprio.cli import main

FX = Path(__file__).parent / "fixtures"


@pytest.fixture()
def ranked():
    raw = parsers.load(FX / "sample.nessus") + parsers.load(FX / "trivy.json")
    findings = parsers.dedupe(raw)
    kev = enrich.load_kev(str(FX / "kev.json"))
    epss = enrich.load_epss([], str(FX / "epss.json"))
    assets = enrich.load_assets(str(FX / "assets.csv"))
    return {f.cves[0] if f.cves else f.title: f for f in prioritize.apply(findings, kev, epss, assets)}


def test_nessus_skips_informational_and_reads_cves():
    findings = parsers.load(FX / "sample.nessus")
    assert all(f.severity != "info" for f in findings)
    log4j = next(f for f in findings if "Log4j" in f.title)
    assert log4j.cves == ["CVE-2021-44228"] and log4j.cvss == 10.0 and log4j.component == "443/tcp"


def test_trivy_reads_package_and_fix():
    [flask, *_] = parsers.load(FX / "trivy.json")
    assert flask.component.startswith("Flask@2.2.2") and flask.fixed_in == "2.2.5"


def test_duplicates_collapse():
    raw = parsers.load(FX / "sample.nessus")
    assert len(raw) == 5 and len(parsers.dedupe(raw)) == 4


def test_kev_is_always_p1(ranked):
    assert ranked["CVE-2021-44228"].priority == "P1"
    assert ranked["CVE-2023-44487"].priority == "P1"
    assert ranked["CVE-2023-44487"].kev_due == "2023-10-31"


def test_high_cvss_low_epss_is_not_urgent(ranked):
    # SWEET32 is CVSS 7.5 but rarely exploited; P3, raised to P2 only by the high-criticality host
    sweet32 = ranked["CVE-2016-2183"]
    assert sweet32.priority == "P2" and "raised" in " ".join(sweet32.reasons)


def test_low_criticality_asset_lowers_priority(ranked):
    # Werkzeug: CVSS 7.5 + EPSS 0.15 -> P2, lowered to P3 on a low-criticality image
    assert ranked["CVE-2023-25577"].priority == "P3"
    assert ranked["CVE-2023-30861"].priority == "P4"


def test_sorted_by_priority(ranked):
    order = [f.priority for f in ranked.values()]
    assert order == sorted(order)


def test_ticket_body_and_stable_correlation(ranked):
    f = ranked["CVE-2021-44228"]
    body = servicenow.incident_body(f)
    assert body["short_description"].startswith("[P1]") and body["urgency"] == "1" and body["impact"] == "1"
    assert body["correlation_id"] == servicenow.correlation_id(f)


def test_dry_run_only_p1(ranked):
    log = servicenow.open_tickets(list(ranked.values()), "P1", None, dry_run=True)
    assert len(log) == 2 and all(line.startswith("DRY RUN") for line in log)


def test_servicenow_requires_credentials(monkeypatch):
    for k in ("SN_INSTANCE", "SN_USER", "SN_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    with pytest.raises(RuntimeError):
        servicenow.ServiceNow()


def test_cli_end_to_end(tmp_path, capsys):
    out_csv, out_md = tmp_path / "o.csv", tmp_path / "o.md"
    rc = main([str(FX / "sample.nessus"), str(FX / "trivy.json"), "--kev-file", str(FX / "kev.json"),
               "--epss-file", str(FX / "epss.json"), "--assets", str(FX / "assets.csv"),
               "--csv", str(out_csv), "--md", str(out_md), "--ticket", "P2", "--dry-run"])
    assert rc == 0
    assert out_csv.read_text().count("\n") == 8  # header + 7 findings
    assert "exploit-informed ranking" in out_md.read_text()
    assert "DRY RUN" in capsys.readouterr().out
