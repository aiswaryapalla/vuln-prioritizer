"""End-to-end over real HTTP: the ServiceNow client and EPSS client against local mock servers."""

import threading

import pytest
import requests
from flask import Flask, jsonify, request
from werkzeug.serving import make_server

from vulnprio import enrich, servicenow
from vulnprio.parsers import Finding


@pytest.fixture()
def mock_servers():
    app = Flask(__name__)
    incidents = []

    def authorized():
        auth = request.authorization
        return auth is not None and auth.username == "api.user" and auth.password == "pw"

    @app.get("/api/now/table/incident")
    def query():
        if not authorized():
            return {"error": "unauthorized"}, 401
        corr = request.args.get("sysparm_query", "").removeprefix("correlation_id=")
        return {"result": [{"sys_id": i["sys_id"]} for i in incidents if i["correlation_id"] == corr]}

    @app.post("/api/now/table/incident")
    def create():
        if not authorized():
            return {"error": "unauthorized"}, 401
        body = request.get_json()
        number = f"INC{len(incidents) + 1:07d}"
        incidents.append({**body, "sys_id": number.lower(), "number": number})
        return jsonify(result={"number": number, "sys_id": number.lower()}), 201

    @app.get("/epss")
    def epss():
        cves = request.args.get("cve", "").split(",")
        return {"data": [{"cve": c, "epss": "0.5"} for c in cves if c]}

    srv = make_server("127.0.0.1", 0, app)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}", incidents
    srv.shutdown()


def finding(cve="CVE-2021-44228"):
    return Finding(source="nessus", asset="10.0.1.15", title="Log4Shell", cves=[cve], severity="critical",
                   cvss=10.0, priority="P1", sla_days=7, reasons=["in CISA KEV"], kev=True)


def test_servicenow_creates_once_then_skips_duplicate(mock_servers):
    base, incidents = mock_servers
    client = servicenow.ServiceNow(instance=base, user="api.user", password="pw")
    first = servicenow.open_tickets([finding()], "P1", client, dry_run=False)
    second = servicenow.open_tickets([finding()], "P1", client, dry_run=False)
    assert first[0].startswith("opened INC0000001")
    assert second[0].startswith("exists")
    assert len(incidents) == 1 and incidents[0]["urgency"] == "1"


def test_servicenow_bad_credentials_raise(mock_servers):
    base, _ = mock_servers
    client = servicenow.ServiceNow(instance=base, user="api.user", password="wrong")
    with pytest.raises(requests.HTTPError):
        servicenow.open_tickets([finding()], "P1", client, dry_run=False)


def test_epss_client_batches_over_http(mock_servers, monkeypatch):
    base, _ = mock_servers
    monkeypatch.setattr(enrich, "EPSS_URL", f"{base}/epss")
    cves = [f"CVE-2024-{i:05d}" for i in range(250)]
    scores = enrich.load_epss(cves)
    assert len(scores) == 250 and scores["CVE-2024-00249"] == 0.5
