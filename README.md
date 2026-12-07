# vuln-prioritizer

Rank vulnerability scanner findings by real-world exploit risk, not just CVSS, and open ServiceNow tickets for the ones that need fixing first.

![tests](https://github.com/aiswaryapalla/vuln-prioritizer/actions/workflows/ci.yml/badge.svg)

A scan of a mid-sized environment produces thousands of "high" and "critical" findings. Teams cannot fix them all this sprint, and CVSS alone does not say which ones attackers are actually using. This tool adds two signals:

- **CISA KEV**, the Known Exploited Vulnerabilities catalog: confirmed exploitation in the wild.
- **EPSS** from FIRST: the estimated probability a CVE is exploited in the next 30 days.

It then applies a written policy, adjusts for how important each asset is, and tells you what to fix by when.

## Policy

| Priority | Rule | Fix within |
|---|---|---|
| **P1** | In CISA KEV | 7 days |
| **P2** | CVSS ≥ 9.0, or CVSS ≥ 7.0 with EPSS ≥ 0.10 | 30 days |
| **P3** | CVSS ≥ 7.0, or EPSS ≥ 0.01 | 90 days |
| **P4** | Everything else | 180 days |

A high-criticality asset moves a finding up one level; a low-criticality asset moves it down one (KEV findings never move down). The thresholds live in [`vulnprio/prioritize.py`](vulnprio/prioritize.py) so a team can agree on and version its own policy.

## Example

Run on the sample Nessus scan and Trivy image report in [`tests/fixtures`](tests/fixtures):

```text
8 raw findings, 7 after de-duplication.

| Priority | Count | Fix within |
| P1 | 2 | 7 days   |
| P2 | 1 | 30 days  |
| P3 | 1 | 90 days  |
| P4 | 3 | 180 days |

Scanner severity alone would put 5 findings in the critical/high queue;
exploit-informed ranking puts 3 in P1/P2.

| P1 | 10.0.1.15 | Apache Log4j RCE (Log4Shell) | CVE-2021-44228 | 10.0 | KEV |
| P1 | 10.0.2.40 | HTTP/2 Rapid Reset DoS       | CVE-2023-44487 | 7.5  | KEV |
| P2 | 10.0.1.15 | SWEET32                      | CVE-2016-2183  | 7.5  | raised: high-criticality asset |
```

HTTP/2 Rapid Reset has the same CVSS score (7.5) as SWEET32 and the Flask cookie issue, but it is in KEV, so it goes first. That is the difference this tool makes. (EPSS values in the fixtures are illustrative; live runs fetch current scores.)

## Usage

```bash
pip install -r requirements.txt

# live KEV and EPSS (cached for 24 hours in ~/.cache/vulnprio)
python -m vulnprio.cli scan.nessus trivy-image.json --assets assets.csv --csv priorities.csv --md summary.md

# preview tickets, then create them
python -m vulnprio.cli scan.nessus --ticket P2 --dry-run
SN_INSTANCE=dev12345 SN_USER=api.user SN_PASSWORD=... python -m vulnprio.cli scan.nessus --ticket P2
```

- **Inputs:** Nessus `.nessus` XML exports and Trivy JSON (`trivy image -f json -o trivy.json <image>`).
- **Asset criticality:** a CSV with `asset,criticality` (`high`, `medium`, `low`). Unlisted assets count as medium.
- **De-duplication:** findings with the same asset, CVEs and port or package collapse into one.
- **Tickets:** each finding gets a stable `correlation_id`, so re-running never opens duplicate incidents. A free ServiceNow Personal Developer Instance is enough to try it. Credentials are read only from environment variables.

## Tests

```bash
python -m pytest -v    # 14 tests: parsing, de-duplication, policy, asset weighting, tickets, CLI, and live HTTP against mock ServiceNow and EPSS servers
```

## Next steps

- Read Qualys and Tenable.io API exports directly.
- Close ServiceNow tickets automatically when a rescan no longer shows the finding.
- Track SLA breaches over time for a monthly vulnerability management report.

## License

MIT
