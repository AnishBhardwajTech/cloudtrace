"""
CloudTrace synthetic VPC Flow Log generator (Stage 11).

Generates vpc-flow-logs.log: SYNTHETIC network flow records in the AWS VPC Flow Logs
default (version 2) text format, for the same incident as credential-compromise.json,
plus GROUND_TRUTH_FLOW.md describing the designated records.

Default format, one record per line, fields separated by single spaces:
    version account-id interface-id srcaddr dstaddr srcport dstport protocol
    packets bytes start end action log-status
start and end are Unix epoch seconds (UTC). protocol is the IANA number (6 TCP, 17 UDP).

IMPORTANT: this data is synthetic. It follows the documented default format but it is
NOT genuine AWS evidence. All public addresses come from documentation-only ranges
(RFC 5737); private addresses are RFC 1918.

Usage (Windows, from the project root):
    python dataset\\generate_flow_logs.py

Only the Python 3 standard library is used. A fixed seed makes the output identical on
every run. credential-compromise.json is not touched.
"""

import random
import sys
from datetime import datetime, timezone
from pathlib import Path

SEED = 20261011
ACCOUNT_ID = "111122223333"
HEADER = ("version account-id interface-id srcaddr dstaddr srcport dstport protocol "
          "packets bytes start end action log-status")

WEB_ENI = "eni-0a1b2c3d4e5f60001"      # web server in sg-0a1b2c3d4e5f60789
WEB_IP = "10.0.1.25"
BASTION_ENI = "eni-0a1b2c3d4e5f60002"
BASTION_IP = "10.0.2.10"
VPC_DNS = "10.0.0.2"
ATTACKER_IP = "203.0.113.50"           # same address as victim-user's API calls
SCANNER_IPS = ["198.51.100.77", "192.0.2.200"]
WEB_CLIENTS = ["192.0.2.10", "192.0.2.11", "192.0.2.12", "198.51.100.20"]
BACKUP_SERVICE_IP = "198.51.100.200"   # stand-in for an external backup endpoint

OUTPUT_DIR = Path(__file__).resolve().parent
EVIDENCE_FILE = OUTPUT_DIR / "vpc-flow-logs.log"
GROUND_TRUTH_FILE = OUTPUT_DIR / "GROUND_TRUTH_FLOW.md"

rng = random.Random(SEED)


def epoch(hour, minute, second=0):
    return int(datetime(2026, 10, 10, hour, minute, second, tzinfo=timezone.utc).timestamp())


def flow(eni, src, dst, sport, dport, proto, packets, nbytes, start, action="ACCEPT"):
    return [2, ACCOUNT_ID, eni, src, dst, sport, dport, proto, packets, nbytes, start, start + 60, action, "OK"]


def normal_flows():
    flows = []
    for minute in range(0, 60, 6):                     # web traffic 09:00-15:54, every ~6 min
        hour = 9 + (minute // 10) % 7
        client = rng.choice(WEB_CLIENTS)
        flows.append(("normal", flow(WEB_ENI, client, WEB_IP, rng.randint(40000, 60000), 443, 6,
                                     rng.randint(8, 40), rng.randint(2000, 60000), epoch(hour, minute))))
    for hour in (9, 11, 13, 15):                       # bastion admin SSH (private source)
        flows.append(("normal", flow(WEB_ENI, BASTION_IP, WEB_IP, rng.randint(40000, 60000), 22, 6,
                                     rng.randint(20, 80), rng.randint(4000, 20000), epoch(hour, 5))))
    for hour in range(9, 16):                          # DNS lookups to the VPC resolver
        flows.append(("normal", flow(WEB_ENI, WEB_IP, VPC_DNS, rng.randint(30000, 60000), 53, 17,
                                     2, rng.randint(120, 300), epoch(hour, 30))))
    for hour in (9, 12):                               # small HTTPS responses to clients
        client = rng.choice(WEB_CLIENTS)
        flows.append(("normal", flow(WEB_ENI, WEB_IP, client, 443, rng.randint(40000, 60000), 6,
                                     rng.randint(10, 50), rng.randint(20000, 400000), epoch(hour, 40))))
    return flows


def scan_flows():
    # Before 10:12 the security group blocks SSH from the internet, so probes are REJECTed.
    return [("scan", flow(WEB_ENI, SCANNER_IPS[0], WEB_IP, 51000, 22, 6, 1, 60, epoch(9, 30), "REJECT")),
            ("scan", flow(WEB_ENI, SCANNER_IPS[1], WEB_IP, 52000, 22, 6, 1, 60, epoch(9, 55), "REJECT"))]


def malicious_flows():
    return [
        ("malicious-ssh", flow(WEB_ENI, ATTACKER_IP, WEB_IP, 51514, 22, 6, 45, 9800, epoch(10, 14))),
        ("malicious-exfil", flow(WEB_ENI, WEB_IP, ATTACKER_IP, 44822, 443, 6, 180000, 268435456, epoch(10, 22))),
    ]


def decoy_flows():
    # Nightly-style backup to an external service: outbound, but below the 50 MB threshold.
    return [("decoy-backup", flow(WEB_ENI, WEB_IP, BACKUP_SERVICE_IP, 45000, 443, 6, 6000, 8388608,
                                  epoch(15, 0)))]


def build():
    labelled = normal_flows() + scan_flows() + malicious_flows() + decoy_flows()
    rng.shuffle(labelled)
    return labelled


def write_outputs(labelled):
    lines = [HEADER] + [" ".join(str(v) for v in rec) for _, rec in labelled]
    with open(EVIDENCE_FILE, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")

    def row(label):
        out = []
        for i, (lab, rec) in enumerate(labelled):
            if lab == label:
                t = datetime.fromtimestamp(rec[10], tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
                out.append(f"| {i + 2} | {t} | {rec[3]}:{rec[5]} | {rec[4]}:{rec[6]} | {rec[9]} | {rec[12]} |")
        return out

    normal = sum(1 for lab, _ in labelled if lab == "normal")
    md = [
        "# Ground truth: vpc-flow-logs.log",
        "",
        "**Synthetic records in the AWS VPC Flow Logs default (version 2) format, generated by "
        "`generate_flow_logs.py`. This is NOT genuine AWS evidence.**",
        "",
        f"- Total records: {len(labelled)} (normal: {normal}, rejected scans: 2, malicious: 2, benign decoy: 1), "
        "plus one header line",
        "- Same incident date as credential-compromise.json: 2026-10-10 (UTC)",
        f"- Web server: {WEB_IP} on {WEB_ENI} (behind security group sg-0a1b2c3d4e5f60789, opened to "
        "0.0.0.0/0 on tcp/22 at 10:12 in the CloudTrail file)",
        f"- Attacker: {ATTACKER_IP}, the same address victim-user's API calls came from",
        "- `Line` is the 1-based line number in the file (line 1 is the header); "
        "rawEventIndex after parsing is Line - 1.",
        "",
        "## Malicious records",
        "",
        "| Line | start (UTC) | Source | Destination | Bytes | Action |",
        "|---|---|---|---|---|---|",
        *row("malicious-ssh"), *row("malicious-exfil"),
        "",
        "- 10:14: inbound SSH from the attacker accepted, two minutes after the security group was opened "
        "(CT-N001). Flow logs show the connection was accepted, not that a login succeeded.",
        "- 10:22: 256 MiB sent from the web server to the attacker's address (CT-N002).",
        "",
        "## Rejected scans and benign decoy",
        "",
        "| Line | start (UTC) | Source | Destination | Bytes | Action |",
        "|---|---|---|---|---|---|",
        *row("scan"), *row("decoy-backup"),
        "",
        "- The two scans happened before 10:12 and were REJECTed by the security group: no finding.",
        "- The 15:00 backup is outbound but 8 MiB, below the 50 MB threshold: no finding.",
        "- Bastion SSH (10.0.2.10 -> 10.0.1.25:22) comes from a private address: no finding.",
        "",
        "## Expected analysis outcome (with credential-compromise.json in the same case)",
        "",
        "- CT-N001: 1 finding (10:14). CT-N002: 1 finding (10:22). Total findings: 8 (6 CloudTrail + 2 network).",
        "- Correlation CT-C002: 1 incident `Exposed SSH Accessed from the Internet` linking CT-R003 (10:12) -> "
        "CT-N001 (10:14) -> CT-N002 (10:22), CRITICAL, HIGH confidence (same source IP). Total incidents: 2.",
        "",
        "These are the intended outcomes of the scenario design, not test results.",
        "",
    ]
    with open(GROUND_TRUTH_FILE, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(md))


def validate():
    lines = EVIDENCE_FILE.read_text(encoding="utf-8").splitlines()
    errors = []
    if lines[0] != HEADER:
        errors.append("First line must be the default-format header")
    for n, line in enumerate(lines[1:], start=2):
        parts = line.split(" ")
        if len(parts) != 14:
            errors.append(f"Line {n}: expected 14 fields, found {len(parts)}")
        elif parts[12] not in ("ACCEPT", "REJECT"):
            errors.append(f"Line {n}: action must be ACCEPT or REJECT")
    return errors


def main():
    labelled = build()
    write_outputs(labelled)
    errors = validate()
    if errors:
        print("Validation FAILED:")
        for e in errors:
            print("  " + e)
        sys.exit(1)
    print(f"Wrote {EVIDENCE_FILE.name}: {len(labelled)} records (+ header)")
    print(f"Wrote {GROUND_TRUTH_FILE.name}")
    print("Validation passed: header present, 14 fields per record, actions ACCEPT/REJECT.")


if __name__ == "__main__":
    main()
