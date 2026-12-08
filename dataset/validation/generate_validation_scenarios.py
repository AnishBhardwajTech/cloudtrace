"""
CloudTrace detection-validation scenario generator (Stage 14).

Writes one small, SYNTHETIC evidence file per attack technique into this folder, plus
EXPECTED.md describing, for each scenario, which CloudTrace rule or correlation should fire.

The purpose is DEFENSIVE: it lets the DetectionValidationTests suite prove that CloudTrace
catches each technique. Nothing here attacks any system. Every file is synthetic CloudTrail
or VPC Flow Log text, using documentation-only IP ranges (RFC 5737) and the AWS example
account id 111122223333. No real account, host or credential is involved, and no scenario
is ever run against AWS.

Usage (Windows, from the project root):
    python dataset\\validation\\generate_validation_scenarios.py

Only the Python 3 standard library is used; a fixed seed makes the output reproducible.
"""

import json
import random
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 20261014
DAY = datetime(2026, 10, 14, tzinfo=timezone.utc)
ACCOUNT_ID = "111122223333"
REGION = "us-east-1"
SENSITIVE_BUCKET = "cloudtrace-demo-finance-records"
NORMAL_BUCKET = "cloudtrace-demo-app-assets"
TRAIL_NAME = "management-trail"
SECURITY_GROUP_ID = "sg-0a1b2c3d4e5f60789"
ATTACKER_IP = "203.0.113.50"          # RFC 5737 TEST-NET-3 (documentation only)
ADMIN_IP = "198.51.100.10"            # RFC 5737 TEST-NET-2 (documentation only)
VICTIM = "victim-user"
NEW_KEY = "AKIAVICTIMNEWKEY0099"
SESSION_KEY = "ASIAVICTIMSESSION01"

HERE = Path(__file__).resolve().parent
rng = random.Random(SEED)


def new_uuid():
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def iso(ts):
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def at(hour, minute, second=0):
    return DAY.replace(hour=hour, minute=minute, second=second)


def identity(user_name, key):
    return {
        "type": "IAMUser",
        "principalId": "AIDA" + user_name.upper().replace("-", "")[:12].ljust(12, "X"),
        "arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{user_name}",
        "accountId": ACCOUNT_ID,
        "accessKeyId": key,
        "userName": user_name,
    }


def record(ts, user_name, key, source, name, ip, request_parameters=None,
           response_elements=None, resources=None, read_only=True,
           event_category="Management", extra=None):
    rec = {
        "eventVersion": "1.08",
        "userIdentity": identity(user_name, key),
        "eventTime": iso(ts),
        "eventSource": source,
        "eventName": name,
        "awsRegion": REGION,
        "sourceIPAddress": ip,
        "userAgent": "aws-cli/2.15.0 Python/3.11.6 Windows/10 exe/AMD64",
        "requestParameters": request_parameters,
        "responseElements": response_elements,
        "requestID": new_uuid(),
        "eventID": new_uuid(),
        "readOnly": read_only,
        "eventType": "AwsApiCall",
        "managementEvent": event_category == "Management",
        "recipientAccountId": ACCOUNT_ID,
        "eventCategory": event_category,
    }
    if resources:
        rec["resources"] = resources
    if extra:
        rec.update(extra)
    return rec


# --- building blocks for the malicious techniques (synthetic log records) -------------

def create_access_key(ts, user=VICTIM, key=SESSION_KEY, ip=ATTACKER_IP, new_key=NEW_KEY):
    return record(ts, user, key, "iam.amazonaws.com", "CreateAccessKey", ip,
                  request_parameters={"userName": user},
                  response_elements={"accessKey": {"userName": user, "accessKeyId": new_key,
                                                   "status": "Active"}},
                  read_only=False)


def attach_admin(ts, user=VICTIM, key=NEW_KEY, ip=ATTACKER_IP,
                 policy="arn:aws:iam::aws:policy/AdministratorAccess"):
    return record(ts, user, key, "iam.amazonaws.com", "AttachUserPolicy", ip,
                  request_parameters={"userName": user, "policyArn": policy}, read_only=False)


def open_ssh(ts, user=VICTIM, key=NEW_KEY, ip=ATTACKER_IP):
    return record(ts, user, key, "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", ip,
                  request_parameters={"groupId": SECURITY_GROUP_ID,
                                      "ipPermissions": {"items": [{
                                          "ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
                                          "groups": {},
                                          "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                                          "ipv6Ranges": {}, "prefixListIds": {}}]}},
                  response_elements={"_return": True}, read_only=False)


def read_sensitive(ts, user=VICTIM, key=NEW_KEY, ip=ATTACKER_IP):
    k = "reports/2026-q3-payroll.csv"
    return record(ts, user, key, "s3.amazonaws.com", "GetObject", ip,
                  request_parameters={"bucketName": SENSITIVE_BUCKET, "key": k,
                                      "Host": f"{SENSITIVE_BUCKET}.s3.amazonaws.com"},
                  resources=[{"type": "AWS::S3::Object", "ARN": f"arn:aws:s3:::{SENSITIVE_BUCKET}/{k}"},
                             {"type": "AWS::S3::Bucket", "ARN": f"arn:aws:s3:::{SENSITIVE_BUCKET}"}],
                  event_category="Data")


def delete_trail(ts, user=VICTIM, key=NEW_KEY, ip=ATTACKER_IP):
    return record(ts, user, key, "cloudtrail.amazonaws.com", "DeleteTrail", ip,
                  request_parameters={"name": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT_ID}:trail/{TRAIL_NAME}"},
                  read_only=False)


def stop_logging(ts, user=VICTIM, key=NEW_KEY, ip=ATTACKER_IP):
    return record(ts, user, key, "cloudtrail.amazonaws.com", "StopLogging", ip,
                  request_parameters={"name": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT_ID}:trail/{TRAIL_NAME}"},
                  read_only=False)


def write_json(name, records):
    (HERE / name).write_text(json.dumps({"Records": records}, indent=2) + "\n", encoding="utf-8")


def flow(src, dst, srcport, dstport, proto, packets, byte_count, start_ts, action="ACCEPT",
         eni="eni-0a1b2c3d4e5f60001", status="OK"):
    end_ts = start_ts + 60
    return (f"2 {ACCOUNT_ID} {eni} {src} {dst} {srcport} {dstport} {proto} "
            f"{packets} {byte_count} {start_ts} {end_ts} {action} {status}")


FLOW_HEADER = ("version account-id interface-id srcaddr dstaddr srcport dstport protocol "
               "packets bytes start end action log-status")


def write_flow(name, rows):
    (HERE / name).write_text("\n".join([FLOW_HEADER, *rows]) + "\n", encoding="utf-8")


# --- the scenarios --------------------------------------------------------------------

SCENARIOS = []


def scenario(file, technique, mitre, rule, expect, build):
    SCENARIOS.append({"file": file, "technique": technique, "mitre": mitre,
                      "rule": rule, "expect": expect})
    build()


scenario("s01-create-access-key.json", "New long-term access key created (persistence)",
         "T1098.001", "CT-R001", "1 finding CT-R001, 0 incidents",
         lambda: write_json("s01-create-access-key.json", [create_access_key(at(10, 0))]))

scenario("s02-attach-admin-policy.json", "AdministratorAccess attached to a user (privilege escalation)",
         "T1098.003", "CT-R002", "1 finding CT-R002, 0 incidents (no preceding key, so no chain)",
         lambda: write_json("s02-attach-admin-policy.json", [attach_admin(at(10, 0))]))

scenario("s03-open-ssh-to-world.json", "Security group opens SSH to 0.0.0.0/0 (exposure)",
         "T1686.001", "CT-R003", "1 finding CT-R003, 0 incidents",
         lambda: write_json("s03-open-ssh-to-world.json", [open_ssh(at(10, 0))]))

scenario("s04-read-sensitive-s3.json", "Object read from the designated sensitive bucket (collection)",
         "T1530", "CT-R004", "1 finding CT-R004, 0 incidents",
         lambda: write_json("s04-read-sensitive-s3.json", [read_sensitive(at(10, 0))]))

scenario("s05-delete-trail.json", "CloudTrail trail deleted (defense impairment)",
         "T1685.002", "CT-R005", "1 finding CT-R005, 0 incidents",
         lambda: write_json("s05-delete-trail.json", [delete_trail(at(10, 0))]))

scenario("s05b-stop-logging.json", "CloudTrail logging stopped (defense impairment, StopLogging variant)",
         "T1685.002", "CT-R005", "1 finding CT-R005, 0 incidents",
         lambda: write_json("s05b-stop-logging.json", [stop_logging(at(10, 0))]))

scenario("s06-inbound-ssh.log", "Inbound SSH from the internet accepted (initial access)",
         "T1133", "CT-N001", "1 finding CT-N001, 0 incidents",
         lambda: write_flow("s06-inbound-ssh.log",
                            [flow(ATTACKER_IP, "10.0.1.25", 51514, 22, 6, 45, 9800, 1792000000)]))

scenario("s07-large-outbound.log", "Large outbound transfer to the internet (exfiltration)",
         "T1048", "CT-N002", "1 finding CT-N002, 0 incidents (>= 50,000,000 bytes in one flow)",
         lambda: write_flow("s07-large-outbound.log",
                            [flow("10.0.1.25", "203.0.113.77", 45000, 443, 6, 60000, 90000000, 1792003600)]))

scenario("s08-credential-compromise-chain.json",
         "Full credential-compromise chain: new key -> admin policy -> trail deleted (correlation)",
         "T1098.001 -> T1098.003 -> T1685.002", "CT-C001",
         "findings CT-R001/R002/R005; 1 incident 'Possible AWS Account Compromise' CRITICAL/HIGH",
         lambda: write_json("s08-credential-compromise-chain.json", [
             create_access_key(at(10, 4)),
             attach_admin(at(10, 7)),
             read_sensitive(at(10, 20)),
             delete_trail(at(10, 25))]))

scenario("s09-network-intrusion.json", None, None, None, None, lambda: None)  # placeholder, filled below
SCENARIOS.pop()  # CT-C002 spans two files (CloudTrail + flow); describe it specially

# CT-C002 needs an SSH-exposure finding (CloudTrail) plus inbound-SSH and large-outbound (flow logs)
# within the network window. Two files are uploaded to the same case by the test.
write_json("s09-network-intrusion-ctrail.json", [open_ssh(at(11, 0))])
write_flow("s09-network-intrusion-flow.log", [
    flow(ATTACKER_IP, "10.0.1.25", 51515, 22, 6, 45, 9800, int(at(11, 2).timestamp())),
    flow("10.0.1.25", "203.0.113.77", 45001, 443, 6, 60000, 90000000, int(at(11, 20).timestamp()))])
SCENARIOS.append({"file": "s09-network-intrusion-ctrail.json + s09-network-intrusion-flow.log",
                  "technique": "SSH opened, then connected from the internet, then large transfer (correlation)",
                  "mitre": "T1686.001 + T1133 + T1048", "rule": "CT-C002",
                  "expect": "findings CT-R003/N001/N002; 1 incident network intrusion"})

# Benign control: an administrator rotates a key and grants ReadOnlyAccess from a known IP.
# CT-R001 fires on the key, but ReadOnlyAccess must NOT trigger CT-R002, and there is no incident.
scenario("s10-benign-admin-control.json",
         "Benign admin: key rotation + ReadOnlyAccess grant (false-positive control)",
         "(none)", "CT-R001 only",
         "1 finding CT-R001; NO CT-R002; 0 incidents (ReadOnlyAccess != AdministratorAccess)",
         lambda: write_json("s10-benign-admin-control.json", [
             create_access_key(at(9, 0), user="admin-jane", key="AKIAADMINJANE000003",
                               ip=ADMIN_IP, new_key="AKIACIDEPLOYBOT00007"),
             attach_admin(at(9, 5), user="admin-jane", key="AKIAADMINJANE000003", ip=ADMIN_IP,
                          policy="arn:aws:iam::aws:policy/ReadOnlyAccess")]))


def write_expected():
    lines = [
        "# Stage 14 detection-validation scenarios (expected results)",
        "",
        "**Synthetic data. Not genuine AWS evidence, and never run against a real account.** "
        "Each file isolates one attack technique so that DetectionValidationTests can prove "
        "CloudTrace detects it. IPs are RFC 5737 documentation ranges; the account id is the "
        "AWS example 111122223333.",
        "",
        "| Scenario file | Technique | MITRE ATT&CK | Expected detection | Expected result |",
        "|---|---|---|---|---|",
    ]
    for s in SCENARIOS:
        lines.append(f"| `{s['file']}` | {s['technique']} | {s['mitre']} | {s['rule']} | {s['expect']} |")
    lines += ["", "Generated by `generate_validation_scenarios.py` (seed %d)." % SEED, ""]
    (HERE / "EXPECTED.md").write_text("\n".join(lines), encoding="utf-8")


write_expected()
print("Wrote %d scenario descriptions and EXPECTED.md to %s" % (len(SCENARIOS), HERE))
