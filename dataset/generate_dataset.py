"""
CloudTrace synthetic evidence generator (Stage 2).

Generates credential-compromise.json: a SYNTHETIC, CloudTrail-compatible log file
with the top-level structure {"Records": [...]}, plus GROUND_TRUTH.md describing
the seven designated malicious records.

IMPORTANT: this data is synthetic. It is shaped like AWS CloudTrail records but it
is NOT genuine AWS evidence. Field names and nesting (especially requestParameters
for AuthorizeSecurityGroupIngress / ipPermissions) must be verified against real
AWS CloudTrail records in Phase 2.

Usage (Windows, from the project root):
    python dataset\\generate_dataset.py

Only the Python 3 standard library is used. A fixed random seed makes the output
identical on every run, so the SHA-256 of the generated file is reproducible.
"""

import json
import random
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 20261010
INCIDENT_DATE = datetime(2026, 10, 10, tzinfo=timezone.utc)

ACCOUNT_ID = "111122223333"          # AWS documentation example account ID
REGION = "us-east-1"
SENSITIVE_BUCKET = "cloudtrace-demo-finance-records"
NORMAL_BUCKET = "cloudtrace-demo-app-assets"
TRAIL_NAME = "management-trail"
SECURITY_GROUP_ID = "sg-0a1b2c3d4e5f60789"

# IP addresses are taken from documentation-only ranges (RFC 5737), never real hosts.
CORPORATE_IPS = ["198.51.100.10", "198.51.100.11", "198.51.100.12"]
ADMIN_IP = "198.51.100.10"
ATTACKER_IP = "203.0.113.50"

OUTPUT_DIR = Path(__file__).resolve().parent
EVIDENCE_FILE = OUTPUT_DIR / "credential-compromise.json"
GROUND_TRUTH_FILE = OUTPUT_DIR / "GROUND_TRUTH.md"

TARGET_NORMAL = 41      # 41 normal + 7 malicious + 2 decoys = 50 records

rng = random.Random(SEED)


def new_uuid():
    """Deterministic UUID so repeated runs produce identical output."""
    return str(uuid.UUID(int=rng.getrandbits(128), version=4))


def iso(ts):
    return ts.strftime("%Y-%m-%dT%H:%M:%SZ")


def at(hour, minute, second=0):
    return INCIDENT_DATE.replace(hour=hour, minute=minute, second=second)


def user_identity(user_name, access_key_id):
    return {
        "type": "IAMUser",
        "principalId": "AIDA" + user_name.upper().replace("-", "")[:12].ljust(12, "X"),
        "arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{user_name}",
        "accountId": ACCOUNT_ID,
        "accessKeyId": access_key_id,
        "userName": user_name,
    }


def record(ts, user_name, access_key_id, source, name, ip, request_parameters=None,
           response_elements=None, resources=None, read_only=True,
           event_type="AwsApiCall", event_category="Management", extra=None):
    rec = {
        "eventVersion": "1.08",
        "userIdentity": user_identity(user_name, access_key_id),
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
        "eventType": event_type,
        "managementEvent": event_category == "Management",
        "recipientAccountId": ACCOUNT_ID,
        "eventCategory": event_category,
    }
    if resources:
        rec["resources"] = resources
    if extra:
        rec.update(extra)
    return rec


# ---------------------------------------------------------------------------
# Normal, read-only background activity
# ---------------------------------------------------------------------------

NORMAL_USERS = {
    "alice-dev": "AKIAALICEDEV0000001",
    "bob-ops": "AKIABOBOPS000000002",
    "admin-jane": "AKIAADMINJANE000003",
    "victim-user": "AKIAVICTIMUSER00004",
}

NORMAL_TEMPLATES = [
    ("ec2.amazonaws.com", "DescribeInstances", {"instancesSet": {}, "filterSet": {}}, None),
    ("ec2.amazonaws.com", "DescribeRegions", {"regionSet": {}}, None),
    ("ec2.amazonaws.com", "DescribeSecurityGroups", {"securityGroupSet": {}, "filterSet": {}}, None),
    ("ec2.amazonaws.com", "DescribeVolumes", {"volumeSet": {}, "filterSet": {}}, None),
    ("ec2.amazonaws.com", "DescribeVpcs", {"vpcSet": {}, "filterSet": {}}, None),
    ("s3.amazonaws.com", "ListBuckets", {"Host": "s3.amazonaws.com"}, None),
    ("s3.amazonaws.com", "GetObject",
     {"bucketName": NORMAL_BUCKET, "key": "static/logo.png", "Host": f"{NORMAL_BUCKET}.s3.amazonaws.com"},
     [{"type": "AWS::S3::Object", "ARN": f"arn:aws:s3:::{NORMAL_BUCKET}/static/logo.png"},
      {"type": "AWS::S3::Bucket", "ARN": f"arn:aws:s3:::{NORMAL_BUCKET}"}]),
    ("sts.amazonaws.com", "GetCallerIdentity", None, None),
    ("iam.amazonaws.com", "ListUsers", None, None),
    ("iam.amazonaws.com", "ListRoles", None, None),
    ("iam.amazonaws.com", "GetUser", None, None),
    ("cloudtrail.amazonaws.com", "DescribeTrails", {"includeShadowTrails": True}, None),
]


def normal_events():
    events = []
    start = at(8, 0)
    span_seconds = (17 - 8) * 3600
    users = list(NORMAL_USERS.items())
    while len(events) < TARGET_NORMAL:
        offset = rng.randrange(span_seconds)
        ts = start + timedelta(seconds=offset)
        # Keep background noise out of the 09:55-10:30 attack window for victim-user,
        # so the scenario stays clear; other users may still act in that window.
        user_name, key = rng.choice(users)
        if user_name == "victim-user" and at(9, 55) <= ts <= at(10, 30):
            continue
        source, name, params, resources = rng.choice(NORMAL_TEMPLATES)
        event_category = "Data" if name == "GetObject" else "Management"
        events.append(("NORMAL", record(
            ts, user_name, key, source, name, rng.choice(CORPORATE_IPS),
            request_parameters=params, resources=resources,
            event_category=event_category)))
    return events


# ---------------------------------------------------------------------------
# Seven designated malicious events (fixed times and order)
# ---------------------------------------------------------------------------

CONSOLE_SESSION_KEY = "ASIAVICTIMSESSION01"   # temporary key from the console session
NEW_ATTACKER_KEY = "AKIAVICTIMNEWKEY0099"     # key created at 10:04, used afterwards

MALICIOUS_SIGNIFICANCE = [
    ("ConsoleLogin", "Initial access: console sign-in as victim-user from an unfamiliar IP, no MFA."),
    ("CreateAccessKey", "Persistence: a new long-term access key is created for victim-user (CT-R001)."),
    ("AttachUserPolicy", "Privilege escalation: AdministratorAccess attached to victim-user (CT-R002)."),
    ("AuthorizeSecurityGroupIngress", "Exposure: SSH (tcp/22) opened to 0.0.0.0/0 (CT-R003)."),
    ("ListBuckets", "Discovery: enumerating S3 buckets."),
    ("GetObject", f"Collection: object read from the designated sensitive bucket {SENSITIVE_BUCKET} (CT-R004)."),
    ("DeleteTrail", f"Defense evasion: CloudTrail trail '{TRAIL_NAME}' deleted (CT-R005)."),
]


def malicious_events():
    v = "victim-user"
    sensitive_key = "reports/2026-q3-payroll.csv"
    events = [
        record(at(10, 0), v, CONSOLE_SESSION_KEY, "signin.amazonaws.com", "ConsoleLogin", ATTACKER_IP,
               request_parameters=None,
               response_elements={"ConsoleLogin": "Success"},
               read_only=False, event_type="AwsConsoleSignIn",
               extra={"additionalEventData": {
                   "LoginTo": "https://console.aws.amazon.com/console/home",
                   "MobileVersion": "No", "MFAUsed": "No"}}),
        record(at(10, 4), v, CONSOLE_SESSION_KEY, "iam.amazonaws.com", "CreateAccessKey", ATTACKER_IP,
               request_parameters={"userName": v},
               response_elements={"accessKey": {
                   "userName": v, "accessKeyId": NEW_ATTACKER_KEY,
                   "status": "Active", "createDate": "Oct 10, 2026 10:04:00 AM"}},
               read_only=False),
        record(at(10, 7), v, NEW_ATTACKER_KEY, "iam.amazonaws.com", "AttachUserPolicy", ATTACKER_IP,
               request_parameters={"userName": v,
                                   "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"},
               read_only=False),
        record(at(10, 12), v, NEW_ATTACKER_KEY, "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress",
               ATTACKER_IP,
               # TO_VERIFY: nesting of ipPermissions must be checked against real CloudTrail records.
               request_parameters={
                   "groupId": SECURITY_GROUP_ID,
                   "ipPermissions": {"items": [{
                       "ipProtocol": "tcp", "fromPort": 22, "toPort": 22,
                       "groups": {},
                       "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]},
                       "ipv6Ranges": {}, "prefixListIds": {}}]}},
               response_elements={"_return": True},
               read_only=False),
        record(at(10, 18), v, NEW_ATTACKER_KEY, "s3.amazonaws.com", "ListBuckets", ATTACKER_IP,
               request_parameters={"Host": "s3.amazonaws.com"}),
        record(at(10, 20), v, NEW_ATTACKER_KEY, "s3.amazonaws.com", "GetObject", ATTACKER_IP,
               request_parameters={"bucketName": SENSITIVE_BUCKET, "key": sensitive_key,
                                   "Host": f"{SENSITIVE_BUCKET}.s3.amazonaws.com"},
               resources=[{"type": "AWS::S3::Object",
                           "ARN": f"arn:aws:s3:::{SENSITIVE_BUCKET}/{sensitive_key}"},
                          {"type": "AWS::S3::Bucket", "ARN": f"arn:aws:s3:::{SENSITIVE_BUCKET}"}],
               event_category="Data"),
        record(at(10, 25), v, NEW_ATTACKER_KEY, "cloudtrail.amazonaws.com", "DeleteTrail", ATTACKER_IP,
               request_parameters={"name": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT_ID}:trail/{TRAIL_NAME}"},
               read_only=False),
    ]
    return [("MALICIOUS", e) for e in events]


# ---------------------------------------------------------------------------
# Benign decoys: look suspicious in isolation, must NOT produce an incident
# ---------------------------------------------------------------------------

def decoy_events():
    admin = "admin-jane"
    admin_key = NORMAL_USERS[admin]
    return [
        ("DECOY", record(at(14, 30), admin, admin_key, "iam.amazonaws.com", "CreateAccessKey", ADMIN_IP,
                         request_parameters={"userName": "ci-deploy-bot"},
                         response_elements={"accessKey": {
                             "userName": "ci-deploy-bot", "accessKeyId": "AKIACIDEPLOYBOT00007",
                             "status": "Active", "createDate": "Oct 10, 2026 2:30:00 PM"}},
                         read_only=False)),
        ("DECOY", record(at(14, 35), admin, admin_key, "iam.amazonaws.com", "AttachUserPolicy", ADMIN_IP,
                         request_parameters={"userName": "ci-deploy-bot",
                                             "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"},
                         read_only=False)),
    ]


# ---------------------------------------------------------------------------
# Build, write, validate
# ---------------------------------------------------------------------------

def build():
    labelled = normal_events() + malicious_events() + decoy_events()
    # Real CloudTrail files are not guaranteed to be in time order. Shuffle (seeded) so the
    # backend's timeline reconstruction has to sort the events itself.
    rng.shuffle(labelled)
    return labelled


def write_outputs(labelled):
    records = [r for _, r in labelled]
    with open(EVIDENCE_FILE, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"Records": records}, f, indent=2)
        f.write("\n")

    malicious = [(i, r) for i, (label, r) in enumerate(labelled) if label == "MALICIOUS"]
    malicious.sort(key=lambda item: item[1]["eventTime"])
    decoys = [(i, r) for i, (label, r) in enumerate(labelled) if label == "DECOY"]
    counts = {k: sum(1 for label, _ in labelled if label == k) for k in ("NORMAL", "MALICIOUS", "DECOY")}

    lines = [
        "# Ground truth: credential-compromise.json",
        "",
        "**Synthetic, CloudTrail-compatible data generated by `generate_dataset.py`. "
        "This is NOT genuine AWS evidence.** Field layouts (especially `ipPermissions`) "
        "are marked TO_VERIFY against real AWS CloudTrail records in Phase 2.",
        "",
        f"- Total records: {len(labelled)} "
        f"(normal: {counts['NORMAL']}, malicious: {counts['MALICIOUS']}, benign decoys: {counts['DECOY']})",
        f"- Incident date: {INCIDENT_DATE.date()} (all timestamps UTC)",
        f"- Malicious principal: `victim-user`, source IP `{ATTACKER_IP}` (RFC 5737 documentation range)",
        f"- Designated sensitive bucket: `{SENSITIVE_BUCKET}`",
        "- Records are shuffled in the file; `Index` is the position in the `Records` array (0-based),"
        " which becomes `rawEventIndex` after parsing.",
        "",
        "## Malicious sequence",
        "",
        "| # | Index | eventTime (UTC) | eventName | Intended significance |",
        "|---|---|---|---|---|",
    ]
    for n, ((i, r), (_, meaning)) in enumerate(zip(malicious, MALICIOUS_SIGNIFICANCE), start=1):
        lines.append(f"| {n} | {i} | {r['eventTime']} | {r['eventName']} | {meaning} |")
    lines += [
        "",
        "## Benign decoys",
        "",
        "| Index | eventTime (UTC) | Principal | eventName | Why it is benign |",
        "|---|---|---|---|---|",
    ]
    for i, r in decoys:
        if r["eventName"] == "CreateAccessKey":
            why = (f"Administrator creates a key for `ci-deploy-bot` from known IP {ADMIN_IP}. "
                   "Should produce a CT-R001 finding but no incident.")
        else:
            why = "Attaches ReadOnlyAccess, not AdministratorAccess. Should NOT trigger CT-R002."
        lines.append(f"| {i} | {r['eventTime']} | {r['userIdentity']['userName']} | {r['eventName']} | {why} |")
    lines += [
        "",
        "## Expected analysis outcome (for checking later stages)",
        "",
        "- CT-R001: 2 findings (victim-user 10:04, admin-jane decoy 14:30).",
        "- CT-R002: 1 finding (victim-user 10:07). The decoy ReadOnlyAccess attachment must not match.",
        "- CT-R003: 1 finding (victim-user 10:12).",
        f"- CT-R004: 1 finding (victim-user 10:20). Normal GetObject calls on `{NORMAL_BUCKET}` must not match.",
        "- CT-R005: 1 finding (victim-user 10:25).",
        "- Correlation: exactly 1 incident `Possible AWS Account Compromise` for victim-user "
        "(CT-R001 10:04 -> CT-R002 10:07 -> CT-R005 10:25, 21 minutes). No incident for admin-jane.",
        "",
        "These are the intended outcomes of the scenario design, not test results.",
        "",
    ]
    with open(GROUND_TRUTH_FILE, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))
    return counts


def validate():
    """Re-read the written file and check the structure the backend will rely on."""
    errors = []
    with open(EVIDENCE_FILE, encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict) or not isinstance(data.get("Records"), list):
        return ["Top-level object must be {\"Records\": [...]}"]
    records = data["Records"]

    if not 45 <= len(records) <= 55:
        errors.append(f"Expected about 50 records, found {len(records)}")

    required = ["eventTime", "eventSource", "eventName", "awsRegion", "sourceIPAddress", "userIdentity"]
    for i, r in enumerate(records):
        for field in required:
            if field not in r:
                errors.append(f"Record {i} missing {field}")
        t = r.get("eventTime", "")
        if not t.endswith("Z"):
            errors.append(f"Record {i} eventTime is not UTC (no Z suffix): {t}")
        else:
            try:
                datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ")
            except ValueError:
                errors.append(f"Record {i} eventTime is not ISO-8601: {t}")

    if len({r["eventID"] for r in records}) != len(records):
        errors.append("eventID values are not unique")

    attack = sorted(
        (r for r in records
         if r["userIdentity"].get("userName") == "victim-user" and r["sourceIPAddress"] == ATTACKER_IP),
        key=lambda r: r["eventTime"])
    expected = [("10:00", "ConsoleLogin"), ("10:04", "CreateAccessKey"), ("10:07", "AttachUserPolicy"),
                ("10:12", "AuthorizeSecurityGroupIngress"), ("10:18", "ListBuckets"),
                ("10:20", "GetObject"), ("10:25", "DeleteTrail")]
    actual = [(r["eventTime"][11:16], r["eventName"]) for r in attack]
    if actual != expected:
        errors.append(f"Attack sequence mismatch: {actual}")

    admin_keys = [r for r in records
                  if r["eventName"] == "CreateAccessKey" and r["userIdentity"].get("userName") == "admin-jane"]
    if len(admin_keys) != 1:
        errors.append("Expected exactly one admin CreateAccessKey decoy")

    deletes = [r for r in records if r["eventName"] in ("DeleteTrail", "StopLogging")]
    if len(deletes) != 1:
        errors.append("Expected exactly one logging-disruption event")

    return errors


def main():
    labelled = build()
    counts = write_outputs(labelled)
    errors = validate()

    print(f"Wrote {EVIDENCE_FILE.name}: {sum(counts.values())} records "
          f"(normal={counts['NORMAL']}, malicious={counts['MALICIOUS']}, decoys={counts['DECOY']})")
    print(f"Wrote {GROUND_TRUTH_FILE.name}")
    if errors:
        print("VALIDATION FAILED:")
        for e in errors:
            print("  - " + e)
        sys.exit(1)
    print("Validation passed: Records array present, all timestamps UTC, "
          "7-step attack sequence in order, decoys present.")


if __name__ == "__main__":
    main()
