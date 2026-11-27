"""AWS evidence via a read-only (SecurityAudit-style) role. Never writes."""
from __future__ import annotations

import csv
import datetime as dt
import io
import time
from concurrent.futures import ThreadPoolExecutor

from ..core import ERROR, FAIL, PASS, UNKNOWN, WARN, Evidence

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
KEY_MAX_AGE_DAYS = 90


# ---------------------------------------------------------------- pure evaluators
def parse_credential_report(csv_bytes: bytes) -> list[dict]:
    return list(csv.DictReader(io.StringIO(csv_bytes.decode())))


def console_users_without_mfa(rows: list[dict]) -> list[str]:
    return [r["user"] for r in rows
            if r["user"] != "<root_account>" and r.get("password_enabled") == "true" and r.get("mfa_active") != "true"]


def stale_access_keys(rows: list[dict], now: dt.datetime, max_age_days: int = KEY_MAX_AGE_DAYS) -> list[str]:
    out = []
    for r in rows:
        for n in ("1", "2"):
            if r.get(f"access_key_{n}_active") != "true":
                continue
            rotated = r.get(f"access_key_{n}_last_rotated", "N/A")
            if rotated in ("N/A", ""):
                continue
            age = (now - dt.datetime.fromisoformat(rotated.replace("Z", "+00:00"))).days
            if age > max_age_days:
                out.append(f"{r['user']} key {n}: {age} days old")
    return out


def open_admin_rules(security_groups: list[dict]) -> list[str]:
    """Rules that expose SSH/RDP (or all traffic) to the whole internet."""
    hits = []
    for sg in security_groups:
        for perm in sg.get("IpPermissions", []):
            world = [r["CidrIp"] for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"] + \
                    [r["CidrIpv6"] for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
            if not world:
                continue
            if perm.get("IpProtocol") == "-1":
                hits.append(f"{sg['GroupId']} ({sg.get('GroupName', '')}): all traffic from {', '.join(world)}")
                continue
            lo, hi = perm.get("FromPort"), perm.get("ToPort")
            if lo is None or hi is None:
                continue
            for port, name in ADMIN_PORTS.items():
                if lo <= port <= hi:
                    hits.append(f"{sg['GroupId']} ({sg.get('GroupName', '')}): {name}/{port} from {', '.join(world)}")
    return hits


# ---------------------------------------------------------------- collection
def _session(profile: str):
    """A boto3 session for a named AWS profile (SSO profiles work too)."""
    import boto3
    return boto3.Session(profile_name=profile)


def _credential_report(iam) -> bytes:
    for _ in range(10):
        if iam.generate_credential_report()["State"] == "COMPLETE":
            break
        time.sleep(2)
    return iam.get_credential_report()["Content"]


def _region_scan(sess, region: str) -> dict:
    out = {"region": region}
    try:
        gd = sess.client("guardduty", region_name=region)
        ids = gd.list_detectors().get("DetectorIds", [])
        out["guardduty"] = [gd.get_detector(DetectorId=i).get("Status") for i in ids]
    except Exception as e:  # noqa: BLE001 - recorded as evidence of an access gap
        out["guardduty_error"] = str(e)[:200]
    try:
        ec2 = sess.client("ec2", region_name=region)
        out["ebs_default_encryption"] = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
        sgs = []
        for page in ec2.get_paginator("describe_security_groups").paginate():
            sgs.extend(page["SecurityGroups"])
        out["open_admin_rules"] = open_admin_rules(sgs)
        out["security_group_count"] = len(sgs)
    except Exception as e:  # noqa: BLE001
        out["ec2_error"] = str(e)[:200]
    return out


def collect(profile: str) -> list[Evidence]:
    scope = f"aws:{profile}"
    try:
        sess = _session(profile)
        account_id = sess.client("sts").get_caller_identity()["Account"]
    except Exception as e:  # noqa: BLE001
        return [Evidence("aws.session", "AWS session", "aws", scope, ERROR, f"Could not open a session: {e}")]
    now = dt.datetime.now(dt.timezone.utc)
    ev: list[Evidence] = []
    iam = sess.client("iam")

    summary = iam.get_account_summary()["SummaryMap"]
    root_mfa = summary.get("AccountMFAEnabled") == 1
    ev.append(Evidence("aws.iam.root_mfa", "Root account MFA", "aws", scope, PASS if root_mfa else FAIL,
                       f"Root MFA is {'enabled' if root_mfa else 'NOT enabled'} on account {account_id}.",
                       {"account_id": account_id, "AccountMFAEnabled": summary.get("AccountMFAEnabled")}))

    try:
        rows = parse_credential_report(_credential_report(iam))
        no_mfa = console_users_without_mfa(rows)
        console = [r["user"] for r in rows if r.get("password_enabled") == "true" and r["user"] != "<root_account>"]
        ev.append(Evidence("aws.iam.console_users_mfa", "IAM console users have MFA", "aws", scope,
                           FAIL if no_mfa else PASS,
                           f"{len(console) - len(no_mfa)}/{len(console)} IAM users with console access have MFA.",
                           {"console_users": len(console), "without_mfa": no_mfa}, no_mfa))
        stale = stale_access_keys(rows, now)
        ev.append(Evidence("aws.iam.access_key_age", f"Active access keys rotated within {KEY_MAX_AGE_DAYS} days",
                           "aws", scope, WARN if stale else PASS,
                           f"{len(stale)} active access key(s) older than {KEY_MAX_AGE_DAYS} days.",
                           {"stale_keys": stale}, stale))
    except Exception as e:  # noqa: BLE001
        ev.append(Evidence("aws.iam.console_users_mfa", "IAM console users have MFA", "aws", scope, UNKNOWN,
                           f"Credential report unavailable: {e}"))

    ct = sess.client("cloudtrail")
    trails = ct.describe_trails(includeShadowTrails=True)["trailList"]
    good, unverified = [], []
    for t in trails:
        if not t.get("IsMultiRegionTrail"):
            continue
        info = {"name": t["Name"], "home_region": t.get("HomeRegion"),
                "organization_trail": t.get("IsOrganizationTrail"),
                "log_file_validation": t.get("LogFileValidationEnabled")}
        try:
            logging = ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging")
        except Exception:  # noqa: BLE001 - an org trail's status lives in the management account
            logging = None
        if logging:
            good.append(info)
        elif logging is None and t.get("IsOrganizationTrail"):
            unverified.append(info)
    if good:
        status, msg = PASS, f"{len(good)} multi-region trail(s) actively logging."
    elif unverified:
        status, msg = WARN, "Covered by an organization trail whose logging status is only readable from the management account."
    else:
        status, msg = FAIL, "No multi-region trail is logging."
    ev.append(Evidence("aws.cloudtrail.multi_region", "Multi-region CloudTrail is logging", "aws", scope, status, msg,
                       {"logging_multi_region_trails": good, "unverified_org_trails": unverified, "trails_seen": len(trails)}))

    try:
        pab = sess.client("s3control").get_public_access_block(AccountId=account_id)["PublicAccessBlockConfiguration"]
        ok = all(pab.values())
        ev.append(Evidence("aws.s3.account_public_access_block", "S3 account-level public access block", "aws", scope,
                           PASS if ok else FAIL, f"Account-level S3 public access block: {'all four settings on' if ok else pab}.", pab))
    except Exception as e:  # noqa: BLE001
        missing = "NoSuchPublicAccessBlockConfiguration" in str(e)
        ev.append(Evidence("aws.s3.account_public_access_block", "S3 account-level public access block", "aws", scope,
                           FAIL if missing else UNKNOWN,
                           "No account-level S3 public access block is configured." if missing else f"Could not read: {e}"))

    regions = [r["RegionName"] for r in sess.client("ec2").describe_regions()["Regions"]]
    with ThreadPoolExecutor(max_workers=8) as pool:
        scans = list(pool.map(lambda r: _region_scan(sess, r), regions))

    gd_off = [s["region"] for s in scans if "guardduty" in s and "ENABLED" not in s["guardduty"]]
    gd_err = [s["region"] for s in scans if "guardduty_error" in s]
    ev.append(Evidence("aws.guardduty.enabled", "GuardDuty enabled in every region", "aws", scope,
                       FAIL if gd_off else (UNKNOWN if gd_err else PASS),
                       f"GuardDuty enabled in {len(regions) - len(gd_off) - len(gd_err)}/{len(regions)} regions.",
                       {"regions_without_guardduty": gd_off, "regions_unreadable": gd_err},
                       [f"not enabled: {r}" for r in gd_off]))

    ebs_off = [s["region"] for s in scans if s.get("ebs_default_encryption") is False]
    ev.append(Evidence("aws.ec2.ebs_default_encryption", "EBS encryption by default", "aws", scope,
                       WARN if ebs_off else PASS,
                       f"EBS default encryption on in {len(regions) - len(ebs_off)}/{len(regions)} regions.",
                       {"regions_without_default_encryption": ebs_off}, [f"off: {r}" for r in ebs_off]))

    open_rules = [f"{s['region']}: {h}" for s in scans for h in s.get("open_admin_rules", [])]
    ev.append(Evidence("aws.ec2.open_admin_ports", "No SSH/RDP open to the internet", "aws", scope,
                       FAIL if open_rules else PASS,
                       f"{len(open_rules)} security-group rule(s) expose SSH/RDP or all traffic to the internet "
                       f"across {sum(s.get('security_group_count', 0) for s in scans)} security groups.",
                       {"open_rules": open_rules}, open_rules))
    return ev
