import datetime as dt
import json
import tempfile
import unittest
from pathlib import Path

from evidence_collector.collectors import aws, drata, github, okta
from evidence_collector.core import FAIL, PASS, WARN, Evidence, PackWriter

NOW = dt.datetime(2026, 11, 27, tzinfo=dt.timezone.utc)

CRED_REPORT = (
    "user,arn,password_enabled,mfa_active,access_key_1_active,access_key_1_last_rotated,access_key_2_active,access_key_2_last_rotated\n"
    "<root_account>,arn:root,not_supported,true,false,N/A,false,N/A\n"
    "alice,arn:a,true,true,true,2026-11-01T00:00:00+00:00,false,N/A\n"
    "bob,arn:b,true,false,true,2026-01-01T00:00:00+00:00,false,N/A\n"
    "ci-bot,arn:c,false,false,true,2025-06-01T00:00:00+00:00,true,2026-11-20T00:00:00+00:00\n"
).encode()


class AwsTests(unittest.TestCase):
    def test_console_users_without_mfa(self):
        rows = aws.parse_credential_report(CRED_REPORT)
        self.assertEqual(aws.console_users_without_mfa(rows), ["bob"])

    def test_stale_access_keys(self):
        rows = aws.parse_credential_report(CRED_REPORT)
        stale = aws.stale_access_keys(rows, NOW)
        self.assertEqual(len(stale), 2)
        self.assertTrue(any(s.startswith("bob key 1") for s in stale))
        self.assertTrue(any(s.startswith("ci-bot key 1") for s in stale))

    def test_open_admin_rules(self):
        sgs = [
            {"GroupId": "sg-ssh", "GroupName": "bastion", "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
            {"GroupId": "sg-web", "GroupName": "web", "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]},
            {"GroupId": "sg-all", "GroupName": "oops", "IpPermissions": [
                {"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]},
            {"GroupId": "sg-vpn", "GroupName": "vpn", "IpPermissions": [
                {"IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]},
        ]
        hits = aws.open_admin_rules(sgs)
        self.assertEqual(len(hits), 2)
        self.assertIn("sg-ssh", hits[0])
        self.assertIn("all traffic", hits[1])


class GithubTests(unittest.TestCase):
    def test_required_approvals_from_rulesets(self):
        rules = [{"type": "deletion"}, {"type": "pull_request", "parameters": {"required_approving_review_count": 2}}]
        self.assertEqual(github.required_approvals(rules), 2)

    def test_classify_branch(self):
        self.assertEqual(github.classify_branch([], False, None), FAIL)
        self.assertEqual(github.classify_branch([], True, None), WARN)
        self.assertEqual(github.classify_branch([], True, 1), PASS)
        self.assertEqual(github.classify_branch(
            [{"type": "pull_request", "parameters": {"required_approving_review_count": 1}}], False, None), PASS)


class OktaTests(unittest.TestCase):
    def test_mfa_enrollment_required(self):
        policies = [
            {"name": "Default", "status": "ACTIVE", "settings": {"authenticators": [
                {"key": "okta_password", "enroll": {"self": "REQUIRED"}},
                {"key": "okta_verify", "enroll": {"self": "OPTIONAL"}}]}},
            {"name": "Employees", "status": "ACTIVE", "settings": {"authenticators": [
                {"key": "okta_verify", "enroll": {"self": "REQUIRED"}}]}},
            {"name": "Old", "status": "INACTIVE", "settings": {"authenticators": [
                {"key": "webauthn", "enroll": {"self": "REQUIRED"}}]}},
        ]
        self.assertEqual(okta.mfa_enrollment_required(policies), ["Employees"])

    def test_inactive_users(self):
        users = [
            {"profile": {"login": "active@x.com"}, "lastLogin": "2026-11-20T00:00:00Z", "created": "2024-01-01T00:00:00Z"},
            {"profile": {"login": "stale@x.com"}, "lastLogin": "2026-05-01T00:00:00Z", "created": "2024-01-01T00:00:00Z"},
            {"profile": {"login": "never@x.com"}, "lastLogin": None, "created": "2026-01-01T00:00:00Z"},
            {"profile": {"login": "new@x.com"}, "lastLogin": None, "created": "2026-11-25T00:00:00Z"},
        ]
        out = okta.inactive_users(users, NOW)
        self.assertEqual([o.split(":")[0] for o in out], ["stale@x.com", "never@x.com"])


class DrataTests(unittest.TestCase):
    def test_soc2_crosswalk(self):
        reqs = [{"name": "CC6.1", "controls": {"data": [{"code": "DCF-4"}, {"code": "DCF-12"}]}},
                {"name": "CC6.1", "controls": [{"code": "DCF-4"}, {"code": "DCF-20"}]},
                {"name": "CC8.1", "controls": []}]
        self.assertEqual(drata.soc2_crosswalk(reqs), {"CC6.1": ["DCF-12", "DCF-20", "DCF-4"]})


class PackTests(unittest.TestCase):
    def test_pack_is_hashed_and_reported(self):
        with tempfile.TemporaryDirectory() as d:
            w = PackWriter(Path(d), NOW)
            w.add(Evidence("aws.iam.root_mfa", "Root account MFA", "aws", "aws:dev", PASS, "Root MFA is enabled."))
            w.add(Evidence("aws.ec2.open_admin_ports", "No SSH/RDP open", "aws", "aws:dev", FAIL, "1 rule.",
                           {"open_rules": ["sg-1"]}, ["sg-1"]))
            root = w.finish({"soc2_to_controls": {"CC6.1": ["DCF-4"]}, "control_ready": {"DCF-4": True}}, {"okta": "missing token"})
            manifest = json.loads((root / "manifest.json").read_text())
            self.assertEqual(len(manifest["evidence"]), 2)
            for e in manifest["evidence"]:
                self.assertEqual(len(e["sha256"]), 64)
                self.assertTrue((root / e["artifact"]).is_file())
            report = (root / "REPORT.md").read_text()
            self.assertIn("| CC6.1 Logical access security | 1 | PASS | 1 / 1 |", report)
            self.assertIn("| CC6.6 Boundary protection | 1 | FAIL | — |", report)
            self.assertIn("okta", report)


if __name__ == "__main__":
    unittest.main()
