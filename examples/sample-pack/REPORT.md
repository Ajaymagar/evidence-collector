# Compliance evidence pack

- Collected: 2026-11-27T09:30:00+00:00 → 2026-11-27T09:57:58+00:00 (UTC)
- Collector version: 0.1.0
- Totals: 2 fail, 5 warn, 8 pass
- Integrity: every artifact's SHA-256 is recorded in `manifest.json`.

## SOC 2 coverage

| Criterion | Checks | Result | Drata controls (ready / total) |
|---|---|---|---|
| CC6.1 Logical access security | 9 | FAIL | 2 / 3 |
| CC6.2 User registration and authorization | 1 | WARN | 2 / 2 |
| CC6.3 Access modification and removal | 1 | WARN | 1 / 1 |
| CC6.6 Boundary protection | 2 | FAIL | 2 / 2 |
| CC7.2 Security monitoring | 2 | PASS | 1 / 2 |
| CC8.1 Change management | 1 | WARN | 2 / 2 |

## Evidence

### [FAIL] No SSH/RDP open to the internet — aws:prod

1 security-group rule(s) expose SSH/RDP or all traffic to the internet across 214 security groups.

- us-east-1: sg-0abc123 (bastion): SSH/22 from 0.0.0.0/0

- SOC 2: CC6.6 · ISO 27001: A.8.20
- Artifact: `artifacts/aws/aws_prod/aws.ec2.open_admin_ports.json`
- SHA-256: `5298c5a4478639b74c0474adaed4f02ecdeb9fdd5228ffd6901f15b5b59454a6`

### [FAIL] IAM console users have MFA — aws:prod

3/4 IAM users with console access have MFA.

- legacy-admin

- SOC 2: CC6.1 · ISO 27001: A.5.17, A.8.5
- Artifact: `artifacts/aws/aws_prod/aws.iam.console_users_mfa.json`
- SHA-256: `a4d4a0236e0a8efcde774b48fb5e09ab8490e4dfc56c6e23726c5eea605e1464`

### [WARN] EBS encryption by default — aws:prod

EBS default encryption on in 15/17 regions.

- off: ap-southeast-3
- off: me-central-1

- SOC 2: CC6.1 · ISO 27001: A.8.24
- Artifact: `artifacts/aws/aws_prod/aws.ec2.ebs_default_encryption.json`
- SHA-256: `d5a68c3eeb53e5ef94938503f0ea8fd2adddbb1296268284bafafc2af1ae1048`

### [WARN] Active access keys rotated within 90 days — aws:prod

1 active access key(s) older than 90 days.

- ci-deployer key 1: 212 days old

- SOC 2: CC6.1 · ISO 27001: A.5.17
- Artifact: `artifacts/aws/aws_prod/aws.iam.access_key_age.json`
- SHA-256: `6150ace01fc140938f4c367f07f597f23a084b8b249292a94b9e76e124aac799`

### [WARN] Drata SOC 2 control readiness — drata:workspace-1

58/61 SOC 2 controls are ready in Drata; 4 have no evidence attached.

- not ready: DCF-12
- not ready: DCF-58
- not ready: DCF-91

- SOC 2: — · ISO 27001: —
- Artifact: `artifacts/drata/drata_workspace-1/drata.controls.readiness.json`
- SHA-256: `3609bd2a1270df8b851432c58f23649887efa12e3ca9cba5f29e46cdafca783c`

### [WARN] Default branch requires an approving review — github:example-org

118/120 active repos require at least one approving review on the default branch; 2 are protected without a visible review rule; 0 are unprotected.

- no review rule: example-org/docs-site@main
- no review rule: example-org/prototype@main

- SOC 2: CC8.1 · ISO 27001: A.8.32
- Artifact: `artifacts/github/github_example-org/github.repo.default_branch_review.json`
- SHA-256: `b2bd3d064bafd4156004d5d81bc6baa161f9de9c3810fa26edc15f667ee1dc00`

### [WARN] Active users inactive for over 90 days — okta:example.okta.com

2 of 180 active users haven't signed in for over 90 days (candidates for the access review).

- contractor-a@example.com: last login 131 days ago
- intern-b@example.com: never logged in

- SOC 2: CC6.2, CC6.3 · ISO 27001: A.5.18
- Artifact: `artifacts/okta/okta_example.okta.com/okta.users.inactive_90d.json`
- SHA-256: `e37efc9bdee6506b2a3e42cdaaab43222e45631da176247076d06d1c512d424a`

### [PASS] Multi-region CloudTrail is logging — aws:prod

1 multi-region trail(s) actively logging.

- SOC 2: CC7.2 · ISO 27001: A.8.15
- Artifact: `artifacts/aws/aws_prod/aws.cloudtrail.multi_region.json`
- SHA-256: `4ca76e680ed200e2ad95af1e4ee45f4513c28fec13928362120b0862b2b524a3`

### [PASS] GuardDuty enabled in every region — aws:prod

GuardDuty enabled in 17/17 regions.

- SOC 2: CC7.2 · ISO 27001: A.8.16
- Artifact: `artifacts/aws/aws_prod/aws.guardduty.enabled.json`
- SHA-256: `9a0777075a3e36eca7f63362bdf22b516fa69d6be8dfeaaaceb32e4ff3e67bfb`

### [PASS] Root account MFA — aws:prod

Root MFA is enabled on account 111122223333.

- SOC 2: CC6.1 · ISO 27001: A.8.2, A.8.5
- Artifact: `artifacts/aws/aws_prod/aws.iam.root_mfa.json`
- SHA-256: `2c5fd225f874b463fec7a4dee7d6166a8c144b1f05e37a8491b6a673b474f3e5`

### [PASS] S3 account-level public access block — aws:prod

Account-level S3 public access block: all four settings on.

- SOC 2: CC6.1, CC6.6 · ISO 27001: A.8.3
- Artifact: `artifacts/aws/aws_prod/aws.s3.account_public_access_block.json`
- SHA-256: `eb105fbfc55c8f616f8ac78b497b462b29547594f1ea2c91771140e970836f62`

### [PASS] Organization requires 2FA — github:example-org

Org-wide 2FA requirement is on.

- SOC 2: CC6.1 · ISO 27001: A.8.5
- Artifact: `artifacts/github/github_example-org/github.org.2fa_required.json`
- SHA-256: `d15f40e086d9f3e6209107f0456c63627f08db853e71205c93480a1d7cc95585`

### [PASS] Members without 2FA — github:example-org

0 org member(s) without 2FA.

- SOC 2: CC6.1 · ISO 27001: A.8.5
- Artifact: `artifacts/github/github_example-org/github.org.members_without_2fa.json`
- SHA-256: `480e6d0c9965c12c2adb504a01ea267556f46e741b58c19f039320720beef754`

### [PASS] MFA enrollment is required — okta:example.okta.com

1 active enrollment policy(ies) require a second factor.

- SOC 2: CC6.1 · ISO 27001: A.8.5
- Artifact: `artifacts/okta/okta_example.okta.com/okta.mfa_enrollment_required.json`
- SHA-256: `8965bd5c6f2485decf1f82040dee3535341d99b3e4ef7396696d95483220ce01`

### [PASS] Password policies require ≥12 characters — okta:example.okta.com

Minimum lengths by active policy: {'Default Policy': 14}.

- SOC 2: CC6.1 · ISO 27001: A.5.17
- Artifact: `artifacts/okta/okta_example.okta.com/okta.password_policy.json`
- SHA-256: `793fe9ff964d813c12a07f2ad39c41410ab4b4b8fa4e6fdb2993f2cf194cdc38`
