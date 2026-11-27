# Least-privilege credentials

Give the collector credentials that **cannot write**. If a key can change production, it shouldn't be in
an evidence tool.

## AWS

The AWS-managed `SecurityAudit` policy is enough. If you prefer the exact minimum, this is every action
the collector calls:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Sid": "EvidenceCollectorReadOnly",
    "Effect": "Allow",
    "Action": [
      "sts:GetCallerIdentity",
      "iam:GetAccountSummary",
      "iam:GenerateCredentialReport",
      "iam:GetCredentialReport",
      "cloudtrail:DescribeTrails",
      "cloudtrail:GetTrailStatus",
      "s3:GetAccountPublicAccessBlock",
      "ec2:DescribeRegions",
      "ec2:DescribeSecurityGroups",
      "ec2:GetEbsEncryptionByDefault",
      "guardduty:ListDetectors",
      "guardduty:GetDetector"
    ],
    "Resource": "*"
  }]
}
```

`iam:GenerateCredentialReport` only asks AWS to refresh the account's credential report. It doesn't
change any identity or permission.

Prefer short-lived credentials such as IAM Identity Center (SSO) profiles. Pass one profile per account
with `--aws-profiles`.

## GitHub

A fine-grained or classic token with **read** access to the organization and its repositories
(`read:org`, `repo` for private repos). The two org 2FA checks are only visible to **org owners**; with a
non-owner token they report `unknown` instead of guessing.

## Okta

An API token created by a **Read-Only Administrator**. It needs to list policies and users. Set
`OKTA_ORG_URL` (for example `https://example.okta.com`) and `OKTA_API_TOKEN`.

## Drata

An API key with these read scopes only: **Controls: List Controls** and
**Frameworks: List Framework Requirements**. Set `DRATA_BASE_URL` for EU or APAC tenants and
`DRATA_WORKSPACE_ID` if you don't use the default workspace.
