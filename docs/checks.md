# Check reference

Statuses: **pass** (control operating), **fail** (control not operating), **warn** (needs a human look),
**unknown** (the credential can't see it), **error** (the call failed). Thresholds are constants at the
top of each collector.

## AWS

| Check | How it's decided | SOC 2 | ISO 27001 |
|---|---|---|---|
| `aws.iam.root_mfa` | `iam:GetAccountSummary` → `AccountMFAEnabled == 1` | CC6.1 | A.8.2, A.8.5 |
| `aws.iam.console_users_mfa` | Credential report: users with `password_enabled` but not `mfa_active` → fail | CC6.1 | A.5.17, A.8.5 |
| `aws.iam.access_key_age` | Credential report: active keys last rotated > 90 days ago → warn | CC6.1 | A.5.17 |
| `aws.cloudtrail.multi_region` | A multi-region trail with `IsLogging`. An org trail whose status is only readable from the management account → warn | CC7.2 | A.8.15 |
| `aws.guardduty.enabled` | Every enabled region has a detector with status `ENABLED` | CC7.2 | A.8.16 |
| `aws.s3.account_public_access_block` | All four account-level block settings on; none configured → fail | CC6.1, CC6.6 | A.8.3 |
| `aws.ec2.open_admin_ports` | Any rule allowing `0.0.0.0/0` or `::/0` to port 22 or 3389, or all traffic → fail | CC6.6 | A.8.20 |
| `aws.ec2.ebs_default_encryption` | Regions without EBS encryption by default → warn | CC6.1 | A.8.24 |

Run once per account by passing one AWS profile per account: `--aws-profiles prod,staging`.

## GitHub

| Check | How it's decided | SOC 2 | ISO 27001 |
|---|---|---|---|
| `github.org.2fa_required` | `GET /orgs/{org}` → `two_factor_requirement_enabled`. Hidden from non-owners → unknown | CC6.1 | A.8.5 |
| `github.org.members_without_2fa` | `GET /orgs/{org}/members?filter=2fa_disabled` (owners only) | CC6.1 | A.8.5 |
| `github.repo.default_branch_review` | For each active repo: required approving reviews from rulesets (`/rules/branches/{branch}`) or classic protection. ≥ 1 → pass; protected without a review rule → warn; unprotected → fail | CC8.1 | A.8.32 |

Repos are scanned most-recently-pushed first, capped by `--max-repos` (default 300); the summary says
when the cap was hit.

## Okta

| Check | How it's decided | SOC 2 | ISO 27001 |
|---|---|---|---|
| `okta.mfa_enrollment_required` | An active `MFA_ENROLL` policy requires a non-password authenticator | CC6.1 | A.8.5 |
| `okta.password_policy` | Active password policies with `minLength` < 12 → warn | CC6.1 | A.5.17 |
| `okta.users.inactive_90d` | Active users whose last sign-in (or creation, if never) is > 90 days ago → warn. These are your access-review candidates | CC6.2, CC6.3 | A.5.18 |

## Drata

| Check | How it's decided |
|---|---|
| `drata.controls.readiness` | SOC 2 controls not marked ready → warn. Also loads the framework crosswalk so `REPORT.md` shows, for each SOC 2 criterion, how many backing Drata controls are ready |
