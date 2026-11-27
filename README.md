# evidence-collector

[![tests](https://github.com/Ajaymagar/evidence-collector/actions/workflows/tests.yml/badge.svg)](https://github.com/Ajaymagar/evidence-collector/actions/workflows/tests.yml)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

**Stop screenshotting consoles for SOC 2.** `evidence-collector` pulls compliance evidence straight from
the APIs of AWS, GitHub, Okta and Drata, maps every artifact to the SOC 2 criteria and ISO 27001
controls it proves, and writes a timestamped, hashed evidence pack an auditor can follow.

It is **read-only by design**: it never changes anything in the systems it reads.

```
$ evidence-collector --sources aws,github,okta,drata --aws-profiles prod --github-org example-org
→ aws:prod
   [PASS   ] Root account MFA — Root MFA is enabled on account 111122223333.
   [FAIL   ] IAM console users have MFA — 3/4 IAM users with console access have MFA.
   [FAIL   ] No SSH/RDP open to the internet — 1 security-group rule(s) expose SSH/RDP …
→ github:example-org
   [WARN   ] Default branch requires an approving review — 118/120 active repos require …
→ okta
   [WARN   ] Active users inactive for over 90 days — 2 of 180 active users …
→ drata
   [WARN   ] Drata SOC 2 control readiness — 58/61 SOC 2 controls are ready in Drata …

Evidence pack: evidence-packs/2026-11-27T093000Z
```

See a full example: [`examples/sample-pack/REPORT.md`](examples/sample-pack/REPORT.md) (synthetic data).

## Why

Most SOC 2 evidence is still collected by hand: someone opens a console, takes a screenshot, and uploads
it to a GRC tool once a quarter. That evidence is point-in-time, easy to get wrong, impossible to diff,
and it eats engineering time.

APIs already know the answer. This tool asks them, keeps the raw responses as evidence, and translates
the result into the language auditors use.

## What you get

```
evidence-packs/<UTC timestamp>/
  REPORT.md       SOC 2 coverage table + every check with its findings
  manifest.json   every artifact with status, mapped controls and SHA-256
  artifacts/<source>/<scope>/<check>.json   raw, timestamped evidence
```

- **Mapped to frameworks.** Each check is tied to SOC 2 Trust Services Criteria and ISO 27001:2022
  Annex A controls. With Drata configured, each SOC 2 criterion also shows how many backing Drata
  controls are marked ready.
- **Tamper-evident.** Every artifact's SHA-256 is recorded in the manifest.
- **Honest.** Checks report `pass`, `fail`, `warn`, `unknown` (the credential can't see it) or `error`.
  A source that's unavailable is listed as skipped rather than silently dropped.
- **Run on a schedule** to build a dated history across the whole audit window, not one screenshot.

## Checks

| Source | Checks | SOC 2 |
|---|---|---|
| AWS | Root MFA, console users with MFA, access-key age, multi-region CloudTrail, GuardDuty in every region, S3 account public-access block, SSH/RDP open to the internet, EBS default encryption | CC6.1, CC6.6, CC7.2 |
| GitHub | Org 2FA required, members without 2FA, default branches require an approving review | CC6.1, CC8.1 |
| Okta | MFA enrollment required, password minimum length, users inactive for 90+ days | CC6.1, CC6.2, CC6.3 |
| Drata | SOC 2 control readiness and crosswalk | — |

Full logic and mappings: [docs/checks.md](docs/checks.md).

## Quick start

```bash
git clone https://github.com/Ajaymagar/evidence-collector && cd evidence-collector
python3 -m venv .venv && .venv/bin/pip install -e ".[aws]"
cp .env.example .env    # add READ-ONLY credentials only

.venv/bin/evidence-collector \
  --sources aws,github,okta,drata \
  --aws-profiles prod,staging \
  --github-org your-org
```

Only want one source? `--sources github --github-org your-org` works with nothing but a GitHub token.
Sources without credentials are skipped and noted in the report.

## Credentials

Use credentials that **cannot write**. The exact permissions, including a minimal IAM policy, are in
[docs/permissions.md](docs/permissions.md).

| Source | Configure |
|---|---|
| AWS | One AWS profile per account (`--aws-profiles`); SSO profiles work. `SecurityAudit` is sufficient |
| GitHub | `GITHUB_TOKEN` with `read:org` and `repo`; `GITHUB_ORG` or `--github-org` |
| Okta | `OKTA_ORG_URL`, `OKTA_API_TOKEN` from a Read-Only Administrator |
| Drata | `DRATA_API_KEY` with Controls and Frameworks read scopes; `DRATA_BASE_URL`, `DRATA_WORKSPACE_ID` if needed |

## Docs

- [Architecture and design decisions](docs/architecture.md)
- [Check reference](docs/checks.md)
- [Least-privilege permissions](docs/permissions.md)
- [Adding a check](docs/adding-a-check.md)
- [Security policy](SECURITY.md)

## Development

```bash
python -m unittest discover -s tests -v
```

The decision logic lives in pure functions with no network calls, so every verdict is unit-tested.

## Roadmap

- Optional upload to Drata or Vanta (needs a write-scoped key, kept separate from the read-only core)
- Diff two packs to show configuration drift across the audit window
- More sources: Google Workspace, Kubernetes, Cloudflare

## License

MIT. Written up on my blog: [Automating SOC 2 evidence collection](https://magarajay.com/blog/soc2-evidence/).
