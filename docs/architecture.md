# Architecture

```mermaid
flowchart LR
    subgraph Sources["Read-only sources"]
        AWS["AWS<br/>IAM · CloudTrail · GuardDuty · S3 · EC2"]
        GH["GitHub<br/>org settings · branch rules"]
        OK["Okta<br/>policies · users"]
        DR["Drata<br/>controls · SOC 2 crosswalk"]
    end

    subgraph Collector["evidence-collector"]
        C["Collectors<br/>one per source"]
        E["Evaluators<br/>pure pass/fail logic"]
        M["Control map<br/>check → SOC 2 / ISO 27001"]
        W["Pack writer<br/>JSON + SHA-256 + report"]
    end

    AWS & GH & OK & DR --> C --> E --> M --> W
    W --> P["evidence-packs/&lt;timestamp&gt;/<br/>REPORT.md · manifest.json · artifacts/"]
```

## The four steps

1. **Collect.** Each collector calls one provider's API with a read-only credential and returns
   `Evidence` objects. Collectors are independent: if Okta is down, AWS and GitHub evidence is still
   written, and the pack records Okta as skipped or errored.
2. **Evaluate.** The decision logic (is this user missing MFA? does this rule expose SSH?) lives in small
   pure functions with no I/O, so every verdict is unit-tested against known inputs.
3. **Map.** `CONTROL_MAP` in `core.py` ties every check to the SOC 2 Trust Services Criteria and
   ISO 27001:2022 Annex A controls it supports. When Drata is configured, its framework crosswalk adds
   the Drata control codes behind each SOC 2 criterion and whether they're marked ready.
4. **Write.** The pack writer stores each artifact as timestamped JSON, records its SHA-256 in
   `manifest.json`, and renders `REPORT.md` for humans.

## Design decisions

**Read-only by construction.** The HTTP client only implements `GET`, and the AWS collector only calls
`Describe*`, `Get*`, `List*` and the credential-report generator. A compliance tool that can change
production would itself be an audit finding.

**Honest statuses.** Every check reports one of `pass`, `fail`, `warn`, `unknown` or `error`.
`unknown` means "this credential can't see it", for example GitHub hides org 2FA settings from
non-owners. Reporting that as `pass` would be the worst possible failure for an audit tool.

**Evidence over screenshots.** A screenshot proves what a page looked like once. A timestamped API
response with a hash proves what the configuration *was*, can be re-collected on a schedule, and can be
diffed between runs to show drift during the audit window.

**Map once, reuse everywhere.** Auditors think in criteria (CC6.1), engineers think in settings
(root MFA). The control map is the translation layer, so adding a check automatically shows up in the
right row of the coverage table.

**No vendor lock-in.** The pack is plain files. Upload it to a GRC platform, attach it to a ticket, or
hand it to an auditor directly.

## What it deliberately doesn't do (yet)

- **Upload to a GRC platform.** Pushing to Drata or Vanta needs write-scoped keys and an owner's sign-off,
  so it's kept out of the read-only core. Drata's v2 API supports it via `POST /evidence-files` then
  `POST /evidence`.
- **Judge policy.** Thresholds such as 90-day key age or 12-character passwords are defaults in code,
  not universal truths. Adjust them to match your written policies.
