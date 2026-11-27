# Security policy

This tool handles credentials for your cloud and identity providers, so it is built to need as little
trust as possible:

- **Read-only.** It only issues read calls (`GET` for HTTP APIs, `Describe*`/`Get*`/`List*` for AWS).
  Give it credentials that *cannot* write. See [docs/permissions.md](docs/permissions.md).
- **No telemetry.** It talks only to the APIs you configure and writes only to the local output folder.
- **Credentials stay local.** They are read from environment variables or a git-ignored `.env`, and are
  never written into evidence packs.
- **Evidence packs contain sensitive data** (user names, emails, infrastructure identifiers). Store them
  like any other audit evidence and never commit them; `evidence-packs/` is git-ignored.

## Reporting a vulnerability

Please email **magarajay538@gmail.com** rather than opening a public issue. I'll acknowledge within a
few days.
