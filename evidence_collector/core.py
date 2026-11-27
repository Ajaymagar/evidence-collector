"""Evidence model, control mapping and pack writer."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "0.1.0"

PASS, FAIL, WARN, INFO, UNKNOWN, ERROR = "pass", "fail", "warn", "info", "unknown", "error"
STATUS_ORDER = [FAIL, ERROR, WARN, UNKNOWN, INFO, PASS]

# Each check proves part of these criteria. SOC 2 = 2017 Trust Services Criteria;
# ISO 27001 = 2022 Annex A.
CONTROL_MAP: dict[str, dict[str, list[str]]] = {
    "aws.iam.root_mfa":                {"SOC 2": ["CC6.1"], "ISO 27001": ["A.8.2", "A.8.5"]},
    "aws.iam.console_users_mfa":       {"SOC 2": ["CC6.1"], "ISO 27001": ["A.5.17", "A.8.5"]},
    "aws.iam.access_key_age":          {"SOC 2": ["CC6.1"], "ISO 27001": ["A.5.17"]},
    "aws.cloudtrail.multi_region":     {"SOC 2": ["CC7.2"], "ISO 27001": ["A.8.15"]},
    "aws.guardduty.enabled":           {"SOC 2": ["CC7.2"], "ISO 27001": ["A.8.16"]},
    "aws.s3.account_public_access_block": {"SOC 2": ["CC6.1", "CC6.6"], "ISO 27001": ["A.8.3"]},
    "aws.ec2.open_admin_ports":        {"SOC 2": ["CC6.6"], "ISO 27001": ["A.8.20"]},
    "aws.ec2.ebs_default_encryption":  {"SOC 2": ["CC6.1"], "ISO 27001": ["A.8.24"]},
    "github.org.2fa_required":         {"SOC 2": ["CC6.1"], "ISO 27001": ["A.8.5"]},
    "github.org.members_without_2fa":  {"SOC 2": ["CC6.1"], "ISO 27001": ["A.8.5"]},
    "github.repo.default_branch_review": {"SOC 2": ["CC8.1"], "ISO 27001": ["A.8.32"]},
    "okta.mfa_enrollment_required":    {"SOC 2": ["CC6.1"], "ISO 27001": ["A.8.5"]},
    "okta.password_policy":            {"SOC 2": ["CC6.1"], "ISO 27001": ["A.5.17"]},
    "okta.users.inactive_90d":         {"SOC 2": ["CC6.2", "CC6.3"], "ISO 27001": ["A.5.18"]},
    "drata.controls.readiness":        {"SOC 2": [], "ISO 27001": []},
}

SOC2_TITLES = {
    "CC6.1": "Logical access security",
    "CC6.2": "User registration and authorization",
    "CC6.3": "Access modification and removal",
    "CC6.6": "Boundary protection",
    "CC7.2": "Security monitoring",
    "CC8.1": "Change management",
}


@dataclass
class Evidence:
    check_id: str
    title: str
    source: str
    scope: str
    status: str
    summary: str
    details: dict | list = field(default_factory=dict)
    findings: list[str] = field(default_factory=list)

    @property
    def controls(self) -> dict[str, list[str]]:
        return CONTROL_MAP.get(self.check_id, {"SOC 2": [], "ISO 27001": []})


def utc_now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class PackWriter:
    """Writes artifacts, a hashed manifest and a readable report for one run."""

    def __init__(self, out_dir: Path, started: dt.datetime):
        self.started = started
        self.root = out_dir / started.strftime("%Y-%m-%dT%H%M%SZ")
        self.root.mkdir(parents=True, exist_ok=False)
        self.entries: list[dict] = []
        self.evidence: list[Evidence] = []

    def add(self, ev: Evidence) -> None:
        rel = Path("artifacts") / ev.source / _safe(ev.scope) / f"{ev.check_id}.json"
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        body = {
            "check_id": ev.check_id, "title": ev.title, "source": ev.source, "scope": ev.scope,
            "status": ev.status, "summary": ev.summary, "controls": ev.controls,
            "collected_at": utc_now().isoformat(timespec="seconds"),
            "collector_version": VERSION, "findings": ev.findings, "details": ev.details,
        }
        data = json.dumps(body, indent=2, sort_keys=True, default=str).encode()
        path.write_bytes(data)
        self.entries.append({**{k: body[k] for k in ("check_id", "title", "source", "scope", "status", "summary", "controls")},
                             "findings_preview": ev.findings[:15], "findings_total": len(ev.findings),
                             "artifact": str(rel), "sha256": hashlib.sha256(data).hexdigest()})
        self.evidence.append(ev)

    def finish(self, drata: dict | None, skipped: dict[str, str]) -> Path:
        manifest = {
            "collector_version": VERSION,
            "started_at": self.started.isoformat(timespec="seconds"),
            "finished_at": utc_now().isoformat(timespec="seconds"),
            "skipped_sources": skipped,
            "evidence": self.entries,
        }
        (self.root / "manifest.json").write_text(json.dumps(manifest, indent=2))
        (self.root / "REPORT.md").write_text(render_report(self.entries, drata, skipped, manifest))
        return self.root


def _safe(text: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in text) or "default"


def render_report(entries: list[dict], drata: dict | None, skipped: dict[str, str], manifest: dict) -> str:
    counts = {s: sum(1 for e in entries if e["status"] == s) for s in STATUS_ORDER}
    lines = [
        "# Compliance evidence pack", "",
        f"- Collected: {manifest['started_at']} → {manifest['finished_at']} (UTC)",
        f"- Collector version: {manifest['collector_version']}",
        "- Totals: " + ", ".join(f"{counts[s]} {s}" for s in STATUS_ORDER if counts[s]),
        "- Integrity: every artifact's SHA-256 is recorded in `manifest.json`.", "",
    ]
    if skipped:
        lines += ["## Skipped sources", ""] + [f"- **{k}**: {v}" for k, v in skipped.items()] + [""]

    lines += ["## SOC 2 coverage", "",
              "| Criterion | Checks | Result | Drata controls (ready / total) |", "|---|---|---|---|"]
    criteria = sorted({c for e in entries for c in e["controls"].get("SOC 2", [])})
    for crit in criteria:
        rel = [e for e in entries if crit in e["controls"].get("SOC 2", [])]
        worst = min((e["status"] for e in rel), key=STATUS_ORDER.index)
        drata_cell = "—"
        if drata and crit in drata.get("soc2_to_controls", {}):
            codes = drata["soc2_to_controls"][crit]
            ready = sum(1 for c in codes if drata["control_ready"].get(c))
            drata_cell = f"{ready} / {len(codes)}"
        lines.append(f"| {crit} {SOC2_TITLES.get(crit, '')} | {len(rel)} | {worst.upper()} | {drata_cell} |")
    lines.append("")

    lines += ["## Evidence", ""]
    for e in sorted(entries, key=lambda x: (STATUS_ORDER.index(x["status"]), x["check_id"], x["scope"])):
        soc2 = ", ".join(e["controls"].get("SOC 2", [])) or "—"
        iso = ", ".join(e["controls"].get("ISO 27001", [])) or "—"
        lines += [f"### [{e['status'].upper()}] {e['title']} — {e['scope']}", "", e["summary"], ""]
        if e["findings_preview"]:
            lines += [f"- {f}" for f in e["findings_preview"]]
            if e["findings_total"] > len(e["findings_preview"]):
                lines.append(f"- … and {e['findings_total'] - len(e['findings_preview'])} more (see artifact)")
            lines.append("")
        lines += [f"- SOC 2: {soc2} · ISO 27001: {iso}",
                  f"- Artifact: `{e['artifact']}`",
                  f"- SHA-256: `{e['sha256']}`", ""]
    return "\n".join(lines)
