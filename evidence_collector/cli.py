"""Command line: collect read-only compliance evidence into a local, hashed evidence pack."""
from __future__ import annotations

import argparse
import os
import sys
import traceback
from pathlib import Path

from .core import ERROR, Evidence, PackWriter, utc_now

REPO_ROOT = Path.cwd()
SOURCES = ("aws", "github", "okta", "drata")
REQUIRED_ENV = {
    "github": [("GITHUB_TOKEN", "GH_TOKEN")],
    "okta": [("OKTA_ORG_URL",), ("OKTA_API_TOKEN",)],
    "drata": [("DRATA_API_KEY",)],
}


def load_env(path: Path) -> None:
    if not path.is_file():
        return
    for line in path.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, _, v = line.partition("=")
            os.environ.setdefault(k.strip(), v.strip().strip("'\""))


def missing_env(source: str) -> list[str]:
    return [" or ".join(alts) for alts in REQUIRED_ENV.get(source, []) if not any(os.environ.get(a) for a in alts)]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="evidence-collector", description=__doc__)
    ap.add_argument("--sources", default=",".join(SOURCES), help="comma list of: " + ", ".join(SOURCES))
    ap.add_argument("--aws-profiles", default=os.environ.get("AWS_PROFILES", ""), help="comma list of AWS profiles (one per account)")
    ap.add_argument("--github-org", default=os.environ.get("GITHUB_ORG", ""))
    ap.add_argument("--max-repos", type=int, default=300)
    ap.add_argument("--env-file", action="append", default=[], help="extra .env file(s) to load (repeatable)")
    ap.add_argument("--out", default=str(REPO_ROOT / "evidence-packs"))
    args = ap.parse_args(argv)

    load_env(REPO_ROOT / ".env")
    for f in args.env_file:
        load_env(Path(f).expanduser())

    sources = [s.strip() for s in args.sources.split(",") if s.strip()]
    unknown = set(sources) - set(SOURCES)
    if unknown:
        ap.error(f"unknown source(s): {', '.join(sorted(unknown))}")

    writer = PackWriter(Path(args.out), utc_now())
    skipped: dict[str, str] = {}
    drata_ctx = None

    def run(label: str, fn):
        print(f"→ {label}", flush=True)
        try:
            items = fn()
        except Exception as e:  # noqa: BLE001 - one broken source must not sink the pack
            traceback.print_exc()
            items = [Evidence(f"{label}.error", f"{label} collection failed", label.split(":")[0], label, ERROR, str(e)[:300])]
        for ev in items:
            writer.add(ev)
            print(f"   [{ev.status.upper():7}] {ev.title} — {ev.summary}", flush=True)

    for source in sources:
        if (miss := missing_env(source)):
            skipped[source] = "missing " + ", ".join(miss)
            continue
        if source == "aws":
            profiles = [a.strip() for a in args.aws_profiles.split(",") if a.strip()]
            if not profiles:
                skipped["aws"] = "no --aws-profiles given"
                continue
            from .collectors import aws
            for prof in profiles:
                run(f"aws:{prof}", lambda p=prof: aws.collect(p))
        elif source == "github":
            if not args.github_org:
                skipped["github"] = "no --github-org given"
                continue
            from .collectors import github
            run(f"github:{args.github_org}", lambda: github.collect(args.github_org, args.max_repos))
        elif source == "okta":
            from .collectors import okta
            run("okta", okta.collect)
        elif source == "drata":
            from .collectors import drata

            def _drata():
                nonlocal drata_ctx
                items, drata_ctx = drata.collect()
                return items
            run("drata", _drata)

    for s, why in skipped.items():
        print(f"   [SKIPPED] {s}: {why}")
    root = writer.finish(drata_ctx, skipped)
    print(f"\nEvidence pack: {root}\nReport:        {root / 'REPORT.md'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
