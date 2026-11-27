"""GitHub org evidence with a read-only token (read:org, repo)."""
from __future__ import annotations

import os
from concurrent.futures import ThreadPoolExecutor

from .. import http
from ..core import FAIL, PASS, UNKNOWN, WARN, Evidence

API = "https://api.github.com"


def required_approvals(rules: list[dict]) -> int:
    """Highest required approving-review count across active branch rules (rulesets)."""
    best = 0
    for r in rules or []:
        if r.get("type") == "pull_request":
            best = max(best, int((r.get("parameters") or {}).get("required_approving_review_count", 0)))
    return best


def classify_branch(rules: list[dict], protected: bool, classic_reviews: int | None) -> str:
    approvals = max(required_approvals(rules), classic_reviews or 0)
    if approvals >= 1:
        return PASS
    if protected or rules:
        return WARN
    return FAIL


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28"}


def _repo_status(h: dict, repo: dict) -> dict:
    owner, name, branch = repo["owner"]["login"], repo["name"], repo["default_branch"]
    out = {"repo": repo["full_name"], "branch": branch}
    try:
        rules, _ = http.get(f"{API}/repos/{owner}/{name}/rules/branches/{branch}", h)
    except http.HTTPError:
        rules = []
    protected, classic = False, None
    try:
        b, _ = http.get(f"{API}/repos/{owner}/{name}/branches/{branch}", h)
        protected = bool(b.get("protected"))
    except http.HTTPError:
        pass
    if protected:
        try:
            p, _ = http.get(f"{API}/repos/{owner}/{name}/branches/{branch}/protection/required_pull_request_reviews", h)
            classic = int(p.get("required_approving_review_count", 0))
        except http.HTTPError:
            classic = None  # needs admin; rulesets above still count
    out.update(required_approvals=max(required_approvals(rules), classic or 0),
               protected=protected, status=classify_branch(rules, protected, classic))
    return out


def collect(org: str, max_repos: int = 300) -> list[Evidence]:
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    scope = f"github:{org}"
    h = _headers(token)
    ev: list[Evidence] = []

    org_info, _ = http.get(f"{API}/orgs/{org}", h)
    req = org_info.get("two_factor_requirement_enabled")
    ev.append(Evidence("github.org.2fa_required", "Organization requires 2FA", "github", scope,
                       UNKNOWN if req is None else (PASS if req else FAIL),
                       "2FA requirement is only visible to org owners." if req is None
                       else f"Org-wide 2FA requirement is {'on' if req else 'OFF'}.",
                       {"two_factor_requirement_enabled": req}))

    try:
        no2fa = http.get_all_linked(f"{API}/orgs/{org}/members", h, {"filter": "2fa_disabled", "per_page": 100})
        names = [m["login"] for m in no2fa]
        ev.append(Evidence("github.org.members_without_2fa", "Members without 2FA", "github", scope,
                           FAIL if names else PASS, f"{len(names)} org member(s) without 2FA.", {"members": names}, names))
    except http.HTTPError as e:
        ev.append(Evidence("github.org.members_without_2fa", "Members without 2FA", "github", scope, UNKNOWN,
                           f"Not readable with this token (HTTP {e.status}); requires an org owner."))

    repos = http.get_all_linked(f"{API}/orgs/{org}/repos", h, {"type": "all", "sort": "pushed", "per_page": 100})
    active = [r for r in repos if not r.get("archived") and not r.get("disabled")]
    repos = active[:max_repos]
    cap_note = f" (most recently pushed {len(repos)} of {len(active)} active repos; raise --max-repos for all)" if len(active) > len(repos) else ""
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda r: _repo_status(h, r), repos))
    failing = [r for r in results if r["status"] == FAIL]
    weak = [r for r in results if r["status"] == WARN]
    passing = len(results) - len(failing) - len(weak)
    ev.append(Evidence("github.repo.default_branch_review", "Default branch requires an approving review", "github", scope,
                       FAIL if failing else (WARN if weak else PASS),
                       f"{passing}/{len(results)} active repos require at least one approving review on the default branch; "
                       f"{len(weak)} are protected without a visible review rule; {len(failing)} are unprotected{cap_note}.",
                       {"repos": results},
                       [f"unprotected: {r['repo']}@{r['branch']}" for r in failing] +
                       [f"no review rule: {r['repo']}@{r['branch']}" for r in weak]))
    return ev
