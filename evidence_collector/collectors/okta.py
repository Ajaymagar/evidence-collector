"""Okta evidence with a read-only API token (OKTA_ORG_URL + OKTA_API_TOKEN)."""
from __future__ import annotations

import datetime as dt
import os

from .. import http
from ..core import FAIL, PASS, WARN, Evidence

INACTIVE_DAYS = 90
MIN_PASSWORD_LENGTH = 12


def mfa_enrollment_required(policies: list[dict]) -> list[str]:
    """Names of active MFA enrollment policies that require a non-password authenticator."""
    hits = []
    for p in policies:
        if p.get("status") != "ACTIVE":
            continue
        for a in (p.get("settings") or {}).get("authenticators", []):
            if a.get("key") != "okta_password" and (a.get("enroll") or {}).get("self") == "REQUIRED":
                hits.append(p.get("name", p.get("id")))
                break
    return hits


def inactive_users(users: list[dict], now: dt.datetime, days: int = INACTIVE_DAYS) -> list[str]:
    out = []
    for u in users:
        last = u.get("lastLogin")
        if not last:
            created = dt.datetime.fromisoformat(u["created"].replace("Z", "+00:00"))
            if (now - created).days > days:
                out.append(f"{u['profile'].get('login')}: never logged in")
            continue
        age = (now - dt.datetime.fromisoformat(last.replace("Z", "+00:00"))).days
        if age > days:
            out.append(f"{u['profile'].get('login')}: last login {age} days ago")
    return out


def collect() -> list[Evidence]:
    base = os.environ["OKTA_ORG_URL"].rstrip("/")
    h = {"Authorization": f"SSWS {os.environ['OKTA_API_TOKEN']}"}
    scope = f"okta:{base.split('//')[-1]}"
    now = dt.datetime.now(dt.timezone.utc)
    ev: list[Evidence] = []

    enroll = http.get_all_linked(f"{base}/api/v1/policies", h, {"type": "MFA_ENROLL"})
    required = mfa_enrollment_required(enroll)
    ev.append(Evidence("okta.mfa_enrollment_required", "MFA enrollment is required", "okta", scope,
                       PASS if required else FAIL,
                       f"{len(required)} active enrollment policy(ies) require a second factor." if required
                       else "No active enrollment policy requires a second factor.",
                       {"policies": [{"name": p.get("name"), "status": p.get("status"),
                                      "authenticators": (p.get("settings") or {}).get("authenticators")} for p in enroll]}))

    pw = http.get_all_linked(f"{base}/api/v1/policies", h, {"type": "PASSWORD"})
    lengths = {p.get("name"): ((p.get("settings") or {}).get("password") or {}).get("complexity", {}).get("minLength")
               for p in pw if p.get("status") == "ACTIVE"}
    weak = {k: v for k, v in lengths.items() if (v or 0) < MIN_PASSWORD_LENGTH}
    ev.append(Evidence("okta.password_policy", f"Password policies require ≥{MIN_PASSWORD_LENGTH} characters", "okta", scope,
                       WARN if weak else PASS, f"Minimum lengths by active policy: {lengths}.", {"min_length_by_policy": lengths},
                       [f"{k}: minLength {v}" for k, v in weak.items()]))

    users = http.get_all_linked(f"{base}/api/v1/users", h, {"filter": 'status eq "ACTIVE"', "limit": 200})
    stale = inactive_users(users, now)
    ev.append(Evidence("okta.users.inactive_90d", f"Active users inactive for over {INACTIVE_DAYS} days", "okta", scope,
                       WARN if stale else PASS,
                       f"{len(stale)} of {len(users)} active users haven't signed in for over {INACTIVE_DAYS} days "
                       "(candidates for the access review).",
                       {"active_users": len(users), "inactive": stale}, stale))
    return ev
