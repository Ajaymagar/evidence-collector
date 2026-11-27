"""Drata control readiness and SOC 2 crosswalk (read-only API key)."""
from __future__ import annotations

import os

from .. import http
from ..core import INFO, WARN, Evidence

DEFAULT_BASE = "https://public-api.drata.com"


def _paginate(base: str, path: str, h: dict, params: list) -> list:
    items, cursor, seen = [], None, set()
    while True:
        p = params + [("limit", 100)] + ([("cursor", cursor)] if cursor else [])
        data, _ = http.get(f"{base}/public/v2{path}", h, p)
        batch = data.get("data", [])
        items.extend(batch)
        cursor = (data.get("pagination") or {}).get("cursor")
        if not cursor or not batch or cursor in seen:
            return items
        seen.add(cursor)


def _flag(control: dict, key: str) -> bool:
    return str((control.get("flags") or {}).get(key)).lower() in ("true", "1")


def soc2_crosswalk(requirements: list[dict]) -> dict[str, list[str]]:
    """Map SOC 2 criterion (e.g. CC6.1) -> Drata control codes that satisfy it."""
    out: dict[str, list[str]] = {}
    for req in requirements:
        name = str(req.get("name") or req.get("code") or "").strip()
        crit = name.split()[0] if name else ""
        controls = req.get("controls")
        controls = controls.get("data") if isinstance(controls, dict) else (controls or [])
        codes = [c.get("code") for c in controls if c.get("code")]
        if crit and codes:
            out.setdefault(crit, [])
            out[crit] = sorted(set(out[crit]) | set(codes))
    return out


def collect() -> tuple[list[Evidence], dict]:
    base = os.environ.get("DRATA_BASE_URL", DEFAULT_BASE).rstrip("/")
    ws = os.environ.get("DRATA_WORKSPACE_ID", "1")
    h = {"Authorization": f"Bearer {os.environ['DRATA_API_KEY']}"}

    controls = _paginate(base, f"/workspaces/{ws}/controls", h,
                         [("expand[]", "flags"), ("frameworkTag", "SOC_2")])
    controls = [c for c in controls if not c.get("archivedAt")]
    reqs = _paginate(base, f"/workspaces/{ws}/framework-requirements", h,
                     [("expand[]", "controls"), ("frameworkTag", "SOC_2")])

    ready = {c.get("code"): _flag(c, "isReady") for c in controls}
    not_ready = sorted(code for code, ok in ready.items() if not ok)
    no_evidence = sorted(c.get("code") for c in controls if not _flag(c, "hasEvidence"))
    crosswalk = soc2_crosswalk(reqs)

    ev = Evidence("drata.controls.readiness", "Drata SOC 2 control readiness", "drata", f"drata:workspace-{ws}",
                  WARN if not_ready else INFO,
                  f"{len(controls) - len(not_ready)}/{len(controls)} SOC 2 controls are ready in Drata; "
                  f"{len(no_evidence)} have no evidence attached.",
                  {"controls": [{"code": c.get("code"), "name": c.get("name"),
                                 **{k: _flag(c, k) for k in ("isReady", "hasEvidence", "hasPolicy", "isMonitored")}}
                                for c in controls]},
                  [f"not ready: {c}" for c in not_ready])
    return [ev], {"soc2_to_controls": crosswalk, "control_ready": ready}
