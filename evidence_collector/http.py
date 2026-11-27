"""Minimal read-only HTTP client (GET only) with Link/cursor pagination."""
from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request

# Some APIs sit behind Cloudflare, which rejects the default urllib user agent.
USER_AGENT = "Mozilla/5.0 (compatible; evidence-collector/0.1)"


class HTTPError(Exception):
    def __init__(self, status: int, url: str, body: str):
        super().__init__(f"HTTP {status} on GET {url}")
        self.status, self.url, self.body = status, url, body


def get(url: str, headers: dict[str, str], params: dict | list | None = None) -> tuple[object, dict[str, str]]:
    if params:
        url += ("&" if "?" in url else "?") + urllib.parse.urlencode(params, doseq=True, safe="[]")
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT, "Accept": "application/json", **headers})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            body = resp.read().decode("utf-8", "replace")
            return (json.loads(body) if body else None), dict(resp.headers)
    except urllib.error.HTTPError as e:
        raise HTTPError(e.code, url, e.read().decode("utf-8", "replace")[:500]) from None


def next_link(headers: dict[str, str]) -> str | None:
    link = headers.get("Link") or headers.get("link") or ""
    m = re.search(r'<([^>]+)>;\s*rel="next"', link)
    return m.group(1) if m else None


def get_all_linked(url: str, headers: dict[str, str], params: dict | None = None, limit: int | None = None) -> list:
    """Follow RFC 5988 Link headers (GitHub, Okta)."""
    items: list = []
    data, h = get(url, headers, params)
    while True:
        items.extend(data or [])
        if limit and len(items) >= limit:
            return items[:limit]
        nxt = next_link(h)
        if not nxt:
            return items
        data, h = get(nxt, headers)
