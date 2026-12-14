"""Passive subdomain discovery via Certificate Transparency (crt.sh).

Expands a hunt's attack surface: given the target's domain it queries the public
CT log for subdomains and feeds the **in-scope** ones into the crawl. Only
subdomains the scope allowlist permits are ever scanned, so authorization is
unchanged — passing ``--subdomains`` broadens the scope to ``*.<domain>`` as the
operator's explicit opt-in. This is a passive lookup against a public log, not
active brute-force enumeration (that belongs in a dedicated recon tool).
"""

from __future__ import annotations

import json
from typing import List, Set, Tuple

import httpx

from .scope import Scope

_UA = "Panoptes/0.1 (+authorized-security-testing)"


def parse_crtsh(text: str, base_domain: str) -> Set[str]:
    """Extract subdomains of ``base_domain`` from a crt.sh JSON response."""
    base = base_domain.strip().lstrip(".").lower()
    out: Set[str] = set()
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return out
    if not isinstance(data, list):
        return out
    for entry in data:
        if not isinstance(entry, dict):
            continue
        for name in str(entry.get("name_value", "")).splitlines():
            name = name.strip().lstrip("*.").lower()
            if name and (name == base or name.endswith("." + base)) and " " not in name:
                out.add(name)
    return out


async def discover_subdomains(
    base_domain: str, scope: Scope, timeout: float = 20.0,
) -> Tuple[List[str], List[str]]:
    """Return (in-scope subdomains, errors). Queries crt.sh (a public CT log).

    crt.sh is a third party, so it is fetched with a plain client (not the
    scoped one); only the target domain is sent to it, which is inherent to a CT
    lookup.
    """
    url = f"https://crt.sh/?q=%25.{base_domain}&output=json"
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            resp = await client.get(url, headers={"User-Agent": _UA})
            resp.raise_for_status()
            names = parse_crtsh(resp.text, base_domain)
    except Exception as exc:  # noqa: BLE001 - recon is best-effort
        detail = str(exc) or type(exc).__name__  # some httpx timeouts stringify empty
        return [], [f"subdomain discovery failed (crt.sh): {detail}"]
    in_scope = sorted(n for n in names if scope.host_allowed(n))
    return in_scope, []
