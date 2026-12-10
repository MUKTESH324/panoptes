"""Re-run a single finding's check to confirm it is still present or resolved.

This powers the MCP host's retest workflow: given the URL and (optionally) the check and
the original fingerprint, Panoptes re-fetches the page, runs the relevant
plugin(s), and reports whether the finding is still **open** or has been
**resolved** — bound to fresh evidence.
"""

from __future__ import annotations

from typing import List, Optional

from .plugins.base import ScanContext, select
from .utils.dedupe import dedupe_findings


async def retest_url(
    url: str, client, response, plugins: Optional[List[str]] = None,
    fingerprint: Optional[str] = None,
) -> dict:
    """Run the chosen plugins against an already-fetched response and judge status.

    ``client`` / ``response`` are injected so this is testable without network.
    With ``fingerprint`` the status reflects that *specific* finding; without it,
    it reflects whether the check produced anything.
    """
    chosen = select(include=plugins) if plugins else select()
    ctx = ScanContext(url=url, client=client, response=response)
    for plugin in chosen:
        try:
            await plugin.check(ctx)
        except Exception:  # noqa: BLE001 - isolate a bad plugin
            continue
    findings = dedupe_findings(ctx.findings)

    matched = None
    if fingerprint:
        matched = next((f for f in findings if f.fingerprint == fingerprint), None)
        status = "open" if matched is not None else "resolved"
    else:
        status = "open" if findings else "resolved"

    return {
        "url": url,
        "plugins": plugins or "all",
        "status": status,
        "matched_fingerprint": matched.fingerprint if matched else None,
        "findings": [f.to_dict() for f in findings],
    }
