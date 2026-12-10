"""Serialize HTTP request/response into finding evidence, with credential redaction.

Findings carry the exact request/response that produced them so an orchestrator
(e.g. an MCP host) can bind a finding to its traffic. Credential-bearing headers are
redacted by default so stored/ingested evidence never leaks the operator's
session secrets.
"""

from __future__ import annotations

from typing import List, Tuple

_REDACT_EXACT = {
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "x-csrf-token", "x-xsrf-token",
}
_REDACT_SUBSTR = ("token", "secret", "password", "apikey", "api-key", "session")
_BODY_LIMIT = 4096


def _redact(headers) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    try:
        items = list(headers.items())
    except Exception:  # noqa: BLE001
        return out
    for key, value in items:
        kl = str(key).lower()
        if kl in _REDACT_EXACT or any(s in kl for s in _REDACT_SUBSTR):
            value = "[REDACTED]"
        out.append((str(key), str(value)))
    return out


def format_request(response, body_limit: int = _BODY_LIMIT) -> str:
    """Render the request that produced ``response`` as redacted raw-ish HTTP."""
    try:
        req = response.request
    except Exception:  # noqa: BLE001
        return ""
    if req is None:
        return ""
    lines = [f"{req.method} {req.url}"]
    lines += [f"{k}: {v}" for k, v in _redact(req.headers)]
    body = ""
    try:
        raw = req.content
        if raw:
            body = raw.decode("utf-8", "replace")[:body_limit]
    except Exception:  # noqa: BLE001
        body = ""
    if body:
        lines += ["", body]
    return "\n".join(lines)


def format_response(response, body_limit: int = _BODY_LIMIT) -> str:
    """Render ``response`` (status, redacted headers, truncated body)."""
    try:
        status = response.status_code
    except Exception:  # noqa: BLE001
        return ""
    lines = [f"HTTP {status}"]
    lines += [f"{k}: {v}" for k, v in _redact(response.headers)]
    try:
        body = response.text[:body_limit]
    except Exception:  # noqa: BLE001
        body = ""
    if body:
        lines += ["", body]
    return "\n".join(lines)
