"""Helpers for injecting payloads into URL query parameters."""

from __future__ import annotations

from typing import Iterator, Tuple
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit


def iter_param_injections(
    url: str, payload: str, mode: str = "replace"
) -> Iterator[Tuple[str, str]]:
    """Yield (param_name, mutated_url) for each query param carrying the payload.

    mode="replace" (default): the original value is replaced by the payload, so
    reflection is unambiguous — the right choice for reflected-XSS, SSRF,
    open-redirect, SSTI and path-traversal probes.

    mode="append": the payload is appended to the original value. This matters
    for error-based SQL injection, where breaking out of a surrounding string
    (``...LIKE '%apple'%'``) requires a *valid* leading value; a bare quote
    alone often yields an empty result set instead of a database error.
    """
    if mode not in ("replace", "append"):
        raise ValueError(f"unknown inject mode: {mode!r}")
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    for i, (name, value) in enumerate(pairs):
        mutated = list(pairs)
        mutated[i] = (name, value + payload if mode == "append" else payload)
        new_query = urlencode(mutated, doseq=True)
        yield name, urlunsplit(
            (parts.scheme, parts.netloc, parts.path, new_query, parts.fragment)
        )


def has_query_params(url: str) -> bool:
    return bool(parse_qsl(urlsplit(url).query, keep_blank_values=True))
