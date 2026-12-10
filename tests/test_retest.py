"""Finding retest: re-run a check and judge open/resolved."""

from __future__ import annotations

from conftest import make_response

from panoptes.retest import retest_url

_NO_CSP = {}
_HARDENED = {
    "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
    "strict-transport-security": "max-age=31536000",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "no-referrer",
}


async def test_retest_open_when_issue_persists():
    resp = make_response("https://example.com/", headers=_NO_CSP)
    out = await retest_url("https://example.com/", None, resp, ["security-headers"])
    assert out["status"] == "open"
    assert any("Content-Security-Policy" in f["title"] for f in out["findings"])


async def test_retest_resolved_when_fixed():
    resp = make_response("https://example.com/", headers=_HARDENED)
    out = await retest_url("https://example.com/", None, resp, ["security-headers"])
    assert out["status"] == "resolved"
    assert out["findings"] == []


async def test_retest_matches_specific_fingerprint():
    resp = make_response("https://example.com/", headers=_NO_CSP)
    first = await retest_url("https://example.com/", None, resp, ["security-headers"])
    fp = first["findings"][0]["fingerprint"]

    still = await retest_url("https://example.com/", None, resp, ["security-headers"], fp)
    assert still["status"] == "open"
    assert still["matched_fingerprint"] == fp

    # A fingerprint that no longer matches any finding -> that finding is resolved,
    # even though other header findings still exist on the page.
    gone = await retest_url("https://example.com/", None, resp, ["security-headers"],
                            "deadbeefdeadbeef")
    assert gone["status"] == "resolved"
    assert gone["matched_fingerprint"] is None
