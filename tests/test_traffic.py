"""Captured request/response evidence on findings (with credential redaction)."""

from __future__ import annotations

import httpx
from conftest import make_response

from panoptes.http_client import ScopedHttpClient
from panoptes.plugins.base import ScanContext
from panoptes.plugins.security_headers import SecurityHeaders
from panoptes.scope import Scope
from panoptes.utils.traffic import format_request, format_response


def _resp(url="https://example.com/x", status=200, req_headers=None, resp_headers=None,
          body=b"<html>ok</html>"):
    request = httpx.Request("GET", url, headers=req_headers or {})
    return httpx.Response(status, headers=resp_headers or {"content-type": "text/html"},
                         content=body, request=request)


def test_format_request_redacts_credentials():
    r = format_request(_resp(req_headers={"Authorization": "Bearer s3cret",
                                          "Cookie": "session=abc", "Accept": "*/*"}))
    assert r.startswith("GET https://example.com/x")
    assert "Bearer s3cret" not in r and "session=abc" not in r
    assert r.count("[REDACTED]") >= 2
    assert "accept: */*" in r.lower()


def test_format_response_has_status_and_body():
    r = format_response(_resp(resp_headers={"content-type": "text/html",
                                            "set-cookie": "sid=xyz; Path=/"},
                              body=b"hello body"))
    assert r.startswith("HTTP 200")
    assert "hello body" in r
    assert "sid=xyz" not in r and "[REDACTED]" in r  # set-cookie redacted


async def test_client_records_and_returns_traffic():
    client = ScopedHttpClient(Scope(allow=["example.com"], authorized=True))
    client._record("https://example.com/x",
                   _resp(req_headers={"Authorization": "Bearer secret"}))
    pair = client.traffic_for("https://example.com/x")
    assert pair is not None
    req, res = pair
    assert "GET https://example.com/x" in req and "[REDACTED]" in req
    assert "HTTP 200" in res and "ok" in res


async def test_finding_carries_traffic_from_primary_response():
    resp = make_response("https://example.com/", headers={})  # no security headers
    ctx = ScanContext(url="https://example.com/", client=None, response=resp)
    await SecurityHeaders().check(ctx)
    f = ctx.findings[0]
    assert "GET https://example.com/" in f.request
    assert "HTTP 200" in f.response
    # to_dict carries them for ingestion
    d = f.to_dict()
    assert d["request"] and d["response"]
