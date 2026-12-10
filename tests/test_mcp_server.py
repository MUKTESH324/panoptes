"""Panoptes MCP tool server (stdio JSON-RPC)."""

from __future__ import annotations

import json

from panoptes.mcp_server import PROTOCOL_VERSION, dispatch


def _req(rid, method, params=None):
    r = {"jsonrpc": "2.0", "id": rid, "method": method}
    if params is not None:
        r["params"] = params
    return r


def test_initialize():
    resp = dispatch(_req(1, "initialize", {}))
    assert resp["id"] == 1
    assert resp["result"]["protocolVersion"] == PROTOCOL_VERSION
    assert resp["result"]["serverInfo"]["name"] == "panoptes"
    assert "tools" in resp["result"]["capabilities"]


def test_tools_list_has_scan_hunt_and_plugins():
    resp = dispatch(_req(2, "tools/list"))
    names = {t["name"] for t in resp["result"]["tools"]}
    assert names == {"panoptes_scan", "panoptes_hunt", "panoptes_retest",
                     "panoptes_list_plugins"}
    scan = next(t for t in resp["result"]["tools"] if t["name"] == "panoptes_scan")
    assert scan["inputSchema"]["required"] == ["target", "authorized"]


def test_list_plugins_tool_call():
    resp = dispatch(_req(3, "tools/call",
                         {"name": "panoptes_list_plugins", "arguments": {}}))
    result = resp["result"]
    assert result["isError"] is False
    data = json.loads(result["content"][0]["text"])
    assert "security-headers" in data["plugins"]
    assert "reflected-xss" in data["plugins"]


def test_scan_requires_target():
    resp = dispatch(_req(4, "tools/call",
                         {"name": "panoptes_scan", "arguments": {"authorized": True}}))
    assert resp["result"]["isError"] is True
    assert "target" in resp["result"]["content"][0]["text"].lower()


def test_scan_requires_authorization():
    resp = dispatch(_req(5, "tools/call",
                         {"name": "panoptes_scan",
                          "arguments": {"target": "https://example.com"}}))
    assert resp["result"]["isError"] is True
    assert "authorized" in resp["result"]["content"][0]["text"].lower()


def test_retest_requires_url():
    resp = dispatch(_req(8, "tools/call",
                         {"name": "panoptes_retest", "arguments": {"authorized": True}}))
    assert resp["result"]["isError"] is True
    assert "url" in resp["result"]["content"][0]["text"].lower()


def test_retest_requires_authorization():
    resp = dispatch(_req(9, "tools/call",
                         {"name": "panoptes_retest",
                          "arguments": {"url": "https://example.com/"}}))
    assert resp["result"]["isError"] is True
    assert "authorized" in resp["result"]["content"][0]["text"].lower()


def test_unknown_tool_is_error():
    resp = dispatch(_req(6, "tools/call", {"name": "panoptes_nope", "arguments": {}}))
    assert resp["result"]["isError"] is True


def test_notification_returns_none():
    assert dispatch({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None


def test_unknown_method_errors():
    resp = dispatch(_req(7, "frobnicate"))
    assert resp["error"]["code"] == -32601
