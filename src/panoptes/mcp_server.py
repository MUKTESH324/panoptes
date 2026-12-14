"""Panoptes as an MCP tool server — a worker that any MCP host can drive.

An MCP host (or autonomous orchestrator) drives external tools as stdio MCP
servers: it dispatches a call, the tool runs, and returns evidence-backed
findings the host ingests. This module makes Panoptes one of those tools.

It speaks the MCP stdio transport directly (newline-delimited JSON-RPC 2.0), so
it needs no extra dependency, and exposes three tools:

  * ``panoptes_scan``        — crawl + 21 checks, returns ScanResult JSON.
  * ``panoptes_hunt``        — the full agentic hunt (plan/validate/chains/authz/
                               confirmation), returns HuntResult JSON.
  * ``panoptes_list_plugins``— the available checks.

Safety carries over: a scan refuses unless the caller passes ``authorized: true``
(the operator's affirmation, on top of the host's own scope/approval gates),
every request is scope-enforced to the target host, and private addresses are
blocked unless opted in. httpx honors the egress-proxy env, so traffic can be
kept inside a scoped proxy.
"""

from __future__ import annotations

import asyncio
import json
import sys
from typing import Any, Dict, Optional

from . import __version__
from .config import Config, HttpConfig
from .engine import Engine
from .hunt import Hunt
from .plugins.base import discover
from .scope import AuthorizationError, OutOfScopeError, Scope
from .utils.urls import hostname

PROTOCOL_VERSION = "2024-11-05"

_COMMON_PROPS = {
    "target": {"type": "string", "description": "Target URL, e.g. https://example.com"},
    "authorized": {"type": "boolean",
                   "description": "Affirm you have written permission to test the target."},
    "allow_private": {"type": "boolean",
                      "description": "Permit private/internal addresses (default false)."},
    "rps": {"type": "number", "description": "Max requests per second (default 20)."},
    "max_urls": {"type": "integer", "description": "Cap on URLs to crawl."},
    "plugins": {"type": "array", "items": {"type": "string"},
                "description": "Restrict to these checks (empty = all)."},
    "openapi": {"type": "string",
                "description": "OpenAPI/Swagger spec (file path or URL) to import and scan "
                               "every documented operation (read-only methods by default)."},
}

TOOLS = [
    {
        "name": "panoptes_scan",
        "description": "Crawl a target and run Panoptes' non-destructive vulnerability "
                       "checks. Returns a ScanResult (findings with severity, CWE, URL, "
                       "evidence and remediation) as JSON.",
        "inputSchema": {
            "type": "object",
            "properties": _COMMON_PROPS,
            "required": ["target", "authorized"],
        },
    },
    {
        "name": "panoptes_hunt",
        "description": "Run the full agentic hunt: recon + planned checks, finding "
                       "validation, exploit-chain inference, access-control/authz testing, "
                       "and recommendations. Returns a HuntResult as JSON.",
        "inputSchema": {
            "type": "object",
            "properties": {**_COMMON_PROPS,
                           "strict": {"type": "boolean",
                                      "description": "Drop likely false positives."},
                           "exploit": {"type": "boolean",
                                       "description": "Attach a bounded, non-destructive "
                                       "PoC to confirmed findings (RCE via `id`, SQLi "
                                       "DB-version only; no data dumping/shells)."}},
            "required": ["target", "authorized"],
        },
    },
    {
        "name": "panoptes_retest",
        "description": "Re-run a finding's check against its URL and report whether it is "
                       "still 'open' or 'resolved'. Pass the original fingerprint to retest "
                       "that specific finding. Use for verification / retest workflows.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "The finding's URL to retest."},
                "authorized": _COMMON_PROPS["authorized"],
                "plugin": {"type": "string",
                           "description": "The check to re-run (finding.plugin). Omit to run all."},
                "fingerprint": {"type": "string",
                                "description": "Original finding fingerprint to match."},
                "allow_private": _COMMON_PROPS["allow_private"],
            },
            "required": ["url", "authorized"],
        },
    },
    {
        "name": "panoptes_list_plugins",
        "description": "List Panoptes' available vulnerability checks.",
        "inputSchema": {"type": "object", "properties": {}},
    },
]


class ToolError(RuntimeError):
    """A tool-call failure reported back as an MCP isError result."""


def _config_for(args: Dict[str, Any]) -> tuple[Config, Scope]:
    target = args.get("target")
    if not target or not isinstance(target, str):
        raise ToolError("'target' is required (a URL)")
    if not args.get("authorized"):
        raise ToolError("'authorized' must be true: affirm you have written permission "
                        "to test this target (the host's scope/approval gates still apply).")
    cfg = Config()
    cfg.target = target
    cfg.scope.authorized = True
    host = hostname(target)
    cfg.scope.allow = [host] if host else []
    cfg.scope.allow_private = bool(args.get("allow_private"))
    if args.get("rps") is not None:
        cfg.http.requests_per_second = float(args["rps"])
    if args.get("max_urls") is not None:
        cfg.crawl.max_urls = int(args["max_urls"])
    if args.get("plugins"):
        cfg.plugins = [str(p) for p in args["plugins"]]
    if args.get("openapi"):
        cfg.openapi.path = str(args["openapi"])
    scope = Scope(allow=cfg.scope.allow, allow_private=cfg.scope.allow_private,
                  authorized=True)
    return cfg, scope


async def call_tool(name: str, args: Dict[str, Any]) -> str:
    """Run a tool and return its JSON text result. Raises ToolError on bad input."""
    if name == "panoptes_list_plugins":
        plugins = {n: {"description": c.description, "passive": getattr(c, "passive", True)}
                   for n, c in sorted(discover().items())}
        return json.dumps({"plugins": plugins}, indent=2)

    if name == "panoptes_scan":
        cfg, scope = _config_for(args)
        try:
            result = await Engine(cfg, scope).run()
        except (AuthorizationError, OutOfScopeError) as exc:
            raise ToolError(str(exc)) from exc
        return json.dumps(result.to_dict(), indent=2)

    if name == "panoptes_hunt":
        cfg, scope = _config_for(args)
        cfg.exploit = bool(args.get("exploit"))
        try:
            hunt = await Hunt(cfg, scope, strict=bool(args.get("strict"))).run()
        except (AuthorizationError, OutOfScopeError) as exc:
            raise ToolError(str(exc)) from exc
        return json.dumps(hunt.to_dict(), indent=2)

    if name == "panoptes_retest":
        url = args.get("url")
        if not url or not isinstance(url, str):
            raise ToolError("'url' is required")
        if not args.get("authorized"):
            raise ToolError("'authorized' must be true: affirm you have written permission "
                            "to test this target.")
        from .http_client import ScopedHttpClient
        from .retest import retest_url
        host = hostname(url)
        scope = Scope(allow=[host] if host else [],
                      allow_private=bool(args.get("allow_private")), authorized=True)
        plugin_filter = [args["plugin"]] if args.get("plugin") else None
        try:
            async with ScopedHttpClient(scope, HttpConfig()) as client:
                resp = await client.get(url)
                out = await retest_url(url, client, resp, plugin_filter, args.get("fingerprint"))
        except (AuthorizationError, OutOfScopeError) as exc:
            raise ToolError(str(exc)) from exc
        return json.dumps(out, indent=2)

    raise ToolError(f"unknown tool: {name!r}")


def _result(rid: Any, result: Dict[str, Any]) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "result": result}


def _error(rid: Any, code: int, message: str) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": code, "message": message}}


def dispatch(request: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Handle one JSON-RPC request; return the response, or None for a notification."""
    rid = request.get("id")
    method = request.get("method")
    params = request.get("params") or {}
    is_notification = rid is None

    if method == "initialize":
        return _result(rid, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "panoptes", "version": __version__},
        })
    if method in ("notifications/initialized", "initialized"):
        return None
    if method == "ping":
        return None if is_notification else _result(rid, {})
    if method == "tools/list":
        return _result(rid, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name", "")
        arguments = params.get("arguments") or {}
        try:
            text = asyncio.run(call_tool(name, arguments))
            is_error = False
        except ToolError as exc:
            text, is_error = str(exc), True
        except Exception as exc:  # noqa: BLE001 - surface unexpected errors to the host
            text, is_error = f"panoptes error: {exc}", True
        if is_notification:
            return None
        return _result(rid, {"content": [{"type": "text", "text": text}], "isError": is_error})

    if is_notification:
        return None
    return _error(rid, -32601, f"method not found: {method}")


def main() -> int:  # pragma: no cover - stdio loop exercised via dispatch() in tests
    """Run the stdio MCP server: read newline-delimited JSON-RPC, write responses."""
    out = sys.stdout
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            out.write(json.dumps(_error(None, -32700, "parse error")) + "\n")
            out.flush()
            continue
        try:
            response = dispatch(request)
        except Exception as exc:  # noqa: BLE001
            response = _error(request.get("id"), -32603, f"internal error: {exc}")
        if response is not None:
            out.write(json.dumps(response) + "\n")
            out.flush()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
