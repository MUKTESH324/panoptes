"""Passive subdomain discovery: crt.sh parsing + scope filtering + CLI opt-in."""

from __future__ import annotations

import json

from panoptes.cli import _load_config, build_parser
from panoptes.scope import Scope
from panoptes.subdomains import parse_crtsh

_SAMPLE = json.dumps([
    {"name_value": "api.example.com\n*.example.com"},
    {"name_value": "www.example.com"},
    {"name_value": "example.com"},
    {"name_value": "mail.other.com"},          # different domain -> excluded
    {"name_value": "beta.dev.example.com"},
])


def test_parse_crtsh_extracts_subdomains():
    names = parse_crtsh(_SAMPLE, "example.com")
    assert names == {"example.com", "api.example.com", "www.example.com",
                     "beta.dev.example.com"}
    assert "mail.other.com" not in names


def test_parse_crtsh_garbage_is_empty():
    assert parse_crtsh("not json", "example.com") == set()
    assert parse_crtsh("{}", "example.com") == set()


def test_scope_filters_discovered_subdomains():
    names = parse_crtsh(_SAMPLE, "example.com")
    # With the wildcard, subdomains are in scope.
    wild = Scope(allow=["*.example.com", "example.com"], authorized=True)
    in_scope = sorted(n for n in names if wild.host_allowed(n))
    assert "api.example.com" in in_scope and "www.example.com" in in_scope
    # Without it, only the apex is in scope (subdomains are NOT scanned).
    narrow = Scope(allow=["example.com"], authorized=True)
    assert [n for n in names if narrow.host_allowed(n)] == ["example.com"]


def test_cli_subdomains_broadens_scope_to_wildcard():
    args = build_parser().parse_args(
        ["hunt", "https://example.com", "--i-am-authorized", "--subdomains"])
    cfg = _load_config(args)
    assert cfg.crawl.subdomains is True
    assert "*.example.com" in cfg.scope.allow


def test_cli_without_subdomains_keeps_scope_narrow():
    args = build_parser().parse_args(
        ["hunt", "https://example.com", "--i-am-authorized"])
    cfg = _load_config(args)
    assert cfg.crawl.subdomains is False
    assert "*.example.com" not in cfg.scope.allow
