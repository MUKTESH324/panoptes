"""OpenAPI / Swagger import: operation building, sampling, safety and engine hook."""

from __future__ import annotations

import pytest
from conftest import FakeClient, make_response

from panoptes.config import Config, OpenApiConfig
from panoptes.engine import Engine
from panoptes.models import ScanResult
from panoptes.openapi import (
    build_operations,
    fetch_operations,
    fetch_spec,
    is_url,
    load_spec,
    parse_spec,
)
from panoptes.scope import Scope

TARGET = "https://api.example.com"

OAS3 = {
    "openapi": "3.0.3",
    "info": {"title": "Demo", "version": "1"},
    "servers": [{"url": "/v1"}],
    "paths": {
        "/users/{id}": {
            "parameters": [
                {"name": "id", "in": "path", "required": True, "schema": {"type": "integer"}}
            ],
            "get": {
                "operationId": "getUser",
                "parameters": [
                    {"name": "expand", "in": "query", "schema": {"type": "boolean"}},
                    {"name": "X-Trace", "in": "header", "schema": {"type": "string"}},
                ],
            },
            "delete": {"operationId": "deleteUser"},
        },
        "/users": {
            "post": {
                "operationId": "createUser",
                "requestBody": {
                    "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/NewUser"}}
                    }
                },
            },
            "get": {"operationId": "listUsers", "parameters": [
                {"name": "q", "in": "query", "schema": {"type": "string", "example": "alice"}}
            ]},
        },
    },
    "components": {
        "schemas": {
            "NewUser": {
                "type": "object",
                "properties": {
                    "email": {"type": "string", "format": "email"},
                    "age": {"type": "integer"},
                    "active": {"type": "boolean"},
                },
            }
        }
    },
}


def _ops(spec, methods=("GET", "HEAD", "OPTIONS")):
    return build_operations(spec, TARGET, list(methods))


def test_oas3_relative_server_resolves_against_target():
    ops, _ = _ops(OAS3)
    assert all(o.url.startswith("https://api.example.com/v1/") for o in ops)


def test_path_parameter_is_filled_with_sample_value():
    ops, _ = _ops(OAS3)
    get_user = next(o for o in ops if o.operation_id == "getUser")
    assert get_user.url.startswith("https://api.example.com/v1/users/1")


def test_query_parameters_are_added_to_the_url_and_headers_are_not_guessed():
    ops, _ = _ops(OAS3)
    get_user = next(o for o in ops if o.operation_id == "getUser")
    assert "expand=True" in get_user.url
    assert "X-Trace" not in get_user.url


def test_schema_example_is_used_for_query_sample():
    ops, _ = _ops(OAS3)
    list_users = next(o for o in ops if o.operation_id == "listUsers")
    assert "q=alice" in list_users.url


def test_write_methods_are_skipped_by_default():
    ops, skipped = _ops(OAS3)
    methods = {o.method for o in ops}
    assert methods <= {"GET", "HEAD", "OPTIONS"}
    assert "DELETE /users/{id}" in skipped
    assert "POST /users" in skipped


def test_opted_in_write_methods_carry_a_sampled_json_body():
    ops, skipped = build_operations(OAS3, TARGET, ["GET", "POST", "DELETE"])
    create = next(o for o in ops if o.operation_id == "createUser")
    assert skipped == []
    assert create.body == {"email": "test@example.com", "age": 1, "active": True}


def test_swagger2_uses_host_basepath_and_scheme():
    swagger = {
        "swagger": "2.0",
        "host": "api.example.com",
        "basePath": "/api",
        "schemes": ["http"],
        "paths": {"/items/{item}": {"get": {"parameters": [
            {"name": "item", "in": "path", "type": "string", "required": True}
        ]}}},
    }
    ops, _ = _ops(swagger)
    assert ops[0].url == "http://api.example.com/api/items/test"


def test_max_operations_caps_the_import():
    ops, skipped = build_operations(OAS3, TARGET, ["GET", "POST", "DELETE"], max_operations=1)
    assert len(ops) == 1
    assert skipped


def test_load_spec_accepts_json_and_rejects_non_specs(tmp_path):
    good = tmp_path / "good.json"
    good.write_text('{"openapi": "3.0.0", "paths": {}}', encoding="utf-8")
    assert "paths" in load_spec(str(good))

    bad = tmp_path / "bad.yaml"
    bad.write_text("just: a config\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_spec(str(bad))


async def test_fetch_operations_collects_responses_and_errors():
    def handler(url, kwargs):
        if "/users/1" in url:
            return make_response(url, status=200, text='{"id": 1}')
        raise RuntimeError("out of scope")

    client = FakeClient(handler)
    ops, _ = _ops(OAS3)
    pages, errors = await fetch_operations(client, ops)
    assert any("/users/1" in url for url in pages)
    assert len(errors) == len(ops) - len(pages)


async def test_engine_import_adds_spec_operations_to_pages(tmp_path):
    spec_path = tmp_path / "spec.yaml"
    import yaml

    spec_path.write_text(yaml.safe_dump(OAS3), encoding="utf-8")

    cfg = Config(target=TARGET)
    cfg.openapi = OpenApiConfig(path=str(spec_path))
    scope = Scope(allow=["api.example.com"], authorized=True)
    engine = Engine(cfg, scope)

    client = FakeClient(lambda url, kwargs: make_response(url, status=200, text="{}"))
    pages: dict = {}
    result = ScanResult(target=TARGET)
    await engine._import_openapi(client, pages, result)

    assert pages, "spec operations should be fetched into the pages to scan"
    assert result.meta["openapi"]["read_only"] is True
    assert result.meta["openapi"]["skipped_methods"] >= 1
    assert all(method in {"GET", "HEAD", "OPTIONS"} for method, _, _ in client.calls)


async def test_engine_import_reports_a_bad_spec_without_crashing(tmp_path):
    cfg = Config(target=TARGET)
    cfg.openapi = OpenApiConfig(path=str(tmp_path / "missing.yaml"))
    engine = Engine(cfg, Scope(allow=["api.example.com"], authorized=True))
    result = ScanResult(target=TARGET)
    await engine._import_openapi(FakeClient(lambda u, k: make_response(u)), {}, result)
    assert any("openapi import failed" in e for e in result.errors)


def test_is_url_distinguishes_urls_from_paths():
    assert is_url("https://api.example.com/openapi.json")
    assert is_url("http://localhost/spec")
    assert not is_url("/tmp/spec.yaml")
    assert not is_url("spec.json")


def test_parse_spec_reads_json_and_yaml_text_and_rejects_non_specs():
    import json

    assert "paths" in parse_spec(json.dumps(OAS3))
    assert "paths" in parse_spec("openapi: '3.0.0'\npaths: {}\n")
    with pytest.raises(ValueError):
        parse_spec('{"not": "a spec"}')


async def test_fetch_spec_from_url_parses_served_document():
    import json

    def handler(url, kwargs):
        if url.endswith("/openapi.json"):
            return make_response(url, status=200, text=json.dumps(OAS3))
        raise RuntimeError("unexpected URL")

    spec = await fetch_spec(FakeClient(handler), "https://api.example.com/openapi.json")
    assert "/users/{id}" in spec["paths"]


async def test_engine_import_fetches_spec_from_url():
    import json

    def handler(url, kwargs):
        if url.endswith("/openapi.json"):
            return make_response(url, status=200, text=json.dumps(OAS3))
        return make_response(url, status=200, text="{}")

    cfg = Config(target=TARGET)
    cfg.openapi = OpenApiConfig(path="https://api.example.com/openapi.json")
    engine = Engine(cfg, Scope(allow=["api.example.com"], authorized=True))
    pages: dict = {}
    result = ScanResult(target=TARGET)
    await engine._import_openapi(FakeClient(handler), pages, result)

    assert pages, "operations from the URL-fetched spec should be scanned"
    assert result.meta["openapi"]["operations"] >= 1


# -- Auto-discovery --------------------------------------------------------

async def test_discover_spec_finds_a_later_common_path():
    import json

    from panoptes.openapi import discover_spec

    # Earlier candidates 404; the spec lives at /swagger.json (4th probe).
    def handler(url, kwargs):
        if url.endswith("/swagger.json"):
            return make_response(url, status=200, text=json.dumps(OAS3))
        return make_response(url, status=404, text="not found")

    spec, source = await discover_spec(FakeClient(handler), TARGET)
    assert "/users/{id}" in spec["paths"]
    assert source == "https://api.example.com/swagger.json"


async def test_discover_spec_ignores_non_spec_200_pages():
    from panoptes.openapi import discover_spec

    # Every path returns 200 but with an HTML body (e.g. SPA catch-all route),
    # which is not a valid spec, so discovery must fail rather than accept it.
    def handler(url, kwargs):
        return make_response(url, status=200, text="<!doctype html><html></html>")

    with pytest.raises(ValueError, match="no OpenAPI/Swagger spec found"):
        await discover_spec(FakeClient(handler), TARGET)


async def test_engine_import_auto_discovers_spec():
    import json

    def handler(url, kwargs):
        if url.endswith("/openapi.json"):
            return make_response(url, status=200, text=json.dumps(OAS3))
        if "/api-docs" in url or "swagger" in url:
            return make_response(url, status=404, text="nope")
        return make_response(url, status=200, text="{}")  # operation fetches

    cfg = Config(target=TARGET)
    cfg.openapi = OpenApiConfig(path="auto")
    engine = Engine(cfg, Scope(allow=["api.example.com"], authorized=True))
    pages: dict = {}
    result = ScanResult(target=TARGET)
    await engine._import_openapi(FakeClient(handler), pages, result)

    assert pages, "auto-discovered spec operations should be scanned"
    assert result.meta["openapi"]["spec"] == "https://api.example.com/openapi.json"
    assert result.meta["openapi"]["operations"] >= 1


async def test_engine_import_auto_reports_when_no_spec_found():
    def handler(url, kwargs):
        return make_response(url, status=404, text="not found")

    cfg = Config(target=TARGET)
    cfg.openapi = OpenApiConfig(path="auto")
    engine = Engine(cfg, Scope(allow=["api.example.com"], authorized=True))
    result = ScanResult(target=TARGET)
    await engine._import_openapi(FakeClient(handler), {}, result)
    assert any("openapi import failed" in e for e in result.errors)
