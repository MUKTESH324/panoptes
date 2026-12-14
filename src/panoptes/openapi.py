"""OpenAPI / Swagger import: turn a spec into concrete API requests to scan.

Crawling only finds endpoints that are linked from pages. A spec documents
the whole API, including routes nothing links to. This module reads an
OpenAPI 3.x or Swagger 2.0 document (YAML or JSON), builds one concrete
request per operation using sample values for path, query and body
parameters, and hands those requests to the scanner.

Safety: only read-only methods (GET, HEAD, OPTIONS) run by default. Write
methods change data on a real API, so they must be opted into explicitly.
Every URL still passes through the scope gate in the HTTP client.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote, urlencode, urljoin

import httpx

log = logging.getLogger("panoptes.openapi")

HTTP_METHODS = ("get", "put", "post", "delete", "patch", "head", "options")
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
MAX_REF_DEPTH = 8
MAX_PROPERTIES = 20


@dataclass
class Operation:
    method: str
    url: str  # concrete URL, including the sample query string
    body: Any = None  # JSON body, or None
    operation_id: str = ""
    summary: str = ""
    tags: List[str] = field(default_factory=list)


def parse_spec(data: str, source: str = "spec") -> Dict[str, Any]:
    """Parse an OpenAPI/Swagger document from YAML or JSON text."""
    import yaml  # PyYAML is a core dependency; JSON is a YAML subset

    doc = yaml.safe_load(data)
    if not isinstance(doc, dict):
        raise ValueError(f"{source} is not an OpenAPI/Swagger object")
    if "paths" not in doc:
        raise ValueError(f"{source} has no 'paths' section; not an OpenAPI/Swagger spec")
    return doc


def load_spec(path: str) -> Dict[str, Any]:
    """Read a YAML or JSON OpenAPI/Swagger document from a local file."""
    with open(path, "r", encoding="utf-8") as fh:
        return parse_spec(fh.read(), path)


def is_url(spec_ref: str) -> bool:
    return spec_ref.startswith(("http://", "https://"))


async def fetch_spec(client, url: str) -> Dict[str, Any]:
    """Fetch a spec served at a URL and parse it (through the scoped client)."""
    resp = await client.get(url)
    return parse_spec(resp.text, url)


def build_operations(
    spec: Dict[str, Any],
    target: str,
    methods: List[str],
    max_operations: int = 200,
) -> Tuple[List[Operation], List[str]]:
    """Return (operations to run, method-filtered operation descriptions)."""
    allowed = {m.upper() for m in methods} or set(SAFE_METHODS)
    base = _base_url(spec, target)
    ops: List[Operation] = []
    skipped: List[str] = []

    for path, path_item in (spec.get("paths") or {}).items():
        if not isinstance(path_item, dict):
            continue
        shared_params = path_item.get("parameters") or []
        for verb in HTTP_METHODS:
            if verb not in path_item:
                continue
            method = verb.upper()
            label = f"{method} {path}"
            if method not in allowed:
                skipped.append(label)
                continue
            if len(ops) >= max_operations:
                skipped.append(label)
                continue
            op_obj = path_item[verb] or {}
            params = _merge_params(shared_params, op_obj.get("parameters") or [], spec)
            ops.append(_make_operation(method, path, base, op_obj, params, spec))

    return ops, skipped


async def fetch_operations(client, ops: List[Operation]) -> Tuple[Dict[str, httpx.Response], List[str]]:
    """Send each operation through the scoped client. Returns (url -> response, errors)."""
    pages: Dict[str, httpx.Response] = {}
    errors: List[str] = []
    for op in ops:
        if op.url in pages:
            continue
        try:
            if op.body is not None:
                resp = await client.request(op.method, op.url, json=op.body)
            else:
                resp = await client.request(op.method, op.url)
        except Exception as exc:  # noqa: BLE001 - out of scope or unreachable
            errors.append(f"openapi {op.method} {op.url} failed: {exc}")
            continue
        pages[op.url] = resp
    return pages, errors


# -- internals --------------------------------------------------------------

def _base_url(spec: Dict[str, Any], target: str) -> str:
    """Work out the API base URL from `servers` (OAS3) or host/basePath (Swagger 2)."""
    if spec.get("openapi") or spec.get("servers"):
        servers = spec.get("servers") or []
        if servers and isinstance(servers[0], dict) and servers[0].get("url"):
            url = _fill_server_variables(servers[0])
            return urljoin(target, url)
        return target

    # Swagger 2.0
    host = spec.get("host")
    if host:
        schemes = spec.get("schemes") or []
        scheme = schemes[0] if schemes else "https"
        base_path = spec.get("basePath") or ""
        return f"{scheme}://{host}{base_path}"
    return target


def _fill_server_variables(server: Dict[str, Any]) -> str:
    url = str(server["url"])
    for name, var in (server.get("variables") or {}).items():
        if isinstance(var, dict) and "default" in var:
            url = url.replace("{" + name + "}", str(var["default"]))
    return url


def _merge_params(shared: List[Any], own: List[Any], spec: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Operation-level parameters override path-level ones with the same name and location."""
    merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for raw in list(shared) + list(own):
        param = _resolve(raw, spec)
        if not isinstance(param, dict) or "name" not in param or "in" not in param:
            continue
        merged[(param["name"], param["in"])] = param
    return list(merged.values())


def _make_operation(
    method: str,
    path: str,
    base: str,
    op_obj: Dict[str, Any],
    params: List[Dict[str, Any]],
    spec: Dict[str, Any],
) -> Operation:
    path_values: Dict[str, str] = {}
    query: Dict[str, str] = {}
    body: Any = None

    for param in params:
        location = param.get("in")
        name = param["name"]
        schema = _resolve(param.get("schema") or param, spec)
        if location == "path":
            path_values[name] = quote(str(_sample(schema, spec)), safe="")
        elif location == "query":
            query[name] = str(_sample(schema, spec))
        # header and cookie parameters are not guessed; they need real values

    # Swagger 2.0 body parameter
    for param in params:
        if param.get("in") == "body":
            body = _sample(_resolve(param.get("schema") or {}, spec), spec)

    # OpenAPI 3 request body, JSON only
    request_body = _resolve(op_obj.get("requestBody") or {}, spec)
    content = (request_body or {}).get("content") or {}
    if content:
        media = content.get("application/json") or next(
            (v for k, v in content.items() if "json" in k), None
        )
        if media is not None:
            body = _sample(_resolve(media.get("schema") or {}, spec), spec)

    rendered_path = path
    for name, value in path_values.items():
        rendered_path = rendered_path.replace("{" + name + "}", value)
    url = base.rstrip("/") + "/" + rendered_path.lstrip("/")
    if query:
        url = f"{url}?{urlencode(query)}"

    return Operation(
        method=method,
        url=url,
        body=body if method in {"POST", "PUT", "PATCH", "DELETE"} else None,
        operation_id=str(op_obj.get("operationId") or ""),
        summary=str(op_obj.get("summary") or ""),
        tags=[str(t) for t in op_obj.get("tags") or []],
    )


def _resolve(node: Any, spec: Dict[str, Any], depth: int = 0) -> Any:
    """Follow local '#/...' $ref pointers. External refs are left alone."""
    if not isinstance(node, dict) or depth > MAX_REF_DEPTH:
        return node
    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/"):
        target: Any = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(target, dict) or part not in target:
                return {}
            target = target[part]
        return _resolve(target, spec, depth + 1)
    return node


def _sample(schema: Any, spec: Dict[str, Any], depth: int = 0) -> Any:
    """Build a plausible sample value for a JSON schema."""
    schema = _resolve(schema, spec)
    if not isinstance(schema, dict) or depth > MAX_REF_DEPTH:
        return "test"

    for key in ("example", "default"):
        if key in schema:
            return schema[key]
    if schema.get("enum"):
        return schema["enum"][0]

    if "allOf" in schema:
        merged: Dict[str, Any] = {"type": "object", "properties": {}}
        for part in schema["allOf"]:
            part = _resolve(part, spec)
            if isinstance(part, dict):
                merged["properties"].update(part.get("properties") or {})
        return _sample(merged, spec, depth + 1)
    for combo in ("oneOf", "anyOf"):
        if schema.get(combo):
            return _sample(schema[combo][0], spec, depth + 1)

    kind = schema.get("type")
    if kind is None and "properties" in schema:
        kind = "object"
    if kind == "object":
        props = schema.get("properties") or {}
        return {
            name: _sample(sub, spec, depth + 1)
            for name, sub in list(props.items())[:MAX_PROPERTIES]
        }
    if kind == "array":
        return [_sample(schema.get("items") or {}, spec, depth + 1)]
    if kind == "integer":
        return 1
    if kind == "number":
        return 1.0
    if kind == "boolean":
        return True
    return _string_sample(schema.get("format"))


def _string_sample(fmt: Optional[str]) -> str:
    samples = {
        "email": "test@example.com",
        "uuid": "00000000-0000-4000-8000-000000000001",
        "date": "2024-01-01",
        "date-time": "2024-01-01T00:00:00Z",
        "uri": "https://example.com/",
        "url": "https://example.com/",
    }
    return samples.get(fmt or "", "test")

