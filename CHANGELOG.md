# Changelog

All notable changes to Panoptes are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.3] - 2026-12-14

### Added
- `--openapi` can now auto-discover the spec. Passing the flag with no value
  (on `scan` or `hunt`) probes the target at common spec locations
  (`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/v2/api-docs`,
  `/api-docs`, `/swagger/v1/swagger.json`, and more) and imports the first
  valid document found. An explicit file path or URL still works as before.

## [0.2.2] - 2026-12-14

### Fixed
- Error-based SQL injection detection no longer misses injections that only
  surface when a quote is appended to a valid value. The `sqli-error` plugin
  replaced a parameter's value with a lone single quote (`q='`), which reaches
  numeric/unquoted contexts but misses the common case where the value sits
  inside a quoted string (e.g. `LIKE '%<value>%'`): there a bare quote returns
  an empty result set instead of a database error. The plugin now probes the
  appended quote first, then the bare-quote replacement, reporting each
  parameter at most once. `iter_param_injections` gained an opt-in `append`
  mode; the default `replace` behaviour is unchanged, so reflected-XSS, SSRF,
  SSTI, path-traversal, open-redirect and command-injection probes are
  unaffected.

## [0.2.1] - 2026-12-14

### Fixed
- `--subdomains` no longer scopes out the target's apex host. It added only
  the wildcard `*.host` to the allowlist, but a wildcard does not match the
  bare apex, so the target itself fell out of scope and the hunt fetched 0
  URLs. The apex host is now kept in scope alongside the wildcard.
- Subdomain discovery now reports an informative error when the crt.sh request
  fails with an exception that stringifies empty (e.g. some httpx timeouts),
  instead of a blank "subdomain discovery failed:".

## [0.2.0] - 2026-12-13

### Added
- **API scanning from an OpenAPI/Swagger spec** (`--openapi`, on both `scan` and
  `hunt`). Imports an OpenAPI 3.x or Swagger 2.0 document — a local file **or** a
  URL (e.g. the target's own `/openapi.json`), in YAML or JSON — and builds one
  concrete request per documented operation, so routes that nothing links to are
  scanned too. Resolves local `$ref`s, synthesises sample path/query/body values,
  and supports OAS3 `servers` and Swagger 2 `host`/`basePath`.
  - Read-only methods (GET/HEAD/OPTIONS) are sent by default; write methods such
    as POST/DELETE change data on a real API and must be opted into with
    `--openapi-methods`.
  - Also exposed through the MCP `panoptes_scan` / `panoptes_hunt` tools via an
    `openapi` argument.
  - Every imported request still passes through the scope gate.

## [0.1.2] - 2026-12-13

### Fixed
- `panoptes --version` now reports the installed package version (derived from
  package metadata) instead of a hardcoded string that could drift from
  `pyproject.toml`.

## [0.1.1] - 2026-12-13

### Added
- Release automation via GitHub Actions **Trusted Publishing** (OIDC) — tagging
  `vX.Y.Z` builds, publishes to PyPI with no stored token, and attaches artifacts
  to a GitHub Release. See `RELEASING.md`.
- Project docs: `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, and
  GitHub issue / pull-request templates.

### Changed
- README now shows live CI, release, and stars badges.

## [0.1.0] - 2026-12-13

First tagged release.

### Added
- **Scan engine** — async crawler + plugin registry running a suite of
  non-destructive checks, with JSON / SARIF / Markdown / HTML reporters.
- **Check plugins (21)** — security-headers, cookie-flags, cors-misconfig,
  info-disclosure, reflected-xss, dom-xss, stored-xss, sqli-error, open-redirect,
  csrf, jwt, ssrf, ssti, path-traversal, command-injection, exposed-files,
  graphql, xxe, deserialization, websocket, method-tampering, privilege-params.
- **Access-control passes** — missing-auth, IDOR, privilege-escalation (CWE-269),
  tenant-isolation (CWE-639).
- **Hunt mode** — agentic plan → validate → chains → authz → confirmation flow.
- **Confirmation layer** — browser-verified XSS (headless Chromium) and
  OOB-confirmed SSRF/XXE, upgrading heuristic hits to high confidence.
- **Authenticated scanning** — session cookies / headers bound to the target host
  and redacted from logs and reports.
- **Bounded proof-of-concept** (`--exploit`) — non-destructive impact
  demonstration: RCE via a read-only `id`, SQLi via DB-version extraction only.
- **Evidence** — per-finding request/response capture with credential redaction;
  `retest` to re-verify a prior finding.
- **Subdomain discovery** (`--subdomains`) — passive crt.sh enumeration,
  scope-broadened to `*.<host>`.
- **Pluggable AI** — optional payload generation and an AI analyst executive summary.
- **MCP server** — `panoptes_scan`, `panoptes_hunt`, `panoptes_retest`,
  `panoptes_list_plugins` tools (stdio JSON-RPC) so orchestrators can drive it.
- **Scope safety** — allowlist + `--i-am-authorized` gate; rate-limited,
  scope-enforced HTTP client.

[Unreleased]: https://github.com/MUKTESH324/panoptes/compare/v0.1.2...HEAD
[0.1.2]: https://github.com/MUKTESH324/panoptes/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/MUKTESH324/panoptes/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/MUKTESH324/panoptes/releases/tag/v0.1.0
