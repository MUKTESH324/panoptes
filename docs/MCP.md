# Driving Panoptes from an MCP host (MCP worker)

an MCP host is an autonomous, LLM-driven pentest
platform: a planner decomposes a goal into intents, **workers run real tools**,
and findings are written back into its graphs with the traffic that proves them.
an MCP host drives external tools as **task-scoped stdio MCP servers** (see the MCP host's
`docs/MCP-CONTAINERS.md`).

Panoptes ships an MCP server (`panoptes mcp`) so an MCP host can call it as a worker.
It exposes three tools and returns evidence-backed findings as JSON:

| Tool | What it does |
| --- | --- |
| `panoptes_scan` | Crawl + 21 non-destructive checks → `ScanResult` JSON (findings with severity, CWE, URL, evidence, remediation). |
| `panoptes_hunt` | Full agentic hunt: planned checks, validation, exploit chains, access-control/IDOR/priv-esc/tenant testing, recommendations → `HuntResult` JSON. |
| `panoptes_retest` | Re-run a finding's check against its URL → `{status: open\|resolved, matched_fingerprint, findings}`. Pass the original `fingerprint` to retest that specific finding — for the MCP host's retest/verification workflow. |
| `panoptes_list_plugins` | The available checks. |

Every finding carries the **captured request/response** that produced it (in its
`request` and `response` fields, with credential headers like `Authorization`,
`Cookie` and `Set-Cookie` redacted), so an MCP host can bind the finding to its traffic
directly instead of re-deriving it.

Each tool call requires `authorized: true` (your affirmation of permission, on
top of the MCP host's own scope/approval gates), is scope-locked to the target host,
blocks private addresses unless `allow_private: true`, and honors the container's
egress proxy (httpx respects `HTTP(S)_PROXY`), so traffic stays inside the MCP host's
scoped proxy.

## 1. Build the image

Panoptes' MCP image derives from the an MCP host MCP **runtime** base (which provides
`mcp-bridge`, `exec-wrap` and Python). From the an MCP host checkout:

```sh
docker build -f Dockerfile.mcp-rea --target runtime -t mcp-runtime:local .
```

Then from the Panoptes checkout:

```sh
docker build -f Dockerfile.mcp \
  --build-arg MCP_BASE=mcp-runtime:local \
  -t mcp-panoptes:local .
```

(Use immutable image digests in production.)

## 2. Register it with the runner

Add a profile to your runner-administrator `mcp-profiles.json` (installed outside
all task workspaces, readable only by the runner):

```json
{
  "panoptes": {
    "image": "mcp-panoptes:local",
    "command": "panoptes",
    "args": ["mcp"],
    "memory_mib": 2048
  }
}
```

Point the runner at it and recreate it:

```yaml
services:
  mcp-runner:
    environment:
      MCP_PROFILES_FILE: /etc/mcp/mcp-profiles.json
    volumes:
      - /srv/mcp/mcp-profiles.json:/etc/mcp/mcp-profiles.json:ro
```

Then, in the MCP host's **MCP management page**, register a stdio server named
`panoptes` with command `panoptes` and arguments `mcp`, and bind it to the agents
that should use it. (The runner profile of the same name is authoritative for
sandbox execution.)

## 3. Use it

The agent calls the tool like any MCP tool, e.g.:

```json
{ "name": "panoptes_hunt",
  "arguments": { "target": "https://app.example.com", "authorized": true,
                 "rps": 10, "max_urls": 100 } }
```

The JSON result (findings, chains, authz issues, recommendations, each with
evidence) is what an MCP host ingests and binds to the asset/traffic graphs.

## Local smoke test (no an MCP host)

The server speaks newline-delimited JSON-RPC 2.0 on stdio, so you can drive it by
hand:

```sh
printf '%s\n%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}' | panoptes mcp
```

```sh
echo '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"panoptes_scan","arguments":{"target":"https://your-target.example","authorized":true}}}' | panoptes mcp
```

## Alternative: output ingestion

If you'd rather not run the MCP server, Panoptes also emits machine-readable
output that the MCP host's scan-ingest path can parse — JSON or SARIF:

```sh
panoptes scan https://your-target.example --i-am-authorized --format sarif -o out.sarif
panoptes hunt https://your-target.example --i-am-authorized --format json  -o out.json
```
