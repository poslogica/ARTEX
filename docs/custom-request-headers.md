# Custom request headers

**System settings → Custom request headers** configures HTTP headers that ARTEX adds to every outbound request made by its HTTP clients.

## Configuring rows

- The **Enable all custom headers** switch is the master switch. Off means no configured header is sent.
- Each row has its own switch, name and value. A row whose switch is off keeps its stored value and is not sent.
- **Add header** adds a row; the trash button removes it. Names are unique case-insensitively and use standard HTTP header-name syntax.
- Values are encrypted at rest with the other secret settings. The authenticated settings API returns the stored values so the card can show them in editable text fields; treat `GET /api/settings` responses as sensitive. Editing or clearing the visible value and clicking **Save** applies the change. API callers may omit `value` on an existing row to keep its stored value; **Clear** queues an explicit empty value. `value_set` remains a presence flag.
- **Save** applies the complete list atomically. Existing requests use the new snapshot immediately; no agent rebuild or restart is needed.

Up to 50 rows, 256 bytes per name, 8192 bytes per value and 64 KiB total are accepted. Headers that HTTP owns are rejected: `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Keep-Alive`, `Proxy-Connection`, `TE`, `Trailer`, `Upgrade`, `HTTP2-Settings`, and every `Proxy-*` header.

Custom headers take precedence over same-named headers set by a specific request, model profile, task User-Agent or session-routing setting. They are sent to every destination that receives a covered request. This includes third-party LLM, search and notification services, so do not put a credential there unless it is meant for every destination. Overriding `Authorization`, `User-Agent`, `Cookie`, `Content-Type` or `Accept` can break a flow that relies on its own value.

## Request coverage

The setting is enforced at the HTTP transport layer, so it follows retries, redirects and the direct-retry path after a recording-proxy failure. Covered clients include:

- LLM providers (including the Bedrock gateway and the model-list / connection-test probes), web search and WebFetch
- MCP HTTP/SSE clients, notification delivery and Telegram
- custom HTTP tools, enrich probes, target fingerprinting, triage, DNSLog and proxy health checks
- traffic replay and the recording proxy's request hook; proxied requests that reach the recording proxy also get the headers

  The recording proxy hook adds the headers after its rewrite rules. A plain-HTTP request forwarded through the sandbox egress proxy or the recording proxy's pinned leg also gets them.
- worker and MCP containers: each Exec/MCP request carries the current snapshot; the runner writes it to a task-local 0600 `outbound_headers.json` which the per-task egress proxy and recorder reload per request. With the recorder configured (the normal Docker sandbox path), Bash/curl/nuclei and other HTTP(S) clients that honor `HTTP(S)_PROXY` get the headers, including through its HTTPS interception. Without a recorder, the egress proxy covers plain HTTP; an HTTPS CONNECT tunnel is opaque unless it is chained to a recording proxy.
- archive S3 requests, task archive/runner control clients, Docker and Kubernetes control clients, and Ghidra

The runner itself loads the same snapshot before handling an Exec/MCP request, so its own Docker/Kubernetes control requests use it too. A header change is picked up by the next worker command or MCP call without recreating containers; the worker proxies reload the rewritten file before building each request. The runtime snapshot is stored unencrypted (owner-only) in the task's proxy data directories because the separate proxy processes must read it; the database setting itself stays encrypted.

The headers are not added to payloads that ARTEX only relays as opaque bytes: raw TCP/UDP, non-HTTP WebSocket frames, DNS lookups, a TLS tunnel that ARTEX does not terminate, or a subprocess request that bypasses its HTTP(S) proxy. The separate `artex-mcp-server` and `artex-mcp-bridge` helper processes do not read this panel setting.

## API

`GET /api/settings` returns:

```json
{
  "outbound_custom_headers_enabled": true,
  "outbound_custom_headers": [
    {"id": "h_0123456789abcdef", "name": "X-Tenant-ID", "value": "acme", "enabled": true, "value_set": true}
  ]
}
```

`PUT /api/settings` accepts either field independently. The rows array is the complete list, so omitting a row removes it:

```json
{
  "outbound_custom_headers_enabled": true,
  "outbound_custom_headers": [
    {"id": "h_0123456789abcdef", "name": "X-Tenant-ID", "enabled": true},
    {"name": "X-Api-Key", "value": "secret", "enabled": false}
  ]
}
```

Omit `value` on an existing row (or omit `id` and match by name) to keep its stored value. Send `"value": ""` to clear it; any other string replaces it. The settings UI sends the visible values back with every save. Invalid rows are rejected before any other field in the same settings request is written, and errors name the row without echoing its value.
