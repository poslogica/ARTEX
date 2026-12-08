# Task-scoped MCP traffic recorder (design)

Status: proposed. This is the "B" option: a per-task MITM recorder with its
own CA, task identity, egress enforcement and task-tagged traffic snapshots.

## Goal

Make MCP-originated scan traffic available to `traffic_search`, `traffic_get`
and finding evidence binding, without relying on the global panel recording
proxy and without weakening the task egress policy.

## Why not reuse the existing recorder

The panel recorder is a global go-mitmproxy bound to `127.0.0.1:8788` with one
CA and one traffic SQLite store. A task MCP container cannot reach it, and its
traffic rows carry no task identity. Forwarding to it would capture content but
would not give task-bound evidence.

## Architecture

Per task and MCP profile:

1. The runner starts an `artex-traffic-recorder` container on the task network.
2. The recorder generates/loads a task CA. Only the CA certificate is exposed
   to the task MCP container; the CA private key stays in the recorder.
3. The MCP container uses the recorder as `HTTP_PROXY`/`HTTPS_PROXY` and trusts
   the CA (for example `SSL_CERT_FILE` for Go/nuclei).
4. The recorder enforces the same egress policy as `artex-egress-proxy`:
   scope domains/CIDRs, never-list, DNS pinning, and denial audit.
5. The recorder MITMs HTTPS, records request/response bodies and metadata to a
   task-scoped store, and tags every record with `task_id` and `mcp_server`.
6. The recorder publishes each captured exchange to the panel traffic store
   with `task_id` and `mcp_server`. The **Global Traffic page** then shows it
   (all traffic), and the task Traffic tab filters it by task. `traffic_search`,
   `traffic_get` and evidence binding read the same records; binding verifies
   the task tag before attaching a snapshot.
7. Pause/delete removes the recorder container, its CA, and its task store.

## Storage

The existing **Global Traffic view** must show these records. The recorder
therefore captures into its own task-local buffer and publishes task-tagged
snapshots to the panel through an authenticated ingest API. The panel writes
them to the shared traffic store with `task_id` and `mcp_server`, using the
existing serialized store writer; the Global Traffic page and the task Traffic
tab then read the same store.

A separate per-task SQLite database that the Traffic view does not read is not
acceptable: it would capture data that never appears in the product. If the
ingest API is deferred, the recorder may write the shared store directly only
with the same `task_id` tag and SQLite busy/serialization rules.

## Security boundaries

- No host port; recorder joins only the task network.
- CA private key never mounted into the MCP or worker container.
- Recorder runs read-only rootfs, no capabilities, pid/memory limits.
- The egress policy is authoritative; a target outside scope is denied before
  a connection is made, same as `artex-egress-proxy`.
- Raw TCP/UDP and clients that ignore proxy environment remain gaps; record
  what is captured, never synthesize traffic.
- Task isolation: a task cannot query or bind another task's records.
- Resource limit: bounded body sizes, timeouts, and disk quota per task.

## Implementation phases

1. **Recorder + store**: add a `cmd/artex-mcp-recorder` service built on the
   existing `traffic` MITM proxy/store; add `task_id`/`mcp_server` tags and
   tests for capture, scope denial and task isolation.
2. **Runner lifecycle**: start/stop the recorder with the task, generate the
   task CA, mount only the certificate into the MCP container, set proxy env,
   and enforce resource limits.
3. **Panel API/evidence**: expose task-scoped search/get/snapshot APIs and
   route the existing traffic tools and binding through them.
4. **End-to-end validation**: external authorized target, `nuclei-task` scan,
   `traffic_search`/`traffic_get`, bind `traffic_refs`; verify no cross-task
   access and no private-target bypass.

## Acceptance criteria

- `nuclei-task` HTTPS scan produces task-bound requests in `traffic_search`,
  in the task Traffic tab, and in the existing Global Traffic page.
- `traffic_get` returns the request/response bodies.
- A finding can bind a real snapshot from that task.
- A second task cannot see or bind the first task's traffic.
- Egress denial behavior is unchanged for out-of-scope targets.

## Open decisions

- Per-task SQLite versus shared store (recommend per-task).
- CA per task versus a shared recorder CA (recommend per task).
- Whether the recorder replaces `artex-egress-proxy` for MCP or sits behind
  it; recommend the recorder owns both capture and scope so there is one gate.
