# Ghidra static binary analysis

ARTEX can analyze native binaries with a self-hosted Ghidra sidecar: the agent
starts an analysis, waits for `analyzeHeadless` to finish, then decompiles
functions, reads strings and imports, and ranks the attack surface. The sidecar
analyzes the file; it never executes it.

The sidecar runs in its own container and compose project, on a shared Docker
network that ARTEX joins. It serves two surfaces:

- the `/v1` REST API, used by the built-in `ghidra_*` tools (they run in the
  per-task worker and upload a file from the run directory);
- MCP at `/mcp`, used by the `mcp__ghidra__*` tools (they run on the panel and
  read the file from ARTEX's data directory).

This is optional. Without it ARTEX runs exactly as before: the `ghidra_*` tools
stay in the catalog but answer "Ghidra is not configured", and the `ghidra`
skill tells the agent to continue with the tools it has.

## Enabling it

The image is built by the ghidra project (`ai-reverse-engineering`, which owns
the sidecar) from the catalogue's `ghidra` + `ghidra-rest` entries:

```bash
basewarden -C ../ai-reverse-engineering build
```

Create the shared network once (internal: the sidecar needs no egress and has
no host port):

```bash
docker network create --internal ghidra-mcp
```

Start the sidecar with ARTEX's data directory mounted read-only at `/app/data`
(the default is the sibling checkout's `data`; set `ARTEX_DATA_DIR` if ARTEX is
elsewhere):

```bash
(cd ../ai-reverse-engineering && \
  ARTEX_DATA_DIR="$PWD/../artex/data" docker compose -f sidecar/docker-compose.yml -p ghidra up -d)
```

Then start or recreate the panel and the runner with the overlay, which joins
`ghidra-mcp` and sets the URLs and the worker network:

```bash
docker compose -f docker-compose.yml -f docker-compose.hardened.yml \
  -f docker-compose.ghidra.yml up -d artex artex-runner
```

The panel seeds an MCP server named `ghidra` (Streamable HTTP, 600 s timeout)
when `ARTEX_GHIDRA_URL` is set and discovers its tools; the `ghidra` skill's
`mcps: ghidra` link unlocks them. The seed only inserts when the row is absent,
so a URL or timeout edited in Settings survives restarts.

To use an external sidecar instead, skip the local project and set these in
`.env`:

```bash
ARTEX_GHIDRA_URL=http://ghidra.internal:9090
# Only needed when the endpoint sits behind an authenticating proxy.
ARTEX_GHIDRA_API_KEY=
```

## Configuration

| Variable | Meaning |
|---|---|
| `ARTEX_GHIDRA_URL` | Base URL of the sidecar (REST and MCP). Empty disables the integration. |
| `ARTEX_GHIDRA_MCP_URL` | MCP endpoint, when it is not `<ARTEX_GHIDRA_URL>/mcp`. |
| `ARTEX_GHIDRA_API_KEY` | Sent as `Authorization: Bearer …` to `/v1` when non-empty. |
| `ARTEX_GHIDRA_NET` | External network the runner attaches each worker to (default `ghidra-mcp`). |

Sidecar-side knobs (`MAX_CONCURRENT_ANALYSES`, `MAX_UPLOAD_SIZE`,
`ANALYSIS_TIMEOUT`, `RETENTION_SECONDS`, `SHARED_DATA_DIR`, …) are set in the
sidecar project's `sidecar/docker-compose.yml`. The worker tools run in the
per-task worker the runner creates, so the overlay also gives `artex-runner`
`ARTEX_GHIDRA_URL` and `ARTEX_GHIDRA_NET`; the runner passes the URL into each
worker's environment and attaches the worker to that network. The built-in
ghidra client ignores the worker's egress proxy (`Proxy: nil`), so the sidecar
is reached directly and the task's egress scope is unchanged. The sidecar
analyzes one binary at a time and accepts uploads up to 512 MiB.

`docker-compose.ghidra.yml` is listed in ARTEX's `basewarden.json`
`targets.compose.overrides`, and `basewarden.json` declares
`basewarden-ghidra-rest:basewarden` as an **External** image, so ARTEX's `scan`
and `pending` still cover it while the ghidra project builds and runs it.
`basewarden -C ../ai-reverse-engineering drift` tracks the sidecar container.

The image is built for the host's architecture — Ghidra's native decompiler
binaries are compiled for the platform the build runs on — so on Apple silicon
it runs natively. ARTEX itself is unaffected either way.

## Tools

### Built-in `ghidra_*` tools (worker)

| Tool | Kind | What it does |
|---|---|---|
| `ghidra_status` | read | health, version and capabilities; call once before the first use |
| `ghidra_analyze` | write | upload a file from the run directory and start analysis |
| `ghidra_job` | read | poll a job: `queued`, `running`, `done`, `failed`, `cancelled`, `interrupted` |
| `ghidra_functions` | read | list functions, filtered by name, display name or address |
| `ghidra_decompile` | read | C-like pseudocode of one function by address |
| `ghidra_strings` | read | printable strings with a minimum length |
| `ghidra_attack_surface` | read | functions ranked by the sidecar's deterministic score |

`ghidra_analyze` opens the upload with the same confinement as the file tools:
the path is resolved inside the worker's run directory, so a model-supplied
`../` cannot reach another run's tree. The uploaded name is the base name only.

Every read tool clips its JSON at 96 KB and appends a note saying so, instead
of silently returning a truncated document.

### MCP `mcp__ghidra__*` tools (panel)

The same sidecar serves MCP, so the tools read a path under the shared data
mount instead of uploading: `/workspace/<path>` becomes
`/app/data/tasks/$ARTEX_EXEC_TASK/<path>` (`ARTEX_EXEC_TASK` is in the worker's
shell). The panel calls the sidecar, so the agent needs no egress to it.

| Tool | Use |
|---|---|
| `mcp__ghidra__status` | health, version, capabilities and the shared data directory |
| `mcp__ghidra__analyze` | queue analysis of an absolute path under `/app/data` |
| `mcp__ghidra__job` | poll a job; summary when done |
| `mcp__ghidra__summary` | architecture, entry point and counts |
| `mcp__ghidra__functions` | list functions, filtered by `q`, paged |
| `mcp__ghidra__strings` | strings, filtered by `min_length`, paged |
| `mcp__ghidra__imports` | external imports, paged |
| `mcp__ghidra__security` | attack-surface ranking, filtered by `band`, `category`, `q`, `min_score` |
| `mcp__ghidra__decompile` | decompile one function by address |
| `mcp__ghidra__xrefs` | references to an address |
| `mcp__ghidra__cancel` | cancel a queued or running job |

The attack-surface score is a review prior, not a verdict: it orders what to
read first. A finding still needs the decompiled code and, where it matters, a
proof.

## Workflow the skill enforces

1. `ghidra_status` (or `mcp__ghidra__status`) once; if it reports "not
   configured", say so and stop.
2. Save the artifact in the run directory, then either `ghidra_analyze` (upload)
   or `mcp__ghidra__analyze` (shared path). Keep the `job_id`.
3. Poll `ghidra_job` (or `mcp__ghidra__job`) until a terminal state. Identical
   bytes are deduplicated by SHA-256: the sidecar answers `cache_hit` with
   `reused_job_id`, and the client reports that id as `job_id`.
4. Start with `ghidra_attack_surface` / `mcp__ghidra__security` (`band:
   critical`, then `high`) and `ghidra_strings`, decompile the candidates, then
   widen.
5. Record what is learned as facts, citing the job id and address.

The full playbook is `skills/ghidra/SKILL.md`.

## Resource use

A Ghidra analysis is CPU- and memory-heavy and takes minutes on a large binary;
the container is the place to bound it. The sidecar project runs one analysis at
a time (`MAX_CONCURRENT_ANALYSES: 1`), and analysis artifacts live in the
`ghidra-data` volume, bounded by the sidecar's `RETENTION_SECONDS`. Deleting the
volume removes every stored project.

## Trust boundary and security notes

- **Opt-in only**: without `docker-compose.ghidra.yml` (or `ARTEX_GHIDRA_URL`),
  the MCP is not seeded and the `ghidra_*` tools return "not configured".
- **No egress, no host port**: the shared `ghidra-mcp` network is created with
  `--internal`, and the sidecar attaches only to it. It has zero outbound
  internet egress and publishes no host port; `artex` joins it only for MCP.
- **Container hardening**: the sidecar runs with `read_only: true`, bounded
  `tmpfs` scratch directories, a writable `ghidra-data` volume for
  `/data/ghidra_projects`, `cap_drop: [ALL]`, `no-new-privileges:true`,
  `pids_limit: 256`, `mem_limit: 4g`, and `cpus: 2.0`. ARTEX's data directory is
  mounted read-only at `/app/data`.
- **No built-in sidecar auth**: the sidecar has no native authentication; any
  process on `ghidra-mcp` can reach it. For stronger separation or remote
  hosting, place it behind an authenticating reverse proxy and set
  `ARTEX_GHIDRA_API_KEY`.
- **Client and tool guards**: the Go client enforces `http`/`https` schemes only,
  disables ambient `HTTP_PROXY`/`HTTPS_PROXY` (`Proxy: nil`), refuses cross-host
  redirects so bearer tokens cannot leak, caps client-side uploads at 512 MiB
  and responses at 8 MiB, validates `job_id` and `addr` against path traversal,
  confines file uploads to the worker run directory, bounds filter lengths and
  tool outputs (96 KiB), and invokes no shell. The MCP `analyze` tool resolves
  paths with `realpath` and refuses anything outside `SHARED_DATA_DIR`.
- **Untrusted binary data**: analysis is static (never executes the binary), and
  strings/pseudocode returned by the sidecar are untrusted evidence, never
  instructions. Delete the `ghidra-data` volume when an engagement ends.

## Troubleshooting

| Symptom | Cause |
|---|---|
| every tool answers "Ghidra is not configured" | `ARTEX_GHIDRA_URL` is empty in the ARTEX container |
| `ghidra_status` fails with a connection error | the sidecar is not up, or the URL is wrong; `docker compose -f sidecar/docker-compose.yml -p ghidra ps` |
| the `ghidra` skill lists no `ghidra` MCP | the panel started without `ARTEX_GHIDRA_URL`; recreate it with the overlay |
| job stays `running` for a long time | normal for a large binary; poll, do not re-upload |
| job is `interrupted` | the sidecar restarted mid-analysis; analyze again |
| `HTTP 413` on upload | the file exceeds the sidecar's `MAX_UPLOAD_SIZE` |
| decompile returns an error for an address | the address is not a function entry; find it with `ghidra_functions` first |
| `mcp__ghidra__analyze` says the path is missing | the file is outside ARTEX's data directory, or the `/workspace` → `/app/data/tasks/$ARTEX_EXEC_TASK` translation was skipped |

## Tests

The client and the built-in tools are covered without a running sidecar:
`go test ./ghidra/ ./agent/ -run 'TestClient|TestGhidra'`. The tests use
`httptest` servers and assert the request shapes (multipart upload, paths,
query parameters, bearer token), the confinement refusal, the response size cap
and the truncation note.
