# REA reverse engineering

ARTEX can use [REA](https://github.com/morluto/rea) as an MCP server for static
inspection of binaries and application packages: ELF, PE and Mach-O executables,
APK/IPA/HAP and other archives, JavaScript bundles, strings and constants,
imports and exports, and managed-code structure. The `rea` skill links the
server's tools as `mcp__rea__*`; the server only reads the target.

REA runs in its own container and compose project, on a shared Docker network
that ARTEX joins. ARTEX never starts or builds it; it only registers the MCP
endpoint (`ARTEX_REA_URL`) and connects over Streamable HTTP. This keeps the
tool's lifecycle independent of the panel's: REA can be restarted, upgraded or
stopped without recreating ARTEX, and the MCP endpoint is never exposed on a
host port.

This is optional. Without it ARTEX runs exactly as before: the `rea` skill is
still installed, but its `mcps: rea` link resolves to no server and no
`mcp__rea__*` tools appear.

## Setup

The image is built by the REA project on its `hardened-runtime` branch:

```bash
basewarden -C ../rea build
```

Create the shared network once:

```bash
docker network create rea-mcp
```

Start REA with the panel's data directory mounted read-only at `/app/data`
(the default is the sibling checkout's `data`; set `REA_DATA_DIR` if ARTEX is
elsewhere):

```bash
(cd ../rea && REA_DATA_DIR="$PWD/../artex/data" docker compose -p rea up -d)
```

Then start or recreate the panel with the overlay, which joins `rea-mcp` and
sets `ARTEX_REA_URL`:

```bash
docker compose -f docker-compose.yml -f docker-compose.hardened.yml \
  -f docker-compose.rea.yml up -d artex
```

The panel seeds an MCP server named `rea` (Streamable HTTP, 600 s timeout) on
the next start and discovers its tools. The seed only inserts when the row is
absent, so a URL or timeout edited in Settings survives restarts.

To use a REA server somewhere else, skip the overlay, set the URL in `.env`,
and run the base compose file:

```bash
ARTEX_REA_URL=http://rea.internal:8765/mcp
```

## What REA can see

REA runs in its own container and reads its own mounts. REA's compose file
mounts ARTEX's data directory at `/app/data` read-only, so the worker's run
directory (`/workspace`, the host task directory) is
`/app/data/tasks/<task id>` in REA. The `rea` skill tells the agent to translate
`/workspace/<path>` to `/app/data/tasks/$ARTEX_EXEC_TASK/<path>`, where
`ARTEX_EXEC_TASK` is the task id the worker's shell already has.

The REA runtime includes **Ghidra 12.3** at `/ghidra` with JDK 25
(`GHIDRA_INSTALL_DIR=/ghidra`, `JAVA_HOME=/opt/java/openjdk`), so native
targets bind the Ghidra provider: `search_strings`, `list_strings`,
`search_procedures`, `binary_overview`, the `procedure_*`/decompile family
and the native graph tools work. Set `provider_id: "ghidra"` on
`open_binary` for a native target (auto also selects it). `binary_session`
reports the bound provider and its limitations.

The built-in `inspect_*` parsers remain available for formats Ghidra does not
load (firmware, UEFI, packages, pcaps, ...). ARTEX's own `ghidra_*` sidecar
([ghidra.md](ghidra.md)) is still a separate service. Frida is not shipped, so
dynamic instrumentation tools report their capability as unavailable; static
analysis is unaffected.

## Verifying it

```bash
docker compose -p rea ps
docker inspect -f '{{.State.Health.Status}}' rea-rea-1
docker compose -p rea logs --tail 20
```

REA publishes no host port: it has no authentication of its own, so only
containers on `rea-mcp` reach it.

In the panel, the `rea` skill's Linked MCP list shows the `rea` server once the
seed ran; the tool cache fills on the panel's next MCP discovery (startup or
the manual refresh). The panel's `drift` does not track REA (it is another
project's container); `basewarden -C ../rea drift` does, and ARTEX's `scan` /
`pending` still cover `rea:basewarden` because `basewarden.json` declares it as
an external image.

## Troubleshooting

| Symptom | Fix |
|---|---|
| The `rea` skill lists no `rea` MCP | The panel started without `ARTEX_REA_URL`. Add the overlay and recreate `artex`; the seed runs at startup. |
| `rea` MCP shows a connection error | `docker compose -p rea ps`; the panel reaches `rea` over `rea-mcp`, so both containers must be on that network. |
| `open_binary` says the path is missing | The file is outside ARTEX's data directory, or the `/workspace` → `/app/data/tasks/$ARTEX_EXEC_TASK` translation was skipped. |
| Native analysis needs a provider | REA has no Ghidra/IDA/Hopper; use ARTEX's `ghidra_*` tools for that. |
| `docker network create rea-mcp` says it exists | Fine, both compose files only join it. |
