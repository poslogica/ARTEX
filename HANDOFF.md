# ARTEX handoff

## Objective

Run the whole ARTEX stack locally from basewarden-built images (`*:basewarden`
work tags), on `hardened-runtime`, with our hardening **and** the upstream
improvements, proven rather than assumed.

## Status

✅ Stack runs on `hardened-runtime` at **`a5df07c6`** (PR #87 upstream sync,
#88 MCP template root, #90 scope-row id, #92 web scope-grant key), 13 images
rebuilt and pinned `v0.7.1-1123-ga5df07c6`, `rollout` recreated the panel on
that build (the UI is compiled into the image), `drift` reports no stale
services. ✅ panel + runner healthy, deny rules,
capture mode, recorder lifecycle, backup/restore, **MCP tool calls with
exchange recording** and the **scope add/duplicate path** all verified on the
merged, rebuilt images.

## Create-task wizard (2026-12-14, branch `basewarden/task-wizard-assistant`)

🔄 Built, tested locally, **not merged and not deployed**. The panel image bakes
the UI, so after the merge it needs a rebuild + rollout like any web change.

- **Why**: every rule that decides whether a task is dispatchable was checked
  only *after* the operator filled the whole drawer — `goalGateCheck` on
  `POST /api/tasks`, round-0 decomposition after the task row commits, and the
  asset scope (coverage denominator) derived from the goal text at that moment.
- **Two ways in**: the `New task` button is now a menu with `New task` (plain
  form) and `New task (AI assisted)`.
- **Endpoint**: `POST /api/tasks/wizard` (`server/task_wizard.go`), authenticated,
  **uses the ACTIVE LLM profile and takes no profile id**. Body
  `{intent, name, description, goal, check_only}`. Returns
  `{mode, draft?, checks, warnings, attempts?, model?, usage?}`. Writes nothing.
- **Deterministic layer** (always, no LLM): structured goal-gate issues
  (`goalGateIssues`, the gate refactored in `server/goal_gate.go` — same messages),
  the hosts the text names (`wizardTargets`, whole-host matching + file-extension
  filter), and the asset scope the decomposer would register
  (`wizardScopeFromText`, minimal-scope: full hostname, bare domain = root_domain,
  IP/CIDR, a CIDR is not also recorded as one IP).
- **LLM layer**: `agent.DraftTaskBrief` — one non-streaming completion
  (`renderSystem("task_wizard", …)`, editable later via a DB prompt row) returning
  `{name, description, goal, goals[], constraints[], notes[]}`. Its goal is then
  run back through `goalGateIssues`; a failing draft is retried ONCE with the
  gate's own messages plus the rejected goal. Transport errors also get one retry.
- **Sanitising** (`wizardSanitizeDraft`): a `[targetless]` marker on a task whose
  operator text names a target is removed (it switches off the gate, target
  fingerprinting and scope); a host that appears nowhere in the operator text is
  reported as a warning, never silently kept.
- **UI**: assisted drawer = plain-language brief + `Draft name, description and
  goal` / `Check only`, then the report (gate verdict, target, scope, decomposition,
  recognized constraints, warnings, model + tokens). The draft is applied into the
  ordinary editable fields; **editing the goal or description clears the report**
  (`formFieldChanged`) so a stale pass is never shown as current. Nothing is
  created until the operator presses Create.
- i18n: 19 new keys × fr/pt-BR/tr/vi/zh-CN, appended per file (the dictionaries are
  not in plain code-point order — re-sorting one rewrites 1,500 lines).
- Local gates: `go test ./server/ ./agent/` ok (server 95.9s), `go vet ./...` clean,
  `golangci-lint run ./server/... ./agent/...` 0 issues, `tsc --noEmit` clean,
  `biome check` exit 0, `test:reducers` 199/199, `test:i18n` 11/11, `build:static` ok.
- Deliberately **not** touched: `spawn_task` (chat path) still has no `name`
  parameter and still skips `goalGateCheck`; that parity change is a separate
  decision.

## What changed

- `mcp-profiles.json`: `nuclei-task` now exports
  `NUCLEI_TEMPLATES_DIR=/opt/nuclei-templates` as well as `NUCLEI_MCP_*`.
- `Dockerfile.mcp-nuclei`: same variable baked into the image `ENV`.
- `scripts/backup.sh`: 700 dir / 600 archives, `--encrypt` (age, gpg fallback,
  hard error if neither), prune covers `.age`/`.gpg`.
- `Dockerfile.worker`: `curl` in the build stage (runtime already had it).
- `docker-compose.yml` / `docker-compose.hardened.yml`: `:basewarden*` tags,
  egress ipam, capture-net, `ARTEX_CAPTURE_UPSTREAM`, runner token,
  `./keys`, `./mcp-profiles.json:/etc/artex/mcp-profiles.json:ro`.
- `docker-compose.hardened.yml` mounts the profiles file read-only, so a change
  needs `docker compose up -d --force-recreate artex-runner` (profiles load at
  startup).

## Verification log (local, `https://pentest-ground.com:4280`)

| Claim | Evidence |
| --- | --- |
| panel + runner healthy | `GET /api/health` -> `{"ok":true}`, `/v1/health` 401 without token |
| deny rules | allowed host 200; `example.com` -> 502/000, rule in `ARTEX_DENY_RULES` |
| capture mode | worker mounts `data/egress-audit/_capture-ca/<task>/ca.pem`, `ARTEX_CAPTURE_UPSTREAM=artex:8788` |
| recorder lifecycle | CA + store per task, `data/mcp-recorder/<task>/{_ca,_index,ingest.jsonl}` |
| MCP `list`/`call` | `POST /v1/tasks/{id}/mcp` -> 200; names must be `mcp__<profile>__<tool>`, methods only `list`/`call` |
| MCP scan (pre-merge) | `nuclei_scan` -> `exit 0`, 76.6s, **8 findings**; evidence `data/tasks/34/.nuclei-scans/20261212T222805Z-76a391.jsonl` (the failed pre-fix run is the 0-byte `...-071f31.jsonl` beside it) |
| MCP scan (post-merge, rebuilt images) | same call -> `exit 0`, 101.2s, **8 findings**; `...-225200Z-2371ce.jsonl`; journal grew to **2,675 exchanges / 4.6 MB**, panel Traffic 5,074 -> **6,425** rows |
| exchange recording | `data/mcp-recorder/34/ingest.jsonl` with request/response bodies; panel `/api/traffic` ingests it |
| backup + restore | age round-trip; scratch restore `llm_profiles=3 tasks=6 findings=35 llm_records=2238` |
| workspace editor save | `POST /api/workspace/write` -> file on the host under `data/` -> `GET /api/workspace/read` matches -> delete removes it |
| full Go suite | `TMPDIR=/tmp go test ./... -count=1` -> 33 packages ok on the merged tree |
| web suite | all 21 `test:*` scripts pass after `npm ci` (the sync added `@tanstack/react-query`, so a stale `node_modules` failed `test:query`), `npm run build` compiles, biome check clean |
| UI smoke (headless) | `scripts/ui-smoke.mjs` in the panel image: logs in, opens task 34, renders the scope banner with the seeded pending `198.51.100.69/32`, Approve clears it and the row becomes `approved_by_operator`; an approved `cidr` twin hides a pending `ip` twin (no banner). Screenshots `data/ui-smoke/*.png` |
| scope add / duplicate | the same ip posted twice yields one row and both adds return the stored id (597 on the merged build, was 0 before #90). The banner itself is still unrendered |

## Facts that cost time

- `nuclei_scan` without templates runs `nuclei -as`, which **always** resolves
  nuclei's default template dir under `$HOME` in addition to `-t`, and dies when
  it is missing: `[FTL] ... could not find file: open /home/exec/.local/share/nuclei/nuclei-templates`.
  The MCP container has `HOME` on an empty tmpfs, so every automatic scan failed
  in 0.2 s. Fix: `NUCLEI_TEMPLATES_DIR` (profile env now; nuclei PR #5 also sets
  it from `scanDir` so any deployment works).
- MCP requests are strict JSON (`DisallowUnknownFields`): methods are `list` and
  `call`, tool names carry the profile prefix, and a stdio server with no
  administrator profile in `mcp-profiles.json` is rejected with
  `stdio MCP "<name>" has no administrator runtime profile`.
- Runner profiles come from `ARTEX_MCP_PROFILES_FILE` in the runner, never the
  panel DB. A panel `mcp_servers` row can look correct while the runner has no
  such profile.
- Restore from an older/newer server fails with `unrecognized parameter
  "pg_attver"`: 2,252 columns carried `attoptions {pg_attver=<n>}`. Strip that
  element from `pg_attribute.attoptions` before restoring; the original mapping
  is in `~/.config/artex/pg_attver_map.txt` (600).
- Credentials never go in argv or logs: panel login lives in
  `~/.config/artex/test.env` (600). Login -> token in a 600 file -> `curl -K`, or
  call the API from inside `artex-artex-1` with its own `ARTEX_RUNNER_TOKEN`.
- Reaching the runner from the host: exec into `artex-artex-1` and use python3
  urllib against `http://artex-runner:8789` (the panel's token is in its env).
- Panel login is **password-only**: the username input is `readonly` and prefilled
  (`value="ARTEX"`), and the form needs the Terms checkbox before Sign in.
  `scripts/ui-smoke.mjs` drives it headlessly from inside the panel image
  (Playwright + `/usr/bin/chromium`, `--user 0:0` so it can read the 600 creds
  file, `--network artex_default`), and its only console noise is a benign
  `Cross-Origin-Opener-Policy ignored` warning on the http origin.
- The `db` test suite skips without `ARTEX_PG_*`, so a green `go test ./db/` can
  hide an untested query. To actually run it, forward Postgres to loopback
  (`docker run --rm -d --name pg-fwd --network artex_default -p
  127.0.0.1:55432:5432 alpine/socat tcp-listen:5432,fork,reuseaddr
  tcp:artex-postgres-1:5432`), then export `ARTEX_PG_HOST=127.0.0.1`,
  `ARTEX_PG_PORT=55432`, `ARTEX_PG_USER/PASSWORD` from `./.env` and a scratch
  `ARTEX_PG_DBNAME`; drop that database afterwards.

## Next steps

1. ~~Merge poslogica/nuclei#5 and poslogica/ARTEX#88, rebuild, re-run the scan.~~
   Done: `nuclei-mcp` built from the merged `basewarden/onboarding`
   (`v3.11.1-1100-gd11c85dc1`), `artex-mcp-nuclei:basewarden` rebuilt on it with
   the merged ARTEX tree, 12 images rebuilt at `f0f474bf`, rollout clean, scan
   re-verified. The server-side fix is in the image: `strings /usr/local/bin/nuclei-mcp`
   carries `NUCLEI_TEMPLATES_DIR`.
2. A launchd schedule for `scripts/backup.sh --encrypt --keep 3` and an off-host
   copy of `backups/*.age` (safe: the dumps are encrypted). Deferred by the user.
3. ~~UI-only checks.~~ Done headlessly: the workspace save path, the scope
   banner rendering and approval, and the ip/cidr duplicate case all ran in
   Chromium against the deployed panel (`scripts/ui-smoke.mjs`).
4. firecrawl `rabbitmq`/`foundationdb` images: forks exist, builds not started.
