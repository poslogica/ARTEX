# ARTEX handoff

## Objective

Run the whole ARTEX stack locally from basewarden-built images (`*:basewarden`
work tags), on `hardened-runtime`, with our hardening **and** the upstream
improvements, proven rather than assumed.

## Status

✅ Stack runs on `hardened-runtime` (`e26e1e2f`, PR #87) with the 290-commit
upstream sync (traffic capture, deny rules, storage/workspace hardening,
sandbox reaping, scope-approval grants, web query layer, i18n). ✅ panel +
runner healthy, deny rules, capture mode, recorder lifecycle, backup/restore,
and (2026-12-13) **MCP tool calls with exchange recording** all verified.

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
| MCP scan | `nuclei_scan` -> `exit 0`, 76.6s, **8 findings** (nginx-version, php-detect, tech-detect, waf-detect); evidence `data/tasks/34/.nuclei-scans/20261212T222805Z-76a391.jsonl` (the failed pre-fix run is the 0-byte `...-071f31.jsonl` beside it) |
| exchange recording | 1,324 exchanges in `data/mcp-recorder/34/ingest.jsonl` (2.3 MB) with request/response bodies; panel `/api/traffic` ingests them (5,074 rows) |
| backup + restore | age round-trip; scratch restore `llm_profiles=3 tasks=6 findings=35 llm_records=2238` |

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

## Next steps

1. Merge poslogica/nuclei#5 and poslogica/ARTEX#88. `artex-mcp-nuclei:basewarden`
   is already rebuilt from the branch and pinned
   (`artex-mcp-nuclei:basewarden-v0.7.1-1109-g7a4bb324-bw.2026-12-11T135210.7a4bb3240a2b`);
   after the merge, rebuild from `hardened-runtime` and re-run the scan once, then
   rebuild `nuclei-mcp:basewarden` so the server-side fix is in the image too.
2. A launchd schedule for `scripts/backup.sh --encrypt --keep 3` and an off-host
   copy of `backups/*.age` (safe: the dumps are encrypted). Deferred by the user.
3. UI-only checks not yet done: workspace editor save, scope-approval banner for
   a duplicate ip/cidr grant.
4. firecrawl `rabbitmq`/`foundationdb` images: forks exist, builds not started.
