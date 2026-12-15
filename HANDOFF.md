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

## Create-task wizard (merged #100, deployed 2026-12-14)

✅ Merged `c2d2cc18` (#100), `cb2e99c4` (#101), `af168535` (#103) and `53524a3f`
(#105), rebuilt and rolled out each, verified live. Deployed panel:
`v0.7.1-1218-g53524a3f`, pinned `bw.2026-W51.53524a3f64c7` (`build` changes only the panel; it re-pins every image
at the new build identity, so the pins move even for unchanged layers).

### Deployment
- `basewarden -C ../ARTEX build` → 14 images, **11 changed** (the ISO week rolled
  to `2026-W51`, so bases python-3.12/golang/node-22/postgres-16 rebuilt too).
  Everything pinned `v0.7.1-1206-gc2d2cc18-bw.2026-W51.c2d2cc18d7b9`.
- `basewarden -C ../ARTEX rollout --yes --timeout 10m` → artex, artex-runner,
  egress-guard, postgres recreated, all healthy. `drift` → **No stale services**.
  (worker / egress-proxy are per-task containers: rebuilt, not part of drift.)
- `docker-compose.pinned.yml` regenerated; 6 image lines changed.

### Verified live on `127.0.0.1:8787`
| Check | Result |
| --- | --- |
| `POST /api/tasks/wizard` before the build | 405 (path matched `GET /api/tasks/{id}`) — the baseline that proved the route was new |
| check-only, thin goal | 200, `mode=check`, `goal_issues` = `too_short` + `no_target`, `targets`/`scope` `[]` |
| real draft, messy brief | 200, `mode=draft`, `attempts=1`, gate `ok`, `scope` = `subdomain=staging.acme-lab.test` (not widened), constraints deny+allow, 3 notes |
| slow-model honesty | **60s** for one draft (3,372 output tokens on the local 9B); a cold first call blew the old 120s budget and surfaced as "failed to resolve endpoint host" — see `llm_records` 8158/8159 |
| UI shipped | `/function/tasks` chunks `1amtr2r4-n0l9.js`, `1bmgdqij_bdpo.js` returned over HTTP contain `New task (AI assisted)` |

### Fix PR #101 (merged)
- `wizardTimeout` 120s → **180s** (two completions: a slow draft + one rewrite).
- A call the deadline killed is **not retried**: the next attempt dies on the
  cancelled context and its "failed to resolve endpoint host" describes nothing.
  The operator now gets "the model did not answer within 180s …". Logged
  server-side (`[wizard] draft attempt N failed: …`) — the error was invisible in
  the panel log before, and had to be reconstructed from `llm_records`.
- UI: the active profile has no display name when configured from the
  environment, so the model label printed `X · X`; `modelLabel()` prints it once.

### Deployed #109: goals reseed fired, planner reseed refused (correctly)

First rollout of `d2518dfb` logged:

```
[prompts] goals prompt: appended a new default version (negative branch for conditional goals, one-time)
[prompts] planner prompt was edited; not reseeding (add the operator-action rule by hand if wanted)
```

The goals prompt WAS the current code default (hash matched) so the reset only added
the negative branch. The planner prompt was **not** — and the guard refusing is the
guard working. Diffing the live body against the code default found it is an **older
revision**, not an operator edit:

- it still lists the **`asset_neighbors`** tool, which does not exist anywhere in the
  code (the planner has been told about a tool it cannot call);
- its discovery-quality gate points at `/app/skills/api-recon/wordlists/api.txt` where
  the current default says `/opt/wordlists/api.txt, or ./wordlists/api.txt locally`;
- it has the old single-sentence fact-provenance rule instead of the current three.

So `reseedPlannerPrompt`'s flag (`planner_prompt_compact_realistic_v2`) was consumed
before later edits to the default landed, and those edits never reached this DB.
**Follow-up #110 replaced "reset to the default" with an anchored patch, deployed
`32c70e8e` and confirmed:**

```
[prompts] planner prompt: patched in place (name the operator control, one-time)

planner v2  14,696 chars  note "operator-action rule (patched in place)"
            has "name the exact control" + "or by an operator waiver"   ✓
            stale sentence gone                                        ✓
            still keeps asset_neighbors and /app/skills/api-recon/...  ✓  (no reset)
goals   v2  has the negative-branch rule                                ✓
```

The patch was designed as
(`agent.PatchPlannerOperatorAction`): it rewrites only the completion sentence and
inserts the "name the exact control" rule, preserving every other line, and refuses
when the anchor is gone. A wholesale reset would have changed a dozen unrelated rules
at once, including the wordlist path, which is not mine to decide.

### Stale planner prompt reset (#112)

The remaining staleness is now reset rather than patched, because a full diff of the
live body against the default showed it is **missing rules outright**, not just wording:

- it names **`asset_neighbors`**, a tool that exists nowhere in the code;
- it is **missing** the "Scoped negative facts (observation_scope / scope_warning)"
  rule — that a negative only rules out the exact (host, path, method, actor) tuple, so
  an unscoped negative leaves the surface open. That is the over-closing failure class
  behind a task that stops early;
- it is **missing** the `tool_output` / `operator_input` provenance wording the
  `prove_goal` gate actually enforces;
- its wordlist path is the api-recon skill's own 1.7 KB list where the default names the
  10 KB staged `/opt/wordlists/api.txt` (both verified present in `artex-worker`).

Classification is the `asset_neighbors` marker: definitive, since the tool does not
exist anywhere, so a body naming it is stale and never customised. Anything else is
left alone, and the reset keeps the operator-action rule (#110) because the current
default carries it.

### Clean-target dead end (task #48) — diagnosis and fix

The operator reported task #48 "everything done but the status shows running". It was
not stuck: 298 LLM calls / 14.5M input tokens over 53 min, coverage 13/13, 11/11
intents done, 26 facts, **0 findings**, and its close-out fact #1359 said every
tested class came back negative. The single goal was *"For every confirmed
vulnerability on www.callumgarland.com, deliver reproducible end-to-end PoC
evidence"* — with zero findings there is nothing to bind evidence to, so
`prove_goal` cannot be called and the goal stayed open. The planner sat in
`waiting`, re-checking every heartbeat, saying "revisit when the operator accepts
closure".

**Closed the documented way:** `PATCH /api/tasks/48/goals/1323
{"state":"abandoned","reason":…}` (the goal waiver). `WaiveGoal` counts an
abandoned goal as settled, so the task revived itself from the pause, re-judged
completion and reached `status=done` with `completed_at` set — one call, with the
waiver reason and `waived_by` on the goal. So the capability the operator needed
already existed (backend + `api.ts` + the Overview → Goal management button); what
was missing was anyone saying so.

**Two real defects behind that:**

1. The planner prompt stated *"completion is driven solely by individual prove_goal
   calls; there is no other one-click finish"* — **false**, an operator waiver
   settles a goal too. Corrected, and a rule added: when completion depends on a
   human decision, name the exact control ("waive goal #N in Overview → Goal
   management to accept closure", "enable the platform DNSLog, then resume"). A
   blocked task that only says "waiting for the operator" leaves them guessing.
2. The decomposer produced a goal that quantifies over findings with no negative
   branch, so a clean target can never satisfy it. The goals prompt now requires
   the branch: *"…or establish with the recorded test results that none exist"* —
   which a properly-provenanced negative fact can prove, so the task can finish
   without an operator waiver.

Both reseeds are **guarded by the previous body's SHA-256**
(`promptUnchangedByHash`): only a prompt nobody edited is replaced, so a customised
goals/planner prompt is left alone (the planner body is ~10 KB, so the guard stores
a hash rather than a duplicate const).

### Wizard brief + one-host-one-scope (#107, deployed `7717045d`)

**Re-ran the task #46 brief on the deployed build** (`deepseek-flash`, 1 attempt,
gate ok, no warnings) and created one task from the draft to watch the decomposer,
then paused and deleted it (task 47; scope row and goal node read first):

| | task #46 (before) | re-run (after) |
| --- | --- | --- |
| description | 765 chars, "The operator asked… The operator gave no list of forbidden operations…" | **446 chars**, addressed to the workers: "Target: … begin unauthenticated and work outward… Cover a wide range of vulnerability classes rather than hunting one class" |
| goal | 241 chars, "deepest practical compromise" | **215 chars**, bounded: "…return the evidence verbatim from the live target: an authenticated session, or data the application does not serve to unauthenticated visitors" |
| scope registered | `subdomain` + `root_domain` for one host | **one row**: `root_domain pentest-ground.com` |
| decomposed goals | 1 | 1 |

No operator narration, no inventory of absences, and the one "absence" that
remained ("No credentials were supplied, so begin unauthenticated") is a fact that
changes what a worker does — which is the distinction the prompt now draws.

**Nuance worth knowing:** an apex target now registers `root_domain`, which the
platform's convention treats as "the domain including subdomains". That was already
the documented rule before this change (the old duplicate happened to leave a
narrower `subdomain` row first), so nothing widened beyond spec — but an operator
who wants the apex only should say "only this host, no subdomains".


Task #46 (the operator's own use of the wizard, `pentest-ground.com:9000`) exposed
two defects, both fixed here:

- **The description narrated the operator.** With a thin brief the model padded it:
  "The operator asked for… The operator states they hold permission… The operator
  gave no list of forbidden operations, no rate limits and no maintenance window…".
  ~40% was an inventory of what was NOT said, and one line ("gave no list of
  forbidden operations") reads like permission. The wizard prompt now asks for a
  working brief addressed to the agents, forbids narrating the operator, forbids
  listing absences (raise a genuinely missing authorization once in `notes`
  instead), and says two or three sentences is usually right.
- **The task registered one host twice**: `subdomain pentest-ground.com` +
  `root_domain pentest-ground.com`. Coverage was unaffected (two rows, one asset in
  the ledger) but the pair contradicts itself about whether subdomains are in scope.
  `goalsScopeTail` now branches on the **shape of the hostname** (≥3 labels →
  subdomain, exactly 2 → root_domain) instead of on whether the target was written
  as a URL, and says "register exactly ONE entry per target host". Backstop:
  `AddAgentScope` keeps the first row when an agent adds the same host under the
  other domain kind and reports `reused: true` (operator API unchanged).

The backstop nearly broke a deliberate design decision: `TaskAdversarial…` /
`TestAdversarialBenchScopeExpansionErrorMarkedPG` renames `companies` to make the
scope read fail and asserts the add still **succeeds**, marked `expanded`. The first
version of the dedupe propagated that error and refused the add. It now ignores the
read error and falls through — the duplicate guard is a backstop, never a
precondition on the write.

### spawn_task parity (#103, deployed `af168535`)

The chat path now matches the web form: `spawn_task` takes an optional `name`
(empty = derived from the description, ≤80 runes at a word boundary) and runs
`goalGateIssues` before anything is created, refusing with the gate's own
instruction-shaped message so the model can rewrite and retry. Turbo stays `true`,
now documented in the tool description instead of implicit.

**Two silent-failure handoffs verified live in the deployed panel** — both would
have left the change dead without a log line:

- `tools.schema->properties->name` for `spawn_task` is now `object` (was absent:
  `SeedTool` is first-insert-only, so the `tool_schema_refresh_v9_*` flag bump is
  what pushes a new param to an existing DB). Log:
  `[tools] refreshed orchestration/platform tool schemas to code defaults (one-time)`.
- `agent_prompts` for `auto` is now **version 2** (2,648 chars, contains the name
  and dispatchable-goal rules); version 1 (2,058) stays in history. The reseed
  guard matched v1 as unmodified, so it replaced it — had the operator edited the
  prompt it would have logged "auto prompt was edited; not reseeding" and left it.
  Log: `[prompts] auto prompt: appended a new default version (task name +
  dispatchable goal rules, one-time)`.

**Model-level verification: done on the cloud profile (deepseek-flash).** It was
first blocked on the local oMLX — worth keeping as an operational fact:

```
oMLX prefill memory guard rejected this prompt: Prefill would require ~101.59 GB peak
(current 99.64 GB + KV+SDPA 1.95 GB) but the prefill limit is 101.34 GB
(dynamic ceiling 104.47 GB - safety margin 3.13 GB)
```

oMLX held 99.64 GB of its 125.44 GB cap, so Auto's tool-schema-rich prompt was
~0.25 GB over the guard while a wizard draft succeeded on the same box in the same
minute. The parity change's own delta is ~150 tokens ≈ 0.0005 GB, so that rejection
was pre-existing for Auto on the local model, not a regression. After the operator
switched the active profile to `deepseek-flash` (cloud), three real Auto turns
verified the behaviour end to end:

1. **Target-bearing brief** ("dispatch a task to check http://127.0.0.1:9/v1 …"):
   `spawn_task` was called with `name` = "127.0.0.1:9/v1 - unauth data exposure"
   (unprompted — the new param), a 203-char goal naming the target and stating the
   deliverable, and `seed_first_intent: true`. The task row was **named**; before
   this change it would have been empty (cf. tasks 39/40).
2. **Target-less brief** ("summarise the notes I'll paste later"): the model's
   thinking cites the rule verbatim — "for a genuinely target-less analysis task
   include the literal marker [targetless]" — and it wrote `[targetless]`
   proactively, so the gate never fired.
3. **Forced refusal** (goal text `audit the site` verbatim): the gate refused, the
   model read the message and reported it back ("Submitted exactly as given — and
   the platform rejected it:", then offered a rewrite). It did not stall, and no
   task was created. Residual risk closed.

Cosmetic finding, fixed in #105 and **confirmed live on `v0.7.1-1218-g53524a3f`**:
the refusal glue rendered as "… analysis tasks Rewrite the goal and call spawn_task
again." because the gate messages ended without punctuation. Both messages now end
with a full stop, and `TestGoalGateMessagesAreCompleteSentences` pins that
invariant. Verified through all three paths — HTTP 400 body
(`…analysis tasks.`), the wizard's `goal_issues[].message` (both messages), and a
forced `spawn_task` refusal in an Auto turn, which the model received as
"…analysis tasks. Rewrite the goal and call spawn_task again."

The cloud profile also changes the wizard's cost profile: a draft took **3.0 s**
against 37-60 s on the local 9B, with the same discipline (target verbatim, scope
not widened, constraints captured).

Both test tasks (44, 45) and the throwaway conversation were deleted afterwards;
the task table is back to 5 rows.

Re-verified after the #101 rollout (`v0.7.1-1209-gcb2e99c4`): check-only still
returns `too_short`+`no_target` for a thin goal; a fresh brief drafted in **37s**,
`attempts=1`, gate `ok`, scope `subdomain=api.acme-lab.test`, three constraint
items, no warnings. Two differing drafts from the same model show the variance to
expect: it copies the target verbatim and never widens the scope, but how it
phrases the deliverable (and how many constraint entries it splits out) is not
stable.

### Why it exists
Every rule that decides whether a task is dispatchable was checked only *after*
the operator filled the whole drawer — `goalGateCheck` on `POST /api/tasks`,
round-0 decomposition after the task row commits, and the asset scope (coverage
denominator) derived from the goal text at that moment.

### Design as merged
- **Two ways in**: the `New task` button is a menu — `New task` (plain form) and
  `New task (AI assisted)`.
- **Endpoint**: `POST /api/tasks/wizard`, authenticated, **takes no profile id**
  (uses the active profile), writes nothing. `{intent, name, description, goal,
  check_only}` → `{mode, draft?, checks, warnings, attempts?, model?, usage?}`.
- **Deterministic layer** (no LLM): `goalGateIssues` (gate refactored to report
  every issue, same messages), `wizardTargets` (whole-host matching — the gate's
  `goalDomainRE` truncates `app.example.com` to `app.example`; file-ish TLDs
  filtered), `wizardScopeFromText` (minimal scope; CIDR not also one IP).
- **LLM layer**: `agent.DraftTaskBrief`, one non-streaming completion via
  `renderSystem("task_wizard", …)`; a draft whose goal fails the gate is retried
  once with the gate's messages + the rejected goal; `checks` always describe the
  DRAFT.
- **Sanitising**: `[targetless]` stripped when the text names a target; a host the
  operator never wrote is reported, not trusted.
- **UI**: report panel with gate verdict, target, scope, decomposition,
  constraints, warnings, model + tokens. Editing the goal/description clears the
  report so a stale pass is never shown as current.
- Deliberately untouched: `spawn_task` (chat path) still has **no `name`** and
  still **skips `goalGateCheck`** — verified in the DB (`spawn_task | ["auto"]`).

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
