

## Upstream sync 2026-12-13 (WIP, not on hardened-runtime)

- 290 upstream commits, +39,461/-5,334, 469 files. Themes: traffic capture + deny
  rules, storage/workspace hardening, sandbox reaping, logs/traffic performance,
  scope-approval coverage grants, web query layer, i18n, release/CI.
- Branch `upstream/sync-2026-12-13` (local, not pushed): 19 conflicted files all
  resolved; `go build ./...` and `go vet ./...` pass. `sandbox/extra_binds.go` was
  lost in the merge and restored from origin/main; `workerExtraBinds` wired into the
  worker spec after our workspace/recorder-CA binds.
- NOT landable yet: 3 sandbox tests fail
  (TestBuildExtraBindPolicyRefusesSymlinkResolvedArtexDir,
  TestMCPRouteKeepsTheTaskDenyRules,
  TestEnsureTaskConcurrentMCPWorkspaceSymlinkCannotRedirectExtraBind) and
  golangci-lint reports 18 issues (errcheck 5, staticcheck 13).
- `hardened-runtime` untouched at 807c9474; nothing pushed or deployed.

## Future enhancement — backups and restore rehearsal (2026-12-13)

Today ARTEX has **no backups**: one Postgres volume (`artex_pgdata`) plus the
`data/` bind mount hold everything (tasks, findings, evidence, `llm_records`,
sealed LLM keys). `scripts/backup.sh` is hardened in PR #85 (700 dir / 600 files,
`--encrypt` via age or gpg, rotation of 14, prune covers `.age`/`.gpg`), but no
routine uses it yet.

Decisions still open:
1. A **real age keypair** for backups (private key off this machine); recipient via
   `ARTEX_BACKUP_RECIPIENT` or `--recipient`.
2. A **schedule** (launchd daily) so it is not a manual ritual.
3. An **off-host copy** of `backups/*.age` (rsync/rclone to another disk or object
   store) — safe because the dumps are encrypted.
4. A **restore rehearsal** into a scratch database: an untested backup is not a backup.

Keep `keys/secret.key` (the KEK) and the age private key separate from the dumps:
the dump holds sealed LLM keys and `llm_records` bodies (177 MB here).

### Backups now exist and restore (2026-12-13)

- First real encrypted backup: `backups/artex-db-*.sql.gz.age` (age recipient from
  `~/.config/artex/backup-age.key`, 600). `--encrypt --keep 3` works.
- **Restore rehearsal passes**: decrypt -> psql into a scratch database ->
  `llm_profiles=3 tasks=6 findings=35 llm_records=2238`, scratch db dropped.
- Before that, restore failed with `unrecognized parameter "pg_attver"`: 2252 columns
  carried an unknown column option `pg_attver=<n>` (left by an older/newer server),
  and pg_dump emitted `ALTER TABLE ... SET (pg_attver=...)`, which PostgreSQL 16
  rejects. Fixed by stripping that element from `pg_attribute.attoptions`; the
  original mapping is saved at `~/.config/artex/pg_attver_map.txt` (600) for
  reverting. No other attoptions existed on those columns.
- Still open: a launchd schedule and an off-host copy of `backups/*.age`.
