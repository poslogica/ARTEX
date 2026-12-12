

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
