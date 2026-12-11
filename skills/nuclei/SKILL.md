---
name: nuclei
description: "Run authorized Nuclei scans through the locally mounted, basewarden-built nuclei-mcp server. Use for template-based vulnerability checks, technology/exposure detection, and reproducible evidence without fetching templates from the network."
---

# Nuclei (local MCP)

Use the `nuclei` MCP server (`mcp__nuclei__*`) for template-based scanning.

## Recorded task-scoped scans

For scans whose HTTP(S) traffic must be recorded and bound to the task, use the
`nuclei-task` MCP (`mcp__nuclei-task__*`) inside a task. The runner starts it in
the task network behind the task recording proxy; the target must be externally
routable and in the task scope. Private/internal targets are refused by the
task egress policy (`10/8`, `172.16/12`, `192.168/16`, etc.), so use the shared
`nuclei` MCP for local lab targets that intentionally bypass the task proxy.

## Before scanning

- Authorized targets are listed in `nuclei/scope.txt` (hostname, `*.wildcard`, or
  CIDR, one per line). The MCP server refuses every scan when that file is empty
  or when a target is not in scope. Do not work around the refusal.
- Templates are mounted read-only from the basewarden-built
  `nuclei-templates:basewarden` image; there is no online template update.

## Tools

- `mcp__nuclei__nuclei_scan` — `target` (one or several, or `@/scans/list.txt`), optional
  `tags`, `severity`, `templates`, `workflows`, `exclude_tags`, `rate_limit`
  (default 50), `timeout_seconds` (default 600). Findings go to
  `nuclei/scans/<run_id>.jsonl`; the reply gives counts, a deduplicated sample
  and the evidence path.
- `mcp__nuclei__nuclei_environment` — scope, Nuclei version, scanners and template count.
- `mcp__nuclei__nuclei_evidence` — `run_id` (the id `nuclei_scan` returned), optional
  `max_bytes` and `encoding` (`text` default, or `base64`). Use it to save the
  evidence into your run directory so the task carries its own copy and the finding
  cites a task-local path, not `/scans/...` inside the MCP container. For byte-exact
  evidence pass `encoding: "base64"`, Write the blob to `nuclei/<run_id>.jsonl.b64`,
  then `base64 -d nuclei/<run_id>.jsonl.b64 > nuclei/<run_id>.jsonl`: the text form
  can have JSON escapes normalised by whatever writes it (`\u003c` → `<`), which
  changes the file's digest.
- `mcp__nuclei__nuclei_templates_status` — mounted template tree and YAML count.
- `mcp__nuclei__nuclei_update_templates` — asks the authenticated host updater to refresh the local templates image/volume; it never downloads within the MCP. If the updater is not configured, it explains the host command.

## Templates refresh (offline)

Call `mcp__nuclei__nuclei_update_templates`. It posts to the authenticated host updater
(`nuclei/updater`, installed as `~/.local/bin/nuclei-updater` by launchd), which
runs the same script:

```sh
(cd ../nuclei && scripts/update-templates.sh)
```

That script fetches upstream into `poslogica/nuclei-templates`'s basewarden
branch, builds `nuclei-templates:basewarden` through basewarden, and recreates
the one-shot volume loader. It never calls `nuclei -update-templates`. If the
host updater is not running, run the script directly.

The one-shot `nuclei-templates` service copies the pinned image into the shared
`nuclei-templates-data` volume. `nuclei` and `nuclei-mcp` mount that volume
read-only. Do not run `nuclei -update-templates`; it would fetch from the
network and fails on the read-only mount.

## Evidence

Scan JSONL and `scans.log.jsonl` are under `nuclei/scans/` (host) and `/scans`
(in the MCP container). Cite the run id and evidence path in findings.
