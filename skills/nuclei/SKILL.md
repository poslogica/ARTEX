---
name: nuclei
description: "Run authorized Nuclei scans through the locally mounted, basewarden-built nuclei-mcp server. Use for template-based vulnerability checks, technology/exposure detection, and reproducible evidence without fetching templates from the network."
mcps: nuclei
---

# Nuclei (local MCP)

Use the `nuclei` MCP server (`mcp__nuclei__*`) for template-based scanning.

## Before scanning

- Authorized targets are listed in `nuclei/scope.txt` (hostname, `*.wildcard`, or
  CIDR, one per line). The MCP server refuses every scan when that file is empty
  or when a target is not in scope. Do not work around the refusal.
- Templates are mounted read-only from the basewarden-built
  `nuclei-templates:basewarden` image; there is no online template update.

## Tools

- `nuclei_scan` — `target` (one or several, or `@/scans/list.txt`), optional
  `tags`, `severity`, `templates`, `workflows`, `exclude_tags`, `rate_limit`
  (default 50), `timeout_seconds` (default 600). Findings go to
  `nuclei/scans/<run_id>.jsonl`; the reply gives counts, a deduplicated sample
  and the evidence path.
- `nuclei_environment` — scope, Nuclei version, scanners and template count.
- `nuclei_templates_status` — mounted template tree and YAML count.
- `nuclei_update_templates` — explains the offline refresh; it never downloads.

## Templates refresh (operator, offline)

```sh
(cd ../nuclei && scripts/update-templates.sh)
```

That script fetches upstream into `poslogica/nuclei-templates`'s basewarden
branch, builds `nuclei-templates:basewarden` through basewarden, and recreates
the one-shot volume loader. It never calls `nuclei -update-templates`.

The one-shot `nuclei-templates` service copies the pinned image into the shared
`nuclei-templates-data` volume. `nuclei` and `nuclei-mcp` mount that volume
read-only. Do not run `nuclei -update-templates`; it would fetch from the
network and fails on the read-only mount.

## Evidence

Scan JSONL and `scans.log.jsonl` are under `nuclei/scans/` (host) and `/scans`
(in the MCP container). Cite the run id and evidence path in findings.
