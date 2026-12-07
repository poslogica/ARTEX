---
name: rea
description: "Reverse-engineer binaries and application packages (ELF, PE, Mach-O, APK, IPA, HAP, WASM, ZIP/JAR containers, JavaScript bundles) through the rea MCP server running on the host. Invoke when a task needs static analysis of a compiled or packaged target: embedded secrets, hardcoded endpoints, native library review, string and constant extraction, managed code structure, or deobfuscation."
mcps: rea
---

# rea: binary and application reverse engineering

The rea MCP server runs in its own container on the shared `rea-mcp` network, or on the host machine. Its tools are named `mcp__rea__<tool>`. After this skill loads, their names appear as deferred tools: fetch each tool's schema with SearchExtraTools (for example `select:mcp__rea__open_binary`, or keywords like `rea strings`), then invoke it with ExecuteExtraTool. Use the tool that directly answers the question; do not enumerate the whole catalog.

## Provider availability

This deployment's REA container ships the built-in readers, not Ghidra, IDA, Hopper or Kuna. `open_binary` still succeeds (headers, format, architecture), and the provider-free `inspect_*` tools work: `inspect_elf_dependencies`, `inspect_elf_notes`, `inspect_binary_hardening`, `inspect_binary_layout`, `inspect_macho`, `inspect_signature`, `inspect_artifact`, `inspect_apk_signature`, and the other format parsers.

Provider-backed tools — `search_strings`, `list_strings`, `search_procedures`, `binary_overview`, the `procedure_*`/decompile family and the native graph tools — return `provider_unavailable` here. Use ARTEX's `ghidra_*` tools for decompilation and function-level analysis, and `mcp__rea__binary_session` (detail `summary`) to see which tools are available and why. Do not retry a provider-backed tool after `provider_unavailable`.

## 1. File paths

rea opens files read-only and never modifies or executes them. Only files under the bind-mounted data directory are visible to it.

Rules:
- Save or download every target file inside your run directory, with a relative path such as `rea/` (your working directory is the run directory, and it sits under the bind-mounted data directory). Do not save to an absolute path outside the run directory: the Write tool refuses it. Files elsewhere in the container are invisible to rea.
- **REA container (default):** REA mounts the panel's data directory at `/app/data`, while your worker sees your run directory as `/workspace` (the host task directory). Your task id is in `ARTEX_EXEC_TASK`, so translate `/workspace/<path>` to `/app/data/tasks/$ARTEX_EXEC_TASK/<path>`. For example, `/workspace/rea/app.apk` becomes `/app/data/tasks/$ARTEX_EXEC_TASK/rea/app.apk` (run `echo "$ARTEX_EXEC_TASK"` if you need the literal id).
- **Host mode:** when REA runs on the host instead of its container, take the container path and replace the container data prefix with the host prefix of the same bind mount (check the compose file, or ask the operator when unknown).
- Verify the file exists on your side (ls) before opening it with rea.

## 2. Session lifecycle

1. `open_binary` with `path` (host path). For native binaries (ELF, PE, Mach-O) set `provider_id: "ghidra"`; if the error lists candidate provider ids, retry with one of them. Packages and bundles (APK, IPA, HAP, zip, JAR, wasm, JavaScript) need no provider.
2. Run the provider-free inspection tools for the target's format (`inspect_elf_dependencies`, `inspect_elf_notes`, `inspect_binary_hardening`, `inspect_macho`, `inspect_artifact`, ...). If you need strings, functions or decompilation, use ARTEX's `ghidra_*` tools: this REA container has no provider, so `search_strings`/`list_strings`/`binary_overview` answer `provider_unavailable`. Results are Evidence objects: they carry an evidence id, a normalized result, and a limitations section. Record anything task-relevant as facts and cite the evidence id in findings.
3. `close_binary` when done. One open target per session; close before opening another. Never leave a binary open at the end of a run.

## 3. What to use it for (authorized targets only)

- Client-side artifacts fetched from an in-scope target: mobile apps (APK, IPA, HAP), desktop binaries, Electron app archives, obfuscated JavaScript bundles, wasm modules.
- Embedded secrets and configuration: API keys, tokens, endpoints, debug flags, test accounts (`search_strings` with patterns like `key`, `token`, `secret`, `password`, `http`, base64 blobs).
- Fingerprinting: sha256 and component inventories identify the exact build and its third-party libraries.
- Deep dives: strings and constants, imports and exports, procedures, managed type graphs, native API usage.

## 4. Practical notes

- Prefer scoped queries (one string pattern, one procedure) over whole-binary deep passes; some analyses take minutes. If the server is configured with a short request timeout, budget accordingly.
- Large results are truncated to the session output limit with spill to disk; narrow the query instead of paging through huge output.
- If a call fails with `capability_unavailable`, read the message: it usually lists the exact candidate provider ids or the remediation to apply.
- rea reads files only; it never executes the target.
- rea cannot see container-only paths; do not try to open files outside the shared data mount.
