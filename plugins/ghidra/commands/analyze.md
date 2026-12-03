---
name: ghidra-analyze
description: Analyze a binary file with the Ghidra MCP 2026-07-28 server
allowed-tools:
  - mcp__ghidra_ghidra-mcp__analyze_binary
  - mcp__ghidra_ghidra-mcp__inspect_program
  - mcp__ghidra_ghidra-mcp__search_binary
---

# Ghidra Binary Analysis

Analyze the specified binary file using the Ghidra MCP `2026-07-28` server.

## Arguments

- `binary_path` (required): Path to the binary file to analyze
- `analysis_mode` (optional): `default` or `minimal`

## Process

1. Call `analyze_binary(binary_path=..., analysis_mode=...)` to obtain the stateless `program_id` (`<project>/<program>`) plus `dumps_dir`, `findings_dir`, and `findings_index` (stored under `CLAUDE_PLUGIN_DATA` or the system temp dir).
2. Use `inspect_program` with `view="memory_map"` and `view="symbols"` (`symbol_type="imports"`, `limit=40`) to check sections (flagging any RWX blocks) and external dependencies.
3. Use `inspect_program(view="functions", detail="compact", limit=30)` and `search_binary(mode="strings", limit=30)` to surface notable functions and strings without flooding context.
4. Keep any follow-up analysis notes under `findings_dir` split into the compact `index.md` plus per-topic files under `topics/<topic>.md` rather than a single monolithic findings file.

## Output

Report:
- `program_id`, format, architecture, compiler, and image base
- `dumps_dir` and `findings_index` paths
- Function count and memory section permissions
- Notable entry points / imports / strings
- Next steps (`/ghidra-decompile <target> <program_id>`, `trace_references`, or `inspect_code`)
