---
name: ghidra-decompile
description: Decompile a function to C pseudocode, disassembly, or CFG using Ghidra MCP 2026-07-28
allowed-tools:
  - Read
  - Grep
  - mcp__ghidra_ghidra-mcp__inspect_code
  - mcp__ghidra_ghidra-mcp__inspect_program
  - mcp__ghidra_ghidra-mcp__trace_references
---

# Ghidra Function Decompilation

Decompile a function to C pseudocode (and optionally view disassembly, CFG, and references).

## Arguments

- `target` (required): Function name or hex address (e.g. `main` or `0x401000`)
- `program_id` (required): Stateless handle `<project>/<program>` from `analyze_binary` (or discover via `inspect_program(view="projects")`)
- `view` (optional): `decompile` (default), `disassembly`, `cfg`, or `all`
- `output_mode` (optional): `auto` (default; spills large outputs to disk in the plugin data/temp dir), `file` (always write dump to disk), or `inline`

## Process

1. Call `inspect_code(program_id=..., target=..., view=..., output_mode=...)`. Prefer `output_mode="file"` (or default `auto` spill) for disassembly or large functions so full dumps stay on disk under `dumps_dir`.
2. When `inspect_code` spills output to `dump_path`, use `Grep` and targeted `Read(offset, limit)` slices on `dump_path` instead of dumping the full file into context.
3. If the function is not found, search with `inspect_program(view="functions", program_id=..., filter=..., limit=25)`.
4. Optionally call `trace_references(program_id=..., target=..., mode="both", depth=1)` to inspect callers, callees, and data xrefs.

## Output

Display the signature, concise decompiled/grepped evidence (plus `dump_path` if spilled to disk), local variables, and call context.
