---
name: ghidra-scripting
title: Ghidra Scripting
description: Write and run Jython or PyGhidra scripts using GhidraScript, FlatProgramAPI, DecompInterface, and headless automation when custom analysis exceeds built-in MCP tools.
version: 2.0.0
tags: [ghidra, scripting, jython, pyghidra, headless]
---

# Ghidra Scripting

Use this skill when writing custom Ghidra scripts (Jython or PyGhidra) or headless automation passes.

## MCP Tools First, Scripts for Custom Passes

Prefer the built-in Ghidra MCP 2026-07-28 tools and resources for standard reverse engineering:

- **Program & metadata**: `analyze_binary`, `inspect_program` (`projects`, `functions`, `symbols`, `classes`, `memory_map`), and resources like `ghidra://{project}/{program}/overview`, `/memory-map`, `/symbols/{type}`.
- **Code & graph analysis**: `inspect_code` (`decompile`, `disassembly`, `cfg`, `all`), `trace_references` (`xrefs`, `call_graph`, `both`), `search_binary` (`strings`, `bytes`, `data`).
- **Mutation & execution**: `annotate_program` (batched `rename_symbol`, `add_comment`, `set_function_signature`), `patch_bytes`, `emulate_function`.

Write a Ghidra script when you need bulk custom passes (for example, decrypting hundreds of strings in-place, custom struct/vtable recovery, P-code AST slicing, or batch analysis across many binaries).

For full API signatures and copy-paste snippets (FlatProgramAPI, `DecompInterface`, P-code AST, `EmulatorHelper`, transactions), read [references/api-cheatsheet.md](references/api-cheatsheet.md).

## Script Runtimes

| Runtime | Header Tag | Python Version | Java Access |
|---------|------------|----------------|-------------|
| Jython | `# @runtime Jython` | 2.7 | Explicit getters: `program.getName()` |
| PyGhidra | `# @runtime PyGhidra` | 3.x | Property sugar: `program.name` |

Default to `# @runtime Jython` when targeting `analyzeHeadless` without a PyGhidra environment.

## Headless-Ready Script Template

```python
# Custom Analysis Pass
# @category Analysis
# @runtime Jython

import json

def output_json(payload):
    print("===JSON_START===")
    print(json.dumps(payload))
    print("===JSON_END===")

def run():
    program = currentProgram
    if program is None:
        output_json({"status": "error", "error": "No program loaded"})
        return

    args = getScriptArgs()
    target = args[0] if args else None

    fm = program.getFunctionManager()
    matches = []
    for func in fm.getFunctions(True):
        if monitor.isCancelled():
            break
        if target is None or target in func.getName():
            matches.append({"name": func.getName(), "entry": str(func.getEntryPoint())})

    output_json({"status": "success", "count": len(matches), "functions": matches})

run()
```

## Headless Execution

Run against a new or existing Ghidra project:

```bash
analyzeHeadless /path/to/projects MyProject \
    -import /path/to/binary \
    -scriptPath /path/to/scripts \
    -postScript MyScript.py arg1 arg2 \
    -scriptlog /tmp/ghidra-script.log
```

To run against an already-analyzed program without re-analyzing, replace `-import` with `-process <program_name> -noanalysis`.

## Mandatory Safety Rules

1. **Null-check `currentProgram`** and lookup results (`toAddr`, `getFunctionAt`, `getBlock`) before dereferencing.
2. **Pass `monitor`** to long operations and check `monitor.isCancelled()` in loops.
3. **Dispose native/heavy handles in `finally`**: always call `decompiler.dispose()` and `emulator.dispose()`.
4. **Wrap all mutations in transactions**: pair `tx = program.startTransaction("desc")` with `program.endTransaction(tx, commit)` in `finally`.
5. **Emit structured JSON** delimited by `===JSON_START===` / `===JSON_END===` when scripts are invoked programmatically.

## Script Search Locations

- `~/ghidra_scripts/` (user scripts)
- `<ghidra>/Ghidra/Features/Base/ghidra_scripts/` (built-in examples)
- Custom path passed via `-scriptPath`
