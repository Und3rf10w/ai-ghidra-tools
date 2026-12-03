---
name: binary-patching-emulation
title: Binary Patching and P-code Emulation
description: Practical guide for setting up Ghidra P-code emulation (registers, memory, calling conventions, async tasks) and performing safe, verified binary patches with MRTR confirmation.
version: 1.0.0
tags: [emulation, p-code, patching, binary-modification, ghidra, mcp]
---

# Binary Patching and P-code Emulation

Use `emulate_function` to evaluate isolated binary logic safely without native execution, and `patch_bytes` to modify instructions or data with full pre-checks and verification.

## Step 1: Establish Architecture and Function Context

1. Obtain `program_id` (`<project>/<program>`) from `analyze_binary` or `inspect_program(view="projects")`.
2. Read `ghidra://{project}/{program}/overview` and `ghidra://{project}/{program}/memory-map` (or `inspect_program(view="memory_map", detail="compact")`) to confirm ISA, endianness, pointer width, and writable memory blocks.
3. Inspect the target with `inspect_code(view="all", target=<fn_or_addr>)` so you have both C pseudocode and exact instruction bytes/offsets.

## Step 2: P-code Emulation Setup (`emulate_function`)

### Calling Convention Register Quick Reference

| Architecture / ABI | Argument Registers (in order) | Return Reg | Stack Pointer |
|--------------------|-------------------------------|------------|---------------|
| x86-64 SysV (Linux/macOS) | `RDI`, `RSI`, `RDX`, `RCX`, `R8`, `R9` | `RAX` | `RSP` |
| x86-64 Win64 | `RCX`, `RDX`, `R8`, `R9` | `RAX` | `RSP` |
| x86-32 cdecl | Stack (`[ESP+4]`, `[ESP+8]`, ...) | `EAX` | `ESP` |
| ARM32 (AAPCS) | `r0`, `r1`, `r2`, `r3` | `r0` | `sp` |
| AArch64 (AAPCS64) | `x0`..`x7` | `x0` | `sp` |
| MIPS32 (O32) | `a0`, `a1`, `a2`, `a3` | `v0` | `sp` |

### Setting Up Registers and Memory

1. **Initialize the stack**: point `RSP`/`ESP`/`SP` at an unused scratch address outside loaded sections (for example, `0x7fff0000`) so prologue `push` / local variables do not corrupt program data.
2. **Seed input buffers in `memory`**: place input bytes or strings at distinct scratch addresses (for example, `0x7ffe0000`, `0x7ffe1000`) and pass those addresses in the corresponding argument `registers`.
3. **Bound execution**: start with `max_steps` around `1000`–`5000`. Increase step limits and use async task execution for multi-round crypto or long decoding loops.
4. **Respect emulator boundaries**: P-code emulation has no live OS, heap allocator, or external DLLs. Target leaf/pure functions (checksums, decoders, parsers, key schedules). If a function calls an external import partway through, stop before the call or emulate only the inner helper.

## Step 3: Safe Binary Patching (`patch_bytes`)

`patch_bytes` is a destructive operation that writes directly to the Ghidra program database and supports **MRTR confirmation**. Always prepare a concise patch plan before invoking it.

### Pre-Patch Checklist

1. **Read exact original bytes**: inspect with `inspect_code(view="disassembly", target=<addr>)` and `search_binary(mode="data", ...)` to confirm instruction boundaries and byte length.
2. **Check writability**: verify the target section is writable in `inspect_program(view="memory_map", detail="compact")`.
3. **Preserve instruction alignment**: replacement bytes must equal the exact total length of the instructions being overwritten. Pad trailing bytes with architecture-specific NOPs:

| Architecture | NOP Encoding (hex) | Width |
|--------------|--------------------|-------|
| x86 / x86-64 | `90` | 1 byte |
| ARM32 (LE) | `00 f0 20 e3` | 4 bytes |
| Thumb-2 (LE) | `00 bf` | 2 bytes |
| AArch64 (LE) | `1f 20 03 d5` | 4 bytes |
| MIPS (BE/LE) | `00 00 00 00` | 4 bytes |

4. **Record rollback bytes**: keep the exact original hex bytes and address so the patch can be reverted with one `patch_bytes` call.
5. **State clear confirmation context**: when calling `patch_bytes`, clearly identify `program_id`, target address, original bytes/instruction, replacement bytes/instruction, and purpose for MRTR confirmation.

### Common Safe Patch Idioms (x86 / x86-64)

- **Invert short branch**: `74 xx` (`JE`) <-> `75 xx` (`JNE`); near branch `0f 84` <-> `0f 85`.
- **Force unconditional short jump**: replace `74 xx` / `75 xx` with `eb xx` (`JMP rel8`).
- **Disable check or call**: overwrite the exact call/jump length with `90` NOP bytes (verify caller does not depend on return register, or set `31 c0` for `xor eax, eax` / `b8 01 00 00 00` for `mov eax, 1`).
- **Short-circuit function return**: `31 c0 c3` (return 0) or `b8 01 00 00 00 c3` (return 1) at function entry.

## Step 4: Verify and Document

1. **Verify disassembly & decompilation**: call `inspect_code(view="disassembly", target=<fn>)` and `inspect_code(view="decompile", target=<fn>)` to ensure clean decoding with no broken instruction boundaries.
2. **Verify behavior via emulation**: re-run `emulate_function` with the same inputs as before patching and confirm the expected register/control-flow delta.
3. **Document in Ghidra**: call `annotate_program` (`add_comment` at the patched address) recording the original bytes, new bytes, and reason for the patch.
