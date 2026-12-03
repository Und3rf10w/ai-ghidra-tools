# Ghidra Scripting API Cheatsheet

Concise reference for Jython/PyGhidra scripts. Read alongside `SKILL.md`.

## GhidraScript Globals

| Global | Type / Purpose |
|--------|----------------|
| `currentProgram` | Active `Program` instance |
| `currentAddress` | Cursor `Address` |
| `currentSelection` | Active `ProgramSelection` address set |
| `monitor` | `TaskMonitor` for progress and cancellation |
| `state` | `GhidraState` for tool/project access |
| `getScriptArgs()` | String array of headless script arguments |
| `println(msg)` | Console output |

## FlatProgramAPI Quick Reference

```python
# Addresses
addr = toAddr("0x401000")              # Parse hex string
addr = toAddr(0x401000)                # From int/long

# Functions
func = getFunctionAt(addr)             # Exact entry point
func = getFunctionContaining(addr)     # Any address inside function
func = getFunction("main")             # By primary name
fm = currentProgram.getFunctionManager()
for f in fm.getFunctions(True):        # Forward address order
    pass
for ext in fm.getExternalFunctions():  # Imported functions
    lib = ext.getExternalLocation().getLibraryName()

# Cross-references
for ref in getReferencesTo(addr):      # Incoming xrefs
    src, rtype = ref.getFromAddress(), ref.getReferenceType()
for ref in getReferencesFrom(addr):    # Outgoing xrefs
    dst = ref.getToAddress()

# Memory & Data
mem = currentProgram.getMemory()
blocks = getMemoryBlocks()             # b.getName(), b.isRead(), b.isWrite(), b.isExecute()
raw = getBytes(addr, 16)               # Signed Java byte[] -> [b & 0xff for b in raw]
listing = currentProgram.getListing()
for d in listing.getDefinedData(True):
    if d.hasStringValue():
        s = d.getValue()

# Symbols & Comments
sym = getSymbolAt(addr)
createLabel(addr, "decrypt_cfg", True)
from ghidra.program.model.listing import CodeUnit
listing.setComment(addr, CodeUnit.EOL_COMMENT, "XOR key = 0x5A")
```

## Safe Mutation Transaction

```python
tx = currentProgram.startTransaction("Patch and annotate")
commit = False
try:
    currentProgram.getMemory().setByte(addr, 0x90)
    commit = True
finally:
    currentProgram.endTransaction(tx, commit)
```

## DecompInterface & HighFunction AST

```python
from ghidra.app.decompiler import DecompInterface, DecompileOptions

def decompile(func, timeout_sec=60):
    decomp = DecompInterface()
    decomp.setOptions(DecompileOptions())
    decomp.openProgram(currentProgram)
    try:
        res = decomp.decompileFunction(func, timeout_sec, monitor)
        if not res.decompileCompleted():
            return None, None
        c_code = res.getDecompiledFunction().getC()
        high_func = res.getHighFunction()
        return c_code, high_func
    finally:
        decomp.dispose()

# Walk high-level P-code ops (useful for constant/arg recovery)
c_code, high_func = decompile(func)
if high_func:
    for op in high_func.getPcodeOps():
        if op.getMnemonic() == "CALL":
            target_vn = op.getInput(0)
            args = [op.getInput(i) for i in range(1, op.getNumInputs())]
```

## Raw P-code & EmulatorHelper

### Inspect Raw P-code per Instruction

```python
inst = currentProgram.getListing().getInstructionAt(addr)
while inst and func.getBody().contains(inst.getAddress()):
    for pop in inst.getPcode():
        # pop.getMnemonic(), pop.getOutput(), pop.getInputs()
        pass
    inst = inst.getNext()
```

### P-code Emulation with `EmulatorHelper`

```python
from ghidra.app.emulator import EmulatorHelper

emu = EmulatorHelper(currentProgram)
try:
    entry = func.getEntryPoint()
    emu.writeRegister(emu.getPCRegister(), entry.getOffset())
    emu.writeRegister("RSP", 0x7fff0000)
    emu.writeRegister("RDI", 0x7ffe0000)
    emu.writeMemory(toAddr(0x7ffe0000), bytearray(b"\x12\x34\x56\x78"))

    for _ in range(2000):
        pc = emu.getExecutionAddress()
        if pc is None or not func.getBody().contains(pc):
            break
        if not emu.step(monitor):
            break

    ret_val = emu.readRegister("RAX")
    out_bytes = emu.readMemory(toAddr(0x7ffe0000), 4)
finally:
    emu.dispose()
```

## Common Java Imports

```python
from ghidra.app.decompiler import DecompInterface, DecompileOptions
from ghidra.app.emulator import EmulatorHelper
from ghidra.program.model.listing import CodeUnit, Function
from ghidra.program.model.symbol import SourceType, SymbolType
from ghidra.program.model.data import StringDataType, PointerDataType
from ghidra.program.model.pcode import PcodeOp
from ghidra.util.task import ConsoleTaskMonitor
```
