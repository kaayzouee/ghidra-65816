# Supported scope

| Area | Support |
| --- | --- |
| W65C816S | Decoding, registers, flags, stack and control flow |
| P-code | Instruction-level semantics and regression tests |
| SNES | Optional [LoROM and HiROM loader](snes-roms.md) |
| Program-bank wrap | [Patched Ghidra and matching extension](../INSTALL.md#patched-ghidra) only |
| CPU context | Partial M/X/E recovery |
| Timing | Cycle timing and bus behavior excluded |
| 65802 | Unsupported |

## Data references

After auto-analysis, run [Recover65816DataReferences.java](../scripts/Recover65816DataReferences.java) from Script Manager under **65816**. Check the listing, processor context and memory permissions first. Mark mutable RAM writable. The script scans listed instructions and adds missing analysis references to mapped addresses. It leaves register context, decoding and flow unchanged.

For example, in bank $80, `PHK; PLB; LDA $8120` reads $808120. In native mode, `PEA $1200; PLD; LDA $34` reads $001234. Only the first byte of each access is marked. For indirect operands the operand reference reads the pointer. A separate mnemonic reference requires known address inputs and initialized, read-only, nonvolatile, non-aliased pointer bytes. The script skips dereferencing if any pointer byte backs a byte or bit mapping, even a read-only one.

The script follows up to 32 predecessors per path, with a shared budget of 96 steps per access. It merges agreeing values and checks up to three levels of direct native calls with balanced stacks, unchanged widths and matching returns (RTS must return in the calling bank). It rejects instructions with incoming flow to an interior byte and does not seed function entries from callers. Loops, missing edges, overrides, unsupported instructions, unknown widths and emulation-mode word stack operations limit recovery. It covers common loads, stores, comparisons and accumulator operations, excluding read-modify-write, stack-relative and explicit long operands.

Only listed paths are visible. Rerun after discovering new paths or editing context or permissions. Two program property maps record the targets and access types added by the script. It can withdraw matching analysis references on rerun, leaving manual references alone. Use Undo to roll back a run.

## Calling conventions

The default is `__unknowncall`. Manually assigned `__near` and `__far` are example register conventions. They use C/X/Y inputs, C output, preserved SP/PBR and clobberable X/Y/DP/DBR and flags. Return addresses occupy two and three bytes respectively.

These models do not implement stack arguments or the OpenSNES and SNES-Dev ABIs. Identify the compiler before assigning a convention. See the [OpenSNES gap](opensnes-cc65816-abi-gap.md).

## Validation

A limitation is resolved when a focused regression, CPU reference and pinned Ghidra validation support the change. See [Development](../DEVELOPMENT.md).
