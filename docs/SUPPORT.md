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

## Calling conventions

The default is `__unknowncall`. Manually assigned `__near` and `__far` are example register conventions. They use C/X/Y inputs, C output, preserved SP/PBR and clobberable X/Y/DP/DBR and flags. Return addresses occupy two and three bytes respectively.

These models do not implement stack arguments or the OpenSNES and SNES-Dev ABIs. Identify the compiler before assigning a convention. See the [OpenSNES gap](opensnes-cc65816-abi-gap.md).

## Validation

A limitation is resolved when a focused regression, CPU reference and pinned Ghidra validation support the change. See [Development](../DEVELOPMENT.md).
