# CPU state

Set the incoming CPU state before disassembling an entry point.

| Setting | Meaning |
| --- | --- |
| `MF` | Accumulator width, 1 = 8-bit, 0 = 16-bit |
| `XF` | Index width, 1 = 8-bit, 0 = 16-bit |
| `EF` | Emulation mode |
| `PBR` / `DBR` | Program / data bank |
| `DP` / `SP` | Direct page / stack pointer |
| `DF` | Decimal flag |

Use **Processor Options...** for `MF`, `XF` and `EF`. Use **Set Register Values...** for other registers.

## Incorrect instruction lengths

Check incoming M/X/E state. Unknown stack values, Carry and conflicting paths can prevent inference.

- [Flag65816XceCarryJoins.java](../scripts/Flag65816XceCarryJoins.java) marks suspect `XCE` paths with Warning bookmarks.
- [Repair65816CalleeWidths.java](../scripts/Repair65816CalleeWidths.java) handles narrow direct leaf calls with adjacent `SEP/REP #$10/#$20/#$30` before `RTS/RTL`, followed by isolated immediate code.

Run scripts from **Window → Script Manager** after analysis. Back up the project before repairs. Ambiguous or protected analysis is skipped.
