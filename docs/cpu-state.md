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

For isolated PLP and XCE continuations before function creation, see [opt-in status recovery](status-recovery.md).

Check incoming M/X/E state. Unknown stack values, Carry and conflicting paths can prevent inference.

- [Explore65816Variants.java](instruction-variants.md) compares possible instruction widths and exports a bounded graph without changing the program.
- [Flag65816XceCarryJoins.java](../scripts/Flag65816XceCarryJoins.java) marks suspect `XCE` paths with Warning bookmarks.
- [Repair65816CalleeWidths.java](../scripts/Repair65816CalleeWidths.java) checks native direct calls with isolated immediate continuations. It requires a straight-line caller history of at most 48 instructions without incoming references, calls, PLP or XCE. It follows width-only SEP/REP, four balanced PHP/PLP saves per frame, relative branches and three nested calls. All paths must return with matching RTS/RTL and agree on M/X within 48 visits. Conflicts are printed. Equates, bookmarks, imported and user references prevent repair.

Run scripts from **Window → Script Manager** after analysis. Back up the project before repairs. Ambiguous or protected analysis is skipped.
