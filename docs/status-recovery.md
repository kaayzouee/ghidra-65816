# Recover status after PLP and XCE

Back up the project. Set the entry M/X/E and disassemble all known paths first. Run **Repair65816Status.java** from Script Manager on the listing before function creation. Review the console for skipped transitions. Recheck the listing after analysis. This is an opt-in correction of existing instructions. It does not change SLEIGH or runtime flags.

For native `PHP; SEP #$30; PLP; LDA #$ea12; RTS` with 16-bit M/X, import `08 E2 30 28 A9 12 EA 60`. The two-byte LDA and NOP become a three-byte LDA. With `F4 20 10 28` instead, the low byte sets M only. A second PLP would consume the high byte, setting X only. Emulation PLP keeps both widths at eight bits.

The script traces a stack byte backwards and checks the mode leading into the save. An unresolved XCE or call blocks that proof even if the listing displays native mode. Nested PLP skips a byte, balanced pushes and pulls cancel by byte count, and unknown data at the requested position stops recovery. Stores, SP replacement, calls and unsupported operations stop stack tracing. The [Ghidra-Rare fork](https://github.com/aleph-void/AV-Ghidra-SLEIGH-WDC-65816/blob/6c9c79024c624620f465c0e53e818887696fb6ca/data/languages/658xx.sinc) uses a flowing PHP slot and an adjacent PEA hint. A single slot cannot distinguish nested saves or account for the remaining PEA byte. This script was written independently.

For XCE the same search follows Carry, including restoration by PLP. A set Carry forces E/M/X to one. For example, `38 EA FB C2 30 A9 12 EA 60` changes the LDA from three bytes to two. Clear Carry already has the stock native decode. The script leaves unknown Carry unresolved, including after arithmetic. The stock decoder may still display a fallback or an adjacent-setter hint at a conflicting join. Do not rely on it without checking all entries.

## Bounds

- Only listed predecessors are visible. All traced paths must agree. References into instruction interiors stop recovery. The 48-visit limit includes checks of input context. Up to 16 stack bytes can be traced. BCC/BCS distinguish taken and fall-through edges. Missing paths, computed jumps, self-modifying code, invalid entry context and undiscovered callers cannot be ruled out. Review those manually.
- Only same-bank, fully defined continuations of up to 15 immediate instructions or NOPs ending at RTS, RTL or STP are considered. REP/SEP are allowed when entering emulation. Functions, symbols, equates, bookmarks, comments, references, overrides, conflicting context and intersecting code prevent replacement. Ghidra does not distinguish a manually assigned value identical to the existing decode. Exclude projects with such intentional settings from automated repair.
- The script checks new lengths and M/X/E inside a transaction. It cannot represent two instruction boundaries at one address. Use separate imports to compare incompatible paths.
