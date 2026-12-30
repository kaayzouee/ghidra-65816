# Conflicting 65816 instruction boundaries

Run **Flag65816XceCarryJoins.java** on a disassembled program. The console compares the first differing or uncertain pair of incoming edges at each listed join. It shows the destination, predecessor addresses and M/X/E. It also looks back up to 16 instructions for Carry before XCE or a saved status before PLP. A question mark means insufficient evidence. An adjacent Carry bypass still gets a warning and headless report unless both edges prove the same Carry. Existing bookmarks are preserved. PLP compares the saved width bits from PHP and PEA only in native mode. No processor context or code units are changed.

These are local observations. A displayed width may already reflect an earlier ambiguous decode. Computed transfers, overrides, long paths, missing callers and joins before a later status consumer limit coverage. Matching observations do not prove that all paths agree. Check the caller contexts and trace each path separately before changing register values.

## Minimal stock reproduction

Import `D0 02 E2 20 A9 12 EA 60` at `008240` as raw 65816 code with native M=X=0. Disassemble from the start. BNE skips SEP on one path.

| Path | M at 008244 | LDA bytes | Next instruction |
| --- | --- | --- | --- |
| Taken | 0 | A9 12 EA | RTS at 008247 |
| Fall-through | 1 | A9 12 | NOP at 008246 |

Stock Ghidra 12.1.4 listed LDA/3 here. In a scratch headless import, calling `Listing.createInstruction` at 008244 with the short LDA prototype and its M=1 context raised `CodeUnitInsertionException` for a conflicting instruction at 008244–008246. The script reports M1 from 008242 and M0 from 008240. Which path is listed first is not a hardware guarantee.

[CodeManager](https://github.com/NationalSecurityAgency/ghidra/blob/Ghidra_12.1.4_build/Ghidra/Framework/SoftwareModeling/src/main/java/ghidra/program/database/code/CodeManager.java) looks up one instruction by address in `getInstructionAt`. Its `checkValidAddressRange` rejects overlapping instructions. SLEIGH can decode either context. A single listing in the same address space cannot retain both. The optional program-bank fetch patch changes instruction fetch across banks and does not solve this problem.

To explore both paths in one program, run [Explore65816Variants.java](instruction-variants.md) from `008240` with entry `000`. It uses separate decode contexts and leaves the primary listing unchanged.

For comparison, import twice and disassemble the target with each incoming state. This duplicates analysis but preserves both interpretations. Overlays need explicit mapping and separate references. A path-sensitive core listing would need context-aware instruction keys, references, function bodies and decompiler flow. A local warning avoids choosing one interpretation for all paths.
