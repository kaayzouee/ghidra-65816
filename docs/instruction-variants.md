# Explore 65816 instruction variants

Run **Explore65816Variants.java** under **65816** in Script Manager. Place the cursor at an
instruction start in the default bus space. Choose an incoming E/M/X state or `all` to try
each legal state. The script reads program memory directly. No analysis or existing
instruction is required. It leaves the listing, context, references and symbols unchanged.
The optional JSON export requires a new file.

| E/M/X | Accumulator | Indexes |
|---|---|---|
| 000 | 16 | 16 |
| 001 | 16 | 8 |
| 010 | 8 | 16 |
| 011 | 8 | 8 |
| 111 (emulation) | 8 | 8 |

Headless usage on an imported program, with a hexadecimal PC of one to six digits and an
optional output path, is shown below. Use a fresh filename for each run.

```sh
analyzeHeadless /path/to/projects Project -process sample.bin -readOnly -noanalysis \
    -postScript Explore65816Variants.java 008240 000 /tmp/variants.json
```

## Interpreting the graph

For the [conflicting branch example](context-joins.md#minimal-stock-reproduction), start at
`008240` with `000`. The taken branch reaches `008244` with `000` and decodes
`A9 12 EA` as a wide LDA followed by RTS at `008247`. The other path executes
`SEP #$20` and reaches the same PC with `010`. Its LDA consumes only `A9 12`,
leaving NOP at `008246`. Both states reach RTS. A listing that already has one of the
two instructions does not suppress the other.

The seeds are hypotheses. The script explores possible edges without proving reachability.
It starts with unknown Carry, tracks CLC, SEC, SEP and REP, forgets Carry after arithmetic,
comparisons and shifts, and refines it on BCC/BCS. XCE exchanges E and Carry. Unknown
Carry gives both possible XCE transitions. Entering emulation forces M and X high.
Other conditional branches keep both paths. Repeated states are visited once.

PHP saves M, X and Carry on the current path. PLP restores those bits from the newest
tracked save. E stays unchanged and emulation keeps both widths narrow. Without a
known save, native PLP stops at `unknown-pulled-status`. Emulation PLP continues
with unknown Carry.

For example, run `08 E2 30 08 28 28 A9 12 EA 60` with entry `all`. At the inner PLP
all four native paths have M=X=1. Their outer saves still differ. After the second PLP
each path decodes LDA with its original width.

The explorer assumes a working stack and retains the four newest consecutive status
saves. A fifth PHP drops the oldest save. Pulling past the retained saves reaches unknown
status. Other pushes and pulls, SP writes, XCE and possible stack writes (including
stores and memory read-modify-write operations) discard all tracked saves. It does not
infer PEA values or model interrupts or external writes between instructions.

## Direct calls and returns

Native direct JSR and JSL enter the callee with the current flags and a separate status
history. Each call records the caller's continuation PC, expected RTS or RTL, saved PHP
history and enclosing call. This distinguishes two calls to a shared routine. The graph
follows at most three nested calls. A fourth stops at `call-depth-limit`.

A matching return resumes the caller with the **callee's exit flags** and the caller's
saved PHP history. RTS requires the caller's program bank because it only pulls a 16-bit
PC. RTL restores the bank as well. For example, import these bytes at `008280` and
explore from there with `000`.

```text
C2 30 20 90 82 A9 34 12 A2 78 56 DB 00 00 00 00
D0 02 E2 30 60
```

BNE at `008290` can skip SEP. Both paths reach RTS at `008294`. The graph returns
to `008285` with both `000` and `011`, so LDA consumes three or two bytes. Agreeing
paths share one successor when their complete keys match. The explorer never rewrites
the caller's listing.

| Situation | Result |
|---|---|
| Wrong return type, outstanding PHP saves or RTS in another bank | Stop at `mismatched-return`, `unbalanced-return` or `return-bank-mismatch`. |
| SP change, other stack traffic, possible stack write, XCE or PHP overflow in a callee | `lost-return-state` discards all pending returns. Ordinary instruction flow can continue without them. |
| Emulation-mode direct call | Follow the callee without a frame and mark `unknown-return-state`. |

A return without a tracked call, indirect transfers, interrupts, waits, stops, block moves
and WDM end exploration.
Inspect these sites independently. Use the existing [recovery scripts](cpu-state.md) for
supported proofs. A length, flow or fall-through override at a visited start blocks that
node. Other listing information, including saved processor context, is not a seed.

Use the [matched bank-aware pair](../INSTALL.md#patched-ghidra) for instructions that
straddle a program bank or end at its last byte. Stock runs conservatively stop at those
sites. Truncated or unreadable instructions and mismatched fetch bytes also stop the path.
A maximum of 256 distinct nodes is processed per invocation. Restart from a pending PC
and mode to investigate further, remembering that each run starts with unknown Carry, no tracked saves
and no caller.

## JSON versions 2 and 3

Graphs with tracked native calls use **version 3**. Include the entire optional `frame`
in every key comparison, including frontier entries. Its `resume` is the numeric logical
continuation PC. Its `expected` is `RTS` or `RTL`, `saved` is the suspended caller's
status history, and optional `caller` is the enclosing frame. A `return` edge removes
one frame. A missing frame means there is no proven caller. Consumers that only support
version 2 must reject version 3. Graphs without frames retain the version 2 format.

Version 2 adds `saved` to **every** key, including roots, edge targets and frontier
entries. Consumers must include it in node identity. The version 1 key can merge
distinct paths before PLP. Re-export old graphs to recover those paths.

This export is a snapshot for comparing control flow and raw P-code. It cannot certify
that an instruction can safely be recompiled. Keep the input, language build and memory
map with the export. Validate the current mapped bytes before reuse. An executable hash
alone cannot detect program edits or changed mappings.

| Field | Meaning |
|---|---|
| `schemaVersion` | Integer 2 or 3. Reject unknown versions. |
| `language`, `languageVersion`, `space` | Ghidra language ID, major.minor and logical address space. |
| `executableSHA256` | Original input digest when available. |
| `roots`, `frontier` | Requested entry keys and keys still pending when the budget ran out. |
| `nodes` | Breadth-first list. Index by the entire `key` within this export. |

Each key contains a numeric 24-bit `pc`, three-character `emx` and string `carry`
(`0`, `1` or `?`). The `saved` array lists M/X/Carry triples newest first. For example,
`["11?", "001"]` means the next PLP restores narrow widths and unknown Carry, then
the outer PLP restores wide widths and set Carry in native mode. An empty array means
no tracked saves. Preserve logical banks even where file offsets alias. A node
contains hex `bytes` in fetch order, display-only `instruction`, ordered `pcode` and
`edges`. Each edge has a `kind` (`next`, `branch`, `call`, `return` (v3), `C=0` or `C=1`) and a
full `target` key. The two Carry guards test **incoming** Carry at XCE. Optional `stop`
records a terminal instruction or a reason exploration is incomplete. A node can have both successors and a stop if only part of the flow is known. Blocked nodes have no instruction bytes. An empty frontier
only means the queue drained.

Check each node's `pcodeStatus` separately from its edges and `stop` reason.

| Status | Meaning |
|---|---|
| `generated` | Ghidra emitted operations without an `UNIMPLEMENTED` marker. |
| `empty` | Ghidra emitted no operations, as for NOP. |
| `unimplemented` | At least one `UNIMPLEMENTED` marker indicates unavailable semantics. Preserve the diagnostic operations and use a fallback. |
| `not-decoded` | The explorer blocked this node before exporting semantics. |

Each raw operation has an `opcode`, ordered `inputs` and optional `output`. Each
varnode has `space`, unsigned hexadecimal string `offset` and byte `size`. LOAD and
STORE include `memorySpace` to identify the space behind the first operand's runtime ID.
Scope unique temporaries to one instruction variant.
Account for SLEIGH context transitions using the edges. Preserve unresolved transfers
and use a runtime fallback for unsupported semantics, stale bytes or unproven state.
The script does not model self-modification, infer arbitrary stack contents or indirect targets, modify the
decompiler, or generate executable code.
