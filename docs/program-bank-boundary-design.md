# Program-bank boundaries

The 65816 wraps PC within PBR. The [local patched build](../DEVELOPMENT.md#patched-ghidra) adds this behavior to normal disassembly. The findings and workaround below describe stock Ghidra. Ghidra 12.1.4 reads instruction bytes and stores code units in linear address ranges. At `$xx:FFFF`, these models diverge.

## Findings

- SLEIGH target masking cannot change bytes already fetched by the parser.
- A wrapped parser buffer can select the right bytes, but `inst_next` and code-unit extents remain linear.
- Ordinary overlays and segmented addresses do not supply bank-aware fetch. A padded virtual code space would require address conversion and loader changes.

The [pinned patch](../patches/ghidra/README.md) changes Ghidra fetch, instruction extents and sequential flow. Native decompiler flow recovery, emulator PC progression and debugger trace listings remain outside its scope. See [upstream issue #10060](https://github.com/NationalSecurityAgency/ghidra/issues/10060).

## Workaround

[Repair65816BankFallthrough.java](../scripts/Repair65816BankFallthrough.java) fixes fall-through for instructions ending at the bank boundary. It preserves overrides and skips straddling instructions. Back up the project first.

## Evidence

`scripts/ci/test-bank-boundary.py` characterizes stock behavior. At `$0A:FFFF` the opcode `AD` takes `34 56` from `$0A:0000–0001` and continues at `$0A:0002` on the patched build. The stock fixture reads `EA EA` from bank `$0B` and continues at `$0B:0002`. Set `GHIDRA_BANK_WRAP_REQUIRED=1` to require hardware-correct output. See the [original design investigation](https://github.com/kaayzouee/ghidra-65816/blob/2989d7ca1fb353b324a8e40222b9cf005d69666f/docs/program-bank-boundary-design.md) for API analysis and CI runs.
