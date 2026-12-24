# OpenSNES ABI gap

The example `__near` and `__far` conventions use register arguments. [OpenSNES cc65816](https://github.com/k0b3n4irb/opensnes/blob/main/compiler/ABI.md) uses a different stack layout.

| Property | OpenSNES |
| --- | --- |
| Arguments | Left-to-right pushes; 2- or 4-byte slots |
| Return address | 3 bytes for JSL/RTL |
| Results | A for up to 16 bits, A and `tcc__retval_hi` for 32 bits |
| Cleanup | Caller removes arguments |

## Blockers

Ghidra's proposed [stackltr support](https://github.com/NationalSecurityAgency/ghidra/pull/9921) is unavailable in the pinned versions. Split 32-bit returns also need separate modelling.

Keep the default conventions unchanged. Once supported, validate a separate compiler model against [the reference fixture](../tests/fixtures/abi/opensnes-cc65816-reference.asm), including mixed argument sizes and caller cleanup.

See the [original design note](https://github.com/kaayzouee/ghidra-65816/blob/2989d7ca1fb353b324a8e40222b9cf005d69666f/docs/opensnes-cc65816-abi-gap.md) for the candidate prototype and evidence.
