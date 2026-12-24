# Limitations and roadmap

| Priority | Limitation | Next step |
| --- | --- | --- |
| P0 | Stock Ghidra can fetch and fall through into the next bank. | [Local patched build and limits](program-bank-boundary-design.md) |
| P1 | Unknown stack status, Carry and joins limit M/X/E inference. | [Manual context and scripts](cpu-state.md), [conflicting instruction boundaries](context-joins.md) |
| P2 | CPU test coverage is bounded. | Add focused independent regressions. |
| P3 | Example conventions do not match OpenSNES. | [Compiler ABI design](opensnes-cc65816-abi-gap.md) |

`WAI` is fall-through and `STP` is a self-loop. Interrupt wake-up, hardware timing and peripheral execution are outside scope.

See [Supported scope](SUPPORT.md) and the [historical PR #28 checklist](pr28-scope-work-roadmap.md).
