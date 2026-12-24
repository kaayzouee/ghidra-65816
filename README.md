# Ghidra 65816

<p align="center">
  <i>WDC W65C816S disassembly and SNES cartridge analysis for Ghidra.</i>
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="#coverage">Coverage</a> ·
  <a href="#development">Development</a>
</p>

## Overview

Ghidra 65816 provides instruction decoding, P-code and an optional SNES ROM loader. It continues [achan1989/ghidra-65816](https://github.com/achan1989/ghidra-65816).

### Features

- **Processor language**: 65816 registers, flags and control flow.
- **P-code**: instruction-level semantics for decompilation.
- **SNES loader**: LoROM, HiROM, SRAM and hardware labels.
- **Analysis scripts**: diagnose width conflicts and repair supported flow edges.

## Quick Start

1. Install the ZIP matching your Ghidra version via **File → Install Extensions**.
2. Restart Ghidra and import a binary.
3. Select **SNES ROM** and start at `RESET`, or select **Raw Binary** and configure the [CPU state](docs/cpu-state.md).

Remove any manually installed 65816 module before installing the ZIP. See [Installation](INSTALL.md).

## Build from Source

Set `GHIDRA_INSTALL_DIR` to your Ghidra installation.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
gradle buildExtension
```

The ZIP is written to `dist/`. See [Development](DEVELOPMENT.md) for toolchain versions.

## Coverage

| Area | Status |
| --- | --- |
| Decoding and P-code | Regression-tested |
| SNES LoROM and HiROM | Supported with [limits](docs/snes-roms.md) |
| CPU width inference | Partial |
| Program-bank instruction fetch | Incomplete |
| Cycle timing and peripherals | Outside scope |

See [Supported scope](docs/SUPPORT.md) and [Limitations](docs/limitations-roadmap.md).

## Development

```bash
python3 -m unittest discover --start-directory tests --verbose
bash scripts/ci/compile-sleigh.sh "$GHIDRA_INSTALL_DIR"
```

See [Development](DEVELOPMENT.md) for runtime tests and [Contributing](CONTRIBUTING.md) for PR requirements.

## License

[MIT](LICENSE)
