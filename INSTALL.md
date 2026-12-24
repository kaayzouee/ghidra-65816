# Installation

1. Download the ZIP matching your Ghidra version, or [build it](DEVELOPMENT.md#build-and-test).
2. Move any manually installed 65816 module outside Ghidra.
3. Select **File → Install Extensions**, click **+**, and select the ZIP.
4. Enable the extension and restart Ghidra.

## Patched Ghidra

The extension ZIP alone cannot enable bank-local fetch. Follow the [patched build, installation and migration steps](DEVELOPMENT.md#patched-ghidra).

## Verify

Import a binary and confirm **65816** appears in the language selector. For supported cartridges, select **SNES ROM** and start at `RESET`.

See [CPU state](docs/cpu-state.md) and [SNES ROMs](docs/snes-roms.md).
