# SNES ROMs

Import using **SNES ROM** after [installing the extension](../INSTALL.md). Start at `RESET`.

## Cartridge support

| Property | LoROM | HiROM |
| --- | --- | --- |
| ROM | 32 KiB–4 MiB | 64 KiB–4 MiB |
| SRAM | None or 2–32 KiB | None or 2–8 KiB |
| Copier header | Optional 512 bytes | Optional 512 bytes |

Sizes must be powers of two. Types `$00`, `$01` and `$02` denote ROM, ROM+RAM and ROM+RAM+battery respectively. Detection checks header consistency and rejects ambiguity. Complementary checksum words do not verify the payload checksum.

## Memory and vectors

LoROM maps upper 32 KiB windows. HiROM maps full cartridge banks and upper system-bank windows. Both mirror the low 8 KiB of WRAM.

LoROM SRAM uses banks `$70–$7D` and `$F0–$FF`, with full banks below 2 MiB ROM size and lower halves otherwise. HiROM uses `$6000–$7FFF` in banks `$20–$3F` and `$A0–$BF`.

Native and emulation vector words are labeled. Only `RESET` seeds disassembly. On fresh imports the loader carries the reset E/M/X state to a single unambiguous fall-through or direct jump target before analysis. It skips calls and conditional or computed transfers. It also skips an initial `XCE` because the incoming Carry is unknown.

Check mode and widths before following other targets. The bounded RESET preview can skip overlapping vectors. Existing programs retain their previous decoding.

## Hardware labels

PPU, APU ports, WRAM ports, CPU, controller and DMA registers are labeled for static analysis. Device state, transfers and open bus are not simulated.

Enhancement chips, extended maps, interleaved layouts and save persistence are outside scope. Use **Raw Binary** for manual mapping.
