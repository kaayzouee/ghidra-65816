# SNES ROMs

Import using **SNES ROM** after [installing the extension](../INSTALL.md). Start at `RESET`.

## Cartridge support

| Property | LoROM | HiROM |
| --- | --- | --- |
| Power-of-two ROM | 32 KiB–4 MiB | 64 KiB–4 MiB |
| Two-region ROM | 1.5 MiB without SRAM, 2.5 or 3 MiB | 1.5, 2.5 or 3 MiB |
| SRAM | None or 2–32 KiB | None or 2–8 KiB |
| Copier header | Optional 512 bytes | Optional 512 bytes |

SRAM sizes must be powers of two. Types `$00`, `$01` and `$02` denote ROM, ROM+RAM and ROM+RAM+battery respectively. Detection checks header consistency and rejects ambiguity.

For [two-region ROMs](https://snes.nesdev.org/wiki/ROM_header#Checksum), use the unpadded dump. The header must declare 2 MiB for a 1.5 MiB payload or 4 MiB for a 2.5 or 3 MiB payload. To fill that capacity, the loader repeats the final 512 KiB for 1.5 and 2.5 MiB images or the final 1 MiB for 3 MiB images. It verifies the expanded checksum and its complement, excluding the copier header, and maps mirrors to the original file bytes. A matching checksum cannot rule out a truncated or modified dump. The loader does not trim padding or overdumps.

The 1.5 MiB LoROM profile excludes SRAM because boards differ on whether RAM replaces the upper ROM windows and the header cannot distinguish them.

## Import diagnostics

For power-of-two ROMs, check **Import Results Summary** or the headless **Additional info** log. Both messages identify the selected map and the header's file offset, including any copier prefix. Neither warning prevents import.

- **Accepted using the title** means the checksum and complement disagree. A printable title can occur in unfinished homebrew or unrelated data. Confirm the map and inspect the first instructions at `RESET`.
- **Payload sums to** gives the declared and calculated 16-bit checksums when the pair is complementary but the bytes disagree. Compare the dump with a known build and check for patches or padding. The sum excludes the copier prefix.

### If SNES ROM is missing

Ghidra asks the loader for matches before it supplies an import log. Rejected files have no SNES-specific message. Check a copy of the image using the [SNES header layout](https://snes.nesdev.org/wiki/ROM_header).

1. Divide the file length by 32 KiB. A remainder of 512 indicates a possible copier prefix. Skip it for the checks below. Any other nonzero remainder suggests a partial or unexpected layout.
2. Find the 64-byte header at payload offset `$7FC0` (LoROM) or `$FFC0` (HiROM). All fields below are relative to that header. For example, a prefixed HiROM header starts at file offset `$101C0`.
3. Check map mode `+$15` for `$20/$30` (LoROM) or `$21/$31` (HiROM). Check type `+$16` and RAM size `+$18` against the table. RAM code zero means no RAM and requires type `$00`. Otherwise the size is `2^code` KiB.
4. The ROM size code at `+$17` declares `2^code` KiB. This must equal the smallest power of two that holds the payload. For example, code `$0C` declares 4096 KiB. Check for truncation or repeated data if the sizes disagree. Two-region images require a valid expanded checksum.
5. Read the little-endian RESET word at `+$3C`. It must be at least `$8000` and cannot point into itself at `$FFFC` or `$FFFD`. The complement and checksum words at `+$1C` and `+$1E` should XOR to `$FFFF`. Only power-of-two images can fall back to a nonblank, printable 21-byte ASCII title.
6. Check both header locations. A second credible candidate, even for an unsupported board, can prevent selection. If the mapping remains uncertain, use **Raw Binary** for manual inspection.

## Memory and vectors

LoROM maps upper 32 KiB windows. HiROM maps full cartridge banks and upper system-bank windows. Both mirror the low 8 KiB of WRAM.

LoROM SRAM uses banks `$70–$7D` and `$F0–$FF`, with full banks below 2 MiB ROM size and lower halves otherwise. HiROM uses `$6000–$7FFF` in banks `$20–$3F` and `$A0–$BF`.

Native and emulation vector words are labeled. Only `RESET` seeds disassembly. On fresh imports the loader carries the reset E/M/X state to a single unambiguous fall-through or direct jump target before analysis. It skips calls and conditional or computed transfers. It also skips an initial `XCE` because the incoming Carry is unknown.

Check mode and widths before following other targets. The bounded RESET preview can skip overlapping vectors. Existing programs retain their previous decoding.

## Hardware labels

PPU, APU ports, WRAM ports, CPU, controller and DMA registers are labeled for static analysis. Device state, transfers and open bus are not simulated.

Enhancement chips, extended maps, interleaved layouts and save persistence are outside scope. Use **Raw Binary** for manual mapping.
