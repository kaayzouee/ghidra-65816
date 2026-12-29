"""Exercise auto-discovery and raw import in an installation containing the extension ZIP."""
import os
from pathlib import Path
import subprocess
import tempfile

from ghidra_paths import analyze_headless

ROOT = Path(__file__).resolve().parents[2]


def fixture(folder, hi, prefix, size, ram_code=0):
    rom = bytearray(size)
    header = 0xffc0 if hi else 0x7fc0
    rom[header:header + 21] = b"SYNTHETIC SNES".ljust(21)
    # The last-byte ROM sentinel overrides the IRQ/BRK high byte on single-bank images.
    vectors = {
        0x24: 0x8123, 0x26: 0x8123, 0x28: 0x8500, 0x2a: 0x8234, 0x2c: 0x8500, 0x2e: 0x8000,
        0x34: 0x8345, 0x36: 0x8500, 0x38: 0x8500, 0x3a: 0x8234, 0x3e: 0x8345,
    }
    if ram_code:
        vectors.update({0x24: 0, 0x26: 0xffff, 0x2a: 0x2100, 0x2e: 0x1234,
                        0x34: 0x6000, 0x3a: 0xffea, 0x3e: 0x7fff})
    for offset, value in vectors.items():
        rom[header + offset:header + offset + 2] = value.to_bytes(2, "little")
    rom[header + 21] = 0x31 if hi else 0x20
    rom[header + 22] = (1 if hi else 2) if ram_code else 0
    rom[header + 24] = ram_code
    rom[header + 23] = (size - 1).bit_length() - 10
    rom[header + 60:header + 62] = b"\x00\x80"
    code = 0x8000 if hi else 0
    rom[code:code + 15] = bytes.fromhex("a9 42 a2 17 8f 00 21 00 af 10 42 80 4c 00 80")
    rom[-1] = 0x72
    for addr in (0x8123, 0x8234, 0x8345, 0x8500):
        start = code + addr - 0x8000
        rom[start:start + 7] = bytes.fromhex("a9 34 12 a2 78 56 40")
    if size > 0x10000:
        rom[0x10000] = 0x5a
    if size in (0x180000, 0x280000):
        rom[-0x80000] = 0x83
        rom[header + 28:header + 30] = b"\xff\xff"
        repeats = 1 if size == 0x180000 else 3
        checksum = sum(rom + rom[-0x80000:] * repeats) & 0xffff
        rom[header + 28:header + 30] = (checksum ^ 0xffff).to_bytes(2, "little")
        rom[header + 30:header + 32] = checksum.to_bytes(2, "little")
    suffix = f"-ram{ram_code}" if ram_code else ""
    path = folder / f"{'hi' if hi else 'lo'}-{prefix}-{size}{suffix}.bin"
    path.write_bytes(bytes(prefix) + rom)
    return path


def reset_fixtures(folder, base):
    for case, reset, opcode in (
        ("first", 0x8000, "4c e4 ff"),
        ("second", 0x8000, "4c e5 ff"),
        ("fall", 0xffe3, "ea"),
        ("overlap", 0xffe4, "60"),
        ("later", 0x8000, "4c 10 80"),
        ("operand", 0x8000, "4c e3 ff"),
        ("paths", 0x8000, "d0 01 af 4c e4 ff 60"),
        ("wide-a", 0x8000, "4c da ff"),
        ("wide-x", 0x8000, "4c da ff"),
        ("budget", 0x8000, "4c 00 81"),
        ("long", 0x8000, "4c 00 81"),
        ("bank-end", 0x8000, "4c 00 81"),
    ):
        rom = bytearray(base)
        rom[0x7ffc:0x7ffe] = reset.to_bytes(2, "little")
        rom[0x10:0x13] = bytes.fromhex("4c e4 ff")
        rom[0x7fe3:0x7fe7] = bytes.fromhex("a9 60 60 60")
        if case in ("budget", "long", "bank-end"):
            # Avoid Ghidra's repeated-byte limit and jump over the LoROM header on step 256.
            rom[0x100:0x1ff] = bytes.fromhex("ea 18") * 127 + b"\xea"
            if case == "budget":
                rom[0x1ff:0x202] = bytes.fromhex("4c e3 ff")
                rom[0x7fe3:0x7fe7] = bytes.fromhex("ad 60 60 60")
            elif case == "long":
                rom[0x1ff:0x202] = bytes.fromhex("4c e1 ff")
                rom[0x7fe1:0x7fe6] = bytes.fromhex("af 00 21 60 60")
            else:
                rom[0x1ff:0x203] = bytes.fromhex("5c ff ff ff")
                rom[-1] = 0x60
        if case in ("wide-a", "wide-x"):
            loads = "10 a2 42 a9" if case == "wide-a" else "20 a9 42 a2"
            rom[0x7fda:0x7fe6] = bytes.fromhex(f"18 fb c2 30 e2 {loads} 60 60 60")
        code = bytes.fromhex(opcode)
        start = reset - 0x8000
        rom[start:start + len(code)] = code
        (folder / f"{case}.bin").write_bytes(rom)


def run():
    launcher = analyze_headless(Path(os.environ["GHIDRA_INSTALL_DIR"]))
    with tempfile.TemporaryDirectory() as tmp:
        folder = Path(tmp)
        roms = folder / "roms"
        roms.mkdir()
        for hi in (False, True):
            fixture(roms, hi, 0, 0x10000 if hi else 0x8000)
            fixture(roms, hi, 512, 0x20000)
            fixture(roms, hi, 0, 0x400000)
        fixture(roms, False, 0, 0x100000, 3)
        fixture(roms, False, 512, 0x200000, 5)
        fixture(roms, True, 512, 0x20000, 1)
        fixture(roms, False, 0, 0x180000)
        fixture(roms, True, 512, 0x280000, 3)
        flow = folder / "flow"
        flow.mkdir()
        reset_fixtures(flow, (roms / "lo-0-32768.bin").read_bytes())
        for mode, input_path in (
            ("flow", flow),
            ("snes", roms),
            ("analysis", roms / "hi-512-131072.bin"),
            ("analysis", roms / "lo-0-1048576-ram3.bin"),
            ("analysis", roms / "hi-512-131072-ram1.bin"),
            ("raw", roms / "lo-0-32768.bin"),
            ("raw", roms / "hi-0-65536.bin"),
        ):
            flags = [] if mode == "analysis" else ["-noanalysis"]
            if mode == "flow":
                flags = ["-preScript", "G65816SnesCheck.java", "before", str(folder)]
            if mode == "raw":
                flags += ["-loader", "BinaryLoader", "-processor", "65816:LE:16:default"]
            result = subprocess.run(
                [launcher, str(folder), mode, "-import", str(input_path),
                 *flags, "-scriptPath", str(ROOT / "tests"),
                 "-postScript", "G65816SnesCheck.java", mode, str(folder),
                 "-deleteProject"], check=False)
            result.check_returncode()
            for image in ([input_path] if input_path.is_file() else input_path.iterdir()):
                if mode == "flow" and not (folder / (image.name + ".before")).is_file():
                    raise AssertionError(f"Missing pre-analysis check for {image.name}")
                marker = folder / (image.name + ("." + mode))
                if not marker.is_file():
                    raise AssertionError(f"Missing headless verification for {image.name}")


if __name__ == "__main__":
    run()
