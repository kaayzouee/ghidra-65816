#!/usr/bin/env python3
"""Run a focused headless disassembly regression against the installed Ghidra."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from ghidra_paths import analyze_headless

ROOT = Path(__file__).resolve().parents[2]
GHIDRA = Path(os.environ["GHIDRA_INSTALL_DIR"])
ROM = bytes.fromhex("""
    78 18 fb a2 03 9e 40 21 a9 80 8d 00 21 c9 c1 f0 03
    ce 30 0f 89 20 d0 02 8b ab 20 32 80 c2 30 a2 cd 9b
    a0 ff 1f c0 e5 3d 29 ff 7f 89 00 40 a9 78 22 40 c2
    20 a9 34 12 18 69 01 01 8d 00 03 e2 20 60
""")

XCE_CASES = [
    "38 fb c2 30 a9 12 60",
    "38 fb c2 30 a9 34 60",
    "18 fb c2 30 a9 34 12 60",
    "18 fb c2 30 a9 34 12 60",
    "e2 01 fb c2 30 a9 56 60",
    "c2 01 fb c2 30 a9 78 56 60",
    "18 80 01 38 fb c2 30 a9 34 12 60",
    "18 d0 01 38 fb c2 30 a9 34 12 60",
]
ROM = ROM.ljust(0x100, bytes(1)) + b"".join(
    bytes.fromhex(case).ljust(0x10, bytes(1)) for case in XCE_CASES
)

ROM = ROM.ljust(0x240, bytes(1)) + bytes.fromhex(
    "d0 02 e2 20 a9 12 ea 60"
).ljust(0x10, bytes(1)) + bytes.fromhex("d0 02 ea ea a9 12 34 60")

STATUS_CASES = [
    "08 e2 30 28 a9 12 ea 60",
    "38 ea fb c2 30 a9 12 ea 60",
    "38 d0 01 a9 18 ea fb c2 30 a9 12 ea 60",
    "f4 20 10 28 a9 12 ea 60",          # PEA low byte: M=1, X=0
    "f4 10 20 28 28 a9 12 ea 60",       # PEA high byte after two pulls
    "08 e2 30 08 28 28 a9 12 ea 60",   # Nested PHP saves
    "08 e2 30 48 28 a9 12 ea 60",      # Unknown PHA masks saved status
    "38 08 18 28 fb 60",               # SEC PHP CLC PLP XCE RTS
    # Save M/X/C = 00?, 000, 001, 111, 110. SEC changes Carry before the first pull.
    "08 18 08 38 08 e2 30 08 18 08 38 28 28 28 28 28",
]
ROM = ROM.ljust(0x280, bytes(1)) + b"".join(
    bytes.fromhex(case).ljust(0x10, bytes(1)) for case in STATUS_CASES
)

EXPECTED = {
    0x8000: ("SEI", 1), 0x8001: ("CLC", 1), 0x8002: ("XCE", 1),
    0x8003: ("LDX", 2), 0x8005: ("STZ", 3), 0x8008: ("LDA", 2),
    0x800A: ("STA", 3), 0x800D: ("CMP", 2), 0x800F: ("BEQ", 2),
    0x8011: ("DEC", 3), 0x8014: ("BIT", 2), 0x8016: ("BNE", 2),
    0x8018: ("PHB", 1), 0x8019: ("PLB", 1), 0x801A: ("JSR", 3),
    0x801D: ("REP", 2), 0x801F: ("LDX", 3), 0x8022: ("LDY", 3),
    0x8025: ("CPY", 3), 0x8028: ("AND", 3), 0x802B: ("BIT", 3),
    0x802E: ("LDA", 3), 0x8031: ("RTI", 1), 0x8032: ("REP", 2),
    0x8034: ("LDA", 3), 0x8037: ("CLC", 1), 0x8038: ("ADC", 3),
    0x803B: ("STA", 3), 0x803E: ("SEP", 2), 0x8040: ("RTS", 1),
    0x8250: ("BNE", 2), 0x8253: ("NOP", 1), 0x8254: ("LDA", 3),
}


def variant_key(state):
    return state["pc"], state["emx"], state["carry"], tuple(state["saved"])


def variant_nodes(path: Path) -> dict:
    graph = json.loads(path.read_text(encoding="utf-8"))

    nodes = {variant_key(node["key"]): node for node in graph["nodes"]}
    if graph["schemaVersion"] != 2 or len(nodes) != len(graph["nodes"]) or graph["frontier"]:
        raise AssertionError(f"Expected a complete v2 graph with unique keys: {path}")
    for node in nodes.values():
        for edge in node["edges"]:
            if variant_key(edge["target"]) not in nodes:
                raise AssertionError(f"Dangling variant edge: {edge}")

    return nodes


def check_variants(path: Path) -> None:
    nodes = variant_nodes(path)
    if len(nodes) != 7:
        raise AssertionError(f"Expected the seven-node join graph, got {list(nodes)}")
    for mode, encoded, width, successor in (
        ("000", "a912ea", 2, 0x8247),
        ("010", "a912", 1, 0x8246),
    ):
        lda = nodes[0x8244, mode, "?", ()]
        if lda["bytes"] != encoded or not lda["instruction"].startswith("LDA "):
            raise AssertionError(f"Unexpected LDA variant: {lda}")
        if [(e["kind"], variant_key(e["target"])) for e in lda["edges"]] != [
            ("next", (successor, mode, "?", ()))
        ]:
            raise AssertionError(f"Wrong LDA successor: {lda}")
        # A and C share register offset 0x10. Only the wide load writes both bytes.
        accumulator = {"space": "register", "offset": "10", "size": width}
        if lda["pcodeStatus"] != "generated" or not any(
            op["opcode"] == "COPY" and op.get("output") == accumulator for op in lda["pcode"]
        ):
            raise AssertionError(f"Wrong accumulator write: {lda}")
    nop = nodes[0x8246, "010", "?", ()]
    if nop["instruction"] != "NOP" or nop["pcodeStatus"] != "empty" or nop["pcode"]:
        raise AssertionError(f"Expected NOP with empty P-code: {nop}")


def check_status_variants(nested: Path, masked: Path) -> None:
    nodes = variant_nodes(nested)
    # All native paths have live M=X=1 at the inner PLP, but distinct outer saves.
    for mode in ("000", "001", "010", "011", "111"):
        live = "111" if mode == "111" else "011"
        outer = mode[1:] + "?"
        for pc, saved, target in (
            (0x82d4, ("11?", outer), (0x82d5, live, "?", (outer,))),
            (0x82d5, (outer,), (0x82d6, mode, "?", ())),
        ):
            pull = nodes[pc, live, "?", saved]
            if [variant_key(e["target"]) for e in pull["edges"]] != [target]:
                raise AssertionError(f"Incorrect nested PLP transfer: {pull}")
        lda = nodes[0x82d6, mode, "?", ()]
        if lda["bytes"] != ("a912ea" if mode[1] == "0" else "a912"):
            raise AssertionError(f"Wrong LDA after nested PLP: {lda}")
    pull = variant_nodes(masked)[0x82e4, "011", "?", ()]
    if pull["edges"] or pull.get("stop") != "unknown-pulled-status":
        raise AssertionError(f"PHA should hide the PHP save: {pull}")


def check_saved_carry_and_limit(carry: Path, limit: Path) -> None:
    xce = variant_nodes(carry)[0x82f4, "000", "1", ()]
    if [(e["kind"], variant_key(e["target"])) for e in xce["edges"]] != [
        ("C=1", (0x82f5, "111", "0", ()))
    ]:
        raise AssertionError(f"XCE should use the restored Carry: {xce}")

    nodes = variant_nodes(limit)
    saved = ("110", "111", "001", "000")
    current = (0x830b, "011", "1", saved)
    for pc, (mode, bit) in enumerate(
        (("011", "0"), ("011", "1"), ("000", "1"), ("000", "0")), start=0x830c
    ):
        pull = nodes[current]
        saved = saved[1:]
        current = (pc, mode, bit, saved)
        if [variant_key(e["target"]) for e in pull["edges"]] != [current]:
            raise AssertionError(f"Wrong PLP restoration at the save limit: {pull}")
    last = nodes[current]
    if last["edges"] or last.get("stop") != "unknown-pulled-status":
        raise AssertionError(f"Fifth PLP should stop after eviction: {last}")


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="65816-issue-test-") as temporary:
        work = Path(temporary)
        rom_path = work / "issues.bin"
        rom_path.write_bytes(ROM)
        output = work / "result.txt"
        project = work / "project"
        project.mkdir()
        scripts = work / "scripts"
        scripts.mkdir()
        shutil.copy2(ROOT / "tests" / "G65816IssueCheck.java", scripts)
        shutil.copy2(ROOT / "scripts" / "Flag65816XceCarryJoins.java", scripts)
        shutil.copy2(ROOT / "scripts" / "Repair65816Status.java", scripts)
        shutil.copy2(ROOT / "scripts" / "Recover65816DataReferences.java", scripts)
        shutil.copy2(ROOT / "scripts" / "Explore65816Variants.java", scripts)
        variants = work / "variants.json"
        nested = work / "nested.json"
        masked = work / "masked.json"
        carry = work / "carry.json"
        limit = work / "limit.json"
        join_report = work / "xce-joins.txt"
        command = [
            analyze_headless(GHIDRA), str(project), "issues",
            "-import", str(rom_path), "-loader", "BinaryLoader",
            "-loader-baseAddr", "0x8000", "-processor", "65816:LE:16:default",
            "-noanalysis", "-scriptPath", str(scripts),
            "-postScript", "G65816IssueCheck.java", str(output), "8000", "8032", str(variants),
            "-postScript", "Flag65816XceCarryJoins.java", str(join_report),
            "-postScript", "Explore65816Variants.java", "82d0", "all", str(nested),
            "-postScript", "Explore65816Variants.java", "82e0", "000", str(masked),
            "-postScript", "Explore65816Variants.java", "82f0", "000", str(carry),
            "-postScript", "Explore65816Variants.java", "8300", "000", str(limit),
            "-deleteProject",
        ]
        completed = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True)
        if completed.returncode:
            raise RuntimeError(
                "analyzeHeadless failed with exit code "
                f"{completed.returncode}:\\n{completed.stdout}"
            )
        listing, separator, decompiled = output.read_text(encoding="utf-8").partition(
            "=== decompile"
        )
        if not separator:
            raise AssertionError("Headless test did not produce decompiler output")

        check_variants(variants)
        check_status_variants(nested, masked)
        check_saved_carry_and_limit(carry, limit)
        actual = {}
        for line in listing.splitlines():
            fields = line.split("|")
            if len(fields) != 4:
                continue
            address, selfrefs, length, mnemonic = fields
            actual[int(address, 16)] = (mnemonic, int(length), int(selfrefs))

        for address, (mnemonic, length) in EXPECTED.items():
            got = actual.get(address)
            if got is None or got[:2] != (mnemonic, length):
                raise AssertionError(
                    f"{address:06x}: expected {mnemonic}/{length}, got {got}"
                )
        bypass = actual.get(0x8167)
        if bypass is None or bypass[:2] != ("LDA", 3):
            raise AssertionError(
                f"Unconditional branch bypassing SEC should preserve native LDA/3: {bypass}"
            )
        merge_lines = [
            line for line in listing.splitlines() if line.startswith("XCE_BRANCH|")
        ]
        if len(merge_lines) != 1:
            raise AssertionError(f"Missing XCE branch-merge diagnostic: {merge_lines}")
        merge_length = int(merge_lines[0].split("|")[1])
        if merge_length not in (2, 3):
            raise AssertionError(f"Unexpected LDA length at ambiguous XCE: {merge_length}")

        joins = join_report.read_text(encoding="utf-8").splitlines()
        if joins != ["XCE_JOIN|008174|008171|SEC"]:
            raise AssertionError(f"Expected only the conditional XCE join warning: {joins}")

        if ("Flag65816XceCarryJoins.java> 008244 LDA from 008242 [M1 X0 E0] "
                "and 008240 [M0 X0 E0]") not in completed.stdout:
            raise AssertionError("Missing conflicting M/X join:\n" + completed.stdout)
        if "Flag65816XceCarryJoins.java> 008254 " in completed.stdout:
            raise AssertionError("Matching M/X join incorrectly reported:\n" + completed.stdout)

        bad_references = [
            f"{address:06x}" for address, (_, _, selfrefs) in actual.items()
            if selfrefs != 0
        ]
        if bad_references:
            raise AssertionError("Instruction references its own bytes: " + ", ".join(bad_references))
        if "DATA_RECOVERY|PASS" not in decompiled.splitlines():
            raise AssertionError("Data reference recovery regression failed:\\n" + completed.stdout)
        if "STATUS_RECOVERY|PASS" not in listing.splitlines():
            raise AssertionError("Status recovery regression failed:\n" + completed.stdout)
        if not any("0082a6 " in line and "unresolved." in line
                   for line in completed.stdout.splitlines()):
            raise AssertionError("Overlapping XCE path was not rejected:\n" + completed.stdout)
        if "FAILED " in decompiled or "0x35" not in decompiled or "0x13" not in decompiled:
            raise AssertionError("Decompiler did not preserve the immediate constants:\\n" + decompiled)
        print(f"Issue disassembly regressions: {len(EXPECTED)} instructions, no self references, constants preserved")
        print(f"XCE branch bypass: native LDA/3; conditional merge: LDA/{merge_length} "
              "(branch path requires 3, SEC path requires 2)")


if __name__ == "__main__":
    main()
