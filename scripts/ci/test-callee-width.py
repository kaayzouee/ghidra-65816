#!/usr/bin/env python3

import json
import os
from pathlib import Path
import subprocess
import tempfile
import shutil

from ghidra_paths import analyze_headless

ROOT = Path(__file__).resolve().parents[2]
GHIDRA = Path(os.environ["GHIDRA_INSTALL_DIR"])


def check_returns(work: Path, entry: int, expected: list, loads: list,
                  stop=None, after=None, version=3) -> None:
    graph = json.loads((work / f"{entry:x}.json").read_text(encoding="utf-8"))
    keys = [node["key"] for node in graph["nodes"]]
    if len(keys) != len({json.dumps(key, sort_keys=True) for key in keys}):
        raise AssertionError(f"{entry:04x}: duplicate graph keys")
    returns = []
    actual = []
    for node in graph["nodes"]:
        pc = node["key"]["pc"]
        if node["instruction"].startswith("LDA "):
            actual.append((pc, node["key"]["emx"], node["bytes"]))
        for edge in node["edges"]:
            target = edge["target"]
            if target not in keys:
                raise AssertionError(f"Dangling call graph edge: {edge}")
            if edge["kind"] == "return":
                frame = node["key"]["frame"]
                if (frame["resume"] != target["pc"] or frame["expected"] != node["instruction"]
                        or frame["saved"] != target["saved"] or frame.get("caller") != target.get("frame")
                        or node["key"]["carry"] != target["carry"]):
                    raise AssertionError(f"Incorrect return frame: {node}")
                returns.append((pc, target["pc"], target["emx"]))
    if sorted(returns) != expected or sorted(actual) != loads:
        raise AssertionError(f"{entry:04x}: unexpected returns {returns} or loads {actual}")
    if stop:
        stopped = [node for node in graph["nodes"] if (node["key"]["pc"], node.get("stop")) == stop]
        if len(stopped) != 1:
            raise AssertionError(f"{entry:04x}: expected one stop {stop}")
        edges = stopped[0]["edges"]
        if ([(edge["kind"], edge["target"]["pc"]) for edge in edges] != ([after] if after else [])
                or any("frame" in edge["target"] for edge in edges)):
            raise AssertionError(f"{entry:04x}: unexpected stop successors {edges}")
    if graph["schemaVersion"] != version or graph["frontier"]:
        raise AssertionError(f"{entry:04x}: expected a complete call graph")


def main() -> None:
    rom = bytearray(0x8004)
    cases = {
        0x8200: "c2 30 20 10 82 a9 12 a2 34 db",
        0x8210: "e2 30 60",
        0x8240: "c2 30 20 50 82 a9 34 12 a2 78 56 db",
        0x8250: "ea 60",
        0x8280: "c2 30 20 90 82 a9 34 12 a2 78 56 db",
        0x8290: "d0 02 e2 30 60",
        0x82c0: "e2 30 20 d0 82 a9 34 12 a2 78 56 db",
        0x82d0: "c2 30 60",
        0x8300: "c2 30 20 10 83 a9 12 a2 34 db",
        0x8310: "e2 30 60",
        0x8340: "c2 30 22 50 83 00 a9 12 a2 34 db",
        0x8350: "e2 30 6b",
        0x8380: "c2 30 20 90 83 a9 12 a2 34 12 db",
        0x8390: "e2 20 60",
        0x83c0: "e2 30 20 d0 83 a9 12 a2 34 12 db",
        0x83d0: "c2 10 60",
        0x8400: "c2 30 20 10 84 a9 34 12 a2 78 56 db",
        0x8410: "e2 31 60",
        0x8440: "c2 30 20 50 84 a9 34 12 a2 78 db",
        0x8450: "e2 10 60",
        0x8480: "e2 30 20 90 84 a9 34 12 a2 78 db",
        0x8490: "c2 20 60",
        0x84c0: "c2 30 20 d0 84 a9 12 a2 34 db",
        0x84d0: "e2 20 e2 10 60",
        0x8500: "e2 30 20 10 85 a9 34 12 a2 78 56 db",
        0x8510: "c2 20 c2 10 60",
        0x8540: "c2 30 20 50 85 a9 34 12 a2 78 db",
        0x8550: "e2 30 c2 20 60",
        0x8580: "c2 30 20 90 85 a9 34 12 a2 78 56 db",
        0x8590: "e2 20 d0 02 e2 10 60",
        0x85c0: "c2 30 20 d0 85 a9 34 12 a2 78 56 db",
        0x85d0: "e2 20 ea e2 10 60",
        0x8600: "c2 30 20 10 86 a9 12 a2 34 db",
        0x8610: "e2 30 60",
        0x8640: "c2 30 20 50 86 a9 12 a2 20 60 ea ea",
        0x8650: "e2 30 60",
        0x8680: "d0 01 a9 e2 20 20 a0 86 a9 34 12 a2 78 db",
        0x86a0: "e2 10 60",
        0x86c0: "c2 30 20 d0 86 a9 12 a2 34 db",
        0x86d0: "d0 03 e2 30 60 e2 30 60",
        0x8700: "c2 30 20 20 87 a9 34 12 a2 78 db",
        0x8720: "08 e2 20 28 20 40 87 d0 01 60 60",
        0x8740: "e2 10 60",
        # Two calls to the same leaf with identical live flags, then a mismatched RTL.
        0x8780: "38 08 20 90 87 28 20 90 87 20 a0 87 a9 34 12 db",
        0x8790: "18 60",
        0x87a0: "6b",
        0x87b0: "20 b0 87 60",  # Recursive JSR
        0x87c0: "20 d0 87 a9 34 12 db",
        0x87d0: "8d 00 12 60",  # Possible write to the return address
        0x8800: "20 04 88 db 08 60",  # Outstanding PHP
        0x8810: "20 14 88 db 5c 00 00 01",  # RTS in another bank
        0x8820: "20 24 88 db 08 08 08 08 08 28 28 28 28 60",  # PHP overflow
        0x8830: "20 34 88 db 38 fb 60",  # Enter emulation in a callee
        0x8840: "20 44 88 db 60",  # Emulation-mode call
        0x8850: "22 01 00 01 a9 12 db",  # Cross-bank JSL
        0x10000: "60 e2 30 6b",
    }
    for address, contents in cases.items():
        data = bytes.fromhex(contents)
        offset = address - 0x8000
        rom[offset:offset + len(data)] = data

    with tempfile.TemporaryDirectory(prefix="65816-callee-width-") as temp:
        work = Path(temp)
        binary = work / "callee-width.bin"
        binary.write_bytes(rom)
        report = work / "widths.txt"
        project = work / "project"
        project.mkdir()
        scripts = work / "scripts"
        scripts.mkdir()
        shutil.copy2(ROOT / "tests" / "G65816CalleeWidthCheck.java", scripts)
        shutil.copy2(ROOT / "scripts" / "Repair65816CalleeWidths.java", scripts)
        shutil.copy2(ROOT / "scripts" / "Explore65816Variants.java", scripts)
        repair_report = work / "repair.txt"
        command = [
            analyze_headless(GHIDRA), str(project), "callee-width",
            "-import", str(binary), "-loader", "BinaryLoader",
            "-loader-baseAddr", "0x8000", "-processor", "65816:LE:16:default",
            "-noanalysis", "-scriptPath", str(scripts),
            "-postScript", "G65816CalleeWidthCheck.java", str(report), str(repair_report),
        ]
        for entry in (0x8280, 0x8340, 0x86c0, 0x8700, 0x8780, 0x87b0, 0x87c0,
                      0x8800, 0x8810, 0x8820, 0x8830, 0x8840, 0x8850):
            command.extend(["-postScript", "Explore65816Variants.java",
                            f"{entry:x}", "111" if entry == 0x8840 else "000",
                            str(work / f"{entry:x}.json")])
        command.append("-deleteProject")
        result = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True)
        if result.returncode:
            raise RuntimeError(f"Headless callee test failed: {result.stdout}")

        found = {}
        for line in report.read_text(encoding="utf-8").splitlines():
            address, lda, ldx = line.split("|")
            found[int(address, 16)] = (int(lda), int(ldx))

        expected = {
            0x8200: (2, 2),
            0x8240: (3, 3),
            0x8280: (3, 3),
            0x82c0: (3, 3),
            0x8300: (3, 0),
            0x8340: (2, 2),
            0x8380: (2, 3),
            0x83c0: (2, 3),
            0x8400: (3, 3),
            0x8440: (3, 2),
            0x8480: (3, 2),
            0x84c0: (2, 2),
            0x8500: (3, 3),
            0x8540: (3, 2),
            0x8580: (3, 3),
            0x85c0: (3, 3),
            0x8600: (3, 0),
            0x8640: (3, 0),
            0x86c0: (2, 2),
            0x8700: (3, 2),
        }
        if found != expected:
            raise AssertionError(f"Callee widths: expected {expected}, got {found}")
        if repair_report.read_text(encoding="utf-8").strip() != "REPAIRED|12":
            raise AssertionError("Expected exactly twelve isolated call repairs")
        # The explorer can retain both conflicting continuations without repairing either.
        check_returns(work, 0x8280, [(0x8294, 0x8285, "000"), (0x8294, 0x8285, "011")],
                      [(0x8285, "000", "a93412"), (0x8285, "011", "a934")])
        check_returns(work, 0x8340, [(0x8352, 0x8346, "011")], [(0x8346, "011", "a912")])
        check_returns(work, 0x86c0, [(0x86d4, 0x86c5, "011"), (0x86d7, 0x86c5, "011")],
                      [(0x86c5, "011", "a912")])
        check_returns(work, 0x8700, [(0x8729, 0x8705, "001"), (0x872a, 0x8705, "001"),
                                     (0x8742, 0x8727, "001")], [(0x8705, "001", "a93412")])
        check_returns(work, 0x8780, [(0x8791, 0x8785, "000"), (0x8791, 0x8789, "000")],
                      [], (0x87a0, "mismatched-return"))
        check_returns(work, 0x87b0, [], [], (0x87b0, "call-depth-limit"))
        check_returns(work, 0x87c0, [], [], (0x87d0, "lost-return-state"), ("next", 0x87d3))
        check_returns(work, 0x8800, [], [], (0x8805, "unbalanced-return"))
        check_returns(work, 0x8810, [], [], (0x10000, "return-bank-mismatch"))
        check_returns(work, 0x8820, [], [], (0x8828, "lost-return-state"), ("next", 0x8829))
        check_returns(work, 0x8830, [], [], (0x8835, "lost-return-state"), ("C=1", 0x8836))
        check_returns(work, 0x8840, [], [], (0x8840, "unknown-return-state"), ("call", 0x8844), version=2)
        check_returns(work, 0x8850, [(0x10003, 0x8854, "011")], [(0x8854, "011", "a912")])
        print("Callee widths: twelve isolated repairs; user references and "
              "overlapping instructions preserved")


if __name__ == "__main__":
    main()
