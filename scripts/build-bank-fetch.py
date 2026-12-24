#!/usr/bin/env python3
"""Build and validate a matched Ghidra and 65816 extension outside the repository."""

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile

ROOT = Path(__file__).resolve().parents[1]
UPSTREAM = "https://github.com/NationalSecurityAgency/ghidra.git"
PATCH_DIR = ROOT / "patches/ghidra"
DEFAULT_TARGET = "12.3-dev"
# Each tuple pins the source commit, patch filenames, and resulting Git tree.
TARGETS = {
    "12.3-dev": (
        "c5dfd33d93f7368e8a8b569c18a5d33af834e4f8",
        ("0001-bank-local-fetch.patch", "0002-follow-flow-wrapped-range.patch"),
        "95b40ca08faad10983d1bcbf8b00a3dc822a5b09",
    ),
    "12.1": (
        "7e89d94e3478f0b1931c34882a0f606fdb06961f",
        ("bank-fetch-12.1.patch",),
        "e4f046d028c7a9dd4c50336fdd8ee4b6929eeeef",
    ),
    "12.1.2": (
        "c0f584bf229fffba61b36431f3ce30c0c3e4e682",
        ("bank-fetch-12.1.patch",),
        "6646ca9514cc16b2939eef446a382f884499438f",
    ),
    "12.1.3": (
        "8b4c91d4d5bd1549622bfbade0df199585b98365",
        ("bank-fetch-12.1.patch",),
        "09bd26ea372b0dae2c5c76fc552fe46df3456eb4",
    ),
    "12.1.4": (
        "8b6bbb857accdfa20dc5b2f5dea471178c2e9fbc",
        ("bank-fetch-12.1.patch",),
        "b9547e2560b03c932e6207ad023e56709e98b468",
    ),
    "12.2": (
        "8ca9077040cc43cd790babcfccf19475622a3e9a",
        ("bank-fetch-12.2.patch",),
        "6525b4d37db30319292981c53cdb2b76e92986c9",
    ),
}


def run(cwd, *args, **kwargs):
    print("+", *args, flush=True)
    subprocess.run(args, cwd=cwd, check=True, **kwargs)


def git(cwd, *args):
    return subprocess.check_output(["git", *args], cwd=cwd, text=True).strip()


def check_source(source, base):
    if Path(git(source, "rev-parse", "--show-toplevel")).resolve() != source:
        raise SystemExit("Pass the root of the Ghidra checkout")
    revision = git(source, "rev-parse", "HEAD")
    if revision != base:
        raise SystemExit(f"Expected Ghidra {base}, got {revision}")
    if git(source, "status", "--porcelain", "--untracked-files=all"):
        raise SystemExit("Ghidra checkout has local changes or untracked files")


def prepare(output, source, target):
    base, patches, patched_tree = TARGETS[target]
    if source:
        check_source(source, base)
    output.mkdir(parents=True, exist_ok=False)
    core = output / "ghidra"
    if source:
        run(output, "git", "clone", "--no-checkout", source, core)
    else:
        run(output, "git", "init", core)
        run(core, "git", "fetch", "--depth=1", UPSTREAM, base)
    if os.name == "nt":
        run(core, "git", "config", "--local", "core.longpaths", "true")
    run(core, "git", "checkout", "--detach", base)
    check_source(core, base)
    for filename in patches:
        patch = PATCH_DIR / filename
        run(core, "git", "apply", "--index", "--check", patch)
        run(core, "git", "apply", "--index", patch)
    if git(core, "write-tree") != patched_tree:
        raise SystemExit("Patched Ghidra tree differs from the pinned patch series")
    if source and (source / "dependencies/downloads").is_dir():
        shutil.copytree(source / "dependencies/downloads", core / "dependencies/downloads")
    return core


def unpack(archive, destination):
    destination.mkdir()
    with zipfile.ZipFile(archive) as package:
        for entry in package.infolist():
            path = Path(package.extract(entry, destination))
            if entry.is_dir():
                continue
            stamp = time.mktime(entry.date_time + (0, 0, -1))
            os.utime(path, (stamp, stamp))
            if os.name != "nt":
                path.chmod(path.stat().st_mode | ((entry.external_attr >> 16) & 0o111))


def stage_extension(stage):
    stage.mkdir()
    for name in ("build.gradle", "extension.properties", "Module.manifest", "INSTALL.md",
                 "LICENSE", "CONTRIBUTORS"):
        shutil.copy2(ROOT / name, stage)
    for name in ("src/main", "data"):
        shutil.copytree(ROOT / name, stage / name, ignore=shutil.ignore_patterns("*.sla"))
    (stage / "scripts").mkdir()
    for script in (ROOT / "scripts").glob("*.java"):
        shutil.copy2(script, stage / "scripts")

    languages = stage / "data/languages"
    spec = languages / "65816.pspec"
    tree = ET.parse(spec, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)))
    processor = tree.getroot()
    if processor.tag != "processor_spec" or processor.find("properties") is not None:
        raise SystemExit("Unexpected 65816.pspec layout")
    properties = ET.Element("properties")
    processor.insert(0, properties)
    ET.SubElement(properties, "property", key="instructionBankBits", value="16")
    ET.SubElement(properties, "property", key="maximumInstructionLength", value="4")
    ET.indent(tree)
    tree.write(spec, encoding="utf-8", xml_declaration=True)

    definitions = languages / "65816.ldefs"
    tree = ET.parse(definitions, parser=ET.XMLParser(target=ET.TreeBuilder(insert_comments=True)))
    language = tree.find("language[@id='65816:LE:16:default']")
    if language is None or language.get("version") != "1.0":
        raise SystemExit("Unexpected 65816 language version")
    language.set("version", "1.1")
    ET.indent(tree)
    tree.write(definitions, encoding="utf-8", xml_declaration=True)


def single_match(directory, pattern):
    matches = list(directory.glob(pattern))
    if len(matches) != 1:
        raise SystemExit(f"Expected one {pattern} in {directory}, found {len(matches)}")
    return matches[0]


def build_extension(output, core, gradle):
    distribution = single_match(core / "build/dist", "ghidra_*.zip")
    installed = output / "validation"
    unpack(distribution, installed)
    home = single_match(installed, "ghidra_*")
    extension = output / "ghidra-65816"
    stage_extension(extension)
    env = dict(os.environ, GHIDRA_INSTALL_DIR=str(home), GHIDRA_BANK_WRAP_REQUIRED="1")
    env.pop("GHIDRA_EXTERNAL_MODULES", None)
    run(extension, gradle, "buildExtension", env=env)
    archive = single_match(extension / "dist", "*.zip")
    extensions = home / "Ghidra/Extensions"
    with zipfile.ZipFile(archive) as package:
        package.extractall(extensions)
    run(ROOT, sys.executable, "scripts/ci/test-bank-boundary.py", env=env)
    matching = output / (archive.stem + "-bank-fetch.zip")
    archive.rename(matching)
    print(f"Validated distribution: {distribution}\nMatching extension: {matching}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=TARGETS, default=DEFAULT_TARGET,
                        help="pinned source target (default: %(default)s)")
    parser.add_argument("--source", type=Path, help="clean checkout at the selected target pin")
    parser.add_argument("--output", required=True, type=Path, help="new directory outside the repo")
    args = parser.parse_args()
    output = args.output.resolve()
    source = args.source.resolve() if args.source else None
    if output.exists() or output.is_relative_to(ROOT) or (source and output.is_relative_to(source)):
        parser.error("choose a new output directory outside both checkouts")
    core = prepare(output, source, args.target)
    gradle = core / ("gradlew.bat" if os.name == "nt" else "gradlew")
    run(core, gradle, "-I", "gradle/support/fetchDependencies.gradle")
    run(core, gradle, "buildGhidra")
    build_extension(output, core, gradle)


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Bank-fetch build failed: {error}")
