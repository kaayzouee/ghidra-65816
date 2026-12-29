# Development

## Toolchain

| Ghidra | Java | Gradle |
| --- | --- | --- |
| 12.1, 12.1.2–12.1.4 | 21 | 8.5 |
| 12.2 | 25 | 9.1.0 |

## Build and test

For stock Ghidra, build the extension ZIP in `dist/` and run the local checks.

```bash
export GHIDRA_INSTALL_DIR=/path/to/ghidra
gradle buildExtension
python3 -m unittest discover --start-directory tests --verbose
bash scripts/ci/compile-sleigh.sh "$GHIDRA_INSTALL_DIR"
```

## Runtime P-code

For Ghidra 12.1.4, prepare the external module before testing.

```bash
export GHIDRA_EXTERNAL_MODULES="$PWD/build/harness-modules/ghidra-65816"
mkdir -p "$GHIDRA_EXTERNAL_MODULES"
cp Module.manifest "$GHIDRA_EXTERNAL_MODULES/Module.manifest"
bash scripts/ci/compile-sleigh.sh "$GHIDRA_INSTALL_DIR" "$GHIDRA_EXTERNAL_MODULES/data/languages"
gradle test
```

## SNES loader

Set the installation path to the clean Ghidra instance. Install the matching ZIP there, then run

```bash
export GHIDRA_INSTALL_DIR=/path/to/clean/ghidra
python3 scripts/ci/test-snes-loader.py
```

## Patched Ghidra

Stock Ghidra fetches instructions linearly across bank boundaries. The [pinned Ghidra patches](patches/ghidra/README.md) and matching extension enable bank-local fetch. The default target is 12.3 DEV.

### Build

Use Git, a 64-bit JDK matching the target (21 for 12.1.x, 25 for 12.2 and 12.3 DEV), Python 3.9–3.14 for 12.1.x or 3.9–3.15 for 12.2 and 12.3 DEV (with pip) and the [native build tools](https://github.com/NationalSecurityAgency/ghidra/blob/c5dfd33d93f7368e8a8b569c18a5d33af834e4f8/README.md). Linux and macOS need GCC or Clang and make. Windows needs MSVC, the Windows SDK and C++ ATL. Ghidra's Gradle wrapper downloads dependencies.

From the extension root, choose a new output directory outside both checkouts. Keep the path short on Windows. To fetch the pinned source automatically, run

```bash
python3 scripts/build-bank-fetch.py --output ../bank-build
```

For a supported release target, select its pinned source instead, for example:

```bash
python3 scripts/build-bank-fetch.py --target 12.2 --output ../bank-build-12.2
```

Alternatively, supply a clean checkout at the selected target's exact base revision. The following example uses the default DEV target.

```bash
git init ../ghidra-base
git -C ../ghidra-base fetch --depth=1 https://github.com/NationalSecurityAgency/ghidra.git c5dfd33d93f7368e8a8b569c18a5d33af834e4f8
git -C ../ghidra-base checkout --detach FETCH_HEAD
python3 scripts/build-bank-fetch.py --source ../ghidra-base --output ../bank-build
```

The script applies the patch in a separate checkout, verifies the Git tree and builds Ghidra. It builds the extension against that distribution and tests the pair in a `validation/` copy. Only the staged language uses version 1.1, `instructionBankBits=16` and `maximumInstructionLength=4`.

### Install and migrate

1. Wait for the script to print both validated ZIP paths. Extract the distribution from `../bank-build/ghidra/build/dist/` into a separate directory on the build platform. Launch `ghidraRun` or `ghidraRun.bat` there.
2. Remove other 65816 modules visible to that installation. Use **File → Install Extensions → +** to install `../bank-build/*-bank-fetch.zip`, enable it and restart.
3. Prefer a fresh import. For existing projects, back up first and review processor context and manual flow overrides. Clear affected instructions and conflicting code at the bank starts, then redisassemble from the original opcode with the correct CPU state. Old decodes and repairs do not migrate automatically. Restore the backup to return to stock Ghidra.

To repeat the strict check against the installed pair, run

```bash
export GHIDRA_INSTALL_DIR=/path/to/patched/ghidra
GHIDRA_BANK_WRAP_REQUIRED=1 python3 scripts/ci/test-bank-boundary.py
```

## Bank boundaries

[Repair65816BankFallthrough.java](scripts/Repair65816BankFallthrough.java) corrects flow for instructions ending at `$xx:FFFF`. Back up the project first. It skips straddling instructions and manual overrides. A headless argument specifies the report path.

Stock CI runs `python3 scripts/ci/test-bank-boundary.py` as characterization of the known limitation, including the parser and repair probes. The optional stock workflow input `require_bank_wrap` deliberately fails on linear fetch. The patched build requires wrapped bytes, the correct successor, complete forward and backward function flow, and correct simple/basic block coverage, edges and iteration before any repairs. The default DEV patched-build CI runs for changes to the patches, staged extension inputs, build script, or strict-test inputs. The optional **Patched Ghidra releases (maintainers only)** workflow runs the five release source builds and the same strict check only on manual dispatch; the ordinary stock matrix is unchanged. See [Design findings](docs/program-bank-boundary-design.md).

## CPU changes

Add a failing regression, then check the [W65C816S datasheet](https://www.westerndesigncenter.com/wdc/documentation/w65c816s.pdf) and an independent implementation. Run focused tests and review CI.

The optional full SingleStepTests workflow runs 25,600 cases. Restrict manual dispatch to maintainers through **Settings → Actions → Policies**.

## Update Ghidra versions

Update version, date, SHA-256, Java and Gradle together in `.github/workflows/sleigh.yml`. Use [official releases](https://github.com/NationalSecurityAgency/ghidra/releases). Validate the full SingleStepTests pin separately.

## Release notes

Follow the [Ghidra release description](https://github.com/NationalSecurityAgency/ghidra/releases) format for every release. Keep the description short and use these four entries in order:

- **What's New:** one brief summary of the changes since the previous release.
- **Change History:** a GitHub comparison link from the previous release tag to the new tag.
- **Getting Started:** link to the installation guide at the new tag.
- **SHA-256:** include the actual SHA-256 digest for each uploaded release asset, with its filename. Generate or verify the digests against the final assets and attach a matching checksum manifest when publishing multiple assets.

Do not reuse checksums from an older release or publish a release with missing expected assets.

See [Contributing](CONTRIBUTING.md) for PR requirements.
