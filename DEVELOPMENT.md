# Development

## Toolchain

| Ghidra | Java | Gradle |
| --- | --- | --- |
| 12.1, 12.1.2–12.1.4 | 21 | 8.5 |
| 12.2 | 25 | 9.1.0 |

## Build and test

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

## Bank boundaries

[Repair65816BankFallthrough.java](scripts/Repair65816BankFallthrough.java) corrects flow for instructions ending at `$xx:FFFF`. Back up the project first. It skips straddling instructions and manual overrides. A headless argument specifies the report path.

Normal CI characterizes the limitation. To require hardware-correct fetch, run **SLEIGH validation** with `require_bank_wrap` enabled. This currently fails. See [Design findings](docs/program-bank-boundary-design.md).

## CPU changes

Add a failing regression, then check the [W65C816S datasheet](https://www.westerndesigncenter.com/wdc/documentation/w65c816s.pdf) and an independent implementation. Run focused tests and review CI.

The optional full SingleStepTests workflow runs 25,600 cases. Restrict manual dispatch to maintainers through **Settings → Actions → Policies**.

## Update Ghidra versions

Update version, date, SHA-256, Java and Gradle together in `.github/workflows/sleigh.yml`. Use [official releases](https://github.com/NationalSecurityAgency/ghidra/releases). Validate the full SingleStepTests pin separately.

See [Contributing](CONTRIBUTING.md) for PR requirements.
