# Ghidra program-bank fetch patch

Apply the following series in order to [NationalSecurityAgency/ghidra](https://github.com/NationalSecurityAgency/ghidra.git) at [c5dfd33d93f7368e8a8b569c18a5d33af834e4f8](https://github.com/NationalSecurityAgency/ghidra/commit/c5dfd33d93f7368e8a8b569c18a5d33af834e4f8) (12.3 DEV). A version number alone does not identify this source tree.

1. [0001-bank-local-fetch.patch](0001-bank-local-fetch.patch) — Enn Queue, [kaayzouee/ghidra commit 4c664da917e11262f587b5c752ca46c0441bbf1f](https://github.com/kaayzouee/ghidra/commit/4c664da917e11262f587b5c752ca46c0441bbf1f). Exported with `git format-patch -1 4c664da917e11262f587b5c752ca46c0441bbf1f -o <directory>` and renamed without edits.
2. [0002-follow-flow-wrapped-range.patch](0002-follow-flow-wrapped-range.patch) adds the wrapped portion of an instruction to forward and backward flow sets.

The first commit's sole parent is the base above. The [build script](../../scripts/build-bank-fetch.py) checks the applied tree against `95b40ca08faad10983d1bcbf8b00a3dc822a5b09` before running Gradle. See [Development](../../DEVELOPMENT.md#patched-ghidra) for the build and strict test.

The patch modifies Ghidra SoftwareModeling. Its Ghidra material retains the upstream [Apache 2.0 license](LICENSE) and [NOTICE](NOTICE). These files are separate from the MIT extension and excluded from the extension ZIP.
