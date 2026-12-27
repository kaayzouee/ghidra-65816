# Ghidra program-bank fetch patch

Apply [bank-fetch-12.3-dev.patch](bank-fetch-12.3-dev.patch) to [NationalSecurityAgency/ghidra](https://github.com/NationalSecurityAgency/ghidra.git) at [c5dfd33d93f7368e8a8b569c18a5d33af834e4f8](https://github.com/NationalSecurityAgency/ghidra/commit/c5dfd33d93f7368e8a8b569c18a5d33af834e4f8) (12.3 DEV). A version number alone does not identify this source tree.

The patch combines bank-local instruction fetch and extent, wrapped instruction coverage in forward and backward flow sets, and correct simple/basic block coverage, edges and iteration. The original bank-local fetch patch is by Enn Queue, [kaayzouee/ghidra commit 4c664da917e11262f587b5c752ca46c0441bbf1f](https://github.com/kaayzouee/ghidra/commit/4c664da917e11262f587b5c752ca46c0441bbf1f), whose sole parent is the base above. The consolidated patch retains those changes and the follow-flow and block-model fixes.

The [build script](../../scripts/build-bank-fetch.py) checks the applied tree against `1b9eb64252e264186a9a124384116b57c63310f1` before running Gradle. See [Development](../../DEVELOPMENT.md#patched-ghidra) for the build and strict test.

The patch modifies Ghidra SoftwareModeling. Its Ghidra material retains the upstream [Apache 2.0 license](LICENSE) and [NOTICE](NOTICE). These files are separate from the MIT extension and excluded from the extension ZIP.

## Release backports

Each release family has one consolidated patch carrying the same core changes and retaining upstream licensing and attribution. The 12.1.x patch adapts the older `CodeManager` undefined-data lookup and `InstructionDB` imports; the 12.2 patch is based on a clean three-way application to that release.

- [bank-fetch-12.1.patch](bank-fetch-12.1.patch): 12.1, 12.1.2, 12.1.3 and 12.1.4.
- [bank-fetch-12.2.patch](bank-fetch-12.2.patch): 12.2.

The build script pins each release commit and its resulting tree separately. Use `--target <version>` to build and strictly validate the matching pair; a successful application alone does not establish runtime support. The release matrix is manual-only.
