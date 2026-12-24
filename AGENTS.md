# Repository instructions

Read [Development](DEVELOPMENT.md) and [Supported scope](docs/SUPPORT.md) before changing behavior.

## Layout

- `data/languages/`: SLEIGH, context and compiler specs
- `src/test/`, `tests/`: P-code tests and fixtures
- `scripts/`: Ghidra scripts and CI runners
- `docs/`: scope and design notes

## Implementation

- Keep changes focused. Use supported, non-deprecated Ghidra and Java APIs.
- Add a minimal failing regression for verified bugs. Check CPU behavior against the datasheet and independent evidence.
- Treat unknown or conflicting M/X/E, DBR and flow state as unknown.
- Prefer diagnostics. Before re-disassembly, guard user context, labels, references, overrides and overlapping code. Use transactions and fail closed.
- Treat ROMs as untrusted. Validate headers, sizes, offsets and bank mappings before creating blocks. Test malformed inputs.
- Prefer clear names and minimal comments. Preserve required notices.

## Tests

```sh
python3 -m unittest discover --start-directory tests --verbose
bash scripts/ci/compile-sleigh.sh "$GHIDRA_INSTALL_DIR"
gradle test
```

See [Development](DEVELOPMENT.md) for runtime setup. Run relevant headless checks for disassembly or script changes. Prefer deterministic, isolated behavioral tests and pinned fixtures. Justify added CI cost or dependencies and obtain maintainer approval. Keep exhaustive suites separate.

## Pull requests

Branch from current `master`. Keep one independent change per PR. Use the [PR template](.github/PULL_REQUEST_TEMPLATE.md) in the description and report actual test results. Squash to one commit and verify final-head CI. Merge only with explicit approval.

Do not add AI authors, `Co-authored-by` trailers for AI tools or providers, or promotional AI attribution. Remove such trailers before submitting. Preserve human and required third-party attribution.

Follow [Contributing](CONTRIBUTING.md) for licensing and human review. Do not claim a Ghidra-core limitation is fixed by SLEIGH alone.
