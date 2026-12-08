# Contributing to conv-mesh

Thank you for contributing to `conv-mesh`. We welcome bug fixes, new IDE wire
adapters, stack presets, documentation improvements, and reproducible
benchmarks.

## Core Engineering Standards

1. **Zero Runtime Dependencies**: All code under `src/conv_mesh/` and
   `benchmarks/` must use only the Python 3.11+ standard library.
2. **Hook Cold-Start Budget (`< 75 ms` P50 under `-I -S -O`)**: Any optional
   feature (such as AST symbol advisories, A2A cards, workspace auditing, or
   metrics export) must be strictly lazy-imported so steady-state `PreToolUse`
   hooks stay fast and read-only.
3. **Strict Portability & Encoding**: Keep all source, skill, and documentation
   files strict 7-bit ASCII with LF line endings, zero emojis, and explicit
   `allow_nan=False` on all `json.dumps` / `json.dump` calls.
4. **Trust-Bounded Configuration**: Passive repository `.conv_mesh.toml`
   settings must never execute arbitrary commands or import external modules
   without explicit SHA-256 user trust pinning (`conv-mesh-hook trust add .`).
5. **Backward-Compatible Contracts**: Preserve the 11-tool MCP server contract,
   `<= 25`-line hook/MCP launchers, and `<= 1,000`-character always-loaded
   `plugin_bundle/rules/AGENTS.md`.

## Local Development & Verification

```sh
# 1. Run standalone unit tests (normal and -O)
python -m unittest discover -s tests -p "test_*.py" -v
python -O -m unittest discover -s tests -p "test_*.py" -v

# 2. Run reproducible 4-axis benchmarks (quick CI profile)
python benchmarks/run_benchmarks.py --quick --markdown

# 3. Verify read-only workspace auditing and CLI diagnostics
conv-mesh-hook audit . --markdown
conv-mesh-hook doctor .

# 4. Preview multi-IDE config & skill installation without writing files
conv-mesh-hook init . --preset multi-agent --ide all --with-skills --dry-run
```

## Developer Certificate of Origin (DCO) & Licensing

All contributions are submitted under the Apache License, Version 2.0 (see
`LICENSE`, Section 5) with Developer Certificate of Origin (`DCO`) sign-off only
and zero Contributor License Agreement (`CLA`).

Every commit in a pull request must include a `Signed-off-by:` trailer:

```sh
git commit -s -m "fix: concise summary of change"
```

Pull requests are checked automatically by the `dco-check` CI job. For
questions before opening a PR, use
[GitHub Discussions](https://github.com/Camila-L-Johnson/ConvMesh/discussions).
