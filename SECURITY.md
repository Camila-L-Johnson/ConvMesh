# Security Policy

## Trust Architecture

`conv-mesh` is designed to run safely inside untrusted cloned repositories:

1. **Two-Tier Configuration Boundary**:
   - **Tier A (Passive `.conv_mesh.toml`)**: Only declarative slot names,
     lockfile paths, literal command matchers (`command_names`, `script_stems`,
     bounded `fnmatch` `arg_globs`), advisory TTLs, and passive `[metrics]`
     profiles are honored on untrusted repositories.
   - **Tier B (User-Pinned `$PLUGIN_DATA/trusted_repos.toml`)**: Executable
     `verify_commands`, custom Python provider imports, storage path overrides,
     and NATS transport URLs are ignored unless the user explicitly pins the
     exact SHA-256 digest of `.conv_mesh.toml` via `conv-mesh-hook trust add .`.
2. **Zero Outbound Telemetry**:
   - All coordination state and optimization metrics stay strictly local inside
     the repository SQLite WAL database (or a user-configured NATS endpoint).
   - No background network beacons, analytics, or external HTTP calls are ever
     made by `conv-mesh`.
3. **Local-Only A2A & MCP Posture**:
   - The MCP server runs over local stdio (`conv-mesh-mcp`).
   - The opt-in A2A Agent Card (`CONV_MESH_ENABLE_A2A_BRIDGE=1`) uses
     `stdio://conv-mesh-mcp` and redacts local filesystem paths to short
     repository hashes.
4. **Live-PID Protection**:
   - External slot releases targeting a live foreign OS process require both
     `force_live_pid=true` and an exact non-zero matching `fencing_token`.

## Voluntary Zero-Code Diagnostics (`conv-mesh-diag/v1`)

`conv-mesh` performs zero outbound non-loopback network calls on default paths
(verified statically via AST audit in `tests/test_standalone_ci.py`).
To report a bug without exposing proprietary source code:

1. Run `conv-mesh-hook support-bundle .` (`--redact strict` default: zero
   source bytes, zero raw paths, zero symbol identifiers, zero usernames or
   hostnames, `<= 128 KiB`).
2. Inspect the generated plain JSON file and its `privacy_audit` block locally.
3. Attach it to a [GitHub Issue](https://github.com/Camila-L-Johnson/ConvMesh/issues)
   (`Diagnostic / Scrubbed AST Log` template) or analyze it offline using
   `conv-mesh-triage <bundle.json> --markdown`.

## Reporting a Vulnerability

If you discover a security issue (such as a trust-boundary bypass, command
injection in shell parsing, symlink escape in worktree handling, or path
leakage), please open a private security advisory through
[GitHub Private Vulnerability Reporting](https://github.com/Camila-L-Johnson/ConvMesh/security/advisories/new)
rather than posting exploit details in a public issue. For non-sensitive
security hardening questions, use
[GitHub Discussions](https://github.com/Camila-L-Johnson/ConvMesh/discussions).
Include:

- Affected `conv-mesh` version and Python / Git / OS version
- Minimal reproduction steps or test case
- Expected vs. actual trust-boundary behavior
