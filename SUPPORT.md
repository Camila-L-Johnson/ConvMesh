# Support, Diagnostics, and Contact Channels

`conv-mesh` is a community-first, Apache-2.0 project maintained independently
on a best-effort asynchronous basis. It collects **zero telemetry** and makes
zero outbound network calls on default paths.

## Where to Reach Maintainers

| Topic | Preferred Channel | Notes |
| :--- | :--- | :--- |
| Usage questions, IDE setup, feature ideas, new IDE adapters | [GitHub Discussions](https://github.com/Camila-L-Johnson/ConvMesh/discussions) & [GitHub Issues](https://github.com/Camila-L-Johnson/ConvMesh/issues) | Public answers help the entire community. |
| Bug reports & scrubbed `conv-mesh-diag/v1` diagnostic bundles | [GitHub Issues](https://github.com/Camila-L-Johnson/ConvMesh/issues) (`Diagnostic / Scrubbed AST Log` template) | Fastest path to reproducible regression tests. |
| Security vulnerabilities & trust-boundary bypasses | [GitHub Private Vulnerability Reporting](https://github.com/Camila-L-Johnson/ConvMesh/security/advisories/new) | See `SECURITY.md` for scope and best-effort response targets. |
| Code of Conduct reports | [GitHub Private Vulnerability / Maintainer Reporting](https://github.com/Camila-L-Johnson/ConvMesh/security/advisories/new) | Reviewed in confidence. See `CODE_OF_CONDUCT.md`. |

## Voluntary Zero-Code Diagnostics (`conv-mesh-diag/v1`)

To share a bug trace without exposing proprietary code or file paths:

1. Generate a local scrubbed bundle (`--redact strict` default):
   ```sh
   conv-mesh-hook support-bundle .
   ```
   Strict mode copies **zero** source characters, **zero** raw paths, **zero**
   symbol identifiers, and **zero** usernames or hostnames (`<= 128 KiB`), and
   verifies its own bytes through an automated pre-send `privacy_audit`.
2. Inspect the generated plain UTF-8 JSON file and 15-line Markdown triage
   header locally before sharing.
3. Attach the JSON bundle to a [GitHub Issue](https://github.com/Camila-L-Johnson/ConvMesh/issues)
   using the `Diagnostic / Scrubbed AST Log` template, or inspect it offline
   with `conv-mesh-triage <bundle.json> --markdown`.

## Maintainer Response Expectations

- **Security reports:** Best-effort acknowledgement within 5-7 business days.
- **Public GitHub Issues & scrubbed bundles:** Best-effort asynchronous triage;
  reproducible traces with `conv-mesh-diag/v1` bundles are prioritized.
- **No 24/7 SLA:** `conv-mesh` is provided AS IS under the Apache License,
  Version 2.0.
