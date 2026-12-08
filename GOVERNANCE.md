# Governance & Public-Good Covenant (`conv-mesh`)

`conv-mesh` is community-first developer infrastructure licensed under the
Apache License, Version 2.0 (`Apache-2.0`). It is built to stay permanently
open, local-first, auditable, and free of vendor lock-in.

## 1. Irrevocable Open Licensing (Apache-2.0 + DCO Only, Zero CLA)

- **License**: All source code, specifications, formal proofs, and docs ship
  under the **Apache License 2.0** (`SPDX-License-Identifier: Apache-2.0`).
- **Developer Certificate of Origin (DCO) Only**: Contributors sign off commits
  with `git commit -s` (`Signed-off-by:`).
- **No Contributor License Agreement (CLA)**: `conv-mesh` will never require a
  CLA or copyright assignment. Because copyright stays distributed across all
  contributors under `Apache-2.0`, no founder, acquirer, or corporate patron
  can ever unilaterally relicense or close-source `conv-mesh`.

## 2. Written Zero-Telemetry, Zero-Paywall, and Zero-VC Pledge

1. **Zero Outbound Telemetry (Enforced in Code and CI)**: Default execution
   paths in `src/conv_mesh/` open zero non-loopback network sockets, include
   zero analytics SDKs, run zero update pings, and transmit zero passive crash
   reports. Automated CI runs `tests/test_standalone_ci.py` on every pull
   request and rejects any unapproved network import or call.
2. **Opt-In Local Diagnostics Only**: To share a bug trace, run
   `conv-mesh-hook support-bundle .` and inspect the plain UTF-8 JSON bundle
   (`conv-mesh-diag/v1`) locally before attaching it to a GitHub Issue. Strict
   mode strips all source characters, raw file paths, symbol names, usernames,
   and hostnames before writing the file. Nothing is ever uploaded on its own.
3. **Zero Paywalls or Open-Core Feature Gating**: Every concurrency primitive,
   cross-IDE lifecycle hook installer, hardware taint slot, 11-tool MCP server,
   4-panel UI, offline triage CLI, and security guard ships in the single open
   `Apache-2.0` release. There is no paid enterprise tier.
4. **Zero Venture Capital Equity**: `conv-mesh` does not accept VC investment
   or equity financing that puts monetization ahead of user trust.

## 3. Institutional Patronage and Strict Non-Control Rule

`conv-mesh` is sustained solely through **voluntary institutional corporate
patronage and public digital-infrastructure grants** managed through a neutral,
transparent fiscal host (see `FUNDING.md`).

- **Patrons fund sustainability, never roadmap control**: Financial support
  never buys voting seats, early-access features, technical vetoes, bundled
  telemetry, or ads inside CLI or IDE output.
- All patron contributions and expenses are published on an open public ledger.
- Technical direction follows open RFC consensus and transparent maintainer
  review. Anyone earns technical influence through public code, proofs,
  benchmarks, and reviews.

## 4. Maintainer Model and Core Principles

- **Lead Maintainer**: Maintains release tagging, security advisories, core
  architecture coherence, and deterministic clean-room packaging.
- **Core Contributors**: Review pull requests, maintain IDE wire adapters, add
  stack presets, and triage scrubbed `conv-mesh-diag/v1` reports.
- **Community Contributors**: Anyone opening issues, sharing scrubbed
  diagnostic bundles, improving docs, or proposing pull requests.

Every architectural change is checked against five core rules:

1. **Zero Runtime Dependencies**: Core `conv-mesh` runs strictly on the Python
   3.11+ standard library plus Git 2.38+ for worktree merge queues.
2. **Zero Outbound Telemetry**: Enforced statically on every pull request.
3. **Model-Agnostic and IDE-Agnostic**: No vendor lock-in across mixed IDEs.
4. **Two-Tier Repository Trust Boundary**: Untrusted `.conv_mesh.toml` files
   never auto-run commands, load Python providers, or redirect storage or
   transport endpoints without an explicit SHA-256 user pin.
5. **Reproducible Verification**: Protocol state-machine changes must ship with
   deterministic tests and stay aligned with the standalone Lean 4 proofs.

## 5. Releases and Security

- Releases follow Semantic Versioning (`MAJOR.MINOR.PATCH`).
- The 11-tool MCP surface and `conv-mesh-diag/v1` JSON schema keep backward
  compatibility within the `1.x` series.
- Security bugs are handled through GitHub Private Vulnerability Reporting
  (see `SECURITY.md`).
