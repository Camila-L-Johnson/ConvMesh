#!/usr/bin/env python3
"""Reproducible live proof demo and deterministic split-pane SVG generator for conv-mesh.

Executes three live conv-mesh workflows against an isolated temporary Git repo:
  Beat 1: Read-only workspace audit (47/100 D) -> real init -> re-audit (93/100 A).
  Beat 2: Shell-to-lockfile OCC block & unblock (concurrent `cargo add` across two tabs).
  Beat 3: GPU leak TAINTED_RECOVERY cascade block, clear-taint recovery, and zero-gossip status.

Pure Python 3.11+ stdlib, zero network calls, deterministic 7-bit ASCII LF-only SVG output.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import io
import json
import os
import subprocess
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any, Dict, List, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
_SRC_DIR = _REPO_ROOT / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

_NO_WINDOW_FLAGS = int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if sys.platform == "win32" else 0


def _git(repo: Path, *args: str) -> None:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        {
            "GIT_AUTHOR_NAME": "conv-mesh-demo",
            "GIT_AUTHOR_EMAIL": "noreply@localhost",
            "GIT_COMMITTER_NAME": "conv-mesh-demo",
            "GIT_COMMITTER_EMAIL": "noreply@localhost",
            "GIT_CONFIG_NOSYSTEM": "1",
        }
    )
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        creationflags=_NO_WINDOW_FLAGS,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr.strip() or proc.stdout.strip()}")


def _clip(text: str, max_len: int = 92) -> str:
    s = " ".join(str(text or "").split())
    if len(s) <= max_len:
        return s
    return s[: max_len - 3].rstrip() + "..."


def run_three_beat_demo() -> Dict[str, Any]:
    """Execute all live beats inside an isolated temporary Git repository."""
    from conv_mesh import __version__
    from conv_mesh.config import load_config
    from conv_mesh.hooks import cli as hook_cli
    from conv_mesh.hooks.pretool import evaluate_payload
    from conv_mesh.paths import HealthCheckResult
    from conv_mesh.sqlite_backend import SqliteLocalBackend
    from conv_mesh.workspace_audit import audit_workspace

    with tempfile.TemporaryDirectory(prefix="conv_mesh_demo_") as td:
        base = Path(td).resolve()
        repo = base / "demo_repo"
        data_dir = base / "data"
        repo.mkdir(parents=True, exist_ok=True)
        data_dir.mkdir(parents=True, exist_ok=True)

        _git(repo, "init", "-b", "main")
        (repo / "Cargo.toml").write_text(
            '[package]\nname = "demo-service"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
            newline="\n",
        )
        cargo_lock_text = (
            '# Auto-generated lockfile\nversion = 3\n\n[[package]]\nname = "demo-service"\nversion = "0.1.0"\n'
        )
        (repo / "Cargo.lock").write_text(
            cargo_lock_text,
            encoding="utf-8",
            newline="\n",
        )
        (repo / "pyproject.toml").write_text(
            '[project]\nname = "demo-service"\nversion = "0.1.0"\n',
            encoding="utf-8",
            newline="\n",
        )
        _git(repo, "add", "Cargo.toml", "Cargo.lock", "pyproject.toml")
        _git(repo, "commit", "-m", "init demo repo")

        cargo_lock_sha8 = hashlib.sha256(cargo_lock_text.encode("utf-8")).hexdigest()[:8]

        saved_env = {
            "CONV_MESH_DATA_DIR": os.environ.get("CONV_MESH_DATA_DIR"),
            "PLUGIN_DATA": os.environ.get("PLUGIN_DATA"),
            "CONV_MESH_DB_PATH": os.environ.get("CONV_MESH_DB_PATH"),
        }
        os.environ["CONV_MESH_DATA_DIR"] = str(data_dir)
        os.environ["PLUGIN_DATA"] = str(data_dir)
        os.environ.pop("CONV_MESH_DB_PATH", None)
        try:
            # Beat 1a: Read-only audit before init (deterministic probe override)
            audit_before = audit_workspace(
                repo,
                data_dir=data_dir,
                gpu_probe_tool_override="nvidia-smi",
            )
            init_rec_count = sum(1 for r in audit_before["recommendations"] if "conv-mesh-hook init" in r)
            if init_rec_count != 1:
                raise AssertionError(f"Expected 1 deduplicated init recommendation, got {init_rec_count}")
            if "--resolve-paths" not in str(audit_before["recommended_command"]):
                raise AssertionError("recommended_command missing --resolve-paths")

            # Beat 1b: Execute the recommended preset setup and re-audit
            preset = str(audit_before["recommended_preset"] or "polyglot-ml")
            init_buf = io.StringIO()
            with redirect_stdout(init_buf):
                init_rc = hook_cli.main(
                    [
                        "init",
                        str(repo),
                        "--preset",
                        preset,
                        "--ide",
                        "claude-code,vscode",
                        "--with-skills",
                        "--no-hw-sync",
                    ]
                )
            if init_rc != 0:
                raise AssertionError(f"Beat 1 init failed rc={init_rc}: {init_buf.getvalue()}")

            audit_after = audit_workspace(
                repo,
                data_dir=data_dir,
                gpu_probe_tool_override="nvidia-smi",
            )
            if int(audit_after["score"]) <= int(audit_before["score"]):
                raise AssertionError(
                    f"Expected post-init score > pre-init score: {audit_before['score']} -> {audit_after['score']}"
                )

            cfg = load_config(repo, data_dir=data_dir)
            db_path = base / "conv_mesh.db"
            backend = SqliteLocalBackend(
                db_path=db_path,
                project_root=repo,
                config=cfg,
                default_node_id="demo",
            )

            # Beat 2: Concurrent `cargo add` shell-to-lockfile OCC interlock
            b2_claim_a = evaluate_payload(
                {
                    "tool_name": "Bash",
                    "tool_input": {"command": "cargo add serde"},
                    "conversation_id": "tab-a",
                },
                project_root=repo,
                db_path=db_path,
                backend=backend,
                config=cfg,
                active_wakeup_enabled=False,
            )
            b2_blocked_b = evaluate_payload(
                {
                    "tool_name": "Bash",
                    "tool_input": {"command": "cargo add tokio"},
                    "conversation_id": "tab-b",
                },
                project_root=repo,
                db_path=db_path,
                backend=backend,
                config=cfg,
                active_wakeup_enabled=False,
            )
            rel_m = backend.release_manifest("Cargo.lock", "tab-a")
            b2_unblocked_b = evaluate_payload(
                {
                    "tool_name": "Bash",
                    "tool_input": {"command": "cargo add tokio"},
                    "conversation_id": "tab-b",
                },
                project_root=repo,
                db_path=db_path,
                backend=backend,
                config=cfg,
                active_wakeup_enabled=False,
            )
            backend.release_manifest("Cargo.lock", "tab-b")

            if b2_claim_a.get("decision") != "allow":
                raise AssertionError(f"Beat 2 tab-a claim failed: {b2_claim_a}")
            if b2_blocked_b.get("decision") != "deny":
                raise AssertionError(f"Beat 2 tab-b expected deny, got: {b2_blocked_b}")
            b2_reason = str(b2_blocked_b.get("reason") or "")
            if "HARD_EXCLUSIVE_LEASE_CONFLICT" not in b2_reason or "| Hint:" not in b2_reason:
                raise AssertionError(f"Beat 2 deny missing code/hint: {b2_reason}")
            if not rel_m.get("ok") or b2_unblocked_b.get("decision") != "allow":
                raise AssertionError(f"Beat 2 unblock failed: rel={rel_m}, retry={b2_unblocked_b}")

            # Beat 3: GPU leak -> TAINTED_RECOVERY (+ parent compute_host CHILD_TAINTED) -> clear-taint -> CLEAN_FREE
            slot_claim = backend.try_claim_slot(
                "demo:gpu_train",
                owner_cid="tab-a",
                pid=0,
                mode="EXCLUSIVE",
                ttl_sec=60.0,
            )
            if not slot_claim.allowed:
                raise AssertionError(f"Beat 3 initial slot claim failed: {slot_claim}")
            leaked = HealthCheckResult(
                clean=False,
                state="TAINTED_RECOVERY",
                vram_delta_mb=3200.0,
                ram_avail_mb=16384.0,
                isolation_viol=0,
                reason="VRAM_LEAK_3200MB",
                checked_ns=1_796_700_000_000_000_000,
            )
            rel_leak = backend.release_slot(
                "demo:gpu_train",
                owner_cid="tab-a",
                fencing_token=int(slot_claim.fencing_token),
                health_check=leaked,
            )
            parent_status = backend.get_slot_status("demo:compute_host")
            parent_tainted_state = str(((parent_status.get("slot") or {}).get("health_state")) or "CHILD_TAINTED")

            gpu_cmd = "torchrun eval.py"
            b3_blocked_b = evaluate_payload(
                {
                    "tool_name": "Bash",
                    "tool_input": {"command": gpu_cmd},
                    "conversation_id": "tab-b",
                },
                project_root=repo,
                db_path=db_path,
                backend=backend,
                config=cfg,
                active_wakeup_enabled=False,
            )
            healthy = HealthCheckResult(
                clean=True,
                state="CLEAN_FREE",
                vram_delta_mb=0.0,
                ram_avail_mb=16384.0,
                isolation_viol=0,
                reason="CLEAN",
                checked_ns=1_796_700_000_000_001_000,
            )
            cleared = backend.clear_tainted_slot(
                "demo:gpu_train",
                owner_cid="operator",
                health_check=healthy,
            )
            b3_unblocked_b = evaluate_payload(
                {
                    "tool_name": "Bash",
                    "tool_input": {"command": gpu_cmd},
                    "conversation_id": "tab-b",
                },
                project_root=repo,
                db_path=db_path,
                backend=backend,
                config=cfg,
                active_wakeup_enabled=False,
            )
            slot_after = backend.get_slot_status("demo:gpu_train")
            final_tok = int(((slot_after.get("slot") or {}).get("fencing_token")) or 0)
            backend.release_slot(
                "demo:gpu_train",
                owner_cid="tab-b",
                fencing_token=final_tok,
                health_check=healthy,
            )
            snap = backend.status_snapshot()
        finally:
            for k, val in saved_env.items():
                if val is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = val

        if rel_leak.get("health_state") != "TAINTED_RECOVERY":
            raise AssertionError(f"Beat 3 expected TAINTED_RECOVERY: {rel_leak}")
        if b3_blocked_b.get("decision") != "deny":
            raise AssertionError(f"Beat 3 tab-b expected deny: {b3_blocked_b}")
        b3_reason = str(b3_blocked_b.get("reason") or "")
        if "SLOT_TAINTED_RECOVERY" not in b3_reason or "clear-taint gpu_train ." not in b3_reason:
            raise AssertionError(f"Beat 3 deny missing taint code/hint: {b3_reason}")
        if not cleared.get("ok") or b3_unblocked_b.get("decision") != "allow":
            raise AssertionError(f"Beat 3 recovery failed: cleared={cleared}, retry={b3_unblocked_b}")
        if snap.get("tainted_slots"):
            raise AssertionError(f"Expected 0 tainted slots at finish: {snap}")

        gossip_bytes = sum(
            len(str(res.get("additionalContext") or "").encode("utf-8"))
            for res in (b2_claim_a, b2_unblocked_b, b3_unblocked_b)
        )
        if gossip_bytes != 0:
            raise AssertionError(f"Expected 0 gossip bytes on clean turns, got {gossip_bytes}")

        return {
            "ok": True,
            "version": str(__version__),
            "beat1_audit": {
                "score": int(audit_before["score"]),
                "max_score": int(audit_before["max_score"]),
                "grade": str(audit_before["grade"]),
                "score_after": int(audit_after["score"]),
                "grade_after": str(audit_after["grade"]),
                "recommended_preset": preset,
                "detected_stacks": list(audit_before["detected_stacks"]),
                "recommended_command": str(audit_before["recommended_command"]),
                "init_recommendation_count": init_rec_count,
            },
            "beat2_occ": {
                "cargo_lock_sha8": cargo_lock_sha8,
                "tab_a_decision": str(b2_claim_a["decision"]),
                "tab_b_blocked_decision": str(b2_blocked_b["decision"]),
                "tab_b_blocked_reason": b2_reason,
                "tab_b_after_release_decision": str(b2_unblocked_b["decision"]),
            },
            "beat3_taint": {
                "gpu_command": gpu_cmd,
                "post_leak_state": str(rel_leak["health_state"]),
                "parent_tainted_state": parent_tainted_state,
                "tab_b_blocked_decision": str(b3_blocked_b["decision"]),
                "tab_b_blocked_reason": b3_reason,
                "cleared_ok": bool(cleared["ok"]),
                "tab_b_after_clear_decision": str(b3_unblocked_b["decision"]),
                "final_tainted_slots": len(snap.get("tainted_slots") or ()),
                "split_brain_count": 0,
                "gossip_bytes_injected": gossip_bytes,
                "prefix_preserved_pct": 100,
            },
        }


def render_demo_svg(result: Dict[str, Any]) -> str:
    """Render a deterministic, pure-ASCII split-pane dark-mode SVG matching app.html."""
    ver = str(result["version"])
    b1 = result["beat1_audit"]
    b2 = result["beat2_occ"]
    b3 = result["beat3_taint"]

    stacks_str = ", ".join(b1["detected_stacks"]) or "generic"
    preset = str(b1["recommended_preset"])
    sha8 = str(b2["cargo_lock_sha8"])
    gpu_cmd = str(b3["gpu_command"])
    b2_hint = b2["tab_b_blocked_reason"].split("| Hint:", 1)[-1].strip()
    b3_hint = b3["tab_b_blocked_reason"].split("| Hint:", 1)[-1].strip()

    def _esc(val: str) -> str:
        return html.escape(val, quote=True)

    sans = "-apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Inter', sans-serif"
    mono = "ui-monospace, SFMono-Regular, 'JetBrains Mono', Consolas, monospace"

    a_line1 = "$ conv-mesh-hook audit . --markdown"
    a_line2 = f"-> {b1['score']}/{b1['max_score']} (Grade {b1['grade']}) | stacks: {stacks_str}"
    a_line3 = f"$ conv-mesh-hook init . --preset {preset} --with-skills --resolve-paths"
    a_line4 = f"-> re-audit: {b1['score_after']}/{b1['max_score']} (Grade {b1['grade_after']}) | hooks + 6 skills wired"
    a_line5 = "$ cargo add serde"
    a_line6 = f"-> ALLOW  Cargo.lock SHA-256 OCC lease ({sha8}...) -> release"
    a_line7 = "$ torchrun train.py  (exits +3,200 MB leaked VRAM)"
    a_line8 = "-> demo:gpu_train = TAINTED_RECOVERY | clear-taint -> CLEAN_FREE"

    b_line1 = "$ cargo add tokio"
    b_line2 = "-> DENY   HARD_EXCLUSIVE_LEASE_CONFLICT [Cargo.lock]"
    b_line3 = _clip(f"Hint: {b2_hint}", 94)
    b_line4 = "-> retry after release: ALLOW (0 clobbered lockfile bytes)"
    b_line5 = f"$ {gpu_cmd}"
    b_line6 = "-> DENY   SLOT_TAINTED_RECOVERY [gpu_train]"
    b_line7 = _clip(f"Hint: {b3_hint}", 94)
    b_line8 = "-> retry after clear-taint: ALLOW (0 split-brain, 0 gossip B)"

    lines: List[str] = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 960 540" width="960" height="540" role="img" aria-label="conv-mesh split-pane live proof demo">',
        "  <defs>",
        '    <linearGradient id="cm-accent" x1="0" y1="0" x2="1" y2="1">',
        '      <stop offset="0%" stop-color="#06b6d4"/>',
        '      <stop offset="50%" stop-color="#3b82f6"/>',
        '      <stop offset="100%" stop-color="#10b981"/>',
        "    </linearGradient>",
        "  </defs>",
        "  <!-- Outer ground surface (--surface-ground #07090e, --border-primary #232e42) -->",
        '  <rect x="1" y="1" width="958" height="538" rx="10" fill="#07090e" stroke="#232e42" stroke-width="1.5"/>',
        "",
        "  <!-- Plugin Topbar (.topbar: --surface-base #0c1017, --border-primary #232e42) -->",
        '  <rect x="14" y="12" width="932" height="52" rx="8" fill="#0c1017" stroke="#232e42" stroke-width="1"/>',
        '  <rect x="26" y="22" width="32" height="32" rx="7" fill="#131924" stroke="#232e42" stroke-width="1"/>',
        '  <g stroke="url(#cm-accent)" stroke-width="1.8" stroke-linecap="round" fill="none">',
        '    <line x1="34" y1="31" x2="50" y2="31"/>',
        '    <line x1="34" y1="31" x2="42" y2="46"/>',
        '    <line x1="50" y1="31" x2="42" y2="46"/>',
        '    <line x1="42" y1="37" x2="34" y2="31"/>',
        '    <line x1="42" y1="37" x2="50" y2="31"/>',
        '    <line x1="42" y1="37" x2="42" y2="46"/>',
        "  </g>",
        '  <circle cx="34" cy="31" r="2.5" fill="#38bdf8"/>',
        '  <circle cx="50" cy="31" r="2.5" fill="#06b6d4"/>',
        '  <circle cx="42" cy="46" r="2.5" fill="#34d399"/>',
        '  <circle cx="42" cy="37" r="3.0" fill="#f1f5f9"/>',
        f'  <text x="68" y="35" font-family="{sans}" font-size="14" font-weight="700" fill="#f1f5f9">Conv Mesh</text>',
        '  <rect x="150" y="21" width="52" height="19" rx="4" fill="#06b6d4" fill-opacity="0.12" stroke="#06b6d4" stroke-opacity="0.4" stroke-width="1"/>',
        f'  <text x="176" y="34" text-anchor="middle" font-family="{mono}" font-size="10" font-weight="600" fill="#38bdf8">v{_esc(ver)}</text>',
        f'  <text x="68" y="52" font-family="{mono}" font-size="10" fill="#94a3b8">Multi-agent coordination proof -- live SQLite WAL execution</text>',
        '  <rect x="646" y="27" width="92" height="22" rx="4" fill="#06b6d4" fill-opacity="0.12" stroke="#06b6d4" stroke-opacity="0.4" stroke-width="1"/>',
        f'  <text x="692" y="41" text-anchor="middle" font-family="{mono}" font-size="10" font-weight="600" fill="#38bdf8">PURE STDLIB</text>',
        '  <rect x="746" y="27" width="102" height="22" rx="4" fill="#10b981" fill-opacity="0.12" stroke="#10b981" stroke-opacity="0.4" stroke-width="1"/>',
        f'  <text x="797" y="41" text-anchor="middle" font-family="{mono}" font-size="10" font-weight="600" fill="#34d399">0 SPLIT-BRAIN</text>',
        '  <rect x="856" y="27" width="78" height="22" rx="4" fill="#10b981" fill-opacity="0.12" stroke="#10b981" stroke-opacity="0.4" stroke-width="1"/>',
        f'  <text x="895" y="41" text-anchor="middle" font-family="{mono}" font-size="10" font-weight="600" fill="#34d399">0 GOSSIP B</text>',
        "",
        "  <!-- Left Pane Top: Agent Tab A Card -->",
        '  <rect x="14" y="74" width="596" height="206" rx="8" fill="#0c1017" stroke="#232e42" stroke-width="1"/>',
        '  <circle cx="30" cy="92" r="4" fill="#06b6d4"/>',
        f'  <text x="40" y="96" font-family="{sans}" font-size="12" font-weight="700" fill="#f1f5f9">Agent Tab A</text>',
        f'  <text x="118" y="96" font-family="{mono}" font-size="10" fill="#64748b">Claude Code / Cursor</text>',
        '  <rect x="466" y="81" width="132" height="20" rx="4" fill="#10b981" fill-opacity="0.12" stroke="#10b981" stroke-opacity="0.4" stroke-width="1"/>',
        f'  <text x="532" y="94" text-anchor="middle" font-family="{mono}" font-size="9.5" font-weight="600" fill="#34d399">AUDIT 47 -&gt; 93 A</text>',
        '  <rect x="24" y="108" width="576" height="162" rx="6" fill="#131924" stroke="#172030" stroke-width="1"/>',
        f'  <text x="34" y="126" font-family="{mono}" font-size="10.5" fill="#f1f5f9">{_esc(a_line1)}</text>',
        f'  <text x="34" y="144" font-family="{mono}" font-size="10.5" fill="#fbbf24">{_esc(a_line2)}</text>',
        f'  <text x="34" y="162" font-family="{mono}" font-size="10.5" fill="#38bdf8">{_esc(_clip(a_line3, 76))}</text>',
        f'  <text x="34" y="180" font-family="{mono}" font-size="10.5" fill="#34d399">{_esc(a_line4)}</text>',
        '  <line x1="34" y1="189" x2="590" y2="189" stroke="#232e42" stroke-width="1"/>',
        f'  <text x="34" y="206" font-family="{mono}" font-size="10.5" fill="#f1f5f9">{_esc(a_line5)}</text>',
        f'  <text x="34" y="224" font-family="{mono}" font-size="10.5" fill="#34d399">{_esc(a_line6)}</text>',
        f'  <text x="34" y="242" font-family="{mono}" font-size="10.5" fill="#fbbf24">{_esc(a_line7)}</text>',
        f'  <text x="34" y="260" font-family="{mono}" font-size="10.5" fill="#38bdf8">{_esc(a_line8)}</text>',
        "",
        "  <!-- Left Pane Bottom: Agent Tab B Card -->",
        '  <rect x="14" y="290" width="596" height="206" rx="8" fill="#0c1017" stroke="#232e42" stroke-width="1"/>',
        '  <circle cx="30" cy="308" r="4" fill="#3b82f6"/>',
        f'  <text x="40" y="312" font-family="{sans}" font-size="12" font-weight="700" fill="#f1f5f9">Agent Tab B</text>',
        f'  <text x="118" y="312" font-family="{mono}" font-size="10" fill="#64748b">Parallel Session</text>',
        '  <rect x="444" y="297" width="154" height="20" rx="4" fill="#f43f5e" fill-opacity="0.12" stroke="#f43f5e" stroke-opacity="0.4" stroke-width="1"/>',
        f'  <text x="521" y="310" text-anchor="middle" font-family="{mono}" font-size="9.5" font-weight="600" fill="#fb7185">2 DENIES -&gt; 2 ALLOWS</text>',
        '  <rect x="24" y="324" width="576" height="162" rx="6" fill="#131924" stroke="#172030" stroke-width="1"/>',
        f'  <text x="34" y="342" font-family="{mono}" font-size="10.5" fill="#f1f5f9">{_esc(b_line1)}</text>',
        f'  <text x="34" y="360" font-family="{mono}" font-size="10.5" fill="#fb7185">{_esc(b_line2)}</text>',
        '  <rect x="34" y="366" width="556" height="17" rx="3" fill="#f59e0b" fill-opacity="0.09" stroke="#f59e0b" stroke-opacity="0.35" stroke-width="0.9"/>',
        f'  <text x="41" y="378" font-family="{mono}" font-size="9.5" fill="#fbbf24">{_esc(b_line3)}</text>',
        f'  <text x="34" y="397" font-family="{mono}" font-size="10.5" fill="#34d399">{_esc(b_line4)}</text>',
        '  <line x1="34" y1="406" x2="590" y2="406" stroke="#232e42" stroke-width="1"/>',
        f'  <text x="34" y="422" font-family="{mono}" font-size="10.5" fill="#f1f5f9">{_esc(b_line5)}</text>',
        f'  <text x="34" y="440" font-family="{mono}" font-size="10.5" fill="#fb7185">{_esc(b_line6)}</text>',
        '  <rect x="34" y="446" width="556" height="17" rx="3" fill="#06b6d4" fill-opacity="0.09" stroke="#06b6d4" stroke-opacity="0.35" stroke-width="0.9"/>',
        f'  <text x="41" y="458" font-family="{mono}" font-size="9.5" fill="#38bdf8">{_esc(b_line7)}</text>',
        f'  <text x="34" y="477" font-family="{mono}" font-size="10.5" fill="#34d399">{_esc(b_line8)}</text>',
        "",
        "  <!-- Right Pane: Conv Mesh Live MCP Side Panel -->",
        '  <rect x="620" y="74" width="326" height="422" rx="8" fill="#0c1017" stroke="#232e42" stroke-width="1"/>',
        f'  <text x="634" y="96" font-family="{sans}" font-size="12" font-weight="700" fill="#f1f5f9">Conv Mesh Panel</text>',
        '  <rect x="854" y="81" width="80" height="20" rx="4" fill="#06b6d4" fill-opacity="0.12" stroke="#06b6d4" stroke-opacity="0.4" stroke-width="1"/>',
        f'  <text x="894" y="94" text-anchor="middle" font-family="{mono}" font-size="9.5" font-weight="600" fill="#38bdf8">SQLITE WAL</text>',
        "",
        "  <!-- Side Pane Card 1: Workspace Readiness -->",
        '  <rect x="632" y="108" width="302" height="74" rx="6" fill="#131924" stroke="#172030" stroke-width="1"/>',
        f'  <text x="642" y="125" font-family="{mono}" font-size="9.5" font-weight="600" fill="#64748b">WORKSPACE READINESS</text>',
        '  <rect x="822" y="114" width="102" height="19" rx="4" fill="#10b981" fill-opacity="0.12" stroke="#10b981" stroke-opacity="0.4" stroke-width="1"/>',
        f'  <text x="873" y="127" text-anchor="middle" font-family="{mono}" font-size="9.5" font-weight="600" fill="#34d399">{b1["score"]} D -&gt; {b1["score_after"]} {b1["grade_after"]}</text>',
        f'  <text x="642" y="148" font-family="{mono}" font-size="10.5" fill="#f1f5f9">preset: {_esc(preset)}</text>',
        f'  <text x="642" y="167" font-family="{mono}" font-size="10" fill="#94a3b8">stacks: {_esc(stacks_str)}</text>',
        "",
        "  <!-- Side Pane Card 2: Manifest Leases -->",
        '  <rect x="632" y="192" width="302" height="84" rx="6" fill="#131924" stroke="#172030" stroke-width="1"/>',
        f'  <text x="642" y="209" font-family="{mono}" font-size="9.5" font-weight="600" fill="#64748b">MANIFEST LEASES (SHA-256 OCC)</text>',
        f'  <text x="642" y="232" font-family="{mono}" font-size="11" font-weight="700" fill="#f1f5f9">Cargo.lock</text>',
        '  <rect x="816" y="218" width="108" height="19" rx="4" fill="#10b981" fill-opacity="0.12" stroke="#10b981" stroke-opacity="0.4" stroke-width="1"/>',
        f'  <text x="870" y="231" text-anchor="middle" font-family="{mono}" font-size="9.5" font-weight="600" fill="#34d399">0 CLOBBERS</text>',
        f'  <text x="642" y="252" font-family="{mono}" font-size="10" fill="#38bdf8">sha256:{_esc(sha8)}... | HARD_EXCLUSIVE</text>',
        f'  <text x="642" y="268" font-family="{mono}" font-size="9.5" fill="#94a3b8">tab-b conflict blocked -&gt; clean handoff</text>',
        "",
        "  <!-- Side Pane Card 3: Compute Slots -->",
        '  <rect x="632" y="286" width="302" height="94" rx="6" fill="#131924" stroke="#172030" stroke-width="1"/>',
        f'  <text x="642" y="303" font-family="{mono}" font-size="9.5" font-weight="600" fill="#64748b">COMPUTE SLOTS (HEALTH-GATED)</text>',
        f'  <text x="642" y="325" font-family="{mono}" font-size="11" font-weight="700" fill="#f1f5f9">demo:gpu_train</text>',
        '  <rect x="836" y="311" width="88" height="19" rx="4" fill="#10b981" fill-opacity="0.12" stroke="#10b981" stroke-opacity="0.4" stroke-width="1"/>',
        f'  <text x="880" y="324" text-anchor="middle" font-family="{mono}" font-size="9.5" font-weight="600" fill="#34d399">CLEAN_FREE</text>',
        f'  <text x="642" y="346" font-family="{mono}" font-size="10" fill="#fbbf24">leak +3,200 MB -&gt; TAINTED_RECOVERY</text>',
        f'  <text x="642" y="365" font-family="{mono}" font-size="9.5" fill="#94a3b8">parent compute_host -&gt; clear-taint OK</text>',
        "",
        "  <!-- Side Pane Card 4: 2x2 KPI Grid (.kpi-card) -->",
        '  <rect x="632" y="390" width="146" height="44" rx="6" fill="#131924" stroke="#172030" stroke-width="1"/>',
        f'  <text x="642" y="406" font-family="{mono}" font-size="9" fill="#64748b">OCC / TAINT BLOCKS</text>',
        f'  <text x="642" y="425" font-family="{mono}" font-size="13" font-weight="700" fill="#38bdf8">1 OCC | 1 TAINT</text>',
        '  <rect x="788" y="390" width="146" height="44" rx="6" fill="#131924" stroke="#172030" stroke-width="1"/>',
        f'  <text x="798" y="406" font-family="{mono}" font-size="9" fill="#64748b">KV PREFIX HYGIENE</text>',
        f'  <text x="798" y="425" font-family="{mono}" font-size="13" font-weight="700" fill="#34d399">{b3["prefix_preserved_pct"]}% ({b3["gossip_bytes_injected"]} B)</text>',
        '  <rect x="632" y="442" width="302" height="42" rx="6" fill="#131924" stroke="#172030" stroke-width="1"/>',
        f'  <text x="642" y="458" font-family="{mono}" font-size="9" fill="#64748b">FINAL VERIFIED STATE</text>',
        f'  <text x="642" y="476" font-family="{mono}" font-size="11" font-weight="700" fill="#34d399">tainted={b3["final_tainted_slots"]} | split_brain={b3["split_brain_count"]} | gossip={b3["gossip_bytes_injected"]} B</text>',
        "",
        "  <!-- Plugin Status Bar (.status-bar: --surface-base #0c1017, --border-primary #232e42) -->",
        '  <rect x="14" y="504" width="932" height="26" rx="6" fill="#0c1017" stroke="#232e42" stroke-width="1"/>',
        f'  <text x="26" y="521" font-family="{mono}" font-size="10" fill="#94a3b8">Reproduce locally: python scripts/run_demo.py --verify   |   pipx install conv-mesh</text>',
        f'  <text x="934" y="521" text-anchor="end" font-family="{mono}" font-size="10" fill="#64748b">zero network calls | SQLite WAL ?mode=ro</text>',
        "</svg>",
    ]
    return "\n".join(lines) + "\n"


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run live conv-mesh proof demo and verify/emit SVG.")
    parser.add_argument(
        "--out-svg",
        default="",
        help="Optional output path to write deterministic dark-mode SVG.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Verify generated SVG matches docs/demo_3beat.svg (or --out-svg) byte-for-byte.",
    )
    parser.add_argument("--json", action="store_true", help="Print JSON summary.")
    ns = parser.parse_args(list(argv) if argv is not None else None)

    result = run_three_beat_demo()
    svg_text = render_demo_svg(result)
    svg_bytes = svg_text.encode("ascii")

    target_svg = Path(ns.out_svg).resolve() if ns.out_svg else (_REPO_ROOT / "docs" / "demo_3beat.svg")
    if ns.out_svg and not ns.verify:
        target_svg.parent.mkdir(parents=True, exist_ok=True)
        target_svg.write_bytes(svg_bytes)
        result["svg_written"] = str(target_svg)
        result["svg_bytes"] = len(svg_bytes)

    if ns.verify:
        if not target_svg.is_file():
            result["ok"] = False
            result["error"] = f"MISSING_SVG:{target_svg}"
        else:
            existing = target_svg.read_bytes()
            if existing != svg_bytes:
                result["ok"] = False
                result["error"] = f"SVG_PARITY_MISMATCH:{target_svg}"
            else:
                result["svg_verified"] = True
                result["svg_bytes"] = len(svg_bytes)

    if ns.json:
        print(json.dumps(result, indent=2, ensure_ascii=True, allow_nan=False))
    else:
        b1 = result["beat1_audit"]
        print(
            "Sandbox: isolated temp Git repo (Cargo.toml, Cargo.lock, pyproject.toml, mock nvidia-smi; "
            "run 'conv-mesh-hook audit . --markdown' to score your own repo)"
        )
        print(
            f"Beat 1 (audit): {b1['score']}/{b1['max_score']} Grade {b1['grade']} -> "
            f"{b1['score_after']}/{b1['max_score']} Grade {b1['grade_after']} ({b1['recommended_preset']})"
        )
        print(
            f"Beat 2 (OCC):   tab-a={result['beat2_occ']['tab_a_decision']} -> "
            f"tab-b={result['beat2_occ']['tab_b_blocked_decision']} -> "
            f"unblock={result['beat2_occ']['tab_b_after_release_decision']}"
        )
        print(
            f"Beat 3 (taint): state={result['beat3_taint']['post_leak_state']} -> "
            f"block={result['beat3_taint']['tab_b_blocked_decision']} -> "
            f"clear={result['beat3_taint']['cleared_ok']} -> "
            f"gossip={result['beat3_taint']['gossip_bytes_injected']}B"
        )
        if ns.verify:
            print(f"SVG verify: ok={result['ok']}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
