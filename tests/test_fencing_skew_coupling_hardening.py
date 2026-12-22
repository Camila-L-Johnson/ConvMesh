#!/usr/bin/env python3
"""Standalone hardening regression suite covering fencing, privacy, clock-skew,
exact-Decimal TTL quantization, SlotLeaseGuard invalidation, and coupled
worktree merge-queue barriers.

Pure stdlib unittest.TestCase assertions so every check stays active under
both normal Python and `python -O`. Live JetStream tests skip cleanly unless
CONV_MESH_LIVE_NATS_URL is set.
"""

from __future__ import annotations

import gc
import hashlib
import os
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

PKG_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PKG_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from conv_mesh.backend import SlotDecision  # noqa: E402
from conv_mesh.config import ConvMeshConfig, clear_config_cache, load_config  # noqa: E402
from conv_mesh.diag import extract_wire_key_type_skeleton  # noqa: E402
from conv_mesh.hooks.pretool import _safe_manifest_disk_sha, evaluate_payload  # noqa: E402
from conv_mesh.nats_backend import (  # noqa: E402
    KV_LEASES_PREFIX,
    NatsJetStreamBackend,
    _validate_ttl_ns as nats_validate_ttl_ns,
    check_heartbeat_skew_headroom as nats_check_hb,
    compute_safe_stop_ns as nats_safe_stop_ns,
)
from conv_mesh.protocols import HealthCheckResult  # noqa: E402
from conv_mesh.sqlite_backend import (  # noqa: E402
    SlotLeaseGuard,
    SqliteLocalBackend,
    _parse_fencing_token,
    _validate_ttl_ns as sq_validate_ttl_ns,
    check_heartbeat_skew_headroom as sq_check_hb,
    compute_safe_stop_ns as sq_safe_stop_ns,
)
from conv_mesh.triage import _independent_privacy_audit, triage_bundle_dict  # noqa: E402
from conv_mesh.worktree_queue import (  # noqa: E402
    _check_coupled_slot_forest_clean,
    _find_blocking_manifest_lock,
    enqueue_and_merge,
)

_NO_WINDOW_FLAGS = int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if sys.platform == "win32" else 0
LIVE_NATS_URL = os.environ.get("CONV_MESH_LIVE_NATS_URL", "").strip()


def _rmtree_safe(path: Path) -> None:
    gc.collect()
    if not path.exists():
        return

    def _on_err(func: Any, p: str, _exc: Any) -> None:
        try:
            os.chmod(p, stat.S_IWRITE | stat.S_IREAD)
            func(p)
        except OSError:
            pass

    for attempt in range(5):
        if not path.exists():
            return
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(path, onexc=_on_err)
            else:
                shutil.rmtree(path, onerror=_on_err)
            if not path.exists():
                return
        except OSError:
            pass
        gc.collect()
        time.sleep(0.05 * (attempt + 1))


def _git(cwd: Path, args: List[str]) -> str:
    res = subprocess.run(
        ["git"] + args,
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
        creationflags=_NO_WINDOW_FLAGS,
    )
    return (res.stdout or "").strip()


def _init_git_repo(repo: Path, branch: str = "feat/coupled") -> str:
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, ["init", "-q", "-b", "main"])
    _git(repo, ["config", "user.email", "ci@localhost"])
    _git(repo, ["config", "user.name", "CI"])
    (repo / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    _git(repo, ["add", "app.py"])
    _git(repo, ["-c", "commit.gpgsign=false", "commit", "-q", "-m", "init"])
    base_sha = _git(repo, ["rev-parse", "refs/heads/main"])
    _git(repo, ["checkout", "-q", "-b", branch])
    (repo / "feature.py").write_text("FEAT = 42\n", encoding="utf-8")
    _git(repo, ["add", "feature.py"])
    _git(repo, ["-c", "commit.gpgsign=false", "commit", "-q", "-m", "feat"])
    _git(repo, ["checkout", "-q", "main"])
    return base_sha


class _RecordingBackend:
    """Minimal backend recorder for verifying pretool claim_manifest payloads."""

    def __init__(self) -> None:
        self.manifest_claims: List[Dict[str, Any]] = []

    def try_claim_slot(self, slot_key: str, owner_cid: str, *args: Any, **kwargs: Any) -> SlotDecision:
        _ = (args, kwargs)
        return SlotDecision(
            allowed=True,
            decision="allow",
            resource_kind="slot",
            resource_key=slot_key,
            mode="EXCLUSIVE",
            owner_cid=owner_cid,
            fencing_token=1,
            reason="SLOT_ACQUIRED",
        )

    def claim_manifest(self, manifest_path: str, owner_cid: str, **kwargs: Any) -> SlotDecision:
        rec: Dict[str, Any] = {"manifest_path": manifest_path, "owner_cid": owner_cid}
        rec.update(kwargs)
        self.manifest_claims.append(rec)
        return SlotDecision(
            allowed=True,
            decision="allow",
            resource_kind="manifest",
            resource_key=manifest_path,
            mode="EXCLUSIVE",
            owner_cid=owner_cid,
            fencing_token=1,
            reason="LEASE_ACQUIRED",
        )

    def advisory_file_touch(self, file_path: str, owner_cid: str, *args: Any, **kwargs: Any) -> SlotDecision:
        _ = (args, kwargs)
        return SlotDecision(
            allowed=True,
            decision="allow",
            resource_kind="advisory_file",
            resource_key=file_path,
            mode="ADVISORY",
            owner_cid=owner_cid,
            fencing_token=1,
            reason="ADVISORY_OK",
        )

    def poll_inbox(self, *args: Any, **kwargs: Any) -> List[Any]:
        _ = (args, kwargs)
        return []


class _StaticHealthProbe:
    def __init__(self, *, clean: bool, reason: str = "HEALTH_OK") -> None:
        self.clean = clean
        self.reason = reason

    def __call__(self) -> HealthCheckResult:
        return HealthCheckResult(
            clean=self.clean,
            state="CLEAN_FREE" if self.clean else "TAINTED_RECOVERY",
            vram_delta_mb=0.0 if self.clean else 512.0,
            ram_avail_mb=8192.0,
            isolation_viol=0,
            reason=self.reason,
            checked_ns=time.time_ns(),
        )


def _make_coupled_cfg(*, max_clock_skew_sec: float = 0.25, min_ttl_sec: float = 1.0) -> ConvMeshConfig:
    return ConvMeshConfig(
        node_id="node0",
        slot_policy="declared",
        declared_slots=frozenset({"vm_host", "gpu_a", "gpu_b", "merge_queue"}),
        hierarchies={"vm_host": ("gpu_a", "gpu_b")},
        child_to_parent={"gpu_a": "vm_host", "gpu_b": "vm_host"},
        health_gated_slots=frozenset({"vm_host", "gpu_a", "gpu_b"}),
        effective_manifests=frozenset({"Cargo.lock"}),
        max_clock_skew_sec=max_clock_skew_sec,
        min_ttl_sec=min_ttl_sec,
        hooks_strict=True,
    )


class TestHardeningFencingSkewAndCoupling(unittest.TestCase):
    """Standalone regression tests for fencing, privacy, skew/TTL, and coupled merge barriers."""

    def setUp(self) -> None:
        self._saved_env: Dict[str, Optional[str]] = {}
        for key in list(os.environ.keys()):
            if (key.startswith("CONV_MESH_") and key != "CONV_MESH_LIVE_NATS_URL") or key == "PLUGIN_DATA":
                self._saved_env[key] = os.environ.pop(key)
        clear_config_cache()

        def _restore_env() -> None:
            for key in list(os.environ.keys()):
                if (key.startswith("CONV_MESH_") and key != "CONV_MESH_LIVE_NATS_URL") or key == "PLUGIN_DATA":
                    os.environ.pop(key, None)
            for key, val in self._saved_env.items():
                if val is not None:
                    os.environ[key] = val
            clear_config_cache()

        self.addCleanup(_restore_env)

    def _make_tmp_dir(self, prefix: str = "cm_hardening_") -> Path:
        td = Path(tempfile.mkdtemp(prefix=f"{prefix}{os.getpid()}_")).resolve()
        self.addCleanup(_rmtree_safe, td)
        return td

    def test_01_triage_privacy_parity_and_evasion_rejection(self) -> None:
        edit_payload = {
            "tool_name": "Edit",
            "tool_input": {
                "file_path": "src/example.py",
                "old_string": "x = 1",
                "new_string": "x = 2",
            },
        }
        sk = extract_wire_key_type_skeleton(edit_payload, hook_event="PreToolUse", tool_category="file_edit")
        legit_bundle = {
            "schema": "conv-mesh-diag/v1",
            "redact_mode": "strict",
            "privacy_audit": {"self_audit_passed": True},
            "wire_skeletons": [sk],
        }
        legit_audit = _independent_privacy_audit(legit_bundle)
        self.assertTrue(legit_audit["passed"], legit_audit)
        self.assertEqual(legit_audit["findings"], [])

        evasion_bundle = {
            "schema": "conv-mesh-diag/v1",
            "redact_mode": "strict",
            "privacy_audit": {"self_audit_passed": True},
            "wire_skeletons": [
                {
                    "tool_name": "Edit",
                    "key_type_tree": {"old_string": "def leaked_code(): return 42"},
                }
            ],
            "note_path": "c:" + "\\users\\alice\\secret.py",
            "unc_ref": "\\\\fileserver\\share\\private.db",
            "creds": "nats://admin:supersecret" + "@127.0.0.1:4222",
            "api_key": "sk-" + "live-1234567890abcdef123456",
        }
        evasion_audit = _independent_privacy_audit(evasion_bundle)
        self.assertFalse(evasion_audit["passed"], evasion_audit)
        self.assertGreaterEqual(len(evasion_audit["findings"]), 4)

        triaged = triage_bundle_dict(evasion_bundle)
        self.assertFalse(triaged.get("privacy_self_audit_passed"), triaged)
        self.assertFalse(triaged.get("independent_privacy_audit", {}).get("passed"), triaged)

    def test_02_zero_config_pretool_disk_sha_and_containment(self) -> None:
        td = self._make_tmp_dir("cm_pretool_")
        outside_dir = self._make_tmp_dir("cm_outside_")
        outside_file = outside_dir / "outside.txt"
        outside_file.write_text("outside\n", encoding="utf-8")

        lock_file = td / "Cargo.lock"
        lock_bytes = b"# lock content\nversion = 3\n"
        lock_file.write_bytes(lock_bytes)
        expected_sha = hashlib.sha256(lock_bytes).hexdigest()

        # Zero-config command matching protected manifest must normalize _DefaultHookConfig
        # via _ensure_full_config and persist the disk-SHA manifest lease in SQLite
        zero_db = td / "zero_cfg.db"
        zero_cmd_dec = evaluate_payload(
            {
                "tool_name": "Bash",
                "tool_input": {"command": "cargo update"},
                "conversation_id": "cid-zero-cmd",
            },
            project_root=td,
            db_path=zero_db,
            config=None,
            backend=None,
        )
        self.assertEqual(zero_cmd_dec.get("decision"), "allow", zero_cmd_dec)
        self.assertTrue(zero_db.is_file(), "zero-config manifest command must create real SQLite backend")
        snap_zero = SqliteLocalBackend(db_path=zero_db, project_root=td).status_snapshot()
        self.assertTrue(snap_zero.get("ok"), snap_zero)
        cargo_rows = [
            m
            for m in (snap_zero.get("manifests") or [])
            if str(m.get("canonical_rel_path") or "").lower().endswith("cargo.lock")
        ]
        self.assertGreaterEqual(len(cargo_rows), 1, snap_zero)
        self.assertEqual(cargo_rows[0].get("file_sha256"), expected_sha)

        sha_ok, exists_ok = _safe_manifest_disk_sha(str(lock_file), "Cargo.lock", td)
        self.assertTrue(exists_ok)
        self.assertEqual(sha_ok, expected_sha)

        sha_out, _ = _safe_manifest_disk_sha(str(outside_file), "../outside.txt", td)
        self.assertEqual(sha_out, "")

        cfg = _make_coupled_cfg(max_clock_skew_sec=0.0, min_ttl_sec=1.0)
        rec_edit = _RecordingBackend()
        edit_dec = evaluate_payload(
            {
                "tool_name": "Edit",
                "tool_input": {
                    "file_path": str(lock_file),
                    "old_string": "version = 3",
                    "new_string": "version = 4",
                },
                "conversation_id": "cid-edit-1",
            },
            project_root=td,
            config=cfg,
            backend=rec_edit,
        )
        self.assertEqual(edit_dec.get("decision"), "allow", edit_dec)
        self.assertGreaterEqual(len(rec_edit.manifest_claims), 1)
        self.assertEqual(rec_edit.manifest_claims[0].get("file_sha256"), expected_sha)
        self.assertTrue(rec_edit.manifest_claims[0].get("require_sha256"))

        rec_cmd = _RecordingBackend()
        cmd_dec = evaluate_payload(
            {
                "tool_name": "Bash",
                "tool_input": {"command": "cargo update"},
                "conversation_id": "cid-cmd-1",
            },
            project_root=td,
            config=cfg,
            backend=rec_cmd,
        )
        self.assertEqual(cmd_dec.get("decision"), "allow", cmd_dec)
        self.assertGreaterEqual(len(rec_cmd.manifest_claims), 1)
        self.assertEqual(rec_cmd.manifest_claims[0].get("file_sha256"), expected_sha)
        self.assertTrue(rec_cmd.manifest_claims[0].get("require_sha256"))

    def test_03_strict_fencing_token_entry_hoist_and_empty_sha_guard(self) -> None:
        self.assertEqual(_parse_fencing_token(None), (True, 0))
        self.assertEqual(_parse_fencing_token(0), (True, 0))
        self.assertEqual(_parse_fencing_token(7), (True, 7))
        self.assertEqual(_parse_fencing_token("42"), (True, 42))
        for bad in (
            True,
            False,
            -1,
            0.9,
            1.9,
            float("inf"),
            float("-inf"),
            float("nan"),
            "",
            "1.5",
            "-3",
            "abc",
            [],
            {},
        ):
            self.assertEqual(_parse_fencing_token(bad), (False, 0), f"Must reject {bad!r}")

        td = self._make_tmp_dir("cm_fence_")
        cfg = _make_coupled_cfg(max_clock_skew_sec=0.0, min_ttl_sec=1.0)
        bk = SqliteLocalBackend(db_path=td / "mesh.db", project_root=td, config=cfg, default_node_id="node0")
        t0 = 1_796_800_000_000_000_000

        r_free0 = bk.release_manifest("Cargo.lock", owner_cid="cid-a", fencing_token=0, now_ns=t0)
        self.assertFalse(r_free0.get("ok"), r_free0)
        self.assertNotEqual(r_free0.get("action"), "already_free", r_free0)

        dec_empty = bk.claim_manifest(
            "Cargo.lock",
            owner_cid="cid-a",
            file_sha256="",
            ttl_sec=60.0,
            now_ns=t0 + 100,
            require_sha256=True,
        )
        self.assertFalse(dec_empty.allowed, dec_empty)

        (td / "Cargo.lock").write_bytes(b"v1")
        sha_v1 = hashlib.sha256(b"v1").hexdigest()
        dec_ok = bk.claim_manifest(
            "Cargo.lock",
            owner_cid="cid-a",
            file_sha256=sha_v1,
            ttl_sec=60.0,
            now_ns=t0 + 200,
            require_sha256=True,
        )
        self.assertTrue(dec_ok.allowed, dec_ok)
        tok = int(dec_ok.fencing_token)
        self.assertGreater(tok, 0)

        for bad_tok in (0, True, 1.9, float("inf")):
            r_bad = bk.release_manifest(
                "Cargo.lock",
                owner_cid="cid-a",
                fencing_token=bad_tok,  # type: ignore[arg-type]
                now_ns=t0 + 300,
            )
            self.assertFalse(r_bad.get("ok"), r_bad)

        r_ok = bk.release_manifest("Cargo.lock", owner_cid="cid-a", fencing_token=tok, now_ns=t0 + 400)
        self.assertTrue(r_ok.get("ok"), r_ok)

    def test_04_exact_decimal_ttl_quantization_and_skew_boundaries(self) -> None:
        for k in range(101, 600):
            v = round(k / 100.0, 2)
            r_sq = sq_validate_ttl_ns(v, min_ttl_sec=v)
            r_nt = nats_validate_ttl_ns(v, min_ttl_sec=v)
            self.assertTrue(r_sq[0], f"Expected exact equality pass at {v}: {r_sq}")
            self.assertEqual(r_sq, r_nt)
            self.assertEqual(r_sq[1], k * 10_000_000)

        for sub_v in (1e-12, 5e-10, 9.99e-10):
            r_sq = sq_validate_ttl_ns(sub_v)
            r_nt = nats_validate_ttl_ns(sub_v)
            self.assertFalse(r_sq[0])
            self.assertEqual(r_sq, r_nt)
            self.assertIn("sub-nanosecond", r_sq[2])

        self.assertFalse(sq_validate_ttl_ns(1.0, max_clock_skew_sec=0.5)[0])
        self.assertTrue(sq_validate_ttl_ns(1.000001, max_clock_skew_sec=0.5)[0])

        bad_vals: Any = (float("nan"), float("inf"), float("-inf"), -0.1, True, False, "bad")
        for bad in bad_vals:
            with self.assertRaises(ValueError):
                ConvMeshConfig(max_clock_skew_sec=bad)
            with self.assertRaises(ValueError):
                ConvMeshConfig(min_ttl_sec=bad)
            self.assertFalse(sq_validate_ttl_ns(10.0, max_clock_skew_sec=bad)[0])
            self.assertEqual(sq_safe_stop_ns(10**12, bad), 0)
            self.assertEqual(nats_safe_stop_ns(10**12, bad), 0)
            self.assertEqual(
                sq_check_hb(ttl_sec=10.0, heartbeat_period_sec=bad, rpc_latency_sec=0.1, max_clock_skew_sec=0.1),
                (False, 0),
            )
            self.assertEqual(
                nats_check_hb(ttl_sec=10.0, heartbeat_period_sec=bad, rpc_latency_sec=0.1, max_clock_skew_sec=0.1),
                (False, 0),
            )

    def test_05_config_toml_and_env_skew_ttl_loading(self) -> None:
        td = self._make_tmp_dir("cm_cfg_")
        (td / ".conv_mesh.toml").write_text(
            "[slots]\nmax_clock_skew_sec = 0.25\nmin_ttl_sec = 2.0\n",
            encoding="utf-8",
        )
        clear_config_cache()
        cfg_toml = load_config(td)
        self.assertAlmostEqual(cfg_toml.max_clock_skew_sec, 0.25, places=12)
        self.assertAlmostEqual(cfg_toml.min_ttl_sec, 2.0, places=12)

        with mock.patch.dict(
            os.environ,
            {
                "CONV_MESH_MAX_CLOCK_SKEW_SEC": "0.4",
                "CONV_MESH_MIN_TTL_SEC": "3.5",
            },
        ):
            clear_config_cache()
            cfg_env = load_config(td)
            self.assertAlmostEqual(cfg_env.max_clock_skew_sec, 0.4, places=12)
            self.assertAlmostEqual(cfg_env.min_ttl_sec, 3.5, places=12)

    def test_06_slot_lease_guard_atomic_invalidation_and_skew_override(self) -> None:
        td = self._make_tmp_dir("cm_guard_")
        cfg = _make_coupled_cfg(max_clock_skew_sec=0.3, min_ttl_sec=1.0)
        bk = SqliteLocalBackend(db_path=td / "mesh.db", project_root=td, config=cfg, default_node_id="node0")

        for bad_sk in (float("nan"), float("inf"), -0.1, True):
            g_bad = SlotLeaseGuard(
                bk,
                "node0:gpu_a",
                "cid-bad",
                ttl_sec=10.0,
                heartbeat_sec=2.0,
                strict_skew_heartbeat=True,
                max_clock_skew_sec=bad_sk,  # type: ignore[arg-type]
            )
            with self.assertRaises(ValueError):
                g_bad.__enter__()
            self.assertFalse(g_bad.is_within_safe_window())
            self.assertEqual(g_bad.remaining_safe_ns(), 0)

        # Anti-split-brain: guard skew=0.05 cannot weaken backend skew=0.3
        with SlotLeaseGuard(
            bk,
            "node0:gpu_a",
            "cid-guard",
            ttl_sec=10.0,
            heartbeat_sec=1.0,
            max_clock_skew_sec=0.05,
        ) as g:
            self.assertTrue(g.is_within_safe_window())
            rem = g.remaining_safe_ns()
            self.assertGreater(rem, 0)
            self.assertAlmostEqual(g._effective_skew_sec(), 0.3, places=12)
        # Immediately invalidated on __exit__
        self.assertFalse(g.is_within_safe_window())
        self.assertEqual(g.remaining_safe_ns(), 0)

        # Heartbeat denial invalidates guard immediately
        orig_hb = bk.heartbeat_slot

        def _deny_hb(*args: Any, **kwargs: Any) -> Dict[str, Any]:
            _ = (args, kwargs)
            return {"ok": False, "reason": "STALE_FENCING_TOKEN"}

        bk.heartbeat_slot = _deny_hb  # type: ignore[method-assign]
        try:
            with SlotLeaseGuard(
                bk,
                "node0:gpu_a",
                "cid-hb-loss",
                ttl_sec=10.0,
                heartbeat_sec=0.08,
                strict_skew_heartbeat=False,
            ) as g_loss:
                deadline = time.monotonic() + 2.0
                while g_loss.is_within_safe_window() and time.monotonic() < deadline:
                    time.sleep(0.03)
                self.assertFalse(g_loss.is_within_safe_window())
                self.assertEqual(g_loss.remaining_safe_ns(), 0)
        finally:
            bk.heartbeat_slot = orig_hb  # type: ignore[method-assign]

    def test_07_worktree_merge_blocks_on_taint_drain_and_mid_verify_fault(self) -> None:
        td = self._make_tmp_dir("cm_wt_taint_")
        repo = td / "repo"
        wt_root = td / "wts"
        wt_root.mkdir()
        base_sha = _init_git_repo(repo, branch="feat/coupled")

        cfg = _make_coupled_cfg(max_clock_skew_sec=0.25, min_ttl_sec=1.0)
        bk = SqliteLocalBackend(db_path=td / "mesh.db", project_root=repo, config=cfg, default_node_id="node0")

        # 1. Entry blocked by TAINTED_RECOVERY child
        c1 = bk.try_claim_slot("node0:gpu_a", "cid-dirty", mode="EXCLUSIVE", ttl_sec=30.0)
        self.assertTrue(c1.allowed, c1)
        rel_dirty = bk.release_slot(
            "node0:gpu_a",
            "cid-dirty",
            fencing_token=int(c1.fencing_token),
            health_probe=_StaticHealthProbe(clean=False, reason="VRAM_LEAK"),
        )
        self.assertEqual(rel_dirty.get("health_state"), "TAINTED_RECOVERY", rel_dirty)

        res_entry = enqueue_and_merge(
            "feat/coupled",
            base_branch="main",
            owner_cid="cid-merger",
            project_root=repo,
            worktree_root=wt_root,
            backend=bk,
            config=cfg,
            coupled_slots=["node0:gpu_a"],
            slot_ttl_sec=20.0,
            heartbeat_sec=2.0,
        )
        self.assertFalse(res_entry.ok, res_entry)
        self.assertIn("COUPLED_SLOT_TAINTED", res_entry.detail)
        self.assertEqual(_git(repo, ["rev-parse", "refs/heads/main"]), base_sha)

        # Clear taint on both child and parent
        bk.clear_tainted_slot("node0:gpu_a", owner_cid="cid-op", health_check=_StaticHealthProbe(clean=True)())
        bk.clear_tainted_slot("node0:vm_host", owner_cid="cid-op", health_check=_StaticHealthProbe(clean=True)())

        # 2. Active parent EXCLUSIVE_DRAIN blocks entry directly
        c_drain = bk.try_claim_slot("node0:vm_host", "cid-drain", mode="EXCLUSIVE_DRAIN", ttl_sec=30.0)
        self.assertTrue(c_drain.allowed, c_drain)
        try:
            res_drain = enqueue_and_merge(
                "feat/coupled",
                base_branch="main",
                owner_cid="cid-merger",
                project_root=repo,
                worktree_root=wt_root,
                backend=bk,
                config=cfg,
                coupled_slots=["node0:gpu_a"],
                slot_ttl_sec=20.0,
                heartbeat_sec=2.0,
            )
            self.assertFalse(res_drain.ok, res_drain)
            self.assertIn("COUPLED_PARENT_DRAIN_IN_PROGRESS", res_drain.detail)
            self.assertEqual(_git(repo, ["rev-parse", "refs/heads/main"]), base_sha)
        finally:
            bk.release_slot(
                "node0:vm_host",
                "cid-drain",
                fencing_token=int(c_drain.fencing_token),
                health_probe=_StaticHealthProbe(clean=True),
            )

        # 3. Mid-verification fault blocks atomic pre-commit ref advancement
        def _taint_during_verify(_wt: Path) -> Any:
            c_mid = bk.try_claim_slot("node0:gpu_b", "cid-mid", mode="EXCLUSIVE", ttl_sec=30.0)
            self.assertTrue(c_mid.allowed, c_mid)
            bk.release_slot(
                "node0:gpu_b",
                "cid-mid",
                fencing_token=int(c_mid.fencing_token),
                health_probe=_StaticHealthProbe(clean=False, reason="MID_VERIFY_LEAK"),
            )
            return True, "verify_ok_but_slot_tainted"

        res_mid = enqueue_and_merge(
            "feat/coupled",
            base_branch="main",
            owner_cid="cid-merger",
            project_root=repo,
            worktree_root=wt_root,
            backend=bk,
            config=cfg,
            coupled_slots=["node0:gpu_b"],
            run_referee=True,
            referee_runner=_taint_during_verify,
            slot_ttl_sec=20.0,
            heartbeat_sec=2.0,
        )
        self.assertFalse(res_mid.ok, res_mid)
        self.assertIn("COUPLED_SLOT_TAINTED", res_mid.detail)
        self.assertEqual(_git(repo, ["rev-parse", "refs/heads/main"]), base_sha)

        # Clear mid-verify taint and confirm clean merge succeeds
        bk.clear_tainted_slot("node0:gpu_b", owner_cid="cid-op", health_check=_StaticHealthProbe(clean=True)())
        bk.clear_tainted_slot("node0:vm_host", owner_cid="cid-op", health_check=_StaticHealthProbe(clean=True)())

        res_ok = enqueue_and_merge(
            "feat/coupled",
            base_branch="main",
            owner_cid="cid-merger",
            project_root=repo,
            worktree_root=wt_root,
            backend=bk,
            config=cfg,
            coupled_slots=["node0:gpu_a", "node0:gpu_b"],
            slot_ttl_sec=20.0,
            heartbeat_sec=2.0,
        )
        self.assertTrue(res_ok.ok, res_ok)
        self.assertNotEqual(_git(repo, ["rev-parse", "refs/heads/main"]), base_sha)

    def test_08_worktree_rejects_bad_inputs_schema_and_cluster_pending_taints(self) -> None:
        td = self._make_tmp_dir("cm_wt_val_")
        repo = td / "repo"
        wt_root = td / "wts"
        wt_root.mkdir()
        base_sha = _init_git_repo(repo, branch="feat/val")

        cfg = _make_coupled_cfg(max_clock_skew_sec=0.25, min_ttl_sec=1.0)
        bk = SqliteLocalBackend(db_path=td / "mesh.db", project_root=repo, config=cfg, default_node_id="node0")
        now_ns = time.time_ns()

        # String passed as coupled_slots, empty sequence, and undeclared slot all reject
        ok_s, _, err_s = _check_coupled_slot_forest_clean(
            bk, cfg, now_ns, coupled_slots="node0:gpu_a"  # type: ignore[arg-type]
        )
        self.assertFalse(ok_s)
        self.assertIn("INVALID_COUPLED_SLOTS", err_s)

        ok_e, _, err_e = _check_coupled_slot_forest_clean(bk, cfg, now_ns, coupled_slots=())
        self.assertFalse(ok_e)
        self.assertIn("INVALID_COUPLED_SLOTS", err_e)

        ok_u, _, err_u = _check_coupled_slot_forest_clean(bk, cfg, now_ns, coupled_slots=["node0:unknown_slot"])
        self.assertFalse(ok_u)
        self.assertIn("UNKNOWN_COUPLED_SLOT", err_u)

        # Malformed snapshot rejects
        ok_m, _, err_m = _check_coupled_slot_forest_clean(
            bk, cfg, now_ns, coupled_slots=["node0:gpu_a"], snapshot={"ok": False, "slots": []}
        )
        self.assertFalse(ok_m)
        self.assertTrue(bool(err_m))

        # Cluster-wide and scoped pending taint WAL markers block merge
        class _PendingTaintBackendProxy:
            def __init__(self, inner: SqliteLocalBackend) -> None:
                self._inner = inner
                self.config = inner.config

            def __getattr__(self, item: str) -> Any:
                return getattr(self._inner, item)

            def _list_all_pending_taints(self) -> List[Dict[str, Any]]:
                return [{"parent": "remote0:vm_host", "child": "remote0:gpu_a"}]

            def _list_pending_taints_for_parent(self, parent_key: str) -> List[Dict[str, Any]]:
                if parent_key == "node0:vm_host":
                    return [{"parent": parent_key, "child": "node0:gpu_a"}]
                return []

        proxy = _PendingTaintBackendProxy(bk)
        ok_p_all, blk_p_all, err_p_all = _check_coupled_slot_forest_clean(
            proxy, cfg, now_ns, coupled_slots=None  # type: ignore[arg-type]
        )
        self.assertTrue(ok_p_all)
        self.assertIn("COUPLED_PENDING_TAINT_PRESENT: cluster", blk_p_all)
        self.assertEqual(err_p_all, "")

        ok_p_scoped, blk_p_scoped, err_p_scoped = _check_coupled_slot_forest_clean(
            proxy, cfg, now_ns, coupled_slots=["node0:gpu_a"]  # type: ignore[arg-type]
        )
        self.assertTrue(ok_p_scoped)
        self.assertIn("COUPLED_PENDING_TAINT_PRESENT: node0:vm_host", blk_p_scoped)
        self.assertEqual(err_p_scoped, "")

        # Bad timing values rejected with explicit reason even when max_clock_skew_sec == 0
        cfg_zero = _make_coupled_cfg(max_clock_skew_sec=0.0, min_ttl_sec=1.0)
        bk_zero = SqliteLocalBackend(
            db_path=td / "mesh_zero.db", project_root=repo, config=cfg_zero, default_node_id="node0"
        )
        res_bad = enqueue_and_merge(
            "feat/val",
            base_branch="main",
            owner_cid="cid-bad-timing",
            project_root=repo,
            worktree_root=wt_root,
            backend=bk_zero,
            config=cfg_zero,
            slot_ttl_sec=float("nan"),
            heartbeat_sec=1.0,
        )
        self.assertFalse(res_bad.ok, res_bad)
        self.assertIn("MERGE_QUEUE_INVALID_TIMING_PARAMS", res_bad.detail)
        self.assertEqual(_git(repo, ["rev-parse", "refs/heads/main"]), base_sha)

    def test_09_worktree_blocks_on_queued_exclusive_drain_waiter_and_manifest_skew(self) -> None:
        td = self._make_tmp_dir("cm_wt_waiter_")
        repo = td / "repo"
        wt_root = td / "wts"
        wt_root.mkdir()
        base_sha = _init_git_repo(repo, branch="feat/waiter")

        cfg = _make_coupled_cfg(max_clock_skew_sec=2.0, min_ttl_sec=5.0)
        bk = SqliteLocalBackend(db_path=td / "mesh.db", project_root=repo, config=cfg, default_node_id="node0")

        # 1. Queued EXCLUSIVE_DRAIN waiter in snapshot blocks coupled check
        snap_waiter = {
            "ok": True,
            "slots": [
                {
                    "slot_key": "node0:vm_host",
                    "health_state": "CLEAN_FREE",
                    "owner_cid": "",
                    "mode": "EXCLUSIVE",
                }
            ],
            "waiters": [
                {
                    "slot_key": "node0:vm_host",
                    "owner_cid": "cid-drainer",
                    "mode": "EXCLUSIVE_DRAIN",
                }
            ],
            "manifests": [],
        }
        ok_w, blk_w, err_w = _check_coupled_slot_forest_clean(
            bk, cfg, time.time_ns(), coupled_slots=["node0:gpu_a"], snapshot=snap_waiter
        )
        self.assertTrue(ok_w)
        self.assertIn("COUPLED_PARENT_DRAIN_WAITING", blk_w)
        self.assertEqual(err_w, "")

        # 2. Manifest expired by 1s is still inside 2*delta_clk=4s uncertainty window and blocks
        now_ns = time.time_ns()
        snap_manifest_skew = {
            "ok": True,
            "slots": [],
            "waiters": [],
            "manifests": [
                {
                    "canonical_rel_path": "Cargo.lock",
                    "owner_cid": "cid-other",
                    "expires_ns": now_ns - 1_000_000_000,
                }
            ],
        }
        ok_m, blk_m, err_m = _find_blocking_manifest_lock(
            bk,
            "cid-merger",
            cfg.effective_manifests,
            now_ns,
            target_worktree_id="main",
            max_clock_skew_sec=2.0,
            snapshot=snap_manifest_skew,
        )
        self.assertTrue(ok_m)
        self.assertIn("MANIFEST_LOCK_HELD", blk_m)
        self.assertEqual(err_m, "")

        # 3. End-to-end enqueue_and_merge blocks on active Cargo.lock manifest lease from another peer
        (repo / "Cargo.lock").write_bytes(b"lock-v1\n")
        dec_m = bk.claim_manifest(
            "Cargo.lock",
            owner_cid="cid-other-peer",
            file_sha256=hashlib.sha256(b"lock-v1\n").hexdigest(),
            ttl_sec=20.0,
            require_sha256=True,
        )
        self.assertTrue(dec_m.allowed, dec_m)
        try:
            res_m = enqueue_and_merge(
                "feat/waiter",
                base_branch="main",
                owner_cid="cid-merger",
                project_root=repo,
                worktree_root=wt_root,
                backend=bk,
                config=cfg,
                slot_ttl_sec=20.0,
                heartbeat_sec=2.0,
            )
            self.assertFalse(res_m.ok, res_m)
            self.assertEqual(res_m.status, "MANIFEST_LOCK_HELD", res_m)
            self.assertEqual(_git(repo, ["rev-parse", "refs/heads/main"]), base_sha)
        finally:
            bk.release_manifest("Cargo.lock", owner_cid="cid-other-peer", fencing_token=int(dec_m.fencing_token))

    @unittest.skipUnless(bool(LIVE_NATS_URL), "CONV_MESH_LIVE_NATS_URL not set")
    def test_10_live_nats_jetstream_coupled_worktree_and_wal_barrier(self) -> None:
        td = self._make_tmp_dir("cm_nats_wt_")
        repo = td / "repo"
        wt_root = td / "wts"
        wt_root.mkdir()
        base_sha = _init_git_repo(repo, branch="feat/nats-coupled")
        tag = secrets.token_hex(4)

        cfg = ConvMeshConfig(
            node_id=f"n{tag}",
            slot_policy="declared",
            declared_slots=frozenset({"vm_host", "gpu_a", "merge_queue"}),
            hierarchies={"vm_host": ("gpu_a",)},
            child_to_parent={"gpu_a": "vm_host"},
            health_gated_slots=frozenset({"vm_host", "gpu_a"}),
            max_clock_skew_sec=0.25,
            min_ttl_sec=1.0,
        )
        bk = NatsJetStreamBackend(
            nats_url=LIVE_NATS_URL,
            db_path=td / "hist.db",
            project_root=repo,
            config=cfg,
            default_node_id=cfg.node_id,
        )
        bk._ensure_streams()
        parent_key = f"{cfg.node_id}:vm_host"
        child_key = f"{cfg.node_id}:gpu_a"

        # 1. Real fenced write-ahead dirty_release pending_taint blocks entry
        c1 = bk.try_claim_slot(child_key, f"cid-dirty-{tag}", mode="EXCLUSIVE", ttl_sec=30.0)
        self.assertTrue(c1.allowed, c1)
        pt_key: Optional[str] = None
        try:
            pt_key, _pt_seq = bk._stage_pending_child_taint(
                parent_key,
                child_key,
                "LIVE_WAL_MARKER",
                time.time_ns(),
                expected_owner_cid=f"cid-dirty-{tag}",
                expected_fencing_token=int(c1.fencing_token),
                intent_kind="dirty_release",
            )
            all_pending = bk._list_all_pending_taints()
            self.assertGreaterEqual(len(all_pending), 1)

            res_blocked = enqueue_and_merge(
                "feat/nats-coupled",
                base_branch="main",
                owner_cid=f"cid-merger-{tag}",
                project_root=repo,
                worktree_root=wt_root,
                backend=bk,
                config=cfg,
                coupled_slots=[child_key],
                slot_ttl_sec=20.0,
                heartbeat_sec=2.0,
            )
            self.assertFalse(res_blocked.ok, res_blocked)
            self.assertTrue(
                ("COUPLED_PENDING_TAINT_PRESENT" in res_blocked.detail)
                or ("COUPLED_SLOT_TAINTED" in res_blocked.detail),
                res_blocked.detail,
            )
            self.assertEqual(_git(repo, ["rev-parse", "refs/heads/main"]), base_sha)
        finally:
            if pt_key is not None:
                try:
                    bk._kv_delete(KV_LEASES_PREFIX, pt_key)
                except Exception:
                    pass
            bk.release_slot(
                child_key,
                f"cid-dirty-{tag}",
                fencing_token=int(c1.fencing_token),
                health_probe=_StaticHealthProbe(clean=True),
            )
            bk.clear_tainted_slot(child_key, owner_cid=f"cid-op-{tag}", health_check=_StaticHealthProbe(clean=True)())
            bk.clear_tainted_slot(parent_key, owner_cid=f"cid-op-{tag}", health_check=_StaticHealthProbe(clean=True)())

        ok_clean, blk_clean, err_clean = _check_coupled_slot_forest_clean(
            bk, cfg, time.time_ns(), coupled_slots=[child_key]
        )
        self.assertTrue(ok_clean and not blk_clean and not err_clean, (ok_clean, blk_clean, err_clean))

        # 2. Mid-verification staged pending_taint blocks atomic pre-commit
        mid_pt: List[str] = []
        mid_tok: List[int] = []

        def _stage_mid_verify_wal(_wt: Path) -> Any:
            c2 = bk.try_claim_slot(child_key, f"cid-mid-{tag}", mode="EXCLUSIVE", ttl_sec=30.0)
            self.assertTrue(c2.allowed, c2)
            mid_tok.append(int(c2.fencing_token))
            k2, _ = bk._stage_pending_child_taint(
                parent_key,
                child_key,
                "MID_VERIFY_WAL",
                time.time_ns(),
                expected_owner_cid=f"cid-mid-{tag}",
                expected_fencing_token=int(c2.fencing_token),
                intent_kind="dirty_release",
            )
            mid_pt.append(k2)
            return True, "verify_ok_but_wal_staged"

        try:
            res_mid = enqueue_and_merge(
                "feat/nats-coupled",
                base_branch="main",
                owner_cid=f"cid-merger-{tag}",
                project_root=repo,
                worktree_root=wt_root,
                backend=bk,
                config=cfg,
                coupled_slots=[child_key],
                run_referee=True,
                referee_runner=_stage_mid_verify_wal,
                slot_ttl_sec=20.0,
                heartbeat_sec=2.0,
            )
            self.assertFalse(res_mid.ok, res_mid)
            self.assertTrue(
                ("COUPLED_PENDING_TAINT_PRESENT" in res_mid.detail)
                or ("MID_VERIFY_WAL" in res_mid.detail),
                res_mid.detail,
            )
            self.assertEqual(_git(repo, ["rev-parse", "refs/heads/main"]), base_sha)
        finally:
            for k2 in mid_pt:
                try:
                    bk._kv_delete(KV_LEASES_PREFIX, k2)
                except Exception:
                    pass
            if mid_tok:
                bk.release_slot(
                    child_key,
                    f"cid-mid-{tag}",
                    fencing_token=mid_tok[0],
                    health_probe=_StaticHealthProbe(clean=True),
                )
            bk.clear_tainted_slot(child_key, owner_cid=f"cid-op-{tag}", health_check=_StaticHealthProbe(clean=True)())
            bk.clear_tainted_slot(parent_key, owner_cid=f"cid-op-{tag}", health_check=_StaticHealthProbe(clean=True)())

        # 3. Clean forest allows atomic fast-forward merge
        res_ok = enqueue_and_merge(
            "feat/nats-coupled",
            base_branch="main",
            owner_cid=f"cid-merger-{tag}",
            project_root=repo,
            worktree_root=wt_root,
            backend=bk,
            config=cfg,
            coupled_slots=[child_key],
            slot_ttl_sec=20.0,
            heartbeat_sec=2.0,
        )
        self.assertTrue(res_ok.ok, res_ok)
        self.assertNotEqual(_git(repo, ["rev-parse", "refs/heads/main"]), base_sha)

    def test_11_own_manifest_skew_safe_stop_and_ttl_ceiling_and_hook_fastpath(self) -> None:
        from conv_mesh.hooks.posttool import _fast_sqlite_refresh_or_release
        from conv_mesh.hooks.pretool import _fast_sqlite_advisory_touch

        td = self._make_tmp_dir("cm_skew_ttl_")
        cfg = _make_coupled_cfg(max_clock_skew_sec=2.0, min_ttl_sec=1.0)
        bk = SqliteLocalBackend(db_path=td / "mesh.db", project_root=td, config=cfg, default_node_id="node0")
        now_ns = 1_796_900_000_000_000_000

        # Own manifest lease inside 2*delta_clk (4s) danger zone must be denied strictly
        snap_own_unsafe = {
            "ok": True,
            "slots": [],
            "waiters": [],
            "manifests": [
                {
                    "worktree_id": "main",
                    "canonical_rel_path": "Cargo.lock",
                    "owner_cid": "cid-merger",
                    "expires_ns": now_ns + 3_000_000_000,
                }
            ],
        }
        ok_own, blk_own, err_own = _find_blocking_manifest_lock(
            bk,
            "cid-merger",
            cfg.effective_manifests,
            now_ns,
            target_worktree_id="main",
            max_clock_skew_sec=2.0,
            snapshot=snap_own_unsafe,
        )
        self.assertFalse(ok_own)
        self.assertEqual(blk_own, "OWN_MANIFEST_SKEW_SAFE_STOP_EXCEEDED")
        self.assertIn("OWN_MANIFEST_SKEW_SAFE_STOP_EXCEEDED", err_own)

        # Own manifest lease outside 2*delta_clk (5s > 4s) is allowed
        snap_own_safe = {
            "ok": True,
            "slots": [],
            "waiters": [],
            "manifests": [
                {
                    "worktree_id": "main",
                    "canonical_rel_path": "Cargo.lock",
                    "owner_cid": "cid-merger",
                    "expires_ns": now_ns + 5_000_000_000,
                }
            ],
        }
        ok_safe, blk_safe, err_safe = _find_blocking_manifest_lock(
            bk,
            "cid-merger",
            cfg.effective_manifests,
            now_ns,
            target_worktree_id="main",
            max_clock_skew_sec=2.0,
            snapshot=snap_own_safe,
        )
        self.assertTrue((ok_safe, blk_safe, err_safe) == (True, "", ""), (ok_safe, blk_safe, err_safe))

        # ROUND_CEILING on min_ttl_sec prevents 1.0 passing against 1.0000000005
        ok_ceil, _ns_ceil, err_ceil = sq_validate_ttl_ns(1.0, min_ttl_sec=1.0000000005)
        self.assertFalse(ok_ceil)
        self.assertIn("TTL_BELOW_MIN_FLOOR", err_ceil)
        self.assertEqual(nats_validate_ttl_ns(1.0, min_ttl_sec=1.0000000005), (False, 0, err_ceil))

        # Advisory touch renewal and refresh(release=False) must never shorten expires_ns
        app_py = td / "app.py"
        app_py.write_text("X = 1\n", encoding="utf-8")
        adv1 = bk.advisory_file_touch(str(app_py), "cid-adv", ttl_sec=120.0, now_ns=now_ns)
        self.assertTrue(adv1.allowed)
        adv2 = bk.advisory_file_touch(str(app_py), "cid-adv", ttl_sec=10.0, now_ns=now_ns + 1_000_000_000)
        self.assertTrue(adv2.allowed)
        self.assertGreaterEqual(adv2.expires_ns, adv1.expires_ns)
        rel_ref = bk.release_advisory_file(str(app_py), "cid-adv", release=False, ttl_sec=10.0, now_ns=now_ns + 2_000_000_000)
        self.assertTrue(rel_ref["ok"])
        self.assertGreaterEqual(int(rel_ref["expires_ns"]), adv1.expires_ns)

        # Hook fast-paths obey CONV_MESH_MAX_CLOCK_SKEW_SEC and reject sub-ns TTL strictly
        with mock.patch.dict(os.environ, {"CONV_MESH_MAX_CLOCK_SKEW_SEC": "30.0"}, clear=False):
            fast_skew = _fast_sqlite_advisory_touch(
                td / "mesh.db",
                "main",
                "app.py",
                "cid-fast",
                "",
                "edit app.py",
                45.0,
                True,
                cfg.effective_manifests,
            )
            self.assertIsNotNone(fast_skew)
            self.assertEqual(fast_skew.get("decision"), "deny")
            self.assertIn("TTL_BELOW_CLOCK_SKEW_FLOOR", str(fast_skew.get("reason") or ""))

        fast_sub = _fast_sqlite_advisory_touch(
            td / "mesh.db",
            "main",
            "app.py",
            "cid-fast",
            "",
            "edit app.py",
            1e-12,
            True,
            cfg.effective_manifests,
        )
        self.assertIsNotNone(fast_sub)
        self.assertEqual(fast_sub.get("decision"), "deny")
        self.assertIn("sub-nanosecond", str(fast_sub.get("reason") or ""))

        bad_cfg = ConvMeshConfig(advisory_file_ttl_sec=1e-12, max_clock_skew_sec=0.0, min_ttl_sec=0.0)
        self.assertFalse(
            _fast_sqlite_refresh_or_release(
                td / "mesh.db",
                "main",
                [str(app_py)],
                "cid-adv",
                explicit_rel=False,
                auto_rel=False,
                project_root=td,
                config=bad_cfg,
            )
        )

    def test_12_parent_drain_tainted_child_nats_cas_and_triage_completeness(self) -> None:
        from conv_mesh.nats_backend import _CasConflictError
        from conv_mesh.triage import replay_protocol_trace

        td = self._make_tmp_dir("cm_drain_taint_")
        cfg = _make_coupled_cfg(max_clock_skew_sec=0.0, min_ttl_sec=1.0)
        bk = SqliteLocalBackend(db_path=td / "mesh.db", project_root=td, config=cfg, default_node_id="node0")
        now_ns = 1_796_950_000_000_000_000

        # 1. SQLite parent EXCLUSIVE_DRAIN / EXCLUSIVE denied when a child row is TAINTED_RECOVERY
        c_child = bk.try_claim_slot("node0:gpu_a", "cid-child", mode="EXCLUSIVE", ttl_sec=30.0, now_ns=now_ns)
        self.assertTrue(c_child.allowed)
        rel_bad = bk.release_slot(
            "node0:gpu_a",
            "cid-child",
            fencing_token=int(c_child.fencing_token),
            health_probe=_StaticHealthProbe(clean=False, reason="CHILD_LEAK"),
            now_ns=now_ns + 100,
        )
        self.assertEqual(rel_bad["health_state"], "TAINTED_RECOVERY")
        # Even if parent row is manually reset to CLEAN_FREE while child remains TAINTED_RECOVERY, parent drain is denied!
        bk._run_with_retry(
            lambda conn: conn.execute(
                f"UPDATE {bk._slots_tbl} SET health_state = 'CLEAN_FREE', taint_reason = '' WHERE slot_key = 'node0:vm_host'"
            )
        )
        p_drain = bk.try_claim_slot("node0:vm_host", "cid-drainer", mode="EXCLUSIVE_DRAIN", ttl_sec=30.0, now_ns=now_ns + 200)
        self.assertFalse(p_drain.allowed)
        self.assertIn("PARENT_CHILDREN_TAINTED", p_drain.reason)

        # 2. NATS _taint_shared_parent_cas returns False on 16x _CasConflictError and does NOT delete holder
        nb = NatsJetStreamBackend(nats_url="nats://127.0.0.1:4222", db_path=td / "n.db", project_root=td, config=cfg, default_node_id="node0")
        kv_store: Dict[str, tuple[Dict[str, Any], int]] = {}
        seq_counter = {"n": 1}

        def fake_kv_get(_stream: str, _prefix: str, key: str) -> tuple[Optional[Dict[str, Any]], int]:
            item = kv_store.get(key)
            return (dict(item[0]), item[1]) if item is not None else (None, 0)

        def fake_kv_put(_prefix: str, key: str, doc: Dict[str, Any], expected_seq: Optional[int] = None) -> int:
            _ = expected_seq
            if key == nb._slot_kv_key("node0:vm_host"):
                raise _CasConflictError(400, 10071, "simulated parent CAS conflict")
            seq_counter["n"] += 1
            kv_store[key] = (dict(doc), seq_counter["n"])
            return seq_counter["n"]

        def fake_kv_list(_stream: str, _prefix: str, pattern: str) -> List[tuple[str, Dict[str, Any], int]]:
            pref = pattern[:-1] if pattern.endswith(">") else pattern
            return [(k, dict(v[0]), v[1]) for k, v in kv_store.items() if k.startswith(pref)]

        # Seed child slot, holder, and parent slot
        kv_store[nb._slot_kv_key("node0:gpu_a")] = (
            {
                "slot_key": "node0:gpu_a",
                "parent_slot": "node0:vm_host",
                "mode": "EXCLUSIVE",
                "owner_cid": "cid-c1",
                "pid": 0,
                "fencing_token": 7,
                "version": 1,
                "health_state": "HELD",
                "acquired_ns": now_ns,
                "expires_ns": now_ns + 60_000_000_000,
                "baseline_vram_mb": 0.0,
            },
            1,
        )
        kv_store[nb._holder_kv_key("node0:vm_host", "node0:gpu_a")] = (
            {"parent_slot": "node0:vm_host", "child_slot": "node0:gpu_a", "owner_cid": "cid-c1", "fencing_token": 7, "expires_ns": now_ns + 60_000_000_000},
            2,
        )

        with (
            mock.patch.object(nb, "_ensure_streams"),
            mock.patch.object(nb, "_kv_get", side_effect=fake_kv_get),
            mock.patch.object(nb, "_kv_put", side_effect=fake_kv_put),
            mock.patch.object(nb, "_kv_list", side_effect=fake_kv_list),
            mock.patch.object(nb, "_kv_delete"),
            mock.patch.object(nb, "_emit_event"),
            mock.patch.object(nb, "_delete_holder_if_matches", wraps=nb._delete_holder_if_matches) as spy_del,
            mock.patch("time.sleep"),
        ):
            res_taint = nb.release_slot(
                "node0:gpu_a",
                "cid-c1",
                fencing_token=7,
                health_probe=_StaticHealthProbe(clean=False, reason="VRAM_LEAK"),
                now_ns=now_ns + 50,
            )
            self.assertEqual(res_taint["health_state"], "TAINTED_RECOVERY")
            self.assertEqual(spy_del.call_count, 0)
            self.assertIn(nb._pending_taint_kv_key("node0:vm_host", "node0:gpu_a"), kv_store)
            self.assertIn(nb._holder_kv_key("node0:vm_host", "node0:gpu_a"), kv_store)

            # _reconcile_pending_parent_taint must preserve active live EXCLUSIVE_DRAIN on parent
            kv_store[nb._slot_kv_key("node0:vm_host")] = (
                {
                    "slot_key": "node0:vm_host",
                    "mode": "EXCLUSIVE_DRAIN",
                    "health_state": "HELD",
                    "owner_cid": "cid-drain",
                    "expires_ns": now_ns + 60_000_000_000,
                    "version": 3,
                },
                3,
            )
            self.assertFalse(nb._reconcile_pending_parent_taint("node0:vm_host", now_ns + 60))
            self.assertEqual(kv_store[nb._slot_kv_key("node0:vm_host")][0]["mode"], "EXCLUSIVE_DRAIN")

        # 3. NatsJetStreamBackend.claim_manifest accepts pid= and stores owner_pid
        (td / "Cargo.lock").write_bytes(b"lock-pid")
        kv_manifest: Dict[str, tuple[Dict[str, Any], int]] = {}
        with (
            mock.patch.object(nb, "_ensure_streams"),
            mock.patch.object(nb, "_next_fencing_token", return_value=11),
            mock.patch.object(nb, "_kv_get", side_effect=lambda _s, _p, k: kv_manifest.get(k, (None, 0))),
            mock.patch.object(nb, "_kv_put", side_effect=lambda _p, k, d, expected_seq=None: kv_manifest.__setitem__(k, (dict(d), 1)) or 1),
        ):
            m_dec = nb.claim_manifest("Cargo.lock", "cid-pid", pid=4321, ttl_sec=30.0, now_ns=now_ns)
            self.assertTrue(m_dec.allowed)
            stored_m = kv_manifest[nb._file_kv_key(m_dec.resource_key)][0]
            self.assertEqual(stored_m["owner_pid"], 4321)

        # 4. triage.replay_protocol_trace flags parent clear_taint(allow) while child remains tainted
        bad_trace = [
            {"seq": 1, "actor_id": "cid-1", "resource_kind": "compute", "resource_id": "node0:gpu_a", "parent_resource_id": "node0:vm_host", "op": "taint", "decision": "allow", "reason_code": "VRAM_LEAK"},
            {"seq": 2, "actor_id": "cid-op", "resource_kind": "compute", "resource_id": "node0:vm_host", "op": "clear_taint", "decision": "allow", "reason_code": "CLEARED"},
        ]
        rep_bad = replay_protocol_trace(bad_trace)
        self.assertFalse(rep_bad["replay_passed"])
        self.assertTrue(any(v["property"] == "thm5c_multichild_taint_set_clear_completeness" for v in rep_bad["violations"]))

        good_trace = [
            {"seq": 1, "actor_id": "cid-1", "resource_kind": "compute", "resource_id": "node0:gpu_a", "parent_resource_id": "node0:vm_host", "op": "taint", "decision": "allow", "reason_code": "VRAM_LEAK"},
            {"seq": 2, "actor_id": "cid-op", "resource_kind": "compute", "resource_id": "node0:gpu_a", "parent_resource_id": "node0:vm_host", "op": "clear_taint", "decision": "allow", "reason_code": "CLEARED"},
            {"seq": 3, "actor_id": "cid-op", "resource_kind": "compute", "resource_id": "node0:vm_host", "op": "clear_taint", "decision": "allow", "reason_code": "CLEARED"},
        ]
        rep_good = replay_protocol_trace(good_trace)
        self.assertTrue(rep_good["replay_passed"], rep_good["violations"])

    def test_13_sqlite_schema_init_immune_to_posix_inode_reuse_and_dropped_tables(self) -> None:
        import sqlite3
        from conv_mesh.worktree_queue import _upsert_merge_queue_row

        td = self._make_tmp_dir("cm_inode_reuse_")
        cfg = _make_coupled_cfg(max_clock_skew_sec=0.0, min_ttl_sec=1.0)

        # Rapid create -> init -> delete -> recreate cycles exercise POSIX ext4 inode recycling.
        for i in range(16):
            sub = td / f"cycle_{i}"
            sub.mkdir(parents=True, exist_ok=True)
            db_p = sub / "mesh.db"
            bk = SqliteLocalBackend(db_path=db_p, project_root=td, config=cfg, default_node_id="node0")
            if i % 2 == 0:
                bk.ensure_schema()
                conn = sqlite3.connect(str(db_p), timeout=5.0)
                try:
                    w_cols = {str(r[1]).lower() for r in conn.execute("PRAGMA table_info(mesh_waiters)").fetchall()}
                    tbls = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                finally:
                    conn.close()
                self.assertIn("mode", w_cols)
                self.assertIn("mesh_merge_queue", tbls)
            else:
                _upsert_merge_queue_row(
                    bk,
                    queue_id=f"qid-{i}",
                    branch_name="feat/inode-reuse",
                    worktree_path="",
                    base_sha="",
                    merged_tree_sha="",
                    owner_cid="cid-inode",
                    status="LOCK_DENIED",
                    referee_passed=False,
                    pytest_passed=False,
                    detail="inode-reuse-smoke",
                    created_ns=time.time_ns(),
                )
                conn = sqlite3.connect(str(db_p), timeout=5.0)
                try:
                    cnt = int(conn.execute("SELECT COUNT(*) FROM mesh_merge_queue WHERE queue_id = ?", (f"qid-{i}",)).fetchone()[0])
                finally:
                    conn.close()
                self.assertEqual(cnt, 1)
            for sidecar in (db_p, Path(f"{db_p}-wal"), Path(f"{db_p}-shm")):
                if sidecar.exists():
                    sidecar.unlink()
            sub.rmdir()

        # Pre-existing >=4096B SQLite file without conv_mesh tables (user_version == 0) must still initialize cleanly.
        legacy_db = td / "legacy_empty.db"
        raw_conn = sqlite3.connect(str(legacy_db), timeout=5.0)
        try:
            raw_conn.execute("CREATE TABLE external_dummy (id INTEGER PRIMARY KEY)")
            raw_conn.commit()
        finally:
            raw_conn.close()
        bk_leg = SqliteLocalBackend(db_path=legacy_db, project_root=td, config=cfg, default_node_id="node0")
        _upsert_merge_queue_row(
            bk_leg,
            queue_id="qid-legacy",
            branch_name="feat/legacy",
            worktree_path="",
            base_sha="",
            merged_tree_sha="",
            owner_cid="cid-legacy",
            status="LOCK_DENIED",
            referee_passed=False,
            pytest_passed=False,
            detail="legacy-init",
            created_ns=time.time_ns(),
        )

        # Dropping mesh_merge_queue on an already user_version-tagged DB must recover via _run_with_retry + force_schema_check.
        drop_conn = sqlite3.connect(str(legacy_db), timeout=5.0)
        try:
            drop_conn.execute("DROP TABLE mesh_merge_queue")
            drop_conn.commit()
        finally:
            drop_conn.close()
        _upsert_merge_queue_row(
            bk_leg,
            queue_id="qid-recovered",
            branch_name="feat/recovered",
            worktree_path="",
            base_sha="",
            merged_tree_sha="",
            owner_cid="cid-recovered",
            status="LOCK_DENIED",
            referee_passed=False,
            pytest_passed=False,
            detail="dropped-table-recovery",
            created_ns=time.time_ns(),
        )
        chk_conn = sqlite3.connect(str(legacy_db), timeout=5.0)
        try:
            rec_cnt = int(chk_conn.execute("SELECT COUNT(*) FROM mesh_merge_queue WHERE queue_id = 'qid-recovered'").fetchone()[0])
        finally:
            chk_conn.close()
        self.assertEqual(rec_cnt, 1)


if __name__ == "__main__":
    unittest.main()
