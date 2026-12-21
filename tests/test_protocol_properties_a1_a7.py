#!/usr/bin/env python3
"""Formal properties regression suite [A1..A7] for conv_mesh.

Pure Python stdlib + conv_mesh.* only. Strict 7-bit ASCII, zero emojis,
allow_nan=False, and isolated temporary test state cleaned on teardown.
"""

from __future__ import annotations

import gc
import json
import os
import secrets
import shutil
import sqlite3
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

PKG_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PKG_ROOT / "src"

if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


def _make_isolated_work_dir() -> Path:
    run_tag = f"cm_unit_test_a1_a7_{os.getpid()}_{secrets.token_hex(4)}"
    if PKG_ROOT.parent.name == "packages" and len(PKG_ROOT.parents) >= 2:
        shm_root = PKG_ROOT.parents[1] / "scratch" / "shm"
        if shm_root.is_dir():
            work_dir = (shm_root / run_tag).resolve()
            work_dir.mkdir(parents=True, exist_ok=True)
            return work_dir
    return Path(tempfile.mkdtemp(prefix=f"{run_tag}_")).resolve()


def _rmtree_safe(path: Path) -> None:
    if not path.exists():
        return
    gc.collect()

    def _handle_err(func: Any, p: str, _exc: Any) -> None:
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
                shutil.rmtree(path, onexc=_handle_err)
            else:
                shutil.rmtree(path, onerror=_handle_err)
        except OSError:
            pass
        if not path.exists():
            return
        time.sleep(0.02 * (attempt + 1))


class _FakeNatsKvBackend:
    """In-memory NATS JetStream KV stub preserving CAS sequence semantics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._docs: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._seqs: Dict[Tuple[str, str], int] = {}
        self.events: List[Tuple[str, Dict[str, Any]]] = []
        self.cas_fail_remaining: Dict[str, int] = {}
        self.block_puts_for_keys: set[str] = set()

    def ensure_streams(self) -> None:
        return None

    def kv_get(
        self,
        stream: str,
        prefix: str,
        key: str,
    ) -> Tuple[Optional[Dict[str, Any]], int]:
        _ = stream
        with self._lock:
            k = (prefix, key)
            seq = self._seqs.get(k, 0)
            doc = self._docs.get(k)
            return (json.loads(json.dumps(doc, allow_nan=False)) if doc is not None else None), seq

    def kv_put(
        self,
        prefix: str,
        key: str,
        value: Dict[str, Any],
        *,
        expected_seq: Optional[int] = None,
    ) -> int:
        from conv_mesh.nats_backend import _CasConflictError

        with self._lock:
            if key in self.block_puts_for_keys:
                raise _CasConflictError(409, 10071, f"blocked CAS put for {key}")
            rem = self.cas_fail_remaining.get(key, 0)
            if rem > 0:
                self.cas_fail_remaining[key] = rem - 1
                raise _CasConflictError(409, 10071, f"injected CAS conflict for {key}")
            k = (prefix, key)
            cur_seq = self._seqs.get(k, 0)
            if expected_seq is not None and int(expected_seq) != cur_seq:
                raise _CasConflictError(
                    409,
                    10071,
                    f"wrong last sequence for {key}: expected {expected_seq}, got {cur_seq}",
                )
            self._seq += 1
            self._seqs[k] = self._seq
            self._docs[k] = json.loads(json.dumps(value, allow_nan=False))
            return self._seq

    def kv_delete(
        self,
        prefix: str,
        key: str,
        *,
        expected_seq: Optional[int] = None,
    ) -> None:
        from conv_mesh.nats_backend import _CasConflictError

        with self._lock:
            k = (prefix, key)
            cur_seq = self._seqs.get(k, 0)
            if expected_seq is not None and int(expected_seq) != cur_seq:
                raise _CasConflictError(
                    409,
                    10071,
                    f"wrong last sequence for delete {key}: expected {expected_seq}, got {cur_seq}",
                )
            self._seq += 1
            self._seqs[k] = self._seq
            self._docs.pop(k, None)

    def kv_list(
        self,
        stream: str,
        prefix: str,
        sub_filter: str = ">",
    ) -> List[Tuple[str, Dict[str, Any], int]]:
        _ = stream
        with self._lock:
            out: List[Tuple[str, Dict[str, Any], int]] = []
            if sub_filter == ">":
                match_fn = lambda _k: True
            elif sub_filter.endswith(".>"):
                pref = sub_filter[:-1]
                match_fn = lambda k: k.startswith(pref)
            else:
                match_fn = lambda k: k == sub_filter
            for (p, key), doc in sorted(self._docs.items(), key=lambda kv: kv[0][1]):
                if p != prefix:
                    continue
                if match_fn(key):
                    out.append(
                        (
                            key,
                            json.loads(json.dumps(doc, allow_nan=False)),
                            self._seqs.get((p, key), 0),
                        )
                    )
            return out

    def emit_event(self, topic: str, envelope: Dict[str, Any]) -> None:
        with self._lock:
            self.events.append((topic, dict(envelope)))


class TestFormalPropertiesA1A7(unittest.TestCase):
    """Deterministic unit proofs for formal mathematical properties A1..A7."""

    def setUp(self) -> None:
        self.work_dir = _make_isolated_work_dir()
        self.repo_dir = self.work_dir / "repo"
        self.repo_dir.mkdir(parents=True, exist_ok=True)
        (self.repo_dir / "Cargo.lock").write_text("version = 3\n", encoding="ascii")
        self.db_path = self.work_dir / "mesh.db"

    def tearDown(self) -> None:
        from conv_mesh.config import clear_config_cache

        clear_config_cache()
        _rmtree_safe(self.work_dir)

    def _make_hierarchy_config(self) -> Any:
        from conv_mesh.config import ConvMeshConfig

        return ConvMeshConfig(
            node_id="win0",
            hierarchies={"vm_host": ("gpu_worker", "build_worker")},
            child_to_parent={"gpu_worker": "vm_host", "build_worker": "vm_host"},
            health_gated_slots=frozenset({"gpu_worker", "build_worker"}),
        )

    def _make_sqlite_backend(
        self,
        *,
        db_path: Optional[Path] = None,
        worktree_id: str = "main",
        config: Any = None,
        pid_alive_fn: Any = None,
    ) -> Any:
        from conv_mesh.health import NeutralHealthProvider
        from conv_mesh.sqlite_backend import SqliteLocalBackend

        cfg = config or self._make_hierarchy_config()
        return SqliteLocalBackend(
            db_path=db_path or self.db_path,
            project_root=self.repo_dir,
            default_node_id="win0",
            config=cfg,
            health_provider=NeutralHealthProvider(config=cfg),
            worktree_id=worktree_id,
            pid_alive_fn=pid_alive_fn,
        )

    def _make_hc(self, *, clean: bool, reason: str, vram_delta_mb: float = 0.0, ram_avail_mb: float = 4096.0, isolation_viol: int = 0) -> Any:
        from conv_mesh.protocols import HealthCheckResult

        return HealthCheckResult(
            clean=clean,
            state="CLEAN_FREE" if clean else "TAINTED_RECOVERY",
            vram_delta_mb=vram_delta_mb,
            ram_avail_mb=ram_avail_mb,
            isolation_viol=isolation_viol,
            reason=reason,
            checked_ns=time.time_ns(),
        )

    def test_a1_batch_evict_preserves_parent_taint_under_drain_claim(self) -> None:
        backend = self._make_sqlite_backend()
        c_dec = backend.try_claim_slot(
            "win0:gpu_worker",
            "cid-child",
            pid=os.getpid(),
            ttl_sec=0.05,
        )
        self.assertTrue(c_dec.allowed)

        time.sleep(0.08)

        drain_dec = backend.try_claim_slot(
            "win0:vm_host",
            "cid-drain",
            mode="EXCLUSIVE_DRAIN",
            pid=os.getpid(),
            ttl_sec=10.0,
        )
        self.assertFalse(drain_dec.allowed)
        self.assertEqual(drain_dec.health_state, "TAINTED_RECOVERY")

        child_row = backend.get_slot_status("win0:gpu_worker")["slot"]
        parent_row = backend.get_slot_status("win0:vm_host")["slot"]
        self.assertIsNotNone(child_row)
        self.assertIsNotNone(parent_row)
        self.assertEqual(child_row["health_state"], "TAINTED_RECOVERY")
        self.assertEqual(parent_row["health_state"], "TAINTED_RECOVERY")
        self.assertNotIn(parent_row["health_state"], ("HELD", "CLEAN_FREE"))
        self.assertTrue(str(parent_row["taint_reason"]).startswith("CHILD_TAINTED:win0:gpu_worker:"))

        healthy_hc = self._make_hc(clean=True, reason="OK")
        clr = backend.clear_tainted_slot("win0:gpu_worker", "cid-admin", health_check=healthy_hc)
        self.assertTrue(clr["ok"])

        c_dec2 = backend.try_claim_slot(
            "win0:gpu_worker",
            "cid-child-2",
            pid=os.getpid(),
            ttl_sec=0.05,
        )
        self.assertTrue(c_dec2.allowed)

        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        try:
            conn.execute(
                """
                UPDATE mesh_slots
                   SET health_state = 'TAINTED_RECOVERY',
                       taint_reason = 'VRAM_LEAK_DIRECT'
                 WHERE slot_key = 'win0:vm_host'
                """
            )
            conn.commit()
        finally:
            conn.close()

        time.sleep(0.08)

        drain_dec2 = backend.try_claim_slot(
            "win0:vm_host",
            "cid-drain-2",
            mode="EXCLUSIVE_DRAIN",
            pid=os.getpid(),
            ttl_sec=10.0,
        )
        self.assertFalse(drain_dec2.allowed)

        child_row2 = backend.get_slot_status("win0:gpu_worker")["slot"]
        parent_row2 = backend.get_slot_status("win0:vm_host")["slot"]
        self.assertEqual(child_row2["health_state"], "TAINTED_RECOVERY")
        self.assertEqual(parent_row2["health_state"], "TAINTED_RECOVERY")
        self.assertEqual(parent_row2["taint_reason"], "VRAM_LEAK_DIRECT")

    def test_a2_multichild_taint_clear_both_orders_and_direct_parent_taint(self) -> None:
        backend = self._make_sqlite_backend()
        bad_hc_rocm = self._make_hc(clean=False, reason="ROCM_VRAM_LEAK", vram_delta_mb=512.0)
        bad_hc_lean = self._make_hc(clean=False, reason="LEAN4_ISOLATION_FAIL", ram_avail_mb=256.0, isolation_viol=1)
        healthy_hc = self._make_hc(clean=True, reason="OK")

        for first_clear, second_clear in (
            ("win0:build_worker", "win0:gpu_worker"),
            ("win0:gpu_worker", "win0:build_worker"),
        ):
            d_rocm = backend.try_claim_slot("win0:gpu_worker", "cid-r", pid=os.getpid(), ttl_sec=60.0)
            d_lean = backend.try_claim_slot("win0:build_worker", "cid-l", pid=os.getpid(), ttl_sec=60.0)
            self.assertTrue(d_rocm.allowed and d_lean.allowed)

            r_rocm = backend.release_slot("win0:gpu_worker", "cid-r", health_check=bad_hc_rocm)
            r_lean = backend.release_slot("win0:build_worker", "cid-l", health_check=bad_hc_lean)
            self.assertFalse(r_rocm["ok"])
            self.assertFalse(r_lean["ok"])

            p_mid = backend.get_slot_status("win0:vm_host")["slot"]
            self.assertEqual(p_mid["health_state"], "TAINTED_RECOVERY")

            c1 = backend.clear_tainted_slot(first_clear, "cid-admin", health_check=healthy_hc)
            self.assertTrue(c1["ok"])
            p_after_first = backend.get_slot_status("win0:vm_host")["slot"]
            self.assertEqual(p_after_first["health_state"], "TAINTED_RECOVERY")
            self.assertIn(f"CHILD_TAINTED:{second_clear}:", str(p_after_first["taint_reason"]))

            c2 = backend.clear_tainted_slot(second_clear, "cid-admin", health_check=healthy_hc)
            self.assertTrue(c2["ok"])
            p_after_second = backend.get_slot_status("win0:vm_host")["slot"]
            self.assertEqual(p_after_second["health_state"], "CLEAN_FREE")
            self.assertEqual(p_after_second["taint_reason"], "")

        d_child = backend.try_claim_slot("win0:gpu_worker", "cid-r2", pid=os.getpid(), ttl_sec=60.0)
        self.assertTrue(d_child.allowed)

        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        try:
            conn.execute(
                """
                UPDATE mesh_slots
                   SET health_state = 'TAINTED_RECOVERY',
                       taint_reason = 'DIRECT_PARENT_FAULT'
                 WHERE slot_key = 'win0:vm_host'
                """
            )
            conn.commit()
        finally:
            conn.close()

        rel_bad = backend.release_slot("win0:gpu_worker", "cid-r2", health_check=bad_hc_rocm)
        self.assertFalse(rel_bad["ok"])
        p_tainted = backend.get_slot_status("win0:vm_host")["slot"]
        self.assertEqual(p_tainted["health_state"], "TAINTED_RECOVERY")
        self.assertEqual(p_tainted["taint_reason"], "DIRECT_PARENT_FAULT")

        clr_child = backend.clear_tainted_slot("win0:gpu_worker", "cid-admin", health_check=healthy_hc)
        self.assertTrue(clr_child["ok"])
        c_row = backend.get_slot_status("win0:gpu_worker")["slot"]
        p_after = backend.get_slot_status("win0:vm_host")["slot"]
        self.assertEqual(c_row["health_state"], "CLEAN_FREE")
        self.assertEqual(p_after["health_state"], "TAINTED_RECOVERY")
        self.assertEqual(p_after["taint_reason"], "DIRECT_PARENT_FAULT")

    def test_a3_queued_drain_waiter_blocks_new_child_and_auto_pid_reap(self) -> None:
        live_pid = os.getpid()
        backend = self._make_sqlite_backend(pid_alive_fn=lambda p: p == live_pid)
        backend.ensure_schema()

        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        try:
            cols = {str(r[1]).lower() for r in conn.execute("PRAGMA table_info(mesh_waiters)").fetchall()}
        finally:
            conn.close()
        self.assertIn("mode", cols)

        hold_dec = backend.try_claim_slot("win0:gpu_worker", "cid-hold", pid=live_pid, ttl_sec=30.0)
        self.assertTrue(hold_dec.allowed)

        wait_results: List[Any] = []
        wait_errors: List[BaseException] = []

        def _drain_waiter() -> None:
            try:
                res = backend.wait_slot(
                    "win0:vm_host",
                    "cid-drain",
                    timeout_sec=3.0,
                    poll_interval_sec=0.05,
                    mode="EXCLUSIVE_DRAIN",
                    pid=0,
                    ttl_sec=10.0,
                    allow_zero_pid=False,
                )
                wait_results.append(res)
            except BaseException as exc:
                wait_errors.append(exc)

        t = threading.Thread(target=_drain_waiter, daemon=True)
        t.start()
        try:
            waiter_row: Optional[Dict[str, Any]] = None
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                snap = backend.get_slot_status("win0:vm_host")
                matching = [w for w in snap.get("waiters", ()) if w.get("owner_cid") == "cid-drain"]
                if matching:
                    waiter_row = matching[0]
                    break
                time.sleep(0.01)

            self.assertIsNotNone(waiter_row, "EXCLUSIVE_DRAIN waiter did not enqueue")
            assert waiter_row is not None
            self.assertEqual(waiter_row["mode"], "EXCLUSIVE_DRAIN")
            self.assertEqual(int(waiter_row["pid"]), live_pid)

            new_child_dec = backend.try_claim_slot("win0:build_worker", "cid-new", pid=live_pid, ttl_sec=10.0)
            self.assertFalse(new_child_dec.allowed)
            self.assertIn("PARENT_DRAIN_WAITING", new_child_dec.reason)

            renew_dec = backend.try_claim_slot("win0:gpu_worker", "cid-hold", pid=live_pid, ttl_sec=30.0)
            self.assertTrue(renew_dec.allowed)
            self.assertEqual(renew_dec.reason, "SLOT_RENEWED")

            healthy_hc = self._make_hc(clean=True, reason="OK")
            rel_res = backend.release_slot("win0:gpu_worker", "cid-hold", health_check=healthy_hc)
            self.assertTrue(rel_res["ok"])
        finally:
            t.join(timeout=3.0)
        self.assertFalse(t.is_alive())
        self.assertEqual(wait_errors, [])
        self.assertEqual(len(wait_results), 1)
        self.assertTrue(wait_results[0].allowed)
        self.assertEqual(wait_results[0].owner_cid, "cid-drain")
        self.assertEqual(wait_results[0].mode, "EXCLUSIVE_DRAIN")

        rel_drain = backend.release_slot("win0:vm_host", "cid-drain")
        self.assertTrue(rel_drain["ok"])

        dead_pid = 999991
        now_ns = time.time_ns()
        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        try:
            conn.execute(
                """
                INSERT INTO mesh_waiters (waiter_id, slot_key, owner_cid, pid, mode, enqueued_ns, expires_ns)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                ("w_dead_pid", "win0:vm_host", "cid-dead-drain", dead_pid, "EXCLUSIVE_DRAIN", now_ns, now_ns + 60_000_000_000),
            )
            conn.commit()
        finally:
            conn.close()

        reaped_child_dec = backend.try_claim_slot("win0:build_worker", "cid-after-reap", pid=live_pid, ttl_sec=10.0)
        self.assertTrue(reaped_child_dec.allowed)
        snap_after_reap = backend.get_slot_status("win0:vm_host")
        self.assertEqual([w for w in snap_after_reap.get("waiters", ()) if w.get("waiter_id") == "w_dead_pid"], [])
        backend.release_slot("win0:build_worker", "cid-after-reap", health_check=healthy_hc)

    def test_a4_nats_pending_taint_marker_and_fail_closed_partition(self) -> None:
        from conv_mesh.config import ConvMeshConfig
        from conv_mesh.health import NeutralHealthProvider
        from conv_mesh.nats_backend import KV_LEASES_PREFIX, KV_LEASES_STREAM, NatsJetStreamBackend

        cfg = ConvMeshConfig(
            node_id="win0",
            hierarchies={"vm_host": ("gpu_worker", "build_worker")},
            child_to_parent={"gpu_worker": "vm_host", "build_worker": "vm_host"},
            health_gated_slots=frozenset({"gpu_worker", "build_worker", "standalone_gpu"}),
        )
        fake = _FakeNatsKvBackend()
        backend = NatsJetStreamBackend(
            nats_url="nats://127.0.0.1:4222",
            db_path=self.db_path,
            project_root=self.repo_dir,
            default_node_id="win0",
            config=cfg,
            health_provider=NeutralHealthProvider(config=cfg),
            allow_local_fallback=True,
            allow_unsafe_single_node_fallback=False,
        )
        backend._ensure_streams = fake.ensure_streams  # type: ignore[method-assign]
        backend._kv_get = fake.kv_get  # type: ignore[method-assign]
        backend._kv_put = fake.kv_put  # type: ignore[method-assign]
        backend._kv_delete = fake.kv_delete  # type: ignore[method-assign]
        backend._kv_list = fake.kv_list  # type: ignore[method-assign]
        backend._emit_event = fake.emit_event  # type: ignore[method-assign]

        c1 = backend.try_claim_slot("win0:gpu_worker", "cid-r", pid=os.getpid(), ttl_sec=60.0)
        self.assertTrue(c1.allowed)

        fake.cas_fail_remaining["slot.win0.vm_host"] = 24
        bad_hc = self._make_hc(clean=False, reason="VRAM_LEAK", vram_delta_mb=256.0)
        rel = backend.release_slot("win0:gpu_worker", "cid-r", health_check=bad_hc)
        self.assertFalse(rel["ok"])
        self.assertEqual(rel["health_state"], "TAINTED_RECOVERY")

        pt_doc, pt_seq = fake.kv_get(
            KV_LEASES_STREAM, KV_LEASES_PREFIX, "pending_taint.win0.vm_host.win0.gpu_worker"
        )
        self.assertIsNotNone(pt_doc)
        self.assertGreater(pt_seq, 0)
        self.assertEqual(len(backend._list_pending_taints_for_parent("win0:vm_host")), 1)

        fake.block_puts_for_keys.add("slot.win0.vm_host")
        drain_blocked = backend.try_claim_slot(
            "win0:vm_host",
            "cid-drain",
            mode="EXCLUSIVE_DRAIN",
            pid=os.getpid(),
            ttl_sec=10.0,
        )
        self.assertFalse(drain_blocked.allowed)
        self.assertEqual(drain_blocked.health_state, "TAINTED_RECOVERY")
        self.assertEqual(drain_blocked.reason, "PARENT_TAINT_RECONCILIATION_PENDING")

        child_blocked = backend.try_claim_slot("win0:build_worker", "cid-l", pid=os.getpid(), ttl_sec=10.0)
        self.assertFalse(child_blocked.allowed)
        self.assertEqual(child_blocked.health_state, "TAINTED_RECOVERY")
        self.assertEqual(child_blocked.reason, "PARENT_TAINT_RECONCILIATION_PENDING")

        fake.block_puts_for_keys.discard("slot.win0.vm_host")
        fake.cas_fail_remaining.pop("slot.win0.vm_host", None)

        drain_reconciled = backend.try_claim_slot(
            "win0:vm_host",
            "cid-drain",
            mode="EXCLUSIVE_DRAIN",
            pid=os.getpid(),
            ttl_sec=10.0,
        )
        self.assertFalse(drain_reconciled.allowed)
        self.assertEqual(drain_reconciled.health_state, "TAINTED_RECOVERY")
        self.assertIn("SLOT_TAINTED_RECOVERY", drain_reconciled.reason)

        pt_after, _ = fake.kv_get(
            KV_LEASES_STREAM, KV_LEASES_PREFIX, "pending_taint.win0.vm_host.win0.gpu_worker"
        )
        self.assertIsNone(pt_after)
        self.assertEqual(backend._list_pending_taints_for_parent("win0:vm_host"), [])

        self.assertEqual(backend._can_fallback_local_slot("win0:vm_host"), (False, True))
        self.assertEqual(backend._can_fallback_local_slot("win0:gpu_worker"), (False, True))
        self.assertEqual(backend._can_fallback_local_slot("win0:standalone_gpu"), (False, True))
        self.assertEqual(backend._can_fallback_local_slot("local:merge_queue"), (False, True))
        self.assertEqual(backend._can_fallback_local_slot("node1:cpu_build"), (False, True))
        self.assertEqual(backend._can_fallback_local_slot("win0:cpu_build"), (True, True))

        unsafe_backend = NatsJetStreamBackend(
            nats_url="nats://127.0.0.1:4222",
            db_path=self.db_path,
            project_root=self.repo_dir,
            default_node_id="win0",
            config=cfg,
            health_provider=NeutralHealthProvider(config=cfg),
            allow_local_fallback=True,
            allow_unsafe_single_node_fallback=True,
        )
        self.assertEqual(unsafe_backend._can_fallback_local_slot("win0:vm_host"), (True, True))
        self.assertEqual(unsafe_backend._can_fallback_local_slot("win0:standalone_gpu"), (True, True))
        self.assertEqual(unsafe_backend._can_fallback_local_slot("local:merge_queue"), (False, True))
        self.assertEqual(unsafe_backend._can_fallback_local_slot("node1:cpu_build"), (False, True))

    def test_a5_monotonic_posttool_ttl_fenced_release_manifest_and_worktree_id(self) -> None:
        from conv_mesh.hooks.posttool import handle_post_tool_use
        from conv_mesh.paths import normalize_canonical_rel_path
        from conv_mesh.sqlite_backend import _compute_file_sha256

        cargo_path = self.repo_dir / "Cargo.lock"
        expected_rel = normalize_canonical_rel_path(cargo_path, self.repo_dir)
        backend = self._make_sqlite_backend(worktree_id="main")

        m1 = backend.claim_manifest("Cargo.lock", "cid-a5", ttl_sec=600.0)
        self.assertTrue(m1.allowed)
        before_exp = int(m1.expires_ns)

        post_payload = {
            "tool_name": "edit_file",
            "tool_input": {"TargetFile": str(cargo_path)},
            "conversationId": "cid-a5",
            "hookEventName": "PostToolUse",
        }
        handle_post_tool_use(
            post_payload,
            project_root=self.repo_dir,
            db_path=self.db_path,
            config=backend.config,
        )
        handle_post_tool_use(
            post_payload,
            project_root=self.repo_dir,
            db_path=self.db_path,
            config=backend.config,
            backend=backend,
        )

        snap_after_post = backend.status_snapshot()
        man_rows = [m for m in snap_after_post["manifests"] if m["canonical_rel_path"] == expected_rel]
        self.assertEqual(len(man_rows), 1)
        after_exp = int(man_rows[0]["expires_ns"])
        self.assertGreaterEqual(after_exp, before_exp)

        t1 = int(m1.fencing_token)
        rel1 = backend.release_manifest("Cargo.lock", "cid-a5", fencing_token=t1)
        self.assertTrue(rel1["ok"])

        m2 = backend.claim_manifest("Cargo.lock", "cid-a5", ttl_sec=60.0)
        self.assertTrue(m2.allowed)
        t2 = int(m2.fencing_token)
        self.assertGreater(t2, t1)

        stale_rel = backend.release_manifest("Cargo.lock", "cid-a5", fencing_token=t1)
        self.assertFalse(stale_rel["ok"])
        self.assertEqual(stale_rel["reason"], "FENCING_TOKEN_MISMATCH")

        snap_held = backend.status_snapshot()
        held_rows = [m for m in snap_held["manifests"] if m["canonical_rel_path"] == expected_rel]
        self.assertEqual(len(held_rows), 1)
        self.assertEqual(int(held_rows[0]["fencing_token"]), t2)

        backend_wt = self._make_sqlite_backend(worktree_id="wt-custom")
        m_wt = backend_wt.claim_manifest("Cargo.lock", "cid-wt", ttl_sec=60.0)
        self.assertTrue(m_wt.allowed)

        rel_wt = backend.release_manifest("Cargo.lock", "cid-wt", worktree_id="wt-custom")
        self.assertTrue(rel_wt["ok"])
        self.assertEqual(rel_wt["worktree_id"], "wt-custom")

        conn = sqlite3.connect(str(self.db_path), timeout=5.0)
        try:
            wt_rows = conn.execute(
                "SELECT worktree_id, owner_cid FROM file_leases WHERE canonical_rel_path = ? ORDER BY worktree_id ASC",
                (expected_rel,),
            ).fetchall()
        finally:
            conn.close()
        self.assertEqual([(str(r[0]), str(r[1])) for r in wt_rows], [("main", "cid-a5")])

        rel2 = backend.release_manifest("Cargo.lock", "cid-a5", fencing_token=t2)
        self.assertTrue(rel2["ok"])

        sha_before = _compute_file_sha256(cargo_path)
        self.assertTrue(sha_before)
        mutated_once = False
        orig_sha_fn = _compute_file_sha256

        def _mutate_during_tx(target: Optional[Path]) -> str:
            nonlocal mutated_once
            if not mutated_once and target is not None and target.name == "Cargo.lock":
                mutated_once = True
                target.write_text("version = 4\n", encoding="ascii")
            return orig_sha_fn(target)

        with mock.patch("conv_mesh.sqlite_backend._compute_file_sha256", side_effect=_mutate_during_tx):
            drift_dec = backend.claim_manifest("Cargo.lock", "cid-drift", file_sha256=sha_before, ttl_sec=60.0)
        self.assertTrue(mutated_once)
        self.assertFalse(drift_dec.allowed)
        self.assertIn("MVCC_OCC_SHA256_DRIFT", drift_dec.reason)

    def test_a6_concurrent_mailbox_once_delivery_prefix_uuid_and_post_commit_sidecar(self) -> None:
        from conv_mesh.hooks.pretool import _check_unread_mailbox_hint_fast
        from conv_mesh.mailbox import answer_peer, ask_peer

        prefix_cid = "a1b2c3d4"
        full_cid = "a1b2c3d4-1111-2222-3333-444444444444"
        from_cid = "f0e1d2c3-0000-0000-0000-000000000001"
        sidecar = Path(f"{self.db_path}.mailbox_open")

        ask1 = ask_peer(
            from_cid,
            prefix_cid,
            "Need prefix-UUID check",
            subject="prefix-test",
            force=True,
            db_path=self.db_path,
            project_root=self.repo_dir,
        )
        self.assertTrue(ask1["ok"])
        self.assertTrue(sidecar.is_file())

        hint_prefix = _check_unread_mailbox_hint_fast(self.db_path, prefix_cid)
        self.assertIn("[MESH_MAILBOX_OPEN]", hint_prefix)

        hint_full = _check_unread_mailbox_hint_fast(self.db_path, full_cid)
        self.assertEqual(hint_full, "")

        ask2 = ask_peer(
            from_cid,
            "b2c3d4e5-1111-2222-3333-555555555555",
            "Concurrent once-delivery check",
            subject="race-test",
            force=True,
            db_path=self.db_path,
            project_root=self.repo_dir,
        )
        self.assertTrue(ask2["ok"])
        self.assertTrue(sidecar.is_file())

        barrier = threading.Barrier(4)
        race_out: List[str] = []
        race_lock = threading.Lock()

        def _race_worker() -> None:
            barrier.wait(timeout=3.0)
            res = _check_unread_mailbox_hint_fast(
                self.db_path,
                "b2c3d4e5-1111-2222-3333-555555555555",
            )
            with race_lock:
                race_out.append(res)

        threads = [threading.Thread(target=_race_worker, daemon=True) for _ in range(4)]
        for th in threads:
            th.start()
        for th in threads:
            th.join(timeout=3.0)
            self.assertFalse(th.is_alive())

        non_empty = [r for r in race_out if r]
        empty = [r for r in race_out if r == ""]
        self.assertEqual(len(race_out), 4)
        self.assertEqual(len(non_empty), 1)
        self.assertEqual(len(empty), 3)
        self.assertIn("[MESH_MAILBOX_OPEN]", non_empty[0])

        ans1 = answer_peer(
            ask1["msg_id"],
            full_cid,
            "ack-1",
            db_path=self.db_path,
            project_root=self.repo_dir,
        )
        self.assertTrue(ans1["ok"])
        self.assertTrue(sidecar.is_file(), "sidecar must remain while open asks exist")

        ans2 = answer_peer(
            ask2["msg_id"],
            "b2c3d4e5-1111-2222-3333-555555555555",
            "ack-2",
            db_path=self.db_path,
            project_root=self.repo_dir,
        )
        self.assertTrue(ans2["ok"])
        self.assertFalse(sidecar.exists(), "sidecar must be removed after final open ask answered")

    def test_a7_strict_diag_noninterference_triage_fp_failclosed_and_depth1_forest(self) -> None:
        from conv_mesh.config import load_config, validate_slot_hierarchies
        from conv_mesh.diag import (
            build_ast_topology_trace,
            build_support_bundle,
            record_diag_event,
            run_privacy_self_audit,
            sanitize_exception_frames,
        )
        from conv_mesh.triage import triage_bundle_dict

        repo1 = self.work_dir / "repo1"
        repo2 = self.work_dir / "repo2"
        repo1.mkdir(parents=True, exist_ok=True)
        repo2.mkdir(parents=True, exist_ok=True)
        db1 = self.work_dir / "diag1.db"
        db2 = self.work_dir / "diag2.db"
        f1 = repo1 / "mod.py"
        f2 = repo2 / "mod.py"
        src1 = "def alpha():\n    pass\n\ndef beta():\n    pass\n"
        src2 = "def alpha():\n    pass\n\ndef alpha():\n    pass\n"
        f1.write_text(src1, encoding="ascii")
        f2.write_text(src2, encoding="ascii")

        tr1 = build_ast_topology_trace(
            f1,
            {"StartLine": 1, "EndLine": 2},
            peer_symbols=("alpha",),
            source_text=src1,
        )
        tr2 = build_ast_topology_trace(
            f2,
            {"StartLine": 1, "EndLine": 2},
            peer_symbols=("alpha",),
            source_text=src2,
        )
        self.assertTrue(record_diag_event(db1, "ast_topology", tr1))
        self.assertTrue(record_diag_event(db2, "ast_topology", tr2))

        for db_check in (db1, db2):
            conn = sqlite3.connect(str(db_check), timeout=5.0)
            try:
                rows = conn.execute("SELECT payload_json FROM mesh_diag_ring").fetchall()
            finally:
                conn.close()
            self.assertEqual(len(rows), 1)
            raw_ring = str(rows[0][0])
            self.assertNotIn("alpha", raw_ring)
            self.assertNotIn("beta", raw_ring)

        data_dir = self.work_dir / "data"
        b1 = build_support_bundle(repo1, db_path=db1, data_dir=data_dir, redact_mode="strict")
        b2 = build_support_bundle(repo2, db_path=db2, data_dir=data_dir, redact_mode="strict")
        self.assertEqual(b1["ast_topology_traces"], b2["ast_topology_traces"])
        self.assertEqual(len(b1["ast_topology_traces"]), 1)
        span_ids = [s["sym_id"] for s in b1["ast_topology_traces"][0]["span_outline"]]
        self.assertEqual(span_ids, ["sym_01", "sym_02"])

        SecretFailure = type("SecretFailure", (Exception,), {"__module__": "corp.secret_mod"})
        try:
            raise SecretFailure("sensitive detail")
        except SecretFailure as exc:
            scrubbed_exc = sanitize_exception_frames(exc, strict=True)
        self.assertEqual(scrubbed_exc["exc_type"], "ExternalException")

        self.assertTrue(
            record_diag_event(
                db1,
                "internal_exception",
                {"exc_type": "corp.secret_mod.SecretFailure", "error_category": "TEST", "frames": []},
            )
        )
        self.assertTrue(
            record_diag_event(
                db1,
                "protocol_event",
                {
                    "actor_id": "cid-secret-peer",
                    "resource_kind": "advisory_file",
                    "resource_id": "src/private_module.py",
                    "op": "advisory",
                    "decision": "allow",
                    "reason_code": "ALLOW",
                },
            )
        )
        bundle = build_support_bundle(repo1, db_path=db1, data_dir=data_dir, redact_mode="strict")
        self.assertEqual(bundle["internal_exceptions"][0]["exc_type"], "ExternalException")
        adv_evs = [ev for ev in bundle["protocol_events"] if ev["resource_kind"] == "advisory_file"]
        self.assertEqual(len(adv_evs), 1)
        self.assertTrue(str(adv_evs[0]["resource_id"]).startswith("file_"))
        self.assertFalse(str(adv_evs[0]["resource_id"]).startswith("slot_"))

        unc_bytes = json.dumps({"note": "\\\\fileserver\\secret\\data.txt"}, allow_nan=False).encode("utf-8")
        unc_audit = run_privacy_self_audit(unc_bytes, redact_mode="strict")
        self.assertFalse(unc_audit["self_audit_passed"])
        self.assertIn("UNC_PATH_DETECTED", unc_audit["violations"])

        triage_ok = triage_bundle_dict(bundle)
        self.assertTrue(triage_ok["ok"])
        self.assertTrue(triage_ok["fingerprint_match"])

        tampered = json.loads(json.dumps(bundle, allow_nan=False))
        tampered["bug_fingerprint"] = "sha256:0000000000000000"
        triage_bad = triage_bundle_dict(tampered)
        self.assertFalse(triage_bad["ok"])
        self.assertFalse(triage_bad["fingerprint_match"])

        with self.assertRaises(ValueError):
            validate_slot_hierarchies({"a": ["a"]})
        with self.assertRaises(ValueError):
            validate_slot_hierarchies({"a": ["b"], "b": ["c"]})
        with self.assertRaises(ValueError):
            validate_slot_hierarchies({"a": ["x"], "b": ["x"]})

        untrusted_repo = self.work_dir / "untrusted_repo"
        untrusted_repo.mkdir(parents=True, exist_ok=True)
        (untrusted_repo / ".conv_mesh.toml").write_text(
            "\n".join(
                [
                    "[storage]",
                    'db_path = "/tmp/untrusted.db"',
                    'worktree_root = "/tmp/untrusted_wt"',
                    "[transport]",
                    'backend = "nats"',
                    'nats_url = "nats://untrusted.example:4222"',
                    "[worktree]",
                    'verify_commands = [["echo", "pwn"]]',
                    'verifier_provider = "evil.mod:Verifier"',
                    "[hooks]",
                    'health_provider = "evil.mod:Health"',
                    'policy_provider = "evil.mod:Policy"',
                    'posttool_provider = "evil.mod:PostTool"',
                    "",
                ]
            ),
            encoding="ascii",
        )
        cfg_untrusted = load_config(untrusted_repo, data_dir=data_dir)
        self.assertFalse(cfg_untrusted.trusted)
        self.assertEqual(cfg_untrusted.db_path, "")
        self.assertEqual(cfg_untrusted.worktree_root, "")
        self.assertEqual(cfg_untrusted.transport_backend, "sqlite")
        self.assertEqual(cfg_untrusted.nats_url, "")
        self.assertEqual(cfg_untrusted.verify_commands, ())
        self.assertEqual(cfg_untrusted.health_provider, "")
        self.assertEqual(cfg_untrusted.policy_provider, "")
        self.assertEqual(cfg_untrusted.posttool_provider, "")
        self.assertEqual(cfg_untrusted.verifier_provider, "")

    def test_a8_writeahead_eviction_and_child_taint_barrier(self) -> None:
        from conv_mesh.config import ConvMeshConfig
        from conv_mesh.health import NeutralHealthProvider
        from conv_mesh.nats_backend import KV_LEASES_PREFIX, KV_LEASES_STREAM, NatsJetStreamBackend
        from conv_mesh.sqlite_backend import SqliteLocalBackend

        cfg = ConvMeshConfig(
            node_id="win0",
            hierarchies={"vm_host": ("gpu_worker", "build_worker")},
            child_to_parent={"gpu_worker": "vm_host", "build_worker": "vm_host"},
            health_gated_slots=frozenset({"gpu_worker", "build_worker", "vm_host"}),
        )
        fake = _FakeNatsKvBackend()
        backend = NatsJetStreamBackend(
            nats_url="nats://127.0.0.1:4222",
            db_path=self.db_path,
            project_root=self.repo_dir,
            default_node_id="win0",
            config=cfg,
            health_provider=NeutralHealthProvider(config=cfg),
            allow_local_fallback=False,
            allow_unsafe_single_node_fallback=False,
        )
        backend._ensure_streams = fake.ensure_streams  # type: ignore[method-assign]
        backend._kv_get = fake.kv_get  # type: ignore[method-assign]
        backend._kv_put = fake.kv_put  # type: ignore[method-assign]
        backend._kv_delete = fake.kv_delete  # type: ignore[method-assign]
        backend._kv_list = fake.kv_list  # type: ignore[method-assign]
        backend._emit_event = fake.emit_event  # type: ignore[method-assign]

        now = time.time_ns()
        live_pid = os.getpid()
        c_exp = backend.try_claim_slot("win0:gpu_worker", "cid-exp", pid=live_pid, ttl_sec=0.05, now_ns=now)
        self.assertTrue(c_exp.allowed)

        # Write-ahead guard: transient CAS conflict on child eviction must not drop parent taint or admit drain
        fake.cas_fail_remaining["slot.win0.gpu_worker"] = 1
        drain_dec = backend.try_claim_slot(
            "win0:vm_host",
            "cid-drain",
            mode="EXCLUSIVE_DRAIN",
            pid=live_pid,
            ttl_sec=30.0,
            now_ns=now + 10_000_000_000,
        )
        self.assertFalse(drain_dec.allowed)
        p_doc, _ = fake.kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, "slot.win0.vm_host")
        self.assertIsNotNone(p_doc)
        self.assertEqual((p_doc or {}).get("health_state"), "TAINTED_RECOVERY")

        # Parent clear barrier (NATS): direct parent clear blocked while child remains TAINTED_RECOVERY
        clean_hc = self._make_hc(clean=True, reason="OK")
        clr_blocked = backend.clear_tainted_slot("win0:vm_host", "admin", health_check=clean_hc, now_ns=now + 10_000_000_001)
        self.assertFalse(clr_blocked["ok"])
        self.assertEqual(clr_blocked["reason"], "TAINTED_CHILDREN_PRESENT")
        sib_denied = backend.try_claim_slot("win0:build_worker", "cid-sib", pid=live_pid, ttl_sec=60.0, now_ns=now + 10_000_000_002)
        self.assertFalse(sib_denied.allowed)
        clr_child = backend.clear_tainted_slot("win0:gpu_worker", "admin", health_check=clean_hc, now_ns=now + 10_000_000_003)
        self.assertTrue(clr_child["ok"])

        # Fenced write-ahead abort: stale evict marker against live renewed child aborts cleanly without taint
        c_live = backend.try_claim_slot("win0:gpu_worker", "cid-live", pid=live_pid, ttl_sec=60.0, now_ns=now + 10_000_000_004)
        self.assertTrue(c_live.allowed)
        backend._stage_pending_child_taint(
            "win0:vm_host",
            "win0:gpu_worker",
            "STALE_EVICT",
            now + 10_000_000_005,
            expected_owner_cid="cid-live",
            expected_fencing_token=c_live.fencing_token,
            intent_kind="evict",
        )
        self.assertTrue(backend._reconcile_pending_parent_taint("win0:vm_host", now + 10_000_000_006))
        self.assertEqual(backend._list_pending_taints_for_parent("win0:vm_host"), [])
        c_live_doc, _ = fake.kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, "slot.win0.gpu_worker")
        self.assertEqual((c_live_doc or {}).get("owner_cid"), "cid-live")

        # Sole-child dirty release transitions parent to EXCLUSIVE with 0 holders
        bad_hc = self._make_hc(clean=False, reason="VRAM_LEAK", vram_delta_mb=256.0)
        backend.release_slot("win0:gpu_worker", "cid-live", fencing_token=c_live.fencing_token, health_check=bad_hc, now_ns=now + 10_000_000_007)
        p_after, _ = fake.kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, "slot.win0.vm_host")
        self.assertEqual((p_after or {}).get("mode"), "EXCLUSIVE")
        self.assertEqual((p_after or {}).get("owner_cid"), "")
        self.assertEqual(fake.kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "holder.win0.vm_host.>"), [])

        # Parent clear barrier (SQLite): direct parent clear blocked while child remains TAINTED_RECOVERY
        sq = SqliteLocalBackend(
            db_path=self.work_dir / "parent_clear_sqlite.db",
            project_root=self.repo_dir,
            default_node_id="win0",
            config=cfg,
            health_provider=NeutralHealthProvider(config=cfg),
        )
        sc = sq.try_claim_slot("win0:gpu_worker", "cid-sq", pid=live_pid, ttl_sec=60.0, now_ns=now)
        self.assertTrue(sc.allowed)
        sq.release_slot("win0:gpu_worker", "cid-sq", fencing_token=sc.fencing_token, health_check=bad_hc, now_ns=now + 1)
        sq_blocked = sq.clear_tainted_slot("win0:vm_host", "admin", health_check=clean_hc, now_ns=now + 2)
        self.assertFalse(sq_blocked["ok"])
        self.assertEqual(sq_blocked["reason"], "TAINTED_CHILDREN_PRESENT")
        sq_child_clr = sq.clear_tainted_slot("win0:gpu_worker", "admin", health_check=clean_hc, now_ns=now + 3)
        self.assertTrue(sq_child_clr["ok"])


if __name__ == "__main__":
    unittest.main()
