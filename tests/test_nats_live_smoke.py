#!/usr/bin/env python3
"""Live nats-server -js wire-protocol smoke suite for NatsJetStreamBackend.

Skips cleanly unless CONV_MESH_LIVE_NATS_URL is set (e.g., nats://127.0.0.1:4222).
"""

from __future__ import annotations

import multiprocessing
import os
import secrets
import shutil
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Dict, Tuple

PKG_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PKG_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

LIVE_NATS_URL = os.environ.get("CONV_MESH_LIVE_NATS_URL", "").strip()


def _mp_nats_claim_worker(args: Tuple[str, str, str, str, str]) -> Tuple[str, bool, str]:
    nats_url, repo_str, db_str, cid, slot_key = args
    if str(SRC_ROOT) not in sys.path:
        sys.path.insert(0, str(SRC_ROOT))
    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.nats_backend import NatsJetStreamBackend

    cfg = ConvMeshConfig(
        node_id="linux0",
        hierarchies={"vm_host": ("gpu_worker",)},
        child_to_parent={"gpu_worker": "vm_host"},
        health_gated_slots=frozenset({"gpu_worker"}),
    )
    b = NatsJetStreamBackend(
        nats_url=nats_url,
        db_path=Path(db_str),
        project_root=Path(repo_str),
        config=cfg,
        default_node_id="linux0",
    )
    dec = b.try_claim_slot(slot_key, cid, intent_summary="live_nats_race", ttl_sec=30.0)
    return (cid, bool(dec.allowed), str(dec.reason))


class _UnhealthyThenCleanProbe:
    def __init__(self) -> None:
        self.clean = False

    def capture_slot_baseline(self, slot_key: str, *, fencing_token: int = 0) -> None:
        return None

    def evaluate_slot_release_health(
        self,
        slot_key: str,
        *,
        acquired_ns: int = 0,
        fencing_token: int = 0,
        baseline_vram_mb: Any = None,
        consume: bool = True,
        now_ns: int = 0,
        **_extra: Any,
    ) -> Any:
        from conv_mesh.health import HealthCheckResult

        _ = (slot_key, acquired_ns, fencing_token, baseline_vram_mb, consume, _extra)
        checked = int(now_ns or time.time_ns())
        if self.clean:
            return HealthCheckResult(
                clean=True,
                state="CLEAN_FREE",
                vram_delta_mb=0.0,
                ram_avail_mb=8192.0,
                isolation_viol=0,
                reason="HEALTH_OK",
                checked_ns=checked,
            )
        return HealthCheckResult(
            clean=False,
            state="TAINTED_RECOVERY",
            vram_delta_mb=1024.0,
            ram_avail_mb=8192.0,
            isolation_viol=0,
            reason="VRAM_LEAK_LIVE_SMOKE",
            checked_ns=checked,
        )


@unittest.skipUnless(bool(LIVE_NATS_URL), "CONV_MESH_LIVE_NATS_URL not set")
class TestNatsLiveJetStreamSmoke(unittest.TestCase):
    """End-to-end wire-protocol tests against a live nats-server -js instance."""

    def setUp(self) -> None:
        self.work_dir = Path(tempfile.mkdtemp(prefix=f"cm_nats_live_{os.getpid()}_")).resolve()
        self.repo_dir = self.work_dir / "repo"
        self.repo_dir.mkdir(parents=True, exist_ok=True)
        (self.repo_dir / "Cargo.lock").write_text("version = 3\n", encoding="ascii")
        self.db_path = self.work_dir / "fallback.db"
        self.tag = secrets.token_hex(4)

    def tearDown(self) -> None:
        shutil.rmtree(self.work_dir, ignore_errors=True)

    def _make_backend(self, probe: Any = None, nats_url: str = "") -> Any:
        from conv_mesh.config import ConvMeshConfig
        from conv_mesh.nats_backend import NatsJetStreamBackend

        cfg = ConvMeshConfig(
            node_id="linux0",
            hierarchies={"vm_host": ("gpu_worker",)},
            child_to_parent={"gpu_worker": "vm_host"},
            health_gated_slots=frozenset({"gpu_worker"}),
        )
        return NatsJetStreamBackend(
            nats_url=nats_url or LIVE_NATS_URL,
            db_path=self.db_path,
            project_root=self.repo_dir,
            config=cfg,
            health_provider=probe,
            default_node_id="linux0",
        )

    def test_01_live_ensure_streams_manifest_occ_and_fenced_release(self) -> None:
        b = self._make_backend()
        d1 = b.claim_manifest("Cargo.lock", f"cid-a-{self.tag}", intent_summary="occ1", ttl_sec=30.0)
        self.assertTrue(d1.allowed, d1.reason)
        d2 = b.claim_manifest("Cargo.lock", f"cid-b-{self.tag}", intent_summary="occ2", ttl_sec=30.0)
        self.assertFalse(d2.allowed)
        bad_rel = b.release_manifest("Cargo.lock", f"cid-a-{self.tag}", fencing_token=d1.fencing_token + 999)
        self.assertFalse(bad_rel.get("ok"))
        ok_rel = b.release_manifest("Cargo.lock", f"cid-a-{self.tag}", fencing_token=d1.fencing_token)
        self.assertTrue(ok_rel.get("ok"), ok_rel)

    def test_02_live_two_process_cas_slot_exclusion(self) -> None:
        slot_key = f"linux0:cas_{self.tag}"
        ctx = multiprocessing.get_context("spawn")
        with ctx.Pool(processes=2) as pool:
            results = pool.map(
                _mp_nats_claim_worker,
                [
                    (LIVE_NATS_URL, str(self.repo_dir), str(self.db_path), f"cid-p1-{self.tag}", slot_key),
                    (LIVE_NATS_URL, str(self.repo_dir), str(self.db_path), f"cid-p2-{self.tag}", slot_key),
                ],
            )
        winners = [r for r in results if r[1]]
        self.assertEqual(len(winners), 1, f"Expected exactly 1 CAS winner, got {results}")
        b = self._make_backend()
        b.release_slot(slot_key, winners[0][0], force_live_pid=True)

    def test_03_live_parent_taint_recovery_and_partition_fail_closed(self) -> None:
        probe = _UnhealthyThenCleanProbe()
        b = self._make_backend(probe=probe)
        d_child = b.try_claim_slot("linux0:gpu_worker", f"cid-gpu-{self.tag}", ttl_sec=30.0)
        self.assertTrue(d_child.allowed, d_child.reason)
        rel = b.release_slot("linux0:gpu_worker", f"cid-gpu-{self.tag}")
        self.assertEqual(rel.get("health_state"), "TAINTED_RECOVERY")
        self.assertEqual(rel.get("reason"), "VRAM_LEAK_LIVE_SMOKE")
        drain_blocked = b.try_claim_slot(
            "linux0:vm_host", f"cid-drain-{self.tag}", mode="EXCLUSIVE_DRAIN", ttl_sec=30.0
        )
        self.assertFalse(drain_blocked.allowed)

        probe.clean = True
        clr = b.clear_tainted_slot("linux0:gpu_worker", f"cid-op-{self.tag}")
        self.assertTrue(clr.get("ok"), clr)
        drain_ok = b.try_claim_slot(
            "linux0:vm_host", f"cid-drain-{self.tag}", mode="EXCLUSIVE_DRAIN", ttl_sec=30.0
        )
        self.assertTrue(drain_ok.allowed, drain_ok.reason)
        b.release_slot("linux0:vm_host", f"cid-drain-{self.tag}")

        # Partition denies by default on unreachable NATS port for hierarchical/health-gated slot
        b_dead = self._make_backend(nats_url="nats://127.0.0.1:1")
        dec_part = b_dead.try_claim_slot("linux0:gpu_worker", f"cid-part-{self.tag}", ttl_sec=10.0)
        self.assertFalse(dec_part.allowed)


if __name__ == "__main__":
    unittest.main()
