#!/usr/bin/env python3
"""Reproducible 4-axis clean-room benchmark harness for conv-mesh.

Pure Python 3.11+ stdlib. All temporary Git repos, worktrees, and SQLite DBs
are created inside an isolated directory and removed on exit.

Axes measured:
  1. Hook startup latency: isolated `python -I -S -O` vs default `python` vs in-proc.
  2. Concurrency scaling (N = 2..32): lockfile OCC integrity, hierarchical drain
     exclusion, stale-PID fencing recovery, and serialized git worktree merges.
  3. KV-cache preservation: zero-gossip + unread-once mailbox wakeup vs naive
     per-turn hook context injection.
  4. Hardware fault containment: post-job TAINTED_RECOVERY gating vs unguarded
     subsequent job dispatch.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import os
import platform
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PKG_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = PKG_ROOT / "src"
BUNDLE_DIR = PKG_ROOT / "plugin_bundle"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))


def _handle_remove_readonly(func: Any, path_str: str, _exc: Any) -> None:
    try:
        os.chmod(path_str, stat.S_IWRITE)
    except OSError:
        pass
    func(path_str)


def _cleanup_tree(path: Path) -> None:
    if not path.exists():
        return
    gc.collect()
    for _ in range(8):
        try:
            if sys.version_info >= (3, 12):
                shutil.rmtree(path, onexc=_handle_remove_readonly)
            else:
                shutil.rmtree(path, onerror=_handle_remove_readonly)
            return
        except OSError:
            gc.collect()
            time.sleep(0.05)
    shutil.rmtree(path, ignore_errors=True)


def _percentile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    idx = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * q))))
    return round(ordered[idx], 3)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "commit.gpgsign=false", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed: {proc.stderr or proc.stdout}")
    return (proc.stdout or "").strip()


def _init_temp_git_repo(repo_dir: Path) -> Path:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["git", "init", "--template=", "-b", "main", str(repo_dir)],
        capture_output=True,
        check=True,
    )
    _git(repo_dir, "config", "user.name", "Conv Mesh Bench")
    _git(repo_dir, "config", "user.email", "noreply@localhost")
    _git(repo_dir, "config", "commit.gpgsign", "false")
    (repo_dir / "app.py").write_text("def compute(x: int) -> int:\n    return x + 1\n", encoding="utf-8")
    (repo_dir / "Cargo.lock").write_text("version = 3\n[[package]]\nname = \"demo\"\n", encoding="utf-8")
    _git(repo_dir, "add", "app.py", "Cargo.lock")
    _git(repo_dir, "commit", "--no-gpg-sign", "-m", "initial commit")
    return repo_dir


def _clean_bench_env(plugin_data: Path) -> Dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("CONV_MESH_")
    }
    env["PLUGIN_ROOT"] = str(BUNDLE_DIR)
    env["PLUGIN_DATA"] = str(plugin_data)
    env["CONV_MESH_DATA_DIR"] = str(plugin_data)
    env["CONV_MESH_ENABLE_ACTIVE_WAKEUP"] = "1"
    env["CONV_MESH_ENABLE_A2A_BRIDGE"] = "0"
    env["CONV_MESH_ENABLE_SYMBOL_ADVISORY"] = "0"
    env["PYTHONPATH"] = str(SRC_DIR)
    return env


def run_axis1_hook_startup(work_dir: Path, *, quick: bool = False) -> Dict[str, Any]:
    """Axis 1: Measure isolated -I -S -O vs default python cold spawn and in-proc hook latency."""
    from conv_mesh.hooks.pretool import evaluate_payload
    from conv_mesh.sqlite_backend import SqliteLocalBackend

    repo = _init_temp_git_repo(work_dir / "axis1_repo")
    plugin_data = work_dir / "axis1_data"
    plugin_data.mkdir(parents=True, exist_ok=True)
    db_path = work_dir / "axis1_mesh.db"
    env = _clean_bench_env(plugin_data)
    env["CONV_MESH_DB_PATH"] = str(db_path)

    launcher = BUNDLE_DIR / "hooks" / "run_hook.py"
    payload = {
        "tool_name": "Write",
        "tool_input": {"file_path": str(repo / "app.py")},
        "session_id": "bench-axis1-session",
        "cwd": str(repo),
    }
    payload_json = json.dumps(payload, allow_nan=False)

    # Warm DB schema once before timing steady-state hook invocations
    backend = SqliteLocalBackend(db_path=db_path, project_root=repo)
    backend.advisory_file_touch("app.py", "bench-axis1-session", intent_summary="warmup")

    n_warmup = 2 if quick else 5
    n_spawns = 5 if quick else 50
    n_inproc = 40 if quick else 200

    def _run_spawn_once(isolated: bool) -> float:
        cmd = (
            [sys.executable, "-I", "-S", "-O", str(launcher), "pretool"]
            if isolated
            else [sys.executable, str(launcher), "pretool"]
        )
        t0 = time.perf_counter_ns()
        proc = subprocess.run(
            cmd,
            input=payload_json,
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=str(repo),
            env=env,
            timeout=15,
            check=False,
        )
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        if proc.returncode != 0:
            kind = "Isolated (-I -S -O)" if isolated else "Default"
            raise RuntimeError(f"{kind} hook spawn failed: {proc.stderr}")
        return dt_ms

    for _ in range(n_warmup):
        _run_spawn_once(True)
        _run_spawn_once(False)

    iso_samples: List[float] = []
    std_samples: List[float] = []
    for trial_idx in range(n_spawns):
        if trial_idx % 2 == 0:
            iso_samples.append(_run_spawn_once(True))
            std_samples.append(_run_spawn_once(False))
        else:
            std_samples.append(_run_spawn_once(False))
            iso_samples.append(_run_spawn_once(True))

    inproc_samples: List[float] = []
    for _ in range(n_inproc):
        t0 = time.perf_counter_ns()
        res = evaluate_payload(payload, project_root=repo, db_path=db_path)
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        if res.get("decision") != "allow":
            raise RuntimeError(f"Unexpected in-proc decision: {res}")
        inproc_samples.append(dt_ms)

    iso_p50 = _percentile(iso_samples, 0.50)
    std_p50 = _percentile(std_samples, 0.50)
    speedup_pct = round(((std_p50 - iso_p50) / std_p50) * 100.0, 2) if std_p50 > 0 else 0.0

    return {
        "axis": "hook_startup_latency",
        "spawn_trials": n_spawns,
        "warmup_trials_discarded": n_warmup,
        "interleaved": True,
        "flags": ["-I", "-S", "-O"],
        "inproc_trials": n_inproc,
        "profile_a_s_o_ms": {
            "p50": iso_p50,
            "p95": _percentile(iso_samples, 0.95),
            "p99": _percentile(iso_samples, 0.99),
        },
        "default_python_ms": {
            "p50": std_p50,
            "p95": _percentile(std_samples, 0.95),
            "p99": _percentile(std_samples, 0.99),
        },
        "inproc_pretool_ms": {
            "p50": _percentile(inproc_samples, 0.50),
            "p95": _percentile(inproc_samples, 0.95),
            "p99": _percentile(inproc_samples, 0.99),
        },
        "startup_reduction_pct": speedup_pct,
    }


def _run_unguarded_lockfile_baseline(target_file: Path, workers: int) -> int:
    """Simulate N concurrent agents performing naive read-modify-write on a shared lockfile."""
    target_file.write_text("base=0\n", encoding="utf-8")
    barrier = threading.Barrier(workers)

    def _worker(idx: int) -> None:
        barrier.wait()
        try:
            cur = target_file.read_text(encoding="utf-8")
            time.sleep(0.002)
            target_file.write_text(cur + f"dep_{idx}=1\n", encoding="utf-8")
        except OSError:
            # Windows sharing violations or partial-write collisions count as lost updates
            pass

    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = [pool.submit(_worker, i) for i in range(workers)]
        for f in futs:
            f.result()

    try:
        final_text = target_file.read_text(encoding="utf-8")
    except OSError:
        return workers
    present = sum(1 for i in range(workers) if f"dep_{i}=1" in final_text)
    return max(0, workers - present)


def run_axis2_concurrency_scaling(work_dir: Path, *, quick: bool = False) -> Dict[str, Any]:
    """Axis 2: Measure lockfile OCC, drain exclusion, stale-PID fencing, and merge queue."""
    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.sqlite_backend import SqliteLocalBackend
    from conv_mesh.worktree_queue import cleanup_worktree, create_worktree, enqueue_and_merge

    worker_counts = (2, 4, 8) if quick else (2, 4, 8, 16, 32)
    scaling_rows: List[Dict[str, Any]] = []

    for n_workers in worker_counts:
        sub = work_dir / f"axis2_n{n_workers}"
        repo = _init_temp_git_repo(sub / "repo")
        db_path = sub / "mesh.db"
        cfg = ConvMeshConfig(
            node_id="bench",
            hierarchies={"compute": ("gpu_worker",)},
            child_to_parent={"gpu_worker": "compute"},
        )
        backend = SqliteLocalBackend(db_path=db_path, project_root=repo, config=cfg)

        # 2a. Lockfile OCC contention wave
        lock_bytes = (repo / "Cargo.lock").read_bytes()
        lock_sha = hashlib.sha256(lock_bytes).hexdigest()
        barrier = threading.Barrier(n_workers)

        def _claim_lock(idx: int) -> Tuple[bool, str]:
            barrier.wait()
            b = SqliteLocalBackend(db_path=db_path, project_root=repo, config=cfg)
            dec = b.claim_manifest(
                "Cargo.lock",
                f"worker_{idx:02d}",
                file_sha256=lock_sha,
                intent_summary=f"dep update {idx}",
                ttl_sec=30.0,
            )
            return bool(dec.allowed), str(dec.reason or "")

        t0 = time.perf_counter_ns()
        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            results = [f.result() for f in [pool.submit(_claim_lock, i) for i in range(n_workers)]]
        occ_wall_ms = round((time.perf_counter_ns() - t0) / 1e6, 3)

        granted = sum(1 for ok, _ in results if ok)
        rejected = sum(1 for ok, _ in results if not ok)
        split_brain_events = max(0, granted - 1)
        unguarded_lost_updates = _run_unguarded_lockfile_baseline(sub / "unguarded.lock", n_workers)

        # 2b. Hierarchical EXCLUSIVE_DRAIN blocks all N child gpu_worker claims
        drain_dec = backend.try_claim_slot(
            "bench:compute",
            "drain_owner",
            mode="EXCLUSIVE_DRAIN",
            ttl_sec=30.0,
            intent_summary="exclusive drain barrier",
        )
        if not drain_dec.allowed:
            raise RuntimeError(f"Failed to acquire parent drain slot: {drain_dec}")

        barrier_d = threading.Barrier(n_workers)

        def _claim_child(idx: int) -> bool:
            barrier_d.wait()
            b = SqliteLocalBackend(db_path=db_path, project_root=repo, config=cfg)
            d = b.try_claim_slot("bench:gpu_worker", f"gpu_{idx:02d}", mode="EXCLUSIVE", ttl_sec=15.0)
            return bool(d.allowed)

        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            child_admissions = sum(1 for f in [pool.submit(_claim_child, i) for i in range(n_workers)] if f.result())

        backend.release_slot("bench:compute", "drain_owner", fencing_token=drain_dec.fencing_token)

        scaling_rows.append(
            {
                "workers": n_workers,
                "occ_granted": granted,
                "occ_rejected": rejected,
                "occ_split_brain_events": split_brain_events,
                "occ_wall_ms": occ_wall_ms,
                "unguarded_lost_updates": unguarded_lost_updates,
                "drain_child_violations": child_admissions,
            }
        )

    # 2c. Stale-PID dead-process fencing recovery
    stale_repo = _init_temp_git_repo(work_dir / "axis2_stale_repo")
    stale_db = work_dir / "axis2_stale.db"
    stale_backend = SqliteLocalBackend(db_path=stale_db, project_root=stale_repo)
    dead_proc = subprocess.Popen(
        [sys.executable, "-c", "pass"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    dead_pid = int(dead_proc.pid)
    dead_proc.wait(timeout=10)

    d_dead = stale_backend.try_claim_slot("build_slot", "crashed_agent", mode="EXCLUSIVE", pid=dead_pid, ttl_sec=120.0)
    t_reap0 = time.perf_counter_ns()
    d_rec = stale_backend.try_claim_slot("build_slot", "healthy_agent", mode="EXCLUSIVE", pid=os.getpid(), ttl_sec=60.0)
    reap_ms = round((time.perf_counter_ns() - t_reap0) / 1e6, 3)
    fencing_monotonic = bool(d_dead.allowed and d_rec.allowed and int(d_rec.fencing_token) > int(d_dead.fencing_token))

    # 2d. Serialized Git worktree merge queue throughput
    wt_count = 3 if quick else 4
    mq_repo = _init_temp_git_repo(work_dir / "axis2_mq_repo")
    mq_db = work_dir / "axis2_mq.db"
    mq_wt_root = work_dir / "axis2_mq_wts"
    mq_backend = SqliteLocalBackend(db_path=mq_db, project_root=mq_repo)

    specs = []
    for i in range(wt_count):
        spec = create_worktree(
            f"bench_wt_{i}",
            f"feat/bench-{i}",
            base_ref="main",
            project_root=mq_repo,
            worktree_root=mq_wt_root,
        )
        wt_dir = Path(spec.worktree_path)
        mod_file = wt_dir / f"module_{i}.py"
        mod_file.write_text(f"INDEX = {i}\n", encoding="utf-8")
        _git(wt_dir, "add", f"module_{i}.py")
        _git(wt_dir, "commit", "-m", f"add module_{i}")
        specs.append(spec)

    mq_barrier = threading.Barrier(wt_count)

    def _merge_one(idx: int) -> Tuple[bool, float]:
        spec = specs[idx]
        mq_barrier.wait()
        t0 = time.perf_counter_ns()
        res = enqueue_and_merge(
            spec.branch_name,
            base_branch="main",
            owner_cid=f"wt_worker_{idx}",
            project_root=mq_repo,
            worktree_root=mq_wt_root,
            backend=mq_backend,
        )
        return bool(res.ok), (time.perf_counter_ns() - t0) / 1e6

    t_mq0 = time.perf_counter_ns()
    with ThreadPoolExecutor(max_workers=wt_count) as pool:
        mq_outcomes = [f.result() for f in [pool.submit(_merge_one, i) for i in range(wt_count)]]
    mq_total_ms = round((time.perf_counter_ns() - t_mq0) / 1e6, 3)

    merged_ok = sum(1 for ok, _ in mq_outcomes if ok)
    mean_merge_ms = round(sum(ms for _, ms in mq_outcomes) / max(1, len(mq_outcomes)), 3)
    tree_files = _git(mq_repo, "ls-tree", "-r", "--name-only", "refs/heads/main").splitlines()
    commits_preserved = sum(1 for i in range(wt_count) if f"module_{i}.py" in tree_files)

    for spec in specs:
        cleanup_worktree(spec.worktree_path, project_root=mq_repo, force=True)

    return {
        "axis": "concurrency_scaling",
        "scaling": scaling_rows,
        "total_split_brain_events": sum(r["occ_split_brain_events"] for r in scaling_rows),
        "total_drain_violations": sum(r["drain_child_violations"] for r in scaling_rows),
        "total_unguarded_lost_updates": sum(r["unguarded_lost_updates"] for r in scaling_rows),
        "stale_pid_fencing_recovery": {
            "recovered": bool(d_rec.allowed),
            "fencing_token_monotonic": fencing_monotonic,
            "reap_ms": reap_ms,
        },
        "worktree_merge_queue": {
            "parallel_worktrees": wt_count,
            "merged_ok": merged_ok,
            "commits_preserved": commits_preserved,
            "total_wall_ms": mq_total_ms,
            "mean_merge_ms": mean_merge_ms,
        },
    }


def run_axis3_kv_cache_preservation(work_dir: Path, *, quick: bool = False) -> Dict[str, Any]:
    """Axis 3: Compare GOSSIP_INJECTION=0 + unread-once wakeup vs per-turn hook gossip."""
    from conv_mesh.hooks.pretool import evaluate_payload
    from conv_mesh.mailbox import ask_peer
    from conv_mesh.sqlite_backend import SqliteLocalBackend

    repo = _init_temp_git_repo(work_dir / "axis3_repo")
    db_path = work_dir / "axis3_mesh.db"
    backend = SqliteLocalBackend(db_path=db_path, project_root=repo)

    # Simulate an active sibling editing another file
    backend.advisory_file_touch("sibling.py", "peer_beta", intent_summary="updating parser")

    turns = 10 if quick else 20
    ask_turn = turns // 2
    cid_alpha = "cid_alpha_kv"

    mutated_turns_mesh = 0
    total_ctx_chars_mesh = 0
    mailbox_delivered_count = 0

    for t in range(turns):
        if t == ask_turn:
            ask_peer(
                "peer_beta",
                cid_alpha,
                "Does compute() accept float inputs?",
                subject="confirm API schema",
                force=True,
                db_path=db_path,
                project_root=repo,
            )
        payload = {
            "tool_name": "Write",
            "tool_input": {"file_path": str(repo / "app.py")},
            "session_id": cid_alpha,
            "cwd": str(repo),
        }
        res = evaluate_payload(
            payload,
            project_root=repo,
            db_path=db_path,
            active_wakeup_enabled=True,
        )
        ctx = str(res.get("additionalContext") or "")
        if ctx:
            mutated_turns_mesh += 1
            total_ctx_chars_mesh += len(ctx)
            if "[MESH_MAILBOX_OPEN]" in ctx:
                mailbox_delivered_count += 1

    # Naive gossip baseline: injects dynamic peer/slot/file table into every turn's context
    naive_gossip_sample = (
        "[GOSSIP] active_peers=3 peer_beta=sibling.py(ttl=41s) peer_gamma=tests/test_a.py(ttl=38s) "
        "slots=[gpu_0:HELD(cid=peer_gamma,rem=112s), merge_q:IDLE] "
        "recent_edits=[sibling.py@1740000001, app.py@1740000002, utils.py@1740000003] "
        "mailbox_open=1 msg=m_001 from=peer_beta subject='confirm API schema'"
    )
    naive_mutated_turns = turns
    naive_total_chars = len(naive_gossip_sample) * turns

    mesh_preserved_ratio = round(((turns - mutated_turns_mesh) / max(1, turns)) * 100.0, 2)
    naive_preserved_ratio = 0.0
    char_reduction_pct = (
        round(((naive_total_chars - total_ctx_chars_mesh) / naive_total_chars) * 100.0, 2)
        if naive_total_chars > 0
        else 0.0
    )

    return {
        "axis": "kv_cache_preservation",
        "turns": turns,
        "conv_mesh": {
            "mutated_turns": mutated_turns_mesh,
            "mailbox_delivered_once": mailbox_delivered_count == 1,
            "prefix_preserved_turns_pct": mesh_preserved_ratio,
            "injected_chars": total_ctx_chars_mesh,
            "est_injected_tokens": round(total_ctx_chars_mesh / 4.0, 1),
        },
        "naive_hook_gossip": {
            "mutated_turns": naive_mutated_turns,
            "prefix_preserved_turns_pct": naive_preserved_ratio,
            "injected_chars": naive_total_chars,
            "est_injected_tokens": round(naive_total_chars / 4.0, 1),
        },
        "context_byte_reduction_pct": char_reduction_pct,
    }


def run_axis4_fault_containment(work_dir: Path, *, quick: bool = False) -> Dict[str, Any]:
    """Axis 4: Measure TAINTED_RECOVERY blocking cascading GPU/compute failures."""
    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.health import NeutralHealthProvider
    from conv_mesh.protocols import HealthCheckResult
    from conv_mesh.sqlite_backend import SqliteLocalBackend

    class _SimulatedVramLeakProvider(NeutralHealthProvider):
        def __init__(self, config: Any = None) -> None:
            super().__init__(config=config)
            self.leaked = False

        def evaluate_slot_release_health(
            self,
            slot_key: str,
            *,
            acquired_ns: int = 0,
            fencing_token: int = 0,
            consume: bool = False,
            now_ns: Optional[int] = None,
            baseline_vram_mb: Optional[float] = None,
        ) -> HealthCheckResult:
            _ = (slot_key, acquired_ns, fencing_token, consume, baseline_vram_mb)
            ts = int(now_ns if now_ns is not None else time.time_ns())
            if self.leaked:
                return HealthCheckResult(
                    clean=False,
                    state="TAINTED_RECOVERY",
                    vram_delta_mb=2400.0,
                    ram_avail_mb=4096.0,
                    isolation_viol=0,
                    reason="SIMULATED_VRAM_LEAK_2400MB",
                    checked_ns=ts,
                )
            return HealthCheckResult(
                clean=True,
                state="CLEAN_FREE",
                vram_delta_mb=0.0,
                ram_avail_mb=16384.0,
                isolation_viol=0,
                reason="CLEAN_VRAM",
                checked_ns=ts,
            )

    repo = _init_temp_git_repo(work_dir / "axis4_repo")
    db_path = work_dir / "axis4_mesh.db"
    cfg = ConvMeshConfig(node_id="gpu0", health_gated_slots=frozenset({"gpu_train"}))
    hp = _SimulatedVramLeakProvider(config=cfg)
    backend = SqliteLocalBackend(db_path=db_path, project_root=repo, config=cfg, health_provider=hp)

    # First worker runs cleanly until release triggers a simulated VRAM leak
    hp.leaked = False
    d0 = backend.try_claim_slot("gpu0:gpu_train", "worker_faulty", mode="EXCLUSIVE", ttl_sec=60.0)
    if not d0.allowed:
        raise RuntimeError(f"Initial claim failed: {d0}")

    hp.leaked = True
    rel = backend.release_slot(
        "gpu0:gpu_train",
        "worker_faulty",
        fencing_token=d0.fencing_token,
        health_probe=lambda **kw: hp.evaluate_slot_release_health("gpu0:gpu_train", **kw),
    )
    tainted_entered = str(rel.get("health_state") or "") == "TAINTED_RECOVERY"

    subsequent_workers = 4 if quick else 8
    blocked_while_tainted = 0
    for i in range(subsequent_workers):
        di = backend.try_claim_slot("gpu0:gpu_train", f"peer_{i}", mode="EXCLUSIVE", ttl_sec=60.0)
        if not di.allowed and "TAINTED" in str(di.reason or ""):
            blocked_while_tainted += 1

    # Attempt premature clear_tainted_slot while leak persists (must be rejected)
    premature_clear = backend.clear_tainted_slot(
        "gpu0:gpu_train",
        "operator_cid",
        health_check=hp.evaluate_slot_release_health("gpu0:gpu_train"),
    )
    premature_rejected = not bool(premature_clear.get("ok"))

    # Leak resolves -> clear_tainted_slot succeeds -> next peer acquires cleanly
    hp.leaked = False
    clean_clear = backend.clear_tainted_slot(
        "gpu0:gpu_train",
        "operator_cid",
        health_check=hp.evaluate_slot_release_health("gpu0:gpu_train"),
    )
    d_after = backend.try_claim_slot("gpu0:gpu_train", "peer_recovered", mode="EXCLUSIVE", ttl_sec=60.0)

    containment_pct = round((blocked_while_tainted / max(1, subsequent_workers)) * 100.0, 2)
    return {
        "axis": "hardware_fault_containment",
        "tainted_state_entered": tainted_entered,
        "subsequent_workers_tested": subsequent_workers,
        "blocked_while_tainted": blocked_while_tainted,
        "containment_pct": containment_pct,
        "unguarded_containment_pct": 0.0,
        "premature_clear_rejected": premature_rejected,
        "recovered_after_clean_check": bool(clean_clear.get("ok") and d_after.allowed),
    }


def format_markdown_summary(report: Dict[str, Any]) -> str:
    a1 = report["axis1_hook_startup"]
    a2 = report["axis2_concurrency_scaling"]
    a3 = report["axis3_kv_cache_preservation"]
    a4 = report["axis4_fault_containment"]
    max_row = a2["scaling"][-1]
    mq = a2["worktree_merge_queue"]
    lines = [
        "| Benchmark Axis | Metric | conv-mesh (Measured) | Baseline / Unguarded |",
        "| :--- | :--- | :--- | :--- |",
        (
            f"| 1. Hook Cold Start | PreToolUse P50 / P95 (`-I -S -O`, n={a1['spawn_trials']}) | "
            f"{a1['profile_a_s_o_ms']['p50']} ms / {a1['profile_a_s_o_ms']['p95']} ms "
            f"(in-proc {a1['inproc_pretool_ms']['p50']} ms) | "
            f"{a1['default_python_ms']['p50']} ms default Python ({a1['startup_reduction_pct']}% slower) |"
        ),
        (
            f"| 2a. Lockfile OCC (N={max_row['workers']}) | Split-brain / lost writes | "
            f"{a2['total_split_brain_events']} across N=2..{max_row['workers']} "
            f"({max_row['occ_wall_ms']} ms @ N={max_row['workers']}) | "
            f"{a2['total_unguarded_lost_updates']} lost updates across unguarded waves |"
        ),
        (
            f"| 2b. Drain & Worktrees (`wait+merge`) | Drain violations / Parallel merges | "
            f"{a2['total_drain_violations']} violations; {mq['merged_ok']}/{mq['parallel_worktrees']} "
            f"merges ({mq['mean_merge_ms']} ms avg); stale PID reaped in "
            f"{a2['stale_pid_fencing_recovery']['reap_ms']} ms | "
            f"Uncoordinated shared tree / stale lockfile |"
        ),
        (
            f"| 3. KV-Cache Hygiene | Prefix-preserved turns ({a3['turns']} turns) | "
            f"{a3['conv_mesh']['prefix_preserved_turns_pct']}% preserved "
            f"({a3['conv_mesh']['est_injected_tokens']} est. tokens; 1 unread-once ask) | "
            f"{a3['naive_hook_gossip']['prefix_preserved_turns_pct']}% preserved "
            f"({a3['naive_hook_gossip']['est_injected_tokens']} est. tokens; {a3['context_byte_reduction_pct']}% reduction) |"
        ),
        (
            f"| 4. Fault Containment | Cascading jobs blocked on VRAM leak | "
            f"{a4['blocked_while_tainted']}/{a4['subsequent_workers_tested']} blocked "
            f"({a4['containment_pct']}%); clean recovery={a4['recovered_after_clean_check']} | "
            f"0/{a4['subsequent_workers_tested']} blocked (0.0% containment) |"
        ),
    ]
    return "\n".join(lines)


def run_all_benchmarks(*, quick: bool = False, work_dir: Optional[Path] = None) -> Dict[str, Any]:
    created_tmp = work_dir is None
    eff_work = (
        Path(work_dir).expanduser().resolve()
        if work_dir is not None
        else Path(tempfile.mkdtemp(prefix=f"conv_mesh_bench_{uuid.uuid4().hex[:8]}_"))
    )
    eff_work.mkdir(parents=True, exist_ok=True)
    saved_env = os.environ.copy()
    try:
        os.environ["CONV_MESH_ENABLE_A2A_BRIDGE"] = "0"
        os.environ["CONV_MESH_ENABLE_SYMBOL_ADVISORY"] = "0"
        t_start = time.perf_counter_ns()
        a1 = run_axis1_hook_startup(eff_work / "a1", quick=quick)
        a2 = run_axis2_concurrency_scaling(eff_work / "a2", quick=quick)
        a3 = run_axis3_kv_cache_preservation(eff_work / "a3", quick=quick)
        a4 = run_axis4_fault_containment(eff_work / "a4", quick=quick)
        total_sec = round((time.perf_counter_ns() - t_start) / 1e9, 3)

        report: Dict[str, Any] = {
            "ok": True,
            "mode": "quick" if quick else "full",
            "python_version": platform.python_version(),
            "platform": f"{platform.system()} {platform.machine()}",
            "cpu_count": os.cpu_count() or 1,
            "total_duration_sec": total_sec,
            "axis1_hook_startup": a1,
            "axis2_concurrency_scaling": a2,
            "axis3_kv_cache_preservation": a3,
            "axis4_fault_containment": a4,
        }
        report["markdown_table"] = format_markdown_summary(report)
        return report
    finally:
        os.environ.clear()
        os.environ.update(saved_env)
        if created_tmp:
            _cleanup_tree(eff_work)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Run conv-mesh 4-axis reproducible benchmarks.")
    parser.add_argument("--quick", action="store_true", help="Fast smoke profile for CI.")
    parser.add_argument("--out-json", default="", help="Optional path to write JSON results.")
    parser.add_argument("--markdown", action="store_true", help="Print Markdown summary table instead of JSON.")
    parser.add_argument("--work-dir", default="", help="Optional scratch directory (cleaned up if omitted).")
    ns = parser.parse_args(list(argv) if argv is not None else None)

    report = run_all_benchmarks(
        quick=bool(ns.quick),
        work_dir=Path(ns.work_dir) if ns.work_dir else None,
    )
    if ns.out_json:
        out_p = Path(ns.out_json).expanduser().resolve()
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8", newline="\n")

    if ns.markdown:
        print(report["markdown_table"])
    else:
        print(json.dumps(report, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
