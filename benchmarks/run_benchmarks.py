#!/usr/bin/env python3
"""Reproducible 4-axis clean-room benchmark harness for conv-mesh.

Pure Python 3.11+ stdlib. All temporary Git repos, worktrees, and SQLite DBs
are created inside an isolated directory and removed on exit.
"""

from __future__ import annotations

import argparse
import gc
import hashlib
import json
import math
import multiprocessing
import os
import platform
import random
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


def _interp_quantile(ordered: Sequence[float], q: float) -> float:
    if not ordered:
        return 0.0
    if len(ordered) == 1:
        return float(ordered[0])
    pos = max(0.0, min(1.0, float(q))) * (len(ordered) - 1)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    frac = pos - lo
    return float(ordered[lo]) * (1.0 - frac) + float(ordered[hi]) * frac


def _percentile(values: Sequence[float], q: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(float(v) for v in values)
    return round(_interp_quantile(ordered, q), 3)


def _summarize_samples(samples: Sequence[float], *, seed: int = 20260401, resamples: int = 1000) -> Dict[str, Any]:
    """Summarize samples with interpolated quantiles, IQR, and deterministic bootstrap 95% CI."""
    if not samples:
        return {
            "n": 0,
            "mean": 0.0,
            "median": 0.0,
            "iqr": 0.0,
            "p25": 0.0,
            "p50": 0.0,
            "p75": 0.0,
            "p95": 0.0,
            "p99": 0.0,
            "ci95_low": 0.0,
            "ci95_high": 0.0,
        }
    ordered = sorted(float(v) for v in samples)
    n = len(ordered)
    p25 = _interp_quantile(ordered, 0.25)
    p50 = _interp_quantile(ordered, 0.50)
    p75 = _interp_quantile(ordered, 0.75)
    p95 = _interp_quantile(ordered, 0.95)
    p99 = _interp_quantile(ordered, 0.99)
    mean_v = sum(ordered) / n

    if n == 1:
        ci_low = ci_high = p50
    else:
        rng = random.Random(seed)
        boot_medians: List[float] = []
        for _ in range(resamples):
            draw = sorted(rng.choices(ordered, k=n))
            boot_medians.append(_interp_quantile(draw, 0.50))
        boot_medians.sort()
        ci_low = _interp_quantile(boot_medians, 0.025)
        ci_high = _interp_quantile(boot_medians, 0.975)

    return {
        "n": n,
        "mean": round(mean_v, 3),
        "median": round(p50, 3),
        "iqr": round(p75 - p25, 3),
        "p25": round(p25, 3),
        "p50": round(p50, 3),
        "p75": round(p75, 3),
        "p95": round(p95, 3),
        "p99": round(p99, 3),
        "ci95_low": round(ci_low, 3),
        "ci95_high": round(ci_high, 3),
    }


_SUBPROC_KWARGS: Dict[str, Any] = (
    {"creationflags": int(subprocess.CREATE_NO_WINDOW)}
    if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW")
    else {}
)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), "-c", "commit.gpgsign=false", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
        **_SUBPROC_KWARGS,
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
        **_SUBPROC_KWARGS,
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


def _mp_occ_prewarmed_worker(
    db_path_str: str,
    repo_str: str,
    lock_sha: str,
    worker_id: int,
    ready_q: Any,
    go_ev: Any,
    res_q: Any,
) -> None:
    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.sqlite_backend import SqliteLocalBackend

    cfg = ConvMeshConfig(
        node_id="bench",
        hierarchies={"compute": ("gpu_worker",)},
        child_to_parent={"gpu_worker": "compute"},
    )
    backend = SqliteLocalBackend(db_path=Path(db_path_str), project_root=Path(repo_str), config=cfg)
    backend.ensure_schema()
    ready_q.put(worker_id)
    go_ev.wait(timeout=30.0)
    dec = backend.claim_manifest(
        "Cargo.lock",
        f"worker_{worker_id:02d}",
        file_sha256=lock_sha,
        intent_summary=f"dep update {worker_id}",
        ttl_sec=30.0,
    )
    res_q.put((bool(dec.allowed), str(dec.reason or "")))


def _mp_occ_cold_worker(
    db_path_str: str,
    repo_str: str,
    lock_sha: str,
    worker_id: int,
    ready_q: Any,
    go_ev: Any,
    res_q: Any,
) -> None:
    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.sqlite_backend import SqliteLocalBackend

    ready_q.put(worker_id)
    go_ev.wait(timeout=30.0)
    cfg = ConvMeshConfig(
        node_id="bench",
        hierarchies={"compute": ("gpu_worker",)},
        child_to_parent={"gpu_worker": "compute"},
    )
    backend = SqliteLocalBackend(db_path=Path(db_path_str), project_root=Path(repo_str), config=cfg)
    dec = backend.claim_manifest(
        "Cargo.lock",
        f"cold_{worker_id:02d}",
        file_sha256=lock_sha,
        intent_summary=f"cold dep update {worker_id}",
        ttl_sec=30.0,
    )
    res_q.put((bool(dec.allowed), str(dec.reason or "")))


def _mp_unguarded_lock_worker(
    target_file_str: str,
    worker_id: int,
    ready_q: Any,
    go_ev: Any,
) -> None:
    target = Path(target_file_str)
    ready_q.put(worker_id)
    go_ev.wait(timeout=30.0)
    try:
        cur = target.read_text(encoding="utf-8")
        time.sleep(0.002)
        target.write_text(cur + f"dep_{worker_id}=1\n", encoding="utf-8")
    except OSError:
        pass


def _mp_merge_worker(
    repo_str: str,
    wt_root_str: str,
    db_path_str: str,
    branch_name: str,
    owner_cid: str,
    ready_q: Any,
    go_ev: Any,
    res_q: Any,
) -> None:
    from conv_mesh.worktree_queue import enqueue_and_merge

    ready_q.put(owner_cid)
    go_ev.wait(timeout=30.0)
    t0 = time.perf_counter_ns()
    res = enqueue_and_merge(
        branch_name,
        base_branch="main",
        owner_cid=owner_cid,
        project_root=Path(repo_str),
        worktree_root=Path(wt_root_str),
        db_path=Path(db_path_str),
    )
    dt_ms = (time.perf_counter_ns() - t0) / 1e6
    res_q.put((bool(res.ok), dt_ms, str(res.status or "")))


def run_axis1_hook_startup(work_dir: Path, *, quick: bool = False) -> Dict[str, Any]:
    """Axis 1: Measure isolated -I -S -O (RO no-op and RW OCC+command) vs default python."""
    from conv_mesh.hooks.pretool import evaluate_payload
    from conv_mesh.sqlite_backend import SqliteLocalBackend

    repo = _init_temp_git_repo(work_dir / "axis1_repo")
    (repo / ".conv_mesh.toml").write_text(
        'schema_version = 1\n\n'
        '[slots]\npolicy = "declared"\ndeclared = ["cargo_build"]\n\n'
        '[hooks]\nstrict = true\n\n'
        '[[hooks.command_rules]]\nslot = "cargo_build"\nttl_sec = 60.0\nmode = "EXCLUSIVE"\n'
        'command_names = ["cargo"]\nscript_stems = []\n'
        'arg_globs = ["build", "build *", "add", "add *"]\n',
        encoding="utf-8",
        newline="\n",
    )
    plugin_data = work_dir / "axis1_data"
    plugin_data.mkdir(parents=True, exist_ok=True)
    db_path = work_dir / "axis1_mesh.db"
    env = _clean_bench_env(plugin_data)
    env["CONV_MESH_DB_PATH"] = str(db_path)

    launcher = BUNDLE_DIR / "hooks" / "run_hook.py"
    ro_payload = {
        "tool_name": "read_file",
        "tool_input": {"path": str(repo / "app.py")},
        "session_id": "bench-axis1-session",
        "cwd": str(repo),
    }
    rw_lock_payload = {
        "tool_name": "Write",
        "tool_input": {"file_path": str(repo / "Cargo.lock")},
        "session_id": "bench-axis1-session",
        "cwd": str(repo),
    }
    rw_cmd_payload = {
        "tool_name": "Bash",
        "tool_input": {"command": "cargo add serde"},
        "session_id": "bench-axis1-session",
        "cwd": str(repo),
    }
    ro_json = json.dumps(ro_payload, allow_nan=False)
    rw_lock_json = json.dumps(rw_lock_payload, allow_nan=False)
    rw_cmd_json = json.dumps(rw_cmd_payload, allow_nan=False)

    backend = SqliteLocalBackend(db_path=db_path, project_root=repo)
    backend.advisory_file_touch("app.py", "bench-axis1-session", intent_summary="warmup")

    n_warmup = 1 if quick else 10
    n_spawns = 6 if quick else 200
    n_inproc = 15 if quick else 200

    def _run_spawn_once(isolated: bool, payload_text: str) -> float:
        cmd = (
            [sys.executable, "-I", "-S", "-O", str(launcher), "pretool"]
            if isolated
            else [sys.executable, str(launcher), "pretool"]
        )
        t0 = time.perf_counter_ns()
        proc = subprocess.run(
            cmd,
            input=payload_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            cwd=str(repo),
            env=env,
            timeout=15,
            check=False,
            **_SUBPROC_KWARGS,
        )
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        if proc.returncode != 0:
            kind = "Isolated (-I -S -O)" if isolated else "Default"
            raise RuntimeError(f"{kind} hook spawn failed: {proc.stderr}")
        return dt_ms

    for idx in range(n_warmup):
        _run_spawn_once(True, ro_json)
        _run_spawn_once(True, rw_lock_json if idx % 2 == 0 else rw_cmd_json)
        _run_spawn_once(False, ro_json)

    ro_samples: List[float] = []
    rw_occ_samples: List[float] = []
    std_samples: List[float] = []
    for trial_idx in range(n_spawns):
        rw_json = rw_lock_json if trial_idx % 2 == 0 else rw_cmd_json
        phase = trial_idx % 3
        if phase == 0:
            ro_samples.append(_run_spawn_once(True, ro_json))
            rw_occ_samples.append(_run_spawn_once(True, rw_json))
            std_samples.append(_run_spawn_once(False, ro_json))
        elif phase == 1:
            rw_occ_samples.append(_run_spawn_once(True, rw_json))
            std_samples.append(_run_spawn_once(False, ro_json))
            ro_samples.append(_run_spawn_once(True, ro_json))
        else:
            std_samples.append(_run_spawn_once(False, ro_json))
            ro_samples.append(_run_spawn_once(True, ro_json))
            rw_occ_samples.append(_run_spawn_once(True, rw_json))

    inproc_samples: List[float] = []
    for _ in range(n_inproc):
        t0 = time.perf_counter_ns()
        res = evaluate_payload(ro_payload, project_root=repo, db_path=db_path)
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        if res.get("decision") != "allow":
            raise RuntimeError(f"Unexpected in-proc decision: {res}")
        inproc_samples.append(dt_ms)

    ro_summary = _summarize_samples(ro_samples, seed=101)
    rw_summary = _summarize_samples(rw_occ_samples, seed=102)
    std_summary = _summarize_samples(std_samples, seed=103)
    inproc_summary = _summarize_samples(inproc_samples, seed=104)
    speedup_pct = (
        round(((std_summary["p50"] - ro_summary["p50"]) / std_summary["p50"]) * 100.0, 2)
        if std_summary["p50"] > 0
        else 0.0
    )

    return {
        "axis": "hook_startup_latency",
        "spawn_trials": n_spawns,
        "warmup_trials_discarded": n_warmup,
        "interleaved": True,
        "flags": ["-I", "-S", "-O"],
        "inproc_trials": n_inproc,
        "profile_a_ro_ms": ro_summary,
        "profile_a_s_o_ms": dict(ro_summary),
        "profile_a_rw_occ_ms": rw_summary,
        "default_python_ms": std_summary,
        "inproc_pretool_ms": inproc_summary,
        "startup_reduction_pct": speedup_pct,
    }


def _run_mp_occ_wave(
    ctx: Any,
    worker_fn: Any,
    db_path: Path,
    repo: Path,
    lock_sha: str,
    n_workers: int,
) -> Tuple[int, int, float]:
    ready_q = ctx.Queue()
    go_ev = ctx.Event()
    res_q = ctx.Queue()
    procs = [
        ctx.Process(
            target=worker_fn,
            args=(str(db_path), str(repo), lock_sha, i, ready_q, go_ev, res_q),
        )
        for i in range(n_workers)
    ]
    for p in procs:
        p.start()
    for _ in range(n_workers):
        ready_q.get(timeout=30.0)
    t0 = time.perf_counter_ns()
    go_ev.set()
    results = [res_q.get(timeout=30.0) for _ in range(n_workers)]
    wall_ms = round((time.perf_counter_ns() - t0) / 1e6, 3)
    for p in procs:
        p.join(timeout=30.0)
        if p.exitcode not in (0, None):
            raise RuntimeError(f"OCC worker failed with exitcode={p.exitcode}")
    for q in (ready_q, res_q):
        q.close()
        q.join_thread()
    granted = sum(1 for ok, _ in results if ok)
    rejected = sum(1 for ok, _ in results if not ok)
    return granted, rejected, wall_ms


def _run_unguarded_lockfile_baseline(ctx: Any, target_file: Path, workers: int) -> int:
    """Run N spawned processes performing unguarded read-modify-write on a shared lockfile."""
    target_file.write_text("base=0\n", encoding="utf-8")
    ready_q = ctx.Queue()
    go_ev = ctx.Event()
    procs = [
        ctx.Process(
            target=_mp_unguarded_lock_worker,
            args=(str(target_file), i, ready_q, go_ev),
        )
        for i in range(workers)
    ]
    for p in procs:
        p.start()
    for _ in range(workers):
        ready_q.get(timeout=30.0)
    go_ev.set()
    for p in procs:
        p.join(timeout=30.0)
    ready_q.close()
    ready_q.join_thread()
    try:
        final_text = target_file.read_text(encoding="utf-8")
    except OSError:
        return workers
    present = sum(1 for i in range(workers) if f"dep_{i}=1" in final_text)
    return max(0, workers - present)


def run_axis2_concurrency_scaling(work_dir: Path, *, quick: bool = False) -> Dict[str, Any]:
    """Axis 2: Measure multiprocessing OCC, drain exclusion, stale-PID fencing, and merge queue."""
    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.sqlite_backend import SqliteLocalBackend
    from conv_mesh.worktree_queue import cleanup_worktree, create_worktree

    ctx = multiprocessing.get_context("spawn")
    worker_counts = (2, 4) if quick else (2, 4, 8, 16, 32)
    n_occ_waves = 1 if quick else 10
    scaling_rows: List[Dict[str, Any]] = []

    for n_workers in worker_counts:
        sub = work_dir / f"axis2_n{n_workers}"
        repo = _init_temp_git_repo(sub / "repo")
        lock_sha = hashlib.sha256((repo / "Cargo.lock").read_bytes()).hexdigest()
        cfg = ConvMeshConfig(
            node_id="bench",
            hierarchies={"compute": ("gpu_worker",)},
            child_to_parent={"gpu_worker": "compute"},
        )

        pre_walls: List[float] = []
        cold_walls: List[float] = []
        total_granted = 0
        total_rejected = 0
        split_brain_total = 0
        unguarded_lost_total = 0

        for wave in range(n_occ_waves):
            pre_db = sub / f"pre_w{wave}.db"
            g_pre, r_pre, w_pre = _run_mp_occ_wave(
                ctx, _mp_occ_prewarmed_worker, pre_db, repo, lock_sha, n_workers
            )
            pre_walls.append(w_pre)
            total_granted += g_pre
            total_rejected += r_pre
            split_brain_total += max(0, g_pre - 1)

            cold_db = sub / f"cold_w{wave}.db"
            g_cold, _r_cold, w_cold = _run_mp_occ_wave(
                ctx, _mp_occ_cold_worker, cold_db, repo, lock_sha, n_workers
            )
            cold_walls.append(w_cold)
            split_brain_total += max(0, g_cold - 1)

            unguarded_lost_total += _run_unguarded_lockfile_baseline(
                ctx, sub / f"unguarded_w{wave}.lock", n_workers
            )

        # 2b. Hierarchical EXCLUSIVE_DRAIN blocks all N child gpu_worker claims
        drain_db = sub / "drain.db"
        backend = SqliteLocalBackend(db_path=drain_db, project_root=repo, config=cfg)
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
            b = SqliteLocalBackend(db_path=drain_db, project_root=repo, config=cfg)
            d = b.try_claim_slot("bench:gpu_worker", f"gpu_{idx:02d}", mode="EXCLUSIVE", ttl_sec=15.0)
            return bool(d.allowed)

        with ThreadPoolExecutor(max_workers=n_workers) as pool:
            child_admissions = sum(1 for f in [pool.submit(_claim_child, i) for i in range(n_workers)] if f.result())

        backend.release_slot("bench:compute", "drain_owner", fencing_token=drain_dec.fencing_token)

        pre_summary = _summarize_samples(pre_walls, seed=200 + n_workers)
        cold_summary = _summarize_samples(cold_walls, seed=300 + n_workers)
        scaling_rows.append(
            {
                "workers": n_workers,
                "waves": n_occ_waves,
                "occ_granted": total_granted,
                "occ_rejected": total_rejected,
                "occ_split_brain_events": split_brain_total,
                "occ_wall_ms": pre_summary["median"],
                "prewarmed_occ_wall_ms": pre_summary,
                "cold_init_occ_wall_ms": cold_summary,
                "unguarded_lost_updates": unguarded_lost_total,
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
        **_SUBPROC_KWARGS,
    )
    dead_pid = int(dead_proc.pid)
    dead_proc.wait(timeout=10)

    d_dead = stale_backend.try_claim_slot("build_slot", "crashed_agent", mode="EXCLUSIVE", pid=dead_pid, ttl_sec=120.0)
    t_reap0 = time.perf_counter_ns()
    d_rec = stale_backend.try_claim_slot("build_slot", "healthy_agent", mode="EXCLUSIVE", pid=os.getpid(), ttl_sec=60.0)
    reap_ms = round((time.perf_counter_ns() - t_reap0) / 1e6, 3)
    fencing_monotonic = bool(d_dead.allowed and d_rec.allowed and int(d_rec.fencing_token) > int(d_dead.fencing_token))

    # 2d. Serialized Git worktree merge queue across real multiprocessing.Process workers
    mq_waves = 1 if quick else 3
    wt_count = 2 if quick else 4
    wave_total_walls: List[float] = []
    all_merge_ms: List[float] = []
    total_merged_ok = 0
    total_commits_preserved = 0

    for w_idx in range(mq_waves):
        mq_repo = _init_temp_git_repo(work_dir / f"axis2_mq_repo_{w_idx}")
        mq_db = work_dir / f"axis2_mq_{w_idx}.db"
        mq_wt_root = work_dir / f"axis2_mq_wts_{w_idx}"
        SqliteLocalBackend(db_path=mq_db, project_root=mq_repo).ensure_schema()

        specs = []
        for i in range(wt_count):
            spec = create_worktree(
                f"bench_wt_{w_idx}_{i}",
                f"feat/bench-{w_idx}-{i}",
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

        ready_q = ctx.Queue()
        go_ev = ctx.Event()
        res_q = ctx.Queue()
        procs = [
            ctx.Process(
                target=_mp_merge_worker,
                args=(
                    str(mq_repo),
                    str(mq_wt_root),
                    str(mq_db),
                    specs[i].branch_name,
                    f"wt_worker_{w_idx}_{i}",
                    ready_q,
                    go_ev,
                    res_q,
                ),
            )
            for i in range(wt_count)
        ]
        for p in procs:
            p.start()
        for _ in range(wt_count):
            ready_q.get(timeout=30.0)
        t_mq0 = time.perf_counter_ns()
        go_ev.set()
        mq_outcomes = [res_q.get(timeout=60.0) for _ in range(wt_count)]
        wave_wall_ms = round((time.perf_counter_ns() - t_mq0) / 1e6, 3)
        for p in procs:
            p.join(timeout=30.0)
        for q in (ready_q, res_q):
            q.close()
            q.join_thread()

        wave_total_walls.append(wave_wall_ms)
        total_merged_ok += sum(1 for ok, _, _ in mq_outcomes if ok)
        all_merge_ms.extend(ms for _, ms, _ in mq_outcomes)
        tree_files = _git(mq_repo, "ls-tree", "-r", "--name-only", "refs/heads/main").splitlines()
        total_commits_preserved += sum(1 for i in range(wt_count) if f"module_{i}.py" in tree_files)

        for spec in specs:
            cleanup_worktree(spec.worktree_path, project_root=mq_repo, force=True)

    wall_summary = _summarize_samples(wave_total_walls, seed=401)
    merge_summary = _summarize_samples(all_merge_ms, seed=402)
    return {
        "axis": "concurrency_scaling",
        "execution_model": "multiprocessing_spawn",
        "occ_waves_per_n": n_occ_waves,
        "unguarded_baseline_disclosure": (
            "Spawned processes perform unguarded read-sleep(2ms)-write without file locks or OCC."
        ),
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
            "waves": mq_waves,
            "parallel_worktrees": wt_count,
            "merged_ok": total_merged_ok,
            "total_expected_merges": wt_count * mq_waves,
            "commits_preserved": total_commits_preserved,
            "total_wall_ms": wall_summary["median"],
            "mean_merge_ms": merge_summary["mean"],
            "total_wall_ms_summary": wall_summary,
            "merge_ms_summary": merge_summary,
        },
    }


def _run_executed_naive_gossip_baseline(
    backend: Any,
    *,
    cid: str,
    turns: int,
) -> Tuple[int, int]:
    """Execute a live per-turn SQLite snapshot and naive gossip JSON hook serialization."""
    total_chars = 0
    mutated = 0
    for turn_idx in range(turns):
        snap = backend.status_snapshot()
        gossip_obj = {
            "gossip_turn": turn_idx,
            "ts_ns": snap.get("now_ns", 0),
            "cid": cid,
            "slots": [
                {
                    "slot": s.get("slot_key"),
                    "state": s.get("health_state"),
                    "owner": s.get("owner_cid"),
                }
                for s in (snap.get("slots") or [])
            ],
            "active_files": [
                {
                    "path": f.get("canonical_rel_path"),
                    "owner": f.get("owner_cid"),
                }
                for f in (snap.get("advisory_files") or [])
            ],
            "mailbox_open": int(snap.get("mailbox_open_count") or 0),
        }
        serialized = json.dumps(gossip_obj, separators=(",", ":"), allow_nan=False)
        mutated += 1
        total_chars += len(serialized)
    return mutated, total_chars


def run_axis3_kv_cache_preservation(work_dir: Path, *, quick: bool = False) -> Dict[str, Any]:
    """Axis 3: Compare GOSSIP_INJECTION=0 + unread-once wakeup vs executed per-turn hook gossip."""
    from conv_mesh.hooks.pretool import evaluate_payload
    from conv_mesh.mailbox import ask_peer
    from conv_mesh.sqlite_backend import SqliteLocalBackend

    repo = _init_temp_git_repo(work_dir / "axis3_repo")
    db_path = work_dir / "axis3_mesh.db"
    backend = SqliteLocalBackend(db_path=db_path, project_root=repo)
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

    naive_mutated_turns, naive_total_chars = _run_executed_naive_gossip_baseline(
        backend, cid=cid_alpha, turns=turns
    )

    mesh_preserved_ratio = round(((turns - mutated_turns_mesh) / max(1, turns)) * 100.0, 2)
    naive_preserved_ratio = round(((turns - naive_mutated_turns) / max(1, turns)) * 100.0, 2)
    char_reduction_pct = (
        round(((naive_total_chars - total_ctx_chars_mesh) / naive_total_chars) * 100.0, 2)
        if naive_total_chars > 0
        else 0.0
    )

    sweep: List[Dict[str, Any]] = []
    b_bytes = max(1, total_ctx_chars_mesh)
    for u_over_t in (0.05, 0.10, 0.25):
        for g_bytes in (256, 512, 1024):
            naive_bytes = turns * g_bytes
            mesh_bytes = max(1.0, turns * u_over_t) * b_bytes
            sweep.append(
                {
                    "u_over_t": u_over_t,
                    "g_bytes": g_bytes,
                    "b_bytes": b_bytes,
                    "turn_prefix_preserved_pct": round((1.0 - u_over_t) * 100.0, 2),
                    "hook_byte_reduction_pct": round(((naive_bytes - mesh_bytes) / max(1.0, naive_bytes)) * 100.0, 2),
                }
            )

    return {
        "axis": "kv_cache_preservation",
        "accounting_scope": "turn_level_zero_mutation_hook_bytes",
        "turns": turns,
        "conv_mesh": {
            "mutated_turns": mutated_turns_mesh,
            "mailbox_delivered_once": mailbox_delivered_count == 1,
            "prefix_preserved_turns_pct": mesh_preserved_ratio,
            "injected_chars": total_ctx_chars_mesh,
            "est_injected_tokens": round(total_ctx_chars_mesh / 4.0, 1),
        },
        "naive_hook_gossip": {
            "executed_live_snapshot": True,
            "mutated_turns": naive_mutated_turns,
            "prefix_preserved_turns_pct": naive_preserved_ratio,
            "injected_chars": naive_total_chars,
            "est_injected_tokens": round(naive_total_chars / 4.0, 1),
        },
        "context_byte_reduction_pct": char_reduction_pct,
        "parametric_sweep": sweep,
    }


def run_axis4_fault_containment(work_dir: Path, *, quick: bool = False) -> Dict[str, Any]:
    """Axis 4: Measure TAINTED_RECOVERY fault-injection containment vs executed unguarded control."""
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

    subsequent_workers = 4 if quick else 8

    # Guarded arm
    repo = _init_temp_git_repo(work_dir / "axis4_repo")
    db_path = work_dir / "axis4_mesh.db"
    cfg = ConvMeshConfig(node_id="gpu0", health_gated_slots=frozenset({"gpu_train"}))
    hp = _SimulatedVramLeakProvider(config=cfg)
    backend = SqliteLocalBackend(db_path=db_path, project_root=repo, config=cfg, health_provider=hp)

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

    blocked_while_tainted = 0
    for i in range(subsequent_workers):
        di = backend.try_claim_slot("gpu0:gpu_train", f"peer_{i}", mode="EXCLUSIVE", ttl_sec=60.0)
        if not di.allowed and "TAINTED" in str(di.reason or ""):
            blocked_while_tainted += 1

    premature_clear = backend.clear_tainted_slot(
        "gpu0:gpu_train",
        "operator_cid",
        health_check=hp.evaluate_slot_release_health("gpu0:gpu_train"),
    )
    premature_rejected = not bool(premature_clear.get("ok"))

    hp.leaked = False
    clean_clear = backend.clear_tainted_slot(
        "gpu0:gpu_train",
        "operator_cid",
        health_check=hp.evaluate_slot_release_health("gpu0:gpu_train"),
    )
    d_after = backend.try_claim_slot("gpu0:gpu_train", "peer_recovered", mode="EXCLUSIVE", ttl_sec=60.0)

    # Executed unguarded control arm (NeutralHealthProvider without GPU leak gating)
    ctrl_repo = _init_temp_git_repo(work_dir / "axis4_ctrl_repo")
    ctrl_db = work_dir / "axis4_ctrl_mesh.db"
    ctrl_cfg = ConvMeshConfig(node_id="gpu0", health_gated_slots=frozenset())
    ctrl_hp = NeutralHealthProvider(config=ctrl_cfg)
    ctrl_backend = SqliteLocalBackend(db_path=ctrl_db, project_root=ctrl_repo, config=ctrl_cfg, health_provider=ctrl_hp)
    cd0 = ctrl_backend.try_claim_slot("gpu0:gpu_train", "worker_faulty", mode="EXCLUSIVE", ttl_sec=60.0)
    if not cd0.allowed:
        raise RuntimeError(f"Control initial claim failed: {cd0}")
    ctrl_backend.release_slot("gpu0:gpu_train", "worker_faulty", fencing_token=cd0.fencing_token)

    control_blocked = 0
    for i in range(subsequent_workers):
        ci = ctrl_backend.try_claim_slot("gpu0:gpu_train", f"ctrl_peer_{i}", mode="EXCLUSIVE", ttl_sec=60.0)
        if not ci.allowed and "TAINTED" in str(ci.reason or ""):
            control_blocked += 1
        elif ci.allowed:
            ctrl_backend.release_slot("gpu0:gpu_train", f"ctrl_peer_{i}", fencing_token=ci.fencing_token)

    containment_pct = round((blocked_while_tainted / max(1, subsequent_workers)) * 100.0, 2)
    control_containment_pct = round((control_blocked / max(1, subsequent_workers)) * 100.0, 2)
    return {
        "axis": "hardware_fault_containment",
        "evaluation_kind": "deterministic_fault_injection_containment",
        "tainted_state_entered": tainted_entered,
        "subsequent_workers_tested": subsequent_workers,
        "blocked_while_tainted": blocked_while_tainted,
        "containment_pct": containment_pct,
        "control_blocked_while_tainted": control_blocked,
        "unguarded_containment_pct": control_containment_pct,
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
    ro = a1["profile_a_ro_ms"]
    rw = a1["profile_a_rw_occ_ms"]
    pre_w = max_row["prewarmed_occ_wall_ms"]
    cold_w = max_row["cold_init_occ_wall_ms"]
    lines = [
        "| Benchmark Axis | Metric | conv-mesh (Measured) | Baseline / Unguarded |",
        "| :--- | :--- | :--- | :--- |",
        (
            f"| 1. Hook Startup | PreToolUse RO / RW OCC median (`-I -S -O`, n={a1['spawn_trials']}) | "
            f"RO {ro['median']} ms (IQR {ro['iqr']}, 95% CI [{ro['ci95_low']}, {ro['ci95_high']}]); "
            f"RW {rw['median']} ms; in-proc {a1['inproc_pretool_ms']['median']} ms | "
            f"{a1['default_python_ms']['median']} ms default Python ({a1['startup_reduction_pct']}% reduction) |"
        ),
        (
            f"| 2a. Multiprocess OCC (N={max_row['workers']}, {max_row['waves']} waves) | Split-brain / Prewarmed vs Cold | "
            f"{a2['total_split_brain_events']} split-brain; prewarmed {pre_w['median']} ms "
            f"(IQR {pre_w['iqr']}) / cold {cold_w['median']} ms | "
            f"{a2['total_unguarded_lost_updates']} lost updates across spawned unguarded waves |"
        ),
        (
            f"| 2b. Drain & Worktrees (`wait+merge`) | Drain violations / Parallel merges | "
            f"{a2['total_drain_violations']} violations; {mq['merged_ok']}/{mq['total_expected_merges']} "
            f"merges ({mq['mean_merge_ms']} ms avg, {mq['waves']} wave(s)); stale PID reaped in "
            f"{a2['stale_pid_fencing_recovery']['reap_ms']} ms | "
            f"Uncoordinated shared tree / stale lockfile |"
        ),
        (
            f"| 3. KV-Cache Hygiene | Turn-level zero-mutation ({a3['turns']} turns) | "
            f"{a3['conv_mesh']['prefix_preserved_turns_pct']}% preserved "
            f"({a3['conv_mesh']['injected_chars']} chars; 1 unread-once ask) | "
            f"{a3['naive_hook_gossip']['prefix_preserved_turns_pct']}% preserved "
            f"({a3['naive_hook_gossip']['injected_chars']} chars executed; {a3['context_byte_reduction_pct']}% reduction) |"
        ),
        (
            f"| 4. Fault Containment | Deterministic fault-injection containment | "
            f"{a4['blocked_while_tainted']}/{a4['subsequent_workers_tested']} blocked "
            f"({a4['containment_pct']}%); clean recovery={a4['recovered_after_clean_check']} | "
            f"{a4['control_blocked_while_tainted']}/{a4['subsequent_workers_tested']} blocked "
            f"({a4['unguarded_containment_pct']}% executed control) |"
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
