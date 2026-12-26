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
    qf = float(q)
    if not math.isfinite(qf):
        qf = 0.0
    pos = max(0.0, min(1.0, qf)) * (len(ordered) - 1)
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


def _mp_os_filelock_worker(
    target_file_str: str,
    lock_file_str: str,
    worker_id: int,
    ready_q: Any,
    go_ev: Any,
) -> None:
    """OS-level advisory/mandatory file-lock baseline (fcntl.flock / msvcrt.locking, zero sleep)."""
    target = Path(target_file_str)
    lock_file = Path(lock_file_str)
    ready_q.put(worker_id)
    go_ev.wait(timeout=30.0)
    with open(lock_file, "r+b") as lfh:
        if os.name == "nt":
            import msvcrt

            while True:
                lfh.seek(0)
                try:
                    msvcrt.locking(lfh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.0005)
            try:
                cur = target.read_text(encoding="utf-8")
                target.write_text(cur + f"dep_{worker_id}=1\n", encoding="utf-8")
            finally:
                lfh.seek(0)
                msvcrt.locking(lfh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
            try:
                cur = target.read_text(encoding="utf-8")
                target.write_text(cur + f"dep_{worker_id}=1\n", encoding="utf-8")
            finally:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)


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

    launcher = BUNDLE_DIR / "scripts" / "run_hook.py"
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

    def _run_spawn_once(py_flags: Sequence[str], payload_text: str) -> float:
        cmd = [sys.executable, *py_flags, str(launcher), "pretool"]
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
            kind = " ".join(py_flags) if py_flags else "Default"
            raise RuntimeError(f"Hook spawn ({kind}) failed: {proc.stderr}")
        return dt_ms

    flags_iso_opt = ("-I", "-S", "-O")
    flags_iso_no_opt = ("-I", "-S")
    flags_default: Tuple[str, ...] = ()

    for idx in range(n_warmup):
        _run_spawn_once(flags_iso_opt, ro_json)
        _run_spawn_once(flags_iso_no_opt, ro_json)
        _run_spawn_once(flags_iso_opt, rw_lock_json if idx % 2 == 0 else rw_cmd_json)
        _run_spawn_once(flags_default, ro_json)

    ro_samples: List[float] = []
    ro_no_opt_samples: List[float] = []
    rw_occ_samples: List[float] = []
    std_samples: List[float] = []
    for trial_idx in range(n_spawns):
        rw_json = rw_lock_json if trial_idx % 2 == 0 else rw_cmd_json
        phase = trial_idx % 4
        order = (
            ("ro", "ro_no_opt", "rw", "std")
            if phase == 0
            else ("ro_no_opt", "rw", "std", "ro")
            if phase == 1
            else ("rw", "std", "ro", "ro_no_opt")
            if phase == 2
            else ("std", "ro", "ro_no_opt", "rw")
        )
        for arm in order:
            if arm == "ro":
                ro_samples.append(_run_spawn_once(flags_iso_opt, ro_json))
            elif arm == "ro_no_opt":
                ro_no_opt_samples.append(_run_spawn_once(flags_iso_no_opt, ro_json))
            elif arm == "rw":
                rw_occ_samples.append(_run_spawn_once(flags_iso_opt, rw_json))
            else:
                std_samples.append(_run_spawn_once(flags_default, ro_json))

    inproc_samples: List[float] = []
    for _ in range(n_inproc):
        t0 = time.perf_counter_ns()
        res = evaluate_payload(ro_payload, project_root=repo, db_path=db_path)
        dt_ms = (time.perf_counter_ns() - t0) / 1e6
        if res.get("decision") != "allow":
            raise RuntimeError(f"Unexpected in-proc decision: {res}")
        inproc_samples.append(dt_ms)

    ro_summary = _summarize_samples(ro_samples, seed=101)
    ro_no_opt_summary = _summarize_samples(ro_no_opt_samples, seed=105)
    rw_summary = _summarize_samples(rw_occ_samples, seed=102)
    std_summary = _summarize_samples(std_samples, seed=103)
    inproc_summary = _summarize_samples(inproc_samples, seed=104)
    speedup_pct = (
        round(((std_summary["p50"] - ro_summary["p50"]) / std_summary["p50"]) * 100.0, 2)
        if std_summary["p50"] > 0
        else 0.0
    )
    no_opt_speedup_pct = (
        round(((std_summary["p50"] - ro_no_opt_summary["p50"]) / std_summary["p50"]) * 100.0, 2)
        if std_summary["p50"] > 0
        else 0.0
    )

    return {
        "axis": "hook_startup_latency",
        "spawn_trials": n_spawns,
        "warmup_trials_discarded": n_warmup,
        "interleaved": True,
        "flags": ["-I", "-S", "-O"],
        "no_opt_flags": ["-I", "-S"],
        "inproc_trials": n_inproc,
        "profile_a_ro_ms": ro_summary,
        "profile_a_s_o_ms": dict(ro_summary),
        "profile_a_ro_no_opt_ms": ro_no_opt_summary,
        "profile_a_rw_occ_ms": rw_summary,
        "default_python_ms": std_summary,
        "inproc_pretool_ms": inproc_summary,
        "startup_reduction_pct": speedup_pct,
        "no_opt_startup_reduction_pct": no_opt_speedup_pct,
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


def _run_os_filelock_baseline(ctx: Any, target_file: Path, lock_file: Path, workers: int) -> Tuple[int, float]:
    """Run N spawned processes performing OS file-locked (fcntl/msvcrt) RMW on a shared lockfile."""
    target_file.write_text("base=0\n", encoding="utf-8")
    lock_file.write_bytes(b"0")
    ready_q = ctx.Queue()
    go_ev = ctx.Event()
    procs = [
        ctx.Process(
            target=_mp_os_filelock_worker,
            args=(str(target_file), str(lock_file), i, ready_q, go_ev),
        )
        for i in range(workers)
    ]
    for p in procs:
        p.start()
    for _ in range(workers):
        ready_q.get(timeout=30.0)
    t0 = time.perf_counter_ns()
    go_ev.set()
    for p in procs:
        p.join(timeout=30.0)
        if p.exitcode not in (0, None):
            raise RuntimeError(f"OS file-lock worker failed with exitcode={p.exitcode}")
    wall_ms = round((time.perf_counter_ns() - t0) / 1e6, 3)
    ready_q.close()
    ready_q.join_thread()
    final_text = target_file.read_text(encoding="utf-8")
    present = sum(1 for i in range(workers) if f"dep_{i}=1" in final_text)
    return max(0, workers - present), wall_ms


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
        oslock_walls: List[float] = []
        total_granted = 0
        total_rejected = 0
        split_brain_total = 0
        unguarded_lost_total = 0
        oslock_lost_total = 0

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
            fl_lost, fl_wall = _run_os_filelock_baseline(
                ctx, sub / f"oslock_w{wave}.lock", sub / f"oslock_w{wave}.lck", n_workers
            )
            oslock_lost_total += fl_lost
            oslock_walls.append(fl_wall)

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
        oslock_summary = _summarize_samples(oslock_walls, seed=350 + n_workers)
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
                "os_filelock_wall_ms": oslock_summary,
                "os_filelock_lost_updates": oslock_lost_total,
                "unguarded_lost_updates": unguarded_lost_total,
                "drain_child_violations": child_admissions,
            }
        )

    # 2c. Stale-PID dead-process fencing recovery
    reap_n = 5 if quick else 20
    stale_repo = _init_temp_git_repo(work_dir / "axis2_stale_repo")
    stale_db = work_dir / "axis2_stale.db"
    stale_backend = SqliteLocalBackend(db_path=stale_db, project_root=stale_repo)
    reap_samples: List[float] = []
    all_recovered = True
    monotonic_all = True
    last_tok = 0

    for reap_idx in range(reap_n):
        dead_proc = subprocess.Popen(
            [sys.executable, "-c", "pass"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            **_SUBPROC_KWARGS,
        )
        dead_pid = int(dead_proc.pid)
        dead_proc.wait(timeout=10)

        d_dead = stale_backend.try_claim_slot(
            "build_slot", f"crashed_agent_{reap_idx}", mode="EXCLUSIVE", pid=dead_pid, ttl_sec=120.0
        )
        t_reap0 = time.perf_counter_ns()
        d_rec = stale_backend.try_claim_slot(
            "build_slot", f"healthy_agent_{reap_idx}", mode="EXCLUSIVE", pid=os.getpid(), ttl_sec=60.0
        )
        reap_samples.append((time.perf_counter_ns() - t_reap0) / 1e6)

        trial_recovered = bool(d_dead.allowed and d_rec.allowed)
        trial_monotonic = bool(
            trial_recovered
            and int(d_rec.fencing_token) > int(d_dead.fencing_token)
            and int(d_dead.fencing_token) > last_tok
        )
        all_recovered = all_recovered and trial_recovered
        monotonic_all = monotonic_all and trial_monotonic
        last_tok = int(d_rec.fencing_token)

        if d_rec.allowed:
            stale_backend.release_slot(
                "build_slot", f"healthy_agent_{reap_idx}", fencing_token=d_rec.fencing_token
            )

    reap_summary = _summarize_samples(reap_samples, seed=350)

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
            "Deterministic saturated unguarded RMW control (2ms overlap window, no locks/OCC); "
            "paired with OS file-lock baseline (fcntl.flock / msvcrt.locking, zero artificial sleep)."
        ),
        "scaling": scaling_rows,
        "total_split_brain_events": sum(r["occ_split_brain_events"] for r in scaling_rows),
        "total_drain_violations": sum(r["drain_child_violations"] for r in scaling_rows),
        "total_os_filelock_lost_updates": sum(r["os_filelock_lost_updates"] for r in scaling_rows),
        "total_unguarded_lost_updates": sum(r["unguarded_lost_updates"] for r in scaling_rows),
        "stale_pid_fencing_recovery": {
            "recovered": all_recovered,
            "fencing_token_monotonic": monotonic_all,
            "reap_ms": reap_summary["median"],
            "reap_n": reap_n,
            "reap_median_ms": reap_summary["median"],
            "reap_iqr_ms": reap_summary["iqr"],
            "reap_ci95_ms": [reap_summary["ci95_low"], reap_summary["ci95_high"]],
            "reap_p95_ms": reap_summary["p95"],
            "reap_p99_ms": reap_summary["p99"],
            "fencing_token_monotonic_all": monotonic_all,
            "reap_summary": reap_summary,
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


def _make_vram_leak_provider(config: Any = None) -> Any:
    """Create a toggleable health provider for deterministic VRAM-leak fault injection."""
    from conv_mesh.health import NeutralHealthProvider
    from conv_mesh.protocols import HealthCheckResult

    class _SimulatedVramLeakProvider(NeutralHealthProvider):
        def __init__(self, cfg: Any = None) -> None:
            super().__init__(config=cfg)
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

    return _SimulatedVramLeakProvider(cfg=config)


def run_axis2e_nats_jetstream(
    work_dir: Path,
    *,
    nats_url: str,
    quick: bool = False,
) -> Dict[str, Any]:
    """Axis 2e: Live NATS JetStream KV slot claim/release, write-ahead taint, and OCC race."""
    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.nats_backend import NatsJetStreamBackend

    repo = _init_temp_git_repo(work_dir / "axis2e_repo")
    lock_sha = hashlib.sha256((repo / "Cargo.lock").read_bytes()).hexdigest()
    db_path = work_dir / "axis2e_fallback.db"
    tag = uuid.uuid4().hex[:8]
    node_id = f"nats_{tag}"
    cfg = ConvMeshConfig(
        node_id=node_id,
        hierarchies={"vm_host": ("gpu_worker",)},
        child_to_parent={"gpu_worker": "vm_host"},
        health_gated_slots=frozenset({"gpu_worker"}),
    )
    hp = _make_vram_leak_provider(cfg)
    backend = NatsJetStreamBackend(
        nats_url=nats_url,
        db_path=db_path,
        project_root=repo,
        config=cfg,
        health_provider=hp,
        default_node_id=node_id,
    )
    occ_workers = 4
    occ_backends = [
        NatsJetStreamBackend(
            nats_url=nats_url,
            db_path=work_dir / f"axis2e_occ_fb_{i}.db",
            project_root=repo,
            config=cfg,
            default_node_id=node_id,
        )
        for i in range(occ_workers)
    ]

    try:
        # Warm up JetStream KV streams before timing
        slot_bench = f"{node_id}:cpu_bench"
        for w_i in range(2):
            d_w = backend.try_claim_slot(slot_bench, f"warmup_{w_i}", mode="EXCLUSIVE", pid=os.getpid(), ttl_sec=30.0)
            if not d_w.allowed:
                raise RuntimeError(f"NATS warmup claim failed: {d_w}")
            r_w = backend.release_slot(slot_bench, f"warmup_{w_i}", fencing_token=d_w.fencing_token)
            if not r_w.get("ok"):
                raise RuntimeError(f"NATS warmup release failed: {r_w}")

        # 1. Live KV slot claim + clean release
        slot_claim_release_n = 10 if quick else 50
        slot_samples: List[float] = []
        for idx in range(slot_claim_release_n):
            cid = f"nats_slot_{idx}"
            t0 = time.perf_counter_ns()
            dec = backend.try_claim_slot(slot_bench, cid, mode="EXCLUSIVE", pid=os.getpid(), ttl_sec=30.0)
            if not dec.allowed:
                raise RuntimeError(f"NATS slot claim {idx} failed: {dec}")
            rel = backend.release_slot(slot_bench, cid, fencing_token=dec.fencing_token)
            if not rel.get("ok"):
                raise RuntimeError(f"NATS slot release {idx} failed: {rel}")
            slot_samples.append((time.perf_counter_ns() - t0) / 1e6)
        slot_summary = _summarize_samples(slot_samples, seed=501)

        # 2. Write-ahead pending_taint -> parent TAINTED_RECOVERY -> blocked parent clear -> child clear -> parent clear
        taint_n = 5 if quick else 20
        taint_samples: List[float] = []
        parent_clear_rejected_count = 0
        taint_recovered_count = 0
        parent_slot = f"{node_id}:vm_host"
        child_slot = f"{node_id}:gpu_worker"

        for idx in range(taint_n):
            hp.leaked = False
            d_child = backend.try_claim_slot(child_slot, f"nats_gpu_{idx}", mode="EXCLUSIVE", pid=os.getpid(), ttl_sec=30.0)
            if not d_child.allowed:
                raise RuntimeError(f"NATS child claim {idx} failed: {d_child}")
            clean_hc = hp.evaluate_slot_release_health(parent_slot)
            hp.leaked = True

            t0 = time.perf_counter_ns()
            rel_dirty = backend.release_slot(child_slot, f"nats_gpu_{idx}", fencing_token=d_child.fencing_token)
            if str(rel_dirty.get("health_state") or "") != "TAINTED_RECOVERY":
                raise RuntimeError(f"Expected child TAINTED_RECOVERY, got: {rel_dirty}")
            if backend._list_pending_taints_for_parent(parent_slot):
                raise RuntimeError("Expected write-ahead pending_taint marker to reconcile immediately")

            drain_chk = backend.try_claim_slot(parent_slot, f"drain_chk_{idx}", mode="EXCLUSIVE_DRAIN", ttl_sec=10.0)
            if drain_chk.allowed:
                raise RuntimeError("Parent drain unexpectedly allowed while tainted")

            premature_par = backend.clear_tainted_slot(parent_slot, f"op_{idx}", health_check=clean_hc)
            if not bool(premature_par.get("ok")):
                parent_clear_rejected_count += 1

            hp.leaked = False
            clr_child = backend.clear_tainted_slot(child_slot, f"op_{idx}")
            if not clr_child.get("ok"):
                raise RuntimeError(f"NATS child clear {idx} failed: {clr_child}")
            clr_parent = backend.clear_tainted_slot(parent_slot, f"op_{idx}")
            if not clr_parent.get("ok"):
                raise RuntimeError(f"NATS parent clear {idx} failed: {clr_parent}")
            taint_recovered_count += 1
            taint_samples.append((time.perf_counter_ns() - t0) / 1e6)

        taint_summary = _summarize_samples(taint_samples, seed=502)

        # 3. Concurrent manifest OCC waves across N=4 threads
        occ_waves = 3 if quick else 10
        for b_occ in occ_backends:
            b_occ._ensure_streams()
        occ_wave_samples: List[float] = []
        occ_winners_total = 0
        occ_split_brain = 0

        with ThreadPoolExecutor(max_workers=occ_workers) as pool:
            for w_idx in range(occ_waves):
                barrier = threading.Barrier(occ_workers)

                def _occ_race(tid: int) -> Tuple[str, bool, int]:
                    cid = f"nats_occ_w{w_idx}_t{tid}"
                    barrier.wait()
                    dec = occ_backends[tid].claim_manifest(
                        "Cargo.lock",
                        cid,
                        file_sha256=lock_sha,
                        intent_summary=f"nats occ wave {w_idx}",
                        ttl_sec=30.0,
                    )
                    return cid, bool(dec.allowed), int(dec.fencing_token or 0)

                t0 = time.perf_counter_ns()
                outcomes = [f.result() for f in [pool.submit(_occ_race, tid) for tid in range(occ_workers)]]
                occ_wave_samples.append((time.perf_counter_ns() - t0) / 1e6)

                winners = [o for o in outcomes if o[1]]
                occ_winners_total += len(winners)
                if len(winners) > 1:
                    occ_split_brain += len(winners) - 1
                if len(winners) != 1:
                    raise RuntimeError(f"Expected 1 OCC winner in wave {w_idx}, got {outcomes}")
                w_cid, _, w_tok = winners[0]
                rel_m = backend.release_manifest("Cargo.lock", w_cid, fencing_token=w_tok)
                if not rel_m.get("ok"):
                    raise RuntimeError(f"NATS manifest release failed in wave {w_idx}: {rel_m}")

        occ_summary = _summarize_samples(occ_wave_samples, seed=503)
        return {
            "axis": "nats_jetstream_live",
            "nats_url": nats_url,
            "slot_claim_release_n": slot_claim_release_n,
            "slot_claim_release_median_ms": slot_summary["median"],
            "slot_claim_release_iqr_ms": slot_summary["iqr"],
            "slot_claim_release_p95_ms": slot_summary["p95"],
            "slot_claim_release_p99_ms": slot_summary["p99"],
            "slot_claim_release_summary": slot_summary,
            "writeahead_taint_reconcile_n": taint_n,
            "parent_clear_rejected_while_child_tainted": parent_clear_rejected_count,
            "parent_clear_rejected_all": parent_clear_rejected_count == taint_n,
            "writeahead_recovered_all": taint_recovered_count == taint_n,
            "writeahead_taint_reconcile_median_ms": taint_summary["median"],
            "writeahead_taint_reconcile_iqr_ms": taint_summary["iqr"],
            "writeahead_taint_reconcile_p95_ms": taint_summary["p95"],
            "writeahead_taint_reconcile_summary": taint_summary,
            "occ_concurrent_waves": occ_waves,
            "occ_workers_per_wave": occ_workers,
            "occ_winners_total": occ_winners_total,
            "occ_exact_one_winner_per_wave": occ_winners_total == occ_waves and occ_split_brain == 0,
            "occ_split_brain_events": occ_split_brain,
            "occ_wave_median_ms": occ_summary["median"],
            "occ_wave_iqr_ms": occ_summary["iqr"],
            "occ_wave_p95_ms": occ_summary["p95"],
            "occ_wave_summary": occ_summary,
        }
    finally:
        backend.close()
        for b_occ in occ_backends:
            b_occ.close()


def capture_live_coupled_trace(
    work_dir: Path,
    *,
    nats_url: Optional[str] = None,
) -> List[str]:
    """Execute a live coupled 4-subsystem run with per-step DB/KV/Git state readbacks."""
    import sqlite3

    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.nats_backend import KV_LEASES_PREFIX, KV_LEASES_STREAM, NatsJetStreamBackend
    from conv_mesh.sqlite_backend import SqliteLocalBackend
    from conv_mesh.worktree_queue import cleanup_worktree, create_worktree, enqueue_and_merge

    repo = _init_temp_git_repo(work_dir / "trace_repo")
    wt_root = work_dir / "trace_wts"
    db_path = work_dir / "trace_mesh.db"
    node_id = f"trace_{uuid.uuid4().hex[:6]}"
    parent_slot = f"{node_id}:vm_host"
    child_slot = f"{node_id}:gpu_train"
    cfg = ConvMeshConfig(
        node_id=node_id,
        hierarchies={"vm_host": ("gpu_train",)},
        child_to_parent={"gpu_train": "vm_host"},
        health_gated_slots=frozenset({"gpu_train"}),
        max_clock_skew_sec=0.5,
        min_ttl_sec=1.5,
    )
    hp = _make_vram_leak_provider(cfg)
    if nats_url:
        backend: Any = NatsJetStreamBackend(
            nats_url=nats_url,
            db_path=db_path,
            project_root=repo,
            config=cfg,
            health_provider=hp,
            default_node_id=node_id,
        )
        backend._ensure_streams()
        cur_seq, _ = backend._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, "seq.global")
        init_fence = max(0, int((cur_seq or {}).get("next_token", 1)) - 1)
    else:
        backend = SqliteLocalBackend(
            db_path=db_path,
            project_root=repo,
            config=cfg,
            health_provider=hp,
            default_node_id=node_id,
        )
        backend.ensure_schema()
        init_fence = 0

    mq_captures: List[Tuple[str, int]] = []
    orig_try_claim = backend.try_claim_slot
    orig_wait_slot = backend.wait_slot

    def _record_mq(slot_key: str, owner_cid: str, dec: Any) -> Any:
        if dec.allowed and slot_key == "local:merge_queue":
            item = (owner_cid, int(dec.fencing_token))
            if not mq_captures or mq_captures[-1] != item:
                mq_captures.append(item)
        return dec

    def _observed_try_claim(slot_key: str, owner_cid: str, **kwargs: Any) -> Any:
        return _record_mq(slot_key, owner_cid, orig_try_claim(slot_key, owner_cid, **kwargs))

    def _observed_wait_slot(slot_key: str, owner_cid: str, **kwargs: Any) -> Any:
        return _record_mq(slot_key, owner_cid, orig_wait_slot(slot_key, owner_cid, **kwargs))

    backend.try_claim_slot = _observed_try_claim  # type: ignore[method-assign]
    backend.wait_slot = _observed_wait_slot  # type: ignore[method-assign]

    delta_clk_ns = 500_000_000
    ttl_ns = 30_000_000_000
    t_phys = 10_000_000
    base_perf = time.perf_counter_ns()
    model_fence = init_fence
    init_rev_count = int(_git(repo, "rev-list", "--first-parent", "--count", "refs/heads/main"))
    sha_id_map: Dict[str, int] = {_git(repo, "rev-parse", "refs/heads/main^{tree}"): 1}
    backend_kind = "nats_jetstream" if nats_url else "sqlite_wal"
    lines: List[str] = [
        f"# Live coupled protocol trace captured from executed conv-mesh ({backend_kind}) with per-step DB/KV/Git readbacks",
        "CFG 500 2048",
        f"INIT {delta_clk_ns} 2 {t_phys} {init_fence} 1 0 clean_free 0 clean_free",
    ]

    def _read_live_fence() -> int:
        if nats_url:
            seq_rec, _ = backend._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, "seq.global")
            return max(0, int((seq_rec or {}).get("next_token", 1)) - 1)
        conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
        try:
            row = conn.execute("SELECT next_token FROM mesh_fencing_seq WHERE seq_key = 'global'").fetchone()
            return max(0, int(row[0]) - 1) if row is not None else 0
        finally:
            conn.close()

    def _read_live_parent_state() -> Tuple[str, int]:
        snap = backend.status_snapshot()
        slots = {str(s.get("slot_key") or ""): s for s in (snap.get("slots") or [])}
        p_rec = slots.get(parent_slot) or {}
        c_rec = slots.get(child_slot) or {}
        p_health = str(p_rec.get("health_state") or "CLEAN_FREE").upper()
        p_mode = str(p_rec.get("mode") or "").upper()
        c_health = str(c_rec.get("health_state") or "CLEAN_FREE").upper()
        if p_health == "TAINTED_RECOVERY":
            return "tainted_recovery", 1
        if p_mode == "EXCLUSIVE_DRAIN" and p_health == "HELD":
            return "exclusive_drain", 0
        if p_mode == "SHARED_PARENT" or c_health == "HELD":
            return "shared_parent", 0
        return "clean_free", 0

    def _read_live_git_state() -> Tuple[int, int]:
        tree_hex = _git(repo, "rev-parse", "refs/heads/main^{tree}")
        if tree_hex not in sha_id_map:
            sha_id_map[tree_hex] = len(sha_id_map) + 1
        cur_tip = max(0, int(_git(repo, "rev-list", "--first-parent", "--count", "refs/heads/main")) - init_rev_count)
        return sha_id_map[tree_hex], cur_tip

    def _emit_live_expect_state(tag: str) -> None:
        live_fence = _read_live_fence()
        live_sha, live_tip = _read_live_git_state()
        live_parent, live_pdt = _read_live_parent_state()
        lines.append(f"# LIVE_READBACK ({backend_kind}): {tag}")
        lines.append(f"EXPECT_STATE {t_phys} {live_fence} {live_sha} {live_tip} {live_parent} {live_pdt}")

    def _sync_clock() -> int:
        nonlocal t_phys
        now_rel = max(t_phys, (time.perf_counter_ns() - base_perf) + 10_000_000)
        dt = now_rel - t_phys
        if dt > 0:
            lines.append(f"STEP advance_phys_clock {dt}")
            t_phys = now_rel
        return t_phys

    def _sync_fence_to(target_fence: int) -> None:
        nonlocal model_fence
        while model_fence < target_fence:
            lines.append("STEP tick_global_fence")
            model_fence += 1

    created_specs: List[Any] = []
    try:
        cargo_sha = hashlib.sha256((repo / "Cargo.lock").read_bytes()).hexdigest()
        app_sha = hashlib.sha256((repo / "app.py").read_bytes()).hexdigest()

        # Phase A: Multi-resource manifest OCC + skew-safe coupled worktree merge queue
        d_m0 = backend.claim_manifest("Cargo.lock", "1", file_sha256=cargo_sha, ttl_sec=30.0)
        if not d_m0.allowed:
            raise RuntimeError(f"Trace claim_manifest(0) failed: {d_m0}")
        clk = _sync_clock()
        _sync_fence_to(int(d_m0.fencing_token) - 1)
        lines.append(f"STEP claim_manifest 0 1 {clk} {ttl_ns}")
        model_fence = int(d_m0.fencing_token)
        _emit_live_expect_state("after_claim_manifest_0")

        d_conflict = backend.claim_manifest("Cargo.lock", "99", file_sha256=cargo_sha, ttl_sec=30.0)
        if d_conflict.allowed:
            raise RuntimeError("Trace OCC conflict unexpectedly allowed")

        d_m1 = backend.claim_manifest("app.py", "2", file_sha256=app_sha, ttl_sec=30.0)
        if not d_m1.allowed:
            raise RuntimeError(f"Trace claim_manifest(1) failed: {d_m1}")
        clk = _sync_clock()
        _sync_fence_to(int(d_m1.fencing_token) - 1)
        lines.append(f"STEP claim_manifest 1 2 {clk} {ttl_ns}")
        model_fence = int(d_m1.fencing_token)
        _emit_live_expect_state("after_claim_manifest_1")

        spec1 = create_worktree("trace_wt_1", "feat/trace-1", base_ref="main", project_root=repo, worktree_root=wt_root)
        created_specs.append(spec1)
        wt1 = Path(spec1.worktree_path)
        (wt1 / "Cargo.lock").write_text("version = 3\n[[package]]\nname = \"demo\"\nrev = 2\n", encoding="utf-8")
        _git(wt1, "add", "Cargo.lock")
        _git(wt1, "commit", "-m", "trace commit 1")

        _pre_sha1, pre_tip1 = _read_live_git_state()
        res1 = enqueue_and_merge(
            spec1.branch_name,
            base_branch="main",
            owner_cid="1",
            project_root=repo,
            worktree_root=wt_root,
            db_path=db_path,
            backend=backend,
            config=cfg,
            health_provider=hp,
            coupled_slots=[parent_slot, child_slot],
        )
        if not res1.ok or not mq_captures:
            raise RuntimeError(f"Trace merge 1 failed: {res1}")
        _mq_cid1, mq_tok1 = mq_captures[-1]
        post_sha1, _post_tip1 = _read_live_git_state()
        clk = _sync_clock()
        _sync_fence_to(mq_tok1 - 1)
        lines.append(f"STEP acquire_merge_queue 1 {clk} {ttl_ns}")
        model_fence = mq_tok1
        lines.append(f"STEP coupled_merge_commit 0 1 {int(d_m0.fencing_token)} {pre_tip1} {post_sha1} {clk}")
        lines.append("STEP release_merge_queue 1")
        _emit_live_expect_state("after_coupled_merge_1")

        rel_m0 = backend.release_manifest("Cargo.lock", "1", fencing_token=d_m0.fencing_token)
        if not rel_m0.get("ok"):
            raise RuntimeError(f"Trace release_manifest(0) failed: {rel_m0}")
        lines.append(f"STEP release_manifest 0 1 {int(d_m0.fencing_token)}")
        _emit_live_expect_state("after_release_manifest_0")

        # Refresh manifest 1 against new SHA before commit 2
        rel_m1 = backend.release_manifest("app.py", "2", fencing_token=d_m1.fencing_token)
        if not rel_m1.get("ok"):
            raise RuntimeError(f"Trace release_manifest(1) failed: {rel_m1}")
        lines.append(f"STEP release_manifest 1 2 {int(d_m1.fencing_token)}")
        _emit_live_expect_state("after_release_manifest_1")

        app_sha2 = hashlib.sha256((repo / "app.py").read_bytes()).hexdigest()
        d_m1b = backend.claim_manifest("app.py", "2", file_sha256=app_sha2, ttl_sec=30.0)
        if not d_m1b.allowed:
            raise RuntimeError(f"Trace refresh claim_manifest(1) failed: {d_m1b}")
        clk = _sync_clock()
        _sync_fence_to(int(d_m1b.fencing_token) - 1)
        lines.append(f"STEP claim_manifest 1 2 {clk} {ttl_ns}")
        model_fence = int(d_m1b.fencing_token)
        _emit_live_expect_state("after_claim_manifest_1b")

        spec2 = create_worktree("trace_wt_2", "feat/trace-2", base_ref="main", project_root=repo, worktree_root=wt_root)
        created_specs.append(spec2)
        wt2 = Path(spec2.worktree_path)
        (wt2 / "app.py").write_text("def compute(x: int) -> int:\n    return x + 2\n", encoding="utf-8")
        _git(wt2, "add", "app.py")
        _git(wt2, "commit", "-m", "trace commit 2")

        _pre_sha2, pre_tip2 = _read_live_git_state()
        res2 = enqueue_and_merge(
            spec2.branch_name,
            base_branch="main",
            owner_cid="2",
            project_root=repo,
            worktree_root=wt_root,
            db_path=db_path,
            backend=backend,
            config=cfg,
            health_provider=hp,
            coupled_slots=[parent_slot, child_slot],
        )
        if not res2.ok or len(mq_captures) < 2:
            raise RuntimeError(f"Trace merge 2 failed: {res2}")
        _mq_cid2, mq_tok2 = mq_captures[-1]
        post_sha2, _post_tip2 = _read_live_git_state()
        clk = _sync_clock()
        _sync_fence_to(mq_tok2 - 1)
        lines.append(f"STEP acquire_merge_queue 2 {clk} {ttl_ns}")
        model_fence = mq_tok2
        lines.append(f"STEP coupled_merge_commit 1 2 {int(d_m1b.fencing_token)} {pre_tip2} {post_sha2} {clk}")
        lines.append("STEP release_merge_queue 2")
        _emit_live_expect_state("after_coupled_merge_2")

        rel_m1b = backend.release_manifest("app.py", "2", fencing_token=d_m1b.fencing_token)
        if not rel_m1b.get("ok"):
            raise RuntimeError(f"Trace release_manifest(1b) failed: {rel_m1b}")
        lines.append(f"STEP release_manifest 1 2 {int(d_m1b.fencing_token)}")
        _emit_live_expect_state("after_release_manifest_1b")

        # Phase B: Hierarchical EXCLUSIVE_DRAIN exclusion
        d_drain = backend.try_claim_slot(parent_slot, "drain_owner", mode="EXCLUSIVE_DRAIN", pid=os.getpid(), ttl_sec=30.0)
        if not d_drain.allowed:
            raise RuntimeError(f"Trace drain claim failed: {d_drain}")
        d_ch_blk = backend.try_claim_slot(child_slot, "child_blocked", mode="EXCLUSIVE", pid=os.getpid(), ttl_sec=10.0)
        if d_ch_blk.allowed:
            raise RuntimeError("Trace child claim allowed under EXCLUSIVE_DRAIN")
        _sync_clock()
        _sync_fence_to(int(d_drain.fencing_token) - 1)
        lines.append("STEP admit_exclusive_drain")
        model_fence = int(d_drain.fencing_token)
        _sync_fence_to(_read_live_fence())
        _emit_live_expect_state("after_admit_exclusive_drain")

        rel_drain = backend.release_slot(parent_slot, "drain_owner", fencing_token=d_drain.fencing_token)
        if not rel_drain.get("ok"):
            raise RuntimeError(f"Trace drain release failed: {rel_drain}")
        lines.append("STEP release_exclusive_drain 1 0 16384 1")
        _emit_live_expect_state("after_release_exclusive_drain")

        # Phase C: Clean child job -> shared parent release
        hp.leaked = False
        d_ch_ok = backend.try_claim_slot(child_slot, "clean_worker", mode="EXCLUSIVE", pid=os.getpid(), ttl_sec=30.0)
        if not d_ch_ok.allowed:
            raise RuntimeError(f"Trace clean child claim failed: {d_ch_ok}")
        clk = _sync_clock()
        _sync_fence_to(int(d_ch_ok.fencing_token) - 1)
        lines.append(f"STEP claim_child 0 {clk} {ttl_ns}")
        model_fence = int(d_ch_ok.fencing_token)
        _sync_fence_to(_read_live_fence())
        _emit_live_expect_state("after_claim_child_clean")

        rel_ch_ok = backend.release_slot(child_slot, "clean_worker", fencing_token=d_ch_ok.fencing_token)
        if not rel_ch_ok.get("ok"):
            raise RuntimeError(f"Trace clean child release failed: {rel_ch_ok}")
        lines.append("STEP release_child 0 1 0 16384 1")
        lines.append("STEP release_shared_parent")
        _emit_live_expect_state("after_release_child_clean")

        # Phase D: Child VRAM leak -> pending taint -> blocked parent clear -> child recovery -> clean parent clear
        d_ch_fault = backend.try_claim_slot(child_slot, "faulty_worker", mode="EXCLUSIVE", pid=os.getpid(), ttl_sec=30.0)
        if not d_ch_fault.allowed:
            raise RuntimeError(f"Trace faulty child claim failed: {d_ch_fault}")
        clk = _sync_clock()
        _sync_fence_to(int(d_ch_fault.fencing_token) - 1)
        lines.append(f"STEP claim_child 0 {clk} {ttl_ns}")
        model_fence = int(d_ch_fault.fencing_token)
        _sync_fence_to(_read_live_fence())
        _emit_live_expect_state("after_claim_child_faulty")

        clean_hc = hp.evaluate_slot_release_health(parent_slot)
        hp.leaked = True
        rel_dirty = backend.release_slot(child_slot, "faulty_worker", fencing_token=d_ch_fault.fencing_token)
        if str(rel_dirty.get("health_state") or "") != "TAINTED_RECOVERY":
            raise RuntimeError(f"Expected trace child TAINTED_RECOVERY, got {rel_dirty}")
        if not nats_url:
            lines.append("# SQLite folds child+parent taint into one WAL tx; modeled via 2-step stage+reconcile with 0 conflicts")
        lines.append("STEP release_child_dirty_stage_pending 0 1 240000 4096 1")
        lines.append("STEP reconcile_pending_child 0")
        _emit_live_expect_state("after_dirty_child_release_and_parent_taint")

        premature = backend.clear_tainted_slot(parent_slot, "op_cid", health_check=clean_hc)
        if premature.get("ok"):
            raise RuntimeError("Trace premature parent clear unexpectedly succeeded")
        if backend.try_claim_slot(child_slot, "peer_blk", mode="EXCLUSIVE", ttl_sec=10.0).allowed:
            raise RuntimeError("Trace child claim allowed while tainted")
        if backend.try_claim_slot(parent_slot, "drain_blk", mode="EXCLUSIVE_DRAIN", ttl_sec=10.0).allowed:
            raise RuntimeError("Trace drain claim allowed while tainted")

        hp.leaked = False
        clr_ch = backend.clear_tainted_slot(child_slot, "op_cid")
        if not clr_ch.get("ok"):
            raise RuntimeError(f"Trace child clear failed: {clr_ch}")
        lines.append("# Runtime auto-clears child-derived parent taint on last child recovery; modeled via recover_tainted_child + clear_parent_taint")
        lines.append("STEP recover_tainted_child 0 1 0 16384 1")
        lines.append("STEP clear_parent_taint 1 0 16384 1")
        _emit_live_expect_state("after_recover_child_and_auto_clear_parent")

        clr_par = backend.clear_tainted_slot(parent_slot, "op_cid")
        if not clr_par.get("ok"):
            raise RuntimeError(f"Trace parent clear failed: {clr_par}")
        _emit_live_expect_state("after_idempotent_parent_clear")
        return lines
    finally:
        backend.try_claim_slot = orig_try_claim  # type: ignore[method-assign]
        backend.wait_slot = orig_wait_slot  # type: ignore[method-assign]
        for spec in created_specs:
            cleanup_worktree(spec.worktree_path, project_root=repo, force=True)
        if hasattr(backend, "close"):
            backend.close()


def run_axis4_fault_containment(work_dir: Path, *, quick: bool = False) -> Dict[str, Any]:
    """Axis 4: Measure TAINTED_RECOVERY fault-injection containment vs executed unguarded control."""
    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.health import NeutralHealthProvider
    from conv_mesh.sqlite_backend import SqliteLocalBackend

    subsequent_workers = 4 if quick else 8

    # Guarded arm
    repo = _init_temp_git_repo(work_dir / "axis4_repo")
    db_path = work_dir / "axis4_mesh.db"
    cfg = ConvMeshConfig(node_id="gpu0", health_gated_slots=frozenset({"gpu_train"}))
    hp = _make_vram_leak_provider(cfg)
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
    a2e = report.get("axis2e_nats_jetstream")
    if isinstance(a2e, dict):
        lines.append(
            f"| 2e. Live NATS JetStream | KV slot (n={a2e['slot_claim_release_n']}) / Taint (n={a2e['writeahead_taint_reconcile_n']}) / OCC ({a2e['occ_concurrent_waves']}x{a2e['occ_workers_per_wave']}) | "
            f"Slot {a2e['slot_claim_release_median_ms']} ms; Taint {a2e['writeahead_taint_reconcile_median_ms']} ms "
            f"(parent clear rejected {a2e['parent_clear_rejected_while_child_tainted']}/{a2e['writeahead_taint_reconcile_n']}); "
            f"OCC {a2e['occ_wave_median_ms']} ms ({a2e['occ_split_brain_events']} split-brain) | "
            f"Offline SQLite single-node |"
        )
    return "\n".join(lines)


def run_all_benchmarks(
    *,
    quick: bool = False,
    work_dir: Optional[Path] = None,
    nats_url: Optional[str] = None,
    emit_trace_file: Optional[Path] = None,
) -> Dict[str, Any]:
    created_tmp = work_dir is None
    eff_work = (
        Path(work_dir).expanduser().resolve()
        if work_dir is not None
        else Path(tempfile.mkdtemp(prefix=f"conv_mesh_bench_{uuid.uuid4().hex[:8]}_"))
    )
    eff_work.mkdir(parents=True, exist_ok=True)
    saved_env = os.environ.copy()
    eff_nats = str(nats_url or "").strip()
    try:
        os.environ["CONV_MESH_ENABLE_A2A_BRIDGE"] = "0"
        os.environ["CONV_MESH_ENABLE_SYMBOL_ADVISORY"] = "0"
        t_start = time.perf_counter_ns()
        a1 = run_axis1_hook_startup(eff_work / "a1", quick=quick)
        a2 = run_axis2_concurrency_scaling(eff_work / "a2", quick=quick)
        a3 = run_axis3_kv_cache_preservation(eff_work / "a3", quick=quick)
        a4 = run_axis4_fault_containment(eff_work / "a4", quick=quick)
        a2e = (
            run_axis2e_nats_jetstream(eff_work / "a2e", nats_url=eff_nats, quick=quick)
            if eff_nats
            else None
        )
        trace_lines: Optional[List[str]] = None
        if emit_trace_file is not None:
            trace_lines = capture_live_coupled_trace(
                eff_work / "trace",
                nats_url=(eff_nats if eff_nats else None),
            )
            trace_p = Path(emit_trace_file).expanduser().resolve()
            trace_p.parent.mkdir(parents=True, exist_ok=True)
            trace_p.write_text("\n".join(trace_lines) + "\n", encoding="utf-8", newline="\n")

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
        if a2e is not None:
            report["axis2e_nats_jetstream"] = a2e
        if trace_lines is not None:
            report["live_trace_steps"] = sum(1 for ln in trace_lines if ln.startswith("STEP "))
            report["live_trace_expect_checkpoints"] = sum(1 for ln in trace_lines if ln.startswith("EXPECT_STATE "))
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
    parser.add_argument("--out", "--out-json", dest="out_json", default="", help="Optional path to write JSON results.")
    parser.add_argument("--markdown", action="store_true", help="Print Markdown summary table instead of JSON.")
    parser.add_argument("--work-dir", default="", help="Optional scratch directory (cleaned up if omitted).")
    parser.add_argument("--nats-url", default="", help="Optional live NATS JetStream URL for Axis 2e.")
    parser.add_argument("--emit-trace-file", default="", help="Optional path to write live TraceMonitorMain trace.")
    ns = parser.parse_args(list(argv) if argv is not None else None)

    report = run_all_benchmarks(
        quick=bool(ns.quick),
        work_dir=Path(ns.work_dir) if ns.work_dir else None,
        nats_url=ns.nats_url or None,
        emit_trace_file=Path(ns.emit_trace_file) if ns.emit_trace_file else None,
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
