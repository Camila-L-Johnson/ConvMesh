"""Isolated Git worktree lifecycle and serialized merge queue."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
import time
import tomllib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from conv_mesh.backend import DEFAULT_HEARTBEAT_SEC, DEFAULT_SLOT_TTL_SEC, MeshBackend, create_mesh_backend
from conv_mesh.config import DEFAULT_MANIFESTS, ConvMeshConfig, load_config
from conv_mesh.health import NeutralHealthProvider, evaluate_health_predicate
from conv_mesh.paths import (
    _is_reparse_point,
    resolve_git_common_dir,
    resolve_worktree_base,
    resolve_workspace_root,
)
from conv_mesh.protocols import HealthProvider, MergeVerifier
from conv_mesh.sqlite_backend import (
    SlotLeaseGuard,
    SqliteLocalBackend,
    _is_hard_exclusive_manifest,
    _is_test_runtime_detected,
)

MIN_GIT_VERSION: Tuple[int, int] = (2, 38)
DEFAULT_MERGE_QUEUE_TIMEOUT_SEC = 120.0
DEFAULT_GATE_TIMEOUT_SEC = 300.0
_FALSE_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_NO_WINDOW_FLAGS: int = int(getattr(subprocess, "CREATE_NO_WINDOW", 1 << 27)) if sys.platform == "win32" else 0
_SAFE_SLUG_RE = re.compile(r"[^A-Za-z0-9._-]+")
_GIT_VER_RE = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?")

_MERGE_QUEUE_PROCESS_LOCKS: Dict[str, threading.Lock] = {}
_LOCKS_GUARD = threading.Lock()


def _is_merge_queue_enabled() -> bool:
    raw = os.environ.get("CONV_MESH_ENABLE_WORKTREE_MERGE_QUEUE", "1")
    return str(raw).strip().lower() not in _FALSE_ENV_VALUES


def _get_repo_merge_lock(repo_root: Path) -> threading.Lock:
    info = resolve_git_common_dir(repo_root)
    anchor = info.git_common_dir if info.git_common_dir is not None else info.repo_root
    key = anchor.resolve().as_posix()
    if sys.platform == "win32":
        key = key.lower()
    with _LOCKS_GUARD:
        lk = _MERGE_QUEUE_PROCESS_LOCKS.get(key)
        if lk is None:
            lk = threading.Lock()
            _MERGE_QUEUE_PROCESS_LOCKS[key] = lk
        return lk


def _sanitize_slug(raw: str, fallback: str = "item") -> str:
    cleaned = _SAFE_SLUG_RE.sub("_", str(raw or "").strip()).strip("._-")
    return (cleaned or fallback)[:48]


def _validate_git_ref_name(raw: str, *, allow_revision: bool = False) -> Tuple[bool, str]:
    ref = str(raw or "").strip()
    if not ref or len(ref) > 256:
        return False, "empty_or_too_long"
    if ref.startswith("-"):
        return False, "leading_dash"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in ref):
        return False, "control_or_whitespace"
    if ".." in ref or "@{" in ref or "//" in ref or "\\" in ref:
        return False, "forbidden_sequence"
    if ref.startswith("/") or ref.endswith("/") or ref.endswith(".") or ref == "@":
        return False, "invalid_boundary"
    if not allow_revision and any(ch in ref for ch in ("~", "^", ":", "?", "*", "[")):
        return False, "forbidden_ref_char"
    if allow_revision and any(ch in ref for ch in (":", "?", "*", "[")):
        return False, "forbidden_rev_char"
    for seg in ref.split("/"):
        if not seg or seg.startswith(".") or seg.endswith(".lock"):
            return False, "invalid_segment"
    return True, ref


def _resolve_owner_cid(owner_cid: str = "") -> str:
    cid = str(owner_cid or "").strip()
    if cid:
        return cid
    for k in ("CONV_MESH_HOLDER_ID", "ANTIGRAVITY_CONVERSATION_ID"):
        val = os.environ.get(k, "").strip()
        if val:
            return val
    return f"pid_{os.getpid()}"


def _run_cmd(
    cmd: Sequence[str],
    *,
    cwd: Path,
    env: Optional[Dict[str, str]] = None,
    timeout_sec: float = DEFAULT_GATE_TIMEOUT_SEC,
    health_provider: Optional[HealthProvider] = None,
) -> subprocess.CompletedProcess[str]:
    if health_provider is not None:
        try:
            health_provider.ensure_worker_affinity()
        except Exception:
            pass
    kwargs: Dict[str, Any] = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": max(1.0, float(timeout_sec)),
        "check": False,
    }
    if sys.platform == "win32" and _NO_WINDOW_FLAGS:
        kwargs["creationflags"] = _NO_WINDOW_FLAGS
    return subprocess.run(list(cmd), **kwargs)


def _run_git(
    repo_root: Path,
    args: Sequence[str],
    *,
    timeout_sec: float = 30.0,
    health_provider: Optional[HealthProvider] = None,
) -> subprocess.CompletedProcess[str]:
    return _run_cmd(
        ["git", "-C", str(repo_root), *args],
        cwd=repo_root,
        timeout_sec=timeout_sec,
        health_provider=health_provider,
    )


def check_git_version(
    repo_root: Optional[Path | str] = None,
    *,
    health_provider: Optional[HealthProvider] = None,
) -> Tuple[bool, Tuple[int, ...], str]:
    cwd = Path(repo_root).resolve() if repo_root is not None else Path.cwd().resolve()
    try:
        proc = _run_cmd(["git", "--version"], cwd=cwd, timeout_sec=10.0, health_provider=health_provider)
    except OSError as exc:
        return False, (), f"GIT_VERSION_TOO_OLD: git unavailable ({exc})"
    if proc.returncode != 0:
        return False, (), f"GIT_VERSION_TOO_OLD: git --version rc={proc.returncode}"
    raw_out = (proc.stdout or proc.stderr or "").strip()
    m = _GIT_VER_RE.search(raw_out)
    if not m:
        return False, (), f"GIT_VERSION_TOO_OLD: unparseable version {raw_out!r}"
    major = int(m.group(1))
    minor = int(m.group(2))
    patch = int(m.group(3) or 0)
    ver = (major, minor, patch)
    if (major, minor) < MIN_GIT_VERSION:
        return (
            False,
            ver,
            f"GIT_VERSION_TOO_OLD: found {major}.{minor}.{patch}, require >= {MIN_GIT_VERSION[0]}.{MIN_GIT_VERSION[1]}",
        )
    return True, ver, f"{major}.{minor}.{patch}"


@dataclass(slots=True)
class WorktreeSpec:
    worktree_path: str
    branch_name: str = ""
    head_sha: str = ""
    run_id: str = ""
    is_bare: bool = False
    is_detached: bool = False
    is_locked: bool = False
    prunable: bool = False
    port_offset: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MergeResult:
    ok: bool
    queue_id: str
    branch_name: str
    base_branch: str
    status: str
    base_sha: str = ""
    branch_sha: str = ""
    merged_tree_sha: str = ""
    merge_commit_sha: str = ""
    verify_worktree_path: str = ""
    referee_passed: bool = False
    pytest_passed: bool = False
    dual_ffi_passed: Optional[bool] = None
    conflicts: List[str] = field(default_factory=list)
    dirty_paths: List[str] = field(default_factory=list)
    detail: str = ""
    elapsed_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _validate_bootstrap_rel_path(raw: str) -> Optional[Path]:
    clean = str(raw or "").strip().replace("\\", "/")
    if not clean or any(ord(ch) < 0x20 for ch in clean):
        return None
    while clean.startswith("./"):
        clean = clean[2:]
    if not clean or clean.startswith("/"):
        return None
    cand = Path(clean)
    if cand.is_absolute():
        return None
    parts = [p for p in clean.split("/") if p]
    if not parts:
        return None
    if ":" in parts[0]:
        return None
    for part in parts:
        if part in (".", "..") or part.lower() == ".git":
            return None
    return Path(*parts)


def _read_worktree_bootstrap_spec(eff_root: Path) -> Tuple[List[str], List[str], int, int]:
    copy_files: List[str] = []
    symlink_paths: List[str] = []
    port_base = 100
    port_stride = 10

    toml_path = eff_root / ".conv_mesh.toml"
    try:
        if toml_path.is_file() and not _is_reparse_point(toml_path):
            raw_bytes = toml_path.read_bytes()
            if len(raw_bytes) <= 262144:
                doc = tomllib.loads(raw_bytes.decode("utf-8", errors="strict"))
                wt_tbl = doc.get("worktree") if isinstance(doc, dict) else None
                if isinstance(wt_tbl, dict):
                    raw_cp = wt_tbl.get("copy_files")
                    if isinstance(raw_cp, list):
                        copy_files.extend(str(x).strip() for x in raw_cp if isinstance(x, str) and str(x).strip())
                    raw_sym = wt_tbl.get("symlink_paths")
                    if isinstance(raw_sym, list):
                        symlink_paths.extend(str(x).strip() for x in raw_sym if isinstance(x, str) and str(x).strip())
                    raw_base = wt_tbl.get("port_offset_base")
                    if isinstance(raw_base, int) and not isinstance(raw_base, bool):
                        port_base = max(0, min(50000, raw_base))
                    raw_stride = wt_tbl.get("port_offset_stride")
                    if isinstance(raw_stride, int) and not isinstance(raw_stride, bool):
                        port_stride = max(1, min(1000, raw_stride))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError, ValueError):
        pass

    inc_path = eff_root / ".worktreeinclude"
    try:
        if inc_path.is_file() and not _is_reparse_point(inc_path):
            raw_inc = inc_path.read_bytes()
            if len(raw_inc) <= 65536:
                for line in raw_inc.decode("utf-8", errors="replace").splitlines():
                    s = line.strip()
                    if s and not s.startswith("#"):
                        copy_files.append(s)
    except OSError:
        pass

    return copy_files, symlink_paths, port_base, port_stride


def _compute_worktree_port_offset(
    run_id: str,
    branch_name: str,
    wt_name: str,
    *,
    base: int = 100,
    stride: int = 10,
) -> int:
    eff_stride = max(1, min(1000, int(stride)))
    eff_base = max(0, min(50000, int(base)))
    buckets = max(1, 4000 // eff_stride)
    key = f"{run_id}:{branch_name}:{wt_name}".encode("utf-8")
    digest = int.from_bytes(hashlib.sha256(key).digest()[:4], "big")
    offset = eff_base + (digest % buckets) * eff_stride
    return offset if offset > 0 else eff_stride


def _source_stays_within_root(eff_root_res: Path, rel: Path) -> Optional[Path]:
    cur = eff_root_res
    try:
        for part in rel.parts:
            cur = cur / part
            if _is_reparse_point(cur):
                if not cur.resolve().is_relative_to(eff_root_res):
                    return None
        resolved = cur.resolve()
        return resolved if resolved.is_relative_to(eff_root_res) else None
    except OSError:
        return None


def _has_reparse_under(base_dir: Path, rel: Path) -> bool:
    cur = base_dir
    try:
        for part in rel.parts:
            if not part or part == ".":
                continue
            cur = cur / part
            if _is_reparse_point(cur):
                return True
    except OSError:
        return True
    return False


def _apply_worktree_bootstrap(
    eff_root: Path,
    wt_path: Path,
    *,
    run_id: str,
    branch_name: str,
) -> int:
    """Apply Tier-A path-jailed copy/symlink bootstrap and compute deterministic port_offset."""
    eff_root_res = eff_root.resolve()
    wt_res = wt_path.resolve()
    copy_files, symlink_paths, port_base, port_stride = _read_worktree_bootstrap_spec(eff_root_res)
    port_offset = _compute_worktree_port_offset(
        run_id,
        branch_name,
        wt_res.name,
        base=port_base,
        stride=port_stride,
    )

    seen_copy: set[str] = set()
    for raw_item in copy_files:
        rel = _validate_bootstrap_rel_path(raw_item)
        if rel is None:
            continue
        rel_key = rel.as_posix()
        if rel_key in seen_copy:
            continue
        seen_copy.add(rel_key)
        src = eff_root_res / rel
        dst = wt_res / rel
        if not src.exists() or dst.exists() or _is_reparse_point(dst):
            continue
        src_res = _source_stays_within_root(eff_root_res, rel)
        if src_res is None or not src_res.is_file():
            continue
        if _has_reparse_under(wt_res, rel.parent):
            continue
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not dst.parent.resolve().is_relative_to(wt_res):
                continue
            shutil.copy2(src_res, dst)
        except OSError:
            continue

    seen_sym: set[str] = set()
    for raw_item in symlink_paths:
        rel = _validate_bootstrap_rel_path(raw_item)
        if rel is None:
            continue
        rel_key = rel.as_posix()
        if rel_key in seen_sym:
            continue
        seen_sym.add(rel_key)
        src = eff_root_res / rel
        dst = wt_res / rel
        if not src.exists() or dst.exists() or _is_reparse_point(dst):
            continue
        src_res = _source_stays_within_root(eff_root_res, rel)
        if src_res is None:
            continue
        if _has_reparse_under(wt_res, rel.parent):
            continue
        try:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst_parent_res = dst.parent.resolve()
            if not dst_parent_res.is_relative_to(wt_res):
                continue
            try:
                link_target = os.path.relpath(str(src_res), str(dst_parent_res))
            except ValueError:
                link_target = str(src_res)
            try:
                os.symlink(link_target, dst, target_is_directory=src_res.is_dir())
            except OSError:
                if sys.platform == "win32" and src_res.is_dir() and not dst.exists() and not _is_reparse_point(dst):
                    try:
                        run_kw: Dict[str, Any] = {
                            "stdin": subprocess.DEVNULL,
                            "capture_output": True,
                            "text": True,
                            "timeout": 5.0,
                            "check": False,
                        }
                        if _NO_WINDOW_FLAGS:
                            run_kw["creationflags"] = _NO_WINDOW_FLAGS
                        subprocess.run(["cmd", "/c", "mklink", "/J", str(dst), str(src_res)], **run_kw)
                    except (OSError, subprocess.SubprocessError):
                        pass
        except OSError:
            continue

    return port_offset


def create_worktree(
    run_id: str,
    branch_name: str,
    *,
    base_ref: str = "HEAD",
    project_root: Optional[Path | str] = None,
    worktree_root: Optional[Path | str] = None,
    path: Optional[Path | str] = None,
    config: Optional[ConvMeshConfig] = None,
    health_provider: Optional[HealthProvider] = None,
) -> WorktreeSpec:
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    eff_cfg = config if config is not None else load_config(eff_root)
    clean_run = _sanitize_slug(run_id, "run")
    br_ok, clean_branch = _validate_git_ref_name(branch_name, allow_revision=False)
    if not br_ok:
        raise ValueError(f"Invalid branch_name: {branch_name!r} ({clean_branch})")
    base_ok, clean_base_ref = _validate_git_ref_name(str(base_ref or "HEAD"), allow_revision=True)
    if not base_ok:
        raise ValueError(f"Invalid base_ref: {base_ref!r} ({clean_base_ref})")

    if path is not None:
        wt_path = Path(path).resolve()
    else:
        base_dir = resolve_worktree_base(project_root=eff_root, worktree_root=worktree_root, config=eff_cfg)
        wt_path = (base_dir / f"{clean_run}_{_sanitize_slug(clean_branch, 'wt')}").resolve()

    wt_path.parent.mkdir(parents=True, exist_ok=True)
    proc = _run_git(
        eff_root,
        ["worktree", "add", "-b", clean_branch, "--", str(wt_path), clean_base_ref],
        timeout_sec=60.0,
        health_provider=health_provider,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(f"git worktree add failed (rc={proc.returncode}): {err}")

    port_offset = _apply_worktree_bootstrap(eff_root, wt_path, run_id=clean_run, branch_name=clean_branch)
    head_proc = _run_git(wt_path, ["rev-parse", "HEAD"], timeout_sec=15.0, health_provider=health_provider)
    head_sha = (head_proc.stdout or "").strip() if head_proc.returncode == 0 else ""
    return WorktreeSpec(
        worktree_path=str(wt_path),
        branch_name=clean_branch,
        head_sha=head_sha,
        run_id=clean_run,
        port_offset=port_offset,
    )


def list_worktrees(
    project_root: Optional[Path | str] = None,
    *,
    health_provider: Optional[HealthProvider] = None,
) -> List[WorktreeSpec]:
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    proc = _run_git(
        eff_root,
        ["worktree", "list", "--porcelain"],
        timeout_sec=20.0,
        health_provider=health_provider,
    )
    if proc.returncode != 0:
        return []

    specs: List[WorktreeSpec] = []
    cur: Dict[str, Any] = {}

    def _flush() -> None:
        if not cur.get("worktree_path"):
            return
        specs.append(
            WorktreeSpec(
                worktree_path=str(cur.get("worktree_path") or ""),
                branch_name=str(cur.get("branch_name") or ""),
                head_sha=str(cur.get("head_sha") or ""),
                run_id=str(cur.get("run_id") or ""),
                is_bare=bool(cur.get("is_bare", False)),
                is_detached=bool(cur.get("is_detached", False)),
                is_locked=bool(cur.get("is_locked", False)),
                prunable=bool(cur.get("prunable", False)),
            )
        )

    for raw_line in (proc.stdout or "").splitlines():
        line = raw_line.strip()
        if not line:
            _flush()
            cur = {}
            continue
        if line.startswith("worktree "):
            cur["worktree_path"] = line[len("worktree ") :].strip()
        elif line.startswith("HEAD "):
            cur["head_sha"] = line[len("HEAD ") :].strip()
        elif line.startswith("branch "):
            ref = line[len("branch ") :].strip()
            if ref.startswith("refs/heads/"):
                ref = ref[len("refs/heads/") :]
            cur["branch_name"] = ref
        elif line == "detached":
            cur["is_detached"] = True
        elif line == "bare":
            cur["is_bare"] = True
        elif line == "locked" or line.startswith("locked "):
            cur["is_locked"] = True
        elif line == "prunable" or line.startswith("prunable "):
            cur["prunable"] = True
    _flush()
    return specs


def _find_registered_non_main_worktree(wt_p: Path, eff_root: Path) -> Optional[WorktreeSpec]:
    try:
        wt_res = wt_p.resolve()
        root_res = eff_root.resolve()
    except OSError:
        return None

    wt_norm = os.path.normcase(str(wt_res))
    root_norm = os.path.normcase(str(root_res))
    if wt_norm == root_norm or root_res.is_relative_to(wt_res):
        return None

    specs = list_worktrees(project_root=root_res)
    if len(specs) < 2:
        return None

    try:
        main_res = Path(specs[0].worktree_path).resolve()
    except OSError:
        return None
    main_norm = os.path.normcase(str(main_res))
    if wt_norm == main_norm or main_res.is_relative_to(wt_res):
        return None

    matched: Optional[WorktreeSpec] = None
    for spec in specs[1:]:
        if spec.is_bare:
            continue
        try:
            spec_res = Path(spec.worktree_path).resolve()
        except OSError:
            continue
        if os.path.normcase(str(spec_res)) == wt_norm:
            matched = spec
            break
    if matched is None:
        return None

    if wt_res.exists():
        if not wt_res.is_dir():
            return None
        dot_git = wt_res / ".git"
        if not dot_git.is_file():
            return None
        try:
            ptr_text = dot_git.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            return None
        first_line = ptr_text.splitlines()[0].strip() if ptr_text else ""
        if not first_line.lower().startswith("gitdir:"):
            return None
        raw_gitdir = first_line[len("gitdir:") :].strip()
        if not raw_gitdir:
            return None
        try:
            gd_path = Path(raw_gitdir)
            admin_dir = gd_path.resolve() if gd_path.is_absolute() else (wt_res / gd_path).resolve()
        except OSError:
            return None
        if not admin_dir.is_dir():
            return None

    return matched


def _is_registered_non_main_worktree(wt_p: Path, eff_root: Path) -> bool:
    return _find_registered_non_main_worktree(wt_p, eff_root) is not None


_PROTECTED_BRANCH_NAMES = frozenset({"main", "master", "head"})


def cleanup_worktree(
    worktree_path: Path | str,
    *,
    branch_name: str = "",
    delete_branch: bool = False,
    project_root: Optional[Path | str] = None,
    force: bool = True,
) -> bool:
    if not str(worktree_path or "").strip():
        return False
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    wt_p = Path(worktree_path).resolve()

    matched_spec = _find_registered_non_main_worktree(wt_p, eff_root)
    if matched_spec is None:
        return False
    if matched_spec.is_locked:
        return False

    clean_branch = str(branch_name or "").strip()
    if delete_branch and clean_branch:
        if (
            clean_branch.startswith("-")
            or clean_branch.lower() in _PROTECTED_BRANCH_NAMES
            or not matched_spec.branch_name
            or clean_branch != matched_spec.branch_name
        ):
            return False

    rm_args = ["worktree", "remove"]
    if force:
        rm_args.append("--force")
    rm_args.append(str(wt_p))
    rm_proc = _run_git(eff_root, rm_args, timeout_sec=30.0)
    if rm_proc.returncode != 0:
        return False

    if wt_p.exists():
        def _handle_readonly(func: Any, path_str: str, _exc: Any) -> None:
            try:
                os.chmod(path_str, stat.S_IRWXU)
                func(path_str)
            except OSError:
                pass

        for attempt in range(4):
            shutil.rmtree(wt_p, onerror=_handle_readonly)
            if not wt_p.exists():
                break
            time.sleep(0.05 * (attempt + 1))

    _run_git(eff_root, ["worktree", "prune"], timeout_sec=20.0)

    if delete_branch and clean_branch:
        flag = "-D" if force else "-d"
        br_proc = _run_git(eff_root, ["branch", flag, "--", clean_branch], timeout_sec=15.0)
        if br_proc.returncode != 0:
            return False

    return not wt_p.exists()


def _upsert_merge_queue_row(
    backend: SqliteLocalBackend,
    *,
    queue_id: str,
    branch_name: str,
    worktree_path: str,
    base_sha: str,
    merged_tree_sha: str,
    owner_cid: str,
    status: str,
    referee_passed: bool,
    pytest_passed: bool,
    detail: str,
    created_ns: int,
) -> None:
    now_ns = time.time_ns()
    mq_tbl = getattr(backend, "_mq_tbl", "mesh_merge_queue")
    with backend._connect(write=True) as conn:
        conn.execute(
            f"""
            INSERT INTO {mq_tbl} (
                queue_id, branch_name, worktree_path, base_sha, merged_tree_sha,
                owner_cid, status, referee_passed, pytest_passed, detail, created_ns, updated_ns
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(queue_id) DO UPDATE SET
                worktree_path = excluded.worktree_path,
                base_sha = excluded.base_sha,
                merged_tree_sha = excluded.merged_tree_sha,
                owner_cid = excluded.owner_cid,
                status = excluded.status,
                referee_passed = excluded.referee_passed,
                pytest_passed = excluded.pytest_passed,
                detail = excluded.detail,
                updated_ns = excluded.updated_ns
            """,
            (
                queue_id,
                branch_name,
                worktree_path,
                base_sha,
                merged_tree_sha,
                owner_cid,
                status,
                1 if referee_passed else 0,
                1 if pytest_passed else 0,
                str(detail or "")[:1000],
                created_ns,
                now_ns,
            ),
        )


def list_merge_queue(
    *,
    db_path: Optional[Path | str] = None,
    project_root: Optional[Path | str] = None,
    limit: int = 50,
    table_prefix: str = "mesh_",
) -> Dict[str, Any]:
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    backend = SqliteLocalBackend(db_path=db_path, project_root=eff_root, table_prefix=table_prefix)
    mq_tbl = getattr(backend, "_mq_tbl", "mesh_merge_queue")
    eff_limit = max(1, min(500, int(limit)))
    rows_out: List[Dict[str, Any]] = []
    try:
        with backend._connect_ro() as conn:
            if conn is None:
                return {"ok": True, "entries": [], "count": 0}
            tables = {str(r[0]) for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if mq_tbl in tables:
                rows = conn.execute(
                    f"SELECT * FROM {mq_tbl} ORDER BY created_ns DESC LIMIT ?",
                    (eff_limit,),
                ).fetchall()
                rows_out = [dict(r) for r in rows]
    except sqlite3.Error as exc:
        return {
            "ok": False,
            "error": "DB_READ_FAILED",
            "reason": f"DB_READ_FAILED:{type(exc).__name__}: {exc}",
            "entries": [],
            "count": 0,
        }
    return {"ok": True, "entries": rows_out, "count": len(rows_out)}


def _parse_merge_tree_conflicts(stdout_text: str, stderr_text: str) -> List[str]:
    conflicts: List[str] = []
    seen = set()
    for line in (stdout_text + "\n" + stderr_text).splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("CONFLICT ") or "conflict" in s.lower():
            if s not in seen:
                seen.add(s)
                conflicts.append(s)
    if not conflicts:
        lines = [ln.strip() for ln in stdout_text.splitlines() if ln.strip()]
        if len(lines) > 1:
            for ln in lines[1:]:
                if ln not in seen:
                    seen.add(ln)
                    conflicts.append(ln)
    return conflicts


def _parse_porcelain_dirty_paths(porcelain_out: str) -> Tuple[List[str], List[str]]:
    all_dirty: List[str] = []
    staged: List[str] = []
    for raw_line in porcelain_out.splitlines():
        if len(raw_line) < 4:
            continue
        xy = raw_line[:2]
        path_part = raw_line[3:].strip()
        if " -> " in path_part:
            old_p, new_p = path_part.split(" -> ", 1)
            candidates = [old_p.strip().strip('"'), new_p.strip().strip('"')]
        else:
            candidates = [path_part.strip('"')]
        for p in candidates:
            norm = p.replace("\\", "/")
            if norm and norm not in all_dirty:
                all_dirty.append(norm)
            if xy[0] not in (" ", "?") and norm and norm not in staged:
                staged.append(norm)
    return all_dirty, staged


def _resolve_base_worktree_info(
    eff_root: Path,
    clean_base: str,
    eff_hp: Any,
) -> Tuple[Optional[Path], str]:
    wt_specs = list_worktrees(eff_root, health_provider=eff_hp)
    base_wt_path: Optional[Path] = None
    for spec in wt_specs:
        if not spec.is_bare and not spec.prunable and spec.branch_name == clean_base:
            cand_p = Path(spec.worktree_path).resolve()
            if cand_p.is_dir():
                base_wt_path = cand_p
                break
    if base_wt_path is None:
        sym_proc = _run_git(eff_root, ["symbolic-ref", "--short", "-q", "HEAD"], health_provider=eff_hp)
        if sym_proc.returncode == 0 and (sym_proc.stdout or "").strip() == clean_base:
            base_wt_path = eff_root
    if base_wt_path is None:
        return None, "main"
    from conv_mesh.paths import resolve_git_common_dir

    wt_info = resolve_git_common_dir(base_wt_path)
    return base_wt_path, str(wt_info.worktree_id or "main").strip() or "main"


def _find_blocking_manifest_lock(
    backend: MeshBackend,
    eff_cid: str,
    manifests_set: Any,
    now_ns: int,
    *,
    target_worktree_id: str = "main",
) -> Tuple[bool, str, str]:
    eff_target_wt = str(target_worktree_id or "main").strip() or "main"
    try:
        snap = backend.status_snapshot(now_ns=now_ns)
    except Exception as exc:
        return False, "", f"STATUS_SNAPSHOT_ERROR:{type(exc).__name__}"
    if not isinstance(snap, dict) or snap.get("ok") is False:
        err_reason = str(snap.get("reason") or "MESH_STATUS_UNAVAILABLE") if isinstance(snap, dict) else "MESH_STATUS_UNAVAILABLE"
        return False, "", err_reason

    manifests = snap.get("manifests")
    if isinstance(manifests, list):
        for m_row in manifests:
            if not isinstance(m_row, dict):
                continue
            wt_id = str(m_row.get("worktree_id") or "main").strip()
            if wt_id != eff_target_wt:
                continue
            rel = str(m_row.get("canonical_rel_path") or "").strip().replace("\\", "/").lstrip("/")
            holder = str(m_row.get("owner_cid") or "").strip()
            try:
                exp_ns = int(m_row.get("expires_ns") or 0)
            except (TypeError, ValueError):
                exp_ns = 0
            if _is_hard_exclusive_manifest(rel, manifests_set) and holder != eff_cid and exp_ns > now_ns:
                holder_label = holder or "unknown"
                return True, f"MANIFEST_LOCK_HELD: {rel} held by {holder_label}", ""
    return True, "", ""


def _run_verify_commands(
    verify_wt: Path,
    commands: Sequence[Sequence[str]],
    *,
    timeout_sec: float,
    health_provider: Optional[HealthProvider] = None,
    extra_env: Optional[Dict[str, str]] = None,
) -> Tuple[bool, str]:
    cmd_env: Optional[Dict[str, str]] = None
    if extra_env:
        cmd_env = dict(os.environ)
        cmd_env.update(extra_env)
    for cmd in commands:
        argv = [str(a) for a in cmd if str(a).strip()]
        if not argv:
            continue
        proc = _run_cmd(argv, cwd=verify_wt, env=cmd_env, timeout_sec=timeout_sec, health_provider=health_provider)
        if proc.returncode != 0:
            tail = (proc.stderr or proc.stdout or "")[-400:]
            return False, f"VERIFY_CMD_FAIL({argv[0]} rc={proc.returncode}): {tail}"
    return True, "VERIFY_COMMANDS_PASSED"


def enqueue_and_merge(
    branch_name: str,
    *,
    base_branch: Optional[str] = None,
    owner_cid: str = "",
    project_root: Optional[Path | str] = None,
    worktree_root: Optional[Path | str] = None,
    db_path: Optional[Path | str] = None,
    backend: Optional[MeshBackend] = None,
    config: Optional[ConvMeshConfig] = None,
    health_provider: Optional[HealthProvider] = None,
    verifier: Optional[MergeVerifier] = None,
    verify_commands: Optional[Sequence[Sequence[str]]] = None,
    run_referee: bool = False,
    test_targets: Optional[Sequence[str]] = None,
    run_dual_ffi: bool = False,
    referee_runner: Optional[Callable[[Path], Tuple[bool, str]]] = None,
    pytest_runner: Optional[Callable[[Path, Sequence[str], Dict[str, str]], Tuple[bool, str]]] = None,
    timeout_sec: Optional[float] = None,
    slot_ttl_sec: float = DEFAULT_SLOT_TTL_SEC,
    heartbeat_sec: float = DEFAULT_HEARTBEAT_SEC,
    queue_id: Optional[str] = None,
    table_prefix: str = "mesh_",
) -> MergeResult:
    t0 = time.perf_counter()
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    eff_cfg = config if config is not None else load_config(eff_root)
    eff_hp: HealthProvider = health_provider if health_provider is not None else NeutralHealthProvider(config=eff_cfg)
    eff_hp.ensure_worker_affinity()

    eff_cid = _resolve_owner_cid(owner_cid)
    eff_qid = str(queue_id or f"mq_{time.time_ns()}_{os.getpid()}")
    clean_branch = str(branch_name or "").strip()
    clean_base = str(base_branch if base_branch is not None else eff_cfg.base_branch or "main").strip()
    eff_timeout = float(timeout_sec if timeout_sec is not None else eff_cfg.merge_timeout_sec)

    if not _is_merge_queue_enabled():
        return MergeResult(
            ok=False,
            queue_id=eff_qid,
            branch_name=clean_branch,
            base_branch=clean_base,
            status="DISABLED_BY_FLAG",
            detail="CONV_MESH_ENABLE_WORKTREE_MERGE_QUEUE=0",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    br_ok, clean_branch = _validate_git_ref_name(clean_branch, allow_revision=False)
    base_ok, clean_base = _validate_git_ref_name(clean_base, allow_revision=False)
    if not br_ok or not base_ok:
        return MergeResult(
            ok=False,
            queue_id=eff_qid,
            branch_name=str(branch_name or "").strip(),
            base_branch=str(base_branch if base_branch is not None else eff_cfg.base_branch or "main").strip(),
            status="ERROR",
            detail="INVALID_BRANCH_NAME",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    git_ok, _git_ver, git_msg = check_git_version(eff_root, health_provider=eff_hp)
    if not git_ok:
        return MergeResult(
            ok=False,
            queue_id=eff_qid,
            branch_name=clean_branch,
            base_branch=clean_base,
            status="ERROR",
            detail=git_msg,
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )

    eff_backend = (
        backend
        if backend is not None
        else create_mesh_backend(
            db_path=db_path,
            project_root=eff_root,
            config=eff_cfg,
            health_provider=eff_hp,
            table_prefix=table_prefix,
        )
    )
    if isinstance(eff_backend, SqliteLocalBackend):
        history_backend = eff_backend
    else:
        eff_hist_db = db_path if db_path is not None else getattr(eff_backend, "db_path", None)
        history_backend = SqliteLocalBackend(
            db_path=eff_hist_db,
            project_root=eff_root,
            config=eff_cfg,
            health_provider=eff_hp,
            table_prefix=table_prefix,
        )
    eff_wt_root = resolve_worktree_base(project_root=eff_root, worktree_root=worktree_root, config=eff_cfg)
    created_ns = time.time_ns()

    non_gpu_merge_vram_delta = 0.0
    non_gpu_merge_ram_mb = 0.0
    guard = SlotLeaseGuard(
        eff_backend,
        "local:merge_queue",
        eff_cid,
        mode="EXCLUSIVE",
        pid=os.getpid(),
        intent_summary=f"merge_queue:{clean_branch}->{clean_base}",
        ttl_sec=float(slot_ttl_sec),
        heartbeat_sec=float(heartbeat_sec),
        timeout_sec=eff_timeout,
        poll_interval_sec=0.05 if _is_test_runtime_detected() else 0.25,
        wait=True,
        health_probe=lambda: evaluate_health_predicate(non_gpu_merge_vram_delta, non_gpu_merge_ram_mb, 0),
        health_provider=eff_hp,
        raise_on_deny=False,
    )

    repo_lock = _get_repo_merge_lock(eff_root)
    with guard, repo_lock:
        if not guard.acquired:
            deny_reason = guard.decision.reason if guard.decision else "MERGE_QUEUE_LOCK_DENIED"
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="LOCK_DENIED",
                detail=deny_reason,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        _pre_base_wt_path, pre_base_wt_id = _resolve_base_worktree_info(eff_root, clean_base, eff_hp)
        snap_ok, block_detail, err_reason = _find_blocking_manifest_lock(
            eff_backend,
            eff_cid,
            eff_cfg.effective_manifests,
            time.time_ns(),
            target_worktree_id=pre_base_wt_id,
        )
        if not snap_ok:
            _upsert_merge_queue_row(
                history_backend,
                queue_id=eff_qid,
                branch_name=clean_branch,
                worktree_path="",
                base_sha="",
                merged_tree_sha="",
                owner_cid=eff_cid,
                status="ERROR",
                referee_passed=False,
                pytest_passed=False,
                detail=err_reason,
                created_ns=created_ns,
            )
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="ERROR",
                detail=err_reason,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        if block_detail:
            _upsert_merge_queue_row(
                history_backend,
                queue_id=eff_qid,
                branch_name=clean_branch,
                worktree_path="",
                base_sha="",
                merged_tree_sha="",
                owner_cid=eff_cid,
                status="MANIFEST_LOCK_HELD",
                referee_passed=False,
                pytest_passed=False,
                detail=block_detail,
                created_ns=created_ns,
            )
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="MANIFEST_LOCK_HELD",
                detail=block_detail,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        base_rev = _run_git(eff_root, ["rev-parse", "--verify", f"refs/heads/{clean_base}"], health_provider=eff_hp)
        if base_rev.returncode != 0:
            err = (base_rev.stderr or base_rev.stdout or "").strip()
            _upsert_merge_queue_row(
                history_backend,
                queue_id=eff_qid,
                branch_name=clean_branch,
                worktree_path="",
                base_sha="",
                merged_tree_sha="",
                owner_cid=eff_cid,
                status="ERROR",
                referee_passed=False,
                pytest_passed=False,
                detail=f"BASE_REV_ERROR: {err}",
                created_ns=created_ns,
            )
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="ERROR",
                detail=f"BASE_REV_ERROR: {err}",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        t_k = (base_rev.stdout or "").strip()

        br_rev = _run_git(eff_root, ["rev-parse", "--verify", f"refs/heads/{clean_branch}"], health_provider=eff_hp)
        if br_rev.returncode != 0:
            br_rev = _run_git(eff_root, ["rev-parse", "--verify", f"{clean_branch}^{{commit}}"], health_provider=eff_hp)
        if br_rev.returncode != 0:
            err = (br_rev.stderr or br_rev.stdout or "").strip()
            _upsert_merge_queue_row(
                history_backend,
                queue_id=eff_qid,
                branch_name=clean_branch,
                worktree_path="",
                base_sha=t_k,
                merged_tree_sha="",
                owner_cid=eff_cid,
                status="ERROR",
                referee_passed=False,
                pytest_passed=False,
                detail=f"BRANCH_REV_ERROR: {err}",
                created_ns=created_ns,
            )
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="ERROR",
                base_sha=t_k,
                detail=f"BRANCH_REV_ERROR: {err}",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        b_head = (br_rev.stdout or "").strip()

        _upsert_merge_queue_row(
            history_backend,
            queue_id=eff_qid,
            branch_name=clean_branch,
            worktree_path="",
            base_sha=t_k,
            merged_tree_sha="",
            owner_cid=eff_cid,
            status="MERGING",
            referee_passed=False,
            pytest_passed=False,
            detail="running git merge-tree --write-tree",
            created_ns=created_ns,
        )

        mt_proc = _run_git(
            eff_root,
            ["merge-tree", "--write-tree", f"refs/heads/{clean_base}", b_head],
            timeout_sec=60.0,
            health_provider=eff_hp,
        )
        if mt_proc.returncode != 0:
            if mt_proc.returncode == 1:
                conflicts = _parse_merge_tree_conflicts(mt_proc.stdout or "", mt_proc.stderr or "")
                detail = "; ".join(conflicts[:10]) or "MERGE_CONFLICT"
                _upsert_merge_queue_row(
                    history_backend,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    worktree_path="",
                    base_sha=t_k,
                    merged_tree_sha="",
                    owner_cid=eff_cid,
                    status="CONFLICT",
                    referee_passed=False,
                    pytest_passed=False,
                    detail=detail,
                    created_ns=created_ns,
                )
                return MergeResult(
                    ok=False,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    base_branch=clean_base,
                    status="CONFLICT",
                    base_sha=t_k,
                    branch_sha=b_head,
                    conflicts=conflicts,
                    detail=detail,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )
            err = (mt_proc.stderr or mt_proc.stdout or "").strip()
            _upsert_merge_queue_row(
                history_backend,
                queue_id=eff_qid,
                branch_name=clean_branch,
                worktree_path="",
                base_sha=t_k,
                merged_tree_sha="",
                owner_cid=eff_cid,
                status="ERROR",
                referee_passed=False,
                pytest_passed=False,
                detail=f"MERGE_TREE_ERROR: {err}",
                created_ns=created_ns,
            )
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="ERROR",
                base_sha=t_k,
                branch_sha=b_head,
                detail=f"MERGE_TREE_ERROR: {err}",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        merged_tree_sha = (mt_proc.stdout or "").strip().splitlines()[0].strip()
        ct_proc = _run_git(
            eff_root,
            ["commit-tree", merged_tree_sha, "-p", t_k, "-p", b_head, "-m", f"merge-queue: {clean_branch}"],
            timeout_sec=30.0,
            health_provider=eff_hp,
        )
        if ct_proc.returncode != 0:
            err = (ct_proc.stderr or ct_proc.stdout or "").strip()
            _upsert_merge_queue_row(
                history_backend,
                queue_id=eff_qid,
                branch_name=clean_branch,
                worktree_path="",
                base_sha=t_k,
                merged_tree_sha=merged_tree_sha,
                owner_cid=eff_cid,
                status="ERROR",
                referee_passed=False,
                pytest_passed=False,
                detail=f"COMMIT_TREE_ERROR: {err}",
                created_ns=created_ns,
            )
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="ERROR",
                base_sha=t_k,
                branch_sha=b_head,
                merged_tree_sha=merged_tree_sha,
                detail=f"COMMIT_TREE_ERROR: {err}",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        m_commit = (ct_proc.stdout or "").strip()

        verify_wt = (eff_wt_root / f".verify_{_sanitize_slug(eff_qid, 'q')}").resolve()
        verify_wt.parent.mkdir(parents=True, exist_ok=True)
        add_wt = _run_git(
            eff_root,
            ["worktree", "add", "--detach", str(verify_wt), m_commit],
            timeout_sec=60.0,
            health_provider=eff_hp,
        )
        if add_wt.returncode != 0:
            err = (add_wt.stderr or add_wt.stdout or "").strip()
            _upsert_merge_queue_row(
                history_backend,
                queue_id=eff_qid,
                branch_name=clean_branch,
                worktree_path=str(verify_wt),
                base_sha=t_k,
                merged_tree_sha=merged_tree_sha,
                owner_cid=eff_cid,
                status="ERROR",
                referee_passed=False,
                pytest_passed=False,
                detail=f"VERIFY_WORKTREE_ADD_ERROR: {err}",
                created_ns=created_ns,
            )
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="ERROR",
                base_sha=t_k,
                branch_sha=b_head,
                merged_tree_sha=merged_tree_sha,
                merge_commit_sha=m_commit,
                verify_worktree_path=str(verify_wt),
                detail=f"VERIFY_WORKTREE_ADD_ERROR: {err}",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        referee_ok = True
        pytest_ok = True
        dual_ffi_ok: Optional[bool] = None
        gate_detail = "GATES_PASSED"
        try:
            verify_port_offset = _apply_worktree_bootstrap(
                eff_root,
                verify_wt,
                run_id=eff_qid,
                branch_name=clean_branch,
            )
            verify_env = {"CONV_MESH_PORT_OFFSET": str(verify_port_offset)}
            diff_names_proc = _run_git(eff_root, ["diff", "--name-only", t_k, b_head], health_provider=eff_hp)
            changed_files = [
                ln.strip().replace("\\", "/")
                for ln in (diff_names_proc.stdout or "").splitlines()
                if ln.strip()
            ]
            tgts = [str(t).strip() for t in (test_targets or ()) if str(t).strip()]

            if verifier is not None:
                vres = verifier.verify_merge_worktree(
                    verify_wt,
                    changed_files,
                    test_targets=tgts,
                    run_dual_ffi=bool(run_dual_ffi),
                    timeout_sec=eff_cfg.verify_timeout_sec,
                )
                v_ok = bool(vres.get("ok", False))
                referee_ok = bool(vres.get("referee_passed", v_ok))
                pytest_ok = bool(vres.get("pytest_passed", v_ok))
                dual_ffi_ok = vres.get("dual_ffi_passed")
                gate_detail = str(vres.get("detail") or ("GATES_PASSED" if v_ok else "VERIFIER_FAILED"))
                if not v_ok:
                    _upsert_merge_queue_row(
                        history_backend,
                        queue_id=eff_qid,
                        branch_name=clean_branch,
                        worktree_path=str(verify_wt),
                        base_sha=t_k,
                        merged_tree_sha=merged_tree_sha,
                        owner_cid=eff_cid,
                        status="GATE_FAILED",
                        referee_passed=referee_ok,
                        pytest_passed=pytest_ok,
                        detail=gate_detail,
                        created_ns=created_ns,
                    )
                    return MergeResult(
                        ok=False,
                        queue_id=eff_qid,
                        branch_name=clean_branch,
                        base_branch=clean_base,
                        status="GATE_FAILED",
                        base_sha=t_k,
                        branch_sha=b_head,
                        merged_tree_sha=merged_tree_sha,
                        merge_commit_sha=m_commit,
                        verify_worktree_path=str(verify_wt),
                        referee_passed=referee_ok,
                        pytest_passed=pytest_ok,
                        dual_ffi_passed=dual_ffi_ok,
                        detail=gate_detail,
                        elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                    )
            else:
                if run_referee and referee_runner is not None:
                    referee_ok, ref_detail = referee_runner(verify_wt)
                    if not referee_ok:
                        gate_detail = ref_detail
                        _upsert_merge_queue_row(
                            history_backend,
                            queue_id=eff_qid,
                            branch_name=clean_branch,
                            worktree_path=str(verify_wt),
                            base_sha=t_k,
                            merged_tree_sha=merged_tree_sha,
                            owner_cid=eff_cid,
                            status="GATE_FAILED",
                            referee_passed=False,
                            pytest_passed=False,
                            detail=gate_detail,
                            created_ns=created_ns,
                        )
                        return MergeResult(
                            ok=False,
                            queue_id=eff_qid,
                            branch_name=clean_branch,
                            base_branch=clean_base,
                            status="GATE_FAILED",
                            base_sha=t_k,
                            branch_sha=b_head,
                            merged_tree_sha=merged_tree_sha,
                            merge_commit_sha=m_commit,
                            verify_worktree_path=str(verify_wt),
                            referee_passed=False,
                            pytest_passed=False,
                            detail=gate_detail,
                            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        )

                eff_cmds = verify_commands if verify_commands is not None else (
                    eff_cfg.verify_commands if eff_cfg.trusted else ()
                )
                if eff_cmds:
                    pytest_ok, gate_detail = _run_verify_commands(
                        verify_wt,
                        eff_cmds,
                        timeout_sec=eff_cfg.verify_timeout_sec,
                        health_provider=eff_hp,
                        extra_env=verify_env,
                    )
                    if not pytest_ok:
                        _upsert_merge_queue_row(
                            history_backend,
                            queue_id=eff_qid,
                            branch_name=clean_branch,
                            worktree_path=str(verify_wt),
                            base_sha=t_k,
                            merged_tree_sha=merged_tree_sha,
                            owner_cid=eff_cid,
                            status="GATE_FAILED",
                            referee_passed=referee_ok,
                            pytest_passed=False,
                            detail=gate_detail,
                            created_ns=created_ns,
                        )
                        return MergeResult(
                            ok=False,
                            queue_id=eff_qid,
                            branch_name=clean_branch,
                            base_branch=clean_base,
                            status="GATE_FAILED",
                            base_sha=t_k,
                            branch_sha=b_head,
                            merged_tree_sha=merged_tree_sha,
                            merge_commit_sha=m_commit,
                            verify_worktree_path=str(verify_wt),
                            referee_passed=referee_ok,
                            pytest_passed=False,
                            detail=gate_detail,
                            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        )

                if tgts and pytest_runner is not None:
                    pytest_ok, gate_detail = pytest_runner(verify_wt, tgts, verify_env)
                    if not pytest_ok:
                        _upsert_merge_queue_row(
                            history_backend,
                            queue_id=eff_qid,
                            branch_name=clean_branch,
                            worktree_path=str(verify_wt),
                            base_sha=t_k,
                            merged_tree_sha=merged_tree_sha,
                            owner_cid=eff_cid,
                            status="GATE_FAILED",
                            referee_passed=referee_ok,
                            pytest_passed=False,
                            detail=gate_detail,
                            created_ns=created_ns,
                        )
                        return MergeResult(
                            ok=False,
                            queue_id=eff_qid,
                            branch_name=clean_branch,
                            base_branch=clean_base,
                            status="GATE_FAILED",
                            base_sha=t_k,
                            branch_sha=b_head,
                            merged_tree_sha=merged_tree_sha,
                            merge_commit_sha=m_commit,
                            verify_worktree_path=str(verify_wt),
                            referee_passed=referee_ok,
                            pytest_passed=False,
                            detail=gate_detail,
                            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                        )
        finally:
            cleanup_worktree(verify_wt, project_root=eff_root, force=True)

        # Locate any worktree (main or linked) that has clean_base checked out
        base_wt_path, post_base_wt_id = _resolve_base_worktree_info(eff_root, clean_base, eff_hp)

        # Post-verify manifest re-check before commit
        post_ok, post_block, post_err = _find_blocking_manifest_lock(
            eff_backend,
            eff_cid,
            eff_cfg.effective_manifests,
            time.time_ns(),
            target_worktree_id=post_base_wt_id,
        )
        if not post_ok:
            _upsert_merge_queue_row(
                history_backend,
                queue_id=eff_qid,
                branch_name=clean_branch,
                worktree_path="",
                base_sha=t_k,
                merged_tree_sha=merged_tree_sha,
                owner_cid=eff_cid,
                status="ERROR",
                referee_passed=referee_ok,
                pytest_passed=pytest_ok,
                detail=post_err,
                created_ns=created_ns,
            )
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="ERROR",
                base_sha=t_k,
                branch_sha=b_head,
                merged_tree_sha=merged_tree_sha,
                merge_commit_sha=m_commit,
                referee_passed=referee_ok,
                pytest_passed=pytest_ok,
                dual_ffi_passed=dual_ffi_ok,
                detail=post_err,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )
        if post_block:
            detail_msg = f"MANIFEST_LOCKED_DURING_VERIFY: {post_block}"
            _upsert_merge_queue_row(
                history_backend,
                queue_id=eff_qid,
                branch_name=clean_branch,
                worktree_path="",
                base_sha=t_k,
                merged_tree_sha=merged_tree_sha,
                owner_cid=eff_cid,
                status="MANIFEST_LOCKED_DURING_VERIFY",
                referee_passed=referee_ok,
                pytest_passed=pytest_ok,
                detail=detail_msg,
                created_ns=created_ns,
            )
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="MANIFEST_LOCKED_DURING_VERIFY",
                base_sha=t_k,
                branch_sha=b_head,
                merged_tree_sha=merged_tree_sha,
                merge_commit_sha=m_commit,
                referee_passed=referee_ok,
                pytest_passed=pytest_ok,
                dual_ffi_passed=dual_ffi_ok,
                detail=detail_msg,
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        recheck_rev = _run_git(eff_root, ["rev-parse", f"refs/heads/{clean_base}"], health_provider=eff_hp)
        if recheck_rev.returncode != 0 or (recheck_rev.stdout or "").strip() != t_k:
            _upsert_merge_queue_row(
                history_backend,
                queue_id=eff_qid,
                branch_name=clean_branch,
                worktree_path="",
                base_sha=t_k,
                merged_tree_sha=merged_tree_sha,
                owner_cid=eff_cid,
                status="ERROR",
                referee_passed=referee_ok,
                pytest_passed=pytest_ok,
                detail="BASE_BRANCH_MOVED_DURING_VERIFY",
                created_ns=created_ns,
            )
            return MergeResult(
                ok=False,
                queue_id=eff_qid,
                branch_name=clean_branch,
                base_branch=clean_base,
                status="ERROR",
                base_sha=t_k,
                branch_sha=b_head,
                merged_tree_sha=merged_tree_sha,
                merge_commit_sha=m_commit,
                referee_passed=referee_ok,
                pytest_passed=pytest_ok,
                dual_ffi_passed=dual_ffi_ok,
                detail="BASE_BRANCH_MOVED_DURING_VERIFY",
                elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            )

        if base_wt_path is not None:
            diff_proc = _run_git(eff_root, ["diff", "--name-only", t_k, m_commit], health_provider=eff_hp)
            touched_paths = {
                ln.strip().replace("\\", "/")
                for ln in (diff_proc.stdout or "").splitlines()
                if ln.strip()
            }
            st_proc = _run_git(base_wt_path, ["status", "--porcelain"], health_provider=eff_hp)
            all_dirty, staged = _parse_porcelain_dirty_paths(st_proc.stdout or "")
            overlapping_dirty = sorted({p for p in all_dirty if p in touched_paths} | set(staged))
            if overlapping_dirty:
                detail = f"DIRTY_MAIN_CHECKOUT: {', '.join(overlapping_dirty[:10])}"
                _upsert_merge_queue_row(
                    history_backend,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    worktree_path="",
                    base_sha=t_k,
                    merged_tree_sha=merged_tree_sha,
                    owner_cid=eff_cid,
                    status="DIRTY_MAIN_CHECKOUT",
                    referee_passed=referee_ok,
                    pytest_passed=pytest_ok,
                    detail=detail,
                    created_ns=created_ns,
                )
                return MergeResult(
                    ok=False,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    base_branch=clean_base,
                    status="DIRTY_MAIN_CHECKOUT",
                    base_sha=t_k,
                    branch_sha=b_head,
                    merged_tree_sha=merged_tree_sha,
                    merge_commit_sha=m_commit,
                    referee_passed=referee_ok,
                    pytest_passed=pytest_ok,
                    dual_ffi_passed=dual_ffi_ok,
                    dirty_paths=overlapping_dirty,
                    detail=detail,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

            hb_check = eff_backend.heartbeat_slot(
                guard.slot_key,
                eff_cid,
                fencing_token=int(guard.fencing_token or 0),
                ttl_sec=float(slot_ttl_sec),
            )
            if (
                not isinstance(hb_check, dict)
                or not bool(hb_check.get("ok"))
                or int(hb_check.get("fencing_token") or 0) != int(guard.fencing_token or 0)
                or int(hb_check.get("expires_ns") or 0) <= time.time_ns()
            ):
                detail = f"MERGE_QUEUE_LEASE_LOST: expected fencing_token={guard.fencing_token}"
                _upsert_merge_queue_row(
                    history_backend,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    worktree_path="",
                    base_sha=t_k,
                    merged_tree_sha=merged_tree_sha,
                    owner_cid=eff_cid,
                    status="LOCK_LOST",
                    referee_passed=referee_ok,
                    pytest_passed=pytest_ok,
                    detail=detail,
                    created_ns=created_ns,
                )
                return MergeResult(
                    ok=False,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    base_branch=clean_base,
                    status="LOCK_LOST",
                    base_sha=t_k,
                    branch_sha=b_head,
                    merged_tree_sha=merged_tree_sha,
                    merge_commit_sha=m_commit,
                    referee_passed=referee_ok,
                    pytest_passed=pytest_ok,
                    dual_ffi_passed=dual_ffi_ok,
                    detail=detail,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

            ff_proc = _run_git(base_wt_path, ["merge", "--ff-only", m_commit], timeout_sec=30.0, health_provider=eff_hp)
            if ff_proc.returncode != 0:
                err = (ff_proc.stderr or ff_proc.stdout or "").strip()
                _upsert_merge_queue_row(
                    history_backend,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    worktree_path="",
                    base_sha=t_k,
                    merged_tree_sha=merged_tree_sha,
                    owner_cid=eff_cid,
                    status="DIRTY_MAIN_CHECKOUT",
                    referee_passed=referee_ok,
                    pytest_passed=pytest_ok,
                    detail=f"DIRTY_MAIN_CHECKOUT: {err}",
                    created_ns=created_ns,
                )
                return MergeResult(
                    ok=False,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    base_branch=clean_base,
                    status="DIRTY_MAIN_CHECKOUT",
                    base_sha=t_k,
                    branch_sha=b_head,
                    merged_tree_sha=merged_tree_sha,
                    merge_commit_sha=m_commit,
                    referee_passed=referee_ok,
                    pytest_passed=pytest_ok,
                    dual_ffi_passed=dual_ffi_ok,
                    dirty_paths=all_dirty,
                    detail=f"DIRTY_MAIN_CHECKOUT: {err}",
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )
        else:
            hb_check = eff_backend.heartbeat_slot(
                guard.slot_key,
                eff_cid,
                fencing_token=int(guard.fencing_token or 0),
                ttl_sec=float(slot_ttl_sec),
            )
            if (
                not isinstance(hb_check, dict)
                or not bool(hb_check.get("ok"))
                or int(hb_check.get("fencing_token") or 0) != int(guard.fencing_token or 0)
                or int(hb_check.get("expires_ns") or 0) <= time.time_ns()
            ):
                detail = f"MERGE_QUEUE_LEASE_LOST: expected fencing_token={guard.fencing_token}"
                _upsert_merge_queue_row(
                    history_backend,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    worktree_path="",
                    base_sha=t_k,
                    merged_tree_sha=merged_tree_sha,
                    owner_cid=eff_cid,
                    status="LOCK_LOST",
                    referee_passed=referee_ok,
                    pytest_passed=pytest_ok,
                    detail=detail,
                    created_ns=created_ns,
                )
                return MergeResult(
                    ok=False,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    base_branch=clean_base,
                    status="LOCK_LOST",
                    base_sha=t_k,
                    branch_sha=b_head,
                    merged_tree_sha=merged_tree_sha,
                    merge_commit_sha=m_commit,
                    referee_passed=referee_ok,
                    pytest_passed=pytest_ok,
                    dual_ffi_passed=dual_ffi_ok,
                    detail=detail,
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

            upd_proc = _run_git(
                eff_root,
                ["update-ref", f"refs/heads/{clean_base}", m_commit, t_k],
                timeout_sec=15.0,
                health_provider=eff_hp,
            )
            if upd_proc.returncode != 0:
                err = (upd_proc.stderr or upd_proc.stdout or "").strip()
                _upsert_merge_queue_row(
                    history_backend,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    worktree_path="",
                    base_sha=t_k,
                    merged_tree_sha=merged_tree_sha,
                    owner_cid=eff_cid,
                    status="ERROR",
                    referee_passed=referee_ok,
                    pytest_passed=pytest_ok,
                    detail=f"UPDATE_REF_ERROR: {err}",
                    created_ns=created_ns,
                )
                return MergeResult(
                    ok=False,
                    queue_id=eff_qid,
                    branch_name=clean_branch,
                    base_branch=clean_base,
                    status="ERROR",
                    base_sha=t_k,
                    branch_sha=b_head,
                    merged_tree_sha=merged_tree_sha,
                    merge_commit_sha=m_commit,
                    referee_passed=referee_ok,
                    pytest_passed=pytest_ok,
                    dual_ffi_passed=dual_ffi_ok,
                    detail=f"UPDATE_REF_ERROR: {err}",
                    elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
                )

        _upsert_merge_queue_row(
            history_backend,
            queue_id=eff_qid,
            branch_name=clean_branch,
            worktree_path="",
            base_sha=t_k,
            merged_tree_sha=merged_tree_sha,
            owner_cid=eff_cid,
            status="MERGED",
            referee_passed=referee_ok,
            pytest_passed=pytest_ok,
            detail=f"MERGED:{m_commit[:12]}",
            created_ns=created_ns,
        )
        return MergeResult(
            ok=True,
            queue_id=eff_qid,
            branch_name=clean_branch,
            base_branch=clean_base,
            status="MERGED",
            base_sha=t_k,
            branch_sha=b_head,
            merged_tree_sha=merged_tree_sha,
            merge_commit_sha=m_commit,
            referee_passed=referee_ok,
            pytest_passed=pytest_ok,
            dual_ffi_passed=dual_ffi_ok,
            detail=f"MERGED:{m_commit[:12]}",
            elapsed_ms=round((time.perf_counter() - t0) * 1000.0, 2),
        )
