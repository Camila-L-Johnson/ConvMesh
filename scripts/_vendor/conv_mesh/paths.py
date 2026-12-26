"""Workspace root, validated .git/commondir, and storage path resolution."""

from __future__ import annotations

import fnmatch
import math
import os
import sys
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import AbstractSet, Any, Dict, FrozenSet, List, Optional, Sequence, Tuple

MAX_TTL_SEC = 86400.0 * 30.0

_MAX_DOT_GIT_FILE_BYTES = 4096

DEFAULT_MANIFEST_NAMES: FrozenSet[str] = frozenset(
    {
        "Cargo.lock",
        "package-lock.json",
        "pnpm-lock.yaml",
        "yarn.lock",
        "uv.lock",
        "poetry.lock",
        "go.sum",
        "Gemfile.lock",
        "composer.lock",
        "flake.lock",
    }
)

_EPHEMERAL_PATH_MARKERS = (
    "/.gemini/antigravity/brain/",
    "/.gemini/antigravity/scratch/",
    "/.gemini/antigravity-ide/brain/",
    "/.gemini/antigravity-ide/scratch/",
)


def _is_fast_contained_str(raw: str, project_root: Path) -> Optional[str]:
    if not raw or ".." in raw or "~" in raw:
        return None
    root_s = str(project_root)
    if not root_s or ".." in root_s or "~" in root_s:
        return None
    raw_norm = raw.replace("\\", "/")
    root_norm = root_s.replace("\\", "/").rstrip("/")
    if not root_norm:
        return None
    if sys.platform == "win32":
        raw_cmp = raw_norm.lower()
        root_cmp = root_norm.lower()
    else:
        raw_cmp = raw_norm
        root_cmp = root_norm
    if raw_cmp == root_cmp:
        return ""
    if raw_cmp.startswith(root_cmp + "/"):
        return raw_norm[len(root_norm) + 1 :]
    return None


def _is_ephemeral_non_repo_path(file_path: str | Path, project_root: Path) -> bool:
    raw = str(file_path or "").strip()
    if not raw:
        return False
    if _is_fast_contained_str(raw, project_root) is not None:
        return False
    raw_norm = raw.replace("\\", "/").lower()
    p = Path(raw)
    try:
        resolved = p.resolve() if p.is_absolute() else (project_root / p).resolve()
    except Exception:
        resolved = p
    try:
        if resolved.is_relative_to(project_root):
            return False
    except Exception:
        pass
    norm_res = resolved.as_posix().lower() if isinstance(resolved, Path) else raw_norm
    for marker in _EPHEMERAL_PATH_MARKERS:
        m_dir = marker.rstrip("/")
        if marker in norm_res or marker in raw_norm or norm_res.endswith(m_dir) or raw_norm.endswith(m_dir):
            return True
    if (
        norm_res.startswith("/tmp/")
        or norm_res.startswith("/var/tmp/")
        or raw_norm.startswith("/tmp/")
        or raw_norm.startswith("/var/tmp/")
    ):
        return True
    try:
        raw_tmp = (
            os.environ.get("TMPDIR")
            or os.environ.get("TEMP")
            or os.environ.get("TMP")
            or ("/tmp" if os.name != "nt" else "")
        )
        if raw_tmp:
            tmp_root = Path(raw_tmp).resolve()
            if resolved.is_relative_to(tmp_root):
                return True
    except Exception:
        pass
    return False


def normalize_canonical_rel_path(file_path: str | Path, project_root: Path) -> str:
    raw = str(file_path or "").strip()
    if not raw:
        return ""
    fast_rel = _is_fast_contained_str(raw, project_root)
    if fast_rel is not None:
        rel = fast_rel
    else:
        p = Path(raw)
        try:
            resolved = p.resolve() if p.is_absolute() else (project_root / p).resolve()
            rel = resolved.relative_to(project_root).as_posix()
        except Exception:
            rel = raw.replace("\\", "/")
    if sys.platform == "win32":
        rel = rel.lower()
    while rel.startswith("./"):
        rel = rel[2:]
    return rel.lstrip("/")


_normalize_canonical_rel_path = normalize_canonical_rel_path


def _is_hard_exclusive_manifest(
    rel_path: str,
    manifests: AbstractSet[str] = DEFAULT_MANIFEST_NAMES,
) -> bool:
    raw = str(rel_path or "").replace("\\", "/")
    while raw.startswith("./"):
        raw = raw[2:]
    norm = raw.lstrip("/")
    if not norm:
        return False
    base = norm.rsplit("/", 1)[-1]
    norm_low = norm.lower()
    base_low = base.lower()
    case_insensitive = sys.platform in ("win32", "darwin")
    for m in manifests:
        m_raw = str(m or "").replace("\\", "/")
        while m_raw.startswith("./"):
            m_raw = m_raw[2:]
        m_norm = m_raw.lstrip("/")
        if not m_norm:
            continue
        m_low = m_norm.lower()
        has_slash = "/" in m_norm
        is_glob = ("*" in m_norm) or ("?" in m_norm)
        if is_glob:
            if case_insensitive:
                if fnmatch.fnmatchcase(norm_low, m_low) or (not has_slash and fnmatch.fnmatchcase(base_low, m_low)):
                    return True
            else:
                if fnmatch.fnmatchcase(norm, m_norm) or (not has_slash and fnmatch.fnmatchcase(base, m_norm)):
                    return True
                if m_norm == m_low and (
                    fnmatch.fnmatchcase(norm_low, m_low)
                    or (not has_slash and fnmatch.fnmatchcase(base_low, m_low))
                ):
                    return True
            continue
        if has_slash:
            if case_insensitive:
                if norm_low == m_low:
                    return True
            elif norm == m_norm or (m_norm == m_low and norm_low == m_low):
                return True
        else:
            if case_insensitive:
                if base_low == m_low:
                    return True
            elif norm == m_norm or base == m_norm or (m_norm == m_low and base_low == m_low):
                return True
    return False


class GitWorkspaceInfo:
    __slots__ = (
        "repo_root",
        "is_git_repo",
        "git_common_dir",
        "worktree_id",
        "repo_hash",
        "default_db_path",
        "validation_error",
    )

    def __init__(
        self,
        repo_root: Path,
        is_git_repo: bool,
        git_common_dir: Optional[Path],
        worktree_id: str,
        repo_hash: str,
        default_db_path: Path,
        validation_error: str = "",
    ) -> None:
        self.repo_root = repo_root
        self.is_git_repo = bool(is_git_repo)
        self.git_common_dir = git_common_dir
        self.worktree_id = str(worktree_id)
        self.repo_hash = str(repo_hash)
        self.default_db_path = default_db_path
        self.validation_error = str(validation_error)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "repo_root": self.repo_root,
            "is_git_repo": self.is_git_repo,
            "git_common_dir": self.git_common_dir,
            "worktree_id": self.worktree_id,
            "repo_hash": self.repo_hash,
            "default_db_path": self.default_db_path,
            "validation_error": self.validation_error,
        }

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, GitWorkspaceInfo):
            return NotImplemented
        return (
            self.repo_root == other.repo_root
            and self.is_git_repo == other.is_git_repo
            and self.git_common_dir == other.git_common_dir
            and self.worktree_id == other.worktree_id
            and self.repo_hash == other.repo_hash
            and self.default_db_path == other.default_db_path
            and self.validation_error == other.validation_error
        )

    def __repr__(self) -> str:
        return (
            f"GitWorkspaceInfo(repo_root={self.repo_root!r}, is_git_repo={self.is_git_repo!r}, "
            f"git_common_dir={self.git_common_dir!r}, worktree_id={self.worktree_id!r}, "
            f"repo_hash={self.repo_hash!r}, default_db_path={self.default_db_path!r}, "
            f"validation_error={self.validation_error!r})"
        )


def _norm_path_key(path: Path) -> str:
    resolved = path.resolve().as_posix()
    return resolved.lower() if sys.platform == "win32" else resolved


def is_plugin_root_path(path: Path | str) -> bool:
    raw_root = os.environ.get("PLUGIN_ROOT", "").strip()
    if not raw_root:
        return False
    try:
        cand_key = _norm_path_key(Path(path).expanduser())
        root_key = _norm_path_key(Path(raw_root).expanduser())
    except OSError:
        return False
    if not root_key:
        return False
    if cand_key == root_key:
        return True
    prefix = root_key if root_key.endswith("/") else (root_key + "/")
    return cand_key.startswith(prefix)


def plugin_data_dir() -> Path:
    for env_key in ("PLUGIN_DATA", "CONV_MESH_DATA_DIR"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            return Path(raw).expanduser().resolve()
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA", "").strip()
        if local_app:
            return (Path(local_app) / "conv-mesh").resolve()
        return (Path.home() / "AppData" / "Local" / "conv-mesh").resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "conv-mesh").resolve()
    xdg = os.environ.get("XDG_DATA_HOME", "").strip()
    if xdg:
        return (Path(xdg) / "conv-mesh").resolve()
    return (Path.home() / ".local" / "share" / "conv-mesh").resolve()


def _walk_up_for_marker(start_raw: str) -> Optional[Path]:
    raw = str(start_raw or "").strip()
    if not raw:
        return None
    try:
        p = Path(raw).expanduser()
        cur = p.resolve()
    except OSError:
        return None
    if not cur.exists() or cur.is_file():
        cur = cur.parent
    visited = set()
    while True:
        key = str(cur)
        if key in visited:
            break
        visited.add(key)
        if (cur / ".conv_mesh.toml").is_file() or (cur / ".git").exists():
            return cur
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    return None


def resolve_workspace_root_optional(
    target_file: str = "",
    cwd_hint: str = "",
    workspace_paths: Sequence[str] = (),
) -> Optional[Path]:
    env_root = os.environ.get("CONV_MESH_PROJECT_ROOT", "").strip()
    if env_root:
        try:
            return Path(env_root).expanduser().resolve()
        except OSError:
            pass

    saw_plugin_hint = False

    if target_file:
        if is_plugin_root_path(target_file):
            saw_plugin_hint = True
        else:
            found = _walk_up_for_marker(target_file)
            if found is not None and not is_plugin_root_path(found):
                return found

    if cwd_hint:
        if is_plugin_root_path(cwd_hint):
            saw_plugin_hint = True
        else:
            found = _walk_up_for_marker(cwd_hint)
            if found is not None and not is_plugin_root_path(found):
                return found

    for wp in workspace_paths or ():
        wp_str = str(wp or "").strip()
        if not wp_str:
            continue
        if is_plugin_root_path(wp_str):
            saw_plugin_hint = True
            continue
        found = _walk_up_for_marker(wp_str)
        if found is not None and not is_plugin_root_path(found):
            return found
        try:
            wp_path = Path(wp_str).expanduser().resolve()
            if wp_path.is_dir() and not is_plugin_root_path(wp_path):
                return wp_path
        except OSError:
            continue

    if cwd_hint and not is_plugin_root_path(cwd_hint):
        try:
            cwd_p = Path(cwd_hint).expanduser().resolve()
            if cwd_p.is_dir() and not is_plugin_root_path(cwd_p):
                return cwd_p
        except OSError:
            pass

    if saw_plugin_hint:
        return None

    cwd_res = Path.cwd().resolve()
    if is_plugin_root_path(cwd_res):
        return None
    return cwd_res


def resolve_workspace_root(
    target_file: str = "",
    cwd_hint: str = "",
    workspace_paths: Sequence[str] = (),
) -> Path:
    found = resolve_workspace_root_optional(
        target_file=target_file,
        cwd_hint=cwd_hint,
        workspace_paths=workspace_paths,
    )
    return found if found is not None else Path.cwd().resolve()


def _is_reparse_point(path: Path) -> bool:
    if path.is_symlink():
        return True
    is_junction = getattr(os.path, "isjunction", None)
    if is_junction is not None:
        return bool(is_junction(str(path)))
    return False


def _has_reparse_component(base: Path, candidate: Path) -> bool:
    if candidate.is_absolute():
        cur = Path(candidate.anchor)
        parts = candidate.parts[1:]
        allow_os_prefix = True
    else:
        cur = base
        parts = candidate.parts
        allow_os_prefix = False
    for part in parts:
        if not part or part == ".":
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        if _is_reparse_point(cur):
            if allow_os_prefix:
                try:
                    if base.is_relative_to(cur.resolve()):
                        continue
                except OSError:
                    return True
            return True
    return False


def _has_valid_git_objects_and_head(git_dir: Path) -> bool:
    head = git_dir / "HEAD"
    objects = git_dir / "objects"
    try:
        if _is_reparse_point(git_dir) or _is_reparse_point(head) or _is_reparse_point(objects):
            return False
        return head.is_file() and objects.is_dir()
    except OSError:
        return False


def _read_bounded_text(path: Path) -> Optional[str]:
    try:
        if _is_reparse_point(path) or not path.is_file():
            return None
        with open(path, "rb") as fh:
            raw = fh.read(_MAX_DOT_GIT_FILE_BYTES + 1)
        if len(raw) > _MAX_DOT_GIT_FILE_BYTES or b"\x00" in raw:
            return None
        return raw.decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError):
        return None


def _is_valid_submodule_gitdir(root: Path, gitdir: Path) -> bool:
    for parent in gitdir.parents:
        if parent.name == "modules" and parent.parent.name == ".git":
            super_git = parent.parent
            super_root = super_git.parent
            if not _has_valid_git_objects_and_head(super_git):
                continue
            try:
                if root.is_relative_to(super_root.resolve()) and _git_config_matches_worktree(root, gitdir):
                    return True
            except OSError:
                continue
    return False


def _git_config_matches_worktree(root: Path, gitdir: Path) -> bool:
    cfg_path = gitdir / "config"
    try:
        if _is_reparse_point(cfg_path) or not cfg_path.is_file():
            return False
        with open(cfg_path, "rb") as fh:
            raw = fh.read(65536)
        if b"\x00" in raw:
            return False
        text = raw.decode("utf-8", errors="replace")
    except OSError:
        return False
    root_key = _norm_path_key(root)
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue
        if "=" not in stripped:
            continue
        k, v = stripped.split("=", 1)
        if k.strip().lower() != "worktree":
            continue
        wt_raw = v.strip().strip('"').strip("'")
        if not wt_raw:
            continue
        try:
            wt_cand = Path(wt_raw)
            wt_abs = wt_cand if wt_cand.is_absolute() else (gitdir / wt_cand)
            if _has_reparse_component(gitdir, wt_cand) or _is_reparse_point(wt_abs):
                continue
            if _norm_path_key(wt_abs.resolve()) == root_key:
                return True
        except OSError:
            continue
    return False


def _has_reparse_conv_mesh_storage(common_dir: Path) -> bool:
    cm_dir = common_dir / "conv-mesh"
    targets = (
        cm_dir,
        cm_dir / "mesh.db",
        cm_dir / "mesh.db-wal",
        cm_dir / "mesh.db-shm",
        cm_dir / "mesh.db.mailbox_open",
        cm_dir / "hardware_profile.json",
    )
    try:
        if any(_is_reparse_point(t) for t in targets):
            return True
    except OSError:
        return True
    return False


def resolve_git_common_dir(repo_root: Path) -> GitWorkspaceInfo:
    import hashlib

    try:
        root = Path(repo_root).expanduser().resolve()
    except OSError:
        root = Path(repo_root)

    fallback_hash = hashlib.sha256(_norm_path_key(root).encode("utf-8")).hexdigest()
    fallback_db = (plugin_data_dir() / "workspaces" / fallback_hash[:16] / "mesh.db").resolve()

    dot_git = root / ".git"
    try:
        if _is_reparse_point(dot_git):
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="SYMLINK_DOT_GIT_REJECTED",
            )
    except OSError:
        return GitWorkspaceInfo(
            repo_root=root,
            is_git_repo=False,
            git_common_dir=None,
            worktree_id="main",
            repo_hash=fallback_hash,
            default_db_path=fallback_db,
            validation_error="DOT_GIT_STAT_ERROR",
        )

    if not dot_git.exists():
        found_root: Optional[Path] = None
        cur = root
        try:
            if _is_reparse_point(cur):
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="SYMLINK_DOT_GIT_REJECTED",
                )
        except OSError:
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="DOT_GIT_STAT_ERROR",
            )
        for _hop in range(32):
            parent = cur.parent
            if parent == cur:
                break
            cur = parent
            cand_git = cur / ".git"
            try:
                if _is_reparse_point(cur) or _is_reparse_point(cand_git):
                    return GitWorkspaceInfo(
                        repo_root=root,
                        is_git_repo=False,
                        git_common_dir=None,
                        worktree_id="main",
                        repo_hash=fallback_hash,
                        default_db_path=fallback_db,
                        validation_error="SYMLINK_DOT_GIT_REJECTED",
                    )
                if cand_git.exists():
                    found_root = cur
                    break
            except OSError:
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="DOT_GIT_STAT_ERROR",
                )
        if found_root is None:
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="NO_DOT_GIT",
            )
        root = found_root
        dot_git = root / ".git"
        fallback_hash = hashlib.sha256(_norm_path_key(root).encode("utf-8")).hexdigest()
        fallback_db = (plugin_data_dir() / "workspaces" / fallback_hash[:16] / "mesh.db").resolve()

    if dot_git.is_dir():
        if not _has_valid_git_objects_and_head(dot_git):
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="INVALID_GIT_DIR",
            )
        common_dir = dot_git.resolve()
        if _has_reparse_conv_mesh_storage(common_dir):
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="REPARSE_CONV_MESH_DIR_REJECTED",
            )
        repo_hash = hashlib.sha256(_norm_path_key(common_dir).encode("utf-8")).hexdigest()
        return GitWorkspaceInfo(
            repo_root=root,
            is_git_repo=True,
            git_common_dir=common_dir,
            worktree_id="main",
            repo_hash=repo_hash,
            default_db_path=(common_dir / "conv-mesh" / "mesh.db").resolve(),
        )

    if dot_git.is_file():
        ptr_text = _read_bounded_text(dot_git)
        if not ptr_text:
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="INVALID_DOT_GIT_FILE",
            )
        lines = [ln.strip() for ln in ptr_text.splitlines() if ln.strip()]
        if not lines or not lines[0].lower().startswith("gitdir:"):
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="MISSING_GITDIR_PREFIX",
            )
        raw_gitdir = lines[0][len("gitdir:") :].strip()
        if not raw_gitdir:
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="EMPTY_GITDIR",
            )
        try:
            gd_cand = Path(raw_gitdir)
            gd_raw = gd_cand if gd_cand.is_absolute() else (root / gd_cand)
            if _has_reparse_component(root, gd_cand) or _is_reparse_point(gd_raw):
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="REPARSE_GITDIR_REJECTED",
                )
            gitdir = gd_raw.resolve()
        except OSError:
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="GITDIR_RESOLVE_ERROR",
            )

        try:
            if (
                _is_reparse_point(gitdir)
                or not gitdir.is_dir()
                or _is_reparse_point(gitdir / "HEAD")
                or not (gitdir / "HEAD").is_file()
            ):
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="INVALID_LINKED_GITDIR",
                )
        except OSError:
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="GITDIR_STAT_ERROR",
            )

        commondir_file = gitdir / "commondir"
        try:
            if _is_reparse_point(commondir_file):
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="SYMLINK_COMMONDIR_REJECTED",
                )
        except OSError:
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="COMMONDIR_STAT_ERROR",
            )

        if commondir_file.exists():
            c_text = _read_bounded_text(commondir_file)
            if not c_text or not c_text.strip():
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="EMPTY_COMMONDIR",
                )
            raw_common = c_text.splitlines()[0].strip()
            try:
                c_cand = Path(raw_common)
                c_raw = c_cand if c_cand.is_absolute() else (gitdir / c_cand)
                if _has_reparse_component(gitdir, c_cand) or _is_reparse_point(c_raw):
                    return GitWorkspaceInfo(
                        repo_root=root,
                        is_git_repo=False,
                        git_common_dir=None,
                        worktree_id="main",
                        repo_hash=fallback_hash,
                        default_db_path=fallback_db,
                        validation_error="REPARSE_COMMONDIR_TARGET_REJECTED",
                    )
                common_dir = c_raw.resolve()
            except OSError:
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="COMMONDIR_RESOLVE_ERROR",
                )
            if not _has_valid_git_objects_and_head(common_dir):
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="INVALID_COMMONDIR_TARGET",
                )
            try:
                gitdir.relative_to(common_dir)
            except ValueError:
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="GITDIR_TRAVERSAL_REJECTED",
                )
            back_ptr_file = gitdir / "gitdir"
            back_text = _read_bounded_text(back_ptr_file)
            if not back_text:
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="UNVERIFIED_EXTERNAL_GITDIR",
                )
            back_lines = [ln.strip() for ln in back_text.splitlines() if ln.strip()]
            back_raw = back_lines[0] if back_lines else ""
            if not back_raw:
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="UNVERIFIED_EXTERNAL_GITDIR",
                )
            try:
                back_cand = Path(back_raw)
                back_abs = back_cand if back_cand.is_absolute() else (gitdir / back_cand)
                if _has_reparse_component(gitdir, back_cand) or _is_reparse_point(back_abs):
                    return GitWorkspaceInfo(
                        repo_root=root,
                        is_git_repo=False,
                        git_common_dir=None,
                        worktree_id="main",
                        repo_hash=fallback_hash,
                        default_db_path=fallback_db,
                        validation_error="UNVERIFIED_EXTERNAL_GITDIR",
                    )
                back_resolved = back_abs.resolve()
                expected_dot_git = (root / ".git").resolve()
                if _norm_path_key(back_resolved) != _norm_path_key(expected_dot_git):
                    return GitWorkspaceInfo(
                        repo_root=root,
                        is_git_repo=False,
                        git_common_dir=None,
                        worktree_id="main",
                        repo_hash=fallback_hash,
                        default_db_path=fallback_db,
                        validation_error="UNVERIFIED_EXTERNAL_GITDIR",
                    )
            except OSError:
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="UNVERIFIED_EXTERNAL_GITDIR",
                )
        else:
            if not _has_valid_git_objects_and_head(gitdir):
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="MISSING_COMMONDIR_AND_OBJECTS",
                )
            contained_in_root = False
            try:
                contained_in_root = gitdir.is_relative_to(root)
            except OSError:
                contained_in_root = False
            if not contained_in_root:
                if not (_is_valid_submodule_gitdir(root, gitdir) or _git_config_matches_worktree(root, gitdir)):
                    return GitWorkspaceInfo(
                        repo_root=root,
                        is_git_repo=False,
                        git_common_dir=None,
                        worktree_id="main",
                        repo_hash=fallback_hash,
                        default_db_path=fallback_db,
                        validation_error="UNVERIFIED_EXTERNAL_GITDIR",
                    )
            elif ".." in Path(raw_gitdir).parts:
                return GitWorkspaceInfo(
                    repo_root=root,
                    is_git_repo=False,
                    git_common_dir=None,
                    worktree_id="main",
                    repo_hash=fallback_hash,
                    default_db_path=fallback_db,
                    validation_error="GITDIR_TRAVERSAL_REJECTED",
                )
            common_dir = gitdir.resolve()

        if _has_reparse_conv_mesh_storage(common_dir):
            return GitWorkspaceInfo(
                repo_root=root,
                is_git_repo=False,
                git_common_dir=None,
                worktree_id="main",
                repo_hash=fallback_hash,
                default_db_path=fallback_db,
                validation_error="REPARSE_CONV_MESH_DIR_REJECTED",
            )
        wt_hash = hashlib.sha256(_norm_path_key(root).encode("utf-8")).hexdigest()[:12]
        repo_hash = hashlib.sha256(_norm_path_key(common_dir).encode("utf-8")).hexdigest()
        return GitWorkspaceInfo(
            repo_root=root,
            is_git_repo=True,
            git_common_dir=common_dir,
            worktree_id=f"wt:{wt_hash}",
            repo_hash=repo_hash,
            default_db_path=(common_dir / "conv-mesh" / "mesh.db").resolve(),
        )

    return GitWorkspaceInfo(
        repo_root=root,
        is_git_repo=False,
        git_common_dir=None,
        worktree_id="main",
        repo_hash=fallback_hash,
        default_db_path=fallback_db,
        validation_error="UNSUPPORTED_DOT_GIT_TYPE",
    )


def ensure_git_info_exclude(git_common_dir: Optional[Path]) -> bool:
    if git_common_dir is None:
        return False
    if not _has_valid_git_objects_and_head(git_common_dir):
        return False
    info_dir = git_common_dir / "info"
    exclude_file = info_dir / "exclude"
    try:
        if _is_reparse_point(info_dir) or _is_reparse_point(exclude_file):
            return False
        info_dir.mkdir(parents=True, exist_ok=True)
        existing = ""
        if exclude_file.is_file():
            existing = exclude_file.read_text(encoding="utf-8", errors="replace")
        lines = {ln.strip() for ln in existing.splitlines()}
        if "conv-mesh/" in lines or "conv-mesh" in lines:
            return True
        prefix = "" if (not existing or existing.endswith("\n")) else "\n"
        with open(exclude_file, "a", encoding="utf-8", newline="\n") as fh:
            fh.write(f"{prefix}conv-mesh/\n")
        return True
    except OSError:
        return False


def _is_conv_mesh_storage_writable(git_common_dir: Path) -> bool:
    if _is_reparse_point(git_common_dir) or _has_reparse_conv_mesh_storage(git_common_dir):
        return False
    cm_dir = git_common_dir / "conv-mesh"
    probe_suffix = f"{os.getpid()}_{os.urandom(4).hex()}"
    if cm_dir.exists():
        if not cm_dir.is_dir():
            return False
        if sys.platform != "win32" and not os.access(str(cm_dir), os.W_OK | os.X_OK):
            return False
        mesh_db = cm_dir / "mesh.db"
        try:
            if mesh_db.exists():
                if not mesh_db.is_file() or not os.access(str(mesh_db), os.W_OK):
                    return False
        except OSError:
            return False
        probe_file = cm_dir / f".cm_wprobe_{probe_suffix}.tmp"
        fd: Optional[int] = None
        try:
            fd = os.open(str(probe_file), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            os.close(fd)
            fd = None
            return True
        except OSError:
            return False
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass
            try:
                if probe_file.exists():
                    probe_file.unlink()
            except OSError:
                pass
    if not git_common_dir.is_dir():
        return False
    if sys.platform != "win32" and not os.access(str(git_common_dir), os.W_OK | os.X_OK):
        return False
    probe_dir = git_common_dir / f".cm_dprobe_{probe_suffix}"
    try:
        probe_dir.mkdir(parents=False, exist_ok=False)
        return True
    except OSError:
        return False
    finally:
        try:
            if probe_dir.is_dir():
                probe_dir.rmdir()
        except OSError:
            pass


def resolve_db_path(
    project_root: Optional[Path | str] = None,
    *,
    db_path: Optional[Path | str] = None,
    config: object = None,
    ensure_exclude: bool = False,
) -> Path:
    if db_path is not None:
        return Path(db_path).expanduser().resolve()
    env_db = os.environ.get("CONV_MESH_DB_PATH", "").strip()
    if env_db:
        return Path(env_db).expanduser().resolve()
    if config is not None and bool(getattr(config, "trusted", False)):
        cfg_db = str(getattr(config, "db_path", "") or "").strip()
        if cfg_db:
            return Path(cfg_db).expanduser().resolve()
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    info = resolve_git_common_dir(eff_root)
    if info.is_git_repo and info.git_common_dir is not None:
        if not _is_conv_mesh_storage_writable(info.git_common_dir):
            return (plugin_data_dir() / "workspaces" / info.repo_hash[:16] / "mesh.db").resolve()
        if ensure_exclude:
            ensure_git_info_exclude(info.git_common_dir)
    return info.default_db_path


def resolve_worktree_base(
    project_root: Optional[Path | str] = None,
    worktree_root: Optional[Path | str] = None,
    *,
    config: object = None,
) -> Path:
    if worktree_root is not None:
        return Path(worktree_root).expanduser().resolve()
    env_wt = os.environ.get("CONV_MESH_WORKTREE_ROOT", "").strip()
    if env_wt:
        return Path(env_wt).expanduser().resolve()
    if config is not None and bool(getattr(config, "trusted", False)):
        cfg_wt = str(getattr(config, "worktree_root", "") or "").strip()
        if cfg_wt:
            return Path(cfg_wt).expanduser().resolve()
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    info = resolve_git_common_dir(eff_root)
    return (plugin_data_dir() / "worktrees" / info.repo_hash[:16]).resolve()


class HealthCheckResult:
    __slots__ = (
        "clean",
        "state",
        "vram_delta_mb",
        "ram_avail_mb",
        "isolation_viol",
        "reason",
        "checked_ns",
    )

    def __init__(
        self,
        clean: bool,
        state: str,
        vram_delta_mb: float,
        ram_avail_mb: float,
        isolation_viol: int,
        reason: str,
        checked_ns: int,
    ) -> None:
        self.clean = bool(clean)
        self.state = str(state)
        self.vram_delta_mb = float(vram_delta_mb)
        self.ram_avail_mb = float(ram_avail_mb)
        self.isolation_viol = int(isolation_viol)
        self.reason = str(reason)
        self.checked_ns = int(checked_ns)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "clean": self.clean,
            "state": self.state,
            "vram_delta_mb": self.vram_delta_mb,
            "ram_avail_mb": self.ram_avail_mb,
            "isolation_viol": self.isolation_viol,
            "reason": self.reason,
            "checked_ns": self.checked_ns,
        }

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, HealthCheckResult):
            return NotImplemented
        return all(getattr(self, k) == getattr(other, k) for k in self.__slots__)

    def __repr__(self) -> str:
        fields = ", ".join(f"{k}={getattr(self, k)!r}" for k in self.__slots__)
        return f"HealthCheckResult({fields})"


class HookContext:
    __slots__ = (
        "hook_event",
        "tool_name",
        "tool_args",
        "conversation_id",
        "workspace_root",
        "target_files",
        "command",
        "raw_payload",
        "config",
        "backend",
        "git_info",
        "extra",
    )

    def __init__(
        self,
        hook_event: str,
        tool_name: str,
        tool_args: Dict[str, Any],
        conversation_id: str,
        workspace_root: Path,
        target_files: Optional[List[str]] = None,
        command: str = "",
        raw_payload: Optional[Dict[str, Any]] = None,
        config: Any = None,
        backend: Any = None,
        git_info: Any = None,
        extra: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.hook_event = hook_event
        self.tool_name = tool_name
        self.tool_args = tool_args
        self.conversation_id = conversation_id
        self.workspace_root = workspace_root
        self.target_files = list(target_files) if target_files is not None else []
        self.command = command
        self.raw_payload = dict(raw_payload) if raw_payload is not None else {}
        self.config = config
        self.backend = backend
        self.git_info = git_info
        self.extra = dict(extra) if extra is not None else {}

    def to_dict(self) -> Dict[str, Any]:
        return {k: getattr(self, k) for k in self.__slots__}

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, HookContext):
            return NotImplemented
        return all(getattr(self, k) == getattr(other, k) for k in self.__slots__)

    def __repr__(self) -> str:
        fields = ", ".join(f"{k}={getattr(self, k)!r}" for k in self.__slots__)
        return f"HookContext({fields})"


def compute_file_sha256(path: Optional[Path]) -> str:
    if path is None:
        return ""
    try:
        if not path.is_file():
            return ""
        import hashlib

        h = hashlib.sha256()
        with open(path, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return ""


def resolve_disk_target(
    raw_path: str | Path,
    rel_path: str,
    project_root: Path,
    *,
    enforce_root: bool = False,
) -> Optional[Path]:
    root_res = Path(project_root).resolve()
    p = Path(raw_path)
    if p.is_absolute():
        cand = p
    else:
        direct = root_res / p
        cand = direct if direct.exists() else (root_res / rel_path)
    if enforce_root:
        try:
            res = cand.resolve()
            if not res.is_relative_to(root_res):
                return None
            return res
        except OSError:
            return None
    return cand


def _sec_to_ns_exact(val: float, *, ceil: bool = False) -> int:
    if math.isfinite(val) and val.is_integer():
        return int(val) * 1_000_000_000
    from decimal import Decimal, InvalidOperation, ROUND_CEILING, ROUND_FLOOR

    try:
        d = Decimal(str(val)) * Decimal(1_000_000_000)
        return int(d.to_integral_value(rounding=ROUND_CEILING if ceil else ROUND_FLOOR))
    except (InvalidOperation, ValueError):
        return int(math.ceil(val * 1_000_000_000)) if ceil else int(val * 1_000_000_000)


def _parse_nonneg_finite_sec(raw: Any, label: str) -> Tuple[bool, float, str]:
    if isinstance(raw, bool):
        return False, 0.0, f"INVALID_{label}: boolean {label.lower()} is not allowed"
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return False, 0.0, f"INVALID_{label}: non-numeric {label.lower()}={raw!r}"
    if not math.isfinite(val) or val < 0.0:
        return False, 0.0, f"INVALID_{label}: {label.lower()}={raw!r} must be finite >= 0"
    return True, val, ""


def _validate_ttl_ns(
    ttl_sec: Any,
    *,
    max_clock_skew_sec: Any = 0.0,
    min_ttl_sec: Any = 0.0,
) -> Tuple[bool, int, str]:
    if isinstance(ttl_sec, bool):
        return False, 0, "INVALID_TTL: boolean ttl_sec is not allowed"
    try:
        val = float(ttl_sec)
    except (TypeError, ValueError):
        return False, 0, f"INVALID_TTL: non-numeric ttl_sec={ttl_sec!r}"
    if not math.isfinite(val) or val <= 0.0 or val > MAX_TTL_SEC:
        return False, 0, f"INVALID_TTL: ttl_sec={ttl_sec!r} must be finite and in (0, {MAX_TTL_SEC}]"
    raw_ns = _sec_to_ns_exact(val, ceil=False)
    if raw_ns < 1:
        return False, 0, f"INVALID_TTL: sub-nanosecond ttl_sec={ttl_sec!r} quantizes below 1 ns"
    ok_sk, skew_s, err_sk = _parse_nonneg_finite_sec(max_clock_skew_sec, "CLOCK_SKEW")
    if not ok_sk:
        return False, 0, err_sk
    skew_ns = _sec_to_ns_exact(skew_s, ceil=True) if skew_s > 0.0 else 0
    if skew_ns > 0 and raw_ns <= 2 * skew_ns:
        return (
            False,
            0,
            f"TTL_BELOW_CLOCK_SKEW_FLOOR: ttl_ns={raw_ns} must strictly exceed 2*delta_clk={2 * skew_ns}",
        )
    ok_mn, min_s, err_mn = _parse_nonneg_finite_sec(min_ttl_sec, "MIN_TTL")
    if not ok_mn or min_s > MAX_TTL_SEC:
        return False, 0, (err_mn or f"INVALID_MIN_TTL: min_ttl_sec={min_ttl_sec!r} exceeds MAX_TTL_SEC")
    if min_s > 0.0:
        min_ns = _sec_to_ns_exact(min_s, ceil=True)
        if raw_ns < min_ns:
            return False, 0, f"TTL_BELOW_MIN_FLOOR: ttl_ns={raw_ns} < min_ttl_ns={min_ns}"
    return True, raw_ns, ""
