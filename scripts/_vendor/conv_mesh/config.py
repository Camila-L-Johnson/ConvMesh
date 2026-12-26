"""Two-tier trust-bounded configuration loader for conv_mesh."""

from __future__ import annotations

import math
import os
import re
import secrets
import sys
import threading
from pathlib import Path

TYPE_CHECKING = False
if TYPE_CHECKING:
    from typing import Any, Dict, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from conv_mesh.paths import DEFAULT_MANIFEST_NAMES, plugin_data_dir

DEFAULT_MANIFESTS: FrozenSet[str] = DEFAULT_MANIFEST_NAMES

_SLOT_NAME_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_NODE_ID_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
_PROVIDER_SPEC_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")
_MAX_GLOB_LEN = 128
_MAX_GLOB_STARS = 4

_CONFIG_CACHE_LOCK = threading.Lock()
_CONFIG_CACHE: Dict[Tuple[Any, ...], "ConvMeshConfig"] = {}


class CommandRule:
    __slots__ = ("slot", "ttl_sec", "mode", "command_names", "script_stems", "arg_globs", "manifests")

    def __init__(
        self,
        slot: str,
        ttl_sec: float = 180.0,
        mode: str = "EXCLUSIVE",
        command_names: Tuple[str, ...] = (),
        script_stems: Tuple[str, ...] = (),
        arg_globs: Tuple[str, ...] = (),
        manifests: Tuple[str, ...] = (),
    ) -> None:
        self.slot = slot
        self.ttl_sec = ttl_sec
        self.mode = mode
        self.command_names = tuple(command_names)
        self.script_stems = tuple(script_stems)
        self.arg_globs = tuple(arg_globs)
        self.manifests = tuple(manifests)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "slot": self.slot,
            "ttl_sec": self.ttl_sec,
            "mode": self.mode,
            "command_names": self.command_names,
            "script_stems": self.script_stems,
            "arg_globs": self.arg_globs,
            "manifests": self.manifests,
        }

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, CommandRule):
            return NotImplemented
        return (
            self.slot == other.slot
            and self.ttl_sec == other.ttl_sec
            and self.mode == other.mode
            and self.command_names == other.command_names
            and self.script_stems == other.script_stems
            and self.arg_globs == other.arg_globs
            and self.manifests == other.manifests
        )

    def __repr__(self) -> str:
        return (
            f"CommandRule(slot={self.slot!r}, ttl_sec={self.ttl_sec!r}, mode={self.mode!r}, "
            f"command_names={self.command_names!r}, script_stems={self.script_stems!r}, "
            f"arg_globs={self.arg_globs!r}, manifests={self.manifests!r})"
        )


class TrustRecord:
    __slots__ = (
        "repo_path",
        "config_sha256",
        "trusted_at_utc",
        "db_path",
        "worktree_root",
        "transport_backend",
        "nats_url",
        "verify_commands",
        "health_provider",
        "policy_provider",
        "posttool_provider",
        "verifier_provider",
    )

    def __init__(
        self,
        repo_path: str,
        config_sha256: str = "",
        trusted_at_utc: str = "",
        db_path: str = "",
        worktree_root: str = "",
        transport_backend: str = "",
        nats_url: str = "",
        verify_commands: Tuple[Tuple[str, ...], ...] = (),
        health_provider: str = "",
        policy_provider: str = "",
        posttool_provider: str = "",
        verifier_provider: str = "",
    ) -> None:
        self.repo_path = repo_path
        self.config_sha256 = config_sha256
        self.trusted_at_utc = trusted_at_utc
        self.db_path = db_path
        self.worktree_root = worktree_root
        self.transport_backend = transport_backend
        self.nats_url = nats_url
        self.verify_commands = tuple(verify_commands)
        self.health_provider = health_provider
        self.policy_provider = policy_provider
        self.posttool_provider = posttool_provider
        self.verifier_provider = verifier_provider

    def to_dict(self) -> Dict[str, Any]:
        return {k: getattr(self, k) for k in self.__slots__}

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, TrustRecord):
            return NotImplemented
        return all(getattr(self, k) == getattr(other, k) for k in self.__slots__)

    def __repr__(self) -> str:
        fields = ", ".join(f"{k}={getattr(self, k)!r}" for k in self.__slots__)
        return f"TrustRecord({fields})"


class ConvMeshConfig:
    __slots__ = (
        "schema_version",
        "node_id",
        "slot_policy",
        "declared_slots",
        "default_ttl_sec",
        "hook_default_ttl_sec",
        "hierarchies",
        "child_to_parent",
        "health_gated_slots",
        "replace_default_manifests",
        "manifest_ttl_sec",
        "extra_manifests",
        "effective_manifests",
        "hooks_strict",
        "advisory_file_ttl_sec",
        "release_prior_advisory_on_next_edit",
        "auto_release_advisory_on_posttool",
        "symbol_advisory",
        "metrics_profile",
        "metrics_latency_ring_size",
        "metrics_top_hotspots",
        "command_rules",
        "base_branch",
        "merge_timeout_sec",
        "verify_timeout_sec",
        "trusted",
        "config_path",
        "config_sha256",
        "db_path",
        "table_prefix",
        "worktree_root",
        "transport_backend",
        "nats_url",
        "verify_commands",
        "health_provider",
        "policy_provider",
        "posttool_provider",
        "verifier_provider",
        "untrusted_ignored_keys",
        "max_clock_skew_sec",
        "min_ttl_sec",
    )

    def __init__(
        self,
        schema_version: int = 1,
        node_id: str = "",
        slot_policy: str = "open",
        declared_slots: FrozenSet[str] = frozenset(),
        default_ttl_sec: float = 20.0,
        hook_default_ttl_sec: float = 180.0,
        hierarchies: Optional[Dict[str, Tuple[str, ...]]] = None,
        child_to_parent: Optional[Dict[str, str]] = None,
        health_gated_slots: FrozenSet[str] = frozenset(),
        replace_default_manifests: bool = False,
        manifest_ttl_sec: float = 120.0,
        extra_manifests: Tuple[str, ...] = (),
        effective_manifests: FrozenSet[str] = DEFAULT_MANIFESTS,
        hooks_strict: bool = True,
        advisory_file_ttl_sec: float = 45.0,
        release_prior_advisory_on_next_edit: bool = True,
        auto_release_advisory_on_posttool: bool = False,
        symbol_advisory: bool = False,
        metrics_profile: str = "minimal",
        metrics_latency_ring_size: int = 256,
        metrics_top_hotspots: int = 10,
        command_rules: Tuple[CommandRule, ...] = (),
        base_branch: str = "main",
        merge_timeout_sec: float = 120.0,
        verify_timeout_sec: float = 300.0,
        trusted: bool = False,
        config_path: str = "",
        config_sha256: str = "",
        db_path: str = "",
        table_prefix: str = "mesh_",
        worktree_root: str = "",
        transport_backend: str = "sqlite",
        nats_url: str = "",
        verify_commands: Tuple[Tuple[str, ...], ...] = (),
        health_provider: str = "",
        policy_provider: str = "",
        posttool_provider: str = "",
        verifier_provider: str = "",
        untrusted_ignored_keys: Tuple[str, ...] = (),
        max_clock_skew_sec: float = 0.0,
        min_ttl_sec: float = 0.0,
    ) -> None:
        self.schema_version = schema_version
        self.node_id = node_id
        self.slot_policy = slot_policy
        self.declared_slots = declared_slots
        self.default_ttl_sec = default_ttl_sec
        self.hook_default_ttl_sec = hook_default_ttl_sec
        self.hierarchies = dict(hierarchies) if hierarchies is not None else {}
        self.child_to_parent = dict(child_to_parent) if child_to_parent is not None else {}
        self.health_gated_slots = health_gated_slots
        self.replace_default_manifests = replace_default_manifests
        self.manifest_ttl_sec = manifest_ttl_sec
        self.extra_manifests = tuple(extra_manifests)
        self.effective_manifests = effective_manifests
        self.hooks_strict = hooks_strict
        self.advisory_file_ttl_sec = advisory_file_ttl_sec
        self.release_prior_advisory_on_next_edit = release_prior_advisory_on_next_edit
        self.auto_release_advisory_on_posttool = auto_release_advisory_on_posttool
        self.symbol_advisory = bool(symbol_advisory)
        self.metrics_profile = str(metrics_profile or "minimal").strip().lower()
        self.metrics_latency_ring_size = max(16, min(2048, int(metrics_latency_ring_size or 256)))
        self.metrics_top_hotspots = max(1, min(50, int(metrics_top_hotspots or 10)))
        self.command_rules = tuple(command_rules)
        self.base_branch = base_branch
        self.merge_timeout_sec = merge_timeout_sec
        self.verify_timeout_sec = verify_timeout_sec
        self.trusted = trusted
        self.config_path = config_path
        self.config_sha256 = config_sha256
        self.db_path = db_path
        self.table_prefix = table_prefix
        self.worktree_root = worktree_root
        self.transport_backend = transport_backend
        self.nats_url = nats_url
        self.verify_commands = tuple(verify_commands)
        self.health_provider = health_provider
        self.policy_provider = policy_provider
        self.posttool_provider = posttool_provider
        self.verifier_provider = verifier_provider
        self.untrusted_ignored_keys = tuple(untrusted_ignored_keys)
        for _cfg_name, _cfg_raw in (
            ("max_clock_skew_sec", max_clock_skew_sec),
            ("min_ttl_sec", min_ttl_sec),
        ):
            if isinstance(_cfg_raw, bool):
                raise ValueError(f"{_cfg_name} must be a finite non-negative float; got bool {_cfg_raw!r}")
            try:
                _cfg_val = float(_cfg_raw)
            except (TypeError, ValueError) as exc:
                raise ValueError(f"{_cfg_name} must be a finite non-negative float; got {_cfg_raw!r}") from exc
            if not math.isfinite(_cfg_val) or _cfg_val < 0.0:
                raise ValueError(f"{_cfg_name} must be finite >= 0.0; got {_cfg_raw!r}")
            setattr(self, _cfg_name, _cfg_val)

    def to_dict(self) -> Dict[str, Any]:
        return {k: getattr(self, k) for k in self.__slots__}

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, ConvMeshConfig):
            return NotImplemented
        return all(getattr(self, k) == getattr(other, k) for k in self.__slots__)

    def __repr__(self) -> str:
        fields = ", ".join(f"{k}={getattr(self, k)!r}" for k in self.__slots__)
        return f"ConvMeshConfig({fields})"


def canonical_repo_key(repo_root: Path | str) -> str:
    posix = Path(repo_root).expanduser().resolve().as_posix()
    return posix.lower() if sys.platform == "win32" else posix


def compute_config_sha256(config_path: Path) -> str:
    if not config_path.is_file():
        return ""
    import hashlib

    h = hashlib.sha256()
    with open(config_path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _trusted_repos_path(data_dir: Optional[Path | str] = None) -> Path:
    base = Path(data_dir).expanduser().resolve() if data_dir is not None else plugin_data_dir()
    return (base / "trusted_repos.toml").resolve()


def _toml_escape(text: str) -> str:
    return (
        str(text)
        .replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
        .replace("\r", "\\r")
        .replace("\t", "\\t")
    )


def _format_toml_str_list(items: Sequence[str]) -> str:
    return "[" + ", ".join(f'"{_toml_escape(x)}"' for x in items) + "]"


def _format_toml_cmd_list(cmds: Sequence[Sequence[str]]) -> str:
    inner = ", ".join(_format_toml_str_list(list(cmd)) for cmd in cmds)
    return "[" + inner + "]"


def _parse_verify_commands(raw: Any) -> Tuple[Tuple[str, ...], ...]:
    if not isinstance(raw, list):
        return ()
    out: List[Tuple[str, ...]] = []
    for item in raw:
        if not isinstance(item, (list, tuple)) or not item:
            continue
        argv = tuple(str(arg) for arg in item if str(arg).strip())
        if argv:
            out.append(argv)
    return tuple(out)


def _parse_provider_spec(raw: Any) -> str:
    val = str(raw or "").strip()
    if not val:
        return ""
    if not _PROVIDER_SPEC_RE.match(val):
        return ""
    return val


def load_trusted_repos(data_dir: Optional[Path | str] = None) -> Dict[str, TrustRecord]:
    path = _trusted_repos_path(data_dir)
    if not path.is_file():
        return {}
    import tomllib

    try:
        raw_bytes = path.read_bytes()
        parsed = tomllib.loads(raw_bytes.decode("utf-8"))
    except Exception:
        return {}
    repos_sec = parsed.get("repos")
    if not isinstance(repos_sec, dict):
        return {}
    out: Dict[str, TrustRecord] = {}
    for raw_key, entry in repos_sec.items():
        if not isinstance(entry, dict):
            continue
        key = canonical_repo_key(str(entry.get("repo_path") or raw_key))
        out[key] = TrustRecord(
            repo_path=key,
            config_sha256=str(entry.get("config_sha256") or "").strip().lower(),
            trusted_at_utc=str(entry.get("trusted_at_utc") or "").strip(),
            db_path=str(entry.get("db_path") or "").strip(),
            worktree_root=str(entry.get("worktree_root") or "").strip(),
            transport_backend=str(entry.get("transport_backend") or "").strip().lower(),
            nats_url=str(entry.get("nats_url") or "").strip(),
            verify_commands=_parse_verify_commands(entry.get("verify_commands")),
            health_provider=_parse_provider_spec(entry.get("health_provider")),
            policy_provider=_parse_provider_spec(entry.get("policy_provider")),
            posttool_provider=_parse_provider_spec(entry.get("posttool_provider")),
            verifier_provider=_parse_provider_spec(entry.get("verifier_provider")),
        )
    return out


def save_trusted_repos(
    records: Mapping[str, TrustRecord],
    data_dir: Optional[Path | str] = None,
) -> Path:
    path = _trusted_repos_path(data_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    lines: List[str] = ["schema_version = 1", ""]
    for key in sorted(records.keys()):
        rec = records[key]
        lines.append(f'[repos."{_toml_escape(key)}"]')
        lines.append(f'repo_path = "{_toml_escape(rec.repo_path)}"')
        lines.append(f'config_sha256 = "{_toml_escape(rec.config_sha256)}"')
        if rec.trusted_at_utc:
            lines.append(f'trusted_at_utc = "{_toml_escape(rec.trusted_at_utc)}"')
        if rec.db_path:
            lines.append(f'db_path = "{_toml_escape(rec.db_path)}"')
        if rec.worktree_root:
            lines.append(f'worktree_root = "{_toml_escape(rec.worktree_root)}"')
        if rec.transport_backend:
            lines.append(f'transport_backend = "{_toml_escape(rec.transport_backend)}"')
        if rec.nats_url:
            lines.append(f'nats_url = "{_toml_escape(rec.nats_url)}"')
        if rec.verify_commands:
            lines.append(f"verify_commands = {_format_toml_cmd_list(rec.verify_commands)}")
        if rec.health_provider:
            lines.append(f'health_provider = "{_toml_escape(rec.health_provider)}"')
        if rec.policy_provider:
            lines.append(f'policy_provider = "{_toml_escape(rec.policy_provider)}"')
        if rec.posttool_provider:
            lines.append(f'posttool_provider = "{_toml_escape(rec.posttool_provider)}"')
        if rec.verifier_provider:
            lines.append(f'verifier_provider = "{_toml_escape(rec.verifier_provider)}"')
        lines.append("")

    content = "\n".join(lines).encode("utf-8")
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp")
    with open(tmp_path, "wb") as fh:
        fh.write(content)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)
    clear_config_cache()
    return path


def add_trusted_repo(
    repo_root: Path | str,
    *,
    data_dir: Optional[Path | str] = None,
    db_path: str = "",
    worktree_root: str = "",
    transport_backend: str = "",
    nats_url: str = "",
    verify_commands: Sequence[Sequence[str]] = (),
    health_provider: str = "",
    policy_provider: str = "",
    posttool_provider: str = "",
    verifier_provider: str = "",
) -> TrustRecord:
    from datetime import datetime, timezone

    root = Path(repo_root).expanduser().resolve()
    key = canonical_repo_key(root)
    cfg_sha = compute_config_sha256(root / ".conv_mesh.toml")
    records = load_trusted_repos(data_dir)
    rec = TrustRecord(
        repo_path=key,
        config_sha256=cfg_sha,
        trusted_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        db_path=str(db_path or "").strip(),
        worktree_root=str(worktree_root or "").strip(),
        transport_backend=str(transport_backend or "").strip().lower(),
        nats_url=str(nats_url or "").strip(),
        verify_commands=tuple(tuple(str(a) for a in cmd if str(a).strip()) for cmd in verify_commands if cmd),
        health_provider=_parse_provider_spec(health_provider),
        policy_provider=_parse_provider_spec(policy_provider),
        posttool_provider=_parse_provider_spec(posttool_provider),
        verifier_provider=_parse_provider_spec(verifier_provider),
    )
    records[key] = rec
    save_trusted_repos(records, data_dir)
    return rec


def remove_trusted_repo(
    repo_root: Path | str,
    *,
    data_dir: Optional[Path | str] = None,
) -> bool:
    key = canonical_repo_key(repo_root)
    records = load_trusted_repos(data_dir)
    if key not in records:
        return False
    records.pop(key, None)
    save_trusted_repos(records, data_dir)
    return True


def validate_slot_hierarchies(
    raw_hierarchies: Mapping[str, Sequence[str]],
) -> Tuple[Dict[str, Tuple[str, ...]], Dict[str, str]]:
    """Validate [slots.hierarchies] as a strict depth-1 disjoint forest."""
    from collections.abc import Mapping as _Mapping

    if not isinstance(raw_hierarchies, _Mapping):
        raise ValueError("CONFIG_HIERARCHY_INVALID: hierarchies must be a mapping")
    if not raw_hierarchies:
        return {}, {}

    parent_to_children: Dict[str, Tuple[str, ...]] = {}
    child_to_parent: Dict[str, str] = {}
    all_parents: set[str] = set()

    for raw_p in raw_hierarchies.keys():
        if not isinstance(raw_p, str):
            raise ValueError(f"CONFIG_HIERARCHY_INVALID: invalid parent slot name {raw_p!r}")
        p = raw_p.strip().lower()
        if not p or not _SLOT_NAME_RE.match(p):
            raise ValueError(f"CONFIG_HIERARCHY_INVALID: invalid parent slot name {raw_p!r}")
        if p in all_parents:
            raise ValueError(f"CONFIG_HIERARCHY_INVALID: duplicate parent slot {p!r}")
        all_parents.add(p)

    for raw_p, raw_children in raw_hierarchies.items():
        p = raw_p.strip().lower()
        if not isinstance(raw_children, (list, tuple)):
            raise ValueError(f"CONFIG_HIERARCHY_INVALID: children for {p!r} must be a list")
        clean_children: List[str] = []
        seen_local: set[str] = set()
        for raw_c in raw_children:
            if not isinstance(raw_c, str):
                raise ValueError(f"CONFIG_HIERARCHY_INVALID: invalid child slot name {raw_c!r} under {p!r}")
            c = raw_c.strip().lower()
            if not c or not _SLOT_NAME_RE.match(c):
                raise ValueError(f"CONFIG_HIERARCHY_INVALID: invalid child slot name {raw_c!r} under {p!r}")
            if c == p:
                raise ValueError(f"CONFIG_HIERARCHY_INVALID: self-loop on slot {p!r}")
            if c in all_parents:
                raise ValueError(f"CONFIG_HIERARCHY_INVALID: depth >= 2 or cycle via parent/child {c!r}")
            if c in child_to_parent and child_to_parent[c] != p:
                raise ValueError(
                    f"CONFIG_HIERARCHY_INVALID: multi-parent overlap on child {c!r} "
                    f"({child_to_parent[c]!r} and {p!r})"
                )
            if c not in seen_local:
                seen_local.add(c)
                clean_children.append(c)
                child_to_parent[c] = p
        parent_to_children[p] = tuple(clean_children)

    overlap_parent_child = all_parents & set(child_to_parent.keys())
    if overlap_parent_child:
        first = sorted(overlap_parent_child)[0]
        raise ValueError(f"CONFIG_HIERARCHY_INVALID: depth >= 2 or cycle via parent/child {first!r}")

    return parent_to_children, child_to_parent


def _validate_manifest_rel_path(raw: str) -> Optional[str]:
    cleaned = str(raw or "").strip().replace("\\", "/").lstrip("/")
    if not cleaned:
        return None
    parts = [pt for pt in cleaned.split("/") if pt]
    if not parts or any(pt in (".", "..") for pt in parts) or ":" in parts[0]:
        return None
    norm = "/".join(parts)
    return norm.lower() if sys.platform == "win32" else norm


def _safe_float(raw: Any, default: float, *, minimum: float = 0.01) -> float:
    if isinstance(raw, bool):
        return default
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(val) or val < minimum:
        return default
    return val


def _validate_arg_glob(pat: Any) -> Optional[str]:
    s = str(pat or "").strip()
    if not s or len(s) > _MAX_GLOB_LEN or s.count("*") > _MAX_GLOB_STARS:
        return None
    return s


def clear_config_cache() -> None:
    with _CONFIG_CACHE_LOCK:
        _CONFIG_CACHE.clear()


def _stat_sig(path: Path) -> Optional[Tuple[int, int]]:
    try:
        st = path.stat()
        return (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return None


def load_config(
    project_root: Optional[Path | str] = None,
    *,
    data_dir: Optional[Path | str] = None,
) -> ConvMeshConfig:
    root = Path(project_root).expanduser().resolve() if project_root is not None else Path.cwd().resolve()
    cfg_raw_path = root / ".conv_mesh.toml"
    cfg_path = cfg_raw_path.resolve()
    try:
        cfg_in_root = cfg_path.is_relative_to(root)
    except ValueError:
        cfg_in_root = False
    trust_path = _trusted_repos_path(data_dir)
    env_sig = (
        os.environ.get("CONV_MESH_DB_PATH", "").strip(),
        os.environ.get("CONV_MESH_TABLE_PREFIX", "").strip(),
        os.environ.get("CONV_MESH_WORKTREE_ROOT", "").strip(),
        os.environ.get("CONV_MESH_TRANSPORT", "").strip().lower(),
        os.environ.get("CONV_MESH_NATS_URL", "").strip(),
        os.environ.get("CONV_MESH_METRICS_PROFILE", "").strip().lower(),
        os.environ.get("CONV_MESH_MAX_CLOCK_SKEW_SEC", "").strip(),
        os.environ.get("CONV_MESH_MIN_TTL_SEC", "").strip(),
    )
    cache_key = (
        canonical_repo_key(root),
        str(trust_path),
        _stat_sig(cfg_path) if cfg_in_root else ("ESCAPE",),
        _stat_sig(trust_path),
        env_sig,
    )
    with _CONFIG_CACHE_LOCK:
        cached = _CONFIG_CACHE.get(cache_key)
        if cached is not None:
            return cached

    parsed: Dict[str, Any] = {}
    cfg_sha = ""
    cfg_valid_file = False
    untrusted_ignored: List[str] = []
    has_trust_file = trust_path.is_file()
    if cfg_raw_path.is_symlink() and not cfg_in_root:
        untrusted_ignored.append("config_symlink_escape")
    elif cfg_in_root and cfg_path.is_file():
        import hashlib
        import tomllib

        try:
            raw_bytes = cfg_path.read_bytes()
            loaded = tomllib.loads(raw_bytes.decode("utf-8"))
        except (tomllib.TOMLDecodeError, UnicodeDecodeError, ValueError, OSError) as exc:
            untrusted_ignored.append(f"config_parse_error:{type(exc).__name__}")
            sys.stderr.write(
                f"[conv-mesh] Warning: ignoring malformed .conv_mesh.toml ({type(exc).__name__}); using passive defaults.\n"
            )
        else:
            cfg_valid_file = True
            if has_trust_file:
                cfg_sha = hashlib.sha256(raw_bytes).hexdigest()
            if isinstance(loaded, dict):
                parsed = loaded

    repo_key = canonical_repo_key(root)
    trust_records = load_trusted_repos(data_dir) if has_trust_file else {}
    trust_rec = trust_records.get(repo_key)
    is_trusted = bool(
        has_trust_file
        and trust_rec is not None
        and cfg_valid_file
        and len(cfg_sha) == 64
        and len(trust_rec.config_sha256) == 64
        and secrets.compare_digest(trust_rec.config_sha256, cfg_sha)
    )

    raw_sv = parsed.get("schema_version")
    if raw_sv is None:
        schema_version = 1
    elif isinstance(raw_sv, int) and not isinstance(raw_sv, bool) and raw_sv >= 1:
        schema_version = int(raw_sv)
    else:
        schema_version = 1
        untrusted_ignored.append("schema_version")
    node_sec = parsed.get("node") if isinstance(parsed.get("node"), dict) else {}
    raw_node_id = str(node_sec.get("id") or "").strip().lower()
    node_id = raw_node_id if (raw_node_id and _NODE_ID_RE.match(raw_node_id)) else ""

    slots_sec = parsed.get("slots") if isinstance(parsed.get("slots"), dict) else {}
    slot_policy = str(slots_sec.get("policy") or "open").strip().lower()
    if slot_policy not in ("open", "declared"):
        slot_policy = "open"
    declared_slots = frozenset(
        s.strip().lower()
        for s in (slots_sec.get("declared") or ())
        if isinstance(s, str) and _SLOT_NAME_RE.match(s.strip().lower())
    )
    default_ttl_sec = _safe_float(slots_sec.get("default_ttl_sec"), 20.0)
    hook_default_ttl_sec = _safe_float(slots_sec.get("hook_default_ttl_sec"), 180.0)
    max_clock_skew_sec = _safe_float(slots_sec.get("max_clock_skew_sec"), 0.0, minimum=0.0)
    min_ttl_sec = _safe_float(slots_sec.get("min_ttl_sec"), 0.0, minimum=0.0)

    raw_hier = slots_sec.get("hierarchies")
    if raw_hier is None:
        hierarchies, child_to_parent = {}, {}
    else:
        hierarchies, child_to_parent = validate_slot_hierarchies(raw_hier)

    hg_sec = slots_sec.get("health_gated") if isinstance(slots_sec.get("health_gated"), dict) else {}
    health_gated_slots = frozenset(
        s.strip().lower()
        for s in (hg_sec.get("slots") or ())
        if isinstance(s, str) and _SLOT_NAME_RE.match(s.strip().lower())
    )

    man_sec = parsed.get("manifests") if isinstance(parsed.get("manifests"), dict) else {}
    replace_defaults = bool(man_sec.get("replace_defaults", False))
    manifest_ttl_sec = _safe_float(man_sec.get("ttl_sec"), 120.0)
    extra_mans: List[str] = []
    for m_raw in man_sec.get("extra_paths") or ():
        if isinstance(m_raw, str):
            norm_m = _validate_manifest_rel_path(m_raw)
            if norm_m and norm_m not in extra_mans:
                extra_mans.append(norm_m)
    base_mans = set() if replace_defaults else set(DEFAULT_MANIFESTS)
    if sys.platform == "win32":
        base_mans = {m.lower() for m in base_mans}
    base_mans.update(extra_mans)

    hooks_sec = parsed.get("hooks") if isinstance(parsed.get("hooks"), dict) else {}
    hooks_strict = bool(hooks_sec.get("strict", True))
    advisory_ttl = _safe_float(hooks_sec.get("advisory_file_ttl_sec"), 45.0)
    release_prior = bool(hooks_sec.get("release_prior_advisory_on_next_edit", True))
    auto_release_post = bool(hooks_sec.get("auto_release_advisory_on_posttool", False))
    symbol_advisory = bool(hooks_sec.get("symbol_advisory", False))

    metrics_sec = parsed.get("metrics") if isinstance(parsed.get("metrics"), dict) else {}
    raw_mp = str(metrics_sec.get("profile") or "minimal").strip().lower()
    metrics_profile = raw_mp if raw_mp in ("off", "minimal", "finops", "hardware", "full") else "minimal"
    env_mp = os.environ.get("CONV_MESH_METRICS_PROFILE", "").strip().lower()
    if env_mp in ("off", "minimal", "finops", "hardware", "full"):
        metrics_profile = env_mp
    try:
        metrics_ring = max(16, min(2048, int(metrics_sec.get("latency_ring_size") or 256)))
    except (TypeError, ValueError):
        metrics_ring = 256
    try:
        metrics_top = max(1, min(50, int(metrics_sec.get("top_hotspots") or 10)))
    except (TypeError, ValueError):
        metrics_top = 10

    for forbidden_hook_key in ("policy_provider", "health_provider", "posttool_provider", "verifier_provider"):
        if forbidden_hook_key in hooks_sec and not is_trusted:
            untrusted_ignored.append(f"hooks.{forbidden_hook_key}")

    rules: List[CommandRule] = []
    raw_rules = hooks_sec.get("command_rules")
    if isinstance(raw_rules, list):
        for item in raw_rules:
            if not isinstance(item, dict):
                continue
            if "regex" in item:
                untrusted_ignored.append("hooks.command_rules.regex")
            slot_name = str(item.get("slot") or "").strip().lower()
            if not slot_name or not _SLOT_NAME_RE.match(slot_name):
                continue
            mode = str(item.get("mode") or "EXCLUSIVE").strip().upper()
            if mode not in ("EXCLUSIVE", "EXCLUSIVE_DRAIN"):
                mode = "EXCLUSIVE"
            ttl = _safe_float(item.get("ttl_sec"), hook_default_ttl_sec)
            cmd_names = tuple(
                str(c).strip().lower()
                for c in (item.get("command_names") or ())
                if str(c).strip()
            )
            stems = tuple(
                str(s).strip().lower()
                for s in (item.get("script_stems") or ())
                if str(s).strip()
            )
            globs: List[str] = []
            for g in item.get("arg_globs") or ():
                vg = _validate_arg_glob(g)
                if vg is not None:
                    globs.append(vg)
            rule_manifests: List[str] = []
            for raw_rm in item.get("manifests") or ():
                if isinstance(raw_rm, str):
                    norm_rm = _validate_manifest_rel_path(raw_rm)
                    if norm_rm and norm_rm not in rule_manifests:
                        rule_manifests.append(norm_rm)
            rules.append(
                CommandRule(
                    slot=slot_name,
                    ttl_sec=ttl,
                    mode=mode,
                    command_names=cmd_names,
                    script_stems=stems,
                    arg_globs=tuple(globs),
                    manifests=tuple(rule_manifests),
                )
            )

    wt_sec = parsed.get("worktree") if isinstance(parsed.get("worktree"), dict) else {}
    base_branch = str(wt_sec.get("base_branch") or "main").strip() or "main"
    merge_timeout_sec = _safe_float(wt_sec.get("merge_timeout_sec"), 120.0)
    verify_timeout_sec = _safe_float(wt_sec.get("verify_timeout_sec"), 300.0)

    if "verify_commands" in wt_sec and not is_trusted:
        untrusted_ignored.append("worktree.verify_commands")
    if "verifier_provider" in wt_sec and not is_trusted:
        untrusted_ignored.append("worktree.verifier_provider")
    if "storage" in parsed and not is_trusted:
        untrusted_ignored.append("storage")
    if "transport" in parsed and not is_trusted:
        untrusted_ignored.append("transport")
    if "providers" in parsed and not is_trusted:
        untrusted_ignored.append("providers")
    for top_tier_b in ("verify_commands", "health_provider", "policy_provider", "posttool_provider", "verifier_provider"):
        if top_tier_b in parsed and not is_trusted:
            untrusted_ignored.append(top_tier_b)

    # Tier B defaults (never populated from untrusted repo TOML)
    db_path = ""
    table_prefix = "mesh_"
    worktree_root = ""
    transport_backend = "sqlite"
    nats_url = ""
    verify_commands: Tuple[Tuple[str, ...], ...] = ()
    health_provider = ""
    policy_provider = ""
    posttool_provider = ""
    verifier_provider = ""

    if is_trusted and trust_rec is not None:
        storage_sec = parsed.get("storage") if isinstance(parsed.get("storage"), dict) else {}
        transport_sec = parsed.get("transport") if isinstance(parsed.get("transport"), dict) else {}
        prov_sec = parsed.get("providers") if isinstance(parsed.get("providers"), dict) else {}

        db_path = trust_rec.db_path or str(storage_sec.get("db_path") or "").strip()
        raw_tp = str(storage_sec.get("table_prefix") or "").strip()
        if raw_tp and re.match(r"^[a-z][a-z0-9_]{0,31}$", raw_tp):
            table_prefix = raw_tp
        worktree_root = trust_rec.worktree_root or str(storage_sec.get("worktree_root") or "").strip()
        t_cand = trust_rec.transport_backend or str(transport_sec.get("backend") or "sqlite").strip().lower()
        transport_backend = t_cand if t_cand in ("sqlite", "nats") else "sqlite"
        nats_url = trust_rec.nats_url or str(transport_sec.get("nats_url") or "").strip()
        verify_commands = trust_rec.verify_commands or _parse_verify_commands(wt_sec.get("verify_commands"))
        health_provider = trust_rec.health_provider or _parse_provider_spec(
            prov_sec.get("health_provider") or hooks_sec.get("health_provider")
        )
        policy_provider = trust_rec.policy_provider or _parse_provider_spec(
            prov_sec.get("policy_provider") or hooks_sec.get("policy_provider")
        )
        posttool_provider = trust_rec.posttool_provider or _parse_provider_spec(
            prov_sec.get("posttool_provider") or hooks_sec.get("posttool_provider")
        )
        verifier_provider = trust_rec.verifier_provider or _parse_provider_spec(
            prov_sec.get("verifier_provider") or wt_sec.get("verifier_provider")
        )

    # Explicit user env vars always take precedence over TOML
    env_db = os.environ.get("CONV_MESH_DB_PATH", "").strip()
    if env_db:
        db_path = env_db
    env_tp = os.environ.get("CONV_MESH_TABLE_PREFIX", "").strip()
    if env_tp and re.match(r"^[a-z][a-z0-9_]{0,31}$", env_tp):
        table_prefix = env_tp
    env_wt = os.environ.get("CONV_MESH_WORKTREE_ROOT", "").strip()
    if env_wt:
        worktree_root = env_wt
    env_transport = os.environ.get("CONV_MESH_TRANSPORT", "").strip().lower()
    if env_transport in ("sqlite", "nats"):
        transport_backend = env_transport
    env_nats = os.environ.get("CONV_MESH_NATS_URL", "").strip()
    if env_nats:
        nats_url = env_nats
    env_skew = os.environ.get("CONV_MESH_MAX_CLOCK_SKEW_SEC", "").strip()
    if env_skew:
        max_clock_skew_sec = _safe_float(env_skew, max_clock_skew_sec, minimum=0.0)
    env_min_ttl = os.environ.get("CONV_MESH_MIN_TTL_SEC", "").strip()
    if env_min_ttl:
        min_ttl_sec = _safe_float(env_min_ttl, min_ttl_sec, minimum=0.0)

    cfg = ConvMeshConfig(
        schema_version=schema_version,
        node_id=node_id,
        slot_policy=slot_policy,
        declared_slots=declared_slots,
        default_ttl_sec=default_ttl_sec,
        hook_default_ttl_sec=hook_default_ttl_sec,
        hierarchies=hierarchies,
        child_to_parent=child_to_parent,
        health_gated_slots=health_gated_slots,
        replace_default_manifests=replace_defaults,
        manifest_ttl_sec=manifest_ttl_sec,
        extra_manifests=tuple(extra_mans),
        effective_manifests=frozenset(base_mans),
        hooks_strict=hooks_strict,
        advisory_file_ttl_sec=advisory_ttl,
        release_prior_advisory_on_next_edit=release_prior,
        auto_release_advisory_on_posttool=auto_release_post,
        symbol_advisory=symbol_advisory,
        metrics_profile=metrics_profile,
        metrics_latency_ring_size=metrics_ring,
        metrics_top_hotspots=metrics_top,
        command_rules=tuple(rules),
        base_branch=base_branch,
        merge_timeout_sec=merge_timeout_sec,
        verify_timeout_sec=verify_timeout_sec,
        trusted=is_trusted,
        config_path=str(cfg_path) if cfg_valid_file else "",
        config_sha256=cfg_sha,
        db_path=db_path,
        table_prefix=table_prefix,
        worktree_root=worktree_root,
        transport_backend=transport_backend,
        nats_url=nats_url,
        verify_commands=verify_commands,
        health_provider=health_provider,
        policy_provider=policy_provider,
        posttool_provider=posttool_provider,
        verifier_provider=verifier_provider,
        untrusted_ignored_keys=tuple(sorted(set(untrusted_ignored))),
        max_clock_skew_sec=max_clock_skew_sec,
        min_ttl_sec=min_ttl_sec,
    )
    with _CONFIG_CACHE_LOCK:
        if len(_CONFIG_CACHE) >= 32:
            _CONFIG_CACHE.clear()
        _CONFIG_CACHE[cache_key] = cfg
    return cfg
