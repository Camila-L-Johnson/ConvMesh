"""Core MeshBackend protocol, slot normalization, DTOs, and backend factory."""

from __future__ import annotations

import os
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import (
    AbstractSet,
    Any,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Tuple,
    runtime_checkable,
)

from conv_mesh.config import DEFAULT_MANIFESTS, ConvMeshConfig, load_config
from conv_mesh.health import (
    NeutralHealthProvider,
    create_default_health_provider,
    evaluate_health_predicate,
    get_local_node_id,
)
from conv_mesh.paths import resolve_workspace_root
from conv_mesh.protocols import HealthCheckResult, HealthProvider

_FALSE_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_TRUE_ENV_VALUES = frozenset({"1", "true", "yes", "on"})

DEFAULT_NODE_ID = "local"
DEFAULT_SLOT_TTL_SEC = 20.0
DEFAULT_HEARTBEAT_SEC = 5.0
DEFAULT_MANIFEST_TTL_SEC = 120.0
DEFAULT_ADVISORY_FILE_TTL_SEC = 45.0
MAX_TTL_SEC = 86400.0 * 30.0

HARD_EXCLUSIVE_MANIFESTS = DEFAULT_MANIFESTS

VALID_SLOT_MODES = frozenset({"EXCLUSIVE", "SHARED_PARENT", "EXCLUSIVE_DRAIN"})
VALID_HEALTH_STATES = frozenset({"CLEAN_FREE", "HELD", "TAINTED_RECOVERY"})
DEFAULT_INHERITED_SLOTS_ENV_KEY = "CONV_MESH_INHERITED_SLOTS"
DEFAULT_SLOT_EVENT_PREFIX = "Local\\ConvMeshSlot_"

_NODE_SLOT_RE = re.compile(r"^([a-z0-9_-]{1,32}):([a-z0-9_]{1,64})$")
_SLOT_SHORT_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_HEX_CID_CHARS = frozenset("0123456789abcdef")
_UUID_HYPHEN_INDICES = frozenset((8, 13, 18, 23))


def _is_full_uuid_str(s: str) -> bool:
    if len(s) != 36:
        return False
    for idx, ch in enumerate(s):
        if idx in _UUID_HYPHEN_INDICES:
            if ch != "-":
                return False
        elif ch not in _HEX_CID_CHARS:
            return False
    return True


def _is_uuid_prefix_str(s: str) -> bool:
    if len(s) < 8:
        return False
    for idx, ch in enumerate(s):
        if idx < 8:
            if ch not in _HEX_CID_CHARS:
                return False
        elif ch not in _HEX_CID_CHARS and ch != "-":
            return False
    return True


def exact_cid_equal(cid_a: str, cid_b: str) -> bool:
    """Compare two conversation IDs by exact canonical identity (no prefix matching)."""
    a = str(cid_a or "").strip()
    b = str(cid_b or "").strip()
    if not a or not b:
        return False
    if a == b:
        return True
    al = a.lower()
    bl = b.lower()
    if al != bl:
        return False
    return _is_full_uuid_str(al) or _is_uuid_prefix_str(al)


def split_slot_key(
    slot_key: str,
    *,
    default_node_id: str = DEFAULT_NODE_ID,
    config: Optional[ConvMeshConfig] = None,
    allowed_slots: Optional[AbstractSet[str]] = None,
) -> Tuple[str, str]:
    raw = str(slot_key or "").strip()
    if not raw:
        raise ValueError("Empty compute slot key")

    low = raw.lower()
    if ":" not in low:
        if not _SLOT_SHORT_RE.match(low):
            raise ValueError(f"Invalid compute slot '{slot_key}'")
        if low == "merge_queue":
            node, slot = "local", "merge_queue"
        else:
            eff_node = str(default_node_id or DEFAULT_NODE_ID).strip().lower() or DEFAULT_NODE_ID
            node, slot = eff_node, low
    else:
        m = _NODE_SLOT_RE.match(low)
        if not m:
            raise ValueError(f"Invalid node-prefixed slot key '{slot_key}'")
        node, slot = m.group(1), m.group(2)

    if allowed_slots is not None:
        if slot not in allowed_slots:
            raise ValueError(f"Unsupported slot name '{slot}' in '{slot_key}'")
    elif config is not None and config.slot_policy == "declared":
        valid_declared = set(config.declared_slots) | set(config.hierarchies.keys()) | set(
            config.child_to_parent.keys()
        )
        valid_declared.add("merge_queue")
        if slot not in valid_declared:
            raise ValueError(f"Undeclared slot name '{slot}' under declared slot policy")

    return node, slot


def normalize_slot_key(
    slot_key: str,
    *,
    default_node_id: str = DEFAULT_NODE_ID,
    config: Optional[ConvMeshConfig] = None,
    allowed_slots: Optional[AbstractSet[str]] = None,
) -> str:
    node, slot = split_slot_key(
        slot_key,
        default_node_id=default_node_id,
        config=config,
        allowed_slots=allowed_slots,
    )
    return f"{node}:{slot}"


def try_normalize_slot_key(
    slot_key: str,
    *,
    default_node_id: str = DEFAULT_NODE_ID,
    config: Optional[ConvMeshConfig] = None,
    allowed_slots: Optional[AbstractSet[str]] = None,
) -> Optional[str]:
    try:
        return normalize_slot_key(
            slot_key,
            default_node_id=default_node_id,
            config=config,
            allowed_slots=allowed_slots,
        )
    except ValueError:
        return None


def resolve_slot_parent(
    slot_key: str,
    *,
    default_node_id: str = DEFAULT_NODE_ID,
    config: Optional[ConvMeshConfig] = None,
    child_to_parent: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    node, slot = split_slot_key(slot_key, default_node_id=default_node_id)
    mapping = child_to_parent if child_to_parent is not None else (
        config.child_to_parent if config is not None else {}
    )
    parent_short = mapping.get(slot)
    if parent_short:
        return f"{node}:{parent_short}"
    return None


def get_child_slots(
    parent_slot_key: str,
    *,
    default_node_id: str = DEFAULT_NODE_ID,
    config: Optional[ConvMeshConfig] = None,
    hierarchies: Optional[Mapping[str, Sequence[str]]] = None,
) -> List[str]:
    node, slot = split_slot_key(parent_slot_key, default_node_id=default_node_id)
    mapping = hierarchies if hierarchies is not None else (
        config.hierarchies if config is not None else {}
    )
    children = mapping.get(slot, ())
    return [f"{node}:{c}" for c in children]


def is_parent_slot(
    slot_key: str,
    *,
    default_node_id: str = DEFAULT_NODE_ID,
    config: Optional[ConvMeshConfig] = None,
    hierarchies: Optional[Mapping[str, Sequence[str]]] = None,
) -> bool:
    return bool(
        get_child_slots(
            slot_key,
            default_node_id=default_node_id,
            config=config,
            hierarchies=hierarchies,
        )
    )


def parse_inherited_slots_env(
    raw_val: Optional[str],
    *,
    default_node_id: str = DEFAULT_NODE_ID,
    config: Optional[ConvMeshConfig] = None,
) -> Dict[str, int]:
    text = str(raw_val or "").strip()
    out: Dict[str, int] = {}
    if not text:
        return out
    for part in text.split(","):
        item = part.strip()
        if not item or "=" not in item:
            continue
        raw_slot, raw_tok = item.split("=", 1)
        norm = try_normalize_slot_key(
            raw_slot.strip(),
            default_node_id=default_node_id,
            config=config,
        )
        if norm is None:
            continue
        try:
            tok = int(raw_tok.strip())
        except ValueError:
            continue
        if tok > 0:
            out[norm] = tok
    return out


def format_inherited_slots_env(slots: Mapping[str, int]) -> str:
    parts = []
    for key in sorted(slots.keys()):
        tok = int(slots[key])
        if tok > 0:
            parts.append(f"{key}={tok}")
    return ",".join(parts)


@dataclass(slots=True)
class SlotDecision:
    allowed: bool
    decision: str
    resource_kind: str
    resource_key: str
    mode: str
    owner_cid: str
    holder_cid: str = ""
    holder_pid: int = 0
    holder_parent_run_id: str = ""
    holder_intent: str = ""
    fencing_token: int = 0
    version: int = 0
    acquired_ns: int = 0
    expires_ns: int = 0
    health_state: str = "CLEAN_FREE"
    is_hard_exclusive: bool = True
    shared_collision: bool = False
    reason: str = ""
    additional_context: str = ""
    delegated_from_cid: str = ""
    delegated_from_snapshot: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_hook_response(self) -> Dict[str, Any]:
        if not self.allowed:
            resp: Dict[str, Any] = {
                "decision": "deny",
                "reason": self.reason or "CONV_MESH_LEASE_DENIED",
            }
            if self.additional_context:
                resp["additionalContext"] = self.additional_context
            return resp
        if self.additional_context:
            return {
                "decision": "allow",
                "additionalContext": self.additional_context,
            }
        return {"decision": "allow"}


@dataclass(slots=True)
class SlotLease:
    slot_key: str
    parent_slot: str
    mode: str
    owner_cid: str
    pid: int
    parent_run_id: str
    intent_summary: str
    fencing_token: int
    version: int
    health_state: str
    taint_reason: str
    acquired_ns: int
    heartbeat_ns: int
    expires_ns: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@runtime_checkable
class MeshBackend(Protocol):
    def try_claim_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        mode: str = "EXCLUSIVE",
        pid: int = 0,
        parent_run_id: str = "",
        root_conversation_id: str = "",
        intent_summary: str = "",
        ttl_sec: float = DEFAULT_SLOT_TTL_SEC,
        strict: bool = True,
        now_ns: Optional[int] = None,
        delegated_to_cid: Optional[str] = None,
    ) -> SlotDecision:
        ...

    def wait_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        timeout_sec: float = 30.0,
        poll_interval_sec: float = 0.25,
        mode: str = "EXCLUSIVE",
        pid: int = 0,
        parent_run_id: str = "",
        root_conversation_id: str = "",
        intent_summary: str = "",
        ttl_sec: float = DEFAULT_SLOT_TTL_SEC,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
        now_ns: Optional[int] = None,
    ) -> SlotDecision:
        ...

    def heartbeat_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        fencing_token: int = 0,
        pid: int = 0,
        ttl_sec: float = DEFAULT_SLOT_TTL_SEC,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        ...

    def release_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        fencing_token: int = 0,
        health_check: Optional[HealthCheckResult] = None,
        health_probe: Optional[Callable[..., HealthCheckResult]] = None,
        force_taint_reason: str = "",
        force_live_pid: bool = False,
        require_force_for_live_foreign_pid: bool = False,
        protect_same_pid: bool = False,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        ...

    def restore_delegated_slot(
        self,
        slot_key: str,
        current_owner_cid: str,
        restore_parent_cid: str,
        *,
        fencing_token: Optional[int] = None,
        parent_snapshot: Optional[Mapping[str, Any]] = None,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        ...

    def clear_tainted_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        health_check: Optional[HealthCheckResult] = None,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ...

    def claim_manifest(
        self,
        manifest_path: str,
        owner_cid: str,
        *,
        file_sha256: str = "",
        parent_run_id: str = "",
        root_conversation_id: str = "",
        intent_summary: str = "",
        ttl_sec: float = DEFAULT_MANIFEST_TTL_SEC,
        strict: bool = True,
        now_ns: Optional[int] = None,
        delegated_to_cid: Optional[str] = None,
        pid: Optional[int] = None,
        require_sha256: bool = False,
    ) -> SlotDecision:
        ...

    def release_manifest(
        self,
        manifest_path: str,
        owner_cid: str,
        *,
        new_sha256: str = "",
        fencing_token: Optional[int] = None,
        worktree_id: Optional[str] = None,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        ...

    def restore_delegated_manifest(
        self,
        manifest_path: str,
        current_owner_cid: str,
        restore_parent_cid: str,
        *,
        fencing_token: int = 0,
        parent_snapshot: Optional[Mapping[str, Any]] = None,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ...

    def advisory_file_touch(
        self,
        file_path: str,
        owner_cid: str,
        *,
        parent_run_id: str = "",
        root_conversation_id: str = "",
        intent_summary: str = "",
        ttl_sec: float = DEFAULT_ADVISORY_FILE_TTL_SEC,
        release_prior: bool = True,
        now_ns: Optional[int] = None,
    ) -> SlotDecision:
        ...

    def release_advisory_file(
        self,
        file_path: str,
        owner_cid: str,
        *,
        release: bool = True,
        ttl_sec: float = DEFAULT_ADVISORY_FILE_TTL_SEC,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ...

    def get_slot_status(
        self,
        slot_key: Optional[str] = None,
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ...

    def ask_peer(
        self,
        from_cid: str,
        to_cid: str,
        question: str,
        *,
        topic_files: Sequence[str] = (),
        subject: str = "",
        ttl_sec: float = 3600.0,
        force: bool = False,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ...

    def answer_peer(
        self,
        msg_id: str,
        responder_cid: str,
        answer: str,
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ...

    def poll_inbox(
        self,
        cid: str,
        *,
        include_answered: bool = True,
        direction: str = "incoming",
        limit: int = 25,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ...

    def register_node_health(
        self,
        node_id: str,
        health_payload: Dict[str, Any],
        *,
        ttl_sec: float = 15.0,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ...

    def reap_expired(
        self,
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ...

    def status_snapshot(
        self,
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ...


def resolve_nats_url(
    nats_url: Optional[str] = None,
    *,
    config: Optional[ConvMeshConfig] = None,
) -> str:
    raw = str(nats_url or os.environ.get("CONV_MESH_NATS_URL", "")).strip()
    if not raw and config is not None and config.trusted:
        raw = str(config.nats_url or "").strip()
    return raw or "nats://127.0.0.1:4222"


def is_nats_transport_enabled(config: Optional[ConvMeshConfig] = None) -> bool:
    env_tr = os.environ.get("CONV_MESH_TRANSPORT", "").strip().lower()
    if env_tr == "nats":
        return True
    if env_tr == "sqlite":
        return False
    if os.environ.get("CONV_MESH_NATS_URL", "").strip():
        return True
    if config is not None and config.trusted and config.transport_backend == "nats":
        return True
    return False


def create_mesh_backend(
    *,
    db_path: Optional[Path | str] = None,
    isolated_test_dir: Optional[Path | str] = None,
    project_root: Optional[Path | str] = None,
    isolated_test_mode: Optional[bool] = None,
    nats_url: Optional[str] = None,
    default_node_id: Optional[str] = None,
    config: Optional[ConvMeshConfig] = None,
    health_provider: Optional[HealthProvider] = None,
    slot_event_prefix: str = DEFAULT_SLOT_EVENT_PREFIX,
    inherited_slots_env_key: str = DEFAULT_INHERITED_SLOTS_ENV_KEY,
    table_prefix: str = "mesh_",
) -> MeshBackend:
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    eff_cfg = config if config is not None else load_config(eff_root)
    eff_hp = health_provider if health_provider is not None else create_default_health_provider(config=eff_cfg)
    eff_node = default_node_id or eff_hp.get_local_node_id() or get_local_node_id(eff_cfg)

    use_nats = (nats_url is not None or is_nats_transport_enabled(eff_cfg)) and isolated_test_dir is None
    if use_nats:
        from conv_mesh.nats_backend import NatsJetStreamBackend

        return NatsJetStreamBackend(
            nats_url=resolve_nats_url(nats_url, config=eff_cfg),
            db_path=db_path,
            project_root=eff_root,
            isolated_test_mode=isolated_test_mode,
            default_node_id=eff_node,
            config=eff_cfg,
            health_provider=eff_hp,
            inherited_slots_env_key=inherited_slots_env_key,
        )

    from conv_mesh.sqlite_backend import SqliteLocalBackend

    eff_prefix = table_prefix if table_prefix != "mesh_" else (str(getattr(eff_cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_")
    return SqliteLocalBackend(
        db_path=db_path,
        isolated_test_dir=isolated_test_dir,
        project_root=eff_root,
        isolated_test_mode=isolated_test_mode,
        default_node_id=eff_node,
        config=eff_cfg,
        health_provider=eff_hp,
        slot_event_prefix=slot_event_prefix,
        inherited_slots_env_key=inherited_slots_env_key,
        table_prefix=eff_prefix,
    )
