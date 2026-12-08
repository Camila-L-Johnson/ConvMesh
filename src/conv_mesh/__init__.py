"""Portable pure-stdlib multi-agent coordination core."""

from __future__ import annotations

import importlib

__version__ = "1.2.0"

TYPE_CHECKING = False
if TYPE_CHECKING:
    from pathlib import Path
    from typing import Any, List, Optional
    from conv_mesh.backend import MeshBackend
    from conv_mesh.config import ConvMeshConfig
    from conv_mesh.nats_backend import NatsJetStreamBackend
    from conv_mesh.protocols import HealthProvider
    from conv_mesh.sqlite_backend import SqliteLocalBackend

_LAZY_EXPORTS = {
    # conv_mesh.config
    "CommandRule": "conv_mesh.config",
    "ConvMeshConfig": "conv_mesh.config",
    "DEFAULT_MANIFESTS": "conv_mesh.config",
    "TrustRecord": "conv_mesh.config",
    "add_trusted_repo": "conv_mesh.config",
    "clear_config_cache": "conv_mesh.config",
    "compute_config_sha256": "conv_mesh.config",
    "load_config": "conv_mesh.config",
    "load_trusted_repos": "conv_mesh.config",
    "remove_trusted_repo": "conv_mesh.config",
    "validate_slot_hierarchies": "conv_mesh.config",
    # conv_mesh.paths
    "DEFAULT_MANIFEST_NAMES": "conv_mesh.paths",
    "GitWorkspaceInfo": "conv_mesh.paths",
    "ensure_git_info_exclude": "conv_mesh.paths",
    "normalize_canonical_rel_path": "conv_mesh.paths",
    "plugin_data_dir": "conv_mesh.paths",
    "resolve_db_path": "conv_mesh.paths",
    "resolve_git_common_dir": "conv_mesh.paths",
    "resolve_workspace_root": "conv_mesh.paths",
    "resolve_worktree_base": "conv_mesh.paths",
    # conv_mesh.protocols
    "HealthCheckResult": "conv_mesh.protocols",
    "HealthProvider": "conv_mesh.protocols",
    "HookContext": "conv_mesh.protocols",
    "MergeVerifier": "conv_mesh.protocols",
    "PostToolPolicy": "conv_mesh.protocols",
    "PreToolPolicy": "conv_mesh.protocols",
    # conv_mesh.health
    "AutoGpuHealthProvider": "conv_mesh.health",
    "HostHardwareProfile": "conv_mesh.health",
    "NeutralHealthProvider": "conv_mesh.health",
    "NodeHealthSnapshot": "conv_mesh.health",
    "capture_node_health_snapshot": "conv_mesh.health",
    "create_default_health_provider": "conv_mesh.health",
    "detect_gpu_probe_tool": "conv_mesh.health",
    "detect_host_hardware_profile": "conv_mesh.health",
    "evaluate_health_predicate": "conv_mesh.health",
    "evaluate_slot_release_health": "conv_mesh.health",
    "get_local_node_id": "conv_mesh.health",
    "is_pid_alive": "conv_mesh.health",
    "load_hardware_profile": "conv_mesh.health",
    "resolve_hardware_profile_path": "conv_mesh.health",
    "sample_generic_gpu_vram_mb": "conv_mesh.health",
    "save_hardware_profile": "conv_mesh.health",
    "sync_node_hardware_to_mesh": "conv_mesh.health",
    # conv_mesh.backend
    "DEFAULT_ADVISORY_FILE_TTL_SEC": "conv_mesh.backend",
    "DEFAULT_HEARTBEAT_SEC": "conv_mesh.backend",
    "DEFAULT_INHERITED_SLOTS_ENV_KEY": "conv_mesh.backend",
    "DEFAULT_MANIFEST_TTL_SEC": "conv_mesh.backend",
    "DEFAULT_NODE_ID": "conv_mesh.backend",
    "DEFAULT_SLOT_EVENT_PREFIX": "conv_mesh.backend",
    "DEFAULT_SLOT_TTL_SEC": "conv_mesh.backend",
    "HARD_EXCLUSIVE_MANIFESTS": "conv_mesh.backend",
    "MAX_TTL_SEC": "conv_mesh.backend",
    "MeshBackend": "conv_mesh.backend",
    "SlotDecision": "conv_mesh.backend",
    "SlotLease": "conv_mesh.backend",
    "VALID_HEALTH_STATES": "conv_mesh.backend",
    "VALID_SLOT_MODES": "conv_mesh.backend",
    "create_mesh_backend": "conv_mesh.backend",
    "format_inherited_slots_env": "conv_mesh.backend",
    "get_child_slots": "conv_mesh.backend",
    "is_nats_transport_enabled": "conv_mesh.backend",
    "is_parent_slot": "conv_mesh.backend",
    "normalize_slot_key": "conv_mesh.backend",
    "parse_inherited_slots_env": "conv_mesh.backend",
    "resolve_nats_url": "conv_mesh.backend",
    "resolve_slot_parent": "conv_mesh.backend",
    "split_slot_key": "conv_mesh.backend",
    "try_normalize_slot_key": "conv_mesh.backend",
    # conv_mesh.sqlite_backend
    "SlotLeaseGuard": "conv_mesh.sqlite_backend",
    "SqliteLocalBackend": "conv_mesh.sqlite_backend",
    "cleanup_isolated_test_db": "conv_mesh.sqlite_backend",
    "is_win32_slot_events_enabled": "conv_mesh.sqlite_backend",
    "resolve_conv_mesh_db_path": "conv_mesh.sqlite_backend",
    # conv_mesh.nats_backend
    "NatsJetStreamBackend": "conv_mesh.nats_backend",
    "sanitize_kv_key": "conv_mesh.nats_backend",
    # conv_mesh.worktree_queue
    "MergeResult": "conv_mesh.worktree_queue",
    "WorktreeSpec": "conv_mesh.worktree_queue",
    "check_git_version": "conv_mesh.worktree_queue",
    "cleanup_worktree": "conv_mesh.worktree_queue",
    "create_worktree": "conv_mesh.worktree_queue",
    "enqueue_and_merge": "conv_mesh.worktree_queue",
    "list_merge_queue": "conv_mesh.worktree_queue",
    "list_worktrees": "conv_mesh.worktree_queue",
    # conv_mesh.mailbox
    "DEFAULT_MAILBOX_TTL_SEC": "conv_mesh.mailbox",
    "MIN_UUID_PREFIX_LEN": "conv_mesh.mailbox",
    "answer_peer": "conv_mesh.mailbox",
    "ask_peer": "conv_mesh.mailbox",
    "cids_match": "conv_mesh.mailbox",
    "poll_inbox": "conv_mesh.mailbox",
    # conv_mesh.peer_discovery
    "discover_live_peers": "conv_mesh.peer_discovery",
    "get_peer_discovery_guard_state": "conv_mesh.peer_discovery",
    "inspect_peer_target_liveness": "conv_mesh.peer_discovery",
    "reset_peer_discovery_cache": "conv_mesh.peer_discovery",
    "validate_loopback_ls_address": "conv_mesh.peer_discovery",
    # conv_mesh.a2a_bridge
    "A2A_AGENT_CARD_MIME": "conv_mesh.a2a_bridge",
    "A2A_AGENT_CARD_URI": "conv_mesh.a2a_bridge",
    "A2A_PROTOCOL_VERSION": "conv_mesh.a2a_bridge",
    "a2a_task_to_mailbox_ask": "conv_mesh.a2a_bridge",
    "build_local_agent_card": "conv_mesh.a2a_bridge",
    "export_live_agent_card": "conv_mesh.a2a_bridge",
    "is_a2a_bridge_enabled": "conv_mesh.a2a_bridge",
    "mailbox_message_to_a2a_task": "conv_mesh.a2a_bridge",
    # conv_mesh.hooks.symbol_advisory
    "annotate_intent_with_symbols": "conv_mesh.hooks.symbol_advisory",
    "build_symbol_overlap_advisory": "conv_mesh.hooks.symbol_advisory",
    "extract_edit_touched_symbols": "conv_mesh.hooks.symbol_advisory",
    "extract_file_symbols": "conv_mesh.hooks.symbol_advisory",
    # conv_mesh.metrics
    "VALID_METRICS_PROFILES": "conv_mesh.metrics",
    "compute_optimization_metrics": "conv_mesh.metrics",
    "format_metrics_markdown": "conv_mesh.metrics",
    "format_metrics_otel_json": "conv_mesh.metrics",
    "format_metrics_prometheus": "conv_mesh.metrics",
    "record_counter": "conv_mesh.metrics",
    "record_counters_batch": "conv_mesh.metrics",
    "record_hotspot": "conv_mesh.metrics",
    "record_latency_sample": "conv_mesh.metrics",
    "reset_metrics": "conv_mesh.metrics",
    "resolve_metrics_profile": "conv_mesh.metrics",
    # conv_mesh.workspace_audit
    "audit_workspace": "conv_mesh.workspace_audit",
    "detect_repo_stacks": "conv_mesh.workspace_audit",
    "format_audit_markdown": "conv_mesh.workspace_audit",
    "recommend_preset": "conv_mesh.workspace_audit",
    # conv_mesh.community
    "SKILL_NAMES": "conv_mesh.community",
    "list_bundled_skills": "conv_mesh.community",
    "load_skill_markdown": "conv_mesh.community",
    "render_compact_rule_block": "conv_mesh.community",
    "render_cursor_mdc_rule": "conv_mesh.community",
    # conv_mesh.diag
    "DIAG_SCHEMA_VERSION": "conv_mesh.diag",
    "build_ast_topology_trace": "conv_mesh.diag",
    "build_support_bundle": "conv_mesh.diag",
    "export_support_bundle": "conv_mesh.diag",
    "extract_wire_key_type_skeleton": "conv_mesh.diag",
    "record_diag_event": "conv_mesh.diag",
    "run_privacy_self_audit": "conv_mesh.diag",
    # conv_mesh.triage
    "classify_bundle": "conv_mesh.triage",
    "replay_protocol_trace": "conv_mesh.triage",
    "triage_bundle_dict": "conv_mesh.triage",
    "triage_bundle_file": "conv_mesh.triage",
}


def __getattr__(name: str) -> Any:
    mod_name = _LAZY_EXPORTS.get(name)
    if mod_name is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    mod = importlib.import_module(mod_name)
    val = getattr(mod, name)
    globals()[name] = val
    return val


def __dir__() -> List[str]:
    return sorted(set(globals().keys()) | set(__all__))


def get_mesh_backend(
    db_path: Optional[Path | str] = None,
    isolated_test_dir: Optional[Path | str] = None,
    *,
    project_root: Optional[Path | str] = None,
    isolated_test_mode: Optional[bool] = None,
    nats_url: Optional[str] = None,
    default_node_id: Optional[str] = None,
    config: Optional[ConvMeshConfig] = None,
    health_provider: Optional[HealthProvider] = None,
    slot_event_prefix: str = "Local\\ConvMeshSlot_",
    inherited_slots_env_key: str = "CONV_MESH_INHERITED_SLOTS",
    table_prefix: str = "mesh_",
) -> MeshBackend:
    from conv_mesh.backend import create_mesh_backend

    return create_mesh_backend(
        db_path=db_path,
        isolated_test_dir=isolated_test_dir,
        project_root=project_root,
        isolated_test_mode=isolated_test_mode,
        nats_url=nats_url,
        default_node_id=default_node_id,
        config=config,
        health_provider=health_provider,
        slot_event_prefix=slot_event_prefix,
        inherited_slots_env_key=inherited_slots_env_key,
        table_prefix=table_prefix,
    )


__all__ = sorted(list(_LAZY_EXPORTS.keys()) + ["__version__", "get_mesh_backend"])
