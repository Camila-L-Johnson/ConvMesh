"""Opt-in local Agent2Agent (A2A) Agent Card and mailbox bridge for conv-mesh.

Strictly gated by CONV_MESH_ENABLE_A2A_BRIDGE (default off) and pure stdlib.
Never imported on the default PreToolUse fast path.
"""

from __future__ import annotations

import math
import os
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from conv_mesh import __version__ as _PKG_VERSION

A2A_PROTOCOL_VERSION = "0.3.0"
A2A_AGENT_CARD_URI = "a2a://conv-mesh/agent-card.json"
A2A_AGENT_CARD_MIME = "application/json"

_TRUE_ENV_VALUES = frozenset({"1", "true", "yes", "on"})

_MAILBOX_TO_A2A_STATE: Dict[str, str] = {
    "OPEN": "submitted",
    "ANSWERED": "completed",
    "EXPIRED": "canceled",
}


def is_a2a_bridge_enabled() -> bool:
    """Return True only when CONV_MESH_ENABLE_A2A_BRIDGE is explicitly enabled."""
    raw = os.environ.get("CONV_MESH_ENABLE_A2A_BRIDGE", "0")
    return str(raw).strip().lower() in _TRUE_ENV_VALUES


def _clean_ascii(text: Any, *, max_len: int = 512) -> str:
    raw = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    cleaned = "".join(ch for ch in raw if ch in ("\t", "\n") or 0x20 <= ord(ch) <= 0x7E)
    return cleaned.strip()[:max_len]


def _sanitize_peer_rows(rows: Optional[Sequence[Mapping[str, Any]]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not rows:
        return out
    for row in rows[:64]:
        if not isinstance(row, Mapping):
            continue
        cid = _clean_ascii(row.get("cid") or row.get("conversation_id") or "", max_len=96)
        if not cid:
            continue
        out.append(
            {
                "cid": cid,
                "label": _clean_ascii(row.get("label") or row.get("title") or "", max_len=120),
                "worktree_id": _clean_ascii(row.get("worktree_id") or "main", max_len=64),
                "live": bool(row.get("live", True)),
            }
        )
    return out


def _sanitize_slot_rows(rows: Optional[Sequence[Mapping[str, Any]]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not rows:
        return out
    for row in rows[:64]:
        if not isinstance(row, Mapping):
            continue
        skey = _clean_ascii(row.get("slot_key") or row.get("resource_key") or "", max_len=128)
        if not skey:
            continue
        out.append(
            {
                "slot_key": skey,
                "mode": _clean_ascii(row.get("mode") or "", max_len=32),
                "health_state": _clean_ascii(row.get("health_state") or "", max_len=32),
                "owner_cid": _clean_ascii(row.get("owner_cid") or "", max_len=96),
            }
        )
    return out


def build_local_agent_card(
    project_root: Optional[Path | str] = None,
    *,
    node_id: Optional[str] = None,
    version: Optional[str] = None,
    transport_url: str = "stdio://conv-mesh-mcp",
    active_peers: Optional[Sequence[Mapping[str, Any]]] = None,
    active_slots: Optional[Sequence[Mapping[str, Any]]] = None,
    transport_backend: str = "sqlite",
    repo_hash: str = "",
    worktree_id: str = "main",
) -> Dict[str, Any]:
    """Build a vendor-neutral local A2A Agent Card without leaking local filesystem paths."""
    eff_node = _clean_ascii(node_id or "", max_len=48)
    eff_repo_hash = _clean_ascii(repo_hash or "", max_len=32)
    eff_wt = _clean_ascii(worktree_id or "main", max_len=64)

    if project_root is not None and (not eff_repo_hash or not eff_node):
        from conv_mesh.health import get_local_node_id
        from conv_mesh.paths import resolve_git_common_dir

        info = resolve_git_common_dir(Path(project_root).expanduser().resolve())
        if not eff_repo_hash:
            eff_repo_hash = info.repo_hash[:16]
        if not worktree_id or worktree_id == "main":
            eff_wt = info.worktree_id or "main"
        if not eff_node:
            eff_node = get_local_node_id()
    if not eff_node:
        eff_node = "local"

    clean_url = _clean_ascii(transport_url or "stdio://conv-mesh-mcp", max_len=160)
    parsed_url = urllib.parse.urlparse(clean_url)
    if parsed_url.scheme.lower() != "stdio" or not parsed_url.netloc:
        clean_url = "stdio://conv-mesh-mcp"

    peers_out = _sanitize_peer_rows(active_peers)
    slots_out = _sanitize_slot_rows(active_slots)

    return {
        "protocolVersion": A2A_PROTOCOL_VERSION,
        "name": "conv-mesh",
        "description": (
            "Local multi-agent concurrency plane providing compute slot arbitration, "
            "lockfile optimistic concurrency control, serialized git worktree merge queues, "
            "and cross-session peer mailbox routing."
        ),
        "url": clean_url,
        "version": _clean_ascii(version or _PKG_VERSION, max_len=32),
        "preferredTransport": "JSONRPC",
        "capabilities": {
            "streaming": False,
            "pushNotifications": False,
            "stateTransitionHistory": True,
            "extensions": {
                "conv_mesh": {
                    "node_id": eff_node,
                    "repo_hash": eff_repo_hash,
                    "worktree_id": eff_wt,
                    "transport_backend": _clean_ascii(transport_backend or "sqlite", max_len=24),
                    "active_peer_count": len(peers_out),
                    "active_slot_count": len(slots_out),
                    "active_peers": peers_out,
                    "active_slots": slots_out,
                    "a2a_bridge_enabled": is_a2a_bridge_enabled(),
                }
            },
        },
        "defaultInputModes": ["application/json", "text/plain"],
        "defaultOutputModes": ["application/json", "text/plain"],
        "skills": [
            {
                "id": "compute-slot-arbitration",
                "name": "Compute Slot Arbitration",
                "description": (
                    "Lease exclusive, shared-parent, and drain compute slots with monotonic "
                    "fencing tokens and post-release health checks."
                ),
                "tags": ["concurrency", "gpu", "slots", "leases"],
            },
            {
                "id": "lockfile-occ",
                "name": "Lockfile Optimistic Concurrency Control",
                "description": (
                    "Coordinate exclusive lockfile edits with SHA-256 compare-and-swap guards "
                    "and advisory file leases across worktrees."
                ),
                "tags": ["lockfiles", "occ", "files", "coordination"],
            },
            {
                "id": "worktree-merge-queue",
                "name": "Serialized Git Worktree Merge Queue",
                "description": (
                    "Isolate parallel branches in linked git worktrees and serialize "
                    "merge-tree verification before advancing target refs."
                ),
                "tags": ["git", "worktrees", "merge-queue"],
            },
            {
                "id": "peer-mailbox",
                "name": "Peer Mailbox Q&A",
                "description": (
                    "Exchange targeted questions and answers between parallel local IDE "
                    "conversations without invalidating prompt prefix caches."
                ),
                "tags": ["mailbox", "a2a", "messaging"],
            },
        ],
    }


def mailbox_message_to_a2a_task(msg: Mapping[str, Any]) -> Dict[str, Any]:
    """Translate a conv-mesh mailbox entry into an A2A Task envelope."""
    msg_id = _clean_ascii(msg.get("msg_id") or msg.get("id") or f"task_{uuid.uuid4().hex[:12]}", max_len=96)
    from_cid = _clean_ascii(msg.get("from_cid") or "", max_len=96)
    to_cid = _clean_ascii(msg.get("to_cid") or "*", max_len=96)
    subject = _clean_ascii(msg.get("subject") or "", max_len=240)
    body = _clean_ascii(msg.get("body") or msg.get("question") or "", max_len=4096)
    raw_status = str(msg.get("status") or "OPEN").strip().upper()
    a2a_state = _MAILBOX_TO_A2A_STATE.get(raw_status, "working")
    answer = _clean_ascii(msg.get("reply_body") or msg.get("answer") or "", max_len=4096)
    answered_by = _clean_ascii(msg.get("reply_cid") or msg.get("answered_by") or "", max_len=96)
    created_ns = int(msg.get("created_ns") or 0)
    answered_ns = int(msg.get("answered_ns") or 0)
    expires_ns = int(msg.get("expires_ns") or 0)

    user_parts: List[Dict[str, Any]] = []
    if subject:
        user_parts.append({"kind": "text", "text": f"Subject: {subject}"})
    if body:
        user_parts.append({"kind": "text", "text": body})
    if not user_parts:
        user_parts.append({"kind": "text", "text": ""})

    history: List[Dict[str, Any]] = [
        {
            "role": "user",
            "messageId": f"{msg_id}:ask",
            "parts": user_parts,
            "metadata": {
                "from_cid": from_cid,
                "to_cid": to_cid,
                "subject": subject,
            },
        }
    ]

    artifacts: List[Dict[str, Any]] = []
    if answer or raw_status == "ANSWERED":
        history.append(
            {
                "role": "agent",
                "messageId": f"{msg_id}:answer",
                "parts": [{"kind": "text", "text": answer}],
                "metadata": {"answered_by": answered_by},
            }
        )
        artifacts.append(
            {
                "artifactId": f"{msg_id}:response",
                "name": "peer-answer",
                "parts": [{"kind": "text", "text": answer}],
            }
        )

    eff_ns = answered_ns if answered_ns > 0 else (created_ns or time.time_ns())
    dt = datetime.fromtimestamp(eff_ns / 1_000_000_000.0, tz=timezone.utc)
    iso_timestamp = dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}Z"

    return {
        "id": msg_id,
        "contextId": from_cid or to_cid or "local",
        "status": {
            "state": a2a_state,
            "timestamp": iso_timestamp,
        },
        "history": history,
        "artifacts": artifacts,
        "metadata": {
            "source": "conv_mesh.mailbox",
            "mailbox_status": raw_status,
            "from_cid": from_cid,
            "to_cid": to_cid,
            "subject": subject,
            "answered_by": answered_by,
            "created_ns": created_ns,
            "answered_ns": answered_ns,
            "expires_ns": expires_ns,
        },
    }


def a2a_task_to_mailbox_ask(
    task: Mapping[str, Any],
    *,
    default_from_cid: str = "",
    default_to_cid: str = "*",
    default_ttl_sec: float = 3600.0,
) -> Dict[str, Any]:
    """Translate an A2A Task or Message payload into conv-mesh ask_peer parameters."""
    if not isinstance(task, Mapping):
        raise ValueError("A2A task payload must be a mapping.")

    meta = task.get("metadata") if isinstance(task.get("metadata"), Mapping) else {}
    task_id = _clean_ascii(task.get("id") or task.get("taskId") or "", max_len=96)
    from_cid = _clean_ascii(
        meta.get("from_cid") or task.get("contextId") or default_from_cid or "a2a_peer",
        max_len=96,
    )
    to_cid = _clean_ascii(meta.get("to_cid") or default_to_cid or "*", max_len=96)
    subject = _clean_ascii(meta.get("subject") or "", max_len=240)

    text_chunks: List[str] = []
    # Support both full Task (history/message) and standalone Message (parts) shapes
    candidate_msgs: List[Mapping[str, Any]] = []
    if isinstance(task.get("message"), Mapping):
        candidate_msgs.append(task["message"])
    elif isinstance(task.get("history"), Sequence) and not isinstance(task.get("history"), (str, bytes)):
        for item in task["history"]:
            if isinstance(item, Mapping) and str(item.get("role") or "user").lower() == "user":
                candidate_msgs.append(item)
                break
    elif isinstance(task.get("parts"), Sequence):
        candidate_msgs.append(task)

    for cm in candidate_msgs:
        cm_meta = cm.get("metadata") if isinstance(cm.get("metadata"), Mapping) else {}
        if not subject and cm_meta.get("subject"):
            subject = _clean_ascii(cm_meta.get("subject"), max_len=240)
        if not meta.get("from_cid") and cm_meta.get("from_cid"):
            from_cid = _clean_ascii(cm_meta.get("from_cid"), max_len=96)
        if not meta.get("to_cid") and cm_meta.get("to_cid"):
            to_cid = _clean_ascii(cm_meta.get("to_cid"), max_len=96)
        parts = cm.get("parts")
        if isinstance(parts, Sequence) and not isinstance(parts, (str, bytes)):
            for part in parts:
                if not isinstance(part, Mapping):
                    continue
                txt = _clean_ascii(part.get("text") or "", max_len=4096)
                if not txt:
                    continue
                if txt.startswith("Subject:") and not subject:
                    subject = txt[len("Subject:") :].strip()[:240]
                elif txt.startswith("Subject:") and txt[len("Subject:") :].strip() == subject:
                    continue
                else:
                    text_chunks.append(txt)

    body = "\n".join(text_chunks).strip()
    if not subject:
        first_line = body.splitlines()[0] if body else "A2A Peer Task"
        subject = first_line[:120]

    ttl_val = float(default_ttl_sec)
    raw_ttl = meta.get("ttl_sec")
    if isinstance(raw_ttl, (int, float)) and not isinstance(raw_ttl, bool):
        cand_ttl = float(raw_ttl)
        if math.isfinite(cand_ttl) and cand_ttl > 0.0:
            ttl_val = cand_ttl

    return {
        "task_id": task_id,
        "from_cid": from_cid,
        "to_cid": to_cid,
        "subject": subject,
        "question": body,
        "body": body,
        "ttl_sec": ttl_val,
    }


def export_live_agent_card(
    project_root: Optional[Path | str] = None,
    *,
    db_path: Optional[Path | str] = None,
    data_dir: Optional[Path | str] = None,
    version: Optional[str] = None,
) -> Dict[str, Any]:
    """Read local mesh status without mutating SQLite and return a live Agent Card."""
    from conv_mesh.config import load_config
    from conv_mesh.health import get_local_node_id
    from conv_mesh.paths import resolve_db_path, resolve_git_common_dir

    root = Path(project_root).expanduser().resolve() if project_root is not None else Path.cwd().resolve()
    cfg = load_config(root, data_dir=data_dir)
    git_info = resolve_git_common_dir(root)
    eff_db = Path(db_path).expanduser().resolve() if db_path is not None else resolve_db_path(root, config=cfg)

    active_slots: List[Dict[str, Any]] = []
    peer_cids: Dict[str, Dict[str, Any]] = {}
    if eff_db.is_file():
        try:
            from conv_mesh.sqlite_backend import SqliteLocalBackend

            eff_prefix = str(getattr(cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
            snap = SqliteLocalBackend(
                db_path=eff_db,
                project_root=root,
                config=cfg,
                table_prefix=eff_prefix,
            ).status_snapshot()
            for row in snap.get("slots") or ():
                if str(row.get("health_state") or "") in ("HELD", "TAINTED_RECOVERY"):
                    active_slots.append(dict(row))
                ocid = str(row.get("owner_cid") or "").strip()
                if ocid:
                    peer_cids.setdefault(ocid, {"cid": ocid, "worktree_id": git_info.worktree_id, "live": True})
            for group in ("manifests", "advisory_files"):
                for row in snap.get(group) or ():
                    ocid = str(row.get("owner_cid") or "").strip()
                    if ocid:
                        peer_cids.setdefault(
                            ocid,
                            {
                                "cid": ocid,
                                "worktree_id": str(row.get("worktree_id") or git_info.worktree_id),
                                "live": True,
                            },
                        )
        except Exception:
            pass

    return build_local_agent_card(
        project_root=root,
        node_id=get_local_node_id(cfg),
        version=version or _PKG_VERSION,
        active_peers=list(peer_cids.values()),
        active_slots=active_slots,
        transport_backend=cfg.transport_backend,
        repo_hash=git_info.repo_hash[:16],
        worktree_id=git_info.worktree_id,
    )
