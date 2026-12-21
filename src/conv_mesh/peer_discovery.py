"""Pure-stdlib loopback peer discovery and liveness guard."""

from __future__ import annotations

import copy
import ipaddress
import json
import math
import os
import re
import socket
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

from conv_mesh.paths import resolve_db_path, resolve_workspace_root
from conv_mesh.protocols import HealthProvider

_FALSE_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_TABLE_PREFIX_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")

DEFAULT_LS_TIMEOUT_SEC = 1.5
DEFAULT_PEER_CACHE_TTL_SEC = 30.0
DEFAULT_PEER_BREAKER_COOLDOWN_SEC = 120.0
DEFAULT_PEER_SLOW_RPC_MS = 1200.0
MAX_DISCOVERY_CACHE_ENTRIES = 16

_CACHE_LOCK = threading.Lock()
_DISCOVERY_CACHE: Dict[Tuple[str, str, bool, bool, int], Tuple[float, Dict[str, Any]]] = {}
_BREAKER_STATE: Dict[str, Tuple[float, str]] = {}


def is_conv_live_peer_discovery_enabled() -> bool:
    raw = os.environ.get("CONV_MESH_ENABLE_LIVE_PEER_DISCOVERY", "1")
    return str(raw).strip().lower() not in _FALSE_ENV_VALUES


def is_peer_discovery_guard_enabled() -> bool:
    raw = os.environ.get("CONV_MESH_ENABLE_PEER_DISCOVERY_GUARD", "1")
    return str(raw).strip().lower() not in _FALSE_ENV_VALUES


def _env_float(name: str, default: float, *, minimum: float = 0.0) -> float:
    raw = os.environ.get(name)
    if raw is None or not str(raw).strip():
        return default
    try:
        val = float(raw)
        if not math.isfinite(val):
            return default
        return max(minimum, val)
    except (TypeError, ValueError):
        return default


def reset_peer_discovery_cache() -> None:
    with _CACHE_LOCK:
        _DISCOVERY_CACHE.clear()
        _BREAKER_STATE.clear()


def get_peer_discovery_guard_state(base_url: str = "") -> Dict[str, Any]:
    now_mono = time.monotonic()
    with _CACHE_LOCK:
        cache_entries = len(_DISCOVERY_CACHE)
        open_breakers: Dict[str, Dict[str, Any]] = {}
        for url_key, (until_mono, reason) in list(_BREAKER_STATE.items()):
            rem = round(until_mono - now_mono, 2)
            if rem > 0.0:
                open_breakers[url_key] = {"remaining_sec": rem, "reason": reason}
            else:
                _BREAKER_STATE.pop(url_key, None)
        target_breaker = open_breakers.get(base_url) if base_url else None
    return {
        "guard_enabled": is_peer_discovery_guard_enabled(),
        "cache_entries": cache_entries,
        "cache_cap": MAX_DISCOVERY_CACHE_ENTRIES,
        "cache_ttl_sec": _env_float("CONV_MESH_PEER_CACHE_TTL_SEC", DEFAULT_PEER_CACHE_TTL_SEC, minimum=0.0),
        "breaker_cooldown_sec": _env_float(
            "CONV_MESH_PEER_BREAKER_COOLDOWN_SEC", DEFAULT_PEER_BREAKER_COOLDOWN_SEC, minimum=1.0
        ),
        "slow_rpc_ms": _env_float("CONV_MESH_PEER_SLOW_RPC_MS", DEFAULT_PEER_SLOW_RPC_MS, minimum=50.0),
        "open_breakers": open_breakers,
        "target_breaker": target_breaker,
    }


def validate_loopback_ls_address(raw_addr: str) -> Tuple[bool, str, str]:
    raw = str(raw_addr or "").strip()
    if not raw:
        return False, "", "LS_ADDRESS_UNSET"
    candidate = raw if "://" in raw else f"http://{raw}"
    parsed = urllib.parse.urlparse(candidate)
    if parsed.scheme not in ("http", "https"):
        return False, "", f"SSRF_INVALID_SCHEME:{parsed.scheme}"
    host = (parsed.hostname or "").strip().lower()
    if not host:
        return False, "", "SSRF_EMPTY_HOST"

    is_loopback = host == "localhost"
    if not is_loopback:
        try:
            ip_obj = ipaddress.ip_address(host)
            is_loopback = ip_obj.is_loopback
        except ValueError:
            is_loopback = False

    if not is_loopback:
        return False, "", f"SSRF_NON_LOOPBACK_REJECTED:{host}"

    try:
        port = parsed.port
    except ValueError:
        return False, "", "SSRF_INVALID_PORT"
    if port is None or port <= 0 or port > 65535:
        return False, "", "SSRF_INVALID_PORT"

    netloc = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    return True, f"{parsed.scheme}://{netloc}", ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.URLError(f"SSRF_REDIRECT_BLOCKED:HTTP_{code}")


_LOOPBACK_NO_PROXY_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}),
    _NoRedirectHandler(),
)


def _post_connect_json(
    base_url: str,
    rpc_path: str,
    body: Dict[str, Any],
    *,
    csrf_token: str = "",
    timeout_sec: float = DEFAULT_LS_TIMEOUT_SEC,
) -> Tuple[bool, Dict[str, Any], str]:
    url = f"{base_url.rstrip('/')}/{rpc_path.lstrip('/')}"
    payload_bytes = json.dumps(body, allow_nan=False).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "Connect-Protocol-Version": "1",
    }
    if csrf_token:
        headers["x-antigravity-csrf-token"] = csrf_token
    req = urllib.request.Request(url, data=payload_bytes, headers=headers, method="POST")
    try:
        with _LOOPBACK_NO_PROXY_OPENER.open(req, timeout=max(0.1, float(timeout_sec))) as resp:
            raw_text = resp.read(2 * 1024 * 1024).decode("utf-8", errors="replace")
            data = json.loads(raw_text) if raw_text.strip() else {}
            if not isinstance(data, dict):
                return False, {}, "NON_OBJECT_RESPONSE"
            return True, data, ""
    except urllib.error.HTTPError as exc:
        return False, {}, f"HTTP_{exc.code}"
    except (TimeoutError, socket.timeout):
        return False, {}, "RPC_TIMEOUT"
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)) or "timed out" in str(exc.reason).lower():
            return False, {}, "RPC_TIMEOUT"
        return False, {}, f"RPC_UNAVAILABLE:{type(exc).__name__}"
    except Exception as exc:
        if "timed out" in str(exc).lower():
            return False, {}, "RPC_TIMEOUT"
        return False, {}, f"RPC_UNAVAILABLE:{type(exc).__name__}"


def _read_local_mesh_peer_stats_ro(
    db_path: Path,
    now_ns: int,
    *,
    table_prefix: str = "mesh_",
) -> Dict[str, Dict[str, Any]]:
    stats: Dict[str, Dict[str, Any]] = {}
    if not db_path.is_file():
        return stats
    eff_prefix = table_prefix if _TABLE_PREFIX_RE.match(table_prefix) else "mesh_"
    slots_table = f"{eff_prefix}slots"
    encoded = quote(db_path.resolve().as_posix(), safe="/:")
    if not encoded.startswith("/"):
        encoded = "/" + encoded
    uri = f"file:{encoded}?mode=ro"
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=1.0)
        conn.row_factory = sqlite3.Row
        tables = {
            str(r[0])
            for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        }
        if "file_leases" in tables:
            fl_cols = {str(c[1]) for c in conn.execute("PRAGMA table_info(file_leases)").fetchall()}
            fl_parent_sel = ", parent_run_id" if "parent_run_id" in fl_cols else ""
            for r in conn.execute(
                f"SELECT owner_cid, worktree_id, canonical_rel_path, intent_summary, acquired_ns{fl_parent_sel} "
                "FROM file_leases WHERE expires_ns > ? ORDER BY acquired_ns DESC",
                (now_ns,),
            ).fetchall():
                cid = str(r["owner_cid"] or "").strip()
                if not cid:
                    continue
                entry = stats.setdefault(
                    cid,
                    {
                        "file_leases": 0,
                        "compute_leases": 0,
                        "last_seen_ns": 0,
                        "last_worktree": "",
                        "last_file": "",
                        "last_slot": "",
                        "last_intent": "",
                        "parent_cid": "",
                    },
                )
                entry["file_leases"] = int(entry["file_leases"]) + 1
                acq_ns = int(r["acquired_ns"] or 0)
                if acq_ns >= int(entry["last_seen_ns"]):
                    entry["last_seen_ns"] = acq_ns
                if not entry["last_file"]:
                    entry["last_worktree"] = str(r["worktree_id"] or "main").strip()
                    entry["last_file"] = str(r["canonical_rel_path"] or "").strip()
                if not entry["last_intent"]:
                    entry["last_intent"] = str(r["intent_summary"] or "").strip()
                if fl_parent_sel and not entry["parent_cid"]:
                    raw_pr = str(r["parent_run_id"] or "").strip()
                    if _is_parent_cid_token(raw_pr, cid):
                        entry["parent_cid"] = raw_pr
        if slots_table in tables:
            sl_cols = {str(c[1]) for c in conn.execute(f"PRAGMA table_info({slots_table})").fetchall()}
            sl_parent_sel = ", parent_run_id" if "parent_run_id" in sl_cols else ""
            for r in conn.execute(
                f"SELECT owner_cid, slot_key, intent_summary, heartbeat_ns{sl_parent_sel} "
                f"FROM {slots_table} WHERE owner_cid != '' AND owner_cid != 'SHARED_PARENT' "
                "AND expires_ns > ? ORDER BY heartbeat_ns DESC",
                (now_ns,),
            ).fetchall():
                cid = str(r["owner_cid"] or "").strip()
                if not cid:
                    continue
                entry = stats.setdefault(
                    cid,
                    {
                        "file_leases": 0,
                        "compute_leases": 0,
                        "last_seen_ns": 0,
                        "last_worktree": "",
                        "last_file": "",
                        "last_slot": "",
                        "last_intent": "",
                        "parent_cid": "",
                    },
                )
                entry["compute_leases"] = int(entry["compute_leases"]) + 1
                hb_ns = int(r["heartbeat_ns"] or 0)
                if hb_ns >= int(entry["last_seen_ns"]):
                    entry["last_seen_ns"] = hb_ns
                if not entry["last_slot"]:
                    entry["last_slot"] = str(r["slot_key"] or "").strip()
                if not entry["last_intent"]:
                    entry["last_intent"] = str(r["intent_summary"] or "").strip()
                if sl_parent_sel and not entry["parent_cid"]:
                    raw_pr = str(r["parent_run_id"] or "").strip()
                    if _is_parent_cid_token(raw_pr, cid):
                        entry["parent_cid"] = raw_pr
    except Exception:
        pass
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
    return stats


def _classify_ls_conversation(item: Dict[str, Any]) -> Dict[str, Any]:
    cid = str(
        item.get("conversationId")
        or item.get("id")
        or item.get("conversation_id")
        or ""
    ).strip()
    title = str(item.get("title") or item.get("name") or "").strip()[:120]
    parent_cid = str(
        item.get("parentConversationId")
        or item.get("parent_conversation_id")
        or item.get("parentId")
        or ""
    ).strip()
    root_cid = str(
        item.get("rootConversationId")
        or item.get("root_conversation_id")
        or parent_cid
        or cid
    ).strip()
    run_state = str(item.get("runState") or item.get("run_state") or "RUN_STATE_UNSPECIFIED").strip().upper()
    is_archived = bool(item.get("archived") or item.get("isArchived") or item.get("is_archived") or False)
    is_running = "RUNNING" in run_state

    if is_archived:
        peer_class = "ARCHIVED"
    elif parent_cid:
        peer_class = "CHILD_AGENT"
    elif is_running:
        peer_class = "ACTIVE_TOP_LEVEL"
    else:
        peer_class = "IDLE_TOP_LEVEL"

    return {
        "cid": cid,
        "title": title,
        "peer_class": peer_class,
        "run_state": run_state,
        "is_running": is_running,
        "is_archived": is_archived,
        "parent_cid": parent_cid,
        "root_cid": root_cid,
    }


def _match_stats_for_cid(cid: str, local_stats: Dict[str, Dict[str, Any]]) -> Dict[str, Any]:
    if cid in local_stats:
        return local_stats[cid]
    low = cid.lower()
    for k, v in local_stats.items():
        kl = k.lower()
        if len(kl) >= 8 and (low.startswith(kl) or kl.startswith(low)):
            return v
    return {"file_leases": 0, "compute_leases": 0, "last_seen_ns": 0}


def _derive_peer_label(st: Dict[str, Any]) -> str:
    wt = str(st.get("last_worktree") or "").strip()
    fpath = str(st.get("last_file") or "").strip()
    slot = str(st.get("last_slot") or "").strip()
    intent = str(st.get("last_intent") or "").strip()
    parts: List[str] = []
    if fpath:
        short_file = fpath.rsplit("/", 1)[-1]
        parts.append(f"{wt}:{short_file}" if wt and wt != "main" else short_file)
    if slot:
        short_slot = slot.split(":", 1)[-1] if ":" in slot else slot
        parts.append(f"[{short_slot}]")
    if not parts and intent:
        parts.append(intent[:40])
    raw_lbl = " ".join(parts).strip()
    return raw_lbl.encode("ascii", errors="ignore").decode("ascii")[:64]


def _is_parent_cid_token(parent_cid: str, child_cid: str) -> bool:
    clean_p = str(parent_cid or "").strip()
    clean_c = str(child_cid or "").strip()
    if not clean_p or clean_p.upper() == "SHARED_PARENT":
        return False
    if clean_p.lower() == clean_c.lower():
        return False
    low = clean_p.lower()
    if low.startswith(("run_", "bench_", "wave_", "job_", "batch_", "smoke_")):
        return False
    return True


def _build_fallback_peers(local_stats: Dict[str, Dict[str, Any]], now_ns: int) -> List[Dict[str, Any]]:
    recent_cutoff = now_ns - int(600 * 1_000_000_000)
    peers: List[Dict[str, Any]] = []
    promoted_roots: Dict[str, Dict[str, Any]] = {}
    for cid, st in sorted(local_stats.items(), key=lambda kv: (-int(kv[1].get("last_seen_ns", 0)), kv[0])):
        fl = int(st.get("file_leases", 0))
        cl = int(st.get("compute_leases", 0))
        last_ns = int(st.get("last_seen_ns", 0))
        active = (fl + cl > 0) or (last_ns >= recent_cutoff)
        raw_parent = str(st.get("parent_cid") or "").strip()
        is_child = _is_parent_cid_token(raw_parent, cid)
        if is_child:
            peer_class = "CHILD_AGENT"
            parent_cid = raw_parent
            root_cid = raw_parent
            pr_entry = promoted_roots.setdefault(
                raw_parent,
                {"active": False, "last_seen_ns": 0, "child_sample": cid, "slot": str(st.get("last_slot") or "")},
            )
            if active:
                pr_entry["active"] = True
            if last_ns > int(pr_entry["last_seen_ns"]):
                pr_entry["last_seen_ns"] = last_ns
        else:
            peer_class = "ACTIVE_TOP_LEVEL" if active else "IDLE_TOP_LEVEL"
            parent_cid = ""
            root_cid = cid
        peers.append(
            {
                "cid": cid,
                "title": "",
                "label": _derive_peer_label(st),
                "peer_class": peer_class,
                "run_state": "RUN_STATE_RUNNING" if active else "RUN_STATE_IDLE",
                "is_running": active,
                "is_archived": False,
                "parent_cid": parent_cid,
                "root_cid": root_cid,
                "active_file_leases": fl,
                "active_compute_leases": cl,
                "last_seen_ns": last_ns,
                "source": "FALLBACK_LOCAL_RO",
            }
        )
    existing_cids = {str(p["cid"]).lower() for p in peers}
    for root_cid, info in sorted(promoted_roots.items(), key=lambda kv: (-int(kv[1]["last_seen_ns"]), kv[0])):
        if root_cid.lower() in existing_cids:
            continue
        r_active = bool(info["active"])
        child_short = str(info["child_sample"])[:8]
        slot_tag = str(info.get("slot") or "")
        short_slot = slot_tag.split(":", 1)[-1] if ":" in slot_tag else slot_tag
        lbl = f"root of {child_short} [{short_slot}]" if short_slot else f"root of {child_short}"
        peers.append(
            {
                "cid": root_cid,
                "title": "",
                "label": lbl.encode("ascii", errors="ignore").decode("ascii")[:64],
                "peer_class": "ACTIVE_TOP_LEVEL" if r_active else "IDLE_TOP_LEVEL",
                "run_state": "RUN_STATE_RUNNING" if r_active else "RUN_STATE_IDLE",
                "is_running": r_active,
                "is_archived": False,
                "parent_cid": "",
                "root_cid": root_cid,
                "active_file_leases": 0,
                "active_compute_leases": 0,
                "last_seen_ns": int(info["last_seen_ns"]),
                "source": "FALLBACK_LOCAL_RO",
            }
        )
    rank = {"ACTIVE_TOP_LEVEL": 0, "IDLE_TOP_LEVEL": 1, "CHILD_AGENT": 2, "ARCHIVED": 3}
    peers.sort(key=lambda p: (rank.get(str(p.get("peer_class")), 9), -int(p.get("last_seen_ns", 0)), str(p.get("cid", ""))))
    return peers


def discover_live_peers(
    *,
    db_path: Optional[Path | str] = None,
    project_root: Optional[Path | str] = None,
    include_archived: bool = False,
    include_children: bool = False,
    page_size: int = 25,
    timeout_sec: float = DEFAULT_LS_TIMEOUT_SEC,
    ls_address: Optional[str] = None,
    csrf_token: Optional[str] = None,
    bypass_cache: bool = False,
    health_provider: Optional[HealthProvider] = None,
    table_prefix: str = "mesh_",
) -> Dict[str, Any]:
    t0 = time.perf_counter()
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    resolved_db = resolve_db_path(eff_root, db_path=db_path)
    now_ns = time.time_ns()
    local_stats = _read_local_mesh_peer_stats_ro(resolved_db, now_ns, table_prefix=table_prefix)

    if not is_conv_live_peer_discovery_enabled():
        peers = _build_fallback_peers(local_stats, now_ns)
        return {
            "ok": True,
            "enabled": False,
            "source": "DISABLED_BY_FLAG",
            "live_service_reachable": False,
            "peers": peers,
            "active_top_level_cids": [p["cid"] for p in peers if p["peer_class"] == "ACTIVE_TOP_LEVEL"],
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    raw_addr = ls_address if ls_address is not None else os.environ.get("ANTIGRAVITY_LS_ADDRESS", "")
    eff_csrf = csrf_token if csrf_token is not None else os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "")
    addr_ok, base_url, addr_err = validate_loopback_ls_address(raw_addr)
    guard_enabled = is_peer_discovery_guard_enabled()
    eff_page_size = max(1, min(100, int(page_size)))
    cache_key = (base_url, str(resolved_db), bool(include_archived), bool(include_children), eff_page_size)
    cache_ttl_sec = _env_float("CONV_MESH_PEER_CACHE_TTL_SEC", DEFAULT_PEER_CACHE_TTL_SEC, minimum=0.0)
    breaker_cooldown_sec = _env_float(
        "CONV_MESH_PEER_BREAKER_COOLDOWN_SEC", DEFAULT_PEER_BREAKER_COOLDOWN_SEC, minimum=1.0
    )
    slow_rpc_ms = _env_float("CONV_MESH_PEER_SLOW_RPC_MS", DEFAULT_PEER_SLOW_RPC_MS, minimum=50.0)

    if addr_ok:
        now_mono = time.monotonic()
        if guard_enabled and not bypass_cache and cache_ttl_sec > 0.0:
            with _CACHE_LOCK:
                cached = _DISCOVERY_CACHE.get(cache_key)
                if cached is not None and (now_mono - cached[0]) < cache_ttl_sec:
                    cached_payload = copy.deepcopy(cached[1])
                    for p in cached_payload.get("peers", []):
                        st = _match_stats_for_cid(str(p.get("cid") or ""), local_stats)
                        p["active_file_leases"] = int(st.get("file_leases", 0))
                        p["active_compute_leases"] = int(st.get("compute_leases", 0))
                        p["last_seen_ns"] = int(st.get("last_seen_ns", 0))
                    cached_payload["cache_hit"] = True
                    cached_payload["elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
                    return cached_payload

        if guard_enabled and health_provider is not None:
            try:
                adm = health_provider.evaluate_admission(eff_root)
            except Exception:
                adm = None
            if isinstance(adm, dict):
                peers = _build_fallback_peers(local_stats, now_ns)
                return {
                    "ok": True,
                    "enabled": True,
                    "source": "FALLBACK_LOCAL_RO",
                    "fallback_reason": str(adm.get("reason") or "HEALTH_ADMISSION_LOCAL_RO_BYPASS"),
                    "ram_bypass_triggered": True,
                    "ram_bypass_metrics": dict(adm.get("metrics") or {}),
                    "cache_hit": False,
                    "circuit_breaker_open": False,
                    "live_service_reachable": False,
                    "peers": peers,
                    "active_top_level_cids": [p["cid"] for p in peers if p["peer_class"] == "ACTIVE_TOP_LEVEL"],
                    "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                }

        if guard_enabled:
            with _CACHE_LOCK:
                br = _BREAKER_STATE.get(base_url)
                if br is not None:
                    if now_mono < br[0]:
                        rem_sec = round(br[0] - now_mono, 2)
                        peers = _build_fallback_peers(local_stats, now_ns)
                        return {
                            "ok": True,
                            "enabled": True,
                            "source": "FALLBACK_LOCAL_RO",
                            "fallback_reason": f"CIRCUIT_BREAKER_OPEN:{br[1]}",
                            "circuit_breaker_open": True,
                            "circuit_breaker_remaining_sec": rem_sec,
                            "cache_hit": False,
                            "live_service_reachable": False,
                            "peers": peers,
                            "active_top_level_cids": [
                                p["cid"] for p in peers if p["peer_class"] == "ACTIVE_TOP_LEVEL"
                            ],
                            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                        }
                    _BREAKER_STATE.pop(base_url, None)

        req_body: Dict[str, Any] = {
            "includeArchived": bool(include_archived),
            "pageSize": eff_page_size,
        }
        if not include_children:
            req_body["parentConversationId"] = ""

        rpc_t0 = time.perf_counter()
        rpc_ok, data, rpc_err = _post_connect_json(
            base_url,
            "product.v1.ConversationService/ListConversations",
            req_body,
            csrf_token=eff_csrf,
            timeout_sec=timeout_sec,
        )
        rpc_elapsed_ms = round((time.perf_counter() - rpc_t0) * 1000.0, 2)
        if rpc_ok:
            raw_list = data.get("conversations") or data.get("items") or []
            peers = []
            seen_cids = set()
            if isinstance(raw_list, list):
                for item in raw_list:
                    if not isinstance(item, dict):
                        continue
                    cls = _classify_ls_conversation(item)
                    cid = cls["cid"]
                    if not cid or cid in seen_cids:
                        continue
                    seen_cids.add(cid)
                    st = _match_stats_for_cid(cid, local_stats)
                    cls["active_file_leases"] = int(st.get("file_leases", 0))
                    cls["active_compute_leases"] = int(st.get("compute_leases", 0))
                    cls["last_seen_ns"] = int(st.get("last_seen_ns", 0))
                    cls["label"] = cls.get("title") or _derive_peer_label(st)
                    cls["source"] = "CONVERSATION_SERVICE"
                    peers.append(cls)

            rank = {"ACTIVE_TOP_LEVEL": 0, "IDLE_TOP_LEVEL": 1, "CHILD_AGENT": 2, "ARCHIVED": 3}
            peers.sort(
                key=lambda p: (
                    rank.get(p["peer_class"], 9),
                    -(p["active_file_leases"] + p["active_compute_leases"]),
                    -p["last_seen_ns"],
                    p["cid"],
                )
            )
            slow_tripped = False
            if guard_enabled and rpc_elapsed_ms > slow_rpc_ms:
                slow_tripped = True
                with _CACHE_LOCK:
                    _BREAKER_STATE[base_url] = (
                        time.monotonic() + breaker_cooldown_sec,
                        f"SLOW_RPC_{rpc_elapsed_ms:.0f}MS",
                    )

            result_payload: Dict[str, Any] = {
                "ok": True,
                "enabled": True,
                "source": "CONVERSATION_SERVICE",
                "live_service_reachable": True,
                "cache_hit": False,
                "circuit_breaker_open": slow_tripped,
                "rpc_elapsed_ms": rpc_elapsed_ms,
                "peers": peers,
                "active_top_level_cids": [p["cid"] for p in peers if p["peer_class"] == "ACTIVE_TOP_LEVEL"],
                "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            }
            if guard_enabled and cache_ttl_sec > 0.0:
                with _CACHE_LOCK:
                    if len(_DISCOVERY_CACHE) >= MAX_DISCOVERY_CACHE_ENTRIES:
                        oldest_key = min(_DISCOVERY_CACHE.items(), key=lambda kv: kv[1][0])[0]
                        _DISCOVERY_CACHE.pop(oldest_key, None)
                    _DISCOVERY_CACHE[cache_key] = (time.monotonic(), copy.deepcopy(result_payload))
            return result_payload

        if guard_enabled and (
            rpc_err == "RPC_TIMEOUT"
            or rpc_elapsed_ms >= slow_rpc_ms
            or rpc_err.startswith("RPC_UNAVAILABLE:")
        ):
            with _CACHE_LOCK:
                _BREAKER_STATE[base_url] = (time.monotonic() + breaker_cooldown_sec, rpc_err)
        fallback_reason = rpc_err
    else:
        fallback_reason = addr_err

    peers = _build_fallback_peers(local_stats, now_ns)
    return {
        "ok": True,
        "enabled": True,
        "source": "FALLBACK_LOCAL_RO",
        "fallback_reason": fallback_reason,
        "cache_hit": False,
        "circuit_breaker_open": bool(guard_enabled and addr_ok and base_url in _BREAKER_STATE),
        "live_service_reachable": False,
        "peers": peers,
        "active_top_level_cids": [p["cid"] for p in peers if p["peer_class"] == "ACTIVE_TOP_LEVEL"],
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def inspect_peer_target_liveness(
    target_cid: str,
    *,
    db_path: Optional[Path | str] = None,
    project_root: Optional[Path | str] = None,
    timeout_sec: float = DEFAULT_LS_TIMEOUT_SEC,
    ls_address: Optional[str] = None,
    csrf_token: Optional[str] = None,
    health_provider: Optional[HealthProvider] = None,
    table_prefix: str = "mesh_",
) -> Dict[str, Any]:
    clean_to = str(target_cid or "").strip()
    if not clean_to or clean_to == "*":
        return {
            "checked": False,
            "should_reject": False,
            "reason": "BROADCAST_ALLOWED",
            "live_service_reachable": False,
        }
    if not is_conv_live_peer_discovery_enabled():
        return {
            "checked": False,
            "should_reject": False,
            "reason": "DISCOVERY_DISABLED",
            "live_service_reachable": False,
        }

    disc = discover_live_peers(
        db_path=db_path,
        project_root=project_root,
        include_archived=True,
        include_children=True,
        timeout_sec=timeout_sec,
        ls_address=ls_address,
        csrf_token=csrf_token,
        health_provider=health_provider,
        table_prefix=table_prefix,
    )
    if not disc.get("live_service_reachable"):
        return {
            "checked": False,
            "should_reject": False,
            "reason": "LIVE_SERVICE_OFFLINE_OPEN",
            "live_service_reachable": False,
            "active_top_level_cids": disc.get("active_top_level_cids", []),
        }

    matched: Optional[Dict[str, Any]] = None
    low_to = clean_to.lower()
    for p in disc.get("peers", []):
        pcid = str(p.get("cid") or "").lower()
        if pcid == low_to or (len(low_to) >= 8 and pcid.startswith(low_to)):
            matched = p
            break

    if matched is None:
        raw_addr = ls_address if ls_address is not None else os.environ.get("ANTIGRAVITY_LS_ADDRESS", "")
        eff_csrf = csrf_token if csrf_token is not None else os.environ.get("ANTIGRAVITY_CSRF_TOKEN", "")
        addr_ok, base_url, _ = validate_loopback_ls_address(raw_addr)
        if addr_ok:
            ok_get, conv_data, _ = _post_connect_json(
                base_url,
                "product.v1.ConversationService/GetConversation",
                {"conversationId": clean_to},
                csrf_token=eff_csrf,
                timeout_sec=timeout_sec,
            )
            if ok_get:
                conv_obj = conv_data.get("conversation") if isinstance(conv_data.get("conversation"), dict) else conv_data
                if isinstance(conv_obj, dict) and (conv_obj.get("conversationId") or conv_obj.get("id")):
                    matched = _classify_ls_conversation(conv_obj)

    active_top = list(disc.get("active_top_level_cids") or [])
    if matched is None:
        return {
            "checked": True,
            "should_reject": False,
            "reason": "TARGET_NOT_FOUND_IN_LS",
            "live_service_reachable": True,
            "active_top_level_cids": active_top,
        }

    p_class = str(matched.get("peer_class") or "")
    is_archived = bool(matched.get("is_archived"))
    suggested_root = str(matched.get("root_cid") or matched.get("parent_cid") or "")
    if suggested_root == matched.get("cid"):
        suggested_root = active_top[0] if active_top else ""

    if is_archived or p_class in ("ARCHIVED", "IDLE_TOP_LEVEL", "CHILD_AGENT"):
        return {
            "checked": True,
            "should_reject": True,
            "reason": "INACTIVE_OR_CHILD_TARGET_REJECTED",
            "detail": f"Target conversation '{clean_to}' is {p_class} (run_state={matched.get('run_state')}).",
            "target_peer": matched,
            "suggested_root_cid": suggested_root,
            "active_top_level_cids": active_top,
            "live_service_reachable": True,
        }

    return {
        "checked": True,
        "should_reject": False,
        "reason": "TARGET_ELIGIBLE",
        "target_peer": matched,
        "suggested_root_cid": suggested_root,
        "active_top_level_cids": active_top,
        "live_service_reachable": True,
    }
