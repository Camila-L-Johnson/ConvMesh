"""Pure-stdlib async peer Q&A mailbox over SQLite WAL."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set
from urllib.parse import quote

from conv_mesh.paths import resolve_db_path, resolve_workspace_root

DEFAULT_MAILBOX_TTL_SEC = 3600.0
MIN_UUID_PREFIX_LEN = 8
_MAX_TTL_SEC = 86400.0 * 30.0
_SQLITE_INT64_MAX = (1 << 63) - 1

_UUID_FULL_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)
_UUID_PREFIX_RE = re.compile(r"^[0-9a-f]{8}[0-9a-f-]*$")

_EMOJI_RE = re.compile(
    "["
    "\U0001F300-\U0001F9FF"
    "\U0001FA00-\U0001FAFF"
    "\U00002600-\U000026FF"
    "\U00002700-\U000027BF"
    "\U0001F1E6-\U0001F1FF"
    "]",
    flags=re.UNICODE,
)

_EPHEMERAL_PATH_MARKERS = (
    "/.gemini/antigravity/brain/",
    "/.gemini/antigravity/scratch/",
    "/.gemini/antigravity-ide/brain/",
    "/.gemini/antigravity-ide/scratch/",
)

_MONOTONIC_LOCK = threading.Lock()
_LAST_MONOTONIC_NS = 0

_MAILBOX_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS mesh_mailbox (
        msg_id TEXT PRIMARY KEY,
        from_cid TEXT NOT NULL,
        to_cid TEXT NOT NULL DEFAULT '',
        msg_type TEXT NOT NULL DEFAULT 'QNA',
        status TEXT NOT NULL DEFAULT 'OPEN',
        topic_files_json TEXT NOT NULL DEFAULT '[]',
        subject TEXT NOT NULL DEFAULT '',
        body TEXT NOT NULL,
        reply_cid TEXT NOT NULL DEFAULT '',
        reply_body TEXT NOT NULL DEFAULT '',
        created_ns INTEGER NOT NULL,
        answered_ns INTEGER NOT NULL DEFAULT 0,
        expires_ns INTEGER NOT NULL DEFAULT 0
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_mesh_mailbox_to_status ON mesh_mailbox(to_cid, status)",
    "CREATE INDEX IF NOT EXISTS idx_mesh_mailbox_created_ns ON mesh_mailbox(created_ns)",
    """
    CREATE TABLE IF NOT EXISTS mesh_mailbox_deliveries (
        msg_id TEXT NOT NULL,
        recipient_cid TEXT NOT NULL,
        delivered_ns INTEGER NOT NULL,
        PRIMARY KEY (msg_id, recipient_cid)
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_mesh_mailbox_deliveries_rcp ON mesh_mailbox_deliveries(recipient_cid)",
)


def _mailbox_sidecar_path(db_path: Path) -> Path:
    return Path(f"{db_path}.mailbox_open")


def _touch_mailbox_sidecar(db_path: Path, exp_ns: int) -> None:
    try:
        sidecar = _mailbox_sidecar_path(db_path)
        sidecar.parent.mkdir(parents=True, exist_ok=True)
        sidecar.write_text(str(int(exp_ns)), encoding="ascii")
    except OSError:
        pass


def _unlink_mailbox_sidecar(db_path: Path, expected_mtime_ns: Optional[int] = None) -> None:
    try:
        sidecar = _mailbox_sidecar_path(db_path)
        if not sidecar.exists():
            return
        if expected_mtime_ns is not None:
            st = sidecar.stat()
            if int(st.st_mtime_ns) != int(expected_mtime_ns):
                return
        sidecar.unlink()
    except OSError:
        pass


def _next_now_ns(now_ns: Optional[int] = None) -> int:
    global _LAST_MONOTONIC_NS
    if now_ns is not None:
        return int(now_ns)
    cur = time.time_ns()
    with _MONOTONIC_LOCK:
        if cur <= _LAST_MONOTONIC_NS:
            cur = _LAST_MONOTONIC_NS + 1
        _LAST_MONOTONIC_NS = cur
        return cur


def _strip_emojis(text: Any) -> str:
    if text is None:
        return ""
    cleaned = _EMOJI_RE.sub("", str(text))
    return cleaned.encode("ascii", errors="ignore").decode("ascii")


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True, allow_nan=False)


def _validate_ttl_ns(ttl_sec: Any) -> tuple[bool, int, str]:
    if isinstance(ttl_sec, bool):
        return False, 0, "INVALID_TTL: boolean ttl_sec is not allowed"
    try:
        val = float(ttl_sec)
    except (TypeError, ValueError):
        return False, 0, f"INVALID_TTL: non-numeric ttl_sec={ttl_sec!r}"
    if not math.isfinite(val) or val <= 0.0 or val > _MAX_TTL_SEC:
        return False, 0, f"INVALID_TTL: ttl_sec={ttl_sec!r} must be finite and in (0, {_MAX_TTL_SEC}]"
    return True, max(1, int(val * 1_000_000_000)), ""


def _exact_cid_equal(cid_a: str, cid_b: str) -> bool:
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
    return bool(_UUID_FULL_RE.match(al) or (len(al) >= MIN_UUID_PREFIX_LEN and _UUID_PREFIX_RE.match(al)))


def _canonical_cid_token(cid: str) -> str:
    raw = str(cid or "").strip()
    if not raw:
        return ""
    low = raw.lower()
    if _UUID_FULL_RE.match(low) or (len(low) >= MIN_UUID_PREFIX_LEN and _UUID_PREFIX_RE.match(low)):
        return low
    return raw


def _canonical_mailbox_recipient_key(to_cid: str, caller_cid: str) -> str:
    raw_to = str(to_cid or "").strip()
    raw_caller = str(caller_cid or "").strip()
    if raw_to not in ("", "*"):
        return _canonical_cid_token(raw_to)
    return _canonical_cid_token(raw_caller)


def cids_match(cid_a: str, cid_b: str) -> bool:
    a = str(cid_a or "").strip()
    b = str(cid_b or "").strip()
    if not a or not b:
        return False
    if a == b:
        return True
    al = a.lower()
    bl = b.lower()
    a_full = bool(_UUID_FULL_RE.match(al))
    b_full = bool(_UUID_FULL_RE.match(bl))
    a_pref = bool(len(al) >= MIN_UUID_PREFIX_LEN and _UUID_PREFIX_RE.match(al))
    b_pref = bool(len(bl) >= MIN_UUID_PREFIX_LEN and _UUID_PREFIX_RE.match(bl))
    if al == bl and (a_full or a_pref):
        return True
    if a_full and b_pref and al.startswith(bl):
        return True
    if b_full and a_pref and bl.startswith(al):
        return True
    return False


def _is_ephemeral_non_repo_path(file_path: str | Path, project_root: Path) -> bool:
    raw = str(file_path or "").strip()
    if not raw:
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
        tmp_root = Path(tempfile.gettempdir()).resolve()
        if resolved.is_relative_to(tmp_root):
            return True
    except Exception:
        pass
    return False


def _normalize_rel_path(file_path: str | Path, project_root: Path) -> str:
    raw = str(file_path or "").strip()
    if not raw:
        return ""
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


def _open_ro_conn(db_path: Path) -> Optional[sqlite3.Connection]:
    if not db_path.is_file():
        return None
    posix_str = db_path.resolve().as_posix()
    encoded = quote(posix_str, safe="/:")
    if not encoded.startswith("/"):
        encoded = "/" + encoded
    conn = sqlite3.connect(f"file:{encoded}?mode=ro", uri=True, timeout=2.0)
    conn.row_factory = sqlite3.Row
    return conn


def _is_sqlite_busy_err(exc: BaseException) -> bool:
    msg = str(exc).lower()
    return "locked" in msg or "busy" in msg


def _open_rw_conn(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    last_exc: Optional[Exception] = None
    for attempt in range(6):
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = sqlite3.connect(str(db_path), timeout=5.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA busy_timeout=5000;")
            mode_row = conn.execute("PRAGMA journal_mode;").fetchone()
            if not mode_row or str(mode_row[0]).strip().lower() != "wal":
                conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("BEGIN IMMEDIATE")
            for stmt in _MAILBOX_SCHEMA_STATEMENTS:
                conn.execute(stmt)
            return conn
        except sqlite3.OperationalError as exc:
            last_exc = exc
            if conn is not None:
                try:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                except Exception:
                    pass
                try:
                    conn.close()
                except Exception:
                    pass
            if not _is_sqlite_busy_err(exc) or attempt >= 5:
                raise
            time.sleep(0.015 * (attempt + 1))
    if last_exc is not None:
        raise last_exc
    raise sqlite3.OperationalError("database is locked")


def ask_peer(
    from_cid: str,
    to_cid: str,
    question: str,
    *,
    topic_files: Sequence[str] = (),
    subject: str = "",
    ttl_sec: float = DEFAULT_MAILBOX_TTL_SEC,
    force: bool = False,
    db_path: Optional[Path | str] = None,
    project_root: Optional[Path | str] = None,
    ls_address: Optional[str] = None,
    csrf_token: Optional[str] = None,
    liveness_checker: Optional[Callable[..., Dict[str, Any]]] = None,
    now_ns: Optional[int] = None,
) -> Dict[str, Any]:
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    resolved_db = resolve_db_path(eff_root, db_path=db_path)

    clean_from = _strip_emojis(from_cid).strip()
    clean_to = _strip_emojis(to_cid if to_cid is not None else "*").strip() or "*"
    clean_q = _strip_emojis(question).strip()
    clean_subj = _strip_emojis(subject).strip()

    if not clean_from:
        return {"ok": False, "enabled": True, "reason": "INVALID_FROM_CID"}
    if not clean_q:
        return {"ok": False, "enabled": True, "reason": "EMPTY_QUESTION"}

    ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(ttl_sec)
    if not ttl_ok:
        return {"ok": False, "enabled": True, "reason": ttl_err}

    if not force and clean_to != "*":
        if liveness_checker is None:
            from conv_mesh.peer_discovery import inspect_peer_target_liveness

            checker: Callable[..., Dict[str, Any]] = inspect_peer_target_liveness
        else:
            checker = liveness_checker
        liveness = checker(
            clean_to,
            db_path=resolved_db,
            project_root=eff_root,
            ls_address=ls_address,
            csrf_token=csrf_token,
        )
        if liveness.get("should_reject"):
            return {
                "ok": False,
                "enabled": True,
                "reason": str(liveness.get("reason") or "INACTIVE_OR_CHILD_TARGET_REJECTED"),
                "detail": str(liveness.get("detail") or ""),
                "to_cid": clean_to,
                "suggested_root_cid": str(liveness.get("suggested_root_cid") or ""),
                "active_top_level_cids": list(liveness.get("active_top_level_cids") or []),
            }

    norm_topics_set: Set[str] = set()
    for tf in (topic_files or ()):
        raw_tf = str(tf or "").strip()
        if not raw_tf:
            continue
        rel_tf = _normalize_rel_path(raw_tf, eff_root)
        if not rel_tf:
            continue
        if _is_ephemeral_non_repo_path(raw_tf, eff_root) or _is_ephemeral_non_repo_path(rel_tf, eff_root):
            continue
        norm_topics_set.add(rel_tf)
    norm_topics = sorted(norm_topics_set)

    cur_ns = _next_now_ns(now_ns)
    exp_ns = min(_SQLITE_INT64_MAX, cur_ns + eff_ttl_ns)
    digest = hashlib.sha256(
        f"{clean_from}|{clean_to}|{cur_ns}|{clean_q}|{os.getpid()}".encode("utf-8")
    ).hexdigest()[:10]
    msg_id = f"msg_{cur_ns}_{digest}"

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_rw_conn(resolved_db)
        conn.execute(
            """
            INSERT INTO mesh_mailbox (
                msg_id, from_cid, to_cid, msg_type, status,
                topic_files_json, subject, body, reply_cid, reply_body,
                created_ns, answered_ns, expires_ns
            ) VALUES (?, ?, ?, 'QNA', 'OPEN', ?, ?, ?, '', '', ?, 0, ?)
            """,
            (
                msg_id,
                clean_from,
                clean_to,
                _canonical_json(norm_topics),
                clean_subj,
                clean_q,
                cur_ns,
                exp_ns,
            ),
        )
        _touch_mailbox_sidecar(resolved_db, exp_ns)
        conn.execute("COMMIT")
    except Exception:
        if conn is not None and conn.in_transaction:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
        raise
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    return {
        "ok": True,
        "enabled": True,
        "msg_id": msg_id,
        "from_cid": clean_from,
        "to_cid": clean_to,
        "status": "OPEN",
        "topic_files": norm_topics,
        "subject": clean_subj,
        "body": clean_q,
        "created_ns": cur_ns,
        "expires_ns": exp_ns,
    }


def answer_peer(
    msg_id: str,
    responder_cid: str,
    answer: str,
    *,
    db_path: Optional[Path | str] = None,
    project_root: Optional[Path | str] = None,
    now_ns: Optional[int] = None,
) -> Dict[str, Any]:
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    resolved_db = resolve_db_path(eff_root, db_path=db_path)

    clean_mid = _strip_emojis(msg_id).strip()
    clean_resp = _strip_emojis(responder_cid).strip()
    clean_ans = _strip_emojis(answer).strip()

    if not clean_mid:
        return {"ok": False, "enabled": True, "reason": "INVALID_MSG_ID"}
    if not clean_resp:
        return {"ok": False, "enabled": True, "reason": "INVALID_RESPONDER_CID"}
    if not clean_ans:
        return {"ok": False, "enabled": True, "reason": "EMPTY_ANSWER"}

    cur_ns = _next_now_ns(now_ns)
    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_rw_conn(resolved_db)
        before_mtime_ns: Optional[int] = None
        try:
            sidecar = _mailbox_sidecar_path(resolved_db)
            if sidecar.exists():
                before_mtime_ns = int(sidecar.stat().st_mtime_ns)
        except OSError:
            before_mtime_ns = None
        row = conn.execute("SELECT * FROM mesh_mailbox WHERE msg_id = ?", (clean_mid,)).fetchone()
        if row is None:
            conn.execute("ROLLBACK")
            return {"ok": False, "enabled": True, "reason": "MESSAGE_NOT_FOUND", "msg_id": clean_mid}

        exp_ns = int(row["expires_ns"] or 0)
        if exp_ns > 0 and exp_ns <= cur_ns:
            conn.execute("ROLLBACK")
            return {"ok": False, "enabled": True, "reason": "MESSAGE_EXPIRED", "msg_id": clean_mid}

        if str(row["status"]) == "ANSWERED":
            out_already = {
                "ok": False,
                "enabled": True,
                "msg_id": clean_mid,
                "reason": "MESSAGE_ALREADY_ANSWERED",
                "from_cid": str(row["from_cid"]),
                "to_cid": str(row["to_cid"]),
                "status": "ANSWERED",
                "reply_cid": str(row["reply_cid"]),
                "reply_body": str(row["reply_body"]),
                "answered_ns": int(row["answered_ns"] or 0),
            }
            conn.execute("ROLLBACK")
            return out_already

        target_to = str(row["to_cid"]).strip()
        if target_to not in ("", "*") and not cids_match(clean_resp, target_to):
            conn.execute("ROLLBACK")
            return {
                "ok": False,
                "enabled": True,
                "msg_id": clean_mid,
                "reason": "UNAUTHORIZED_RESPONDER",
                "to_cid": target_to,
                "responder_cid": clean_resp,
            }

        conn.execute(
            """
            UPDATE mesh_mailbox
               SET status = 'ANSWERED',
                   reply_cid = ?,
                   reply_body = ?,
                   answered_ns = ?
             WHERE msg_id = ?
            """,
            (clean_resp, clean_ans, cur_ns, clean_mid),
        )
        from_c = str(row["from_cid"])
        to_c = str(row["to_cid"])
        rem_open = int(
            conn.execute(
                "SELECT COUNT(*) FROM mesh_mailbox WHERE status = 'OPEN' AND (expires_ns = 0 OR expires_ns > ?)",
                (cur_ns,),
            ).fetchone()[0]
            or 0
        )
        conn.execute("COMMIT")
        if rem_open == 0:
            _unlink_mailbox_sidecar(resolved_db, expected_mtime_ns=before_mtime_ns)
        return {
            "ok": True,
            "enabled": True,
            "msg_id": clean_mid,
            "from_cid": from_c,
            "to_cid": to_c,
            "status": "ANSWERED",
            "reply_cid": clean_resp,
            "reply_body": clean_ans,
            "answered_ns": cur_ns,
        }
    except Exception:
        if conn is not None and conn.in_transaction:
            try:
                conn.execute("ROLLBACK")
            except Exception:
                pass
        raise
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def poll_inbox(
    cid: str,
    *,
    include_answered: bool = True,
    direction: str = "incoming",
    topic_files: Optional[Sequence[str | Path]] = None,
    limit: int = 25,
    db_path: Optional[Path | str] = None,
    project_root: Optional[Path | str] = None,
    now_ns: Optional[int] = None,
    unread_only: bool = False,
) -> Dict[str, Any]:
    eff_root = Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
    resolved_db = resolve_db_path(eff_root, db_path=db_path)

    clean_cid = _strip_emojis(cid).strip()
    dir_mode = str(direction or "incoming").strip().lower()
    if dir_mode not in ("incoming", "outgoing", "all"):
        dir_mode = "incoming"
    eff_limit = max(1, min(500, int(limit)))

    if not clean_cid:
        return {
            "ok": False,
            "reason": "INVALID_CID",
            "cid": "",
            "direction": dir_mode,
            "count": 0,
            "open_count": 0,
            "messages": [],
        }

    cur_ns = _next_now_ns(now_ns)
    norm_filter_topics = {
        _normalize_rel_path(tf, eff_root)
        for tf in (topic_files or ())
        if str(tf or "").strip()
    }

    conn: Optional[sqlite3.Connection] = None
    try:
        conn = _open_ro_conn(resolved_db)
        if conn is None:
            return {
                "ok": True,
                "cid": clean_cid,
                "direction": dir_mode,
                "count": 0,
                "open_count": 0,
                "messages": [],
            }
        has_tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='mesh_mailbox'"
        ).fetchone()
        if has_tbl is None:
            return {
                "ok": True,
                "cid": clean_cid,
                "direction": dir_mode,
                "count": 0,
                "open_count": 0,
                "messages": [],
            }
        rows = conn.execute(
            """
            SELECT * FROM mesh_mailbox
             WHERE (expires_ns = 0 OR expires_ns > ?)
             ORDER BY created_ns DESC, msg_id ASC
            """,
            (cur_ns,),
        ).fetchall()
        delivery_rcps_by_mid: Dict[str, List[str]] = {}
        if rows:
            try:
                has_deliv = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='mesh_mailbox_deliveries'"
                ).fetchone()
                if has_deliv is not None:
                    row_mids = [str(r["msg_id"]) for r in rows]
                    for off in range(0, len(row_mids), 500):
                        chunk = row_mids[off : off + 500]
                        placeholders = ",".join("?" for _ in chunk)
                        for dr in conn.execute(
                            f"SELECT msg_id, recipient_cid FROM mesh_mailbox_deliveries WHERE msg_id IN ({placeholders})",
                            tuple(chunk),
                        ).fetchall():
                            d_mid = str(dr["msg_id"] or "").strip()
                            d_rcp = str(dr["recipient_cid"] or "").strip()
                            if d_mid and d_rcp:
                                delivery_rcps_by_mid.setdefault(d_mid, []).append(d_rcp)
            except sqlite3.Error:
                delivery_rcps_by_mid = {}
    except sqlite3.Error as exc:
        return {
            "ok": False,
            "error": "DB_READ_FAILED",
            "reason": f"DB_READ_FAILED:{type(exc).__name__}: {exc}",
            "cid": clean_cid,
            "direction": dir_mode,
            "count": 0,
            "open_count": 0,
            "messages": [],
        }
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass

    delivered_ids: Set[str] = set()
    for r in rows:
        mid_chk = str(r["msg_id"])
        to_chk = str(r["to_cid"])
        expected_key = _canonical_mailbox_recipient_key(to_chk, clean_cid)
        for d_rcp in delivery_rcps_by_mid.get(mid_chk, ()):
            if (expected_key and _exact_cid_equal(d_rcp, expected_key)) or _exact_cid_equal(d_rcp, clean_cid):
                delivered_ids.add(mid_chk)
                break

    messages: List[Dict[str, Any]] = []
    open_count = 0
    for r in rows:
        mid = str(r["msg_id"])
        from_c = str(r["from_cid"])
        to_c = str(r["to_cid"])
        status = str(r["status"])

        from_matches = cids_match(from_c, clean_cid)
        to_matches = cids_match(to_c, clean_cid)

        if dir_mode == "outgoing":
            if not from_matches:
                continue
            if not include_answered and status != "OPEN":
                continue
        elif dir_mode == "all":
            if not from_matches and not (to_matches or to_c in ("", "*")):
                continue
            if not include_answered and status != "OPEN" and not (from_matches and status == "ANSWERED"):
                continue
        else:
            is_direct_or_bcast = to_matches or (to_c in ("", "*") and not from_matches)
            is_my_reply = from_matches and (status == "ANSWERED")
            if not (is_direct_or_bcast or is_my_reply):
                continue
            if is_direct_or_bcast and not is_my_reply and not include_answered and status != "OPEN":
                continue

        if unread_only and mid in delivered_ids:
            continue

        try:
            t_list = [str(f) for f in json.loads(str(r["topic_files_json"]))]
        except Exception:
            t_list = []

        if norm_filter_topics and not (set(t_list) & norm_filter_topics):
            continue

        if status == "OPEN":
            open_count += 1
        if len(messages) < eff_limit:
            messages.append(
                {
                    "msg_id": mid,
                    "from_cid": from_c,
                    "to_cid": to_c,
                    "msg_type": str(r["msg_type"]),
                    "status": status,
                    "topic_files": t_list,
                    "subject": str(r["subject"]),
                    "body": str(r["body"]),
                    "reply_cid": str(r["reply_cid"]),
                    "reply_body": str(r["reply_body"]),
                    "created_ns": int(r["created_ns"]),
                    "answered_ns": int(r["answered_ns"]),
                    "expires_ns": int(r["expires_ns"]),
                    "delivered": mid in delivered_ids,
                }
            )

    return {
        "ok": True,
        "cid": clean_cid,
        "direction": dir_mode,
        "count": len(messages),
        "open_count": open_count,
        "messages": messages,
    }
