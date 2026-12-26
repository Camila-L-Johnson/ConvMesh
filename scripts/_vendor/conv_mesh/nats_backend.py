"""Pure-stdlib TCP/TLS NATS JetStream MeshBackend implementation."""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import threading
import time
import uuid
from pathlib import Path
from typing import AbstractSet, Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import unquote, urlparse

from conv_mesh.backend import (
    DEFAULT_ADVISORY_FILE_TTL_SEC,
    DEFAULT_INHERITED_SLOTS_ENV_KEY,
    DEFAULT_MANIFEST_TTL_SEC,
    DEFAULT_NODE_ID,
    DEFAULT_SLOT_TTL_SEC,
    MAX_TTL_SEC,
    VALID_SLOT_MODES,
    SlotDecision,
    exact_cid_equal,
    get_child_slots,
    is_parent_slot,
    parse_inherited_slots_env,
    resolve_nats_url,
    resolve_slot_parent,
    split_slot_key,
    try_normalize_slot_key,
)
from conv_mesh.config import DEFAULT_MANIFESTS, ConvMeshConfig, load_config
from conv_mesh.health import (
    NeutralHealthProvider,
    create_default_health_provider,
    get_local_node_id,
    is_pid_alive,
)
from conv_mesh.mailbox import cids_match
from conv_mesh.paths import resolve_git_common_dir, resolve_workspace_root
from conv_mesh.peer_discovery import inspect_peer_target_liveness
from conv_mesh.protocols import HealthCheckResult, HealthProvider
from conv_mesh.sqlite_backend import (
    SqliteLocalBackend,
    _compute_file_sha256,
    _invoke_health_probe,
    _is_ephemeral_non_repo_path,
    _is_hard_exclusive_manifest,
    _normalize_canonical_rel_path,
    _parse_fencing_token,
    _resolve_disk_target,
    _revalidate_health_check,
    _parse_nonneg_finite_sec,
    _sec_to_ns_exact,
    _validate_ttl_ns,
    check_heartbeat_skew_headroom,
    compute_safe_stop_ns,
    is_lineage_delegation_enabled,
    resolve_conv_mesh_db_path,
)

KV_LEASES_STREAM = "KV_mesh_leases"
KV_LEASES_PREFIX = "$KV.mesh_leases"
KV_NODES_STREAM = "KV_mesh_nodes"
KV_NODES_PREFIX = "$KV.mesh_nodes"
MESH_EVENTS_STREAM = "mesh_events"

_INT64_MAX = (1 << 63) - 1
_FALSE_ENV_VALUES = frozenset({"0", "false", "no", "off"})
_TRUE_ENV_VALUES = frozenset({"1", "true", "yes", "on"})
_SAFE_TOKEN_RE = re.compile(r"[^A-Za-z0-9_-]+")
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

_INHERITED_ENV_LOCK = threading.Lock()
_MONOTONIC_LOCK = threading.Lock()
_LAST_MONOTONIC_NS = 0


class _NatsTransportError(RuntimeError):
    pass


class _NatsNoRespondersError(_NatsTransportError):
    pass


class _NatsJetStreamError(RuntimeError):
    def __init__(self, code: int, err_code: int, description: str) -> None:
        self.code = int(code)
        self.err_code = int(err_code)
        self.description = str(description)
        super().__init__(f"JetStream error {self.code}/{self.err_code}: {self.description}")


class _CasConflictError(_NatsJetStreamError):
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


def _strip_ascii_no_emoji(text: Any) -> str:
    if text is None:
        return ""
    cleaned = _EMOJI_RE.sub("", str(text))
    return cleaned.encode("ascii", errors="ignore").decode("ascii")


def _json_dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True, allow_nan=False)


def _sanitize_json_value(val: Any) -> Any:
    if val is None or isinstance(val, (bool, int, str)):
        return val
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, dict):
        return {str(k): _sanitize_json_value(v) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_sanitize_json_value(v) for v in val]
    return str(val)


def _sanitize_token(raw: str, fallback: str = "x") -> str:
    cleaned = _SAFE_TOKEN_RE.sub("_", str(raw or "").strip()).strip("_")
    return cleaned or fallback


def sanitize_kv_key(raw_key: str) -> str:
    raw = str(raw_key or "").strip()
    if not raw:
        return "invalid.empty"
    if raw == "seq.global":
        return "seq.global"
    if ":" in raw and not raw.startswith(("slot.", "holder.", "waiter.", "file.", "mailbox.", "node.")):
        parts = raw.split(":", 1)
        return f"slot.{_sanitize_token(parts[0].lower())}.{_sanitize_token(parts[1].lower())}"
    tokens = [_sanitize_token(tok) for tok in raw.split(".") if tok]
    return ".".join(tokens) if tokens else "invalid.empty"


def _parse_nats_headers(raw_hdr_bytes: bytes) -> Dict[str, str]:
    headers: Dict[str, str] = {}
    if not raw_hdr_bytes:
        return headers
    text = raw_hdr_bytes.decode("utf-8", errors="replace")
    lines = text.split("\r\n")
    if lines and lines[0].startswith("NATS/1.0"):
        rest = lines[0][8:].strip()
        if rest:
            parts = rest.split(" ", 1)
            headers["__status__"] = parts[0].strip()
            if len(parts) > 1:
                headers["__status_desc__"] = parts[1].strip()
        lines = lines[1:]
    for line in lines:
        if not line or ":" not in line:
            continue
        k, v = line.split(":", 1)
        key_clean = k.strip()
        val_clean = v.strip()
        headers[key_clean] = val_clean
        headers[key_clean.lower()] = val_clean
    return headers


def _encode_nats_headers(headers: Optional[Dict[str, str]]) -> bytes:
    if not headers:
        return b""
    chunks = ["NATS/1.0"]
    for k, v in headers.items():
        clean_k = str(k).replace("\r", "").replace("\n", "").strip()
        clean_v = str(v).replace("\r", "").replace("\n", "").strip()
        if clean_k and not clean_k.startswith("__"):
            chunks.append(f"{clean_k}: {clean_v}")
    return ("\r\n".join(chunks) + "\r\n\r\n").encode("utf-8")


def _is_kv_deleted(headers: Dict[str, str], payload: bytes) -> bool:
    op = str(headers.get("kv-operation") or headers.get("KV-Operation") or "").strip().upper()
    if op in ("DEL", "PURGE"):
        return True
    if not payload or not payload.strip():
        return True
    return False


_ALLOWED_NATS_SCHEMES = frozenset({"nats", "tls", "nats+tls"})
_MAX_RX_LINE_BYTES = 65536
_MAX_RX_FRAME_BYTES = 8 * 1024 * 1024
_NATS_INVALID_WIRE_RE = re.compile(r"[\r\n\x00\s]")
_NATS_VALID_WIRE_TOKEN_RE = re.compile(r"^[\x21-\x7e]+$")


def _validate_nats_wire_token(value: str, label: str, *, allow_empty: bool = False) -> str:
    raw = str(value if value is not None else "")
    if not raw:
        if allow_empty:
            return ""
        raise ValueError(f"INVALID_NATS_TOKEN: empty {label}")
    if not _NATS_VALID_WIRE_TOKEN_RE.match(raw):
        raise ValueError(f"INVALID_NATS_TOKEN: non-printable or whitespace chars in {label}")
    return raw


def _parse_nats_url(url: str) -> Tuple[str, int, bool, str, str, str]:
    raw_in = str(url or "").strip()
    explicit = bool(raw_in)
    raw = raw_in or "nats://127.0.0.1:4222"
    if _NATS_INVALID_WIRE_RE.search(raw):
        raise ValueError("INVALID_NATS_URL: whitespace or control characters rejected")
    if "://" not in raw:
        raw = "nats://" + raw
    parsed = urlparse(raw)
    scheme = (parsed.scheme or "nats").lower()
    if scheme not in _ALLOWED_NATS_SCHEMES:
        raise ValueError(f"INVALID_NATS_SCHEME: unsupported scheme {scheme!r}")
    use_tls = scheme in ("tls", "nats+tls")
    if explicit and not parsed.hostname:
        raise ValueError("INVALID_NATS_URL: empty hostname rejected")
    host = parsed.hostname or "127.0.0.1"
    try:
        port = int(parsed.port if parsed.port is not None else 4222)
    except ValueError as exc:
        raise ValueError(f"INVALID_NATS_PORT: {exc}") from exc
    if port <= 0 or port > 65535:
        raise ValueError(f"INVALID_NATS_PORT: port {port} out of range")
    user = unquote(parsed.username) if parsed.username else ""
    password = unquote(parsed.password) if parsed.password else ""
    token = ""
    if user and not password:
        token = user
        user = ""
    return host, port, use_tls, token, user, password


def _sanitize_nats_url(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return "nats://127.0.0.1:4222"
    try:
        host, port, use_tls, token, user, password = _parse_nats_url(raw)
        scheme = "tls" if use_tls else "nats"
        if "://" in raw:
            cand_scheme = raw.split("://", 1)[0].strip().lower()
            if cand_scheme in _ALLOWED_NATS_SCHEMES:
                scheme = cand_scheme
        host_fmt = f"[{host}]" if ":" in host and not host.startswith("[") else host
        has_creds = bool(token or user or password)
        auth_prefix = "***@" if has_creds else ""
        return f"{scheme}://{auth_prefix}{host_fmt}:{port}"
    except Exception:
        return "nats://<invalid>"


def _is_loopback_host(host: str) -> bool:
    h = str(host or "").strip().lower()
    if not h:
        return False
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


class _NatsClient:
    """Minimal pure-stdlib TCP/TLS NATS client with push subscriptions and request/reply."""

    def __init__(
        self,
        url: str,
        *,
        seed_urls: Optional[Sequence[str]] = None,
        token: str = "",
        use_tls: Optional[bool] = None,
        ca_file: str = "",
        connect_timeout_sec: float = 2.0,
        request_timeout_sec: float = 3.0,
        health_provider: Optional[HealthProvider] = None,
    ) -> None:
        raw_seeds: List[str] = []
        if seed_urls:
            for item in seed_urls:
                tok = str(item or "").strip()
                if tok and tok not in raw_seeds:
                    raw_seeds.append(tok)
        env_seeds = str(os.environ.get("CONV_MESH_NATS_URLS", "")).strip()
        if env_seeds:
            for item in env_seeds.split(","):
                tok = item.strip()
                if tok and tok not in raw_seeds:
                    raw_seeds.append(tok)
        primary_url = str(url or "").strip()
        if primary_url and primary_url not in raw_seeds:
            raw_seeds.insert(0, primary_url)
        if not raw_seeds:
            raw_seeds = [primary_url]
        self._seed_urls: List[str] = raw_seeds
        self._seed_idx: int = 0
        host, port, url_tls, url_token, url_user, url_pass = _parse_nats_url(self._seed_urls[0])
        self.host = host
        self.port = port
        env_tls = str(os.environ.get("CONV_MESH_NATS_TLS", "0")).strip().lower() in _TRUE_ENV_VALUES
        self.use_tls = bool(url_tls or env_tls) if use_tls is None else bool(use_tls)
        self.ca_file = str(ca_file or os.environ.get("CONV_MESH_NATS_CA_FILE", "")).strip()
        self.token = str(token or os.environ.get("CONV_MESH_NATS_TOKEN", "") or url_token).strip()
        self.user = url_user
        self.password = url_pass
        self.connect_timeout_sec = max(0.1, float(connect_timeout_sec))
        self.request_timeout_sec = max(0.2, float(request_timeout_sec))
        self._health_provider = health_provider

        self._conn_lock = threading.Lock()
        self._write_lock = threading.Lock()
        self._state_lock = threading.Lock()

        self._sock: Optional[socket.socket] = None
        self._reader_thread: Optional[threading.Thread] = None
        self._closed = False
        self._connected = False
        self._rx_buf = bytearray()

        self._next_sid = 1
        self._next_req_id = 1
        self._inbox_prefix = f"_INBOX.{uuid.uuid4().hex[:16]}"
        self._inbox_sid = ""
        self._subs: Dict[str, Callable[[str, str, Dict[str, str], bytes], None]] = {}
        self._pending_reqs: Dict[str, Tuple[threading.Event, List[Any]]] = {}
        self._pending_pongs: List[threading.Event] = []
        self._last_err: str = ""

    @property
    def is_connected(self) -> bool:
        return self._connected and self._sock is not None and not self._closed

    @property
    def seed_urls(self) -> Tuple[str, ...]:
        return tuple(self._seed_urls)

    def _apply_seed_index(self, idx: int) -> str:
        safe_idx = idx % max(1, len(self._seed_urls))
        self._seed_idx = safe_idx
        target_url = self._seed_urls[safe_idx]
        host, port, url_tls, url_token, url_user, url_pass = _parse_nats_url(target_url)
        self.host = host
        self.port = port
        if url_tls:
            self.use_tls = True
        if url_token and not self.token:
            self.token = url_token
        self.user = url_user
        self.password = url_pass
        return target_url

    def failover_to_next_seed(self) -> str:
        with self._conn_lock:
            self._disconnect_locked(reason="seed_failover")
            return self._apply_seed_index(self._seed_idx + 1)

    def _next_sid_str(self) -> str:
        with self._state_lock:
            sid = str(self._next_sid)
            self._next_sid += 1
            return sid

    def _recv_line_raw(self, sock: socket.socket) -> bytes:
        while True:
            idx = self._rx_buf.find(b"\r\n")
            if idx != -1:
                if idx > _MAX_RX_LINE_BYTES:
                    raise _NatsTransportError(f"NATS line exceeded max length ({idx} > {_MAX_RX_LINE_BYTES})")
                line = bytes(self._rx_buf[:idx])
                del self._rx_buf[: idx + 2]
                return line
            if len(self._rx_buf) > _MAX_RX_LINE_BYTES:
                raise _NatsTransportError(
                    f"NATS line buffer exceeded max length ({len(self._rx_buf)} > {_MAX_RX_LINE_BYTES})"
                )
            chunk = sock.recv(65536)
            if not chunk:
                raise _NatsTransportError("NATS socket closed by peer")
            self._rx_buf.extend(chunk)

    def _recv_exact_raw(self, sock: socket.socket, nbytes: int) -> bytes:
        need = int(nbytes)
        if need < 0 or need > _MAX_RX_FRAME_BYTES:
            raise _NatsTransportError(f"NATS frame length out of bounds ({need} > {_MAX_RX_FRAME_BYTES})")
        while len(self._rx_buf) < need:
            chunk = sock.recv(max(65536, min(_MAX_RX_FRAME_BYTES, need - len(self._rx_buf))))
            if not chunk:
                raise _NatsTransportError("NATS socket closed mid-frame")
            self._rx_buf.extend(chunk)
        data = bytes(self._rx_buf[:need])
        del self._rx_buf[:need]
        return data

    def _send_raw(self, data: bytes) -> None:
        with self._write_lock:
            sock = self._sock
            if sock is None or not self._connected:
                raise _NatsTransportError("NATS socket not connected")
            try:
                sock.sendall(data)
            except OSError as exc:
                raise _NatsTransportError(f"NATS write failed: {exc}") from exc

    def ensure_connected(self) -> None:
        if self.is_connected:
            return
        with self._conn_lock:
            if self.is_connected:
                return
            self._connect_locked()

    def _validate_auth_transport_security(self, server_tls_req: bool) -> None:
        has_secret = bool(self.token or self.password)
        if not has_secret:
            return
        if _is_loopback_host(self.host):
            return
        if self.use_tls or server_tls_req:
            return
        allow_insecure = (
            str(os.environ.get("CONV_MESH_NATS_ALLOW_INSECURE_TOKEN", "0")).strip().lower() in _TRUE_ENV_VALUES
        )
        if not allow_insecure:
            raise _NatsTransportError(
                "NATS_INSECURE_AUTH_REFUSED: plaintext auth_token blocked on non-loopback host without TLS"
            )

    def _connect_locked(self) -> None:
        self._disconnect_locked(reason="reconnect")
        self._closed = False
        self._rx_buf.clear()
        self._last_err = ""

        # Pre-check non-loopback plaintext auth before opening TCP connection if TLS is off
        self._validate_auth_transport_security(False)

        sock: Optional[socket.socket] = None
        last_conn_exc: Optional[Exception] = None
        attempts = max(1, len(self._seed_urls))
        for offset in range(attempts):
            if offset > 0:
                self._apply_seed_index(self._seed_idx + 1)
                self._validate_auth_transport_security(False)
            try:
                cand_sock = socket.create_connection((self.host, self.port), timeout=self.connect_timeout_sec)
                cand_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock = cand_sock
                break
            except OSError as exc:
                last_conn_exc = exc
        if sock is None:
            raise _NatsTransportError(
                f"NATS connect failed across {attempts} seed(s) (last={self.host}:{self.port}): {last_conn_exc}"
            ) from last_conn_exc

        try:
            info_line = self._recv_line_raw(sock).decode("utf-8", errors="replace")
            if not info_line.startswith("INFO "):
                raise _NatsTransportError(f"Unexpected NATS greeting: {info_line!r}")
            info_obj = json.loads(info_line[5:].strip())
            server_tls_req = bool(info_obj.get("tls_required", False))
            self._validate_auth_transport_security(server_tls_req)

            if self.use_tls or server_tls_req:
                ctx = (
                    ssl.create_default_context(cafile=self.ca_file)
                    if self.ca_file
                    else ssl.create_default_context()
                )
                sock = ctx.wrap_socket(sock, server_hostname=self.host)

            from conv_mesh import __version__ as _cm_ver

            connect_opts: Dict[str, Any] = {
                "verbose": False,
                "pedantic": False,
                "tls_required": bool(self.use_tls or server_tls_req),
                "name": "conv-mesh",
                "lang": "python",
                "version": _cm_ver,
                "protocol": 1,
                "headers": True,
                "no_responders": True,
            }
            if self.token:
                connect_opts["auth_token"] = self.token
            if self.user:
                connect_opts["user"] = self.user
                connect_opts["pass"] = self.password

            connect_cmd = f"CONNECT {_json_dumps(connect_opts)}\r\nPING\r\n".encode("utf-8")
            sock.sendall(connect_cmd)

            while True:
                line = self._recv_line_raw(sock).decode("utf-8", errors="replace")
                if line == "PONG":
                    break
                if line == "+OK":
                    continue
                if line.startswith("-ERR"):
                    raise _NatsTransportError(f"NATS server rejected CONNECT: {line}")
                if line == "PING":
                    sock.sendall(b"PONG\r\n")
                    continue
                if line.startswith("INFO "):
                    continue

            sock.settimeout(None)
            self._sock = sock
            self._connected = True
            self._inbox_prefix = f"_INBOX.{uuid.uuid4().hex[:16]}"
            self._inbox_sid = self._next_sid_str()
            with self._state_lock:
                self._subs.clear()
                self._subs[self._inbox_sid] = self._on_inbox_msg
            sock.sendall(f"SUB {self._inbox_prefix}.* {self._inbox_sid}\r\n".encode("ascii"))

            t = threading.Thread(
                target=self._reader_loop,
                args=(sock,),
                name="conv-mesh-nats-reader",
                daemon=True,
            )
            self._reader_thread = t
            t.start()
        except Exception as exc:
            self._connected = False
            try:
                sock.close()
            except Exception:
                pass
            self._sock = None
            if isinstance(exc, _NatsTransportError):
                raise
            raise _NatsTransportError(f"NATS handshake failed: {exc}") from exc

    def _on_inbox_msg(
        self,
        subject: str,
        _reply_to: str,
        headers: Dict[str, str],
        payload: bytes,
    ) -> None:
        with self._state_lock:
            entry = self._pending_reqs.pop(subject, None)
        if entry is not None:
            ev, box = entry
            box.append((headers, payload))
            ev.set()

    def _reader_loop(self, sock: socket.socket) -> None:
        if self._health_provider is not None:
            try:
                self._health_provider.ensure_worker_affinity()
            except Exception:
                pass
        err_msg = "NATS reader loop terminated"
        try:
            while not self._closed and self._sock is sock:
                line_bytes = self._recv_line_raw(sock)
                line = line_bytes.decode("utf-8", errors="replace")
                if line == "PING":
                    self._send_raw(b"PONG\r\n")
                    continue
                if line == "PONG":
                    with self._state_lock:
                        pongs = list(self._pending_pongs)
                        self._pending_pongs.clear()
                    for ev in pongs:
                        ev.set()
                    continue
                if line == "+OK" or line.startswith("INFO "):
                    continue
                if line.startswith("-ERR"):
                    err_msg = line
                    self._last_err = line
                    continue
                if line.startswith("MSG "):
                    parts = line.split(" ")
                    if len(parts) < 4:
                        continue
                    subj = parts[1]
                    sid = parts[2]
                    if len(parts) == 4:
                        reply_to = ""
                        nbytes = int(parts[3])
                    else:
                        reply_to = parts[3]
                        nbytes = int(parts[4])
                    if nbytes < 0 or nbytes > _MAX_RX_FRAME_BYTES:
                        raise _NatsTransportError(f"INVALID_NATS_FRAME: MSG length {nbytes} out of bounds")
                    payload = self._recv_exact_raw(sock, nbytes)
                    _crlf = self._recv_exact_raw(sock, 2)
                    if _crlf != b"\r\n":
                        raise _NatsTransportError("INVALID_NATS_FRAME: MSG missing CRLF terminator")
                    self._dispatch_msg(sid, subj, reply_to, {}, payload)
                    continue
                if line.startswith("HMSG "):
                    parts = line.split(" ")
                    if len(parts) < 5:
                        continue
                    subj = parts[1]
                    sid = parts[2]
                    if len(parts) == 5:
                        reply_to = ""
                        hdr_len = int(parts[3])
                        tot_len = int(parts[4])
                    else:
                        reply_to = parts[3]
                        hdr_len = int(parts[4])
                        tot_len = int(parts[5])
                    if hdr_len < 0 or tot_len < hdr_len or tot_len > _MAX_RX_FRAME_BYTES:
                        raise _NatsTransportError(
                            f"INVALID_NATS_FRAME: HMSG lengths hdr={hdr_len} tot={tot_len} out of bounds"
                        )
                    raw_frame = self._recv_exact_raw(sock, tot_len)
                    _crlf = self._recv_exact_raw(sock, 2)
                    if _crlf != b"\r\n":
                        raise _NatsTransportError("INVALID_NATS_FRAME: HMSG missing CRLF terminator")
                    hdrs = _parse_nats_headers(raw_frame[:hdr_len])
                    payload = raw_frame[hdr_len:]
                    self._dispatch_msg(sid, subj, reply_to, hdrs, payload)
                    continue
        except Exception as exc:
            err_msg = str(exc)
        finally:
            self._fail_pending(err_msg)
            if self._sock is sock:
                self._connected = False
                self._sock = None
            try:
                sock.close()
            except Exception:
                pass

    def _dispatch_msg(
        self,
        sid: str,
        subject: str,
        reply_to: str,
        headers: Dict[str, str],
        payload: bytes,
    ) -> None:
        with self._state_lock:
            cb = self._subs.get(sid)
        if cb is not None:
            try:
                cb(subject, reply_to, headers, payload)
            except Exception:
                pass

    def _fail_pending(self, reason: str) -> None:
        with self._state_lock:
            reqs = list(self._pending_reqs.values())
            self._pending_reqs.clear()
            pongs = list(self._pending_pongs)
            self._pending_pongs.clear()
        for ev, box in reqs:
            box.append((None, _NatsTransportError(reason)))
            ev.set()
        for ev in pongs:
            ev.set()

    def _disconnect_locked(self, reason: str = "closed") -> None:
        self._connected = False
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        self._fail_pending(reason)
        t = self._reader_thread
        self._reader_thread = None
        if t is not None and t.is_alive() and threading.current_thread() is not t:
            t.join(timeout=1.0)

    def close(self) -> None:
        with self._conn_lock:
            self._closed = True
            self._disconnect_locked("client closed")

    def subscribe(
        self,
        subject: str,
        callback: Callable[[str, str, Dict[str, str], bytes], None],
    ) -> str:
        clean_subj = _validate_nats_wire_token(subject, "subject")
        self.ensure_connected()
        sid = self._next_sid_str()
        with self._state_lock:
            self._subs[sid] = callback
        try:
            self._send_raw(f"SUB {clean_subj} {sid}\r\n".encode("ascii"))
        except Exception:
            with self._state_lock:
                self._subs.pop(sid, None)
            raise
        return sid

    def unsubscribe(self, sid: str) -> None:
        if not sid:
            return
        clean_sid = _validate_nats_wire_token(sid, "sid")
        with self._state_lock:
            self._subs.pop(clean_sid, None)
        if self.is_connected:
            try:
                self._send_raw(f"UNSUB {clean_sid}\r\n".encode("ascii"))
            except Exception:
                pass

    def flush(self, timeout_sec: Optional[float] = None) -> None:
        self.ensure_connected()
        ev = threading.Event()
        with self._state_lock:
            self._pending_pongs.append(ev)
        self._send_raw(b"PING\r\n")
        if not ev.wait(timeout=timeout_sec or self.request_timeout_sec):
            raise _NatsTransportError("NATS PING flush timeout")

    def publish(
        self,
        subject: str,
        payload: bytes = b"",
        *,
        headers: Optional[Dict[str, str]] = None,
        reply_to: str = "",
    ) -> None:
        clean_subj = _validate_nats_wire_token(subject, "subject")
        clean_reply = _validate_nats_wire_token(reply_to, "reply_to", allow_empty=True)
        self.ensure_connected()
        if headers:
            hdr_blob = _encode_nats_headers(headers)
            hdr_len = len(hdr_blob)
            tot_len = hdr_len + len(payload)
            cmd = (
                f"HPUB {clean_subj} {clean_reply} {hdr_len} {tot_len}\r\n"
                if clean_reply
                else f"HPUB {clean_subj} {hdr_len} {tot_len}\r\n"
            ).encode("ascii")
            self._send_raw(cmd + hdr_blob + payload + b"\r\n")
        else:
            nbytes = len(payload)
            cmd = (
                f"PUB {clean_subj} {clean_reply} {nbytes}\r\n"
                if clean_reply
                else f"PUB {clean_subj} {nbytes}\r\n"
            ).encode("ascii")
            self._send_raw(cmd + payload + b"\r\n")

    def request(
        self,
        subject: str,
        payload: bytes = b"",
        *,
        headers: Optional[Dict[str, str]] = None,
        timeout_sec: Optional[float] = None,
    ) -> Tuple[Dict[str, str], bytes]:
        _validate_nats_wire_token(subject, "subject")
        self.ensure_connected()
        with self._state_lock:
            req_id = self._next_req_id
            self._next_req_id += 1
            inbox = f"{self._inbox_prefix}.{req_id}"
            ev = threading.Event()
            box: List[Any] = []
            self._pending_reqs[inbox] = (ev, box)

        try:
            self.publish(subject, payload, headers=headers, reply_to=inbox)
        except Exception:
            with self._state_lock:
                self._pending_reqs.pop(inbox, None)
            raise

        eff_timeout = max(0.05, float(timeout_sec if timeout_sec is not None else self.request_timeout_sec))
        if not ev.wait(timeout=eff_timeout):
            with self._state_lock:
                self._pending_reqs.pop(inbox, None)
            raise _NatsTransportError(f"NATS request timeout on '{subject}' ({eff_timeout:.2f}s)")

        if not box:
            raise _NatsTransportError(f"NATS request aborted on '{subject}'")
        first, second = box[0]
        if first is None and isinstance(second, Exception):
            raise second
        resp_hdrs: Dict[str, str] = first
        resp_payload: bytes = second
        status = str(resp_hdrs.get("__status__", "")).strip()
        if status == "503":
            raise _NatsNoRespondersError(f"503 No Responders on '{subject}'")
        if status == "408":
            raise _NatsTransportError(f"408 Request Timeout on '{subject}'")
        return resp_hdrs, resp_payload


class NatsJetStreamBackend:
    """Multi-host NATS JetStream MeshBackend implementation."""

    def __init__(
        self,
        nats_url: Optional[str] = None,
        *,
        token: Optional[str] = None,
        use_tls: Optional[bool] = None,
        ca_file: Optional[str] = None,
        db_path: Optional[Path | str] = None,
        isolated_test_dir: Optional[Path | str] = None,
        project_root: Optional[Path | str] = None,
        isolated_test_mode: Optional[bool] = None,
        default_node_id: Optional[str] = None,
        pid_alive_fn: Optional[Callable[[int], bool]] = None,
        connect_timeout_sec: float = 2.0,
        request_timeout_sec: float = 3.0,
        allow_local_fallback: bool = False,
        allow_unsafe_single_node_fallback: bool = False,
        strict_all: bool = False,
        config: Optional[ConvMeshConfig] = None,
        health_provider: Optional[HealthProvider] = None,
        inherited_slots_env_key: str = DEFAULT_INHERITED_SLOTS_ENV_KEY,
        health_gated_slots: Optional[AbstractSet[str]] = None,
        worktree_id: Optional[str] = None,
        unreachable_reason: str = "NATS_BROKER_UNREACHABLE",
        lineage_delegation_fn: Optional[Callable[[], bool]] = None,
        seed_urls: Optional[Sequence[str]] = None,
        num_replicas: Optional[int] = None,
    ) -> None:
        self.project_root = (
            Path(project_root).resolve() if project_root is not None else resolve_workspace_root()
        )
        self.config = config if config is not None else load_config(self.project_root)
        self.health_provider: HealthProvider = (
            health_provider if health_provider is not None else create_default_health_provider(config=self.config)
        )
        self.db_path = resolve_conv_mesh_db_path(
            db_path=db_path,
            isolated_test_dir=isolated_test_dir,
            project_root=self.project_root,
            isolated_test_mode=isolated_test_mode,
            config=self.config,
        )
        git_info = resolve_git_common_dir(self.project_root)
        self.repo_hash = git_info.repo_hash[:12]
        self.worktree_id = str(worktree_id).strip() if worktree_id is not None else git_info.worktree_id
        self.wt_key = _sanitize_token(self.worktree_id, "main")

        self.default_node_id = str(
            default_node_id or self.health_provider.get_local_node_id() or get_local_node_id(self.config) or DEFAULT_NODE_ID
        ).strip().lower()
        self._is_pid_alive = pid_alive_fn or is_pid_alive
        self.nats_url = resolve_nats_url(nats_url, config=self.config)
        self.allow_local_fallback = bool(allow_local_fallback)
        self.allow_unsafe_single_node_fallback = bool(allow_unsafe_single_node_fallback)
        self.strict_all = bool(strict_all)
        self.inherited_slots_env_key = str(inherited_slots_env_key or DEFAULT_INHERITED_SLOTS_ENV_KEY)
        self.health_gated_slots: AbstractSet[str] = (
            frozenset(str(s).strip().lower() for s in health_gated_slots)
            if health_gated_slots is not None
            else self.config.health_gated_slots
        )
        self._unreachable_reason = str(unreachable_reason or "NATS_BROKER_UNREACHABLE")
        self._lineage_delegation_fn = lineage_delegation_fn or is_lineage_delegation_enabled
        raw_rep = num_replicas
        if raw_rep is None:
            env_rep = str(os.environ.get("CONV_MESH_NATS_REPLICAS", "1")).strip()
            try:
                raw_rep = int(env_rep) if env_rep else 1
            except ValueError:
                raw_rep = 1
        self._num_replicas: int = max(1, min(5, int(raw_rep)))
        self._cluster_quorum_needed: int = (self._num_replicas // 2) + 1

        self._client = _NatsClient(
            self.nats_url,
            seed_urls=seed_urls,
            token=str(token or ""),
            use_tls=use_tls,
            ca_file=str(ca_file or ""),
            connect_timeout_sec=connect_timeout_sec,
            request_timeout_sec=request_timeout_sec,
            health_provider=self.health_provider,
        )
        self._streams_lock = threading.Lock()
        self._streams_ready = False
        self._fallback_sqlite: Optional[SqliteLocalBackend] = None

    def close(self) -> None:
        self._client.close()
        self._streams_ready = False

    def _slot_kv_key(self, norm_slot: str) -> str:
        node, slot = norm_slot.split(":", 1)
        if norm_slot == "local:merge_queue":
            return f"slot.local.{self.repo_hash}.merge_queue"
        return f"slot.{_sanitize_token(node)}.{_sanitize_token(slot)}"

    def _holder_kv_key(self, parent_slot: str, child_slot: str) -> str:
        pn, ps = parent_slot.split(":", 1)
        cn, cs = child_slot.split(":", 1)
        return f"holder.{_sanitize_token(pn)}.{_sanitize_token(ps)}.{_sanitize_token(cn)}.{_sanitize_token(cs)}"

    @staticmethod
    def _pending_taint_kv_key(parent_slot: str, child_slot: str = "") -> str:
        pn, ps = parent_slot.split(":", 1)
        if child_slot:
            cn, cs = child_slot.split(":", 1)
            return f"pending_taint.{_sanitize_token(pn)}.{_sanitize_token(ps)}.{_sanitize_token(cn)}.{_sanitize_token(cs)}"
        return f"pending_taint.{_sanitize_token(pn)}.{_sanitize_token(ps)}"

    @staticmethod
    def _pending_taint_prefix(parent_slot: str) -> str:
        pn, ps = parent_slot.split(":", 1)
        return f"pending_taint.{_sanitize_token(pn)}.{_sanitize_token(ps)}."

    def _waiter_kv_key(self, norm_slot: str, waiter_id: str) -> str:
        node, slot = norm_slot.split(":", 1)
        if norm_slot == "local:merge_queue":
            return f"waiter.local.{self.repo_hash}.merge_queue.{_sanitize_token(waiter_id)}"
        return f"waiter.{_sanitize_token(node)}.{_sanitize_token(slot)}.{_sanitize_token(waiter_id)}"

    def _waiter_prefix(self, norm_slot: str) -> str:
        node, slot = norm_slot.split(":", 1)
        if norm_slot == "local:merge_queue":
            return f"waiter.local.{self.repo_hash}.merge_queue.>"
        return f"waiter.{_sanitize_token(node)}.{_sanitize_token(slot)}.>"

    def _file_kv_key(self, rel_path: str, worktree_id: Optional[str] = None) -> str:
        wt_tok = _sanitize_token(worktree_id if worktree_id is not None else self.wt_key, "main")
        digest = hashlib.sha256(rel_path.encode("utf-8")).hexdigest()[:32]
        return f"file.{self.repo_hash}.{wt_tok}.{digest}"

    def _mailbox_kv_key(self, msg_id: str) -> str:
        return f"mailbox.{self.repo_hash}.{_sanitize_token(msg_id)}"

    @staticmethod
    def _node_kv_key(node_id: str) -> str:
        return f"node.{_sanitize_token(node_id.lower())}"

    def _get_fallback_sqlite(self) -> SqliteLocalBackend:
        if self._fallback_sqlite is None:
            self._fallback_sqlite = SqliteLocalBackend(
                db_path=self.db_path,
                project_root=self.project_root,
                default_node_id=self.default_node_id,
                pid_alive_fn=self._is_pid_alive,
                config=self.config,
                health_provider=self.health_provider,
                inherited_slots_env_key=self.inherited_slots_env_key,
                health_gated_slots=self.health_gated_slots,
                worktree_id=self.worktree_id,
            )
        return self._fallback_sqlite

    def _admission_allowed(self) -> bool:
        try:
            adm = self.health_provider.evaluate_admission(self.project_root)
            return adm is None
        except Exception:
            return False

    def _can_fallback_local_slot(self, norm_slot: Optional[str]) -> Tuple[bool, bool]:
        adm_ok = self._admission_allowed()
        if self._num_replicas >= 3:
            return False, adm_ok
        if self.strict_all or not self.allow_local_fallback or not adm_ok:
            return False, adm_ok
        if not norm_slot:
            return False, adm_ok
        if norm_slot == "local:merge_queue":
            return False, adm_ok
        node, _short = split_slot_key(norm_slot, default_node_id=self.default_node_id)
        if node != self.default_node_id:
            return False, adm_ok
        if not self.allow_unsafe_single_node_fallback and (
            self._is_health_gated_slot(norm_slot)
            or is_parent_slot(norm_slot, default_node_id=self.default_node_id, config=self.config)
            or resolve_slot_parent(norm_slot, default_node_id=self.default_node_id, config=self.config) is not None
        ):
            return False, adm_ok
        return True, adm_ok

    def _can_fallback_advisory(self) -> Tuple[bool, bool]:
        adm_ok = self._admission_allowed()
        if self._num_replicas >= 3:
            return False, adm_ok
        if self.strict_all or not self.allow_local_fallback or not adm_ok:
            return False, adm_ok
        return True, adm_ok

    def verify_cluster_quorum(self, stream_name: str = KV_LEASES_STREAM) -> Dict[str, Any]:
        """Verify JetStream Raft leader and online replica majority for clustered streams."""
        required = self._cluster_quorum_needed
        if self._num_replicas <= 1:
            return {
                "ok": True,
                "clustered": False,
                "stream": stream_name,
                "leader": "single_node",
                "online_members": 1,
                "quorum_needed": 1,
                "configured_replicas": self._num_replicas,
                "partitioned": False,
                "reason": "SINGLE_NODE_MODE",
            }
        try:
            info = self._js_request(f"$JS.API.STREAM.INFO.{stream_name}", {})
        except Exception as exc:
            return {
                "ok": False,
                "clustered": True,
                "stream": stream_name,
                "leader": "",
                "online_members": 0,
                "quorum_needed": required,
                "configured_replicas": self._num_replicas,
                "partitioned": True,
                "reason": f"NATS_QUORUM_PROBE_ERROR: {exc}",
            }
        cluster = info.get("cluster") if isinstance(info, dict) else None
        if not isinstance(cluster, dict):
            return {
                "ok": False,
                "clustered": True,
                "stream": stream_name,
                "leader": "",
                "online_members": 0,
                "quorum_needed": required,
                "configured_replicas": self._num_replicas,
                "partitioned": True,
                "reason": "NATS_CLUSTER_METADATA_MISSING",
            }
        leader = str(cluster.get("leader") or "").strip()
        replicas = cluster.get("replicas") or []
        online_followers = 0
        if isinstance(replicas, list):
            for rep in replicas:
                if not isinstance(rep, dict):
                    continue
                is_current = bool(rep.get("current", False))
                is_offline = bool(rep.get("offline", False))
                if is_current and not is_offline:
                    online_followers += 1
        online_members = (1 if leader else 0) + online_followers
        quorum_ok = bool(leader) and online_members >= required
        return {
            "ok": quorum_ok,
            "clustered": True,
            "stream": stream_name,
            "leader": leader,
            "online_members": online_members,
            "quorum_needed": required,
            "configured_replicas": self._num_replicas,
            "partitioned": not quorum_ok,
            "reason": "NATS_CLUSTER_QUORUM_HEALTHY" if quorum_ok else "NATS_QUORUM_LOST_PARTITION_REJECTED",
        }

    def _js_request(self, subject: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        payload = _json_dumps(body).encode("utf-8") if body is not None else b"{}"
        _hdrs, raw = self._client.request(subject, payload)
        if not raw:
            return {}
        try:
            obj = json.loads(raw.decode("utf-8", errors="replace"))
        except Exception as exc:
            raise _NatsTransportError(f"Invalid JetStream JSON response on '{subject}': {exc}") from exc
        if isinstance(obj, dict) and isinstance(obj.get("error"), dict):
            err = obj["error"]
            code = int(err.get("code") or 500)
            err_code = int(err.get("err_code") or 0)
            desc = str(err.get("description") or "JetStream API error")
            if err_code == 10071:
                raise _CasConflictError(code, err_code, desc)
            raise _NatsJetStreamError(code, err_code, desc)
        return obj if isinstance(obj, dict) else {}

    def _ensure_streams(self) -> None:
        if self._streams_ready and self._client.is_connected:
            return
        with self._streams_lock:
            self._client.ensure_connected()
            if self._streams_ready:
                return
            stream_defs = (
                (
                    KV_LEASES_STREAM,
                    {
                        "name": KV_LEASES_STREAM,
                        "subjects": [f"{KV_LEASES_PREFIX}.>"],
                        "storage": "file",
                        "retention": "limits",
                        "max_msgs_per_subject": 1,
                        "max_msgs": -1,
                        "max_bytes": -1,
                        "max_age": 0,
                        "max_msg_size": -1,
                        "discard": "new",
                        "allow_rollup_hdrs": True,
                        "allow_direct": True,
                        "deny_delete": False,
                        "deny_purge": False,
                        "num_replicas": self._num_replicas,
                    },
                ),
                (
                    KV_NODES_STREAM,
                    {
                        "name": KV_NODES_STREAM,
                        "subjects": [f"{KV_NODES_PREFIX}.>"],
                        "storage": "file",
                        "retention": "limits",
                        "max_msgs_per_subject": 1,
                        "max_msgs": -1,
                        "max_bytes": -1,
                        "max_age": 0,
                        "max_msg_size": -1,
                        "discard": "new",
                        "allow_rollup_hdrs": True,
                        "allow_direct": True,
                        "deny_delete": False,
                        "deny_purge": False,
                        "num_replicas": self._num_replicas,
                    },
                ),
                (
                    MESH_EVENTS_STREAM,
                    {
                        "name": MESH_EVENTS_STREAM,
                        "subjects": ["mesh.events.>", "mesh.mailbox.>"],
                        "storage": "file",
                        "retention": "limits",
                        "max_msgs": 10000,
                        "max_bytes": -1,
                        "max_age": 0,
                        "max_msg_size": -1,
                        "discard": "old",
                        "num_replicas": self._num_replicas,
                    },
                ),
            )
            for stream_name, cfg in stream_defs:
                try:
                    self._js_request(f"$JS.API.STREAM.INFO.{stream_name}", {})
                except _NatsJetStreamError as exc:
                    if exc.code == 404 or exc.err_code == 10059:
                        self._js_request(f"$JS.API.STREAM.CREATE.{stream_name}", cfg)
                    else:
                        raise
            self._streams_ready = True

    def _kv_get(
        self,
        stream: str,
        prefix: str,
        key: str,
    ) -> Tuple[Optional[Dict[str, Any]], int]:
        subj = f"{prefix}.{key}"
        try:
            resp = self._js_request(f"$JS.API.STREAM.MSG.GET.{stream}", {"last_by_subj": subj})
        except _NatsJetStreamError as exc:
            if exc.code == 404 or exc.err_code == 10037:
                return None, 0
            raise
        msg = resp.get("message")
        if not isinstance(msg, dict):
            return None, 0
        seq = int(msg.get("seq") or 0)
        hdr_b64 = str(msg.get("hdrs") or "")
        hdrs = _parse_nats_headers(base64.b64decode(hdr_b64)) if hdr_b64 else {}
        data_b64 = str(msg.get("data") or "")
        payload = base64.b64decode(data_b64) if data_b64 else b""
        if _is_kv_deleted(hdrs, payload):
            return None, seq
        try:
            parsed = json.loads(payload.decode("utf-8"))
        except Exception:
            return None, seq
        return (parsed if isinstance(parsed, dict) else None), seq

    def _kv_put(
        self,
        prefix: str,
        key: str,
        value: Dict[str, Any],
        *,
        expected_seq: Optional[int] = None,
    ) -> int:
        subj = f"{prefix}.{key}"
        hdrs: Dict[str, str] = {}
        if expected_seq is not None:
            hdrs["Nats-Expected-Last-Subject-Sequence"] = str(int(expected_seq))
        body_bytes = _json_dumps(value).encode("utf-8")
        _rh, raw = self._client.request(subj, body_bytes, headers=hdrs or None)
        obj = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
        if isinstance(obj, dict) and isinstance(obj.get("error"), dict):
            err = obj["error"]
            code = int(err.get("code") or 500)
            err_code = int(err.get("err_code") or 0)
            desc = str(err.get("description") or "JetStream KV put error")
            if err_code == 10071:
                raise _CasConflictError(code, err_code, desc)
            raise _NatsJetStreamError(code, err_code, desc)
        return int((obj or {}).get("seq") or 0)

    def _kv_delete(
        self,
        prefix: str,
        key: str,
        *,
        expected_seq: Optional[int] = None,
    ) -> None:
        subj = f"{prefix}.{key}"
        hdrs: Dict[str, str] = {"KV-Operation": "DEL"}
        if expected_seq is not None:
            hdrs["Nats-Expected-Last-Subject-Sequence"] = str(int(expected_seq))
        _rh, raw = self._client.request(subj, b"", headers=hdrs)
        obj = json.loads(raw.decode("utf-8", errors="replace")) if raw else {}
        if isinstance(obj, dict) and isinstance(obj.get("error"), dict):
            err = obj["error"]
            code = int(err.get("code") or 500)
            err_code = int(err.get("err_code") or 0)
            desc = str(err.get("description") or "JetStream KV delete error")
            if err_code == 10071:
                raise _CasConflictError(code, err_code, desc)
            raise _NatsJetStreamError(code, err_code, desc)

    def _kv_list(
        self,
        stream: str,
        prefix: str,
        sub_filter: str = ">",
    ) -> List[Tuple[str, Dict[str, Any], int]]:
        subj_filter = f"{prefix}.{sub_filter}"
        info = self._js_request(f"$JS.API.STREAM.INFO.{stream}", {"subjects_filter": subj_filter})
        subjects_map = ((info.get("state") or {}).get("subjects")) or {}
        if not isinstance(subjects_map, dict):
            return []
        results: List[Tuple[str, Dict[str, Any], int]] = []
        prefix_dot = prefix + "."
        for full_subj in sorted(subjects_map.keys()):
            if not str(full_subj).startswith(prefix_dot):
                continue
            key = str(full_subj)[len(prefix_dot) :]
            data, seq = self._kv_get(stream, prefix, key)
            if data is not None:
                results.append((key, data, seq))
        return results

    def _emit_event(self, topic: str, envelope: Dict[str, Any]) -> None:
        try:
            clean_topic = str(topic or "mesh.events.unknown").strip()
            body = _json_dumps(_sanitize_json_value(envelope)).encode("utf-8")
            self._client.publish(clean_topic, body)
        except Exception:
            pass

    def _next_fencing_token(self) -> int:
        for _ in range(32):
            cur, seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, "seq.global")
            tok = max(1, int((cur or {}).get("next_token", 1)))
            try:
                self._kv_put(KV_LEASES_PREFIX, "seq.global", {"next_token": tok + 1}, expected_seq=seq)
                return tok
            except _CasConflictError:
                continue
        raise _NatsTransportError("Fencing token CAS contention limit exceeded")

    @staticmethod
    def _eval_crash_evict_probe(health_probe: Optional[Callable[[], HealthCheckResult]]) -> HealthCheckResult:
        return SqliteLocalBackend._eval_crash_evict_probe(health_probe)

    def _is_health_gated_slot(self, norm_slot: str) -> bool:
        try:
            _node, short = split_slot_key(norm_slot, default_node_id=self.default_node_id)
        except ValueError:
            return False
        return short in self.health_gated_slots

    def _is_remote_or_local_pid_dead(
        self,
        slot_key: str,
        pid: int,
        expires_ns: int,
        cur_ns: int,
        owner_node_id: str = "",
    ) -> bool:
        if expires_ns <= cur_ns:
            return True
        if pid <= 0:
            return False
        eff_owner_node = str(owner_node_id or "").strip().lower()
        if eff_owner_node:
            if eff_owner_node == self.default_node_id:
                return not self._is_pid_alive(pid)
            return False
        node, _short = split_slot_key(slot_key, default_node_id=self.default_node_id)
        if node == self.default_node_id:
            return not self._is_pid_alive(pid)
        return False

    def _list_pending_taints_for_parent(self, parent_slot: str) -> List[Tuple[str, Dict[str, Any], int]]:
        entries = list(
            self._kv_list(
                KV_LEASES_STREAM,
                KV_LEASES_PREFIX,
                f"{self._pending_taint_prefix(parent_slot)}>",
            )
        )
        legacy_key = self._pending_taint_kv_key(parent_slot)
        leg_doc, leg_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, legacy_key)
        if leg_doc is not None and leg_seq > 0:
            entries.append((legacy_key, leg_doc, leg_seq))
        return entries

    def _list_all_pending_taints(self) -> List[Tuple[str, Dict[str, Any], int]]:
        return list(
            self._kv_list(
                KV_LEASES_STREAM,
                KV_LEASES_PREFIX,
                "pending_taint.>",
            )
        )

    def _stage_pending_child_taint(
        self,
        parent_slot: str,
        child_slot: str,
        t_reason: str,
        cur_ns: int,
        *,
        expected_owner_cid: str = "",
        expected_fencing_token: int = 0,
        intent_kind: str = "evict",
    ) -> Tuple[str, int]:
        pt_key = self._pending_taint_kv_key(parent_slot, child_slot)
        p_taint_reason = (
            t_reason if str(t_reason or "").startswith("CHILD_TAINTED:") else f"CHILD_TAINTED:{child_slot}:{t_reason}"
        )
        pt_seq = self._kv_put(
            KV_LEASES_PREFIX,
            pt_key,
            {
                "parent_slot": parent_slot,
                "child_slot": child_slot,
                "reason": p_taint_reason,
                "owner_cid": expected_owner_cid,
                "fencing_token": int(expected_fencing_token or 0),
                "intent_kind": str(intent_kind or "evict"),
                "ts_ns": cur_ns,
            },
        )
        return pt_key, int(pt_seq)

    def _reconcile_pending_parent_taint(self, parent_slot: str, cur_ns: int) -> bool:
        p_key = self._slot_kv_key(parent_slot)
        p_node, p_short = parent_slot.split(":", 1)
        for attempt in range(8):
            pending_entries = self._list_pending_taints_for_parent(parent_slot)
            if not pending_entries:
                return True
            all_cleared = True
            for pt_key, pt_doc, pt_seq in pending_entries:
                marker_child = str(pt_doc.get("child_slot") or "")
                marker_reason = str(pt_doc.get("reason") or "")
                marker_owner = str(pt_doc.get("owner_cid") or "")
                marker_tok = int(pt_doc.get("fencing_token") or 0)
                marker_intent = str(pt_doc.get("intent_kind") or "evict")
                if not marker_reason:
                    marker_reason = (
                        f"CHILD_TAINTED:{marker_child}:PENDING_TAINT"
                        if marker_child
                        else "CHILD_TAINTED:UNKNOWN:PENDING_TAINT"
                    )
                # Step 2 (Fenced Write-Ahead): verify child ownership/token/liveness before tainting!
                if marker_child:
                    c_key = self._slot_kv_key(marker_child)
                    c_doc, c_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, c_key)
                    c_health = str(c_doc.get("health_state") or "") if c_doc is not None else ""
                    c_owner = str(c_doc.get("owner_cid") or "") if c_doc is not None else ""
                    c_tok = int(c_doc.get("fencing_token") or 0) if c_doc is not None else 0
                    already_tainted_same_epoch = c_health == "TAINTED_RECOVERY" and (
                        marker_tok == 0 or c_tok == marker_tok
                    )
                    if not already_tainted_same_epoch:
                        superseded = False
                        if c_doc is None or c_health != "HELD":
                            superseded = True
                        elif marker_owner and c_owner != marker_owner:
                            superseded = True
                        elif marker_tok > 0 and c_tok != marker_tok:
                            superseded = True
                        elif marker_intent == "evict":
                            still_dead = self._is_remote_or_local_pid_dead(
                                marker_child,
                                int(c_doc.get("pid") or 0),
                                int(c_doc.get("expires_ns") or 0),
                                cur_ns,
                                owner_node_id=str(c_doc.get("owner_node_id") or ""),
                            )
                            if not still_dead:
                                superseded = True
                        if superseded:
                            # Staged write-ahead intent was superseded (renewed, cleanly released, or reclaimed):
                            # abort cleanly by deleting ONLY the stale marker!
                            try:
                                self._kv_delete(KV_LEASES_PREFIX, pt_key, expected_seq=pt_seq)
                            except _CasConflictError:
                                all_cleared = False
                            continue
                        c_upd = dict(c_doc)
                        c_upd.update(
                            {
                                "mode": "EXCLUSIVE",
                                "owner_cid": "",
                                "owner_node_id": "",
                                "pid": 0,
                                "parent_run_id": "",
                                "intent_summary": "",
                                "health_state": "TAINTED_RECOVERY",
                                "taint_reason": marker_reason,
                                "acquired_ns": 0,
                                "heartbeat_ns": cur_ns,
                                "expires_ns": 0,
                                "delegated_to_cid": "",
                                "version": int(c_doc.get("version") or 0) + 1,
                            }
                        )
                        try:
                            self._kv_put(KV_LEASES_PREFIX, c_key, c_upd, expected_seq=c_seq)
                        except _CasConflictError:
                            all_cleared = False
                            continue
                # Step 3 (Parent CAS Barrier): ALWAYS CAS-write parent `slot.>` (`version += 1`) even if
                # already TAINTED_RECOVERY so any racing `clear_tainted_slot` CAS is strictly invalidated!
                p_doc, p_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, p_key)
                if (
                    p_doc is not None
                    and str(p_doc.get("mode") or "") == "EXCLUSIVE_DRAIN"
                    and str(p_doc.get("health_state") or "") == "HELD"
                    and int(p_doc.get("expires_ns") or 0) > cur_ns
                ):
                    return False
                holders = self._kv_list(
                    KV_LEASES_STREAM,
                    KV_LEASES_PREFIX,
                    f"holder.{_sanitize_token(p_node)}.{_sanitize_token(p_short)}.>",
                )
                active = [
                    h
                    for h in holders
                    if int(h[1].get("expires_ns") or 0) > cur_ns
                    and str(h[1].get("child_slot") or "") != marker_child
                ]
                if p_doc is not None:
                    existing_health = str(p_doc.get("health_state") or "")
                    existing_reason = str(p_doc.get("taint_reason") or "")
                    has_direct_taint = (
                        existing_health == "TAINTED_RECOVERY"
                        and not existing_reason.startswith("CHILD_TAINTED:")
                    )
                    eff_reason = existing_reason if has_direct_taint else marker_reason
                    upd = dict(p_doc)
                    if active:
                        upd.update(
                            {
                                "mode": "SHARED_PARENT",
                                "owner_cid": "SHARED_PARENT",
                                "health_state": "TAINTED_RECOVERY",
                                "taint_reason": eff_reason,
                                "heartbeat_ns": cur_ns,
                                "version": int(p_doc.get("version") or 0) + 1,
                            }
                        )
                    else:
                        upd.update(
                            {
                                "mode": "EXCLUSIVE",
                                "owner_cid": "",
                                "owner_node_id": "",
                                "pid": 0,
                                "parent_run_id": "",
                                "intent_summary": "",
                                "health_state": "TAINTED_RECOVERY",
                                "taint_reason": eff_reason,
                                "acquired_ns": 0,
                                "heartbeat_ns": cur_ns,
                                "expires_ns": 0,
                                "delegated_to_cid": "",
                                "version": int(p_doc.get("version") or 0) + 1,
                            }
                        )
                else:
                    upd = {
                        "slot_key": parent_slot,
                        "parent_slot": "",
                        "mode": "EXCLUSIVE",
                        "owner_cid": "",
                        "owner_node_id": "",
                        "pid": 0,
                        "parent_run_id": "",
                        "intent_summary": "",
                        "fencing_token": 0,
                        "version": 1,
                        "health_state": "TAINTED_RECOVERY",
                        "taint_reason": marker_reason,
                        "acquired_ns": 0,
                        "heartbeat_ns": cur_ns,
                        "expires_ns": 0,
                        "delegated_to_cid": "",
                    }
                try:
                    self._kv_put(KV_LEASES_PREFIX, p_key, upd, expected_seq=p_seq)
                except _CasConflictError:
                    all_cleared = False
                    continue
                self._emit_event(
                    f"mesh.events.slot.tainted.{_sanitize_token(parent_slot)}",
                    {
                        "event": "slot.tainted",
                        "slot_key": parent_slot,
                        "reason": str(upd.get("taint_reason") or marker_reason),
                        "ts_ns": cur_ns,
                    },
                )
                # Step 4 (Write-Ahead): delete holder.> LAST after parent taint is durable (fenced!)
                if marker_child:
                    h_key = self._holder_kv_key(parent_slot, marker_child)
                    if marker_owner or marker_tok > 0:
                        self._delete_holder_if_matches(h_key, marker_owner, marker_tok)
                    else:
                        h_doc, h_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, h_key)
                        if h_doc is not None and h_seq > 0:
                            try:
                                self._kv_delete(KV_LEASES_PREFIX, h_key, expected_seq=h_seq)
                            except _CasConflictError:
                                all_cleared = False
                                continue
                # Step 5: clear per-child pending_taint marker ONLY after parent confirms TAINTED_RECOVERY
                try:
                    self._kv_delete(KV_LEASES_PREFIX, pt_key, expected_seq=pt_seq)
                except _CasConflictError:
                    all_cleared = False
                    continue
            if all_cleared and not self._list_pending_taints_for_parent(parent_slot):
                return True
            if attempt < 7:
                time.sleep(0.001 + random.random() * 0.002)
        return False

    def _reset_shared_parent_if_empty(self, parent_slot: str, cur_ns: int) -> bool:
        if not self._reconcile_pending_parent_taint(parent_slot, cur_ns):
            return False
        p_key = self._slot_kv_key(parent_slot)
        p_doc, p_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, p_key)
        if (
            p_doc is None
            or str(p_doc.get("mode")) != "SHARED_PARENT"
            or str(p_doc.get("health_state")) != "HELD"
        ):
            return False
        p_node, p_short = parent_slot.split(":", 1)
        holders = self._kv_list(
            KV_LEASES_STREAM,
            KV_LEASES_PREFIX,
            f"holder.{_sanitize_token(p_node)}.{_sanitize_token(p_short)}.>",
        )
        active = [h for h in holders if int(h[1].get("expires_ns") or 0) > cur_ns]
        if active:
            return False
        all_slots = self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "slot.>")
        tainted_children = [
            sr
            for _, sr, _ in all_slots
            if str(sr.get("parent_slot") or "") == parent_slot
            and str(sr.get("health_state") or "") == "TAINTED_RECOVERY"
        ]
        if tainted_children:
            return False
        updated = dict(p_doc)
        updated.update(
            {
                "mode": "EXCLUSIVE",
                "owner_cid": "",
                "owner_node_id": "",
                "pid": 0,
                "parent_run_id": "",
                "intent_summary": "",
                "health_state": "CLEAN_FREE",
                "taint_reason": "",
                "acquired_ns": 0,
                "heartbeat_ns": cur_ns,
                "expires_ns": 0,
                "version": int(p_doc.get("version") or 0) + 1,
            }
        )
        try:
            self._kv_put(KV_LEASES_PREFIX, p_key, updated, expected_seq=p_seq)
            return True
        except _CasConflictError:
            return False

    def _taint_shared_parent_cas(
        self,
        parent_slot: str,
        child_slot: str,
        t_reason: str,
        cur_ns: int,
        *,
        expected_owner_cid: str = "",
        expected_fencing_token: int = 0,
        intent_kind: str = "evict",
    ) -> bool:
        p_key = self._slot_kv_key(parent_slot)
        p_node, p_short = parent_slot.split(":", 1)
        p_taint_reason = (
            t_reason if str(t_reason or "").startswith("CHILD_TAINTED:") else f"CHILD_TAINTED:{child_slot}:{t_reason}"
        )
        for attempt in range(16):
            p_doc, p_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, p_key)
            if p_doc is None:
                p_doc = {
                    "slot_key": parent_slot,
                    "parent_slot": "",
                    "mode": "EXCLUSIVE",
                    "owner_cid": "",
                    "owner_node_id": "",
                    "pid": 0,
                    "parent_run_id": "",
                    "intent_summary": "",
                    "fencing_token": 0,
                    "version": 0,
                    "health_state": "CLEAN_FREE",
                    "taint_reason": "",
                    "acquired_ns": 0,
                    "heartbeat_ns": cur_ns,
                    "expires_ns": 0,
                    "delegated_to_cid": "",
                }
                p_seq = 0
            # Drain Guard: never clobber an active live EXCLUSIVE_DRAIN lease!
            if (
                str(p_doc.get("mode") or "") == "EXCLUSIVE_DRAIN"
                and str(p_doc.get("health_state") or "") == "HELD"
                and int(p_doc.get("expires_ns") or 0) > cur_ns
            ):
                return False
            existing_health = str(p_doc.get("health_state") or "")
            existing_reason = str(p_doc.get("taint_reason") or "")
            has_direct_taint = (
                existing_health == "TAINTED_RECOVERY"
                and not existing_reason.startswith("CHILD_TAINTED:")
            )
            eff_taint_reason = existing_reason if has_direct_taint else p_taint_reason
            holders = self._kv_list(
                KV_LEASES_STREAM,
                KV_LEASES_PREFIX,
                f"holder.{_sanitize_token(p_node)}.{_sanitize_token(p_short)}.>",
            )
            # Active Sibling Guard: exclude the tainting `child_slot` (whose holder is deleted LAST!)
            active = [
                h
                for h in holders
                if int(h[1].get("expires_ns") or 0) > cur_ns
                and str(h[1].get("child_slot") or "") != child_slot
            ]
            upd = dict(p_doc)
            if not active:
                upd.update(
                    {
                        "mode": "EXCLUSIVE",
                        "owner_cid": "",
                        "owner_node_id": "",
                        "pid": 0,
                        "parent_run_id": "",
                        "intent_summary": "",
                        "health_state": "TAINTED_RECOVERY",
                        "taint_reason": eff_taint_reason,
                        "acquired_ns": 0,
                        "heartbeat_ns": cur_ns,
                        "expires_ns": 0,
                        "version": int(p_doc.get("version") or 0) + 1,
                    }
                )
            else:
                upd.update(
                    {
                        "mode": "SHARED_PARENT",
                        "owner_cid": "SHARED_PARENT",
                        "health_state": "TAINTED_RECOVERY",
                        "taint_reason": eff_taint_reason,
                        "heartbeat_ns": cur_ns,
                        "version": int(p_doc.get("version") or 0) + 1,
                    }
                )
            try:
                self._kv_put(KV_LEASES_PREFIX, p_key, upd, expected_seq=p_seq)
                self._emit_event(
                    f"mesh.events.slot.tainted.{_sanitize_token(parent_slot)}",
                    {
                        "event": "slot.tainted",
                        "slot_key": parent_slot,
                        "reason": eff_taint_reason,
                        "ts_ns": cur_ns,
                    },
                )
                return True
            except _CasConflictError:
                if attempt < 15:
                    time.sleep(0.002 + random.random() * 0.004)
                continue
        pt_key = self._pending_taint_kv_key(parent_slot, child_slot)
        existing_pt, _ = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, pt_key)
        if existing_pt is None:
            try:
                self._kv_put(
                    KV_LEASES_PREFIX,
                    pt_key,
                    {
                        "parent_slot": parent_slot,
                        "child_slot": child_slot,
                        "reason": p_taint_reason,
                        "owner_cid": expected_owner_cid,
                        "fencing_token": int(expected_fencing_token or 0),
                        "intent_kind": str(intent_kind or "evict"),
                        "ts_ns": cur_ns,
                    },
                )
            except Exception:
                pass
        return False

    def _evict_expired_and_dead(
        self,
        cur_ns: int,
        *,
        target_slot: Optional[str] = None,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
    ) -> Dict[str, int]:
        counts = {"slots_evicted": 0, "slots_tainted": 0, "waiters_evicted": 0, "file_leases_evicted": 0}

        for f_key, f_doc, f_seq in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, f"file.{self.repo_hash}.>"):
            if int(f_doc.get("expires_ns") or 0) <= cur_ns:
                try:
                    self._kv_delete(KV_LEASES_PREFIX, f_key, expected_seq=f_seq)
                    counts["file_leases_evicted"] += 1
                except _CasConflictError:
                    pass

        for w_key, w_doc, w_seq in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "waiter.>"):
            w_pid = int(w_doc.get("pid") or 0)
            w_slot = str(w_doc.get("slot_key") or "")
            w_owner_node = str(w_doc.get("owner_node_id") or "").strip().lower()
            dead = int(w_doc.get("expires_ns") or 0) <= cur_ns
            if not dead and w_pid > 0:
                if w_owner_node:
                    if w_owner_node == self.default_node_id and not self._is_pid_alive(w_pid):
                        dead = True
                elif w_slot:
                    try:
                        wn, _ws = split_slot_key(w_slot, default_node_id=self.default_node_id)
                        if wn == self.default_node_id and not self._is_pid_alive(w_pid):
                            dead = True
                    except ValueError:
                        pass
            if dead:
                try:
                    self._kv_delete(KV_LEASES_PREFIX, w_key, expected_seq=w_seq)
                    counts["waiters_evicted"] += 1
                except _CasConflictError:
                    pass

        # Write-Ahead Guard: NEVER delete expired/dead holder.> keys before Pass-2 child
        # slot eviction & pending_taint staging! Only prune truly orphaned holders whose child
        # slot is already CLEAN_FREE or absent.
        for h_key, h_doc, h_seq in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "holder.>"):
            c_slot = str(h_doc.get("child_slot") or "")
            if c_slot:
                c_doc, _c_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, self._slot_kv_key(c_slot))
                if c_doc is not None and str(c_doc.get("health_state") or "") != "CLEAN_FREE":
                    continue
            h_pid = int(h_doc.get("pid") or 0)
            h_exp = int(h_doc.get("expires_ns") or 0)
            h_owner_node = str(h_doc.get("owner_node_id") or "").strip().lower()
            dead = h_exp <= cur_ns
            if not dead and h_pid > 0:
                if h_owner_node:
                    if h_owner_node == self.default_node_id and not self._is_pid_alive(h_pid):
                        dead = True
                elif c_slot:
                    try:
                        cn, _cs = split_slot_key(c_slot, default_node_id=self.default_node_id)
                        if cn == self.default_node_id and not self._is_pid_alive(h_pid):
                            dead = True
                    except ValueError:
                        pass
            if dead:
                self._delete_holder_if_matches(
                    h_key,
                    str(h_doc.get("owner_cid") or ""),
                    int(h_doc.get("fencing_token") or 0),
                )

        for _pt_key, pt_doc, _pt_seq in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "pending_taint.>"):
            pt_parent = str(pt_doc.get("parent_slot") or "").strip()
            if pt_parent:
                self._reconcile_pending_parent_taint(pt_parent, cur_ns)

        slot_entries = self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "slot.>")
        slot_entries.sort(key=lambda item: (0 if item[1].get("parent_slot") else 1, item[0]))

        for s_key_kv, sr, s_seq in slot_entries:
            if str(sr.get("health_state") or "") != "HELD":
                continue
            s_key = str(sr.get("slot_key") or "")
            s_mode = str(sr.get("mode") or "EXCLUSIVE")
            if s_mode == "SHARED_PARENT":
                continue
            s_pid = int(sr.get("pid") or 0)
            s_exp = int(sr.get("expires_ns") or 0)
            s_owner_node = str(sr.get("owner_node_id") or "")
            if not self._is_remote_or_local_pid_dead(s_key, s_pid, s_exp, cur_ns, owner_node_id=s_owner_node):
                continue

            p_slot = str(sr.get("parent_slot") or "")
            new_doc = dict(sr)
            new_doc.update(
                {
                    "mode": "EXCLUSIVE",
                    "owner_cid": "",
                    "owner_node_id": "",
                    "pid": 0,
                    "parent_run_id": "",
                    "intent_summary": "",
                    "acquired_ns": 0,
                    "heartbeat_ns": cur_ns,
                    "expires_ns": 0,
                    "delegated_to_cid": "",
                    "version": int(sr.get("version") or 0) + 1,
                }
            )
            if self._is_health_gated_slot(s_key):
                probe_fn = health_probe if (target_slot is None or s_key == target_slot) else None
                hc = self._eval_crash_evict_probe(probe_fn)
                if hc.clean:
                    new_doc["health_state"] = "CLEAN_FREE"
                    new_doc["taint_reason"] = ""
                    evict_counter = "slots_evicted"
                else:
                    new_doc["health_state"] = "TAINTED_RECOVERY"
                    new_doc["taint_reason"] = hc.reason or "CRASH_EVICT_HEALTH_UNVERIFIED"
                    evict_counter = "slots_tainted"
            else:
                new_doc["health_state"] = "CLEAN_FREE"
                new_doc["taint_reason"] = ""
                evict_counter = "slots_evicted"

            # Fenced Write-Ahead Order: stage per-child pending_taint FIRST -> CAS child ->
            # materialize parent unconditionally -> delete holder LAST -> reconcile/clear pending_taint.
            staged_pt_key = ""
            staged_owner = str(sr.get("owner_cid") or "")
            staged_tok = int(sr.get("fencing_token") or 0)
            if new_doc["health_state"] == "TAINTED_RECOVERY" and p_slot:
                staged_pt_key, _staged_pt_seq = self._stage_pending_child_taint(
                    p_slot,
                    s_key,
                    str(new_doc.get("taint_reason") or "CRASH_EVICT_HEALTH_UNVERIFIED"),
                    cur_ns,
                    expected_owner_cid=staged_owner,
                    expected_fencing_token=staged_tok,
                    intent_kind="evict",
                )
            try:
                self._kv_put(KV_LEASES_PREFIX, s_key_kv, new_doc, expected_seq=s_seq)
                counts[evict_counter] += 1
                if new_doc["health_state"] == "TAINTED_RECOVERY":
                    if p_slot:
                        parent_tainted = self._taint_shared_parent_cas(
                            p_slot,
                            s_key,
                            str(new_doc.get("taint_reason") or "CRASH_EVICT_HEALTH_UNVERIFIED"),
                            cur_ns,
                            expected_owner_cid=staged_owner,
                            expected_fencing_token=staged_tok,
                            intent_kind="evict",
                        )
                        if parent_tainted:
                            h_key = self._holder_kv_key(p_slot, s_key)
                            self._delete_holder_if_matches(h_key, staged_owner, staged_tok)
                            if staged_pt_key:
                                self._reconcile_pending_parent_taint(p_slot, cur_ns)
                    self._emit_event(
                        f"mesh.events.slot.tainted.{_sanitize_token(s_key)}",
                        {"event": "slot.tainted", "slot_key": s_key, "reason": new_doc["taint_reason"], "ts_ns": cur_ns},
                    )
                elif p_slot:
                    h_key = self._holder_kv_key(p_slot, s_key)
                    self._delete_holder_if_matches(h_key, staged_owner, staged_tok)
            except _CasConflictError:
                # Fenced reconciler aborts superseded markers (renewed/released/reclaimed) without tainting!
                if staged_pt_key and p_slot:
                    self._reconcile_pending_parent_taint(p_slot, cur_ns)

        for _s_key_kv, sr, _s_seq in slot_entries:
            if str(sr.get("health_state") or "") == "HELD" and str(sr.get("mode") or "") == "SHARED_PARENT":
                if self._reset_shared_parent_if_empty(str(sr.get("slot_key") or ""), cur_ns):
                    counts["slots_evicted"] += 1

        return counts

    def _delete_holder_if_matches(
        self,
        h_key: str,
        expected_owner_cid: str,
        expected_fencing_token: int,
    ) -> bool:
        for _ in range(4):
            hd, h_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, h_key)
            if hd is None or h_seq <= 0:
                return False
            h_owner = str(hd.get("owner_cid") or "")
            h_tok = int(hd.get("fencing_token") or 0)
            if h_owner != expected_owner_cid or h_tok != int(expected_fencing_token or 0):
                return False
            try:
                self._kv_delete(KV_LEASES_PREFIX, h_key, expected_seq=h_seq)
                return True
            except _CasConflictError:
                continue
        return False

    def _put_holder_if_newer(
        self,
        h_key: str,
        holder_doc: Dict[str, Any],
    ) -> bool:
        new_tok = int(holder_doc.get("fencing_token") or 0)
        for _ in range(4):
            hd, h_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, h_key)
            if hd is not None and int(hd.get("fencing_token") or 0) > new_tok:
                return False
            try:
                self._kv_put(KV_LEASES_PREFIX, h_key, holder_doc, expected_seq=h_seq)
                return True
            except _CasConflictError:
                continue
        return False

    def _rollback_child_claim(
        self,
        slot_kv: str,
        norm_slot: str,
        clean_cid: str,
        new_tok: int,
        prev_row: Optional[Dict[str, Any]],
        h_key: str,
        cur_ns: int,
    ) -> None:
        try:
            self._delete_holder_if_matches(h_key, clean_cid, new_tok)
        except Exception:
            pass

        try:
            cur_doc, cur_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, slot_kv)
            if cur_doc is not None and str(cur_doc.get("owner_cid") or "") == clean_cid and int(cur_doc.get("fencing_token") or 0) == new_tok:
                if prev_row is not None and str(prev_row.get("health_state") or "") == "HELD" and int(prev_row.get("expires_ns") or 0) > cur_ns:
                    restored = dict(prev_row)
                    restored["version"] = int(cur_doc.get("version") or 0) + 1
                else:
                    restored = {
                        "slot_key": norm_slot,
                        "parent_slot": str(cur_doc.get("parent_slot") or ""),
                        "mode": "EXCLUSIVE",
                        "owner_cid": "",
                        "owner_node_id": "",
                        "pid": 0,
                        "parent_run_id": "",
                        "intent_summary": "",
                        "fencing_token": new_tok,
                        "version": int(cur_doc.get("version") or 0) + 1,
                        "health_state": "CLEAN_FREE",
                        "taint_reason": "",
                        "acquired_ns": 0,
                        "heartbeat_ns": cur_ns,
                        "expires_ns": 0,
                    }
                self._kv_put(KV_LEASES_PREFIX, slot_kv, restored, expected_seq=cur_seq)
        except Exception:
            pass

    def _try_claim_slot_once(
        self,
        norm_slot: str,
        clean_cid: str,
        *,
        mode: str,
        pid: int,
        parent_run_id: str,
        intent_summary: str,
        exp_ns: int,
        cur_ns: int,
        allow_waiter_id: Optional[str] = None,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
        delegated_to_cid: Optional[str] = None,
        root_conversation_id: str = "",
        pre_baseline_vram_mb: Optional[float] = None,
    ) -> SlotDecision:
        self._evict_expired_and_dead(cur_ns, target_slot=norm_slot, health_probe=health_probe)

        parent_slot = resolve_slot_parent(
            norm_slot,
            default_node_id=self.default_node_id,
            config=self.config,
        )
        if is_parent_slot(norm_slot, default_node_id=self.default_node_id, config=self.config):
            if not self._reconcile_pending_parent_taint(norm_slot, cur_ns):
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=mode,
                    owner_cid=clean_cid,
                    health_state="TAINTED_RECOVERY",
                    reason="PARENT_TAINT_RECONCILIATION_PENDING",
                )
        if parent_slot is not None:
            if not self._reconcile_pending_parent_taint(parent_slot, cur_ns):
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=mode,
                    owner_cid=clean_cid,
                    health_state="TAINTED_RECOVERY",
                    reason="PARENT_TAINT_RECONCILIATION_PENDING",
                )

        slot_kv = self._slot_kv_key(norm_slot)
        row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, slot_kv)

        with _INHERITED_ENV_LOCK:
            inherited_map = parse_inherited_slots_env(
                os.environ.get(self.inherited_slots_env_key),
                default_node_id=self.default_node_id,
                config=self.config,
            )
        inh_tok = inherited_map.get(norm_slot, 0)
        if inh_tok > 0 and row is not None:
            r_health = str(row.get("health_state") or "CLEAN_FREE")
            r_tok = int(row.get("fencing_token") or 0)
            r_exp = int(row.get("expires_ns") or 0)
            r_pid = int(row.get("pid") or 0)
            r_owner_inh = str(row.get("owner_cid") or "")
            r_owner_node = str(row.get("owner_node_id") or "").strip().lower()
            same_or_lineage = (
                exact_cid_equal(clean_cid, r_owner_inh)
                or (bool(parent_run_id) and exact_cid_equal(parent_run_id, r_owner_inh))
                or (bool(root_conversation_id) and exact_cid_equal(root_conversation_id, r_owner_inh))
            )
            node_inh, _ = split_slot_key(norm_slot, default_node_id=self.default_node_id)
            local_pid = (r_owner_node == self.default_node_id) if r_owner_node else (node_inh == self.default_node_id)
            pid_ok = (r_pid == 0) or (not local_pid) or self._is_pid_alive(r_pid)
            inh_skew_s = getattr(self.config, "max_clock_skew_sec", 0.0) if self.config is not None else 0.0
            if (
                same_or_lineage
                and r_health == "HELD"
                and r_tok == inh_tok
                and compute_safe_stop_ns(r_exp, inh_skew_s) > cur_ns
                and pid_ok
            ):
                return SlotDecision(
                    allowed=True,
                    decision="allow",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=str(row.get("mode") or mode),
                    owner_cid=clean_cid,
                    holder_cid=r_owner_inh,
                    holder_pid=r_pid,
                    holder_parent_run_id=str(row.get("parent_run_id") or ""),
                    holder_intent=str(row.get("intent_summary") or ""),
                    fencing_token=r_tok,
                    version=int(row.get("version") or 0),
                    acquired_ns=int(row.get("acquired_ns") or 0),
                    expires_ns=r_exp,
                    health_state=r_health,
                    is_hard_exclusive=True,
                    reason="INHERITED_PARENT_SLOT",
                )

        if row is not None and str(row.get("health_state")) == "TAINTED_RECOVERY":
            t_reason = str(row.get("taint_reason") or "HEALTH_UNVERIFIED")
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=mode,
                owner_cid=clean_cid,
                health_state="TAINTED_RECOVERY",
                fencing_token=int(row.get("fencing_token") or 0),
                version=int(row.get("version") or 0),
                reason=f"SLOT_TAINTED_RECOVERY: {t_reason}",
                additional_context=f"[CONV_MESH_TAINTED] Slot '{norm_slot}' is in TAINTED_RECOVERY ({t_reason}).",
            )

        node_id, slot_short = split_slot_key(norm_slot, default_node_id=self.default_node_id)
        is_current_holder = (
            row is not None
            and str(row.get("health_state") or "") == "HELD"
            and str(row.get("owner_cid") or "") == clean_cid
        )
        row_delegated = str(row.get("delegated_to_cid") or "").strip() if row is not None else ""
        row_pid_chk = int(row.get("pid") or 0) if row is not None else 0
        row_owner_node_chk = str(row.get("owner_node_id") or "").strip().lower() if row is not None else ""
        del_pid_is_local = (
            (row_owner_node_chk == self.default_node_id) if row_owner_node_chk else (node_id == self.default_node_id)
        )
        is_delegated_transferee = (
            bool(self._lineage_delegation_fn())
            and row is not None
            and str(row.get("health_state") or "") == "HELD"
            and str(row.get("owner_cid") or "") != clean_cid
            and bool(row_delegated)
            and exact_cid_equal(row_delegated, clean_cid)
            and (row_pid_chk == 0 or (del_pid_is_local and not self._is_pid_alive(row_pid_chk)))
        )

        if parent_slot is not None:
            p_row, _p_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, self._slot_kv_key(parent_slot))
            if p_row is not None:
                p_health = str(p_row.get("health_state") or "CLEAN_FREE")
                p_mode = str(p_row.get("mode") or "EXCLUSIVE")
                if p_health == "TAINTED_RECOVERY":
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=str(p_row.get("owner_cid") or ""),
                        holder_pid=int(p_row.get("pid") or 0),
                        health_state="TAINTED_RECOVERY",
                        reason=f"PARENT_TAINTED_RECOVERY: {p_row.get('taint_reason') or parent_slot}",
                    )
                if p_health == "HELD" and p_mode in ("EXCLUSIVE_DRAIN", "EXCLUSIVE"):
                    reason_code = "PARENT_DRAIN_IN_PROGRESS" if p_mode == "EXCLUSIVE_DRAIN" else "PARENT_SLOT_EXCLUSIVE"
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=str(p_row.get("owner_cid") or ""),
                        holder_pid=int(p_row.get("pid") or 0),
                        holder_intent=str(p_row.get("intent_summary") or ""),
                        expires_ns=int(p_row.get("expires_ns") or 0),
                        health_state="HELD",
                        reason=f"{reason_code}: '{parent_slot}' is in {p_mode}",
                    )
            if not is_current_holder and not is_delegated_transferee:
                pw_prefix = self._waiter_prefix(parent_slot)
                drain_waiters = [
                    w_doc
                    for _wk, w_doc, _ws in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, pw_prefix)
                    if int(w_doc.get("expires_ns") or 0) > cur_ns
                    and str(w_doc.get("mode") or "EXCLUSIVE").strip().upper() in ("EXCLUSIVE_DRAIN", "EXCLUSIVE")
                ]
                if drain_waiters:
                    drain_waiters.sort(key=lambda w: (int(w.get("enqueued_ns") or 0), str(w.get("waiter_id") or "")))
                    dw = drain_waiters[0]
                    dw_cid = str(dw.get("owner_cid") or "")
                    dw_pid = int(dw.get("pid") or 0)
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=dw_cid,
                        holder_pid=dw_pid,
                        health_state=str(p_row.get("health_state") or "CLEAN_FREE") if p_row is not None else "CLEAN_FREE",
                        reason=f"PARENT_DRAIN_WAITING: '{dw_cid}' queued for drain on '{parent_slot}'",
                    )

        if is_parent_slot(norm_slot, default_node_id=self.default_node_id, config=self.config) and mode in (
            "EXCLUSIVE_DRAIN",
            "EXCLUSIVE",
        ):
            active_holders = [
                h_doc.get("child_slot")
                for _hk, h_doc, _hs in self._kv_list(
                    KV_LEASES_STREAM,
                    KV_LEASES_PREFIX,
                    f"holder.{_sanitize_token(node_id)}.{_sanitize_token(slot_short)}.>",
                )
                if int(h_doc.get("expires_ns") or 0) > cur_ns
            ]
            active_children = [
                str(s_doc.get("slot_key") or "")
                for _sk, s_doc, _ss in self._kv_list(
                    KV_LEASES_STREAM, KV_LEASES_PREFIX, f"slot.{_sanitize_token(node_id)}.>"
                )
                if str(s_doc.get("parent_slot") or "") == norm_slot
                and str(s_doc.get("health_state") or "") == "HELD"
                and int(s_doc.get("expires_ns") or 0) > cur_ns
            ]
            tainted_children = [
                str(s_doc.get("slot_key") or "")
                for _sk, s_doc, _ss in self._kv_list(
                    KV_LEASES_STREAM, KV_LEASES_PREFIX, f"slot.{_sanitize_token(node_id)}.>"
                )
                if str(s_doc.get("parent_slot") or "") == norm_slot
                and str(s_doc.get("health_state") or "") == "TAINTED_RECOVERY"
            ]
            if tainted_children:
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=mode,
                    owner_cid=clean_cid,
                    health_state="TAINTED_RECOVERY",
                    reason=f"TAINTED_CHILDREN_PRESENT: {', '.join(sorted(set(tainted_children)))}",
                    additional_context=f"Cannot acquire {mode} on '{norm_slot}' while child slots are tainted.",
                )
            names = [str(x) for x in active_holders + active_children if x]
            if names:
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=mode,
                    owner_cid=clean_cid,
                    health_state="HELD",
                    reason=f"PARENT_CHILDREN_ACTIVE: {', '.join(sorted(set(names)))}",
                    additional_context=f"Cannot acquire {mode} on '{norm_slot}' while child slots are active.",
                )

        if not is_current_holder and not is_delegated_transferee:
            w_prefix = self._waiter_prefix(norm_slot)
            waiters = [
                w_doc
                for _wk, w_doc, _ws in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, w_prefix)
                if int(w_doc.get("expires_ns") or 0) > cur_ns
            ]
            if waiters:
                waiters.sort(key=lambda w: (int(w.get("enqueued_ns") or 0), str(w.get("waiter_id") or "")))
                hw = waiters[0]
                hw_id = str(hw.get("waiter_id") or "")
                hw_cid = str(hw.get("owner_cid") or "")
                hw_pid = int(hw.get("pid") or 0)
                same_caller = (allow_waiter_id is not None and hw_id == allow_waiter_id) or (
                    allow_waiter_id is None and hw_cid == clean_cid and hw_pid == pid
                )
                if not same_caller:
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=hw_cid,
                        holder_pid=hw_pid,
                        health_state=str(row.get("health_state")) if row is not None else "CLEAN_FREE",
                        reason=f"COMPUTE_SLOT_WAIT_QUEUE_AHEAD: '{hw_cid}' ahead in FIFO queue",
                    )

        is_upgrade = False
        is_renew = False
        is_delegated = False
        if row is not None and str(row.get("health_state") or "") == "HELD":
            r_owner = str(row.get("owner_cid") or "")
            r_pid = int(row.get("pid") or 0)
            r_owner_node = str(row.get("owner_node_id") or "").strip().lower()
            if r_owner != clean_cid:
                if is_delegated_transferee:
                    is_delegated = True
                else:
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=r_owner,
                        holder_pid=r_pid,
                        holder_parent_run_id=str(row.get("parent_run_id") or ""),
                        holder_intent=str(row.get("intent_summary") or ""),
                        fencing_token=int(row.get("fencing_token") or 0),
                        version=int(row.get("version") or 0),
                        acquired_ns=int(row.get("acquired_ns") or 0),
                        expires_ns=int(row.get("expires_ns") or 0),
                        health_state="HELD",
                        reason=f"COMPUTE_SLOT_BUSY: '{norm_slot}' held by '{r_owner}' (pid={r_pid})",
                    )
            else:
                pid_is_local = (r_owner_node == self.default_node_id) if r_owner_node else (node_id == self.default_node_id)
                if r_pid == 0 and pid > 0:
                    is_upgrade = True
                elif r_pid == pid:
                    is_renew = True
                elif r_pid > 0 and ((not pid_is_local) or self._is_pid_alive(r_pid)) and pid != r_pid:
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        holder_cid=r_owner,
                        holder_pid=r_pid,
                        holder_parent_run_id=str(row.get("parent_run_id") or ""),
                        holder_intent=str(row.get("intent_summary") or ""),
                        fencing_token=int(row.get("fencing_token") or 0),
                        version=int(row.get("version") or 0),
                        acquired_ns=int(row.get("acquired_ns") or 0),
                        expires_ns=int(row.get("expires_ns") or 0),
                        health_state="HELD",
                        reason=f"COMPUTE_SLOT_BUSY: '{norm_slot}' held by live pid={r_pid} for '{r_owner}'",
                    )
                else:
                    is_renew = True

        delegated_from_cid = ""
        delegated_from_snapshot: Optional[Dict[str, Any]] = None
        if is_delegated and row is not None:
            delegated_from_cid = str(row.get("owner_cid") or "")
            delegated_from_snapshot = {
                "owner_cid": delegated_from_cid,
                "mode": str(row.get("mode") or "EXCLUSIVE"),
                "pid": int(row.get("pid") or 0),
                "parent_run_id": str(row.get("parent_run_id") or ""),
                "intent_summary": str(row.get("intent_summary") or ""),
                "acquired_ns": int(row.get("acquired_ns") or 0),
                "expires_ns": int(row.get("expires_ns") or 0),
            }

        if is_renew and row is not None and int(row.get("fencing_token") or 0) > 0:
            new_tok = int(row["fencing_token"])
        else:
            new_tok = self._next_fencing_token()
        prev_ver = int(row.get("version") or 0) if row is not None else 0
        new_ver = prev_ver + 1
        clean_root = str(root_conversation_id or "").strip()
        inferred_parent = parent_run_id or (
            clean_root if (clean_root and not exact_cid_equal(clean_root, clean_cid)) else ""
        )
        eff_parent_run = (
            inferred_parent if inferred_parent else (str(row.get("parent_run_id") or "") if row is not None else "")
        )
        existing_intent = str(row.get("intent_summary") or "") if row is not None else ""
        preserve_existing = is_upgrade or is_renew or is_delegated
        if preserve_existing and existing_intent and (
            not intent_summary or (intent_summary.startswith("[hook]") and not existing_intent.startswith("[hook]"))
        ):
            eff_intent = existing_intent
        else:
            eff_intent = intent_summary if intent_summary else existing_intent
        acq_ns = (
            int(row.get("acquired_ns") or cur_ns)
            if preserve_existing and row is not None and int(row.get("acquired_ns") or 0) > 0
            else cur_ns
        )
        eff_exp_ns = (
            max(exp_ns, int(row.get("expires_ns") or 0))
            if preserve_existing and row is not None
            else exp_ns
        )
        delegation_on = bool(self._lineage_delegation_fn())
        if not delegation_on:
            eff_delegated = ""
        elif is_delegated:
            eff_delegated = str(delegated_to_cid).strip() if delegated_to_cid is not None else ""
        elif is_upgrade or is_renew:
            eff_delegated = str(delegated_to_cid).strip() if delegated_to_cid is not None else row_delegated
        else:
            eff_delegated = str(delegated_to_cid or "").strip()

        existing_base: Optional[float] = None
        if row is not None and row.get("baseline_vram_mb") is not None:
            try:
                existing_base = float(row.get("baseline_vram_mb"))
            except (TypeError, ValueError):
                existing_base = None
        eff_baseline = existing_base if preserve_existing else None

        slot_payload = {
            "slot_key": norm_slot,
            "parent_slot": parent_slot or "",
            "mode": mode,
            "owner_cid": clean_cid,
            "owner_node_id": self.default_node_id,
            "pid": pid,
            "parent_run_id": eff_parent_run,
            "intent_summary": eff_intent,
            "fencing_token": new_tok,
            "version": new_ver,
            "health_state": "HELD",
            "taint_reason": "",
            "acquired_ns": acq_ns,
            "heartbeat_ns": cur_ns,
            "expires_ns": eff_exp_ns,
            "delegated_to_cid": eff_delegated,
            "baseline_vram_mb": eff_baseline,
        }
        self._kv_put(KV_LEASES_PREFIX, slot_kv, slot_payload, expected_seq=row_seq)

        if parent_slot is not None:
            h_key = self._holder_kv_key(parent_slot, norm_slot)
            holder_doc = {
                "parent_slot": parent_slot,
                "child_slot": norm_slot,
                "owner_cid": clean_cid,
                "owner_node_id": self.default_node_id,
                "pid": pid,
                "fencing_token": new_tok,
                "acquired_ns": acq_ns,
                "expires_ns": eff_exp_ns,
            }
            self._put_holder_if_newer(h_key, holder_doc)

            p_kv = self._slot_kv_key(parent_slot)
            parent_updated = False
            for _ in range(8):
                if not self._reconcile_pending_parent_taint(parent_slot, cur_ns):
                    self._rollback_child_claim(slot_kv, norm_slot, clean_cid, new_tok, row, h_key, cur_ns)
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=mode,
                        owner_cid=clean_cid,
                        health_state="TAINTED_RECOVERY",
                        reason="PARENT_TAINT_RECONCILIATION_PENDING",
                    )
                p_doc, p_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, p_kv)
                if p_doc is not None:
                    p_health = str(p_doc.get("health_state") or "CLEAN_FREE")
                    p_mode = str(p_doc.get("mode") or "EXCLUSIVE")
                    if p_health == "TAINTED_RECOVERY":
                        self._rollback_child_claim(slot_kv, norm_slot, clean_cid, new_tok, row, h_key, cur_ns)
                        return SlotDecision(
                            allowed=False,
                            decision="deny",
                            resource_kind="compute",
                            resource_key=norm_slot,
                            mode=mode,
                            owner_cid=clean_cid,
                            holder_cid=str(p_doc.get("owner_cid") or ""),
                            holder_pid=int(p_doc.get("pid") or 0),
                            health_state="TAINTED_RECOVERY",
                            reason=f"PARENT_TAINTED_RECOVERY: {p_doc.get('taint_reason') or parent_slot}",
                        )
                    if p_health == "HELD" and p_mode in ("EXCLUSIVE_DRAIN", "EXCLUSIVE"):
                        self._rollback_child_claim(slot_kv, norm_slot, clean_cid, new_tok, row, h_key, cur_ns)
                        reason_code = (
                            "PARENT_DRAIN_IN_PROGRESS" if p_mode == "EXCLUSIVE_DRAIN" else "PARENT_SLOT_EXCLUSIVE"
                        )
                        return SlotDecision(
                            allowed=False,
                            decision="deny",
                            resource_kind="compute",
                            resource_key=norm_slot,
                            mode=mode,
                            owner_cid=clean_cid,
                            holder_cid=str(p_doc.get("owner_cid") or ""),
                            holder_pid=int(p_doc.get("pid") or 0),
                            holder_intent=str(p_doc.get("intent_summary") or ""),
                            expires_ns=int(p_doc.get("expires_ns") or 0),
                            health_state="HELD",
                            reason=f"{reason_code}: '{parent_slot}' is in {p_mode}",
                        )

                p_ver = (int(p_doc.get("version") or 0) + 1) if p_doc is not None else 1
                p_tok = self._next_fencing_token()
                p_acq = (
                    int(p_doc.get("acquired_ns") or cur_ns)
                    if p_doc is not None and int(p_doc.get("acquired_ns") or 0) > 0
                    else cur_ns
                )
                p_exp = max(eff_exp_ns, int(p_doc.get("expires_ns") or 0) if p_doc is not None else 0)
                p_payload = {
                    "slot_key": parent_slot,
                    "parent_slot": "",
                    "mode": "SHARED_PARENT",
                    "owner_cid": "SHARED_PARENT",
                    "owner_node_id": self.default_node_id,
                    "pid": 0,
                    "parent_run_id": "",
                    "intent_summary": "active_children",
                    "fencing_token": p_tok,
                    "version": p_ver,
                    "health_state": "HELD",
                    "taint_reason": "",
                    "acquired_ns": p_acq,
                    "heartbeat_ns": cur_ns,
                    "expires_ns": p_exp,
                }
                try:
                    self._kv_put(KV_LEASES_PREFIX, p_kv, p_payload, expected_seq=p_seq)
                    parent_updated = True
                    break
                except _CasConflictError:
                    continue
            if not parent_updated:
                self._rollback_child_claim(slot_kv, norm_slot, clean_cid, new_tok, row, h_key, cur_ns)
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=mode,
                    owner_cid=clean_cid,
                    health_state="HELD",
                    reason="COMPUTE_SLOT_BUSY: PARENT_CAS_CONTENTION",
                )

        reason = (
            "SLOT_DELEGATED"
            if is_delegated
            else ("SLOT_UPGRADED_TO_RUNNER" if is_upgrade else ("SLOT_RENEWED" if is_renew else "SLOT_ACQUIRED"))
        )
        self._emit_event(
            f"mesh.events.slot.claimed.{_sanitize_token(norm_slot)}",
            {
                "event": "slot.claimed",
                "slot_key": norm_slot,
                "owner_cid": clean_cid,
                "owner_node_id": self.default_node_id,
                "mode": mode,
                "fencing_token": new_tok,
                "reason": reason,
                "ts_ns": cur_ns,
            },
        )
        return SlotDecision(
            allowed=True,
            decision="allow",
            resource_kind="compute",
            resource_key=norm_slot,
            mode=mode,
            owner_cid=clean_cid,
            holder_cid=clean_cid,
            holder_pid=pid,
            holder_parent_run_id=eff_parent_run,
            holder_intent=eff_intent,
            fencing_token=new_tok,
            version=new_ver,
            acquired_ns=acq_ns,
            expires_ns=eff_exp_ns,
            health_state="HELD",
            is_hard_exclusive=True,
            reason=reason,
            delegated_from_cid=delegated_from_cid,
            delegated_from_snapshot=delegated_from_snapshot,
        )

    def _sample_slot_baseline_safe(self, norm_slot: str) -> Optional[float]:
        sampler = getattr(self.health_provider, "sample_slot_vram_baseline", None)
        if not callable(sampler):
            return None
        try:
            val = sampler(norm_slot)
            if val is None:
                return None
            fval = float(val)
            return round(fval, 2) if (math.isfinite(fval) and fval >= 0.0) else None
        except (OSError, ValueError, TypeError):
            return None

    def _commit_post_acquire_baseline(self, norm_slot: str, clean_cid: str, dec: SlotDecision) -> None:
        if not dec.allowed or str(dec.reason or "") not in ("SLOT_ACQUIRED", "SLOT_DELEGATED"):
            return
        baseline = self._sample_slot_baseline_safe(norm_slot)
        if baseline is None:
            return
        tok = int(dec.fencing_token or 0)
        slot_kv = self._slot_kv_key(norm_slot)
        for _ in range(4):
            cur_doc, cur_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, slot_kv)
            if (
                cur_doc is None
                or str(cur_doc.get("owner_cid") or "") != clean_cid
                or int(cur_doc.get("fencing_token") or 0) != tok
                or str(cur_doc.get("health_state") or "") != "HELD"
            ):
                return
            upd = dict(cur_doc)
            upd["baseline_vram_mb"] = baseline
            try:
                self._kv_put(KV_LEASES_PREFIX, slot_kv, upd, expected_seq=cur_seq)
                return
            except _CasConflictError:
                continue
            except Exception:
                return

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
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
        delegated_to_cid: Optional[str] = None,
    ) -> SlotDecision:
        _ = strict
        clean_cid = str(owner_cid or "").strip()
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        eff_mode = str(mode or "EXCLUSIVE").strip().upper()
        if norm_slot is None:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=str(slot_key or ""),
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}",
            )
        if not clean_cid:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid="",
                reason="INVALID_OWNER_CID",
            )
        if eff_mode not in VALID_SLOT_MODES or eff_mode == "SHARED_PARENT":
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=f"INVALID_SLOT_MODE: {eff_mode!r}",
            )
        if self._num_replicas >= 3:
            quorum_chk = self.verify_cluster_quorum(KV_LEASES_STREAM)
            if not quorum_chk.get("ok", False):
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=eff_mode,
                    owner_cid=clean_cid,
                    reason=str(quorum_chk.get("reason") or "NATS_QUORUM_LOST_PARTITION_REJECTED"),
                )
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=ttl_err,
            )

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        exp_ns = min(_INT64_MAX, cur_ns + eff_ttl_ns)
        eff_pid = max(0, int(pid))

        try:
            self._ensure_streams()
            for attempt in range(8):
                try:
                    dec = self._try_claim_slot_once(
                        norm_slot,
                        clean_cid,
                        mode=eff_mode,
                        pid=eff_pid,
                        parent_run_id=str(parent_run_id or ""),
                        intent_summary=str(intent_summary or ""),
                        exp_ns=exp_ns,
                        cur_ns=cur_ns,
                        health_probe=health_probe,
                        delegated_to_cid=delegated_to_cid,
                        root_conversation_id=str(root_conversation_id or ""),
                    )
                    if dec.allowed:
                        self._commit_post_acquire_baseline(norm_slot, clean_cid, dec)
                    return dec
                except _CasConflictError:
                    if attempt >= 7:
                        return SlotDecision(
                            allowed=False,
                            decision="deny",
                            resource_kind="compute",
                            resource_key=norm_slot,
                            mode=eff_mode,
                            owner_cid=clean_cid,
                            health_state="HELD",
                            reason="COMPUTE_SLOT_BUSY: CAS_CONTENTION",
                        )
                    cur_ns = int(now_ns if now_ns is not None else time.time_ns())
                    exp_ns = min(_INT64_MAX, cur_ns + eff_ttl_ns)
        except _NatsTransportError as exc:
            if "NATS_INSECURE_AUTH_REFUSED" in str(exc):
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=eff_mode,
                    owner_cid=clean_cid,
                    reason=str(exc),
                )
            can_fb, _adm_ok = self._can_fallback_local_slot(norm_slot)
            if can_fb:
                return self._get_fallback_sqlite().try_claim_slot(
                    norm_slot,
                    clean_cid,
                    mode=eff_mode,
                    pid=eff_pid,
                    parent_run_id=parent_run_id,
                    root_conversation_id=root_conversation_id,
                    intent_summary=intent_summary,
                    ttl_sec=ttl_sec,
                    strict=strict,
                    now_ns=now_ns,
                    health_probe=health_probe,
                    delegated_to_cid=delegated_to_cid,
                )
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=self._unreachable_reason,
            )

        return SlotDecision(
            allowed=False,
            decision="deny",
            resource_kind="compute",
            resource_key=norm_slot,
            mode=eff_mode,
            owner_cid=clean_cid,
            reason="COMPUTE_SLOT_BUSY",
        )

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
        allow_zero_pid: bool = False,
    ) -> SlotDecision:
        clean_cid = str(owner_cid or "").strip()
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        eff_mode = str(mode or "EXCLUSIVE").strip().upper()
        if norm_slot is None:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=str(slot_key or ""),
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}",
            )
        if not clean_cid:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid="",
                reason="INVALID_OWNER_CID",
            )
        if eff_mode not in VALID_SLOT_MODES or eff_mode == "SHARED_PARENT":
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=f"INVALID_SLOT_MODE: {eff_mode!r}",
            )
        if self._num_replicas >= 3:
            quorum_chk = self.verify_cluster_quorum(KV_LEASES_STREAM)
            if not quorum_chk.get("ok", False):
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=eff_mode,
                    owner_cid=clean_cid,
                    reason=str(quorum_chk.get("reason") or "NATS_QUORUM_LOST_PARTITION_REJECTED"),
                )
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=ttl_err,
            )

        eff_timeout = max(0.0, float(timeout_sec)) if math.isfinite(float(timeout_sec)) else 0.0
        eff_pid = int(pid) if int(pid) > 0 else (0 if allow_zero_pid else os.getpid())
        slot_kv = self._slot_kv_key(norm_slot)
        parent_slot = resolve_slot_parent(norm_slot, default_node_id=self.default_node_id, config=self.config)
        child_slots = get_child_slots(norm_slot, default_node_id=self.default_node_id, config=self.config)

        wake_event = threading.Event()
        sub_sids: List[str] = []
        waiter_id = ""
        waiter_kv = ""

        def _on_slot_msg(_subj: str, _reply: str, hdrs: Dict[str, str], payload: bytes) -> None:
            if _is_kv_deleted(hdrs, payload):
                return
            wake_event.set()

        try:
            self._ensure_streams()
            sub_sids.append(self._client.subscribe(f"{KV_LEASES_PREFIX}.{slot_kv}", _on_slot_msg))
            if parent_slot is not None:
                sub_sids.append(self._client.subscribe(f"{KV_LEASES_PREFIX}.{self._slot_kv_key(parent_slot)}", _on_slot_msg))
            for ch in child_slots:
                sub_sids.append(self._client.subscribe(f"{KV_LEASES_PREFIX}.{self._slot_kv_key(ch)}", _on_slot_msg))
            self._client.flush()

            first_ns = int(now_ns if now_ns is not None else time.time_ns())
            first_exp = min(_INT64_MAX, first_ns + eff_ttl_ns)
            wake_event.clear()
            fast = self._try_claim_slot_once(
                norm_slot,
                clean_cid,
                mode=eff_mode,
                pid=eff_pid,
                parent_run_id=str(parent_run_id or ""),
                intent_summary=str(intent_summary or ""),
                exp_ns=first_exp,
                cur_ns=first_ns,
                health_probe=health_probe,
                root_conversation_id=str(root_conversation_id or ""),
            )
            if fast.allowed:
                self._commit_post_acquire_baseline(norm_slot, clean_cid, fast)
                return fast
            if fast.health_state == "TAINTED_RECOVERY" or eff_timeout <= 0.0:
                return fast

            enq_ns = time.time_ns()
            waiter_exp_ns = min(_INT64_MAX, enq_ns + max(eff_ttl_ns, int((eff_timeout + 10.0) * 1e9)))
            waiter_id = f"w_{enq_ns}_{os.getpid()}_{threading.get_ident()}_{random.randint(1000, 9999)}"
            waiter_kv = self._waiter_kv_key(norm_slot, waiter_id)
            self._kv_put(
                KV_LEASES_PREFIX,
                waiter_kv,
                {
                    "waiter_id": waiter_id,
                    "slot_key": norm_slot,
                    "owner_cid": clean_cid,
                    "owner_node_id": self.default_node_id,
                    "pid": eff_pid,
                    "mode": eff_mode,
                    "enqueued_ns": enq_ns,
                    "expires_ns": waiter_exp_ns,
                },
                expected_seq=0,
            )

            deadline = time.monotonic() + eff_timeout
            last_dec: Optional[SlotDecision] = fast

            while True:
                wake_event.clear()
                cur_ns = time.time_ns()
                exp_ns = min(_INT64_MAX, cur_ns + eff_ttl_ns)
                try:
                    dec = self._try_claim_slot_once(
                        norm_slot,
                        clean_cid,
                        mode=eff_mode,
                        pid=eff_pid,
                        parent_run_id=str(parent_run_id or ""),
                        intent_summary=str(intent_summary or ""),
                        exp_ns=exp_ns,
                        cur_ns=cur_ns,
                        allow_waiter_id=waiter_id,
                        health_probe=health_probe,
                        root_conversation_id=str(root_conversation_id or ""),
                    )
                except _CasConflictError:
                    dec = SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=eff_mode,
                        owner_cid=clean_cid,
                        health_state="HELD",
                        reason="COMPUTE_SLOT_BUSY: CAS_CONTENTION",
                    )

                if dec.allowed:
                    self._commit_post_acquire_baseline(norm_slot, clean_cid, dec)
                    return dec
                last_dec = dec
                if dec.health_state == "TAINTED_RECOVERY":
                    return dec

                remaining = deadline - time.monotonic()
                if remaining <= 0.0:
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="compute",
                        resource_key=norm_slot,
                        mode=eff_mode,
                        owner_cid=clean_cid,
                        holder_cid=last_dec.holder_cid if last_dec else "",
                        holder_pid=last_dec.holder_pid if last_dec else 0,
                        health_state=last_dec.health_state if last_dec else "HELD",
                        reason=f"WAIT_SLOT_TIMEOUT ({eff_timeout:.2f}s): {last_dec.reason if last_dec else 'BUSY'}",
                    )

                wait_slice = min(remaining, max(0.05, float(poll_interval_sec)))
                wake_event.wait(timeout=wait_slice)
        except _NatsTransportError as exc:
            if "NATS_INSECURE_AUTH_REFUSED" in str(exc):
                return SlotDecision(
                    allowed=False,
                    decision="deny",
                    resource_kind="compute",
                    resource_key=norm_slot,
                    mode=eff_mode,
                    owner_cid=clean_cid,
                    reason=str(exc),
                )
            can_fb, _adm_ok = self._can_fallback_local_slot(norm_slot)
            if can_fb:
                return self._get_fallback_sqlite().wait_slot(
                    norm_slot,
                    clean_cid,
                    timeout_sec=timeout_sec,
                    poll_interval_sec=poll_interval_sec,
                    mode=eff_mode,
                    pid=eff_pid,
                    parent_run_id=parent_run_id,
                    root_conversation_id=root_conversation_id,
                    intent_summary=intent_summary,
                    ttl_sec=ttl_sec,
                    health_probe=health_probe,
                    now_ns=now_ns,
                    allow_zero_pid=allow_zero_pid,
                )
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="compute",
                resource_key=norm_slot,
                mode=eff_mode,
                owner_cid=clean_cid,
                reason=self._unreachable_reason,
            )
        finally:
            for sid in sub_sids:
                try:
                    self._client.unsubscribe(sid)
                except Exception:
                    pass
            if waiter_kv:
                try:
                    self._kv_delete(KV_LEASES_PREFIX, waiter_kv)
                except Exception:
                    pass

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
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        clean_cid = str(owner_cid or "").strip()
        if norm_slot is None:
            return {"ok": False, "action": "unknown_slot", "reason": f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}"}
        if not clean_cid:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return {"ok": False, "action": "invalid_ttl", "reason": ttl_err}
        from conv_mesh.sqlite_backend import _parse_fencing_token

        tok_ok, req_fencing_tok = _parse_fencing_token(fencing_token)
        if not tok_ok:
            return {"ok": False, "action": "invalid_fencing_token", "slot_key": norm_slot, "reason": "INVALID_FENCING_TOKEN"}
        if require_fencing_token and req_fencing_tok <= 0:
            return {"ok": False, "action": "fencing_token_required", "slot_key": norm_slot, "reason": "FENCING_TOKEN_REQUIRED"}

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        exp_ns = min(_INT64_MAX, cur_ns + eff_ttl_ns)
        slot_kv = self._slot_kv_key(norm_slot)

        try:
            self._ensure_streams()
            self._evict_expired_and_dead(cur_ns, target_slot=norm_slot)
            for _ in range(8):
                row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, slot_kv)
                if row is None or str(row.get("health_state") or "") == "CLEAN_FREE":
                    return {"ok": False, "action": "not_found", "slot_key": norm_slot, "reason": "SLOT_NOT_HELD"}
                if str(row.get("health_state") or "") == "TAINTED_RECOVERY":
                    return {
                        "ok": False,
                        "action": "tainted",
                        "slot_key": norm_slot,
                        "health_state": "TAINTED_RECOVERY",
                        "reason": str(row.get("taint_reason") or "SLOT_TAINTED_RECOVERY"),
                    }
                if str(row.get("owner_cid") or "") != clean_cid:
                    return {
                        "ok": False,
                        "action": "not_owner",
                        "slot_key": norm_slot,
                        "holder_cid": str(row.get("owner_cid") or ""),
                        "reason": "NOT_SLOT_OWNER",
                    }
                cur_tok = int(row.get("fencing_token") or 0)
                if req_fencing_tok > 0 and cur_tok != req_fencing_tok:
                    return {
                        "ok": False,
                        "action": "fencing_mismatch",
                        "slot_key": norm_slot,
                        "expected_fencing_token": cur_tok,
                        "provided_fencing_token": req_fencing_tok,
                        "reason": "FENCING_TOKEN_MISMATCH",
                    }
                eff_pid = int(pid) if int(pid or 0) > 0 else int(row.get("pid") or 0)
                eff_exp_ns = max(exp_ns, int(row.get("expires_ns") or 0))
                updated = dict(row)
                updated["heartbeat_ns"] = cur_ns
                updated["expires_ns"] = eff_exp_ns
                updated["pid"] = eff_pid
                updated["owner_node_id"] = self.default_node_id
                try:
                    self._kv_put(KV_LEASES_PREFIX, slot_kv, updated, expected_seq=row_seq)
                except _CasConflictError:
                    continue

                p_slot = str(row.get("parent_slot") or "")
                if p_slot:
                    h_key = self._holder_kv_key(p_slot, norm_slot)
                    for _h_att in range(4):
                        h_doc, h_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, h_key)
                        if (
                            h_doc is None
                            or str(h_doc.get("owner_cid") or "") != clean_cid
                            or int(h_doc.get("fencing_token") or 0) != cur_tok
                        ):
                            break
                        h_upd = dict(h_doc)
                        h_upd["expires_ns"] = max(eff_exp_ns, int(h_doc.get("expires_ns") or 0))
                        h_upd["pid"] = eff_pid
                        h_upd["owner_node_id"] = self.default_node_id
                        try:
                            self._kv_put(KV_LEASES_PREFIX, h_key, h_upd, expected_seq=h_seq)
                            break
                        except _CasConflictError:
                            continue
                    p_kv = self._slot_kv_key(p_slot)
                    p_doc, p_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, p_kv)
                    if (
                        p_doc is not None
                        and str(p_doc.get("mode") or "") == "SHARED_PARENT"
                        and str(p_doc.get("health_state") or "") == "HELD"
                    ):
                        p_upd = dict(p_doc)
                        p_upd["heartbeat_ns"] = cur_ns
                        p_upd["expires_ns"] = max(eff_exp_ns, int(p_doc.get("expires_ns") or 0))
                        try:
                            self._kv_put(KV_LEASES_PREFIX, p_kv, p_upd, expected_seq=p_seq)
                        except _CasConflictError:
                            pass

                return {
                    "ok": True,
                    "action": "heartbeated",
                    "slot_key": norm_slot,
                    "owner_cid": clean_cid,
                    "pid": eff_pid,
                    "fencing_token": cur_tok,
                    "expires_ns": eff_exp_ns,
                }
        except _NatsTransportError as exc:
            can_fb, adm_ok = self._can_fallback_local_slot(norm_slot)
            if can_fb and "NATS_INSECURE_AUTH_REFUSED" not in str(exc):
                return self._get_fallback_sqlite().heartbeat_slot(
                    norm_slot,
                    clean_cid,
                    fencing_token=fencing_token,
                    pid=pid,
                    ttl_sec=ttl_sec,
                    now_ns=now_ns,
                )
            return {
                "ok": False,
                "action": "broker_unreachable",
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": adm_ok,
            }

        return {"ok": False, "action": "cas_conflict", "slot_key": norm_slot, "reason": "CAS_CONTENTION"}

    def release_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        fencing_token: int = 0,
        health_check: Optional[HealthCheckResult] = None,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
        force_taint_reason: str = "",
        force_live_pid: bool = False,
        require_force_for_live_foreign_pid: bool = False,
        protect_same_pid: bool = False,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        clean_cid = str(owner_cid or "").strip()
        if norm_slot is None:
            return {"ok": False, "action": "unknown_slot", "reason": f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}"}
        if not clean_cid:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}

        from conv_mesh.sqlite_backend import _parse_fencing_token

        tok_ok, req_rel_tok = _parse_fencing_token(fencing_token)
        if not tok_ok:
            return {"ok": False, "action": "invalid_fencing_token", "slot_key": norm_slot, "reason": "INVALID_FENCING_TOKEN"}
        if require_fencing_token and req_rel_tok <= 0:
            return {"ok": False, "action": "fencing_token_required", "slot_key": norm_slot, "reason": "FENCING_TOKEN_REQUIRED"}

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        forced = str(force_taint_reason or "").strip()
        slot_kv = self._slot_kv_key(norm_slot)
        eff_probe = health_probe
        if health_check is None and not forced and eff_probe is None and self.health_provider is not None:
            try:
                _n, rel_short = split_slot_key(norm_slot, default_node_id=self.default_node_id)
            except ValueError:
                rel_short = ""
            if rel_short in self.health_gated_slots:
                hp_ref = self.health_provider

                def _auto_nats_release_probe(
                    *,
                    acquired_ns: int = 0,
                    fencing_token: int = 0,
                    consume: bool = False,
                    baseline_vram_mb: Optional[float] = None,
                ) -> Any:
                    try:
                        return hp_ref.evaluate_slot_release_health(
                            norm_slot,
                            acquired_ns=acquired_ns,
                            fencing_token=fencing_token,
                            consume=consume,
                            baseline_vram_mb=baseline_vram_mb,
                        )
                    except TypeError:
                        try:
                            return hp_ref.evaluate_slot_release_health(
                                norm_slot,
                                acquired_ns=acquired_ns,
                                fencing_token=fencing_token,
                                consume=consume,
                            )
                        except TypeError:
                            return hp_ref.evaluate_slot_release_health(norm_slot)

                eff_probe = _auto_nats_release_probe

        try:
            self._ensure_streams()
            self._evict_expired_and_dead(cur_ns, target_slot=norm_slot)
            memoized_hc: Optional[HealthCheckResult] = None
            probe_done = False
            pinned_tok = req_rel_tok
            pinned_acq_ns = 0
            for _ in range(8):
                row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, slot_kv)
                if row is None or str(row.get("health_state") or "") == "CLEAN_FREE":
                    return {
                        "ok": True,
                        "action": "already_free",
                        "status": "ALREADY_FREE",
                        "slot_key": norm_slot,
                        "owner_cid": clean_cid,
                        "health_state": "CLEAN_FREE",
                    }
                if str(row.get("health_state") or "") == "TAINTED_RECOVERY":
                    return {
                        "ok": False,
                        "action": "tainted",
                        "status": "TAINTED_RECOVERY",
                        "slot_key": norm_slot,
                        "health_state": "TAINTED_RECOVERY",
                        "reason": str(row.get("taint_reason") or "SLOT_TAINTED_RECOVERY"),
                    }
                r_owner = str(row.get("owner_cid") or "")
                if r_owner != clean_cid:
                    return {
                        "ok": False,
                        "action": "not_owner",
                        "slot_key": norm_slot,
                        "owner_cid": clean_cid,
                        "holder_cid": r_owner,
                        "reason": "NOT_SLOT_OWNER",
                    }
                cur_tok = int(row.get("fencing_token") or 0)
                row_acq_ns = int(row.get("acquired_ns") or 0)
                if (pinned_tok > 0 and cur_tok != pinned_tok) or (pinned_acq_ns > 0 and row_acq_ns != pinned_acq_ns):
                    return {
                        "ok": False,
                        "action": "fencing_mismatch",
                        "slot_key": norm_slot,
                        "expected_fencing_token": cur_tok,
                        "provided_fencing_token": pinned_tok if pinned_tok > 0 else int(fencing_token),
                        "reason": "FENCING_TOKEN_MISMATCH",
                    }
                r_pid = int(row.get("pid") or 0)
                r_owner_node = str(row.get("owner_node_id") or "").strip().lower()
                node_rel, _ = split_slot_key(norm_slot, default_node_id=self.default_node_id)
                local_rel = (r_owner_node == self.default_node_id) if r_owner_node else (node_rel == self.default_node_id)
                pid_is_protected = (
                    require_force_for_live_foreign_pid
                    and r_pid > 0
                    and (
                        (not local_rel)
                        or ((protect_same_pid or r_pid != os.getpid()) and self._is_pid_alive(r_pid))
                    )
                )
                if pid_is_protected and not force_live_pid:
                    return {
                        "ok": False,
                        "action": "live_pid_protected",
                        "status": "HELD",
                        "slot_key": norm_slot,
                        "owner_cid": clean_cid,
                        "holder_cid": r_owner,
                        "holder_pid": r_pid,
                        "fencing_token": cur_tok,
                        "reason": "LIVE_PID_HOLDER_PROTECTED",
                    }
                if pid_is_protected and force_live_pid and req_rel_tok <= 0:
                    return {
                        "ok": False,
                        "action": "fencing_token_required",
                        "status": "HELD",
                        "slot_key": norm_slot,
                        "owner_cid": clean_cid,
                        "holder_cid": r_owner,
                        "holder_pid": r_pid,
                        "expected_fencing_token": cur_tok,
                        "reason": "FENCING_TOKEN_REQUIRED_FOR_FORCE_RELEASE",
                    }

                eff_hc: Optional[HealthCheckResult] = None
                if health_check is not None:
                    eff_hc = _revalidate_health_check(health_check, force_taint_reason=forced, checked_ns=cur_ns)
                elif forced:
                    eff_hc = HealthCheckResult(
                        clean=False,
                        state="TAINTED_RECOVERY",
                        vram_delta_mb=0.0,
                        ram_avail_mb=0.0,
                        isolation_viol=0,
                        reason=forced,
                        checked_ns=cur_ns,
                    )
                elif eff_probe is not None:
                    if not probe_done:
                        pinned_tok = cur_tok
                        pinned_acq_ns = row_acq_ns
                        row_base_vram: Optional[float] = None
                        if row.get("baseline_vram_mb") is not None:
                            try:
                                row_base_vram = float(row.get("baseline_vram_mb"))
                            except (TypeError, ValueError):
                                row_base_vram = None
                        try:
                            probed = _invoke_health_probe(
                                eff_probe,
                                acquired_ns=row_acq_ns,
                                fencing_token=cur_tok,
                                consume=False,
                                baseline_vram_mb=row_base_vram,
                            )
                            if probed is not None:
                                memoized_hc = _revalidate_health_check(probed, force_taint_reason=forced, checked_ns=cur_ns)
                            else:
                                memoized_hc = HealthCheckResult(
                                    clean=False,
                                    state="TAINTED_RECOVERY",
                                    vram_delta_mb=0.0,
                                    ram_avail_mb=0.0,
                                    isolation_viol=0,
                                    reason="HEALTH_PROBE_RETURNED_NONE",
                                    checked_ns=cur_ns,
                                )
                        except Exception as probe_exc:
                            memoized_hc = HealthCheckResult(
                                clean=False,
                                state="TAINTED_RECOVERY",
                                vram_delta_mb=0.0,
                                ram_avail_mb=0.0,
                                isolation_viol=0,
                                reason=f"HEALTH_PROBE_EXCEPTION:{type(probe_exc).__name__}",
                                checked_ns=cur_ns,
                            )
                        probe_done = True
                    eff_hc = memoized_hc

                is_clean = True if eff_hc is None else bool(eff_hc.clean)
                p_slot = str(row.get("parent_slot") or "")
                new_ver = int(row.get("version") or 0) + 1
                if is_clean:
                    upd = {
                        "slot_key": norm_slot,
                        "parent_slot": p_slot,
                        "mode": "EXCLUSIVE",
                        "owner_cid": "",
                        "owner_node_id": "",
                        "pid": 0,
                        "parent_run_id": "",
                        "intent_summary": "",
                        "fencing_token": cur_tok,
                        "version": new_ver,
                        "health_state": "CLEAN_FREE",
                        "taint_reason": "",
                        "acquired_ns": 0,
                        "heartbeat_ns": cur_ns,
                        "expires_ns": 0,
                        "delegated_to_cid": "",
                        "baseline_vram_mb": None,
                    }
                    try:
                        self._kv_put(KV_LEASES_PREFIX, slot_kv, upd, expected_seq=row_seq)
                    except _CasConflictError:
                        continue
                    if p_slot:
                        h_key = self._holder_kv_key(p_slot, norm_slot)
                        if self._delete_holder_if_matches(h_key, clean_cid, cur_tok):
                            self._reset_shared_parent_if_empty(p_slot, cur_ns)
                    self._emit_event(
                        f"mesh.events.slot.released.{_sanitize_token(norm_slot)}",
                        {
                            "event": "slot.released",
                            "slot_key": norm_slot,
                            "owner_cid": clean_cid,
                            "fencing_token": cur_tok,
                            "health_state": "CLEAN_FREE",
                            "ts_ns": cur_ns,
                        },
                    )
                    return {
                        "ok": True,
                        "action": "released",
                        "status": "CLEAN_FREE",
                        "slot_key": norm_slot,
                        "owner_cid": clean_cid,
                        "fencing_token": cur_tok,
                        "acquired_ns": row_acq_ns,
                        "version": new_ver,
                        "health_state": "CLEAN_FREE",
                    }

                t_reason = (eff_hc.reason if eff_hc is not None else "") or "HEALTH_CHECK_FAILED"
                upd_taint = {
                    "slot_key": norm_slot,
                    "parent_slot": p_slot,
                    "mode": "EXCLUSIVE",
                    "owner_cid": "",
                    "owner_node_id": "",
                    "pid": 0,
                    "parent_run_id": "",
                    "intent_summary": "",
                    "fencing_token": cur_tok,
                    "version": new_ver,
                    "health_state": "TAINTED_RECOVERY",
                    "taint_reason": t_reason,
                    "acquired_ns": 0,
                    "heartbeat_ns": cur_ns,
                    "expires_ns": 0,
                    "delegated_to_cid": "",
                    "baseline_vram_mb": row.get("baseline_vram_mb"),
                }
                staged_rel_pt = ""
                staged_rel_seq = 0
                if p_slot:
                    staged_rel_pt, staged_rel_seq = self._stage_pending_child_taint(
                        p_slot,
                        norm_slot,
                        t_reason,
                        cur_ns,
                        expected_owner_cid=clean_cid,
                        expected_fencing_token=cur_tok,
                        intent_kind="dirty_release",
                    )
                try:
                    self._kv_put(KV_LEASES_PREFIX, slot_kv, upd_taint, expected_seq=row_seq)
                except _CasConflictError:
                    # Clean up staged marker on CAS conflict so subsequent non-taint exits cannot leak it!
                    if staged_rel_pt and staged_rel_seq > 0:
                        try:
                            self._kv_delete(KV_LEASES_PREFIX, staged_rel_pt, expected_seq=staged_rel_seq)
                        except _CasConflictError:
                            pass
                    continue
                if p_slot:
                    parent_tainted = self._taint_shared_parent_cas(
                        p_slot,
                        norm_slot,
                        t_reason,
                        cur_ns,
                        expected_owner_cid=clean_cid,
                        expected_fencing_token=cur_tok,
                        intent_kind="dirty_release",
                    )
                    if parent_tainted:
                        h_key = self._holder_kv_key(p_slot, norm_slot)
                        self._delete_holder_if_matches(h_key, clean_cid, cur_tok)
                        if staged_rel_pt:
                            self._reconcile_pending_parent_taint(p_slot, cur_ns)
                self._emit_event(
                    f"mesh.events.slot.tainted.{_sanitize_token(norm_slot)}",
                    {
                        "event": "slot.tainted",
                        "slot_key": norm_slot,
                        "owner_cid": clean_cid,
                        "fencing_token": cur_tok,
                        "reason": t_reason,
                        "ts_ns": cur_ns,
                    },
                )
                return {
                    "ok": False,
                    "action": "tainted",
                    "status": "TAINTED_RECOVERY",
                    "slot_key": norm_slot,
                    "owner_cid": clean_cid,
                    "fencing_token": cur_tok,
                    "acquired_ns": row_acq_ns,
                    "version": new_ver,
                    "health_state": "TAINTED_RECOVERY",
                    "reason": t_reason,
                }
        except _NatsTransportError as exc:
            can_fb, adm_ok = self._can_fallback_local_slot(norm_slot)
            if can_fb and "NATS_INSECURE_AUTH_REFUSED" not in str(exc):
                return self._get_fallback_sqlite().release_slot(
                    norm_slot,
                    clean_cid,
                    fencing_token=fencing_token,
                    health_check=health_check,
                    health_probe=health_probe,
                    force_taint_reason=force_taint_reason,
                    force_live_pid=force_live_pid,
                    require_force_for_live_foreign_pid=require_force_for_live_foreign_pid,
                    protect_same_pid=protect_same_pid,
                    now_ns=now_ns,
                )
            return {
                "ok": False,
                "action": "broker_unreachable",
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": adm_ok,
            }

        return {"ok": False, "action": "cas_conflict", "slot_key": norm_slot, "reason": "CAS_CONTENTION"}

    def clear_tainted_slot(
        self,
        slot_key: str,
        owner_cid: str,
        *,
        health_check: Optional[HealthCheckResult] = None,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        clean_cid = str(owner_cid or "").strip()
        if norm_slot is None:
            return {"ok": False, "action": "unknown_slot", "reason": f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}"}
        if not clean_cid:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        slot_kv = self._slot_kv_key(norm_slot)
        persisted_base: Optional[float] = None
        persisted_tok = 0
        if health_check is None:
            try:
                self._ensure_streams()
                pre_row, _pre_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, slot_kv)
                if pre_row is not None:
                    persisted_tok = int(pre_row.get("fencing_token") or 0)
                    if pre_row.get("baseline_vram_mb") is not None:
                        persisted_base = float(pre_row.get("baseline_vram_mb"))
            except (_NatsTransportError, ValueError, TypeError):
                persisted_base = None
        if health_check is not None:
            raw_hc = health_check
        else:
            try:
                raw_hc = self.health_provider.evaluate_slot_release_health(
                    norm_slot,
                    fencing_token=persisted_tok,
                    consume=True,
                    now_ns=cur_ns,
                    baseline_vram_mb=persisted_base,
                )
            except TypeError:
                raw_hc = self.health_provider.evaluate_slot_release_health(norm_slot, now_ns=cur_ns)
        eff_hc = _revalidate_health_check(raw_hc, checked_ns=cur_ns)
        if not eff_hc.clean:
            return {
                "ok": False,
                "action": "still_tainted",
                "slot_key": norm_slot,
                "health_state": "TAINTED_RECOVERY",
                "reason": eff_hc.reason,
            }

        try:
            self._ensure_streams()
            self._evict_expired_and_dead(cur_ns, target_slot=norm_slot, health_probe=lambda: eff_hc)
            for _ in range(8):
                row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, slot_kv)
                if row is None or str(row.get("health_state") or "") == "CLEAN_FREE":
                    return {
                        "ok": True,
                        "action": "already_clean",
                        "slot_key": norm_slot,
                        "health_state": "CLEAN_FREE",
                    }
                if str(row.get("health_state") or "") != "TAINTED_RECOVERY":
                    return {
                        "ok": False,
                        "action": "slot_held",
                        "slot_key": norm_slot,
                        "health_state": str(row.get("health_state") or ""),
                        "reason": "CANNOT_CLEAR_ACTIVE_HELD_SLOT",
                    }
                p_node, p_short = norm_slot.split(":", 1)
                holders = self._kv_list(
                    KV_LEASES_STREAM,
                    KV_LEASES_PREFIX,
                    f"holder.{_sanitize_token(p_node)}.{_sanitize_token(p_short)}.>",
                )
                active_children = [h for h in holders if int(h[1].get("expires_ns") or 0) > cur_ns]
                if active_children:
                    return {
                        "ok": False,
                        "action": "children_active",
                        "slot_key": norm_slot,
                        "health_state": str(row.get("health_state") or ""),
                        "active_children": len(active_children),
                        "reason": "ACTIVE_CHILDREN_PRESENT",
                    }
                if not self._reconcile_pending_parent_taint(norm_slot, cur_ns) or self._list_pending_taints_for_parent(norm_slot):
                    return {
                        "ok": False,
                        "action": "pending_taints_present",
                        "slot_key": norm_slot,
                        "health_state": str(row.get("health_state") or ""),
                        "reason": "PENDING_TAINT_PRESENT",
                    }
                all_slot_entries = self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "slot.>")
                held_child_keys = sorted(
                    str(sr.get("slot_key") or "")
                    for _, sr, _ in all_slot_entries
                    if str(sr.get("parent_slot") or "") == norm_slot
                    and str(sr.get("health_state") or "") == "HELD"
                )
                if held_child_keys:
                    return {
                        "ok": False,
                        "action": "children_active",
                        "slot_key": norm_slot,
                        "health_state": str(row.get("health_state") or ""),
                        "active_children": len(held_child_keys),
                        "reason": "ACTIVE_CHILDREN_PRESENT",
                    }
                tainted_child_keys = sorted(
                    str(sr.get("slot_key") or "")
                    for _, sr, _ in all_slot_entries
                    if str(sr.get("parent_slot") or "") == norm_slot
                    and str(sr.get("health_state") or "") == "TAINTED_RECOVERY"
                )
                if tainted_child_keys:
                    return {
                        "ok": False,
                        "action": "children_tainted",
                        "slot_key": norm_slot,
                        "health_state": str(row.get("health_state") or ""),
                        "tainted_children": tainted_child_keys,
                        "reason": "TAINTED_CHILDREN_PRESENT",
                    }
                new_ver = int(row.get("version") or 0) + 1
                upd = dict(row)
                upd.update(
                    {
                        "mode": "EXCLUSIVE",
                        "owner_cid": "",
                        "owner_node_id": "",
                        "pid": 0,
                        "parent_run_id": "",
                        "intent_summary": "",
                        "health_state": "CLEAN_FREE",
                        "taint_reason": "",
                        "acquired_ns": 0,
                        "heartbeat_ns": cur_ns,
                        "expires_ns": 0,
                        "delegated_to_cid": "",
                        "baseline_vram_mb": None,
                        "version": new_ver,
                    }
                )
                try:
                    self._kv_put(KV_LEASES_PREFIX, slot_kv, upd, expected_seq=row_seq)
                except _CasConflictError:
                    continue
                p_slot = str(row.get("parent_slot") or "")
                if p_slot:
                    p_kv = self._slot_kv_key(p_slot)
                    pp_node, pp_short = p_slot.split(":", 1)
                    for _p_attempt in range(8):
                        p_row, p_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, p_kv)
                        if (
                            p_row is None
                            or str(p_row.get("health_state") or "") != "TAINTED_RECOVERY"
                            or not str(p_row.get("taint_reason") or "").startswith("CHILD_TAINTED:")
                        ):
                            break
                        if not self._reconcile_pending_parent_taint(p_slot, cur_ns) or self._list_pending_taints_for_parent(p_slot):
                            break
                        p_holders = self._kv_list(
                            KV_LEASES_STREAM,
                            KV_LEASES_PREFIX,
                            f"holder.{_sanitize_token(pp_node)}.{_sanitize_token(pp_short)}.>",
                        )
                        p_active = [h for h in p_holders if int(h[1].get("expires_ns") or 0) > cur_ns]
                        all_slots = self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "slot.>")
                        other_held = [
                            sr
                            for _, sr, _ in all_slots
                            if str(sr.get("parent_slot") or "") == p_slot
                            and str(sr.get("slot_key") or "") != norm_slot
                            and str(sr.get("health_state") or "") == "HELD"
                        ]
                        other_tainted = sorted(
                            (
                                sr
                                for _, sr, _ in all_slots
                                if str(sr.get("parent_slot") or "") == p_slot
                                and str(sr.get("slot_key") or "") != norm_slot
                                and str(sr.get("health_state") or "") == "TAINTED_RECOVERY"
                            ),
                            key=lambda sr: str(sr.get("slot_key") or ""),
                        )
                        if not p_active and not other_held and not other_tainted:
                            p_upd = dict(p_row)
                            p_upd.update(
                                {
                                    "mode": "EXCLUSIVE",
                                    "owner_cid": "",
                                    "owner_node_id": "",
                                    "pid": 0,
                                    "parent_run_id": "",
                                    "intent_summary": "",
                                    "health_state": "CLEAN_FREE",
                                    "taint_reason": "",
                                    "acquired_ns": 0,
                                    "heartbeat_ns": cur_ns,
                                    "expires_ns": 0,
                                    "delegated_to_cid": "",
                                    "baseline_vram_mb": None,
                                    "version": int(p_row.get("version") or 0) + 1,
                                }
                            )
                            try:
                                self._kv_put(KV_LEASES_PREFIX, p_kv, p_upd, expected_seq=p_seq)
                                break
                            except _CasConflictError:
                                continue
                        elif other_tainted:
                            rem_slot = str(other_tainted[0].get("slot_key") or "")
                            rem_reason = str(other_tainted[0].get("taint_reason") or "HEALTH_UNVERIFIED")
                            new_p_reason = f"CHILD_TAINTED:{rem_slot}:{rem_reason}"
                            if str(p_row.get("taint_reason") or "") == new_p_reason:
                                break
                            p_upd = dict(p_row)
                            p_upd.update(
                                {
                                    "taint_reason": new_p_reason,
                                    "heartbeat_ns": cur_ns,
                                    "version": int(p_row.get("version") or 0) + 1,
                                }
                            )
                            try:
                                self._kv_put(KV_LEASES_PREFIX, p_kv, p_upd, expected_seq=p_seq)
                                break
                            except _CasConflictError:
                                continue
                        else:
                            break
                return {
                    "ok": True,
                    "action": "cleared",
                    "slot_key": norm_slot,
                    "cleared_by": clean_cid,
                    "version": new_ver,
                    "health_state": "CLEAN_FREE",
                }
        except _NatsTransportError as exc:
            can_fb, adm_ok = self._can_fallback_local_slot(norm_slot)
            if can_fb and "NATS_INSECURE_AUTH_REFUSED" not in str(exc):
                return self._get_fallback_sqlite().clear_tainted_slot(
                    norm_slot,
                    clean_cid,
                    health_check=health_check,
                    now_ns=now_ns,
                )
            return {
                "ok": False,
                "action": "broker_unreachable",
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": adm_ok,
            }

        return {"ok": False, "action": "cas_conflict", "slot_key": norm_slot, "reason": "CAS_CONTENTION"}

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
        _ = strict
        rel_path = _normalize_canonical_rel_path(manifest_path, self.project_root)
        clean_cid = str(owner_cid or "").strip()
        if not clean_cid:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="manifest",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid="",
                is_hard_exclusive=True,
                reason="INVALID_OWNER_CID",
            )
        if not rel_path:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="manifest",
                resource_key="",
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=True,
                reason="EMPTY_RESOURCE_PATH",
            )
        if require_sha256 and not str(file_sha256 or "").strip():
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="manifest",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=True,
                reason="EMPTY_SHA256_REJECTED",
            )
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="manifest",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=True,
                reason=ttl_err,
            )

        disk_target = _resolve_disk_target(manifest_path, rel_path, self.project_root, enforce_root=True)
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        exp_ns = min(_INT64_MAX, cur_ns + eff_ttl_ns)
        eff_owner_pid = int(pid) if (pid is not None and not isinstance(pid, bool) and int(pid) > 0) else 0
        f_kv = self._file_kv_key(rel_path)

        try:
            self._ensure_streams()
            for attempt in range(8):
                row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, f_kv)
                if row is not None and int(row.get("expires_ns") or 0) <= cur_ns:
                    row = None
                disk_sha = _compute_file_sha256(disk_target) if disk_target is not None else ""
                row_owner = str(row.get("owner_cid") or "") if row is not None else ""
                row_sha = str(row.get("file_sha256") or "") if row is not None else ""
                row_ver = int(row.get("version") or 0) if row is not None else 0
                row_delegated = str(row.get("delegated_to_cid") or "").strip() if row is not None else ""
                is_delegated_transferee = (
                    bool(self._lineage_delegation_fn())
                    and row is not None
                    and row_owner != clean_cid
                    and bool(row_delegated)
                    and exact_cid_equal(row_delegated, clean_cid)
                )

                if file_sha256 and not disk_sha:
                    msg = (
                        f"[CONV_MESH_OCC_MISSING] Target '{rel_path}' missing on disk "
                        f"(expected={file_sha256[:12]})."
                    )
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="manifest",
                        resource_key=rel_path,
                        mode="EXCLUSIVE",
                        owner_cid=clean_cid,
                        holder_cid=row_owner,
                        holder_parent_run_id=str(row.get("parent_run_id") or "") if row is not None else "",
                        holder_intent=str(row.get("intent_summary") or "") if row is not None else "",
                        version=row_ver,
                        fencing_token=int(row.get("fencing_token") or 0) if row is not None else 0,
                        acquired_ns=int(row.get("acquired_ns") or 0) if row is not None else 0,
                        expires_ns=int(row.get("expires_ns") or 0) if row is not None else 0,
                        is_hard_exclusive=True,
                        reason=f"MVCC_OCC_FILE_MISSING: {msg}",
                        additional_context=msg,
                    )

                occ_drift = False
                expected_occ_sha = file_sha256
                if file_sha256:
                    if disk_sha and disk_sha != file_sha256:
                        occ_drift = True
                    elif row is not None and row_sha and row_sha != file_sha256 and row_owner != clean_cid:
                        occ_drift = True
                elif is_delegated_transferee and row_sha:
                    expected_occ_sha = row_sha
                    if not disk_sha or disk_sha != row_sha:
                        occ_drift = True

                if occ_drift:
                    msg = (
                        f"[CONV_MESH_OCC_DRIFT] '{rel_path}' changed "
                        f"(expected={expected_occ_sha[:12]}, disk={disk_sha[:12] or 'missing'}, holder={row_owner or 'external'})."
                    )
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="manifest",
                        resource_key=rel_path,
                        mode="EXCLUSIVE",
                        owner_cid=clean_cid,
                        holder_cid=row_owner,
                        holder_parent_run_id=str(row.get("parent_run_id") or "") if row is not None else "",
                        holder_intent=str(row.get("intent_summary") or "") if row is not None else "",
                        version=row_ver,
                        fencing_token=int(row.get("fencing_token") or 0) if row is not None else 0,
                        acquired_ns=int(row.get("acquired_ns") or 0) if row is not None else 0,
                        expires_ns=int(row.get("expires_ns") or 0) if row is not None else 0,
                        is_hard_exclusive=True,
                        reason=f"MVCC_OCC_SHA256_DRIFT: {msg}",
                        additional_context=msg,
                    )

                if row is not None and row_owner != clean_cid and not is_delegated_transferee:
                    msg = (
                        f"[CONV_MESH_HARD_LOCK] Hard-exclusive manifest '{rel_path}' is "
                        f"actively leased by '{row_owner}'."
                    )
                    return SlotDecision(
                        allowed=False,
                        decision="deny",
                        resource_kind="manifest",
                        resource_key=rel_path,
                        mode="EXCLUSIVE",
                        owner_cid=clean_cid,
                        holder_cid=row_owner,
                        holder_parent_run_id=str(row.get("parent_run_id") or ""),
                        holder_intent=str(row.get("intent_summary") or ""),
                        version=row_ver,
                        fencing_token=int(row.get("fencing_token") or 0),
                        acquired_ns=int(row.get("acquired_ns") or 0),
                        expires_ns=int(row.get("expires_ns") or 0),
                        is_hard_exclusive=True,
                        reason=f"HARD_EXCLUSIVE_LEASE_CONFLICT: {msg}",
                        additional_context=msg,
                    )

                delegated_from_cid = ""
                delegated_from_snapshot: Optional[Dict[str, Any]] = None
                if is_delegated_transferee and row is not None:
                    delegated_from_cid = row_owner
                    delegated_from_snapshot = {
                        "owner_cid": row_owner,
                        "parent_run_id": str(row.get("parent_run_id") or ""),
                        "file_sha256": row_sha,
                        "intent_summary": str(row.get("intent_summary") or ""),
                        "acquired_ns": int(row.get("acquired_ns") or 0),
                        "expires_ns": int(row.get("expires_ns") or 0),
                    }

                new_ver = (row_ver + 1) if row is not None else 1
                pre_tok = int(row.get("fencing_token") or 0) if row is not None else 0
                if row is not None and row_owner == clean_cid and not is_delegated_transferee and pre_tok > 0:
                    new_tok = pre_tok
                else:
                    new_tok = self._next_fencing_token()
                eff_sha = file_sha256 or disk_sha or row_sha
                clean_root = str(root_conversation_id or "").strip()
                inferred_parent = parent_run_id or (
                    clean_root if (clean_root and not exact_cid_equal(clean_root, clean_cid)) else ""
                )
                eff_parent = inferred_parent or (str(row.get("parent_run_id") or "") if row is not None else "")
                eff_intent = intent_summary or (str(row.get("intent_summary") or "") if row is not None else "")
                eff_exp_ns = max(exp_ns, int(row.get("expires_ns") or 0)) if row is not None else exp_ns
                delegation_on = bool(self._lineage_delegation_fn())
                if not delegation_on:
                    eff_delegated = ""
                elif is_delegated_transferee:
                    eff_delegated = str(delegated_to_cid).strip() if delegated_to_cid is not None else ""
                elif row is not None:
                    eff_delegated = str(delegated_to_cid).strip() if delegated_to_cid is not None else row_delegated
                else:
                    eff_delegated = str(delegated_to_cid or "").strip()
                doc = {
                    "repo_hash": self.repo_hash,
                    "worktree_id": self.worktree_id,
                    "canonical_rel_path": rel_path,
                    "owner_cid": clean_cid,
                    "owner_pid": eff_owner_pid,
                    "parent_run_id": eff_parent,
                    "file_sha256": eff_sha,
                    "intent_summary": eff_intent,
                    "acquired_ns": cur_ns,
                    "expires_ns": eff_exp_ns,
                    "version": new_ver,
                    "fencing_token": new_tok,
                    "last_edit_ns": cur_ns,
                    "delegated_to_cid": eff_delegated,
                }
                try:
                    self._kv_put(KV_LEASES_PREFIX, f_kv, doc, expected_seq=row_seq)
                except _CasConflictError:
                    if attempt >= 7:
                        return SlotDecision(
                            allowed=False,
                            decision="deny",
                            resource_kind="manifest",
                            resource_key=rel_path,
                            mode="EXCLUSIVE",
                            owner_cid=clean_cid,
                            is_hard_exclusive=True,
                            reason="HARD_EXCLUSIVE_LEASE_CONFLICT: CAS_CONTENTION",
                        )
                    continue
                return SlotDecision(
                    allowed=True,
                    decision="allow",
                    resource_kind="manifest",
                    resource_key=rel_path,
                    mode="EXCLUSIVE",
                    owner_cid=clean_cid,
                    holder_cid=clean_cid,
                    holder_parent_run_id=eff_parent,
                    holder_intent=eff_intent,
                    fencing_token=new_tok,
                    version=new_ver,
                    acquired_ns=cur_ns,
                    expires_ns=eff_exp_ns,
                    is_hard_exclusive=True,
                    reason=(
                        "LEASE_DELEGATED"
                        if is_delegated_transferee
                        else ("LEASE_RENEWED" if row is not None else "LEASE_ACQUIRED")
                    ),
                    delegated_from_cid=delegated_from_cid,
                    delegated_from_snapshot=delegated_from_snapshot,
                )
        except _NatsTransportError as exc:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="manifest",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=True,
                reason=str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
            )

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
        norm_slot = try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
        clean_cid = str(current_owner_cid or "").strip()
        clean_parent = str(restore_parent_cid or "").strip()
        if norm_slot is None:
            return {"ok": False, "action": "unknown_slot", "reason": f"UNKNOWN_COMPUTE_SLOT: {slot_key!r}"}
        if not clean_cid or not clean_parent:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}
        from conv_mesh.sqlite_backend import _parse_fencing_token

        tok_ok, req_tok = _parse_fencing_token(fencing_token)
        if not tok_ok:
            return {"ok": False, "action": "invalid_fencing_token", "slot_key": norm_slot, "reason": "INVALID_FENCING_TOKEN"}
        if (fencing_token is not None or require_fencing_token) and req_tok <= 0:
            return {"ok": False, "action": "fencing_token_required", "slot_key": norm_slot, "reason": "FENCING_TOKEN_REQUIRED"}
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        max_exp_ns = min(_INT64_MAX, cur_ns + int(MAX_TTL_SEC * 1_000_000_000))
        slot_kv = self._slot_kv_key(norm_slot)
        snap = dict(parent_snapshot) if isinstance(parent_snapshot, Mapping) else {}
        try:
            self._ensure_streams()
            self._evict_expired_and_dead(cur_ns, target_slot=norm_slot)
            for _ in range(8):
                row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, slot_kv)
                if row is None or str(row.get("health_state") or "") != "HELD" or int(row.get("expires_ns") or 0) <= cur_ns:
                    return {"ok": False, "action": "not_held", "slot_key": norm_slot, "reason": "SLOT_NOT_HELD"}
                r_owner = str(row.get("owner_cid") or "")
                if r_owner != clean_cid:
                    return {
                        "ok": False,
                        "action": "not_owner",
                        "slot_key": norm_slot,
                        "owner_cid": clean_cid,
                        "holder_cid": r_owner,
                        "reason": "NOT_SLOT_OWNER",
                    }
                cur_tok = int(row.get("fencing_token") or 0)
                if req_tok > 0 and cur_tok != req_tok:
                    return {
                        "ok": False,
                        "action": "fencing_mismatch",
                        "slot_key": norm_slot,
                        "expected_fencing_token": cur_tok,
                        "provided_fencing_token": req_tok,
                        "reason": "FENCING_TOKEN_MISMATCH",
                    }
                new_tok = self._next_fencing_token()
                new_ver = int(row.get("version") or 0) + 1
                p_slot = str(row.get("parent_slot") or "")
                restored_mode = str(snap.get("mode") if "mode" in snap else (row.get("mode") or "EXCLUSIVE")).strip().upper()
                if restored_mode not in ("EXCLUSIVE", "EXCLUSIVE_DRAIN"):
                    restored_mode = "EXCLUSIVE"
                restored_parent_run = str(
                    snap["parent_run_id"] if "parent_run_id" in snap else (row.get("parent_run_id") or "")
                )
                restored_intent = str(
                    snap["intent_summary"] if "intent_summary" in snap else (row.get("intent_summary") or "")
                )
                raw_acq = snap.get("acquired_ns") if "acquired_ns" in snap else row.get("acquired_ns")
                restored_acq_ns = int(raw_acq) if (raw_acq is not None and not isinstance(raw_acq, bool) and int(raw_acq) > 0) else int(row.get("acquired_ns") or cur_ns)
                restored_acq_ns = min(cur_ns, max(0, restored_acq_ns))
                raw_exp = snap.get("expires_ns") if "expires_ns" in snap else row.get("expires_ns")
                restored_exp_ns = int(raw_exp) if (raw_exp is not None and not isinstance(raw_exp, bool) and int(raw_exp) > 0) else int(row.get("expires_ns") or cur_ns)
                if restored_exp_ns <= cur_ns:
                    return {"ok": False, "action": "expired", "slot_key": norm_slot, "reason": "RESTORE_SNAPSHOT_EXPIRED"}
                _ok_sk, _sk_s, _ = _parse_nonneg_finite_sec(getattr(self.config, "max_clock_skew_sec", 0.0), "CLOCK_SKEW")
                if not _ok_sk:
                    return {"ok": False, "action": "invalid_clock_skew", "slot_key": norm_slot, "reason": "INVALID_CLOCK_SKEW"}
                _sk_ns = _sec_to_ns_exact(_sk_s, ceil=True) if _sk_s > 0.0 else 0
                if _sk_ns > 0 and (restored_exp_ns - cur_ns) <= 2 * _sk_ns:
                    return {"ok": False, "action": "skew_expired", "slot_key": norm_slot, "reason": "RESTORE_SNAPSHOT_BELOW_CLOCK_SKEW_FLOOR"}
                restored_exp_ns = min(restored_exp_ns, max_exp_ns)
                upd = {
                    "slot_key": norm_slot,
                    "parent_slot": p_slot,
                    "mode": restored_mode,
                    "owner_cid": clean_parent,
                    "owner_node_id": self.default_node_id,
                    "pid": 0,
                    "parent_run_id": restored_parent_run,
                    "intent_summary": restored_intent,
                    "fencing_token": new_tok,
                    "version": new_ver,
                    "health_state": "HELD",
                    "taint_reason": "",
                    "acquired_ns": restored_acq_ns,
                    "heartbeat_ns": cur_ns,
                    "expires_ns": restored_exp_ns,
                    "delegated_to_cid": clean_cid,
                    "baseline_vram_mb": row.get("baseline_vram_mb"),
                }
                try:
                    self._kv_put(KV_LEASES_PREFIX, slot_kv, upd, expected_seq=row_seq)
                except _CasConflictError:
                    continue
                if p_slot:
                    h_key = self._holder_kv_key(p_slot, norm_slot)
                    self._put_holder_if_newer(
                        h_key,
                        {
                            "parent_slot": p_slot,
                            "child_slot": norm_slot,
                            "owner_cid": clean_parent,
                            "owner_node_id": self.default_node_id,
                            "pid": 0,
                            "fencing_token": new_tok,
                            "acquired_ns": restored_acq_ns,
                            "expires_ns": restored_exp_ns,
                        },
                    )
                return {
                    "ok": True,
                    "action": "restored_to_parent",
                    "status": "HELD",
                    "slot_key": norm_slot,
                    "owner_cid": clean_parent,
                    "delegated_to_cid": clean_cid,
                    "fencing_token": new_tok,
                    "version": new_ver,
                    "health_state": "HELD",
                }
            return {"ok": False, "action": "cas_contention", "slot_key": norm_slot, "reason": "CAS_CONTENTION"}
        except _NatsTransportError as exc:
            can_fb, _adm = self._can_fallback_local_slot(norm_slot)
            if can_fb and "NATS_INSECURE_AUTH_REFUSED" not in str(exc):
                return self._get_fallback_sqlite().restore_delegated_slot(
                    norm_slot,
                    clean_cid,
                    clean_parent,
                    fencing_token=fencing_token,
                    parent_snapshot=parent_snapshot,
                    now_ns=cur_ns,
                )
            reason = str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason
            return {"ok": False, "action": "broker_unreachable", "reason": reason}

    def restore_delegated_manifest(
        self,
        manifest_path: str,
        current_owner_cid: str,
        restore_parent_cid: str,
        *,
        fencing_token: Optional[int] = None,
        parent_snapshot: Optional[Mapping[str, Any]] = None,
        now_ns: Optional[int] = None,
        require_fencing_token: bool = False,
    ) -> Dict[str, Any]:
        rel_path = _normalize_canonical_rel_path(manifest_path, self.project_root)
        clean_cid = str(current_owner_cid or "").strip()
        clean_parent = str(restore_parent_cid or "").strip()
        if not rel_path or not clean_cid or not clean_parent:
            return {"ok": False, "action": "invalid_args", "reason": "INVALID_ARGS"}
        from conv_mesh.sqlite_backend import _parse_fencing_token

        tok_ok, req_tok = _parse_fencing_token(fencing_token)
        if not tok_ok:
            return {"ok": False, "action": "invalid_fencing_token", "resource_key": rel_path, "reason": "INVALID_FENCING_TOKEN"}
        if (fencing_token is not None or require_fencing_token) and req_tok <= 0:
            return {"ok": False, "action": "fencing_token_required", "resource_key": rel_path, "reason": "FENCING_TOKEN_REQUIRED"}
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        max_exp_ns = min(_INT64_MAX, cur_ns + int(MAX_TTL_SEC * 1_000_000_000))
        f_kv = self._file_kv_key(rel_path)
        snap = dict(parent_snapshot) if isinstance(parent_snapshot, Mapping) else {}
        try:
            self._ensure_streams()
            for _ in range(8):
                row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, f_kv)
                if row is None or int(row.get("expires_ns") or 0) <= cur_ns:
                    return {"ok": False, "action": "not_found", "resource_key": rel_path, "reason": "LEASE_NOT_FOUND"}
                if str(row.get("owner_cid") or "") != clean_cid:
                    return {
                        "ok": False,
                        "action": "not_owner",
                        "resource_key": rel_path,
                        "holder_cid": str(row.get("owner_cid") or ""),
                        "reason": "NOT_LEASE_OWNER",
                    }
                cur_tok = int(row.get("fencing_token") or 0)
                if req_tok > 0 and cur_tok != req_tok:
                    return {
                        "ok": False,
                        "action": "fencing_mismatch",
                        "resource_key": rel_path,
                        "expected_fencing_token": cur_tok,
                        "provided_fencing_token": req_tok,
                        "reason": "FENCING_TOKEN_MISMATCH",
                    }
                new_tok = self._next_fencing_token()
                new_ver = int(row.get("version") or 0) + 1
                restored_parent_run = str(
                    snap["parent_run_id"] if "parent_run_id" in snap else (row.get("parent_run_id") or "")
                )
                restored_sha = str(snap["file_sha256"] if "file_sha256" in snap else (row.get("file_sha256") or ""))
                restored_intent = str(
                    snap["intent_summary"] if "intent_summary" in snap else (row.get("intent_summary") or "")
                )
                raw_acq = snap.get("acquired_ns") if "acquired_ns" in snap else row.get("acquired_ns")
                restored_acq_ns = int(raw_acq) if (raw_acq is not None and not isinstance(raw_acq, bool) and int(raw_acq) > 0) else int(row.get("acquired_ns") or cur_ns)
                restored_acq_ns = min(cur_ns, max(0, restored_acq_ns))
                raw_exp = snap.get("expires_ns") if "expires_ns" in snap else row.get("expires_ns")
                restored_exp_ns = int(raw_exp) if (raw_exp is not None and not isinstance(raw_exp, bool) and int(raw_exp) > 0) else int(row.get("expires_ns") or cur_ns)
                if restored_exp_ns <= cur_ns:
                    return {"ok": False, "action": "expired", "resource_key": rel_path, "reason": "RESTORE_SNAPSHOT_EXPIRED"}
                _ok_sk, _sk_s, _ = _parse_nonneg_finite_sec(getattr(self.config, "max_clock_skew_sec", 0.0), "CLOCK_SKEW")
                if not _ok_sk:
                    return {"ok": False, "action": "invalid_clock_skew", "resource_key": rel_path, "reason": "INVALID_CLOCK_SKEW"}
                _sk_ns = _sec_to_ns_exact(_sk_s, ceil=True) if _sk_s > 0.0 else 0
                if _sk_ns > 0 and (restored_exp_ns - cur_ns) <= 2 * _sk_ns:
                    return {"ok": False, "action": "skew_expired", "resource_key": rel_path, "reason": "RESTORE_SNAPSHOT_BELOW_CLOCK_SKEW_FLOOR"}
                restored_exp_ns = min(restored_exp_ns, max_exp_ns)
                doc = {
                    "repo_hash": self.repo_hash,
                    "worktree_id": self.worktree_id,
                    "canonical_rel_path": rel_path,
                    "owner_cid": clean_parent,
                    "parent_run_id": restored_parent_run,
                    "file_sha256": restored_sha,
                    "intent_summary": restored_intent,
                    "acquired_ns": restored_acq_ns,
                    "expires_ns": restored_exp_ns,
                    "version": new_ver,
                    "fencing_token": new_tok,
                    "last_edit_ns": cur_ns,
                    "delegated_to_cid": clean_cid,
                }
                try:
                    self._kv_put(KV_LEASES_PREFIX, f_kv, doc, expected_seq=row_seq)
                except _CasConflictError:
                    continue
                return {
                    "ok": True,
                    "action": "restored_to_parent",
                    "resource_key": rel_path,
                    "owner_cid": clean_parent,
                    "delegated_to_cid": clean_cid,
                    "fencing_token": new_tok,
                    "version": new_ver,
                }
            return {"ok": False, "action": "cas_contention", "resource_key": rel_path, "reason": "CAS_CONTENTION"}
        except _NatsTransportError as exc:
            reason = str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason
            return {"ok": False, "action": "broker_unreachable", "reason": reason}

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
        rel_path = _normalize_canonical_rel_path(manifest_path, self.project_root)
        clean_cid = str(owner_cid or "").strip()
        if not clean_cid:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}
        tok_ok, req_tok = _parse_fencing_token(fencing_token)
        eff_wt_raw = str(worktree_id or "").strip()
        wt_id = eff_wt_raw if eff_wt_raw else self.worktree_id
        if not tok_ok:
            return {
                "ok": False,
                "action": "invalid_fencing_token",
                "reason": "INVALID_FENCING_TOKEN",
                "canonical_rel_path": rel_path,
                "worktree_id": wt_id,
            }
        if (fencing_token is not None or require_fencing_token) and req_tok <= 0:
            return {
                "ok": False,
                "action": "fencing_token_required",
                "reason": "FENCING_TOKEN_REQUIRED",
                "canonical_rel_path": rel_path,
                "worktree_id": wt_id,
                "provided_fencing_token": req_tok,
            }
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        f_kv = self._file_kv_key(rel_path, worktree_id=(eff_wt_raw if eff_wt_raw else None))

        try:
            self._ensure_streams()
            for _ in range(8):
                row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, f_kv)
                if row is None or int(row.get("expires_ns") or 0) <= cur_ns:
                    return {
                        "ok": True,
                        "action": "already_free",
                        "canonical_rel_path": rel_path,
                        "worktree_id": wt_id,
                        "owner_cid": clean_cid,
                    }
                if str(row.get("owner_cid") or "") != clean_cid:
                    return {
                        "ok": False,
                        "action": "not_owner",
                        "canonical_rel_path": rel_path,
                        "worktree_id": wt_id,
                        "holder_cid": str(row.get("owner_cid") or ""),
                    }
                tok_r = int(row.get("fencing_token") or 0)
                if (fencing_token is not None or require_fencing_token) and tok_r != req_tok:
                    return {
                        "ok": False,
                        "action": "fencing_mismatch",
                        "reason": "FENCING_TOKEN_MISMATCH",
                        "canonical_rel_path": rel_path,
                        "worktree_id": wt_id,
                        "expected_fencing_token": tok_r,
                        "provided_fencing_token": req_tok,
                    }
                try:
                    self._kv_delete(KV_LEASES_PREFIX, f_kv, expected_seq=row_seq)
                except _CasConflictError:
                    continue
                return {
                    "ok": True,
                    "action": "released",
                    "canonical_rel_path": rel_path,
                    "worktree_id": wt_id,
                    "owner_cid": clean_cid,
                    "new_sha256": new_sha256,
                    "fencing_token": tok_r,
                }
        except _NatsTransportError as exc:
            return {
                "ok": False,
                "action": "broker_unreachable",
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": self._admission_allowed(),
            }

        return {"ok": False, "action": "cas_conflict", "canonical_rel_path": rel_path}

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
        rel_path = _normalize_canonical_rel_path(file_path, self.project_root)
        clean_cid = str(owner_cid or "").strip()
        if not clean_cid:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="advisory_file",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid="",
                is_hard_exclusive=False,
                reason="INVALID_OWNER_CID",
            )
        if not rel_path:
            return SlotDecision(
                allowed=True,
                decision="allow",
                resource_kind="advisory_file",
                resource_key="",
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=False,
                reason="EMPTY_RESOURCE_PATH",
            )
        if _is_ephemeral_non_repo_path(file_path, self.project_root):
            return SlotDecision(
                allowed=True,
                decision="allow",
                resource_kind="advisory_file",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=False,
                reason="EPHEMERAL_NON_REPO_PATH_SKIPPED",
            )
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="advisory_file",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=False,
                reason=ttl_err,
            )

        manifests = self.config.effective_manifests if self.config is not None else DEFAULT_MANIFESTS
        if _is_hard_exclusive_manifest(rel_path, manifests):
            return self.claim_manifest(
                file_path,
                clean_cid,
                parent_run_id=(
                    parent_run_id
                    or (
                        str(root_conversation_id or "").strip()
                        if (str(root_conversation_id or "").strip() and not exact_cid_equal(str(root_conversation_id or "").strip(), clean_cid))
                        else ""
                    )
                ),
                root_conversation_id=str(root_conversation_id or "").strip(),
                intent_summary=intent_summary,
                ttl_sec=max(float(ttl_sec), self.config.manifest_ttl_sec if self.config is not None else DEFAULT_MANIFEST_TTL_SEC),
                now_ns=now_ns,
            )

        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        exp_ns = min(_INT64_MAX, cur_ns + eff_ttl_ns)
        disk_target = _resolve_disk_target(file_path, rel_path, self.project_root, enforce_root=True)
        disk_sha = _compute_file_sha256(disk_target) if disk_target is not None else ""
        f_kv = self._file_kv_key(rel_path)

        try:
            self._ensure_streams()
            for _ in range(8):
                row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, f_kv)
                if row is not None and int(row.get("expires_ns") or 0) <= cur_ns:
                    row = None
                if row is not None and str(row.get("owner_cid") or "") != clean_cid:
                    row_owner = str(row.get("owner_cid") or "")
                    notice = (
                        f"[CONV_MESH_COLLISION] Shared file '{rel_path}' is actively edited by "
                        f"'{row_owner}' (intent={row.get('intent_summary') or 'unspecified'})."
                    )
                    return SlotDecision(
                        allowed=True,
                        decision="allow",
                        resource_kind="advisory_file",
                        resource_key=rel_path,
                        mode="EXCLUSIVE",
                        owner_cid=clean_cid,
                        holder_cid=row_owner,
                        holder_parent_run_id=str(row.get("parent_run_id") or ""),
                        holder_intent=str(row.get("intent_summary") or ""),
                        version=int(row.get("version") or 0),
                        fencing_token=int(row.get("fencing_token") or 0),
                        acquired_ns=int(row.get("acquired_ns") or 0),
                        expires_ns=int(row.get("expires_ns") or 0),
                        is_hard_exclusive=False,
                        shared_collision=True,
                        reason="SHARED_FILE_LEASE_COLLISION",
                        additional_context=notice,
                    )

                new_ver = (int(row.get("version") or 0) + 1) if row is not None else 1
                new_tok = self._next_fencing_token()
                doc = {
                    "repo_hash": self.repo_hash,
                    "worktree_id": self.worktree_id,
                    "canonical_rel_path": rel_path,
                    "owner_cid": clean_cid,
                    "parent_run_id": (
                        parent_run_id
                        or (
                            str(root_conversation_id or "").strip()
                            if (str(root_conversation_id or "").strip() and not exact_cid_equal(str(root_conversation_id or "").strip(), clean_cid))
                            else ""
                        )
                    ),
                    "file_sha256": disk_sha,
                    "intent_summary": intent_summary,
                    "acquired_ns": cur_ns,
                    "expires_ns": exp_ns,
                    "version": new_ver,
                    "fencing_token": new_tok,
                    "last_edit_ns": cur_ns,
                }
                try:
                    self._kv_put(KV_LEASES_PREFIX, f_kv, doc, expected_seq=row_seq)
                except _CasConflictError:
                    continue

                if release_prior:
                    wt_prefix = f"file.{self.repo_hash}.{self.wt_key}.>"
                    for pk, pdoc, pseq in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, wt_prefix):
                        prp = str(pdoc.get("canonical_rel_path") or "")
                        if (
                            str(pdoc.get("owner_cid") or "") == clean_cid
                            and prp
                            and prp != rel_path
                            and not _is_hard_exclusive_manifest(prp, manifests)
                        ):
                            try:
                                self._kv_delete(KV_LEASES_PREFIX, pk, expected_seq=pseq)
                            except _CasConflictError:
                                pass

                return SlotDecision(
                    allowed=True,
                    decision="allow",
                    resource_kind="advisory_file",
                    resource_key=rel_path,
                    mode="EXCLUSIVE",
                    owner_cid=clean_cid,
                    holder_cid=clean_cid,
                    holder_parent_run_id=parent_run_id,
                    holder_intent=intent_summary,
                    fencing_token=new_tok,
                    version=new_ver,
                    acquired_ns=cur_ns,
                    expires_ns=exp_ns,
                    is_hard_exclusive=False,
                    reason="LEASE_RENEWED" if row is not None else "LEASE_ACQUIRED",
                )
        except _NatsTransportError as exc:
            can_fb, _adm_ok = self._can_fallback_advisory()
            if can_fb and "NATS_INSECURE_AUTH_REFUSED" not in str(exc):
                return self._get_fallback_sqlite().advisory_file_touch(
                    file_path,
                    clean_cid,
                    parent_run_id=parent_run_id,
                    intent_summary=intent_summary,
                    ttl_sec=ttl_sec,
                    release_prior=release_prior,
                    now_ns=now_ns,
                )
            return SlotDecision(
                allowed=False,
                decision="deny",
                resource_kind="advisory_file",
                resource_key=rel_path,
                mode="EXCLUSIVE",
                owner_cid=clean_cid,
                is_hard_exclusive=False,
                reason=str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
            )

        return SlotDecision(
            allowed=False,
            decision="deny",
            resource_kind="advisory_file",
            resource_key=rel_path,
            mode="EXCLUSIVE",
            owner_cid=clean_cid,
            is_hard_exclusive=False,
            reason="CAS_CONTENTION",
        )

    def release_advisory_file(
        self,
        file_path: str,
        owner_cid: str,
        *,
        release: bool = True,
        ttl_sec: float = DEFAULT_ADVISORY_FILE_TTL_SEC,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        rel_path = _normalize_canonical_rel_path(file_path, self.project_root)
        clean_cid = str(owner_cid or "").strip()
        if not clean_cid:
            return {"ok": False, "action": "invalid_owner_cid", "reason": "INVALID_OWNER_CID"}
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        f_kv = self._file_kv_key(rel_path)

        try:
            self._ensure_streams()
            for _ in range(8):
                row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, f_kv)
                if row is None or int(row.get("expires_ns") or 0) <= cur_ns:
                    return {
                        "ok": True,
                        "action": "not_found",
                        "canonical_rel_path": rel_path,
                        "worktree_id": self.worktree_id,
                        "owner_cid": clean_cid,
                    }
                if str(row.get("owner_cid") or "") != clean_cid:
                    return {
                        "ok": False,
                        "action": "not_owner",
                        "canonical_rel_path": rel_path,
                        "worktree_id": self.worktree_id,
                        "holder_cid": str(row.get("owner_cid") or ""),
                    }
                if release:
                    try:
                        self._kv_delete(KV_LEASES_PREFIX, f_kv, expected_seq=row_seq)
                    except _CasConflictError:
                        continue
                    return {
                        "ok": True,
                        "action": "released",
                        "canonical_rel_path": rel_path,
                        "worktree_id": self.worktree_id,
                        "owner_cid": clean_cid,
                    }
                ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
                if not ttl_ok:
                    return {"ok": False, "action": "invalid_ttl", "reason": ttl_err}
                exp_ns = min(_INT64_MAX, cur_ns + eff_ttl_ns)
                upd = dict(row)
                upd["expires_ns"] = exp_ns
                upd["last_edit_ns"] = cur_ns
                try:
                    self._kv_put(KV_LEASES_PREFIX, f_kv, upd, expected_seq=row_seq)
                except _CasConflictError:
                    continue
                return {
                    "ok": True,
                    "action": "refreshed",
                    "canonical_rel_path": rel_path,
                    "worktree_id": self.worktree_id,
                    "owner_cid": clean_cid,
                    "expires_ns": exp_ns,
                }
        except _NatsTransportError as exc:
            can_fb, adm_ok = self._can_fallback_advisory()
            if can_fb and "NATS_INSECURE_AUTH_REFUSED" not in str(exc):
                return self._get_fallback_sqlite().release_advisory_file(
                    file_path,
                    clean_cid,
                    release=release,
                    ttl_sec=ttl_sec,
                    now_ns=now_ns,
                )
            return {
                "ok": False,
                "action": "broker_unreachable",
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": adm_ok,
            }

        return {"ok": False, "action": "cas_conflict", "canonical_rel_path": rel_path}

    def get_slot_status(
        self,
        slot_key: Optional[str] = None,
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        norm_target = (
            try_normalize_slot_key(slot_key, default_node_id=self.default_node_id, config=self.config)
            if slot_key
            else None
        )
        try:
            self._ensure_streams()
            if norm_target:
                one, _seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, self._slot_kv_key(norm_target))
                slots = [one] if one is not None else []
            else:
                local_mq_key = f"slot.local.{self.repo_hash}.merge_queue"
                slots = [
                    doc
                    for k, doc, _s in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "slot.>")
                    if not (k.startswith("slot.local.") and k.endswith(".merge_queue") and k != local_mq_key)
                ]
                slots.sort(key=lambda r: str(r.get("slot_key") or ""))

            holders = [
                doc
                for _k, doc, _s in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "holder.>")
                if int(doc.get("expires_ns") or 0) > cur_ns
            ]
            holders.sort(key=lambda r: (str(r.get("parent_slot") or ""), str(r.get("child_slot") or "")))

            waiters = [
                doc
                for _k, doc, _s in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "waiter.>")
                if int(doc.get("expires_ns") or 0) > cur_ns
            ]
            waiters.sort(key=lambda r: (int(r.get("enqueued_ns") or 0), str(r.get("waiter_id") or "")))

            return {
                "ok": True,
                "now_ns": cur_ns,
                "slots": slots,
                "holders": holders,
                "waiters": waiters,
                "slot": slots[0] if (norm_target and slots) else None,
            }
        except _NatsTransportError as exc:
            return {
                "ok": False,
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": self._admission_allowed(),
                "slots": [],
                "holders": [],
                "waiters": [],
                "slot": None,
            }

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
        clean_from = _strip_ascii_no_emoji(from_cid).strip()
        clean_to = _strip_ascii_no_emoji(to_cid if to_cid is not None else "*").strip() or "*"
        clean_q = _strip_ascii_no_emoji(question).strip()
        clean_subj = _strip_ascii_no_emoji(subject).strip()

        if not clean_from:
            return {"ok": False, "enabled": True, "reason": "INVALID_FROM_CID"}
        if not clean_q:
            return {"ok": False, "enabled": True, "reason": "EMPTY_QUESTION"}

        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return {"ok": False, "enabled": True, "reason": ttl_err}

        if not force and clean_to != "*":
            liveness = inspect_peer_target_liveness(
                clean_to,
                db_path=self.db_path,
                project_root=self.project_root,
                health_provider=self.health_provider,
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

        norm_topics_set = set()
        for tf in (topic_files or ()):
            raw_tf = str(tf or "").strip()
            if not raw_tf:
                continue
            rel_tf = _normalize_canonical_rel_path(raw_tf, self.project_root)
            if not rel_tf:
                continue
            if _is_ephemeral_non_repo_path(raw_tf, self.project_root) or _is_ephemeral_non_repo_path(rel_tf, self.project_root):
                continue
            norm_topics_set.add(rel_tf)
        norm_topics = sorted(norm_topics_set)

        cur_ns = _next_now_ns(now_ns)
        exp_ns = min(_INT64_MAX, cur_ns + eff_ttl_ns)
        digest = hashlib.sha256(
            f"{clean_from}|{clean_to}|{cur_ns}|{clean_q}|{os.getpid()}".encode("utf-8")
        ).hexdigest()[:10]
        msg_id = f"msg_{cur_ns}_{digest}"
        m_kv = self._mailbox_kv_key(msg_id)
        record = {
            "repo_hash": self.repo_hash,
            "msg_id": msg_id,
            "from_cid": clean_from,
            "to_cid": clean_to,
            "msg_type": "QNA",
            "status": "OPEN",
            "topic_files": norm_topics,
            "subject": clean_subj,
            "body": clean_q,
            "reply_cid": "",
            "reply_body": "",
            "created_ns": cur_ns,
            "answered_ns": 0,
            "expires_ns": exp_ns,
        }
        try:
            self._ensure_streams()
            self._kv_put(KV_LEASES_PREFIX, m_kv, record, expected_seq=0)
            self._emit_event(f"mesh.mailbox.{self.repo_hash}.{_sanitize_token(msg_id)}", {"event": "mailbox.ask", **record})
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
        except _NatsTransportError as exc:
            return {
                "ok": False,
                "action": "broker_unreachable",
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": self._admission_allowed(),
            }

    def answer_peer(
        self,
        msg_id: str,
        responder_cid: str,
        answer: str,
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        clean_mid = _strip_ascii_no_emoji(msg_id).strip()
        clean_resp = _strip_ascii_no_emoji(responder_cid).strip()
        clean_ans = _strip_ascii_no_emoji(answer).strip()

        if not clean_mid:
            return {"ok": False, "enabled": True, "reason": "INVALID_MSG_ID"}
        if not clean_resp:
            return {"ok": False, "enabled": True, "reason": "INVALID_RESPONDER_CID"}
        if not clean_ans:
            return {"ok": False, "enabled": True, "reason": "EMPTY_ANSWER"}

        cur_ns = _next_now_ns(now_ns)
        m_kv = self._mailbox_kv_key(clean_mid)
        try:
            self._ensure_streams()
            for _ in range(8):
                row, row_seq = self._kv_get(KV_LEASES_STREAM, KV_LEASES_PREFIX, m_kv)
                if row is None:
                    return {"ok": False, "enabled": True, "reason": "MESSAGE_NOT_FOUND", "msg_id": clean_mid}
                exp_ns = int(row.get("expires_ns") or 0)
                if exp_ns > 0 and exp_ns <= cur_ns:
                    return {"ok": False, "enabled": True, "reason": "MESSAGE_EXPIRED", "msg_id": clean_mid}
                if str(row.get("status") or "") == "ANSWERED":
                    return {
                        "ok": False,
                        "enabled": True,
                        "msg_id": clean_mid,
                        "reason": "MESSAGE_ALREADY_ANSWERED",
                        "from_cid": str(row.get("from_cid") or ""),
                        "to_cid": str(row.get("to_cid") or ""),
                        "status": "ANSWERED",
                        "reply_cid": str(row.get("reply_cid") or ""),
                        "reply_body": str(row.get("reply_body") or ""),
                        "answered_ns": int(row.get("answered_ns") or 0),
                    }
                target_to = str(row.get("to_cid") or "").strip()
                if target_to not in ("", "*") and not cids_match(clean_resp, target_to):
                    return {
                        "ok": False,
                        "enabled": True,
                        "msg_id": clean_mid,
                        "reason": "UNAUTHORIZED_RESPONDER",
                        "to_cid": target_to,
                        "responder_cid": clean_resp,
                    }

                upd = dict(row)
                upd["status"] = "ANSWERED"
                upd["reply_cid"] = clean_resp
                upd["reply_body"] = clean_ans
                upd["answered_ns"] = cur_ns
                try:
                    self._kv_put(KV_LEASES_PREFIX, m_kv, upd, expected_seq=row_seq)
                except _CasConflictError:
                    continue
                self._emit_event(f"mesh.mailbox.{self.repo_hash}.{_sanitize_token(clean_mid)}", {"event": "mailbox.answer", **upd})
                return {
                    "ok": True,
                    "enabled": True,
                    "msg_id": clean_mid,
                    "from_cid": str(row.get("from_cid") or ""),
                    "to_cid": target_to,
                    "status": "ANSWERED",
                    "reply_cid": clean_resp,
                    "reply_body": clean_ans,
                    "answered_ns": cur_ns,
                }
        except _NatsTransportError as exc:
            return {
                "ok": False,
                "action": "broker_unreachable",
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": self._admission_allowed(),
            }

        return {"ok": False, "enabled": True, "reason": "CAS_CONTENTION", "msg_id": clean_mid}

    def poll_inbox(
        self,
        cid: str,
        *,
        include_answered: bool = True,
        direction: str = "incoming",
        limit: int = 25,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        clean_cid = _strip_ascii_no_emoji(cid).strip()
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
        try:
            self._ensure_streams()
            items = self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, f"mailbox.{self.repo_hash}.>")
            rows = [
                doc
                for _k, doc, _s in items
                if int(doc.get("expires_ns") or 0) == 0 or int(doc.get("expires_ns") or 0) > cur_ns
            ]
            rows.sort(key=lambda r: (-int(r.get("created_ns") or 0), str(r.get("msg_id") or "")))

            messages: List[Dict[str, Any]] = []
            open_count = 0
            for r in rows:
                from_c = str(r.get("from_cid") or "")
                to_c = str(r.get("to_cid") or "")
                status = str(r.get("status") or "OPEN")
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

                if status == "OPEN":
                    open_count += 1
                if len(messages) < eff_limit:
                    messages.append(
                        {
                            "msg_id": str(r.get("msg_id") or ""),
                            "from_cid": from_c,
                            "to_cid": to_c,
                            "msg_type": str(r.get("msg_type") or "QNA"),
                            "status": status,
                            "topic_files": list(r.get("topic_files") or []),
                            "subject": str(r.get("subject") or ""),
                            "body": str(r.get("body") or ""),
                            "reply_cid": str(r.get("reply_cid") or ""),
                            "reply_body": str(r.get("reply_body") or ""),
                            "created_ns": int(r.get("created_ns") or 0),
                            "answered_ns": int(r.get("answered_ns") or 0),
                            "expires_ns": int(r.get("expires_ns") or 0),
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
        except _NatsTransportError as exc:
            return {
                "ok": False,
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": self._admission_allowed(),
                "cid": clean_cid,
                "direction": dir_mode,
                "count": 0,
                "open_count": 0,
                "messages": [],
            }

    def register_node_health(
        self,
        node_id: str,
        health_payload: Dict[str, Any],
        *,
        ttl_sec: float = 15.0,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        clean_node = str(node_id or "").strip().lower()
        if not clean_node:
            return {"ok": False, "reason": "INVALID_NODE_ID"}
        ttl_ok, eff_ttl_ns, ttl_err = _validate_ttl_ns(
            ttl_sec,
            max_clock_skew_sec=getattr(self.config, 'max_clock_skew_sec', 0.0),
            min_ttl_sec=getattr(self.config, 'min_ttl_sec', 0.0),
        )
        if not ttl_ok:
            return {"ok": False, "reason": ttl_err}
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        exp_ns = min(_INT64_MAX, cur_ns + eff_ttl_ns)
        safe_payload = _sanitize_json_value(health_payload or {})
        record = {
            "node_id": clean_node,
            "payload": safe_payload if isinstance(safe_payload, dict) else {},
            "updated_ns": cur_ns,
            "expires_ns": exp_ns,
        }
        try:
            self._ensure_streams()
            self._kv_put(KV_NODES_PREFIX, self._node_kv_key(clean_node), record)
            self._emit_event(f"mesh.events.node.health.{_sanitize_token(clean_node)}", {"event": "node.health", **record})
            return {"ok": True, "node_id": clean_node, "updated_ns": cur_ns, "expires_ns": exp_ns}
        except _NatsTransportError as exc:
            return {
                "ok": False,
                "action": "broker_unreachable",
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": self._admission_allowed(),
            }

    def reap_expired(
        self,
        *,
        now_ns: Optional[int] = None,
        health_probe: Optional[Callable[[], HealthCheckResult]] = None,
    ) -> Dict[str, Any]:
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        try:
            self._ensure_streams()
            ev = self._evict_expired_and_dead(cur_ns, health_probe=health_probe)
            mb_ev = 0
            for m_key, m_doc, m_seq in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, f"mailbox.{self.repo_hash}.>"):
                m_exp = int(m_doc.get("expires_ns") or 0)
                if m_exp > 0 and m_exp <= cur_ns:
                    try:
                        self._kv_delete(KV_LEASES_PREFIX, m_key, expected_seq=m_seq)
                        mb_ev += 1
                    except _CasConflictError:
                        pass
            nd_ev = 0
            for n_key, n_doc, n_seq in self._kv_list(KV_NODES_STREAM, KV_NODES_PREFIX, "node.>"):
                if int(n_doc.get("expires_ns") or 0) <= cur_ns:
                    try:
                        self._kv_delete(KV_NODES_PREFIX, n_key, expected_seq=n_seq)
                        nd_ev += 1
                    except _CasConflictError:
                        pass
            return {
                "ok": True,
                "now_ns": cur_ns,
                "slots_evicted": ev["slots_evicted"],
                "slots_tainted": ev["slots_tainted"],
                "waiters_evicted": ev["waiters_evicted"],
                "file_leases_evicted": ev["file_leases_evicted"],
                "mailbox_reaped": mb_ev,
                "nodes_reaped": nd_ev,
            }
        except _NatsTransportError as exc:
            return {
                "ok": False,
                "action": "broker_unreachable",
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": self._admission_allowed(),
            }

    def status_snapshot(
        self,
        *,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        cur_ns = int(now_ns if now_ns is not None else time.time_ns())
        manifests_set = self.config.effective_manifests if self.config is not None else DEFAULT_MANIFESTS
        try:
            self._ensure_streams()
            local_mq_key = f"slot.local.{self.repo_hash}.merge_queue"
            slots = [
                doc
                for k, doc, _s in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "slot.>")
                if not (k.startswith("slot.local.") and k.endswith(".merge_queue") and k != local_mq_key)
            ]
            slots.sort(key=lambda r: str(r.get("slot_key") or ""))
            tainted = [str(s.get("slot_key")) for s in slots if str(s.get("health_state")) == "TAINTED_RECOVERY"]

            holders = [
                doc
                for _k, doc, _s in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "holder.>")
                if int(doc.get("expires_ns") or 0) > cur_ns
            ]
            holders.sort(key=lambda r: (str(r.get("parent_slot") or ""), str(r.get("child_slot") or "")))

            waiters = [
                doc
                for _k, doc, _s in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, "waiter.>")
                if int(doc.get("expires_ns") or 0) > cur_ns
            ]
            waiters.sort(key=lambda r: (int(r.get("enqueued_ns") or 0), str(r.get("waiter_id") or "")))

            nodes = [
                doc
                for _k, doc, _s in self._kv_list(KV_NODES_STREAM, KV_NODES_PREFIX, "node.>")
                if int(doc.get("expires_ns") or 0) > cur_ns
            ]
            nodes.sort(key=lambda r: str(r.get("node_id") or ""))

            manifests: List[Dict[str, Any]] = []
            advisory_files: List[Dict[str, Any]] = []
            for _fk, fdoc, _fs in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, f"file.{self.repo_hash}.>"):
                if int(fdoc.get("expires_ns") or 0) <= cur_ns:
                    continue
                fdoc = dict(fdoc)
                fdoc.setdefault("worktree_id", "main")
                if _is_hard_exclusive_manifest(str(fdoc.get("canonical_rel_path") or ""), manifests_set):
                    manifests.append(fdoc)
                else:
                    advisory_files.append(fdoc)
            manifests.sort(key=lambda r: (str(r.get("worktree_id") or ""), str(r.get("canonical_rel_path") or "")))
            advisory_files.sort(key=lambda r: (str(r.get("worktree_id") or ""), str(r.get("canonical_rel_path") or "")))

            open_mb = 0
            for _mk, mdoc, _ms in self._kv_list(KV_LEASES_STREAM, KV_LEASES_PREFIX, f"mailbox.{self.repo_hash}.>"):
                m_exp = int(mdoc.get("expires_ns") or 0)
                if str(mdoc.get("status") or "") == "OPEN" and (m_exp == 0 or m_exp > cur_ns):
                    open_mb += 1

            return {
                "ok": True,
                "schema_version": 3,
                "transport": "nats_jetstream",
                "repo_hash": self.repo_hash,
                "worktree_id": self.worktree_id,
                "nats_url": _sanitize_nats_url(self.nats_url),
                "db_path": str(self.db_path).replace("\\", "/"),
                "now_ns": cur_ns,
                "slots": slots,
                "slot_holders": holders,
                "waiters": waiters,
                "nodes": nodes,
                "manifests": manifests,
                "advisory_files": advisory_files,
                "merge_queue": [],
                "mailbox_open_count": open_mb,
                "tainted_slots": tainted,
                "status": "DEGRADED" if tainted else "NOMINAL",
            }
        except _NatsTransportError as exc:
            return {
                "ok": False,
                "schema_version": 3,
                "transport": "nats_jetstream",
                "repo_hash": self.repo_hash,
                "worktree_id": self.worktree_id,
                "nats_url": _sanitize_nats_url(self.nats_url),
                "db_path": str(self.db_path).replace("\\", "/"),
                "status": "BROKER_UNREACHABLE",
                "reason": str(exc) if "NATS_INSECURE_AUTH_REFUSED" in str(exc) else self._unreachable_reason,
                "admission_allowed": self._admission_allowed(),
                "slots": [],
                "slot_holders": [],
                "waiters": [],
                "nodes": [],
                "manifests": [],
                "advisory_files": [],
                "merge_queue": [],
                "tainted_slots": [],
                "mailbox_open_count": 0,
            }
