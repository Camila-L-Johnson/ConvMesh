"""Cross-platform neutral OS health probes, node IDs, and zombie-safe PID liveness."""

from __future__ import annotations

import ctypes
import math
import os
import platform
import json
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Optional, Tuple

from conv_mesh.protocols import HealthCheckResult

_NODE_SANITIZE_RE = re.compile(r"[^a-z0-9_-]+")
_KERNEL32_LOCK = None
_KERNEL32_MOD: Any = None
_LAST_PROBE_DIAG: str = ""


@dataclass(slots=True)
class NodeHealthSnapshot:
    node_id: str
    ram_available_mb: Optional[float]
    vram_delta_mb: float
    isolation_violations: int
    checked_ns: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _sanitize_node_id(raw: str, fallback: str = "linux-local") -> str:
    cleaned = _NODE_SANITIZE_RE.sub("-", str(raw or "").strip().lower()).strip("-_")
    return (cleaned[:32] if cleaned else fallback)[:32]


def _is_wsl_linux() -> bool:
    rel = str(platform.release() or "").lower()
    if "microsoft" in rel or "wsl" in rel:
        return True
    proc_ver = Path("/proc/version")
    try:
        if proc_ver.is_file():
            txt = proc_ver.read_text(encoding="utf-8", errors="ignore").lower()
            if "microsoft" in txt or "wsl" in txt:
                return True
    except OSError:
        pass
    return False


def get_local_node_id(config: object = None) -> str:
    env_id = os.environ.get("CONV_MESH_NODE_ID", "").strip().lower()
    if env_id:
        return _sanitize_node_id(env_id, "local")
    if config is not None:
        cfg_node = str(getattr(config, "node_id", "") or "").strip().lower()
        if cfg_node:
            return _sanitize_node_id(cfg_node, "local")

    try:
        host = socket.gethostname().split(".", 1)[0]
    except OSError:
        host = "local"
    host_clean = _sanitize_node_id(host, "local")

    if sys.platform == "win32":
        return _sanitize_node_id(f"win-{host_clean}", "win-local")
    if sys.platform == "darwin":
        return _sanitize_node_id(f"mac-{host_clean}", "mac-local")
    if _is_wsl_linux():
        return _sanitize_node_id(f"wsl-{host_clean}", "wsl-local")
    return _sanitize_node_id(f"linux-{host_clean}", "linux-local")


def _sample_darwin_ram_available_mb() -> Optional[float]:
    global _LAST_PROBE_DIAG
    pagesize = 4096
    try:
        ps_proc = subprocess.run(
            ["sysctl", "-n", "hw.pagesize"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
            check=False,
        )
        if ps_proc.returncode == 0:
            cand = int((ps_proc.stdout or "").strip())
            if cand > 0:
                pagesize = cand
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        _LAST_PROBE_DIAG = f"darwin_pagesize:{type(exc).__name__}"

    try:
        vm_proc = subprocess.run(
            ["vm_stat"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
            check=False,
        )
        if vm_proc.returncode == 0 and vm_proc.stdout:
            wanted = ("pages free", "pages inactive", "pages speculative")
            total_pages = 0
            matched = 0
            for raw_line in vm_proc.stdout.splitlines():
                if ":" not in raw_line:
                    continue
                label, val_part = raw_line.split(":", 1)
                if label.strip().lower() in wanted:
                    num_str = val_part.strip().rstrip(".")
                    if num_str.isdigit():
                        total_pages += int(num_str)
                        matched += 1
            if matched > 0:
                mb = (float(total_pages) * float(pagesize)) / (1024.0 * 1024.0)
                if math.isfinite(mb):
                    return round(mb, 2)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        _LAST_PROBE_DIAG = f"darwin_vm_stat:{type(exc).__name__}"

    try:
        mem_proc = subprocess.run(
            ["sysctl", "-n", "hw.memsize"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.0,
            check=False,
        )
        if mem_proc.returncode == 0:
            total_bytes = float((mem_proc.stdout or "").strip())
            mb = total_bytes / (1024.0 * 1024.0)
            if math.isfinite(mb):
                return round(mb, 2)
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        _LAST_PROBE_DIAG = f"darwin_memsize:{type(exc).__name__}"
    return None


def _sample_os_ram_available_mb() -> Optional[float]:
    if sys.platform == "win32":
        try:
            class _MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_uint32),
                    ("dwMemoryLoad", ctypes.c_uint32),
                    ("ullTotalPhys", ctypes.c_uint64),
                    ("ullAvailPhys", ctypes.c_uint64),
                    ("ullTotalPageFile", ctypes.c_uint64),
                    ("ullAvailPageFile", ctypes.c_uint64),
                    ("ullTotalVirtual", ctypes.c_uint64),
                    ("ullAvailVirtual", ctypes.c_uint64),
                    ("ullAvailExtendedVirtual", ctypes.c_uint64),
                ]

            stat = _MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(_MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                mb = float(stat.ullAvailPhys) / (1024.0 * 1024.0)
                return round(mb, 2) if math.isfinite(mb) else None
        except Exception:
            return None
        return None

    if sys.platform == "darwin":
        return _sample_darwin_ram_available_mb()

    meminfo = Path("/proc/meminfo")
    try:
        if meminfo.is_file():
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        mb = float(parts[1]) / 1024.0
                        return round(mb, 2) if math.isfinite(mb) else None
    except Exception:
        pass
    return None


def _win32_is_pid_alive(pid_int: int) -> bool:
    global _KERNEL32_MOD
    if isinstance(pid_int, bool) or pid_int <= 0 or pid_int > 0xFFFFFFFF:
        return False
    try:
        from ctypes import wintypes

        if _KERNEL32_MOD is None:
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            k32.OpenProcess.restype = wintypes.HANDLE
            k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
            k32.GetExitCodeProcess.restype = wintypes.BOOL
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL
            _KERNEL32_MOD = k32
        k32 = _KERNEL32_MOD
        h_proc = k32.OpenProcess(wintypes.DWORD(0x1000), False, wintypes.DWORD(pid_int))
        if not h_proc:
            err = int(ctypes.get_last_error())
            return False if err == 87 else True
        try:
            exit_code = wintypes.DWORD(0)
            if not k32.GetExitCodeProcess(h_proc, ctypes.byref(exit_code)):
                return True
            return int(exit_code.value) == 259
        finally:
            k32.CloseHandle(h_proc)
    except Exception:
        return True


def is_pid_alive(pid: int) -> bool:
    global _LAST_PROBE_DIAG
    if isinstance(pid, bool):
        return False
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False
    if pid_int <= 0:
        return False
    if pid_int == os.getpid():
        return True

    if sys.platform == "win32":
        return _win32_is_pid_alive(pid_int)

    try:
        os.kill(pid_int, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    except OSError:
        return True

    if sys.platform.startswith("linux"):
        stat_path = Path(f"/proc/{pid_int}/stat")
        try:
            if stat_path.is_file():
                raw = stat_path.read_text(encoding="utf-8", errors="ignore")
                rparen = raw.rfind(")")
                if rparen != -1:
                    rest = raw[rparen + 1 :].strip().split()
                    if rest and rest[0].upper() in ("Z", "X"):
                        return False
        except ProcessLookupError:
            return False
        except FileNotFoundError:
            return False
        except PermissionError:
            return True
        except OSError:
            pass
        return True

    if sys.platform == "darwin":
        try:
            ps_proc = subprocess.run(
                ["ps", "-o", "stat=", "-p", str(pid_int)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2.0,
                check=False,
            )
            if ps_proc.returncode == 0:
                st = (ps_proc.stdout or "").strip().upper()
                if st.startswith("Z"):
                    return False
        except (OSError, subprocess.SubprocessError, ValueError) as exc:
            _LAST_PROBE_DIAG = f"darwin_ps:{type(exc).__name__}"
        return True

    return True


def evaluate_health_predicate(
    vram_delta_mb: Optional[float],
    ram_avail_mb: Optional[float],
    isolation_viol: Optional[int],
    force_taint_reason: str = "",
    *,
    checked_ns: Optional[int] = None,
    max_vram_delta_mb: float = -1.0,
    min_ram_avail_mb: float = 0.0,
    max_isolation_viol: int = 0,
) -> HealthCheckResult:
    ts_ns = int(checked_ns if checked_ns is not None else time.time_ns())
    forced = str(force_taint_reason or "").strip()

    vram_finite = False
    vram_val = 0.0
    if vram_delta_mb is not None and not isinstance(vram_delta_mb, bool):
        try:
            cand = float(vram_delta_mb)
            if math.isfinite(cand):
                vram_finite = True
                vram_val = round(cand, 4)
        except (TypeError, ValueError):
            pass

    ram_finite = False
    ram_val = 0.0
    if ram_avail_mb is not None and not isinstance(ram_avail_mb, bool):
        try:
            cand_r = float(ram_avail_mb)
            if math.isfinite(cand_r):
                ram_finite = True
                ram_val = round(cand_r, 4)
        except (TypeError, ValueError):
            pass

    iso_valid = False
    iso_val = 0
    if isolation_viol is not None and not isinstance(isolation_viol, bool):
        try:
            iso_f = float(isolation_viol)
            if math.isfinite(iso_f) and iso_f.is_integer():
                iso_val = int(iso_f)
                iso_valid = True
        except (TypeError, ValueError):
            pass

    reasons = []
    if forced:
        reasons.append(forced)

    max_vram_ok = False
    eff_max_vram = -1.0
    if not isinstance(max_vram_delta_mb, bool):
        try:
            cand_mv = float(max_vram_delta_mb)
            if math.isfinite(cand_mv):
                eff_max_vram = cand_mv
                max_vram_ok = True
        except (TypeError, ValueError):
            pass
    if not max_vram_ok:
        reasons.append("INVALID_MAX_VRAM_THRESHOLD")

    min_ram_ok = False
    eff_min_ram = 0.0
    if not isinstance(min_ram_avail_mb, bool):
        try:
            cand_mr = float(min_ram_avail_mb)
            if math.isfinite(cand_mr) and cand_mr >= 0.0:
                eff_min_ram = cand_mr
                min_ram_ok = True
        except (TypeError, ValueError):
            pass
    if not min_ram_ok:
        reasons.append("INVALID_MIN_RAM_THRESHOLD")

    max_iso_ok = False
    eff_max_iso = 0
    if not isinstance(max_isolation_viol, bool):
        try:
            cand_mi = float(max_isolation_viol)
            if math.isfinite(cand_mi) and cand_mi.is_integer() and cand_mi >= 0.0:
                eff_max_iso = int(cand_mi)
                max_iso_ok = True
        except (TypeError, ValueError):
            pass
    if not max_iso_ok:
        reasons.append("INVALID_MAX_ISOLATION_THRESHOLD")

    if not vram_finite:
        reasons.append("NON_FINITE_VRAM_DELTA")
    elif max_vram_ok and eff_max_vram >= 0.0 and vram_val > eff_max_vram:
        reasons.append(f"VRAM_LEAK_DELTA_MB:{vram_val}>{eff_max_vram}")

    if not ram_finite:
        reasons.append("NON_FINITE_RAM_AVAILABLE")
    elif min_ram_ok and ram_val < eff_min_ram:
        reasons.append(f"LOW_HANDOFF_RAM_MB:{ram_val}<{eff_min_ram}")

    if not iso_valid:
        reasons.append("INVALID_ISOLATION_VIOL_COUNT")
    elif max_iso_ok and iso_val > eff_max_iso:
        reasons.append(f"ISOLATION_VIOLATIONS:{iso_val}")

    if reasons:
        return HealthCheckResult(
            clean=False,
            state="TAINTED_RECOVERY",
            vram_delta_mb=vram_val,
            ram_avail_mb=ram_val,
            isolation_viol=iso_val,
            reason="; ".join(reasons),
            checked_ns=ts_ns,
        )

    return HealthCheckResult(
        clean=True,
        state="CLEAN_FREE",
        vram_delta_mb=vram_val,
        ram_avail_mb=ram_val,
        isolation_viol=iso_val,
        reason="HEALTH_OK",
        checked_ns=ts_ns,
    )


def capture_node_health_snapshot(
    *,
    node_id: Optional[str] = None,
    config: object = None,
    now_ns: Optional[int] = None,
) -> NodeHealthSnapshot:
    eff_node = _sanitize_node_id(node_id, "local") if node_id else get_local_node_id(config)
    ts_ns = int(now_ns if now_ns is not None else time.time_ns())
    ram_avail = _sample_os_ram_available_mb()
    return NodeHealthSnapshot(
        node_id=eff_node,
        ram_available_mb=ram_avail,
        vram_delta_mb=0.0,
        isolation_violations=0,
        checked_ns=ts_ns,
    )


def evaluate_slot_release_health(
    slot_key: str,
    *,
    min_ram_avail_mb: float = 0.0,
    max_vram_delta_mb: float = -1.0,
    force_taint_reason: str = "",
    now_ns: Optional[int] = None,
) -> HealthCheckResult:
    _ = slot_key
    ts_ns = int(now_ns if now_ns is not None else time.time_ns())
    ram = _sample_os_ram_available_mb()
    neutral_vram_delta = 0.0
    return evaluate_health_predicate(
        neutral_vram_delta,
        ram,
        0,
        force_taint_reason=force_taint_reason,
        checked_ns=ts_ns,
        max_vram_delta_mb=max_vram_delta_mb,
        min_ram_avail_mb=min_ram_avail_mb,
    )


class NeutralHealthProvider:
    """Default cross-platform HealthProvider for standalone hosts."""

    def __init__(
        self,
        *,
        config: object = None,
        min_ram_avail_mb: float = 0.0,
        max_vram_delta_mb: float = -1.0,
    ) -> None:
        self._config = config
        self._min_ram_avail_mb = float(min_ram_avail_mb)
        self._max_vram_delta_mb = float(max_vram_delta_mb)

    def get_local_node_id(self) -> str:
        return get_local_node_id(self._config)

    def evaluate_slot_release_health(
        self,
        slot_key: str,
        *,
        now_ns: Optional[int] = None,
    ) -> HealthCheckResult:
        return evaluate_slot_release_health(
            slot_key,
            min_ram_avail_mb=self._min_ram_avail_mb,
            max_vram_delta_mb=self._max_vram_delta_mb,
            now_ns=now_ns,
        )

    def evaluate_admission(self, project_root: Path) -> Optional[Dict[str, Any]]:
        _ = project_root
        return None

    def ensure_worker_affinity(self) -> Dict[str, Any]:
        return {"applied": False, "excluded_cpus": []}


_GPU_SLOT_HINTS = ("gpu", "cuda", "hip", "train", "vram")
_CREATE_NO_WINDOW = int(getattr(subprocess, "CREATE_NO_WINDOW", 0)) if sys.platform == "win32" else 0


def detect_gpu_probe_tool() -> str:
    """Return the first available generic GPU CLI tool on PATH without spawning a process."""
    for tool in ("nvidia-smi", "amd-smi", "rocm-smi"):
        if shutil.which(tool):
            return tool
    return ""


def parse_nvidia_smi_vram_csv(stdout: str) -> Optional[Dict[str, float]]:
    """Parse `nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader,nounits`."""
    total_used = 0.0
    total_cap = 0.0
    matched = 0
    for raw in str(stdout or "").splitlines():
        line = raw.strip()
        if not line or "," not in line:
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 2:
            continue
        try:
            used_v = float(parts[0])
            cap_v = float(parts[1])
        except ValueError:
            continue
        if not (math.isfinite(used_v) and math.isfinite(cap_v)) or used_v < 0.0 or cap_v <= 0.0:
            continue
        total_used += used_v
        total_cap += cap_v
        matched += 1
    if matched == 0:
        return None
    return {
        "used_mb": round(total_used, 2),
        "total_mb": round(total_cap, 2),
        "free_mb": round(max(0.0, total_cap - total_used), 2),
        "gpu_count": float(matched),
    }


_SKIP_VRAM_KEY_TOKENS = ("percent", "pct", "ratio", "util", "clock", "temp", "freq")


def _infer_unit_from_key(key_lower: str) -> str:
    kl = str(key_lower or "").strip().lower()
    if "(b)" in kl or "bytes" in kl or kl.endswith("_b") or kl.endswith(" b"):
        return "B"
    if "(kb)" in kl or "(kib)" in kl or kl.endswith("_kb") or kl.endswith("_kib"):
        return "KB"
    if "(gb)" in kl or "(gib)" in kl or kl.endswith("_gb") or kl.endswith("_gib"):
        return "GB"
    return "MB"


def _scale_to_mb(num: float, unit: str) -> Optional[float]:
    if not math.isfinite(num) or num < 0.0:
        return None
    u = str(unit or "MB").strip().upper()
    if u in ("B", "BYTE", "BYTES"):
        return num / (1024.0 * 1024.0)
    if u in ("KB", "KIB", "KBYTE", "KBYTES"):
        return num / 1024.0
    if u in ("GB", "GIB", "GBYTE", "GBYTES"):
        return num * 1024.0
    return num


def _to_mb(raw_val: Any, *, default_unit: str = "MB") -> Optional[float]:
    if isinstance(raw_val, dict):
        if "value" not in raw_val:
            return None
        unit = str(raw_val.get("unit") or default_unit).strip().upper()
        val = raw_val.get("value")
        if isinstance(val, (dict, bool)) or val is None:
            return None
        try:
            num = float(str(val).strip().split()[0])
        except (TypeError, ValueError, IndexError):
            return None
        return _scale_to_mb(num, unit)
    if isinstance(raw_val, bool) or raw_val is None:
        return None
    parts = str(raw_val).strip().split()
    if not parts:
        return None
    try:
        v = float(parts[0])
    except (TypeError, ValueError):
        return None
    unit = parts[1].strip("(),").upper() if len(parts) > 1 else default_unit
    return _scale_to_mb(v, unit)


def parse_amd_rocm_vram_json(stdout: str) -> Optional[Dict[str, float]]:
    """Parse `rocm-smi --showmeminfo vram --json` or `amd-smi` JSON VRAM payloads."""
    text = str(stdout or "").strip()
    if not text:
        return None
    try:
        doc = json.loads(text)
    except (ValueError, TypeError):
        return None

    used_sum = 0.0
    total_sum = 0.0
    matched = 0

    def _visit(obj: Any) -> None:
        nonlocal used_sum, total_sum, matched
        if isinstance(obj, list):
            for item in obj:
                _visit(item)
            return
        if not isinstance(obj, dict):
            return
        low_map = {str(k).strip().lower(): v for k, v in obj.items()}
        used_cand: Optional[float] = None
        total_cand: Optional[float] = None
        for k, v in low_map.items():
            if any(tok in k for tok in _SKIP_VRAM_KEY_TOKENS):
                continue
            unit_hint = _infer_unit_from_key(k)
            if "vram" in k and "used" in k:
                cand = _to_mb(v, default_unit=unit_hint)
                if cand is not None and used_cand is None:
                    used_cand = cand
            elif "vram" in k and "total" in k and "used" not in k:
                cand = _to_mb(v, default_unit=unit_hint)
                if cand is not None and total_cand is None:
                    total_cand = cand
        if used_cand is None and "vram_used" in low_map:
            used_cand = _to_mb(low_map["vram_used"], default_unit="MB")
        if total_cand is None and "vram_total" in low_map:
            total_cand = _to_mb(low_map["vram_total"], default_unit="MB")
        if used_cand is not None:
            used_sum += used_cand
            if total_cand is not None:
                total_sum += total_cand
            matched += 1
            return
        for v in obj.values():
            if isinstance(v, (dict, list)):
                _visit(v)

    _visit(doc)
    if matched == 0:
        return None
    return {
        "used_mb": round(used_sum, 2),
        "total_mb": round(total_sum, 2),
        "free_mb": round(max(0.0, total_sum - used_sum), 2) if total_sum > 0.0 else 0.0,
        "gpu_count": float(matched),
    }


def sample_generic_gpu_vram_mb(
    backend: str = "auto",
    *,
    timeout_sec: float = 2.0,
) -> Optional[Dict[str, Any]]:
    """Sample host GPU VRAM usage via generic stdlib subprocess CLI probes."""
    eff_backend = str(backend or "auto").strip().lower()
    if eff_backend in ("off", "none", "disabled", "0", "false"):
        return None
    eff_timeout = max(0.2, min(5.0, float(timeout_sec)))
    if eff_backend == "auto":
        order = ("nvidia", "amd", "rocm")
    elif eff_backend in ("nvidia", "nvidia-smi"):
        order = ("nvidia",)
    elif eff_backend in ("amd", "amd-smi"):
        order = ("amd",)
    elif eff_backend in ("rocm", "rocm-smi"):
        order = ("rocm",)
    else:
        return None

    run_kw: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": eff_timeout,
        "check": False,
    }
    if sys.platform == "win32":
        run_kw["creationflags"] = _CREATE_NO_WINDOW

    for kind in order:
        if kind == "nvidia":
            exe = shutil.which("nvidia-smi")
            if not exe:
                continue
            try:
                proc = subprocess.run(
                    [exe, "--query-gpu=memory.used,memory.total", "--format=csv,noheader,nounits"],
                    **run_kw,
                )
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode == 0:
                parsed = parse_nvidia_smi_vram_csv(proc.stdout or "")
                if parsed is not None:
                    return {"backend": "nvidia-smi", **parsed}
        elif kind == "amd":
            exe = shutil.which("amd-smi")
            if not exe:
                continue
            parsed = None
            for amd_args in (
                [exe, "metric", "--mem-usage", "--json"],
                [exe, "monitor", "-v", "-i", "1", "--json"],
            ):
                try:
                    proc = subprocess.run(amd_args, **run_kw)
                except (OSError, subprocess.SubprocessError):
                    continue
                if proc.returncode == 0:
                    parsed = parse_amd_rocm_vram_json(proc.stdout or "")
                    if parsed is not None:
                        return {"backend": "amd-smi", **parsed}
        elif kind == "rocm":
            exe = shutil.which("rocm-smi")
            if not exe:
                continue
            try:
                proc = subprocess.run([exe, "--showmeminfo", "vram", "--json"], **run_kw)
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode == 0:
                parsed = parse_amd_rocm_vram_json(proc.stdout or "")
                if parsed is not None:
                    return {"backend": "rocm-smi", **parsed}
    return None


class AutoGpuHealthProvider(NeutralHealthProvider):
    """Opt-in cross-platform HealthProvider adding generic GPU VRAM leak checks."""

    def __init__(
        self,
        *,
        config: object = None,
        min_ram_avail_mb: float = 0.0,
        max_vram_delta_mb: float = 64.0,
        max_absolute_vram_mb: float = 0.0,
        gpu_backend: str = "auto",
        vram_sampler: Optional[Callable[[], Optional[Dict[str, Any]]]] = None,
        ram_sampler: Optional[Callable[[], Optional[float]]] = None,
    ) -> None:
        super().__init__(
            config=config,
            min_ram_avail_mb=min_ram_avail_mb,
            max_vram_delta_mb=max_vram_delta_mb,
        )
        self._max_absolute_vram_mb = max(0.0, float(max_absolute_vram_mb))
        self._gpu_backend = str(gpu_backend or "auto").strip().lower()
        self._vram_sampler = vram_sampler
        self._ram_sampler = ram_sampler
        self._lock = threading.Lock()
        self._baselines: Dict[Tuple[str, int], float] = {}
        self._latest_baseline: Dict[str, Tuple[int, float]] = {}

    @staticmethod
    def _is_gpu_slot(slot_key: str) -> bool:
        short = slot_key.split(":", 1)[1].strip().lower() if ":" in slot_key else slot_key.strip().lower()
        return any(tok in short for tok in _GPU_SLOT_HINTS)

    def _sample_vram(self) -> Optional[Dict[str, Any]]:
        if self._vram_sampler is not None:
            return self._vram_sampler()
        return sample_generic_gpu_vram_mb(self._gpu_backend)

    def _sample_ram(self) -> Optional[float]:
        if self._ram_sampler is not None:
            return self._ram_sampler()
        return _sample_os_ram_available_mb()

    def sample_slot_vram_baseline(self, slot_key: str) -> Optional[float]:
        """Sample current GPU VRAM usage (MB) for a GPU slot without mutating provider state."""
        if not self._is_gpu_slot(slot_key):
            return None
        snap = self._sample_vram()
        if not isinstance(snap, dict) or snap.get("used_mb") is None:
            return None
        used = float(snap["used_mb"])
        if not math.isfinite(used) or used < 0.0:
            return None
        return round(used, 2)

    def record_slot_vram_baseline(self, slot_key: str, *, fencing_token: int = 0) -> Optional[float]:
        used = self.sample_slot_vram_baseline(slot_key)
        if used is None:
            return None
        tok = int(fencing_token or 0)
        key = (str(slot_key), tok)
        with self._lock:
            self._baselines[key] = used
            self._latest_baseline[str(slot_key)] = (tok, used)
        return used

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
        _ = acquired_ns
        ts_ns = int(now_ns if now_ns is not None else time.time_ns())
        ram = self._sample_ram()
        eff_ram: Optional[float] = None
        if ram is not None and not isinstance(ram, bool):
            try:
                eff_ram = float(ram)
            except (TypeError, ValueError):
                eff_ram = None

        if not self._is_gpu_slot(slot_key):
            non_gpu_vram_delta = 0.0
            return evaluate_health_predicate(
                non_gpu_vram_delta,
                eff_ram,
                0,
                checked_ns=ts_ns,
                max_vram_delta_mb=-1.0,
                min_ram_avail_mb=self._min_ram_avail_mb,
            )

        snap = self._sample_vram()
        if not isinstance(snap, dict) or snap.get("used_mb") is None:
            return evaluate_health_predicate(
                None,
                eff_ram,
                0,
                force_taint_reason="GPU_VRAM_PROBE_UNAVAILABLE",
                checked_ns=ts_ns,
                max_vram_delta_mb=self._max_vram_delta_mb,
                min_ram_avail_mb=self._min_ram_avail_mb,
            )

        used_mb = float(snap["used_mb"])
        tok = int(fencing_token or 0)
        key = (str(slot_key), tok)
        matched_key: Optional[Tuple[str, int]] = None
        base_mb: Optional[float] = None
        if baseline_vram_mb is not None:
            try:
                cand_base = float(baseline_vram_mb)
                if math.isfinite(cand_base) and cand_base >= 0.0:
                    base_mb = cand_base
            except (TypeError, ValueError):
                base_mb = None
        if base_mb is None:
            with self._lock:
                base_mb = self._baselines.get(key)
                if base_mb is not None:
                    matched_key = key
                elif tok != 0:
                    base_mb = self._baselines.get((str(slot_key), 0))
                    if base_mb is not None:
                        matched_key = (str(slot_key), 0)
                if base_mb is None and tok == 0:
                    latest = self._latest_baseline.get(str(slot_key))
                    if latest is not None:
                        matched_key = (str(slot_key), latest[0])
                        base_mb = latest[1]

        force_reason = ""
        if base_mb is not None:
            delta_mb = max(0.0, used_mb - base_mb)
        elif self._max_absolute_vram_mb > 0.0:
            delta_mb = max(0.0, used_mb - self._max_absolute_vram_mb)
            if used_mb > self._max_absolute_vram_mb:
                force_reason = f"GPU_VRAM_CEILING_EXCEEDED:{round(used_mb, 2)}>{self._max_absolute_vram_mb}"
        else:
            return evaluate_health_predicate(
                None,
                eff_ram,
                0,
                force_taint_reason="GPU_VRAM_BASELINE_MISSING",
                checked_ns=ts_ns,
                max_vram_delta_mb=self._max_vram_delta_mb,
                min_ram_avail_mb=self._min_ram_avail_mb,
            )

        res = evaluate_health_predicate(
            delta_mb,
            eff_ram,
            0,
            force_taint_reason=force_reason,
            checked_ns=ts_ns,
            max_vram_delta_mb=self._max_vram_delta_mb,
            min_ram_avail_mb=self._min_ram_avail_mb,
        )
        if consume and res.clean and matched_key is not None:
            with self._lock:
                self._baselines.pop(matched_key, None)
                latest = self._latest_baseline.get(str(slot_key))
                if latest is not None and (str(slot_key), latest[0]) == matched_key:
                    self._latest_baseline.pop(str(slot_key), None)
        return res


def _parse_optional_nonneg_float(raw: Optional[str], default: float) -> float:
    text = str(raw or "").strip()
    if not text:
        return default
    try:
        val = float(text)
    except ValueError:
        return default
    if not math.isfinite(val) or val < 0.0:
        return default
    return val


def create_default_health_provider(config: object = None) -> NeutralHealthProvider:
    """Return NeutralHealthProvider by default, or AutoGpuHealthProvider when CONV_MESH_GPU_PROBE is enabled."""
    mode = os.environ.get("CONV_MESH_GPU_PROBE", "").strip().lower()
    if mode in ("auto", "nvidia", "nvidia-smi", "amd", "amd-smi", "rocm", "rocm-smi"):
        max_delta = _parse_optional_nonneg_float(os.environ.get("CONV_MESH_GPU_MAX_VRAM_DELTA_MB"), 64.0)
        max_abs = _parse_optional_nonneg_float(os.environ.get("CONV_MESH_GPU_MAX_VRAM_MB"), 0.0)
        return AutoGpuHealthProvider(
            config=config,
            gpu_backend=mode,
            max_vram_delta_mb=max_delta,
            max_absolute_vram_mb=max_abs,
        )
    return NeutralHealthProvider(config=config)
