"""Cross-platform neutral OS health probes, node IDs, and zombie-safe PID liveness."""

from __future__ import annotations

import ctypes
import datetime
import importlib
import json
import math
import os
import platform
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Tuple

from conv_mesh.protocols import HealthCheckResult, HealthProvider

_NODE_SANITIZE_RE = re.compile(r"[^a-z0-9_-]+")
_PROVIDER_SPEC_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")
_DRM_CARD_RE = re.compile(r"^card\d+$")
_KERNEL32_LOCK = None
_KERNEL32_MOD: Any = None
_PDH_LOCK = threading.Lock()
_PDH_MOD: Any = None
_HW_PROFILE_LOCK = threading.Lock()
_HW_PROFILE_CACHE: Optional[Tuple[float, "HostHardwareProfile"]] = None
_HW_PROFILE_CACHE_TTL_SEC = 60.0
_LAST_PROBE_DIAG: str = ""

_VIRTUAL_GPU_TOKENS: Tuple[str, ...] = (
    "microsoft basic display",
    "microsoft remote display",
    "basic render",
    "hyper-v video",
    "vmware svga",
    "virtualbox",
    "citrix indirect",
    "parsec virtual",
    "iddsample",
    "meta virtual monitor",
)


@dataclass(slots=True)
class NodeHealthSnapshot:
    node_id: str
    ram_available_mb: Optional[float]
    vram_delta_mb: float
    isolation_violations: int
    checked_ns: int
    ram_total_mb: Optional[float] = None
    hardware: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def _bucket_gb(mb_val: Optional[float]) -> str:
    if mb_val is None or isinstance(mb_val, bool):
        return "unknown"
    try:
        gb = float(mb_val) / 1024.0
    except (TypeError, ValueError):
        return "unknown"
    if not math.isfinite(gb) or gb <= 0.0:
        return "0GB"
    for bound in (4, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 512):
        if gb <= float(bound) * 1.05:
            return f"{bound}GB"
    return "512GB+"


@dataclass(slots=True)
class HostHardwareProfile:
    node_id: str
    os_family: str
    arch: str
    cpu_name: str
    cpu_cores: int
    ram_total_mb: Optional[float] = None
    ram_available_mb: Optional[float] = None
    gpu_present: bool = False
    gpu_vendor: str = ""
    gpu_name: str = ""
    gpu_vram_total_mb: Optional[float] = None
    gpu_count: int = 0
    gpu_probe_tool: str = ""
    gpu_detection_source: str = "none"
    detected_at_utc: str = ""
    detected_ns: int = 0
    schema_version: int = 1
    gpus: Tuple[Dict[str, Any], ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": int(self.schema_version),
            "node_id": self.node_id,
            "os_family": self.os_family,
            "arch": self.arch,
            "cpu_name": self.cpu_name,
            "cpu_cores": int(self.cpu_cores),
            "ram_total_mb": self.ram_total_mb,
            "ram_available_mb": self.ram_available_mb,
            "gpu_present": bool(self.gpu_present),
            "gpu_vendor": self.gpu_vendor,
            "gpu_name": self.gpu_name,
            "gpu_vram_total_mb": self.gpu_vram_total_mb,
            "gpu_count": int(self.gpu_count),
            "gpu_probe_tool": self.gpu_probe_tool,
            "gpu_detection_source": self.gpu_detection_source,
            "gpus": [dict(g) for g in self.gpus],
            "detected_at_utc": self.detected_at_utc,
            "detected_ns": int(self.detected_ns),
        }

    def to_node_payload(
        self,
        *,
        vram_delta_mb: float = 0.0,
        isolation_violations: int = 0,
        now_ns: Optional[int] = None,
    ) -> Dict[str, Any]:
        ts_ns = int(now_ns if now_ns is not None else self.detected_ns)
        return {
            "node_id": self.node_id,
            "os_family": self.os_family,
            "arch": self.arch,
            "ram_total_mb": self.ram_total_mb,
            "ram_available_mb": self.ram_available_mb,
            "vram_delta_mb": float(vram_delta_mb),
            "isolation_violations": int(isolation_violations),
            "checked_ns": ts_ns,
            "hardware": self.to_dict(),
        }

    def to_redacted_summary(self, redact_mode: str = "strict") -> Dict[str, Any]:
        mode = str(redact_mode or "strict").strip().lower()
        base: Dict[str, Any] = {
            "os_family": self.os_family,
            "arch": self.arch,
            "cpu_cores": int(self.cpu_cores),
            "ram_gb_bucket": _bucket_gb(self.ram_total_mb),
            "gpu_present": bool(self.gpu_present),
            "gpu_vendor": self.gpu_vendor or "none",
            "gpu_count": int(self.gpu_count),
            "vram_gb_bucket": _bucket_gb(self.gpu_vram_total_mb) if self.gpu_present else "0GB",
            "gpu_probe_tool": self.gpu_probe_tool or "none",
            "gpu_detection_source": self.gpu_detection_source or "none",
        }
        if mode == "none":
            base["cpu_name"] = self.cpu_name
            base["gpu_name"] = self.gpu_name
            base["ram_total_mb"] = self.ram_total_mb
            base["gpu_vram_total_mb"] = self.gpu_vram_total_mb
        return base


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
    phys_id = os.environ.get("CONV_MESH_PHYSICAL_HOST_NODE_ID", "").strip().lower()
    if phys_id:
        return _sanitize_node_id(phys_id, "local")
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


def detect_shared_physical_host_warning(node_id: Optional[str] = None) -> str:
    """Warn when Windows and WSL2 use split node prefixes on one physical GPU host."""
    if os.environ.get("CONV_MESH_PHYSICAL_HOST_NODE_ID", "").strip():
        return ""
    eff_node = _sanitize_node_id(node_id, "local") if node_id else get_local_node_id()
    if eff_node.startswith("wsl-") or (_is_wsl_linux() and not os.environ.get("CONV_MESH_NODE_ID", "").strip()):
        host_part = eff_node[4:] if eff_node.startswith("wsl-") else eff_node
        return (
            f"Shared physical host warning: WSL2 node '{eff_node}' uses a separate slot namespace from "
            f"Windows 'win-{host_part}'; set CONV_MESH_PHYSICAL_HOST_NODE_ID to unify GPU/RAM locks."
        )
    if sys.platform == "win32" and eff_node.startswith("win-") and bool(shutil.which("wsl")):
        host_part = eff_node[4:]
        return (
            f"Shared physical host warning: Windows node '{eff_node}' and WSL2 'wsl-{host_part}' use "
            "separate slot namespaces on the same physical GPU; set CONV_MESH_PHYSICAL_HOST_NODE_ID to unify locks."
        )
    return ""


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


def _sample_os_ram_total_mb() -> Optional[float]:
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
                mb = float(stat.ullTotalPhys) / (1024.0 * 1024.0)
                return round(mb, 2) if math.isfinite(mb) and mb > 0.0 else None
        except Exception:
            return None
        return None

    if sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["sysctl", "-n", "hw.memsize"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2.0,
                check=False,
            )
            if proc.returncode == 0:
                total_bytes = float((proc.stdout or "").strip())
                mb = total_bytes / (1024.0 * 1024.0)
                return round(mb, 2) if math.isfinite(mb) and mb > 0.0 else None
        except (OSError, subprocess.SubprocessError, ValueError):
            return None
        return None

    meminfo = Path("/proc/meminfo")
    try:
        if meminfo.is_file():
            for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("MemTotal:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        mb = float(parts[1]) / 1024.0
                        return round(mb, 2) if math.isfinite(mb) and mb > 0.0 else None
    except Exception:
        pass
    return None


def _sanitize_hw_label(raw: Any, max_len: int = 80) -> str:
    txt = " ".join(str(raw or "").split())
    cleaned = "".join(ch for ch in txt if 0x20 <= ord(ch) <= 0x7E).strip()
    return cleaned[:max_len]


_NVIDIA_VENDOR_TOKENS = frozenset({"nvidia", "geforce", "rtx", "gtx", "quadro", "tesla", "h100", "h200", "a100", "l40"})
_AMD_VENDOR_TOKENS = frozenset({"amd", "radeon", "instinct", "firepro", "rx"})
_INTEL_VENDOR_TOKENS = frozenset({"intel", "arc", "iris"})
_APPLE_VENDOR_TOKENS = frozenset({"apple"})


def _infer_gpu_vendor(name: str) -> str:
    low = str(name or "").strip().lower()
    if not low:
        return ""
    tokens = set(re.findall(r"[a-z0-9]+", low))
    if (tokens & _NVIDIA_VENDOR_TOKENS) or re.search(r"\b(?:rtx|gtx)\d+\b", low):
        return "nvidia"
    if tokens & _AMD_VENDOR_TOKENS:
        return "amd"
    if (tokens & _INTEL_VENDOR_TOKENS) or re.search(r"\b(?:uhd|hd)\s+graphics\b", low):
        return "intel"
    if tokens & _APPLE_VENDOR_TOKENS:
        return "apple"
    return "unknown"


def _is_virtual_display_adapter(name: str) -> bool:
    low = str(name or "").strip().lower()
    if not low:
        return True
    return any(tok in low for tok in _VIRTUAL_GPU_TOKENS)


def _detect_cpu_name() -> str:
    if sys.platform == "win32":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                clean = _sanitize_hw_label(val)
                if clean:
                    return clean
        except Exception:
            pass
    elif sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["sysctl", "-n", "machdep.cpu.brand_string"],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=2.0,
                check=False,
            )
            if proc.returncode == 0:
                clean = _sanitize_hw_label(proc.stdout)
                if clean:
                    return clean
        except (OSError, subprocess.SubprocessError):
            pass
    else:
        cpuinfo = Path("/proc/cpuinfo")
        try:
            if cpuinfo.is_file():
                for raw_line in cpuinfo.read_text(encoding="utf-8", errors="ignore").splitlines():
                    if ":" not in raw_line:
                        continue
                    key_s, val_s = raw_line.split(":", 1)
                    if key_s.strip().lower() in ("model name", "model", "hardware"):
                        clean = _sanitize_hw_label(val_s)
                        if clean:
                            return clean
        except OSError:
            pass
    fallback = _sanitize_hw_label(platform.processor() or platform.machine() or "unknown")
    return fallback or "unknown"


def _detect_win32_gpus_from_registry() -> List[Dict[str, Any]]:
    if sys.platform != "win32":
        return []
    gpus: List[Dict[str, Any]] = []
    display_cls = r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}"
    try:
        import winreg

        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, display_cls) as root:
            idx = 0
            while idx < 64:
                try:
                    sub = winreg.EnumKey(root, idx)
                    idx += 1
                except OSError:
                    break
                if not sub.isdigit():
                    continue
                try:
                    with winreg.OpenKey(root, sub) as sk:
                        try:
                            desc_raw, _ = winreg.QueryValueEx(sk, "DriverDesc")
                        except OSError:
                            continue
                        name = _sanitize_hw_label(desc_raw)
                        if _is_virtual_display_adapter(name):
                            continue
                        vram_bytes = 0
                        for key_name in (
                            "HardwareInformation.qwMemorySize",
                            "HardwareInformation.MemorySize",
                        ):
                            try:
                                val, _ = winreg.QueryValueEx(sk, key_name)
                                if isinstance(val, int) and val > 0:
                                    vram_bytes = int(val)
                                    break
                                if isinstance(val, (bytes, bytearray)) and len(val) in (4, 8):
                                    fmt = "<Q" if len(val) == 8 else "<I"
                                    cand_b = int(struct.unpack(fmt, val)[0])
                                    if cand_b > 0:
                                        vram_bytes = cand_b
                                        break
                            except OSError:
                                pass
                        vram_mb = round(float(vram_bytes) / (1024.0 * 1024.0), 2) if vram_bytes > 0 else 0.0
                        gpus.append(
                            {
                                "name": name,
                                "vendor": _infer_gpu_vendor(name),
                                "vram_total_mb": vram_mb,
                                "source": "winreg_display_class",
                            }
                        )
                except OSError:
                    continue
    except Exception:
        return []
    gpus.sort(key=lambda g: (float(g.get("vram_total_mb") or 0.0), g.get("vendor") in ("nvidia", "amd")), reverse=True)
    return gpus


def _detect_linux_sysfs_gpus() -> List[Dict[str, Any]]:
    if not sys.platform.startswith("linux"):
        return []
    drm_root = Path("/sys/class/drm")
    if not drm_root.is_dir():
        return []
    vendor_map = {"0x10de": "nvidia", "0x1002": "amd", "0x8086": "intel"}
    gpus: List[Dict[str, Any]] = []
    try:
        for card_dir in sorted(drm_root.glob("card[0-9]*")):
            if "-" in card_dir.name:
                continue
            dev_dir = card_dir / "device"
            if not dev_dir.is_dir():
                continue
            vendor_hex = ""
            vendor_p = dev_dir / "vendor"
            if vendor_p.is_file():
                try:
                    vendor_hex = vendor_p.read_text(encoding="utf-8", errors="ignore").strip().lower()
                except OSError:
                    pass
            vendor = vendor_map.get(vendor_hex, "")
            vram_mb = 0.0
            vram_p = dev_dir / "mem_info_vram_total"
            if vram_p.is_file():
                try:
                    vb = int(vram_p.read_text(encoding="utf-8", errors="ignore").strip())
                    if vb > 0:
                        vram_mb = round(float(vb) / (1024.0 * 1024.0), 2)
                except (OSError, ValueError):
                    pass
            prod_name = ""
            for cand_f in ("product_name", "label"):
                fp = dev_dir / cand_f
                if fp.is_file():
                    try:
                        prod_name = _sanitize_hw_label(fp.read_text(encoding="utf-8", errors="ignore"))
                        if prod_name:
                            break
                    except OSError:
                        pass
            if not prod_name and vendor:
                prod_name = f"{vendor.upper()} GPU ({card_dir.name})"
            if not prod_name:
                continue
            gpus.append(
                {
                    "name": prod_name,
                    "vendor": vendor or _infer_gpu_vendor(prod_name),
                    "vram_total_mb": vram_mb,
                    "source": "linux_sysfs_drm",
                }
            )
    except OSError:
        return []
    gpus.sort(key=lambda g: float(g.get("vram_total_mb") or 0.0), reverse=True)
    return gpus


def _parse_macos_vram_str_to_mb(raw: Any) -> float:
    txt = str(raw or "").strip().upper()
    if not txt:
        return 0.0
    m = re.search(r"([0-9]+(?:\.[0-9]+)?)\s*(GB|MB|TB)", txt)
    if not m:
        return 0.0
    val = float(m.group(1))
    unit = m.group(2)
    if not math.isfinite(val) or val <= 0.0:
        return 0.0
    if unit == "TB":
        return round(val * 1024.0 * 1024.0, 2)
    if unit == "GB":
        return round(val * 1024.0, 2)
    return round(val, 2)


def _detect_macos_gpus(*, ram_total_mb: Optional[float] = None) -> List[Dict[str, Any]]:
    if sys.platform != "darwin":
        return []
    try:
        proc = subprocess.run(
            ["system_profiler", "SPDisplaysDataType", "-json"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=2.5,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return []
        doc = json.loads(proc.stdout)
    except Exception:
        return []
    items = doc.get("SPDisplaysDataType") if isinstance(doc, dict) else None
    if not isinstance(items, list):
        return []
    gpus: List[Dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = _sanitize_hw_label(item.get("sppci_model") or item.get("_name") or "")
        if not name or _is_virtual_display_adapter(name):
            continue
        vendor = _infer_gpu_vendor(str(item.get("spdisplays_vendor") or name))
        vram_mb = _parse_macos_vram_str_to_mb(
            item.get("spdisplays_vram") or item.get("spdisplays_vram_shared") or ""
        )
        if vram_mb <= 0.0 and vendor == "apple" and ram_total_mb is not None and ram_total_mb > 0.0:
            vram_mb = round(float(ram_total_mb), 2)
        gpus.append(
            {
                "name": name,
                "vendor": vendor,
                "vram_total_mb": vram_mb,
                "source": "macos_system_profiler",
            }
        )
    gpus.sort(key=lambda g: float(g.get("vram_total_mb") or 0.0), reverse=True)
    return gpus


def _extract_amd_card_name(card: Mapping[str, Any]) -> str:
    preferred_keys = ("market_name", "card series", "product name")
    secondary_keys = ("card model", "device name", "gpu_name")
    sub_dicts: List[Mapping[str, Any]] = [card]
    for v in card.values():
        if isinstance(v, Mapping):
            sub_dicts.append(v)
    for key_group in (preferred_keys, secondary_keys):
        for sub in sub_dicts:
            for k, v in sub.items():
                kl = str(k).strip().lower()
                if any(tok in kl for tok in key_group):
                    cand = _sanitize_hw_label(v)
                    if cand:
                        return cand
    return ""


def _extract_amd_card_objs(doc: Any) -> List[Dict[str, Any]]:
    if isinstance(doc, list):
        return [item for item in doc if isinstance(item, dict)]
    if not isinstance(doc, dict):
        return []
    if isinstance(doc.get("gpu_data"), list):
        return [item for item in doc["gpu_data"] if isinstance(item, dict)]
    low_keys = {str(k).strip().lower() for k in doc.keys()}
    single_card_markers = (
        "asic",
        "vram",
        "card series",
        "market_name",
        "product name",
        "vram_total",
        "vram_size",
        "vram total memory (b)",
    )
    if any(m in low_keys for m in single_card_markers) or any("vram" in k for k in low_keys):
        return [doc]
    return [v for v in doc.values() if isinstance(v, dict)]


def _detect_cli_gpu_inventory(*, timeout_sec: float = 2.0) -> Tuple[List[Dict[str, Any]], str]:
    run_kw: Dict[str, Any] = {
        "stdin": subprocess.DEVNULL,
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": max(0.3, min(5.0, float(timeout_sec))),
        "check": False,
    }
    if sys.platform == "win32":
        run_kw["creationflags"] = _CREATE_NO_WINDOW

    nv_exe = shutil.which("nvidia-smi")
    if nv_exe:
        try:
            proc = subprocess.run(
                [nv_exe, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                **run_kw,
            )
            if proc.returncode == 0 and proc.stdout:
                found: List[Dict[str, Any]] = []
                for raw_line in proc.stdout.splitlines():
                    parts = [p.strip() for p in raw_line.split(",")]
                    if len(parts) < 2:
                        continue
                    g_name = _sanitize_hw_label(parts[0])
                    try:
                        cap_mb = float(parts[1])
                    except ValueError:
                        cap_mb = 0.0
                    if g_name and math.isfinite(cap_mb) and cap_mb >= 0.0:
                        found.append(
                            {
                                "name": g_name,
                                "vendor": _infer_gpu_vendor(g_name) or "nvidia",
                                "vram_total_mb": round(cap_mb, 2),
                                "source": "nvidia-smi",
                            }
                        )
                if found:
                    found.sort(key=lambda g: float(g.get("vram_total_mb") or 0.0), reverse=True)
                    return found, "nvidia-smi"
        except (OSError, subprocess.SubprocessError):
            pass

    amd_specs = (
        ("amd-smi", (["static", "--asic", "--vram", "--json"], ["static", "--asic", "--json"])),
        ("rocm-smi", (["--showproductname", "--showmeminfo", "vram", "--json"],)),
    )
    for tool_name, cmd_variants in amd_specs:
        exe = shutil.which(tool_name)
        if not exe:
            continue
        for cmd_args in cmd_variants:
            try:
                proc = subprocess.run([exe, *cmd_args], **run_kw)
            except (OSError, subprocess.SubprocessError):
                continue
            if proc.returncode != 0 or not proc.stdout:
                continue
            try:
                doc = json.loads(proc.stdout)
            except (ValueError, TypeError):
                continue
            card_objs = _extract_amd_card_objs(doc)
            found_amd: List[Dict[str, Any]] = []
            for card in card_objs:
                g_name = _extract_amd_card_name(card)
                parsed_card = parse_amd_rocm_vram_json(json.dumps(card, allow_nan=False))
                card_mb = float(parsed_card.get("total_mb") or 0.0) if isinstance(parsed_card, dict) else 0.0
                if card_mb <= 0.0:
                    card_mb = _extract_amd_static_total_vram_mb(card)
                if card_mb > 0.0 or g_name:
                    vendor = (_infer_gpu_vendor(g_name) if g_name else "") or "amd"
                    found_amd.append(
                        {
                            "name": g_name or "AMD GPU",
                            "vendor": vendor,
                            "vram_total_mb": round(card_mb, 2),
                            "source": tool_name,
                        }
                    )
            if found_amd:
                found_amd.sort(key=lambda g: float(g.get("vram_total_mb") or 0.0), reverse=True)
                return found_amd, tool_name
    return [], ""


def _sample_win32_pdh_vram_mb(*, total_vram_mb: Optional[float] = None) -> Optional[Dict[str, Any]]:
    """Sample live Windows dedicated GPU VRAM usage via pure-stdlib pdh.dll ctypes."""
    global _PDH_MOD, _LAST_PROBE_DIAG
    if sys.platform != "win32":
        return None
    try:
        from ctypes import wintypes

        pdh_fmt_double = 0x00000200
        pdh_cstatus_valid = 0x00000000
        pdh_cstatus_new = 0x00000001
        pdh_more_data = 0x800007D2

        class _PdhUnion(ctypes.Union):
            _fields_ = [
                ("longValue", ctypes.c_long),
                ("doubleValue", ctypes.c_double),
                ("largeValue", ctypes.c_int64),
            ]

        class _PdhCounterVal(ctypes.Structure):
            _fields_ = [("CStatus", wintypes.DWORD), ("u", _PdhUnion)]

        class _PdhCounterItemW(ctypes.Structure):
            _fields_ = [("szName", wintypes.LPCWSTR), ("FmtValue", _PdhCounterVal)]

        with _PDH_LOCK:
            if _PDH_MOD is None:
                pdh = ctypes.WinDLL("pdh.dll")
                pdh.PdhOpenQueryW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p, ctypes.POINTER(wintypes.HANDLE)]
                pdh.PdhOpenQueryW.restype = wintypes.DWORD
                pdh.PdhAddEnglishCounterW.argtypes = [
                    wintypes.HANDLE,
                    wintypes.LPCWSTR,
                    ctypes.c_void_p,
                    ctypes.POINTER(wintypes.HANDLE),
                ]
                pdh.PdhAddEnglishCounterW.restype = wintypes.DWORD
                pdh.PdhCollectQueryData.argtypes = [wintypes.HANDLE]
                pdh.PdhCollectQueryData.restype = wintypes.DWORD
                pdh.PdhGetFormattedCounterArrayW.argtypes = [
                    wintypes.HANDLE,
                    wintypes.DWORD,
                    ctypes.POINTER(wintypes.DWORD),
                    ctypes.POINTER(wintypes.DWORD),
                    ctypes.c_void_p,
                ]
                pdh.PdhGetFormattedCounterArrayW.restype = wintypes.DWORD
                pdh.PdhCloseQuery.argtypes = [wintypes.HANDLE]
                pdh.PdhCloseQuery.restype = wintypes.DWORD
                _PDH_MOD = pdh
            pdh = _PDH_MOD

        hq = wintypes.HANDLE()
        hc = wintypes.HANDLE()
        if int(pdh.PdhOpenQueryW(None, None, ctypes.byref(hq))) != 0:
            return None
        try:
            rc_add = int(
                pdh.PdhAddEnglishCounterW(
                    hq,
                    r"\GPU Adapter Memory(*)\Dedicated Usage",
                    None,
                    ctypes.byref(hc),
                )
            )
            if rc_add != 0:
                return None
            if int(pdh.PdhCollectQueryData(hq)) != 0:
                return None
            buf_sz = wintypes.DWORD(0)
            item_cnt = wintypes.DWORD(0)
            rc_sz = int(
                pdh.PdhGetFormattedCounterArrayW(
                    hc,
                    pdh_fmt_double,
                    ctypes.byref(buf_sz),
                    ctypes.byref(item_cnt),
                    None,
                )
            )
            if rc_sz != pdh_more_data or buf_sz.value <= 0 or item_cnt.value <= 0:
                return None
            buf = ctypes.create_string_buffer(buf_sz.value)
            rc_read = int(
                pdh.PdhGetFormattedCounterArrayW(
                    hc,
                    pdh_fmt_double,
                    ctypes.byref(buf_sz),
                    ctypes.byref(item_cnt),
                    buf,
                )
            )
            if rc_read != 0:
                return None
            arr_type = _PdhCounterItemW * item_cnt.value
            arr = ctypes.cast(buf, ctypes.POINTER(arr_type)).contents
            used_sum_mb = 0.0
            valid_adapters = 0
            for idx in range(item_cnt.value):
                item = arr[idx]
                if int(item.FmtValue.CStatus) not in (pdh_cstatus_valid, pdh_cstatus_new):
                    continue
                raw_bytes = float(item.FmtValue.u.doubleValue)
                if math.isfinite(raw_bytes) and raw_bytes >= 0.0:
                    used_sum_mb += raw_bytes / (1024.0 * 1024.0)
                    valid_adapters += 1
            if valid_adapters == 0:
                return None
        finally:
            pdh.PdhCloseQuery(hq)

        cap_mb = 0.0
        if total_vram_mb is not None and not isinstance(total_vram_mb, bool):
            try:
                cand_cap = float(total_vram_mb)
                if math.isfinite(cand_cap) and cand_cap > 0.0:
                    cap_mb = cand_cap
            except (TypeError, ValueError):
                pass
        if cap_mb <= 0.0:
            reg_gpus = _detect_win32_gpus_from_registry()
            cap_mb = sum(float(g.get("vram_total_mb") or 0.0) for g in reg_gpus)
        return {
            "backend": "windows-pdh",
            "used_mb": round(used_sum_mb, 2),
            "total_mb": round(cap_mb, 2),
            "free_mb": round(max(0.0, cap_mb - used_sum_mb), 2) if cap_mb > 0.0 else 0.0,
            "gpu_count": float(valid_adapters),
        }
    except Exception as exc:
        _LAST_PROBE_DIAG = f"win32_pdh:{type(exc).__name__}"
        return None


def detect_host_hardware_profile(
    *,
    node_id: Optional[str] = None,
    config: object = None,
    now_ns: Optional[int] = None,
    use_cache: bool = True,
) -> HostHardwareProfile:
    """Detect local host CPU, RAM, GPU, and live GPU probe capability using pure stdlib."""
    global _HW_PROFILE_CACHE
    eff_node = _sanitize_node_id(node_id, "local") if node_id else get_local_node_id(config)
    now_mono = time.monotonic()
    if use_cache:
        with _HW_PROFILE_LOCK:
            cached = _HW_PROFILE_CACHE
            if cached is not None and (now_mono - cached[0]) < _HW_PROFILE_CACHE_TTL_SEC:
                base = cached[1]
                if base.node_id == eff_node:
                    ts_ns = int(now_ns if now_ns is not None else time.time_ns())
                    return HostHardwareProfile(
                        node_id=base.node_id,
                        os_family=base.os_family,
                        arch=base.arch,
                        cpu_name=base.cpu_name,
                        cpu_cores=base.cpu_cores,
                        ram_total_mb=base.ram_total_mb,
                        ram_available_mb=_sample_os_ram_available_mb(),
                        gpu_present=base.gpu_present,
                        gpu_vendor=base.gpu_vendor,
                        gpu_name=base.gpu_name,
                        gpu_vram_total_mb=base.gpu_vram_total_mb,
                        gpu_count=base.gpu_count,
                        gpu_probe_tool=base.gpu_probe_tool,
                        gpu_detection_source=base.gpu_detection_source,
                        detected_at_utc=base.detected_at_utc,
                        detected_ns=ts_ns,
                        schema_version=base.schema_version,
                        gpus=base.gpus,
                    )

    ts_ns = int(now_ns if now_ns is not None else time.time_ns())
    os_family = (
        "windows"
        if sys.platform == "win32"
        else ("darwin" if sys.platform == "darwin" else ("wsl" if _is_wsl_linux() else "linux"))
    )
    arch = _sanitize_hw_label(platform.machine() or "unknown", max_len=32) or "unknown"
    cpu_name = _detect_cpu_name()
    cpu_cores = int(os.cpu_count() or 1)
    ram_total_mb = _sample_os_ram_total_mb()
    ram_avail_mb = _sample_os_ram_available_mb()

    cli_gpus, cli_tool = _detect_cli_gpu_inventory()
    gpus: List[Dict[str, Any]] = list(cli_gpus)
    det_source = cli_tool if gpus else "none"
    if not gpus:
        if sys.platform == "win32":
            gpus = _detect_win32_gpus_from_registry()
            if gpus:
                det_source = "winreg_display_class"
        elif sys.platform == "darwin":
            gpus = _detect_macos_gpus(ram_total_mb=ram_total_mb)
            if gpus:
                det_source = "macos_system_profiler"
        else:
            gpus = _detect_linux_sysfs_gpus()
            if gpus:
                det_source = "linux_sysfs_drm"

    probe_tool = cli_tool or detect_gpu_probe_tool(include_os_native=False)
    if not probe_tool and sys.platform == "win32" and gpus:
        probe_tool = "windows-pdh"
    elif not probe_tool and sys.platform.startswith("linux") and gpus and _sample_linux_drm_vram_mb() is not None:
        probe_tool = "linux-drm"

    primary_gpu = gpus[0] if gpus else None
    gpu_present = primary_gpu is not None
    gpu_name = str(primary_gpu.get("name") or "") if primary_gpu else ""
    gpu_vendor = str(primary_gpu.get("vendor") or "") if primary_gpu else ""
    gpu_vram_mb = (
        round(float(primary_gpu.get("vram_total_mb") or 0.0), 2)
        if (primary_gpu and float(primary_gpu.get("vram_total_mb") or 0.0) > 0.0)
        else None
    )
    utc_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    prof = HostHardwareProfile(
        node_id=eff_node,
        os_family=os_family,
        arch=arch,
        cpu_name=cpu_name,
        cpu_cores=cpu_cores,
        ram_total_mb=ram_total_mb,
        ram_available_mb=ram_avail_mb,
        gpu_present=gpu_present,
        gpu_vendor=gpu_vendor,
        gpu_name=gpu_name,
        gpu_vram_total_mb=gpu_vram_mb,
        gpu_count=len(gpus),
        gpu_probe_tool=probe_tool,
        gpu_detection_source=det_source,
        detected_at_utc=utc_str,
        detected_ns=ts_ns,
        gpus=tuple(gpus[:8]),
    )
    if use_cache:
        with _HW_PROFILE_LOCK:
            _HW_PROFILE_CACHE = (now_mono, prof)
    return prof


def resolve_hardware_profile_path(db_path: Path) -> Path:
    """Return the untracked machine-local hardware profile path beside mesh.db."""
    return Path(db_path).expanduser().resolve().parent / "hardware_profile.json"


def _is_reparse_point_local(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        return True
    try:
        st = os.lstat(path)
        attrs = getattr(st, "st_file_attributes", 0)
        if attrs & 0x400:
            return True
    except OSError:
        pass
    return False


def _validate_hardware_profile_path(raw_path: Path) -> Tuple[Path, Path]:
    expanded = Path(raw_path).expanduser()
    if _is_reparse_point_local(expanded):
        raise ValueError(f"Refusing symlink or reparse target for hardware profile: {expanded}")
    parent_raw = expanded.parent
    if _is_reparse_point_local(parent_raw):
        raise ValueError(f"Refusing symlink or reparse parent for hardware profile: {parent_raw}")
    parent_res = parent_raw.resolve()
    dest = parent_res / expanded.name
    if _is_reparse_point_local(dest) or not dest.is_relative_to(parent_res) or dest.parent != parent_res:
        raise ValueError(f"Hardware profile path escaped parent directory: {dest}")
    return parent_res, dest


def save_hardware_profile(profile: HostHardwareProfile, path: Path) -> Path:
    """Atomically write machine-local hardware_profile.json outside Git tracking."""
    parent_res, dest = _validate_hardware_profile_path(path)
    parent_res.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp")
    raw = (json.dumps(profile.to_dict(), indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n").encode(
        "utf-8"
    )
    try:
        with open(tmp, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, dest)
    except Exception:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise
    return dest


def load_hardware_profile(path: Path) -> Optional[Dict[str, Any]]:
    """Read machine-local hardware_profile.json safely without raising."""
    try:
        _parent_res, fp = _validate_hardware_profile_path(path)
    except (OSError, ValueError):
        return None
    if not fp.is_file():
        return None
    try:
        doc = json.loads(fp.read_text(encoding="utf-8", errors="ignore"))
        return doc if isinstance(doc, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def sync_node_hardware_to_mesh(
    repo_root: Path,
    *,
    config: object = None,
    db_path: Optional[Path] = None,
    backend: object = None,
    data_dir: Optional[Path] = None,
    profile: Optional[HostHardwareProfile] = None,
    ttl_sec: float = 86400.0,
    persist_file: bool = True,
    register_db: bool = True,
    now_ns: Optional[int] = None,
) -> Dict[str, Any]:
    """Detect local hardware, persist untracked hardware_profile.json, and register into mesh_nodes."""
    from conv_mesh.config import load_config
    from conv_mesh.paths import resolve_db_path

    root = Path(repo_root).expanduser().resolve()
    eff_cfg = config if config is not None else load_config(root, data_dir=data_dir)
    eff_db = (
        Path(db_path).expanduser().resolve()
        if db_path is not None
        else resolve_db_path(root, config=eff_cfg, ensure_exclude=True)
    )
    eff_now_ns = int(now_ns if now_ns is not None else time.time_ns())
    eff_profile = (
        profile
        if profile is not None
        else detect_host_hardware_profile(config=eff_cfg, now_ns=eff_now_ns, use_cache=True)
    )
    profile_path = resolve_hardware_profile_path(eff_db)
    file_written = False
    if persist_file:
        try:
            save_hardware_profile(eff_profile, profile_path)
            file_written = True
        except (OSError, ValueError):
            file_written = False

    db_registered = False
    if register_db:
        try:
            eff_backend = backend
            if eff_backend is None:
                from conv_mesh.backend import create_mesh_backend

                eff_prefix = str(getattr(eff_cfg, "table_prefix", "mesh_") or "mesh_").strip() or "mesh_"
                eff_backend = create_mesh_backend(
                    db_path=eff_db,
                    project_root=root,
                    config=eff_cfg,
                    default_node_id=eff_profile.node_id,
                    table_prefix=eff_prefix,
                )
            reg_fn = getattr(eff_backend, "register_node_health", None)
            if callable(reg_fn):
                res = reg_fn(
                    eff_profile.node_id,
                    eff_profile.to_node_payload(now_ns=eff_now_ns),
                    ttl_sec=max(5.0, float(ttl_sec)),
                    now_ns=eff_now_ns,
                )
                db_registered = bool(isinstance(res, dict) and res.get("ok"))
        except Exception:
            db_registered = False

    return {
        "ok": True,
        "node_id": eff_profile.node_id,
        "profile_path": str(profile_path).replace("\\", "/"),
        "profile_written": file_written,
        "db_registered": db_registered,
        "hardware": eff_profile.to_dict(),
    }


def capture_node_health_snapshot(
    *,
    node_id: Optional[str] = None,
    config: object = None,
    now_ns: Optional[int] = None,
    include_hardware: bool = False,
) -> NodeHealthSnapshot:
    eff_node = _sanitize_node_id(node_id, "local") if node_id else get_local_node_id(config)
    ts_ns = int(now_ns if now_ns is not None else time.time_ns())
    if include_hardware:
        hw = detect_host_hardware_profile(node_id=eff_node, config=config, now_ns=ts_ns, use_cache=True)
        return NodeHealthSnapshot(
            node_id=eff_node,
            ram_available_mb=hw.ram_available_mb,
            vram_delta_mb=0.0,
            isolation_violations=0,
            checked_ns=ts_ns,
            ram_total_mb=hw.ram_total_mb,
            hardware=hw.to_dict(),
        )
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


def _sample_linux_drm_vram_mb(drm_root: Path = Path("/sys/class/drm")) -> Optional[Dict[str, Any]]:
    """Sample Linux DRM GPU VRAM usage from /sys/class/drm/card*/device/mem_info_vram_*."""
    try:
        if not drm_root.is_dir():
            return None
        used_sum = 0.0
        total_sum = 0.0
        matched = 0
        for card_dir in sorted(drm_root.iterdir(), key=lambda p: p.name):
            if not _DRM_CARD_RE.match(card_dir.name):
                continue
            dev_dir = card_dir / "device"
            used_p = dev_dir / "mem_info_vram_used"
            if not used_p.is_file():
                continue
            try:
                used_b = int(used_p.read_text(encoding="utf-8", errors="ignore").strip())
            except (OSError, ValueError):
                continue
            if used_b < 0:
                continue
            used_mb = float(used_b) / (1024.0 * 1024.0)
            if not math.isfinite(used_mb):
                continue
            used_sum += used_mb
            total_p = dev_dir / "mem_info_vram_total"
            if total_p.is_file():
                try:
                    tot_b = int(total_p.read_text(encoding="utf-8", errors="ignore").strip())
                    if tot_b > 0:
                        tot_mb = float(tot_b) / (1024.0 * 1024.0)
                        if math.isfinite(tot_mb):
                            total_sum += tot_mb
                except (OSError, ValueError):
                    pass
            matched += 1
        if matched == 0:
            return None
        return {
            "backend": "linux-drm",
            "used_mb": round(used_sum, 2),
            "total_mb": round(total_sum, 2) if total_sum > 0.0 else None,
            "free_mb": round(max(0.0, total_sum - used_sum), 2) if total_sum > 0.0 else 0.0,
            "gpu_count": float(matched),
        }
    except OSError:
        return None


def _parse_darwin_iokit_vram_output(stdout: str) -> Optional[Dict[str, Any]]:
    """Parse `ioreg -r -c IOAccelerator` output for Apple Silicon unified GPU memory."""
    total_bytes = 0
    matched = 0
    for m in re.finditer(r'"inUseSystemMemory"\s*=\s*(\d+)', str(stdout or "")):
        try:
            val = int(m.group(1))
        except ValueError:
            continue
        if val >= 0:
            total_bytes += val
            matched += 1
    if matched == 0:
        return None
    return {
        "backend": "macos-iokit",
        "used_mb": round(total_bytes / (1024.0 * 1024.0), 2),
        "total_mb": None,
        "unified_memory": True,
        "telemetry_supported": True,
        "gpu_count": float(matched),
    }


def _sample_darwin_iokit_vram_mb(timeout_sec: float = 1.5) -> Optional[Dict[str, Any]]:
    """Sample macOS IOAccelerator inUseSystemMemory via pure stdlib ioreg."""
    if sys.platform != "darwin":
        return None
    exe = shutil.which("ioreg")
    if not exe:
        return None
    try:
        proc = subprocess.run(
            [exe, "-r", "-c", "IOAccelerator"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(0.2, min(3.0, float(timeout_sec))),
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    return _parse_darwin_iokit_vram_output(proc.stdout or "")


def detect_gpu_probe_tool(*, include_os_native: bool = True) -> str:
    """Return the first available generic GPU probe backend (CLI, Windows PDH, Linux DRM, or macOS IOKit)."""
    for tool in ("nvidia-smi", "amd-smi", "rocm-smi"):
        if shutil.which(tool):
            return tool
    if include_os_native:
        if sys.platform == "win32" and _detect_win32_gpus_from_registry():
            return "windows-pdh"
        if sys.platform.startswith("linux") and _sample_linux_drm_vram_mb() is not None:
            return "linux-drm"
        if sys.platform == "darwin" and _sample_darwin_iokit_vram_mb() is not None:
            return "macos-iokit"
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


def _extract_amd_static_total_vram_mb(doc: Any) -> float:
    """Extract total VRAM MB from `amd-smi static --asic --json` payloads without `vram_used`."""
    totals: List[float] = []

    def _walk_static(obj: Any) -> None:
        if isinstance(obj, list):
            for item in obj:
                _walk_static(item)
            return
        if not isinstance(obj, dict):
            return
        vram_sub = obj.get("vram")
        if isinstance(vram_sub, dict):
            for sk in ("size", "total", "total_vram", "vram_size"):
                if sk in vram_sub:
                    mb = _to_mb(vram_sub.get(sk), default_unit="MB")
                    if mb is not None and mb > 0.0:
                        totals.append(mb)
                        return
        low_map = {str(k).strip().lower(): v for k, v in obj.items()}
        for k, v in low_map.items():
            if any(tok in k for tok in _SKIP_VRAM_KEY_TOKENS) or "used" in k:
                continue
            if k in ("vram_total", "vram_size") or ("vram" in k and ("total" in k or "size" in k)):
                mb = _to_mb(v, default_unit=_infer_unit_from_key(k))
                if mb is not None and mb > 0.0:
                    totals.append(mb)
                    return
        for v in obj.values():
            if isinstance(v, (dict, list)):
                _walk_static(v)

    _walk_static(doc)
    return round(sum(totals), 2) if totals else 0.0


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
        if sys.platform == "win32":
            order: Tuple[str, ...] = ("nvidia", "amd", "rocm", "windows-pdh")
        elif sys.platform.startswith("linux"):
            order = ("nvidia", "amd", "rocm", "linux-drm")
        elif sys.platform == "darwin":
            order = ("nvidia", "amd", "rocm", "macos-unified")
        else:
            order = ("nvidia", "amd", "rocm")
    elif eff_backend in ("nvidia", "nvidia-smi"):
        order = ("nvidia",)
    elif eff_backend in ("amd", "amd-smi"):
        order = ("amd",)
    elif eff_backend in ("rocm", "rocm-smi"):
        order = ("rocm",)
    elif eff_backend in ("pdh", "windows-pdh"):
        order = ("windows-pdh",)
    elif eff_backend in ("linux-drm", "drm"):
        order = ("linux-drm",)
    elif eff_backend in ("macos-unified", "macos-iokit", "iokit"):
        order = ("macos-unified",)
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
        elif kind == "windows-pdh":
            pdh_snap = _sample_win32_pdh_vram_mb()
            if pdh_snap is not None:
                return pdh_snap
        elif kind == "linux-drm":
            drm_snap = _sample_linux_drm_vram_mb()
            if drm_snap is not None:
                return drm_snap
        elif kind == "macos-unified":
            if sys.platform == "darwin" or eff_backend in ("macos-unified", "macos-iokit", "iokit"):
                iokit_snap = _sample_darwin_iokit_vram_mb(eff_timeout)
                if iokit_snap is not None:
                    return iokit_snap
                return {
                    "backend": "macos-unified",
                    "used_mb": 0.0,
                    "total_mb": None,
                    "unified_memory": True,
                    "telemetry_supported": False,
                    "warning": "UNSUPPORTED_VRAM_TELEMETRY",
                }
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
        missing_baseline_idle_ceiling_mb: float = 256.0,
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
        try:
            eff_idle = float(missing_baseline_idle_ceiling_mb)
        except (TypeError, ValueError):
            eff_idle = 256.0
        env_idle = os.environ.get("CONV_MESH_GPU_IDLE_CEILING_MB", "").strip()
        if eff_idle == 256.0 and env_idle:
            eff_idle = _parse_optional_nonneg_float(env_idle, 256.0)
        if not math.isfinite(eff_idle) or eff_idle < 0.0:
            eff_idle = 256.0
        self._missing_baseline_idle_ceiling_mb = eff_idle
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

        unsupported_vram_telemetry = (
            snap.get("telemetry_supported") is False
            and bool(snap.get("unified_memory"))
            and math.isfinite(used_mb)
            and used_mb == 0.0
        )
        force_reason = ""
        if unsupported_vram_telemetry and self._max_absolute_vram_mb == 0.0:
            delta_mb = 0.0
        elif base_mb is not None:
            delta_mb = max(0.0, used_mb - base_mb)
        elif self._max_absolute_vram_mb > 0.0:
            delta_mb = max(0.0, used_mb - self._max_absolute_vram_mb)
            if used_mb > self._max_absolute_vram_mb:
                force_reason = f"GPU_VRAM_CEILING_EXCEEDED:{round(used_mb, 2)}>{self._max_absolute_vram_mb}"
        elif bool(snap.get("unified_memory")) and math.isfinite(used_mb) and used_mb == 0.0:
            delta_mb = 0.0
        elif not consume:
            total_mb_raw = snap.get("total_mb")
            total_mb_val = 0.0
            if total_mb_raw is not None and not isinstance(total_mb_raw, bool):
                try:
                    cand_t = float(total_mb_raw)
                    if math.isfinite(cand_t) and cand_t > 0.0:
                        total_mb_val = cand_t
                except (TypeError, ValueError):
                    total_mb_val = 0.0
            idle_ceiling = max(
                self._missing_baseline_idle_ceiling_mb,
                0.05 * total_mb_val if total_mb_val > 0.0 else 0.0,
            )
            if math.isfinite(used_mb) and used_mb >= 0.0 and used_mb <= idle_ceiling:
                idle_res = evaluate_health_predicate(
                    used_mb,
                    eff_ram,
                    0,
                    checked_ns=ts_ns,
                    max_vram_delta_mb=idle_ceiling,
                    min_ram_avail_mb=self._min_ram_avail_mb,
                )
                if idle_res.clean:
                    return HealthCheckResult(
                        clean=True,
                        state="CLEAN_FREE",
                        vram_delta_mb=0.0,
                        ram_avail_mb=idle_res.ram_avail_mb,
                        isolation_viol=idle_res.isolation_viol,
                        reason="CLEAN_IDLE_RECOVERY_NO_BASELINE",
                        checked_ns=ts_ns,
                    )
                return idle_res
            return evaluate_health_predicate(
                None,
                eff_ram,
                0,
                force_taint_reason="GPU_VRAM_BASELINE_MISSING",
                checked_ns=ts_ns,
                max_vram_delta_mb=self._max_vram_delta_mb,
                min_ram_avail_mb=self._min_ram_avail_mb,
            )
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
        if unsupported_vram_telemetry and res.clean:
            res = HealthCheckResult(
                clean=True,
                state=res.state,
                vram_delta_mb=0.0,
                ram_avail_mb=res.ram_avail_mb,
                isolation_viol=res.isolation_viol,
                reason="UNSUPPORTED_VRAM_TELEMETRY",
                checked_ns=ts_ns,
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


def _load_trusted_health_provider(spec: str, config: object) -> Optional[Any]:
    """Load a validated module:ClassName health provider from trusted config."""
    clean = str(spec or "").strip()
    if not clean or not _PROVIDER_SPEC_RE.match(clean):
        return None
    mod_name, attr_name = clean.split(":", 1)
    if not all(seg.isidentifier() for seg in mod_name.split(".")) or not attr_name.isidentifier():
        return None
    try:
        mod = importlib.import_module(mod_name)
        obj = getattr(mod, attr_name)
        if callable(obj):
            try:
                inst = obj(config=config)
            except TypeError:
                inst = obj()
        else:
            inst = obj
        if isinstance(inst, HealthProvider) or hasattr(inst, "evaluate_slot_release_health"):
            return inst
    except Exception:
        return None
    return None


def create_default_health_provider(config: object = None) -> Any:
    """Return trusted config health_provider, AutoGpuHealthProvider if enabled, else NeutralHealthProvider."""
    if config is not None and bool(getattr(config, "trusted", False)):
        hp_spec = str(getattr(config, "health_provider", "") or "").strip()
        if hp_spec:
            loaded = _load_trusted_health_provider(hp_spec, config)
            if loaded is not None:
                return loaded
    mode = os.environ.get("CONV_MESH_GPU_PROBE", "").strip().lower()
    if mode in (
        "auto",
        "nvidia",
        "nvidia-smi",
        "amd",
        "amd-smi",
        "rocm",
        "rocm-smi",
        "pdh",
        "windows-pdh",
        "linux-drm",
        "drm",
        "macos-unified",
        "macos-iokit",
        "iokit",
    ):
        max_delta = _parse_optional_nonneg_float(os.environ.get("CONV_MESH_GPU_MAX_VRAM_DELTA_MB"), 64.0)
        max_abs = _parse_optional_nonneg_float(os.environ.get("CONV_MESH_GPU_MAX_VRAM_MB"), 0.0)
        idle_ceil = _parse_optional_nonneg_float(os.environ.get("CONV_MESH_GPU_IDLE_CEILING_MB"), 256.0)
        return AutoGpuHealthProvider(
            config=config,
            gpu_backend=mode,
            max_vram_delta_mb=max_delta,
            max_absolute_vram_mb=max_abs,
            missing_baseline_idle_ceiling_mb=idle_ceil,
        )
    return NeutralHealthProvider(config=config)
