"""Raspberry Pi 4B (4 GB RAM, Cortex-A72) memory & thermal governor + baseline verifier."""

from __future__ import annotations

import ctypes
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from backend.app.config import Settings
from backend.app.provenance import verified_inventory

ThermalState = Literal["NORMAL", "THROTTLED", "SHED"]


@dataclass(frozen=True)
class GovernorDecision:
    temperature_c: float
    current_rss_mb: float
    thermal_state: ThermalState
    packrat_cache_cap: int
    allow_execution: bool
    reason: str | None


@dataclass(frozen=True)
class BaselineIntegrity:
    verified: bool
    upstream_commit_sha: str
    upstream_version: str
    checked_files: int
    pyc_count: int
    error: str | None


def read_process_rss_mb() -> float:
    """Read current process resident set size (RSS) in MiB cross-platform without psutil."""
    if sys.platform.startswith("linux"):
        status_path = Path("/proc/self/status")
        if status_path.exists():
            for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("VmRSS:"):
                    parts = line.split()
                    if len(parts) >= 2 and parts[1].isdigit():
                        return round(int(parts[1]) / 1024.0, 2)
    elif os.name == "nt":
        try:
            class _ProcessMemoryCounters(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_uint32),
                    ("PageFaultCount", ctypes.c_uint32),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            psapi = ctypes.windll.psapi
            kernel32 = ctypes.windll.kernel32
            counters = _ProcessMemoryCounters()
            counters.cb = ctypes.sizeof(counters)
            # Pass the process pseudo-handle at pointer width on 64-bit Windows.
            handle = ctypes.c_void_p(kernel32.GetCurrentProcess())
            if psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return round(float(counters.WorkingSetSize) / (1024.0 * 1024.0), 2)
        except OSError:
            return 48.0
    return 48.0


def read_thermal_c() -> float:
    """Read SoC temperature from Raspberry Pi sysfs or return nominal host temperature."""
    thermal_path = Path("/sys/class/thermal/thermal_zone0/temp")
    if thermal_path.exists():
        try:
            milli_c = int(thermal_path.read_text(encoding="utf-8").strip())
            return round(milli_c / 1000.0, 2)
        except (OSError, ValueError):
            return 52.4
    return 52.4


def evaluate_governor(
    settings: Settings,
    *,
    simulated_temp_c: float | None = None,
    simulated_rss_mb: float | None = None,
) -> GovernorDecision:
    """Evaluate 4 GB RAM cap, RSS budget, and 75C/80C thermal guard."""
    temp_c = simulated_temp_c if simulated_temp_c is not None else read_thermal_c()
    rss_mb = simulated_rss_mb if simulated_rss_mb is not None else read_process_rss_mb()

    if rss_mb >= float(settings.max_ram_mb) or temp_c >= settings.thermal_shed_c:
        return GovernorDecision(
            temperature_c=round(temp_c, 2),
            current_rss_mb=round(rss_mb, 2),
            thermal_state="SHED",
            packrat_cache_cap=0,
            allow_execution=False,
            reason=(
                f"Shedding load: temp={temp_c:.1f}C (limit {settings.thermal_shed_c:.1f}C), "
                f"rss={rss_mb:.1f}MB (cap {settings.max_ram_mb}MB)"
            ),
        )

    if temp_c >= settings.thermal_throttle_c or rss_mb >= float(settings.rss_budget_mb):
        return GovernorDecision(
            temperature_c=round(temp_c, 2),
            current_rss_mb=round(rss_mb, 2),
            thermal_state="THROTTLED",
            packrat_cache_cap=2048,
            allow_execution=True,
            reason=(
                f"Throttled packrat cache: temp={temp_c:.1f}C "
                f"(warn {settings.thermal_throttle_c:.1f}C), rss={rss_mb:.1f}MB"
            ),
        )

    return GovernorDecision(
        temperature_c=round(temp_c, 2),
        current_rss_mb=round(rss_mb, 2),
        thermal_state="NORMAL",
        packrat_cache_cap=16384,
        allow_execution=True,
        reason=None,
    )


def verify_upstream_baseline(baseline_dir: Path) -> BaselineIntegrity:
    """Verify UPSTREAM_META.json canonical LF hashes, Git blob SHA-1, and 0 .pyc files."""
    pyc_count = 0
    try:
        pyc_count = sum(
            1 for p in baseline_dir.rglob("*")
            if p.name == "__pycache__" or p.suffix.lower() in {".pyc", ".pyo"}
        )
        if pyc_count:
            raise ValueError("Unexpected bytecode artifacts")
        meta, files = verified_inventory(baseline_dir, upstream=True)
        return BaselineIntegrity(
            True, meta["upstream_commit_sha"], meta["upstream_version"], len(files), 0, None
        )
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, AttributeError):
        return BaselineIntegrity(
            False, "unknown", "unknown", 0, pyc_count, "Upstream inventory verification failed"
        )
