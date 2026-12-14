"""Runtime configuration for parsimonious-pi-grammar-gate."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


@dataclass(frozen=True)
class Settings:
    """Immutable CPU-local Raspberry Pi 4B gate settings."""

    host: str
    port: int
    db_path: Path
    max_ram_mb: int
    rss_budget_mb: int
    thermal_throttle_c: float
    thermal_shed_c: float
    max_input_bytes: int
    max_depth: int
    max_steps: int
    max_nodes: int
    regex_timeout_s: float
    cors_origins: tuple[str, ...]
    repo_root: Path
    upstream_baseline_dir: Path
    metrics_path: Path


def load_settings() -> Settings:
    """Load settings from environment variables with safe Pi 4B defaults."""
    root = _repo_root()
    raw_db = Path(os.getenv("PI_GATE_DB_PATH", "data/pi_grammar_gate.sqlite3"))
    db_path = raw_db if raw_db.is_absolute() else (root / raw_db)
    cors_raw = os.getenv(
        "PI_GATE_CORS_ORIGINS",
        "http://127.0.0.1:5173,http://localhost:5173",
    )
    cors_origins = tuple(item.strip() for item in cors_raw.split(",") if item.strip())

    return Settings(
        host=os.getenv("PI_GATE_HOST", "127.0.0.1"),
        port=int(os.getenv("PI_GATE_PORT", "8000")),
        db_path=db_path,
        max_ram_mb=int(os.getenv("PI_GATE_MAX_RAM_MB", "4096")),
        rss_budget_mb=int(os.getenv("PI_GATE_RSS_BUDGET_MB", "512")),
        thermal_throttle_c=float(os.getenv("PI_GATE_THERMAL_THROTTLE_C", "75.0")),
        thermal_shed_c=float(os.getenv("PI_GATE_THERMAL_SHED_C", "80.0")),
        max_input_bytes=int(os.getenv("PI_GATE_MAX_INPUT_BYTES", "262144")),
        max_depth=int(os.getenv("PI_GATE_MAX_DEPTH", "128")),
        max_steps=int(os.getenv("PI_GATE_MAX_STEPS", "250000")),
        max_nodes=int(os.getenv("PI_GATE_MAX_NODES", "50000")),
        regex_timeout_s=float(os.getenv("PI_GATE_REGEX_TIMEOUT_S", "0.05")),
        cors_origins=cors_origins,
        repo_root=root,
        upstream_baseline_dir=root / "backend" / "upstream_baseline",
        metrics_path=root / "docs" / "test_metrics.json",
    )
