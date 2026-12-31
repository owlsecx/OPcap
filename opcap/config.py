from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List
import json

from .ui_primitives import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════


_APP_DIR      = Path.home() / "OPcap"
_CONFIG_FILE  = _APP_DIR / "config.json"
_CARVE_DIR    = _APP_DIR / "carved"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "max_packets":        2000000,
    "max_stream_bytes":   4194304,
    "scan_port_threshold": 25,
    "sweep_host_threshold": 15,
    "beacon_min_events":  6,
    "beacon_max_jitter":  0.20,
    "dns_entropy_threshold": 3.8,
    "dns_label_max":      40,
    "carve_files":        False,
    "mask_secrets":       True,
    "top_n":              15,
    "save_dir":           str(_APP_DIR),
    "clipboard":          True,
}

CONFIG_PROBLEMS: List[str] = []

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if not isinstance(data, dict):
                raise ValueError("an object with settings is expected")
            for k, v in data.items():
                v = float(v) if k in cfg and isinstance(cfg[k], float) and type(v) is int else v
                if k not in cfg:
                    CONFIG_PROBLEMS.append(f"unknown setting: {k}")
                elif type(v) is not type(cfg[k]) or isinstance(v, (int, float)) and not isinstance(v, bool) and v <= 0:
                    CONFIG_PROBLEMS.append(f"{k}: {v!r} cannot be used, {cfg[k]!r} is")
                else:
                    cfg[k] = v
    except (OSError, ValueError) as e:
        CONFIG_PROBLEMS.append(f"{_CONFIG_FILE} not read, defaults are used: {e}")
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()

def carve_dir() -> Path:
    """--carve-dir, or the folder in the home"""
    return Path(CONFIG.get("carve_dir") or _CARVE_DIR).expanduser()
