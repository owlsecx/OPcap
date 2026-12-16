from __future__ import annotations

from pathlib import Path
from typing import Any, Dict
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

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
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
