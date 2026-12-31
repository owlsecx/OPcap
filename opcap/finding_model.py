from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple
import collections
import math

from .colour_design_system import C, color
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════


SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 22, "medium": 10, "low": 4, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

# Category key → (display name, weight in overall score)
CATEGORIES: Dict[str, Tuple[str, int]] = {
    "integrity":   ("Capture Integrity",        4),
    "credentials": ("Cleartext Credentials",   24),
    "plaintext":   ("Plaintext Protocols",     12),
    "recon":       ("Scanning / Recon",        14),
    "c2":          ("Beaconing / C2",          16),
    "dns":         ("Suspicious DNS",          12),
    "tls":         ("TLS Hygiene",              6),
    "l2":          ("Layer-2 / ARP",            6),
    "transfer":    ("File Transfers",           6),
}

MITRE: Dict[str, str] = {
    "T1040":     "Network Sniffing",
    "T1552":     "Unsecured Credentials",
    "T1552.001": "Unsecured Credentials: Credentials In Files",
    "T1078":     "Valid Accounts",
    "T1046":     "Network Service Discovery",
    "T1018":     "Remote System Discovery",
    "T1071":     "Application Layer Protocol",
    "T1071.001": "Application Layer Protocol: Web Protocols",
    "T1071.004": "Application Layer Protocol: DNS",
    "T1568.002": "Dynamic Resolution: Domain Generation Algorithms",
    "T1572":     "Protocol Tunneling",
    "T1048":     "Exfiltration Over Alternative Protocol",
    "T1105":     "Ingress Tool Transfer",
    "T1557.002": "Adversary-in-the-Middle: ARP Cache Poisoning",
    "T1573":     "Encrypted Channel",
    "T1021":     "Remote Services",
    "T1595":     "Active Scanning",
    "T1029":     "Scheduled Transfer",
}

def plain(text: Any) -> str:
    """Names in a capture come from anybody and may hold characters that change the terminal."""
    return "".join(ch if ch.isprintable() else "?" for ch in str(text))

def harmless(value: Any) -> Any:
    """The same for everything inside a list or a dictionary"""
    if isinstance(value, str):
        return plain(value)
    if isinstance(value, dict):
        return {k: harmless(v) for k, v in value.items()}
    if isinstance(value, list):
        return [harmless(v) for v in value]
    return value

def finding(category: str, check: str, severity: str, title: str,
            detail: str = "", fix: str = "", evidence: str = "",
            mitre: Optional[List[str]] = None) -> Dict[str, Any]:
    if severity not in _SEV_PENALTY:
        severity = "info"
    return {
        "category": category, "check": check, "severity": severity,
        "title": plain(title), "detail": plain(detail), "fix": fix, "evidence": plain(evidence),
        "mitre": list(mitre or []),
    }

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def mask(secret: str) -> str:
    """Mask a secret for display when mask_secrets is enabled."""
    if not CONFIG.get("mask_secrets", True) or not secret:
        return secret
    if len(secret) <= 2:
        return "*" * len(secret)
    return secret[0] + "*" * (len(secret) - 2) + secret[-1]

def human_bytes(n: float) -> str:
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{n:.1f} TB"

def fmt_ts(ts: float) -> str:
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]
    except (OverflowError, OSError, ValueError):
        return f"{ts:.3f}"

def shannon(s: str) -> float:
    if not s:
        return 0.0
    cnt = collections.Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in cnt.values())

def printable(data: bytes, limit: int = 80) -> str:
    out = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:limit])
    return out + ("…" if len(data) > limit else "")
