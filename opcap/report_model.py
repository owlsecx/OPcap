from __future__ import annotations

from typing import Any, Dict, List
import collections

from .stream_creds import Flow

# ═══════════════════════════════════════════════════════════════
# CAPTURE REPORT MODEL
# ═══════════════════════════════════════════════════════════════


class CaptureReport:
    def __init__(self) -> None:
        self.path = ""
        self.meta: Dict[str, Any] = {}
        self.packets = 0
        self.bytes = 0
        self.understood = 0             # packets with addresses that could be read
        self.mods: set = {"all"}
        self.flows: Dict[Any, Flow] = {}
        self.talkers: Dict[str, Dict[str, int]] = collections.defaultdict(
            lambda: {"bytes": 0, "packets": 0, "flows": 0})
        self.proto_bytes: Dict[str, int] = collections.Counter()
        self.port_stats: Dict[int, Dict[str, int]] = collections.defaultdict(
            lambda: {"bytes": 0, "packets": 0, "flows": 0})
        self.dns_log: List[Dict[str, Any]] = []
        self.http_log: List[Dict[str, Any]] = []
        self.dhcp_log: List[Dict[str, Any]] = []
        self.tls_log: List[Dict[str, Any]] = []
        self.credentials: List[Dict[str, Any]] = []
        self.arp_map: Dict[str, List[str]] = collections.defaultdict(list)   # every change of owner
        self.findings: List[Dict[str, Any]] = []
        self.carved: List[Dict[str, Any]] = []
        self.warnings: List[str] = []
        self.malformed = 0
        self.truncated = False
        self.grade: Dict[str, Any] = {}
        self.subscores: Dict[str, int] = {}
        self.scanned = False
