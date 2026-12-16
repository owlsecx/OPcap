from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import base64
import binascii
import re
import urllib.parse

from .protocol_decoders import IPPROTO, Packet, TCP_FIN, TCP_RST, TCP_SYN, WELL_KNOWN

# ═══════════════════════════════════════════════════════════════
# STREAM REASSEMBLY & CREDENTIAL EXTRACTION
# ═══════════════════════════════════════════════════════════════


_CRED_RE = re.compile(
    r"(?i)(?:^|\r?\n)(?:USER(?:NAME)?|PASS(?:WORD)?|LOGIN|AUTH\s+(?:LOGIN|PLAIN))\s*(?:[:=]\s*|\s+)(\S+)",
)
_BASIC_AUTH_RE = re.compile(r"(?i)authorization:\s*basic\s+([A-Za-z0-9+/=]+)")
_FORM_PASS_RE = re.compile(
    r"(?i)(?:^|[&?\n\r])(password|passwd|pass|pwd|username|user|login|email)=([^&\r\n]{1,128})",
)
_AUTH_LOGIN_RE = re.compile(r"(?im)^AUTH\s+LOGIN\s*$")
_AUTH_PLAIN_RE = re.compile(r"(?im)^AUTH\s+PLAIN\s+(\S+)")

class FlowKey(tuple):
    """Canonical 5-tuple with direction-normalised endpoints."""
    @staticmethod
    def make(src: str, sport: int, dst: str, dport: int, proto: int) -> "FlowKey":
        a, b = (src, sport), (dst, dport)
        if a > b:
            a, b = b, a
        return FlowKey((a[0], a[1], b[0], b[1], proto))  # type: ignore[arg-type]

    def label(self) -> str:
        return f"{self[0]}:{self[1]} ↔ {self[2]}:{self[3]} ({IPPROTO.get(self[4], self[4])})"

class Flow:
    __slots__ = ("key", "packets", "bytes", "bytes_ab", "bytes_ba", "first", "last",
                 "flags", "syn", "fin", "rst", "payload_ab", "payload_ba",
                 "apps", "src", "dst", "sport", "dport", "proto")
    def __init__(self, key: FlowKey, src: str, dst: str, sport: int, dport: int, proto: int, ts: float):
        self.key = key
        self.src, self.dst, self.sport, self.dport, self.proto = src, dst, sport, dport, proto
        self.packets = 0; self.bytes = 0; self.bytes_ab = 0; self.bytes_ba = 0
        self.first = self.last = ts
        self.flags = 0; self.syn = self.fin = self.rst = 0
        self.payload_ab = bytearray(); self.payload_ba = bytearray()
        self.apps: set = set()

    def add(self, p: Packet, max_bytes: int) -> None:
        self.packets += 1
        self.bytes += p.length
        self.last = max(self.last, p.ts)
        self.first = min(self.first, p.ts)
        if p.flags:
            self.flags |= p.flags
            if p.flags & TCP_SYN: self.syn += 1
            if p.flags & TCP_FIN: self.fin += 1
            if p.flags & TCP_RST: self.rst += 1
        if p.payload:
            if p.src == self.src and p.sport == self.sport:
                if len(self.payload_ab) < max_bytes:
                    self.payload_ab += p.payload[:max_bytes - len(self.payload_ab)]
                self.bytes_ab += len(p.payload)
            else:
                if len(self.payload_ba) < max_bytes:
                    self.payload_ba += p.payload[:max_bytes - len(self.payload_ba)]
                self.bytes_ba += len(p.payload)

    def duration(self) -> float:
        return max(0.0, self.last - self.first)

    def service_port(self) -> int:
        # Prefer well-known / lower port as the "service"
        if self.dport in WELL_KNOWN and self.sport not in WELL_KNOWN:
            return self.dport
        if self.sport in WELL_KNOWN and self.dport not in WELL_KNOWN:
            return self.sport
        return min(self.sport, self.dport)

def decode_auth_plain(token: str) -> Optional[Tuple[str, str]]:
    try:
        raw = base64.b64decode(token + "==")
        parts = raw.split(b"\x00")
        if len(parts) >= 3:
            return parts[1].decode("utf-8", "replace"), parts[2].decode("utf-8", "replace")
        if len(parts) == 2:
            return parts[0].decode("utf-8", "replace"), parts[1].decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        pass
    return None

def extract_credentials(proto: str, data: bytes, peer: str = "") -> List[Dict[str, Any]]:
    """Pull cleartext credentials from a reconstructed stream."""
    out: List[Dict[str, Any]] = []
    try:
        text = data.decode("latin-1", "replace")
    except Exception:
        return out
    if proto in ("FTP", "Telnet", "POP3", "IMAP", "SMTP"):
        user = passwd = None
        for m in re.finditer(r"(?im)^\s*(?:USER|USERNAME)\s+(\S+)", text):
            user = m.group(1)
        for m in re.finditer(r"(?im)^\s*(?:PASS|PASSWORD)\s+(\S+)", text):
            passwd = m.group(1)
        if user or passwd:
            out.append({"proto": proto, "user": user or "", "password": passwd or "",
                        "peer": peer, "method": "USER/PASS"})
        # Telnet / interactive login banners (client lines may be reassembled first)
        if proto == "Telnet" and re.search(r"(?i)login\s*:", text):
            # Prefer ordered login:/Password: capture
            m = re.search(
                r"(?is)login\s*:\s*\r?\n?\s*(\S{1,64})\s*\r?\n\s*Password\s*:\s*\r?\n?\s*(\S{1,128})",
                text)
            if m:
                out.append({"proto": "Telnet", "user": m.group(1), "password": m.group(2),
                            "peer": peer, "method": "interactive login"})
            else:
                # Fallback: first two short client-looking lines
                lines = [ln.strip() for ln in re.split(r"\r?\n", text)
                         if ln.strip() and not re.search(
                             r"(?i)login:|password:|welcome|last login|ubuntu|debian|centos|\$", ln)]
                if len(lines) >= 2 and all(len(x) < 64 and " " not in x for x in lines[:2]):
                    out.append({"proto": "Telnet", "user": lines[0], "password": lines[1],
                                "peer": peer, "method": "interactive login"})
        for m in _AUTH_PLAIN_RE.finditer(text):
            up = decode_auth_plain(m.group(1))
            if up:
                out.append({"proto": proto, "user": up[0], "password": up[1],
                            "peer": peer, "method": "AUTH PLAIN"})
        # AUTH LOGIN (base64 username then password on successive lines)
        if _AUTH_LOGIN_RE.search(text):
            lines = [ln.strip() for ln in text.splitlines()]
            for i, ln in enumerate(lines):
                if ln.upper() == "AUTH LOGIN" and i + 2 < len(lines):
                    try:
                        u = base64.b64decode(lines[i + 1] + "==").decode("utf-8", "replace")
                        pw = base64.b64decode(lines[i + 2] + "==").decode("utf-8", "replace")
                        if u.isprintable() and pw.isprintable():
                            out.append({"proto": proto, "user": u, "password": pw,
                                        "peer": peer, "method": "AUTH LOGIN"})
                    except (binascii.Error, ValueError):
                        pass
    if proto in ("HTTP", "HTTP-Alt"):
        for m in _BASIC_AUTH_RE.finditer(text):
            try:
                raw = base64.b64decode(m.group(1) + "==").decode("utf-8", "replace")
                if ":" in raw:
                    u, pw = raw.split(":", 1)
                    out.append({"proto": "HTTP", "user": u, "password": pw,
                                "peer": peer, "method": "Basic Auth"})
            except (binascii.Error, ValueError):
                pass
        # form posts (application/x-www-form-urlencoded bodies)
        if "POST " in text or "password=" in text.lower() or "passwd=" in text.lower():
            fields = {k.lower(): v for k, v in _FORM_PASS_RE.findall(text)}
            if any(k in ("password", "passwd", "pass", "pwd") for k in fields):
                user = (fields.get("username") or fields.get("user") or fields.get("login")
                        or fields.get("email") or "")
                pw = (fields.get("password") or fields.get("passwd") or fields.get("pass")
                      or fields.get("pwd") or "")
                if user or pw:
                    out.append({"proto": "HTTP", "user": urllib.parse.unquote_plus(user),
                                "password": urllib.parse.unquote_plus(pw),
                                "peer": peer, "method": "HTML form POST"})
    return out
