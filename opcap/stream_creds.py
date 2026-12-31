from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import base64
import binascii
import re
import urllib.parse

from .protocol_decoders import IPPROTO, Packet, TCP_SYN, WELL_KNOWN

# ═══════════════════════════════════════════════════════════════
# STREAM REASSEMBLY & CREDENTIAL EXTRACTION
# ═══════════════════════════════════════════════════════════════


_BASIC_AUTH_RE = re.compile(r"(?im)^(?:proxy-)?authorization:[ \t]*basic[ \t]+([A-Za-z0-9+/=]+)")
_USER_FIELDS = ("username", "user", "login", "email", "userid", "uname")
_PASS_FIELDS = ("password", "passwd", "pass", "pwd")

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

class Side:
    """What one end sent, put together by the sequence numbers."""
    __slots__ = ("segments", "stored", "start", "cut", "gap", "data", "marks")

    def __init__(self) -> None:
        self.segments: List[Tuple[int, float, bytes]] = []
        self.stored = 0
        self.start: Optional[int] = None        # number of the first byte, known from the SYN
        self.cut = self.gap = False
        self.data = b""
        self.marks: List[Tuple[int, float]] = []

    def add(self, seq: int, ts: float, payload: bytes, limit: int) -> None:
        if self.stored + len(payload) > limit:
            self.cut = True
            return
        self.stored += len(payload)
        self.segments.append((seq, ts, payload))

    def build(self) -> None:
        """Repeated segments once, those out of order in their place; ends at a missing one."""
        if not self.segments:
            return
        base = self.start if self.start is not None else self.segments[0][0]
        placed = [(((seq - base + 0x80000000) & 0xFFFFFFFF) - 0x80000000, ts, data) for seq, ts, data in self.segments]
        if self.start is None:
            low = min(p[0] for p in placed)
            placed = [(at - low, ts, data) for at, ts, data in placed]
        placed.sort(key=lambda p: p[0])
        out = bytearray()
        for at, ts, data in placed:
            if at > len(out):
                self.gap = True
                break
            if at + len(data) > len(out):
                self.marks.append((len(out), ts))
                out += data[len(out) - at:]
        self.data = bytes(out)
        self.segments = []

    def time_at(self, offset: int) -> float:
        return next((ts for at, ts in reversed(self.marks) if at <= offset), 0.0)

class Flow:
    """src is the end that opened it."""
    __slots__ = ("key", "packets", "bytes", "bytes_ab", "bytes_ba", "first", "last",
                 "flags", "ab", "ba", "apps", "src", "dst", "sport", "dport", "proto", "opened")
    def __init__(self, key: FlowKey, src: str, dst: str, sport: int, dport: int, proto: int, ts: float):
        self.key = key
        self.src, self.dst, self.sport, self.dport, self.proto = src, dst, sport, dport, proto
        self.packets = 0; self.bytes = 0; self.bytes_ab = 0; self.bytes_ba = 0
        self.first = self.last = ts
        self.flags = 0
        self.ab, self.ba = Side(), Side()
        self.apps: set = set()
        self.opened: Optional[int] = None

    def add(self, p: Packet, max_bytes: int) -> None:
        self.packets += 1
        self.bytes += p.length
        self.last = max(self.last, p.ts)
        self.first = min(self.first, p.ts)
        self.flags |= p.flags
        forth = p.src == self.src and p.sport == self.sport
        side = self.ab if forth else self.ba
        seq = p.seq
        if self.proto == 6 and p.flags & TCP_SYN:
            side.start = seq = (p.seq + 1) & 0xFFFFFFFF
        if p.payload:
            if self.proto == 6:
                side.add(seq, p.ts, p.payload, max_bytes)
            if forth:
                self.bytes_ab += len(p.payload)
            else:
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
        raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
        parts = raw.split(b"\x00")
        if len(parts) >= 3:
            return parts[1].decode("utf-8", "replace"), parts[2].decode("utf-8", "replace")
        if len(parts) == 2:
            return parts[0].decode("utf-8", "replace"), parts[1].decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        pass
    return None

def _b64(token: str) -> str:
    try:
        return base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return ""

def _typed_lines(data: bytes) -> List[str]:
    """What somebody typed into a Telnet session, without its options and corrected letters."""
    data = re.sub(rb"\xff\xfa.*?\xff\xf0|\xff[\xfb-\xfe].|\xff[\xf0-\xf9]", b"", data, flags=re.S)
    lines = []
    for raw in re.split(rb"\r\n|\r\0|\r|\n", data):
        line = ""
        for ch in raw.decode("utf-8", "replace"):
            line = line[:-1] if ch in "\b\x7f" else line + ch
        lines.append(line)
    return lines

def guess_protocol(client: bytes, server: bytes) -> str:
    """By what is said, a service can use any port."""
    first = client.lstrip()[:12].upper()
    if server.startswith(b"+OK"):
        return "POP3"
    if server.startswith(b"* OK") or server.startswith(b"* PREAUTH"):
        return "IMAP"
    if first.startswith((b"EHLO", b"HELO", b"LHLO")):
        return "SMTP"
    if first.startswith(b"USER ") and (not server or server.startswith((b"220", b"331"))):
        return "FTP"
    if re.search(rb"(?i)(?:login|username)\s*:\s*", server[:4096]) and re.search(rb"(?i)password\s*:", server[:8192]) and not server.startswith(b"HTTP/"):
        return "Telnet"
    return ""

def extract_credentials(proto: str, client: bytes, server: bytes, peer: str = "") -> List[Dict[str, Any]]:
    """Cleartext credentials of a mail, FTP or Telnet session."""
    out: List[Dict[str, Any]] = []

    def add(user: str, password: str, method: str) -> None:
        if user or password:
            out.append({"proto": proto, "user": user, "password": password, "peer": peer, "method": method})

    if proto == "Telnet":
        typed = _typed_lines(client)
        asked = len(re.findall(rb"(?i)password\s*:", server))
        for n in range(min(asked, len(typed) // 2)):
            add(typed[2 * n].strip(), typed[2 * n + 1], "interactive login")
        return out
    lines = client.decode("utf-8", "replace").replace("\r\n", "\n").split("\n")
    user, i = "", 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        word, _, rest = line.partition(" ")
        word = word.upper()
        if proto in ("FTP", "POP3") and word == "USER":
            user = rest.strip()
        elif proto in ("FTP", "POP3") and word == "PASS":
            add(user, rest, "USER/PASS")
            user = ""
        m = re.match(r'(?i)\S+ LOGIN (?:"((?:[^"\\]|\\.)*)"|(\S+)) (?:"((?:[^"\\]|\\.)*)"|(\S+))$', line) if proto == "IMAP" else None
        if m:
            add(re.sub(r"\\(.)", r"\1", m.group(1)) if m.group(1) is not None else m.group(2),
                re.sub(r"\\(.)", r"\1", m.group(3)) if m.group(3) is not None else m.group(4), "LOGIN")
        m = re.match(r"(?i)(?:\S+ AUTHENTICATE|AUTH) (PLAIN|LOGIN)(?: (\S+))?$", line)
        if m:
            token = m.group(2)
            if m.group(1).upper() == "PLAIN":
                if not token and i < len(lines):
                    token = lines[i].strip(); i += 1
                pair = decode_auth_plain(token or "")
                if pair:
                    add(*pair, "AUTH PLAIN")
            else:
                if not token and i < len(lines):
                    token = lines[i].strip(); i += 1
                if i < len(lines):
                    add(_b64(token or ""), _b64(lines[i].strip()), "AUTH LOGIN"); i += 1
    if user:
        add(user, "", "USER")
    return out

def http_credentials(head_text: str, uri: str, content_type: str, body: bytes, peer: str) -> List[Dict[str, Any]]:
    """Of one request"""
    out = []
    for m in _BASIC_AUTH_RE.finditer(head_text):
        user, colon, password = _b64(m.group(1)).partition(":")
        if colon:
            out.append({"proto": "HTTP", "user": user, "password": password, "peer": peer, "method": "Basic Auth"})
    form = body.decode("utf-8", "replace") if "urlencoded" in content_type.lower() or not content_type else ""
    for text, method in ((uri.partition("?")[2], "in the address"), (form, "HTML form POST")):
        fields = {k.lower(): v for k, v in urllib.parse.parse_qsl(text, keep_blank_values=False)}
        password = next((fields[k] for k in _PASS_FIELDS if k in fields), "")
        if password:
            out.append({"proto": "HTTP", "user": next((fields[k] for k in _USER_FIELDS if k in fields), ""),
                        "password": password, "peer": peer, "method": method})
    return out
