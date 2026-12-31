from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import hashlib
import re
import struct

from .protocol_decoders import ip4_str, ip6_str, mac_str

# ═══════════════════════════════════════════════════════════════
# APPLICATION DECODERS — DNS / DHCP / HTTP / TLS
# ═══════════════════════════════════════════════════════════════


DNS_TYPES = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT",
             28: "AAAA", 33: "SRV", 35: "NAPTR", 43: "DS", 46: "RRSIG", 47: "NSEC",
             48: "DNSKEY", 64: "SVCB", 65: "HTTPS", 99: "SPF", 255: "ANY", 252: "AXFR",
             251: "IXFR", 10: "NULL", 13: "HINFO"}
DNS_RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}

def _dns_name(buf: bytes, off: int, depth: int = 0) -> Tuple[str, int]:
    """Decode a (possibly compressed) DNS name. Returns (name, next_offset)."""
    labels: List[str] = []
    jumped = False
    nxt = off
    hops = 0
    while True:
        if off >= len(buf):
            raise ValueError("name runs past end")
        ln = buf[off]
        if ln == 0:
            off += 1
            break
        if ln & 0xC0 == 0xC0:
            if off + 1 >= len(buf):
                raise ValueError("bad pointer")
            ptr = ((ln & 0x3F) << 8) | buf[off + 1]
            if not jumped:
                nxt = off + 2
            jumped = True
            hops += 1
            if hops > 20 or ptr >= len(buf):
                raise ValueError("pointer loop")
            off = ptr
            continue
        if ln & 0xC0:
            raise ValueError("unsupported label type")
        off += 1
        labels.append(buf[off:off + ln].decode("ascii", "replace"))
        off += ln
        if len(labels) > 127:
            raise ValueError("too many labels")
    return ".".join(labels) or ".", (nxt if jumped else off)

def parse_dns(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 12:
        return None
    try:
        tid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", data[:12])
        if qd > 64 or an > 512:
            return None
        off = 12
        qs: List[Dict[str, Any]] = []
        for _ in range(qd):
            name, off = _dns_name(data, off)
            qt, qc = struct.unpack("!HH", data[off:off + 4]); off += 4
            qs.append({"name": name, "type": DNS_TYPES.get(qt, str(qt))})
        answers: List[Dict[str, Any]] = []
        for _ in range(an):
            name, off = _dns_name(data, off)
            rt, rc, ttl, rdl = struct.unpack("!HHIH", data[off:off + 10]); off += 10
            rd = data[off:off + rdl]
            val: str
            if rt == 1 and rdl == 4:
                val = ip4_str(rd)
            elif rt == 28 and rdl == 16:
                val = ip6_str(rd)
            elif rt in (2, 5, 12):
                val = _dns_name(data, off)[0]
            elif rt == 15 and rdl > 2:
                val = _dns_name(data, off + 2)[0]
            elif rt == 16:
                parts, i = [], 0
                while i < len(rd):
                    l = rd[i]; parts.append(rd[i + 1:i + 1 + l].decode("utf-8", "replace")); i += 1 + l
                val = " ".join(parts)
            else:
                val = rd.hex()[:64]
            answers.append({"name": name, "type": DNS_TYPES.get(rt, str(rt)), "ttl": ttl, "data": val})
            off += rdl
        return {"id": tid, "qr": bool(flags & 0x8000), "opcode": (flags >> 11) & 0xF,
                "rcode": flags & 0xF, "questions": qs, "answers": answers}
    except (struct.error, ValueError, IndexError):
        return None

DHCP_MSG = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK",
            7: "RELEASE", 8: "INFORM"}

def parse_dhcp(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 240 or data[236:240] != b"\x63\x82\x53\x63":
        return None
    out: Dict[str, Any] = {"op": data[0], "xid": data[4:8].hex(),
                           "ciaddr": ip4_str(data[12:16]), "yiaddr": ip4_str(data[16:20]),
                           "chaddr": mac_str(data[28:34]), "type": "", "hostname": "",
                           "vendor": "", "requested": "", "server": "", "router": "", "dns": []}
    i = 240
    while i < len(data):
        code = data[i]
        if code == 255:
            break
        if code == 0:
            i += 1; continue
        if i + 1 >= len(data):
            break
        ln = data[i + 1]
        val = data[i + 2:i + 2 + ln]
        if code == 53 and val:
            out["type"] = DHCP_MSG.get(val[0], str(val[0]))
        elif code == 12:
            out["hostname"] = val.decode("utf-8", "replace")
        elif code == 60:
            out["vendor"] = val.decode("utf-8", "replace")
        elif code == 50 and ln == 4:
            out["requested"] = ip4_str(val)
        elif code == 54 and ln == 4:
            out["server"] = ip4_str(val)
        elif code == 3 and ln >= 4:
            out["router"] = ip4_str(val[:4])
        elif code == 6:
            out["dns"] = [ip4_str(val[j:j + 4]) for j in range(0, ln - ln % 4, 4)]
        i += 2 + ln
    return out

_HTTP_METHODS = (b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH ",
                 b"CONNECT ", b"TRACE ", b"PROPFIND ")

def looks_http_request(data: bytes) -> bool:
    return data.startswith(_HTTP_METHODS)

def looks_http_response(data: bytes) -> bool:
    return data.startswith(b"HTTP/1.") or data.startswith(b"HTTP/2")

def parse_http_head(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse request/response line + headers. Returns body offset too."""
    end = data.find(b"\r\n\r\n")
    sep = 4
    if end < 0:
        end = data.find(b"\n\n"); sep = 2
    if end < 0:
        if len(data) > 16384:
            return None
        end = len(data); sep = 0
    head = data[:end].decode("latin-1", "replace")
    lines = head.replace("\r\n", "\n").split("\n")
    first = lines[0]
    hdrs: Dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            k = k.strip().lower()
            hdrs[k] = (hdrs[k] + ", " + v.strip()) if k in hdrs else v.strip()
    out: Dict[str, Any] = {"first": first, "headers": hdrs, "body_off": end + sep,
                           "complete_head": sep > 0}
    parts = first.split(" ", 2)
    if first.startswith("HTTP/"):
        out["kind"] = "response"
        out["status"] = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
        out["reason"] = parts[2] if len(parts) > 2 else ""
    else:
        out["kind"] = "request"
        out["method"] = parts[0]
        out["uri"] = parts[1] if len(parts) > 1 else ""
        out["version"] = parts[2] if len(parts) > 2 else ""
    return out

def http_body(data: bytes, head: Dict[str, Any], method: str = "") -> Tuple[bytes, int, bool]:
    """Body of a message (Content-Length or chunked), bytes used, and whether it is all there.
    method: of the request a response belongs to."""
    off = head["body_off"]
    h = head["headers"]
    status = head.get("status", 0)
    if head.get("kind") == "response" and (method == "HEAD" or status in (204, 304) or 100 <= status < 200):
        return b"", off, True                   # its Content-Length speaks of a body that is not sent
    if "chunked" in h.get("transfer-encoding", "").lower():
        body = bytearray()
        i = off
        while i < len(data):
            nl = data.find(b"\r\n", i)
            if nl < 0:
                break
            try:
                size = int(data[i:nl].split(b";")[0].strip(), 16)
            except ValueError:
                break
            i = nl + 2
            if size == 0:
                while True:                     # trailer lines up to an empty one
                    nl = data.find(b"\r\n", i)
                    if nl < 0:
                        return bytes(body), len(data), True
                    empty, i = nl == i, nl + 2
                    if empty:
                        return bytes(body), i, True
            body += data[i:i + size]
            i += size + 2
        return bytes(body), len(data), False
    cl = h.get("content-length", "").split(",")[0].strip()
    if cl.isdigit():
        n = int(cl)
        return data[off:off + n], off + n, len(data) >= off + n
    if head.get("kind") == "request":
        return b"", off, True
    return data[off:], len(data), True

# ── TLS ClientHello / JA3 ──
_GREASE = {0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a,
           0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa}
TLS_VERSIONS = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
                0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}
WEAK_CIPHERS = {0x0004: "RC4-MD5", 0x0005: "RC4-SHA", 0x000A: "3DES-EDE-CBC-SHA",
                0x0001: "NULL-MD5", 0x0002: "NULL-SHA", 0x003B: "NULL-SHA256",
                0x0003: "EXP-RC4-MD5", 0x0008: "EXP-DES-CBC-SHA", 0x0009: "DES-CBC-SHA",
                0x0018: "ADH-RC4-MD5", 0x001B: "ADH-DES-CBC3-SHA", 0xC011: "ECDHE-RSA-RC4-SHA",
                0xC007: "ECDHE-ECDSA-RC4-SHA"}

def parse_client_hello(data: bytes) -> Optional[Dict[str, Any]]:
    """Parse a TLS record carrying a ClientHello; compute JA3 string + MD5."""
    try:
        if len(data) < 9 or data[0] != 0x16 or data[5] != 0x01:
            return None
        rec_ver = struct.unpack("!H", data[1:3])[0]
        hs_len = int.from_bytes(data[6:9], "big")
        body = data[9:9 + hs_len]
        if len(body) < 38:
            return None
        ver = struct.unpack("!H", body[0:2])[0]
        i = 34
        sid_len = body[i]; i += 1 + sid_len
        cs_len = struct.unpack("!H", body[i:i + 2])[0]; i += 2
        ciphers = [struct.unpack("!H", body[j:j + 2])[0] for j in range(i, i + cs_len - 1, 2)]
        i += cs_len
        comp_len = body[i]; i += 1 + comp_len
        exts: List[int] = []
        curves: List[int] = []
        pfmt: List[int] = []
        sni = ""
        alpn: List[str] = []
        sup_versions: List[int] = []
        if i + 2 <= len(body):
            ext_total = struct.unpack("!H", body[i:i + 2])[0]; i += 2
            end = min(len(body), i + ext_total)
            while i + 4 <= end:
                et, el = struct.unpack("!HH", body[i:i + 4]); i += 4
                ed = body[i:i + el]; i += el
                exts.append(et)
                if et == 0 and len(ed) > 5:
                    nl = struct.unpack("!H", ed[3:5])[0]
                    sni = ed[5:5 + nl].decode("ascii", "replace")
                elif et == 10 and len(ed) >= 2:
                    n = struct.unpack("!H", ed[:2])[0]
                    curves = [struct.unpack("!H", ed[k:k + 2])[0] for k in range(2, 2 + n - 1, 2)]
                elif et == 11 and ed:
                    pfmt = list(ed[1:1 + ed[0]])
                elif et == 16 and len(ed) > 2:
                    k = 2
                    while k < len(ed):
                        l = ed[k]; alpn.append(ed[k + 1:k + 1 + l].decode("ascii", "replace")); k += 1 + l
                elif et == 43 and ed:
                    sup_versions = [struct.unpack("!H", ed[k:k + 2])[0] for k in range(1, 1 + ed[0] - 1, 2)]
        g = lambda xs: [x for x in xs if x not in _GREASE]
        ja3 = ",".join([str(ver), "-".join(map(str, g(ciphers))), "-".join(map(str, g(exts))),
                        "-".join(map(str, g(curves))), "-".join(map(str, pfmt))])
        best = max([v for v in g(sup_versions)] + [ver]) if sup_versions else ver
        return {"record_version": rec_ver, "version": ver, "max_version": best,
                "version_name": TLS_VERSIONS.get(best, hex(best)), "sni": sni, "alpn": alpn,
                "ciphers": ciphers, "weak_ciphers": [WEAK_CIPHERS[c] for c in ciphers if c in WEAK_CIPHERS],
                "extensions": exts, "ja3": ja3, "ja3_md5": hashlib.md5(ja3.encode()).hexdigest()}
    except (struct.error, IndexError, ValueError):
        return None

def parse_server_hello(data: bytes) -> Optional[Dict[str, Any]]:
    try:
        if len(data) < 9 or data[0] != 0x16 or data[5] != 0x02:
            return None
        body = data[9:9 + int.from_bytes(data[6:9], "big")]
        ver = struct.unpack("!H", body[0:2])[0]
        i = 34; i += 1 + body[i]
        cipher = struct.unpack("!H", body[i:i + 2])[0]
        i += 3
        if i + 2 <= len(body):
            tot = struct.unpack("!H", body[i:i + 2])[0]; i += 2
            end = min(len(body), i + tot)
            while i + 4 <= end:
                et, el = struct.unpack("!HH", body[i:i + 4]); i += 4
                if et == 43 and el == 2:
                    ver = struct.unpack("!H", body[i:i + 2])[0]
                i += el
        return {"version": ver, "version_name": TLS_VERSIONS.get(ver, hex(ver)), "cipher": cipher,
                "weak": WEAK_CIPHERS.get(cipher, "")}
    except (struct.error, IndexError):
        return None

# Known-malicious / tool JA3 hashes (small public reference set)
def handshakes(stream: bytes) -> List[bytes]:
    """Every readable handshake message of one direction as a record of its own. A hello
    can be spread over several packets and records."""
    m = re.search(rb"\x16\x03[\x00-\x04]..[\x01\x02]", stream[:65536], re.S)      # STARTTLS begins later
    if not m:
        return []
    i, buf = m.start(), b""
    while i + 5 <= len(stream) and stream[i] == 0x16:
        size = struct.unpack("!H", stream[i + 3:i + 5])[0]
        buf += stream[i + 5:i + 5 + size]
        i += 5 + size
    out = []
    while len(buf) >= 4:
        size = int.from_bytes(buf[1:4], "big")
        if len(buf) < 4 + size:
            break
        out.append(b"\x16\x03\x01" + struct.pack("!H", min(size + 4, 0xFFFF)) + buf[:4 + size])
        buf = buf[4 + size:]
    return out

KNOWN_JA3: Dict[str, str] = {
    "72a589da586844d7f0818ce684948eea": "Metasploit / Meterpreter (reported)",
    "a0e9f5d64349fb13191bc781f81f42e1": "Metasploit (reported)",
    "6734f37431670b3ab4292b8f60f29984": "Trickbot (reported)",
    "51c64c77e60f3980eea90869b68c58a8": "Cobalt Strike default (reported)",
    "e7d705a3286e19ea42f587b344ee6865": "Tor client (reported)",
    }
