from __future__ import annotations

from pathlib import Path
from typing import List, Tuple
import base64
import hashlib
import socket
import struct

from .protocol_decoders import TCP_ACK, TCP_PSH, TCP_SYN

# ═══════════════════════════════════════════════════════════════
# DEMO CAPTURE SYNTHESISER (pure Python, valid classic pcap)
# ═══════════════════════════════════════════════════════════════


def _u16(n: int) -> bytes: return struct.pack("!H", n & 0xFFFF)
def _u32(n: int) -> bytes: return struct.pack("!I", n & 0xFFFFFFFF)
def _checksum(data: bytes) -> int:
    if len(data) & 1:
        data += b"\x00"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF

def _eth(dst: bytes, src: bytes, etype: int, payload: bytes) -> bytes:
    return dst + src + _u16(etype) + payload

def _ipv4(src: str, dst: str, proto: int, payload: bytes, ttl: int = 64, ident: int = 0x1234) -> bytes:
    sip = socket.inet_aton(src); dip = socket.inet_aton(dst)
    ihl = 5
    total = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, 0x4000, ttl, proto, 0, sip, dip)
    csum = _checksum(hdr)
    hdr = hdr[:10] + _u16(csum) + hdr[12:]
    return hdr + payload

def _udp(sport: int, dport: int, payload: bytes, sip: str, dip: str) -> bytes:
    length = 8 + len(payload)
    pseudo = socket.inet_aton(sip) + socket.inet_aton(dip) + b"\x00\x11" + _u16(length)
    hdr = struct.pack("!HHHH", sport, dport, length, 0)
    csum = _checksum(pseudo + hdr + payload)
    if csum == 0:
        csum = 0xFFFF
    return struct.pack("!HHHH", sport, dport, length, csum) + payload

def _tcp(sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes,
         sip: str, dip: str, win: int = 65535) -> bytes:
    doff = 5
    off_flags = (doff << 12) | (flags & 0x1FF)
    hdr = struct.pack("!HHIIHHHH", sport, dport, seq, ack, off_flags, win, 0, 0)
    length = len(hdr) + len(payload)
    pseudo = socket.inet_aton(sip) + socket.inet_aton(dip) + b"\x00\x06" + _u16(length)
    csum = _checksum(pseudo + hdr + payload)
    hdr = hdr[:16] + _u16(csum) + hdr[18:]
    return hdr + payload

def _dns_query(name: str, qtype: int = 1, tid: int = 0x1337) -> bytes:
    labels = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
    return struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", qtype, 1)

def _dns_reply(name: str, ip: str, qtype: int = 1, tid: int = 0x1337) -> bytes:
    labels = b"".join(bytes([len(l)]) + l.encode() for l in name.split(".")) + b"\x00"
    ans = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, 4) + socket.inet_aton(ip)
    return struct.pack("!HHHHHH", tid, 0x8180, 1, 1, 0, 0) + labels + struct.pack("!HH", qtype, 1) + ans

def _arp(op: int, sha: bytes, spa: str, tha: bytes, tpa: str) -> bytes:
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, op) + sha + socket.inet_aton(spa) + tha + socket.inet_aton(tpa)

def _client_hello(sni: str, ver: int = 0x0303) -> bytes:
    """Minimal but parseable TLS 1.2 ClientHello with SNI + a few extensions."""
    rand = b"\x11" * 32
    sid = b""
    # include a couple of weak ciphers intentionally for the demo finding
    ciphers = [0xC02F, 0xC030, 0x009C, 0x002F, 0x000A, 0x0005]  # incl. 3DES + RC4
    cs = b"".join(_u16(c) for c in ciphers)
    # extensions: SNI(0), supported_groups(10), ec_point_formats(11), alpn(16), versions(43)
    sni_b = sni.encode()
    sni_ext = _u16(0) + _u16(5 + len(sni_b)) + _u16(3 + len(sni_b)) + bytes([0]) + _u16(len(sni_b)) + sni_b
    groups = _u16(10) + _u16(8) + _u16(6) + _u16(0x001d) + _u16(0x0017) + _u16(0x0018)
    ecpf = _u16(11) + _u16(2) + bytes([1, 0])
    alpn_list = b"\x02h2\x08http/1.1"
    alpn = _u16(16) + _u16(2 + len(alpn_list)) + _u16(len(alpn_list)) + alpn_list
    vers = _u16(43) + _u16(5) + bytes([4]) + _u16(0x0304) + _u16(0x0303)
    exts = sni_ext + groups + ecpf + alpn + vers
    body = _u16(ver) + rand + bytes([len(sid)]) + sid + _u16(len(cs)) + cs + bytes([1, 0]) + _u16(len(exts)) + exts
    hs = bytes([0x01]) + len(body).to_bytes(3, "big") + body
    rec = bytes([0x16]) + _u16(0x0301) + _u16(len(hs)) + hs
    return rec

def build_demo_pcap(path: Path) -> Path:
    """Write a synthetic LE-usec pcap embedding the scenarios OPcap detects."""
    MAC_A = bytes.fromhex("aa0000000001")
    MAC_B = bytes.fromhex("bb0000000002")
    MAC_C = bytes.fromhex("cc0000000003")
    MAC_GW = bytes.fromhex("deadbeef0001")
    A, B, C, DNS, EXT = "10.0.0.10", "10.0.0.20", "10.0.0.30", "10.0.0.53", "203.0.113.50"
    FTP, WEB, C2, MAIL = "10.0.0.21", "10.0.0.80", "198.51.100.66", "10.0.0.25"
    frames: List[Tuple[float, bytes]] = []
    t = 1_700_000_000.0

    def add(payload: bytes, dt: float = 0.01) -> None:
        nonlocal t
        frames.append((t, payload)); t += dt

    # ARP request + two conflicting replies (spoof demo)
    add(_eth(bytes.fromhex("ffffffffffff"), MAC_A, 0x0806,
             _arp(1, MAC_A, A, bytes(6), B)))
    add(_eth(MAC_A, MAC_B, 0x0806, _arp(2, MAC_B, B, MAC_A, A)))
    add(_eth(MAC_A, MAC_C, 0x0806, _arp(2, MAC_C, B, MAC_A, A)))  # conflict!

    # DNS: normal + DGA-like + NXDOMAIN burst seed
    q = _dns_query("www.owlsec.org")
    add(_eth(MAC_GW, MAC_A, 0x0800, _ipv4(A, DNS, 17, _udp(53000, 53, q, A, DNS))))
    add(_eth(MAC_A, MAC_GW, 0x0800, _ipv4(DNS, A, 17, _udp(53, 53000, _dns_reply("www.owlsec.org", EXT), DNS, A))))
    dga = "xk9q2m7p4v8n3w6r1t5y0u" + "abcdef.evil.example"
    add(_eth(MAC_GW, MAC_A, 0x0800, _ipv4(A, DNS, 17, _udp(53001, 53, _dns_query(dga), A, DNS))))
    for i in range(18):
        nm = f"node-{i:03d}-{hashlib.md5(str(i).encode()).hexdigest()[:16]}.dga.test"
        add(_eth(MAC_GW, MAC_C, 0x0800, _ipv4(C, DNS, 17, _udp(54000 + i, 53, _dns_query(nm, tid=0x2000 + i), C, DNS))), 0.005)

    # FTP cleartext login
    def tcp_stream(cli: str, srv: str, cport: int, sport: int, msgs: List[Tuple[str, bytes]],
                   cmac=MAC_A, smac=MAC_B, base_seq: int = 1000) -> None:
        cseq = base_seq; sseq = base_seq + 50000
        # handshake
        add(_eth(smac, cmac, 0x0800, _ipv4(cli, srv, 6, _tcp(cport, sport, cseq, 0, TCP_SYN, b"", cli, srv))))
        cseq += 1
        add(_eth(cmac, smac, 0x0800, _ipv4(srv, cli, 6, _tcp(sport, cport, sseq, cseq, TCP_SYN | TCP_ACK, b"", srv, cli))))
        sseq += 1
        add(_eth(smac, cmac, 0x0800, _ipv4(cli, srv, 6, _tcp(cport, sport, cseq, sseq, TCP_ACK, b"", cli, srv))))
        for who, data in msgs:
            if who == "c":
                add(_eth(smac, cmac, 0x0800, _ipv4(cli, srv, 6, _tcp(cport, sport, cseq, sseq, TCP_PSH | TCP_ACK, data, cli, srv))))
                cseq += len(data)
            else:
                add(_eth(cmac, smac, 0x0800, _ipv4(srv, cli, 6, _tcp(sport, cport, sseq, cseq, TCP_PSH | TCP_ACK, data, srv, cli))))
                sseq += len(data)

    tcp_stream(A, FTP, 41000, 21, [
        ("s", b"220 FTP Server ready.\r\n"),
        ("c", b"USER alice\r\n"),
        ("s", b"331 Password required.\r\n"),
        ("c", b"PASS Winter2024!\r\n"),
        ("s", b"230 Login successful.\r\n"),
        ("c", b"QUIT\r\n"),
    ], smac=MAC_B, base_seq=2000)

    # Telnet login
    tcp_stream(A, "10.0.0.23", 41001, 23, [
        ("s", b"Ubuntu 22.04\r\nlogin: "),
        ("c", b"bob\r\n"),
        ("s", b"Password: "),
        ("c", b"hunter2\r\n"),
        ("s", b"Welcome bob\r\n$ "),
    ], smac=MAC_C, base_seq=3000)

    # HTTP Basic + form POST + file download
    basic = base64.b64encode(b"admin:s3cr3t").decode()
    req1 = (f"GET /admin HTTP/1.1\r\nHost: intranet.local\r\nAuthorization: Basic {basic}\r\n"
            f"User-Agent: OPcapDemo/1.0\r\n\r\n").encode()
    resp1 = b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\nContent-Type: text/plain\r\n\r\nOK dashboard"
    form = b"username=eve&password=Passw0rd%21&submit=1"
    req2 = (b"POST /login HTTP/1.1\r\nHost: intranet.local\r\nContent-Type: application/x-www-form-urlencoded\r\n"
            b"Content-Length: " + str(len(form)).encode() + b"\r\nUser-Agent: OPcapDemo/1.0\r\n\r\n" + form)
    body3 = b"%PDF-1.4 demo carved object for OPcap\n" + b"A" * 64
    req3 = b"GET /report.pdf HTTP/1.1\r\nHost: intranet.local\r\nUser-Agent: OPcapDemo/1.0\r\n\r\n"
    resp3 = (b"HTTP/1.1 200 OK\r\nContent-Type: application/pdf\r\nContent-Length: "
             + str(len(body3)).encode() + b"\r\n\r\n" + body3)
    tcp_stream(A, WEB, 41002, 80, [
        ("c", req1), ("s", resp1),
        ("c", req2), ("s", b"HTTP/1.1 302 Found\r\nLocation: /\r\nContent-Length: 0\r\n\r\n"),
        ("c", req3), ("s", resp3),
    ], smac=MAC_GW, base_seq=4000)

    # SMTP AUTH PLAIN
    plain = base64.b64encode(b"\x00mailer\x00SmtpP@ss").decode()
    tcp_stream(A, MAIL, 41003, 25, [
        ("s", b"220 mail.local ESMTP\r\n"),
        ("c", b"EHLO client.local\r\n"),
        ("s", b"250-Hello\r\n250 AUTH PLAIN LOGIN\r\n"),
        ("c", f"AUTH PLAIN {plain}\r\n".encode()),
        ("s", b"235 Authentication succeeded\r\n"),
    ], smac=MAC_GW, base_seq=5000)

    # TLS ClientHello with SNI
    ch = _client_hello("secure.owlsec.org")
    tcp_stream(A, EXT, 41004, 443, [("c", ch)], smac=MAC_GW, base_seq=6000)

    # Port scan: many SYNs from C to B
    for i, port in enumerate(list(range(20, 45)) + [80, 443, 445, 3389, 8080]):
        add(_eth(MAC_B, MAC_C, 0x0800,
                 _ipv4(C, B, 6, _tcp(50000 + i, port, 100000 + i, 0, TCP_SYN, b"", C, B))), 0.002)

    # Beaconing C2: small UDP payloads every ~10s
    for i in range(8):
        payload = bytes([0xC2, i, 0x00, 0x01]) + b"hb"
        add(_eth(MAC_GW, MAC_A, 0x0800,
                 _ipv4(A, C2, 17, _udp(4444, 4444, payload, A, C2))), 10.0)

    # Write classic pcap LE usec
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for ts, frame in frames:
            sec = int(ts); usec = int(round((ts - sec) * 1_000_000))
            f.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            f.write(frame)
    return path
