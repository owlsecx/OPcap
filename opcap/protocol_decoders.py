from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import ipaddress
import socket
import struct

from .capture_reader import RawPacket

# ═══════════════════════════════════════════════════════════════
# PROTOCOL DECODERS — L2 / L3 / L4
# ═══════════════════════════════════════════════════════════════


ETH_IPV4, ETH_IPV6, ETH_ARP, ETH_VLAN, ETH_QINQ = 0x0800, 0x86DD, 0x0806, 0x8100, 0x88A8
ETHERTYPES = {0x0800: "IPv4", 0x86DD: "IPv6", 0x0806: "ARP", 0x8100: "802.1Q",
              0x88A8: "802.1ad", 0x88CC: "LLDP", 0x888E: "EAPOL", 0x8863: "PPPoE-D",
              0x8864: "PPPoE-S", 0x8847: "MPLS", 0x88E5: "MACsec", 0x9000: "Loopback"}
IPPROTO = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 41: "IPv6-in-IP", 47: "GRE",
           50: "ESP", 51: "AH", 58: "ICMPv6", 89: "OSPF", 103: "PIM", 112: "VRRP", 132: "SCTP"}
_IPV6_EXT = {0, 43, 44, 50, 51, 60, 135, 139, 140}

WELL_KNOWN: Dict[int, str] = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP",
    68: "DHCP", 69: "TFTP", 80: "HTTP", 88: "Kerberos", 110: "POP3", 111: "RPC", 123: "NTP",
    135: "MSRPC", 137: "NetBIOS-NS", 138: "NetBIOS-DGM", 139: "NetBIOS-SSN", 143: "IMAP",
    161: "SNMP", 162: "SNMP-Trap", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    514: "Syslog", 587: "Submission", 636: "LDAPS", 853: "DoT", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 1521: "Oracle", 1883: "MQTT", 1900: "SSDP", 2049: "NFS", 3306: "MySQL",
    3389: "RDP", 5060: "SIP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL", 5900: "VNC",
    5985: "WinRM", 6379: "Redis", 6667: "IRC", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    9200: "Elasticsearch", 11211: "Memcached", 27017: "MongoDB",
}

# Cleartext protocols and their secure successors
PLAINTEXT_PORTS: Dict[int, Tuple[str, str, str]] = {
    21:   ("FTP", "high", "Replace with SFTP/FTPS"),
    23:   ("Telnet", "high", "Replace with SSH"),
    80:   ("HTTP", "low", "Serve over HTTPS + HSTS"),
    8080: ("HTTP-Alt", "low", "Serve over HTTPS"),
    110:  ("POP3", "medium", "Use POP3S (995) or STARTTLS"),
    143:  ("IMAP", "medium", "Use IMAPS (993) or STARTTLS"),
    25:   ("SMTP", "low", "Enforce STARTTLS / MTA-STS"),
    69:   ("TFTP", "medium", "Avoid TFTP outside isolated provisioning nets"),
    161:  ("SNMP", "medium", "Use SNMPv3 with authPriv"),
    389:  ("LDAP", "medium", "Use LDAPS (636) or StartTLS + signing"),
    512:  ("rexec", "high", "Disable r-services; use SSH"),
    513:  ("rlogin", "high", "Disable r-services; use SSH"),
    514:  ("rsh/syslog", "low", "Use TLS syslog / SSH"),
    5900: ("VNC", "medium", "Tunnel VNC over SSH/VPN"),
    6379: ("Redis", "medium", "Enable TLS + AUTH, bind to localhost"),
    1883: ("MQTT", "low", "Use MQTT over TLS (8883)"),
}

def mac_str(b: bytes) -> str:
    return ":".join(f"{x:02x}" for x in b)

def ip4_str(b: bytes) -> str:
    return socket.inet_ntoa(b) if len(b) == 4 else "?"

def ip6_str(b: bytes) -> str:
    try:
        return socket.inet_ntop(socket.AF_INET6, b)
    except (OSError, ValueError, AttributeError):
        return ":".join(b[i:i + 2].hex() for i in range(0, 16, 2))

def is_private(ip: str) -> bool:
    """True for RFC1918 / loopback / link-local / multicast (not TEST-NET docs)."""
    try:
        a = ipaddress.ip_address(ip)
        if a.version == 4:
            n = int(a)
            rfc1918 = (
                (0x0A000000 <= n <= 0x0AFFFFFF) or          # 10.0.0.0/8
                (0xAC100000 <= n <= 0xAC1FFFFF) or          # 172.16.0.0/12
                (0xC0A80000 <= n <= 0xC0A8FFFF)             # 192.168.0.0/16
            )
            return rfc1918 or a.is_loopback or a.is_link_local or a.is_multicast
        return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
    except ValueError:
        return False

def is_broadcastish(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_multicast or ip.endswith(".255") or ip == "255.255.255.255" or a.is_unspecified
    except ValueError:
        return False

class Packet:
    """A decoded packet. Unknown fields stay None — decoding never raises."""
    __slots__ = ("no", "ts", "length", "caplen", "layers", "src_mac", "dst_mac", "ethertype",
                 "vlan", "src", "dst", "ipver", "proto", "ttl", "ip_id", "frag",
                 "sport", "dport", "flags", "seq", "ack", "win", "payload",
                 "icmp_type", "icmp_code", "arp", "malformed", "app")

    def __init__(self, no: int, ts: float, length: int, caplen: int):
        self.no = no; self.ts = ts; self.length = length; self.caplen = caplen
        self.layers: List[str] = []
        self.src_mac = self.dst_mac = None
        self.ethertype = None; self.vlan: List[int] = []
        self.src = self.dst = None; self.ipver = 0; self.proto = None
        self.ttl = None; self.ip_id = None; self.frag = False
        self.sport = self.dport = None; self.flags = 0; self.seq = 0; self.ack = 0; self.win = 0
        self.payload = b""; self.icmp_type = self.icmp_code = None
        self.arp: Optional[Dict[str, Any]] = None
        self.malformed: Optional[str] = None
        self.app: Optional[str] = None

    @property
    def l4(self) -> str:
        return IPPROTO.get(self.proto, str(self.proto)) if self.proto is not None else ""

TCP_FIN, TCP_SYN, TCP_RST, TCP_PSH, TCP_ACK, TCP_URG = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20

def tcp_flag_str(f: int) -> str:
    names = [(0x02, "S"), (0x10, "A"), (0x01, "F"), (0x04, "R"), (0x08, "P"), (0x20, "U"),
             (0x40, "E"), (0x80, "C")]
    return "".join(n for bit, n in names if f & bit) or "."

def decode(raw: RawPacket, no: int) -> Packet:
    p = Packet(no, raw.ts, raw.orig_len, len(raw.data))
    d = raw.data
    lt = raw.linktype
    try:
        et: Optional[int] = None
        off = 0
        if lt == 1:  # Ethernet
            if len(d) < 14:
                p.malformed = "short Ethernet frame"; return p
            p.dst_mac, p.src_mac = mac_str(d[0:6]), mac_str(d[6:12])
            et = struct.unpack("!H", d[12:14])[0]
            off = 14
            p.layers.append("eth")
            while et in (ETH_VLAN, ETH_QINQ) and len(d) >= off + 4:
                tci, et = struct.unpack("!HH", d[off:off + 4])
                p.vlan.append(tci & 0x0FFF)
                off += 4
                p.layers.append("vlan")
            if et == 0x8864 and len(d) >= off + 8:      # PPPoE carries IP
                kind = struct.unpack("!H", d[off + 6:off + 8])[0]
                p.layers.append("pppoe-s")
                et = {0x0021: ETH_IPV4, 0x0057: ETH_IPV6}.get(kind)
                off += 8
            if et is not None and et <= 1500:  # 802.3 length → LLC
                p.layers.append("llc"); p.ethertype = et; return p
        elif lt == 113:  # Linux cooked v1
            if len(d) < 16:
                p.malformed = "short SLL header"; return p
            et = struct.unpack("!H", d[14:16])[0]; off = 16
            alen = struct.unpack("!H", d[4:6])[0]
            p.src_mac = mac_str(d[6:6 + min(alen, 8)]) if alen else None
            p.layers.append("sll")
        elif lt == 276:  # Linux cooked v2
            if len(d) < 20:
                p.malformed = "short SLL2 header"; return p
            et = struct.unpack("!H", d[0:2])[0]; off = 20
            alen = d[11]
            p.src_mac = mac_str(d[12:12 + min(alen, 8)]) if alen else None
            p.layers.append("sll2")
        elif lt in (0, 108):  # BSD loopback / NULL
            if len(d) < 4:
                p.malformed = "short loopback header"; return p
            fam_le = struct.unpack("<I", d[:4])[0]
            fam_be = struct.unpack(">I", d[:4])[0]
            fam = fam_le if fam_le < 64 else fam_be
            et = ETH_IPV4 if fam == 2 else (ETH_IPV6 if fam in (10, 24, 28, 30) else None)
            off = 4
            p.layers.append("null")
        elif lt in (101, 12, 14, 228, 229):
            if not d:
                p.malformed = "empty raw packet"; return p
            v = d[0] >> 4
            et = ETH_IPV4 if v == 4 else (ETH_IPV6 if v == 6 else None)
            p.layers.append("raw")
        else:
            p.layers.append(f"linktype-{lt}")
            return p
        p.ethertype = et
        if et == ETH_IPV4:
            _decode_ipv4(p, d, off)
        elif et == ETH_IPV6:
            _decode_ipv6(p, d, off)
        elif et == ETH_ARP:
            _decode_arp(p, d, off)
        elif et is not None:
            p.layers.append(ETHERTYPES.get(et, f"0x{et:04x}").lower())
    except (struct.error, IndexError, ValueError) as e:
        p.malformed = f"decode error: {e}"
    return p

def _decode_arp(p: Packet, d: bytes, off: int) -> None:
    p.layers.append("arp")
    if len(d) < off + 28:
        p.malformed = "short ARP"; return
    htype, ptype, hlen, plen, op = struct.unpack("!HHBBH", d[off:off + 8])
    if hlen != 6 or plen != 4:
        return
    b = off + 8
    p.arp = {"op": op, "sha": mac_str(d[b:b + 6]), "spa": ip4_str(d[b + 6:b + 10]),
             "tha": mac_str(d[b + 10:b + 16]), "tpa": ip4_str(d[b + 16:b + 20])}
    p.src, p.dst = p.arp["spa"], p.arp["tpa"]

def _decode_ipv4(p: Packet, d: bytes, off: int) -> None:
    p.layers.append("ip")
    if len(d) < off + 20:
        p.malformed = "short IPv4 header"; return
    vihl, _tos, tot, ident, fragf, ttl, proto = struct.unpack("!BBHHHBB", d[off:off + 10])
    ihl = (vihl & 0x0F) * 4
    if ihl < 20:
        p.malformed = "bad IPv4 IHL"; return
    p.ipver = 4
    p.src, p.dst = ip4_str(d[off + 12:off + 16]), ip4_str(d[off + 16:off + 20])
    p.ttl, p.ip_id, p.proto = ttl, ident, proto
    frag_off = fragf & 0x1FFF
    more = bool(fragf & 0x2000)
    end = off + tot if tot and off + tot <= len(d) else len(d)
    if frag_off or more:
        p.frag = True
        p.layers.append("ipfrag")
        if frag_off:
            return
    _decode_l4(p, d[off + ihl:end])

def _decode_ipv6(p: Packet, d: bytes, off: int) -> None:
    p.layers.append("ipv6")
    if len(d) < off + 40:
        p.malformed = "short IPv6 header"; return
    plen, nxt, hop = struct.unpack("!HBB", d[off + 4:off + 8])
    p.ipver = 6
    p.src, p.dst = ip6_str(d[off + 8:off + 24]), ip6_str(d[off + 24:off + 40])
    p.ttl = hop
    cur = off + 40
    end = min(len(d), cur + plen) if plen else len(d)
    guard = 0
    while nxt in _IPV6_EXT and guard < 8 and cur + 2 <= end:
        guard += 1
        if nxt == 44:  # fragment
            p.frag = True
            p.layers.append("ipfrag")
            fo = struct.unpack("!H", d[cur + 2:cur + 4])[0] >> 3
            nxt = d[cur]; cur += 8
            if fo:
                p.proto = nxt; return
            continue
        if nxt in (50, 59):
            break
        hlen = (d[cur + 1] + 1) * 8 if nxt != 51 else (d[cur + 1] + 2) * 4
        nxt = d[cur]; cur += hlen
    p.proto = nxt
    _decode_l4(p, d[cur:end])

def _decode_l4(p: Packet, seg: bytes) -> None:
    proto = p.proto
    if proto == 6:
        p.layers.append("tcp")
        if len(seg) < 20:
            p.malformed = "short TCP header"; return
        sp, dp, seq, ack, offf, flags, win = struct.unpack("!HHIIBBH", seg[:16])
        doff = (offf >> 4) * 4
        if doff < 20:
            p.malformed = "bad TCP data offset"; doff = 20
        p.sport, p.dport, p.seq, p.ack, p.flags, p.win = sp, dp, seq, ack, flags | ((offf & 1) << 8), win
        p.payload = seg[doff:]
    elif proto == 17:
        p.layers.append("udp")
        if len(seg) < 8:
            p.malformed = "short UDP header"; return
        sp, dp, ulen = struct.unpack("!HHH", seg[:6])
        p.sport, p.dport = sp, dp
        p.payload = seg[8:ulen] if 8 <= ulen <= len(seg) else seg[8:]
    elif proto in (1, 58):
        p.layers.append("icmp" if proto == 1 else "icmpv6")
        if len(seg) >= 2:
            p.icmp_type, p.icmp_code = seg[0], seg[1]
            p.payload = seg[4:]
    elif proto is not None:
        p.layers.append(IPPROTO.get(proto, f"ipproto-{proto}").lower())
