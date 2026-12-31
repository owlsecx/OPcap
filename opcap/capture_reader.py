from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, Iterator, List, Tuple
import gzip
import io
import struct
import zlib

# ═══════════════════════════════════════════════════════════════
# CAPTURE FILE READER — pcap (classic) & pcapng, hand-parsed
# ═══════════════════════════════════════════════════════════════


LINKTYPES: Dict[int, str] = {
    0: "NULL/Loopback", 1: "Ethernet", 101: "Raw IP", 12: "Raw IP (BSD)",
    14: "Raw IP (OpenBSD)", 108: "OpenBSD Loopback", 113: "Linux SLL",
    228: "Raw IPv4", 229: "Raw IPv6", 276: "Linux SLL2",
    105: "IEEE 802.11", 127: "802.11 Radiotap", 9: "PPP", 50: "PPP HDLC",
}

_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),     # LE, microseconds
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),     # BE, microseconds
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000), # LE, nanoseconds
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000), # BE, nanoseconds
}
_PCAPNG_SHB = 0x0A0D0D0A
_BOM = 0x1A2B3C4D

class CaptureError(Exception):
    pass

class RawPacket:
    __slots__ = ("ts", "linktype", "data", "orig_len", "iface")
    def __init__(self, ts: float, linktype: int, data: bytes, orig_len: int, iface: int = 0):
        self.ts = ts; self.linktype = linktype; self.data = data
        self.orig_len = orig_len; self.iface = iface

class CaptureReader:
    """Streaming reader for pcap/pcapng that never raises on corrupt data.
    Problems are recorded in ``self.warnings``; iteration simply stops."""

    def __init__(self, path: str):
        self.path = path
        self.format = "unknown"
        self.version = ""
        self.endian = "<"
        self.snaplen = 0
        self.linktypes: List[int] = []
        self.interfaces: List[Dict[str, Any]] = []
        self.warnings: List[str] = []
        self.truncated = False
        self.records = 0
        self.skipped_blocks = 0
        self.file_size = 0
        self.compressed = False
        self.comments: List[str] = []
        self.hw = ""; self.os = ""; self.app = ""

    # ── open (transparent gzip) ──
    def _open(self) -> io.BufferedIOBase:
        p = Path(self.path).expanduser()
        if not p.is_file():
            raise CaptureError(f"file not found: {p}")
        self.file_size = p.stat().st_size
        f = open(p, "rb")
        head = f.read(2)
        f.seek(0)
        if head == b"\x1f\x8b":
            f.close()
            self.compressed = True
            return gzip.open(p, "rb")  # type: ignore[return-value]
        return f

    def __iter__(self) -> Iterator[RawPacket]:
        try:
            fh = self._open()
        except OSError as e:
            raise CaptureError(f"cannot open: {e}")
        with fh:
            try:
                magic = fh.read(4)
            except (OSError, EOFError, zlib.error) as e:
                raise CaptureError(f"read error: {e}")
            if len(magic) < 4:
                raise CaptureError("file too small to be a capture")
            if magic in _PCAP_MAGICS:
                yield from self._iter_pcap(fh, magic)
            elif struct.unpack("<I", magic)[0] == _PCAPNG_SHB:
                yield from self._iter_pcapng(fh, magic)
            else:
                raise CaptureError(f"unrecognised magic {magic.hex()} — not a pcap/pcapng file")

    def _readn(self, fh: Any, n: int) -> bytes:
        try:
            return fh.read(n)
        except (OSError, EOFError, zlib.error) as e:        # a damaged gzip or disk
            self.truncated = True
            self.warnings.append(f"the file cannot be read further: {e}")
            return b""

    # ── classic pcap ──
    def _iter_pcap(self, fh: Any, magic: bytes) -> Iterator[RawPacket]:
        e, div = _PCAP_MAGICS[magic]
        self.endian = e
        self.format = "pcap" + (" (nanosecond)" if div == 1_000_000_000 else "")
        hdr = self._readn(fh, 20)
        if len(hdr) < 20:
            self.truncated = True
            self.warnings.append("global header truncated")
            return
        vmaj, vmin, _tz, _sig, snap, network = struct.unpack(e + "HHiIII", hdr)
        self.version = f"{vmaj}.{vmin}"
        self.snaplen = snap
        lt = network & 0x0FFFFFFF
        self.linktypes = [lt]
        self.interfaces = [{"id": 0, "linktype": lt, "snaplen": snap, "name": "", "tsdiv": div}]
        if lt not in LINKTYPES:
            self.warnings.append(f"unknown link-type {lt}; packets kept but not decoded")
        limit = max(snap, 262144) * 4 if snap else 1 << 24
        while True:
            rh = self._readn(fh, 16)
            if not rh:
                return
            if len(rh) < 16:
                self.truncated = True
                self.warnings.append(f"record header #{self.records + 1} truncated")
                return
            sec, frac, incl, orig = struct.unpack(e + "IIII", rh)
            if incl > limit or incl > 0x4000000:
                self.truncated = True
                self.warnings.append(f"record #{self.records + 1}: implausible length {incl}; stopping")
                return
            data = self._readn(fh, incl)
            if len(data) < incl:
                self.truncated = True
                self.warnings.append(f"record #{self.records + 1} truncated "
                                     f"({len(data)}/{incl} bytes)")
                if data:
                    self.records += 1
                    yield RawPacket(sec + frac / div, lt, data, orig)
                return
            self.records += 1
            yield RawPacket(sec + frac / div, lt, data, orig)

    # ── pcapng ──
    def _parse_options(self, body: bytes, e: str) -> List[Tuple[int, bytes]]:
        opts: List[Tuple[int, bytes]] = []
        i = 0
        while i + 4 <= len(body):
            code, ln = struct.unpack(e + "HH", body[i:i + 4])
            i += 4
            if code == 0:
                break
            val = body[i:i + ln]
            opts.append((code, val))
            i += (ln + 3) & ~3
        return opts

    def _iter_pcapng(self, fh: Any, first: bytes) -> Iterator[RawPacket]:
        self.format = "pcapng"
        e = "<"
        pending = first
        section_ifaces: List[Dict[str, Any]] = []
        while True:
            bt_raw = pending if pending else self._readn(fh, 4)
            pending = b""
            if not bt_raw:
                return
            if len(bt_raw) < 4:
                self.truncated = True; self.warnings.append("block type truncated"); return
            blen_raw = self._readn(fh, 4)
            if len(blen_raw) < 4:
                self.truncated = True; self.warnings.append("block length truncated"); return
            if struct.unpack("<I", bt_raw)[0] == _PCAPNG_SHB:
                bom = self._readn(fh, 4)
                if len(bom) < 4:
                    self.truncated = True; self.warnings.append("SHB truncated"); return
                if struct.unpack("<I", bom)[0] == _BOM:
                    e = "<"
                elif struct.unpack(">I", bom)[0] == _BOM:
                    e = ">"
                else:
                    self.warnings.append("SHB has invalid byte-order magic"); return
                self.endian = e
                blen = struct.unpack(e + "I", blen_raw)[0]
                if blen < 28 or blen % 4 or blen > 0x1000000:
                    self.warnings.append(f"SHB has invalid length {blen}"); return
                rest = self._readn(fh, blen - 12)
                if len(rest) < blen - 12:
                    self.truncated = True; self.warnings.append("SHB body truncated"); return
                vmaj, vmin = struct.unpack(e + "HH", rest[:4])
                self.version = f"{vmaj}.{vmin}"
                for code, val in self._parse_options(rest[12:-4], e):
                    txt = val.decode("utf-8", "replace").rstrip("\x00")
                    if code == 1: self.comments.append(txt)
                    elif code == 2: self.hw = txt
                    elif code == 3: self.os = txt
                    elif code == 4: self.app = txt
                section_ifaces = []
                continue
            bt = struct.unpack(e + "I", bt_raw)[0]
            blen = struct.unpack(e + "I", blen_raw)[0]
            if blen < 12 or blen % 4 or blen > 0x4000000:
                self.truncated = True
                self.warnings.append(f"block 0x{bt:08x} invalid length {blen}; stopping")
                return
            body = self._readn(fh, blen - 8)
            if len(body) < blen - 8:
                self.truncated = True
                self.warnings.append(f"block 0x{bt:08x} truncated ({len(body)}/{blen - 8})")
                return
            body = body[:-4]  # trailing length
            if bt == 1:  # IDB
                if len(body) < 8:
                    self.warnings.append("IDB too short"); continue
                lt, _res, snap = struct.unpack(e + "HHI", body[:8])
                iface = {"id": len(self.interfaces), "linktype": lt, "snaplen": snap,
                         "name": "", "tsdiv": 1_000_000, "tsoff": 0}
                for code, val in self._parse_options(body[8:], e):
                    if code == 2:
                        iface["name"] = val.decode("utf-8", "replace").rstrip("\x00")
                    elif code == 9 and val:
                        r = val[0]
                        iface["tsdiv"] = (2 ** (r & 0x7F)) if r & 0x80 else (10 ** r)
                    elif code == 14 and len(val) >= 8:
                        iface["tsoff"] = struct.unpack(e + "q", val[:8])[0]
                section_ifaces.append(iface)
                self.interfaces.append(iface)
                if lt not in self.linktypes:
                    self.linktypes.append(lt)
                if lt not in LINKTYPES:
                    self.warnings.append(f"interface {iface['id']}: unknown link-type {lt}")
                self.snaplen = max(self.snaplen, snap)
            elif bt in (6, 3, 2):  # EPB, SPB, obsolete PB
                if not section_ifaces:
                    self.warnings.append("packet block before any IDB; skipped")
                    self.skipped_blocks += 1
                    continue
                if bt == 3:
                    if len(body) < 4:
                        continue
                    orig = struct.unpack(e + "I", body[:4])[0]
                    iface = section_ifaces[0]
                    snap = iface["snaplen"] or len(body) - 4
                    data = body[4:4 + min(orig, snap)]
                    ts = 0.0
                    iid = 0
                    if "packets without a time" not in " ".join(self.warnings):
                        self.warnings.append("the file holds packets without a time")
                else:
                    if len(body) < 20:
                        self.warnings.append("EPB too short"); continue
                    if bt == 6:
                        iid, th, tl, cap, orig = struct.unpack(e + "IIIII", body[:20])
                    else:
                        iid, _drops, th, tl, cap, orig = struct.unpack(e + "HHIIII", body[:20])
                    if iid >= len(section_ifaces):
                        self.warnings.append(f"EPB references unknown interface {iid}")
                        self.skipped_blocks += 1
                        continue
                    iface = section_ifaces[iid]
                    data = body[20:20 + cap]
                    if len(data) < cap:
                        self.truncated = True
                        self.warnings.append("EPB captured length exceeds block")
                    raw_ts = (th << 32) | tl
                    ts = raw_ts / iface["tsdiv"] + iface.get("tsoff", 0)
                self.records += 1
                yield RawPacket(ts, iface["linktype"], data, orig, iface["id"])
            elif bt in (4, 5, 0x0BAD, 0x40000BAD, 7, 0x0A, 9):
                self.skipped_blocks += 1  # NRB, ISB, custom, journal, DSB …
            else:
                self.skipped_blocks += 1
