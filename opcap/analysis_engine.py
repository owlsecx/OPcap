from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import collections
import hashlib
import re
import statistics
import sys
import time
import zlib

from .app_decoders import DNS_RCODES, KNOWN_JA3, handshakes, http_body, looks_http_request, looks_http_response, parse_client_hello, parse_dhcp, parse_dns, parse_http_head, parse_server_hello
from .capture_reader import CaptureReader, LINKTYPES
from .config import CONFIG, carve_dir
from .finding_model import finding, harmless, human_bytes, mask, shannon
from .grading import compute_grade
from .protocol_decoders import PLAINTEXT_PORTS, TCP_ACK, TCP_SYN, WELL_KNOWN, decode, is_broadcastish, is_private
from .report_model import CaptureReport
from .stream_creds import Flow, FlowKey, extract_credentials, guess_protocol, http_credentials

# ═══════════════════════════════════════════════════════════════
# ANALYSIS ENGINE + DETECTION MODULES
# ═══════════════════════════════════════════════════════════════


MODULES = {"all", "flows", "dns", "http", "creds", "tls", "recon", "c2", "plaintext", "l2", "carve", "dhcp", "integrity"}
_ALIASES = {"scan": "recon", "beacon": "c2", "arp": "l2"}

def module_names(names: List[str]) -> List[str]:
    """Raises ValueError for one that does not exist."""
    out = [_ALIASES.get(n.strip().lower(), n.strip().lower()) for n in names if n.strip()]
    unknown = sorted(set(out) - MODULES)
    if unknown:
        raise ValueError(f"unknown module: {', '.join(unknown)} (known: {', '.join(sorted(MODULES))})")
    return out

def analyse(path: str, modules: Optional[List[str]] = None,
            progress: bool = False, max_packets: Optional[int] = None) -> CaptureReport:
    """Read a capture file and produce a CaptureReport. Bad packets are counted; a file
    that is no capture raises CaptureError."""
    rep = CaptureReport()
    rep.path = str(Path(path).expanduser())
    mods = set(module_names(modules or ["all"]))
    rep.mods = mods
    do_all = "all" in mods
    limit = max_packets if max_packets is not None else int(CONFIG.get("max_packets", 2_000_000))
    max_stream = int(CONFIG.get("max_stream_bytes", 4_194_304))
    reader = CaptureReader(rep.path)
    t0 = time.time()

    syn_targets: Dict[str, set] = collections.defaultdict(set)   # src → {(dst, port)}
    answered: set = set()                                        # (src, dst, port) that were accepted
    beacon_times: Dict[Tuple[str, str, int], List[float]] = collections.defaultdict(list)
    current: Dict[FlowKey, Flow] = {}
    clipped = fragments = 0
    tunnels: Dict[str, int] = collections.Counter()
    unknown: Dict[str, int] = collections.Counter()

    for no, raw in enumerate(reader, 1):
        if no > limit:
            rep.truncated = True
            rep.warnings.append(f"stopped after {limit:,} packets (max_packets): the others were not looked at")
            break
        if progress and no % 2000 == 0:
            sys.stderr.write(f"\r  parsing… {no:,} packets  {human_bytes(rep.bytes)}")
            sys.stderr.flush()
        pkt = decode(raw, no)
        rep.packets += 1
        rep.bytes += pkt.length
        if pkt.malformed:
            rep.malformed += 1
        if pkt.src:
            rep.understood += 1
        elif not pkt.malformed:
            unknown[pkt.layers[-1] if pkt.layers else "?"] += 1
        clipped += pkt.caplen < pkt.length
        fragments += "ipfrag" in pkt.layers
        for layer in dict.fromkeys(pkt.layers):
            rep.proto_bytes[layer] += pkt.length
        if pkt.proto in (4, 41, 47) or pkt.proto == 17 and pkt.dport in (4789, 8472):
            tunnels[pkt.l4] += 1
        for ip in dict.fromkeys((pkt.src, pkt.dst)):
            if ip:
                rep.talkers[ip]["bytes"] += pkt.length
                rep.talkers[ip]["packets"] += 1
        if pkt.src and pkt.dst and pkt.sport is not None and pkt.dport is not None and pkt.proto in (6, 17):
            fl = _flow_of(rep, current, pkt)
            fl.add(pkt, max_stream)
            for port in dict.fromkeys((pkt.sport, pkt.dport)):
                rep.port_stats[port]["bytes"] += pkt.length
                rep.port_stats[port]["packets"] += 1
            if pkt.proto == 6 and pkt.flags & TCP_SYN:
                if pkt.flags & TCP_ACK:
                    answered.add((pkt.dst, pkt.src, pkt.sport))
                else:
                    syn_targets[pkt.src].add((pkt.dst, pkt.dport))
            # beacon candidates: small periodic messages of the end that opened the connection
            if pkt.payload and len(pkt.payload) < 256 and pkt.src == fl.src and not is_broadcastish(pkt.dst):
                beacon_times[(pkt.src, pkt.dst, fl.dport)].append(pkt.ts)
        if pkt.arp:
            a = pkt.arp
            # a request tells the address of its sender just as a reply does
            if a["spa"] != "0.0.0.0":
                owners = rep.arp_map[a["spa"]]
                if not owners or owners[-1] != a["sha"]:
                    owners.append(a["sha"])
        if (do_all or "dns" in mods) and pkt.proto == 17 and pkt.payload and {pkt.sport, pkt.dport} & {53, 5353}:
            _log_dns(rep, pkt.payload, pkt.ts, pkt.src, pkt.dst)
        if (do_all or "dhcp" in mods) and pkt.proto == 17 and pkt.payload and {pkt.sport, pkt.dport} & {67, 68}:
            dhcp = parse_dhcp(pkt.payload)
            if dhcp:
                dhcp.update({"ts": pkt.ts, "src": pkt.src, "dst": pkt.dst})
                rep.dhcp_log.append(dhcp)

    if progress:
        sys.stderr.write("\r" + " " * 60 + "\r")

    rep.warnings.extend(reader.warnings)
    rep.truncated = rep.truncated or reader.truncated
    # what was not looked at must be said
    if clipped:
        rep.warnings.append(f"{clipped:,} packet(s) were stored only in part (snaplen): contents are missing")
    if fragments:
        rep.warnings.append(f"{fragments:,} IP fragment(s) were not put together")
    if tunnels:
        rep.warnings.append("not looked into tunnels: " + ", ".join(f"{k} ({n:,} packets)" for k, n in tunnels.items()))
    if unknown:
        rep.warnings.append("not understood: " + ", ".join(f"{k} ({n:,} packets)" for k, n in unknown.items()))

    for fl in rep.flows.values():
        fl.ab.build(); fl.ba.build()
    gaps = sum(fl.ab.gap or fl.ba.gap for fl in rep.flows.values())
    cuts = sum(fl.ab.cut or fl.ba.cut for fl in rep.flows.values())
    if gaps:
        rep.warnings.append(f"{gaps:,} TCP stream(s) lack packets: what follows the gap was not looked at")
    if cuts:
        rep.warnings.append(f"{cuts:,} TCP stream(s) are longer than {human_bytes(max_stream)} (max_stream_bytes): the rest was not looked at")

    if do_all or mods & {"http", "creds", "carve", "dns", "tls"}:
        _analyse_streams(rep, mods, do_all)

    rep.meta = {
        "path": rep.path, "format": reader.format, "version": reader.version,
        "endian": "LE" if reader.endian == "<" else "BE",
        "snaplen": reader.snaplen, "linktypes": [
            {"id": lt, "name": LINKTYPES.get(lt, f"unknown-{lt}")} for lt in reader.linktypes
        ],
        "interfaces": reader.interfaces, "records": reader.records,
        "skipped_blocks": reader.skipped_blocks, "truncated": rep.truncated,
        "compressed": reader.compressed, "file_size": reader.file_size,
        "app": reader.app, "os": reader.os, "hw": reader.hw,
        "comments": reader.comments, "parse_seconds": round(time.time() - t0, 3),
        "packets_decoded": rep.packets, "packets_understood": rep.understood, "bytes": rep.bytes, "malformed": rep.malformed,
        "flows": len(rep.flows),
    }
    for name in ("meta", "dns_log", "http_log", "tls_log", "dhcp_log", "credentials", "carved", "warnings"):
        setattr(rep, name, harmless(getattr(rep, name)))

    # Detection modules
    if do_all or "creds" in mods:
        _detect_credentials(rep)
    if do_all or "plaintext" in mods:
        _detect_plaintext(rep)
    if do_all or "recon" in mods:
        _detect_scans(rep, syn_targets, answered)
    if do_all or "c2" in mods:
        _detect_beacons(rep, beacon_times)
    if do_all or "dns" in mods:
        _detect_dns(rep)
    if do_all or "tls" in mods:
        _detect_tls(rep)
    if do_all or "l2" in mods:
        _detect_arp(rep)
    _detect_integrity(rep)

    # Deduplicate findings by (check, title, evidence[:80])
    seen = set()
    uniq = []
    for f in rep.findings:
        k = (f["check"], f["title"], f.get("evidence", "")[:80])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(f)
    rep.findings = uniq
    rep.grade = compute_grade(rep)
    rep.scanned = True
    return rep

def _flow_of(rep: CaptureReport, current: Dict[FlowKey, Flow], pkt: Any) -> Flow:
    """The connection of a packet; a new SYN on the same ports begins another one."""
    key = FlowKey.make(pkt.src, pkt.sport, pkt.dst, pkt.dport, pkt.proto)
    fl = current.get(key)
    opens = pkt.proto == 6 and pkt.flags & TCP_SYN and not pkt.flags & TCP_ACK
    if fl is not None and not (opens and fl.opened not in (None, pkt.seq)):
        if opens:
            fl.opened = pkt.seq
        return fl
    ends = (pkt.src, pkt.dst, pkt.sport, pkt.dport)
    reply = pkt.flags & TCP_SYN and pkt.flags & TCP_ACK if pkt.proto == 6 and pkt.flags & TCP_SYN else pkt.sport in WELL_KNOWN and pkt.dport not in WELL_KNOWN
    if reply:                                   # the capture began in the middle
        ends = (pkt.dst, pkt.src, pkt.dport, pkt.sport)
    fl = current[key] = Flow(key, *ends, pkt.proto, pkt.ts)
    if opens:
        fl.opened = pkt.seq
    rep.flows[(key, len(rep.flows))] = fl
    for ip in dict.fromkeys((pkt.src, pkt.dst)):
        rep.talkers[ip]["flows"] += 1
    for port in dict.fromkeys((pkt.sport, pkt.dport)):
        rep.port_stats[port]["flows"] += 1
    return fl

def _log_dns(rep: CaptureReport, payload: bytes, ts: float, src: str, dst: str) -> None:
    dns = parse_dns(payload)
    if not dns:
        return
    for q in dns["questions"]:
        rep.dns_log.append({"ts": ts, "src": src, "dst": dst, "qr": dns["qr"],
                            "rcode": DNS_RCODES.get(dns["rcode"], str(dns["rcode"])),
                            "qname": q["name"], "qtype": q["type"], "answers": [a["data"] for a in dns["answers"]]})

def _analyse_streams(rep: CaptureReport, mods: set, do_all: bool) -> None:
    carve = bool(CONFIG.get("carve_files", False)) and (do_all or "carve" in mods)
    creds = do_all or "creds" in mods
    for fl in rep.flows.values():
        client, server = fl.ab.data, fl.ba.data
        if fl.proto != 6 or not (client or server):
            continue
        peer = f"{fl.src}→{fl.dst}:{fl.dport}"
        if do_all or "tls" in mods:
            _log_tls(rep, fl)
        if (do_all or "dns" in mods) and fl.dport == 53:
            for data, ends, side in ((client, (fl.src, fl.dst), fl.ab), (server, (fl.dst, fl.src), fl.ba)):
                at = 0
                while at + 2 <= len(data):      # over TCP every message has its length in front
                    size = int.from_bytes(data[at:at + 2], "big")
                    _log_dns(rep, data[at + 2:at + 2 + size], side.time_at(at), *ends)
                    at += 2 + size
        found: List[Dict[str, Any]] = []
        if looks_http_request(client):
            fl.apps.add("HTTP")
            found = _http_from_stream(rep, fl, carve, peer)
        elif creds:
            proto = guess_protocol(client, server)
            if proto:
                fl.apps.add(proto)
                found = extract_credentials(proto, client, server, peer)
        if creds:
            for c in found:
                c.setdefault("ts", fl.first)
                c["flow"] = fl.key.label()
                rep.credentials.append(c)
        if fl.dport in WELL_KNOWN:
            fl.apps.add(WELL_KNOWN[fl.dport])

def _log_tls(rep: CaptureReport, fl: Flow) -> None:
    for side, ends in ((fl.ab, (fl.src, fl.dst, fl.sport, fl.dport)), (fl.ba, (fl.dst, fl.src, fl.dport, fl.sport))):
        for record in handshakes(side.data):
            hello, kind = parse_client_hello(record), "ClientHello"
            if not hello:
                hello, kind = parse_server_hello(record), "ServerHello"
            if hello:
                hello.update({"ts": side.time_at(0), "src": ends[0], "dst": ends[1], "sport": ends[2], "dport": ends[3], "kind": kind})
                rep.tls_log.append(hello)
                fl.apps.add("TLS")

def _http_from_stream(rep: CaptureReport, fl: Flow, carve: bool, peer: str) -> List[Dict[str, Any]]:
    """Walks through the requests and their responses in lock-step; returns the credentials."""
    client, server = fl.ab.data, fl.ba.data
    creds: List[Dict[str, Any]] = []
    coff = soff = 0
    while coff < len(client) and looks_http_request(client[coff:coff + 16]):
        head = parse_http_head(client[coff:])
        if not head:
            break
        body, used, _ = http_body(client[coff:], head)
        method = head["method"]
        entry = {"ts": fl.ab.time_at(coff), "src": fl.src, "dst": fl.dst, "method": method,
                 "uri": head["uri"], "host": head["headers"].get("host", fl.dst or ""), "version": head["version"],
                 "user_agent": head["headers"].get("user-agent", ""),
                 "content_type": head["headers"].get("content-type", ""),
                 "status": 0, "bytes": len(body), "auth": "authorization" in head["headers"]}
        for c in http_credentials(client[coff:coff + head["body_off"]].decode("latin-1"), head["uri"], entry["content_type"], body, peer):
            creds.append({**c, "ts": entry["ts"]})
        while soff < len(server) and looks_http_response(server[soff:soff + 8]):
            rh = parse_http_head(server[soff:])
            if not rh:
                soff = len(server)
                break
            rbody, used_s, complete = http_body(server[soff:], rh, method)
            soff += used_s
            if 100 <= rh["status"] < 200 and rh["status"] != 101:
                continue                        # "100 Continue" stands in front of the answer
            entry.update({"status": rh["status"], "server": rh["headers"].get("server", ""),
                          "resp_ct": rh["headers"].get("content-type", ""), "resp_bytes": len(rbody)})
            if rbody:
                _transfer(rep, fl, entry, rbody, rh, complete and rh["complete_head"], carve)
            break
        rep.http_log.append(entry)
        coff += used
        if method == "CONNECT" or entry["status"] == 101:   # something else is spoken from here on
            break
    return creds

MAX_UNPACK = 256 * 1024 * 1024

def _unpack(body: bytes, encoding: str) -> Tuple[bytes, str]:
    """The object as the browser saw it, and what could not be undone."""
    encoding = encoding.strip().lower()
    if encoding in ("", "identity"):
        return body, ""
    if encoding not in ("gzip", "x-gzip", "deflate"):
        return body, f"still packed ({encoding})"
    for wbits in ((47,) if "gzip" in encoding else (15, -15)):
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(body, MAX_UNPACK)
            return out, "" if d.eof else "unpacked only in part"
        except zlib.error:
            continue
    return body, f"still packed ({encoding}, damaged)"

_EXTENSIONS = {"text/html": ".html", "text/plain": ".txt", "application/json": ".json",
               "application/javascript": ".js", "text/javascript": ".js", "text/css": ".css",
               "application/pdf": ".pdf", "image/png": ".png", "image/jpeg": ".jpg",
               "image/gif": ".gif", "application/zip": ".zip", "application/gzip": ".gz"}
_MARKS = ((b"%PDF", ".pdf"), (b"\x89PNG\r\n\x1a\n", ".png"), (b"\xff\xd8\xff", ".jpg"), (b"PK\x03\x04", ".zip"),
          (b"MZ", ".exe"), (b"\x7fELF", ".elf"), (b"\x1f\x8b", ".gz"))

def _transfer(rep: CaptureReport, fl: Flow, entry: Dict[str, Any], packed: bytes, rh: Dict[str, Any], complete: bool, carve: bool) -> None:
    body, trouble = _unpack(packed, rh["headers"].get("content-encoding", ""))
    ct = rh["headers"].get("content-type", "application/octet-stream").split(";")[0].strip().lower()
    ext = next((e for mark, e in _MARKS if body.startswith(mark)), _EXTENSIONS.get(ct, ".bin"))
    if ext == ".exe" and b"PE\0\0" not in body[:4096]:
        ext = _EXTENSIONS.get(ct, ".bin")
    digest = hashlib.sha256(body).hexdigest()
    where = f"{entry['host']}{entry['uri']}"
    if ext in (".exe", ".elf"):
        rep.findings.append(finding(
            "transfer", "http_exe", "medium", f"Program transferred over HTTP ({human_bytes(len(body))})", where,
            "Look at the file (--carve); block unexpected downloads of programs.",
            evidence="sha256 " + digest, mitre=["T1105"]))
    if not carve:
        return
    if not complete:
        trouble = "; ".join(x for x in (trouble, "not all of it was captured") if x)
    base = re.sub(r"[^A-Za-z0-9._-]", "_", Path(entry["uri"].split("?")[0]).stem or "object")[:40]
    target = carve_dir() / f"{digest[:16]}_{base}{ext}{'.partial' if not complete else ''}"
    try:
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        target.write_bytes(body)
    except OSError as e:
        rep.warnings.append(f"object not saved: {e}")
        return
    rep.carved.append({"path": str(target), "size": len(body), "sha256": digest, "content_type": ct, "uri": entry["uri"],
                       "host": entry["host"], "flow": fl.key.label(), "complete": complete, "note": trouble})
# DETECTION MODULES
# ═══════════════════════════════════════════════════════════════

def _detect_integrity(rep: CaptureReport) -> None:
    if rep.warnings:
        rep.findings.append(finding(
            "integrity", "incomplete", "medium" if rep.truncated else "low",
            "Not everything could be looked at",
            "; ".join(rep.warnings),
            "Capture whole packets (snaplen 0) and export the file again.",
            evidence=f"records={rep.meta.get('records', 0)}"))
    if rep.malformed:
        pct = 100.0 * rep.malformed / max(1, rep.packets)
        sev = "low" if pct < 5 else "medium"
        rep.findings.append(finding(
            "integrity", "malformed", sev,
            f"{rep.malformed} malformed packet(s) ({pct:.1f}%)",
            "Decoder skipped unreadable frames.",
            "Check for snaplen clipping or exotic link types."))
    if not rep.understood:
        rep.findings.append(finding(
            "integrity", "empty", "high", "No packet could be judged",
            f"{rep.packets:,} packet(s) in the file, none with addresses that are understood here.",
            "Confirm the file is a valid pcap/pcapng."))
    else:
        rep.findings.append(finding(
            "integrity", "ok", "pass",
            f"Decoded {rep.understood:,} of {rep.packets:,} packet(s), {len(rep.flows):,} flow(s)",
            f"format={rep.meta.get('format')} version={rep.meta.get('version')}"))

def _detect_credentials(rep: CaptureReport) -> None:
    for c in rep.credentials:
        anonymous = c["proto"] == "FTP" and c["user"].lower() in ("anonymous", "ftp")
        sev = "info" if anonymous else "critical" if c.get("password") else "high"
        title = ("Anonymous FTP login" if anonymous else f"Cleartext credential via {c['proto']} ({c.get('method', '?')})")
        detail = f"user={mask(c.get('user', ''))}  pass={mask(c.get('password', ''))}  peer={c.get('peer', '')}"
        rep.findings.append(finding(
            "credentials", f"cred_{c['proto'].lower()}", sev, title, detail,
            "Force TLS for this service; rotate the exposed credential immediately.",
            evidence=f"{c.get('flow', '')} {mask(c.get('user', ''))}",
            mitre=["T1552", "T1040", "T1078"]))

def _detect_plaintext(rep: CaptureReport) -> None:
    seen_ports: Dict[int, int] = collections.Counter()
    for fl in rep.flows.values():
        if fl.dport in PLAINTEXT_PORTS and fl.bytes_ab + fl.bytes_ba > 0 and "TLS" not in fl.apps:
            seen_ports[fl.dport] += 1
    for port, n in sorted(seen_ports.items()):
        name, sev, fix = PLAINTEXT_PORTS[port]
        # Don't double-count if we already have a credential finding for same proto
        if any(f["check"] == f"cred_{name.lower()}" for f in rep.findings):
            sev = "medium" if sev == "high" else sev
        rep.findings.append(finding(
            "plaintext", f"plain_{port}", sev,
            f"Plaintext {name} traffic on port {port} ({n} flow(s))",
            f"{n} flow(s) carried data without TLS.",
            fix, mitre=["T1040", "T1071"]))

def _detect_scans(rep: CaptureReport, syn_targets: Dict[str, set], answered: set) -> None:
    """Only attempts that nobody accepted count: a browser opens connections to many hosts too."""
    pthr = int(CONFIG.get("scan_port_threshold", 25))
    hthr = int(CONFIG.get("sweep_host_threshold", 15))
    for src, targets in syn_targets.items():
        failed = {(dst, port) for dst, port in targets if (src, dst, port) not in answered}
        ports = {p for _, p in failed}
        hosts = {d for d, _ in failed}
        by_port: Dict[int, set] = collections.defaultdict(set)
        for dst, port in targets:
            if is_private(dst) and port not in (80, 443, 853):
                by_port[port].add(dst)
        port, wide = max(((p, len(d)) for p, d in by_port.items()), key=lambda x: x[1], default=(0, 0))
        if len(ports) >= pthr:
            sample = ", ".join(str(p) for p in sorted(ports)[:12])
            more = f" …+{len(ports) - 12}" if len(ports) > 12 else ""
            rep.findings.append(finding(
                "recon", "port_scan", "high",
                f"Port scan from {src} — {len(ports)} unique ports / {len(hosts)} host(s)",
                f"SYN without an accepting answer toward ports: {sample}{more}; {len(targets) - len(failed)} port(s) were open",
                "Block the scanner at the perimeter; investigate the source host.",
                evidence=f"src={src} ports={len(ports)}",
                mitre=["T1046", "T1595"]))
        elif len(hosts) >= hthr or wide >= hthr:
            rep.findings.append(finding(
                "recon", "host_sweep", "medium",
                f"Host sweep from {src} — {max(len(hosts), wide)} destinations",
                f"{len(hosts)} host(s) did not accept" + (f"; {wide} internal host(s) were asked on port {port}" if wide >= hthr else "") + ".",
                "Correlate with inventory; rate-limit or quarantine the source.",
                evidence=f"src={src} hosts={max(len(hosts), wide)}",
                mitre=["T1018", "T1046"]))
    udp_ports: Dict[Tuple[str, str], set] = collections.defaultdict(set)
    for fl in rep.flows.values():
        if fl.proto == 17 and fl.packets <= 3 and not fl.bytes_ba and not is_broadcastish(fl.dst):
            udp_ports[(fl.src, fl.dst)].add(fl.dport)
    for (src, dst), ports in udp_ports.items():
        # traceroute counts its ports up from 33434
        if len({p for p in ports if not 33434 <= p <= 33534}) >= pthr:
            rep.findings.append(finding(
                "recon", "udp_scan", "medium",
                f"UDP scan from {src} to {dst} — {len(ports)} ports",
                "Many short UDP flows to distinct ports without an answer.",
                "Filter at the edge; identify the scanning tool.",
                mitre=["T1046", "T1595"]))

def _detect_beacons(rep: CaptureReport, beacon_times: Dict[Tuple[str, str, int], List[float]]) -> None:
    min_ev = int(CONFIG.get("beacon_min_events", 6))
    max_jit = float(CONFIG.get("beacon_max_jitter", 0.20))
    for (src, dst, port), times in beacon_times.items():
        if port in (53, 123, 5353, 1900, 67, 68):          # these are asked regularly by nature
            continue
        times = sorted(set(times))  # unique timestamps
        if len(times) < min_ev:
            continue
        # Purely-internal chatter needs more events before we call it C2
        if is_private(dst) and is_private(src) and len(times) < min_ev + 3:
            continue
        # several packets of one message are one event
        events = [t for i, t in enumerate(times) if i == 0 or t - times[i - 1] >= 0.5]
        if len(events) < min_ev:
            continue
        deltas = [b - a for a, b in zip(events, events[1:])]
        mean = statistics.mean(deltas)
        if mean < 1.0:
            continue
        try:
            sd = statistics.pstdev(deltas)
        except statistics.StatisticsError:
            continue
        jitter = sd / mean if mean else 1.0
        if jitter <= max_jit:
            sev = "medium" if is_private(dst) and is_private(src) else "high"
            rep.findings.append(finding(
                "c2", "beacon", sev,
                f"Periodic beacon {src} → {dst}:{port} (every {mean:.1f}s, jitter {jitter:.0%}, {len(events)} times)",
                "Low-jitter recurring small payloads are a classic C2 heartbeat.",
                "Pivot on the destination; inspect JA3/SNI; block if untrusted.",
                evidence=f"{src}->{dst}:{port}",
                mitre=["T1071", "T1029", "T1573"]))

def _detect_dns(rep: CaptureReport) -> None:
    ent_thr = float(CONFIG.get("dns_entropy_threshold", 3.8))
    lab_max = int(CONFIG.get("dns_label_max", 40))
    # Aggregate query names
    qcounts: Dict[str, int] = collections.Counter()
    for e in rep.dns_log:
        if not e.get("qr"):
            qcounts[e["qname"].rstrip(".").lower()] += 1
    suspicious: Dict[str, List[Tuple[str, str]]] = collections.defaultdict(list)
    for name, n in qcounts.items():
        if not name or name.endswith((".arpa", ".local")) or name in (".", "localhost"):
            continue
        labels = name.split(".")
        longest = max(labels[:-1] or labels, key=len)
        ent = shannon(longest)
        reasons = []
        if len(longest) >= lab_max:
            reasons.append(f"long label ({len(longest)})")
        if ent >= ent_thr and len(longest) >= 12 and re.fullmatch(r"[a-z0-9-]+", longest):
            # vowel ratio as a cheap DGA-ish signal
            vowels = sum(1 for c in longest if c in "aeiou")
            if vowels / max(1, len(longest)) < 0.2 or ent >= ent_thr + 0.3:
                reasons.append(f"high entropy {ent:.2f}")
        if reasons:
            parent = ".".join(labels[labels.index(longest) + 1:]) or name
            suspicious[parent].append((name, f"{', '.join(reasons)}; queried {n}×"))
    for parent, names in suspicious.items():
        # one odd name is common with content networks, many below one domain are not
        rep.findings.append(finding(
            "dns", "dga", "high" if len(names) >= 5 else "medium" if len(names) >= 2 else "low",
            f"Suspicious DNS name: {names[0][0]}" if len(names) == 1 else f"{len(names)} suspicious DNS names below {parent}",
            "; ".join(f"{n} ({why})" for n, why in names[:5]) + (f"; and {len(names) - 5} more" if len(names) > 5 else ""),
            "Inspect the querying host for malware or a tunnel; block the domain if nobody knows it.",
            evidence=parent, mitre=["T1568.002", "T1071.004", "T1572"]))
    per_parent: Dict[str, set] = collections.defaultdict(set)
    for name in qcounts:
        labels = name.split(".")
        if len(labels) > 2 and not name.endswith((".arpa", ".local")):
            per_parent[".".join(labels[-2:])].add(name)
    for parent, names in per_parent.items():
        if len(names) >= 100 and sum(map(len, names)) / len(names) >= 40 and parent not in suspicious:
            rep.findings.append(finding(
                "dns", "tunnel_names", "medium", f"{len(names)} different long names below {parent}",
                "Data sent through DNS looks like this.", "Look at the querying host.", evidence=parent, mitre=["T1572", "T1048"]))
    # NXDOMAIN burst
    nx = [e for e in rep.dns_log if e.get("qr") and e.get("rcode") == "NXDOMAIN"]
    if len(nx) >= 20:
        hosts = collections.Counter(e["dst"] for e in nx)      # the answer goes to who asked
        top_src, top_n = hosts.most_common(1)[0]
        if top_n >= 15:
            rep.findings.append(finding(
                "dns", "nxdomain", "medium",
                f"NXDOMAIN burst from {top_src} ({top_n} failures)",
                "High NXDOMAIN rates often indicate DGA malware or misconfigured clients.",
                "Review the querying host; enable DNS response policy / sinkholing.",
                mitre=["T1568.002"]))
    # DNS TXT / NULL abuse
    txt_q = sum(1 for e in rep.dns_log if e.get("qtype") in ("TXT", "NULL") and not e.get("qr"))
    if txt_q >= 10:
        rep.findings.append(finding(
            "dns", "tunnel", "medium",
            f"Elevated DNS TXT/NULL queries ({txt_q})",
            "TXT/NULL records are frequently abused for tunneling / C2.",
            "Restrict recursive TXT where possible; inspect payloads.",
            mitre=["T1572", "T1071.004", "T1048"]))
    if not suspicious and qcounts:
        rep.findings.append(finding(
            "dns", "dns_ok", "pass",
            f"DNS log: {sum(qcounts.values())} queries, {len(qcounts)} unique names",
            "No strong DGA / tunneling indicators above thresholds."))

def _detect_tls(rep: CaptureReport) -> None:
    for t in rep.tls_log:
        if t.get("kind") != "ClientHello":
            continue
        if t.get("max_version", 0) < 0x0303:  # < TLS 1.2
            rep.findings.append(finding(
                "tls", "old_tls", "medium",
                f"Client offers obsolete TLS ({t.get('version_name')}) → {t.get('dst')}",
                f"SNI={t.get('sni') or '-'} JA3={t.get('ja3_md5', '')[:16]}…",
                "Disable TLS 1.0/1.1; prefer TLS 1.2+ / 1.3.",
                evidence=t.get("ja3_md5", ""), mitre=["T1573"]))
        if t.get("weak_ciphers"):
            rep.findings.append(finding(
                "tls", "weak_cipher", "low",
                f"ClientHello advertises weak ciphers → {t.get('dst')}",
                ", ".join(t["weak_ciphers"][:6]),
                "Update the client TLS stack; remove RC4/3DES/NULL suites."))
        tag = KNOWN_JA3.get(t.get("ja3_md5", ""))
        if tag:
            rep.findings.append(finding(
                "tls", "ja3_hit", "high",
                f"JA3 matches known tool fingerprint: {tag}",
                f"src={t.get('src')} dst={t.get('dst')} sni={t.get('sni') or '-'}",
                "Validate the process; quarantine if unexpected.",
                evidence=t.get("ja3_md5", ""), mitre=["T1573", "T1071"]))
    for t in rep.tls_log:
        if t.get("kind") == "ServerHello" and t.get("weak"):
            rep.findings.append(finding(
                "tls", "srv_weak", "medium",
                f"Server selected weak cipher {t['weak']} ({t.get('src')})",
                f"version={t.get('version_name')}",
                "Reconfigure the server cipher suite order.", mitre=["T1573"]))

def _detect_arp(rep: CaptureReport) -> None:
    for ip, changes in rep.arp_map.items():
        macs = sorted(set(changes))
        if len(macs) < 2:
            continue
        # a device that was replaced changes once, two that fight over an address go back and forth
        moved = len(changes) == len(macs) == 2
        rep.findings.append(finding(
            "l2", "arp_spoof", "medium" if moved else "high",
            f"ARP: {ip} changed its MAC address once" if moved else f"ARP conflict: {ip} claimed by {len(macs)} MACs",
            f"{' → '.join(changes[:8])}{' …' if len(changes) > 8 else ''}",
            "Investigate for ARP spoofing / MITM; enable Dynamic ARP Inspection.",
            evidence=ip, mitre=["T1557.002"]))
    # gratuitous / flapping already covered; note quiet pass
    if rep.arp_map and not any(f["check"] == "arp_spoof" for f in rep.findings):
        rep.findings.append(finding(
            "l2", "arp_ok", "pass",
            f"ARP map: {len(rep.arp_map)} IP→MAC bindings, no conflicts",
            "No multi-MAC claims observed."))
