from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import collections
import gzip
import hashlib
import re
import statistics
import sys
import time

from .app_decoders import DNS_RCODES, KNOWN_JA3, http_body, looks_http_request, looks_http_response, parse_client_hello, parse_dhcp, parse_dns, parse_http_head, parse_server_hello
from .capture_reader import CaptureError, CaptureReader, LINKTYPES
from .config import CONFIG, _CARVE_DIR
from .finding_model import finding, human_bytes, mask, shannon
from .grading import compute_grade
from .protocol_decoders import PLAINTEXT_PORTS, TCP_ACK, TCP_SYN, WELL_KNOWN, decode, is_broadcastish, is_private
from .report_model import CaptureReport
from .stream_creds import Flow, FlowKey, extract_credentials

# ═══════════════════════════════════════════════════════════════
# ANALYSIS ENGINE + DETECTION MODULES
# ═══════════════════════════════════════════════════════════════


def analyse(path: str, modules: Optional[List[str]] = None,
            progress: bool = False, max_packets: Optional[int] = None) -> CaptureReport:
    """Read a capture file and produce a CaptureReport. Never raises for bad packets."""
    rep = CaptureReport()
    rep.path = str(Path(path).expanduser())
    mods = set(m.lower() for m in (modules or ["all"]))
    do_all = "all" in mods
    limit = max_packets if max_packets is not None else int(CONFIG.get("max_packets", 2_000_000))
    max_stream = int(CONFIG.get("max_stream_bytes", 4_194_304))
    reader = CaptureReader(rep.path)
    t0 = time.time()
    try:
        iterator = iter(reader)
    except CaptureError as e:
        rep.warnings.append(str(e))
        rep.findings.append(finding("integrity", "open", "critical",
                                    "Cannot open capture", str(e),
                                    "Provide a valid pcap/pcapng file."))
        rep.grade = compute_grade(rep)
        return rep

    # First pass: decode + aggregate
    syn_targets: Dict[str, set] = collections.defaultdict(set)   # src → {dst:ports}
    syn_hosts: Dict[str, set] = collections.defaultdict(set)     # src → {dst hosts}
    beacon_times: Dict[Tuple[str, str], List[float]] = collections.defaultdict(list)
    arp_who_has: Dict[str, List[Tuple[float, str]]] = collections.defaultdict(list)

    for no, raw in enumerate(iterator, 1):
        if no > limit:
            rep.warnings.append(f"packet limit {limit} reached; remaining packets ignored")
            break
        if progress and no % 500 == 0:
            sys.stderr.write(f"\r  parsing… {no:,} packets  {human_bytes(sum(p.length for p in rep.packets[-1:] or [raw]) * no)}")
            sys.stderr.flush()
        pkt = decode(raw, no)
        rep.packets.append(pkt)
        if pkt.malformed:
            rep.malformed += 1
        # protocol hierarchy (bytes)
        for layer in pkt.layers:
            rep.proto_bytes[layer] += pkt.length
        if pkt.proto is not None:
            rep.proto_bytes[pkt.l4.lower()] += 0  # ensure key
            rep.proto_bytes[pkt.l4.lower()] += pkt.length
        # talkers
        for ip in (pkt.src, pkt.dst):
            if ip:
                rep.talkers[ip]["bytes"] += pkt.length
                rep.talkers[ip]["packets"] += 1
        # flows
        if pkt.src and pkt.dst and pkt.sport is not None and pkt.dport is not None and pkt.proto in (6, 17):
            key = FlowKey.make(pkt.src, pkt.sport, pkt.dst, pkt.dport, pkt.proto)
            fl = rep.flows.get(key)
            if fl is None:
                fl = Flow(key, pkt.src, pkt.dst, pkt.sport, pkt.dport, pkt.proto, pkt.ts)
                rep.flows[key] = fl
                for ip in (pkt.src, pkt.dst):
                    rep.talkers[ip]["flows"] += 1
                for port in (pkt.sport, pkt.dport):
                    rep.port_stats[port]["flows"] += 1
            fl.add(pkt, max_stream)
            for port in (pkt.sport, pkt.dport):
                rep.port_stats[port]["bytes"] += pkt.length
                rep.port_stats[port]["packets"] += 1
            # scan / sweep signals
            if pkt.proto == 6 and (pkt.flags & TCP_SYN) and not (pkt.flags & TCP_ACK):
                syn_targets[pkt.src].add((pkt.dst, pkt.dport))
                syn_hosts[pkt.src].add(pkt.dst)
            # beacon candidates: small periodic UDP/TCP to same peer
            if pkt.payload and len(pkt.payload) < 256 and not is_broadcastish(pkt.dst or ""):
                beacon_times[(pkt.src or "", pkt.dst or "")].append(pkt.ts)
        # ARP
        if pkt.arp:
            a = pkt.arp
            if a["op"] == 1:  # request
                arp_who_has[a["tpa"]].append((pkt.ts, a["sha"]))
            elif a["op"] == 2:
                rep.arp_map[a["spa"]].add(a["sha"])
        # per-packet app decode (UDP mainly)
        if do_all or "dns" in mods:
            if pkt.proto == 17 and pkt.payload and (pkt.sport == 53 or pkt.dport == 53
                                                     or pkt.sport == 5353 or pkt.dport == 5353):
                dns = parse_dns(pkt.payload)
                if dns:
                    for q in dns["questions"]:
                        entry = {"ts": pkt.ts, "src": pkt.src, "dst": pkt.dst,
                                 "qr": dns["qr"], "rcode": DNS_RCODES.get(dns["rcode"], dns["rcode"]),
                                 "qname": q["name"], "qtype": q["type"],
                                 "answers": [a["data"] for a in dns["answers"] if a["name"] == q["name"]
                                             or a["type"] in ("A", "AAAA", "CNAME")]}
                        if not dns["answers"]:
                            entry["answers"] = [a["data"] for a in dns["answers"]]
                        rep.dns_log.append(entry)
                    pkt.app = "DNS"
        if do_all or "dhcp" in mods:
            if pkt.proto == 17 and pkt.payload and (pkt.sport in (67, 68) or pkt.dport in (67, 68)):
                dhcp = parse_dhcp(pkt.payload)
                if dhcp:
                    dhcp["ts"] = pkt.ts; dhcp["src"] = pkt.src; dhcp["dst"] = pkt.dst
                    rep.dhcp_log.append(dhcp)
                    pkt.app = "DHCP"
        if do_all or "tls" in mods:
            if pkt.proto == 6 and pkt.payload and pkt.payload[:1] == b"\x16":
                ch = parse_client_hello(pkt.payload)
                if ch:
                    ch.update({"ts": pkt.ts, "src": pkt.src, "dst": pkt.dst,
                               "sport": pkt.sport, "dport": pkt.dport, "kind": "ClientHello"})
                    rep.tls_log.append(ch)
                    pkt.app = "TLS"
                else:
                    sh = parse_server_hello(pkt.payload)
                    if sh:
                        sh.update({"ts": pkt.ts, "src": pkt.src, "dst": pkt.dst,
                                   "sport": pkt.sport, "dport": pkt.dport, "kind": "ServerHello"})
                        rep.tls_log.append(sh)
                        pkt.app = "TLS"

    if progress:
        sys.stderr.write("\r" + " " * 60 + "\r")

    rep.meta = {
        "path": rep.path, "format": reader.format, "version": reader.version,
        "endian": "LE" if reader.endian == "<" else "BE",
        "snaplen": reader.snaplen, "linktypes": [
            {"id": lt, "name": LINKTYPES.get(lt, f"unknown-{lt}")} for lt in reader.linktypes
        ],
        "interfaces": reader.interfaces, "records": reader.records,
        "skipped_blocks": reader.skipped_blocks, "truncated": reader.truncated,
        "compressed": reader.compressed, "file_size": reader.file_size,
        "app": reader.app, "os": reader.os, "hw": reader.hw,
        "comments": reader.comments, "parse_seconds": round(time.time() - t0, 3),
        "packets_decoded": len(rep.packets), "malformed": rep.malformed,
        "flows": len(rep.flows),
    }
    rep.warnings.extend(reader.warnings)
    rep.truncated = reader.truncated

    # Second pass: streams → HTTP / credentials / carving
    if do_all or mods & {"http", "creds", "carve", "plaintext"}:
        _analyse_streams(rep, mods, do_all)

    # Detection modules
    if do_all or "creds" in mods:
        _detect_credentials(rep)  # already filled by stream pass; just tag findings
    if do_all or "plaintext" in mods:
        _detect_plaintext(rep)
    if do_all or "recon" in mods or "scan" in mods:
        _detect_scans(rep, syn_targets, syn_hosts)
    if do_all or "c2" in mods or "beacon" in mods:
        _detect_beacons(rep, beacon_times)
    if do_all or "dns" in mods:
        _detect_dns(rep)
    if do_all or "tls" in mods:
        _detect_tls(rep)
    if do_all or "l2" in mods or "arp" in mods:
        _detect_arp(rep)
    if do_all or "integrity" in mods:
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

def _analyse_streams(rep: CaptureReport, mods: set, do_all: bool) -> None:
    carve = CONFIG.get("carve_files", False) and (do_all or "carve" in mods)
    for fl in rep.flows.values():
        if fl.proto != 6:
            continue
        svc = fl.service_port()
        name = WELL_KNOWN.get(svc, "")
        data_ab = bytes(fl.payload_ab)
        data_ba = bytes(fl.payload_ba)
        # Orient client→server: prefer the side that looks like a request
        client_data, server_data = data_ab, data_ba
        peer = f"{fl.dst}:{fl.dport}"
        if looks_http_request(data_ba) and not looks_http_request(data_ab):
            client_data, server_data = data_ba, data_ab
            peer = f"{fl.src}:{fl.sport}"
        # HTTP
        if (do_all or "http" in mods or "carve" in mods) and (looks_http_request(client_data)
                                                              or svc in (80, 8080, 8000, 8888)):
            _http_from_stream(rep, fl, client_data, server_data, peer, carve)
            fl.apps.add("HTTP")
        # Cleartext protocol credentials
        if do_all or "creds" in mods or "plaintext" in mods:
            for pname, pdata in ((name or "TCP", client_data + b"\n" + server_data),):
                if pname in ("FTP", "Telnet", "POP3", "IMAP", "SMTP", "HTTP", "HTTP-Alt") or svc in PLAINTEXT_PORTS:
                    pname2 = PLAINTEXT_PORTS.get(svc, (pname,))[0] if svc in PLAINTEXT_PORTS else pname
                    for c in extract_credentials(pname2, pdata, peer=f"{fl.src}→{fl.dst}:{svc}"):
                        c["ts"] = fl.first
                        c["flow"] = fl.key.label()
                        rep.credentials.append(c)
            if name:
                fl.apps.add(name)

def _http_from_stream(rep: CaptureReport, fl: Flow, client: bytes, server: bytes,
                      peer: str, carve: bool) -> None:
    # Walk client requests and server responses in lock-step
    coff = soff = 0
    while coff < len(client) and looks_http_request(client[coff:]):
        head = parse_http_head(client[coff:])
        if not head or head.get("kind") != "request":
            break
        body, ccons = http_body(client[coff:], head)
        host = head["headers"].get("host", fl.dst or "")
        entry = {"ts": fl.first, "src": fl.src, "dst": fl.dst, "method": head.get("method", ""),
                 "uri": head.get("uri", ""), "host": host, "version": head.get("version", ""),
                 "user_agent": head["headers"].get("user-agent", ""),
                 "content_type": head["headers"].get("content-type", ""),
                 "status": 0, "bytes": len(body), "auth": "authorization" in head["headers"]}
        if soff < len(server) and looks_http_response(server[soff:]):
            rh = parse_http_head(server[soff:])
            if rh and rh.get("kind") == "response":
                entry["status"] = rh.get("status", 0)
                entry["server"] = rh["headers"].get("server", "")
                entry["resp_ct"] = rh["headers"].get("content-type", "")
                rbody, scons = http_body(server[soff:], rh)
                if carve and rh.get("complete_head") and rbody:
                    _carve_http(rep, fl, entry, rbody, rh)
                soff = soff + scons if scons > 0 else len(server)
        rep.http_log.append(entry)
        if ccons <= 0:
            break
        coff = coff + ccons if ccons > 0 else len(client)

def _carve_http(rep: CaptureReport, fl: Flow, entry: Dict[str, Any],
                body: bytes, rh: Dict[str, Any]) -> None:
    if not body or len(body) < 16:
        return
    ct = rh["headers"].get("content-type", "application/octet-stream").split(";")[0].strip()
    # gunzip if needed
    if "gzip" in rh["headers"].get("content-encoding", "").lower() or body[:2] == b"\x1f\x8b":
        try:
            body = gzip.decompress(body)
        except Exception:
            pass
    ext = { "text/html": ".html", "text/plain": ".txt", "application/json": ".json",
            "application/javascript": ".js", "text/css": ".css",
            "application/pdf": ".pdf", "image/png": ".png", "image/jpeg": ".jpg",
            "image/gif": ".gif", "application/zip": ".zip",
            "application/octet-stream": ".bin" }.get(ct, ".bin")
    # magic-based override
    if body[:4] == b"%PDF": ext = ".pdf"
    elif body[:8] == b"\x89PNG\r\n\x1a\n": ext = ".png"
    elif body[:3] == b"\xff\xd8\xff": ext = ".jpg"
    elif body[:4] == b"PK\x03\x04": ext = ".zip"
    elif body[:2] == b"MZ": ext = ".exe"
    uri = entry.get("uri", "/object")
    base = re.sub(r"[^A-Za-z0-9._-]", "_", Path(uri.split("?")[0]).stem or "object")[:40]
    digest = hashlib.sha256(body).hexdigest()[:16]
    fname = f"{digest}_{base}{ext}"
    try:
        _CARVE_DIR.mkdir(parents=True, exist_ok=True)
        target = _CARVE_DIR / fname
        if not target.exists():
            target.write_bytes(body)
        rec = {"path": str(target), "size": len(body), "sha256": hashlib.sha256(body).hexdigest(),
               "content_type": ct, "uri": uri, "host": entry.get("host", ""),
               "flow": fl.key.label()}
        rep.carved.append(rec)
        if ext == ".exe" or "octet-stream" in ct:
            rep.findings.append(finding(
                "transfer", "http_exe", "medium",
                f"HTTP transferred executable/binary ({human_bytes(len(body))})",
                f"{entry.get('host','')}{uri}",
                "Inspect the carved file; block unexpected binary downloads.",
                evidence=rec["sha256"][:32], mitre=["T1105"]))
    except OSError as e:
        rep.warnings.append(f"carve failed: {e}")

# ═══════════════════════════════════════════════════════════════
# DETECTION MODULES
# ═══════════════════════════════════════════════════════════════

def _detect_integrity(rep: CaptureReport) -> None:
    if rep.truncated or any("truncat" in w.lower() for w in rep.warnings):
        rep.findings.append(finding(
            "integrity", "truncated", "medium",
            "Capture appears truncated or corrupt",
            "; ".join(rep.warnings[:4]) or "EOF before expected end",
            "Re-export the capture; analysis covers only the readable prefix.",
            evidence=f"records={rep.meta.get('records', 0)}"))
    if rep.malformed:
        pct = 100.0 * rep.malformed / max(1, len(rep.packets))
        sev = "low" if pct < 5 else "medium"
        rep.findings.append(finding(
            "integrity", "malformed", sev,
            f"{rep.malformed} malformed packet(s) ({pct:.1f}%)",
            "Decoder skipped unreadable frames.",
            "Check for snaplen clipping or exotic link types."))
    if not rep.packets:
        rep.findings.append(finding(
            "integrity", "empty", "high", "No packets decoded",
            "File opened but yielded zero frames.",
            "Confirm the file is a valid pcap/pcapng."))
    else:
        rep.findings.append(finding(
            "integrity", "ok", "pass",
            f"Decoded {len(rep.packets):,} packet(s), {len(rep.flows):,} flow(s)",
            f"format={rep.meta.get('format')} version={rep.meta.get('version')}"))

def _detect_credentials(rep: CaptureReport) -> None:
    for c in rep.credentials:
        sev = "critical" if c.get("password") else "high"
        title = f"Cleartext credential via {c['proto']} ({c.get('method', '?')})"
        detail = f"user={mask(c.get('user', ''))}  pass={mask(c.get('password', ''))}  peer={c.get('peer', '')}"
        rep.findings.append(finding(
            "credentials", f"cred_{c['proto'].lower()}", sev, title, detail,
            "Force TLS for this service; rotate the exposed credential immediately.",
            evidence=c.get("flow", ""),
            mitre=["T1552", "T1040", "T1078"]))

def _detect_plaintext(rep: CaptureReport) -> None:
    seen_ports: Dict[int, int] = collections.Counter()
    for fl in rep.flows.values():
        for port in (fl.sport, fl.dport):
            if port in PLAINTEXT_PORTS and (fl.bytes_ab + fl.bytes_ba) > 0:
                seen_ports[port] += 1
    for port, n in sorted(seen_ports.items()):
        name, sev, fix = PLAINTEXT_PORTS[port]
        # Don't double-count if we already have a credential finding for same proto
        if any(f["check"] == f"cred_{name.lower()}" for f in rep.findings):
            sev = "medium" if sev == "high" else sev
        rep.findings.append(finding(
            "plaintext", f"plain_{port}", sev,
            f"Plaintext {name} traffic on port {port} ({n} flow(s))",
            f"{n} bidirectional flow(s) exchanged payload without TLS.",
            fix, mitre=["T1040", "T1071"]))

def _detect_scans(rep: CaptureReport, syn_targets: Dict[str, set],
                  syn_hosts: Dict[str, set]) -> None:
    pthr = int(CONFIG.get("scan_port_threshold", 25))
    hthr = int(CONFIG.get("sweep_host_threshold", 15))
    for src, targets in syn_targets.items():
        ports = {p for _, p in targets}
        hosts = syn_hosts.get(src, set())
        if len(ports) >= pthr:
            sample = ", ".join(str(p) for p in sorted(ports)[:12])
            more = f" …+{len(ports) - 12}" if len(ports) > 12 else ""
            rep.findings.append(finding(
                "recon", "port_scan", "high",
                f"Port scan from {src} — {len(ports)} unique ports / {len(hosts)} host(s)",
                f"SYN probes toward ports: {sample}{more}",
                "Block the scanner at the perimeter; investigate the source host.",
                evidence=f"src={src} ports={len(ports)}",
                mitre=["T1046", "T1595"]))
        elif len(hosts) >= hthr:
            rep.findings.append(finding(
                "recon", "host_sweep", "medium",
                f"Host sweep from {src} — {len(hosts)} destinations",
                f"SYN probes to many hosts (often one port).",
                "Correlate with inventory; rate-limit or quarantine the source.",
                evidence=f"src={src} hosts={len(hosts)}",
                mitre=["T1018", "T1046"]))
    # UDP port scan heuristic: many short UDP flows from one src
    udp_ports: Dict[str, set] = collections.defaultdict(set)
    for fl in rep.flows.values():
        if fl.proto == 17 and fl.packets <= 3:
            udp_ports[fl.src].add(fl.dport)
    for src, ports in udp_ports.items():
        if len(ports) >= pthr:
            rep.findings.append(finding(
                "recon", "udp_scan", "medium",
                f"UDP scan from {src} — {len(ports)} ports",
                "Many short UDP flows to distinct ports.",
                "Filter at the edge; identify the scanning tool.",
                mitre=["T1046", "T1595"]))

def _detect_beacons(rep: CaptureReport, beacon_times: Dict[Tuple[str, str], List[float]]) -> None:
    min_ev = int(CONFIG.get("beacon_min_events", 6))
    max_jit = float(CONFIG.get("beacon_max_jitter", 0.20))
    for (src, dst), times in beacon_times.items():
        times = sorted(set(times))  # unique timestamps
        if len(times) < min_ev:
            continue
        # Purely-internal chatter needs more events before we call it C2
        if is_private(dst) and is_private(src) and len(times) < min_ev + 3:
            continue
        deltas = [times[i + 1] - times[i] for i in range(len(times) - 1)]
        deltas = [d for d in deltas if 0.5 < d < 3600]
        if len(deltas) < min_ev - 1:
            continue
        mean = statistics.mean(deltas)
        if mean < 1.0:
            continue
        try:
            sd = statistics.pstdev(deltas)
        except statistics.StatisticsError:
            continue
        jitter = sd / mean if mean else 1.0
        if jitter <= max_jit:
            # confirm this isn't just DNS/NTP/known chatty service
            known = False
            for fl in rep.flows.values():
                if {fl.src, fl.dst} == {src, dst} and fl.service_port() in (53, 123, 5353, 1900, 67, 68):
                    known = True; break
            if known:
                continue
            sev = "high" if mean <= 120 else "medium"
            rep.findings.append(finding(
                "c2", "beacon", sev,
                f"Periodic beacon {src} → {dst} (μ={mean:.1f}s, jitter={jitter:.0%}, n={len(times)})",
                "Low-jitter recurring small payloads are a classic C2 heartbeat.",
                "Pivot on the destination; inspect JA3/SNI; block if untrusted.",
                evidence=f"{src}->{dst}",
                mitre=["T1071", "T1029", "T1573"]))

def _detect_dns(rep: CaptureReport) -> None:
    ent_thr = float(CONFIG.get("dns_entropy_threshold", 3.8))
    lab_max = int(CONFIG.get("dns_label_max", 40))
    # Aggregate query names
    qcounts: Dict[str, int] = collections.Counter()
    for e in rep.dns_log:
        if not e.get("qr"):
            qcounts[e["qname"].rstrip(".").lower()] += 1
    suspicious = 0
    for name, n in qcounts.items():
        if not name or name.endswith(".arpa") or name in (".", "localhost"):
            continue
        labels = name.split(".")
        longest = max(labels, key=len) if labels else ""
        ent = shannon(longest.lower())
        reasons = []
        if len(longest) >= lab_max:
            reasons.append(f"long label ({len(longest)})")
        if ent >= ent_thr and len(longest) >= 12 and re.fullmatch(r"[a-z0-9-]+", longest):
            # vowel ratio as a cheap DGA-ish signal
            vowels = sum(1 for c in longest if c in "aeiou")
            if vowels / max(1, len(longest)) < 0.2 or ent >= ent_thr + 0.3:
                reasons.append(f"high entropy {ent:.2f}")
        # DNS tunneling: many unique labels under same parent
        if reasons:
            suspicious += 1
            sev = "high" if "entropy" in " ".join(reasons) else "medium"
            rep.findings.append(finding(
                "dns", "dga", sev,
                f"Suspicious DNS name: {name}",
                f"{', '.join(reasons)}; queried {n}×",
                "Block the domain / sinkhole; inspect the querying host for malware.",
                evidence=name, mitre=["T1568.002", "T1071.004", "T1572"]))
    # NXDOMAIN burst
    nx = [e for e in rep.dns_log if e.get("qr") and e.get("rcode") == "NXDOMAIN"]
    if len(nx) >= 20:
        hosts = collections.Counter(e["src"] for e in nx)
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
    for ip, macs in rep.arp_map.items():
        if len(macs) >= 2:
            rep.findings.append(finding(
                "l2", "arp_spoof", "high",
                f"ARP conflict: {ip} claimed by {len(macs)} MACs",
                ", ".join(sorted(macs)),
                "Investigate for ARP spoofing / MITM; enable Dynamic ARP Inspection.",
                evidence=ip, mitre=["T1557.002"]))
    # gratuitous / flapping already covered; note quiet pass
    if rep.arp_map and not any(f["check"] == "arp_spoof" for f in rep.findings):
        rep.findings.append(finding(
            "l2", "arp_ok", "pass",
            f"ARP map: {len(rep.arp_map)} IP→MAC bindings, no conflicts",
            "No multi-MAC claims observed."))
