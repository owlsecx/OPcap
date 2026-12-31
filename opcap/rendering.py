from __future__ import annotations

from typing import List, Optional

from .colour_design_system import C, color
from .config import CONFIG
from .finding_model import CATEGORIES, MITRE, _SEV_RANK, fmt_ts, human_bytes, mask, sev_label
from .grading import grade_color, score_bar
from .protocol_decoders import IPPROTO, WELL_KNOWN, is_private, tcp_flag_str
from .report_model import CaptureReport
from .ui_primitives import info, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════


def render_meta(rep: CaptureReport) -> None:
    print_header("Capture Metadata")
    m = rep.meta
    rows = [
        ["File", m.get("path", "")],
        ["Format", f"{m.get('format')} v{m.get('version')} ({m.get('endian')})"],
        ["Size", human_bytes(m.get("file_size", 0)) + ("  [gzip]" if m.get("compressed") else "")],
        ["Snaplen", str(m.get("snaplen", 0))],
        ["Link types", ", ".join(f"{x['name']}({x['id']})" for x in m.get("linktypes", []))],
        ["Packets", f"{m.get('packets_decoded', 0):,}  (understood {m.get('packets_understood', 0):,}, malformed {m.get('malformed', 0):,})"],
        ["Flows", f"{m.get('flows', 0):,}"],
        ["Parse time", f"{m.get('parse_seconds', 0)}s"],
    ]
    if m.get("app"):
        rows.append(["Writer", m["app"]])
    if m.get("os"):
        rows.append(["OS", m["os"]])
    table(["Field", "Value"], rows)
    if rep.warnings:
        section("Parse Warnings")
        for w in rep.warnings:
            warn(w)

def render_talkers(rep: CaptureReport, n: Optional[int] = None) -> None:
    print_header("Top Talkers")
    n = n or int(CONFIG.get("top_n", 15))
    items = sorted(rep.talkers.items(), key=lambda kv: kv[1]["bytes"], reverse=True)[:n]
    rows = []
    for ip, st in items:
        priv = "priv" if is_private(ip) else "pub"
        rows.append([ip, priv, f"{st['packets']:,}", human_bytes(st["bytes"]), str(st["flows"])])
    table(["Address", "Scope", "Packets", "Bytes", "Flows"], rows)

def render_flows(rep: CaptureReport, n: Optional[int] = None) -> None:
    print_header("Conversations / Flows")
    n = n or int(CONFIG.get("top_n", 15))
    items = sorted(rep.flows.values(), key=lambda f: f.bytes, reverse=True)[:n]
    rows = []
    for fl in items:
        svc = WELL_KNOWN.get(fl.service_port(), str(fl.service_port()))
        rows.append([
            f"{fl.src}:{fl.sport}", f"{fl.dst}:{fl.dport}",
            IPPROTO.get(fl.proto, str(fl.proto)), svc,
            str(fl.packets), human_bytes(fl.bytes),
            f"{fl.duration():.2f}s",
            tcp_flag_str(fl.flags) if fl.proto == 6 else "-",
        ])
    table(["Src", "Dst", "Proto", "Svc", "Pkts", "Bytes", "Dur", "Flags"], rows)

def render_protocols(rep: CaptureReport) -> None:
    print_header("Protocol Hierarchy (bytes)")
    total = rep.bytes or 1
    # Prefer interesting layers
    order = ["eth", "vlan", "ip", "ipv6", "arp", "tcp", "udp", "icmp", "icmpv6",
             "dns", "http", "tls", "dhcp", "sll", "sll2"]
    shown = set()
    rows = []
    for name in order:
        if name in rep.proto_bytes:
            b = rep.proto_bytes[name]
            rows.append([name, human_bytes(b), f"{100 * b / total:.1f}%"])
            shown.add(name)
    for name, b in sorted(rep.proto_bytes.items(), key=lambda kv: -kv[1]):
        if name not in shown:
            rows.append([name, human_bytes(b), f"{100 * b / total:.1f}%"])
    table(["Layer", "Bytes", "% of capture"], rows)

def render_ports(rep: CaptureReport, n: Optional[int] = None) -> None:
    print_header("Port Statistics")
    n = n or int(CONFIG.get("top_n", 15))
    items = sorted(rep.port_stats.items(), key=lambda kv: kv[1]["bytes"], reverse=True)[:n]
    rows = []
    for port, st in items:
        rows.append([str(port), WELL_KNOWN.get(port, ""), f"{st['packets']:,}",
                     human_bytes(st["bytes"]), str(st["flows"])])
    table(["Port", "Service", "Packets", "Bytes", "Flows"], rows)

def render_dns(rep: CaptureReport, n: int = 40) -> None:
    print_header("DNS Query Log")
    if not rep.dns_log:
        info("No DNS messages decoded."); return
    queries = [e for e in rep.dns_log if not e.get("qr")]
    answers = {(e["dst"], e["qname"], e["qtype"]): ", ".join(e["answers"]) or e["rcode"] for e in rep.dns_log if e.get("qr")}
    rows = [[fmt_ts(e["ts"]), e["src"], e["qtype"], e["qname"], answers.get((e["src"], e["qname"], e["qtype"]), "(no answer)")] for e in queries[:n]]
    table(["Time", "Client", "Type", "Name", "Answer"], rows)
    info(f"Showing {len(rows)} of {len(queries)} queries")

def render_http(rep: CaptureReport, n: int = 40) -> None:
    print_header("HTTP Request Log")
    if not rep.http_log:
        info("No HTTP requests decoded."); return
    rows = []
    for e in rep.http_log[:n]:
        rows.append([fmt_ts(e["ts"]), e.get("method", ""),
                     f"{e.get('host', '')}{e.get('uri', '')}",
                     str(e.get("status") or "-"),
                     (e.get("user_agent") or "")[:28]])
    table(["Time", "Method", "URL", "Status", "User-Agent"], rows)
    if len(rep.http_log) > n:
        info(f"Showing {n} of {len(rep.http_log)} requests")

def render_tls(rep: CaptureReport, n: int = 30) -> None:
    print_header("TLS ClientHello / SNI / JA3")
    rows = []
    for t in rep.tls_log:
        if t.get("kind") != "ClientHello":
            continue
        rows.append([fmt_ts(t["ts"]), t.get("src", ""), t.get("dst", ""),
                     t.get("sni") or "-", t.get("version_name", ""),
                     t.get("ja3_md5", ""),
                     ",".join(t.get("alpn") or [])[:16]])
        if len(rows) >= n:
            break
    if not rows:
        info("No TLS ClientHello messages found."); return
    table(["Time", "Src", "Dst", "SNI", "Ver", "JA3", "ALPN"], rows)

def render_credentials(rep: CaptureReport) -> None:
    print_header("Extracted Cleartext Credentials")
    if not rep.credentials:
        ok("No cleartext credentials found.")
        return
    rows = []
    for c in rep.credentials:
        rows.append([c.get("proto", ""), c.get("method", ""),
                     mask(c.get("user", "")), mask(c.get("password", "")),
                     c.get("peer", "")[:40]])
    table(["Proto", "Method", "User", "Password", "Peer"], rows)
    warn(f"{len(rep.credentials)} credential(s) exposed — rotate immediately.")

def render_carved(rep: CaptureReport) -> None:
    print_header("Carved HTTP Objects")
    if not rep.carved:
        info("No objects carved (enable carve_files in Settings or --carve)."); return
    rows = [[c["sha256"][:16], human_bytes(c["size"]), c["content_type"][:24],
             (c.get("host", "") + c.get("uri", ""))[:40], c["path"]]
            for c in rep.carved]
    table(["SHA256", "Size", "Type", "URL", "Saved As"], rows, max_col=100)
    for c in rep.carved:
        if c["note"]:
            warn(f"{c['path'].rsplit('/', 1)[-1]}: {c['note']}")

def render_findings(rep: CaptureReport, categories: Optional[List[str]] = None,
                    show_pass: bool = True, min_severity: str = "info") -> None:
    print_header("Findings")
    min_r = _SEV_RANK.get(min_severity, 0)
    items = [f for f in rep.findings
             if (categories is None or f["category"] in categories)
             and _SEV_RANK.get(f["severity"], 0) >= min_r
             and (show_pass or f["severity"] != "pass")]
    # severity then category
    items.sort(key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["category"], f["title"]))
    if not items:
        ok("No findings at this severity."); return
    for f in items:
        print(f"  {sev_label(f['severity'])} {color(f['title'], C.WHITE)}")
        if f.get("detail"):
            wrap_print(f["detail"], indent=10)
        if f.get("mitre"):
            tags = ", ".join(f"{t} ({MITRE.get(t, '')})" for t in f["mitre"])
            wrap_print("MITRE: " + tags, indent=10, clr=C.MAGENTA)
        if f.get("fix"):
            wrap_print("Fix: " + f["fix"], indent=10, clr=C.GREEN)
        if f.get("evidence"):
            wrap_print("Evidence: " + f["evidence"], indent=10, clr=C.DIM)

def render_grade(rep: CaptureReport) -> None:
    print_header("Risk Grade")
    g = rep.grade
    letter = g.get("grade", "?")
    print()
    if g["score"] is None:
        warn(f"No grade: {g['scope']}.")
    else:
        print(f"  {color(letter, grade_color(letter) + C.BOLD)}  "
              f"{score_bar(g['score'])}  {g['score']}/100" + (f"  ({g['scope']})" if g["scope"] else ""))
    print()
    print(f"  {color('Critical', C.RED)} {g.get('critical', 0)}   "
          f"{color('High', C.RED)} {g.get('high', 0)}   "
          f"{color('Medium', C.ORANGE)} {g.get('medium', 0)}   "
          f"{color('Low', C.YELLOW)} {g.get('low', 0)}   "
          f"{color('Pass', C.GREEN)} {g.get('pass', 0)}")
    print()
    section("Category subscores")
    for cat, (name, w) in CATEGORIES.items():
        if cat not in rep.subscores:
            print(f"  │ {name:<24} " + color("not looked at", C.DIM))
            continue
        sc = rep.subscores[cat]
        print(f"  │ {name:<24} {score_bar(sc, 12)} {sc:3d}  "
              + color(f"(w={w})", C.DIM))

def render_remediation(rep: CaptureReport) -> None:
    print_header("Remediation Priorities")
    actions = [f for f in rep.findings if f["severity"] in ("critical", "high", "medium") and f.get("fix")]
    actions.sort(key=lambda f: -_SEV_RANK.get(f["severity"], 0))
    if not actions:
        ok("No urgent remediations.") if rep.grade["score"] is not None else warn("Nothing was judged.")
        return
    for i, f in enumerate(actions, 1):
        print(f"  {color(f'{i}.', C.CYAN)} {sev_label(f['severity'])} {f['title']}")
        wrap_print(f["fix"], indent=8, clr=C.WHITE)
        if f.get("mitre"):
            wrap_print("ATT&CK: " + ", ".join(f["mitre"]), indent=8, clr=C.DIM)

def render_report(rep: CaptureReport, verbose: bool = True,
                  min_severity: str = "info") -> None:
    render_meta(rep)
    render_grade(rep)
    render_findings(rep, show_pass=verbose, min_severity=min_severity)
    if verbose:
        render_talkers(rep)
        render_flows(rep)
        render_protocols(rep)
        render_ports(rep)
        render_dns(rep)
        render_http(rep)
        render_tls(rep)
        render_credentials(rep)
        if rep.carved:
            render_carved(rep)
        render_remediation(rep)
