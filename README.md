<h1 align="center">🦉 OPcap</h1>

<p align="center"><b>Offline PCAP / PCAPNG Forensic Analyzer</b><br/>
flows · talkers · DNS/HTTP logs · cleartext creds · TLS SNI/JA3 · scan/beacon/DGA/ARP-spoof · HTTP carving</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OForensics-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OPcap/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED SECURITY TESTING USE ONLY · OFFLINE & READ-ONLY.** OPcap never
> captures traffic; it only reads capture files you are permitted to analyse.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OPcap is an offline forensic analyzer for capture files. It carries a
hand-written reader for classic pcap (LE/BE, µs/ns) and pcapng (SHB / IDB / EPB /
SPB), link-layer decoders (Ethernet, 802.1Q/QinQ, Linux SLL/SLL2, BSD
loopback/NULL, raw IPv4/IPv6), network/transport decoders (IPv4, IPv6 +
extension headers, TCP, UDP, ICMP/ICMPv6, ARP) and application decoders (DNS,
HTTP, DHCP, FTP, Telnet, SMTP, POP3, IMAP, TLS ClientHello with SNI / ALPN /
JA3). From that it builds a conversation table, top talkers, a protocol
hierarchy and DNS/HTTP logs; extracts cleartext credentials; detects port scans,
host sweeps, beaconing / C2, DGA / DNS tunnelling and ARP spoofing; carves HTTP
objects; and produces a weighted A+…F risk grade with MITRE ATT&CK tags and TXT /
MD / JSON / CSV / SARIF export.

## 💭 Why I built this

Opening a capture usually means Wireshark and a lot of clicking, or tshark
one-liners you half-remember. I wanted a single offline binary that reads the
file itself (no libpcap, no scapy), answers the triage questions immediately —
who talked to whom, what creds went in the clear, which TLS SNIs and JA3s, is
there a beacon or a scan — and grades the capture, so a `.pcap` becomes a report.

## ✨ Features

- **Readers** — classic pcap (LE/BE, µs/ns) and pcapng, hand-parsed
- **Link / net / transport** decoders — Ethernet, 802.1Q, SLL, loopback, raw;
  IPv4/IPv6 (+ext), TCP, UDP, ICMP/ICMPv6, ARP
- **App decoders** — DNS, HTTP, DHCP, FTP, Telnet, SMTP, POP3, IMAP,
  TLS ClientHello (SNI / ALPN / **JA3**)
- **Statistics** — conversations, top talkers, protocol hierarchy, DNS/HTTP logs
- **Credential extraction** — FTP / Telnet / HTTP Basic & forms / POP3 / IMAP / SMTP AUTH
- **Detections** — port scan, host sweep, beaconing / C2, DGA / DNS tunnelling, ARP spoofing
- **HTTP object carving** (Content-Length / chunked, gzip / deflate undone); an object that was not
  captured whole is saved as `.partial`
- **TCP streams** are put together by sequence number: repeated and disordered packets do no harm
- **Grade** — weighted A+…F with MITRE ATT&CK tags and remediation
- **Says what it did not see** — clipped packets, gaps, fragments, tunnels, unknown link types; a file with
  nothing readable gets no grade
- **Exports** — TXT / MD / JSON / CSV / SARIF / HTML, `--fail-on` CI gate
- **Self-test** (`--demo`) synthesises a sample capture
- Interactive menu-driven TUI and a full non-interactive CLI

## ⚙️ Requirements

- **OS:** Linux (Debian / Owl OS / Ubuntu / Kali / Arch)
- **Python:** 3.8+
- **Dependencies:** Python standard library only (no external pip packages required)

## 📥 Install

```bash
git clone https://github.com/owlsecx/OPcap.git
cd OPcap
pip install .          # installs the `OPcap` command
# or: python3 -m opcap
```

## 🚀 Usage

```bash
OPcap                                       # interactive menu
OPcap --demo                                # synthesise & analyse a sample capture
OPcap --path capture.pcap                   # full analysis
OPcap --path capture.pcapng --creds --tls   # creds + TLS focus
OPcap --path capture.pcap --recon --format sarif -o out.sarif --fail-on high
OPcap --path capture.pcap --carve --carve-dir ./objects -o report.html
OPcap --path capture.pcap --modules dns,tls --json
```

Other options: `--grade`, `--flows`, `--dns`, `--http`, `--c2`, `--plaintext`, `--l2`, `--min-severity`,
`--max-packets`, `--top`, `--no-mask`, `--mask`, `--quiet`, `--no-color`. With chosen modules the grade covers only these
and says so. Exit code: 0 done, 1 error or nothing that could be judged, 2 `--fail-on` reached or wrong option.

## 🗂️ Project layout

A Python package (`opcap/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `capture_reader`,
`protocol_decoders`, `app_decoders`, `stream_creds`, `report_model`,
`analysis_engine` (analysis + detection), `grading`, `rendering`, `exports`,
`demo_synth`, `htmlkit`, `interrupt`, `interactive_modules`, `main_menu`, `cli_non_interactive_mode` and
`entry_point`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OPcap/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
