# 🦉 OPcap

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0c10?style=flat-square"/>
  <img src="https://img.shields.io/badge/Category-OForensics-blue?style=flat-square"/>
  <img src="https://img.shields.io/badge/License-Source_by_2027-red?style=flat-square"/>
  <img src="https://img.shields.io/badge/Part%20of-OwlSec%20Toolkit-7b5ea7?style=flat-square"/>
  <img src="https://img.shields.io/badge/Version-1.0.0-cyan?style=flat-square"/>
</p>

> **OPcap** — Offline PCAP Forensic Analyzer

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

OPcap is an offline, read-only forensic analyzer for pcap and pcapng capture files. Built on the Python standard library, it reconstructs conversations and decodes link, network, transport and application protocols without replaying traffic. Findings are summarised with a weighted risk grade and MITRE ATT&CK references.

---

## ✨ Features

- Hand-written pcap/pcapng readers with decoders for IPv4/IPv6, TCP/UDP, DNS, HTTP, TLS and more
- Conversation table, top talkers, protocol hierarchy and port statistics
- Cleartext credential extraction from FTP, Telnet, HTTP, POP3, IMAP and SMTP
- Port-scan, host-sweep, beaconing/C2 and DGA/tunnelling heuristics
- ARP-spoofing detection and HTTP object carving
- Weighted A+ to F risk grade with severity filtering and multiple report formats

---

## ⚙️ Requirements

- **Linux**
- **No Python installation needed** — runs as a standalone executable

---

## 🚀 Usage

```bash
./OPcap -p capture.pcap --flows --dns --http
./OPcap -p capture.pcapng --modules all --format json -o report.json
./OPcap --demo --grade
./OPcap --help
```

---

## 📦 Part of OwlSec Toolkit

This tool is part of the **OwlSec** suite — a collection of 275+ security and privacy tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Owlsec LLC. All rights reserved — source will be published by 1 January 2027.

*Tools are distributed as pre-built executables until their source is published, by 1 January 2027 at the latest.*

---

## 🔍 Verification & Transparency

This tool is a pre-built executable until its source is published. These files let you see exactly what is inside it,
without the source:

- [`SBOM.cdx.json`](SBOM.cdx.json) — CycloneDX inventory: SHA-256 of this
  binary, bundled CPython version, and every bundled library with its exact
  version and license. Feed it to Grype, Trivy or Dependency-Track to audit
  our dependencies for CVEs yourself.
- [`THIRD-PARTY-NOTICES.md`](THIRD-PARTY-NOTICES.md) — the full license text
  of every third-party component, extracted from this binary.

**No telemetry, no analytics, no licence check-in.** This tool does not phone
home. Verify that claim yourself:

```bash
sudo strace -f -e trace=network ./OPcap --help   # watch every network call
firejail --net=none ./OPcap --help               # deny the network entirely
```

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)
