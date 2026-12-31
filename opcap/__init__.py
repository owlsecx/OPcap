# OPcap — Offline PCAP / PCAPNG Forensic Analyzer
# A hand-written pcap (classic) and pcapng reader with Ethernet /
# 802.1Q / SLL / loopback / raw link layers and IPv4/IPv6/TCP/UDP/
# ICMP/ARP decoders, plus application decoders (DNS, HTTP, DHCP, FTP,
# Telnet, SMTP, POP3, IMAP, TLS ClientHello with SNI/ALPN/JA3). Builds
# conversation tables, top talkers, a protocol hierarchy and DNS/HTTP
# logs; extracts cleartext credentials; detects port scans, host
# sweeps, beaconing / C2, DGA / DNS tunnelling and ARP spoofing; carves
# HTTP objects; and produces a weighted A+…F risk grade with MITRE
# ATT&CK tags and TXT / MD / JSON / CSV / SARIF / HTML export. Strictly
# offline & read-only — never captures traffic. Standard library only.

__version__ = "2.0.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
