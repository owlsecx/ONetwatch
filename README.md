<h1 align="center">🦉 ONetwatch</h1>

<p align="center"><b>Network MITM · ARP · Packet Sentinel</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/ONetwatch/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use ONetwatch only on systems and networks you own
> or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **ONetwatch is fully open source.** The complete source code is published in
> this repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

ONetWatch is a Tkinter desktop network monitor and packet sentinel for ARP / TCP / UDP / ICMP / IP capture with ARP-spoofing detection (IP-MAC mismatch, gratuitous ARP, flood, gateway impersonation). It includes DNS PTR caching, optional GeoIP, an all-device tracker, alerts, and CSV / JSON / TXT / HTML export. Live capture typically needs root; `--pcap` enables offline analysis without root.

---

## 💭 Why I built this

ARP poisoning still shows up on assessments, and I wanted a single desktop sentinel that watches the wire, flags the classic MITM patterns, and lets me export the evidence without leaving the GUI.

— Khaled.s.Haddad

---
## ✨ Features

- Real-time packet capture for ARP / TCP / UDP / ICMP / IP
- ARP spoofing detection: IP-MAC mismatch, gratuitous ARP, ARP flood, gateway impersonation
- Background DNS PTR resolver with TTL cache; optional GeoIP (disable with `--no-geo`)
- All-device tracker with per-device bandwidth and a protocol filter bar
- Alert flash and audio bell on MITM-style events
- Export results to CSV / JSON / TXT / HTML; offline `--pcap` mode without live capture
- Packet and device tables sort by any column
- Terminal mode without a window: capture to pcap, report from a pcap file, comparison of two reports

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ and [Scapy](https://scapy.net/) (`pip install scapy`)
- Tkinter (usually shipped with Python on Debian)
- Live capture / raw sockets typically need **root** (`sudo`)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `ONetWatch` from the
[v2.0.0 release](https://github.com/owlsecx/ONetwatch/releases/tag/v2.0.0):

```bash
chmod +x ONetWatch
sudo ./ONetWatch
```

**From source:**

```bash
git clone https://github.com/owlsecx/ONetwatch.git
cd ONetwatch
pip install scapy
sudo python3 ONetWatch.py
```

---

## 🚀 Usage


```bash
sudo ./ONetWatch
./ONetWatch --pcap capture.pcap --no-geo
./ONetWatch --pcap sample.pcap
./ONetWatch --help
```

Without a window:

```bash
# capture 60 seconds: lan.pcap, lan.json and lan.html
sudo ./ONetWatch --capture eth0 --out lan.pcap --seconds 60 --gateway 192.168.1.1

# report from a capture file (lan.json and lan.html next to it), no root
./ONetWatch --report lan.pcap --gateway 192.168.1.1

# new and missing devices, changed MAC addresses
./ONetWatch --compare old.json new.json --html changes.html
```

---

## 🗂️ Project layout

```
ONetWatch.py     single-file source (Tkinter desktop UI + packet sentinel)
LICENSE        GNU GPL-2.0 (verbatim)
```

---

## 🔍 Transparency

ONetwatch is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
This tool links against [Scapy](https://scapy.net/) (GPL-2.0), so the tool as a
whole is distributed under GPL-2.0.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/ONetwatch/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0 only](LICENSE) (SPDX: `GPL-2.0-only`).
