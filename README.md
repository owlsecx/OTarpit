<h1 align="center">🦉 OTarpit</h1>

<p align="center"><b>TCP Tarpit / Sticky Honeypot</b><br/>
stall policy · attacker simulation · log analysis · systemd / nftables helpers</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONet-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Go-1.22%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OTarpit/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Deploy tarpits only on hosts and networks you own or are authorised to defend. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OTarpit is fully open source.** The complete source code is published in
> this repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

A tarpit answers a scanner very, very slowly — a one-byte window, a half-second between writes — so a connection that should take milliseconds takes minutes, and the attacker's tooling grinds to a halt on your door while costing you almost nothing. OTarpit helps you design that defence safely: pick a stall policy and have it checked for sane limits, simulate how an attacker would engage with it, analyse your tarpit's logs to see who's been stuck, and generate the systemd unit and nftables redirect to deploy it. It is **dry-run by default** — the actual listener only runs when you ask for it with `--live`, in a lab you're authorised to run.

---

## 💭 Why I built this

Slowing scanners beats blocking them when you want attribution. I wanted a sticky TCP tarpit with clear stats, ATT&CK notes and exportable reports, as one static binary. That is OTarpit.

— Khaled.s.Haddad

---

## ✨ Features

- **Sticky TCP tarpit** to slow scanners on ports you choose
- **Stats and packet notes** with ATT&CK context
- txt / md / json / csv / SARIF / HTML reports
- Interactive menu, demo and built-in self-test
- Standard library only — one static binary, fully offline

---

## ⚙️ Requirements

- **Linux**
- From source: Go 1.22 or newer (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OTarpit` from the
[v2.0.0 release](https://github.com/owlsecx/OTarpit/releases/tag/v2.0.0):

```bash
chmod +x OTarpit
./OTarpit
```

**From source:**

```bash
git clone https://github.com/owlsecx/OTarpit.git
cd OTarpit
go build -o OTarpit .
./OTarpit
# or install it into your Go bin directory:
go install github.com/owlsecx/OTarpit@latest
```

---

## 🚀 Usage

```bash
# design a policy (window / delay / per-IP caps) — validated, nothing bound
OTarpit --window 1 --delay 500 --max 4096 --per-ip 8

# simulate attacker engagement against the policy
OTarpit --demo

# analyse a tarpit event log: who got stuck, for how long
OTarpit --log tarpit.log --format sarif --output tarpit.sarif

# generate deploy helpers
OTarpit --emit systemd
OTarpit --emit nft
```

Run `OTarpit` with no flags for the interactive menu. `--help` lists every flag.

The event log for `--log` has one line per event:
`TIME SRC:PORT DSTPORT accept|reject|timeout|close [BYTES] [NOTE]`, with the time in RFC 3339 form.

---

---

## 🗂️ Project layout

```
main.go      flags, policy-from-flags, CLI dispatch and the demo
ui.go        colours, banner, prompts and tables
report.go    finding model, grading and txt/md/json/csv/sarif export
tarpit.go    policy design/validation, attacker aggregation, simulation, live accept,
             and the systemd / nftables helpers
packet.go    Ethernet / IPv4 / TCP / UDP / ICMP and pcap parsing
net.go       ports, protocols, CIDR math and IP helpers
stats.go     entropy, histograms and sparklines
util.go      encoders, hashing, varints and small helpers
mitre.go     ATT&CK reference and tagging
tui.go       interactive menu
help.go      in-app help pages
selftest.go  built-in self-tests
htmlreport.go  HTML report
html.go      the page frame of the HTML report
```

---

## 🔍 Transparency

OTarpit is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
It uses only the Go standard library. Verify it yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OTarpit/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
