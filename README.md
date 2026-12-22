<h1 align="center">🦉 OUnboundX</h1>

<p align="center"><b>Unbound DNS Resolver Hardening Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000" alt="Category ONetwork"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OUnboundX is an offline, read-only Unbound DNS resolver configuration auditor that parses unbound.conf with include globs, stanza awareness and full continuation support. It evaluates access-control exposure, remote-control (unbound-control) security, DNSSEC and QNAME minimisation, cache-poisoning hardening and TLS/DoT settings. Findings are mapped to CWE and MITRE ATT&CK, scored and graded, and exported as TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- Stdlib unbound.conf parser with include/include-toplevel globs, stanzas and continuations
- Access-control audit: open resolver (0.0.0.0/0 allow), missing default deny, interface 0.0.0.0 exposure
- remote-control checks: control-enable, control-interface bind, control-use-cert and key file perms
- DNSSEC (auto-trust-anchor/trust-anchor, val-permissive), QNAME minimisation and 0x20 randomisation
- Cache-poisoning hardening (harden-*), rrset/msg cache sizing, DoT upstreams and private-address leaks
- CWE+ATT&CK mapping, offline --root trees, score/grade and TXT/MD/JSON/CSV/SARIF export

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OUnboundX.git
cd OUnboundX
pip install .          # installs the `OUnboundX` command
# or run it without installing:
python3 -m ounboundx
```

## 🚀 Usage

```bash
OUnboundX --scan -f sarif -o unbound.sarif
OUnboundX -c /etc/unbound/unbound.conf --min-severity medium
OUnboundX -r /mnt/image --fail-on high --json
OUnboundX --demo
OUnboundX --help

# without installing:
python3 -m ounboundx --help
```

## 🗂️ Project layout

A Python package (`ounboundx/`): `audit`, `checks`, `cli`, `config`, `constants`, `demo`, `deps`, `derived`, `discovery`, `entry_point`, `export`, `finding_model`, `helpers`, `interactive`, `menu`, `parser`, `paths`, `render`, `rules`, `save`, `templates`, `ui`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OUnboundX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
