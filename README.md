<h1 align="center">🦉 OUnboundX</h1>

<p align="center"><b>Unbound DNS Resolver Hardening Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-ONetwork-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000" alt="OwlSec Toolkit"/>
  <img src="https://img.shields.io/badge/Version-2.0.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OUnboundX/releases/tag/v2.0.0"><b>⬇️ Download v2.0.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OUnboundX is an offline, read-only Unbound DNS resolver configuration auditor that parses unbound.conf with include globs, stanza awareness and full continuation support. It evaluates access-control exposure, remote-control (unbound-control) security, DNSSEC and QNAME minimisation, cache-poisoning hardening and TLS/DoT settings. Findings are mapped to CWE and MITRE ATT&CK, scored and graded, and exported as HTML, TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- Stdlib unbound.conf parser with include/include-toplevel globs, stanzas and continuations
- Access-control audit: open resolver (0.0.0.0/0 allow), missing default deny, interface 0.0.0.0 exposure
- remote-control checks: control-enable, control-interface bind, control-use-cert and key file perms
- DNSSEC (auto-trust-anchor/trust-anchor, val-permissive), QNAME minimisation and 0x20 randomisation
- Cache-poisoning hardening (harden-*), rrset/msg cache sizing, DoT upstreams and private-address leaks
- CWE+ATT&CK mapping, offline --root trees, score/grade and HTML/TXT/MD/JSON/CSV/SARIF export
- **Accepted findings** — a JSON list with reason and end date keeps known exceptions out of the score
- **Comparison** — what is new and what was resolved since an earlier report
- **No false A** — a file without any Unbound setting is refused instead of graded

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
OUnboundX --root ./image -o report.html            # the file name decides the format
OUnboundX --root ./image --accept accepted.json    # known exceptions, see below
OUnboundX --root ./image --baseline old.json       # new and resolved findings
OUnboundX --compare old.json new.json -o diff.html # two saved reports
```

Exit codes: `0` done, `1` error or a file that is not a Unbound configuration, `2` the
`--fail-on` level was reached (with a comparison: by a new finding), `3` the self-test failed.

### Accepted findings

```json
[
  {"rule": "OUBX-011", "where": "*", "reason": "decided by the team", "expires": "2027-06-30"}
]
```

`where` is compared with the file, `file:line`, the target and the evidence of a finding and may
use `*` and `?`; `expires` is optional. Accepted findings leave the score but stay listed.

## 🗂️ Project layout

A Python package (`ounboundx/`): `audit`, `checks`, `cli`, `config`, `constants`, `demo`, `deps`, `derived`, `discovery`, `entry_point`, `export`, `finding_model`, `helpers`, `interactive`, `menu`, `parser`, `paths`, `render`, `rules`, `save`, `templates`, `accepted`, `compare`, `html_report`, `htmlkit`, `interrupt`, `presence`, `recognise`, `ui`.

---

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OUnboundX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
