#!/usr/bin/env python3
# ============================================================
#      OUnboundX — Unbound DNS Resolver Hardening Auditor
#   Open Resolver | DNSSEC | Rebinding | Rate-Limit | DoT/DoH
#    Remote-Control | Chroot | Forward-TLS | Permissions
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Stdlib unbound.conf parser — clauses, quoting, comments,
#          include: / include-toplevel: with globs, unbound.conf.d
#   [NEW]  Open-resolver detection (interface × access-control)
#   [NEW]  Identity / version hiding, minimal-responses, deny-any
#   [NEW]  harden-* family, qname-minimisation, 0x20, aggressive-nsec
#   [NEW]  DNSSEC — validator module, trust anchors, permissive mode,
#          domain-insecure, root-key-sentinel, val-clean-additional
#   [NEW]  DNS rebinding — private-address / private-domain coverage
#   [NEW]  ratelimit / ip-ratelimit / unwanted-reply-threshold
#   [NEW]  chroot / username / directory / pidfile / logfile
#   [NEW]  remote-control — interface, certificates, key permissions
#   [NEW]  forward-zone / stub-zone TLS upstream, tls-cert-bundle
#   [NEW]  DoT / DoH server keys, http-notls-downstream, ciphers
#   [NEW]  root-hints freshness, file ownership / permissions
#   [NEW]  Export TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  Self-test --demo, CI gates --fail-on / --min-severity
#
#   Offline & read-only: never executes commands, never opens a
#   network connection, never modifies the audited files.
# ============================================================

from .entry_point import main
