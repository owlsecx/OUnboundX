

from __future__ import annotations
from .deps import Dict, Optional, Tuple, re, textwrap
from .finding_model import CATEGORIES
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

_TPL_SERVER = """# ─────────────────────────────────────────────────────────────
#  OUnboundX hardened baseline — /etc/unbound/unbound.conf
#  Review addresses / networks before use; validate with unbound-checkconf.
# ─────────────────────────────────────────────────────────────
server:
    # --- listening & access control (never an open resolver) ---
    interface: 127.0.0.1
    interface: ::1
    interface: 10.0.0.53
    port: 53
    access-control: 127.0.0.0/8 allow
    access-control: ::1/128 allow
    access-control: 10.0.0.0/8 allow
    access-control: 0.0.0.0/0 refuse
    access-control: ::0/0 refuse
    deny-any: yes

    # --- information disclosure / privacy ---
    hide-identity: yes
    hide-version: yes
    hide-trustanchor: yes
    hide-http-user-agent: yes
    qname-minimisation: yes
    minimal-responses: yes
    log-queries: no
    log-replies: no

    # --- hardening ---
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    harden-referral-path: yes
    harden-algo-downgrade: yes
    harden-short-bufsize: yes
    harden-large-queries: yes
    harden-unverified-glue: yes
    use-caps-for-id: yes
    unwanted-reply-threshold: 10000000
    do-not-query-localhost: yes
    aggressive-nsec: yes
    val-clean-additional: yes
    edns-buffer-size: 1232

    # --- DNSSEC ---
    module-config: "validator iterator"
    auto-trust-anchor-file: "/etc/unbound/root.key"
    val-permissive-mode: no
    root-key-sentinel: yes

    # --- DNS rebinding protection ---
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: fd00::/8
    private-address: fe80::/10
    private-address: 127.0.0.0/8
    private-address: ::ffff:0:0/96
    private-domain: "corp.example."

    # --- rate limiting ---
    ratelimit: 1000
    ip-ratelimit: 100
    so-reuseport: yes

    # --- privilege drop ---
    username: "unbound"
    chroot: "/etc/unbound"
    directory: "/etc/unbound"
    pidfile: "/run/unbound.pid"

    # --- logging / statistics ---
    use-syslog: yes
    verbosity: 1
    extended-statistics: yes

    # --- upstream TLS verification ---
    tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt"
    root-hints: "/etc/unbound/root.hints"

    include: "/etc/unbound/unbound.conf.d/*.conf"
"""

_TPL_FORWARD = """# /etc/unbound/unbound.conf.d/forward-tls.conf — DNS-over-TLS upstream
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-first: no
    forward-addr: 9.9.9.9@853#dns.quad9.net
    forward-addr: 149.112.112.112@853#dns.quad9.net
    forward-addr: 2620:fe::fe@853#dns.quad9.net
"""

_TPL_CONTROL = """# /etc/unbound/unbound.conf.d/remote-control.conf
remote-control:
    control-enable: yes
    # unix socket: access governed by file permissions (root:unbound 0660)
    control-interface: /run/unbound.ctl
"""

_TPL_DOT = """# /etc/unbound/unbound.conf.d/dot-server.conf — serve DoT on the LAN address
server:
    interface: 10.0.0.53@853
    tls-service-key: "/etc/unbound/tls/server.key"     # 0640 root:unbound
    tls-service-pem: "/etc/unbound/tls/server.pem"
    tls-protocols: "TLSv1.2 TLSv1.3"
"""

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "server": ("unbound.conf", _TPL_SERVER),
    "forward-tls": ("forward-tls.conf", _TPL_FORWARD),
    "control": ("remote-control.conf", _TPL_CONTROL),
    "dot": ("dot-server.conf", _TPL_DOT),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in HARDENED_TEMPLATES)

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OUBX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
