

from __future__ import annotations
from .presence import path_exists, path_is_dir
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, ipaddress, os, re
from .config import CONFIG
from .derived import _ACL_ACTIONS, _ALLOW_ACTIONS, acl_entries, https_port, interfaces, listen_scope, module_config, serves_doh, serves_tls, tls_ports
from .helpers import ip_obj, is_public_ip, is_secret_key, is_wildcard, mask_secret, net_obj, split_addr, to_int, yesno
from .parser import Clause, Doc, Entry, MULTI_KEYS
from .paths import file_age_days, file_uid, in_tmp_dir, is_group_writable, is_sticky, is_world_readable, is_world_writable, mode_str
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS
# ═══════════════════════════════════════════════════════════════

def check_access(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    sc = listen_scope(d)
    acls = acl_entries(d)
    for e in d.sall("access-control"):
        parts = e.v.split()
        if len(parts) != 2 or net_obj(parts[0]) is None or parts[1].lower() not in _ACL_ACTIONS:
            out.append(d.f("OUBX-160", e, d.ev(e)))
    for e in sc["wildcard"]:
        if e is not None and e.key == "interface-automatic":
            out.append(d.f("OUBX-007", e, d.ev(e)))
        elif e is not None:
            out.append(d.f("OUBX-004", e, d.ev(e)))
    for e in sc["public"]:
        out.append(d.f("OUBX-005", e, d.ev(e)))
    has_default_deny = {4: False, 6: False}
    for n, act, e in acls:
        allow = act in _ALLOW_ACTIONS
        if n.prefixlen == 0 and not allow:
            has_default_deny[n.version] = True
        if not allow:
            continue
        broad = (n.prefixlen <= 1)
        public = (not n.is_private) and (n.prefixlen < (16 if n.version == 4 else 32))
        if broad:
            if sc["network"]:
                out.append(d.f("OUBX-001", e, d.ev(e)))
            else:
                out.append(d.f("OUBX-008", e, d.ev(e) + " (loopback-only today)"))
        elif public and not n.is_loopback:
            if sc["network"]:
                out.append(d.f("OUBX-002", e, d.ev(e)))
            else:
                out.append(d.f("OUBX-008", e, d.ev(e) + " (loopback-only today)"))
        if act == "allow_snoop" and not n.is_loopback:
            out.append(d.f("OUBX-003", e, d.ev(e)))
    for e in d.sall("access-control-view"):
        parts = e.v.split()
        if parts:
            n = net_obj(parts[0])
            if n is not None and n.prefixlen == 0:
                out.append(d.f("OUBX-010", e, d.ev(e)))
    if sc["network"]:
        if not (has_default_deny[4] and has_default_deny[6]):
            missing = [x for x, v in (("0.0.0.0/0", has_default_deny[4]), ("::0/0", has_default_deny[6])) if not v]
            out.append(d.f("OUBX-006", None, "missing refuse for " + ", ".join(missing)))
        if not d.sbool("deny-any", False):
            out.append(d.f("OUBX-009", d.sget("deny-any"), d.ev(d.sget("deny-any")) or "deny-any not set"))
    return out

def check_privacy(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for key, rid in (("hide-identity", "OUBX-011"), ("hide-version", "OUBX-012"), ("hide-trustanchor", "OUBX-013")):
        if not d.sbool(key, False):
            e = d.sget(key)
            out.append(d.f(rid, e, d.ev(e) or key + " not set (default no)"))
    for key, hide in (("identity", "hide-identity"), ("version", "hide-version")):
        e = d.sget(key)
        if e is not None and e.v and not d.sbool(hide, False):
            out.append(d.f("OUBX-014", e, d.ev(e)))
    if serves_doh(d) and not d.sbool("hide-http-user-agent", False):
        e = d.sget("hide-http-user-agent")
        out.append(d.f("OUBX-015", e, d.ev(e) or "hide-http-user-agent not set"))
    e = d.sget("qname-minimisation")
    if e is not None and yesno(e.value) is False:
        out.append(d.f("OUBX-016", e, d.ev(e)))
    e = d.sget("minimal-responses")
    if e is not None and yesno(e.value) is False:
        out.append(d.f("OUBX-017", e, d.ev(e)))
    for key, rid in (("log-queries", "OUBX-018"), ("log-replies", "OUBX-019")):
        e = d.sget(key)
        if e is not None and yesno(e.value):
            out.append(d.f(rid, e, d.ev(e)))
    return out

# (key, default, rule, bad-when) — bad-when True → finding when effective value is False
_HARDEN_FLAGS: List[Tuple[str, bool, str]] = [
    ("harden-glue", True, "OUBX-021"),
    ("harden-dnssec-stripped", True, "OUBX-022"),
    ("harden-below-nxdomain", True, "OUBX-023"),
    ("harden-referral-path", False, "OUBX-024"),
    ("harden-algo-downgrade", False, "OUBX-025"),
    ("harden-short-bufsize", True, "OUBX-026"),
    ("harden-large-queries", False, "OUBX-027"),
    ("use-caps-for-id", False, "OUBX-028"),
    ("harden-unverified-glue", True, "OUBX-030"),
    ("do-not-query-localhost", True, "OUBX-031"),
    ("aggressive-nsec", True, "OUBX-032"),
    ("val-clean-additional", True, "OUBX-036"),
]

_LOWISH_DEFAULT_OFF = {"OUBX-024", "OUBX-025", "OUBX-027", "OUBX-028"}

def check_harden(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for key, default, rid in _HARDEN_FLAGS:
        e = d.sget(key)
        if e is not None and yesno(e.value) is None:
            out.append(d.f("OUBX-159", e, d.ev(e)))
            continue
        if not d.sbool(key, default):
            ev = d.ev(e) if e is not None else key + " not set (default " + ("yes" if default else "no") + ")"
            out.append(d.f(rid, e, ev))
    if d.sint("unwanted-reply-threshold", 0) == 0:
        e = d.sget("unwanted-reply-threshold")
        out.append(d.f("OUBX-029", e, d.ev(e) or "unwanted-reply-threshold not set (0 = off)"))
    e = d.sget("cache-min-ttl")
    if e is not None and (to_int(e.value) or 0) > 300:
        out.append(d.f("OUBX-033", e, d.ev(e)))
    if d.sbool("serve-expired", False) and d.sint("serve-expired-ttl", 86400) == 0:
        e = d.sget("serve-expired-ttl")
        out.append(d.f("OUBX-034", e or d.sget("serve-expired"), d.ev(e) or "serve-expired-ttl: 0"))
    e = d.sget("edns-buffer-size")
    if e is not None and (to_int(e.value) or 0) > 1232:
        out.append(d.f("OUBX-035", e, d.ev(e)))
    return out

def check_dnssec(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    e = d.sget("val-permissive-mode")
    if e is not None and yesno(e.value):
        out.append(d.f("OUBX-041", e, d.ev(e)))
    mc = module_config(d)
    if "validator" not in mc.split():
        out.append(d.f("OUBX-043", d.sget("module-config"), "module-config: " + mc))
        return out
    autos = d.sall("auto-trust-anchor-file")
    statics = d.sall("trust-anchor-file") + d.sall("trust-anchor") + d.sall("trusted-keys-file")
    if not autos and not statics:
        out.append(d.f("OUBX-042", None, "no auto-trust-anchor-file / trust-anchor-file / trust-anchor"))
    elif statics and not autos:
        out.append(d.f("OUBX-044", statics[0], d.ev(statics[0])))
    for e in autos + [x for x in statics if x.key != "trust-anchor"]:
        rp = d.real_of(e.value)
        ns = d.ns_path(e.value)
        if not path_exists(rp):
            out.append(d.f("OUBX-045", e, d.ev(e) + " → " + ns))
            continue
        if CONFIG.get("check_perms", True) and (is_world_writable(rp) or is_group_writable(rp)):
            out.append(d.f("OUBX-046", e, ns + " mode " + mode_str(rp)))
    for e in d.sall("domain-insecure"):
        z = e.v.strip().rstrip(".").lower()
        labels = [x for x in z.split(".") if x]
        if not labels or len(labels) == 1 and labels[0] not in _INTERNAL_TLDS:
            out.append(d.f("OUBX-047", e, d.ev(e)))
        elif labels[-1] not in _INTERNAL_TLDS and not z.endswith("in-addr.arpa") and not z.endswith("ip6.arpa") \
                and not z.endswith("home.arpa") and len(labels) == 2:
            out.append(d.f("OUBX-048", e, d.ev(e)))
    e = d.sget("root-key-sentinel")
    if e is not None and yesno(e.value) is False:
        out.append(d.f("OUBX-049", e, d.ev(e)))
    e = d.sget("val-override-date")
    if e is not None and e.v not in ("", "0"):
        out.append(d.f("OUBX-050", e, d.ev(e)))
    return out

_INTERNAL_TLDS = {"local", "lan", "internal", "corp", "home", "localdomain", "intranet", "private", "test",
                  "localhost", "invalid", "example", "arpa"}

_REBIND_REQUIRED: List[str] = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                               "fd00::/8", "fe80::/10", "127.0.0.0/8", "::ffff:0:0/96"]

def check_rebind(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    pa = d.sall("private-address")
    if not pa:
        out.append(d.f("OUBX-051", None, "no private-address configured"))
    else:
        nets = [net_obj(e.v) for e in pa]
        nets_ok = [n for n in nets if n is not None]
        missing = []
        for req in _REBIND_REQUIRED:
            rn = ipaddress.ip_network(req)
            if not any(n.version == rn.version and rn.subnet_of(n) for n in nets_ok):  # type: ignore[arg-type]
                missing.append(req)
        if missing:
            out.append(d.f("OUBX-052", pa[0], "missing " + ", ".join(missing)))
    for e in d.sall("private-domain"):
        z = e.v.strip().rstrip(".").lower()
        if not z or ("." not in z and z not in _INTERNAL_TLDS):
            out.append(d.f("OUBX-053", e, d.ev(e)))
    for key, rid in (("unblock-lan-zones", "OUBX-054"), ("insecure-lan-zones", "OUBX-055")):
        e = d.sget(key)
        if e is not None and yesno(e.value):
            out.append(d.f(rid, e, d.ev(e)))
    return out

def check_dos(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    net = listen_scope(d)["network"]
    rl = d.sint("ratelimit", 0)
    irl = d.sint("ip-ratelimit", 0)
    if net and rl == 0:
        e = d.sget("ratelimit")
        out.append(d.f("OUBX-061", e, d.ev(e) or "ratelimit not set (0 = off)"))
    if net and irl == 0:
        e = d.sget("ip-ratelimit")
        out.append(d.f("OUBX-062", e, d.ev(e) or "ip-ratelimit not set (0 = off)"))
    if rl > int(CONFIG.get("ratelimit_max", 10000)):
        out.append(d.f("OUBX-063", d.sget("ratelimit"), d.ev(d.sget("ratelimit"))))
    if irl > int(CONFIG.get("ip_ratelimit_max", 1000)):
        out.append(d.f("OUBX-064", d.sget("ip-ratelimit"), d.ev(d.sget("ip-ratelimit"))))
    for key in ("ratelimit-factor", "ip-ratelimit-factor"):
        e = d.sget(key)
        if e is not None and to_int(e.value) == 1:
            out.append(d.f("OUBX-066", e, d.ev(e)))
    e = d.sget("so-reuseport")
    if e is not None and yesno(e.value) is False:
        out.append(d.f("OUBX-065", e, d.ev(e)))
    return out

def _dir_writable_issue(p: Path) -> bool:
    return (is_world_writable(p) and not is_sticky(p)) or is_group_writable(p)

def check_privdrop(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    u = d.sget("username")
    if u is not None and u.v.strip() in ("", "root", "0"):
        out.append(d.f("OUBX-071", u, "username: " + repr(u.v)))
    c = d.sget("chroot")
    if c is not None and c.v.strip() in ("", "/"):
        out.append(d.f("OUBX-072", c, "chroot: " + repr(c.v)))
    missing = [k for k, e in (("chroot", c), ("username", u)) if e is None]
    if missing:
        out.append(d.f("OUBX-075", None, ", ".join(missing) + " not set explicitly"))
    if CONFIG.get("check_perms", True):
        for key in ("directory", "chroot"):
            e = d.sget(key)
            if e is None or not e.v.strip() or e.v.strip() == "/":
                continue
            rp = d.ctx.real(e.v)
            if path_is_dir(rp) and (is_world_writable(rp) or is_group_writable(rp)):
                out.append(d.f("OUBX-073", e, e.v + " mode " + mode_str(rp)))
    e = d.sget("pidfile")
    if e is not None and in_tmp_dir(e.v):
        out.append(d.f("OUBX-074", e, d.ev(e)))
    return out

def check_logging(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    v = d.sget("verbosity")
    if v is not None:
        n = to_int(v.value)
        if n is None:
            out.append(d.f("OUBX-159", v, d.ev(v)))
        elif n >= 3:
            out.append(d.f("OUBX-020", v, d.ev(v)))
        elif n == 0:
            out.append(d.f("OUBX-085", v, d.ev(v)))
    lf = d.sget("logfile")
    syslog = d.sbool("use-syslog", True)
    if lf is not None and lf.v and not syslog:
        ns = d.ns_path(lf.value)
        if in_tmp_dir(lf.v) or in_tmp_dir(ns):
            out.append(d.f("OUBX-081", lf, d.ev(lf)))
        rp = d.ctx.real(ns)
        logs_q = d.sbool("log-queries", False) or d.sbool("log-replies", False)
        if CONFIG.get("check_perms", True) and path_exists(rp) and is_world_readable(rp) and logs_q:
            out.append(d.f("OUBX-084", lf, ns + " mode " + mode_str(rp)))
    elif not syslog and (lf is None or not lf.v):
        out.append(d.f("OUBX-082", d.sget("use-syslog"), "use-syslog: no and no logfile"))
    if not d.sbool("extended-statistics", False):
        e = d.sget("extended-statistics")
        out.append(d.f("OUBX-083", e, d.ev(e) or "extended-statistics not set (default no)"))
    return out

def _key_perm_issue(p: Path) -> bool:
    return is_world_readable(p) or is_group_writable(p) or is_world_writable(p)

def check_control(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not d.of("remote-control") or not d.sbool("control-enable", False, "remote-control"):
        return out
    en = d.sget("control-enable", "remote-control")
    out.append(d.f("OUBX-096", en, d.ev(en)))
    ifs = d.sall("control-interface", "remote-control")
    hosts = [(e.v, e) for e in ifs] or [("127.0.0.1", None)]
    use_cert = d.sbool("control-use-cert", True, "remote-control")
    uc = d.sget("control-use-cert", "remote-control")
    tcp_any = False
    for h, e in hosts:
        if h.startswith("/"):
            if in_tmp_dir(h):
                out.append(d.f("OUBX-097", e, "control-interface: " + h))
            continue
        tcp_any = True
        a = ip_obj(h)
        nonlocal_if = is_wildcard(h) or a is None or not a.is_loopback
        if nonlocal_if:
            out.append(d.f("OUBX-091", e, "control-interface: " + h))
            if not use_cert:
                out.append(d.f("OUBX-092", uc or e, "control-use-cert: no on " + h))
        elif not use_cert:
            out.append(d.f("OUBX-093", uc, "control-use-cert: no on " + h))
    if use_cert and tcp_any:
        for key, dflt, priv in (("server-key-file", "unbound_server.key", True),
                                ("server-cert-file", "unbound_server.pem", False),
                                ("control-key-file", "unbound_control.key", True),
                                ("control-cert-file", "unbound_control.pem", False)):
            e = d.sget(key, "remote-control")
            val = e.v if e is not None else dflt
            rp = d.real_of(val)
            ns = d.ns_path(val)
            if not path_exists(rp):
                out.append(d.f("OUBX-095", e or en, key + " → " + ns))
                continue
            if priv and CONFIG.get("check_perms", True):
                if _key_perm_issue(rp):
                    out.append(d.f("OUBX-094", e or en, ns + " mode " + mode_str(rp)))
                ow = d.ctx.owner_name(rp)
                if ow not in ("root", "unbound", "_unbound", "0", "?") and file_uid(rp) != os.getuid():
                    out.append(d.f("OUBX-145", e or en, ns + " owner " + ow))
    return out

def _zone_addrs(c: Clause, prefix: str) -> List[Tuple[str, Optional[int], str, Entry]]:
    out = []
    for e in c.all(prefix + "-addr"):
        h, p, n = split_addr(e.value)
        out.append((h, p, n, e))
    for e in c.all(prefix + "-host"):
        h, p, n = split_addr(e.value)
        out.append((h, p, n or h, e))
    return out

def check_forward(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    bundle = d.sget("tls-cert-bundle") or d.sget("ssl-cert-bundle")
    win = d.sbool("tls-win-cert", False)
    any_tls = d.sbool("tls-upstream", False) or d.sbool("ssl-upstream", False)
    for kind in ("forward", "stub"):
        for c in d.of(kind + "-zone"):
            nm = c.get("name")
            if nm is None:
                out.append(finding("OUBX-107", file=c.file, line=c.line, evidence=kind + "-zone without name"))
                continue
            zone = nm.v.strip().lower()
            tls_e = c.get(kind + "-tls-upstream") or c.get(kind + "-ssl-upstream")
            tls = (tls_e is not None and bool(yesno(tls_e.value))) or d.sbool("tls-upstream", False)
            any_tls = any_tls or tls
            addrs = _zone_addrs(c, kind)
            for h, p, n, e in addrs:
                a = ip_obj(h)
                public = is_public_ip(a) if a is not None else (e.key.endswith("-host"))
                if tls:
                    if not n and e.key.endswith("-addr"):
                        out.append(d.f("OUBX-103", e, e.key + ": " + e.v))
                    continue
                if not public:
                    continue
                if zone in (".", "") and kind == "forward":
                    out.append(d.f("OUBX-101", e, "forward-zone " + zone + " → " + e.v + " (port " +
                                   str(p or 53) + ", no TLS)"))
                else:
                    out.append(d.f("OUBX-105", e, kind + "-zone " + zone + " → " + e.v))
            ff = c.get("forward-first") if kind == "forward" else c.get("stub-first")
            if ff is not None and yesno(ff.value):
                out.append(d.f("OUBX-104", ff, ff.key + ": yes (zone " + zone + ")"))
    if any_tls:
        if bundle is None and not win:
            out.append(d.f("OUBX-102", None, "tls upstream enabled but tls-cert-bundle not set"))
        elif bundle is not None and not path_exists(d.ctx.real(bundle.v)):
            out.append(d.f("OUBX-106", bundle, d.ev(bundle)))
    return out

_WEAK_CIPHER_RE = re.compile(r"(^|[:+\s!-])(NULL|EXPORT|EXP|RC4|DES|3DES|MD5|aNULL|eNULL|ADH|IDEA|SEED)",
                             re.I)

def check_tls_server(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    key = d.sget("tls-service-key") or d.sget("ssl-service-key")
    pem = d.sget("tls-service-pem") or d.sget("ssl-service-pem")
    if serves_tls(d) and (key is None or pem is None):
        tl = [e for _h, p, e in interfaces(d) if p and p in (tls_ports(d) | {https_port(d)})]
        out.append(d.f("OUBX-112", tl[0] if tl else None,
                       "TLS/HTTPS interface without " + ("tls-service-key" if key is None else "tls-service-pem")))
    for e in [x for x in (key, pem) if x is not None]:
        rp = d.real_of(e.value)
        if not path_exists(rp):
            out.append(d.f("OUBX-115", e, d.ev(e) + " → " + d.ns_path(e.value)))
    privs = [x for x in [key] if x is not None] + d.sall("tls-session-ticket-keys") + d.sall("dnscrypt-secret-key")
    if CONFIG.get("check_perms", True):
        for e in privs:
            rp = d.real_of(e.value)
            if path_exists(rp) and _key_perm_issue(rp):
                out.append(d.f("OUBX-111", e, d.ns_path(e.value) + " mode " + mode_str(rp)))
    for k in ("tls-ciphers", "tls-ciphersuites"):
        e = d.sget(k)
        if e is not None:
            bad = [m.group(2) for m in _WEAK_CIPHER_RE.finditer(e.v)
                   if not e.v[max(0, m.start(2) - 1):m.start(2)] == "!"]
            if bad:
                out.append(d.f("OUBX-113", e, k + " contains " + ", ".join(sorted(set(bad)))))
    e = d.sget("tls-protocols")
    if e is not None and re.search(r"TLSv1(\.0|\.1)?(\s|$)", e.v):
        out.append(d.f("OUBX-116", e, d.ev(e)))
    e = d.sget("http-notls-downstream")
    if e is not None and yesno(e.value):
        hp = https_port(d)
        loop_only = all(ip_obj(h) is not None and ip_obj(h).is_loopback
                        for h, p, _e in interfaces(d) if p == hp)
        out.append(d.f("OUBX-114", e, d.ev(e) + (" (loopback)" if loop_only else ""),
                       severity="low" if loop_only else None))
    return out

def check_root_hints(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    e = d.sget("root-hints")
    if e is None or not e.v:
        return out
    rp = d.real_of(e.value)
    ns = d.ns_path(e.value)
    if not path_exists(rp):
        out.append(d.f("OUBX-122", e, d.ev(e) + " → " + ns))
        return out
    age = file_age_days(rp)
    lim = int(CONFIG.get("root_hints_max_days", 365))
    if age is not None and age > lim:
        out.append(d.f("OUBX-121", e, ns + " last modified " + str(int(age)) + " days ago",
                       severity="medium" if age > 2 * lim else None))
    if CONFIG.get("check_perms", True) and (is_world_writable(rp) or is_group_writable(rp)):
        out.append(d.f("OUBX-123", e, ns + " mode " + mode_str(rp)))
    return out

def check_secrets(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    files_with_secret: Set[str] = set()
    for c in d.clauses:
        for e in c.entries:
            if is_secret_key(e.key) and e.v:
                out.append(d.f("OUBX-131", e, e.key + ": " + mask_secret(e.v)))
                files_with_secret.add(e.file)
    for c in d.of("cachedb"):
        h = c.get("redis-server-host")
        if h is not None and c.get("redis-server-path") is None:
            a = ip_obj(h.v)
            if a is None and h.v not in ("localhost",) or (a is not None and not a.is_loopback):
                out.append(d.f("OUBX-133", h, d.ev(h)))
    if CONFIG.get("check_perms", True):
        for p in d.files:
            disp = d.ctx.display(p)
            if disp in files_with_secret and is_world_readable(p):
                out.append(finding("OUBX-132", file=disp, evidence="mode " + mode_str(p) + ", holds inline secrets"))
    return out

def check_perms(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True):
        return out
    me = os.getuid() if hasattr(os, "getuid") else -1
    for p in d.files:
        disp = d.ctx.display(p)
        if is_world_writable(p):
            out.append(finding("OUBX-141", file=disp, evidence="mode " + mode_str(p)))
        elif is_group_writable(p):
            out.append(finding("OUBX-142", file=disp, evidence="mode " + mode_str(p)))
        uid = file_uid(p)
        # only meaningful when auditing real system files (not files we own, e.g. an unpacked image)
        if uid is not None and uid != 0 and uid != me:
            out.append(finding("OUBX-143", file=disp, evidence="owner " + d.ctx.owner_name(p)))
    dirs = list(dict.fromkeys(d.include_dirs + [p.parent for p in d.files]))
    for dp in dirs:
        if path_is_dir(dp) and _dir_writable_issue(dp):
            out.append(finding("OUBX-144", file=d.ctx.display(dp) + "/", evidence="mode " + mode_str(dp)))
    return out

def check_hygiene(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = list(d.issues)
    for c in d.clauses:
        seen: Dict[str, Entry] = {}
        for e in c.entries:
            if e.key in MULTI_KEYS:
                continue
            if e.key in seen and c.name in ("server", "remote-control"):
                prev = seen[e.key]
                if prev.v != e.v:
                    out.append(d.f("OUBX-153", e, e.key + ": " + (mask_secret(prev.v) if is_secret_key(e.key) else prev.v)
                                   + " (line " + str(prev.line) + ") overridden by " +
                                   (mask_secret(e.v) if is_secret_key(e.key) else e.v)))
            seen[e.key] = e
    for c in d.clauses:
        for e in c.entries:
            if e.key in ("hide-identity", "hide-version", "hide-trustanchor", "qname-minimisation",
                         "minimal-responses", "deny-any", "val-permissive-mode", "log-queries", "log-replies",
                         "so-reuseport", "use-syslog", "extended-statistics", "control-enable", "control-use-cert",
                         "forward-tls-upstream", "forward-first", "interface-automatic", "serve-expired",
                         "http-notls-downstream", "unblock-lan-zones", "insecure-lan-zones", "root-key-sentinel"):
                if yesno(e.value) is None:
                    out.append(d.f("OUBX-159", e, d.ev(e)))
            elif e.key in ("ratelimit", "ip-ratelimit", "unwanted-reply-threshold", "edns-buffer-size",
                           "cache-min-ttl", "port", "control-port"):
                if to_int(e.value) is None:
                    out.append(d.f("OUBX-159", e, d.ev(e)))
    return out

_CHECKS = [check_access, check_privacy, check_harden, check_dnssec, check_rebind, check_dos, check_privdrop,
           check_logging, check_control, check_forward, check_tls_server, check_root_hints, check_secrets,
           check_perms, check_hygiene]

def summary_of(d: Doc) -> Dict[str, Any]:
    sc = listen_scope(d)
    ifs = [h + ("@" + str(p) if p else "") for h, p, _e in interfaces(d)] or ["127.0.0.1 (default)"]
    fz = []
    for c in d.of("forward-zone"):
        nm = c.get("name")
        fz.append((nm.v if nm else "?") + (" tls" if (c.get("forward-tls-upstream") and
                                                       yesno(c.get("forward-tls-upstream").value)) else ""))  # type: ignore[union-attr]
    return {
        "role": "network-facing resolver" if sc["network"] else "loopback-only resolver",
        "files": len(d.files),
        "interfaces": ", ".join(ifs)[:80],
        "access-control": str(len(acl_entries(d))) + " rule(s)",
        "module-config": module_config(d),
        "trust-anchor": "auto" if d.sall("auto-trust-anchor-file") else
                        ("static" if d.sall("trust-anchor-file") or d.sall("trust-anchor") else "none"),
        "remote-control": ("enabled" if d.sbool("control-enable", False, "remote-control") else "disabled"),
        "forward-zones": ", ".join(fz) or "-",
        "chroot": d.sval("chroot", "(build default)"),
        "username": d.sval("username", "(build default)"),
    }
