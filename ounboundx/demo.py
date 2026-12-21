

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, json, os, shutil, tempfile, time
from .audit import audit_targets
from .config import CONFIG
from .discovery import discover
from .export import EXPORTERS
from .helpers import mask_secret
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .templates import _TPL_DOT, _TPL_SERVER
from .ui import err, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS: List[str] = ["R3d1sP@ssw0rd-demo-secret", "000102030405060708090a0b0c0d0e0f"]

_DEMO_WEAK_MAIN = """# OUnboundX demo — deliberately insecure unbound.conf
server:
    interface: 0.0.0.0
    interface: ::0
    interface: 8.20.247.53
    interface: 0.0.0.0@443
    access-control: 0.0.0.0/0 allow
    access-control: 192.168.0.0/16 allow_snoop
    access-control: 10.0.0.0/33 allow
    access-control-view: 0.0.0.0/0 public
    hide-version: yes
    hide-identity: no
    hide-version: no
    identity: "ns1.corp.example"
    qname-minimisation: no
    minimal-responses: no
    log-queries: yes
    log-replies: yes
    verbosity: 4
    harden-glue: no
    harden-dnssec-stripped: no
    harden-below-nxdomain: no
    harden-short-bufsize: no
    harden-unverified-glue: no
    harden-glu: yes
    do-not-query-localhost: no
    aggressive-nsec: no
    val-clean-additional: no
    cache-min-ttl: 3600
    serve-expired: yes
    serve-expired-ttl: 0
    edns-buffer-size: 4096
    val-permissive-mode: yes
    trust-anchor-file: "/etc/unbound/root.key"
    domain-insecure: "com"
    domain-insecure: "example.org"
    root-key-sentinel: no
    val-override-date: "20200101000000"
    private-domain: "."
    unblock-lan-zones: yes
    insecure-lan-zones: yes
    ip-ratelimit-factor: 1
    so-reuseport: no
    username: ""
    chroot: ""
    directory: "/etc/unbound"
    pidfile: "/tmp/unbound.pid"
    use-syslog: no
    logfile: "/tmp/unbound.log"
    root-hints: "/etc/unbound/root.hints"
    tls-service-key: "/etc/unbound/tls.key"
    tls-ciphers: "DEFAULT:RC4-SHA:DES-CBC3-SHA"
    tls-protocols: "TLSv1 TLSv1.2"
    http-notls-downstream: yes
    include: "/etc/unbound/unbound.conf.d/*.conf"
    include: "/etc/unbound/missing.conf"
"""

_DEMO_WEAK_INC = """# included from unbound.conf.d — world-writable on purpose
remote-control:
    control-enable: yes
    control-interface: 0.0.0.0
    control-use-cert: no

forward-zone:
    name: "."
    forward-addr: 8.8.8.8
    forward-addr: 1.1.1.1@53

cachedb:
    redis-server-host: 192.0.2.10
    redis-server-password: "R3d1sP@ssw0rd-demo-secret"
"""

_DEMO_WEAK_2 = """verbosity: 1
server:
    interface: 127.0.0.1
    interface-automatic: yes
    access-control: 8.0.0.0/8 allow
    private-address: 10.0.0.0/8
    ratelimit: 50000
    ip-ratelimit: 5000
    verbosity: 0
    use-syslog: no
    module-config: "validator iterator"
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    cookie-secret: "000102030405060708090a0b0c0d0e0f"
    hide-identity: yes
    hide-version: yes

remote-control:
    control-enable: yes
    control-interface: 127.0.0.1
    control-interface: /tmp/unbound.ctl
    control-use-cert: no

forward-zone:
    name: "corp.example.com"
    forward-addr: 9.9.9.9
    forward-first: yes

forward-zone:
    forward-addr: 1.1.1.1
"""

_DEMO_WEAK_3 = """server:
    interface: 192.168.1.1
    interface: 192.168.1.1@853
    module-config: "iterator"

remote-control:
    control-enable: yes
    control-interface: 10.0.0.5

forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 9.9.9.9@853
"""

_DEMO_WEAK_4 = """server:
    interface: 127.0.0.1
    access-control: 0.0.0.0/0 allow
    module-config: "validator iterator"
    root-hints: "/usr/local/etc/unbound/named.root"
    tls-service-key: "/usr/local/etc/unbound/missing.key"
    tls-service-pem: "/usr/local/etc/unbound/missing.pem"
    tls-cert-bundle: "/etc/ssl/missing-bundle.crt"

forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 1.1.1.1@853#cloudflare-dns.com
"""

_DEMO_HARD_INC = """remote-control:
    control-enable: yes
    control-interface: /run/unbound.ctl

forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 9.9.9.9@853#dns.quad9.net
    forward-addr: 2620:fe::fe@853#dns.quad9.net
"""

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    "etc/unbound": [
        ("OUBX-001", "open resolver 0.0.0.0/0"), ("OUBX-003", "allow_snoop"), ("OUBX-004", "wildcard"),
        ("OUBX-005", "public interface"), ("OUBX-006", "no default refuse"), ("OUBX-009", "deny-any"),
        ("OUBX-010", "access-control-view /0"), ("OUBX-011", "hide-identity"), ("OUBX-012", "hide-version"),
        ("OUBX-013", "hide-trustanchor"), ("OUBX-014", "custom identity"), ("OUBX-015", "DoH user agent"),
        ("OUBX-016", "qname-minimisation"), ("OUBX-017", "minimal-responses"), ("OUBX-018", "log-queries"),
        ("OUBX-019", "log-replies"), ("OUBX-020", "verbosity 4"), ("OUBX-021", "harden-glue"),
        ("OUBX-022", "harden-dnssec-stripped"), ("OUBX-023", "harden-below-nxdomain"),
        ("OUBX-024", "harden-referral-path"), ("OUBX-025", "harden-algo-downgrade"),
        ("OUBX-026", "harden-short-bufsize"), ("OUBX-027", "harden-large-queries"),
        ("OUBX-028", "use-caps-for-id"), ("OUBX-029", "unwanted-reply-threshold"),
        ("OUBX-030", "harden-unverified-glue"), ("OUBX-031", "do-not-query-localhost"),
        ("OUBX-032", "aggressive-nsec"), ("OUBX-033", "cache-min-ttl"), ("OUBX-034", "serve-expired-ttl 0"),
        ("OUBX-035", "edns-buffer-size"), ("OUBX-036", "val-clean-additional"),
        ("OUBX-041", "val-permissive-mode"), ("OUBX-044", "static anchor"), ("OUBX-046", "anchor writable"),
        ("OUBX-047", "domain-insecure TLD"), ("OUBX-048", "domain-insecure public"),
        ("OUBX-049", "root-key-sentinel"), ("OUBX-050", "val-override-date"), ("OUBX-051", "no private-address"),
        ("OUBX-053", "private-domain ."), ("OUBX-054", "unblock-lan-zones"), ("OUBX-055", "insecure-lan-zones"),
        ("OUBX-061", "ratelimit"), ("OUBX-062", "ip-ratelimit"), ("OUBX-065", "so-reuseport"),
        ("OUBX-066", "ratelimit factor 1"), ("OUBX-071", "no privilege drop"), ("OUBX-072", "chroot disabled"),
        ("OUBX-073", "directory writable"), ("OUBX-074", "pidfile in /tmp"), ("OUBX-081", "logfile in /tmp"),
        ("OUBX-083", "extended-statistics"), ("OUBX-084", "log readable"), ("OUBX-091", "control on 0.0.0.0"),
        ("OUBX-092", "control no cert"), ("OUBX-096", "control enabled"), ("OUBX-101", "plaintext forward"),
        ("OUBX-111", "tls key readable"), ("OUBX-112", "tls without pem"), ("OUBX-113", "weak ciphers"),
        ("OUBX-114", "DoH without TLS"), ("OUBX-116", "TLSv1"), ("OUBX-121", "stale root hints"),
        ("OUBX-123", "root hints writable"), ("OUBX-131", "redis password"), ("OUBX-132", "world-readable secret"),
        ("OUBX-133", "remote redis"), ("OUBX-141", "include world-writable"), ("OUBX-144", "conf.d writable"),
        ("OUBX-151", "summary"), ("OUBX-152", "typo harden-glu"), ("OUBX-153", "duplicate hide-version"),
        ("OUBX-154", "missing include"), ("OUBX-160", "bad netblock"),
    ],
    "opt/unbound/etc/unbound": [
        ("OUBX-002", "8.0.0.0/8 allow"), ("OUBX-007", "interface-automatic"), ("OUBX-045", "anchor missing"),
        ("OUBX-052", "private-address incomplete"), ("OUBX-063", "ratelimit high"),
        ("OUBX-064", "ip-ratelimit high"), ("OUBX-082", "no logging"), ("OUBX-085", "verbosity 0"),
        ("OUBX-093", "control no cert on loopback"), ("OUBX-097", "control socket /tmp"),
        ("OUBX-104", "forward-first"), ("OUBX-105", "plaintext public stub"),
        ("OUBX-107", "forward-zone without name"), ("OUBX-131", "cookie-secret"), ("OUBX-157", "outside clause"),
    ],
    "var/unbound": [
        ("OUBX-043", "no validator"), ("OUBX-091", "control on 10.0.0.5"), ("OUBX-095", "control keys missing"),
        ("OUBX-102", "TLS without bundle"), ("OUBX-103", "no auth-name"), ("OUBX-112", "DoT port without key"),
    ],
    "usr/local/etc/unbound": [
        ("OUBX-008", "broad allow on loopback-only"), ("OUBX-042", "no trust anchor"),
        ("OUBX-075", "chroot/username default"), ("OUBX-115", "tls files missing"),
        ("OUBX-122", "root hints missing"), ("OUBX-106", "bundle missing"),
    ],
}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_build(tmp: Path) -> Tuple[Path, Path]:
    w, h = tmp / "weak", tmp / "hard"
    old = time.time() - 900 * 86400
    # ── weak tree ─────────────────────────────────────────
    _demo_write(w / "etc/unbound/unbound.conf", _DEMO_WEAK_MAIN, 0o644)
    _demo_write(w / "etc/unbound/unbound.conf.d/remote.conf", _DEMO_WEAK_INC, 0o666)
    os.chmod(w / "etc/unbound/unbound.conf.d", 0o777)
    _demo_write(w / "etc/unbound/root.key", ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n", 0o666)
    rh = _demo_write(w / "etc/unbound/root.hints", ".  3600000  NS  A.ROOT-SERVERS.NET.\n", 0o666)
    os.utime(rh, (old, old))
    _demo_write(w / "etc/unbound/tls.key", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o644)
    os.chmod(w / "etc/unbound", 0o777)
    _demo_write(w / "tmp/unbound.log", "demo log line\n", 0o644)
    _demo_write(w / "opt/unbound/etc/unbound/unbound.conf", _DEMO_WEAK_2, 0o640)
    _demo_write(w / "var/unbound/unbound.conf", _DEMO_WEAK_3, 0o640)
    _demo_write(w / "usr/local/etc/unbound/unbound.conf", _DEMO_WEAK_4, 0o640)
    # ── hardened tree ─────────────────────────────────────
    hard_main = _TPL_SERVER + "\n" + _TPL_DOT.split("\n", 1)[1]
    _demo_write(h / "etc/unbound/unbound.conf", hard_main, 0o644)
    _demo_write(h / "etc/unbound/unbound.conf.d/control.conf", _DEMO_HARD_INC, 0o644)
    _demo_write(h / "etc/unbound/root.key", ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n", 0o644)
    _demo_write(h / "etc/unbound/root.hints", ".  3600000  NS  A.ROOT-SERVERS.NET.\n", 0o644)
    _demo_write(h / "etc/unbound/tls/server.key", "DEMO PRIVATE KEY PLACEHOLDER\n", 0o600)
    _demo_write(h / "etc/unbound/tls/server.pem", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    _demo_write(h / "etc/ssl/certs/ca-certificates.crt", "-----BEGIN CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n", 0o644)
    for dp, _dn, _fn in os.walk(h):
        os.chmod(dp, 0o755)
    return w, h

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    if rep is None:
        err("report missing"); missed.append("report")
        return
    got = {f["rule"] for f in rep["findings"]}
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(rid)

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="ounboundx-demo-"))
    try:
        os.chmod(tmp, 0o700)
        w, h = _demo_build(tmp)
        cw, ch = Ctx(str(w)), Ctx(str(h))
        found_w = discover(cw.root or w)
        found_h = discover(ch.root or h)
        res_w = audit_targets(found_w, cw)
        res_h = audit_targets(found_h, ch)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        section("discovery")
        if len(found_w) == 4 and len(found_h) == 1:
            ok("discovered 4 weak + 1 hardened top-level unbound.conf (includes folded in)")
        else:
            err("discovery found " + str(len(found_w)) + " weak / " + str(len(found_h)) + " hardened")
            missed.append("discovery")
        by: Dict[str, Dict[str, Any]] = {}
        for r in res_w["reports"]:
            for key in _DEMO_EXPECT:
                if r["target"] == "/" + key + "/unbound.conf":
                    by[key] = r
        for key, exp in _DEMO_EXPECT.items():
            section("weak /" + key + "/unbound.conf")
            _demo_check(by.get(key), exp, missed)
        r = by.get("etc/unbound")
        if r and r["score"]["grade"] != "F":
            err("weak main graded " + r["score"]["grade"] + " (expected F)")
            missed.append("grade-weak")
        section("hardened tree")
        covered = {rid for v in _DEMO_EXPECT.values() for rid, _w in v}
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp")
            else:
                ok("hardened " + r["target"] + " — no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ", score " + str(r["score"]["score"]) + ")")
            if r["score"]["grade"] not in ("A+", "A"):
                err("hardened grade " + r["score"]["grade"] + " (expected A/A+)")
                missed.append("grade-hard")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok(fmt.upper().ljust(6) + "valid, secrets masked")
        section("summary")
        info("rules in catalogue: " + str(len(RULES)) + ", exercised by demo: " + str(len(covered)))
        if missed:
            err("self-test FAILED — " + str(len(missed)) + " problem(s): " + ", ".join(missed[:12]))
            return 3
        ok("self-test passed — all " + str(sum(len(v) for v in _DEMO_EXPECT.values())) + " expected detections")
        return 0
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
