

from __future__ import annotations
from .presence import path_entries, path_exists, path_is_dir, path_is_file
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, glob, re
from .config import CONFIG
from .helpers import is_secret_key, mask_secret, to_int, unquote, yesno
from .paths import Ctx
from .rules import finding

# ═══════════════════════════════════════════════════════════════
# UNBOUND.CONF PARSER
#   clause:  (server, remote-control, forward-zone, stub-zone, ...)
#   key: value    "quoted values"   # comments   include: globs
# ═══════════════════════════════════════════════════════════════

CLAUSE_NAMES: Set[str] = {
    "server", "remote-control", "forward-zone", "stub-zone", "auth-zone", "view", "python", "dynlib",
    "dnscrypt", "cachedb", "dnstap", "rpz", "ipset", "ipsecmod",
}

_KV_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*:(?:\s+|$)(.*)$")

# Keywords that may legitimately repeat inside one clause
MULTI_KEYS: Set[str] = {
    "interface", "ip-address", "outgoing-interface", "access-control", "access-control-tag",
    "access-control-tag-action", "access-control-tag-data", "access-control-view", "interface-action",
    "interface-view", "interface-tag", "private-address", "private-domain", "local-zone", "local-data",
    "local-data-ptr", "local-zone-tag", "local-zone-override", "domain-insecure", "trust-anchor",
    "trust-anchor-file", "auto-trust-anchor-file", "trusted-keys-file", "forward-addr", "forward-host",
    "stub-addr", "stub-host", "caps-exempt", "ratelimit-for-domain", "ratelimit-below-domain",
    "ip-ratelimit-for-ip", "response-ip", "response-ip-data", "response-ip-tag", "define-tag",
    "include", "include-toplevel", "dnscrypt-provider-cert", "dnscrypt-secret-key",
    "dnscrypt-provider-cert-rotated", "tls-session-ticket-keys", "tls-additional-port",
    "do-not-query-address", "insecure-lan-zones-list", "edns-client-string", "send-client-subnet",
    "client-subnet-zone", "proxy-protocol-port", "primary", "master", "url", "allow-notify", "python-script",
    "dynlib-file", "ipsecmod-whitelist", "ipsecmod-allow", "edns-client-string-opcode", "module-config",
    "outbound-msg-retry", "deny-any",
}

KNOWN_KEYS: Set[str] = set("""
verbosity statistics-interval statistics-cumulative extended-statistics statistics-inhibit-zero
shm-enable shm-key num-threads port interface ip-address interface-automatic interface-automatic-ports
outgoing-interface outgoing-range outgoing-port-permit outgoing-port-avoid outgoing-num-tcp
incoming-num-tcp edns-buffer-size max-udp-size stream-wait-size msg-buffer-size msg-cache-size
msg-cache-slabs num-queries-per-thread jostle-timeout delay-close udp-connect unknown-server-time-limit
discard-timeout wait-limit wait-limit-cookie wait-limit-netblock wait-limit-cookie-netblock
so-rcvbuf so-sndbuf so-reuseport ip-transparent ip-freebind ip-dscp rrset-cache-size rrset-cache-slabs
cache-max-ttl cache-min-ttl cache-max-negative-ttl cache-min-negative-ttl infra-host-ttl infra-cache-slabs
infra-cache-numhosts infra-cache-min-rtt infra-cache-max-rtt infra-keep-probing define-tag do-ip4 do-ip6
prefer-ip4 prefer-ip6 do-udp do-tcp tcp-mss outgoing-tcp-mss tcp-idle-timeout tcp-reuse-timeout
max-reuse-tcp-queries tcp-auth-query-timeout edns-tcp-keepalive edns-tcp-keepalive-timeout
sock-queue-timeout tcp-upstream udp-upstream-without-downstream tls-upstream ssl-upstream tls-service-key
ssl-service-key tls-service-pem ssl-service-pem tls-port ssl-port tls-cert-bundle ssl-cert-bundle
tls-win-cert tls-additional-port tls-session-ticket-keys tls-ciphers tls-ciphersuites tls-protocols
tls-use-sni pad-responses pad-responses-block-size pad-queries pad-queries-block-size https-port
http-endpoint http-max-streams http-query-buffer-size http-response-buffer-size http-nodelay
http-notls-downstream proxy-protocol-port use-systemd do-daemonize tcp-connection-limit
access-control access-control-tag access-control-tag-action access-control-tag-data access-control-view
interface-action interface-view interface-tag interface-tag-action interface-tag-data chroot username
directory logfile log-identity log-time-ascii log-time-iso log-queries log-replies log-tag-queryreply
log-destaddr log-local-actions log-servfail use-syslog pidfile root-hints hide-identity identity
hide-version version hide-http-user-agent http-user-agent hide-trustanchor nsid target-fetch-policy
harden-short-bufsize harden-large-queries harden-glue harden-unverified-glue harden-dnssec-stripped
harden-below-nxdomain harden-referral-path harden-algo-downgrade harden-unknown-additional
use-caps-for-id caps-exempt caps-whitelist qname-minimisation qname-minimisation-strict
aggressive-nsec private-address private-domain unwanted-reply-threshold do-not-query-address
do-not-query-localhost prefetch prefetch-key deny-any rrset-roundrobin minimal-responses
disable-dnssec-lame-check module-config trust-anchor-file auto-trust-anchor-file trust-anchor
trusted-keys-file trust-anchor-signaling root-key-sentinel domain-insecure val-override-date
val-sig-skew-min val-sig-skew-max val-max-restart val-bogus-ttl val-clean-additional
val-permissive-mode ignore-cd-flag disable-edns-do serve-expired serve-expired-ttl
serve-expired-ttl-reset serve-expired-reply-ttl serve-expired-client-timeout serve-original-ttl
val-nsec3-keysize-iterations zonemd-permissive-mode add-holddown del-holddown keep-missing
permit-small-holddown key-cache-size key-cache-slabs neg-cache-size unblock-lan-zones
insecure-lan-zones local-zone local-data local-data-ptr local-zone-tag local-zone-override
response-ip-tag response-ip response-ip-data ratelimit ratelimit-size ratelimit-slabs ratelimit-factor
ratelimit-backoff ratelimit-for-domain ratelimit-below-domain ip-ratelimit ip-ratelimit-cookie
ip-ratelimit-size ip-ratelimit-slabs ip-ratelimit-factor ip-ratelimit-backoff ip-ratelimit-for-ip
outbound-msg-retry max-sent-count max-query-restarts fast-server-permil fast-server-num
answer-cookie cookie-secret cookie-secret-file edns-client-string edns-client-string-opcode
ede ede-serve-expired dns-error-reporting iter-scrub-ns iter-scrub-cname max-global-quota
send-client-subnet client-subnet-zone client-subnet-always-forward max-client-subnet-ipv6
max-client-subnet-ipv4 min-client-subnet-ipv6 min-client-subnet-ipv4 max-ecs-tree-size-ipv4
max-ecs-tree-size-ipv6 dns64-prefix dns64-synthall dns64-ignore-aaaa nat64-prefix
dnscrypt-enable dnscrypt-port dnscrypt-provider dnscrypt-secret-key dnscrypt-provider-cert
dnscrypt-provider-cert-rotated dnscrypt-shared-secret-cache-size dnscrypt-shared-secret-cache-slabs
dnscrypt-nonce-cache-size dnscrypt-nonce-cache-slabs ipsecmod-enabled ipsecmod-hook ipsecmod-strict
ipsecmod-max-ttl ipsecmod-ignore-bogus ipsecmod-allow ipsecmod-whitelist edns-client-tag
tcp-upstream-without-downstream insecure-lan-zones-list log-identity
control-enable control-interface control-port control-use-cert server-key-file server-cert-file
control-key-file control-cert-file
name forward-addr forward-host forward-first forward-tls-upstream forward-ssl-upstream forward-no-cache
stub-addr stub-host stub-prime stub-first stub-tls-upstream stub-ssl-upstream stub-no-cache
primary master url allow-notify fallback-enabled for-downstream for-upstream zonefile zonemd-check
zonemd-reject-absence view-first
rpz-action-override rpz-cname-override rpz-log rpz-log-name rpz-signal-nxdomain-ra tags
python-script dynlib-file backend secret-seed cachedb-no-store cachedb-check-when-serve-expired
redis-server-host redis-server-port redis-server-path redis-server-password redis-timeout
redis-command-timeout redis-connect-timeout redis-expire-records redis-logical-db
redis-replica-server-host redis-replica-server-port redis-replica-server-path
redis-replica-server-password redis-replica-timeout
dnstap-enable dnstap-bidirectional dnstap-socket-path dnstap-ip dnstap-tls dnstap-tls-server-name
dnstap-tls-cert-bundle dnstap-tls-client-key-file dnstap-tls-client-cert-file dnstap-send-identity
dnstap-send-version dnstap-identity dnstap-version dnstap-log-resolver-query-messages
dnstap-log-resolver-response-messages dnstap-log-client-query-messages
dnstap-log-client-response-messages dnstap-log-forwarder-query-messages
dnstap-log-forwarder-response-messages dnstap-sample-rate
name-v4 name-v6 include include-toplevel
""".split())

class Entry:
    __slots__ = ("key", "value", "file", "line", "clause")

    def __init__(self, key: str, value: str, file: str, line: int, clause: int) -> None:
        self.key = key
        self.value = value
        self.file = file
        self.line = line
        self.clause = clause

    @property
    def v(self) -> str:
        return unquote(self.value)

class Clause:
    def __init__(self, name: str, file: str, line: int) -> None:
        self.name = name
        self.file = file
        self.line = line
        self.entries: List[Entry] = []

    def get(self, key: str) -> Optional[Entry]:
        e = [x for x in self.entries if x.key == key]
        return e[-1] if e else None

    def all(self, key: str) -> List[Entry]:
        return [x for x in self.entries if x.key == key]

def strip_comment(line: str) -> str:
    out = []
    q = ""
    for ch in line:
        if q:
            if ch == q:
                q = ""
        elif ch in "\"'":
            q = ch
        elif ch == "#" and (not out or out[-1] in " \t"):
            break  # '#' after '@port' is the TLS auth-name, not a comment
        out.append(ch)
    return "".join(out).rstrip()

class Doc:
    """An Unbound configuration: the main file plus everything it includes."""

    def __init__(self, path: Path, ctx: Ctx) -> None:
        self.path = path
        self.ctx = ctx
        self.display = ctx.display(path)
        self.clauses: List[Clause] = []
        self.files: List[Path] = []
        self.texts: Dict[str, str] = {}
        self.read_errors: List[Tuple[str, str]] = []
        self.issues: List[Dict[str, Any]] = []
        self.include_dirs: List[Path] = []
        self._seen: Set[str] = set()

    # ── loading ─────────────────────────────────────────────
    def load(self) -> "Doc":
        self._load_file(self.path, 0, None)
        return self

    def _resolve_include(self, pattern: str, base: Path) -> List[Path]:
        pat = unquote(pattern)
        chroot = self._early_chroot()
        if chroot and pat.startswith(chroot.rstrip("/") + "/") and not self.ctx.root:
            pass
        real = self.ctx.real(pat, base)
        if any(ch in str(real) for ch in "*?["):
            parent = Path(str(real).split("*")[0]).parent
            if path_is_dir(parent) and parent not in self.include_dirs:
                self.include_dirs.append(parent)
            return [Path(x) for x in sorted(glob.glob(str(real)))]
        if path_is_dir(real):
            self.include_dirs.append(real)
            return sorted(x for x in path_entries(real) if path_is_file(x) and x.suffix == ".conf")
        return [real] if path_exists(real) else []

    def _early_chroot(self) -> str:
        for c in self.clauses:
            if c.name == "server":
                e = c.get("chroot")
                if e is not None:
                    return e.v
        return ""

    def _load_file(self, p: Path, depth: int, cur: Optional[int]) -> Optional[int]:
        disp = self.ctx.display(p)
        try:
            key = str(p.resolve())
        except OSError:
            key = str(p)
        if key in self._seen:
            self.issues.append(finding("OUBX-158", file=disp, evidence="include loop: " + disp))
            return cur
        if depth > int(CONFIG.get("max_include_depth", 10)):
            self.issues.append(finding("OUBX-158", file=disp, evidence="depth > " + str(depth - 1)))
            return cur
        self._seen.add(key)
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_errors.append((disp, str(e)))
            return cur
        self.files.append(p)
        self.texts[disp] = text
        base = p.parent
        for ln_no, raw in enumerate(text.splitlines(), 1):
            line = strip_comment(raw).strip()
            while line:
                m = _KV_RE.match(line)
                if not m:
                    if line.endswith(":") and line[:-1].strip().lower() in CLAUSE_NAMES:
                        m = re.match(r"^(.*):()$", line)
                    else:
                        self.issues.append(finding("OUBX-152", file=disp, line=ln_no,
                                                   evidence="unparsable: " + line[:60]))
                        break
                k = m.group(1).strip().lower()
                rest = m.group(2).strip()
                if k in CLAUSE_NAMES:
                    self.clauses.append(Clause(k, disp, ln_no))
                    cur = len(self.clauses) - 1
                    line = rest
                    continue
                if k in ("include", "include-toplevel"):
                    targets = self._resolve_include(rest, base)
                    if not targets:
                        self.issues.append(finding("OUBX-154", file=disp, line=ln_no, evidence=unquote(rest)))
                    for t in targets:
                        if k == "include-toplevel":
                            cur = None
                        cur = self._load_file(t, depth + 1, cur)
                        if k == "include-toplevel":
                            cur = None
                    break
                if cur is None:
                    self.issues.append(finding("OUBX-157", file=disp, line=ln_no, evidence=k))
                    break
                if k not in KNOWN_KEYS:
                    self.issues.append(finding("OUBX-152", file=disp, line=ln_no, evidence=k))
                # value: whole remainder (unbound allows several values per line only for some keys)
                self.clauses[cur].entries.append(Entry(k, rest, disp, ln_no, cur))
                break
        return cur

    # ── accessors ───────────────────────────────────────────
    def of(self, name: str) -> List[Clause]:
        return [c for c in self.clauses if c.name == name]

    def sall(self, key: str, clause: str = "server") -> List[Entry]:
        out: List[Entry] = []
        for c in self.of(clause):
            out.extend(c.all(key))
        return out

    def sget(self, key: str, clause: str = "server") -> Optional[Entry]:
        a = self.sall(key, clause)
        return a[-1] if a else None

    def sval(self, key: str, default: Optional[str] = None, clause: str = "server") -> Optional[str]:
        e = self.sget(key, clause)
        return e.v if e is not None else default

    def sbool(self, key: str, default: bool, clause: str = "server") -> bool:
        e = self.sget(key, clause)
        if e is None:
            return default
        b = yesno(e.value)
        return default if b is None else b

    def sint(self, key: str, default: int, clause: str = "server") -> int:
        e = self.sget(key, clause)
        if e is None:
            return default
        n = to_int(e.value)
        return default if n is None else n

    def f(self, rid: str, e: Optional[Entry] = None, evidence: str = "", **kw: Any) -> Dict[str, Any]:
        if e is not None:
            return finding(rid, evidence=evidence, file=e.file, line=e.line, **kw)
        return finding(rid, evidence=evidence, file=self.display, **kw)

    def ev(self, e: Optional[Entry]) -> str:
        if e is None:
            return ""
        val = mask_secret(e.v) if is_secret_key(e.key) else e.v
        return e.key + ": " + val

    def ns_path(self, value: str) -> str:
        """Resolve a file option the way Unbound does (directory + chroot)."""
        v = unquote(value)
        directory = self.sval("directory", "/etc/unbound") or "/etc/unbound"
        p = v if v.startswith("/") else directory.rstrip("/") + "/" + v
        chroot = self.sval("chroot", "") or ""
        if chroot and chroot != "/" and not p.startswith(chroot.rstrip("/") + "/"):
            cand = chroot.rstrip("/") + p
            if path_exists(self.ctx.real(cand)) or not path_exists(self.ctx.real(p)):
                return cand
        return p

    def real_of(self, value: str) -> Path:
        return self.ctx.real(self.ns_path(value))
