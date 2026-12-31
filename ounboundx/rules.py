

from __future__ import annotations
from .deps import Any, Dict, Optional, Tuple
from .finding_model import _SEV_PENALTY

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix}

RULES: Dict[str, Dict[str, str]] = dict([
    # ── access ────────────────────────────────────────────────
    _rule('OUBX-001', 'access', 'critical', 'Open recursive resolver (allow from 0.0.0.0/0 or ::/0)', 'CWE-284', 'T1498.002',
          'The resolver listens on a non-loopback interface and an access-control line allows recursion for the'
          ' whole IPv4 or IPv6 address space. Open resolvers are abused for DNS reflection/amplification DDoS,'
          ' cache poisoning attempts and reconnaissance, and are routinely blocklisted.',
          'Replace the catch-all with explicit client networks, e.g. "access-control: 10.0.0.0/8 allow" and finish'
          ' with "access-control: 0.0.0.0/0 refuse" / "access-control: ::0/0 refuse".'),
    _rule('OUBX-002', 'access', 'high', 'access-control allows a large public (internet-routable) network', 'CWE-284', 'T1498.002',
          'Recursion is allowed for a broad, globally routable prefix. Anyone inside that range — typically far'
          ' more hosts than the organisation controls — can use the resolver as an amplifier or probe its cache.',
          'Restrict access-control "allow" entries to the internal client prefixes actually served (RFC 1918 /'
          ' ULA or your own assigned ranges, as narrow as possible).'),
    _rule('OUBX-003', 'access', 'medium', 'access-control allow_snoop granted to non-loopback clients', 'CWE-200', 'T1590.002',
          'allow_snoop lets clients send non-recursive (RD=0) queries, which reveals which names are cached — a'
          ' cache-snooping primitive that discloses browsing habits and internal service usage.',
          'Use allow_snoop only for 127.0.0.0/8 / ::1 monitoring; use plain "allow" for clients.'),
    _rule('OUBX-004', 'access', 'low', 'Resolver listens on all addresses (wildcard interface)', 'CWE-1327', 'T1046',
          'interface: 0.0.0.0 / :: (or interface-automatic) binds every address, including ones added later'
          ' (VPN, docker bridges, public IPs). Exposure then depends entirely on access-control and the firewall.',
          'Bind explicit addresses: "interface: 127.0.0.1" plus the LAN address(es) that clients use.'),
    _rule('OUBX-005', 'access', 'medium', 'Resolver listens on a public (internet-routable) address', 'CWE-1327', 'T1046',
          'An interface line names a globally routable address. Unless this is an intentional public DoT/DoH'
          ' service, internal resolvers should never be reachable from the internet.',
          'Bind internal addresses only, and filter UDP/TCP 53, 853 and 443 at the perimeter.'),
    _rule('OUBX-006', 'access', 'low', 'No explicit default-deny access-control', 'CWE-1188', 'T1498.002',
          'The resolver is network-facing but no "0.0.0.0/0 refuse" (and ::0/0) catch-all is configured. Unbound'
          ' refuses unlisted clients by default, but an explicit deny documents intent and survives edits that add'
          ' broader allows in an included file.',
          'Add "access-control: 0.0.0.0/0 refuse" and "access-control: ::0/0 refuse" after the allow lines.'),
    _rule('OUBX-007', 'access', 'medium', 'interface-automatic enabled', 'CWE-1327', 'T1046',
          'interface-automatic: yes listens on the wildcard address on all interfaces and uses IP_PKTINFO to reply'
          ' from the right address — every current and future address on the host serves DNS.',
          'Disable interface-automatic and list interfaces explicitly unless running anycast with strict ACLs.'),
    _rule('OUBX-008', 'access', 'low', 'Broad allow entry on a resolver that only listens on loopback', 'CWE-1188', '',
          'An allow rule covers a wide or public range although the resolver only binds loopback. It is harmless'
          ' today but turns into an open resolver as soon as an interface line is added.',
          'Keep access-control in line with the interfaces actually served.'),
    _rule('OUBX-009', 'access', 'medium', 'deny-any not enabled on a network-facing resolver', 'CWE-406', 'T1498.002',
          'ANY queries produce large responses and are a favourite amplification vector. deny-any: yes answers'
          ' them with an empty (or minimal) reply.',
          'Set "deny-any: yes" in the server: clause.'),
    _rule('OUBX-010', 'access', 'medium', 'access-control-view grants a view to every address', 'CWE-284', 'T1498.002',
          'An access-control-view or tag line grants a view to every address; combined with a permissive view it'
          ' can expose recursion or local-data to the internet.',
          'Scope access-control-view to specific client netblocks.'),
    # ── privacy ───────────────────────────────────────────────
    _rule('OUBX-011', 'privacy', 'medium', 'hide-identity not enabled', 'CWE-200', 'T1592.002',
          'Without hide-identity: yes the resolver answers id.server / hostname.bind CHAOS TXT queries with the'
          ' host name, aiding reconnaissance and infrastructure mapping.',
          'Set "hide-identity: yes".'),
    _rule('OUBX-012', 'privacy', 'medium', 'hide-version not enabled', 'CWE-200', 'T1592.002',
          'version.server / version.bind CHAOS TXT queries return the exact Unbound version, letting attackers'
          ' match the server to known CVEs.',
          'Set "hide-version: yes".'),
    _rule('OUBX-013', 'privacy', 'low', 'hide-trustanchor not enabled', 'CWE-200', 'T1592.002',
          'trustanchor.unbound CHAOS queries reveal the configured trust anchors and key tags.',
          'Set "hide-trustanchor: yes".'),
    _rule('OUBX-014', 'privacy', 'low', 'Custom identity / version string disclosed', 'CWE-200', 'T1592.002',
          'identity: or version: is set to a custom string while hiding is disabled; it is returned verbatim to'
          ' any client and frequently contains host or site names.',
          'Remove the custom string or enable hide-identity / hide-version.'),
    _rule('OUBX-015', 'privacy', 'low', 'hide-http-user-agent not enabled on a DoH-capable resolver', 'CWE-200', 'T1592.002',
          'Unbound adds a User-Agent / Server header with its version to HTTP responses (DoH) unless'
          ' hide-http-user-agent: yes.',
          'Set "hide-http-user-agent: yes".'),
    _rule('OUBX-016', 'privacy', 'medium', 'qname-minimisation disabled', 'CWE-359', 'T1040',
          'With qname-minimisation: no the full query name is sent to root and TLD servers, leaking user browsing'
          ' to every authority on the path (RFC 9156).',
          'Set "qname-minimisation: yes" (default since 1.7.2).'),
    _rule('OUBX-017', 'dos', 'medium', 'minimal-responses disabled', 'CWE-406', 'T1498.002',
          'minimal-responses: no adds authority/additional data to every answer, increasing response size and'
          ' amplification factor and disclosing more of the cache.',
          'Set "minimal-responses: yes" (default since 1.10).'),
    _rule('OUBX-018', 'privacy', 'low', 'log-queries enabled', 'CWE-532', 'T1005',
          'Every client query is written to the log with the client address: a high-value privacy dataset that'
          ' is rarely protected or retained appropriately.',
          'Set "log-queries: no" unless needed for a bounded troubleshooting window or a governed DNS log pipeline.'),
    _rule('OUBX-019', 'privacy', 'low', 'log-replies enabled', 'CWE-532', 'T1005',
          'Replies (including resolved addresses) are logged per client, compounding the privacy impact of query logs.',
          'Set "log-replies: no" outside of troubleshooting.'),
    _rule('OUBX-020', 'logging', 'medium', 'Very high verbosity (>= 3) in production', 'CWE-532', 'T1005',
          'verbosity 3+ logs query-level detail and internal state; logs grow fast (disk exhaustion) and contain'
          ' client data.',
          'Use "verbosity: 1" in production.'),
    # ── hardening ─────────────────────────────────────────────
    _rule('OUBX-021', 'harden', 'medium', 'harden-glue disabled', 'CWE-345', 'T1584.002',
          'harden-glue: no trusts out-of-bailiwick glue records, a classic cache-poisoning vector.',
          'Set "harden-glue: yes" (default).'),
    _rule('OUBX-022', 'harden', 'high', 'harden-dnssec-stripped disabled', 'CWE-757', 'T1557',
          'An on-path attacker can strip DNSSEC records from signed zones and the answer is accepted as insecure'
          ' (downgrade attack).',
          'Set "harden-dnssec-stripped: yes" (default).'),
    _rule('OUBX-023', 'harden', 'low', 'harden-below-nxdomain disabled', 'CWE-345', '',
          'RFC 8020 NXDOMAIN cut handling is disabled; names below a proven NXDOMAIN are re-queried, wasting'
          ' resources and helping random-subdomain attacks.',
          'Set "harden-below-nxdomain: yes".'),
    _rule('OUBX-024', 'harden', 'low', 'harden-referral-path not enabled', 'CWE-345', 'T1584.002',
          'Referral NS RRsets are not validated along the delegation path, making some referral spoofing easier.',
          'Set "harden-referral-path: yes" (adds some extra queries; recommended on validating resolvers).'),
    _rule('OUBX-025', 'harden', 'low', 'harden-algo-downgrade not enabled', 'CWE-757', 'T1557',
          'If a zone is signed with several algorithms a weaker one may be accepted when the stronger fails.',
          'Set "harden-algo-downgrade: yes".'),
    _rule('OUBX-026', 'harden', 'low', 'harden-short-bufsize disabled', 'CWE-20', '',
          'Queries with very small EDNS buffer sizes are honoured, allowing truncation games.',
          'Set "harden-short-bufsize: yes" (default).'),
    _rule('OUBX-027', 'harden', 'low', 'harden-large-queries not enabled', 'CWE-400', 'T1499',
          'Very large queries (> 512 bytes) are processed; they are not legitimate in normal operation.',
          'Set "harden-large-queries: yes".'),
    _rule('OUBX-028', 'harden', 'low', 'use-caps-for-id (0x20 encoding) not enabled', 'CWE-330', 'T1584.002',
          'Random query-name capitalisation adds entropy against Kaminsky-style spoofed answers.',
          'Set "use-caps-for-id: yes" (add caps-exempt for broken authorities if required).'),
    _rule('OUBX-029', 'harden', 'low', 'unwanted-reply-threshold not set', 'CWE-345', 'T1584.002',
          'Unbound can flush caches defensively when it sees many unsolicited replies (a spoofing campaign);'
          ' the threshold defaults to 0 (off).',
          'Set e.g. "unwanted-reply-threshold: 10000000".'),
    _rule('OUBX-030', 'harden', 'low', 'harden-unverified-glue disabled', 'CWE-345', '',
          'Unverified glue is used without confirming it with a query to the authority.',
          'Consider "harden-unverified-glue: yes" on validating resolvers.'),
    _rule('OUBX-031', 'harden', 'medium', 'do-not-query-localhost disabled', 'CWE-441', 'T1090',
          'With do-not-query-localhost: no a malicious delegation pointing at 127.0.0.1/::1 makes Unbound send'
          ' queries to local services (SSRF-like confusion, loops).',
          'Set "do-not-query-localhost: yes" (default) unless a local authoritative stub is used.'),
    _rule('OUBX-032', 'harden', 'low', 'aggressive-nsec disabled', 'CWE-400', 'T1499',
          'Aggressive use of DNSSEC-validated NSEC (RFC 8198) blunts random-subdomain (water-torture) attacks.',
          'Set "aggressive-nsec: yes" (default since 1.15).'),
    _rule('OUBX-033', 'harden', 'low', 'cache-min-ttl forced high', 'CWE-1188', '',
          'cache-min-ttl overrides authoritative TTLs; values above a few minutes keep poisoned or revoked records'
          ' alive and break fast fail-over.',
          'Keep cache-min-ttl at 0 or a small value (<= 300).'),
    _rule('OUBX-034', 'harden', 'low', 'serve-expired without a TTL bound', 'CWE-672', '',
          'serve-expired: yes with serve-expired-ttl 0 serves stale data indefinitely when authorities are'
          ' unreachable, including records that were intentionally removed.',
          'Set "serve-expired-ttl: 86400" (or lower) together with serve-expired.'),
    _rule('OUBX-035', 'dos', 'low', 'edns-buffer-size above 1232', 'CWE-406', 'T1498.002',
          'Large EDNS buffers cause IP fragmentation, which enables fragmentation-based cache poisoning and'
          ' increases amplification (DNS Flag Day 2020).',
          'Set "edns-buffer-size: 1232" (default since 1.12).'),
    _rule('OUBX-036', 'harden', 'low', 'val-clean-additional disabled', 'CWE-345', '',
          'Unvalidated records in the additional section of signed answers are kept and passed to clients.',
          'Set "val-clean-additional: yes" (default).'),
    # ── dnssec ────────────────────────────────────────────────
    _rule('OUBX-041', 'dnssec', 'critical', 'val-permissive-mode enabled', 'CWE-347', 'T1557',
          'Bogus (failed) DNSSEC answers are returned to clients instead of SERVFAIL — validation is effectively'
          ' disabled while appearing enabled.',
          'Set "val-permissive-mode: no".'),
    _rule('OUBX-042', 'dnssec', 'high', 'No DNSSEC trust anchor configured', 'CWE-347', 'T1557',
          'None of auto-trust-anchor-file, trust-anchor-file, trust-anchor or trusted-keys-file is set, so the'
          ' validator has nothing to validate against and all answers are insecure.',
          'Add "auto-trust-anchor-file: "/var/lib/unbound/root.key"" (initialise with unbound-anchor).'),
    _rule('OUBX-043', 'dnssec', 'high', 'module-config does not include the validator', 'CWE-347', 'T1557',
          'module-config omits "validator"; DNSSEC validation is not performed at all.',
          'Use module-config: "validator iterator" (add subnetcache / cachedb / respip as needed).'),
    _rule('OUBX-044', 'dnssec', 'low', 'Static trust anchor instead of RFC 5011 auto-trust-anchor-file', 'CWE-1104', '',
          'trust-anchor-file / trust-anchor are not updated automatically; a root KSK roll-over will break'
          ' validation (or force emergency changes).',
          'Use auto-trust-anchor-file so RFC 5011 roll-overs are tracked.'),
    _rule('OUBX-045', 'dnssec', 'medium', 'Trust anchor file not found', 'CWE-1188', '',
          'The configured anchor file does not exist under the audited root. Unbound will fail to start or run'
          ' without validation.',
          'Create it with "unbound-anchor -a <file>" and make it writable by the unbound user only.'),
    _rule('OUBX-046', 'dnssec', 'high', 'Trust anchor file writable by group/others', 'CWE-732', 'T1553',
          'Anyone able to write the anchor file can install their own key and make forged DNSSEC answers validate.',
          'chown unbound:unbound and chmod 0644 (or 0600) the anchor; directory not world-writable.'),
    _rule('OUBX-047', 'dnssec', 'high', 'domain-insecure disables validation for the root or a TLD', 'CWE-347', 'T1557',
          'domain-insecure for "." or a top-level domain turns validation off for a huge part of the namespace.',
          'Restrict domain-insecure to specific internal zones that are known to be unsigned.'),
    _rule('OUBX-048', 'dnssec', 'medium', 'domain-insecure configured for public zones', 'CWE-347', 'T1557',
          'DNSSEC validation is disabled for a public (non-internal) second-level zone.',
          'Remove domain-insecure for public zones; fix the zone signing instead.'),
    _rule('OUBX-049', 'dnssec', 'low', 'root-key-sentinel disabled', 'CWE-1104', '',
          'RFC 8509 root key sentinel answers help operators measure trust-anchor readiness during KSK rolls.',
          'Leave "root-key-sentinel: yes" (default).'),
    _rule('OUBX-050', 'dnssec', 'medium', 'val-override-date pins the validation clock', 'CWE-347', 'T1557',
          'val-override-date pins the validation clock (signatures never expire) — a test-only setting.',
          'Remove val-override-date from production configurations.'),
    # ── rebinding ─────────────────────────────────────────────
    _rule('OUBX-051', 'rebind', 'medium', 'No DNS rebinding protection (private-address)', 'CWE-350', 'T1557',
          'Without private-address lines public names may resolve to RFC 1918 / loopback addresses, enabling DNS'
          ' rebinding attacks against browsers and internal services (routers, admin UIs, metadata endpoints).',
          'Add private-address: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, fd00::/8, fe80::/10,'
          ' 127.0.0.0/8, ::ffff:0:0/96 and private-domain for your own internal zones.'),
    _rule('OUBX-052', 'rebind', 'low', 'private-address list incomplete', 'CWE-350', 'T1557',
          'Some private ranges are missing from private-address; rebinding is still possible into them.',
          'Add the missing ranges listed in the evidence.'),
    _rule('OUBX-053', 'rebind', 'medium', 'private-domain exempts the whole namespace', 'CWE-350', 'T1557',
          'private-domain: "." (or a TLD) allows private answers for everything, nullifying private-address.',
          'Limit private-domain to internal zones such as "corp.example." / "home.arpa.".'),
    _rule('OUBX-054', 'rebind', 'low', 'unblock-lan-zones enabled', 'CWE-200', '',
          'Reverse lookups for RFC 1918 space are forwarded to the public AS112 servers, leaking internal'
          ' addresses being queried.',
          'Leave unblock-lan-zones: no unless a local-zone/stub serves those reverse zones.'),
    _rule('OUBX-055', 'rebind', 'low', 'insecure-lan-zones enabled', 'CWE-347', '',
          'Reverse RFC 1918 zones are marked insecure, disabling DNSSEC checks for them.',
          'Only enable together with an internal reverse zone that legitimately lacks DNSSEC.'),
    # ── dos ───────────────────────────────────────────────────
    _rule('OUBX-061', 'dos', 'medium', 'No upstream ratelimit configured', 'CWE-770', 'T1498',
          'ratelimit (queries per second per zone towards authorities) is 0, so the resolver can be weaponised'
          ' against a third-party authoritative server (random-subdomain attack).',
          'Set e.g. "ratelimit: 1000" and tune ratelimit-for-domain where needed.'),
    _rule('OUBX-062', 'dos', 'medium', 'No client ip-ratelimit configured', 'CWE-770', 'T1498.002',
          'ip-ratelimit is 0 — a single client (or spoofed source) can send unlimited queries.',
          'Set e.g. "ip-ratelimit: 100" (with ip-ratelimit-factor) on network-facing resolvers.'),
    _rule('OUBX-063', 'dos', 'low', 'ratelimit set very high', 'CWE-770', 'T1498',
          'The configured ratelimit is so high that it provides no practical protection.',
          'Lower ratelimit to a value matching real traffic (typically 500-2000 qps per zone).'),
    _rule('OUBX-064', 'dos', 'low', 'ip-ratelimit set very high', 'CWE-770', 'T1498.002',
          'The per-client rate limit is so high it does not limit abuse.',
          'Lower ip-ratelimit (typically 50-300 qps per client).'),
    _rule('OUBX-065', 'dos', 'low', 'so-reuseport disabled', 'CWE-400', 'T1499',
          'so-reuseport: no funnels all UDP traffic through one socket, reducing resilience under load.',
          'Set "so-reuseport: yes" (default) on multi-threaded deployments.'),
    _rule('OUBX-066', 'dos', 'low', 'ratelimit-factor / ip-ratelimit-factor disables limiting', 'CWE-770', 'T1498',
          'A factor of 1 lets every query through even when the limit is exceeded, making the limit cosmetic.',
          'Use the default factor (10) or 0 to drop all excess queries.'),
    # ── privilege drop ────────────────────────────────────────
    _rule('OUBX-071', 'privdrop', 'high', 'Unbound does not drop root privileges', 'CWE-250', 'T1068',
          'username: "" (or root) keeps the daemon running as root after start-up; any parser bug becomes a'
          ' root compromise.',
          'Set username: "unbound" (dedicated, unprivileged, no shell).'),
    _rule('OUBX-072', 'privdrop', 'medium', 'chroot disabled', 'CWE-653', 'T1611',
          'chroot: "" disables the filesystem jail; a compromised resolver sees the whole filesystem.',
          'Set chroot: "/etc/unbound" (or /var/unbound) and keep needed files inside it.'),
    _rule('OUBX-073', 'privdrop', 'high', 'Working / chroot directory writable by others', 'CWE-732', 'T1574',
          'The directory or chroot is group/world-writable, so other local users can plant include files,'
          ' anchors or root hints.',
          'chown root:unbound and chmod 0755 (or 0750) the directory.'),
    _rule('OUBX-074', 'privdrop', 'medium', 'pidfile in a world-writable directory', 'CWE-377', 'T1036',
          'A pidfile under /tmp-like locations can be pre-created or replaced by other users, making init scripts'
          ' signal the wrong process.',
          'Use pidfile: "/run/unbound.pid".'),
    _rule('OUBX-075', 'privdrop', 'low', 'chroot / username left at compile-time default', 'CWE-1188', '',
          'chroot / username are not set explicitly; behaviour depends on distribution build flags (several'
          ' packages build with an empty chroot).',
          'Set chroot: and username: explicitly so the security posture is visible and reviewable.'),
    # ── logging ───────────────────────────────────────────────
    _rule('OUBX-081', 'logging', 'medium', 'logfile in a world-writable directory', 'CWE-377', 'T1070',
          'Log files under /tmp or similar can be replaced or symlinked by other users (log tampering, clobbering).',
          'Log to syslog (use-syslog: yes) or to a root-owned directory such as /var/log/unbound/.'),
    _rule('OUBX-082', 'logging', 'low', 'Logging disabled (no syslog and no logfile)', 'CWE-778', 'T1562.002',
          'use-syslog: no without a logfile sends logs to stderr only — lost when daemonised.',
          'Enable use-syslog: yes or set logfile:.'),
    _rule('OUBX-083', 'logging', 'low', 'extended-statistics disabled', 'CWE-778', '',
          'Without extended-statistics the per-rcode / qtype / flag counters needed to detect abuse (ANY floods,'
          ' NXDOMAIN storms) are not exported.',
          'Set "extended-statistics: yes" and scrape with unbound-control stats_noreset.'),
    _rule('OUBX-084', 'logging', 'medium', 'Log file readable by others while queries are logged', 'CWE-532', 'T1005',
          'The log contains per-client query data and is world-readable.',
          'chmod 0640 the log file (owner unbound, group adm).'),
    _rule('OUBX-085', 'logging', 'low', 'verbosity 0 — errors only', 'CWE-778', 'T1562.002',
          'verbosity: 0 suppresses operational messages that are needed for incident investigation.',
          'Use verbosity: 1.'),
    # ── remote control ────────────────────────────────────────
    _rule('OUBX-091', 'control', 'high', 'remote-control listens on a non-loopback interface', 'CWE-1327', 'T1021',
          'unbound-control can flush caches, insert local-data, change forwarders and stop the server. Exposing'
          ' port 8953 beyond localhost greatly increases the attack surface.',
          'Use control-interface: 127.0.0.1 / ::1 or a unix socket path (/run/unbound.ctl).'),
    _rule('OUBX-092', 'control', 'critical', 'Unauthenticated remote-control on a network interface', 'CWE-306', 'T1021',
          'control-use-cert: no on a non-loopback control-interface: anybody who can reach the port controls the'
          ' resolver (local-data injection = DNS hijack).',
          'Set control-use-cert: yes (run unbound-control-setup) and bind loopback only.'),
    _rule('OUBX-093', 'control', 'medium', 'remote-control without certificates on TCP loopback', 'CWE-306', 'T1068',
          'control-use-cert: no on 127.0.0.1 lets any local user (or a container sharing the network namespace)'
          ' control the resolver.',
          'Use a unix socket with 0660 root:unbound permissions, or keep control-use-cert: yes.'),
    _rule('OUBX-094', 'control', 'high', 'Control / server private key readable by others', 'CWE-732', 'T1552.004',
          'The unbound-control key or server key is group/world-readable; local users can authenticate to the'
          ' control channel.',
          'chown root:unbound and chmod 0640 (or 0600) the *.key files.'),
    _rule('OUBX-095', 'control', 'medium', 'Control certificate / key file missing', 'CWE-1188', '',
          'remote-control is enabled with certificates but a key/cert file is not present.',
          'Generate them with unbound-control-setup.'),
    _rule('OUBX-096', 'control', 'info', 'remote-control enabled', '', '',
          'unbound-control is enabled; ensure access to it is restricted.',
          '—'),
    _rule('OUBX-097', 'control', 'medium', 'Control unix socket in a world-writable directory', 'CWE-377', 'T1068',
          'A control socket under /tmp may be pre-created or replaced by an unprivileged user.',
          'Use control-interface: /run/unbound.ctl.'),
    # ── forward / stub ────────────────────────────────────────
    _rule('OUBX-101', 'forward', 'high', 'Plaintext forwarding to a public upstream resolver', 'CWE-319', 'T1040',
          'A forward-zone sends queries to an internet resolver over unencrypted DNS (port 53). Queries can be'
          ' observed and answers tampered with on path.',
          'Use forward-tls-upstream: yes with forward-addr: <ip>@853#<auth-name> and a tls-cert-bundle.'),
    _rule('OUBX-102', 'forward', 'high', 'forward-tls-upstream without tls-cert-bundle', 'CWE-295', 'T1557',
          'TLS to the upstream is enabled but no CA bundle is configured, so the upstream certificate cannot be'
          ' verified — on-path attackers can impersonate the resolver.',
          'Set tls-cert-bundle: "/etc/ssl/certs/ca-certificates.crt" in server:.'),
    _rule('OUBX-103', 'forward', 'medium', 'TLS forward-addr without #auth-name', 'CWE-297', 'T1557',
          'forward-addr lacks the "#name" suffix, so Unbound cannot check the upstream certificate name.',
          'Write forward-addr: 1.1.1.1@853#cloudflare-dns.com.'),
    _rule('OUBX-104', 'forward', 'low', 'forward-first enabled', 'CWE-693', '',
          'If the forwarder fails Unbound resolves directly, bypassing filtering / logging policies at the'
          ' forwarder and leaking queries in plaintext.',
          'Set forward-first: no for policy forwarders.'),
    _rule('OUBX-105', 'forward', 'low', 'stub-zone / forward-zone to a public address over plaintext', 'CWE-319', 'T1040',
          'A non-root zone is forwarded or stubbed to a globally routable address without TLS.',
          'Use TLS (forward-tls-upstream / stub-tls-upstream) or a private path (VPN / private network).'),
    _rule('OUBX-106', 'forward', 'medium', 'tls-cert-bundle file not found', 'CWE-295', '',
          'The configured CA bundle does not exist; upstream TLS verification will fail.',
          'Point tls-cert-bundle at the system CA bundle.'),
    _rule('OUBX-107', 'forward', 'low', 'forward-zone without a name', 'CWE-1188', '',
          'A forward-zone / stub-zone clause has no name: entry and is ignored or rejected.',
          'Add name: "." (or the zone) to the clause.'),
    # ── DoT / DoH server ──────────────────────────────────────
    _rule('OUBX-111', 'tls', 'high', 'DoT/DoH/DNSCrypt private key readable by others', 'CWE-732', 'T1552.004',
          'tls-service-key, tls-session-ticket-keys or the DNSCrypt secret key is group/world-readable;'
          ' disclosure allows impersonation of the encrypted DNS service.',
          'chown root:unbound, chmod 0640.'),
    _rule('OUBX-112', 'tls', 'medium', 'TLS port configured without service key/certificate', 'CWE-319', 'T1040',
          'An interface listens on the TLS / HTTPS port but tls-service-key / tls-service-pem are not set.',
          'Configure tls-service-key and tls-service-pem or remove the TLS interface.'),
    _rule('OUBX-113', 'tls', 'medium', 'Weak TLS ciphers allowed', 'CWE-327', 'T1557',
          'tls-ciphers / tls-ciphersuites contains NULL, EXPORT, RC4, DES, 3DES or MD5 suites.',
          'Remove tls-ciphers to use OpenSSL defaults, or use a modern AEAD-only list.'),
    _rule('OUBX-114', 'tls', 'medium', 'DoH served without TLS (http-notls-downstream)', 'CWE-319', 'T1040',
          'http-notls-downstream: yes serves DNS-over-HTTP in clear text; only acceptable behind a local TLS proxy.',
          'Set http-notls-downstream: no, or bind the HTTP port to loopback behind a TLS proxy.'),
    _rule('OUBX-115', 'tls', 'medium', 'TLS service key / certificate file missing', 'CWE-1188', '',
          'The configured DoT/DoH key or certificate file is not present under the audited root.',
          'Install the key/certificate or fix the path.'),
    _rule('OUBX-116', 'tls', 'low', 'tls-protocols allows legacy TLS', 'CWE-327', 'T1557',
          'tls-protocols enables TLSv1 / TLSv1.1.',
          'Use tls-protocols: "TLSv1.2 TLSv1.3".'),
    # ── root hints ────────────────────────────────────────────
    _rule('OUBX-121', 'roothints', 'low', 'root-hints file is stale', 'CWE-1104', '',
          'The root-hints file has not been refreshed for a long time; root server addresses change occasionally'
          ' (b.root-servers.net changed in 2017 and 2023).',
          'Refresh named.root from https://www.internic.net/domain/named.root (out-of-band) or drop root-hints to'
          ' use the compiled-in hints.'),
    _rule('OUBX-122', 'roothints', 'medium', 'root-hints file not found', 'CWE-1188', '',
          'root-hints points at a missing file; Unbound will fail to start.',
          'Fix the path or remove root-hints.'),
    _rule('OUBX-123', 'roothints', 'high', 'root-hints file writable by others', 'CWE-732', 'T1584.002',
          'A writable hints file lets local users redirect all recursion to rogue root servers.',
          'chown root:root and chmod 0644.'),
    # ── secrets ───────────────────────────────────────────────
    _rule('OUBX-131', 'secrets', 'medium', 'Inline secret in configuration', 'CWE-260', 'T1552.001',
          'A password / secret (e.g. redis-server-password, cookie-secret) is stored directly in the config file.',
          'Move it to a root-only file referenced by the *-file option, or inject it via the service manager.'),
    _rule('OUBX-132', 'secrets', 'high', 'World-readable configuration holds inline secrets', 'CWE-312', 'T1552.001',
          'A config file containing a secret is readable by every local user.',
          'chmod 0640 root:unbound and move the secret out of the file.'),
    _rule('OUBX-133', 'secrets', 'medium', 'cachedb Redis backend on a non-loopback host without TLS', 'CWE-319', 'T1040',
          'Cached answers (and the Redis password) travel in clear text to a remote Redis server.',
          'Use redis-server-path (unix socket) or a loopback Redis; enable TLS-capable proxying.'),
    # ── permissions ───────────────────────────────────────────
    _rule('OUBX-141', 'perms', 'high', 'Configuration file world-writable', 'CWE-732', 'T1574',
          'Any local user can rewrite resolver configuration (forwarders, local-data) and hijack DNS on next reload.',
          'chmod 0644 (or 0640) and chown root:root / root:unbound.'),
    _rule('OUBX-142', 'perms', 'medium', 'Configuration file group-writable', 'CWE-732', 'T1574',
          'Members of the owning group can rewrite the resolver configuration.',
          'chmod g-w the file.'),
    _rule('OUBX-143', 'perms', 'medium', 'Configuration file not owned by root', 'CWE-282', 'T1574',
          'The owner (e.g. the unbound user itself) can rewrite configuration — a compromised daemon can persist.',
          'chown root the configuration files.'),
    _rule('OUBX-144', 'perms', 'high', 'Configuration directory (unbound.conf.d) world-writable', 'CWE-732', 'T1574',
          'Anyone can drop a *.conf into an included directory and it will be loaded on next restart.',
          'chmod 0755 root:root the directory.'),
    _rule('OUBX-145', 'perms', 'low', 'Private key owned by a non-root, non-service account', 'CWE-282', '',
          'A key file is owned by an unexpected account.',
          'chown root:unbound key files.'),
    # ── hygiene ───────────────────────────────────────────────
    _rule('OUBX-151', 'parser', 'info', 'Configuration parsed', '', '',
          'Summary of the parsed configuration.', '—'),
    _rule('OUBX-152', 'parser', 'low', 'Unknown or misspelled option', 'CWE-1188', '',
          'An option is not a known Unbound keyword — likely a typo, so the intended hardening is not applied'
          ' (unbound-checkconf would reject it).',
          'Fix the spelling; validate with unbound-checkconf.'),
    _rule('OUBX-153', 'parser', 'low', 'Option set more than once (last value wins)', 'CWE-1188', '',
          'A single-valued option appears several times; only the last one is effective, which often hides a'
          ' hardening value earlier in the file.',
          'Keep a single definition.'),
    _rule('OUBX-154', 'parser', 'medium', 'include: target not found', 'CWE-1188', '',
          'An include line points at a missing file or a glob that matches nothing; expected settings are not loaded.',
          'Fix the path; validate with unbound-checkconf.'),
    _rule('OUBX-155', 'parser', 'info', 'File could not be read', '', '',
          'The file could not be read (permissions or I/O error).', '—'),
    _rule('OUBX-156', 'parser', 'info', 'Internal check error', '', '',
          'A check raised an unexpected error; other checks continued.', '—'),
    _rule('OUBX-157', 'parser', 'low', 'Option outside of any clause', 'CWE-1188', '',
          'A key: value line appears before any server: / remote-control: clause and is rejected by Unbound.',
          'Place the option under the right clause.'),
    _rule('OUBX-158', 'parser', 'low', 'Include loop or excessive include depth', 'CWE-674', '',
          'Includes reference each other recursively or nest too deeply.',
          'Flatten the include structure.'),
    _rule('OUBX-159', 'parser', 'low', 'Invalid value for a boolean / numeric option', 'CWE-20', '',
          'A yes/no option has another value, or a numeric option is not a number.',
          'Use yes / no or a plain integer.'),
    _rule('OUBX-160', 'parser', 'low', 'Invalid access-control netblock or action', 'CWE-20', '',
          'An access-control line could not be parsed; Unbound refuses to start or the rule is not applied.',
          'Use "access-control: <netblock> <action>".'),
])

def finding(rule_id: str, detail: str = "", evidence: str = "", file: str = "",
            line: int = 0, severity: Optional[str] = None, title: Optional[str] = None
            ) -> Dict[str, Any]:
    r = RULES.get(rule_id, {"category": "parser", "severity": "info", "title": rule_id,
                            "cwe": "", "mitre": "", "remediation": "", "description": ""})
    sev = severity or r["severity"]
    if sev not in _SEV_PENALTY:
        sev = "info"
    return {
        "rule": rule_id, "category": r["category"], "severity": sev,
        "title": title or r["title"], "detail": detail or r["description"],
        "fix": r["remediation"], "cwe": r["cwe"], "mitre": r["mitre"],
        "evidence": evidence, "file": file, "line": int(line or 0),
    }
