

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Set, Tuple
from .helpers import ip_obj, is_public_ip, is_wildcard, net_obj, split_addr, to_int
from .parser import Doc, Entry

# ═══════════════════════════════════════════════════════════════
# DERIVED STATE
# ═══════════════════════════════════════════════════════════════

_ALLOW_ACTIONS = {"allow", "allow_setrd", "allow_snoop", "allow_cookie"}
_ACL_ACTIONS = _ALLOW_ACTIONS | {"deny", "refuse", "deny_non_local", "refuse_non_local"}

def interfaces(d: Doc) -> List[Tuple[str, Optional[int], Entry]]:
    out = []
    for e in d.sall("interface") + d.sall("ip-address"):
        host, port, _n = split_addr(e.value)
        out.append((host, port, e))
    return out

def listen_scope(d: Doc) -> Dict[str, Any]:
    """Return {'network': bool, 'wildcard': [...], 'public': [...], 'names': [...]}."""
    res: Dict[str, Any] = {"network": False, "wildcard": [], "public": [], "lan": [], "names": []}
    ifs = interfaces(d)
    if d.sbool("interface-automatic", False):
        res["network"] = True
        res["wildcard"].append(d.sget("interface-automatic"))
    for host, _port, e in ifs:
        if is_wildcard(host):
            res["network"] = True
            res["wildcard"].append(e)
            continue
        a = ip_obj(host)
        if a is None:
            res["network"] = True        # an interface name such as eth0
            res["names"].append(e)
            continue
        if a.is_loopback:
            continue
        res["network"] = True
        if is_public_ip(a):
            res["public"].append(e)
        else:
            res["lan"].append(e)
    return res

def acl_entries(d: Doc) -> List[Tuple[Any, str, Entry]]:
    out = []
    for e in d.sall("access-control"):
        parts = e.v.split()
        if len(parts) != 2:
            continue
        n = net_obj(parts[0])
        act = parts[1].lower()
        if n is None or act not in _ACL_ACTIONS:
            continue
        out.append((n, act, e))
    return out

def tls_ports(d: Doc) -> Set[int]:
    ports = {d.sint("tls-port", 853)}
    for e in d.sall("tls-additional-port"):
        n = to_int(e.value)
        if n:
            ports.add(n)
    return ports

def https_port(d: Doc) -> int:
    return d.sint("https-port", 443)

def serves_tls(d: Doc) -> bool:
    tp = tls_ports(d) | {https_port(d)}
    return any(p in tp for _h, p, _e in interfaces(d) if p)

def serves_doh(d: Doc) -> bool:
    hp = https_port(d)
    return any(p == hp for _h, p, _e in interfaces(d) if p)

def module_config(d: Doc) -> str:
    return (d.sval("module-config", "validator iterator") or "").lower()
