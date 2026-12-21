

from __future__ import annotations
from .deps import Any, Optional, Set, Tuple, ipaddress, re
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# SECRETS & VALUE HELPERS
# ═══════════════════════════════════════════════════════════════

_SECRET_KEYS: Set[str] = {"redis-server-password", "cookie-secret", "secret", "password"}

def is_secret_key(k: str) -> bool:
    k = k.lower()
    if k.endswith("-file") or k.endswith("-path"):
        return False
    return k in _SECRET_KEYS or "password" in k or k.endswith("-secret")

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def unquote(v: str) -> str:
    v = (v or "").strip()
    if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        return v[1:-1]
    return v

def yesno(v: Optional[str]) -> Optional[bool]:
    if v is None:
        return None
    x = unquote(v).strip().lower()
    if x in ("yes", "true", "on", "1"):
        return True
    if x in ("no", "false", "off", "0"):
        return False
    return None

def to_int(v: Optional[str]) -> Optional[int]:
    if v is None:
        return None
    x = unquote(v).strip().lower()
    m = re.fullmatch(r"(\d+)([kmg]?)", x)
    if not m:
        return None
    mult = {"": 1, "k": 1024, "m": 1024 ** 2, "g": 1024 ** 3}[m.group(2)]
    return int(m.group(1)) * mult

def split_addr(spec: str) -> Tuple[str, Optional[int], str]:
    """'1.2.3.4@853#name' → ('1.2.3.4', 853, 'name')."""
    s = unquote(spec).strip()
    name = ""
    if "#" in s:
        s, name = s.split("#", 1)
    port: Optional[int] = None
    if "@" in s:
        s, ps = s.rsplit("@", 1)
        port = int(ps) if ps.isdigit() else None
    return s.strip(), port, name.strip()

def ip_obj(s: str) -> Optional[Any]:
    try:
        return ipaddress.ip_address(s.split("%")[0])
    except ValueError:
        return None

def net_obj(s: str) -> Optional[Any]:
    try:
        return ipaddress.ip_network(s.strip(), strict=False)
    except ValueError:
        return None

def is_public_ip(a: Any) -> bool:
    return bool(a is not None and a.is_global and not a.is_multicast)

def is_wildcard(host: str) -> bool:
    return host in ("0.0.0.0", "::", "::0", "0::0", "*")
