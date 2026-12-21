

from __future__ import annotations
from .deps import Dict, List
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]

_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0, "pass": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE, "pass": C.GREEN,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}

_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note", "pass": "none",
}

CATEGORIES: Dict[str, str] = {
    "access":    "Listening Interfaces & Access Control",
    "privacy":   "Information Disclosure & Query Privacy",
    "harden":    "Resolver Hardening (harden-*, 0x20, NSEC)",
    "dnssec":    "DNSSEC Validation & Trust Anchors",
    "rebind":    "DNS Rebinding Protection",
    "dos":       "Rate Limiting & Amplification",
    "privdrop":  "Privilege Drop, Chroot & Directories",
    "logging":   "Logging & Statistics",
    "control":   "Remote Control (unbound-control)",
    "forward":   "Forward / Stub Zones & Upstream TLS",
    "tls":       "DoT / DoH Server",
    "roothints": "Root Hints",
    "secrets":   "Secrets in Configuration",
    "perms":     "File Ownership & Permissions",
    "parser":    "Configuration Hygiene",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, floor: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(floor, 0)
