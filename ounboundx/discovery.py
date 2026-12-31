

from __future__ import annotations
from .presence import path_exists, path_is_dir, path_is_file
from .deps import List, Optional, Path, Set, os
from .config import CONFIG
from .parser import Doc
from .paths import Ctx

# ═══════════════════════════════════════════════════════════════
# DISCOVERY
# ═══════════════════════════════════════════════════════════════

_SEARCH_DIRS = ["etc/unbound", "usr/local/etc/unbound", "var/unbound", "opt/unbound/etc/unbound",
                "opt/local/etc/unbound", "etc", "opt", "srv", "usr/local/etc", "var/lib/unbound"]

def _safe_is(p, kind: str) -> bool:
    """Path.is_file()/is_dir()/exists() that treat unreadable paths as absent instead of raising."""
    try:
        if kind == "f":
            return path_is_file(p)
        if kind == "d":
            return path_is_dir(p)
        return path_exists(p)
    except OSError:
        return False


def _safe_list(fn):
    """Materialise a directory listing, returning [] when the directory cannot be read."""
    try:
        return list(fn())
    except OSError:
        return []


def discover(base: Path, limit: Optional[int] = None) -> List[Path]:
    """Find top-level unbound.conf files below base (read-only walk)."""
    limit = limit or int(CONFIG.get("max_files", 400))
    max_depth = int(CONFIG.get("max_depth", 8))
    found: List[Path] = []
    seen: Set[str] = set()
    for sd in _SEARCH_DIRS:
        root = base / sd
        if not _safe_is(root, "d"):
            continue
        root_depth = len(root.parts)
        for dp, dn, fn in os.walk(root, followlinks=False):
            if len(Path(dp).parts) - root_depth >= max_depth:
                dn[:] = []
            dn[:] = [x for x in dn if x not in ("proc", "sys", "dev", "node_modules", ".git")]
            for f in fn:
                if f == "unbound.conf":
                    p = Path(dp) / f
                    k = str(p.resolve())
                    if k not in seen:
                        seen.add(k)
                        found.append(p)
                        if len(found) >= limit:
                            return found
    # drop files that are included by another discovered file
    included: Set[str] = set()
    for p in found:
        try:
            d = Doc(p, Ctx(str(base)) if str(base) != "/" else Ctx(None)).load()
        except Exception:
            continue
        for fp in d.files[1:]:
            included.add(str(fp.resolve()))
    return [p for p in found if str(p.resolve()) not in included]
