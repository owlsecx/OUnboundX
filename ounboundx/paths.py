

from __future__ import annotations
from .deps import Dict, Optional, Path, stat, time

# ═══════════════════════════════════════════════════════════════
# PATH HELPERS (--root aware)
# ═══════════════════════════════════════════════════════════════

class Ctx:
    """Audit context: an optional filesystem root for offline image / tree audits."""

    def __init__(self, root: Optional[str] = None) -> None:
        self.root: Optional[Path] = Path(root).expanduser().resolve() if root else None
        self._passwd: Optional[Dict[int, str]] = None

    def real(self, p: str, base: Optional[Path] = None) -> Path:
        """Map a path as seen by the server to a path on this machine."""
        p = (p or "").strip()
        if not p:
            return Path("")
        pp = Path(p)
        if pp.is_absolute():
            if self.root:
                return self.root / str(pp).lstrip("/")
            return pp
        if base is not None:
            return base / pp
        return Path.cwd() / pp

    def display(self, real_path: Path) -> str:
        """Present a real path in the target's own namespace."""
        if self.root:
            try:
                return "/" + str(real_path.resolve().relative_to(self.root))
            except (ValueError, OSError):
                return str(real_path)
        return str(real_path)

    def users(self) -> Dict[int, str]:
        """uid → name from the audited tree's /etc/passwd (read-only)."""
        if self._passwd is None:
            self._passwd = {}
            try:
                txt = self.real("/etc/passwd").read_text(encoding="utf-8", errors="replace")
                for ln in txt.splitlines():
                    parts = ln.split(":")
                    if len(parts) >= 3 and parts[2].isdigit():
                        self._passwd[int(parts[2])] = parts[0]
            except OSError:
                pass
        return self._passwd

    def owner_name(self, p: Path) -> str:
        try:
            uid = p.stat().st_uid
        except OSError:
            return "?"
        return self.users().get(uid, str(uid))

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def is_world_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IROTH)

def is_group_readable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IRGRP)

def is_world_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWOTH)

def is_group_writable(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_IWGRP)

def is_sticky(p: Path) -> bool:
    m = file_mode(p)
    return m is not None and bool(m & stat.S_ISVTX)

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)

def file_uid(p: Path) -> Optional[int]:
    try:
        return p.stat().st_uid
    except OSError:
        return None

def file_age_days(p: Path) -> Optional[float]:
    try:
        return (time.time() - p.stat().st_mtime) / 86400.0
    except OSError:
        return None

_TMP_DIRS = ("/tmp", "/var/tmp", "/dev/shm")

def in_tmp_dir(ns_path: str) -> bool:
    return any(ns_path == t or ns_path.startswith(t + "/") for t in _TMP_DIRS)
