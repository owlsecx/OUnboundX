

from __future__ import annotations
from .deps import Any, Dict, List, Path, Set, Tuple, time
from .checks import _CHECKS, check_hygiene, summary_of
from .constants import __version__
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .parser import Doc
from .paths import Ctx
from .rules import finding
from .ui import C, stamp

# ═══════════════════════════════════════════════════════════════
# SCORING & AUDIT
# ═══════════════════════════════════════════════════════════════

def _safe_is(p, kind: str) -> bool:
    """Path.is_file()/is_dir()/exists() that treat unreadable paths as absent instead of raising."""
    try:
        if kind == "f":
            return p.is_file()
        if kind == "d":
            return p.is_dir()
        return p.exists()
    except OSError:
        return False


def _safe_list(fn):
    """Materialise a directory listing, returning [] when the directory cannot be read."""
    try:
        return list(fn())
    except OSError:
        return []


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        n = per_rule.get(f["rule"], 0)          # diminishing returns for repeats
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    elif counts["high"] and g in ("A+", "A"):
        g = "B"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str, *args: Any) -> None:
    try:
        ff.extend(fn(*args))
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OUBX-156", file=display, evidence=fn.__name__ + ": " + type(e).__name__ + ": " + str(e)))

def audit_doc(d: Doc) -> Dict[str, Any]:
    t0 = time.time()
    if not d.files and not d.read_errors:
        d.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in d.read_errors:
        ff.append(finding("OUBX-155", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    role = "unbound"
    if d.files:
        if not d.of("server"):
            ff.extend(check_hygiene(d))
            ff.append(finding("OUBX-151", file=d.display, evidence="no server: clause — security checks skipped"))
        else:
            for fn in _CHECKS:
                _safe_run(ff, fn, d.display, d)
            try:
                summary = summary_of(d)
                role = summary.get("role", role)
            except Exception as e:
                ff.append(finding("OUBX-156", file=d.display, evidence=type(e).__name__ + ": " + str(e)))
            ff.append(finding("OUBX-151", file=d.display,
                              evidence=role + ", " + str(len(d.clauses)) + " clause(s), " +
                              str(sum(len(c.entries) for c in d.clauses)) + " option(s), " +
                              str(len(d.files)) + " file(s)"))
    ff = sort_findings(dedupe(ff))
    return {
        "target": d.display, "path": str(d.path), "kind": "unbound", "role": role,
        "files": [d.ctx.display(p) for p in d.files],
        "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(targets: List[Path], ctx: Ctx) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    for p in targets:
        if _safe_is(p, "d"):
            cand = p / "unbound.conf"
            if _safe_is(cand, "f"):
                reports.append(audit_doc(Doc(cand, ctx).load()))
            else:
                for f in _safe_list(lambda: sorted(p.glob("*.conf"))):
                    reports.append(audit_doc(Doc(f, ctx).load()))
        else:
            reports.append(audit_doc(Doc(p, ctx).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OUnboundX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
