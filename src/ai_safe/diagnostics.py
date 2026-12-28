"""Explain verification failures and keep a report of them.

Everything here works on locations, placeholder names and issue codes; no value
ever reaches this module's output.
"""

from __future__ import annotations

import datetime as _dt
import re
import shlex
from pathlib import Path

from ai_safe import __version__
from ai_safe import git_history as gh
from ai_safe.credential_map import CredentialMap
from ai_safe.models import WORKING_TREE_LOCATIONS, Issue
from ai_safe.reporting import write_json
from ai_safe.security import ensure_private_dir
from ai_safe.terms import TermMap
from ai_safe.workspace import Session, generated_paths

FAILURES_DIR = "failures"
MAX_FAILURE_REPORTS = 10
_MAX_ORIGINS = 3
_REPORT_RE = re.compile(r"\d{8}T\d{6}Z-[0-9a-f]+\.json")
_WORKING_TREE = {loc.value for loc in WORKING_TREE_LOCATIONS}

HINTS = {
    "unresolved-secret": "still looks like a credential after sanitizing: move it out of the file, or add the file to sanitization.exclude",
    "gitleaks": "still looks like a credential after sanitizing: move it out of the file, or add the file to sanitization.exclude",
    "private-key": "holds private key material: remove it, or add the file to sanitization.exclude",
    "credential-file": "is a credential file and must not be in the workspace",
    "unexpected-binary": "is a binary file that cannot be checked: add it to sanitization.exclude",
    "too-large": "is larger than scanner.max_file_size_kb and cannot be checked: add it to sanitization.exclude",
}


# -- committed ai-safe installs ------------------------------------------------


def _install_dir(path: str) -> str | None:
    """The ai-safe install directory ``path`` lies in, at any depth."""
    parts = path.split("/")
    names = [p.casefold() for p in parts]
    for i in range(len(parts) - 1):
        if names[i] == ".ai-safe":
            return "/".join(parts[: i + 1])
        if names[i] == ".claude" and names[i + 1] == "ai-safe" and i + 2 < len(parts):
            return "/".join(parts[: i + 2])
    return None


def tracked_installs(root: Path) -> list[str]:
    """ai-safe install directories that Git tracks (they should be in ``.gitignore``)."""
    if not gh.is_git_repo(root):
        return []
    return sorted({d for d in map(_install_dir, gh.list_tracked(root)) if d})


def install_warnings(root: Path) -> list[str]:
    out = []
    for d in tracked_installs(root):
        msg = (f"{d}/ is an ai-safe install that Git tracks. Do not commit it: add '{d}/' to .gitignore, run "
               f"`git rm -r --cached -- {shlex.quote(d)}` in the repository root (the files stay on disk) and commit.")
        if d.casefold() not in (".ai-safe", ".claude/ai-safe"):
            msg += (" Below the repository root it is scanned like project files, also in Git history, so "
                    "verification can fail on ai-safe's own source.")
        out.append(msg)
    return out


# -- why verification failed ---------------------------------------------------


def _origin(f: dict) -> str:
    where = f"{f['file']}:{f['line']}"
    if f["location"] == "history":
        return f"Git history {where}" + (f" (commit {f['commit']})" if f.get("commit") else "")
    return f"{where} ({f['location']})"


def annotate_origins(issues: list[Issue], cmap: CredentialMap, findings: list[dict], terms: TermMap | None = None) -> None:
    """Set ``origins`` of every ``known-secret`` issue: where the scan found that value.

    ``findings`` are public findings (no values), matched by keyed fingerprint. With term
    mapping on, paths are shown with the replacements applied, like all verify output."""
    entries = {e.placeholder: e for e in cmap.entries}
    by_fp: dict[str, list[dict]] = {}
    for f in findings:
        by_fp.setdefault(f["fingerprint"], []).append(f)

    def shown(path: str) -> str:
        return terms.mapper.apply_path(path) if terms is not None else path

    for issue in issues:
        entry = entries.get(issue.placeholder or "")
        if entry is None:
            continue
        hits = sorted(by_fp.get(entry.fingerprint, []),
                      key=lambda f: (f["location"] not in _WORKING_TREE, f["location"] == "history", f["file"], f["line"]))
        origins = list(dict.fromkeys(_origin({**f, "file": shown(f["file"])}) for f in hits))
        issue.origins = origins or [shown(p) for p in entry.files]
        issue.origin_is_install = bool(hits) and all(_install_dir(f["file"]) for f in hits)


def explain(issues: list[Issue]) -> list[str]:
    """One plain-text line per cause of a failed verification."""
    out: list[str] = []
    known: dict[str, list[Issue]] = {}
    other: dict[str, list[Issue]] = {}
    for i in issues:
        if not i.severity.blocking:
            continue
        if i.placeholder:
            known.setdefault(i.placeholder, []).append(i)
        elif i.code in HINTS:
            other.setdefault(i.code, []).append(i)
    generated = generated_paths()
    for name, group in sorted(known.items()):
        origins = group[0].origins
        found = "; ".join(origins[:_MAX_ORIGINS]) or "unknown (no scan report for this session)"
        if len(origins) > _MAX_ORIGINS:
            found += f"; and {len(origins) - _MAX_ORIGINS} more"
        if group[0].origin_is_install:
            hint = "The origin is a committed ai-safe install, so this is most likely a false positive, not your credential."
        elif all(i.path in generated for i in group):
            hint = ("ai-safe generates that file itself, so the value is most likely an ordinary word (false positive). "
                    "Check the origin; if it is not a credential, reword it there.")
        else:
            hint = "Remove the value from that file, or add the file to sanitization.exclude."
        out.append(f"known-secret {name}: found in {found}. Also present in {_paths(group)}. {hint}")
    for code, group in sorted(other.items()):
        out.append(f"{code}: {_paths(group)} - {HINTS[code]}")
    return out


def _paths(issues: list[Issue]) -> str:
    paths = sorted({i.path for i in issues})
    more = f" and {len(paths) - _MAX_ORIGINS} more" if len(paths) > _MAX_ORIGINS else ""
    return ", ".join(paths[:_MAX_ORIGINS]) + more


# -- failure reports -----------------------------------------------------------


def failure_reports(state_root: Path) -> list[Path]:
    """Kept reports, oldest first."""
    d = Path(state_root) / FAILURES_DIR
    if d.is_symlink() or not d.is_dir():
        return []
    return sorted(p for p in d.iterdir() if _REPORT_RE.fullmatch(p.name) and p.is_file() and not p.is_symlink())


def save_failure_report(state_root: Path, session: Session, verification, scan) -> Path:
    """Keep what is needed to investigate after ``start`` deletes the workspace (0600, no
    values, no file contents). Only the newest ``MAX_FAILURE_REPORTS`` are kept."""
    now = _dt.datetime.now(_dt.timezone.utc)
    d = ensure_private_dir(Path(state_root) / FAILURES_DIR)
    path = write_json(d / f"{now:%Y%m%dT%H%M%SZ}-{session.id}.json", {
        "version": 1,
        "ai_safe_version": __version__,
        "created_at": now.replace(microsecond=0).isoformat(),
        "session_id": session.id,
        "repository": session.repo,
        "causes": explain(verification.issues),
        "verification": verification.public(),
        "scan_summary": scan.public()["summary"],
    })
    for old in failure_reports(state_root)[:-MAX_FAILURE_REPORTS]:
        old.unlink(missing_ok=True)
    return path
