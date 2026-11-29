"""Review of AI-generated changes.

Compares the workspace against the pristine snapshot (stored outside the
workspace so the AI cannot tamper with the baseline) and reports:

* tampering with the workspace marker / security tooling configuration
* new or modified sensitive files (``.env``, keys, credential stores)
* symlinks, hard links, special files, unsafe path names, Git metadata, binaries
* hardcoded credentials introduced by the AI (builtin + Gitleaks + known
  original values via keyed fingerprints)
* placeholder misuse: placeholders copied into new lines, unknown
  placeholders, placeholders replaced with literal values
* hidden terminal-control / bidi characters (display spoofing, Trojan Source)
* weakened ignore rules (``.gitignore``) and new files in paths the original
  repository ignores (they would be invisible to ``git status``)
* sensitive configuration changes (CI, build, Docker, hooks) for human review
* integration conflicts against the original repository

Workspace content is read exactly once, race-free (see
:func:`ai_safe.security.walk_nofollow`); everything downstream - scanning,
planning and the bytes that integration writes - uses that captured copy.
Review never executes anything from the workspace.
"""

from __future__ import annotations

import difflib
import hashlib
import os
import re
import stat
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path, PurePosixPath

from ai_safe import git_history as gh
from ai_safe.classifier import ClaudePath, claude_path_policy, is_security_tool_file, is_sensitive_config, sensitive_match
from ai_safe.config import AISafeConfig
from ai_safe.credential_map import CredentialMap, load_infra_map, restore_infra
from ai_safe.infra import PSEUDONYM_RE, leftover_infra
from ai_safe.models import Category, Issue, Location, Severity, is_blocking
from ai_safe.patch_manager import EntryInfo, FileChange, compute_hunks, detect_renames, diff_index, map_to_original, tree_index
from ai_safe.php_calls import is_php
from ai_safe.php_dataflow import trace_php
from ai_safe.scanner import Scanner
from ai_safe.security import (
    GIT_SAFE_CONFIG,
    HIDDEN_CHARS_RE,
    MARKER_FILE,
    PLACEHOLDER_NAME_RE,
    SecurityError,
    is_binary,
    is_git_metadata_path,
    is_placeholder_value,
    keyed_digest,
    read_nofollow,
    run_command,
    safe_env,
    safe_relpath,
    secure_mkdtemp,
    secure_remove_tree,
    sha256_bytes,
)
from ai_safe.terms import TermMap, TermMapper, load_term_map
from ai_safe.verifier import known_secret_hits
from ai_safe.workspace import (
    AGENT_BLOCK_BEGIN, AGENTS_FILE, Session, SessionStore, agent_block, generated_paths, has_agent_markers, strip_agent_block,
)

_ASSIGN_PLACEHOLDER = re.compile(r"(?P<key>[A-Za-z_][A-Za-z0-9_.\-]*)[\"']?\s*(?::=|=>|=|:)\s*[\"'`]?\$\{(?P<name>AI_SAFE_SECRET_[A-Z0-9_]+)\}")
_ASSIGN_LITERAL = r"{key}[\"']?\s*(?::=|=>|=|:)\s*(?P<q>[\"'`])(?P<value>[^\"'`\n]+)(?P=q)"
_IGNORE_FILES = {".gitignore", ".dockerignore"}
DELETED = "deleted"  # Session.integrated_files value for an integrated deletion
# Checks that block integration even when the file is not selected (--only/--select): they
# signal tampering with ai-safe itself or a real credential in the AI's hands, not a file problem.
ALWAYS_BLOCKING_CODES = frozenset({"marker-tampered", "ai-safe-install", "security-config"})


def is_always_blocking(issue: Issue) -> bool:
    return issue.severity is Severity.CRITICAL or (issue.severity.blocking and issue.code in ALWAYS_BLOCKING_CODES)


@dataclass
class PlannedChange:
    path: str
    kind: str  # write | delete
    content: bytes | None = None
    mode: int | None = None
    is_new: bool = False
    original_text: str | None = None
    credential_lines: set[int] = field(default_factory=set)
    original_digest: str | None = None
    source: bytes | None = field(default=None, repr=False)  # reviewed workspace bytes (new review baseline)
    source_mode: int = 0o644
    # Term mapping: the workspace path when it differs from ``path`` (the original path).
    ws_path: str | None = None

    @property
    def key(self) -> str:
        """The workspace path: what review, selection and integration state are keyed by."""
        return self.ws_path or self.path


@dataclass
class ReviewReport:
    session_id: str
    changes: list[FileChange] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)  # tool metadata, not integrated
    plan: list[PlannedChange] = field(default_factory=list)  # what integrate applies ([] when blocked)
    candidates: list[PlannedChange] = field(default_factory=list)  # every change that passed its own checks
    renames: list[tuple[str, str]] = field(default_factory=list)  # (deleted path, added path)
    selected: set[str] | None = None  # None = every change (no --only/--select)

    def blocking_issues(self) -> list[Issue]:
        """Issues that block integration of the current selection. Without a selection every
        blocking issue counts. With one, an issue in an unselected file does not block (that
        file is not written), except the always-blocking checks and issues not tied to a
        changed path (fail closed)."""
        blocking = [i for i in self.issues if i.severity.blocking]
        if self.selected is None:
            return blocking
        changed = {c.path for c in self.changes}
        return [i for i in blocking if is_always_blocking(i) or i.path not in changed or i.path in self.selected]

    @property
    def passed(self) -> bool:
        return not is_blocking(self.blocking_issues())

    def always_blocking(self) -> list[Issue]:
        return [i for i in self.issues if is_always_blocking(i)]

    def select(self, paths) -> set[str]:
        """Restrict the plan to ``paths``. Rename pairs are atomic: either side selects both."""
        sel = set(paths)
        for old, new in self.renames:
            if old in sel or new in sel:
                sel |= {old, new}
        self.selected = sel
        self.plan = [p for p in self.candidates if p.key in sel] if self.passed else []
        return sel

    def left_out(self) -> list[str]:
        """Changed paths that the plan does not integrate, other than tool metadata
        that review always skips (``is_tool_metadata``). Empty means the plan
        integrates every AI change (e.g. no ``manual`` binary/mode-only change)."""
        planned = {p.key for p in self.plan}
        return [c.path for c in self.changes if c.path not in planned and not is_tool_metadata(c.path)]

    def add(self, severity: Severity, code: str, path: str, message: str, line: int | None = None) -> None:
        self.issues.append(Issue(severity, code, path, message, line))

    def public(self) -> dict:
        return {
            "session_id": self.session_id,
            "passed": self.passed,
            "changes": [{"path": c.path, "kind": c.kind} for c in self.changes],
            "integratable": [{"path": p.key, "action": p.kind} for p in self.plan],
            "renames": [{"from": a, "to": b} for a, b in self.renames],
            **({"selected": sorted(self.selected)} if self.selected is not None else {}),
            "skipped": self.skipped,
            "issues": [i.public() for i in sorted(self.issues, key=lambda i: (-i.severity.rank, i.path))],
        }


_METADATA_POLICIES = (ClaudePath.AI_SAFE_SKILL, ClaudePath.SETTINGS, ClaudePath.OTHER)


def is_tool_metadata(path: str) -> bool:
    """ai-safe / Claude Code files that are never integrated. The team's
    ``.claude/skills|commands|agents/**`` (TEAM) are not metadata."""
    return path in generated_paths() or claude_path_policy(path) in _METADATA_POLICIES


def repo_salt(session: Session) -> bytes:
    return SessionStore(session.state_path.parent.parent).repo_salt(session.repo_path)


def overlay_name(path: str) -> str:
    """File name of an integrated file's baseline copy in ``Session.integrated_dir``."""
    return hashlib.sha256(path.encode("utf-8", "surrogateescape")).hexdigest()


def load_baseline(session: Session) -> tuple[dict[str, EntryInfo], dict[str, str]]:
    """Review baseline: the snapshot, overlaid with the workspace content of every file
    integrated since (``Session.integrated_files``). Returns the index and the integrated
    entries in effect. An integrated file whose baseline copy is missing or unreadable is
    ignored, so it is compared against the snapshot again and its original is reported as
    changed (fail closed)."""
    base = tree_index(session.snapshot_dir)
    effective: dict[str, str] = {}
    for path, digest in session.integrated_files.items():
        if digest == DELETED:
            base.pop(path, None)
            effective[path] = digest
            continue
        src = session.integrated_dir / overlay_name(path)
        try:
            data = read_nofollow(src)
            mode = stat.S_IMODE(os.lstat(src).st_mode)
        except (OSError, SecurityError):
            continue
        base[path] = EntryInfo("file", mode, sha256_bytes(data), len(data), 1, data)
        effective[path] = digest
    return base, effective


def workspace_changes(session: Session) -> list[FileChange]:
    """Workspace changes against the review baseline (snapshot + integrated files)."""
    return diff_index(load_baseline(session)[0], tree_index(session.workspace_path))


def ignored_in_original(repo: Path, paths: list[str], skip_dirs: list[str]) -> set[str]:
    """Paths that the ORIGINAL repository ignores (or that live in tool
    directories such as .venv/node_modules). New files there would be
    invisible to ``git status`` / ``git diff``."""
    out = {p for p in paths if any(part in skip_dirs for part in PurePosixPath(p).parts[:-1])}
    if not paths or not gh.is_git_repo(repo):
        return out
    proc = run_command(
        ["git", *GIT_SAFE_CONFIG, "check-ignore", "-z", "--stdin"],
        cwd=repo, env=safe_env(), check=False, input_bytes=b"\x00".join(p.encode() for p in paths) + b"\x00",
    )
    if proc.returncode not in (0, 1):
        raise SecurityError("git check-ignore failed")
    out |= {p.decode("utf-8", "surrogateescape") for p in proc.stdout.split(b"\x00") if p}
    return out


def review_session(session: Session, cfg: AISafeConfig, scanner: Scanner, *, exclude_paths: tuple[str, ...] = ()) -> ReviewReport:
    ws = session.workspace_path
    snap = session.snapshot_dir
    repo = session.repo_path
    report = ReviewReport(session_id=session.id)
    if not snap.is_dir():
        raise SecurityError("session snapshot missing - cannot review")
    if not ws.is_dir():
        raise SecurityError("workspace missing - nothing to review")

    manifest = session.load_manifest()
    # Keyed by workspace path (``ws_path`` is set when term mapping renamed the file).
    manifest_files = {f.get("ws_path") or f["path"]: f for f in manifest.get("files", [])}
    tm = load_term_map(session.state_path)  # None: term mapping was off for this session

    def to_original(ws_path: str) -> str:
        return tm.to_original(ws_path) if tm is not None else ws_path
    baseline, integrated = load_baseline(session)
    # What the original must still hold: the sanitized original, or what integration wrote.
    expected: dict[str, str | None] = {p: e.get("original_digest") for p, e in manifest_files.items()}
    expected.update({p: d for p, d in integrated.items() if d != DELETED})
    cmap = CredentialMap.load(session.state_path)
    known_names = cmap.names()
    fingerprints = cmap.fingerprints()
    infra_cfg = cfg.sanitization.infrastructure
    infra_map = load_infra_map(session.state_path)
    restore = infra_map if infra_cfg.restore_on_integrate else []
    excludes = cfg.sanitization.all_excludes()
    salt = repo_salt(session)
    changes = diff_index(baseline, tree_index(ws))
    report.changes = changes
    gitleaks_inputs: list[tuple[str, bytes]] = []
    php_changes: dict[str, str] = {}

    added_paths = [c.path for c in changes if c.kind == "added"]
    try:
        safe_added = {p: to_original(p) for p in added_paths if _safe(p)}
        ignored_orig = ignored_in_original(repo, list(safe_added.values()), cfg.scanner.ignored_skip_dirs)
        ignored = {p for p, orig in safe_added.items() if orig in ignored_orig}
    except SecurityError:
        ignored = set(added_paths)

    for ch in changes:
        path = ch.path
        if path == MARKER_FILE:
            report.add(Severity.ERROR, "marker-tampered", path, "workspace marker was modified or deleted")
            continue
        policy = claude_path_policy(path)
        if policy is ClaudePath.INSTALL:  # before --exclude and every skip: always blocking
            report.add(Severity.ERROR, "ai-safe-install", path, "change inside an ai-safe installation directory is never allowed")
            continue
        if any(path == e or path.startswith(e.rstrip("/") + "/") for e in exclude_paths):
            report.skipped.append(f"{path} (excluded by --exclude)")
            continue
        try:
            safe_relpath(path)
        except SecurityError as exc:
            report.add(Severity.ERROR, "unsafe-path", repr(path)[1:-1], f"unsafe path name: {exc}")
            continue
        if HIDDEN_CHARS_RE.search(path):
            report.add(Severity.ERROR, "unsafe-path", repr(path)[1:-1], "path contains hidden/bidi characters")
            continue
        orig = to_original(path)
        # Name-based checks look at both forms: term mapping may rename e.g. ``.gitignore``.
        names = {PurePosixPath(path).name, PurePosixPath(orig).name}
        if is_git_metadata_path(path):
            report.skipped.append(f"{path} (Git metadata created in workspace - never integrated)")
            if not any(i.code == "nested-git" for i in report.issues):
                report.add(Severity.WARNING, "nested-git", path.split("/.git")[0] or ".git", "AI created Git metadata in the workspace; it will not be integrated")
            continue
        if is_tool_metadata(path):
            report.skipped.append(f"{path} (ai-safe / Claude Code metadata - not integrated)")
            continue
        if is_security_tool_file(path):
            report.add(Severity.ERROR, "security-config", path, "change to security tooling configuration is not allowed")
            continue
        if policy is ClaudePath.TEAM or claude_path_policy(orig) is ClaudePath.TEAM:
            report.add(Severity.WARNING, "agent-instructions", path,
                       "AI changed Claude Code skills/commands/agents - these steer future AI sessions in the "
                       "original repository; read the full diff")
        pat = sensitive_match(path, excludes)
        if pat:
            report.add(Severity.ERROR, "sensitive-file", path, f"AI attempted to {ch.kind.replace('_', ' ')} a sensitive/excluded file (matches {pat!r})")
            continue
        if ch.new and ch.new.kind == "symlink":
            report.add(Severity.ERROR, "symlink", path, "AI created a symlink - symlinks are never integrated")
            continue
        if ch.new and ch.new.kind == "special":
            report.add(Severity.ERROR, "special-file", path, "special or unreadable file")
            continue
        if ch.kind == "type_changed":
            report.add(Severity.ERROR, "type-changed", path, "file type changed")
            continue
        if ch.new and ch.new.nlink > 1:
            report.add(Severity.ERROR, "hard-link", path, "hard-linked file (may alias a file outside the workspace)")
            continue
        if ch.kind == "added" and path in ignored:
            report.add(Severity.ERROR, "ignored-path", path,
                       "new file in a path the original repository ignores - it would be invisible to git status/diff")
            continue
        if orig != path and not _allowed_target(orig, excludes):
            report.add(Severity.ERROR, "unsafe-target", path,
                       "path maps back to an original path that is never written (unsafe, sensitive, Git metadata "
                       "or ai-safe/security tooling) - apply manually")
            continue
        if is_sensitive_config(path) or is_sensitive_config(orig) or names & _IGNORE_FILES:
            report.add(Severity.WARNING, "sensitive-config", path, "sensitive configuration/build/CI file changed - review carefully before integrating")
        if tm is not None and ch.kind == "added":
            for rule in sorted({r for part in path.split("/") for _line, r in tm.mapper.leftovers(part)}):
                report.add(Severity.WARNING, "term-introduced", path, f"AI wrote the original text of rule #{rule} in the path")

        full_agents: bytes | None = None
        agents_entry = manifest_files.get(path) or {}
        if path == AGENTS_FILE and agents_entry.get("agent_block") and has_agent_block(ch.old):
            full_agents = ch.new.data if ch.new else None
            ch = _strip_agents_change(report, ch, agents_entry, generated=agents_entry.get("action") == "generated"
                                      and path not in integrated)
            if ch is None:
                continue
            if ch.kind == "added" and _ignored_or_unknown(repo, orig, cfg.scanner.ignored_skip_dirs):
                report.add(Severity.ERROR, "ignored-path", path,
                           "new file in a path the original repository ignores - it would be invisible to git status/diff")
                continue

        if ch.kind == "deleted":
            _review_deletion(report, ch, manifest_files, expected, cfg, repo, salt, orig=orig)
            continue

        new_bytes = ch.new.data if ch.new else None
        if new_bytes is None:
            report.add(Severity.ERROR, "unreadable", path, "file could not be read safely")
            continue
        if ch.new.size > cfg.scanner.max_file_size_kb * 1024:
            report.add(Severity.ERROR, "too-large", path, "file too large to verify")
            continue
        new_text: str | None = None
        if is_binary(new_bytes):
            if all(Path(x).suffix.lower() in cfg.sanitization.allowed_binary_extensions for x in (path, orig)):
                report.add(Severity.WARNING, "binary", path, "binary file changed - review manually")
            else:
                report.add(Severity.ERROR, "unexpected-binary", path, "unexpected binary file created/modified by AI")
                continue
            text_for_scan = new_bytes.decode("latin-1")
        else:
            new_text = new_bytes.decode("utf-8")
            text_for_scan = new_text
        if new_text is not None and has_agent_markers(new_text):
            old_raw = ch.old.data.decode("utf-8", "replace") if ch.old and ch.old.data is not None else ""
            if not has_agent_markers(old_raw):
                report.add(Severity.ERROR, "agent-block-copied", path,
                           "file contains ai-safe's AGENTS.md rules markers - ai-safe's block must never reach "
                           "the original; remove it, or apply the change manually")
                continue
        if ch.new.mode & 0o111 and (ch.old is None or not ch.old.mode & 0o111):
            report.add(Severity.WARNING, "executable", path, "new executable file - review before running anything")

        blocked = _scan_content(report, scanner, path, text_for_scan, fingerprints, salt)
        if new_text is not None and is_php(path) and cfg.scanner.php_dataflow != "off":
            php_changes[path] = new_text
        gitleaks_inputs.append((path, new_bytes))

        if new_text is not None:
            old_text = ""
            if ch.old is not None and ch.old.data is not None and not is_binary(ch.old.data):
                old_text = ch.old.data.decode("utf-8")
            blocked |= _placeholder_checks(report, path, old_text, new_text, known_names,
                                           restorable={e.placeholder for e in restore})
            blocked |= _infra_checks(report, path, old_text, new_text, infra_map, infra_cfg)
            blocked |= _hidden_char_checks(report, path, old_text, new_text)
            if tm is not None:
                _term_checks(report, path, old_text, new_text, tm.mapper)
            if ".gitignore" in names:
                blocked |= _ignore_rule_checks(report, path, old_text, new_text)
        if blocked:
            continue
        if ch.kind == "added":
            if path.startswith(".") or orig.startswith("."):
                report.add(Severity.INFO, "hidden-file", path, "new hidden file")
            _plan_added(report, path, new_bytes, ch, repo, restore=restore, orig=orig, tm=tm)
        elif ch.kind in ("modified", "mode_changed"):
            _plan_modified(report, path, new_bytes, new_text, ch, expected, repo, salt, restore=restore, orig=orig, tm=tm)
        if full_agents is not None and report.candidates and report.candidates[-1].key == path:
            report.candidates[-1].source = full_agents  # the review baseline keeps ai-safe's block

    if php_changes:
        _php_dataflow_checks(report, baseline, php_changes, ast=scanner.php_ast)
    if scanner.gitleaks and gitleaks_inputs:
        _gitleaks_on_changes(report, scanner, gitleaks_inputs)
    if tm is not None:
        _target_collisions(report)
    report.renames = detect_renames(changes)
    report.plan = list(report.candidates) if report.passed else []
    return report


def _allowed_target(orig: str, excludes) -> bool:
    """Whether an original path that term mapping produced may be written at all. The
    workspace path passed every check; its original form must pass them too."""
    try:
        safe_relpath(orig)
    except SecurityError:
        return False
    return not (HIDDEN_CHARS_RE.search(orig) or is_git_metadata_path(orig) or orig == MARKER_FILE
                or claude_path_policy(orig) is ClaudePath.INSTALL or is_tool_metadata(orig)
                or is_security_tool_file(orig) or sensitive_match(orig, excludes))


def _target_collisions(report: ReviewReport) -> None:
    """Two workspace paths that map back to one original path (the AI wrote a term into a
    path), compared case-insensitively (macOS and Windows file systems would merge them):
    neither is integrated (fail closed). Like preflight, a case-insensitive group only
    clashes when an original path repeats exactly or a member is mapped or new; existing,
    unmapped case variants are already separate files."""
    by_target: dict[str, list[PlannedChange]] = {}
    for p in report.candidates:
        by_target.setdefault(p.path.casefold(), []).append(p)

    def clashes(group: list[PlannedChange]) -> bool:
        return len(group) > 1 and (len({p.path for p in group}) < len(group)
                                   or any(p.ws_path is not None or p.is_new for p in group))

    clashing = {id(p) for group in by_target.values() if clashes(group) for p in group}
    for p in report.candidates:
        if id(p) in clashing:
            report.add(Severity.ERROR, "path-collision", p.key,
                       "another workspace path maps to the same original path - apply manually")
    report.candidates = [p for p in report.candidates if id(p) not in clashing]


def _term_checks(report: ReviewReport, path: str, old_text: str, new_text: str, mapper: TermMapper) -> None:
    """Terms the AI wrote itself (it may know them from the developer). Integration keeps
    them; the developer should know. Messages name the rule, never the term."""
    if not mapper.find(new_text):
        return
    added = _added_lines(old_text, new_text)
    # Numbered per ``str.splitlines`` line, exactly like ``_added_lines`` (``\r``, ``\x0c``, ... break lines too).
    for no, line in enumerate(new_text.splitlines(), start=1):
        if no in added:
            for rule in sorted({r for _l, r in mapper.leftovers(line)}):
                report.add(Severity.WARNING, "term-introduced", path, f"AI wrote the original text of rule #{rule}", no)


def _safe(path: str) -> bool:
    try:
        safe_relpath(path)
        return True
    except SecurityError:
        return False


def _baseline_text(baseline: dict[str, EntryInfo], path: str) -> str | None:
    e = baseline.get(path)
    if e is None or e.kind != "file" or e.data is None:
        return None
    try:
        return e.data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _php_dataflow_checks(report: ReviewReport, baseline: dict[str, EntryInfo], changed: dict[str, str], *, ast: bool) -> None:
    """Credentials the AI wrote into PHP that reach a credential call only
    through variables, includes or constants. Context comes from the review
    baseline (ai-safe's own sanitized copy), overlaid with the changed files;
    only literals on lines the AI added or changed are reported."""
    texts: dict[str, str] = {}
    for rel in sorted(baseline):
        if is_php(rel) and rel not in changed:
            text = _baseline_text(baseline, rel)
            if text is not None:
                texts[rel] = text
    texts.update(changed)
    added_lines = {path: _added_lines(_baseline_text(baseline, path) or "", text) for path, text in changed.items()}
    for ff in trace_php(texts, ast=ast)[0]:
        if ff.file in added_lines and ff.line in added_lines[ff.file]:
            report.add(Severity.ERROR, "hardcoded-credential", ff.file,
                       f"hardcoded credential introduced ({ff.rule_id}, {ff.category.value})", ff.line)


def _added_lines(old_text: str, new_text: str) -> set[int]:
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    out: set[int] = set()
    for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False).get_opcodes():
        if tag in ("insert", "replace"):
            out.update(range(j1 + 1, j2 + 1))
    return out


def _scan_content(report, scanner: Scanner, path: str, text: str, fingerprints, salt: bytes) -> bool:
    blocked = False
    for m in scanner.detector.scan_text(text, path):
        if is_placeholder_value(m.secret):
            continue
        if m.category is Category.EMAIL:
            # Personal data the AI wrote itself (it never saw the originals):
            # flag it for the developer, but do not block integration.
            report.add(Severity.WARNING, "email-introduced", path, "email address introduced", m.line)
            continue
        report.add(Severity.ERROR, "hardcoded-credential", path, f"hardcoded credential introduced ({m.rule_id}, {m.category.value})", m.line)
        blocked = True
    for name in sorted(known_secret_hits(text, fingerprints, salt)):
        report.add(Severity.CRITICAL, "known-secret", path, f"original credential value for {name} appears in AI output")
        blocked = True
    return blocked


def _infra_checks(report: ReviewReport, path: str, old_text: str, new_text: str, infra_map, infra_cfg) -> bool:
    """Infrastructure values the AI wrote: invented pseudonyms (ERROR) and real
    internal host names / private IPs it introduced (WARNING)."""
    if not infra_cfg.enabled:
        return False
    blocked = False
    tokens = {e.token for e in infra_map}
    for h in compute_hunks(old_text, new_text):
        added = "".join(h.new_lines)
        if not added:
            continue
        if infra_cfg.mode == "pseudonym":
            for m in PSEUDONYM_RE.finditer(added):
                if m.group(0) not in tokens:
                    report.add(Severity.ERROR, "unknown-pseudonym", path,
                               "infrastructure pseudonym that is not in the map (fabricated or altered)", h.i1 + 1)
                    blocked = True
        if leftover_infra(added, path, infra_cfg, set(infra_cfg.org_domains)):
            report.add(Severity.WARNING, "host-introduced", path,
                       "AI introduced a real-looking internal host name or private IP address - prefer configuration "
                       "or environment variables", h.i1 + 1)
    return blocked


def _placeholder_checks(report: ReviewReport, path: str, old_text: str, new_text: str, known_names: set[str],
                        restorable: set[str] = frozenset()) -> bool:
    blocked = False
    for name in sorted(set(PLACEHOLDER_NAME_RE.findall(new_text)) - known_names):
        report.add(Severity.ERROR, "unknown-placeholder", path, f"unknown placeholder {name} (fabricated or altered)")
        blocked = True
    for h in compute_hunks(old_text, new_text):
        removed = "".join(h.old_lines)
        added = "".join(h.new_lines)
        line_no = h.i1 + 1
        for m in _ASSIGN_PLACEHOLDER.finditer(removed):
            key = re.escape(m.group("key"))
            lit = re.search(_ASSIGN_LITERAL.format(key=key), added)
            if lit and not is_placeholder_value(lit.group("value")) and "AI_SAFE_SECRET_" not in lit.group("value"):
                report.add(Severity.ERROR, "placeholder-replaced", path,
                           f"placeholder {m.group('name')} replaced with a literal value", line_no)
                blocked = True
        names = set(PLACEHOLDER_NAME_RE.findall(added))
        if names - restorable:
            report.add(Severity.ERROR, "placeholder-in-new-code", path,
                       "AI-written line contains an AI_SAFE_SECRET placeholder; it would be integrated literally. "
                       "Use an environment variable / secret manager lookup instead", line_no)
            blocked = True
        elif names:
            report.add(Severity.WARNING, "host-placeholder-in-new-code", path,
                       "AI-written line uses an infrastructure placeholder; it becomes a hardcoded host name after "
                       "integration - prefer configuration or environment variables", line_no)
    return blocked


def _hidden_char_checks(report: ReviewReport, path: str, old_text: str, new_text: str) -> bool:
    for h in compute_hunks(old_text, new_text):
        for k, line in enumerate(h.new_lines):
            if HIDDEN_CHARS_RE.search(line):
                report.add(Severity.ERROR, "hidden-characters", path,
                           "AI-written line contains terminal control or bidi characters (display spoofing / Trojan Source)",
                           h.i1 + k + 1)
                return True
    return False


def _ignore_rule_checks(report: ReviewReport, path: str, old_text: str, new_text: str) -> bool:
    def rules(t: str) -> set[str]:
        return {ln.strip() for ln in t.splitlines() if ln.strip() and not ln.strip().startswith("#")}

    old_rules, new_rules = rules(old_text), rules(new_text)
    removed = old_rules - new_rules
    negations = {r for r in new_rules - old_rules if r.startswith("!")}
    if removed or negations:
        report.add(Severity.ERROR, "ignore-weakened", path,
                   f"AI removed {len(removed)} ignore rule(s) / added {len(negations)} negation(s); this could expose "
                   "secrets to git add - apply manually if intended")
        return True
    return False


def _ignored_or_unknown(repo: Path, path: str, skip_dirs: list[str]) -> bool:
    """Like the check for added files: a path that cannot be checked counts as ignored (fail closed)."""
    if not _safe(path):
        return True
    try:
        return path in ignored_in_original(repo, [path], skip_dirs)
    except SecurityError:
        return True


def has_agent_block(entry: EntryInfo | None) -> bool:
    """The snapshot's AGENTS.md carries ai-safe's block (ai-safe wrote it, so it is trusted)."""
    return bool(entry and entry.kind == "file" and entry.data is not None
                and entry.data.startswith(AGENT_BLOCK_BEGIN.encode()))


def _team_entry(entry: EntryInfo, text: str) -> EntryInfo:
    data = text.encode("utf-8")
    return replace(entry, data=data, sha256=sha256_bytes(data), size=len(data))


def agents_block_only(ch: FileChange, entry: dict) -> bool:
    """An AGENTS.md change that touches only ai-safe's block (or deletes a block-only file):
    nothing of it is ever integrated, so it is not pending work either. Only for a file
    ai-safe put its block on (``entry`` is its manifest entry)."""
    if ch.path != AGENTS_FILE or not entry.get("agent_block") or not has_agent_block(ch.old):
        return False
    old_team = strip_agent_block(ch.old.data.decode("utf-8", "replace"))
    if ch.kind == "deleted":
        return old_team == ""
    if not ch.new or ch.new.data is None:
        return False
    new_team = strip_agent_block(ch.new.data.decode("utf-8", "replace"))
    return new_team is not None and new_team == old_team


def _strip_agents_change(report: ReviewReport, ch: FileChange, entry: dict, *, generated: bool) -> FileChange | None:
    """Review AGENTS.md without ai-safe's block: only the team part can reach the original.
    ``generated``: the original has no AGENTS.md (and none was integrated since)."""
    old_team = strip_agent_block(ch.old.data.decode("utf-8", "replace"))
    if old_team is None:
        return ch
    if ch.kind == "deleted":
        if generated:
            report.skipped.append(f"{ch.path} (ai-safe generated AGENTS.md - not integrated)")
            return None
        return ch
    if not ch.new or ch.new.kind != "file" or ch.new.data is None or is_binary(ch.new.data):
        return ch
    new_text = ch.new.data.decode("utf-8", "replace")
    new_team = strip_agent_block(new_text)
    if new_team is None:
        report.add(Severity.ERROR, "agent-block-missing", ch.path,
                   "AGENTS.md no longer starts with ai-safe's intact begin/end markers - the team part cannot "
                   "be separated from ai-safe's rules; apply the change manually")
        return None
    if not new_text.startswith(agent_block()):
        report.add(Severity.WARNING, "agent-rules-modified", ch.path,
                   "AI changed ai-safe's rules block in AGENTS.md - that part is never integrated")
    if new_team == old_team:
        report.skipped.append(f"{ch.path} (only ai-safe's rules block changed - not integrated)")
        return None
    new = _team_entry(ch.new, new_team)
    if generated:
        return FileChange(ch.path, "added", None, new)
    return FileChange(ch.path, ch.kind, _team_entry(ch.old, old_team), new)


def _review_deletion(report: ReviewReport, ch: FileChange, manifest_files: dict, expected: dict[str, str | None],
                     cfg: AISafeConfig, repo: Path, salt: bytes, *, orig: str | None = None) -> None:
    orig = orig or ch.path
    entry = manifest_files.get(ch.path) or {}
    if not cfg.integration.allow_deletions:
        report.add(Severity.ERROR, "deletion", ch.path, "file deletion not allowed (integration.allow_deletions=false)")
        return
    if ".gitignore" in (PurePosixPath(ch.path).name, PurePosixPath(orig).name):
        report.add(Severity.ERROR, "ignore-weakened", ch.path, "AI deleted an ignore file - apply manually if intended")
        return
    target = repo / orig
    if not target.is_file() or target.is_symlink():
        report.skipped.append(f"{ch.path} (already absent from the original)")
        return
    digest = keyed_digest(target.read_bytes(), salt)
    if expected.get(ch.path) != digest:
        report.add(Severity.ERROR, "original-changed", ch.path, "original file changed since the workspace was created - not deleting; "
                   "run ai-safe resync before the AI continues")
        return
    if entry.get("action") == "sanitized":
        report.add(Severity.WARNING, "credential-file-deleted", ch.path, "AI deleted a file that contains original credentials - review carefully")
    report.candidates.append(PlannedChange(orig, "delete", original_digest=digest, ws_path=_ws_path(orig, ch.path)))


def _ws_path(orig: str, ws_path: str) -> str | None:
    return ws_path if ws_path != orig else None


def _term_restorer(new_text: str, mapper: TermMapper, restore, *, casings: dict[int, str] | None = None,
                   used: set[int] | None = None) -> Callable[[str], str]:
    """``convert_new`` for AI-written lines. Terms are reversed BEFORE infrastructure
    restore (placeholder and pseudonym spans are protected from the mapper; restored host
    names would not be). The hunks arrive infra-restored, so each restored line is looked
    up in the AI's own (workspace) form. ``casings`` overrides the configured spelling per
    rule; the rules actually reversed are added to ``used``."""
    def reverse(line: str) -> str:
        if used is not None:
            used.update(m.rule for m in mapper.find_reverse(line))
        return mapper.reverse_text(line, casings)

    if not restore:
        return reverse
    raw_of: dict[str, str] = {}
    for line in new_text.splitlines(keepends=True):
        raw_of.setdefault(restore_infra(line, restore), line)

    def convert(line: str) -> str:
        raw = raw_of.get(line)
        return restore_infra(reverse(raw), restore) if raw is not None else reverse(line)

    return convert


def _restore_bytes(data: bytes, restore, mapper: TermMapper | None = None) -> bytes:
    if (not restore and mapper is None) or is_binary(data):
        return data
    text = data.decode("utf-8")
    if mapper is not None:
        text = mapper.reverse_text(text)  # before infra restore (placeholder spans are protected)
    return restore_infra(text, restore).encode("utf-8")


def _plan_added(report: ReviewReport, path: str, data: bytes, ch: FileChange, repo: Path, restore=(), *,
                orig: str | None = None, tm: TermMap | None = None) -> None:
    orig = orig or path
    target = repo / orig
    if target.exists() or target.is_symlink():
        report.add(Severity.ERROR, "would-overwrite", path,
                   "new file would overwrite an existing original file that was not shared with the AI (excluded or ignored)")
        return
    mode = 0o755 if (ch.new and ch.new.mode & 0o100) else 0o644
    report.candidates.append(PlannedChange(orig, "write", _restore_bytes(data, restore, tm.mapper if tm else None), mode,
                                           is_new=True, source=data, source_mode=ch.new.mode if ch.new else mode,
                                           ws_path=_ws_path(orig, path)))


def _plan_modified(report: ReviewReport, path: str, data: bytes, new_text: str | None, ch: FileChange,
                   expected: dict[str, str | None], repo: Path, salt: bytes, restore=(), *,
                   orig: str | None = None, tm: TermMap | None = None) -> None:
    orig = orig or path
    target = repo / orig
    if not target.is_file() or target.is_symlink():
        report.add(Severity.ERROR, "original-missing", path, "original file is missing or not a regular file")
        return
    orig_bytes = target.read_bytes()
    digest = keyed_digest(orig_bytes, salt)
    if expected.get(path) != digest:
        report.add(Severity.ERROR, "original-changed", path, "original file changed since the workspace was created (for example by an earlier "
                   "integration) - integrate the other changes, then run ai-safe resync before the AI continues")
        return
    mode = stat.S_IMODE(target.stat().st_mode)
    if ch.kind == "mode_changed" or new_text is None:
        report.add(Severity.WARNING, "manual", path, "binary or mode-only change is not integrated automatically")
        return
    snap_text = ch.old.data.decode("utf-8") if ch.old and ch.old.data is not None else ""
    orig_text = orig_bytes.decode("utf-8")
    term_kwargs = {}
    used: set[int] = set()
    ambiguous: set[int] = set()
    if tm is not None:
        # AI-written lines take the term's spelling from this file when it uses exactly one;
        # with several, the configured term is used and the developer is warned.
        casings = tm.mapper.term_casings(orig_text)
        single = {i: next(iter(v)) for i, v in casings.items() if len(v) == 1}
        ambiguous = {i for i, v in casings.items() if len(v) > 1}
        # Approach 2: align against the forward-mapped original (deterministic, same line count),
        # so unchanged lines keep the original's exact text and casing.
        term_kwargs = {"align_text": tm.mapper.apply_text(orig_text),
                       "convert_new": _term_restorer(new_text, tm.mapper, restore, casings=single, used=used)}
    # Infrastructure placeholders are restored first, so host-only lines align with the original.
    mapped = map_to_original(restore_infra(snap_text, restore), restore_infra(new_text, restore),
                             orig_text, path, **term_kwargs)
    for line, msg in mapped.conflicts:
        report.add(Severity.ERROR, "conflict", path, msg, line)
    for line, msg in mapped.warnings:
        report.add(Severity.WARNING, "credential-removed", path, msg, line)
    if mapped.text is None:
        return
    for i in sorted(used & ambiguous):
        report.add(Severity.WARNING, "term-case-ambiguous", path,
                   f"rule #{i + 1} restored with the configured spelling - check casing")
    if tm is not None:
        for i in sorted(i for i in used if i in single and single[i] != tm.rules[i].term):
            report.add(Severity.WARNING, "term-case-guessed", path,
                       f"rule #{i + 1} restored with the spelling used in this file - check casing")
    report.candidates.append(PlannedChange(orig, "write", mapped.text.encode("utf-8"), mode, False,
                                           orig_text, mapped.credential_lines_original, digest,
                                           source=data, source_mode=ch.new.mode if ch.new else mode,
                                           ws_path=_ws_path(orig, path)))


def _gitleaks_on_changes(report: ReviewReport, scanner: Scanner, items: list[tuple[str, bytes]]) -> None:
    tmp = secure_mkdtemp("ai-safe-review-")
    try:
        for path, data in items:
            p = tmp / path
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        for rec in scanner.gitleaks.scan_dir(tmp):
            f = scanner.from_gitleaks(rec, Location.WORKSPACE)
            if f is None:
                continue
            report.add(Severity.ERROR, "gitleaks", f.file, f"gitleaks: credential in AI change ({f.rule_id}, {f.category.value})", f.line)
            report.candidates = [p for p in report.candidates if p.key != f.file]
    finally:
        secure_remove_tree(tmp, shred=True)
