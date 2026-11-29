"""Sanitization: build the AI workspace from the original repository.

For every candidate file (tracked + untracked, optionally ignored):

* unsafe names, Git metadata, sensitive paths (``.env``, keys, credential
  stores, configured excludes), symlinks, special files, oversized files and
  non-allowlisted binaries are **excluded**;
* text files are redacted by :mod:`ai_safe.redaction` using scanner findings;
* any redaction doubt (unbounded secret, value not located, residual
  detection) **excludes** the file (fail closed);
* a final sweep re-reads every written file and removes any file that still
  contains a known secret value.

The manifest records what happened to every file - never secret values.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
import stat
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath

from ai_safe import git_history as gh
from ai_safe.classifier import ClaudePath, claude_path_policy, sensitive_match
from ai_safe.config import AISafeConfig, ConfigError
from ai_safe.detectors import PRIVATE_KEY_HEADER, PUTTY_KEY
from ai_safe.credential_map import CredentialMap, save_infra_map
from ai_safe.infra import pseudonym
from ai_safe.models import WORKING_TREE_LOCATIONS, Finding, Location
from ai_safe.redaction import CHECK_MIN_LEN, EXPAND, TOKEN, PlaceholderRegistry, RedactionError, is_embedded, redact_text
from ai_safe.scanner import Scanner, ScanResult
from ai_safe.security import (
    INFRA_PREFIXES,
    REDACTOR,
    SecurityError,
    is_binary,
    is_git_metadata_path,
    is_placeholder_value,
    keyed_digest,
    safe_file_mode,
    safe_relpath,
    secure_remove_file,
    sha256_bytes,
    symlink_escapes,
    write_private_file,
)
from ai_safe.terms import TermMap, TermMapper, load_terms, preflight, save_term_map
from ai_safe.workspace import (
    AGENTS_FILE,
    HISTORY_SUMMARY_FILE,
    PLACEHOLDERS_FILE,
    CLAUDE_SETTINGS,
    Session,
    add_agent_block,
    claude_settings,
    claude_settings_text,
    generated_paths,
    has_agent_markers,
    install_claude_integration,
    merge_claude_settings,
    take_snapshot,
)


@dataclass
class ManifestEntry:
    path: str
    action: str  # sanitized | copied | excluded | generated | merged
    reason: str | None = None
    replacements: int = 0
    placeholders: list[str] = field(default_factory=list)
    sha256: str | None = None          # of the sanitized content (workspace copy)
    original_digest: str | None = None  # keyed HMAC of the original bytes
    mode: int | None = None
    ws_path: str | None = None  # term mapping: workspace path, only when it differs from ``path``
    agent_block: bool = False  # ai-safe put its rules block on top of this AGENTS.md

    def public(self) -> dict:
        d = asdict(self)
        if d["ws_path"] is None:
            del d["ws_path"]  # unchanged manifest when term mapping is off
        if not d["agent_block"]:
            del d["agent_block"]
        return d


@dataclass
class SanitizeResult:
    session: Session
    entries: list[ManifestEntry]
    registry: PlaceholderRegistry
    credential_map: CredentialMap
    warnings: list[str] = field(default_factory=list)

    @property
    def excluded(self) -> list[ManifestEntry]:
        return [e for e in self.entries if e.action == "excluded"]

    @property
    def sanitized(self) -> list[ManifestEntry]:
        return [e for e in self.entries if e.action == "sanitized"]

    @property
    def copied(self) -> list[ManifestEntry]:
        return [e for e in self.entries if e.action == "copied"]


def _is_private_key_file(text: str) -> bool:
    head = text.lstrip()[:200]
    return bool(re.match(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY", head)) or head.startswith("PuTTY-User-Key-File-")


_MAX_PREFLIGHT_ERRORS = 50


class Sanitizer:
    def __init__(self, cfg: AISafeConfig, scanner: Scanner, salt: bytes) -> None:
        self.cfg = cfg
        self.scanner = scanner
        self.salt = salt
        self.excludes = cfg.sanitization.all_excludes()
        self._team_settings: dict | None = None
        self._term_map: TermMap | None = None
        self._warnings: list[str] = []
        self._leak_checker: tuple[frozenset, object] | None = None

    def candidates(self, scan: ScanResult) -> list[str]:
        dummy = ScanResult(root=scan.root, is_git=scan.is_git)
        files = self.scanner.list_files(scan.root, scan.is_git, dummy)
        out = []
        for rel, loc in files.items():
            if loc == Location.IGNORED and not self.cfg.sanitization.include_ignored_files:
                continue
            out.append(rel)
        return sorted(out)

    def run(self, scan: ScanResult, session: Session, *, passphrase: str | None = None) -> SanitizeResult:
        root = scan.root
        ws = session.workspace_path
        self._team_settings = None  # never carry one repository's settings into another run
        self._warnings = []
        self._leak_checker = None
        self._term_map = self._term_preflight(scan) if self.cfg.sanitization.terms.enabled else None
        mapper = self._term_map.mapper if self._term_map else None
        registry = PlaceholderRegistry(self.salt, self.cfg.sanitization.placeholders.deterministic,
                                       key_transform=mapper.apply_key if mapper else None)

        # Pre-register in a deterministic order: working-tree findings first.
        exact = [f for f in scan.findings if f.exact and f.secret]
        wt = sorted((f for f in exact if f.location in WORKING_TREE_LOCATIONS), key=lambda f: (f.file, f.line, f.rule_id))
        other = sorted((f for f in exact if f.location not in WORKING_TREE_LOCATIONS), key=lambda f: (f.location.value, f.file, f.line, f.rule_id))
        infra_cfg = self.cfg.sanitization.infrastructure
        for f in wt + other:
            loc = (f.file, f.line) if f.location in WORKING_TREE_LOCATIONS else None
            if f.kind:
                e = registry.register(f.secret, f.category, f.key, location=loc, prefix=INFRA_PREFIXES[f.kind], kind=f.kind)
                if infra_cfg.mode == "pseudonym" and e.pseudonym is None:
                    e.pseudonym = pseudonym(f.kind, e.fingerprint, e.original)
            else:
                registry.register(f.secret, f.category, f.key, location=loc)
        registry.finalize_shared()
        try:
            registry.fix_unsafe_names()
        except RedactionError:
            raise SecurityError("could not derive safe placeholder names - aborting (fail closed)") from None
        if mapper:
            try:
                registry.rename_term_names([r.term for r in mapper.rules])
            except RedactionError:
                raise SecurityError("could not derive safe placeholder names - aborting (fail closed)") from None
        global_secrets = sorted({f.secret for f in exact}, key=len, reverse=True)

        by_file: dict[str, list[Finding]] = {}
        for f in scan.findings:
            if f.location in WORKING_TREE_LOCATIONS:
                by_file.setdefault(f.file, []).append(f)

        entries: list[ManifestEntry] = []
        for rel in self.candidates(scan):
            entry = self._process(root, ws, rel, by_file.get(rel, []), registry, global_secrets)
            if self._term_map:
                ws_rel = self._term_map.to_workspace(entry.path)
                entry.ws_path = ws_rel if ws_rel != entry.path else None
            entries.append(entry)

        warnings = self._warnings + self._final_sweep(ws, entries, registry)
        state_root_path = Path(session.state_dir).parent.parent
        warnings += self._sweep_merged_settings(state_root_path, entries, registry, global_secrets)

        if self.cfg.sanitization.history_summary and scan.is_git:
            text = history_summary(root, self.scanner, registry, self.cfg.sanitization.history_summary_max_commits,
                                   mapper=mapper)
            write_private_file(ws / HISTORY_SUMMARY_FILE, text, mode=0o644)
            entries.append(ManifestEntry(HISTORY_SUMMARY_FILE, "generated", "sanitized Git history summary", sha256=sha256_bytes(text.encode())))

        if self.cfg.workspace.generate_agent_rules and not any(
                e.path.casefold() == AGENTS_FILE.casefold() for e in entries):
            # No AGENTS.md in the original: other agents still get the rules (workspace only).
            text = add_agent_block("")
            write_private_file(ws / AGENTS_FILE, text, mode=0o644)
            entries.append(ManifestEntry(AGENTS_FILE, "generated", "ai-safe agent rules for other coding agents",
                                         sha256=sha256_bytes(text.encode()), agent_block=True))

        cmap = CredentialMap.from_registry(registry)
        placeholders_doc = _placeholders_doc(cmap, scan.engines)
        if mapper:
            placeholders_doc = mapper.apply_text(placeholders_doc)
        write_private_file(ws / PLACEHOLDERS_FILE, placeholders_doc, mode=0o644)
        install_claude_integration(ws, state_root_path, self.cfg, self._team_settings)

        cmap.save(session.state_path, registry, store_secret_values=self.cfg.security.store_secret_values, passphrase=passphrase)
        save_infra_map(session.state_path, registry, mode=infra_cfg.mode)
        manifest = {
            "version": 1,
            "session_id": session.id,
            "created_at": _dt.datetime.now(_dt.timezone.utc).replace(microsecond=0).isoformat(),
            "is_git_repository": scan.is_git,
            "engines": list(scan.engines),
            "files": [e.public() for e in entries],
            "summary": {
                "sanitized": sum(1 for e in entries if e.action == "sanitized"),
                "copied": sum(1 for e in entries if e.action == "copied"),
                "excluded": sum(1 for e in entries if e.action == "excluded"),
                "placeholders": len(cmap.entries),
            },
        }
        write_private_file(session.manifest_path, json.dumps(manifest, indent=2))
        if self._term_map:
            save_term_map(session.state_path, self._term_map)
        take_snapshot(ws, session.snapshot_dir)
        session.status = "sanitized"
        session.history_only_secrets = len({f.fingerprint for f in scan.secrets_only_in_history})
        session.save()
        return SanitizeResult(session, entries, registry, cmap, warnings)

    def _term_preflight(self, scan: ScanResult) -> TermMap:
        """Load the rules and refuse to start when mapping could not be undone (fail closed)."""
        try:
            rules = load_terms(scan.root)
        except ConfigError as exc:
            raise SecurityError(f"term mapping: {exc}") from None
        try:
            mapper = TermMapper(rules)
        except ValueError as exc:
            raise SecurityError(f"term mapping: {exc}") from None
        files = [rel for rel in self.candidates(scan) if self._may_be_copied(rel)]
        term_map, errors = preflight(scan.root, files, mapper, max_bytes=self.cfg.scanner.max_file_size_kb * 1024)
        if errors:
            lines = [f"  - {e}" for e in errors[:_MAX_PREFLIGHT_ERRORS]]
            if len(errors) > _MAX_PREFLIGHT_ERRORS:
                lines.append(f"  ... and {len(errors) - _MAX_PREFLIGHT_ERRORS} more")
            raise SecurityError("term mapping cannot start (fail closed):\n" + "\n".join(lines))
        return term_map

    def _may_be_copied(self, rel: str) -> bool:
        """Cheap path-only pre-filter: paths that are always excluded never reach the workspace."""
        try:
            relp = safe_relpath(rel)
        except SecurityError:
            return False
        if is_git_metadata_path(relp):
            return False
        if claude_path_policy(rel) is not ClaudePath.SETTINGS and str(relp) in generated_paths():
            return False
        return sensitive_match(rel, self.excludes) is None

    # ------------------------------------------------------------------

    def _process(self, root: Path, ws: Path, rel: str, findings: list[Finding],
                 registry: PlaceholderRegistry, global_secrets: list[str]) -> ManifestEntry:
        def excluded(reason: str, digest: str | None = None) -> ManifestEntry:
            return ManifestEntry(rel, "excluded", reason, original_digest=digest)

        try:
            relp = safe_relpath(rel)
        except SecurityError as exc:
            return excluded(f"unsafe path name: {exc}")
        if is_git_metadata_path(relp):
            return excluded("git metadata")
        is_settings = claude_path_policy(rel) is ClaudePath.SETTINGS
        if is_settings:
            if not self.cfg.workspace.generate_claude_settings:
                return excluded("team .claude/settings.json not merged (workspace.generate_claude_settings is false)")
            if self._team_settings is not None:
                return excluded("duplicate .claude/settings.json (not merged)")
        elif str(relp) in generated_paths():
            return excluded("reserved ai-safe path")
        pat = sensitive_match(rel, self.excludes)
        if pat:
            return excluded(f"sensitive path (matches {pat!r})")
        tm = self._term_map
        mapper = tm.mapper if tm else None
        ws_rel = tm.to_workspace(rel) if tm else rel
        if ws_rel != rel:
            # The mapped name must not land on a path ai-safe treats specially.
            if (ws_rel in generated_paths() or claude_path_policy(ws_rel) is not claude_path_policy(rel)
                    or sensitive_match(ws_rel, self.excludes) or is_git_metadata_path(PurePosixPath(ws_rel))):
                return excluded("mapped path is a reserved or sensitive path")
        src = root / rel
        try:
            st = os.lstat(src)
        except FileNotFoundError:
            return excluded("missing from working tree")
        dst = ws / ws_rel
        if stat.S_ISLNK(st.st_mode):
            if self.cfg.security.reject_symlinks or symlink_escapes(src, root):
                return excluded("symlink (rejected)")
            target = os.readlink(src)
            if mapper:
                target = mapper.apply_path(target)
            dst.parent.mkdir(parents=True, exist_ok=True)
            os.symlink(target, dst)
            return ManifestEntry(rel, "copied", "internal symlink")
        if not stat.S_ISREG(st.st_mode):
            return excluded("not a regular file")
        if st.st_size > self.cfg.scanner.max_file_size_kb * 1024:
            return excluded("larger than scanner.max_file_size_kb (cannot be verified)")
        data = src.read_bytes()
        digest = keyed_digest(data, self.salt)
        mode = safe_file_mode(st.st_mode, self.cfg.sanitization.preserve_permissions)

        if is_binary(data):
            if is_settings:
                return excluded("binary .claude/settings.json (not merged)", digest)
            ext = Path(rel).suffix.lower()
            if ext not in self.cfg.sanitization.allowed_binary_extensions:
                return excluded("binary file (not in sanitization.allowed_binary_extensions)", digest)
            latin = data.decode("latin-1")
            if findings or "PRIVATE KEY" in latin or self.scanner.detector.scan_text(latin, rel):
                return excluded("binary file contains credential-like data", digest)
            if any(len(s) >= CHECK_MIN_LEN and s in latin for s in global_secrets):
                return excluded("binary file contains a known secret value", digest)
            if mapper and mapper.find(latin):
                return excluded("binary file contains a mapped term", digest)
            self._write(dst, data, mode)
            return ManifestEntry(rel, "copied", "allowlisted binary", sha256=sha256_bytes(data), original_digest=digest, mode=mode)

        text = data.decode("utf-8")
        if _is_private_key_file(text):
            return excluded("private key file", digest)
        if findings and not self.cfg.sanitization.placeholders.enabled:
            return excluded("contains credentials and placeholders are disabled", digest)
        try:
            outcome = redact_text(text, rel, findings, registry, self.scanner.detector, global_secrets)
        except RedactionError as exc:
            return excluded(f"unresolved secret - fail closed ({exc})", digest)
        out_text = outcome.text
        if mapper:
            # Mapping may alter a known secret's text (a term inside the value): check it first.
            if self._known_secret_leak(out_text, registry):
                self._warnings.append(f"{ws_rel}: removed from workspace (known secret value present)")
                return excluded("known secret value still present after redaction - fail closed", digest)
            # Round-trip backstop: integration must be able to undo exactly this mapping.
            out_text, bad = mapper.apply_text_checked(out_text)
            if bad is not None:
                self._warnings.append(f"{ws_rel}: removed from workspace (term mapping not reversible, rule #{bad})")
                return excluded("term mapping is not reversible here - fail closed", digest)
            self._warnings += [f"{ws_rel}:{line}: rule #{n} spans lines - not mapped"
                               for line, n in mapper.split_line_warnings(out_text)]
        block = False
        if rel == AGENTS_FILE and self.cfg.workspace.generate_agent_rules:
            if has_agent_markers(out_text):
                self._warnings.append(f"{AGENTS_FILE}: already contains ai-safe markers - agent rules block not added")
            else:
                out_text = add_agent_block(out_text)  # after mapping: the block is ai-safe's own text
                block = True
        if is_settings:
            # Never written here: install_claude_integration writes the merged file.
            try:
                parsed = json.loads(out_text)
            except ValueError:
                return excluded("invalid JSON in .claude/settings.json (not merged)", digest)
            if not isinstance(parsed, dict):
                return excluded("invalid JSON in .claude/settings.json: not an object (not merged)", digest)
            self._team_settings = parsed
            return ManifestEntry(rel, "merged", "merged into generated .claude/settings.json",
                                 outcome.replacements, outcome.placeholders, original_digest=digest)
        out = out_text.encode("utf-8")
        self._write(dst, out, mode)
        action = "sanitized" if outcome.replacements else "copied"
        return ManifestEntry(rel, action, None, outcome.replacements, outcome.placeholders, sha256_bytes(out), digest, mode,
                             agent_block=block)

    @staticmethod
    def _write(dst: Path, data: bytes, mode: int) -> None:
        dst.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(dst, mode)

    def _sweep_merged_settings(self, state_root_path: Path, entries: list[ManifestEntry],
                               registry: PlaceholderRegistry, global_secrets: list[str]) -> list[str]:
        """Check the exact merged settings text before it is written.

        Redaction ran on the raw team JSON; decoding (``\\uXXXX``, ``\\/``) and
        re-serialising can surface values that redaction never saw. Any known
        secret value or detector hit in the final text drops the team settings
        (generated-only settings are written instead) - fail closed.
        """
        if self._team_settings is None:
            return []
        merged = merge_claude_settings(self._team_settings, claude_settings(state_root_path))
        written = claude_settings_text(merged)
        decoded = json.dumps(merged, indent=2, ensure_ascii=False)
        known = {e.secret for e in registry.entries() if len(e.secret) >= CHECK_MIN_LEN}
        known |= {s for s in global_secrets if len(s) >= CHECK_MIN_LEN}
        reason = None
        for text in (written, decoded):
            if any(s in text for s in known) or PRIVATE_KEY_HEADER.search(text) or PUTTY_KEY.search(text):
                reason = "credential-like value"
            elif any(not is_placeholder_value(m.secret) for m in self.scanner.detector.scan_text(text, CLAUDE_SETTINGS)):
                reason = "credential-like value"
        if reason is None and self._term_map is not None:
            # Mapping ran on the raw team JSON: a term spelled with \uXXXX escapes appears only now.
            team = json.dumps(self._team_settings, indent=2, ensure_ascii=False)
            if self._term_map.mapper.leftovers(team):
                reason = "mapped term"
        if reason is None:
            return []
        self._team_settings = None
        for e in entries:
            if e.action == "merged":
                e.action = "excluded"
                e.reason = f"{reason} in merged .claude/settings.json - fail closed (not merged)"
                e.replacements, e.placeholders = 0, []
        return [f"{CLAUDE_SETTINGS}: team settings not merged ({reason} after JSON decoding)"]

    def _final_sweep(self, ws: Path, entries: list[ManifestEntry], registry: PlaceholderRegistry) -> list[str]:
        """Remove any written file that still contains a known secret value
        (or, with term mapping, a mapped term)."""
        warnings = self._sweep_terms(ws, entries, registry)
        leaked = self._secret_checker(registry, mapped_forms=True)
        if leaked is None:
            return warnings

        for e in entries:
            if e.action not in ("sanitized", "copied"):
                continue
            p = ws / (e.ws_path or e.path)
            if p.is_symlink() or not p.is_file():
                continue
            content = p.read_bytes().decode("utf-8", "replace") if not is_binary(p.read_bytes()) else p.read_bytes().decode("latin-1")
            if leaked(content):
                secure_remove_file(p, shred=True)
                e.action, e.reason, e.sha256 = "excluded", "known secret value still present after redaction - fail closed", None
                warnings.append(f"{e.ws_path or e.path}: removed from workspace (known secret value present)")
        return warnings

    def _secret_checker(self, registry: PlaceholderRegistry, *, mapped_forms: bool = False):
        """``leaked(content) -> bool`` for the known secret values, or ``None`` when there
        are none. With ``mapped_forms`` (term mapping on), each value's mapped text counts too."""
        known = [e for e in registry.entries() if len(e.secret) >= CHECK_MIN_LEN and e.propagate in (EXPAND, TOKEN)]
        if not known:
            return None
        token_only: dict[str, bool] = {}  # value -> counts only as a whole token
        for e in known:
            token_only[e.secret] = token_only.get(e.secret, False) or e.propagate == TOKEN
        if mapped_forms and self._term_map is not None:
            for value, tok in list(token_only.items()):
                form = self._term_map.mapper.apply_text(value)
                if form != value and len(form) >= CHECK_MIN_LEN:
                    token_only[form] = token_only.get(form, False) or tok
        pattern = re.compile("|".join(re.escape(v) for v in sorted(token_only, key=len, reverse=True)))

        def leaked(content: str) -> bool:
            if not pattern.search(content):
                return False
            # Values are matched longest first; a low-entropy value counts only as a whole token.
            for s, tok in token_only.items():
                for m in re.finditer(re.escape(s), content):
                    if not tok or not is_embedded(content, m.start(), m.end()):
                        return True
            return False

        return leaked

    def _known_secret_leak(self, text: str, registry: PlaceholderRegistry) -> bool:
        """Known secret value in ``text`` (the checker is rebuilt when the registry's values change)."""
        key = frozenset((e.secret, e.propagate) for e in registry.entries())
        if self._leak_checker is None or self._leak_checker[0] != key:
            self._leak_checker = (key, self._secret_checker(registry))
        leaked = self._leak_checker[1]
        return leaked is not None and leaked(text)

    def _sweep_terms(self, ws: Path, entries: list[ManifestEntry], registry: PlaceholderRegistry) -> list[str]:
        if self._term_map is None:
            return []
        mapper = self._term_map.mapper
        own_tokens = {e.token for e in registry.entries()}  # names already passed the term safety net
        warnings = []
        for e in entries:
            if e.action not in ("sanitized", "copied"):
                continue
            p = ws / (e.ws_path or e.path)
            if p.is_symlink() or not p.is_file():
                continue
            data = p.read_bytes()
            # Allowlisted binaries are checked as latin-1 text, exactly as verify reads them
            # (forward matches were already excluded in _process; placeholder-shaped ones only here).
            content = data.decode("latin-1") if is_binary(data) else data.decode("utf-8")
            hits = mapper.leftovers(content) + mapper.protected_leftovers(content, own_tokens)
            if hits:
                secure_remove_file(p, shred=True)
                e.action, e.reason, e.sha256 = "excluded", "mapped term still present - fail closed", None
                rules = ", ".join(f"#{n}" for n in sorted({n for _, n in hits}))
                warnings.append(f"{e.ws_path or e.path}: removed from workspace (mapped term still present, rule {rules})")
        return warnings


def history_summary(repo: Path, scanner: Scanner, registry: PlaceholderRegistry, max_commits: int,
                    mapper: TermMapper | None = None) -> str:
    """Sanitized summary of Git history: no diffs, no authors, redacted subjects.
    With term mapping, subjects and paths show replacements instead of terms."""
    stats = gh.history_stats(repo)
    lines = [
        "# Sanitized Git history summary",
        "",
        "Generated by ai-safe. Contains commit subjects (redacted) and changed paths only:",
        "no diffs, no file contents, no author names or e-mails. The original history",
        "is not available in this workspace.",
        "",
        f"- Commits (all refs): {stats.commits}",
        f"- Branches: {stats.branches}",
        f"- Tags: {stats.tags}",
        "",
    ]
    known = sorted((e for e in registry.entries() if len(e.secret) >= 4), key=lambda e: len(e.secret), reverse=True)
    for c in gh.commit_summaries(repo, max_commits):
        subject = c.subject
        for e in known:
            subject = subject.replace(e.secret, e.token)
        for m in sorted(scanner.detector.scan_text(subject, "<subject>"), key=lambda m: m.start, reverse=True):
            subject = subject[: m.start] + "[REDACTED]" + subject[m.end:]
        subject = REDACTOR.redact(subject)
        if mapper:
            subject = mapper.apply_text(subject)
        lines.append(f"## {c.short} - {c.date}")
        lines.append("")
        lines.append(subject.replace("\n", " "))
        lines.append("")
        for status, path in c.files[:200]:
            lines.append(f"- `{status}` {mapper.apply_path(path) if mapper else path}")
        lines.append("")
    return "\n".join(lines) + "\n"


def _placeholders_doc(cmap: CredentialMap, engines: list[str] | None = None) -> str:
    engines = engines or []
    lines = [
        "# AI-safe placeholders",
        "",
        "Real credentials in this workspace were replaced by placeholders of the form",
        "`${AI_SAFE_SECRET_<NAME>}`. Values are not available here and must not be guessed,",
        "requested or recovered. Code should read credentials from environment variables or a",
        "secret manager; report any new credential you need as a placeholder requirement.",
        "",
        f"Detection engines: {', '.join(engines) if engines else 'unknown'}"
        + ("" if "gitleaks" in engines or not engines else " (builtin only: Gitleaks did not run)") + ".",
        "",
    ]
    secrets_ = [e for e in cmap.entries if e.files and e.category not in ("IDENTIFIER", "USERNAME") and e.kind is None]
    users = [e for e in cmap.entries if e.files and e.category == "USERNAME"]
    idents = [e for e in cmap.entries if e.files and e.category == "IDENTIFIER"]
    infra = [e for e in cmap.entries if e.files and e.kind is not None]
    lines += ["## Credentials", "", "| Placeholder | Category | Files | Also used as |", "|---|---|---|---|"]
    for e in secrets_:
        lines.append(f"| `{e.placeholder}` | {e.category} | {', '.join(e.files[:10])} | {', '.join(e.also_used_as)} |")
    if users:
        lines += ["", "## User names", "", "User names next to a credential. Not secrets, but hidden.", "",
                  "| Placeholder | Files |", "|---|---|"]
        lines += [f"| `{e.placeholder}` | {', '.join(e.files[:10])} |" for e in users]
    if idents:
        lines += ["", "## Identifiers", "", "Account, tenant and client IDs, publishable keys, phone numbers.",
                  "Not credentials, but they identify the organisation's accounts.", "",
                  "| Placeholder | Files |", "|---|---|"]
        lines += [f"| `{e.placeholder}` | {', '.join(e.files[:10])} |" for e in idents]
    if infra:
        lines += ["", "## Infrastructure placeholders", "",
                  "Real host names, domains, IP addresses, buckets and cloud account IDs. Reference an existing",
                  "placeholder where the same host is meant; never invent new ones or try to resolve them.",
                  "In new code, read hosts from configuration or environment variables.", "",
                  "| Placeholder | Kind | Files |", "|---|---|---|"]
        lines += [f"| `{e.placeholder}` | {e.kind} | {', '.join(e.files[:10])} |" for e in infra]
    return "\n".join(lines) + "\n"
