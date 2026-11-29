"""Term mapping (EXPERIMENTAL): rules file model, loader and matcher.

The rules file ``ai-safe.terms.yaml`` lists project or company names
(*terms*) and the neutral names (*replacements*) the AI workspace should use
instead. The file itself is a mandatory exclusion and is never copied.

Terms are the very thing this feature hides, so no message, error or log
built here ever contains a term. Rules are referred to as ``rule #N``
(1-based). Replacements are not printed either, since an invalid replacement
may itself contain a term.
"""

from __future__ import annotations

import bisect
import json
import os
import re
import stat
from collections.abc import Mapping
from dataclasses import dataclass, field
from functools import cached_property
from pathlib import Path
from typing import Literal

import yaml
from pydantic import ConfigDict, Field, ValidationError, model_validator

from ai_safe.config import ConfigError, _Strict
from ai_safe.infra import PSEUDONYM_RE
from ai_safe.security import ANY_PLACEHOLDER_RE, SecurityError, is_binary, write_private_file

TERMS_FILENAME = "ai-safe.terms.yaml"

_PLACEHOLDER_START = "${"
_NEWLINES = ("\n", "\r")
_FORBIDDEN_IN_REPLACEMENT = ("/", "\\", "\x00")


class TermRule(_Strict):
    model_config = ConfigDict(**_Strict.model_config, populate_by_name=True)

    term: str
    replacement: str
    case_sensitive: bool = False
    except_: list[str] = Field(default_factory=list, alias="except")


def _rule_errors(n: int, rule: TermRule) -> list[str]:
    errors: list[str] = []
    term, repl = rule.term, rule.replacement
    if len(term.strip()) < 2:
        errors.append(f"rule #{n}: term must be at least 2 characters long")
    if term != term.strip():
        errors.append(f"rule #{n}: term must not start or end with whitespace")
    if any(c in term for c in _NEWLINES):
        errors.append(f"rule #{n}: term must not contain a line break")
    if "\x00" in term:
        errors.append(f"rule #{n}: term must not contain a NUL character")
    if _PLACEHOLDER_START in term:
        errors.append(f"rule #{n}: term must not contain '${{'")
    if not repl.strip():
        errors.append(f"rule #{n}: replacement must not be empty")
    elif repl != repl.strip():
        errors.append(f"rule #{n}: replacement must not start or end with whitespace")
    if any(c in repl for c in _NEWLINES):
        errors.append(f"rule #{n}: replacement must not contain a line break")
    if any(c in repl for c in _FORBIDDEN_IN_REPLACEMENT):
        errors.append(f"rule #{n}: replacement must not contain '/', '\\' or a NUL character")
    if _PLACEHOLDER_START in repl:
        errors.append(f"rule #{n}: replacement must not contain '${{'")
    if term:
        contains_own = term in repl if rule.case_sensitive else term.casefold() in repl.casefold()
        if contains_own:
            errors.append(f"rule #{n}: replacement must not contain its own term")
    for entry in rule.except_:
        if not entry.strip() or any(c in entry for c in _NEWLINES) or _PLACEHOLDER_START in entry:
            errors.append(f"rule #{n}: invalid except entry")
            break
    return errors


def _overlap_errors(replacements: list[str]) -> list[str]:
    """A replacement containing another (case-folded) would be reversed into the wrong
    term: with ``Acme -> Pro`` and ``Zorb -> ProMax``, ``AcmeMax`` maps to ``ProMax``."""
    errors: list[str] = []
    folded = [r.casefold() for r in replacements]
    for n, repl in enumerate(folded, start=1):
        for m, other in enumerate(folded, start=1):
            if m != n and other and other != repl and other in repl:
                errors.append(f"rule #{n}: replacement overlaps the replacement of rule #{m}")
    return errors


class TermsFile(_Strict):
    version: Literal[1] = 1
    terms: list[TermRule]

    @model_validator(mode="after")
    def _check_rules(self) -> TermsFile:
        errors: list[str] = []
        for n, rule in enumerate(self.terms, start=1):
            errors.extend(_rule_errors(n, rule))

        seen_terms: dict[str, int] = {}
        seen_repls: dict[str, int] = {}
        for n, rule in enumerate(self.terms, start=1):
            key = rule.term.casefold()
            if key in seen_terms:
                errors.append(f"rule #{n}: term duplicates the term of rule #{seen_terms[key]}")
            else:
                seen_terms[key] = n
            key = rule.replacement.casefold()
            if key in seen_repls:
                errors.append(f"rule #{n}: replacement duplicates the replacement of rule #{seen_repls[key]}")
            else:
                seen_repls[key] = n

        for n, rule in enumerate(self.terms, start=1):
            repl = rule.replacement.casefold()
            for m, other in enumerate(self.terms, start=1):
                if m != n and other.term and other.term.casefold() in repl:
                    errors.append(f"rule #{n}: replacement contains the term of rule #{m}")
        errors.extend(_overlap_errors([r.replacement for r in self.terms]))

        if errors:
            raise ValueError("\n".join(errors))
        return self


def _format_error(err: dict) -> list[str]:
    """Lines for one validation error, without input values or user-supplied key names."""
    loc = list(err["loc"])
    msg = str(err["msg"]).removeprefix("Value error, ")
    if err["type"] == "extra_forbidden" and loc:
        # The unknown key is user input (often a term typed as a key): never echo it.
        loc = loc[:-1]
        msg = "unknown key (not allowed)"
    if len(loc) >= 2 and loc[0] == "terms" and isinstance(loc[1], int):
        where = f"rule #{loc[1] + 1}"
        if loc[2:]:
            where += " " + ".".join(str(p) for p in loc[2:])
    else:
        where = ".".join(str(p) for p in loc)
    return [f"  - {where}: {line}" if where else f"  - {line}" for line in msg.splitlines()]


def load_terms(repo: Path) -> list[TermRule]:
    """Load and validate ``<repo>/ai-safe.terms.yaml``. Raises ``ConfigError``."""
    path = repo / TERMS_FILENAME
    if path.is_symlink():
        raise ConfigError(f"{TERMS_FILENAME} must not be a symlink")
    if not path.exists():
        raise ConfigError(f"term mapping is enabled but {TERMS_FILENAME} was not found")
    if not path.is_file():
        raise ConfigError(f"{TERMS_FILENAME} must be a regular file")
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in {TERMS_FILENAME}: {exc.__class__.__name__}") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"cannot read {TERMS_FILENAME}: {exc.__class__.__name__}") from None
    if not isinstance(data, dict):
        raise ConfigError(f"invalid {TERMS_FILENAME}: top level must be a mapping with a 'terms' list")
    try:
        return TermsFile.model_validate(data).terms
    except ValidationError as exc:
        lines = [line for err in exc.errors(include_input=False, include_url=False) for line in _format_error(err)]
        raise ConfigError(f"invalid {TERMS_FILENAME}:\n" + "\n".join(lines)) from None


def rule_warnings(rules: list[TermRule]) -> list[str]:
    """Non-fatal advice about rules, by index only."""
    warnings: list[str] = []
    for n, rule in enumerate(rules, start=1):
        if any(c.isspace() for c in rule.replacement) and not any(c.isspace() for c in rule.term):
            warnings.append(
                f"rule #{n}: replacement contains whitespace but the term does not "
                "(identifiers and paths will contain spaces)"
            )
    return warnings


# ---------------------------------------------------------------------------
# Matcher
# ---------------------------------------------------------------------------

_WHITESPACE_RUN_RE = re.compile(r"\s+")
_NEWLINE_RE = re.compile("\n")
# Gap between the words of a multi-word term on one line: tab plus every
# Unicode space separator (Zs). Line breaks never match.
_HSPACE_GAP = "[\t \u00a0\u1680\u2000-\u200a\u202f\u205f\u3000]+"
# Any whitespace gap; it is a split-line warning when it holds a line break.
_ANY_SPACE_GAP = r"\s+"
_LINE_BREAKS = frozenset("\r\n\x0b\x0c\x85\u2028\u2029")


@dataclass(frozen=True)
class TermMatch:
    start: int
    end: int
    rule: int  # 0-based index into the rules list


def _letter_digit(a: str, b: str) -> bool:
    return (a.isalpha() and b.isdigit()) or (a.isdigit() and b.isalpha())


def _left_boundary(text: str, s: int) -> bool:
    if s == 0:
        return True
    prev, cur = text[s - 1], text[s]
    return (
        not prev.isalnum()
        or not cur.isalnum()
        or ((prev.islower() or prev.isdigit()) and cur.isupper())
        or (prev.isupper() and cur.isupper() and s + 1 < len(text) and text[s + 1].islower())
        or _letter_digit(prev, cur)
    )


def _right_boundary(text: str, e: int) -> bool:
    if e == len(text):
        return True
    last, nxt = text[e - 1], text[e]
    return (
        not nxt.isalnum()
        or not last.isalnum()
        or (last.islower() and nxt.isupper())
        or (last.isupper() and nxt.isupper() and e + 1 < len(text) and text[e + 1].islower())
        or _letter_digit(last, nxt)
    )


def _word_pattern(words: list[str], gap: str, case_sensitive: bool) -> re.Pattern[str]:
    flags = 0 if case_sensitive else re.IGNORECASE
    return re.compile(gap.join(re.escape(w) for w in words), flags)


class _Spans:
    """Sorted, merged ``[start, end)`` intervals with an overlap test."""

    def __init__(self, spans: list[tuple[int, int]]) -> None:
        merged: list[list[int]] = []
        for s, e in sorted(spans):
            if merged and s <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], e)
            else:
                merged.append([s, e])
        self._starts = [s for s, _ in merged]
        self._ends = [e for _, e in merged]

    def overlaps(self, s: int, e: int) -> bool:
        i = bisect.bisect_left(self._ends, s + 1)  # first span ending after s
        return i < len(self._starts) and self._starts[i] < e


def _protected_spans(text: str) -> list[tuple[int, int]]:
    spans = [m.span() for m in ANY_PLACEHOLDER_RE.finditer(text)]
    spans += [m.span() for m in PSEUDONYM_RE.finditer(text)]
    return spans


def _literal_spans(text: str, literals: tuple[str, ...]) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for lit in literals:
        i = text.find(lit)
        while i != -1:
            spans.append((i, i + len(lit)))
            i = text.find(lit, i + 1)
    return spans


_PLACEHOLDER_HEAD_RE = re.compile(r"^\$\{AI_SAFE_[A-Z]+_|\}$")


def _fold(text: str) -> str:
    """Case-folded, alphanumerics only (the placeholder-name comparison form)."""
    return "".join(c for c in text.casefold() if c.isalnum())


def _newlines(text: str) -> list[int]:
    return [m.start() for m in _NEWLINE_RE.finditer(text)]


def _line_no(newlines: list[int], pos: int) -> int:
    return bisect.bisect_left(newlines, pos) + 1


class TermMapper:
    """Boundary-aware forward (term -> replacement) and plain-substring reverse
    (replacement -> term) matcher.

    Text matched by ``ANY_PLACEHOLDER_RE`` or ``PSEUDONYM_RE`` is never
    touched. A rule's ``except`` entries (exact, case-sensitive literals)
    protect that rule's forward matches only. Overlaps resolve to the longer
    match, then the earlier one. Replacements must not contain each other, and
    ``apply_text_checked`` tells when the reverse would not undo a mapping.
    """

    def __init__(self, rules: list[TermRule]) -> None:
        self.rules = list(rules)
        for n, r in enumerate(self.rules, start=1):
            # An empty pattern would match everywhere. Never name the term.
            if not r.term.split():
                raise ValueError(f"rule #{n}: term must not be empty")
            if not r.replacement.split():
                raise ValueError(f"rule #{n}: replacement must not be empty")
        self._forward = [
            _word_pattern(r.term.split(), _HSPACE_GAP, r.case_sensitive) for r in self.rules
        ]
        # The reverse must never pick the wrong rule (``TermsFile`` reports these too).
        seen: dict[str, int] = {}
        for n, r in enumerate(self.rules, start=1):
            if (m := seen.setdefault(r.replacement.casefold(), n)) != n:
                raise ValueError(f"rule #{n}: replacement duplicates the replacement of rule #{m}")
        overlaps = _overlap_errors([r.replacement for r in self.rules])
        if overlaps:
            raise ValueError(overlaps[0])
        self._split = [
            (i, _word_pattern(words, _ANY_SPACE_GAP, r.case_sensitive))
            for i, r in enumerate(self.rules)
            if len(words := r.term.split()) > 1
        ]
        self._excepts = [tuple(dict.fromkeys(r.except_)) for r in self.rules]
        self._needles = [_fold(r.term) for r in self.rules]

    # -- core -------------------------------------------------------------

    @staticmethod
    def _candidates(text: str, patterns: list[tuple[int, re.Pattern[str]]]) -> list[TermMatch]:
        out: list[TermMatch] = []
        for idx, pat in patterns:
            pos = 0
            while (m := pat.search(text, pos)) is not None:
                s, e = m.span()
                if _left_boundary(text, s) and _right_boundary(text, e):
                    out.append(TermMatch(s, e, idx))
                pos = s + 1  # a rejected candidate may hide an overlapping valid one
        return out

    def _resolve(self, text: str, cands: list[TermMatch], use_excepts: bool) -> list[TermMatch]:
        if not cands:
            return []
        protected = _Spans(_protected_spans(text))
        cands = [c for c in cands if not protected.overlaps(c.start, c.end)]
        if use_excepts:
            excepts: dict[int, _Spans] = {}
            for i in {c.rule for c in cands if self._excepts[c.rule]}:
                excepts[i] = _Spans(_literal_spans(text, self._excepts[i]))
            cands = [c for c in cands if c.rule not in excepts or not excepts[c.rule].overlaps(c.start, c.end)]
        cands.sort(key=lambda c: (c.start - c.end, c.start, c.rule))
        starts: list[int] = []
        ends: list[int] = []
        chosen: list[TermMatch] = []
        for c in cands:
            i = bisect.bisect_left(starts, c.start)
            if (i > 0 and ends[i - 1] > c.start) or (i < len(starts) and starts[i] < c.end):
                continue
            starts.insert(i, c.start)
            ends.insert(i, c.end)
            chosen.append(c)
        chosen.sort(key=lambda c: c.start)
        return chosen

    @staticmethod
    def _replace(text: str, matches: list[TermMatch], values: list[str]) -> str:
        if not matches:
            return text
        parts: list[str] = []
        pos = 0
        for m in matches:
            parts.append(text[pos:m.start])
            parts.append(values[m.rule])
            pos = m.end
        parts.append(text[pos:])
        return "".join(parts)

    # -- forward ----------------------------------------------------------

    def find(self, text: str) -> list[TermMatch]:
        return self._resolve(text, self._candidates(text, list(enumerate(self._forward))), True)

    def apply_text(self, text: str) -> str:
        return self._replace(text, self.find(text), [r.replacement for r in self.rules])

    def apply_text_checked(self, text: str) -> tuple[str, int | None]:
        """``(mapped text, None)``, or ``(mapped text, rule_no)`` (1-based) when the
        reverse would not find exactly the replacements written here (round-trip
        backstop: such text must not reach the workspace - fail closed)."""
        matches = self.find(text)
        mapped = self._replace(text, matches, [r.replacement for r in self.rules])
        written: list[TermMatch] = []
        shift = 0
        for m in matches:
            start = m.start + shift
            end = start + len(self.rules[m.rule].replacement)
            written.append(TermMatch(start, end, m.rule))
            shift = end - m.end
        found = self.find_reverse(mapped)
        if found == written:
            return mapped, None
        for a, b in zip(written + [None] * len(found), found + [None] * len(written)):
            if a != b:
                return mapped, (a or b).rule + 1
        return mapped, None  # unreachable: the lists differ

    def apply_key(self, key: str) -> str:
        return _WHITESPACE_RUN_RE.sub("_", self.apply_text(key))

    def apply_path(self, rel: str) -> str:
        return "/".join(self.apply_text(part) for part in rel.split("/"))

    def irreversible_path_rule(self, rel: str) -> int | None:
        """1-based number of the first rule whose mapping of a component of ``rel``
        the reverse would not undo exactly, or ``None`` (see ``apply_text_checked``)."""
        for part in rel.split("/"):
            bad = self.apply_text_checked(part)[1]
            if bad is not None:
                return bad
        return None

    # -- reverse ----------------------------------------------------------

    def find_reverse(self, text: str) -> list[TermMatch]:
        """Every case-sensitive occurrence of a replacement, as a plain substring (no
        boundary check: forward boundaries are evaluated on the term's characters, so a
        boundary test on the replacement's would miss ``ProductXAPI`` or ``getwidgetData``).
        Longest replacement first; placeholder and pseudonym spans are skipped. Preflight
        refuses to start when a replacement already occurs in the project, so every
        occurrence in the workspace comes from mapping or from the AI."""
        cands = [TermMatch(s, e, i) for i, r in enumerate(self.rules)
                 for s, e in _literal_spans(text, (r.replacement,))]
        return self._resolve(text, cands, False)

    def reverse_text(self, text: str, casings: Mapping[int, str] | None = None) -> str:
        """Replacements back to terms. ``casings`` (0-based rule index -> spelling)
        overrides the configured term per rule, e.g. with a file's only casing."""
        values = [r.term for r in self.rules]
        for i, spelling in (casings or {}).items():
            values[i] = spelling
        return self._replace(text, self.find_reverse(text), values)

    def term_casings(self, text: str) -> dict[int, set[str]]:
        """Distinct spellings of each rule's term in ``text`` (forward matches,
        honouring ``except``), by 0-based rule index."""
        out: dict[int, set[str]] = {}
        for m in self.find(text):
            out.setdefault(m.rule, set()).add(text[m.start:m.end])
        return out

    def reverse_path(self, rel: str) -> str:
        return "/".join(self.reverse_text(part) for part in rel.split("/"))

    # -- checks -----------------------------------------------------------

    def protected_leftovers(self, text: str, skip: frozenset[str] | set[str] = frozenset()) -> list[tuple[int, int]]:
        """``(line_no, rule_no)`` for placeholder- or pseudonym-shaped text that
        contains a term. Such spans are never mapped, so a literal like
        ``${AI_SAFE_SECRET_<TERM>_KEY}`` would carry the term into the workspace.
        Compared case-folded, ignoring non-alphanumerics, as a plain substring
        (the placeholder-name safety net rule). The fixed ``${AI_SAFE_<KIND>_``
        prefix is not compared; spans in ``skip`` (tokens ai-safe generated
        itself, already checked) are ignored."""
        out: list[tuple[int, int]] = []
        newlines: list[int] | None = None
        for s, e in sorted(_protected_spans(text)):
            span = text[s:e]
            if span in skip:
                continue
            folded = _fold(_PLACEHOLDER_HEAD_RE.sub("", span))
            for i, needle in enumerate(self._needles):
                if needle and needle in folded:
                    if newlines is None:
                        newlines = _newlines(text)
                    out.append((_line_no(newlines, s), i + 1))
        return out

    def leftovers(self, text: str) -> list[tuple[int, int]]:
        """``(line_no, rule_no)`` (both 1-based) for every forward match."""
        matches = self.find(text)
        if not matches:
            return []
        newlines = _newlines(text)
        return [(_line_no(newlines, m.start), m.rule + 1) for m in matches]

    def split_line_warnings(self, text: str) -> list[tuple[int, int]]:
        """``(line_no, rule_no)`` for multi-word terms split across lines."""
        if not self._split:
            return []
        cands = [
            c for c in self._candidates(text, self._split)
            if not _LINE_BREAKS.isdisjoint(text[c.start:c.end])
        ]
        matches = self._resolve(text, cands, True)
        if not matches:
            return []
        newlines = _newlines(text)
        return [(_line_no(newlines, m.start), m.rule + 1) for m in matches]


# ---------------------------------------------------------------------------
# Session state: the path map
# ---------------------------------------------------------------------------

TERM_MAP_FILE = "term-map.json"


@dataclass
class TermMap:
    """Rules plus the original <-> workspace path maps of one session.

    ``paths`` and ``dirs`` hold only entries whose workspace form differs.
    Stored in the session state directory (never in the workspace): it holds
    the terms.
    """

    rules: list[TermRule]
    paths: dict[str, str] = field(default_factory=dict)
    dirs: dict[str, str] = field(default_factory=dict)

    @cached_property
    def mapper(self) -> TermMapper:
        return TermMapper(self.rules)

    @cached_property
    def _ws_to_orig(self) -> dict[str, str]:
        return {v: k for k, v in self.paths.items()}

    @cached_property
    def _ws_dirs(self) -> dict[str, str]:
        return {v: k for k, v in self.dirs.items()}

    @staticmethod
    def _via_dirs(path: str, dirs: dict[str, str]) -> tuple[str, str] | None:
        """``(mapped dir, rest)`` for the longest ``dirs`` key prefixing ``path``."""
        best = None
        for src in dirs:
            if path.startswith(src + "/") and (best is None or len(src) > len(best)):
                best = src
        if best is None:
            return None
        return dirs[best], path[len(best) + 1:]

    def to_original(self, ws_path: str) -> str:
        if ws_path in self._ws_to_orig:
            return self._ws_to_orig[ws_path]
        hit = self._via_dirs(ws_path, self._ws_dirs)
        if hit is not None:
            return f"{hit[0]}/{self.mapper.reverse_path(hit[1])}"
        return self.mapper.reverse_path(ws_path)

    def to_workspace(self, orig_path: str) -> str:
        if orig_path in self.paths:
            return self.paths[orig_path]
        hit = self._via_dirs(orig_path, self.dirs)
        if hit is not None:
            return f"{hit[0]}/{self.mapper.apply_path(hit[1])}"
        return self.mapper.apply_path(orig_path)


def save_term_map(state_dir: Path, tm: TermMap) -> None:
    doc = {
        "version": 1,
        "rules": [r.model_dump(by_alias=True) for r in tm.rules],
        "paths": dict(sorted(tm.paths.items())),
        "dirs": dict(sorted(tm.dirs.items())),
    }
    write_private_file(Path(state_dir) / TERM_MAP_FILE, json.dumps(doc, indent=2, ensure_ascii=False))


def load_term_map(state_dir: Path) -> TermMap | None:
    """The session's term map, or ``None`` when term mapping was off for it."""
    path = Path(state_dir) / TERM_MAP_FILE
    if not path.exists() and not path.is_symlink():
        return None
    if path.is_symlink() or not path.is_file():
        raise SecurityError(f"{TERM_MAP_FILE} must be a regular file")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
        rules = TermsFile.model_validate({"terms": doc["rules"]}).terms
        paths, dirs = doc["paths"], doc["dirs"]
        if doc.get("version") != 1 or not all(
                isinstance(m, dict) and all(isinstance(k, str) and isinstance(v, str) for k, v in m.items())
                for m in (paths, dirs)):
            raise ValueError
    except (OSError, UnicodeDecodeError, ValueError, KeyError, TypeError, ValidationError):
        raise SecurityError(f"{TERM_MAP_FILE} is unreadable or invalid (fail closed)") from None
    return TermMap(rules, paths, dirs)


# ---------------------------------------------------------------------------
# Preflight: refuse to start when mapping could not be undone
# ---------------------------------------------------------------------------


def _first_rule(mapper: TermMapper, path: str) -> int:
    """1-based number of the first rule that changes ``path``."""
    for part in path.split("/"):
        matches = mapper.find(part)
        if matches:
            return matches[0].rule + 1
    return 0


def _parents(rel: str) -> list[str]:
    parts = rel.split("/")[:-1]
    return ["/".join(parts[: i + 1]) for i in range(len(parts))]


def _link_target(path: Path) -> str | None:
    try:
        return os.readlink(path) if path.is_symlink() else None
    except OSError:
        return None


def _read_text(path: Path, max_bytes: int | None) -> str | None:
    """Text of a regular file, or ``None`` (symlink, special, too large, binary)."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or (max_bytes is not None and st.st_size > max_bytes):
        return None
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if is_binary(data):
        return None
    return data.decode("utf-8")


def preflight(root: Path, files: list[str], mapper: TermMapper, *,
              max_bytes: int | None = None) -> tuple[TermMap, list[str]]:
    """Build the path maps for ``files`` (repository-relative) and list the
    reasons mapping could not be reversed exactly. Messages show workspace
    paths and rule numbers only, never a term."""
    errors: list[str] = []
    paths: dict[str, str] = {}
    dirs: dict[str, str] = {}
    ws_of: dict[str, str] = {}
    for rel in files:
        ws = mapper.apply_path(rel)
        ws_of[rel] = ws
        if ws != rel:
            paths[rel] = ws
        for d in _parents(rel):
            wd = mapper.apply_path(d)
            if wd != d:
                dirs[d] = wd

    # A replacement that already exists would be turned into the term on integration.
    for rel in files:
        ws = ws_of[rel]
        for rule in sorted({m.rule + 1 for m in mapper.find_reverse(rel)}):
            errors.append(f"{ws}: replacement of rule #{rule} already exists in the project (path)")
        bad = mapper.irreversible_path_rule(rel)
        if bad is not None:
            errors.append(f"{ws}: mapping of rule #{bad} is not reversible here - fail closed (path)")
        target = _link_target(Path(root) / rel)
        if target is not None:
            bad = mapper.irreversible_path_rule(target)
            if bad is not None:
                errors.append(f"{ws}: mapping of rule #{bad} is not reversible here - fail closed (symlink target)")
            for rule in sorted({m.rule + 1 for m in mapper.find_reverse(target)}):
                errors.append(f"{ws}: replacement of rule #{rule} already exists in the project (symlink target)")
        text = _read_text(Path(root) / rel, max_bytes)
        if text is None:
            continue
        hits = mapper.find_reverse(text)
        if hits:
            newlines = _newlines(text)
            for line, rule in sorted({(_line_no(newlines, m.start), m.rule + 1) for m in hits}):
                errors.append(f"{ws}:{line}: replacement of rule #{rule} already exists in the project")

    # Two originals sharing one workspace path (compared case-insensitively:
    # macOS and Windows file systems would merge them).
    def collisions(originals: list[str], ws_form: dict[str, str]) -> None:
        groups: dict[str, list[str]] = {}
        for orig in originals:
            groups.setdefault(ws_form[orig].casefold(), []).append(orig)
        for members in groups.values():
            mapped = [o for o in members if ws_form[o] != o]
            if len(members) > 1 and mapped:
                o = sorted(mapped)[0]
                errors.append(f"path collision for rule #{_first_rule(mapper, o)}: {ws_form[o]}")

    all_dirs = sorted({d for rel in files for d in _parents(rel)})
    dir_ws = {d: dirs.get(d, d) for d in all_dirs}
    collisions(list(files), ws_of)
    collisions(all_dirs, dir_ws)
    # A file and a directory sharing one workspace path.
    dir_keys = {w.casefold(): d for d, w in dir_ws.items()}
    for rel in files:
        d = dir_keys.get(ws_of[rel].casefold())
        if d is not None and (ws_of[rel] != rel or dir_ws[d] != d):
            o = rel if ws_of[rel] != rel else d
            errors.append(f"path collision for rule #{_first_rule(mapper, o)}: {ws_of[rel]}")
    return TermMap(list(mapper.rules), paths, dirs), errors
