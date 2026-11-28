"""Term mapping (EXPERIMENTAL): rules file model and loader.

The rules file ``ai-safe.terms.yaml`` lists project or company names
(*terms*) and the neutral names (*replacements*) the AI workspace should use
instead. The file itself is a mandatory exclusion and is never copied.

Terms are the very thing this feature hides, so no message, error or log
built here ever contains a term. Rules are referred to as ``rule #N``
(1-based). Replacements are not printed either, since an invalid replacement
may itself contain a term.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import ConfigDict, Field, ValidationError, model_validator

from ai_safe.config import ConfigError, _Strict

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
