"""Ordinary words detected as credentials must not make verification impossible, and the
exemptions that allow this must not hide a real value."""

import base64
import itertools

import pytest

from ai_safe.credential_map import CredentialMap
from ai_safe.detectors import BuiltinDetector
from ai_safe.redaction import is_whole_word
from ai_safe.verifier import candidate_tokens, verify_workspace
from ai_safe.verify_checks import adjacency_issues
from ai_safe.workspace import (
    AGENT_RULES_FILE, AGENTS_FILE, CLAUDE_SETTINGS, HISTORY_SUMMARY_FILE, MARKER_FILE, PLACEHOLDERS_FILE, SKILL_NAMES,
    without_own_text,
)
from conftest import builtin_config, git, prepare

WORD = "Function"  # low entropy
LIB = {"lib/Lib.php": "<?php\nclass Lib { const TOKEN_TYPE_FUNCTION = 'Function'; }\n"}
SKILLS = [f".claude/skills/{n}/SKILL.md" for n in SKILL_NAMES]


def blocking(report):
    return [(i.code, i.path) for i in report.issues if i.severity.blocking]


def reverify(p):
    return verify_workspace(p.ws, p.cfg, p.scanner, original_repo=p.repo,
                            fingerprints=CredentialMap.load(p.session.state_path).fingerprints())


def basic_values(text):
    return [m.secret for m in BuiltinDetector().scan_text(text, "a.txt") if m.rule_id == "basic-auth-header"]


# -- redaction and verifier agree on word boundaries --------------------------


def test_redaction_covers_every_low_entropy_occurrence_the_verifier_reports():
    parts = ["", " ", ".", "...", ":", "=", "==", "/", "//", "-", "_", '"', "'", "<", "(", ")", ",", "x", "@", "~", "+"]
    sides = ["".join(c) for c in itertools.product(parts, repeat=2)]
    kept = [pre + WORD + post for pre, post in itertools.product(sides, sides)
            if WORD in candidate_tokens(pre + WORD + post)
            and not is_whole_word(pre + WORD + post, len(pre), len(pre) + len(WORD))]
    assert not kept, kept[:10]


@pytest.mark.parametrize("line, expected", [
    ("Registers a Function.", "Registers a {}."),
    ("Registers a Function...", "Registers a {}..."),
    ('<x Function="a">', '<x {}="a">'),
    (".Function { color: red }", ".{} {{ color: red }}"),
    ("Function: name", "{}: name"),
    ("addFunction() Twig_SimpleFunction Function.php my-Function", "addFunction() Twig_SimpleFunction Function.php my-Function"),
])
def test_low_entropy_word_next_to_punctuation(make_repo, line, expected):
    p = prepare(make_repo({**LIB, "vendor/doc.txt": line + "\n"}))
    assert p.verification.passed, blocking(p.verification)
    [entry] = [e for e in p.result.registry.entries() if e.secret == WORD]
    assert (p.ws / "vendor/doc.txt").read_text() == expected.format(entry.token) + "\n"


def test_dots_next_to_a_placeholder_are_not_a_fragment():
    token = "${AI_SAFE_SECRET_X}"
    assert not adjacency_issues(f"a {token}... and ...{token}")
    assert adjacency_issues(f"a {token}.abc") and adjacency_issues(f"abc.{token}")


# -- ai-safe's own text -------------------------------------------------------


# Each word occurs in ai-safe's own text in the named file.
@pytest.mark.parametrize("word, path", [
    ("implementation", ".claude/skills/ai-safe-review/SKILL.md"),
    ("documentation", AGENTS_FILE),
    ("documentation", AGENT_RULES_FILE),
    ("environment", PLACEHOLDERS_FILE),
    ("requirement", PLACEHOLDERS_FILE),
    ("intentionally", CLAUDE_SETTINGS),
    ("placeholders", MARKER_FILE),
    ("original", HISTORY_SUMMARY_FILE),
])
def test_word_in_own_text_does_not_block(make_repo, word, path):
    p = prepare(make_repo({"app.py": f"API_TOKEN = '{word}'\n"}), builtin_config(sanitization__history_summary=True))
    assert word in {e.secret for e in p.result.registry.entries()}
    assert word in candidate_tokens((p.ws / path).read_text())
    assert p.verification.passed, blocking(p.verification)


@pytest.mark.parametrize("path", [*SKILLS, AGENTS_FILE, AGENT_RULES_FILE, PLACEHOLDERS_FILE, CLAUDE_SETTINGS, MARKER_FILE,
                                  HISTORY_SUMMARY_FILE])
def test_known_value_added_to_a_generated_file_is_detected(make_repo, fake, path):
    value = fake._s(24)
    p = prepare(make_repo({"app.py": f"API_TOKEN = '{value}'\n"}), builtin_config(sanitization__history_summary=True))
    assert p.verification.passed, blocking(p.verification)
    f = p.ws / path
    f.write_text(f.read_text() + f"\nnote {value} here\n")
    assert ("known-secret", path) in blocking(reverify(p))


def test_only_an_unmodified_copy_at_its_own_path_is_exempt(make_repo):
    p = prepare(make_repo())
    for path in (*SKILLS, AGENT_RULES_FILE):
        text = (p.ws / path).read_text()
        assert without_own_text(path, text) == ""
        assert without_own_text(path, text + "x") == text + "x"
        assert without_own_text("docs/copy.md", text) == text
    agents = (p.ws / AGENTS_FILE).read_text()
    assert without_own_text(AGENTS_FILE, agents + "team rules\n") == "team rules\n"
    edited = agents.replace("documentation", "Documentation")
    assert without_own_text(AGENTS_FILE, edited) == edited


# -- detector -----------------------------------------------------------------


@pytest.mark.parametrize("words", ["implementation", "documentation", "Documentation", "authentication/authorization"])
def test_words_after_basic_are_not_a_credential(words):
    assert basic_values(f"- Basic {words} for users\n") == []


def test_basic_auth_values_are_still_detected(fake):
    for n in range(4, 24):
        value = base64.b64encode(f"user:{fake._s(n)}".encode()).decode()
        assert basic_values(f"Authorization: Basic {value}\n") == [value]


def test_word_shaped_basic_auth_value_is_still_detected():
    # Encodes to lowercase letters only, like a word, but decodes to "name:password" text.
    value = base64.b64encode(b'j:!n($rW%vg]').decode()
    assert value.isalpha() and value.islower()
    assert basic_values(f"Authorization: Basic {value}\n") == [value]


# -- the reported repository --------------------------------------------------


def test_vendored_library_with_ordinary_words(make_repo):
    repo = make_repo({
        **LIB,
        "lib/example.php": "<?php\n$sec->setPassword('MyLibrary');\n",
        "lib/changelog.txt": "- Feature:  Basic implementation for v1 reader/writer\n",
        "app/AppLib.php": "<?php\nclass AppLib extends MyLibrary { function f() { return new MyLibrary(); } }\n",
        "app/system.php": "<?php\n// This is the base implementation class\n",
        "vendor/VLib.php": "<?php\n/**\n * Registers a Function.\n */\nfunction addFunction($name) {}\n",
    })
    assert prepare(repo).verification.passed
    git(repo, "rm", "-rq", "lib")
    git(repo, "commit", "-qm", "remove")
    assert prepare(repo).verification.passed  # the words are now known from Git history only


def test_workspace_tells_the_agent_that_a_placeholder_may_be_an_ordinary_word(make_repo):
    p = prepare(make_repo(LIB))
    for path in (AGENTS_FILE, AGENT_RULES_FILE, ".claude/skills/ai-safe/SKILL.md"):
        text = " ".join((p.ws / path).read_text().replace("*", "").split())
        assert "may stand for an ordinary word" in text and 'not "fix" it' in text, path
    assert p.verification.passed, blocking(p.verification)
