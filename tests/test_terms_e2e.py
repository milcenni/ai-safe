"""Term mapping (experimental): sanitizer end to end.

All terms are synthetic product names (Zorblax). Credentials are generated
at runtime by ``conftest.Fake``.
"""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from conftest import builtin_config, git, prepare, tree_snapshot, write

from ai_safe.cli import app
from ai_safe.integration import integrate
from ai_safe.review import review_session
from ai_safe.models import Category, Severity
from ai_safe.redaction import PlaceholderRegistry
from ai_safe.security import SecurityError
from ai_safe.terms import (
    TERM_MAP_FILE,
    TermMap,
    TermMapper,
    TermRule,
    load_term_map,
    preflight,
    save_term_map,
)
from ai_safe.verifier import session_terms, verify_workspace

TERMS = "terms:\n  - term: Zorblax\n    replacement: ProductX\n"


def terms_cfg():
    cfg = builtin_config()
    cfg.sanitization.terms.enabled = True
    return cfg


def rules() -> list[TermRule]:
    return [TermRule(term="Zorblax", replacement="ProductX")]


# -- brief ---------------------------------------------------------------------


def test_disabled_ignores_terms_file_but_never_copies_it(make_repo):
    repo = make_repo({"a.php": "<?php // Zorblax\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo)
    assert (p.ws / "a.php").read_text() == "<?php // Zorblax\n"
    assert not (p.ws / "ai-safe.terms.yaml").exists()
    assert load_term_map(p.session.state_path) is None


def test_contents_and_paths_mapped(make_repo):
    repo = make_repo({"app/Zorblax/ZorblaxController.php": "<?php\nnamespace App\\Zorblax;\nclass ZorblaxController {}\n",
                      "composer.json": '{"autoload":{"psr-4":{"App\\\\Zorblax\\\\":"app/Zorblax/"}}}\n',
                      "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    assert p.verification.passed
    f = p.ws / "app/ProductX/ProductXController.php"
    assert "namespace App\\ProductX;" in f.read_text()
    assert "Zorblax" not in "".join(tree_snapshot(p.ws).keys())
    assert all(b"zorblax" not in v.lower() for v in tree_snapshot(p.ws).values())


def test_credential_and_term_same_line(make_repo, fake):
    pw = fake.password()
    repo = make_repo({".env.example": "", "config.php": f"<?php $ZORBLAX_DB_PASSWORD = '{pw}';\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    text = (p.ws / "config.php").read_text()
    assert pw not in text and "ZORBLAX" not in text.upper()
    assert "${AI_SAFE_SECRET_PRODUCT_X_DB_PASSWORD}" in text


def test_replacement_already_present_fails(make_repo):
    repo = make_repo({"a.txt": "ProductX already here\n", "ai-safe.terms.yaml": TERMS})
    with pytest.raises(SecurityError, match="rule #1"):
        prepare(repo, terms_cfg())


def test_path_collision_fails(make_repo):
    repo = make_repo({"Zorblax/a.txt": "x\n", "ProductX/b.txt": "y\n", "ai-safe.terms.yaml": TERMS})
    with pytest.raises(SecurityError, match="collision"):
        prepare(repo, terms_cfg())


def test_missing_terms_file_fails_closed(make_repo):
    with pytest.raises(SecurityError):
        prepare(make_repo({"a.txt": "x\n"}), terms_cfg())


def test_history_summary_and_placeholders_doc_mapped(make_repo, fake):
    repo = make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS})
    write(repo, {"app/Zorblax/x.php": f"<?php $ZORBLAX_DB_PASSWORD = '{fake.password()}';\n"})
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "fix Zorblax report")
    cfg = terms_cfg()
    cfg.sanitization.history_summary = True
    p = prepare(repo, cfg)
    hist = (p.ws / "AI_SAFE_HISTORY.md").read_text()
    assert "fix ProductX report" in hist
    assert "app/ProductX/x.php" in hist
    assert "zorblax" not in hist.lower()
    doc = (p.ws / "AI_SAFE_PLACEHOLDERS.md").read_text()
    assert "PRODUCT_X_DB_PASSWORD" in doc
    assert "zorblax" not in doc.lower()


def test_term_map_saved_in_state(make_repo):
    repo = make_repo({"app/Zorblax/X.php": "<?php\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    tm = load_term_map(p.session.state_path)
    assert tm is not None
    assert tm.paths == {"app/Zorblax/X.php": "app/ProductX/X.php"}
    assert tm.dirs["app/Zorblax"] == "app/ProductX"
    assert [r.term for r in tm.rules] == ["Zorblax"]
    assert (p.session.state_path / TERM_MAP_FILE).stat().st_mode & 0o077 == 0


# -- manifest, warnings, exclusions -------------------------------------------


def test_manifest_records_workspace_path(make_repo):
    repo = make_repo({"Zorblax.txt": "x\n", "plain.txt": "y\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    files = {f["path"]: f for f in json.loads(p.session.manifest_path.read_text())["files"]}
    assert files["Zorblax.txt"]["ws_path"] == "ProductX.txt"
    assert files["plain.txt"].get("ws_path") is None
    assert (p.ws / "ProductX.txt").read_text() == "x\n"


def test_disabled_manifest_has_no_ws_path_and_no_term_map(make_repo):
    repo = make_repo({"Zorblax.txt": "x\n"})
    p = prepare(repo)
    files = json.loads(p.session.manifest_path.read_text())["files"]
    assert all("ws_path" not in f for f in files)
    assert not (p.session.state_path / TERM_MAP_FILE).exists()
    assert (p.ws / "Zorblax.txt").exists()


def test_split_line_warning_names_rule_not_term(make_repo):
    terms = "terms:\n  - term: Quintor Labs\n    replacement: Acme\n"
    repo = make_repo({"Quintor Labs.txt": "a Quintor\nLabs b\nQuintor Labs c\n", "ai-safe.terms.yaml": terms})
    p = prepare(repo, terms_cfg())
    assert (p.ws / "Acme.txt").read_text() == "a Quintor\nLabs b\nAcme c\n"
    assert "Acme.txt:1: rule #1 spans lines - not mapped" in p.result.warnings
    assert all("quintor" not in w.lower() for w in p.result.warnings)


def test_binary_with_term_excluded(make_repo):
    repo = make_repo({"ai-safe.terms.yaml": TERMS})
    (repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00Zorblax\x00")
    (repo / "other.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00plain\x00")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "img")
    p = prepare(repo, terms_cfg())
    entry = next(e for e in p.result.entries if e.path == "logo.png")
    assert entry.action == "excluded" and entry.reason == "binary file contains a mapped term"
    assert not (p.ws / "logo.png").exists()
    assert (p.ws / "other.png").exists()


def test_binary_with_placeholder_shaped_term_excluded(make_repo):
    repo = make_repo({"ai-safe.terms.yaml": TERMS})
    (repo / "logo.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00${AI_SAFE_SECRET_ZORBLAX_KEY}\x00")
    (repo / "other.png").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00plain\x00")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "img")
    p = prepare(repo, terms_cfg())
    entry = next(e for e in p.result.entries if e.path == "logo.png")
    assert entry.action == "excluded" and not (p.ws / "logo.png").exists()
    assert (p.ws / "other.png").exists()
    assert p.verification.passed, [i.public() for i in p.verification.issues]


def test_final_sweep_removes_file_with_leftover_term(make_repo, monkeypatch):
    repo = make_repo({"a.txt": "Zorblax\n", "b.txt": "plain\n", "ai-safe.terms.yaml": TERMS})
    monkeypatch.setattr(TermMapper, "apply_text", lambda self, text: text)  # simulate a mapping miss
    monkeypatch.setattr(TermMapper, "apply_text_checked", lambda self, text: (text, None))
    p = prepare(repo, terms_cfg())
    entry = next(e for e in p.result.entries if e.path == "a.txt")
    assert entry.action == "excluded" and entry.reason == "mapped term still present - fail closed"
    assert not (p.ws / "a.txt").exists()
    assert (p.ws / "b.txt").exists()
    assert all("zorblax" not in w.lower() for w in p.result.warnings)


def test_final_sweep_runs_without_any_credentials(make_repo, monkeypatch):
    # The secret sweep returns early when nothing was registered; the term sweep must not.
    repo = make_repo({"Zorblax.txt": "Zorblax\n", "ai-safe.terms.yaml": TERMS})
    monkeypatch.setattr(TermMapper, "apply_text", lambda self, text: text)
    monkeypatch.setattr(TermMapper, "apply_text_checked", lambda self, text: (text, None))
    p = prepare(repo, terms_cfg())
    assert not any(p.ws.rglob("*.txt"))


def test_mapped_path_onto_reserved_path_excluded(make_repo):
    terms = "terms:\n  - term: Zorblax\n    replacement: AI_SAFE_PLACEHOLDERS\n"
    repo = make_repo({"Zorblax.md": "hello\n", "ai-safe.terms.yaml": terms})
    p = prepare(repo, terms_cfg())
    entry = next(e for e in p.result.entries if e.path == "Zorblax.md")
    assert entry.action == "excluded"
    assert "hello" not in (p.ws / "AI_SAFE_PLACEHOLDERS.md").read_text()


def test_invalid_terms_file_fails_closed_without_naming_terms(make_repo):
    bad = "terms:\n  - term: Zorblax\n    replacement: Zorblax2\n"
    with pytest.raises(SecurityError) as exc:
        prepare(make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": bad}), terms_cfg())
    assert "zorblax" not in str(exc.value).lower()



def test_team_settings_mapped_before_merge(make_repo):
    team = '{"model": "opus", "permissions": {"allow": ["Bash(make zorblax-test)"]}}'
    repo = make_repo({".claude/settings.json": team, "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    written = (p.ws / ".claude/settings.json").read_text()
    assert "Bash(make ProductX-test)" in written and "zorblax" not in written.lower()
    assert next(e for e in p.result.entries if e.path == ".claude/settings.json").action == "merged"


def test_team_settings_json_escaped_term_not_merged(make_repo):
    # Mapping runs on the raw JSON; the escaped term only appears after decoding.
    team = '{"model": "opus", "permissions": {"allow": ["Bash(make Zorbl\\u0061x)"]}}'
    repo = make_repo({".claude/settings.json": team, "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    written = (p.ws / ".claude/settings.json").read_text()
    assert "zorblax" not in written.lower() and "opus" not in written
    entry = next(e for e in p.result.entries if e.path == ".claude/settings.json")
    assert entry.action == "excluded" and entry.reason.startswith("mapped term")

# -- preflight -------------------------------------------------------------------


def test_preflight_file_collision_from_case_insensitive_rule(tmp_path):
    write(tmp_path, {"Zorblax.txt": "a\n", "zorblax.txt": "b\n"})
    _, errors = preflight(tmp_path, ["Zorblax.txt", "zorblax.txt"], TermMapper(rules()))
    assert errors == ["path collision for rule #1: ProductX.txt"]


def test_preflight_directory_collision(tmp_path):
    # ``productx`` holds no replacement (reverse matching is case-sensitive),
    # but the mapped directory would merge with it on case-insensitive file systems.
    write(tmp_path, {"Zorblax/a.txt": "a\n", "productx/b.txt": "b\n"})
    _, errors = preflight(tmp_path, ["Zorblax/a.txt", "productx/b.txt"], TermMapper(rules()))
    assert errors == ["path collision for rule #1: ProductX"]


def test_preflight_replacement_in_content_and_path(tmp_path):
    write(tmp_path, {"Zorblax/a.txt": "one\nhas ProductX\n", "ProductX.md": "x\n"})
    _, errors = preflight(tmp_path, ["Zorblax/a.txt", "ProductX.md"], TermMapper(rules()))
    assert "ProductX/a.txt:2: replacement of rule #1 already exists in the project" in errors
    assert any(e.startswith("ProductX.md: replacement of rule #1") for e in errors)
    assert all("zorblax" not in e.lower() for e in errors)


def test_preflight_builds_maps(tmp_path):
    write(tmp_path, {"app/Zorblax/Sub/X.php": "x\n", "app/y.php": "y\n"})
    tm, errors = preflight(tmp_path, ["app/Zorblax/Sub/X.php", "app/y.php"], TermMapper(rules()))
    assert errors == []
    assert tm.paths == {"app/Zorblax/Sub/X.php": "app/ProductX/Sub/X.php"}
    assert tm.dirs == {"app/Zorblax": "app/ProductX", "app/Zorblax/Sub": "app/ProductX/Sub"}


# -- TermMap -----------------------------------------------------------------------


def test_term_map_round_trip_and_lookup(tmp_path):
    tm = TermMap(rules(), {"app/zorblax.php": "app/ProductX.php"}, {"src/zorblax": "src/ProductX"})
    save_term_map(tmp_path, tm)
    loaded = load_term_map(tmp_path)
    assert loaded is not None and loaded.paths == tm.paths and loaded.dirs == tm.dirs
    assert loaded.rules == tm.rules
    # an exact path hit wins (keeps the original casing)
    assert loaded.to_original("app/ProductX.php") == "app/zorblax.php"
    # longest directory prefix, then reverse mapping of the rest
    assert loaded.to_original("src/ProductX/New/ProductXTest.php") == "src/zorblax/New/ZorblaxTest.php"
    assert loaded.to_original("other/ProductX.txt") == "other/Zorblax.txt"
    assert loaded.to_workspace("app/zorblax.php") == "app/ProductX.php"
    assert loaded.to_workspace("src/zorblax/a.txt") == "src/ProductX/a.txt"
    assert loaded.to_workspace("plain.txt") == "plain.txt"


def test_load_term_map_absent_is_none(tmp_path):
    assert load_term_map(tmp_path) is None


# -- placeholder name safety net (ruling 4) ------------------------------------------


def test_registry_renames_names_containing_a_term():
    mapper = TermMapper(rules())
    reg = PlaceholderRegistry(b"s" * 16, key_transform=mapper.apply_key)
    e = reg.register("Pw-abcdefghijklmn", Category.PASSWORD, "MYZORBLAX_PASSWORD")
    assert "ZORBLAX" in e.name  # the boundary matcher skips all-caps concatenations
    assert reg.rename_term_names(["Zorblax"]) == 1
    assert "zorblax" not in e.name.lower() and e.key is None
    assert reg.by_name[e.name] is e


def test_registry_drops_aliases_containing_a_term():
    reg = PlaceholderRegistry(b"s" * 16)
    e = reg.register("Pw-abcdefghijklmn", Category.PASSWORD, "DB_PASSWORD")
    e.also_used_as = ["DB_PASSWORD", "MYZORBLAX_PASSWORD"]
    reg.rename_term_names(["Zorblax"])
    assert e.also_used_as == ["DB_PASSWORD"]


def test_registry_term_safety_net_applies_to_late_registrations():
    reg = PlaceholderRegistry(b"s" * 16)
    reg.rename_term_names(["Zorblax"])
    e = reg.register_late("Pw-abcdefghijklmn", Category.PASSWORD, "MYZORBLAX_PASSWORD")
    assert "zorblax" not in e.name.lower() and e.key is None


def test_placeholder_name_never_contains_term(make_repo, fake):
    pw = fake.password()
    repo = make_repo({"config.php": f"<?php $MYZORBLAX_PASSWORD = '{pw}';\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    names = [e.name for e in p.result.registry.entries()]
    assert names and all("zorblax" not in n.lower() for n in names)
    assert pw not in (p.ws / "config.php").read_text()
    assert "zorblax" not in (p.ws / "AI_SAFE_PLACEHOLDERS.md").read_text().lower()


# -- CLI (ruling 5 and the experimental notice) -------------------------------------


def _cli_repo(make_repo, extra: dict[str, str] | None = None):
    files = {"a.txt": "x\n", "ai-safe.terms.yaml": TERMS,
             "ai-safe.yaml": "version: 1\nscanner:\n  engine: builtin\nsanitization:\n  terms:\n    enabled: true\n"}
    files.update(extra or {})
    repo = make_repo(files)
    git(repo, "commit", "-q", "--allow-empty", "-m", "fix Zorblax report")
    return repo


def test_cli_history_summary_maps_terms(make_repo):
    repo = _cli_repo(make_repo)
    res = CliRunner().invoke(app, ["history-summary", str(repo)])
    assert res.exit_code == 0, res.output
    assert "fix ProductX report" in res.output
    assert "zorblax" not in res.output.lower()


def test_cli_start_prints_experimental_notice(make_repo):
    repo = _cli_repo(make_repo)
    res = CliRunner().invoke(app, ["start", str(repo)])
    assert res.exit_code == 0, res.output
    assert 'term mapping is EXPERIMENTAL - see README "Term mapping"' in res.output
    assert "zorblax" not in res.output.lower()


# -- review fixes ------------------------------------------------------------------


def test_symlink_target_holding_replacement_fails(make_repo):
    import os

    repo = make_repo({"Zorblax/a.txt": "x\n", "ai-safe.terms.yaml": TERMS})
    os.symlink("ProductX/a.txt", repo / "link")
    with pytest.raises(SecurityError, match=r"link: replacement of rule #1 already exists in the project \(symlink target\)"):
        prepare(repo, terms_cfg())


def test_internal_symlink_target_mapped(make_repo):
    import os

    repo = make_repo({"Zorblax/a.txt": "x\n", "ai-safe.terms.yaml": TERMS})
    os.symlink("Zorblax/a.txt", repo / "link")
    cfg = terms_cfg()
    cfg.security.reject_symlinks = False
    p = prepare(repo, cfg)
    assert os.readlink(p.ws / "link") == "ProductX/a.txt"
    assert (p.ws / "link").read_text() == "x\n"


def test_placeholder_shaped_literal_with_term_excluded(make_repo):
    repo = make_repo({"a.txt": "key = ${AI_SAFE_SECRET_ZORBLAX_KEY}\n", "b.txt": "plain\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    entry = next(e for e in p.result.entries if e.path == "a.txt")
    assert entry.action == "excluded" and entry.reason == "mapped term still present - fail closed"
    assert not (p.ws / "a.txt").exists() and (p.ws / "b.txt").exists()


def test_protected_leftovers_skips_known_tokens_and_fixed_prefix():
    m = TermMapper([TermRule(term="Secret Labs", replacement="Acme")])
    text = "${AI_SAFE_SECRET_PASSWORD_ABC123}\n${AI_SAFE_SECRET_MY_SECRETLABS_KEY}\n"
    assert m.protected_leftovers(text) == [(2, 1)]
    assert m.protected_leftovers(text, skip={"${AI_SAFE_SECRET_MY_SECRETLABS_KEY}"}) == []


def test_term_fallback_name_never_contains_term():
    # The term hides inside the key and inside the category word PASSWORD:
    # the <CATEGORY>_<fp> fallback is unsafe too, so the fingerprint-only name is used.
    m = TermMapper([TermRule(term="Pass", replacement="Gate")])
    reg = PlaceholderRegistry(b"s" * 16, key_transform=m.apply_key)
    e = reg.register("Pw-abcdefghijklmn", Category.PASSWORD, "DB_PASSWORD")
    assert reg.rename_term_names(["Pass"]) == 1
    assert "pass" not in e.name.lower() and e.key is None


def test_term_in_fingerprint_fails_closed():
    from ai_safe.redaction import RedactionError

    reg = PlaceholderRegistry(b"s" * 16)
    e = reg.register("Pw-abcdefghijklmn", Category.PASSWORD, "MYCAFE_PASSWORD")
    e.fingerprint = "1cafe2" + "3" * 58  # every fallback name would show the term
    with pytest.raises(RedactionError):
        reg.rename_term_names(["Cafe"])


def test_preflight_file_vs_directory_collision(tmp_path):
    write(tmp_path, {"Zorblax": "a\n", "productx/b.txt": "b\n"})
    _, errors = preflight(tmp_path, ["Zorblax", "productx/b.txt"], TermMapper(rules()))
    assert errors == ["path collision for rule #1: ProductX"]


def test_load_term_map_rejects_symlink(tmp_path):
    import os

    real = tmp_path / "elsewhere"
    real.mkdir()
    save_term_map(real, TermMap(rules()))
    state = tmp_path / "state_dir"
    state.mkdir()
    os.symlink(real / TERM_MAP_FILE, state / TERM_MAP_FILE)
    with pytest.raises(SecurityError, match="regular file"):
        load_term_map(state)


@pytest.mark.parametrize("content", [
    "{not json",
    json.dumps({"version": 1, "rules": [{"term": "Zorblax", "replacement": "Zorblax2"}], "paths": {}, "dirs": {}}),
    json.dumps({"version": 1, "rules": [{"term": "Zorblax", "replacement": "ProductX"}], "paths": {"a": 1}, "dirs": {}}),
    json.dumps({"version": 2, "rules": [{"term": "Zorblax", "replacement": "ProductX"}], "paths": {}, "dirs": {}}),
    json.dumps({"version": 1, "paths": {}, "dirs": {}}),
])
def test_load_term_map_rejects_tampered_file(tmp_path, content):
    (tmp_path / TERM_MAP_FILE).write_text(content)
    with pytest.raises(SecurityError) as exc:
        load_term_map(tmp_path)
    assert "zorblax" not in str(exc.value).lower()


# -- verify (Task 5) -----------------------------------------------------------


def _term_issues(vr):
    return [i for i in vr.issues if i.code == "term-leftover"]


def test_verify_flags_leftover_term(make_repo):
    p = prepare(make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS}), terms_cfg())
    (p.ws / "b.txt").write_text("Zorblax\n")
    vr = verify_workspace(p.ws, p.cfg, p.scanner, terms=load_term_map(p.session.state_path))
    issue = next(i for i in vr.issues if i.code == "term-leftover")
    assert "zorblax" not in issue.message.lower() and not vr.passed
    assert issue.severity is Severity.CRITICAL
    assert (issue.path, issue.line, issue.message) == ("b.txt", 1, "rule #1 term present")


def test_verify_ignores_except_spans(make_repo):
    terms = TERMS + "    except:\n      - Zorblax-Legacy\n"
    p = prepare(make_repo({"a.txt": "uses Zorblax-Legacy api\n", "ai-safe.terms.yaml": terms}), terms_cfg())
    assert p.verification.passed
    assert (p.ws / "a.txt").read_text() == "uses Zorblax-Legacy api\n"
    vr = verify_workspace(p.ws, p.cfg, p.scanner, terms=load_term_map(p.session.state_path))
    assert vr.passed and not _term_issues(vr)


def test_verify_flags_term_in_path_component(make_repo):
    p = prepare(make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS}), terms_cfg())
    (p.ws / "src" / "ZorblaxApi").mkdir(parents=True)
    (p.ws / "src" / "ZorblaxApi" / "zorblax_client.txt").write_text("neutral\n")
    vr = verify_workspace(p.ws, p.cfg, p.scanner, terms=load_term_map(p.session.state_path))
    issues = _term_issues(vr)
    assert not vr.passed and len(issues) == 2
    assert all(i.severity is Severity.CRITICAL and i.message.startswith("rule #1 term present in path") for i in issues)
    # Displayed paths show replacements: no output carries the term.
    assert "zorblax" not in json.dumps(vr.public()).lower()


def test_verify_flags_term_in_symlink_target(make_repo):
    import os

    p = prepare(make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS}), terms_cfg())
    os.symlink("Zorblax.txt", p.ws / "link")
    vr = verify_workspace(p.ws, p.cfg, p.scanner, terms=load_term_map(p.session.state_path))
    assert [i.message for i in _term_issues(vr)] == ["rule #1 term present in symlink target"]


def test_verify_flags_term_in_placeholder_shaped_literal(make_repo):
    p = prepare(make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS}), terms_cfg())
    (p.ws / "b.txt").write_text("key = ${AI_SAFE_SECRET_ZORBLAX_KEY}\n")
    vr = verify_workspace(p.ws, p.cfg, p.scanner, terms=load_term_map(p.session.state_path))
    assert [(i.path, i.line, i.message) for i in _term_issues(vr)] == [("b.txt", 1, "rule #1 term present")]


def test_verify_skips_tokens_ai_safe_generated(make_repo):
    p = prepare(make_repo({"a.txt": "x\n"}), builtin_config())
    (p.ws / "b.txt").write_text("host = h-1cafe2\n")  # pseudonym-shaped; hex happens to spell the term
    tm = TermMap([TermRule(term="Cafe", replacement="Shop")])
    assert not verify_workspace(p.ws, p.cfg, p.scanner, terms=tm).passed
    assert verify_workspace(p.ws, p.cfg, p.scanner, terms=tm, own_tokens={"h-1cafe2"}).passed


def test_verify_without_terms_unchanged(make_repo):
    p = prepare(make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS}), terms_cfg())
    (p.ws / "Zorblax.txt").write_text("Zorblax\n")
    vr = verify_workspace(p.ws, p.cfg, p.scanner)
    assert vr.passed and not _term_issues(vr)


def test_session_terms_reads_state(make_repo, fake):
    pw = fake.password()
    p = prepare(make_repo({".env.example": "", "config.php": f"<?php $ZORBLAX_DB_PASSWORD = '{pw}';\n",
                           "ai-safe.terms.yaml": TERMS}), terms_cfg())
    tm, tokens = session_terms(p.session.state_path)
    assert [r.term for r in tm.rules] == ["Zorblax"]
    assert "${AI_SAFE_SECRET_PRODUCT_X_DB_PASSWORD}" in tokens
    off = prepare(make_repo({"a.txt": "x\n"}, name="off"))
    assert session_terms(off.session.state_path) == (None, frozenset())


def test_cli_verify_session_fails_on_leftover(make_repo, tmp_path, monkeypatch):
    p = prepare(make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS}), terms_cfg())
    (p.ws / "b.txt").write_text("Zorblax\n")
    cfg = tmp_path / "builtin.yaml"
    cfg.write_text("version: 1\nscanner:\n  engine: builtin\n")
    monkeypatch.chdir(p.repo)
    res = CliRunner().invoke(app, ["verify", "--session", p.session.id, "-c", str(cfg)])
    assert res.exit_code != 0
    assert "term-leftover" in res.output and "zorblax" not in res.output.lower()


def test_resync_verifies_staging_with_its_term_map(make_repo, monkeypatch):
    from ai_safe import resync as resync_mod

    p = prepare(make_repo({"Zorblax.txt": "Zorblax\n", "ai-safe.terms.yaml": TERMS}), terms_cfg())
    seen = {}
    real = resync_mod.verify_workspace

    def spy(ws, *args, **kwargs):
        seen.update(kwargs)
        return real(ws, *args, **kwargs)

    monkeypatch.setattr(resync_mod, "verify_workspace", spy)
    res = resync_mod.resync(p.session, p.cfg, p.store, p.scanner, p.salt, discard=False, passphrase=None)
    assert res.ok, res.reason
    assert [r.term for r in seen["terms"].rules] == ["Zorblax"]
    assert (p.ws / "ProductX.txt").read_text() == "ProductX\n"


# -- review and integration (Task 6) --------------------------------------------

APPROVE = lambda rr, patch: True  # noqa: E731


def _codes(rr, blocking_only: bool = False) -> set[str]:
    return {i.code for i in rr.issues if i.severity.blocking or not blocking_only}


def test_map_to_original_align_text_and_convert_new():
    from ai_safe.patch_manager import map_to_original

    orig = "a zorblax\nb\n"
    snap = "a ProductX\nb\n"
    ws = "a ProductX\nb ProductX\n"
    mapper = TermMapper(rules())
    res = map_to_original(snap, ws, orig, "f", align_text=mapper.apply_text(orig), convert_new=mapper.reverse_text)
    assert res.conflicts == [] and res.text == "a zorblax\nb Zorblax\n"
    assert res.credential_lines_original == set()


def test_map_to_original_line_count_mismatch_fails_closed():
    from ai_safe.patch_manager import map_to_original

    res = map_to_original("a\n", "b\n", "a\n", "f", align_text="a\n\n")
    assert res.text is None
    assert res.conflicts == [(1, "term mapping changed the line count - apply manually")]


def test_unchanged_lines_keep_original_casing(make_repo):
    repo = make_repo({"a.php": "<?php\n$zorblax = new ZorblaxClient();\n$x = 1;\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    f = p.ws / "a.php"
    f.write_text(f.read_text().replace("$x = 1;", "$x = 2;"))
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted
    assert (repo / "a.php").read_text() == "<?php\n$zorblax = new ZorblaxClient();\n$x = 2;\n"


def test_ai_written_line_uses_config_form(make_repo):
    # The original holds no casing of the term: the configured spelling is used.
    repo = make_repo({"a.php": "<?php\n$x = 1;\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    f = p.ws / "a.php"
    f.write_text(f.read_text() + "// see ProductX docs\n")
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    assert (repo / "a.php").read_text() == "<?php\n$x = 1;\n// see Zorblax docs\n"


def test_new_file_in_renamed_dir_uses_existing_original_dir(make_repo):
    repo = make_repo({"app/zorblax/A.php": "<?php\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "app/ProductX/Export.php").write_text("<?php // ProductX export\n")
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    assert (repo / "app/zorblax/Export.php").read_text() == "<?php // Zorblax export\n"
    assert not (repo / "app/ProductX").exists()


def test_modified_file_in_renamed_dir_written_to_original_path(make_repo):
    repo = make_repo({"app/zorblax/ZorblaxA.php": "<?php\n$a = 1;\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    f = p.ws / "app/ProductX/ProductXA.php"
    f.write_text("<?php\n$a = 2;\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed, [i.public() for i in rr.issues]
    assert [(c.path, c.ws_path, c.key) for c in rr.plan] == [
        ("app/zorblax/ZorblaxA.php", "app/ProductX/ProductXA.php", "app/ProductX/ProductXA.php")]
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    assert (repo / "app/zorblax/ZorblaxA.php").read_text() == "<?php\n$a = 2;\n"
    assert not (repo / "app/ProductX").exists()
    assert res.applied == ["app/ProductX/ProductXA.php"]
    # the integrated overlay is keyed by workspace path: a second review sees no change
    assert set(p.session.integrated_files) == {"app/ProductX/ProductXA.php"}
    again = review_session(p.session, p.cfg, p.scanner)
    assert again.changes == [] and again.passed


def test_deleting_renamed_file_deletes_original(make_repo):
    repo = make_repo({"app/zorblax/A.php": "<?php\n", "b.txt": "b\n", "ai-safe.terms.yaml": TERMS})
    cfg = terms_cfg()
    cfg.integration.allow_deletions = True
    p = prepare(repo, cfg)
    (p.ws / "app/ProductX/A.php").unlink()
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    assert not (repo / "app/zorblax/A.php").exists()
    assert res.deleted == ["app/ProductX/A.php"]
    assert p.session.integrated_files == {"app/ProductX/A.php": "deleted"}


def test_review_messages_never_contain_terms(make_repo):
    repo = make_repo({"app/zorblax/A.php": "<?php\n$a = 1;\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    f = p.ws / "app/ProductX/A.php"
    f.write_text(f.read_text() + "// Zorblax legacy\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed
    issue = next(i for i in rr.issues if i.code == "term-introduced")
    assert issue.severity is Severity.WARNING
    assert (issue.path, issue.line, issue.message) == ("app/ProductX/A.php", 3, "AI wrote the original text of rule #1")
    public = json.dumps(rr.public())
    assert "zorblax" not in public.lower()
    assert rr.public()["integratable"] == [{"path": "app/ProductX/A.php", "action": "write"}]


def test_term_introduced_only_on_added_lines(make_repo):
    # A term protected by ``except`` stays in the workspace; it is not the AI's doing.
    terms = TERMS + "    except:\n      - Zorblax-Legacy\n"
    p = prepare(make_repo({"a.txt": "uses Zorblax-Legacy\nx\n", "ai-safe.terms.yaml": terms}), terms_cfg())
    f = p.ws / "a.txt"
    f.write_text(f.read_text().replace("x\n", "y\n"))
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed and "term-introduced" not in _codes(rr)


def test_selective_integrate_by_workspace_path(make_repo):
    repo = make_repo({"app/zorblax/A.php": "<?php\n", "b.php": "<?php\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "app/ProductX/A.php").write_text("<?php // a\n")
    (p.ws / "b.php").write_text("<?php // b\n")
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo, only_paths=("app/ProductX/A.php",))
    assert not res.aborted, res.reason
    assert res.selected == ["app/ProductX/A.php"]
    assert res.left_in_workspace == ["b.php"]
    assert (repo / "app/zorblax/A.php").read_text() == "<?php // a\n"
    assert (repo / "b.php").read_text() == "<?php\n"


def test_selective_integrate_by_workspace_dir_and_glob(make_repo):
    repo = make_repo({"app/zorblax/A.php": "<?php\n", "b.php": "<?php\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "app/ProductX/A.php").write_text("<?php // a\n")
    (p.ws / "b.php").write_text("<?php // b\n")
    for pattern in ("app/ProductX", "app/Product*/*.php"):
        rr = review_session(p.session, p.cfg, p.scanner)
        from ai_safe.selection import match_only

        chosen, unmatched = match_only((pattern,), [c.path for c in rr.changes])
        assert unmatched == [] and chosen == {"app/ProductX/A.php"}
        rr.select(chosen)
        assert [c.key for c in rr.plan] == ["app/ProductX/A.php"]
    # the original form matches nothing
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo, only_paths=("app/zorblax",))
    assert res.aborted and res.usage_error


def _placeholder_line_conflict_codes(make_repo, fake, key: str, cfg, name: str) -> set[str]:
    pw = fake.password()
    repo = make_repo({".env.example": "", "config.php": f"<?php ${key}_DB_PASSWORD = '{pw}';\n$y = 1;\n",
                      "ai-safe.terms.yaml": TERMS}, name=name)
    p = prepare(repo, cfg)
    f = p.ws / "config.php"
    text = f.read_text()
    assert "${AI_SAFE_SECRET_" in text and pw not in text
    f.write_text(text.replace("';\n", "'; // edited\n", 1))
    rr = review_session(p.session, p.cfg, p.scanner)
    assert not rr.passed
    return _codes(rr, blocking_only=True)


def test_credential_placeholder_line_still_conflicts(make_repo, fake):
    with_terms = _placeholder_line_conflict_codes(make_repo, fake, "ZORBLAX", terms_cfg(), "on")
    today = _placeholder_line_conflict_codes(make_repo, fake, "APP", builtin_config(), "off")
    assert with_terms == today and with_terms & {"conflict", "placeholder-in-new-code"}


def test_edited_credential_line_blocks_without_leaking_terms(make_repo, fake):
    pw = fake.password()
    repo = make_repo({".env.example": "", "config.php": f"<?php $ZORBLAX_DB_PASSWORD = '{pw}';\n",
                      "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    f = p.ws / "config.php"
    f.write_text(f.read_text().replace("<?php ", "<?php  "))
    rr = review_session(p.session, p.cfg, p.scanner)
    assert not rr.passed and rr.plan == []
    assert "zorblax" not in json.dumps(rr.public()).lower()


def test_resync_keeps_term_map(make_repo):
    from ai_safe.resync import resync

    repo = make_repo({"app/zorblax/A.php": "<?php\n$a = 1;\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    before = load_term_map(p.session.state_path)
    (p.ws / "app/ProductX/A.php").write_text("<?php\n$a = 2;\n")
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    out = resync(p.session, p.cfg, p.store, p.scanner, p.salt, discard=False, passphrase=None)
    assert out.ok, out.reason
    after = load_term_map(p.session.state_path)
    assert after is not None and after.paths == before.paths and after.dirs == before.dirs
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed and rr.changes == []
    assert (p.ws / "app/ProductX/A.php").read_text() == "<?php\n$a = 2;\n"


def test_disabled_feature_review_unchanged(make_repo):
    repo = make_repo({"a.php": "<?php\n$zorblax = 1;\n"})
    p = prepare(repo)
    (p.ws / "a.php").write_text("<?php\n$zorblax = 2;\n// Zorblax\n")
    (p.ws / "Zorblax.php").write_text("<?php\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed
    assert sorted((c.path, c.ws_path, c.key) for c in rr.plan) == [
        ("Zorblax.php", None, "Zorblax.php"), ("a.php", None, "a.php")]
    assert "term-introduced" not in _codes(rr)


def test_new_file_in_original_ignored_dir_is_flagged(make_repo):
    # git check-ignore must see the ORIGINAL path, not the workspace one.
    repo = make_repo({".gitignore": "Zorblax_cache/\n", "a.txt": "x\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "ProductX_cache").mkdir()
    (p.ws / "ProductX_cache/x.txt").write_text("x\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    issue = next(i for i in rr.issues if i.code == "ignored-path")
    assert issue.path == "ProductX_cache/x.txt" and not rr.passed


def test_original_changed_reported_with_workspace_path(make_repo):
    repo = make_repo({"app/zorblax/A.php": "<?php\n$a = 1;\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (repo / "app/zorblax/A.php").write_text("<?php\n$a = 9;\n")
    (p.ws / "app/ProductX/A.php").write_text("<?php\n$a = 2;\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    issue = next(i for i in rr.issues if i.code == "original-changed")
    assert issue.path == "app/ProductX/A.php" and not rr.passed


def test_two_workspace_paths_onto_one_original_blocked(make_repo):
    # The AI writes the term into a path: both files would land on the same original path.
    repo = make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "ProductX.txt").write_text("one\n")
    (p.ws / "Zorblax.txt").write_text("two\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    assert not rr.passed and rr.plan == []
    assert {i.path for i in rr.issues if i.code == "path-collision"} == {"ProductX.txt", "Zorblax.txt"}
    assert any(i.code == "term-introduced" and i.path == "Zorblax.txt" for i in rr.issues)


def test_workspace_path_mapping_to_unsafe_original_blocked(make_repo):
    terms = "terms:\n  - term: .git\n    replacement: Gitdir\n"
    repo = make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": terms})
    p = prepare(repo, terms_cfg())
    (p.ws / "Gitdir").mkdir()
    (p.ws / "Gitdir/hooks.txt").write_text("x\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    assert not rr.passed and rr.plan == []
    issue = next(i for i in rr.issues if i.code == "unsafe-target")
    assert issue.path == "Gitdir/hooks.txt" and ".git" not in issue.message


def test_ai_line_with_host_placeholder_and_term_restored(make_repo):
    import re

    repo = make_repo({"app/Db.php": "<?php\n$zorblaxHost = 'db-prod-mysql-01.internal.corpqzx.net';\n$port = 1;\n",
                      "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    f = p.ws / "app/Db.php"
    text = f.read_text()
    ph = re.search(r"\$\{AI_SAFE_HOST_[A-Z0-9_]+\}", text).group(0)
    f.write_text(text.replace("$port = 1;", f"$port = 2;\n// ProductX talks to {ph}"))
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed, [i.public() for i in rr.issues if i.severity.blocking]
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    assert (repo / "app/Db.php").read_text() == (
        "<?php\n$zorblaxHost = 'db-prod-mysql-01.internal.corpqzx.net';\n$port = 2;\n"
        "// zorblax talks to db-prod-mysql-01.internal.corpqzx.net\n")  # the file's only casing


def test_term_restorer_reverses_before_infra_restore():
    from ai_safe.credential_map import InfraEntry
    from ai_safe.review import _term_restorer

    # A restored host that happens to contain the replacement must stay as it was.
    restore = [InfraEntry("${AI_SAFE_HOST_A}", "${AI_SAFE_HOST_A}", "ProductX.corp.net", "host")]
    ws_line = "ProductX at ${AI_SAFE_HOST_A}\n"
    convert = _term_restorer(ws_line, TermMapper(rules()), restore)
    assert convert("ProductX at ProductX.corp.net\n") == "Zorblax at ProductX.corp.net\n"
    assert _term_restorer(ws_line, TermMapper(rules()), [])("ProductX\n") == "Zorblax\n"


def test_picker_rows_and_dependency_warnings_use_workspace_paths(make_repo):
    from ai_safe.selection import build_rows, dependency_warnings

    repo = make_repo({"app/zorblax/A.php": "<?php\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "app/ProductX/A.php").write_text("<?php\nrequire __DIR__ . '/B.php';\n")
    (p.ws / "app/ProductX/B.php").write_text("<?php\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    rows = {r.label: r for r in build_rows(rr)}
    assert rows["app/ProductX/A.php"].selectable and rows["app/ProductX/B.php"].selectable
    rr.select({"app/ProductX/A.php"})
    warn = dependency_warnings(rr)
    assert [(i.path, i.message) for i in warn] == [
        ("app/ProductX/A.php", "references app/ProductX/B.php, which the AI added but is not selected - it stays in the workspace")]


def test_review_fails_closed_on_tampered_term_map(make_repo):
    p = prepare(make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS}), terms_cfg())
    (p.session.state_path / TERM_MAP_FILE).write_text("{not json")
    (p.ws / "a.txt").write_text("y\n")
    with pytest.raises(SecurityError):
        review_session(p.session, p.cfg, p.scanner)



# -- review fixes (Task 6) -------------------------------------------------------


@pytest.mark.parametrize("sep", ["\r", "\x0c"])
def test_term_introduced_line_numbers_follow_splitlines(make_repo, sep):
    p = prepare(make_repo({"a.txt": f"one{sep}two{sep}", "ai-safe.terms.yaml": TERMS}), terms_cfg())
    f = p.ws / "a.txt"
    f.write_bytes(f"one{sep}two{sep}Zorblax here{sep}".encode())
    rr = review_session(p.session, p.cfg, p.scanner)
    hits = [(i.path, i.line) for i in rr.issues if i.code == "term-introduced"]
    assert hits == [("a.txt", 3)]


def test_case_variant_paths_collide(make_repo):
    repo = make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "ProductX.txt").write_text("one\n")
    (p.ws / "zorblax.txt").write_text("two\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    assert not rr.passed and rr.plan == []
    assert {i.path for i in rr.issues if i.code == "path-collision"} == {"ProductX.txt", "zorblax.txt"}


def test_ignore_file_checks_use_original_name(make_repo):
    terms = "terms:\n  - term: .gitignore\n    replacement: Ignorelist\n"
    repo = make_repo({".gitignore": "*.log\nbuild/\n", "a.txt": "x\n", "ai-safe.terms.yaml": terms})
    p = prepare(repo, terms_cfg())
    f = p.ws / "Ignorelist"
    assert f.read_text() == "*.log\nbuild/\n"
    f.write_text("*.log\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    assert {i.code for i in rr.issues if i.path == "Ignorelist"} >= {"ignore-weakened", "sensitive-config"}
    assert not rr.passed


def test_ignore_file_deletion_uses_original_name(make_repo):
    terms = "terms:\n  - term: .gitignore\n    replacement: Ignorelist\n"
    cfg = terms_cfg()
    cfg.integration.allow_deletions = True
    p = prepare(make_repo({".gitignore": "*.log\n", "a.txt": "x\n", "ai-safe.terms.yaml": terms}), cfg)
    (p.ws / "Ignorelist").unlink()
    rr = review_session(p.session, p.cfg, p.scanner)
    assert any(i.code == "ignore-weakened" and i.path == "Ignorelist" for i in rr.issues) and not rr.passed


def test_sensitive_config_uses_original_name(make_repo):
    terms = "terms:\n  - term: Dockerfile\n    replacement: Buildspec\n"
    p = prepare(make_repo({"Dockerfile": "FROM scratch\n", "ai-safe.terms.yaml": terms}), terms_cfg())
    (p.ws / "Buildspec").write_text("FROM scratch\nRUN true\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    assert any(i.code == "sensitive-config" and i.path == "Buildspec" for i in rr.issues)


def test_reverse_uses_the_files_only_casing(make_repo):
    repo = make_repo({"a.php": "<?php\n$zorblax = 1;\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    f = p.ws / "a.php"
    assert f.read_text() == "<?php\n$ProductX = 1;\n"
    f.write_text("<?php\n$ProductX = 1;\n$ProductX = 2; // ProductX\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed and "term-case-ambiguous" not in _codes(rr)
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    assert (repo / "a.php").read_text() == "<?php\n$zorblax = 1;\n$zorblax = 2; // zorblax\n"


def test_reverse_with_mixed_casing_uses_config_and_warns(make_repo):
    repo = make_repo({"a.php": "<?php\n$zorblax = new Zorblax();\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    f = p.ws / "a.php"
    f.write_text(f.read_text() + "// ProductX one\n// ProductX two\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    warns = [i for i in rr.issues if i.code == "term-case-ambiguous"]
    assert [(i.severity, i.path, i.message) for i in warns] == [
        (Severity.WARNING, "a.php", "rule #1 restored with the configured spelling - check casing")]
    assert "zorblax" not in json.dumps(rr.public()).lower()
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    assert (repo / "a.php").read_text() == "<?php\n$zorblax = new Zorblax();\n// Zorblax one\n// Zorblax two\n"


def test_mixed_casing_without_reversed_line_does_not_warn(make_repo):
    p = prepare(make_repo({"a.php": "<?php\n$zorblax = new Zorblax();\n$x = 1;\n", "ai-safe.terms.yaml": TERMS}),
                terms_cfg())
    f = p.ws / "a.php"
    f.write_text(f.read_text().replace("$x = 1;", "$x = 2;"))
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed and "term-case-ambiguous" not in _codes(rr)


def test_new_file_keeps_configured_spelling_despite_casing_elsewhere(make_repo):
    repo = make_repo({"a.php": "<?php\n$zorblax = 1;\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "b.php").write_text("<?php // ProductX\n")
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    assert (repo / "b.php").read_text() == "<?php // Zorblax\n"


def test_reverse_text_casing_override_and_term_casings():
    m = TermMapper(rules())
    assert m.reverse_text("ProductX a") == "Zorblax a"
    assert m.reverse_text("ProductX a", casings={0: "zorblax"}) == "zorblax a"
    assert m.term_casings("$zorblax ZorblaxClient zorblax") == {0: {"zorblax", "Zorblax"}}
    terms = [TermRule(term="Zorblax", replacement="ProductX", **{"except": ["Zorblax-Legacy"]})]
    assert TermMapper(terms).term_casings("zorblax Zorblax-Legacy") == {0: {"zorblax"}}


def test_existing_unmapped_case_variants_do_not_collide(make_repo):
    # Two files that already exist side by side are not a collision.
    repo = make_repo({"README": "a\n", "readme": "b\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "README").write_text("a2\n")
    (p.ws / "readme").write_text("b2\n")
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed and "path-collision" not in _codes(rr)
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    assert (repo / "README").read_text() == "a2\n" and (repo / "readme").read_text() == "b2\n"


# -- final review: reverse undoes every forward replacement (C1) -----------------


def _terms_yaml(*rules: tuple[str, str]) -> str:
    return "terms:\n" + "".join(f"  - term: '{t}'\n    replacement: '{r}'\n" for t, r in rules)


def test_preflight_path_component_not_reversible_fails(tmp_path):
    # "aZorb" -> "aaa": the reverse would find "aa" at 0, not where it was written.
    m = TermMapper([TermRule(term="Zorb", replacement="aa")])
    write(tmp_path, {"x/aZorb.txt": "x\n"})
    _, errors = preflight(tmp_path, ["x/aZorb.txt"], m)
    assert errors == ["x/aaa.txt: mapping of rule #1 is not reversible here - fail closed (path)"]


def test_preflight_symlink_target_not_reversible_fails(tmp_path):
    import os

    m = TermMapper([TermRule(term="Zorb", replacement="aa")])
    write(tmp_path, {"b.txt": "x\n"})
    os.symlink("dir/aZorb.txt", tmp_path / "link")
    _, errors = preflight(tmp_path, ["b.txt", "link"], m)
    assert errors == ["link: mapping of rule #1 is not reversible here - fail closed (symlink target)"]


def test_start_fails_on_irreversible_path(make_repo):
    repo = make_repo({"aZorb.txt": "x\n", "ai-safe.terms.yaml": _terms_yaml(("Zorb", "aa"))})
    with pytest.raises(SecurityError, match=r"rule #1 is not reversible") as e:
        prepare(repo, terms_cfg())
    assert "zorb" not in str(e.value).lower()


@pytest.mark.parametrize("content", ["one aZorb\n", "host h-Zorblax123\n"])
def test_irreversible_contents_excluded(make_repo, content):
    # Second case: the replacement turns the text into a pseudonym, which the reverse skips.
    repo = make_repo({"a.txt": content, "b.txt": "plain\n",
                      "ai-safe.terms.yaml": _terms_yaml(("Zorb", "aa"), ("Zorblax", "abc"))})
    p = prepare(repo, terms_cfg())
    entry = next(e for e in p.result.entries if e.path == "a.txt")
    assert entry.action == "excluded"
    assert entry.reason == "term mapping is not reversible here - fail closed"
    assert not (p.ws / "a.txt").exists() and (p.ws / "b.txt").exists()
    assert any(w.startswith("a.txt: removed from workspace (term mapping not reversible, rule #") for w in p.result.warnings)
    assert all("zorb" not in w.lower() for w in p.result.warnings)


def test_overlapping_replacements_fail_start(make_repo):
    repo = make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": _terms_yaml(("Acme", "Pro"), ("Zorb", "ProMax"))})
    with pytest.raises(SecurityError, match="rule #2: replacement overlaps the replacement of rule #1") as e:
        prepare(repo, terms_cfg())
    assert "acme" not in str(e.value).lower() and "zorb" not in str(e.value).lower()


def _integrate_line(make_repo, rules_yaml: str, original: str, old: str, new: str):
    repo = make_repo({"a.php": original, "ai-safe.terms.yaml": rules_yaml})
    p = prepare(repo, terms_cfg())
    assert p.verification.passed
    f = p.ws / "a.php"
    f.write_text(f.read_text().replace(old, new))
    rr = review_session(p.session, p.cfg, p.scanner)
    assert rr.passed, [(i.code, i.message) for i in rr.issues]
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    return p, rr, (repo / "a.php").read_text()


def test_integrate_restores_compound_identifiers(make_repo):
    original = "<?php\n$a = new ZorblaxAPI(ZorblaxDB::x(), ZorblaxV2::y());\n$zorblaxID = getZorblaxURL();\n$x = 1;\n"
    p, _, text = _integrate_line(make_repo, TERMS, original, "$x = 1;",
                                 "$x = new ProductXAPI(ProductXs, ProductXV2);")
    ws_text = (p.ws / "a.php").read_text()
    assert "ProductXAPI" in ws_text and "$productxID" not in ws_text and "zorblax" not in ws_text.lower()
    assert text == original.replace("$x = 1;", "$x = new ZorblaxAPI(Zorblaxs, ZorblaxV2);")
    assert "ProductX" not in text


def test_integrate_restores_lowercase_replacement(make_repo):
    original = "<?php\n$d = getCrmData();\n$x = 1;\n"
    p, _, text = _integrate_line(make_repo, _terms_yaml(("crm", "widget")), original,
                                 "$x = 1;", "$x = getwidgetData() . widget;")
    assert "getwidgetData" in (p.ws / "a.php").read_text()
    # The file spells the term "Crm" only: AI-written lines take that spelling.
    assert text == original.replace("$x = 1;", "$x = getCrmData() . Crm;")
    assert "widget" not in text


def test_integrate_restores_all_caps_replacement(make_repo):
    original = "<?php\ninterface IZorblaxRepository {}\n$x = 1;\n"
    p, _, text = _integrate_line(make_repo, _terms_yaml(("Zorblax", "PX")), original,
                                 "$x = 1;", "$x = IPXRepository::class;")
    assert "IPXRepository" in (p.ws / "a.php").read_text()
    assert text == original.replace("$x = 1;", "$x = IZorblaxRepository::class;")
    assert "PX" not in text


def test_integrate_new_file_restores_every_replacement(make_repo):
    repo = make_repo({"a.php": "<?php\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "b.php").write_text("<?php new ProductXAPI(); $productxID; ProductXs\n")
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    # Case-sensitive: "productx" is not the replacement and is kept as the AI wrote it.
    assert (repo / "b.php").read_text() == "<?php new ZorblaxAPI(); $productxID; Zorblaxs\n"


# -- I2: casing override is visible ------------------------------------------------


def test_casing_from_file_is_warned(make_repo):
    repo = make_repo({"a.php": "<?php\n$zorblax = 1;\n$x = 1;\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    f = p.ws / "a.php"
    f.write_text(f.read_text().replace("$x = 1;", "use App\\ProductX\\Client;\nuse ProductX;"))
    rr = review_session(p.session, p.cfg, p.scanner)
    guessed = [i for i in rr.issues if i.code == "term-case-guessed"]
    assert len(guessed) == 1 and guessed[0].severity is Severity.WARNING and guessed[0].path == "a.php"
    assert guessed[0].message == "rule #1 restored with the spelling used in this file - check casing"
    assert all("zorblax" not in i.message.lower() for i in rr.issues)
    res = integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert not res.aborted, res.reason
    assert (repo / "a.php").read_text() == "<?php\n$zorblax = 1;\nuse App\\zorblax\\Client;\nuse zorblax;\n"


def test_casing_matching_the_rule_is_not_warned(make_repo):
    repo = make_repo({"a.php": "<?php\n$a = new Zorblax();\n$x = 1;\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    f = p.ws / "a.php"
    f.write_text(f.read_text().replace("$x = 1;", "$x = new ProductX();"))
    rr = review_session(p.session, p.cfg, p.scanner)
    assert "term-case-guessed" not in _codes(rr)


# -- I3: path lookups are O(depth) ---------------------------------------------------


def test_term_map_lookup_scales():
    import time

    dirs = {f"src/m{i}/Zorblax": f"src/m{i}/ProductX" for i in range(1000)}
    tm = TermMap(rules(), {}, dirs)
    originals = [f"src/m{i % 1000}/Zorblax/f{i}.php" for i in range(20_000)]
    workspace = [f"src/m{i % 1000}/ProductX/f{i}.php" for i in range(20_000)]
    start = time.perf_counter()
    assert [tm.to_workspace(p) for p in originals] == workspace
    assert [tm.to_original(p) for p in workspace] == originals
    # Generous bound (a linear scan over all mapped directories takes far longer).
    assert time.perf_counter() - start < 2.0


# -- M8: preflight errors are capped ---------------------------------------------------


def test_preflight_errors_capped(make_repo):
    files = {f"f{i:02}.txt": "ProductX\n" for i in range(60)}
    repo = make_repo({**files, "ai-safe.terms.yaml": TERMS})
    with pytest.raises(SecurityError) as e:
        prepare(repo, terms_cfg())
    lines = str(e.value).splitlines()
    assert lines[0] == "term mapping cannot start (fail closed):"
    assert len(lines) == 52 and lines[-1] == "  ... and 10 more"
    assert all(line.startswith("  - ") for line in lines[1:51])


# -- M4: known secrets altered by term mapping -------------------------------------------


def _missed_redaction(monkeypatch):
    import ai_safe.sanitizer as san
    from ai_safe.redaction import RedactionOutcome

    monkeypatch.setattr(san, "redact_text", lambda text, *a, **k: RedactionOutcome(text, 0, []))  # simulate a miss


def _secret_with_term(fake) -> str:
    return fake.password() + "9Zorblax"  # the term is mapped inside the value


def test_known_secret_checked_before_mapping(make_repo, fake, monkeypatch):
    pw = _secret_with_term(fake)
    repo = make_repo({".env.example": "", "config.php": f"<?php $DB_PASSWORD = '{pw}';\n", "b.txt": "plain\n",
                      "ai-safe.terms.yaml": TERMS})
    _missed_redaction(monkeypatch)
    p = prepare(repo, terms_cfg())
    entry = next(e for e in p.result.entries if e.path == "config.php")
    assert entry.action == "excluded" and entry.reason == "known secret value still present after redaction - fail closed"
    assert not (p.ws / "config.php").exists() and (p.ws / "b.txt").exists()
    assert "config.php: removed from workspace (known secret value present)" in p.result.warnings


def test_final_sweep_matches_mapped_secret(make_repo, fake, monkeypatch):
    from ai_safe.sanitizer import Sanitizer

    pw = _secret_with_term(fake)
    repo = make_repo({".env.example": "", "config.php": f"<?php $DB_PASSWORD = '{pw}';\n", "ai-safe.terms.yaml": TERMS})
    _missed_redaction(monkeypatch)
    monkeypatch.setattr(Sanitizer, "_known_secret_leak", lambda self, text, registry: False)  # skip the first check
    p = prepare(repo, terms_cfg())
    entry = next(e for e in p.result.entries if e.path == "config.php")
    assert entry.action == "excluded" and entry.reason == "known secret value still present after redaction - fail closed"
    assert not (p.ws / "config.php").exists()
