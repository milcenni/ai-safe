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
