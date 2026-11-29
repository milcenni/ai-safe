"""Term mapping (experimental): config flag, rules file model and loader.

All terms are synthetic product/company names (Zorblax, Quintor, ...).
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from conftest import Fake

from ai_safe.config import DEFAULT_CONFIG_YAML, MANDATORY_EXCLUDES, AISafeConfig, ConfigError, parse_config
from ai_safe.models import Category
from ai_safe.redaction import PlaceholderRegistry
from ai_safe.terms import TERMS_FILENAME, TermMapper, TermMatch, TermRule, TermsFile, load_terms, rule_warnings


def write_terms(root: Path, rules: list[tuple[str, str]]) -> Path:
    data = {"terms": [{"term": t, "replacement": r} for t, r in rules]}
    path = root / TERMS_FILENAME
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return path


def test_terms_disabled_by_default():
    assert AISafeConfig().sanitization.terms.enabled is False


def test_terms_flag_parses_and_rejects_unknown_keys():
    assert parse_config({"sanitization": {"terms": {"enabled": True}}}).sanitization.terms.enabled is True
    with pytest.raises(ConfigError):
        parse_config({"sanitization": {"terms": {"enabled": True, "bogus": 1}}})


def test_default_config_yaml_has_commented_experimental_terms_block():
    assert "EXPERIMENTAL" in DEFAULT_CONFIG_YAML
    assert "# terms:" in DEFAULT_CONFIG_YAML
    # the commented block must not enable anything
    assert parse_config(yaml.safe_load(DEFAULT_CONFIG_YAML)).sanitization.terms.enabled is False


def test_terms_file_is_mandatory_exclude():
    assert TERMS_FILENAME == "ai-safe.terms.yaml"
    assert "ai-safe.terms.yaml" in MANDATORY_EXCLUDES
    # excluded even while the feature is disabled
    assert "ai-safe.terms.yaml" in AISafeConfig().sanitization.all_excludes()


def test_load_terms_defaults(tmp_path):
    (tmp_path / "ai-safe.terms.yaml").write_text("terms:\n  - term: Zorblax\n    replacement: ProductX\n")
    [r] = load_terms(tmp_path)
    assert (r.term, r.replacement, r.case_sensitive, r.except_) == ("Zorblax", "ProductX", False, [])


def test_load_terms_all_fields(tmp_path):
    (tmp_path / TERMS_FILENAME).write_text(
        "version: 1\n"
        "terms:\n"
        "  - term: Quintor Labs\n"
        "    replacement: Acme Corp\n"
        "    case_sensitive: true\n"
        "    except: [quintor-labs-sdk]\n"
    )
    [r] = load_terms(tmp_path)
    assert r.case_sensitive is True
    assert r.except_ == ["quintor-labs-sdk"]


def test_term_rule_accepts_alias_and_field_name():
    a = TermRule(term="Zorblax", replacement="ProductX", **{"except": ["zorblax-cli"]})
    b = TermRule(term="Zorblax", replacement="ProductX", except_=["zorblax-cli"])
    assert a.except_ == b.except_ == ["zorblax-cli"]
    with pytest.raises(ValueError):
        TermRule(term="Zorblax", replacement="ProductX", bogus=1)


@pytest.mark.parametrize("rules", [
    [("Zorblax", "Zorblax Lite")],               # replacement contains term
    [("Zorblax", "A"), ("zorblax", "B")],        # duplicate term (case-folded)
    [("Zorblax", "P"), ("Quintor", "P")],        # duplicate replacement
    [("Zorblax", "QuintorX"), ("Quintor", "B")], # replacement contains another term
    [("Z", "P")],                                # term too short
    [("Zorblax", "a/b")],                        # path separator
    [("Zorblax", "a\\b")],                       # backslash
    [("Zorblax", "a\x00b")],                     # NUL
    [("Zorblax", "")],                           # empty replacement
    [("Zorblax", "a\nb")],                       # newline in replacement
    [("Zorb\nlax", "P")],                        # newline in term
    [("Zorblax${X}", "P")],                      # placeholder syntax in term
    [("Zorblax", "${AI_SAFE_X}")],               # placeholder syntax in replacement
    [("Zorblax", "zorblaxine")],                 # replacement contains term (case-insensitive)
])
def test_invalid_rules_rejected_without_leaking_term(tmp_path, rules):
    write_terms(tmp_path, rules)
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    assert "rule #" in str(e.value)
    assert all(t.lower() not in str(e.value).lower() for t, _ in rules)


def test_case_sensitive_rule_may_contain_term_in_other_case(tmp_path):
    (tmp_path / TERMS_FILENAME).write_text(
        "terms:\n  - term: Zorblax\n    replacement: zorblax-lite\n    case_sensitive: true\n"
    )
    [r] = load_terms(tmp_path)
    assert r.replacement == "zorblax-lite"


def test_error_names_the_offending_rule_index(tmp_path):
    write_terms(tmp_path, [("Zorblax", "ProductX"), ("Quintor", "a/b")])
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    assert "rule #2" in str(e.value)
    assert "rule #1" not in str(e.value)


@pytest.mark.parametrize("body", [
    "terms:\n  - term: Zorblax\n    replacement: ProductX\n    bogus: 1\n",  # unknown key
    "terms:\n  - term: Zorblax\n    replacement: [1]\n",                    # wrong type
    "terms:\n  - term: Zorblax\n",                                          # missing replacement
    "terms:\n  - Zorblax: ProductX\n",                                      # term typed as a key
])
def test_schema_errors_use_rule_index_and_hide_input(tmp_path, body):
    (tmp_path / TERMS_FILENAME).write_text(body)
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    assert "rule #1" in str(e.value)
    assert "zorblax" not in str(e.value).lower()


def test_unknown_top_level_key_is_not_echoed(tmp_path):
    (tmp_path / TERMS_FILENAME).write_text("Zorblax: ProductX\nterms: []\n")
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    assert "zorblax" not in str(e.value).lower()


def test_every_error_line_is_listed(tmp_path):
    write_terms(tmp_path, [("Zorblax", "a/b"), ("Quintor", "c/d")])
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    lines = str(e.value).splitlines()[1:]
    assert len(lines) == 2 and all(line.startswith("  - rule #") for line in lines)


def test_missing_terms_file_raises(tmp_path):
    with pytest.raises(ConfigError):
        load_terms(tmp_path)


def test_symlinked_terms_file_raises(tmp_path):
    target = write_terms(tmp_path, [("Zorblax", "ProductX")]).rename(tmp_path / "real.yaml")
    (tmp_path / TERMS_FILENAME).symlink_to(target)
    with pytest.raises(ConfigError, match="symlink"):
        load_terms(tmp_path)


def test_invalid_yaml_raises_without_leaking_content(tmp_path):
    (tmp_path / TERMS_FILENAME).write_text("terms:\n  - term: Zorblax\n    replacement: [unclosed\n")
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    assert "zorblax" not in str(e.value).lower()


@pytest.mark.parametrize("body", ["", "- a\n- b\n", "version: 2\nterms: []\n", "terms: nope\n"])
def test_wrong_top_level_shape_raises(tmp_path, body):
    (tmp_path / TERMS_FILENAME).write_text(body)
    with pytest.raises(ConfigError):
        load_terms(tmp_path)


def test_terms_file_model_validates_directly():
    with pytest.raises(ValueError):
        TermsFile.model_validate({"terms": [{"term": "Zorblax", "replacement": "Zorblax2"}]})


def test_space_warning(tmp_path):
    write_terms(tmp_path, [("Zorblax", "Product X")])
    assert any("rule #1" in w for w in rule_warnings(load_terms(tmp_path)))


def test_space_warning_text_and_no_warning_for_multiword_term(tmp_path):
    write_terms(tmp_path, [("Zorblax", "Product X"), ("Quintor Labs", "Acme Corp"), ("Vexmo", "Brandy")])
    warnings = rule_warnings(load_terms(tmp_path))
    assert warnings == [
        "rule #1: replacement contains whitespace but the term does not "
        "(identifiers and paths will contain spaces)"
    ]


@pytest.mark.parametrize("rules", [
    [(" Zorblax", "ProductX"), ("Zorblax", "ProductY")],  # padded duplicate of another term
    [("Zorblax ", "ProductX")],                           # trailing whitespace in term
    [("Zorblax", " ProductX")],             # leading whitespace in replacement
    [("Zorblax", "ProductX\t")],            # trailing whitespace in replacement
])
def test_padded_term_or_replacement_rejected(tmp_path, rules):
    write_terms(tmp_path, rules)
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    assert "rule #" in str(e.value)
    assert all(t.strip().lower() not in str(e.value).lower() for t, _ in rules)
    assert all(r.strip().lower() not in str(e.value).lower() for _, r in rules)


@pytest.mark.parametrize("entry", ["", "   ", "zorblax\n-cli", "zorblax\r-cli", "zorblax-${X}"])
def test_invalid_except_entry_rejected(tmp_path, entry):
    data = {"terms": [{"term": "Zorblax", "replacement": "ProductX", "except": ["zorblax-ok", entry]}]}
    (tmp_path / TERMS_FILENAME).write_text(yaml.safe_dump(data), encoding="utf-8")
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    assert "rule #1: invalid except entry" in str(e.value)
    assert "zorblax" not in str(e.value).lower()


def test_terms_path_is_directory_raises(tmp_path):
    (tmp_path / TERMS_FILENAME).mkdir()
    with pytest.raises(ConfigError):
        load_terms(tmp_path)


def test_terms_file_with_invalid_utf8_raises(tmp_path):
    (tmp_path / TERMS_FILENAME).write_bytes(b"terms:\n  - term: Zorbl\xff\xfeax\n    replacement: ProductX\n")
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    assert "zorbl" not in str(e.value).lower()


# ---------------------------------------------------------------------------
# Matcher
# ---------------------------------------------------------------------------

CI = TermMapper([TermRule(term="ZBX", replacement="ProductX")])
CS = TermMapper([TermRule(term="ZBX", replacement="ProductX", case_sensitive=True)])


@pytest.mark.parametrize("text,ci,cs", [
    ("ZBX", "ProductX", "ProductX"),
    ("ZBXService", "ProductXService", "ProductXService"),
    ("ZbxController", "ProductXController", "ZbxController"),
    ("zbx_leads", "ProductX_leads", "zbx_leads"),
    ("szbx_token", "szbx_token", "szbx_token"),
    ("Szbxum", "Szbxum", "Szbxum"),
    ("App\\ZBX\\Report", "App\\ProductX\\Report", "App\\ProductX\\Report"),
    ("zbx2024", "ProductX2024", "zbx2024"),
])
def test_boundaries(text, ci, cs):
    assert CI.apply_text(text) == ci
    assert CS.apply_text(text) == cs


def test_placeholders_untouched():
    t = "ZBX_KEY=${AI_SAFE_SECRET_ZBX_KEY}"
    assert CI.apply_text(t) == "ProductX_KEY=${AI_SAFE_SECRET_ZBX_KEY}"


def test_except_kept():
    m = TermMapper([TermRule(term="zbx", replacement="ProductX", **{"except": ["acme/zbx-client"]})])
    assert m.apply_text('"acme/zbx-client": "^1", zbx') == '"acme/zbx-client": "^1", ProductX'


def test_multiword_same_line_only():
    m = TermMapper([TermRule(term="Quintor Labs", replacement="Product C")])
    assert m.apply_text("by Quintor \t Labs.") == "by Product C."
    assert m.apply_text("Quintor\nLabs") == "Quintor\nLabs"
    assert m.split_line_warnings("Quintor\nLabs") == [(1, 1)]


def test_longest_rule_first():
    # Forward: the longer term wins. (Replacements must not contain each other: C1.)
    m = TermMapper([TermRule(term="ZBX", replacement="PX"), TermRule(term="ZBX Pro", replacement="Suite")])
    assert m.apply_text("ZBX Pro and ZBX") == "Suite and PX"


def test_reverse_roundtrip_config_form():
    assert CI.reverse_text("new ProductXClient()") == "new ZBXClient()"
    assert CI.reverse_text("${AI_SAFE_SECRET_PRODUCTX_KEY}") == "${AI_SAFE_SECRET_PRODUCTX_KEY}"


def test_paths_and_keys():
    assert CI.apply_path("app/Zbx/ZbxController.php") == "app/ProductX/ProductXController.php"
    assert TermMapper([TermRule(term="Quintor Labs", replacement="Product C")]).apply_key("Quintor Labs token") == "Product_C_token"


def test_line_count_preserved():
    text = "a ZBX\nb zbx\n"
    assert CI.apply_text(text).count("\n") == text.count("\n")


# --- matcher edge cases ------------------------------------------------------


def test_empty_text_and_no_rules():
    assert CI.find("") == []
    assert CI.apply_text("") == ""
    assert CI.reverse_text("") == ""
    assert TermMapper([]).apply_text("ZBX") == "ZBX"
    assert TermMapper([]).leftovers("ZBX") == []


def test_find_returns_sorted_matches_with_rule_index():
    m = TermMapper([TermRule(term="Zorblax", replacement="ProductZ"), TermRule(term="Quintor Labs", replacement="Product C")])
    text = "Quintor Labs ships Zorblax"
    assert m.find(text) == [TermMatch(0, 12, 1), TermMatch(19, 26, 0)]
    assert m.apply_text(text) == "Product C ships ProductZ"


def test_multiple_rules_one_line():
    m = TermMapper([TermRule(term="Zorblax", replacement="ProductZ"), TermRule(term="Quintor Labs", replacement="Product C")])
    assert m.apply_text("zorblax-api by quintor labs, ZORBLAX_URL") == "ProductZ-api by Product C, ProductZ_URL"


def test_match_adjacent_to_placeholder():
    assert CI.apply_text("ZBX${AI_SAFE_HOST_ABC}zbx") == "ProductX${AI_SAFE_HOST_ABC}ProductX"


def test_all_placeholder_kinds_protected():
    for kind in ("SECRET", "HOST", "DOMAIN", "IP", "NET", "BUCKET", "ACCOUNT", "PROJECT"):
        t = "${AI_SAFE_" + kind + "_ZBX_1}"
        assert CI.apply_text(t) == t
        assert CI.leftovers(t) == []


def test_pseudonyms_protected():
    m = TermMapper([TermRule(term="abc", replacement="Prod")])
    # Without protection "abc" would match here (left '-', right letter->digit).
    for t in ("h-abc123", "h-abc123.d-abc456.invalid", "d-abc123.invalid", "bucket-abc12345", "project-abc12345"):
        assert m.apply_text(t) == t
        assert m.leftovers(t) == []
    assert m.apply_text("x-abc123") == "x-Prod123"


def test_candidate_after_failed_overlapping_candidate_is_found():
    # "AbA" at 0 fails the right boundary; the overlapping one at 2 passes.
    m = TermMapper([TermRule(term="AbA", replacement="Px", case_sensitive=True)])
    assert m.find("AbAbA") == [TermMatch(2, 5, 0)]


def test_acronym_end_needs_following_lowercase():
    assert CI.apply_text("ZBXS") == "ZBXS"
    assert CI.apply_text("ZBXs") == "ZBXs"
    assert CI.apply_text("myZBX") == "myProductX"
    assert CI.apply_text("2ZBX") == "2ProductX"


def test_except_is_exact_and_case_sensitive():
    m = TermMapper([TermRule(term="zbx", replacement="ProductX", **{"except": ["acme/zbx-client"]})])
    assert m.apply_text("ACME/ZBX-CLIENT") == "ACME/ProductX-CLIENT"
    assert m.apply_text("acme/zbx-client2") == "acme/zbx-client2"


def test_except_applies_to_its_own_rule_only():
    m = TermMapper([
        TermRule(term="zbx", replacement="ProductX", **{"except": ["acme/zbx-client"]}),
        TermRule(term="acme", replacement="Vendor"),
    ])
    assert m.apply_text("acme/zbx-client acme zbx") == "Vendor/zbx-client Vendor ProductX"
    assert m.leftovers("acme/zbx-client") == [(1, 2)]


def test_except_does_not_apply_to_reverse():
    m = TermMapper([TermRule(term="zbx", replacement="ProductX", **{"except": ["use ProductX"]})])
    assert m.reverse_text("use ProductX") == "use zbx"


def test_leftovers_lines_and_except():
    m = TermMapper([
        TermRule(term="zbx", replacement="ProductX", **{"except": ["acme/zbx-client"]}),
        TermRule(term="Quintor Labs", replacement="Product C"),
    ])
    text = "ok\nacme/zbx-client\nZBX and quintor labs\n\nzbx"
    assert m.leftovers(text) == [(3, 1), (3, 2), (5, 1)]


def test_reverse_is_case_sensitive_and_longest_first():
    # Replacements may still overlap partially ("Nova" / "vault" in "Novault"): the longer wins.
    m = TermMapper([TermRule(term="Zorblax", replacement="Nova"), TermRule(term="Quintor", replacement="vault")])
    assert m.find_reverse("Novault") == [TermMatch(2, 7, 1)]
    assert m.reverse_text("Novault and Nova, nova VAULT") == "NoQuintor and Zorblax, nova VAULT"


def test_reverse_has_no_boundaries():
    # Plain substring (C1): inflected forms such as "ProductXs" are restored too.
    assert CI.reverse_text("ProductXService, myProductX, ProductXs, ProductX2") == "ZBXService, myZBX, ZBXs, ZBX2"


def test_reverse_path():
    assert CI.reverse_path("app/ProductX/ProductXController.php") == "app/ZBX/ZBXController.php"


def test_apply_path_does_not_change_separators():
    m = TermMapper([TermRule(term="Quintor Labs", replacement="Product C")])
    assert m.apply_path("docs/Quintor Labs/a.md") == "docs/Product C/a.md"
    assert m.apply_path("Quintor/Labs") == "Quintor/Labs"


def test_apply_key_collapses_whitespace_runs():
    m = TermMapper([TermRule(term="Zorblax", replacement="Product Z")])
    assert m.apply_key("zorblax  \t key") == "Product_Z_key"


def test_split_line_warnings():
    m = TermMapper([TermRule(term="Quintor Labs", replacement="Product C"), TermRule(term="zbx", replacement="PX")])
    text = "x\nby Quintor\r\n  labs\nQuintor Labs\nquintor\n\nLabs"
    assert m.split_line_warnings(text) == [(2, 1), (5, 1)]
    cs = TermMapper([TermRule(term="Quintor Labs", replacement="Product C", case_sensitive=True)])
    assert cs.split_line_warnings("quintor\nlabs") == []
    assert cs.split_line_warnings("Quintor Labs") == []
    assert m.split_line_warnings("aquintor\nLabs") == []


# --- review fixes ------------------------------------------------------------

ZORBLAX = TermMapper([TermRule(term="Zorblax", replacement="ProductX")])


@pytest.mark.parametrize("text,expected", [
    ("IZorblaxRepository", "IProductXRepository"),
    ("AWSZorblaxClient", "AWSProductXClient"),
])
def test_left_acronym_boundary(text, expected):
    assert ZORBLAX.apply_text(text) == expected
    assert ZORBLAX.leftovers(text) == [(1, 1)]


def test_left_acronym_boundary_needs_following_lowercase():
    cs = TermMapper([TermRule(term="ZBX", replacement="PX", case_sensitive=True)])
    assert cs.apply_text("AZBX") == "AZBX"
    assert cs.apply_text("AZBXService") == "AZBXService"


def test_non_alphanumeric_term_edges_are_boundaries():
    m = TermMapper([TermRule(term="Acme.", replacement="Vendor.")])
    assert m.apply_text("Acme.io") == "Vendor.io"
    m = TermMapper([TermRule(term=".acme", replacement=".vendor")])
    assert m.apply_text("x.acme") == "x.vendor"
    m = TermMapper([TermRule(term="C++", replacement="Lang")])
    assert m.apply_text("C++x and abc++") == "Langx and abc++"


def test_reverse_skips_protected_spans():
    m = TermMapper([TermRule(term="Zorblax", replacement="PX")])
    assert m.reverse_text("${AI_SAFE_SECRET_PX_KEY}") == "${AI_SAFE_SECRET_PX_KEY}"
    m = TermMapper([TermRule(term="Zorblax", replacement="abc")])
    assert m.reverse_text("h-abc123") == "h-abc123"
    assert m.reverse_text("bucket-abc12345") == "bucket-abc12345"
    assert m.reverse_text("x-abc123") == "x-Zorblax123"


@pytest.mark.parametrize("gap", ["\u00a0", " \u00a0\t", "\u2003", "\u202f", "\u3000"])
def test_multiword_horizontal_unicode_whitespace_maps(gap):
    m = TermMapper([TermRule(term="Quintor Labs", replacement="Product C")])
    assert m.apply_text("Quintor" + gap + "Labs") == "Product C"
    assert m.split_line_warnings("Quintor" + gap + "Labs") == []
    # The workspace only ever holds the replacement exactly as configured; reverse is a plain
    # substring of it (C1), so only that form is restored.
    assert m.reverse_text(m.apply_text("Quintor" + gap + "Labs")) == "Quintor Labs"
    assert m.reverse_text("Product" + gap + "C") == "Product" + gap + "C"


@pytest.mark.parametrize("gap", ["\r", "\n", "\x0b", "\x0c", "\x85", "\u2028", "\u2029", " \x0c "])
def test_multiword_line_break_gap_warns(gap):
    m = TermMapper([TermRule(term="Quintor Labs", replacement="Product C")])
    text = "Quintor" + gap + "Labs"
    assert m.apply_text(text) == text
    assert m.split_line_warnings(text) == [(1, 1)]


@pytest.mark.parametrize("term", ["", " ", "\t \u00a0"])
def test_mapper_rejects_empty_term(term):
    with pytest.raises(ValueError) as exc:
        TermMapper([TermRule(term="Zorblax", replacement="PX"), TermRule(term=term, replacement="PY")])
    assert "rule #2" in str(exc.value)


def test_mapper_rejects_empty_replacement():
    with pytest.raises(ValueError):
        TermMapper([TermRule(term="Zorblax", replacement=" ")])


# -- Task 3: placeholder names use the mapped key ---------------------------

def test_placeholder_name_uses_mapped_key():
    m = TermMapper([TermRule(term="zbx", replacement="ProductX")])
    reg = PlaceholderRegistry(b"s" * 32, key_transform=m.apply_key)
    e = reg.register(Fake(1).password(), Category.PASSWORD, "ZBX_API_KEY")
    # _normalise_key splits camelCase, as for any key: ProductX -> PRODUCT_X
    assert e.name == "AI_SAFE_SECRET_PRODUCT_X_API_KEY"
    assert "ZBX" not in e.name and "ZBX" not in (e.key or "").upper()


def test_registry_without_transform_unchanged():
    e = PlaceholderRegistry(b"s" * 32).register(Fake(1).password(), Category.PASSWORD, "ZBX_API_KEY")
    assert e.name == "AI_SAFE_SECRET_ZBX_API_KEY"


def test_register_late_uses_mapped_key_once():
    calls: list[str] = []
    m = TermMapper([TermRule(term="Zorblax", replacement="Acme")])

    def transform(key: str) -> str:
        calls.append(key)
        return m.apply_key(key)

    reg = PlaceholderRegistry(b"s" * 32, key_transform=transform)
    e = reg.register_late(Fake(2).password(), Category.PASSWORD, "ZORBLAX_TOKEN")
    assert e.name == "AI_SAFE_SECRET_ACME_TOKEN"
    assert "ZORBLAX" not in (e.key or "").upper()
    assert calls == ["ZORBLAX_TOKEN"]


def test_mapped_key_whitespace_becomes_underscore():
    m = TermMapper([TermRule(term="zbx", replacement="Quintor Labs")])
    reg = PlaceholderRegistry(b"s" * 32, key_transform=m.apply_key)
    e = reg.register(Fake(3).password(), Category.PASSWORD, "ZBX_PASSWORD")
    assert e.name == "AI_SAFE_SECRET_QUINTOR_LABS_PASSWORD"


def test_none_key_skips_transform():
    def boom(key: str) -> str:
        raise AssertionError("transform must not run for a missing key")

    reg = PlaceholderRegistry(b"s" * 32, key_transform=boom)
    e = reg.register(Fake(4).password(), Category.PASSWORD, None)
    assert e.key is None and e.name.startswith("AI_SAFE_SECRET_PASSWORD_")
    reg.register_late(Fake(5).password(), Category.PASSWORD, None)


def test_shared_naming_uses_mapped_keys():
    m = TermMapper([TermRule(term="Zorblax", replacement="Acme"), TermRule(term="Quintor", replacement="Beta")])
    reg = PlaceholderRegistry(b"s" * 32, key_transform=m.apply_key)
    secret = Fake(6).password()
    reg.register(secret, Category.PASSWORD, "ZORBLAX_PASSWORD", location=("a.env", 1))
    reg.register(secret, Category.PASSWORD, "QUINTOR_PASSWORD", location=("b.env", 1))
    renamed = reg.finalize_shared()
    assert len(renamed) == 1
    e = renamed[0]
    assert e.name.startswith("AI_SAFE_SECRET_SHARED_PASSWORD_") and e.key is None
    assert e.also_used_as == ["ACME_PASSWORD", "BETA_PASSWORD"]
    for text in [e.name, *e.also_used_as]:
        assert "ZORBLAX" not in text.upper() and "QUINTOR" not in text.upper()


# --- final review: reverse undoes every forward replacement (C1) --------------


def test_overlapping_replacements_rejected(tmp_path):
    # Acme -> Pro, Zorb -> ProMax: "AcmeMax" -> "ProMax" would come back as the other term.
    write_terms(tmp_path, [("Acme", "Pro"), ("Zorb", "ProMax")])
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    assert "rule #2: replacement overlaps the replacement of rule #1" in str(e.value)
    assert "acme" not in str(e.value).lower() and "zorb" not in str(e.value).lower()
    write_terms(tmp_path, [("Zorb", "promax"), ("Acme", "PRO")])  # compared case-folded
    with pytest.raises(ConfigError, match="rule #1: replacement overlaps the replacement of rule #2"):
        load_terms(tmp_path)


def test_mapper_rejects_overlapping_replacements():
    with pytest.raises(ValueError, match="rule #2"):
        TermMapper([TermRule(term="Acme", replacement="Pro"), TermRule(term="Zorb", replacement="ProMax")])


@pytest.mark.parametrize("original", [
    "ZorblaxAPI", "ZorblaxDB", "$zorblaxID", "ZorblaxV2", "getZorblaxURL()", "IZorblaxRepository",
])
def test_reverse_finds_every_forward_replacement(original):
    for repl in ("ProductX", "widget", "PX"):
        m = TermMapper([TermRule(term="Zorblax", replacement=repl)])
        mapped, bad = m.apply_text_checked(original)
        assert mapped != original and bad is None, (original, repl)
        assert m.reverse_text(mapped).casefold() == original.casefold()


def test_reverse_lowercase_and_all_caps_replacement():
    crm = TermMapper([TermRule(term="crm", replacement="widget")])
    assert crm.apply_text("getCrmData") == "getwidgetData"
    assert crm.reverse_text("getwidgetData") == "getcrmData"
    px = TermMapper([TermRule(term="Zorblax", replacement="PX")])
    assert px.apply_text("IZorblaxRepository") == "IPXRepository"
    assert px.reverse_text("IPXRepository") == "IZorblaxRepository"


def test_reverse_is_plain_substring_of_the_replacement():
    assert ZORBLAX.reverse_text("ProductXAPI ProductXs myProductX ProductX2") == "ZorblaxAPI Zorblaxs myZorblax Zorblax2"
    assert ZORBLAX.reverse_text("productx PRODUCTX") == "productx PRODUCTX"  # case-sensitive


def test_apply_text_checked_reports_irreversible_mapping():
    # "aZorb" -> "aaa": the reverse finds "aa" at 0, the forward wrote it at 1.
    m = TermMapper([TermRule(term="Zorb", replacement="aa")])
    assert m.apply_text_checked("aZorb") == ("aaa", 1)
    assert m.apply_text_checked("x Zorb") == ("x aa", None)
    # The replacement becomes pseudonym-shaped: the reverse skips it.
    m = TermMapper([TermRule(term="Quintor", replacement="Px"), TermRule(term="Zorblax", replacement="abc")])
    assert m.apply_text_checked("h-Zorblax123") == ("h-abc123", 2)
    assert m.apply_text_checked("x-Zorblax123 Quintor") == ("x-abc123 Px", None)


def test_mapper_rejects_duplicate_replacements():
    with pytest.raises(ValueError, match="rule #2"):
        TermMapper([TermRule(term="Acme", replacement="Pro"), TermRule(term="Zorb", replacement="pro")])


# --- M7: every str.splitlines breaker is a line break ---------------------------

_BREAKERS = ["\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85", " ", " "]


@pytest.mark.parametrize("brk", _BREAKERS)
def test_line_breakers_rejected_in_rules(brk):
    assert len(("a" + brk + "b").splitlines()) == 2
    with pytest.raises(ValueError, match="rule #1: term must not contain a line break"):
        TermsFile.model_validate({"terms": [{"term": "Zor" + brk + "blax", "replacement": "PX"}]})
    with pytest.raises(ValueError, match="rule #1: replacement must not contain a line break"):
        TermsFile.model_validate({"terms": [{"term": "Zorblax", "replacement": "P" + brk + "X"}]})
    with pytest.raises(ValueError, match="rule #1: invalid except entry"):
        TermsFile.model_validate({"terms": [{"term": "Zorblax", "replacement": "PX", "except": ["a" + brk + "Zorblax"]}]})


def test_line_breakers_list_is_complete():
    from ai_safe.terms import _NEWLINES

    breakers = {chr(c) for c in range(0x110000) if len(("a" + chr(c) + "b").splitlines()) == 2} - {"\r\n"}
    assert breakers == set(_NEWLINES) == set(_BREAKERS)
