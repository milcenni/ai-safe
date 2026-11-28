"""Term mapping (experimental): config flag, rules file model and loader.

All terms are synthetic product/company names (Zorblax, Quintor, ...).
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from ai_safe.config import DEFAULT_CONFIG_YAML, MANDATORY_EXCLUDES, AISafeConfig, ConfigError, parse_config
from ai_safe.terms import TERMS_FILENAME, TermRule, TermsFile, load_terms, rule_warnings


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
