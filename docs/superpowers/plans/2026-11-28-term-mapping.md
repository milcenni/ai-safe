# Term Mapping (experimental) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace user-defined confidential terms (contents and paths) in the ai-safe workspace, and restore them on integration.

**Architecture:** A new module `src/ai_safe/terms.py` owns the rules file, the matcher, path mapping and the persisted term map. The sanitizer applies it after credential/infra redaction and passes a key transform into `PlaceholderRegistry`. Review and integration work in workspace paths and translate to original paths only at the repository boundary. They align the snapshot against the forward-mapped original, so unchanged lines are restored exactly.

**Tech Stack:** Python 3.11+, pydantic v2, PyYAML, pytest.

**Spec:** `docs/superpowers/specs/2026-11-28-term-mapping-design.md`

## Global Constraints

- Feature flag: `sanitization.terms.enabled`, default `false`. When false, behaviour is byte-for-byte identical to today, and every existing test passes unchanged.
- Rules file name: `ai-safe.terms.yaml` at the repo root. It is always in `MANDATORY_EXCLUDES`, even when the feature is disabled.
- Rule defaults: `case_sensitive: false`, `except: []`.
- Never print a term in any message, report, log or generated workspace file. Refer to a rule as `rule #N` (1-based) plus its replacement.
- Order: credentials → infrastructure → terms. Never alter text matched by `ANY_PLACEHOLDER_RE` or `PSEUDONYM_RE`.
- Fail closed. Add a regression test for every security path. Update `SECURITY.md`.
- Tests use synthetic terms only (for example `Zorblax`, `Quintor Labs`). Never write literal credential-shaped strings.
- Keep `skills/` an identical copy of `src/ai_safe/skill_templates/`.
- No automatic commit or push behaviour in product code.
- Run tests with `.venv/bin/pytest -q`.

## Review Focus

1. **Case-insensitive restore of unchanged lines.** Original `$crm = new CrmClient();`, the AI edits a different line, and integration must write the line back exactly as `crm`/`Crm`. Covered by `test_unchanged_lines_keep_original_casing` (Task 6).
2. **AI creates a new file inside a renamed directory.** `app/ProductX/Export.php` must land in the *existing* original dir `app/Crm/`, not `app/CRM/`. Covered by `test_new_file_in_renamed_dir_uses_existing_original_dir` (Task 6).
3. **A credential under a term-named key.** `CRM_API_KEY=<secret>` must give a placeholder without the term, and the credential must still be redacted and verified. Covered by `test_placeholder_name_uses_mapped_key` (Task 3) and `test_credential_and_term_same_line` (Task 4).
4. **Review output run inside the workspace.** Messages and paths must not contain a term. Covered by `test_review_messages_never_contain_terms` (Task 6).
5. **`resync` after `integrate`.** The term map and renamed paths survive a resync, and a second review is clean. Covered by `test_resync_keeps_term_map` (Task 6).

---

### Task 1: Config flag, rules file model, mandatory exclude

**Files:**
- Create: `src/ai_safe/terms.py` (model + loader only in this task)
- Modify: `src/ai_safe/config.py`
  - `MANDATORY_EXCLUDES` (line 23): add `"ai-safe.terms.yaml"`
  - new `TermsConfig`
  - `SanitizationConfig` (line 208): add `terms: TermsConfig`
  - `DEFAULT_CONFIG_YAML` (around line 420): add a commented `terms:` block with an "EXPERIMENTAL" note
- Test: `tests/test_terms.py`

**Interfaces:**
- Produces:
  - `config.TermsConfig(_Strict)` with `enabled: bool = False`
  - `config.SanitizationConfig.terms: TermsConfig`
  - `terms.TERMS_FILENAME = "ai-safe.terms.yaml"`
  - `terms.TermRule(_Strict)`:
    - fields `term: str`, `replacement: str`, `case_sensitive: bool = False`, `except_: list[str]` (alias `except`, default `[]`)
    - `model_config` allows population by alias
  - `terms.TermsFile(_Strict)`: `version: Literal[1] = 1`, `terms: list[TermRule]`
  - `terms.load_terms(repo: Path) -> list[TermRule]`: raises `ConfigError` when the file is missing, is a symlink, has invalid YAML, or fails validation
  - `terms.rule_warnings(rules: list[TermRule]) -> list[str]`

**Validation rules (raise `ValueError` → `ConfigError`):**
- `term`: length ≥ 2, no newline, no `${`.
- `replacement`: non-empty, no newline, no `/`, `\`, `\0` or `${`.
- The replacement must not contain its own term (compare case-insensitively when `case_sensitive` is false).
- Terms must be unique (case-folded), and replacements must be unique.
- No replacement may contain any *other* rule's term (case-folded).
- Every error message names the rule as `rule #N` and never contains the term text.
- `rule_warnings` returns `rule #N: replacement contains whitespace but the term does not (identifiers and paths will contain spaces)` when that applies.

- [ ] **Step 1: Write failing tests**

```python
def test_terms_disabled_by_default():
    assert AISafeConfig().sanitization.terms.enabled is False

def test_terms_file_is_mandatory_exclude():
    assert "ai-safe.terms.yaml" in MANDATORY_EXCLUDES

def test_load_terms_defaults(tmp_path):
    (tmp_path / "ai-safe.terms.yaml").write_text("terms:\n  - term: Zorblax\n    replacement: ProductX\n")
    [r] = load_terms(tmp_path)
    assert (r.term, r.replacement, r.case_sensitive, r.except_) == ("Zorblax", "ProductX", False, [])

@pytest.mark.parametrize("rules", [
    [("Zorblax", "Zorblax Lite")],               # replacement contains term
    [("Zorblax", "A"), ("zorblax", "B")],        # duplicate term (case-folded)
    [("Zorblax", "P"), ("Quintor", "P")],        # duplicate replacement
    [("Zorblax", "QuintorX"), ("Quintor", "B")], # replacement contains another term
    [("Z", "P")],                                # term too short
    [("Zorblax", "a/b")],                        # path separator
])
def test_invalid_rules_rejected_without_leaking_term(tmp_path, rules):
    write_terms(tmp_path, rules)
    with pytest.raises(ConfigError) as e:
        load_terms(tmp_path)
    assert "rule #" in str(e.value)
    assert all(t.lower() not in str(e.value).lower() for t, _ in rules)

def test_missing_terms_file_raises(tmp_path):
    with pytest.raises(ConfigError):
        load_terms(tmp_path)

def test_space_warning(tmp_path):
    write_terms(tmp_path, [("Zorblax", "Product X")])
    assert any("rule #1" in w for w in rule_warnings(load_terms(tmp_path)))
```

(`write_terms(root, [(term, replacement), ...])` is a small helper defined in `tests/test_terms.py`.)

- [ ] **Step 2: Run** `.venv/bin/pytest tests/test_terms.py -q`. Expected: FAIL (ImportError).
- [ ] **Step 3: Implement** the models, the loader and the config changes listed above. Validate the rules in a `TermsFile` `model_validator`, so that error messages are built from rule indices.
- [ ] **Step 4: Run** `.venv/bin/pytest tests/test_terms.py tests/test_security.py -q`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(terms): config flag and rules file model (experimental)`

---

### Task 2: Matcher

**Files:**
- Modify: `src/ai_safe/terms.py`
- Test: `tests/test_terms.py`

**Interfaces:**
- Consumes: `TermRule` (Task 1)
- Produces:
  - `terms.TermMatch` dataclass: `start: int`, `end: int`, `rule: int` (0-based index)
  - `terms.TermMapper(rules: list[TermRule])`, with these methods:
    - `find(text: str) -> list[TermMatch]`: forward matches. Non-overlapping, longest term first, skipping protected spans (placeholders, pseudonyms) and `except` spans.
    - `apply_text(text: str) -> str`: replaces each forward match with `rules[i].replacement`.
    - `find_reverse(text: str) -> list[TermMatch]`: matches of `replacement`, always case-sensitive, with the same boundary rule and the same protected spans.
    - `reverse_text(text: str) -> str`: replaces each reverse match with `rules[i].term`.
    - `apply_key(key: str) -> str`: runs `apply_text` on the key, then replaces whitespace runs with `_`.
    - `apply_path(rel: str) -> str`: runs `apply_text` on each `/`-separated component.
    - `reverse_path(rel: str) -> str`: runs `reverse_text` on each component.
    - `leftovers(text: str) -> list[tuple[int, int]]`: `(line_no, rule_no_1based)` for every forward match.
    - `split_line_warnings(text: str) -> list[tuple[int, int]]`: a multi-word term whose words are separated by a newline.

**Boundary rule (the algorithm the tests pin).** A candidate span `[s, e)` matches when both of these hold:
- **left:** `s == 0`, or `text[s-1]` is not alphanumeric, or (`text[s-1]` is lowercase or a digit and `text[s]` is uppercase), or (`text[s-1]` is a letter and `text[s]` is a digit, or the reverse).
- **right:** `e == len`, or `text[e]` is not alphanumeric, or (`text[e-1]` is lowercase and `text[e]` is uppercase), or (`text[e-1]` and `text[e]` are uppercase and `text[e+1]` is lowercase, which is an acronym end), or a letter↔digit transition.

Build one regex per rule: words joined by `[ \t]+`, `re.IGNORECASE` unless `case_sensitive`. Collect the candidates and keep those passing the boundary rule. Resolve overlaps by preferring the longer match, then the earlier one.

- [ ] **Step 1: Write failing tests** (Zorblax plays the part of "CRM"; use `Zbx` as a 3-letter acronym term)

```python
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
    m = TermMapper([TermRule(term="ZBX", replacement="PX"), TermRule(term="ZBX Pro", replacement="PXP")])
    assert m.apply_text("ZBX Pro and ZBX") == "PXP and PX"

def test_reverse_roundtrip_config_form():
    assert CI.reverse_text("new ProductXClient()") == "new ZBXClient()"
    assert CI.reverse_text("${AI_SAFE_SECRET_PRODUCTX_KEY}") == "${AI_SAFE_SECRET_PRODUCTX_KEY}"

def test_paths_and_keys():
    assert CI.apply_path("app/Zbx/ZbxController.php") == "app/ProductX/ProductXController.php"
    assert TermMapper([TermRule(term="Quintor Labs", replacement="Product C")]).apply_key("Quintor Labs token") == "Product_C_token"

def test_line_count_preserved():
    text = "a ZBX\nb zbx\n"
    assert CI.apply_text(text).count("\n") == text.count("\n")
```

- [ ] **Step 2: Run** `.venv/bin/pytest tests/test_terms.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `TermMatch`, `TermMapper` and the boundary rule. The protected spans are the union of `ANY_PLACEHOLDER_RE` (`security.py`) and `infra.PSEUDONYM_RE` matches.
- [ ] **Step 4: Run** the tests. Expected: PASS.
- [ ] **Step 5: Commit** `feat(terms): boundary-aware matcher`

---

### Task 3: Placeholder names use the mapped key

**Files:**
- Modify: `src/ai_safe/redaction.py`
  - `PlaceholderRegistry.__init__` (line 113)
  - `register` (line 125), at `base = _normalise_key(key)`
  - `register_late` (line 155)
- Test: `tests/test_terms.py`

**Interfaces:**
- Consumes: `TermMapper.apply_key` (Task 2)
- Produces: `PlaceholderRegistry(salt, deterministic=True, key_transform: Callable[[str], str] | None = None)`. When set, `key_transform(key)` is applied before `_normalise_key` in both `register` and `register_late`. `entry.key` stores the transformed key, so `AI_SAFE_PLACEHOLDERS.md` never shows the original.

- [ ] **Step 1: Write the failing test**

```python
def test_placeholder_name_uses_mapped_key():
    m = TermMapper([TermRule(term="zbx", replacement="ProductX")])
    reg = PlaceholderRegistry(b"s" * 32, key_transform=m.apply_key)
    e = reg.register(Fake(1).password(), Category.PASSWORD, "ZBX_API_KEY")
    assert e.name == "AI_SAFE_SECRET_PRODUCTX_API_KEY"
    assert "ZBX" not in e.name and "ZBX" not in (e.key or "").upper()

def test_registry_without_transform_unchanged():
    e = PlaceholderRegistry(b"s" * 32).register(Fake(1).password(), Category.PASSWORD, "ZBX_API_KEY")
    assert e.name == "AI_SAFE_SECRET_ZBX_API_KEY"
```

- [ ] **Step 2: Run.** Expected: FAIL (unexpected kwarg).
- [ ] **Step 3: Implement** the `key_transform` parameter.
- [ ] **Step 4: Run** `.venv/bin/pytest tests/test_terms.py tests/test_key_names.py tests/test_sanitizer.py -q`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(terms): map keys before naming placeholders`

---

### Task 4: Sanitizer applies terms (contents, paths, generated files, state)

**Files:**
- Modify: `src/ai_safe/terms.py`: add the state types and `preflight`.
- Modify: `src/ai_safe/sanitizer.py`:
  - `Sanitizer.__init__` / `run` (lines 104–193)
  - `_process` (lines 195–275)
  - `_final_sweep` (line 316)
  - `history_summary` (line 347)
- Modify: `src/ai_safe/workspace.py`: `ManifestEntry` gets `ws_path: str | None = None` (find the dataclass wherever it is defined and imported from).
- Modify: `src/ai_safe/resync.py:44`: append `"term-map.json"` to `STATE_ITEMS`.
- Modify: `src/ai_safe/cli.py` `start` (line 219): when enabled, print the yellow line `term mapping is EXPERIMENTAL - see README "Term mapping"` and the `rule_warnings`.
- Test: `tests/test_terms_e2e.py`

**Interfaces:**
- Consumes: Tasks 1–3
- Produces:
  - `terms.TERM_MAP_FILE = "term-map.json"`
  - `terms.TermMap` dataclass, with these fields and methods:
    - `rules: list[TermRule]`
    - `paths: dict[str, str]`: original path → workspace path, only for paths that changed
    - `dirs: dict[str, str]`: original dir → workspace dir, only for dirs that changed
    - `mapper` property → `TermMapper`
    - `to_original(ws_path: str) -> str`: an exact `paths` hit wins. Otherwise use the longest `dirs` value prefix, then `mapper.reverse_path` on the rest.
    - `to_workspace(orig_path: str) -> str`
  - `terms.save_term_map(state_dir: Path, tm: TermMap) -> None`: writes JSON with `write_private_file`.
  - `terms.load_term_map(state_dir: Path) -> TermMap | None`: returns `None` when the file is absent, meaning the feature is off for that session.
  - `terms.preflight(root: Path, files: list[str], mapper: TermMapper) -> tuple[TermMap, list[str]]`: builds the path maps and returns the errors. Errors are:
    - a replacement already present (`find_reverse` hit) in any candidate text file's content or path: `"<path>:<line>: replacement of rule #N already exists in the project"`
    - two originals mapping to the same workspace path, or a workspace path equal to an unmapped original path: `"path collision for rule #N: <ws path>"`
  - `ManifestEntry.ws_path`: set only when the workspace path differs from `path`. `path` stays the original path.

**Behaviour in `Sanitizer.run`, when `cfg.sanitization.terms.enabled`:**
1. Call `load_terms(root)` (a `ConfigError` becomes a `SecurityError`, fail closed). Build the `TermMapper` and call `preflight(root, self.candidates(scan), mapper)`. If there are any errors, raise `SecurityError` with all of them.
2. Create the registry with `key_transform=mapper.apply_key`.
3. In `_process`:
   - text files: after `redact_text`, set `text = mapper.apply_text(outcome.text)`; this also applies to the team `settings.json` text before `json.loads`
   - destination is `ws / term_map.to_workspace(rel)`
   - for every `split_line_warnings` hit, add the warning `"<ws path>:<line>: rule #N spans lines - not mapped"`
4. Allowlisted binary: if `mapper.find(latin)` is non-empty, exclude the file with the reason `"binary file contains a mapped term"`.
5. Apply `mapper.apply_text` to the generated `AI_SAFE_PLACEHOLDERS.md` text. In `history_summary`, apply it to the subjects and use `apply_path` on the listed paths (pass the mapper as an optional parameter).
6. `_final_sweep`: also exclude any written text file where `mapper.leftovers(content)` is non-empty, with the reason `"mapped term still present - fail closed"`.
7. After the manifest is written, call `save_term_map(session.state_path, term_map)`.

When the feature is disabled: no file is read, nothing changes, and no `term-map.json` is written.

- [ ] **Step 1: Write failing tests** (`tests/test_terms_e2e.py`, using `prepare` and `make_repo` from conftest; `terms_cfg()` returns `builtin_config()` with `sanitization.terms.enabled = True`)

```python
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

def test_history_summary_and_placeholders_doc_mapped(make_repo): ...
    # commit subject "fix Zorblax report" + history_summary=True → AI_SAFE_HISTORY.md has "ProductX", no term;
    # AI_SAFE_PLACEHOLDERS.md contains no term

def test_term_map_saved_in_state(make_repo):
    # load_term_map(state).paths == {"app/Zorblax/X.php": "app/ProductX/X.php"}; dirs contains "app/Zorblax"
```

(`TERMS = "terms:\n  - term: Zorblax\n    replacement: ProductX\n"`. Write out the two elided bodies with the assertions given in their comments.)

- [ ] **Step 2: Run** `.venv/bin/pytest tests/test_terms_e2e.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** the behaviour listed above.
- [ ] **Step 4: Run** `.venv/bin/pytest -q`. Expected: the whole suite passes (disabled path unchanged).
- [ ] **Step 5: Commit** `feat(terms): map contents and paths during sanitization`

---

### Task 5: Verify detects leftover terms

**Files:**
- Modify: `src/ai_safe/verifier.py`: `verify_workspace` (line 100) and `_check_text` (line 198)
- Modify: `src/ai_safe/cli.py:153` and `src/ai_safe/resync.py:163`: pass `terms=load_term_map(session.state_path)`
- Modify: `tests/conftest.py` `prepare`: pass the same
- Test: `tests/test_terms_e2e.py`

**Interfaces:**
- Consumes: `TermMap`, `TermMapper.leftovers` (Tasks 2 and 4)
- Produces: `verify_workspace(..., terms: TermMap | None = None)`. For every text file, each `leftovers` hit adds `Severity.CRITICAL`, code `term-leftover`, message `"rule #N term present"`, with the line number. The same applies to path components that still match. `cli.py:199`, which verifies without a session, passes nothing.

- [ ] **Step 1: Write the failing tests**

```python
def test_verify_flags_leftover_term(make_repo):
    p = prepare(make_repo({"a.txt": "x\n", "ai-safe.terms.yaml": TERMS}), terms_cfg())
    (p.ws / "b.txt").write_text("Zorblax\n")
    vr = verify_workspace(p.ws, p.cfg, p.scanner, terms=load_term_map(p.session.state_path))
    issue = next(i for i in vr.issues if i.code == "term-leftover")
    assert "zorblax" not in issue.message.lower() and not vr.passed

def test_verify_ignores_except_spans(make_repo): ...  # except string kept → verify passes
```

- [ ] **Step 2: Run.** Expected: FAIL.
- [ ] **Step 3: Implement** the check.
- [ ] **Step 4: Run** `.venv/bin/pytest tests/test_terms_e2e.py tests/test_verifier.py -q`. Expected: PASS.
- [ ] **Step 5: Commit** `feat(terms): verify fails on leftover terms`

---

### Task 6: Review and integration restore terms and paths

**Files:**
- Modify: `src/ai_safe/patch_manager.py`: `map_to_original` (line 194)
- Modify: `src/ai_safe/review.py`:
  - `PlannedChange` (line 80) and `ReviewReport.select` (line 122)
  - `review_session` (lines 219–369)
  - `_review_deletion` (line 516)
  - `_restore_bytes`, `_plan_added`, `_plan_modified` (lines 539–585)
- Modify: `src/ai_safe/integration.py`: `_record_integrated` (line 108)
- Test: `tests/test_terms_e2e.py`

**Interfaces:**
- Consumes: `TermMap.to_original`, `TermMapper.apply_text`, `TermMapper.reverse_text`, `TermMapper.find_reverse`, `TermMapper.leftovers`
- Produces:
  - `map_to_original(snapshot_text, workspace_text, original_text, path, *, align_text: str | None = None, convert_new: Callable[[str], str] | None = None) -> MappedResult`:
    - `align_text`, when given, is used instead of `original_text` to build `_Alignment`. It must have the same line count as `original_text`; if not, return a conflict `"term mapping changed the line count - apply manually"`.
    - The output is still assembled from `original_text` lines.
    - `convert_new` is applied to each line in every hunk's `new_lines`.
  - `PlannedChange.ws_path: str | None = None`, with the property `key -> str` returning `ws_path or path`.
  - `ReviewReport.select(paths)`: matches on `p.key`. The rename pairs from `detect_renames` are workspace paths.
  - `_record_integrated`: the overlay and the `session.integrated_files` key use `p.key`.

**Behaviour in `review_session`, when `tm = load_term_map(session.state_path)` is not None:**
- `ch.path` stays the workspace path for every message, check and lookup against workspace or baseline data. `orig = tm.to_original(ch.path)` is used for `repo / ...`, for `ignored_in_original`, and for `PlannedChange.path`.
- Build `manifest_files` and `expected` keyed by workspace path (`entry.get("ws_path") or entry["path"]`). `integrated_files` keys are already workspace paths.
- `_plan_modified`:
  - `align_text = tm.mapper.apply_text(orig_text)`
  - `convert_new = tm.mapper.reverse_text`
  - both snapshot and new text keep their existing `restore_infra` call
  - reverse terms *before* infra restore, inside `convert_new` (the placeholder spans are protected)
- `_plan_added`: content becomes `restore_infra(tm.mapper.reverse_text(text), restore)`.
- New check: on lines the AI added (`_added_lines`), `tm.mapper.leftovers` hits add `Severity.WARNING`, code `term-introduced`, message `"AI wrote the original text of rule #N"`.
- When `tm` is None, every code path is unchanged.

- [ ] **Step 1: Write failing tests**

```python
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
    # AI appends "// see ProductX docs" → original gets "// see Zorblax docs"

def test_new_file_in_renamed_dir_uses_existing_original_dir(make_repo):
    repo = make_repo({"app/zorblax/A.php": "<?php\n", "ai-safe.terms.yaml": TERMS})
    p = prepare(repo, terms_cfg())
    (p.ws / "app/ProductX/Export.php").write_text("<?php // ProductX export\n")
    integrate(p.session, p.cfg, p.scanner, confirm=APPROVE, cwd=repo)
    assert (repo / "app/zorblax/Export.php").read_text() == "<?php // Zorblax export\n"

def test_modified_file_in_renamed_dir_written_to_original_path(make_repo): ...
def test_deleting_renamed_file_deletes_original(make_repo): ...   # integration.allow_deletions=True

def test_review_messages_never_contain_terms(make_repo):
    # AI writes "Zorblax" into a new line → term-introduced WARNING; json.dumps(rr.public()) has no "zorblax" (case-insensitive)

def test_selective_integrate_by_workspace_path(make_repo): ...    # --only app/ProductX/A.php selects that change

def test_credential_placeholder_line_still_conflicts(make_repo, fake): ...
    # line with ${AI_SAFE_SECRET_PRODUCTX_...} edited by AI → same conflict as today

def test_resync_keeps_term_map(make_repo):
    # integrate, then resync(...) → load_term_map still returns the same paths; review_session passes with no changes

def test_disabled_feature_review_unchanged(make_repo): ...        # sanity: PlannedChange.ws_path is None
```

(Write out each elided body with the assertion in its comment, following `tests/test_infrastructure.py::test_hosts_are_restored_on_integration`. `APPROVE` and `integrate` are imported the way that file imports them.)

- [ ] **Step 2: Run** `.venv/bin/pytest tests/test_terms_e2e.py -q`. Expected: FAIL.
- [ ] **Step 3: Implement** `map_to_original` kwargs, then `PlannedChange.ws_path`/`key`, then the path translation in `review_session`, then `_record_integrated`.
- [ ] **Step 4: Run** `.venv/bin/pytest -q`. Expected: the whole suite passes.
- [ ] **Step 5: Commit** `feat(terms): restore terms and paths on integration`

---

### Task 7: Docs, skill, experimental note

**Files:**
- Modify: `README.md`: new section "Term mapping (experimental)" covering:
  - what it does, and that it is off by default
  - an `ai-safe.terms.yaml` example (`term`, `replacement`, `case_sensitive`, `except`)
  - "use a one-word replacement for a one-word term"
  - the 7 known limitations from the spec, verbatim
- Modify: `SECURITY.md`: term mapping is best-effort obfuscation, not a control; the rules file is never copied; messages never print terms; fail-closed cases.
- Modify: `src/ai_safe/skill_templates/ai-safe/SKILL.md` and `skills/ai-safe/SKILL.md` (identical): one bullet under credential handling: "Some names may have been replaced by neutral names. Do not guess or reconstruct the originals, and do not ask for them."
- Modify: `src/ai_safe/config.py` `DEFAULT_CONFIG_YAML`: check that the commented block from Task 1 reads `# EXPERIMENTAL - see README "Term mapping"`.

- [ ] **Step 1: Run** `.venv/bin/pytest -q` after editing. Expected: PASS, including the skills copy and skills scan tests.
- [ ] **Step 2: Commit** `docs(terms): experimental term mapping`

---

## Self-review notes

- **Spec coverage:**
  - flag → T1; rules file and exclude → T1; matcher, case flag and except → T2
  - placeholder names → T3; contents, paths, history, docs, binary and state → T4
  - verify → T5; integrate alignment, paths and term-introduced → T6; experimental note → T7
- **Types:** `TermRule`, `TermMapper`, `TermMatch`, `TermMap`, `load_terms`, `load_term_map`, `save_term_map`, `preflight`, `PlannedChange.ws_path`/`key` are named the same in every task.
