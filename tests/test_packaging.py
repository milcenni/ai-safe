"""The Agensi package (packaging/agensi/build.sh).

The package is one zip: the ai-safe source and installer, the seven stubs it installs and the
seven full skills the stubs load (with the ai-safe-guide guides). SHA256SUMS lists the install set. An agent that loads the
skill through the Agensi MCP fetches exactly those files into a temporary directory and
checks them once, so the test simulates that: copy only the listed files, verify, install.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path

import pytest

from ai_safe.detectors import BuiltinDetector
from ai_safe.workspace import SKILL_NAMES
from conftest import PROJECT_ROOT
from test_install_sh import STUB_PYTHON

INSTALL_SET_TOP = {"install.sh", "pyproject.toml", "README.md", "LICENSE", "src", "stub-skills"}


@pytest.fixture(scope="module")
def package(tmp_path_factory) -> Path:
    out = tmp_path_factory.mktemp("agensi")
    res = subprocess.run(
        ["bash", str(PROJECT_ROOT / "packaging" / "agensi" / "build.sh")],
        capture_output=True, text=True, timeout=300,
        env={**os.environ, "AI_SAFE_ALLOW_DIRTY": "1", "AI_SAFE_AGENSI_OUT": str(out)},
    )
    assert res.returncode == 0, res.stderr
    return out


def _sums(pkg: Path) -> dict[str, str]:
    lines = (pkg / "SHA256SUMS").read_text().splitlines()
    return {line.split("  ", 1)[1]: line.split("  ", 1)[0] for line in lines}


def _fetch_install_set(pkg: Path, dest: Path) -> Path:
    """What the agent does in step 2B: SHA256SUMS first, then every file it lists."""
    dest.mkdir()
    shutil.copy(pkg / "SHA256SUMS", dest / "SHA256SUMS")
    for rel in _sums(pkg):
        (dest / rel).parent.mkdir(parents=True, exist_ok=True)
        (dest / rel).write_bytes((pkg / rel).read_bytes())  # file modes are not carried over
    return dest


def _sha_check(directory: Path) -> subprocess.CompletedProcess:
    return subprocess.run(["sha256sum", "-c", "--quiet", "SHA256SUMS"], cwd=directory,
                          capture_output=True, text=True)


def test_zip_layout(package: Path) -> None:
    with zipfile.ZipFile(package / "ai-safe-setup.zip") as z:
        names = set(z.namelist())
        mode = z.getinfo("ai-safe-setup/install.sh").external_attr >> 16
    assert all(n.startswith("ai-safe-setup/") for n in names)
    for required in ("SKILL.md", "README.md", "SHA256SUMS", "VERSION", "install.sh", "SECURITY.md",
                     "references/after-install.md"):
        assert f"ai-safe-setup/{required}" in names, required
    for name in SKILL_NAMES:
        assert f"ai-safe-setup/stub-skills/{name}/SKILL.md" in names
        assert f"ai-safe-setup/full-skills/{name}/SKILL.md" in names
    assert mode & stat.S_IXUSR
    assert not [n for n in names if any(p in n for p in ("__pycache__", ".egg-info", "/tests/", "/examples/"))]


def test_package_contents_come_from_the_right_sources(package: Path) -> None:
    pkg = package / "ai-safe-setup"
    for name in SKILL_NAMES:
        assert (pkg / "stub-skills" / name / "SKILL.md").read_bytes() == \
            (PROJECT_ROOT / "stub-skills" / name / "SKILL.md").read_bytes()
        assert (pkg / "full-skills" / name / "SKILL.md").read_bytes() == \
            (PROJECT_ROOT / "packaging" / "agensi" / "full-skills" / name / "SKILL.md").read_bytes()
    skill = (pkg / "SKILL.md").read_text()
    assert "@RELEASE_TAG@" not in skill
    version = (pkg / "VERSION").read_text()
    assert version.startswith("ai-safe ") and "release: v" in version


def test_install_set_is_exactly_what_the_installer_needs(package: Path) -> None:
    pkg = package / "ai-safe-setup"
    listed = list(_sums(pkg))
    assert listed == sorted(listed, key=lambda p: p.encode())
    assert {p.split("/", 1)[0] for p in listed} == INSTALL_SET_TOP
    tracked = subprocess.run(["git", "ls-files", "src", "stub-skills"], cwd=PROJECT_ROOT,
                             capture_output=True, text=True, check=True).stdout.split()
    assert set(tracked) <= set(listed)
    # never fetched, never installed
    assert not [p for p in listed if p.startswith(("full-skills/", "references/")) or p in ("SKILL.md", "VERSION")]


def test_install_set_is_plain_ascii(package: Path) -> None:
    # The fetched files pass through an AI agent as text; invisible characters would not survive.
    pkg = package / "ai-safe-setup"
    for rel in _sums(pkg):
        assert (pkg / rel).read_bytes().isascii(), rel


def test_checksums_pass_on_fetched_files_and_catch_changes(package: Path, tmp_path: Path) -> None:
    src = _fetch_install_set(package / "ai-safe-setup", tmp_path / "src")
    assert _sha_check(src).returncode == 0

    target = src / "src" / "ai_safe" / "security.py"
    original = target.read_bytes()
    target.write_bytes(original[:-1])  # the final newline dropped while copying
    assert _sha_check(src).returncode != 0
    target.write_bytes(original)

    (src / "LICENSE").unlink()  # a file never fetched
    assert _sha_check(src).returncode != 0


def test_install_from_fetched_files(package: Path, tmp_path: Path) -> None:
    src = _fetch_install_set(package / "ai-safe-setup", tmp_path / "src")
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    py = stubs / "python3.13"
    py.write_text(STUB_PYTHON)
    py.chmod(py.stat().st_mode | stat.S_IEXEC)
    project = tmp_path / "project"
    project.mkdir()
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    pip_log = tmp_path / "pip.log"
    res = subprocess.run(
        ["bash", str(src / "install.sh"), "--local", str(project), "--yes", "--no-gitleaks"],
        capture_output=True, text=True, timeout=120,
        env={"PATH": f"{stubs}:/usr/bin:/bin", "HOME": str(tmp_path / "home"), "PIP_LOG": str(pip_log)},
    )
    assert res.returncode == 0, res.stderr
    assert pip_log.read_text().startswith("complete ")
    for name in SKILL_NAMES:
        installed = project / ".claude" / "skills" / name / "SKILL.md"
        assert installed.read_bytes() == (src / "stub-skills" / name / "SKILL.md").read_bytes()
        # premium content never reaches the user's disk
        full = (package / "ai-safe-setup" / "full-skills" / name / "SKILL.md").read_bytes()
        assert installed.read_bytes() != full
    assert not (src / "full-skills").exists()


def test_setup_skill_fetches_all_then_verifies_once() -> None:
    text = (PROJECT_ROOT / "packaging" / "agensi" / "SKILL.md").read_text()
    for needed in (
        "get_skill ai-safe-setup",
        "full-skills/<name>/SKILL.md",
        "mktemp -d",
        "sha256sum -c --quiet SHA256SUMS",
        "shasum -a 256 -c --quiet SHA256SUMS",
        "Fetch and write every listed file before checking anything",
        "byte for byte",
        "rm -rf -- <src>",
        "## What may be on the user's disk",
        "`stub-skills/`",
        "Premium: only on Agensi",
        "Never write `full-skills/` (premium) to the user's disk",
        # Agensi serves files one by one: the agent explains that and offers only proceed/stop
        "Agensi serves skill files only one by one through the MCP",
        "Offer exactly two choices: **proceed** or **stop**",
        "WSL 2",
    ):
        assert needed in text, needed
    assert BuiltinDetector().scan_text(text, "ai-safe-setup/SKILL.md") == []


@pytest.mark.parametrize("name", SKILL_NAMES)
def test_stubs_say_full_skills_stay_on_agensi(name: str) -> None:
    stub = " ".join((PROJECT_ROOT / "stub-skills" / name / "SKILL.md").read_text().split())
    assert "The full instructions are premium content" in stub
    assert "never write, copy or summarise them to disk, memory or notes" in stub


def test_no_literal_bidi_controls_in_source() -> None:
    for path in (PROJECT_ROOT / "src" / "ai_safe").rglob("*.py"):
        assert path.read_bytes().isascii(), path.relative_to(PROJECT_ROOT)


GUIDE_DIR = PROJECT_ROOT / "packaging" / "agensi" / "full-skills" / "ai-safe-guide"


def test_guides_ship_on_agensi_only(package: Path, tmp_path: Path) -> None:
    pkg = package / "ai-safe-setup"
    for guide in ("config.md", "isolation.md"):
        assert (pkg / "full-skills" / "ai-safe-guide" / guide).read_bytes() == (GUIDE_DIR / guide).read_bytes()
        assert f"full-skills/ai-safe-guide/{guide}" in (GUIDE_DIR / "SKILL.md").read_text()
    assert not [p for p in _sums(pkg) if "full-skills" in p]


def test_premium_content_never_trips_the_detector() -> None:
    files = sorted((PROJECT_ROOT / "packaging" / "agensi" / "full-skills").rglob("*.md"))
    assert len(files) >= len(SKILL_NAMES) + 2
    for path in files:
        assert BuiltinDetector().scan_text(path.read_text(), path.name) == [], path.relative_to(PROJECT_ROOT)


def test_config_guide_snippets_are_valid_configuration() -> None:
    import re

    import yaml

    from ai_safe.config import parse_config

    blocks = re.findall(r"```yaml\n(.*?)```", (GUIDE_DIR / "config.md").read_text(), re.S)
    checked = 0
    for block in blocks:
        data = yaml.safe_load(block)
        if isinstance(data, dict) and "terms" in data:
            continue  # ai-safe.terms.yaml, not ai-safe.yaml
        parse_config(data)  # raises ConfigError on any unknown key or refused value
        checked += 1
    assert checked >= 7


def test_isolation_guide_never_prints_environment_values() -> None:
    text = (GUIDE_DIR / "isolation.md").read_text()
    code = "\n".join(re.findall(r"```(?:bash|dockerfile|json)\n(.*?)```", text, re.S))
    assert not re.search(r"(^|[|;&]\s*)(env|printenv|set)\s*($|\|)", code, re.M)
    for forbidden in ("docker.sock:", "--privileged", "--network=host", "-v $HOME", "-v ~/"):
        assert forbidden not in code, forbidden


def test_init_template_lists_the_default_identifier_keys() -> None:
    # users get no README: the template written by `ai-safe init` must carry the real default list
    from ai_safe.classifier import DEFAULT_IDENTIFIER_KEYS
    from ai_safe.config import DEFAULT_CONFIG_YAML

    m = re.search(r"# keys: \[(.*?)\]", DEFAULT_CONFIG_YAML, re.S)
    assert m
    listed = [k.strip(" #\n") for k in m.group(1).split(",")]
    assert listed == list(DEFAULT_IDENTIFIER_KEYS)


def test_docs_point_only_to_the_mcp_install() -> None:
    # a downloaded skill folder contains full-skills/ (premium), so nothing may recommend it
    agensi = PROJECT_ROOT / "packaging" / "agensi"
    docs = [PROJECT_ROOT / "README.md", agensi / "README.md", agensi / "SKILL.md",
            agensi / "references" / "after-install.md", agensi / "listing-example-output.md"]
    for doc in docs:
        text = doc.read_text()
        assert "api/install" not in text, doc.name
        assert "download the `ai-safe-setup` skill" not in text, doc.name
        assert "~/.claude/skills/ai-safe-setup" not in text, doc.name
    setup = (agensi / "SKILL.md").read_text()
    assert "**A. Through the Agensi MCP (the normal case):**" in setup
    assert "Never suggest downloading the skill folder" in setup
