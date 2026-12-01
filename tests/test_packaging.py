"""Packaging and licensing metadata checks."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from conftest import PROJECT_ROOT
from test_install_sh import _project, _run_install


def test_licence_is_proprietary() -> None:
    licence = (PROJECT_ROOT / "LICENSE").read_text(encoding="utf-8")
    lines = [line.strip() for line in licence.splitlines()]
    assert lines[0] == "ai-safe - Proprietary Licence"
    # The MIT heading and grant are gone; the licence may still mention that
    # versions before v1.0.4 remain under the MIT License.
    assert "MIT License" not in lines
    assert "Permission is hereby granted" not in licence

    pyproject = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'license = "LicenseRef-Proprietary"' in pyproject
    assert 'license-files = ["LICENSE"]' in pyproject


# --------------------------------------------------------------------------
# packaging/split/build.sh: export the three public repositories
# --------------------------------------------------------------------------

SPLIT_BUILD = PROJECT_ROOT / "packaging" / "split" / "build.sh"
SPLIT_NAMES = ("ai-safe-core", "ai-safe-skills-stub", "ai-safe-installer")
GIT_ID = ["-c", "user.name=ai-safe test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"]


def _require_tag() -> None:
    res = subprocess.run(
        ["git", "-C", str(PROJECT_ROOT), "describe", "--tags", "--abbrev=0"],
        capture_output=True, text=True,
    )
    if res.returncode != 0:
        pytest.skip("no release tag in this clone (shallow CI checkout)")


def _split_build(out: Path) -> subprocess.CompletedProcess[str]:
    _require_tag()
    env = {**os.environ, "AI_SAFE_ALLOW_DIRTY": "1", "AI_SAFE_SPLIT_OUT": str(out)}
    return subprocess.run(["bash", str(SPLIT_BUILD)], capture_output=True, text=True, env=env, timeout=120)


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["git", *GIT_ID, "-C", str(repo), *args], capture_output=True, text=True, check=True)


def _committed_repo(path: Path) -> Path:
    path.mkdir(parents=True)
    _git(path, "init", "-q")
    (path / "stale.txt").write_text("stale\n")
    _git(path, "add", "stale.txt")
    _git(path, "commit", "-q", "-m", "stale commit")
    return path


def test_split_build(tmp_path: Path) -> None:
    res = _split_build(tmp_path)
    assert res.returncode == 0, res.stderr

    core = tmp_path / "ai-safe-core"
    for rel in ("src/ai_safe/cli.py", "pyproject.toml", "README.md", "LICENSE", "VERSION"):
        assert (core / rel).is_file(), rel
    names = {p.name for p in core.rglob("*")}
    for unwanted in ("skill_templates", "tests", "docs", "examples", "__pycache__"):
        assert unwanted not in names, unwanted

    stub = tmp_path / "ai-safe-skills-stub"
    skills = sorted(p.name for p in (PROJECT_ROOT / "skills").iterdir())
    assert len(skills) == 6
    for name in skills:
        assert (stub / name / "SKILL.md").read_bytes() == (PROJECT_ROOT / "skills" / name / "SKILL.md").read_bytes()

    installer = tmp_path / "ai-safe-installer"
    assert os.access(installer / "install.sh", os.X_OK)
    assert (installer / "SECURITY.md").is_file()

    licence = (PROJECT_ROOT / "LICENSE").read_bytes()
    pyproject = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    version = next(line.split('"')[1] for line in pyproject.splitlines() if line.startswith("version = "))
    for name in SPLIT_NAMES:
        assert (tmp_path / name / "LICENSE").read_bytes() == licence, name
        assert (tmp_path / name / "README.md").is_file(), name
        lines = (tmp_path / name / "VERSION").read_text(encoding="utf-8").splitlines()
        assert lines[0] == f"ai-safe {version}"
        assert lines[1].startswith("release: v")

    work = tmp_path / "work"
    work.mkdir()
    inst = _run_install(work, installer, _project(work), [])
    assert inst.returncode == 0, inst.stderr
    assert "incomplete" not in (work / "pip.log").read_text()


def test_split_dev_build_is_marked_and_not_publishable(tmp_path: Path) -> None:
    res = _split_build(tmp_path)
    assert res.returncode == 0, res.stderr
    for name in SPLIT_NAMES:
        lines = (tmp_path / name / "VERSION").read_text(encoding="utf-8").splitlines()
        assert lines[2].startswith("commit: ")
        assert lines[3] == "build: development build (working tree, not a release)"
    assert "DEVELOPMENT BUILD - do not publish" in res.stdout
    assert "git tag" not in res.stdout
    assert "git push" not in res.stdout


def test_split_build_keeps_git_and_removes_stale(tmp_path: Path) -> None:
    core = _committed_repo(tmp_path / "ai-safe-core")
    res = _split_build(tmp_path)
    assert res.returncode == 0, res.stderr
    assert (core / ".git").is_dir()
    assert "stale commit" in _git(core, "log", "--oneline").stdout
    assert not (core / "stale.txt").exists()
    status = _git(core, "status", "--porcelain").stdout.splitlines()
    assert " D stale.txt" in status


def test_split_build_refuses_dirty_working_copy(tmp_path: Path) -> None:
    core = _committed_repo(tmp_path / "ai-safe-core")
    (core / "stale.txt").write_text("local edit\n")
    res = _split_build(tmp_path)
    assert res.returncode != 0
    assert "ai-safe-core" in res.stderr
    assert (core / "stale.txt").read_text() == "local edit\n"
    assert not (core / "src").exists()
    # Fail closed: no target is written when one of them is dirty.
    assert not (tmp_path / "ai-safe-skills-stub").exists()
    assert not (tmp_path / "ai-safe-installer").exists()


def test_public_dir_is_ignored() -> None:
    res = subprocess.run(["git", "-C", str(PROJECT_ROOT), "check-ignore", "-q", "github-repo/ai-safe-core/x"])
    assert res.returncode == 0
