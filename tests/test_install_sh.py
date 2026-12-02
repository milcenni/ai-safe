"""install.sh must not write build artefacts into its own source tree.

When ai-safe is distributed as a skill (for example on agensi.io), install.sh runs from
the skill folder, which may be read-only or shared. pip builds setuptools projects in
place, so the installer has to build from a temporary copy. Python and pip are stubbed:
the test runs offline and only checks what install.sh hands to pip.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from conftest import PROJECT_ROOT

STUB_PYTHON = r"""#!/bin/sh
case "$1" in
  -c) exit 0 ;;
  -V) echo "Python 3.13.0"; exit 0 ;;
esac
if [ "$1" = "-m" ] && [ "$2" = "venv" ]; then
  mkdir -p "$3/bin"
  cp "$0" "$3/bin/python"
  printf '#!/bin/sh\n[ "$1" = version ] && echo "ai-safe 0.0.0  (gitleaks: not found)"\nexit 0\n' > "$3/bin/ai-safe"
  chmod +x "$3/bin/ai-safe"
  exit 0
fi
if [ "$1" = "-m" ] && [ "$2" = "pip" ]; then
  for a; do last="$a"; done
  [ "$last" = "pip" ] && exit 0
  src="${last%%\[*}"
  if [ -f "$src/pyproject.toml" ] && [ -f "$src/src/ai_safe/cli.py" ] \
     && [ -f "$src/src/ai_safe/skill_templates/ai-safe/SKILL.md" ]; then
    echo "complete $src" >> "$PIP_LOG"
  else
    echo "incomplete $src" >> "$PIP_LOG"
  fi
  ls "$src/src/ai_safe/skill_templates" > "$PIP_LOG.templates" 2>/dev/null
  mkdir -p "$src/build" "$src/src/ai_safe.egg-info" || exit 1   # what an in-tree setuptools build writes
  exit 0
fi
exit 0
"""


def _source_copy(dest: Path) -> Path:
    src = dest / "ai-safe-setup"
    src.mkdir()
    for name in ("install.sh", "pyproject.toml", "README.md", "LICENSE"):
        shutil.copy2(PROJECT_ROOT / name, src / name)
    shutil.copytree(PROJECT_ROOT / "src", src / "src", ignore=shutil.ignore_patterns("__pycache__", "*.egg-info"))
    shutil.copytree(PROJECT_ROOT / "skills", src / "skills")
    return src


def _split_copy(dest: Path) -> Path:
    """Lay out the three public repositories side by side, as the setup skill clones them."""
    core = dest / "ai-safe-core"
    core.mkdir()
    for name in ("pyproject.toml", "README.md", "LICENSE"):
        shutil.copy2(PROJECT_ROOT / name, core / name)
    shutil.copytree(
        PROJECT_ROOT / "src", core / "src",
        ignore=shutil.ignore_patterns("__pycache__", "*.egg-info", "skill_templates"),
    )
    stub = dest / "ai-safe-skills-stub"
    stub.mkdir()
    for skill in (PROJECT_ROOT / "skills").iterdir():
        (stub / skill.name).mkdir()
        shutil.copy2(skill / "SKILL.md", stub / skill.name / "SKILL.md")
    installer = dest / "ai-safe-installer"
    installer.mkdir()
    shutil.copy2(PROJECT_ROOT / "install.sh", installer / "install.sh")
    return installer


def _source_dirs(src: Path, layout: str) -> list[Path]:
    if layout == "monorepo":
        return [src]
    return [src.parent / name for name in ("ai-safe-installer", "ai-safe-core", "ai-safe-skills-stub")]


def _set_read_only(root: Path, read_only: bool) -> None:
    for p in [root, *root.rglob("*")]:
        mode = p.stat().st_mode
        p.chmod(mode & ~0o222 if read_only else mode | stat.S_IWUSR)


def _python_stub(tmp_path: Path) -> Path:
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    py = stubs / "python3.13"
    py.write_text(STUB_PYTHON)
    py.chmod(py.stat().st_mode | stat.S_IEXEC)
    return stubs


def _run_install(tmp_path: Path, src: Path, project: Path, extra: list[str]) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": f"{_python_stub(tmp_path)}:/usr/bin:/bin",
        "HOME": str(tmp_path / "home"),
        "PIP_LOG": str(tmp_path / "pip.log"),
    }
    return subprocess.run(
        ["bash", str(src / "install.sh"), "--local", str(project), "--yes", "--no-gitleaks", *extra],
        capture_output=True, text=True, env=env, timeout=120,
    )


def _project(tmp_path: Path) -> Path:
    project = tmp_path / "project"
    project.mkdir()
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    return project


@pytest.mark.parametrize("read_only", [False, True], ids=["writable", "read-only"])
@pytest.mark.parametrize("extra", [[], ["--php"]], ids=["plain", "php"])
@pytest.mark.parametrize("layout", ["monorepo", "split"])
def test_install_builds_outside_source_tree(tmp_path: Path, layout: str, extra: list[str], read_only: bool) -> None:
    src = _source_copy(tmp_path) if layout == "monorepo" else _split_copy(tmp_path)
    source_dirs = _source_dirs(src, layout)
    if read_only:
        for d in source_dirs:
            _set_read_only(d, True)
    project = _project(tmp_path)
    pip_log = tmp_path / "pip.log"
    try:
        res = _run_install(tmp_path, src, project, extra)
    finally:
        for d in source_dirs:
            _set_read_only(d, False)  # let pytest clean up tmp_path
    assert res.returncode == 0, res.stderr

    calls = pip_log.read_text().split("\n")
    calls = [c for c in calls if c]
    assert len(calls) == 1
    status, built_from = calls[0].split(" ", 1)
    assert status == "complete"
    for d in source_dirs:
        assert not Path(built_from).resolve().is_relative_to(d.resolve())
        assert not (d / "build").exists()
        assert not list(d.rglob("*.egg-info"))
    assert not Path(built_from).exists(), "temporary build copy was not removed"
    installed = project / ".claude" / "skills" / "ai-safe" / "SKILL.md"
    assert installed.read_bytes() == (PROJECT_ROOT / "skills" / "ai-safe" / "SKILL.md").read_bytes()
    assert os.access(project / ".ai-safe" / "bin" / "ai-safe", os.X_OK)


SPLIT_REPOS = {"core": ["ai-safe-core"], "stub": ["ai-safe-skills-stub"], "both": ["ai-safe-core", "ai-safe-skills-stub"]}


@pytest.mark.parametrize("missing", list(SPLIT_REPOS))
def test_split_layout_missing_repo_fails(tmp_path: Path, missing: str) -> None:
    src = _split_copy(tmp_path)
    for name in SPLIT_REPOS[missing]:
        shutil.rmtree(tmp_path / name)
    project = _project(tmp_path)
    res = _run_install(tmp_path, src, project, [])
    assert res.returncode != 0
    if missing == "both":
        assert (
            "ai-safe source not found: expected src/ here, or ai-safe-core and ai-safe-skills-stub "
            f"next to {src}"
        ) in res.stderr
    else:
        assert f"{SPLIT_REPOS[missing][0]} is missing" in res.stderr
    assert not (project / ".ai-safe").exists()
    assert not (project / ".claude").exists()


@pytest.mark.parametrize("name", ["README.md", "pyproject.toml"])
def test_split_layout_incomplete_core_fails(tmp_path: Path, name: str) -> None:
    src = _split_copy(tmp_path)
    (tmp_path / "ai-safe-core" / name).unlink()
    project = _project(tmp_path)
    res = _run_install(tmp_path, src, project, [])
    assert res.returncode != 0
    assert f"ai-safe source incomplete: {name} not found in {tmp_path / 'ai-safe-core'}" in res.stderr
    assert not (project / ".ai-safe").exists()


def test_uninstall_from_lone_installer(tmp_path: Path) -> None:
    src = _split_copy(tmp_path)
    shutil.rmtree(tmp_path / "ai-safe-core")
    shutil.rmtree(tmp_path / "ai-safe-skills-stub")
    project = _project(tmp_path)
    res = _run_install(tmp_path, src, project, ["--uninstall"])
    assert res.returncode == 0, res.stderr


@pytest.mark.parametrize("repo", ["ai-safe-installer", "ai-safe-core", "ai-safe-skills-stub"])
def test_split_layout_refuses_source_repo_as_project(tmp_path: Path, repo: str) -> None:
    src = _split_copy(tmp_path)
    project = tmp_path / repo
    res = _run_install(tmp_path, src, project, [])
    assert res.returncode != 0
    assert "install into your project, not into the ai-safe source tree" in res.stderr
    assert not (project / ".ai-safe").exists()


def test_split_layout_ships_only_stub_templates(tmp_path: Path) -> None:
    src = _split_copy(tmp_path)
    stale = tmp_path / "ai-safe-core" / "src" / "ai_safe" / "skill_templates" / "stale-skill"
    stale.mkdir(parents=True)
    (stale / "SKILL.md").write_text("stale\n")
    project = _project(tmp_path)
    res = _run_install(tmp_path, src, project, [])
    assert res.returncode == 0, res.stderr
    shipped = Path(f"{tmp_path / 'pip.log'}.templates").read_text().split()
    assert sorted(shipped) == sorted(p.name for p in (PROJECT_ROOT / "skills").iterdir())
