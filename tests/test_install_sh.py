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
  if [ -f "$src/pyproject.toml" ] && [ -f "$src/src/ai_safe/cli.py" ]; then
    echo "complete $src" >> "$PIP_LOG"
  else
    echo "incomplete $src" >> "$PIP_LOG"
  fi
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
    shutil.copytree(PROJECT_ROOT / "stub-skills", src / "stub-skills")
    return src


def _set_read_only(root: Path, read_only: bool) -> None:
    for p in [root, *root.rglob("*")]:
        mode = p.stat().st_mode
        p.chmod(mode & ~0o222 if read_only else mode | stat.S_IWUSR)


@pytest.mark.parametrize("read_only", [False, True], ids=["writable", "read-only"])
@pytest.mark.parametrize("extra", [[], ["--php"]], ids=["plain", "php"])
def test_install_builds_outside_source_tree(tmp_path: Path, extra: list[str], read_only: bool) -> None:
    src = _source_copy(tmp_path)
    if read_only:
        _set_read_only(src, True)
    stubs = tmp_path / "stubs"
    stubs.mkdir()
    py = stubs / "python3.13"
    py.write_text(STUB_PYTHON)
    py.chmod(py.stat().st_mode | stat.S_IEXEC)
    project = tmp_path / "project"
    project.mkdir()
    subprocess.run(["git", "init", "-q", str(project)], check=True)
    pip_log = tmp_path / "pip.log"

    env = {
        "PATH": f"{stubs}:/usr/bin:/bin",
        "HOME": str(tmp_path / "home"),
        "PIP_LOG": str(pip_log),
    }
    try:
        res = subprocess.run(
            ["bash", str(src / "install.sh"), "--local", str(project), "--yes", "--no-gitleaks", *extra],
            capture_output=True, text=True, env=env, timeout=120,
        )
    finally:
        _set_read_only(src, False)  # let pytest clean up tmp_path
    assert res.returncode == 0, res.stderr

    calls = pip_log.read_text().split("\n")
    calls = [c for c in calls if c]
    assert len(calls) == 1
    status, built_from = calls[0].split(" ", 1)
    assert status == "complete"
    assert not Path(built_from).resolve().is_relative_to(src.resolve())
    assert not Path(built_from).exists(), "temporary build copy was not removed"
    assert not (src / "build").exists()
    assert not list(src.rglob("*.egg-info"))
    assert (project / ".claude" / "skills" / "ai-safe" / "SKILL.md").is_file()
    assert os.access(project / ".ai-safe" / "bin" / "ai-safe", os.X_OK)
