"""install.sh must not write build artefacts into its own source tree.

install.sh may run from a read-only or shared copy of the source. pip builds setuptools projects in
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
[ "$1" = "-I" ] || { echo "python must run isolated (-I): $*" >&2; exit 1; }
shift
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
  echo "$*" >> "$PIP_LOG.args"
  for a; do last="$a"; done
  case "$last" in */requirements/*.txt) [ -f "$last" ] || exit 1; exit 0 ;; esac
  [ "$3" = "uninstall" ] && exit 0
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
    shutil.copytree(PROJECT_ROOT / "skills", src / "skills")
    shutil.copytree(PROJECT_ROOT / "requirements", src / "requirements")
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
    build, runtime, own, cleanup = (tmp_path / "pip.log.args").read_text().splitlines()
    for line, lock in ((build, "build.txt"), (runtime, "php.txt" if extra else "runtime.txt")):
        assert "--require-hashes" in line and line.endswith("/requirements/" + lock)
    assert "--no-index" in own and "--no-deps" in own and "--no-build-isolation" in own
    assert "uninstall" in cleanup and "setuptools" in cleanup
    assert (project / ".claude" / "skills" / "ai-safe" / "SKILL.md").is_file()
    assert os.access(project / ".ai-safe" / "bin" / "ai-safe", os.X_OK)


@pytest.mark.parametrize("link", [".ai-safe", ".ai-safe/bin/ai-safe", ".claude", ".claude/skills/ai-safe", ".gitignore"])
@pytest.mark.parametrize("action", [[], ["--uninstall"]], ids=["install", "uninstall"])
def test_local_install_refuses_planted_symlinks(tmp_path: Path, link: str, action: list[str]) -> None:
    victim = tmp_path / "victim"
    (victim / "venv").mkdir(parents=True)
    (victim / "venv" / "keep").write_text("mine")
    p = tmp_path / "project" / link
    p.parent.mkdir(parents=True)
    p.symlink_to(victim)
    res = subprocess.run(["bash", str(PROJECT_ROOT / "install.sh"), "--local", str(tmp_path / "project"), "--yes", *action],
                         capture_output=True, text=True, timeout=60)
    assert res.returncode == 1 and "is a symlink" in res.stderr
    assert (victim / "venv" / "keep").read_text() == "mine" and [x.name for x in victim.iterdir()] == ["venv"]


def test_locks_cover_the_declared_dependencies() -> None:
    import re
    import tomllib

    def locked(name: str) -> dict[str, str]:
        text = (PROJECT_ROOT / "requirements" / name).read_text()
        pins = dict(re.findall(r"^([A-Za-z0-9_.-]+)==([^ ;\\\n]+)", text, re.M))
        for block in re.split(r"(?m)^(?=[A-Za-z0-9])", text)[1:]:
            assert "--hash=sha256:" in block, block.splitlines()[0]
        return {k.lower().replace("_", "-"): v for k, v in pins.items()}

    def check(specs: list[str], pins: dict[str, str]) -> None:
        for spec in specs:
            name, minimum = spec.split(">=")
            have = pins[name.lower().replace("_", "-")]
            assert [int(x) for x in have.split(".")] >= [int(x) for x in minimum.split(".")], spec

    project = tomllib.loads((PROJECT_ROOT / "pyproject.toml").read_text())
    runtime, php = locked("runtime.txt"), locked("php.txt")
    check(project["project"]["dependencies"], runtime)
    check(project["project"]["optional-dependencies"]["php"], php)
    assert runtime.items() <= php.items()  # one version of everything, with and without --php
    check(["setuptools>=68"], locked("build.txt"))
    assert {"pip", "wheel"} <= locked("build.txt").keys()


def test_gitleaks_checksums_are_pinned() -> None:
    import re

    text = (PROJECT_ROOT / "install.sh").read_text()
    assert len(set(re.findall(r"echo ([0-9a-f]{64}) ;;", text))) == 4
    assert "checksums.txt" not in text  # never trust a checksum from the same download
