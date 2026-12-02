"""Packaging and licensing metadata checks."""

from __future__ import annotations

import hashlib
import importlib.util
import os
import re
import secrets
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from ai_safe.detectors import BuiltinDetector
from ai_safe.workspace import has_agent_markers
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


def _dev_export(out: Path, tag: str = "v9.9.9") -> subprocess.CompletedProcess[str]:
    """Source build.sh and export in development state, whatever tag HEAD has (or none)."""
    script = '. "$1" && TAG="$2" && STATE="development build (working tree, not a release)" && export_split "$3"'
    return subprocess.run(
        ["bash", "-c", script, "_", str(SPLIT_BUILD), tag, str(out)],
        capture_output=True, text=True, timeout=120,
    )


def test_split_dev_build_is_marked_and_not_publishable(tmp_path: Path) -> None:
    res = _dev_export(tmp_path)
    assert res.returncode == 0, res.stderr
    for name in SPLIT_NAMES:
        lines = (tmp_path / name / "VERSION").read_text(encoding="utf-8").splitlines()
        # No private commit SHA: a packaging/agensi-only fix after the public push then needs
        # only the private tag moved, not a new public commit.
        assert lines == [f"ai-safe {_version()}", "release: v9.9.9",
                         "build: development build (working tree, not a release)"]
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


# --------------------------------------------------------------------------
# packaging/agensi: the ai-safe-setup skill and its pinned fetch block
# --------------------------------------------------------------------------

AGENSI = PROJECT_ROOT / "packaging" / "agensi"
RENDER = AGENSI / "render_skill.py"
AGENSI_BUILD = AGENSI / "build.sh"
PROJECT_BLOCK = AGENSI / "project-block.md"
PLACEHOLDER = re.compile(r"@[A-Z_]+@")
FETCH_BLOCK = re.compile(r"^```bash\n(# ai-safe fetch [^\n]*\n.*?)^```$", re.M | re.S)
FULL_SKILLS = sorted(p.name for p in (AGENSI / "skills").iterdir())
ZERO_SHA = "0" * 40


def _render_module():
    spec = importlib.util.spec_from_file_location("render_skill", RENDER)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    saved, sys.dont_write_bytecode = sys.dont_write_bytecode, True  # no __pycache__ in packaging/
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.dont_write_bytecode = saved
    return mod


def _fetch_block(skill: str) -> str:
    blocks = FETCH_BLOCK.findall(skill)
    assert len(blocks) == 1, "expected exactly one fetch block"
    return blocks[0]


def _bash_syntax_ok(script: str) -> None:
    res = subprocess.run(["bash", "-n"], input=script, capture_output=True, text=True)
    assert res.returncode == 0, res.stderr


def _fake_render_inputs(tag: str = "v9.9.9"):
    repos = [(name, f"https://example.invalid/{name}.git", secrets.token_hex(20)) for name in SPLIT_NAMES]
    sums = (
        f"{secrets.token_hex(32)}  ai-safe-core/LICENSE\n"
        f"{secrets.token_hex(32)}  ai-safe-installer/install.sh\n"
    )
    return tag, repos, sums


def test_render_replaces_all_placeholders() -> None:
    template = (AGENSI / "SKILL.md").read_text(encoding="utf-8")
    assert BuiltinDetector().scan_text(template, "SKILL.md") == []
    tag, repos, sums = _fake_render_inputs()
    out = _render_module().render_skill(template, tag, repos, sums, PROJECT_BLOCK.read_text(encoding="utf-8"))
    assert PLACEHOLDER.search(out) is None
    for _, _, sha in repos:
        assert out.count(sha) == 1
    block = _fetch_block(out)
    assert block.splitlines()[0] == f"# ai-safe fetch {tag}"
    _bash_syntax_ok(block)
    assert "<!-- ai-safe-project:begin -->" in out


def test_render_rejects_unknown_placeholder() -> None:
    template = "@RELEASE_TAG@\n@FETCH_BLOCK@\n@PROJECT_BLOCK@\n@NOPE@\n"
    tag, repos, sums = _fake_render_inputs()
    with pytest.raises(ValueError, match="NOPE"):
        _render_module().render_skill(template, tag, repos, sums, PROJECT_BLOCK.read_text(encoding="utf-8"))


@pytest.mark.parametrize("bad", ["tag", "url_quote", "sha", "sums_order", "sums_repo", "sums_dotdot"])
def test_render_rejects_bad_input(bad: str) -> None:
    template = (AGENSI / "SKILL.md").read_text(encoding="utf-8")
    tag, repos, sums = _fake_render_inputs()
    h = secrets.token_hex(32)
    if bad == "tag":
        tag = "v1; rm -rf ~"
    elif bad == "url_quote":
        repos[0] = (repos[0][0], "https://example.invalid/x'.git", repos[0][2])
    elif bad == "sha":
        repos[0] = (repos[0][0], repos[0][1], "abc")
    elif bad == "sums_order":
        sums = "".join(reversed(sums.splitlines(keepends=True)))
    elif bad == "sums_repo":
        sums += f"{h}  other-repo/x.py\n"
    elif bad == "sums_dotdot":
        sums += f"{h}  ai-safe-installer/../x\n"
    with pytest.raises(ValueError):
        _render_module().render_skill(template, tag, repos, sums, PROJECT_BLOCK.read_text(encoding="utf-8"))


def test_setup_skill_routes_companion_skills() -> None:
    # The stubs load ai-safe-setup for their full text; it must send them to their file before
    # the agent reaches the installation procedure.
    text = (AGENSI / "SKILL.md").read_text(encoding="utf-8")
    route = text.index("## Loaded by a companion skill")
    assert route < text.index("## Procedure")
    assert "skills/<name>/SKILL.md" in text[route:]
    for name in FULL_SKILLS:
        assert f"`{name}`" in text
    block = PROJECT_BLOCK.read_text(encoding="utf-8")
    assert "get_skill ai-safe-setup" in block and "skills/" in block


def test_project_block_markers_unique() -> None:
    text = PROJECT_BLOCK.read_text(encoding="utf-8")
    assert text.startswith("<!-- ai-safe-project:begin -->\n")
    assert text.endswith("<!-- ai-safe-project:end -->\n")
    assert text.count("<!-- ai-safe-project:begin -->") == 1
    assert text.count("<!-- ai-safe-project:end -->") == 1
    assert has_agent_markers(text) is False
    assert BuiltinDetector().scan_text(text, "x") == []
    assert "rotation" in text
    assert "Never repeat" in text
    assert "```" not in text


def _sums(export: Path) -> str:
    files = sorted(
        str(p.relative_to(export))
        for name in SPLIT_NAMES
        for p in (export / name).rglob("*")
        if p.is_file() and ".git" not in p.relative_to(export).parts
    )
    return "".join(f"{hashlib.sha256((export / f).read_bytes()).hexdigest()}  {f}\n" for f in files)


def _render_cli(tmp_path: Path, tag: str, repos: list[tuple[str, str, str]], sums: str) -> str:
    sums_file = tmp_path / "sums.txt"
    sums_file.write_text(sums)
    cmd = [
        sys.executable, "-I", str(RENDER), "--template", str(AGENSI / "SKILL.md"), "--tag", tag,
        "--sums", str(sums_file), "--project-block", str(PROJECT_BLOCK),
    ]
    for repo in repos:
        cmd += ["--repo", *repo]
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert res.returncode == 0, res.stderr
    return res.stdout


def _path_without_sha256sum(tmp_path: Path) -> tuple[str, Path]:
    """A PATH with every tool of the current one except sha256sum; shasum logs its use."""
    bindir = tmp_path / "nosha"
    bindir.mkdir()
    for entry in os.environ.get("PATH", "").split(os.pathsep):
        d = Path(entry)
        if not entry or not d.is_dir():
            continue
        for exe in d.iterdir():
            link = bindir / exe.name
            if exe.name in ("sha256sum", "shasum") or link.exists() or link.is_symlink():
                continue
            link.symlink_to(exe)
    log = tmp_path / "shasum.log"
    real = shutil.which("shasum")
    shasum = bindir / "shasum"
    shasum.write_text(f'#!/bin/sh\necho used >> "{log}"\nexec "{real}" "$@"\n')
    shasum.chmod(0o755)
    path = str(bindir)
    assert shutil.which("sha256sum", path=path) is None
    return path, log


FETCH_FAILURES = {
    "extra_file": "ai-safe-core: the files are not exactly the pinned file list",
    "moved_tag": "ai-safe-core: the cloned commit is not the pinned commit",
    "changed_file": "checksum mismatch in: ai-safe-core",
}


@pytest.mark.parametrize("case", ["ok", "extra_file", "moved_tag", "changed_file", "no_sha256sum", "crlf_config"])
def test_fetch_block_end_to_end(tmp_path: Path, case: str) -> None:
    if case == "no_sha256sum" and shutil.which("shasum") is None:
        pytest.skip("shasum is not installed")
    tag = "v9.9.9"
    export = tmp_path / "export"
    res = _dev_export(export, tag)
    assert res.returncode == 0, res.stderr
    sums = _sums(export)

    repos = []
    for name in SPLIT_NAMES:
        repo = export / name
        _git(repo, "init", "-q")
        if case == "extra_file" and name == "ai-safe-core":
            (repo / "src" / "ai_safe" / "evil.py").write_text("print('not part of the release')\n")
        if case == "changed_file" and name == "ai-safe-core":
            with (repo / "src" / "ai_safe" / "cli.py").open("a") as f:
                f.write("# not part of the release\n")
        _git(repo, "add", "-A")
        _git(repo, "commit", "-q", "-m", "release")
        _git(repo, "tag", "-a", "-m", tag, tag)
        repos.append((name, f"file://{repo}", _git(repo, "rev-parse", "HEAD").stdout.strip()))
    skill = _render_cli(tmp_path, tag, repos, sums)
    if case == "moved_tag":
        core = export / "ai-safe-core"
        _git(core, "commit", "-q", "--allow-empty", "-m", "moved")
        _git(core, "tag", "-f", "-a", "-m", tag, tag)

    tmp = tmp_path / "tmp"
    tmp.mkdir()
    block = tmp_path / "fetch.sh"
    block.write_text(_fetch_block(skill))
    env = {**os.environ, "TMPDIR": str(tmp)}
    log = None
    if case == "no_sha256sum":
        env["PATH"], log = _path_without_sha256sum(tmp_path)
    if case == "crlf_config":
        # A buyer whose Git converts line endings on checkout must not see a checksum mismatch.
        home = tmp_path / "home"
        home.mkdir()
        attributes = home / "gitattributes"
        attributes.write_text("* text eol=crlf\n")
        (home / ".gitconfig").write_text(f"[core]\n\tautocrlf = true\n\tattributesFile = {attributes}\n")
        env["HOME"] = str(home)
        env.pop("XDG_CONFIG_HOME", None)
    res = subprocess.run(["bash", str(block)], capture_output=True, text=True, env=env, timeout=120)

    if case in FETCH_FAILURES:
        assert res.returncode != 0
        assert "AI_SAFE_SOURCE=" not in res.stdout
        assert FETCH_FAILURES[case] in res.stderr
        assert "not part of the release" not in res.stdout + res.stderr
        assert list(tmp.iterdir()) == []
        return

    assert res.returncode == 0, res.stderr
    assert "detached" not in (res.stdout + res.stderr).lower()
    last = res.stdout.strip().splitlines()[-1]
    assert last.startswith("AI_SAFE_SOURCE=")
    src = Path(last.split("=", 1)[1])
    assert list(tmp.iterdir()) == [src]
    assert sorted(p.name for p in src.iterdir()) == sorted(SPLIT_NAMES)
    if log is not None:
        assert log.read_text().strip(), "shasum was not used"

    work = tmp_path / "work"
    work.mkdir()
    inst = _run_install(work, src / "ai-safe-installer", _project(work), [])
    assert inst.returncode == 0, inst.stderr
    pip_log = (work / "pip.log").read_text()
    assert "complete" in pip_log and "incomplete" not in pip_log


def test_agensi_dev_build(tmp_path: Path) -> None:
    _require_tag()
    out = tmp_path / "agensi"
    env = {**os.environ, "AI_SAFE_ALLOW_DIRTY": "1", "AI_SAFE_AGENSI_OUT": str(out)}
    res = subprocess.run(["bash", str(AGENSI_BUILD)], capture_output=True, text=True, env=env, timeout=180)
    assert res.returncode == 0, res.stderr
    assert "development build" in res.stderr

    setup = out / "ai-safe-setup"
    files = sorted(str(p.relative_to(setup)) for p in setup.rglob("*") if p.is_file())
    assert files == sorted(
        ["README.md", "SKILL.md", "references/after-install.md", *(f"skills/{n}/SKILL.md" for n in FULL_SKILLS)]
    )
    skill = (setup / "SKILL.md").read_text(encoding="utf-8")
    assert PLACEHOLDER.search(skill) is None
    assert skill.count(ZERO_SHA) == 3
    block = _fetch_block(skill)
    _bash_syntax_ok(block)
    assert "ai-safe-core/src/ai_safe/cli.py" in block
    assert "ai-safe-installer/install.sh" in block
    assert "build: development" in (setup / "README.md").read_text(encoding="utf-8")

    # Agensi takes one zip per listing: the full skills ride along unchanged under skills/.
    for name in FULL_SKILLS:
        src = (AGENSI / "skills" / name / "SKILL.md").read_bytes()
        assert (setup / "skills" / name / "SKILL.md").read_bytes() == src
    assert sorted(p.name for p in out.iterdir()) == ["ai-safe-setup", "ai-safe-setup.zip"]
    with zipfile.ZipFile(out / "ai-safe-setup.zip") as z:
        names = z.namelist()
    assert sorted(names) == sorted(f"ai-safe-setup/{f}" for f in files)
    assert sorted(n for n in names if n.endswith("SKILL.md")) == sorted(
        ["ai-safe-setup/SKILL.md", *(f"ai-safe-setup/skills/{n}/SKILL.md" for n in FULL_SKILLS)]
    )
    assert not any(n.endswith(("SHA256SUMS", ".py", "install.sh")) for n in names)


def _github_owner() -> str:
    conf = (PROJECT_ROOT / "packaging" / "release.conf").read_text(encoding="utf-8")
    return next(line.split("=", 1)[1].strip() for line in conf.splitlines() if line.startswith("GITHUB_OWNER="))


def _set_origin(copy: Path, origin: Path, url: str) -> None:
    """origin names the public repository; insteadOf sends Git to the local bare repository."""
    _git(copy, "config", "remote.origin.url", url)
    _git(copy, "config", f"url.file://{origin}.insteadOf", url)


def _published_copy(tmp_path: Path, fresh: Path, name: str, tag: str, push_tag: bool, url: str) -> Path:
    copy = tmp_path / "copies" / name
    shutil.copytree(fresh / name, copy)
    origin = tmp_path / "origin.git"
    subprocess.run(["git", "init", "-q", "--bare", str(origin)], check=True)
    _git(copy, "init", "-q")
    _git(copy, "add", "-A")
    _git(copy, "commit", "-q", "-m", "release")
    _git(copy, "tag", "-a", "-m", tag, tag)
    _git(copy, "remote", "add", "origin", url)
    _set_origin(copy, origin, url)
    _git(copy, "push", "-q", "origin", "HEAD:refs/heads/main")
    if push_tag:
        _git(copy, "push", "-q", "origin", tag)
    return copy


RELEASE_CHECK_FAILURES = {
    "tag_not_pushed": "on origin does not point at HEAD",
    "untracked": "uncommitted, untracked or ignored files",
    "stale": "differs from a fresh export",
    "wrong_origin": "origin is not",
    "assume_unchanged": "a clone of tag v9.9.9 differs from the working copy",
}


@pytest.mark.parametrize("case", ["ok_ssh_alias", "ok_https", *RELEASE_CHECK_FAILURES])
def test_agensi_release_checks(tmp_path: Path, case: str) -> None:
    tag = "v9.9.9"
    name = "ai-safe-installer"
    owner = _github_owner()
    url = f"https://github.com/{owner}/{name}.git" if case == "ok_https" else f"git@gh-alias:{owner}/{name}.git"
    fresh = tmp_path / "fresh"
    assert _dev_export(fresh, tag).returncode == 0
    copy = _published_copy(tmp_path, fresh, name, tag, push_tag=case != "tag_not_pushed", url=url)
    if case == "untracked":
        (copy / "notes.txt").write_text("local\n")
    if case in ("stale", "assume_unchanged"):
        (copy / "README.md").write_text("older release\n")
        _git(copy, "commit", "-q", "-am", "stale")
        _git(copy, "tag", "-f", "-a", "-m", tag, tag)
        _git(copy, "push", "-q", "-f", "origin", "HEAD:refs/heads/main", tag)
    if case == "assume_unchanged":
        # The working tree shows the current export, but the tagged commit holds an old file.
        shutil.copy2(fresh / name / "README.md", copy / "README.md")
        _git(copy, "update-index", "--assume-unchanged", "README.md")
        assert _git(copy, "status", "--porcelain", "--ignored").stdout == ""
    if case == "wrong_origin":
        _set_origin(copy, tmp_path / "origin.git", f"git@github.com:someone-else/{name}.git")
    clones = tmp_path / "clones"
    clones.mkdir()
    script = '. "$1" && TAG="$2" && verify_working_copy "$3" "$4" "$5" "$6"'
    res = subprocess.run(
        ["bash", "-c", script, "_", str(AGENSI_BUILD), tag, name, str(copy), str(fresh), str(clones)],
        capture_output=True, text=True, timeout=60,
    )
    if case in RELEASE_CHECK_FAILURES:
        assert res.returncode != 0
        assert f"error: {name}: " in res.stderr
        assert RELEASE_CHECK_FAILURES[case] in res.stderr
        assert res.stdout == ""
        return
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip() == _git(copy, "rev-parse", "HEAD").stdout.strip()
    # The checksums come from the clone, which holds exactly the working copy's files.
    sums = {p.relative_to(clones / name): p.read_bytes() for p in (clones / name).rglob("*")
            if p.is_file() and ".git" not in p.relative_to(clones / name).parts}
    assert sums == {p.relative_to(copy): p.read_bytes() for p in copy.rglob("*")
                    if p.is_file() and ".git" not in p.relative_to(copy).parts}


def _tagged_clone(tmp_path: Path, tag: str) -> Path:
    """A throwaway clone of this repository with one extra commit tagged ``tag`` (the real
    repository is never tagged)."""
    clone = tmp_path / "clone"
    # --no-tags: the repository may already carry ``tag`` (a release checkout), and only the
    # extra commit may carry it here.
    subprocess.run(["git", "clone", "-q", "--no-tags", str(PROJECT_ROOT), str(clone)], check=True)
    # Test the working tree's build scripts, not the last committed ones.
    shutil.rmtree(clone / "packaging" / "split")
    shutil.copytree(SPLIT_BUILD.parent, clone / "packaging" / "split")
    shutil.copy2(PROJECT_ROOT / "packaging" / "release.conf", clone / "packaging" / "release.conf")
    _git(clone, "add", "-A", "packaging/split", "packaging/release.conf")
    _git(clone, "commit", "-q", "--allow-empty", "-m", "release candidate")
    _git(clone, "tag", tag)
    return clone


def _version() -> str:
    pyproject = (PROJECT_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    return next(line.split('"')[1] for line in pyproject.splitlines() if line.startswith("version = "))


@pytest.mark.parametrize("case", ["match", "match_dev", "mismatch", "mismatch_dev"])
def test_release_tag_must_match_version(tmp_path: Path, case: str) -> None:
    tag = f"v{_version()}" if case.startswith("match") else "v0.0.1"
    clone = _tagged_clone(tmp_path, tag)
    out = tmp_path / "out"
    env = {**os.environ, "AI_SAFE_SPLIT_OUT": str(out)}
    env.pop("AI_SAFE_ALLOW_DIRTY", None)
    if case.endswith("_dev"):
        env["AI_SAFE_ALLOW_DIRTY"] = "1"
    res = subprocess.run(
        ["bash", str(clone / "packaging" / "split" / "build.sh")], capture_output=True, text=True, env=env, timeout=120,
    )
    if case == "mismatch":
        assert res.returncode != 0
        assert f"release tag v0.0.1 does not match version {_version()}" in res.stderr
        assert not out.exists()
        return
    assert res.returncode == 0, res.stderr
    version_file = (out / "ai-safe-core" / "VERSION").read_text(encoding="utf-8")
    if case == "match":
        assert version_file == f"ai-safe {_version()}\nrelease: {tag}\nbuild: release\n"
        assert "warning" not in res.stderr
        assert f"git tag {tag}" in res.stdout
        return
    # AI_SAFE_ALLOW_DIRTY=1 always marks the export, even from a clean HEAD with the right tag.
    assert version_file == f"ai-safe {_version()}\nrelease: {tag}\nbuild: development build (working tree, not a release)\n"
    assert "DEVELOPMENT BUILD - do not publish" in res.stdout
    assert "git tag" not in res.stdout
    assert "git push" not in res.stdout
    assert ("does not match version" in res.stderr) == (case == "mismatch_dev")
