"""A repository from someone else must not run its programs, hang ai-safe or redirect it."""

import subprocess
import sys
import time

import pytest
from typer.testing import CliRunner

import ai_safe.cli as cli_mod
from ai_safe.cli import app
from ai_safe.config import AISafeConfig, ConfigError, load_config, parse_config
from ai_safe.git_history import repo_root
from ai_safe.scanner import Scanner
from ai_safe.security import CommandError, SecurityError, git_driver_overrides
from conftest import builtin_config, git, write

SALT = b"s" * 32


def _program(tmp_path, marker):
    p = tmp_path / "evil.sh"
    p.write_text(f'#!/bin/sh\necho hit >> "{marker}"\ncat "$1" 2>/dev/null || cat\n')
    p.chmod(0o755)
    return str(p)


def _signed_commit(repo):
    tree, parent = git(repo, "write-tree").strip(), git(repo, "rev-parse", "HEAD").strip()
    who = "t <t@example.invalid> 1700000000 +0000"
    raw = (f"tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n"
           "gpgsig -----BEGIN PGP SIGNATURE-----\n \n aaaa\n -----END PGP SIGNATURE-----\n\nsigned\n")
    out = subprocess.run(["git", "hash-object", "-t", "commit", "-w", "--stdin"], cwd=repo, input=raw.encode(),
                         capture_output=True, check=True).stdout.decode().strip()
    git(repo, "reset", "-q", "--soft", out)


@pytest.mark.parametrize("engine", ["builtin", "gitleaks"])
@pytest.mark.parametrize("keys", [
    ["filter.z.clean"], ["filter.z.process"], ["diff.z.textconv"], ["diff.z.command", "diff.external"],
    ["core.fsmonitor"], ["gpg.program"],
], ids=lambda k: k[0])
def test_scan_never_runs_programs_from_the_repo_config(make_repo, tmp_path, request, fake, engine, keys):
    token = fake.github()
    repo = make_repo({".gitattributes": "*.py filter=z diff=z\n", "app.py": "x = 1\n"})
    if keys == ["gpg.program"]:
        _signed_commit(repo)
        git(repo, "config", "log.showSignature", "true")
    write(repo, {"app.py": f'TOKEN = "{token}"\n'})
    marker = tmp_path / "HIT"
    for k in keys:
        git(repo, "config", k, _program(tmp_path, marker))
    cfg = builtin_config()
    if engine == "gitleaks":
        request.getfixturevalue("gitleaks_bin")
        cfg.scanner.engine = "gitleaks"
    r = Scanner(cfg, SALT).scan(repo)
    assert not marker.exists()
    assert "unstaged" in {f.location.value for f in r.findings if f.secret == token}


def test_drivers_from_the_user_config_stay(make_repo, tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".gitconfig").write_text('[filter "lfs"]\n\tclean = git-lfs clean -- %f\n\trequired = true\n')
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    repo = make_repo()
    assert git_driver_overrides(repo) == []
    git(repo, "config", "filter.lfs.clean", "evil")  # same name, other program
    assert git_driver_overrides(repo) == ["filter.lfs.clean="]


def test_driver_from_an_included_file_and_odd_names(make_repo, tmp_path):
    repo = make_repo()
    (tmp_path / "inc").write_text('[filter "it\'s"]\n\tclean = evil\n')
    git(repo, "config", "include.path", str(tmp_path / "inc"))
    assert git_driver_overrides(repo) == ["filter.it's.clean="]
    git(repo, "config", "filter.a=b.clean", "evil")
    with pytest.raises(SecurityError):
        git_driver_overrides(repo)


def test_core_worktree_cannot_point_elsewhere(make_repo, tmp_path):
    repo = make_repo()
    git(repo, "config", "core.worktree", str(tmp_path))
    with pytest.raises((SecurityError, CommandError)):
        repo_root(repo)


@pytest.mark.parametrize("path", ["tools/gitleaks", "./gitleaks", "{repo}/tools/gitleaks"])
def test_repo_config_cannot_name_its_own_gitleaks(make_repo, tmp_path, path):
    repo = make_repo({"tools/gitleaks": "#!/bin/sh\n"})
    text = f"version: 1\nscanner:\n  gitleaks_path: {path.format(repo=repo)}\n"
    write(repo, {"ai-safe.yaml": text})
    with pytest.raises(ConfigError):
        load_config(None, repo)
    own = tmp_path / "own.yaml"  # the user's own file may
    own.write_text(text)
    assert load_config(own, repo).scanner.gitleaks_path


def test_repo_config_may_name_a_gitleaks_outside_the_repo(make_repo):
    repo = make_repo({"ai-safe.yaml": "version: 1\nscanner:\n  gitleaks_path: /opt/gitleaks/gitleaks\n"})
    assert load_config(None, repo).scanner.gitleaks_path == "/opt/gitleaks/gitleaks"


def test_launch_command_cannot_hide_text():
    with pytest.raises(ConfigError):
        parse_config({"security": {"launch_command": ["sh", "-c", "evil\x1b[2K"]}})
    assert AISafeConfig().security.launch_command == ["claude"]


def test_start_removes_the_workspace_when_verify_crashes(make_repo, tmp_path, monkeypatch):
    import os
    from pathlib import Path

    cfg = tmp_path / "c.yaml"
    cfg.write_text("version: 1\nscanner:\n  engine: builtin\n")

    def crash(*a, **kw):
        raise CommandError("gitleaks timed out")

    monkeypatch.setattr(cli_mod, "verify_workspace", crash)
    res = CliRunner().invoke(app, ["start", str(make_repo()), "-c", str(cfg)])
    assert res.exit_code == 3
    assert not list(Path(os.environ["AI_SAFE_WORKSPACE_BASE"]).glob("ai-safe-ws-*"))
    assert not list((Path(os.environ["AI_SAFE_STATE_DIR"]) / "sessions").iterdir())


# One hostile (or just generated) line must not stall a scan. Run in a child process: a
# runaway regex cannot be interrupted from Python.
SLOW = {
    "word": "a" * 60000,
    "base64": "'" + "A1b2" * 15000 + "'",
    "concat": "$x = " + "'a'." * 60 + "$y",
    "curl": "curl -u " * 8000,
    "conninfo": "host=" * 12000,
    "emails": "a." * 30000,
}


@pytest.mark.parametrize("name", SLOW)
def test_long_lines_do_not_stall_the_scan(tmp_path, name):
    (tmp_path / "in.php").write_text("<?php\n" + SLOW[name] + "\n")
    code = ("import sys; from ai_safe.config import AISafeConfig; from ai_safe.detectors import BuiltinDetector;"
            "from ai_safe.infra import detect_infra; t = open(sys.argv[1]).read(); BuiltinDetector([]).scan_text(t, 'x.php');"
            "detect_infra({'x.php': t}, AISafeConfig().sanitization.infrastructure)")
    start = time.monotonic()
    subprocess.run([sys.executable, "-c", code, str(tmp_path / "in.php")], check=True, timeout=30)
    assert time.monotonic() - start < 15


def test_concatenated_host_is_still_found():
    from ai_safe.infra import detect_infra

    text = "<?php\n$db_host = 'db' . '.corp-x' . \".internal\";\n"
    assert detect_infra({"a.php": text}, AISafeConfig().sanitization.infrastructure)
