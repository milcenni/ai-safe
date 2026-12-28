"""Causes of a failed verification, kept failure reports and the committed-install warning."""

import json
import os
import stat
from pathlib import Path

import pytest
from typer.testing import CliRunner

import ai_safe.cli as cli_mod
from ai_safe.cli import app
from ai_safe.diagnostics import MAX_FAILURE_REPORTS, failure_reports, tracked_installs
from conftest import all_text, git, write

STATE = "AI_SAFE_STATE_DIR"
WORD = "JWT_SECRET"  # an ordinary word that ai-safe's own generated skill also uses


@pytest.fixture
def cfg(tmp_path):
    p = tmp_path / "builtin.yaml"
    p.write_text("version: 1\nscanner:\n  engine: builtin\n")
    return p


@pytest.fixture(autouse=True)
def leftover(monkeypatch):
    """ai-safe's own text is exempt from the known-value check; switch that off so that
    WORD is still a leftover value and verification fails."""
    monkeypatch.setattr("ai_safe.verifier.without_own_text", lambda rel, text: text)


def run(*args, **kw):
    return CliRunner().invoke(app, [str(a) for a in args], **kw)


def flat(text: str) -> str:
    return " ".join(text.split())


def state() -> Path:
    return Path(os.environ[STATE])


def no_workspace_left() -> bool:
    return not any(Path(os.environ["AI_SAFE_WORKSPACE_BASE"]).glob("ai-safe-ws-*"))


def test_start_names_the_origin_in_the_working_tree(make_repo, cfg):
    repo = make_repo({"app.py": f"x = 1\n{WORD} = '{WORD}'\n"})
    res = run("start", repo, "-c", cfg)
    out = flat(res.output)
    assert res.exit_code == 1 and no_workspace_left()
    assert "Why it failed:" in out and "found in app.py:2 (tracked)" in out
    assert "false positive" in out


def test_start_names_the_origin_in_git_history(make_repo, cfg):
    repo = make_repo({"old.py": f"{WORD} = '{WORD}'\n", "app.py": "x = 1\n"})
    commit = git(repo, "rev-parse", "HEAD").strip()[:12]
    git(repo, "rm", "-q", "old.py")
    git(repo, "commit", "-q", "-m", "remove")
    res = run("start", repo, "-c", cfg)
    assert res.exit_code == 1
    assert f"found in Git history old.py:1 (commit {commit})" in flat(res.output)


def test_failure_report_is_kept_private_and_without_values(make_repo, cfg, fake):
    key = fake.github()
    repo = make_repo({"app.py": f"{WORD} = '{WORD}'\nTOKEN = '{key}'\n"})
    res = run("start", repo, "-c", cfg)
    [report] = failure_reports(state())
    assert str(report) in res.output.replace("\n", "")
    assert stat.S_IMODE(report.stat().st_mode) == 0o600
    text = report.read_text()
    assert key not in text and key not in res.output
    doc = json.loads(text)
    assert doc["causes"] and not doc["verification"]["passed"] and '"fingerprint":' not in text
    assert any("app.py:1" in o for i in doc["verification"]["issues"] for o in i.get("origins", []))
    assert no_workspace_left() and not list((state() / "sessions").iterdir())


def test_workspace_removed_when_report_cannot_be_written(make_repo, cfg, monkeypatch):
    def fail(*a, **kw):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(cli_mod, "save_failure_report", fail)
    res = run("start", make_repo({"app.py": f"{WORD} = '{WORD}'\n"}), "-c", cfg)
    assert res.exit_code == 1 and "could not keep the failure report" in res.output
    assert no_workspace_left() and not list((state() / "sessions").iterdir())


def test_old_reports_are_pruned_and_cleanup_all_removes_them(make_repo, cfg):
    d = state() / "failures"
    d.mkdir(parents=True)
    for n in range(MAX_FAILURE_REPORTS + 2):
        (d / f"20200101T0000{n:02d}Z-ab.json").write_text("{}")
    (d / "notes.txt").write_text("mine\n")
    run("start", make_repo({"app.py": f"{WORD} = '{WORD}'\n"}), "-c", cfg)
    kept = failure_reports(state())
    assert len(kept) == MAX_FAILURE_REPORTS and not kept[-1].name.startswith("2020")
    res = run("cleanup", "--all", "--yes")  # no session is left, only reports
    assert res.exit_code == 0 and not failure_reports(state())
    assert (d / "notes.txt").exists()  # only ai-safe's own reports


def test_successful_start_keeps_no_report(make_repo, cfg):
    res = run("start", make_repo({"app.py": "x = 1\n"}), "-c", cfg)
    assert res.exit_code == 0, res.output
    assert "Why it failed" not in res.output and not failure_reports(state())


def test_verify_explains_for_the_developer_but_not_for_an_agent(make_repo, cfg, monkeypatch):
    repo = make_repo({"app.py": f"{WORD} = '{WORD}'\n"})
    assert run("sanitize", repo, "-c", cfg).exit_code == 0
    monkeypatch.chdir(repo)
    assert "found in app.py:1" in flat(run("verify", "-c", cfg).output)
    monkeypatch.setenv("AI_SAFE_AGENT", "1")
    res = run("verify", "-c", cfg)
    assert res.exit_code == 1 and "found in" not in flat(res.output)
    [verify_json] = state().glob("sessions/*/reports/verify.json")
    assert "origins" not in verify_json.read_text()


def test_resync_failure_is_explained(make_repo, cfg, monkeypatch):
    repo = make_repo({"app.py": "x = 1\n"})
    assert run("start", repo, "-c", cfg).exit_code == 0
    write(repo, {"app.py": f"{WORD} = '{WORD}'\n"})
    monkeypatch.chdir(repo)
    res = run("resync", "-c", cfg)
    assert res.exit_code == 1 and "found in app.py:1" in flat(res.output)


def test_origin_paths_never_name_a_term(make_repo, tmp_path):
    (tmp_path / "t.yaml").write_text("version: 1\nscanner:\n  engine: builtin\nsanitization:\n  terms:\n    enabled: true\n")
    repo = make_repo({"zorblax.py": f"{WORD} = '{WORD}'\n",
                      "ai-safe.terms.yaml": "terms:\n  - term: zorblax\n    replacement: product\n"})
    res = run("start", repo, "-c", tmp_path / "t.yaml")
    assert res.exit_code == 1, res.output
    why = res.output.split("Why it failed:")[1]
    assert "product.py:1" in flat(why) and "zorblax" not in why.lower()
    assert "zorblax" not in all_text(state() / "failures").lower()


def test_committed_install_warning(make_repo, cfg):
    repo = make_repo({".ai-safe/bin/ai-safe": "#!/bin/sh\n", "sub dir/.ai-safe/x": "x\n",
                      ".claude/ai-safe/x": "x\n", "docs/ai-safe/x.md": "x\n", "app.py": "x = 1\n"})
    assert tracked_installs(repo) == [".ai-safe", ".claude/ai-safe", "sub dir/.ai-safe"]
    before = git(repo, "status", "--porcelain")
    for command in ("scan", "start"):
        res = run(command, repo, "-c", cfg)
        out = flat(res.output)
        assert res.exit_code == 0, res.output
        assert "git rm -r --cached -- .ai-safe`" in out and "git rm -r --cached -- 'sub dir/.ai-safe'" in out
        assert out.index("Git tracks") < out.index("ai-safe scan ")  # before the scan result
    assert git(repo, "status", "--porcelain") == before  # the repository is never changed


def test_no_install_warning_when_ignored(make_repo, cfg):
    repo = make_repo({".gitignore": ".ai-safe/\n", ".ai-safe/x": "x\n", "app.py": "x = 1\n"})
    assert tracked_installs(repo) == []
    assert "Git tracks" not in run("start", repo, "-c", cfg).output
