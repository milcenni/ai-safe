"""The version and the release tag in the install instructions must stay in step."""

import re

from ai_safe import __version__
from conftest import PROJECT_ROOT


def test_version_is_the_same_everywhere():
    def text(name: str) -> str:
        return (PROJECT_ROOT / name).read_text(encoding="utf-8")

    assert re.search(r'^version = "(.+)"$', text("pyproject.toml"), re.M).group(1) == __version__
    assert f"`ai-safe {__version__}  (gitleaks:" in text("AGENTS.md")
    readme = text("README.md")
    clones = re.findall(r"^git clone .*$", readme, re.M)
    assert clones and all(f"--branch v{__version__} " in c for c in clones)
    assert set(re.findall(r"\bv\d+\.\d+\.\d+\b", readme)) == {f"v{__version__}"}
