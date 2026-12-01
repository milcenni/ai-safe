"""Packaging and licensing metadata checks."""

from __future__ import annotations

from conftest import PROJECT_ROOT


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
