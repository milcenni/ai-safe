#!/usr/bin/env python3
"""Render the Agensi ai-safe-setup SKILL.md from its template.

The template holds three placeholders:

  @RELEASE_TAG@    the release tag (vX.Y.Z)
  @FETCH_BLOCK@    one fenced bash block that clones the public repositories at the tag into
                   a temporary directory and checks each commit SHA, the exact file list and
                   the SHA-256 checksums embedded in it; it prints AI_SAFE_SOURCE=<dir> last
  @PROJECT_BLOCK@  the text of project-block.md

Every input is validated against a strict character set, because the values end up in a
shell command that a user's AI agent runs. Any placeholder left after rendering is an error.

    python3 -I render_skill.py --template F --tag T --sums F --project-block F \\
        --repo NAME URL SHA [--repo NAME URL SHA ...]

writes the rendered SKILL.md to stdout. Standard library only.
"""

from __future__ import annotations

import argparse
import re
import sys

PLACEHOLDER = re.compile(r"@[A-Z_]+@")
TAG = re.compile(r"v[0-9][0-9A-Za-z._-]*")
NAME = re.compile(r"[a-z0-9][a-z0-9-]*")
URL = re.compile(r"(https|file)://[A-Za-z0-9._~/+-]+")
SHA = re.compile(r"[0-9a-f]{40}")
SUM_LINE = re.compile(r"([0-9a-f]{64})  ([A-Za-z0-9._+-]+(?:/[A-Za-z0-9._+-]+)+)")
BEGIN = "<!-- ai-safe-project:begin -->"
END = "<!-- ai-safe-project:end -->"
# The script is one argument to bash -c; Linux limits a single argument to 128 KiB.
MAX_SCRIPT = 100_000

# The fetch script. It runs in a fresh bash (bash -euc '...'), so set -e and exit never touch
# the caller's shell, and it works when the agent's shell is zsh or fish. It therefore holds
# no single quote and no double backslash. The checksum list lives in a shell variable and is
# piped to sha256sum -c -; it is never written to a file. The temporary directory is removed
# by the EXIT trap unless every check passed.
SCRIPT = """
set -eu
export LC_ALL=C GIT_TERMINAL_PROMPT=0 GIT_ATTR_NOSYSTEM=1
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
T=""
ok=0
cleanup() {
  if [ "$ok" = 1 ] || [ -z "$T" ]; then return 0; fi
  rm -rf "$T"
}
trap cleanup EXIT
trap "exit 1" HUP INT TERM
fail() {
  echo "ai-safe fetch failed: $*" >&2
  exit 1
}
if command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum "$@"; }
elif command -v shasum >/dev/null 2>&1; then
  sha() { shasum -a 256 "$@"; }
else
  fail "neither sha256sum nor shasum is installed"
fi
SUMS="@SUMS@"
T="$(mktemp -d)" || fail "cannot create a temporary directory"
@CLONES@
for r in @NAMES@; do
  want="$(printf "%s\\n" "$SUMS" | cut -c 67- | grep "^$r/" | sort)"
  have="$(cd "$T" && find "$r" -path "$r/.git" -prune -o -type f -print | sort)"
  odd="$(cd "$T" && find "$r" -path "$r/.git" -prune -o -type f -o -type d -o -print)"
  [ "$want" = "$have" ] || fail "$r: the files are not exactly the pinned file list"
  [ -z "$odd" ] || fail "$r: contains links or other entries that are not regular files"
done
if res="$(cd "$T" && printf "%s\\n" "$SUMS" | sha -c - 2>/dev/null)"; then :; else
  bad="$(printf "%s\\n" "$res" | grep -v ": OK$" | cut -d / -f 1 | sort -u | tr "\\n" " ")"
  fail "checksum mismatch in: $bad"
fi
ok=1
echo "AI_SAFE_SOURCE=$T"
"""

# No line-ending conversion on checkout (core.autocrlf, core.eol, a global or system attributes
# file), so the files are byte for byte what the checksums were computed over.
CLONE = """git -c advice.detachedHead=false -c core.autocrlf=false -c core.eol=lf -c core.attributesFile=/dev/null \\
  clone --quiet --depth 1 --branch @TAG@ @URL@ "$T/@NAME@" </dev/null \\
  || fail "@NAME@: git clone failed"
[ "$(git -C "$T/@NAME@" rev-parse HEAD)" = "@SHA@" ] \\
  || fail "@NAME@: the cloned commit is not the pinned commit\""""


def _check_repos(repos: list[tuple[str, str, str]]) -> list[str]:
    if not repos:
        raise ValueError("at least one repository is needed")
    names = [name for name, _, _ in repos]
    if len(set(names)) != len(names):
        raise ValueError("repository names must be unique")
    for name, url, sha in repos:
        if not NAME.fullmatch(name):
            raise ValueError(f"bad repository name: {name!r}")
        if not URL.fullmatch(url):
            raise ValueError(f"{name}: the clone URL must be https:// or file:// with safe characters only")
        if not SHA.fullmatch(sha):
            raise ValueError(f"{name}: the commit SHA must be 40 lowercase hex characters")
    return names


def _check_sums(sums: str, names: list[str]) -> list[str]:
    body = sums[:-1] if sums.endswith("\n") else sums
    lines = body.split("\n") if body else []
    paths = []
    for n, line in enumerate(lines, 1):
        m = SUM_LINE.fullmatch(line)
        if not m:
            raise ValueError(f"sums line {n} is not '<sha256>  <repository>/<path>' with safe characters only")
        parts = m.group(2).split("/")
        if parts[0] not in names:
            raise ValueError(f"sums line {n} names an unknown repository")
        if any(p in (".", "..", ".git") for p in parts):
            raise ValueError(f"sums line {n} has a '.', '..' or '.git' path component")
        paths.append(m.group(2))
    if not paths:
        raise ValueError("the checksum list is empty")
    if paths != sorted(paths) or len(set(paths)) != len(paths):
        raise ValueError("sums must be sorted by path (LC_ALL=C) without duplicates")
    return lines


def fetch_block(tag: str, repos: list[tuple[str, str, str]], sums: str) -> str:
    """The fenced bash block whose first line is ``# ai-safe fetch <tag>``."""
    if not TAG.fullmatch(tag):
        raise ValueError("the release tag must look like vX.Y.Z")
    names = _check_repos(repos)
    lines = _check_sums(sums, names)
    clones = "\n".join(
        CLONE.replace("@TAG@", tag).replace("@URL@", url).replace("@NAME@", name).replace("@SHA@", sha)
        for name, url, sha in repos
    )
    script = (
        SCRIPT.replace("@SUMS@", "\n".join(lines)).replace("@CLONES@", clones).replace("@NAMES@", " ".join(names))
    )
    if "'" in script or "\\\\" in script:
        raise ValueError("the fetch script must not contain a single quote or a double backslash")
    if len(script.encode()) > MAX_SCRIPT:
        raise ValueError("the fetch script is too large for one bash -c argument")
    return f"```bash\n# ai-safe fetch {tag}\nbash -euc '{script}'\n```"


def _check_project_block(text: str) -> str:
    text = text.rstrip("\n")
    if not (text.startswith(BEGIN + "\n") and text.endswith("\n" + END)):
        raise ValueError("the project block must start and end with its markers")
    if text.count(BEGIN) != 1 or text.count(END) != 1:
        raise ValueError("the project block must hold each marker exactly once")
    if "```" in text:
        raise ValueError("the project block must not contain a code fence")
    return text


def render_skill(template: str, tag: str, repos: list[tuple[str, str, str]], sums: str, project_block: str) -> str:
    """Render the SKILL.md template. Raises ValueError on bad input or a placeholder left over."""
    values = {
        "@RELEASE_TAG@": tag,
        "@FETCH_BLOCK@": fetch_block(tag, repos, sums),
        "@PROJECT_BLOCK@": _check_project_block(project_block),
    }
    unknown = sorted(set(PLACEHOLDER.findall(template)) - set(values))
    if unknown:
        raise ValueError(f"unknown placeholders in the template: {', '.join(unknown)}")
    for key in ("@FETCH_BLOCK@", "@PROJECT_BLOCK@"):
        if template.count(key) != 1:
            raise ValueError(f"the template must contain {key} exactly once")
    # One pass, so substituted text is never searched for placeholders again.
    out = PLACEHOLDER.sub(lambda m: values[m.group(0)], template)
    left = sorted(set(PLACEHOLDER.findall(out)))
    if left:
        raise ValueError(f"placeholders left after rendering: {', '.join(left)}")
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Render the ai-safe-setup SKILL.md for Agensi.")
    p.add_argument("--template", required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("--sums", required=True, help="sha256sum lines: <sha256>  <repository>/<path>")
    p.add_argument("--project-block", required=True)
    p.add_argument("--repo", action="append", nargs=3, metavar=("NAME", "URL", "SHA"), required=True)
    args = p.parse_args(argv)

    def read(path: str) -> str:
        with open(path, encoding="utf-8") as f:
            return f.read()

    try:
        out = render_skill(
            read(args.template), args.tag, [tuple(r) for r in args.repo], read(args.sums), read(args.project_block)
        )
    except (OSError, ValueError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
