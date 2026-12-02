#!/usr/bin/env bash
# Export a release into the working copies of the three public repositories:
#
#   <out>/ai-safe-core/         src/ai_safe/ (without skill_templates/), pyproject.toml, LICENSE
#   <out>/ai-safe-skills-stub/  skills/<name>/SKILL.md as <name>/SKILL.md, LICENSE
#   <out>/ai-safe-installer/    install.sh, SECURITY.md, LICENSE
#
# Each repository also gets README.md (from packaging/split/README-*.md) and VERSION.
# <out> is $AI_SAFE_SPLIT_OUT, or $PUBLIC_DIR (packaging/release.conf) in the repository root.
# Only Git-tracked files are copied, so caches, virtual environments and local files never
# end up in a public repository; tests/, docs/ and examples/ are never exported.
#
# The working copies keep their own .git. This script never commits, tags or pushes: it
# prints the commands, and the developer runs them by hand.
#
# Sourceable: another build script can source this file and call split_gate and
# export_split <out_dir>. The main part below runs only when this file is executed.

SPLIT_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SPLIT_ROOT="$(cd "$SPLIT_HERE/../.." && pwd)"
# shellcheck source=../release.conf
. "$SPLIT_ROOT/packaging/release.conf"

# Paths whose content ends up in the public repositories (checked by the release gate).
SPLIT_PATHS=(src skills install.sh pyproject.toml LICENSE SECURITY.md packaging/split packaging/release.conf)

# split_gate [extra paths...]
# Set TAG and STATE. A release export comes from a clean HEAD tagged v<version of
# pyproject.toml>, so VERSION identifies exactly which release was published. The tag can stay
# local (this repository is private). AI_SAFE_ALLOW_DIRTY=1 always exports the working tree as
# a marked development build, even from a clean HEAD with the release tag (a tag that does not
# match the version is then only a warning).
split_gate() {
  local dirty version
  version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$SPLIT_ROOT/pyproject.toml")"
  [ -n "$version" ] || { echo "error: no version in pyproject.toml" >&2; return 1; }
  if [ "${AI_SAFE_ALLOW_DIRTY:-0}" = 1 ]; then
    TAG="$(git -C "$SPLIT_ROOT" describe --tags --abbrev=0 2>/dev/null)" \
      || { echo "error: no release tag found" >&2; return 1; }
    STATE="development build (working tree, not a release)"
    echo "warning: development build - do not publish this export" >&2
    [ "$TAG" = "v$version" ] \
      || echo "warning: tag $TAG does not match version $version in pyproject.toml (a release needs v$version)" >&2
    return 0
  fi
  # Clean = no modified, staged or untracked files in the exported paths.
  dirty="$(git -C "$SPLIT_ROOT" status --porcelain -- "${SPLIT_PATHS[@]}" "$@")" || return 1
  if TAG="$(git -C "$SPLIT_ROOT" describe --tags --exact-match HEAD 2>/dev/null)" && [ -z "$dirty" ]; then
    if [ "$TAG" = "v$version" ]; then
      STATE="release"
      return 0
    fi
    echo "error: release tag $TAG does not match version $version in pyproject.toml (expected v$version)." >&2
    return 1
  fi
  echo "error: release builds need a clean, tagged HEAD (checked: ${SPLIT_PATHS[*]}${*:+ $*})." >&2
  [ -z "$dirty" ] || printf '       uncommitted:\n%s\n' "$dirty" >&2
  echo "       Commit and tag first (git tag v$version), or set AI_SAFE_ALLOW_DIRTY=1 for a local test build." >&2
  return 1
}

# export_split <out_dir>
# Write the three repositories under <out_dir>/. Needs TAG and STATE (see split_gate).
# VERSION holds the version, the release tag and the build state, but no commit SHA of this
# (private) repository, so a packaging/agensi-only fix after the public push changes nothing
# in the public repositories. A development export is marked in VERSION (build: ...) and gets
# no publish steps. Runs in a subshell, so its options, traps and cd do not leak into a
# script that sources this file.
export_split() (
  set -euo pipefail
  out="${1:?usage: export_split <out_dir>}"
  : "${TAG:?export_split: run split_gate first}" "${STATE:?export_split: run split_gate first}"
  case "$out" in /*) ;; *) out="$PWD/$out" ;; esac
  out="${out%/}"
  if [ "$out" = "$SPLIT_ROOT/$PUBLIC_DIR" ]; then shown="$PUBLIC_DIR"; else shown="$out"; fi
  repos=("$REPO_CORE" "$REPO_STUB" "$REPO_INSTALLER")
  cd "$SPLIT_ROOT"

  command -v file >/dev/null || { echo "error: the 'file' tool is required" >&2; exit 1; }
  diff -r skills src/ai_safe/skill_templates >/dev/null \
    || { echo "error: skills/ and src/ai_safe/skill_templates/ differ" >&2; exit 1; }
  version="$(sed -n 's/^version = "\(.*\)"$/\1/p' pyproject.toml)"
  [ -n "$version" ] || { echo "error: no version in pyproject.toml" >&2; exit 1; }

  stage="$(mktemp -d)"
  trap 'rm -rf "$stage"' EXIT
  tree="$stage/tree"

  # copy_tracked <dest> <prefix> <pathspec>...: copy Git-tracked files into <dest>,
  # removing <prefix> from their paths. Refuses symlinks and tracked files that are missing.
  copy_tracked() {
    local dest="$1" prefix="$2" f rel n=0
    shift 2
    git ls-files -z -- "$@" > "$stage/list"
    while IFS= read -r -d '' f; do
      rel="${f#"$prefix"}"
      [ ! -L "$f" ] || { echo "error: symlink not exported: $f" >&2; return 1; }
      [ -f "$f" ] || { echo "error: tracked file missing from the working tree: $f" >&2; return 1; }
      mkdir -p "$dest/$(dirname "$rel")"
      cp "$f" "$dest/$rel"
      n=$((n + 1))
    done < "$stage/list"
    [ "$n" -gt 0 ] || { echo "error: no tracked files in: $*" >&2; return 1; }
  }

  copy_tracked "$tree/$REPO_CORE" "" src/ai_safe pyproject.toml LICENSE ':(exclude)src/ai_safe/skill_templates'
  cp packaging/split/README-core.md "$tree/$REPO_CORE/README.md"

  copy_tracked "$tree/$REPO_STUB" skills/ skills
  copy_tracked "$tree/$REPO_STUB" "" LICENSE
  cp packaging/split/README-skills-stub.md "$tree/$REPO_STUB/README.md"

  copy_tracked "$tree/$REPO_INSTALLER" "" install.sh SECURITY.md LICENSE
  chmod 0755 "$tree/$REPO_INSTALLER/install.sh"
  cp packaging/split/README-installer.md "$tree/$REPO_INSTALLER/README.md"

  for name in "${repos[@]}"; do
    printf 'ai-safe %s\nrelease: %s\nbuild: %s\n' "$version" "$TAG" "$STATE" > "$tree/$name/VERSION"
  done

  # Sanity checks on the staged trees
  for f in "$REPO_CORE/src/ai_safe/cli.py" "$REPO_CORE/pyproject.toml" \
           "$REPO_INSTALLER/install.sh" "$REPO_INSTALLER/SECURITY.md"; do
    [ -f "$tree/$f" ] || { echo "error: $f is missing from the export" >&2; exit 1; }
  done
  for d in skills/*/; do
    d="$(basename "$d")"
    [ -f "$tree/$REPO_STUB/$d/SKILL.md" ] || { echo "error: $REPO_STUB/$d/SKILL.md is missing" >&2; exit 1; }
  done
  [ ! -e "$tree/$REPO_CORE/src/ai_safe/skill_templates" ] \
    || { echo "error: skill_templates/ must not be exported" >&2; exit 1; }
  [ -z "$(find "$tree" -type l)" ] || { echo "error: symlinks in export" >&2; exit 1; }
  nonascii="$(find "$tree" -type f -exec file --mime-encoding {} + | grep -vE ':[[:space:]]+(us-ascii|utf-8)$' || true)"
  [ -z "$nonascii" ] || { echo "error: non-text files:" >&2; echo "$nonascii" >&2; exit 1; }

  # Check every target before touching any, so a refusal leaves all three untouched.
  for name in "${repos[@]}"; do
    target="$out/$name"
    if [ -L "$target" ] || { [ -e "$target" ] && [ ! -d "$target" ]; }; then
      echo "error: $shown/$name exists and is not a directory" >&2; exit 1
    fi
    if [ -e "$target/.git" ]; then
      changes="$(git -C "$target" status --porcelain)" \
        || { echo "error: cannot read the Git status of $shown/$name" >&2; exit 1; }
      [ -z "$changes" ] \
        || { echo "error: $name has uncommitted changes - commit or discard them in $shown/$name first" >&2; exit 1; }
    fi
  done

  # Replace everything except .git with the staged tree.
  for name in "${repos[@]}"; do
    target="$out/$name"
    mkdir -p "$target"
    find "$target" -mindepth 1 -maxdepth 1 ! -name .git -exec rm -rf {} +
    cp -R "$tree/$name/." "$target/"
  done

  echo "exported $TAG (ai-safe $version) to $shown/: ${repos[*]}"
  if [ "$STATE" != release ]; then
    # Never print publish steps for a working-tree export: the tag would name a different source.
    echo
    echo "DEVELOPMENT BUILD - do not publish: do not commit, tag or push these working copies."
    echo "VERSION says 'build: $STATE'."
    echo "When you are done testing, discard the export in each working copy"
    echo "(git checkout . && git clean -fd). To publish, commit this repository, create a"
    echo "release tag (vX.Y.Z) on that commit, and run this script again without AI_SAFE_ALLOW_DIRTY."
    exit 0
  fi
  echo
  echo "Next steps - run them yourself; this script never commits, tags or pushes:"
  for name in "${repos[@]}"; do
    target="$out/$name"
    echo
    echo "  # $name"
    echo "  cd $(printf '%q' "$target")"
    if [ ! -e "$target/.git" ]; then
      echo "  git init                                                   # once"
      echo "  git remote add origin git@github.com:$GITHUB_OWNER/$name.git   # once"
    fi
    echo "  git add -A"
    echo "  git commit -m \"ai-safe $version\""
    echo "  git tag $TAG"
    echo "  git push origin HEAD --tags"
  done
)

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  set -euo pipefail
  split_gate
  export_split "${AI_SAFE_SPLIT_OUT:-$SPLIT_ROOT/$PUBLIC_DIR}"
fi
