#!/usr/bin/env bash
# Build the Agensi upload in dist/agensi/:
#
#   ai-safe-setup/      SKILL.md (rendered by render_skill.py with each public repository's
#                       pinned commit SHA and the SHA-256 checksum list), README.md, references/,
#                       skills/<name>/SKILL.md (the six full skills, copied unchanged from
#                       packaging/agensi/skills/)
#   ai-safe-setup.zip   the upload: one zip with the folder at its top level
#
# Agensi takes one zip per listing, so the full skills ship inside ai-safe-setup. The stubs on
# disk load them with `get_skill ai-safe-setup` and follow its skills/<name>/SKILL.md. Nothing
# on Agensi is written to disk, so these nested files never trigger as skills of their own.
#
# No source code goes to Agensi. The setup skill tells the user's agent to clone the three
# public repositories at the release tag and to check them against the pinned values.
#
# Release mode (the default) builds from the working copies in $PUBLIC_DIR/<name>
# (packaging/release.conf), after packaging/split/build.sh exported them and the developer
# committed, tagged and pushed them. Every working copy must:
#   - be its own Git repository, with no uncommitted, untracked or ignored files;
#   - have HEAD tagged with this repository's release tag;
#   - equal a fresh export of this repository (so what was pushed is the current source);
#   - have origin set to https://github.com/<owner>/<name>.git or its SSH form
#     (git@github.com:<owner>/<name>.git, or git@<host alias>:<owner>/<name>.git);
#   - have that tag on origin pointing at HEAD (git ls-remote: the build's only network call).
# The checksums are computed over a local clone of the tag (what a user's clone delivers),
# which must equal the working copy.
# Any failed check stops the build and names the repository.
#
# AI_SAFE_ALLOW_DIRTY=1 builds a development package from a temporary export instead, with
# forty zeros as commit SHAs (its fetch block always fails). Never upload it.
# AI_SAFE_AGENSI_OUT overrides the output directory (default: dist/agensi).
#
# Sourceable: the tests source this file and call verify_working_copy. The main part runs only
# when this file is executed.

AGENSI_HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Defines SPLIT_ROOT, the release.conf settings, split_gate and export_split.
# shellcheck source=../split/build.sh
. "$AGENSI_HERE/../split/build.sh"

ZERO_SHA=0000000000000000000000000000000000000000

# verify_working_copy <name> <copy> <fresh_export_dir> <clone_dir>
# Release checks for one public working copy (see above). Needs TAG. Clones the tag into
# <clone_dir>/<name> for the checksums and prints HEAD's SHA.
verify_working_copy() (
  set -euo pipefail
  name="$1" copy="$2" fresh="$3" clones="$4"
  die() { echo "error: $name: $*" >&2; exit 1; }
  : "${TAG:?verify_working_copy: TAG is not set}"

  [ -d "$copy" ] || die "$copy is missing (run packaging/split/build.sh first)"
  top="$(git -C "$copy" rev-parse --show-toplevel 2>/dev/null)" || die "$copy is not a Git repository"
  # Without its own .git, git would find this (private) repository instead.
  [ "$top" = "$(cd "$copy" && pwd -P)" ] || die "$copy is not its own Git repository"
  status="$(git -C "$copy" status --porcelain --ignored)" || die "cannot read the Git status of $copy"
  [ -z "$status" ] || die "the working copy has uncommitted, untracked or ignored files - commit or remove them"
  head="$(git -C "$copy" rev-parse --verify HEAD)" || die "the working copy has no commit"
  tagged="$(git -C "$copy" rev-parse -q --verify "refs/tags/$TAG^{commit}")" || die "tag $TAG is missing - tag HEAD"
  [ "$tagged" = "$head" ] || die "tag $TAG does not point at HEAD"
  links="$(find "$copy" -path "$copy/.git" -prune -o -type l -print)"
  [ -z "$links" ] || die "the working copy contains symlinks"
  diff -r --exclude=.git "$fresh/$name" "$copy" >/dev/null \
    || die "the working copy differs from a fresh export of this repository - run packaging/split/build.sh, then commit, tag and push"
  # The configured URL, not insteadOf-expanded: it must name the public repository.
  url="$(git -C "$copy" config --get remote.origin.url)" || die "the working copy has no origin remote"
  host="${url#git@}"
  host="${host%%:*}"
  case "$url" in
    "https://github.com/$GITHUB_OWNER/$name.git") ;;
    "git@$host:$GITHUB_OWNER/$name.git")
      printf '%s\n' "$host" | grep -qE '^[A-Za-z0-9._-]+$' || die "origin is not $GITHUB_OWNER/$name.git on GitHub: $url" ;;
    *) die "origin is not $GITHUB_OWNER/$name.git on GitHub: $url" ;;
  esac
  remote="$(git -C "$copy" ls-remote origin "refs/tags/$TAG^{}" "refs/tags/$TAG")" \
    || die "git ls-remote origin failed"
  pushed="$(printf '%s\n' "$remote" | awk -v r="refs/tags/$TAG^{}" '$2 == r { print $1 }')"
  [ -n "$pushed" ] || pushed="$(printf '%s\n' "$remote" | awk -v r="refs/tags/$TAG" '$2 == r { print $1 }')"
  [ "$pushed" = "$head" ] || die "tag $TAG on origin does not point at HEAD - push it (git push origin $TAG)"
  # What a clone of the tag delivers must be what was verified above. No line-ending
  # conversion, as in the fetch block, so the checksums are over the committed bytes.
  GIT_ATTR_NOSYSTEM=1 git -c advice.detachedHead=false -c core.autocrlf=false -c core.eol=lf \
    -c core.attributesFile=/dev/null clone --quiet --branch "$TAG" -- "$copy" "$clones/$name" </dev/null \
    || die "cannot clone tag $TAG from the working copy"
  diff -r --exclude=.git "$clones/$name" "$copy" >/dev/null \
    || die "a clone of tag $TAG differs from the working copy (assume-unchanged or skip-worktree files?)"
  echo "$head"
)

# sha256_lines <base> <name>...: sha256sum lines (<sha256>  <name>/<path>) for the regular files
# under <base>/<name>, without .git, sorted by path in the C locale.
sha256_lines() (
  set -euo pipefail
  base="$1"
  shift
  if command -v sha256sum >/dev/null 2>&1; then tool=(sha256sum)
  elif command -v shasum >/dev/null 2>&1; then tool=(shasum -a 256)
  else echo "error: neither sha256sum nor shasum is installed" >&2; exit 1
  fi
  cd "$base"
  for name in "$@"; do
    find "$name" -path "$name/.git" -prune -o -type f -print
  done | LC_ALL=C sort | while IFS= read -r f; do "${tool[@]}" "$f"; done
)

agensi_main() {
  set -euo pipefail
  [ $# -eq 0 ] || { echo "usage: packaging/agensi/build.sh (no arguments)" >&2; exit 2; }
  local out="${AI_SAFE_AGENSI_OUT:-$SPLIT_ROOT/dist/agensi}"
  local names=("$REPO_CORE" "$REPO_STUB" "$REPO_INSTALLER")
  local repo_args=() base sha name version build skills=() d

  split_gate packaging/agensi
  # With AI_SAFE_ALLOW_DIRTY=1, split_gate always sets the development state, even from a
  # clean, tagged HEAD: no working copies are checked.
  [ "$STATE" = release ] || echo "warning: development build - do not upload this package" >&2
  version="$(sed -n 's/^version = "\(.*\)"$/\1/p' "$SPLIT_ROOT/pyproject.toml")"

  stage="$(mktemp -d)"
  trap 'rm -rf "$stage"' EXIT
  export_split "$stage/export" >/dev/null

  if [ "$STATE" = release ]; then
    base="$stage/clones"
    mkdir -p "$base"
    for name in "${names[@]}"; do
      sha="$(verify_working_copy "$name" "$SPLIT_ROOT/$PUBLIC_DIR/$name" "$stage/export" "$base")"
      repo_args+=(--repo "$name" "https://github.com/$GITHUB_OWNER/$name.git" "$sha")
    done
    build="release"
  else
    base="$stage/export"
    for name in "${names[@]}"; do
      repo_args+=(--repo "$name" "https://github.com/$GITHUB_OWNER/$name.git" "$ZERO_SHA")
    done
    build="development (not for upload; the commit SHAs are zeros)"
  fi
  sha256_lines "$base" "${names[@]}" > "$stage/sums"

  # Every stub in skills/ needs its full skill.
  for d in "$SPLIT_ROOT"/skills/*/; do
    d="$(basename "$d")"
    [ -f "$AGENSI_HERE/skills/$d/SKILL.md" ] || { echo "error: packaging/agensi/skills/$d/SKILL.md is missing" >&2; exit 1; }
    skills+=("$d")
  done

  rm -rf "$out"
  mkdir -p "$out/ai-safe-setup/references"
  python3 -I "$AGENSI_HERE/render_skill.py" --template "$AGENSI_HERE/SKILL.md" --tag "$TAG" \
    --sums "$stage/sums" --project-block "$AGENSI_HERE/project-block.md" "${repo_args[@]}" \
    > "$out/ai-safe-setup/SKILL.md"
  { cat "$AGENSI_HERE/README.md"
    printf '\n---\n\nai-safe %s - release: %s - build: %s\n' "$version" "$TAG" "$build"
  } > "$out/ai-safe-setup/README.md"
  cp "$AGENSI_HERE/references/"*.md "$out/ai-safe-setup/references/"
  # The full skills, unchanged, under skills/<name>/SKILL.md.
  for d in "${skills[@]}"; do
    mkdir -p "$out/ai-safe-setup/skills/$d"
    cp "$AGENSI_HERE/skills/$d/SKILL.md" "$out/ai-safe-setup/skills/$d/SKILL.md"
  done

  # Sanity checks
  [ -z "$(find "$out" -type l)" ] || { echo "error: symlinks in the package" >&2; exit 1; }
  nonascii="$(find "$out" -type f -exec file --mime-encoding {} + | grep -vE ':[[:space:]]+(us-ascii|utf-8)$' || true)"
  [ -z "$nonascii" ] || { echo "error: non-text files:" >&2; echo "$nonascii" >&2; exit 1; }

  # Zip with Python (no dependency on the zip tool).
  python3 -I - "$out" ai-safe-setup <<'PY'
import os, sys, zipfile
out, folders = sys.argv[1], sys.argv[2:]
for folder in folders:
    with zipfile.ZipFile(os.path.join(out, folder + ".zip"), "w", zipfile.ZIP_DEFLATED) as z:
        for dirpath, dirnames, filenames in os.walk(os.path.join(out, folder)):
            dirnames.sort()
            for name in sorted(filenames):
                if name in (".DS_Store", "Thumbs.db"):
                    continue
                path = os.path.join(dirpath, name)
                info = zipfile.ZipInfo.from_file(path, os.path.relpath(path, out))
                info.compress_type = zipfile.ZIP_DEFLATED
                with open(path, "rb") as f:
                    z.writestr(info, f.read())
PY

  echo "release: $TAG (ai-safe $version), build: $build"
  echo "zip:     $out/ai-safe-setup.zip (the only file to upload)"
  if [ "$STATE" != release ]; then
    echo
    echo "DEVELOPMENT BUILD - do not upload. Its fetch block pins zero SHAs and always fails."
  fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  agensi_main "$@"
fi
