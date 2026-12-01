#!/usr/bin/env bash
# Build the Agensi upload: dist/agensi/ai-safe-setup/ and dist/agensi/ai-safe-setup.zip
#
# The zip holds one top-level folder (ai-safe-setup/) with SKILL.md at its root, the
# ai-safe source, its installer and the six skills. Only Git-tracked files are copied,
# so caches, virtual environments and local files never end up in the upload.
# tests/, examples/ (demo credentials) and docs/ are excluded on purpose.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="$ROOT/dist/agensi"
PKG="$OUT/ai-safe-setup"

cd "$ROOT"
PACKAGED=(src skills install.sh pyproject.toml LICENSE SECURITY.md)
diff -r skills src/ai_safe/skill_templates >/dev/null \
  || { echo "error: skills/ and src/ai_safe/skill_templates/ differ" >&2; exit 1; }

# A release build comes from a clean, tagged commit, so the zip and VERSION identify
# exactly which source was shipped. The tag can stay local (the repository may be private).
# AI_SAFE_ALLOW_DIRTY=1 builds a local test package from the working tree instead.
COMMIT="$(git rev-parse HEAD)"
# Clean = no modified, staged or untracked files in the packaged paths or in packaging/agensi/
# (SKILL.md, README.md and references/ are copied from there).
DIRTY="$(git status --porcelain -- "${PACKAGED[@]}" packaging/agensi)"
if TAG="$(git describe --tags --exact-match HEAD 2>/dev/null)" && [ -z "$DIRTY" ]; then
  STATE="release"
elif [ "${AI_SAFE_ALLOW_DIRTY:-0}" = 1 ]; then
  TAG="$(git describe --tags --abbrev=0 2>/dev/null)" || { echo "error: no release tag found" >&2; exit 1; }
  STATE="development build (working tree, not a release)"
  echo "warning: development build - do not upload this package" >&2
else
  echo "error: release builds need a clean, tagged HEAD (checked: ${PACKAGED[*]} packaging/agensi)." >&2
  [ -z "$DIRTY" ] || printf '       uncommitted:\n%s\n' "$DIRTY" >&2
  echo "       Commit and tag first (git tag vX.Y.Z), or set AI_SAFE_ALLOW_DIRTY=1 for a local test build." >&2
  exit 1
fi
PKG_VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' pyproject.toml)"

rm -rf "$OUT"
mkdir -p "$PKG"

# Repository files (tracked only)
git ls-files -z -- "${PACKAGED[@]}" | xargs -0 -I{} cp --parents {} "$PKG/"
chmod 0755 "$PKG/install.sh"

# Skill-specific files (SKILL.md names the release tag)
sed "s/@RELEASE_TAG@/$TAG/g" "$HERE/SKILL.md" > "$PKG/SKILL.md"
cp "$HERE/README.md" "$PKG/"
mkdir -p "$PKG/references"
cp "$HERE/references/"*.md "$PKG/references/"
! grep -rq '@RELEASE_TAG@' "$PKG" || { echo "error: unreplaced @RELEASE_TAG@" >&2; exit 1; }

cat > "$PKG/VERSION" <<EOF
ai-safe $PKG_VERSION
release: $TAG
commit: $COMMIT
build: $STATE
EOF

# Checksums of every file, so the agent (or the user) can verify the folder before installing
(cd "$PKG" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort \
  | while IFS= read -r f; do sha256sum "$f"; done > SHA256SUMS)

# Sanity checks
[ -z "$(find "$PKG" -type l)" ] || { echo "error: symlinks in package" >&2; exit 1; }
nonascii="$(find "$PKG" -type f -exec file --mime-encoding {} + | grep -vE ':[[:space:]]+(us-ascii|utf-8)$' || true)"
[ -z "$nonascii" ] || { echo "error: non-text files:" >&2; echo "$nonascii" >&2; exit 1; }

# Zip with Python (no dependency on the zip tool); keeps Unix modes such as install.sh's +x.
python3 -I - "$OUT" <<'PY'
import os, sys, zipfile
out = sys.argv[1]
with zipfile.ZipFile(os.path.join(out, "ai-safe-setup.zip"), "w", zipfile.ZIP_DEFLATED) as z:
    for dirpath, dirnames, filenames in os.walk(os.path.join(out, "ai-safe-setup")):
        dirnames[:] = sorted(d for d in dirnames if d != "__pycache__")
        for name in sorted(filenames):
            if name in (".DS_Store", "Thumbs.db"):
                continue
            path = os.path.join(dirpath, name)
            info = zipfile.ZipInfo.from_file(path, os.path.relpath(path, out))
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(path, "rb") as f:
                z.writestr(info, f.read())
PY

echo "files: $(find "$PKG" -type f | wc -l)"
echo "size:  $(du -sh "$OUT/ai-safe-setup.zip" | cut -f1)"
echo "zip:   $OUT/ai-safe-setup.zip"
