#!/usr/bin/env bash
# Build the Agensi upload: dist/agensi/ai-safe-setup/ and dist/agensi/ai-safe-setup.zip
#
# The zip holds one top-level folder (ai-safe-setup/) with SKILL.md at its root, the
# ai-safe source, its installer, the seven skill stubs it installs (stub-skills/, allowed on the
# user's disk) and the seven full skills (with their guides) the stubs load through the Agensi MCP (full-skills/,
# premium: never written to the user's disk). Only Git-tracked files are copied, so caches,
# virtual environments and local files never end up in the upload.
# tests/, examples/ (demo credentials) and docs/ are excluded on purpose.
#
# SHA256SUMS lists exactly the files the installer needs (the install set). An agent that
# loaded the skill through the Agensi MCP fetches those files to disk and checks them once.
#
# AI_SAFE_ALLOW_DIRTY=1 builds a local test package from the working tree instead.
# AI_SAFE_AGENSI_OUT overrides the output directory (default: dist/agensi).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${AI_SAFE_AGENSI_OUT:-$ROOT/dist/agensi}"
PKG="$OUT/ai-safe-setup"

cd "$ROOT"
# The install set: what install.sh reads from its own directory. SECURITY.md ships as a
# document only.
INSTALL_SET=(install.sh pyproject.toml README.md LICENSE src stub-skills)
PACKAGED=(src stub-skills install.sh pyproject.toml LICENSE SECURITY.md packaging/agensi)
diff -r stub-skills src/ai_safe/skill_templates >/dev/null \
  || { echo "error: stub-skills/ and src/ai_safe/skill_templates/ differ" >&2; exit 1; }
for d in stub-skills/*/; do
  d="$(basename "$d")"
  [ -f "$HERE/full-skills/$d/SKILL.md" ] || { echo "error: packaging/agensi/full-skills/$d/SKILL.md is missing" >&2; exit 1; }
done

# A release build comes from a clean, tagged commit, so the zip and VERSION identify
# exactly which source was shipped. The tag can stay local (the repository may be private).
COMMIT="$(git rev-parse HEAD)"
if [ "${AI_SAFE_ALLOW_DIRTY:-0}" != 1 ] && TAG="$(git describe --tags --exact-match HEAD 2>/dev/null)" \
    && git diff HEAD --quiet -- "${PACKAGED[@]}" \
    && [ -z "$(git ls-files --others --exclude-standard -- "${PACKAGED[@]}")" ]; then
  STATE="release"
elif [ "${AI_SAFE_ALLOW_DIRTY:-0}" = 1 ]; then
  TAG="$(git describe --tags --abbrev=0 2>/dev/null)" || { echo "error: no release tag found" >&2; exit 1; }
  STATE="development build (working tree, not a release)"
  echo "warning: development build - do not upload this package" >&2
else
  echo "error: release builds need a clean, tagged HEAD (packaged files: ${PACKAGED[*]})." >&2
  echo "       Commit and tag first (git tag vX.Y.Z), or set AI_SAFE_ALLOW_DIRTY=1 for a local test build." >&2
  exit 1
fi
PKG_VERSION="$(sed -n 's/^version = "\(.*\)"$/\1/p' pyproject.toml)"
if [ "$STATE" = release ] && [ "$TAG" != "v$PKG_VERSION" ]; then
  echo "error: HEAD is tagged $TAG, but pyproject.toml says version $PKG_VERSION (expected tag v$PKG_VERSION)" >&2
  exit 1
fi

rm -rf "$OUT"
mkdir -p "$PKG"

# Repository files (tracked only)
git ls-files -z -- src stub-skills install.sh pyproject.toml LICENSE SECURITY.md \
  | xargs -0 -I{} cp --parents {} "$PKG/"
chmod 0755 "$PKG/install.sh"

# Skill-specific files (SKILL.md names the release tag)
sed "s/@RELEASE_TAG@/$TAG/g" "$HERE/SKILL.md" > "$PKG/SKILL.md"
cp "$HERE/README.md" "$PKG/"
mkdir -p "$PKG/references"
cp "$HERE/references/"*.md "$PKG/references/"
for d in stub-skills/*/; do
  d="$(basename "$d")"
  mkdir -p "$PKG/full-skills/$d"
  cp "$HERE/full-skills/$d/"*.md "$PKG/full-skills/$d/"   # SKILL.md and any guides it names
done
! grep -rq '@RELEASE_TAG@' "$PKG" || { echo "error: unreplaced @RELEASE_TAG@" >&2; exit 1; }

cat > "$PKG/VERSION" <<EOF
ai-safe $PKG_VERSION
release: $TAG
commit: $COMMIT
build: $STATE
EOF

# Checksums of the install set, sorted by path in the C locale
if command -v sha256sum >/dev/null 2>&1; then SHA=(sha256sum); else SHA=(shasum -a 256); fi
(cd "$PKG" && find "${INSTALL_SET[@]}" -type f | LC_ALL=C sort \
  | while IFS= read -r f; do "${SHA[@]}" "$f"; done > SHA256SUMS)

# Sanity checks
[ -z "$(find "$PKG" -type l)" ] || { echo "error: symlinks in package" >&2; exit 1; }
nonascii="$(find "$PKG" -type f -exec file --mime-encoding {} + | grep -vE ':[[:space:]]+(us-ascii|utf-8)$' || true)"
[ -z "$nonascii" ] || { echo "error: non-text files:" >&2; echo "$nonascii" >&2; exit 1; }
# Fetched files pass through an AI agent as text: keep the install set plain ASCII.
nonascii="$(cd "$PKG" && LC_ALL=C grep -rlP '[^\x00-\x7F]' -- "${INSTALL_SET[@]}" || true)"
[ -z "$nonascii" ] || { echo "error: non-ASCII bytes in the install set:" >&2; echo "$nonascii" >&2; exit 1; }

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

echo "files: $(find "$PKG" -type f | wc -l) (install set: $(wc -l < "$PKG/SHA256SUMS"))"
echo "size:  $(du -sh "$OUT/ai-safe-setup.zip" | cut -f1)"
echo "zip:   $OUT/ai-safe-setup.zip"
[ "$STATE" = release ] || echo "DEVELOPMENT BUILD - do not upload."
