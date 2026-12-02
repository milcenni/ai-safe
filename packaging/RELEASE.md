# Releasing ai-safe

This repository is private. A release publishes two things:

- three public GitHub repositories, exported from this one into `github-repo/` (git-ignored):
  `ai-safe-core` (the Python package), `ai-safe-skills-stub` (the short on-disk skills) and
  `ai-safe-installer` (`install.sh` and `SECURITY.md`);
- the Agensi upload in `dist/agensi/`: the `ai-safe-setup` skill, which pins each public repository's
  commit SHA and the SHA-256 checksum of every file, and the six full skills.

Settings (GitHub owner, repository names, `github-repo/`) are in `packaging/release.conf`.

The scripts never commit, tag or push. The developer does that, or an agent the developer explicitly
asked for this release.

## Rules

- Never edit files in `github-repo/`. Edit `src/`, `skills/` or `packaging/`, commit, and rebuild.
  `packaging/split/build.sh` replaces everything in each `github-repo/<name>/` except `.git`, so a file
  that exists only there (a `.gitignore`, a `.github/` folder) is deleted on the next export.
- Never delete a `github-repo/<name>/.git`. It holds the public repository's history and its `origin`.
- Never move or delete a tag that was pushed to a public repository. The Agensi skill pins the commit,
  so a moved tag breaks every install of that release. Fix a mistake with a new version.
- An agent commits, tags or pushes in `github-repo/` only when the developer explicitly asks for that
  release, and confirms with the developer before each push.
- Never publish a development build (`AI_SAFE_ALLOW_DIRTY=1`, see below).

## 1. Once only: connect the public repositories

Create `ai-safe-core`, `ai-safe-skills-stub` and `ai-safe-installer` on GitHub as public, empty
repositories (no README, licence or `.gitignore`). Then, in each `github-repo/<name>/`:

```bash
cd github-repo/ai-safe-core
git init -b main
git remote add origin git@github-jamil:milcenni/ai-safe-core.git
```

Do this after the first `packaging/split/build.sh` has created the folders, or before it in empty
folders. The Agensi build accepts `https://github.com/milcenni/<name>.git` or its SSH form
(`git@github.com:milcenni/<name>.git`, or with a host alias from `~/.ssh/config` such as
`github-jamil`) as `origin`.

## 2. Every release

1. **Bump the version** in `pyproject.toml`, commit, and tag the commit in this repository:

   ```bash
   git tag vX.Y.Z
   ```

   The tag must be `v` plus the version in `pyproject.toml`. It can stay local. Both build scripts
   refuse a HEAD without that tag, or with uncommitted or untracked files in the exported paths
   (`src/`, `skills/`, `install.sh`, `pyproject.toml`, `LICENSE`, `SECURITY.md`, `packaging/split/`,
   `packaging/release.conf`). `packaging/agensi/build.sh` also checks `packaging/agensi/`, so an
   untracked draft there blocks it.

2. **Export the public repositories:**

   ```bash
   packaging/split/build.sh
   ```

   It refreshes `github-repo/*`, keeps each `.git`, writes a `VERSION` file (version, tag, commit) into
   each repository and prints the commands for the next step. It refuses to touch a working copy that
   has uncommitted changes.

3. **Commit, tag and push each public repository.** In each `github-repo/<name>/`:

   ```bash
   git add -A && git commit -m "ai-safe X.Y.Z" && git tag vX.Y.Z && git push origin HEAD --tags
   ```

   The developer runs this, or an agent the developer explicitly asked for this release (confirming
   before each push). The scripts never do it.

4. **Build the Agensi upload:**

   ```bash
   packaging/agensi/build.sh
   ```

   It takes no arguments. For each `github-repo/<name>` it checks that the working copy is its own
   clean repository, that HEAD carries the release tag, that it equals a fresh export of this
   repository, that `origin` is the GitHub repository and that the tag on `origin` points at HEAD
   (`git ls-remote`, the build's only network call). It computes the checksums from a local clone of
   the tag, then writes `dist/agensi/ai-safe-setup/`, `dist/agensi/<skill>/` for the six full skills,
   and one zip per folder. Any failed check stops the build and names the repository.

5. **Upload to Agensi:** `ai-safe-setup.zip` and the six skill zips (`ai-safe`, `ai-safe-scan`,
   `ai-safe-sanitize`, `ai-safe-review`, `ai-safe-integrate`, `ai-safe-security-audit`). The slugs
   must match the names in the stubs.

6. **Test on a clean machine.** Connect the Agensi MCP to an AI agent, ask it to install ai-safe, and
   check that the fetch block prints `AI_SAFE_SOURCE=`, that `ai-safe version` shows the new version,
   that the temporary directory is gone, and that an installed stub loads its full skill
   (`get_skill`).

## Development builds

`AI_SAFE_ALLOW_DIRTY=1` lets both scripts build from the working tree, to test the packaging:

- `packaging/split/build.sh` exports into `github-repo/` and marks each `VERSION` with
  `build: development build`. It prints no publish steps. Do not commit, tag or push these working
  copies; discard the export afterwards (`git checkout . && git clean -fd` in each).
  `AI_SAFE_SPLIT_OUT=<dir>` exports somewhere else instead.
- `packaging/agensi/build.sh` checks no working copies and pins forty zeros as commit SHAs, so its
  fetch block always fails. Never upload it.
