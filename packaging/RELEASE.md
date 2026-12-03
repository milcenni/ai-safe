# Releasing ai-safe

This repository is private. A release is one upload to Agensi: `dist/agensi/ai-safe-setup.zip`,
the `ai-safe-setup` skill. It bundles the source, the installer, the seven skill stubs the installer
writes to disk (`stub-skills/`, allowed on the user's disk) and the seven full skills they load
(`full-skills/`, premium: only on Agensi).

The script never commits, tags or pushes. The developer does that.

## Every release

1. **Finish the skill files** in `packaging/agensi/` (`SKILL.md`, `README.md`, `references/`,
   `full-skills/<name>/SKILL.md`) and the stubs in `src/ai_safe/skill_templates/` (copied to
   `stub-skills/`).
   Run `.venv/bin/pytest -q`.

2. **Bump the version** in `pyproject.toml`, `src/ai_safe/__init__.py` and the expected output in
   `AGENTS.md` (section 2, step 6). Commit, then tag the commit:

   ```bash
   git tag vX.Y.Z
   ```

   The tag can stay local, and must be `v` plus the version in `pyproject.toml`. The build
   refuses a different tag, a HEAD without an exact tag, or one with uncommitted or
   untracked files in `src/`, `stub-skills/`, `install.sh`, `pyproject.toml`, `LICENSE`, `SECURITY.md`
   or `packaging/agensi/`.

3. **Build:**

   ```bash
   packaging/agensi/build.sh
   ```

   It writes `dist/agensi/ai-safe-setup/` and `dist/agensi/ai-safe-setup.zip`, with `VERSION`
   (tag and commit) and `SHA256SUMS` (the files the installer needs; an agent that loads the
   skill through the Agensi MCP fetches exactly these). It fails on symlinks, binary files and
   non-ASCII bytes in the install set.

4. **Upload** `ai-safe-setup.zip` to the `ai-safe-setup` listing on Agensi.

5. **Test on a clean machine** through the Agensi MCP (the only documented way): the agent
   asks whether to proceed (offering only proceed or stop), fetches every file in `SHA256SUMS` into a temporary directory, runs one checksum check,
   installs, and deletes the directory. Also check the fallback once: with the skill folder
   already on disk, the agent runs `sha256sum -c` there and installs, and does not copy
   anything out of `full-skills/`.

   Then check that `ai-safe version` shows the new version, that an installed stub loads its
   full skill (`get_skill ai-safe-setup`, file `full-skills/<name>/SKILL.md`), and that
   `ai-safe-guide` reaches its guides (`full-skills/ai-safe-guide/config.md` and
   `isolation.md`). Check that nothing from `full-skills/` was written to disk.

A mistake found after the upload is fixed in a new version, never by moving a tag.

## Development builds

`AI_SAFE_ALLOW_DIRTY=1 packaging/agensi/build.sh` builds from the working tree to test the
packaging, and marks `VERSION` as a development build. Never upload it.
`AI_SAFE_AGENSI_OUT=<dir>` writes somewhere other than `dist/agensi/` (the tests use this).
