# ai-safe-setup

Keep real credentials and Git history away from AI coding agents.

This skill installs the **ai-safe** command-line tool. Ask your agent to "install ai-safe". It
checks the prerequisites and asks for your consent. It then clones ai-safe's three public
repositories from GitHub into a temporary directory and verifies them against values pinned
in this skill. It asks you where to install and asks before downloading anything else. Finally
it installs ai-safe with six companion skills, deletes the temporary directory and hands over
to you.

## What ai-safe does

AI coding agents read whatever is in your repository: `.env` files, keys in config files,
passwords in old commits. ai-safe gives the agent a **sanitized workspace** instead:

- **Scan:** finds credentials in the working tree, staged and unstaged changes, ignored files
  and the full Git history (Gitleaks plus built-in detectors). It never prints secret values.
- **Sanitize:** copies the project without `.git` and replaces credentials with placeholders
  such as `${AI_SAFE_SECRET_DB_PASSWORD}`.
- **Verify:** refuses to hand over a workspace that still contains secrets, keys or symlinks
  (it fails closed).
- **Review and integrate:** checks the AI's changes for hardcoded credentials and placeholder
  misuse, and applies them to your repository only after you type an approval.

## How the installation is verified

The skill contains no source code. Its fetch block:

1. clones `ai-safe-core`, `ai-safe-installer` and `ai-safe-skills-stub` at the release tag
   into one new temporary directory;
2. requires each repository's commit to equal the commit SHA pinned in this skill, so a moved
   tag or a changed repository is refused;
3. requires the files to be exactly the pinned file list, so an added file is refused;
4. checks the SHA-256 checksum of every file against the list pinned in this skill.

Any failed check stops the installation and removes the temporary directory. The pinned values
reach your agent through Agensi, a different channel from GitHub, so changing a GitHub
repository alone is detected. The agent never writes the skill to disk.

## Requirements

- Linux or macOS (x64 or arm64)
- Python 3.11+ (3.12+ recommended), Git, curl
- Network access to GitHub (the three repositories and the official Gitleaks release,
  checksum-verified) and PyPI (Python dependencies), but only after you agree
- No sudo. Nothing is installed system-wide.

## Usage

1. Ask your agent, with the Agensi MCP connected: *"install ai-safe"*.
2. Answer its questions: consent to clone, global or local install, consent to download,
   optional PHP extra, and whether to add the ai-safe block to your project's `AGENTS.md`.
3. In a normal terminal, inside the repository you want to protect:

   ```bash
   ai-safe start   # scan, sanitize, verify; prints the workspace path
   ai-safe open    # start an AI session in the workspace
   ```

The agent never runs `ai-safe start` for you. If an agent can run commands in your original
repository, it can already read it.

The full workflow (integrate, resync, cleanup) is in `references/after-install.md`.

## What this skill does not do

- It does not protect a repository by itself. You run `ai-safe start`.
- It does not commit, push or launch an AI agent on its own.
- It is not a sandbox. Isolation comes from running the AI session only inside the workspace,
  ideally in a container that mounts only the workspace.
- Pattern matching cannot prove absence: a clean scan is not a guarantee.

## Contents

| Path | Purpose |
|---|---|
| `SKILL.md` | Agent instructions: prerequisites, the pinned fetch block (release tag, commit SHAs, file list and checksums), installation, project block, hand-over |
| `README.md` | This file |
| `references/after-install.md` | Developer workflow after installation |
| `skills/<name>/SKILL.md` | Full instructions of the six companion skills |

The six companion skills (`ai-safe`, `ai-safe-scan`, `ai-safe-sanitize`, `ai-safe-review`,
`ai-safe-integrate`, `ai-safe-security-audit`) come with this skill: one purchase covers all
of them. The installer writes only short stubs of them to disk, which load their full
instructions from this skill through the Agensi MCP.

Licence: proprietary, see `LICENSE` in each public repository.
