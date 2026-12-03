# ai-safe-setup

Keep real credentials and Git history away from AI coding agents.

This skill contains the complete **ai-safe** command-line tool (proprietary licence, see
`LICENSE`) and its installer. Ask your agent to "install ai-safe". It checks the prerequisites,
asks before fetching the installation files, verifies them, asks you where to install, and
asks before downloading anything. It then installs ai-safe with seven companion skills and hands over to you. The installer never
writes into the skill folder.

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

## Requirements

- Linux (for example Ubuntu, including WSL 2 on Windows) or macOS, x64 or arm64
- Python 3.11+ (3.12+ recommended), Git, curl
- Network access to PyPI (Python dependencies) and GitHub (official Gitleaks release,
  checksum-verified), but only after you agree
- No sudo. Nothing is installed system-wide.

## Usage

1. Connect your agent to the Agensi MCP and pick this skill, then ask your agent:
   *"install ai-safe"*. Install through the MCP only; there is no need to download the skill.
2. Answer its questions: global or local install, consent to download, optional PHP extra.
3. In a normal terminal, inside the repository you want to protect:

   ```bash
   ai-safe start   # scan, sanitize, verify; prints the workspace path
   ai-safe open    # start an AI session in the workspace
   ```

The agent never runs `ai-safe start` for you. If an agent can run commands in your original
repository, it can already read it.

The full workflow (integrate, resync, cleanup) is in `references/after-install.md`.

Keep the Agensi MCP connected in your AI sessions. The installed skills are short: they load
their full instructions from this skill through the MCP each time. Without it, they keep only
their safety boundaries.

## Configuration and isolation help

Ask your agent, for example *"how do I configure ai-safe for this project?"*, *"ai-safe
replaced something that is not a secret"* or *"run the AI session in Docker"*. The installed
`ai-safe-guide` skill answers from its premium guides: ready-made `ai-safe.yaml` profiles,
fixes for false positives and missed secrets, and step-by-step isolation with Docker, a
devcontainer or a separate user.

## What this skill does not do

- It does not protect a repository by itself. You run `ai-safe start`.
- It does not commit, push or launch an AI agent on its own.
- It is not a sandbox. Isolation comes from running the AI session only inside the workspace,
  ideally in a container that mounts only the workspace.
- Pattern matching cannot prove absence: a clean scan is not a guarantee.

## Contents

| Path | Purpose |
|---|---|
| `SKILL.md` | Agent instructions for installing ai-safe |
| `install.sh` | Installer (venv, Python dependencies, Gitleaks, skills) |
| `src/ai_safe/` | ai-safe source code |
| `stub-skills/` | The seven short skills the installer adds to your disk. They load their full instructions from `full-skills/` through the Agensi MCP. |
| `full-skills/` | The full instructions of the seven skills, and the configuration and isolation guides. Premium: they stay on Agensi and are never installed. |
| `references/after-install.md` | Developer workflow after installation |
| `SECURITY.md` | Threat model and security notes |
| `VERSION` | Release tag and commit this package was built from |
| `SHA256SUMS` | Checksums of every file the installer needs. The agent verifies them before installing. |
| `LICENSE` | Licence |

The installer needs its files on disk, and Agensi serves a skill's files only one by one
through the MCP, so every installation file is uploaded inside this skill. Your agent first
asks whether to proceed, because this uses a lot of output tokens and takes several minutes.
It then fetches every file listed in `SHA256SUMS` into a temporary directory, writes each one
to disk, checks them all at once, installs from there and deletes the directory. Nothing else from this skill is written to your disk. If a
file cannot be fetched, the agent stops and asks you to check the Agensi MCP connection.

Questions and issues: use the skill's page on agensi.io.
