---
name: ai-safe-setup
description: Install the ai-safe CLI (bundled in this skill) that keeps real credentials and Git history away from AI coding agents, then hand over to the developer. Use when the user asks to install ai-safe, set up ai-safe, protect a repository's secrets from AI agents, or give an AI a sanitized copy of a project.
---

# ai-safe setup

This skill folder contains the complete ai-safe source code (release `@RELEASE_TAG@`) and its
installer. It installs the `ai-safe` command and its six companion skills (`ai-safe`,
`ai-safe-scan`, `ai-safe-sanitize`, `ai-safe-review`, `ai-safe-integrate`,
`ai-safe-security-audit`), then stops. Protecting a repository is a step the developer runs,
not you.

`<skill-dir>` below means the directory that contains this SKILL.md.

## Expected inputs
- A request to install or set up ai-safe.
- Linux or macOS, Python 3.11+ (3.12+ recommended), Git and curl. No sudo is needed and
  nothing is installed system-wide.

## Outputs
- A verified installation (`ai-safe version` works).
- A hand-off message telling the developer what to run next (see step 9).

## Boundaries (always)
- Ask the user before every decision below. Never assume consent.
- Never run `ai-safe start`, `sanitize`, `scan`, `open`, `integrate`, `resync` or `cleanup`.
  An agent that runs them in the original repository already has access to it, which defeats
  the purpose. Give the developer the command instead.
- Never read `.env*` files, private keys, `~/.local/state/ai-safe/`, or credential stores
  (`~/.aws`, `~/.ssh`, `.npmrc`, `.netrc`, ...), including to "check" the setup.
- Never edit files in `<skill-dir>` or in a downloaded source tree. Never create Git commits
  for the user.
- If a real credential enters your context at any point: stop, tell the user its type and
  where it came from, never repeat it, recommend rotating it, and wait for instructions.

## Procedure

1. **Check prerequisites.** Run `uname -s`, `python3 --version`, `git --version` and
   `curl --version`. If Python is older than 3.11 or a tool is missing, tell the user what to
   install and stop.

2. **Locate and verify the source.**
   - If `<skill-dir>/install.sh` exists, verify the folder:

     ```bash
     cd <skill-dir> && sha256sum -c --quiet SHA256SUMS     # macOS: shasum -a 256 -c --quiet SHA256SUMS
     ```

     If any file fails the check, stop and tell the user the skill folder was modified. Do
     not install. Otherwise `<src>` is `<skill-dir>`.
   - If `install.sh` is not there (the instructions were loaded without the skill's files,
     for example through an MCP server), ask the user for consent to download the same
     release from GitHub, then:

     ```bash
     git clone --depth 1 --branch @RELEASE_TAG@ https://github.com/milcenni/ai-safe.git ~/.local/src/ai-safe-@RELEASE_TAG@
     ```

     If that directory already exists, ask before using or replacing it. `<src>` is
     `~/.local/src/ai-safe-@RELEASE_TAG@`. If GitHub is not reachable, stop and ask the user.

3. **Ask where to install.**
   - **Global** (for the user's account): `~/.local/share/ai-safe`, `~/.local/bin/ai-safe`,
     skills in `~/.claude/skills/`.
   - **Local** (inside one project): `<project>/.ai-safe/`, skills in
     `<project>/.claude/skills/`, and `<project>/ai-safe.yaml`. Ask which project directory.

4. **Make sure the project is a Git repository** (local install, or the repository the user
   wants to protect):

   ```bash
   git -C <project> rev-parse --git-dir
   ```

   If this fails, offer `git init`, and run it only after the user agrees.

5. **Ask for consent to download.** Explain that the installer:
   - creates a Python virtual environment and installs typer, rich, pydantic, PyYAML and
     cryptography from PyPI;
   - downloads the official Gitleaks release from GitHub and verifies its SHA-256 checksum,
     unless Gitleaks 8.19+ is already installed.

   For PHP projects, also ask about the optional PHP tracing extra (`--php`: tree-sitter and
   tree-sitter-php from PyPI). If the user declines Gitleaks, add `--no-gitleaks`.

6. **Run the installer.** Pass `--yes` only after the user agreed in step 5:

   ```bash
   bash <src>/install.sh --global --yes
   bash <src>/install.sh --local /path/to/project --yes
   ```

   Add `--php` or `--no-gitleaks` as agreed. Use `--force` only if the user wants to
   reinstall over an existing installation.

7. **Project settings (ask first).**
   - Recommend adding `.ai-safe/` and `.claude/settings.local*.json` to the project's
     `.gitignore`, and add them only after the user agrees. The local installer offers
     `.ai-safe/` itself.
   - `scanner.scan_ignored` defaults to `true` (files ignored by `.gitignore` are scanned too).
     Change it in `ai-safe.yaml` only if the user asks, and keep
     `sanitization.include_ignored_files: false`. Do not open, list or read ignored files to
     help decide.

8. **Verify.**

   ```bash
   ai-safe version                                  # global (needs ~/.local/bin on PATH)
   /path/to/project/.ai-safe/bin/ai-safe version    # local
   ```

   Expected: `ai-safe <version>  (gitleaks: 8.x.y)`. If it says `gitleaks: not found`, tell the
   user that ai-safe refuses to scan until Gitleaks is installed or they deliberately set
   `scanner.engine: builtin`. If `~/.local/bin` is not on PATH, show the `export PATH=...`
   line the installer printed.

9. **Hand over and stop.** Tell the developer to run, in a normal terminal inside the
   repository they want to protect:

   ```bash
   ai-safe start   # scan, sanitize and verify; prints the workspace path
   ai-safe open    # menu: AI agent CLI, VSCode, Docker, or print the commands
   ```

   Explain that the AI session should then run inside the printed workspace, not in the
   original repository. See `references/after-install.md` for the rest of the workflow.

## Uninstall

On request, after confirming with the user:

```bash
bash <src>/install.sh --uninstall --global
bash <src>/install.sh --uninstall --local /path/to/project
```

## Failure conditions: stop and tell the user
- Unsupported OS (not Linux/macOS), Python older than 3.11, or missing Git or curl.
- `SHA256SUMS` verification fails, or the GitHub fallback cannot be reached.
- The user does not consent to downloads (the installer then installs nothing).
- `install.sh` exits with an error: show the error line, do not retry with different flags
  on your own, and do not edit the installer.
- `ai-safe version` fails after installation.
