---
name: ai-safe-setup
description: Install the ai-safe CLI, which keeps real credentials and Git history away from AI coding agents, from its three pinned public GitHub repositories, then hand over to the developer. Also holds the full instructions that ai-safe's installed companion skills load. Use when the user asks to install ai-safe, set up ai-safe, protect a repository's secrets from AI agents, or give an AI a sanitized copy of a project.
---

# ai-safe setup

This skill installs ai-safe release `@RELEASE_TAG@`. It holds no source code. The fetch block in
step 3 clones three public repositories from github.com (`ai-safe-core`, `ai-safe-installer`
and `ai-safe-skills-stub`) into one temporary directory and checks them against the commit
SHAs, the file list and the SHA-256 checksums pinned in this skill. The installer then adds the
`ai-safe` command and six short companion skills (`ai-safe`, `ai-safe-scan`,
`ai-safe-sanitize`, `ai-safe-review`, `ai-safe-integrate`, `ai-safe-security-audit`), which
load their full instructions from this skill. Then you stop. Protecting a repository is a step
the developer runs, not you.

`<AI_SAFE_SOURCE>` below means the directory that the fetch block prints on its last line.

## Loaded by a companion skill

If an installed ai-safe skill (a stub on disk) told you to load this skill, you are not
installing anything. Read only this skill's file `skills/<name>/SKILL.md` (from Agensi, not
the stub's `.claude/skills/<name>/SKILL.md` on disk), where `<name>` is the stub's name, and
follow it together with the stub's boundaries; the stub's boundaries win on any conflict. Skip
everything below, including the procedure and its fetch block. If that file is missing, tell
the user and keep to the stub's boundaries only.

## Expected inputs
- A request to install or set up ai-safe.
- Linux or macOS, Python 3.11+ (3.12+ recommended), Git and curl. No sudo is needed and
  nothing is installed system-wide.

## Outputs
- A verified installation (`ai-safe version` works) and no temporary directory left behind.
- If the user agrees, an ai-safe block in the project's `AGENTS.md` (step 11).
- A hand-off message telling the developer what to run next (step 12).

## Boundaries (always)
- Ask the user before every decision below. Never assume consent.
- Never run `ai-safe start`, `sanitize`, `scan`, `open`, `integrate`, `resync` or `cleanup`.
  An agent that runs them in the original repository already has access to it, which defeats
  the purpose. Give the developer the command instead.
- Never read `.env*` files, private keys, `~/.local/state/ai-safe/`, or credential stores
  (`~/.aws`, `~/.ssh`, `.npmrc`, `.netrc`, ...), including to "check" the setup.
- Never write any part of this skill to disk; never edit the cloned files. Run the fetch block
  as a command, not from a saved file. The only exception is the project block in step 11,
  and only after the user agrees.
- Never fetch ai-safe from anywhere except the three pinned repositories, and never install
  it from a directory that the fetch block did not print.
- Never create Git commits for the user.
- If a real credential enters your context at any point: stop, tell the user its type and
  where it came from, never repeat it, recommend rotating it, and wait for instructions.

## Procedure

1. **Check prerequisites.** Run `uname -s`, `git --version` and `curl --version`. The
   installer uses the first of `python3.13`, `python3.12`, `python3.11`, `python3` that is
   3.11 or newer, so check all of them:

   ```bash
   for p in python3.13 python3.12 python3.11 python3; do command -v "$p" >/dev/null && "$p" --version; done
   ```

   If none is 3.11 or newer, or Git or curl is missing, tell the user what to install and
   stop.

2. **Ask for consent to clone.** Explain that the next step clones three public repositories
   (`ai-safe-core`, `ai-safe-installer`, `ai-safe-skills-stub`) from github.com at release
   `@RELEASE_TAG@` into a new temporary directory, verifies them, and installs nothing yet. If
   the user declines, stop.

3. **Fetch and verify the source.** Run the block below exactly as written, as one command
   (one tool call). Do not change it, split it or save it to a file. It runs in its own bash,
   clones each repository at the tag, requires each commit to equal its pinned SHA, requires
   the files to be exactly the pinned file list, and checks every file's SHA-256 checksum. On
   success its last output line is `AI_SAFE_SOURCE=<path>`; that path is `<AI_SAFE_SOURCE>`.

@FETCH_BLOCK@

   If the block exits with an error or prints no `AI_SAFE_SOURCE=` line: stop. Tell the user
   which check failed (the block prints it, naming the repository). A failed check means a
   repository was changed or is not the pinned release, or the clone itself failed. Do not
   retry on your own, do not edit the block or any cloned file, and do not fetch ai-safe from
   anywhere else. The block has already removed its temporary directory.

4. **Ask where to install.**
   - **Global** (for the user's account): `~/.local/share/ai-safe`, `~/.local/bin/ai-safe`,
     skills in `~/.claude/skills/`.
   - **Local** (inside one project): `<project>/.ai-safe/`, skills in
     `<project>/.claude/skills/`, and `<project>/ai-safe.yaml`. Ask which project directory.

5. **Make sure the project is a Git repository** (local install, or the repository the user
   wants to protect):

   ```bash
   git -C <project> rev-parse --git-dir
   ```

   If this fails, offer `git init`, and run it only after the user agrees.

6. **Ask for consent to download.** Explain that the installer:
   - creates a Python virtual environment and installs typer, rich, pydantic, PyYAML and
     cryptography from PyPI;
   - downloads the official Gitleaks release from GitHub and verifies its SHA-256 checksum,
     unless Gitleaks 8.19+ is already installed.

   For PHP projects, also ask about the optional PHP tracing extra (`--php`: tree-sitter and
   tree-sitter-php from PyPI). If the user declines Gitleaks, add `--no-gitleaks`.

   For a local install, also tell the user that `--yes` answers every installer question,
   including adding `.ai-safe/` to the project's `.gitignore` (so the install is never
   committed). If they do not want that, do not pass `--yes`: give them the command to run
   in their own terminal instead, where the installer asks each question.

7. **Run the installer** from `<AI_SAFE_SOURCE>`. Pass `--yes` only after the user agreed in
   step 6. Use absolute paths for both `<AI_SAFE_SOURCE>` and the project:

   ```bash
   bash <AI_SAFE_SOURCE>/ai-safe-installer/install.sh --global --yes
   bash <AI_SAFE_SOURCE>/ai-safe-installer/install.sh --local /absolute/path/to/project --yes
   ```

   Add `--php` or `--no-gitleaks` as agreed. Use `--force` only if the user wants to
   reinstall over an existing installation. If the installer fails, show its error line, do
   not retry with different flags on your own, do not edit the installer, and go to step 10,
   then stop.

8. **Project settings (ask first).**
   - Recommend adding `.claude/settings.local*.json` to the project's `.gitignore`, and add
     it only after the user agrees. (`.ai-safe/` was handled in step 6 for local installs;
     for a global install it is not needed.)
   - `scanner.scan_ignored` defaults to `true` (files ignored by `.gitignore` are scanned too).
     Change it in `ai-safe.yaml` only if the user asks, and keep
     `sanitization.include_ignored_files: false`. Do not open, list or read ignored files to
     help decide.

9. **Verify.**

   ```bash
   ai-safe version                                  # global (needs ~/.local/bin on PATH)
   /path/to/project/.ai-safe/bin/ai-safe version    # local
   ```

   Expected: `ai-safe <version>  (gitleaks: 8.x.y)`. If it says `gitleaks: not found`, tell the
   user that ai-safe refuses to scan until Gitleaks is installed or they deliberately set
   `scanner.engine: builtin`. If `~/.local/bin` is not on PATH, show the `export PATH=...`
   line the installer printed.

10. **Delete the temporary directory**, also after a failed install. The installer keeps
    nothing from it.

    ```bash
    rm -rf <AI_SAFE_SOURCE>
    ```

11. **Project block (ask first).** Offer to add the ai-safe block below to the project's
    `AGENTS.md`, so that later agent sessions in that repository know it is protected and
    what to do if a credential leaks. For a global install, ask which repository it is for.
    If the user agrees:
    - If `AGENTS.md` already contains the line `<!-- ai-safe-project:begin -->`, change
      nothing: the block is already there.
    - Otherwise put the block at the top of `AGENTS.md`, followed by one empty line and the
      file's existing content. Create `AGENTS.md` if it is missing.
    - In `CLAUDE.md`, add the line `@AGENTS.md` at the top only when no line of the file
      already equals `@AGENTS.md`. Create `CLAUDE.md` if it is missing.
    - Copy the block exactly, from its begin marker to its end marker. Do not commit.

```markdown
@PROJECT_BLOCK@
```

12. **Hand over and stop.** Tell the developer to run, in a normal terminal inside the
    repository they want to protect:

    ```bash
    ai-safe start   # scan, sanitize and verify; prints the workspace path
    ai-safe open    # menu: AI agent CLI, VSCode, Docker, or print the commands
    ```

    Explain that the AI session should then run inside the printed workspace, not in the
    original repository. This skill's `references/after-install.md` describes the rest of
    the workflow (integrate, resync, cleanup).

## Uninstall

On request, after confirming with the user: ask for consent to clone as in step 2, run the
fetch block of step 3 exactly as written (stop if it fails), then run the installer's
uninstall from `<AI_SAFE_SOURCE>` and delete the directory, also if the uninstall fails:

```bash
bash <AI_SAFE_SOURCE>/ai-safe-installer/install.sh --uninstall --global
bash <AI_SAFE_SOURCE>/ai-safe-installer/install.sh --uninstall --local /absolute/path/to/project
rm -rf <AI_SAFE_SOURCE>
```

The project block stays in `AGENTS.md`. Remove it (from its begin marker to its end marker)
only if the user asks.

## Failure conditions: stop and tell the user
- Unsupported OS (not Linux/macOS), no Python 3.11 or newer, or missing Git or curl.
- The user does not consent to cloning or to downloads (nothing is installed).
- The fetch block fails any check (clone, commit SHA, file list or checksum): report the check
  and the repository it names. Never retry on your own, patch files or fetch from elsewhere.
- `install.sh` exits with an error: show the error line, do not retry with different flags
  on your own, do not edit the installer, and still delete `<AI_SAFE_SOURCE>`.
- `ai-safe version` fails after installation.
