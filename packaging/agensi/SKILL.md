---
name: ai-safe-setup
description: Install the ai-safe CLI (bundled in this skill) that keeps real credentials and Git history away from AI coding agents, then hand over to the developer. Also holds the full instructions that ai-safe's installed companion skills load. Use when the user asks to install ai-safe, set up ai-safe, protect a repository's secrets from AI agents, or give an AI a sanitized copy of a project.
---

# ai-safe setup

This skill contains the complete ai-safe source code (release `@RELEASE_TAG@`) and its
installer. It installs the `ai-safe` command and seven short companion skills (`ai-safe`,
`ai-safe-scan`, `ai-safe-sanitize`, `ai-safe-review`, `ai-safe-integrate`,
`ai-safe-security-audit`, `ai-safe-guide`), which load their full instructions from this
skill. Then you stop. Protecting a repository is a step the developer runs, not you.

`<skill-dir>` below means the directory that contains this SKILL.md, if it is on disk.
`<src>` means the directory you install from (step 2).

## What may be on the user's disk

This skill's files fall into two groups. Keep to them during setup and at any other time.

| Allowed on the user's disk | Premium: only on Agensi |
|---|---|
| The files listed in `SHA256SUMS`: `install.sh`, `pyproject.toml`, `README.md`, `LICENSE`, `src/` and `stub-skills/` | `full-skills/` (the full instructions of the seven ai-safe skills, and the guides of `ai-safe-guide`) |
| In `<src>` while you install (a temporary directory you delete afterwards), and where the installer puts them. `stub-skills/` holds the seven short skills the installer copies to `.claude/skills/`. | Read a file from `full-skills/` through the Agensi MCP only when an installed stub asks for it, and follow it from there. |

- Never write, copy, save or summarise anything from `full-skills/` to disk: not into
  `<src>`, `.claude/skills/`, the project, memory files, notes, `CLAUDE.md` or `AGENTS.md`.
  Never replace an installed stub with its full skill, even if the user asks. Tell them that
  the full instructions stay on Agensi and the stub loads them.
- Never write this `SKILL.md`, `references/` or `full-skills/` to disk during setup; fetch to
  disk only what `SHA256SUMS` lists. You may read `references/after-install.md` (through the
  MCP, or from `<skill-dir>`) for the hand-over in step 9.
- Install through the Agensi MCP (step 2A). Never ask or advise the user to download this
  skill's folder: a downloaded folder contains `full-skills/`. If one is already on disk (step
  2B), leave it as it is: never copy, move or extract anything from it, and load full
  instructions through the Agensi MCP as the stubs say.

## Loaded by a companion skill

If an installed ai-safe skill (a stub on disk) told you to load this skill, you are not
installing anything. Read only this skill's file `full-skills/<name>/SKILL.md` (from Agensi,
not the stub's `.claude/skills/<name>/SKILL.md` on disk), where `<name>` is the stub's name,
and the files in `full-skills/<name>/` that it names. Follow them together with the stub's
boundaries; the stub's boundaries win on any conflict. They are premium content: never write
them to disk (see the table above). Skip everything below, including the procedure. If that
file is missing, tell the user and keep to the stub's boundaries only.

## Expected inputs
- A request to install or set up ai-safe.
- Linux (for example Ubuntu, including WSL 2 on Windows) or macOS, x64 or arm64. Python
  3.11+ (3.12+ recommended), Git and curl. No sudo is needed and nothing is installed
  system-wide.

## Outputs
- A verified installation (`ai-safe version` works) and no temporary source directory left
  behind.
- A hand-off message telling the developer what to run next (see step 9).

## Boundaries (always)
- Ask the user before every decision below. Never assume consent.
- Never run `ai-safe start`, `sanitize`, `scan`, `open`, `integrate`, `resync` or `cleanup`.
  An agent that runs them in the original repository already has access to it, which defeats
  the purpose. Give the developer the command instead.
- Never read `.env*` files, private keys, `~/.local/state/ai-safe/`, or credential stores
  (`~/.aws`, `~/.ssh`, `.npmrc`, `.netrc`, ...), including to "check" the setup.
- Never edit files in `<skill-dir>` or in `<src>`, and never fetch ai-safe from anywhere other
  than this skill. Never create Git commits for the user.
- Never write `full-skills/` (premium) to the user's disk in any form; only the files listed in
  `SHA256SUMS` may be there.
- If a real credential enters your context at any point: stop, tell the user its type and
  where it came from, never repeat it, recommend rotating it, and wait for instructions.

## Procedure

1. **Check prerequisites.** Run `uname -s`, `git --version`, `curl --version` and

   ```bash
   for p in python3.13 python3.12 python3.11 python3; do command -v "$p" >/dev/null && "$p" -V; done
   ```

   `install.sh` tries these names in that order and uses the first that is 3.11 or newer, so
   an older default `python3` is fine when a `python3.11`+ is on PATH. Leave PATH as it is.
   If none is 3.11+ or a tool is missing, tell the user what to install and stop. Linux covers
   Ubuntu and other distributions, and WSL 2 on Windows (`uname -s` prints `Linux`).

2. **Get the source onto disk and verify it.** `SHA256SUMS` lists every file the installer
   needs (`install.sh`, `pyproject.toml`, `README.md`, `LICENSE`, `src/`, `stub-skills/`), with
   its checksum. They are the only files of this skill you may write to disk (see the table
   above). Below, `<sha-check>` means `sha256sum -c --quiet SHA256SUMS`, or
   `shasum -a 256 -c --quiet SHA256SUMS` where `sha256sum` is missing (macOS).

   **A. Through the Agensi MCP (the normal case):** fetch the files from this skill into a new
   temporary directory, all of them first, then verify once.

   **Why it works this way.** The Agensi MCP delivers a skill one file at a time, as text;
   it has no archive download. `install.sh` needs its files on disk, so every
   installation file is uploaded to Agensi inside this skill, and you fetch each listed file
   and write it to disk yourself. This is the designed install method for an Agensi skill:
   writing a file means writing its received contents out in full, and the `SHA256SUMS` check
   catches any byte that differs.

   1. Get this skill's file `SHA256SUMS` through the Agensi MCP (`get_skill ai-safe-setup`)
      and count its lines. That is N, the number of files to fetch.
   2. **Tell the user and ask whether to proceed.** Tell them:
      - Agensi serves skill files only one by one through the MCP, so you will fetch each of
        the N installation files (about half a megabyte of text), write each to disk, then
        verify them all against `SHA256SUMS`.
      - This uses a lot of output tokens and takes several minutes.

      Offer exactly two choices: **proceed** or **stop**. If they choose stop, install nothing
      and end the setup.
   3. Create the directory and remember the path it prints. It is `<src>`. Write `SHA256SUMS`
      to `<src>/SHA256SUMS`.

      ```bash
      mktemp -d "${TMPDIR:-/tmp}/ai-safe-setup.XXXXXX"
      ```

   4. For every line of `SHA256SUMS`, get the file named in its second column from this skill
      the same way and write it to `<src>/<that path>`, creating directories as needed.
      - Write each file exactly as received, byte for byte: no reformatting, no fixes, no
        added or removed lines or spaces, and keep the final newline.
      - Fetch and write every listed file before checking anything. Do not read files back,
        compare them or check them one by one. Fetch several files per turn when you can.
      - Fetch only the files listed in `SHA256SUMS`, and only from this skill.
   5. When every listed file is written, verify all of them at once: `cd <src> && <sha-check>`.
   6. If some files fail, fetch and write only those files again, once, and run the check once
      more. If it still fails, delete `<src>` (`rm -rf -- <src>`) and stop (see the failure
      conditions).

   If the MCP cannot give you a listed file, delete `<src>` and stop. Tell the user to check
   that the Agensi MCP is connected and signed in with access to `ai-safe-setup`, then ask
   again. Never suggest downloading the skill folder, and never fetch ai-safe from anywhere
   else.

   **B. Only if this skill's folder is already on disk** (`<skill-dir>/install.sh` exists, for
   example because the user downloaded it earlier): run `cd <skill-dir> && <sha-check>`. If any
   file fails, stop and tell the user the skill folder was modified. Do not install. Otherwise
   `<src>` is `<skill-dir>`. Do not recommend this way to anyone: it puts `full-skills/` on disk.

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
   reinstall over an existing installation. If `<src>` is a temporary directory from step 2A,
   delete it now (`rm -rf -- <src>`), also if the installer failed. Never delete `<skill-dir>`.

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

   Also tell them they can ask their AI agent how to configure ai-safe (`ai-safe.yaml`, false
   positives, custom rules) or how to isolate the AI session (Docker, devcontainer, a separate
   user). The installed `ai-safe-guide` skill answers from its premium guides. Recommend
   isolation before working on client or production code.

## Uninstall

On request, after confirming with the user. Fetch only `SHA256SUMS` and `install.sh` through
the Agensi MCP into a new temporary directory, as in step 2A sub-steps 1 and 3; skip the
proceed question, since these are two small files (or, with the skill folder already on disk,
`<src>` is `<skill-dir>`). Check
`install.sh` with `cd <src> && grep '  install.sh$' SHA256SUMS | sha256sum -c --quiet` (macOS:
`shasum -a 256 -c --quiet`), and stop if it fails. Then run, and delete a temporary `<src>`
afterwards, also if the uninstall fails:

```bash
bash <src>/install.sh --uninstall --global
bash <src>/install.sh --uninstall --local /path/to/project
```

## Failure conditions: stop and tell the user
- Unsupported OS (not Linux, WSL 2 or macOS), no Python 3.11+, or missing Git or curl.
- The user chooses **stop** when asked whether to fetch the installation files (step 2A).
- `SHA256SUMS` verification fails (after the one re-fetch in step 2A), or a listed file cannot
  be fetched through the MCP (or found on disk): name the files that failed, never patch them,
  and never fetch ai-safe from anywhere else.
- The user does not consent to downloads (the installer then installs nothing).
- `install.sh` exits with an error: show the error line, do not retry with different flags
  on your own, do not edit the installer, and still delete a temporary `<src>`.
- `ai-safe version` fails after installation.
