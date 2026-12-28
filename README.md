# ai-safe

**Keep real credentials and Git history away from AI coding agents.**

**Built for PHP projects** (legacy code as well as Laravel and CodeIgniter), and usable with any other
language. For PHP, ai-safe follows credentials through variables, include files, constants and
functions to the call that uses them (`mysqli_connect`, `new PDO`, `ftp_login`, …). For every language it
detects tokens, keys, passwords in configuration, connection strings, private keys and email addresses.

`ai-safe` gives an AI coding agent (Claude Code, Cursor, Copilot, …) a sanitized, verified copy of your
repository. The agent works in that copy and never sees real credentials or the original Git history. You
review what it changed, and you apply the reviewed changes to your real repository yourself, through a
patch-based integration step that keeps your credentials where they are.

```
Developer repo → discovery → classification → sanitization → AI workspace → AI development
              → change extraction → review → controlled integration → final verification
```

> **Honesty first.** `ai-safe` reduces risk. It does not guarantee that every secret is found.
> Pattern-based detection (Gitleaks plus the built-in rules) cannot recognise every credential, and
> Claude Code skills and settings are guidance, not a security boundary. Real isolation comes from
> running the agent as a separate OS user or in a container that mounts **only** the workspace.
> See [Security limitations](#security-limitations) and [SECURITY.md](SECURITY.md).
>
> Penerangan ringkas dalam Bahasa Melayu: [docs/HOW_IT_WORKS_BM.md](docs/HOW_IT_WORKS_BM.md).

---

## Contents

1. [Quick Start: ask your AI to install](#quick-start-ask-your-ai-to-install)
2. [What ai-safe does](#what-ai-safe-does)
3. [PHP projects](#php-projects)
4. [Other languages](#other-languages)
5. [Threat model](#threat-model)
6. [Architecture](#architecture)
7. [Installation](#installation)
   - [Requirements](#requirements)
   - [Platforms (Linux, WSL, macOS, Windows)](#platforms)
   - [Install](#install)
8. [CLI usage](#cli-usage)
9. [Claude Code integration](#claude-code-integration)
10. [Configuration](#configuration)
11. [Sanitization process](#sanitization-process)
12. [Git history handling](#git-history-handling)
13. [Term mapping (experimental)](#term-mapping-experimental)
14. [Security limitations](#security-limitations)
15. [Security check (Intact Check)](#security-check-intact-check)
16. [Recovery and cleanup](#recovery-and-cleanup)
17. [Example workflow](#example-workflow)
18. [Development and tests](#development-and-tests)

---

## Quick Start: ask your AI to install

Open your AI coding agent in the project you want to protect and paste this prompt. You do not need to
clone anything first:

```text
Install ai-safe v1.0.12 for me from https://github.com/milcenni/ai-safe. Clone that release tag:
git clone --branch v1.0.12 https://github.com/milcenni/ai-safe.git ~/.local/src/ai-safe
If ~/.local/src/ai-safe already exists, run there instead: git fetch --tags origin && git checkout v1.0.12
Then read its AGENTS.md and follow section 2 step by step. Ask me whether to install globally or locally
into this project. If this project is not a Git repository, initialise Git first. Add .ai-safe/ and
.claude/settings.local*.json to .gitignore. Ask me before changing scan_ignored. For a PHP project, ask me
whether to add the PHP tracing extra (--php). Install only that tag from that URL: if it is not reachable,
stop and ask me.
```

The agent follows [AGENTS.md](AGENTS.md) and asks before every download. Then run `ai-safe start` and
`ai-safe open` yourself in a normal terminal.

Those two commands are yours, not the agent's: `start` reads your real repository, and `open` starts the AI
session on the verified workspace. Inside the workspace the AI works freely. When you want the latest
state of your repository again, run `ai-safe resync` (after `ai-safe integrate`, or with `--discard`).
After every `ai-safe integrate`, run `ai-safe resync` before the AI continues working, so the next review
compares against your updated repository.

---

## What ai-safe does

| Step | Command | Result |
|---|---|---|
| Discover | `ai-safe scan` | Secrets in tracked, untracked and ignored files, staged and unstaged changes, every commit on every branch and tag, and commit messages. The report shows locations, categories and fingerprints, never values. |
| Sanitize | `ai-safe sanitize` | A private (0700) workspace outside the repository. Credentials become `${AI_SAFE_SECRET_<NAME>}` placeholders. `.env` files, keys and credential stores are excluded. No `.git`. |
| Verify | `ai-safe verify` | Full re-scan of the workspace: secrets, private keys, symlinks, Git metadata, credential files, binaries, hard links, and known original values matched by keyed fingerprint (ai-safe's own unmodified text is exempt). Exits non-zero on any problem. |
| Start | `ai-safe start` | Scan, sanitize and verify in one step, then print a security summary and launch instructions. If verification fails, the workspace is deleted (fail closed). |
| Open | `ai-safe open` | Menu to open the verified workspace in an AI agent CLI, VSCode or a Docker container, or to print the commands. Launches only on your menu choice and only with `security.allow_ai_launch: true`. |
| Resync | `ai-safe resync` | Rebuild the workspace from the current repository in place (same path), verified in a staging directory before anything reaches the live workspace. |
| Review | `ai-safe review` | Diff of the workspace against a pristine snapshot kept outside it. Flags hardcoded credentials, placeholder misuse, sensitive-file and `.gitignore` changes, symlinks and hard links, files in ignored paths, hidden control characters, and conflicts. |
| Integrate | `ai-safe integrate` | Applies the reviewed changes to the original repository after path validation, a final scan and your typed approval. Credentials are preserved. Nothing is committed or pushed. `--only PATH` or `--select` integrates just the files you choose; the rest stay in the workspace. |
| Cleanup | `ai-safe cleanup` | Securely deletes workspaces, snapshots and mappings. |

Credential categories: `API_KEY`, `ACCESS_TOKEN`, `PASSWORD`, `DATABASE_CREDENTIAL`, `PRIVATE_KEY`,
`SSH_KEY`, `CLOUD_CREDENTIAL`, `JWT_SECRET`, `GENERIC_SECRET`, plus `EMAIL` for email addresses
(personal data, see `sanitization.sanitize_emails`).

---

## PHP projects

Legacy PHP rarely keeps credentials in a `.env` file. They sit in `config.php`, in short variable names, in
constants, or in the arguments of a home-grown `db_connect()`. ai-safe looks for them in four layers:

| Layer | Finds | Example |
|---|---|---|
| Direct calls | Literals passed to a credential call | `mysqli_connect('db', 'app', 'pw')`, `new PDO($dsn, 'app', 'pw')`, `$this->db->connect('db', 'app', 'pw')` |
| Variables, includes, constants | The literal behind a variable, an included config file, a constant or a property | `require 'config.php';` … `mysqli_connect($host, $u, $p)`; `define('X1', 'pw')`; `$this->pass` |
| Functions (`--php` extra) | Literals passed through wrapper functions and methods, in any file | `open_db('app', 'pw')` → `function open_db($u, $p) { return new PDO('…', $u, $p); }`; `call_user_func('open_db', …)` |
| Configuration | Key names and framework forms | `$db['default']['password'] = …` (CodeIgniter), `env('DB_PASSWORD', '…')` (Laravel), `define('DB_PASSWORD', …)` (WordPress), `$dbpass = …`, SQL dumps (`IDENTIFIED BY '…'`) |

Covered calls: database connections (`PDO`, `mysqli`, `mysql_*`, `pg_connect`, `oci_*`, `odbc_*`,
`mssql_*`, `db2_*`, `ibase_*`), `ftp_login`, `ldap_bind`, `imap_open` (IMAP and POP3),
`ssh2_auth_password`, `->login()` (POP3/IMAP libraries, phpseclib), Redis `->auth()`, RabbitMQ
`new AMQP*Connection`, Memcached `->setSaslAuthData`, AWS SDK `new Credentials()` (S3, MinIO),
`CURLOPT_USERPWD`, and any function or method whose name ends in `connect`.

Values that are read at runtime (`getenv()`, `$_ENV`, `$_POST`, `config()`) are not credentials in the code
and are left alone. When ai-safe cannot follow an argument (for example `$a . $b`), `ai-safe scan` prints a
warning with the file and line, so you can check it yourself.

The function layer needs the optional PHP extra (tree-sitter, a Python package; PHP itself is not
needed): `./install.sh --global --php`. Without it, the other layers still run.
`scanner.php_dataflow: on` makes the extra mandatory, `off` disables tracing.

On the legacy-PHP benchmark in `tests/legacy_corpus.py` (15 common patterns), all planted credentials are
sanitized with the extra installed, and 89% (weighted) without it. That is a measure of the patterns we
test, not of every project.

---

## Other languages

Everything except the PHP tracing works for any language: Python, JavaScript/TypeScript, Java, Go, C#,
Ruby, shell, configuration files and more.

- Provider tokens (AWS, GitHub, GitLab, Slack, Stripe, OpenAI, Anthropic, …), JWTs and private keys
- Passwords and secrets by key name, in code and in `.env`, YAML, JSON, INI, XML and properties files
- Connection strings and URLs with credentials (`postgres://user:pw@host`, `Password=…;`)
- Credentials in calls with a key (`setPassword('…')`, `HTTPBasicAuth('user', 'pw')`), in comments and in
  CLI flags (`mysql -p…`, `--password=…`)
- Email addresses and SQL dumps
- Your own formats through `scanner.custom_rules`

Gitleaks runs alongside the built-in engine, across the working tree and the full Git history.

---

## Threat model

Full version: [SECURITY.md](SECURITY.md).

**Assets:** credential values in the working tree and in Git history; the original `.git` directory; the
credential mapping; the integrity of the original repository.

**Adversary:** an AI agent that may be careless, prompt-injected (for example by a malicious file or
dependency) or actively trying to exfiltrate data. It fully controls the contents of its workspace: file
names, contents, symlinks, hard links and timing.

**Trust boundaries:**

| Trusted | Untrusted |
|---|---|
| Original repository and its `.git` | Everything inside the AI workspace |
| ai-safe state directory (`~/.local/state/ai-safe`) | Output of the AI (files and commands) |
| The developer at a normal terminal | Any process with the `CLAUDECODE`, `AI_SAFE_AGENT`, … environment |

**What ai-safe enforces:**

- No credential value it detected is written to the workspace, terminal, reports, manifest or mapping.
- No original `.git` data in the workspace, and the workspace does not reveal the original repository path.
- The review baseline (the snapshot) and the mapping live outside the workspace.
- Integration never writes outside the repository, never writes through symlinks, never touches excluded
  or credential files, never restores credentials into AI-written lines, and never commits or pushes.
- Scanning never executes Git hooks, textconv drivers, external diff tools or anything from the workspace.

**What the environment must enforce:** that the AI process cannot read the original repository or the
state directory. ai-safe **cannot** enforce this when the agent runs as the same OS user with full disk
access. Use a container or a separate user.

---

## Architecture

```mermaid
flowchart LR
    subgraph ORIG["Original workspace - trusted, never exposed to AI"]
        R[("Repository + real credentials")]
        G[(".git history: all branches and tags")]
    end

    subgraph STATE["ai-safe state dir (0700)"]
        M["manifest.json (no secrets)"]
        CM["credential-map.json (fingerprints only)"]
        ENC["credential-secrets.enc (optional, encrypted)"]
        SNAP["pristine snapshot"]
        REP["reports and redacted patches"]
    end

    subgraph AIWS["AI sanitized workspace (0700)"]
        W["sanitized files with AI_SAFE_SECRET placeholders"]
        SK[".claude skills and settings"]
        MK[".ai-safe-workspace.json marker"]
    end

    R -->|"scan: gitleaks + builtin"| S1["Scanner and classifier"]
    G -->|"gitleaks git / git log -p (no hooks, no textconv)"| S1
    S1 --> RD["Redaction engine (exact spans, fail closed)"]
    RD --> W
    RD --> M
    RD --> CM
    W -->|"copy"| SNAP
    W --> V{"Verifier"}
    V -->|"pass"| AI(("AI agent"))
    V -->|"fail"| X["workspace securely deleted"]
    AI -->|"edits"| W
    W --> RV["Review: diff vs snapshot"]
    SNAP --> RV
    RV --> I["Integration: path checks, final scan, typed approval"]
    I -->|"atomic writes, no commit or push"| R
```

### Modules (`src/ai_safe/`)

| Module | Responsibility |
|---|---|
| `cli.py` | Typer commands, exit codes, redacted error handling |
| `config.py` | Pydantic models for `ai-safe.yaml`. Unknown keys and unsafe values are rejected. |
| `models.py` | `Finding`, `Issue`, `Category`, `Location`, `Severity`. Secrets are kept out of `repr` and serialization. |
| `security.py` | Private temp dirs and files, path validation, `O_NOFOLLOW` reads, redactor, HMAC fingerprints, hardened subprocess and Git configuration, secure deletion |
| `classifier.py` | Credential categorization, sensitive-path matching, file kinds, key-name analysis |
| `detectors.py` | Built-in detection engine: provider tokens, private keys, key/value assignments, YAML blocks, custom rules |
| `php_calls.py` | Credentials passed as string literals to PHP calls: databases (`new PDO`, `mysqli_connect`, `pg_connect`, `$this->db->connect(...)`, …), FTP, LDAP, IMAP/POP3, SSH, Redis, AMQP, Memcached, AWS SDK (S3/MinIO), `CURLOPT_USERPWD` |
| `php_dataflow.py` | PHP tracing: credential-call arguments followed to literals through variables, include graphs, constants and properties; with `php_ast`, through function parameters and call sites |
| `php_ast.py` | Optional tree-sitter index of PHP functions, methods and call sites (`--php` extra) |
| `gitleaks.py` | Hardened Gitleaks wrapper: forced config, ignore files and inline allows disabled, private shredded report |
| `git_history.py` | Read-only Git access: file lists, staged and unstaged diffs, full-history added lines, commit messages, sanitized summaries |
| `scanner.py` | Runs both engines across all locations. Deduplicates, classifies and fingerprints findings. |
| `redaction.py` | Redaction engine and deterministic placeholder registry |
| `sanitizer.py` | Builds the workspace, writes the manifest, runs the final known-value sweep |
| `workspace.py` | Sessions, state layout, marker, Claude Code integration, snapshot, cleanup |
| `credential_map.py` | Mapping storage: metadata only, plus optional encrypted values |
| `verifier.py` | Workspace verification, including the keyed-fingerprint known-value check |
| `patch_manager.py` | Change collection, hunks, mapping hunks from the snapshot onto the original |
| `review.py` | AI change review and integration plan |
| `integration.py` | Controlled, patch-based application to the original repository |
| `diagnostics.py` | Causes of a failed verification, kept failure reports, warning about committed ai-safe installs |
| `reporting.py` | Rich terminal output through a redacting stream; JSON reports |

---

## Installation

### Requirements

| | |
|---|---|
| **CPU** | x64 or arm64 |
| **Python** | 3.11 or later (3.12+ recommended), with the `venv` module (Ubuntu/Debian: `sudo apt install python3-venv`) |
| **Tools** | Git, Bash and curl |
| **Gitleaks** | 8.19 or later; the installer offers 8.30.1. [Gitleaks](https://github.com/gitleaks/gitleaks) finds the secrets together with ai-safe's own rules. |
| **Disk space** | About 100 MB |
| **Network** | Only for the installation. ai-safe itself makes no network connections. |

### Platforms

| Platform | Status |
|---|---|
| **Linux** | Tested: Ubuntu 24.04, Debian 12, Fedora 45, Alpine 3.25 (x64) |
| **Windows with WSL 2** | Tested: Ubuntu 20.04 in WSL 2. Install and run ai-safe inside WSL. |
| **macOS, Apple Silicon** | Not tested on a real Mac. The installer passed a simulation with Bash 3.2. Install a current Python first, for example `brew install python@3.13`. |
| **macOS, Intel** | As above. `cryptography` has no ready-made package for Intel Macs, so pip builds it, which can require Rust. |
| **Windows without WSL** | **Untested.** The installer stops with "unsupported OS" in Git Bash, MSYS and Cygwin. Use WSL 2. |

### Install

```bash
git clone --branch v1.0.12 https://github.com/milcenni/ai-safe.git ~/.local/src/ai-safe && cd ~/.local/src/ai-safe
./install.sh --global                      # per-user: ~/.local/bin/ai-safe + ~/.claude/skills
./install.sh --local /path/to/your/project # or: inside one project (.ai-safe/ + .claude/skills)
./install.sh --global --php                # PHP projects: add function tracing (tree-sitter)
```

`install.sh` asks before downloading anything: Python packages from PyPI in the exact versions and hashes
locked in [`requirements/`](requirements/), and the official Gitleaks release, checked against the SHA-256
pinned in the script. If your own Gitleaks is older, it offers a newer one for ai-safe and leaves yours
untouched. It uses no sudo and adds `.ai-safe/` to the project's `.gitignore`.
`--uninstall` reverses it. AI agents should follow [AGENTS.md](AGENTS.md).

`--branch v1.0.12` checks out that release tag (Git reports a "detached HEAD", which is expected). To update an
existing clone, run `git fetch --tags origin && git checkout <tag>` in it, then the installer again with
`--force`, which also overwrites the installed ai-safe skills.

Manual installation (development):

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"          # add ",php" for PHP function tracing: ".[dev,php]"

# gitleaks: install from your package manager or the official release, then
gitleaks version            # or set scanner.gitleaks_path / $AI_SAFE_GITLEAKS
ai-safe version
```

Without Gitleaks, `ai-safe` refuses to run (exit code 3) unless you explicitly set `scanner.engine: builtin`.

---

## CLI usage

```bash
# Install
pip install -e .

# Scan
ai-safe scan

# Sanitize
ai-safe sanitize

# Verify
ai-safe verify

# Start AI-safe workflow
ai-safe start

# Open the verified workspace (AI agent CLI, VSCode, Docker, or print the commands)
ai-safe open

# Rebuild the workspace from the current repository, same path
ai-safe resync

# Review AI changes
ai-safe review

# Integrate approved changes
ai-safe integrate

# Integrate only some files (the rest stay in the workspace)
ai-safe integrate --only src/a.php --only src/lib/
ai-safe integrate --select
```

| Command | Main options | Exit codes |
|---|---|---|
| `ai-safe scan [PATH]` | `--no-history`, `-o report.json`, `--gitleaks-report gl.json`, `-c ai-safe.yaml` | 0 clean · 1 findings |
| `ai-safe sanitize [PATH]` | `--history-summary` | 0 · 3 error |
| `ai-safe verify` | `--session ID`, `--workspace DIR`, `-o report.json` | 0 pass · 1 fail |
| `ai-safe start [PATH]` | `--history-summary`, `--launch` (needs `security.allow_ai_launch`) | 0 ready · 1 verification failed |
| `ai-safe open` | `--session ID`, `-c ai-safe.yaml` | 0 launched or printed · 1 workspace unverified or missing · 2 no TTY, no valid choice, or Docker image not set · 3 refused inside an AI agent session, or the launch failed |
| `ai-safe resync` | `--session ID`, `-c ai-safe.yaml`, `--discard` (also asks you to type `discard`) | 0 resynced · 1 pending changes, verification failed or not confirmed · 3 refused inside an AI agent session |
| `ai-safe review` | `--session ID`, `-o report.json` | 0 pass · 1 blocking issues |
| `ai-safe integrate` | `--dry-run`, `--only PATH` (repeatable: file, directory or glob), `--select` (interactive picker), `--exclude PATH` (repeatable, wins over `--only`), `--session ID` | 0 applied, dry run or nothing selected · 1 refused · 2 `--only` matched no changed file, `--only` with `--select`, or `--select` without a terminal · 3 refused inside an AI agent session |
| `ai-safe cleanup` | `--session ID`, `--all`, `--yes` | 0 |
| `ai-safe sessions` | | 0 |
| `ai-safe mapping show` | `--env-template` | 0 |
| `ai-safe history-summary [PATH]` | `-o FILE`, `--max-commits N` | 0 |
| `ai-safe skills install [DIR]` | | 0 |
| `ai-safe init [PATH]` | `--force` | 0 |

Exit code `2` means invalid configuration or usage. Exit code `3` means an operational error, which always
fails closed.

**`ai-safe open`** never launches anything on its own. With `security.allow_ai_launch: false` (the
default) it prints the commands and exits. Otherwise it shows a menu: (1) the AI agent CLI
(`security.launch_command`), (2) VSCode (`code -n <workspace>`), (3) Docker (`security.docker_image`, which
mounts only the workspace; without an image or without `docker` on PATH it prints an example command),
(4) print the commands only. The launched process gets only the `security.launch_env_allowlist` variables
plus `AI_SAFE_AGENT=1`. VSCode alone also gets the display and session variables it needs on Linux and WSL
when they are set (`DISPLAY`, `WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`,
`WSL_DISTRO_NAME`, `WSL_INTEROP`, `WSLENV`); the agent CLI and Docker never do. It refuses inside an AI agent session, on a workspace that has not passed
verification (or whose last verification failed), and while a resync is unfinished.

**`ai-safe resync`** builds and verifies a fresh workspace in a staging directory next to the current one,
then swaps the session state and the workspace contents in place. The workspace keeps its path, so an
editor window stays valid, but close any AI session in it first. A failure before the swap (scan,
sanitization, verification) leaves the old workspace and the session state untouched. A failure or
interrupt during the swap rolls both back; while the swap runs the session is marked `resyncing` with no
verified hash, so if the process dies or a rollback cannot complete, `open`, `integrate` and `verify`
refuse the session until you run `ai-safe resync` again. If a rollback cannot complete, the old contents
are kept (never deleted) and the error names the directory. It runs without `--discard` only when the workspace has no changes since the
snapshot, or is exactly what you last integrated in full. A full integration means every AI change
was applied: a change that review left out (a binary or mode-only change, Git metadata, `--exclude`)
still counts as pending. Changes to tool metadata that is never integrated (ai-safe's generated files and
skills, `.claude/settings*.json`, other `.claude/` paths) do not count. Otherwise integrate first, or pass
`--discard` and type `discard` to throw the changes away. After `ai-safe integrate`, run `ai-safe resync`
before the AI continues working. It refuses inside an AI agent session.

**Partial integration.** `ai-safe integrate --only PATH` (repeatable) integrates only the changed files
that match: an exact file, a directory prefix (`src/lib/`) or a glob matched against the repo-relative
path (`'app/Controllers/*.php'`; `*` stays within one directory, `**` spans directories). A pattern that
matches no changed file is an error, so a typo never looks like a successful run. `--exclude` still wins
over `--only`. `ai-safe integrate --select` lists every change after review and asks which rows to
integrate (`1,3-5`, `all` or `none`); rows review never integrates (binary or mode-only changes, tool
metadata) are shown but cannot be chosen, and it refuses without an interactive terminal. Both then show
the patch for the selected files only and ask for the typed `apply`. Review still runs on every change:
an error in a file you did not select is reported but does not block, because that file is not written.
Changes to ai-safe itself (the workspace marker, `.ai-safe/`, `.claude/ai-safe/`, security tooling
configuration) and an original credential value in AI output (`known-secret`) block whatever you select.
A rename is integrated as a pair, and ai-safe warns (without selecting anything) when a selected file
`require`s, `include`s, `use`s or `import`s a file the AI added that you did not select. The patch record
and `integration.json` list the selected files and the ones left in the workspace.

ai-safe remembers what it integrated. A later `ai-safe integrate` does not show those files again and does
not report them as `original-changed`; if the AI changes one again, review compares it against what was
integrated. `ai-safe resync` ignores integrated files: it still refuses while other changes are pending,
and runs without `--discard` once everything is integrated. `ai-safe resync --discard` tells you how many
changes it throws away (the ones that were not integrated).

`verify`, `review` and `mapping` find their session automatically, either from the workspace marker (when
run inside a workspace) or from the latest session for the current repository.

**Gitleaks JSON reports:** `ai-safe scan --gitleaks-report existing.json` merges an existing
`gitleaks ... --report-format json` report. ai-safe's own `-o` report has the same structure without
secret values.

---

## Claude Code integration

`ai-safe start` writes the following into the workspace:

- `.claude/skills/ai-safe/SKILL.md`: the operating rules. Confirm the workspace marker; never request,
  guess or recover credentials; never read parent directories or anything outside the workspace; use
  environment variables; never hardcode credentials; never touch `.env`; run `ai-safe verify` and
  `ai-safe review` after implementing; report missing configuration as a placeholder requirement.
- `.claude/rules/ai-safe.md`: a short rules file (about 20 lines) that Claude Code loads at the start of
  every session, unlike a skill, which loads only when the agent invokes it. It holds the credential
  exposure rule (stop, report type and location only, recommend rotation, wait for your decision), a
  pointer to the `ai-safe` skill and the workspace boundaries. Your team's `CLAUDE.md` is copied unchanged
  and keeps loading. AI changes to this file are never integrated.
- `AGENTS.md` (for Codex, Cursor, Copilot and other agents that read it): the same rules as a block between
  `<!-- ai-safe:begin ... -->` and `<!-- ai-safe:end -->` on top of your team's `AGENTS.md`, or as the
  whole file when the project has none. Review strips the block, so only AI changes to your team's part are
  integrated; a change to the block alone is never integrated and does not count as pending work, and a
  generated `AGENTS.md` that the AI left as it was never creates a file in the original. If the AI breaks
  the markers, `AGENTS.md` is not integrated (`agent-block-missing`, ERROR; other files still can be). A team
  `AGENTS.md` that already contains the markers gets no block (warning at start). A copy of the block in
  any other file (for example after the AI renamed `AGENTS.md`) is blocked (`agent-block-copied`, ERROR).
- `verify` warns (`agent-rules-modified`) when the rules file or the `AGENTS.md` block is missing or
  modified. Turn both off with `workspace.generate_agent_rules: false`.
- `.claude/skills/ai-safe-scan`, `-sanitize`, `-review`, `-integrate`, `-security-audit`: reusable skills.
  Each documents purpose, execution boundaries, expected inputs, outputs and failure conditions.
- `.claude/settings.json`: `permissions.deny` rules for `.env*`, the marker, the ai-safe state directory,
  `git push`, `ai-safe integrate` and `ai-safe cleanup`, merged with the allowlisted parts of your team's
  `.claude/settings.json` (see [Configuration](#configuration)). The original repository path is
  deliberately not written into the workspace.
- `AI_SAFE_PLACEHOLDERS.md`: placeholder names, categories and files. No values.

The same skills are in [`skills/`](skills/). Install them anywhere with `ai-safe skills install <dir>`.

**Skills are instructions, not a security boundary.** A prompt-injected agent can ignore them. Enforce
isolation with the operating system:

```bash
# Example: container that can only see the workspace
docker run --rm -it -v "$WS:/workspace" -w /workspace <image-with-claude-code> claude
# or a dedicated OS user that has no read access to your home directory / repositories
```

Do not start the agent with `--add-dir` pointing at the original repository or the state directory.
`ai-safe integrate` refuses to run when it detects an AI agent environment (`CLAUDECODE`,
`CLAUDE_CODE_ENTRYPOINT`, `AI_SAFE_AGENT`, `CURSOR_AGENT`) or when run from inside the workspace. This is a
speed bump against an agent integrating its own work, not a boundary.

---

## Configuration

`ai-safe.yaml` in the repository root, or `-c path`. Every key is validated before execution, and unknown
keys are errors. Settings that would weaken a mandatory control are rejected: `auto_push: true`,
`auto_commit: true`, `include_git_history: true`, `fail_closed: false`, `require_approval: false`,
`redact_logs: false`, `verify_before_ai_access: false`. Run `ai-safe init` to write the template.

```yaml
version: 1

scanner:
  engine: gitleaks            # gitleaks | builtin (builtin rules always run as well)
  scan_git_history: true
  history_log_opts: "--all"   # every reachable branch and tag
  scan_untracked: true
  scan_ignored: true
  scan_staged: true
  scan_unstaged: true
  scan_commit_messages: true
  max_file_size_kb: 2048      # larger files are never copied (cannot be verified)
  php_dataflow: auto          # PHP credential tracing: auto | on (needs the --php extra) | off
  custom_rules:
    - id: internal-service-token
      regex: "isvc_(?P<secret>[A-Za-z0-9]{32})"
      category: ACCESS_TOKEN

sanitization:
  exclude: [.env, .env.*, "*.pem", "*.key", credentials.json, secrets/, .ssh/]
  include_ignored_files: false
  allowed_binary_extensions: [.png, .jpg, .gif, .ico, .woff2]
  history_summary: false
  sanitize_emails: true       # false = email addresses are not detected or replaced
  usernames:                  # user names next to a detected password / secret / token
    enabled: true
    include_default_usernames: false   # true = also root, admin, postgres, sa, ...
  identifiers:                # client / tenant / account IDs, publishable keys, Twilio SIDs, phone numbers
    enabled: true
    # keys: [client_id, app_id, tenant_id, subscription_id, account_sid, merchant_id, project_id, ...]
  infrastructure:             # internal hosts, domains, IPs, buckets -> ${AI_SAFE_HOST_...} (restored on integrate)
    enabled: true
    mode: placeholder         # placeholder | pseudonym (valid, non-resolving stand-ins)
    scope: host               # host: whole FQDN | domain: only the organisation domain
    hostnames: true
    ip_addresses: private     # none | private | all
    org_domains: []           # always sanitize these suffixes, e.g. [corp-x.net, corp.internal]
    keep_domains: []          # never sanitize (on top of the built-in public allow-list)
    buckets: true
    cloud_resource_ids: true  # ARN account IDs, GCP project IDs
    restore_on_integrate: true
  # terms:                    # EXPERIMENTAL - see "Term mapping (experimental)" below
  #   enabled: false          # true = replace names listed in ai-safe.terms.yaml
  placeholders:
    enabled: true             # false = files with secrets are excluded instead of redacted
    deterministic: true

workspace:
  isolated: true
  include_git_history: false
  verify_before_ai_access: true
  # base_dir: /srv/ai-workspaces   # default: system temp dir

integration:
  require_approval: true
  auto_commit: false
  auto_push: false
  allow_deletions: true

security:
  fail_closed: true
  redact_logs: true
  reject_symlinks: true
  store_secret_values: false  # true: also keep scrypt+Fernet-encrypted values (needs a passphrase)
  encrypt_mapping: true
  allow_ai_launch: false      # true: `ai-safe open` may launch on your menu choice (never automatically)
  launch_command: ["claude"]
  # docker_image: <image-with-claude-code>   # used by `ai-safe open` option 3; mounts only the workspace
```

`scanner.scan_ignored: false` together with `sanitization.include_ignored_files: true` is rejected, because
ignored files would be copied without being scanned. An AI agent must ask you before changing
`scan_ignored`, and must not open ignored files to decide.

**Mandatory exclusions.** These are always applied, whatever the config says: `.git/`, `.env`, `.env.*`,
`*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `*.ppk`, `id_rsa*`, `id_dsa*`,
`id_ecdsa*`, `id_ed25519*`, `.ssh/`, `.gnupg/`, `.aws/`, `.azure/`, `.kube/`, `.docker/`, `.netrc`,
`.pgpass`, `.git-credentials`, `.npmrc`, `.pypirc`, `.htpasswd`, `credentials.json`, `*.tfstate*`,
`*.tfvars`, `.claude/`, `.ai-safe/`, `.claude/ai-safe/` and `ai-safe.terms.yaml`. Patterns are matched case-insensitively.
`name/` matches a directory anywhere in the path. Patterns containing `/` match the full path. Other
patterns match any path component.

**The `.claude/` directory.** A few team paths are carved out of the `.claude/` exclusion; everything else
stays excluded:

- `.ai-safe/` (a local install) and `.claude/ai-safe/` in the repository root are never scanned, also not in
  Git history, and never copied. A credential you commit there is not reported. Any workspace change under
  them blocks integration (`ai-safe-install`).
- ai-safe's own skills (`.claude/skills/ai-safe/`, `ai-safe-scan/`, `ai-safe-sanitize/`, `ai-safe-review/`,
  `ai-safe-integrate/` and `ai-safe-security-audit/`) are never copied; the workspace regenerates them
  from the templates. The scanner skips them only while they are byte-identical to the current template.
  Any other skill, even one named like `ai-safe-deploy`, is a team skill.
- The team's `.claude/skills/**`, `.claude/commands/**` and `.claude/agents/**` are scanned, redacted and
  copied like any other file. AI changes to them are integrated, but each one carries a WARNING
  `agent-instructions` and appears in the approval diff, because they steer future AI sessions in your
  repository. Read them in full.
- The team's `.claude/settings.json` is redacted and merged into the generated settings through an
  allowlist: `permissions.allow|ask|deny`, `model`, `includeCoAuthoredBy`, `cleanupPeriodDays`,
  `outputStyle`, `alwaysThinkingEnabled` and `spinnerTipsEnabled`. Everything else (hooks, `env`,
  credential helpers, MCP servers, …) is dropped, and ai-safe's deny rules always win. Non-string rules are
  dropped, and so are team `allow` rules that are a bare tool name (such as `Bash`) or whose specifier
  starts with `/` or `~` or contains `..`; `ask` and `deny` rules are kept. If the merged text
  still contains a known secret, only the generated settings are written. It is never integrated back.
- Every other `.claude/` path, including `settings.local*.json`, stays excluded.

Recommended `.gitignore` entries for a project that uses ai-safe: `.ai-safe/` and
`.claude/settings.local*.json`.

**Environment variables.** `AI_SAFE_STATE_DIR` sets the state root. `AI_SAFE_WORKSPACE_BASE` sets the
workspace parent. `AI_SAFE_GITLEAKS` sets the Gitleaks binary. `AI_SAFE_MAPPING_PASSPHRASE` sets the
passphrase for encrypted values. `AI_SAFE_DEBUG=1` shows tracebacks.

---

## Sanitization process

1. **Scan.** Gitleaks and the built-in engine run over the working tree, index, history and commit
   messages. Every finding is classified and fingerprinted with an HMAC keyed by a per-repository salt that
   is stored outside the workspace.
2. **Select files.** Tracked and untracked files are candidates. Ignored files are candidates only with
   `include_ignored_files`.
3. **Classify files.** The following are excluded, with the reason recorded in the manifest:
   - unsafe names (traversal, control characters, backslashes)
   - `.git`
   - files matching the exclusion patterns
   - private key files, detected by content even when the name is innocuous
   - symlinks and special files
   - files over the size limit
   - non-allowlisted binaries, and allowlisted binaries that contain credential-like data
   - non-UTF-8 text
4. **Redact.** The redaction engine is separate from detection:
   - Every finding must have an exact span. A private key with no END line, for example, cannot be bounded,
     so the file is excluded.
   - The detected occurrence is replaced, and the value is *propagated*: replaced wherever else it occurs
     (in the same file for values of 6 or more characters, in all files for 8 or more, including values
     seen only in history), but only on token boundaries. When a known secret sits inside a longer token
     (`base64:<secret><more>=`), the whole token is a secret too: it is registered and replaced as one
     placeholder, and format prefixes such as `base64:`, `$2y$10$` or `Bearer ` stay readable. Low-entropy
     values are replaced only as whole tokens (dots around them and a following `=` count as punctuation,
     so `Registers a Function.` is covered); user names, emails and identifiers are never propagated,
     so `prod_appsvc01` is not rewritten because `appsvc01` is a user name.
   - Overlapping spans are merged.
   - The rewritten text is scanned again. Any residual detection, or any detected value still present,
     excludes the file.
5. **Placeholders.** The name comes from the assignment key: `DB_PASSWORD=…` becomes
   `${AI_SAFE_SECRET_DB_PASSWORD}`. Without a key, it is the category plus a keyed fingerprint suffix
   (`${AI_SAFE_SECRET_PRIVATE_KEY_3FA9C1}`). The same value always gets the same placeholder, across files
   and across runs.

   ```
   Original:  OPENAI_API_KEY=sk-real-secret   DB_PASSWORD=real-password
   Sanitized: OPENAI_API_KEY=${AI_SAFE_SECRET_OPENAI_API_KEY}  DB_PASSWORD=${AI_SAFE_SECRET_DB_PASSWORD}
   ```

   A value used under unrelated keys (the same token as `twilio.auth_token` and `datadog.api_key`) is named
   `${AI_SAFE_SECRET_SHARED_<CATEGORY>_<fp>}`; `AI_SAFE_PLACEHOLDERS.md` lists its keys under "Also used
   as", and the scan reports the reuse (key names and files only). User names next to a credential and
   account identifiers get their own tables in `AI_SAFE_PLACEHOLDERS.md`.

   **Infrastructure.** Internal host names, domains, private IP addresses, buckets and cloud account /
   project IDs get separate, restorable placeholders. Only the host part is replaced; scheme, port, path
   and a provider suffix stay:

   ```
   'hostname' => 'db-prod-01.internal.corp-x.net'   ->  'hostname' => '${AI_SAFE_HOST_9B41D0}'
   'hostname' => 'pg-main.rds.amazonaws.com'        ->  'hostname' => '${AI_SAFE_HOST_18F0A3}.rds.amazonaws.com'
   'cluster_url' => 'https://k8s.corp-x.net:6443'   ->  'cluster_url' => 'https://${AI_SAFE_HOST_CLUSTER_URL}:6443'
   $host = '192.168.50.100';                        ->  $host = '${AI_SAFE_IP_A07B2E}';
   'user'@'10.0.0.%'                                ->  'user'@'${AI_SAFE_NET_6F3A90}.%'
   'host' => 'smtp.sendgrid.net'                    ->  unchanged (public service)
   ```

   Hosts are detected in string literals, comments and config values only, never in code identifiers.
   A value under a host-like key, a URL, a DSN (`host=`, `Server=`), `-h`, an SQL grant, an internal
   pseudo-TLD (`.internal`, `.corp`, `.local`, ...) or an `org_domains` suffix is replaced; any other FQDN is
   replaced only when its domain is one of those (or an email domain), so dotted config keys like
   `'app.name'` stay. Public services, loopback addresses, reserved names, file names and versions are kept.
   The same host gets the same placeholder everywhere. Integration writes the original host back
   (`restore_on_integrate`); `AI_SAFE_SECRET_*` placeholders are never restored.

6. **Final sweep.** Every written file is re-read, and any file that still contains a known value is
   removed.
7. **Permissions.** Owner bits are kept; setuid, setgid, sticky and group/other write bits are stripped.
   The workspace root is 0700.
8. **Metadata.**
   - `manifest.json`: per-file action, reason, placeholder names, sanitized SHA-256, and a keyed digest of
     the original.
   - `credential-map.json`: placeholder, category, fingerprint, key and files.
   - Both are mode 0600, stored outside the workspace, and contain no values.
   - `infra-map.json`: infrastructure placeholder, kind and the original host name / address (needed to
     restore it on integration; mode 0600, outside the workspace, never credentials).
9. **Snapshot and verify.** A pristine copy is stored in the state directory, then the verifier runs. Only
   a passing workspace is offered to the AI. Besides the detectors, verify checks the *result*: a
   placeholder glued to other token characters (`${…}tail`, `prod_${…}`), a URL whose password is not
   exactly one placeholder, provider token prefixes without any gate, high-entropy literals (warning),
   leftover internal hosts (warning), and whether Gitleaks ran.

---

## Git history handling

- **Scanned:** `gitleaks git --log-opts=--all`, plus the built-in engine over
  `git log --all -p --full-history`. Together these cover HEAD, every branch, every tag, previous commits,
  deleted files and secrets removed from HEAD but still in history. Commit messages are scanned too.
- **Never exposed:** the workspace never contains `.git`, commit objects or packfiles. The verifier rejects
  `.git` directories, gitdir files and bare-repository layouts.
- **Never executed:** every Git call disables hooks, fsmonitor, the pager, external diff tools and textconv
  (`--no-ext-diff --no-textconv`, `core.hooksPath=/dev/null`). A test proves that a malicious textconv
  driver in the repository's own config is not run.
- **Never rewritten:** ai-safe never changes refs, the index or history.
- **Sanitized summary:** `--history-summary` (or `ai-safe history-summary`) writes `AI_SAFE_HISTORY.md`
  containing commit hash, date, a redacted subject and changed paths. It omits diffs, authors and e-mail
  addresses.
- **Rotation:** if a credential was ever committed, `scan` and `start` say so explicitly. **Rotate it.**
  Sanitization protects the AI workspace only and does not undo an exposure that already happened.

---

## Term mapping (experimental)

**Experimental and off by default.** Term mapping replaces confidential names (products, clients, internal
systems) with neutral names in the AI workspace (`Zorblax` → `ProductX`) and writes the originals back on
integration. It hides names from the AI only: your team and your Git repository still see them. It is
best-effort obfuscation, not a security control. It reduces exposure but does not guarantee that a term
never reaches the AI.

Turn it on in `ai-safe.yaml`:

```yaml
sanitization:
  terms:
    enabled: true
```

and list the rules in `ai-safe.terms.yaml` at the repository root:

```yaml
version: 1
terms:
  - term: Zorblax             # case-insensitive by default
    replacement: ProductX     # always written exactly as configured
    except: [zorblax-sdk]     # exact, case-sensitive text this rule leaves alone (package, table, API path)
  - term: Quintor Labs        # multi-word: spaces or tabs between the words, on one line
    replacement: ClientA
  - term: ZBX
    replacement: ProductY
    case_sensitive: true      # only "ZBX", not "zbx" or "Zbx"
```

**Use a one-word replacement for a one-word term.** A replacement with spaces puts spaces into
identifiers and paths (`start` warns).

**Choose a distinctive replacement.** `start` fails if a replacement's text already appears anywhere in the
project, even inside a longer word (`Pro` is in `Product` and `Process`). `ProductX` or `ClientA` work
well. Replacements must not contain each other either (`Pro` and `ProMax`).

**What is mapped.** File contents, file and directory names (so namespaces and PSR-4 folders stay
consistent), internal symlink targets, placeholder names (`ZORBLAX_API_KEY` →
`${AI_SAFE_SECRET_PRODUCT_X_API_KEY}`), `AI_SAFE_PLACEHOLDERS.md` and `AI_SAFE_HISTORY.md`. A match needs a
boundary at both ends: start or end of text, a non-alphanumeric character, a camelCase transition, the end
of an acronym (`ZBXService`) or a letter/digit transition. `ZorblaxService`, `zorblax_api` and `Zorblax2`
match; `zorblaxes` does not. Credential and infrastructure placeholders are never altered. The way back
needs no boundary: see Integration below.

**What stays safe.**

- `ai-safe.terms.yaml` is a mandatory exclusion, even with the feature off: it is never copied.
- Messages never print a term. They name a rule as `rule #N` (1-based), and review and verify show
  workspace paths.
- `start` fails closed when the rules file is missing or invalid, when two rules share a term or a
  replacement, when a replacement contains a term or another rule's replacement, when a replacement
  already appears in the project (contents, paths or symlink targets, even of a symlink that is later
  rejected: integration would turn it into the term), or when two paths would map to one workspace path
  (compared case-insensitively).
- Every mapping is checked on the way back: if turning the replacements back would not give exactly the
  mapped terms (for example when a replacement next to other text forms a second copy of itself), the file
  is left out of the workspace ("term mapping is not reversible here"), and for a file name, directory name
  or symlink target `start` fails naming the rule.
- A file that still contains a term after mapping is removed from the workspace, and `verify` reports a
  leftover term as CRITICAL `term-leftover`.
- Known credential values are checked before mapping too, so a value with a term inside it is still
  caught. `verify` only has fingerprints of the values and cannot recognise a value whose text mapping
  changed; it relies on that check in `start`.

**Integration.** Lines the AI did not touch keep the original text exactly. In lines the AI wrote, every
occurrence of a replacement written exactly as configured (case-sensitive) becomes the term again, also
inside a longer word: `ProductXAPI` becomes `ZorblaxAPI` and `ProductXs` becomes `Zorblaxs`. A new file in a
renamed directory lands in the original directory. Review adds:

| Code | Severity | Meaning |
|---|---|---|
| `term-introduced` | WARNING | The AI wrote a real term itself (in a line or a path). It is integrated as written. |
| `term-case-ambiguous` | WARNING | A restored term used the configured spelling because the file uses several (see Integration below). |
| `term-case-guessed` | WARNING | A restored term used the file's only spelling, which differs from the configured one. Check the casing. |
| `path-collision` | ERROR | Two workspace paths map back to one original path. Apply manually. |
| `unsafe-target` | ERROR | A workspace path maps back to a path that is never written (sensitive, Git metadata, tooling). |

If mapping ever changes a file's line count, its changes are a `conflict` (fail closed); apply them
manually.

**Known limitations.**

*Workspace differs from the original*

- External names (packages, database tables, API paths) change in the workspace unless listed in
  `except`, so code that uses them may behave differently there.
- A file, directory or symlink target whose mapping could not be undone exactly is left out, or `start`
  fails (see above).

*The AI may still see a term*

- Binary, encoded and split text is not mapped. An allowlisted binary that contains a term as plain text
  is excluded; compressed or encoded content (images, archives, base64, `%5A…`) and split strings
  (`'Zor'.'blax'`) are neither mapped nor detected.
- Text you type into the AI session is not protected.
- `case_sensitive: true` misses other casings.
- A multi-word term split across lines is not mapped (warning only).
- Glued forms with no boundary (`MYZORBLAX_KEY`, `ZORBLAXSERVICE`, `zorblaxes`) are neither mapped nor
  detected. Placeholder names are still protected: a name that would contain a term gets a fingerprint
  name instead (`${AI_SAFE_SECRET_API_KEY_0DE7BF}`).
- Unusual control characters (`\x1c`–`\x1f`) or zero-width characters between the words of a multi-word
  term are not mapped and not warned about.
- Text kept by `except` stays visible to the AI. An `except` entry is matched within one path component, so
  an entry that contains `/` protects file contents only, not paths.
- `verify` and `review` report the line number of every term they find, so an AI that can run them could
  test guesses of a term.

*Integration*

- In a modified file, lines the AI writes get the term's spelling used in that file when the file uses
  exactly one (review warns `term-case-guessed` when that differs from the configured term). If it uses
  several, the configured spelling is used and review warns `term-case-ambiguous`. New files get the
  configured spelling. Moved or duplicated lines count as AI-written.
- Only the replacement exactly as configured is turned back: `productx` stays as the AI wrote it, while
  `ProductXs` becomes `Zorblaxs`.
- A line that holds both a term and an infrastructure name may raise a conflict. Apply that change
  manually.
- A new file in a directory that contains only excluded files gets the configured spelling for that
  directory.

*`start` or `verify` may refuse (fail closed)*

- A term that also occurs in ai-safe's own generated text (skills, the generated `.claude/settings.json`,
  for example "Claude" or "Safe", or a term in your home or state directory path) makes `verify` fail.
  Choose a different term.
- Short terms made only of hex characters (for example "Cafe"), especially two-letter ones, can rarely
  make `start` fail with "could not derive safe placeholder names".
- Placeholder-shaped literals that contain a term (`${AI_SAFE_SECRET_ZORBLAX_KEY}`) are removed from the
  workspace. In commit subjects in `AI_SAFE_HISTORY.md` and in merged team settings they are not removed;
  `verify` then fails.

*Output may show a term or pattern*

- Paths the AI writes that contain a real term are shown as written in review output (the term came
  from the AI).
- Verify messages for excluded credential files show the matching exclude pattern from your config.
  Keep terms out of exclude patterns.
- Line numbers in `start` and `verify` messages count `\n` only (review counts lines like Python's
  `str.splitlines`).

---

## Security limitations

- **Detection is pattern-based.** Secrets with no recognizable format or key name will be missed. Examples:
  a random-looking password in a variable called `x`, credentials split across lines or string
  concatenations, base64- or otherwise encoded values, secrets inside binaries, images or archives. Use
  `custom_rules` for organization-specific formats, and treat every scan result as "nothing *detected*",
  not "nothing present".
- **PHP tracing has limits.** ai-safe follows PHP credential-call arguments through variables, include
  files with a static path, constants, properties and, with the `--php` extra, function and method
  parameters (up to 8 hops). It does not follow array elements built at runtime, string concatenation,
  `eval`, magic methods (`__call`), dependency-injection containers or `vendor/` code; those produce a
  scan warning or nothing. When unsure it over-approximates: a method call on an object of unknown class
  matches every method with that name, and a dynamic call (`$fn(...)`) next to a credential-reaching
  function has its literals sanitized. Usernames are redacted only next to a literal password, and never
  when they are common defaults (`root`, `postgres`, …) or host-like, because redaction replaces long
  values in every file. Other languages get pattern and key-name detection only (no tracing).
- **Email addresses** (internal staff, customers) are personal data and are replaced by default
  (`sanitization.sanitize_emails: true`), with placeholders like every credential. Code that validates
  email format therefore sees a placeholder in the workspace. Not replaced: documentation domains
  (`example.com/.org/.net`, `*.example`, `*.test`, `*.invalid`, `*.localhost`), SSH remotes
  (`git@host:repo`), SSH algorithm names (`…@openssh.com`, `…@libssh.org`), asset names (`logo@2x.png`),
  package specifiers (`pkg@1.2.3`, `@scope/pkg`), URL userinfo (`https://user@host/`) and commit-message
  trailers. An email the AI writes itself is a review WARNING (`email-introduced`), not a blocking error.
- **Short values.** Values under 8 characters are only replaced where they were detected, and values under
  6 characters only on the reported lines. This avoids corrupting unrelated text.
- **False positives.** False positives get redacted. This is safe, but it can change program behavior in
  the workspace.
- **Non-UTF-8 text** files and non-allowlisted binaries are excluded rather than redacted.
- **No OS isolation.** Isolation is not enforced by ai-safe itself. An agent running as your user, with
  unrestricted shell access, can read anything you can. Skills, `.claude/settings.json` and the
  agent-environment check are defense in depth only.
- **The environment is not sanitized.** Your shell environment (for example `AWS_*` variables) is visible
  to an agent you start yourself. `ai-safe open` and `start --launch` pass only
  `security.launch_env_allowlist` (plus `AI_SAFE_AGENT=1`).
- **Merge commits.** Diffs of merge commits are not inspected by the built-in history scan. That is the
  `git log -p` default; Gitleaks behaves the same way.
- **Secure deletion is best effort.** Overwriting files does not guarantee erasure on SSDs, copy-on-write
  filesystems or snapshots.
- **Integration is conservative.**
  - Hunks that would require writing a real credential into an AI-modified line are rejected as conflicts.
    Apply those changes by hand.
  - Binary and mode-only changes are not integrated automatically.
  - The dependency warning of `integrate --only/--select` is a best-effort text match (PHP
    `require`/`include`/`use`, JS/TS `import`/`require`), not a build: check that the selected files work
    without the ones you left in the workspace.
- **Term mapping is obfuscation, not a control.** It is experimental, off by default, and has its own
  [known limitations](#term-mapping-experimental).
- **The mapping stores fingerprints, not values,** unless you enable `store_secret_values`. Restoring
  credentials into code is intentionally not offered. Keep credentials in environment variables or a secret
  manager.

---

## Security check (Intact Check)

Last check: 2026-12-28. It combined automated scans with a review of the riskiest code (installer,
configuration, Git and Gitleaks calls, launching). It was not an external penetration test.

| Checked | Result |
|---|---|
| Installed Python packages (pip-audit) | No known vulnerabilities |
| ai-safe's own code (Bandit) | No medium or high findings |
| Secrets in this repository and its whole Git history (Gitleaks) | 4 matches, all made-up example or test values |
| Gitleaks downloads (Linux and macOS, x64 and arm64) | Match the SHA-256 checksums pinned in `install.sh` |
| Gitleaks 8.30.1 binary | Built with a Go version that has known vulnerabilities, mostly in network, TLS and SSH code. ai-safe uses it only for local scans. |

The review found these problems, which are fixed and covered by tests:

- A repository could name its own program in `ai-safe.yaml` (`scanner.gitleaks_path`) or in `.git/config`,
  and a scan ran it.
- One long line, such as a chain of a few dozen concatenated strings in PHP, could stall a scan.
- `start` left an unverified workspace behind when the verification itself crashed.
- The installer could load a Python file from the current directory or write through a symlink planted in
  the project. Package versions and the Gitleaks checksum were not pinned.

**Still your responsibility:** read `ai-safe.yaml` before you use ai-safe on a repository from someone else
(it can switch detection off), and isolate the agent with a container or a separate user. Details are in
[SECURITY.md](SECURITY.md), threats T44 to T46.

---

## Recovery and cleanup

```bash
ai-safe sessions                  # list sessions (id, status, repo, workspace)
ai-safe cleanup                   # current repo/workspace's latest session (asks for confirmation)
ai-safe cleanup --session <id>    # a specific session
ai-safe cleanup --all --yes       # everything
```

Cleanup only deletes directories it can prove belong to ai-safe: the `ai-safe-ws-` prefix, a matching
marker, and a location outside the repository. Files in the state directory are overwritten before
deletion.

- **Verification failed during `start`:** the workspace was already deleted. "Why it failed" names each
  cause; for a leftover value (`known-secret`) it also says where the scan found that value (file and line,
  or the commit in Git history). Fix the cause, then run `ai-safe start` again. Typical fixes are adding an
  exclusion, removing a key file, or adding a `custom_rule`. A report without secret values stays in
  `~/.local/state/ai-safe/failures/` (the newest 10; `ai-safe cleanup --all` deletes them).
- **"is an ai-safe install that Git tracks":** `.ai-safe/` was committed. Add it to `.gitignore`, run the
  `git rm -r --cached` command from the warning (the files stay on disk) and commit. ai-safe never changes
  your repository itself.
- **Integration refused because the original changed** (`original-changed`, for example after an earlier
  integration): integrate the other changes, run `ai-safe resync`, and let the AI redo the rest, or apply the redacted
  patch record by hand. It is at `~/.local/state/ai-safe/sessions/<id>/patches/`, with credential lines
  masked.
- **Mistakes after integration:** nothing is committed. Use `git diff` and `git checkout -- <file>` to
  undo.
- **Encrypted values** (only with `store_secret_values`): they are readable by the developer through the
  Python API (`CredentialMap.load_secret_values(state_dir, passphrase)`). ai-safe never writes them into a
  workspace.

---

## Example workflow

```bash
# 0. Try it on a synthetic demo repository (all credentials are fake and generated locally)
python examples/make_demo_repo.py /tmp/ai-safe-demo && cd /tmp/ai-safe-demo

# 1. Scan: shows 8 unique secrets, including a token that survives only in history (rotate it!)
ai-safe scan

# 2. Create and verify the AI workspace
ai-safe start
#   Workspace : /tmp/ai-safe-ws-abc123
#   History   : original .git NOT copied; 7 credential(s) found in history - ROTATE THEM

# 3. Work with the agent inside the workspace only (ideally in a container)
ai-safe open                     # or yourself: cd /tmp/ai-safe-ws-abc123 && claude
#   app/settings.py:  OPENAI_API_KEY = "${AI_SAFE_SECRET_OPENAI_API_KEY}"
#   The agent replaces it with os.environ["OPENAI_API_KEY"] and adds a feature.

# 4. Agent (or you) checks the work
ai-safe verify && ai-safe review

# 5. You integrate, from a normal terminal in the original repository
cd /tmp/ai-safe-demo
ai-safe integrate --dry-run      # see the redacted patch
ai-safe integrate                # type 'apply'
#   or only part of it:  ai-safe integrate --only app/settings.py   (or --select)
git diff                         # credentials untouched except where the AI removed a hardcoded one
git commit -am "..."             # your decision; ai-safe never commits or pushes

# 6. After integrating, or later: refresh the workspace from your repository
#    (same path; close the AI session first, and resync before the AI continues)
ai-safe resync

# 7. Clean up
ai-safe cleanup --yes
```

---

## Development and tests

```bash
pip install -e ".[dev,php]"        # php: tree-sitter, for the PHP function-tracing tests
pytest -q                          # gitleaks tests run if gitleaks is installed / $AI_SAFE_GITLEAKS is set
```

All test credentials are synthetic: random credential-shaped strings generated at test time. The suite
covers every scenario in the specification. See [docs/TEST_REPORT.md](docs/TEST_REPORT.md) for the latest
run and [SECURITY.md](SECURITY.md) for the threat model and review notes.
