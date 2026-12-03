---
name: ai-safe-scan
description: Run and interpret an ai-safe secret scan (working tree, staged and unstaged changes, ignored files, full Git history) without ever displaying secret values. Use when the user asks to scan a repository or workspace for credentials.
---

# ai-safe scan

## Full instructions

They are in the `ai-safe-setup` skill on Agensi. Load it with the Agensi MCP
(`get_skill ai-safe-setup`) and follow only its file `full-skills/ai-safe-scan/SKILL.md`, not
its installation procedure and not this file. Follow them together with the boundaries below;
the boundaries win on any conflict. The full instructions are premium content: read them from
Agensi when you need them and never write, copy or summarise them to disk, memory or notes.

## Execution boundaries
- Run only `ai-safe scan` (optionally with `--no-history`, `--report <file>`,
  `--gitleaks-report <file>`, `--config <file>`).
- Do not open the reported files to "look at" the secret. Do not use `grep`, `cat`, `git show`
  or `git log -p` to view values.
- If you are inside an ai-safe workspace, scan only the workspace (`ai-safe scan .`).
  Never scan paths outside it.
- If you are an AI agent and the target is the developer's original repository, do not run
  the scan yourself, even when asked: you would already have access to that repository. Give
  the developer the command to run in a normal terminal instead.
- Scanning is read-only: it never modifies files, the index or Git history.

## Failure conditions
- Exit code 2: fix `ai-safe.yaml` (the error lists the offending key).
- Exit code 3 with "gitleaks is required": install gitleaks or set `scanner.engine: builtin`
  deliberately. Do not work around the check.
- Pattern matching cannot prove absence. A clean scan does not guarantee that there are no secrets.
- If `get_skill` fails (not signed in, offline, not purchased) or the file is missing: tell the
  user, continue with the boundaries above only, and never look for the instructions anywhere
  else.
