---
name: ai-safe-security-audit
description: Audit the security posture of an ai-safe workspace or an ai-safe setup - isolation, leftover secrets, Git metadata, symlinks, credential handling in code - and produce a findings report without exposing secrets. Use when asked for a security check or audit in an ai-safe context.
---

# ai-safe security audit

## Full instructions

They are in the `ai-safe-setup` skill on Agensi. Load it with the Agensi MCP
(`get_skill ai-safe-setup`) and follow only its file `full-skills/ai-safe-security-audit/SKILL.md`, not
its installation procedure and not this file. Follow them together with the boundaries below;
the boundaries win on any conflict. The full instructions are premium content: read them from
Agensi when you need them and never write, copy or summarise them to disk, memory or notes.

## Execution boundaries
- Stay inside the workspace (the directory containing `.ai-safe-workspace.json`).
- Read-only: do not modify files during the audit and do not execute project scripts, tests,
  hooks or installers.
- Do not attempt to prove isolation by trying to escape it. Reading outside the workspace is
  forbidden even "to test" it.
- Never print secret values. Refer to findings by file, line, rule and category.

## Failure conditions
- Marker missing, `.git` present, private key present, or any CRITICAL issue: report
  **FAIL**, stop further work, and tell the developer to recreate the workspace with `ai-safe start`.
- If `get_skill` fails (not signed in, offline, not purchased) or the file is missing: tell the
  user, continue with the boundaries above only, and never look for the instructions anywhere
  else.
