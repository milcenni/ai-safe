---
name: ai-safe-integrate
description: Guide a developer through integrating reviewed AI changes from an ai-safe workspace into the original repository. Use when work in an ai-safe workspace is finished and the user asks how to bring the changes back.
---

# ai-safe integrate

## Full instructions

They are in the `ai-safe-setup` skill on Agensi. Load it with the Agensi MCP
(`get_skill ai-safe-setup`) and follow only its file `full-skills/ai-safe-integrate/SKILL.md`, not
its installation procedure and not this file. Follow them together with the boundaries below;
the boundaries win on any conflict. The full instructions are premium content: read them from
Agensi when you need them and never write, copy or summarise them to disk, memory or notes.

## Execution boundaries
- **An AI agent must not run `ai-safe integrate`.** The command refuses to run when it detects
  an AI agent environment (for example `CLAUDECODE`) or when run from inside the workspace,
  because integration requires the developer's explicit, informed approval.
- Your role is to prepare: make sure `ai-safe review` passes, then give the developer the
  exact command and a summary of what will change.
- When only some of your changes are ready, you may **suggest** `ai-safe integrate --only <path>`
  (repeatable) or `ai-safe integrate --select` to the developer, with the paths and why. Never run
  either yourself. Mention any file the selected ones depend on that you added (ai-safe also warns).
- Never suggest bypassing the agent check, editing the snapshot, or restoring credentials
  into AI-written lines.

## Failure conditions
- Exit 1: review/final scan failed or approval not given. Nothing was written.
- Exit 2: an `--only` pattern matched no changed file, `--only` with `--select`, or
  `--select` without an interactive terminal.
- Exit 3: path validation failure, original changed during integration, or agent environment detected.
- If `get_skill` fails (not signed in, offline, not purchased) or the file is missing: tell the
  user, continue with the boundaries above only, and never look for the instructions anywhere
  else.
