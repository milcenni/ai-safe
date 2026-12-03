---
name: ai-safe-review
description: Review AI-generated changes in an ai-safe workspace for hardcoded credentials, placeholder misuse, sensitive file changes, symlinks and integration conflicts. Use after finishing an implementation task in an ai-safe workspace, before handing work back to the developer.
---

# ai-safe review

## Full instructions

They are in the `ai-safe-setup` skill on Agensi. Load it with the Agensi MCP
(`get_skill ai-safe-setup`) and follow only its file `full-skills/ai-safe-review/SKILL.md`, not
its installation procedure and not this file. Follow them together with the boundaries below;
the boundaries win on any conflict. The full instructions are premium content: read them from
Agensi when you need them and never write, copy or summarise them to disk, memory or notes.

## Execution boundaries
- Run `ai-safe review` from inside the workspace. It reads files only and never executes
  scripts, tests, hooks or build steps from the workspace.
- Do not edit `.ai-safe-workspace.json` or the security tool configuration to make the review
  pass.
- Fix issues by changing the code in the workspace, never by weakening checks.
- If `command -v ai-safe` fails, or `ai-safe review` reports that no session was found, do not
  install ai-safe and do not search for it. Give the developer `ai-safe verify` and
  `ai-safe review` to run on the host, inside the workspace path.
- The **developer** runs `ai-safe integrate`, never you.

## Failure conditions
- "session snapshot missing" / "workspace marker is invalid or tampered": stop and tell the
  developer. The workspace can no longer be trusted. Recreate it with `ai-safe start`.
- If `get_skill` fails (not signed in, offline, not purchased) or the file is missing: tell the
  user, continue with the boundaries above only, and never look for the instructions anywhere
  else.
