<!-- ai-safe-project:begin -->
## ai-safe

This repository is protected by ai-safe, which keeps real credentials and Git history away from
AI coding agents.

- Do implementation work only in an ai-safe workspace, never in this repository. The user runs
  `ai-safe start` and then `ai-safe open` in their own terminal, inside this repository, and the
  AI session runs in the workspace path that `ai-safe start` prints. Never run `ai-safe start`,
  `open`, `sanitize`, `scan`, `integrate`, `resync` or `cleanup` yourself; give the user the
  command.
- If the current directory contains `.ai-safe-workspace.json`, you are already in the
  workspace: work there, within the `ai-safe` skill.
- Load ai-safe guidance with the Agensi MCP: `get_skill ai-safe-setup`, then follow only its
  file `skills/<name>/SKILL.md` for the task, for example `skills/ai-safe/SKILL.md`.
  The names are `ai-safe`, `ai-safe-scan`, `ai-safe-sanitize`, `ai-safe-review`,
  `ai-safe-integrate` and `ai-safe-security-audit`.
- Never read `.env*` files, private keys, `~/.local/state/ai-safe/` or credential stores
  (`~/.aws`, `~/.ssh`, `.npmrc`, `.netrc`, ...).

### If a real credential enters your context

1. **Stop** the current action before your next tool call.
2. **Tell the user** what kind of credential it is (API key, token, password, private key, ...)
   and where it came from (file path and line, command output, or pasted text).
3. **Never repeat the value**, not even partially or masked with its first or last characters.
   Do not use it, copy it, store it, log it, or put it into files, commits, PR descriptions,
   memory or notes.
4. **Recommend rotation.** It was sent to the model provider as part of your context, and that
   cannot be undone. Suggest keeping it out of the repository (`.gitignore`, a secret manager,
   or the ai-safe workflow).
5. **Ask how to proceed** and wait for an explicit answer before continuing the task.

Do not treat obviously synthetic test values, placeholders such as `${AI_SAFE_SECRET_...}`, or
documentation examples as exposures.
<!-- ai-safe-project:end -->
