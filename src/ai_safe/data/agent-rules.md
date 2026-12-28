# ai-safe workspace rules

This directory is an ai-safe sanitized workspace (it contains `.ai-safe-workspace.json`). Before any task,
follow the ai-safe skill in `.claude/skills/ai-safe/SKILL.md`.

## If a real credential enters your context

1. Stop before your next tool call.
2. Tell the user what kind of credential it is and where it came from (file and line, or command output).
3. Never repeat the value, not even partially or masked. Do not use, copy, store or log it.
4. Recommend rotation: it was sent to the model provider and that cannot be undone.
5. Wait for the user's explicit decision before continuing.

`${AI_SAFE_...}` placeholders, obvious test values and documentation examples are not exposures.

## Boundaries

- Never read anything outside this workspace, `.env*` files, private keys or credential stores.
- Never guess, request or reconstruct the value behind a placeholder, or a name that was replaced.
- A placeholder may stand for an ordinary word (a class name, a constant) detected by mistake, so code around
  it may not run here. Do not "fix" it or guess the word; if your task needs it, tell the user which
  placeholder and file.
- Never run `ai-safe integrate`, `ai-safe resync`, `ai-safe open` or `ai-safe cleanup`; give the user the
  command instead.
