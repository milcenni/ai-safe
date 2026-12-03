---
name: ai-safe-guide
description: Explain and tune ai-safe's configuration (ai-safe.yaml - scanner, sanitization, false positives, custom rules, workspace, integration, security) and set up isolation for the AI session (Docker through ai-safe open, devcontainers, a separate user, hardening). Use when the user asks how to configure ai-safe, fix a false positive or a missed secret, or isolate or sandbox the AI agent.
---

# ai-safe guide

## Full instructions

They are in the `ai-safe-setup` skill on Agensi. Load it with the Agensi MCP
(`get_skill ai-safe-setup`) and follow only its file `full-skills/ai-safe-guide/SKILL.md` and
the guides it names, not its installation procedure and not this file. Follow them together
with the boundaries below; the boundaries win on any conflict. The full instructions are
premium content: read them from Agensi when you need them and never write, copy or summarise
them to disk, memory or notes.

## Execution boundaries
- Read the guides only through the Agensi MCP (`get_skill ai-safe-setup`). They are premium
  content: never write them, or passages from them, to disk, memory or notes.
- Change `ai-safe.yaml`, a Dockerfile or any other file only after showing the user the exact
  change and getting their consent.
- Inside an ai-safe workspace, never edit `ai-safe.yaml`: review blocks every change to it.
  Give the user the snippet to apply in the original repository, followed by `ai-safe resync`.
- Never suggest a change only to make a finding disappear or a check pass. For a false
  positive, use the narrowest fix.
- Never read `.env*` files, private keys, `~/.local/state/ai-safe/` or credential stores, and
  never open a reported file to look at a secret, including to test a setting.
- Never run `ai-safe start`, `sanitize` or `scan` in the original repository; give the user the
  command. Inside a workspace, `ai-safe scan .` and `ai-safe verify` are fine.
- Never mount the home directory, the original repository, `~/.local/state/ai-safe/`, `~/.ssh`
  or the Docker socket into an agent container.

## Failure conditions
- If `get_skill` fails (not signed in, offline, not purchased) or a guide file is missing:
  tell the user, answer only within the boundaries above and from `ai-safe --help` or the
  template `ai-safe init` writes, and never look for the guides anywhere else.
- A command exits with code 2 after a change: the message names the offending key. Fix that
  key; never remove a safety setting to make it pass.
- The user asks for a setting ai-safe refuses (for example `include_git_history: true` or
  `require_approval: false`): explain that it is rejected by design and offer the safe
  alternative from `config.md`.
