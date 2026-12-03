---
name: ai-safe-guide
description: Explain and tune ai-safe's configuration (ai-safe.yaml - scanner, sanitization, false positives, custom rules, workspace, integration, security) and set up isolation for the AI session (Docker through ai-safe open, devcontainers, a separate user, hardening). Use when the user asks how to configure ai-safe, fix a false positive or a missed secret, or isolate or sandbox the AI agent.
---

# ai-safe guide

## Purpose
Help the developer configure ai-safe for their project and isolate the AI session, with
concrete, validated snippets. Two guides belong to this skill:

- `full-skills/ai-safe-guide/config.md`: `ai-safe.yaml` - where it lives, settings ai-safe
  refuses, ready-made profiles, "I want to / I see" recipes, and how to check a change.
- `full-skills/ai-safe-guide/isolation.md`: isolation levels, Docker through `ai-safe open`,
  a hardened manual container, devcontainers, a separate user or a VM, and a checklist.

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

## Expected inputs
- A question about configuring ai-safe or isolating the AI session.
- Optionally the project's current `ai-safe.yaml` (it holds no secrets) and the `ai-safe scan`
  summary the user ran (rule ids, files, categories; never values).

## Procedure
1. Pick the guide: configuration questions use `config.md`, isolation questions use
   `isolation.md`, and some need both. Load the file through the Agensi MCP and use the section
   that matches the question.
2. Check where you are: a directory with `.ai-safe-workspace.json` is a workspace, anything else
   is the original repository or a plain project.
3. Answer with the smallest change that does the job, as a YAML or shell snippet, and say what
   it trades off. Name the setting; do not paste whole sections of the guide.
4. With the user's consent, apply the change in the original repository. Inside a workspace,
   hand the snippet to the user instead (see the boundaries).
5. Tell the user how to check it: `ai-safe scan` in their own terminal for detection changes,
   then `ai-safe start` (new workspace) or `ai-safe resync` (existing workspace). For isolation,
   go through the checklist at the end of `isolation.md` with them.

## Outputs
- An explanation, a ready-to-use snippet, its trade-off, and the commands that check it.
- No secret values and no guide text written to disk.

## Failure conditions
- If `get_skill` fails (not signed in, offline, not purchased) or a guide file is missing:
  tell the user, answer only within the boundaries above and from `ai-safe --help` or the
  template `ai-safe init` writes, and never look for the guides anywhere else.
- A command exits with code 2 after a change: the message names the offending key. Fix that
  key; never remove a safety setting to make it pass.
- The user asks for a setting ai-safe refuses (for example `include_git_history: true` or
  `require_approval: false`): explain that it is rejected by design and offer the safe
  alternative from `config.md`.
