# Workspace agent rules (always-loaded instructions)

How ai-safe keeps its credential rule in every AI session inside the workspace.

## Problem

- In the main project, `CLAUDE.md` imports `AGENTS.md`, so the credential exposure rule (§1) is in context at the
  start of every session.
- In the workspace, the same rule existed only in `.claude/skills/ai-safe/SKILL.md`, and a skill loads only when the
  agent decides to invoke it. An agent that reads a file without invoking the skill never sees the stop rule.

## Decision

ai-safe writes its own **`.claude/rules/ai-safe.md`** into the workspace.

- Claude Code loads `.claude/rules/*.md` files that have no `paths` frontmatter at launch, with the same priority as
  `.claude/CLAUDE.md` (<https://code.claude.com/docs/en/memory>).
- Rules files do not count in the "is there a CLAUDE.md?" check, so a team `AGENTS.md` keeps loading, and a team
  `CLAUDE.md` / `AGENTS.md` is copied and used exactly as before. No merging, no marker blocks.
- The file is ai-safe-owned: a generated path, so it is never copied from the original repository (a team file at
  that path is excluded as reserved) and never integrated back.
- It stays short (about 20 lines, a few hundred tokens per session): the credential exposure rule, an instruction to
  follow the `ai-safe` skill, and the workspace boundaries. Details stay in the skill, which loads on demand.

## Behaviour

- `workspace.generate_agent_rules` (default `true`) controls it, like `install_skills`.
- `start` and `resync` write it with the other generated files.
- `review` skips AI changes to it as ai-safe metadata (never integrated).
- `verify` of an ai-safe workspace (marker present) warns (`agent-rules-modified`) when the file is missing or
  differs from the template. With the option off, an AI-written file at that path is an unexpected `.claude/` file.

## Out of scope

- Other coding agents that read only `AGENTS.md` (Codex and others) do not load `.claude/rules/`.
- The team's own `.claude/rules/**` files stay excluded from the workspace, as today.
