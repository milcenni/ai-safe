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

## AGENTS.md for other coding agents

Codex, Cursor, Copilot and others read `AGENTS.md`, not `.claude/rules/`. The workspace's root `AGENTS.md` gets
the same rules as a marked block on top (`<!-- ai-safe:begin ... -->` ... `<!-- ai-safe:end -->`), or is generated
from the block alone when the original has none.

- Review and integrate strip the block from both sides first; only the team part can reach the original.
- Block-only changes are not integrated and are not pending for resync. A generated block-only file never creates
  `AGENTS.md` in the original unless the AI added content to it.
- Broken markers: `agent-block-missing` ERROR for `AGENTS.md` only (fail closed).
- A team `AGENTS.md` that already contains the markers gets no block (warning).
- Stripping is decided by the manifest (`agent_block`), not by the file's content.
- A copy of the markers in any other file (rename, copy, paste) is an `agent-block-copied` ERROR.
- A generated `AGENTS.md` that was integrated since is reviewed as a normal file.
- An editor that rewrites the whole file to CRLF breaks the markers: `agent-block-missing` (apply manually).
- A case variant (`agents.md`) in the original gets no block, and verify does not warn about it.
- With term mapping on, a term that is also a word in the rules template makes the final sweep drop the
  team `AGENTS.md` from the workspace (fail closed), as for the skills and the rules file.
- When the project has no `CLAUDE.md`, Claude Code also reads `AGENTS.md`, so the rules appear twice (a few hundred
  extra tokens).

## Out of scope

- Nested `AGENTS.md` files in subdirectories get no block.
- The team's own `.claude/rules/**` files stay excluded from the workspace, as today.
