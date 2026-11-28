# Term mapping (experimental): design

## Intent

Some projects contain confidential names (products, clients, internal systems) that must not reach the AI
model provider. Term mapping replaces them in the workspace (`CRM` → `ProductX`) and writes the originals
back on integration. It hides names from the AI only. The team and the private Git repository may see them.

**Experimental.** Off by default. It reduces exposure but does not guarantee that a term never reaches the AI.

## Goals

- User-defined rules `term → replacement`, each with its own `case_sensitive` flag (default `false`).
- Replace terms in file contents **and** in file and directory names, so PHP namespaces and PSR-4 folders stay consistent.
- Integration restores the originals exactly on lines the AI did not touch.
- The existing credential and infrastructure sanitization keeps working unchanged.

## Non-goals

- Case-preserving replacement (`crm` → `productx`). The replacement is always written as configured.
- Binary files, encoded text (base64, `%43RM`) and split strings (`'C'.'RM'`).
- Protecting text the user types into the AI chat.

## Anti-goals (a failure even if it "works")

- The rule list appears anywhere in the workspace, or in any output the AI can read (review and verify messages).
- Integration writes a replacement into the original repository where the original had the real term.
- A credential placeholder is altered, or credential redaction becomes weaker.

## Decisions

| Topic | Decision |
|---|---|
| Enable flag | `sanitization.terms.enabled: false` in `ai-safe.yaml` |
| Rules file | `ai-safe.terms.yaml` at the repo root, committed, in `MANDATORY_EXCLUDES` (never copied) |
| Rule fields | `term`, `replacement`, `case_sensitive` (default false), `except` (list of literal strings to keep) |
| Matching | "Cara 3": a match needs a boundary at both ends. Boundaries are: start or end of text, a non-alphanumeric character, a lower→Upper camel transition, an acronym end (`CRMService`), or a letter↔digit transition. Multi-word terms match `[ \t]+` between words, within one line only. |
| Order | credentials → infrastructure → terms. Terms never touch `${AI_SAFE_...}` or infra pseudonyms. |
| Placeholder names | Term mapping is applied to the key **while** the name is built (`CRM_API_KEY` → `AI_SAFE_SECRET_PRODUCT_X_API_KEY`). |
| Paths | Each path component is mapped. Directory and file renames are recorded in session state. |
| Integration alignment | The snapshot is aligned against the *forward-mapped original*, not against a reverse-mapped snapshot. Unchanged lines come from the original. AI-written lines are reverse-mapped: to the file's only spelling of the term, else to the configured term (limitation 2). |
| Fail closed | `start` fails on: a missing or invalid rules file while enabled, duplicate terms or replacements, a replacement that contains a term, a replacement already present in the project, or a path collision. A file that still contains a term after mapping is excluded. |
| Messages | Messages never print a term. They name the rule as `rule #N` (the replacement is not printed either). |
| State | `term-map.json` in the session state directory (rules, path map). It is restored by `resync`. |

## Approaches considered

1. **Reverse-map the snapshot before alignment (like infra).** Simple, but not invertible when `case_sensitive: false`. Unchanged lines then look changed and are treated as credential lines, which causes false conflicts. Rejected.
2. **Forward-map the original before alignment (chosen).** Exact, because forward mapping is deterministic and never changes the line count.
3. **Record every occurrence's original casing.** Exact as well, but heavier, and breaks once the AI edits the line. Not needed with approach 2.

Paths: rename them as well (chosen). Keeping the names leaks the term and breaks PSR-4 once namespaces are mapped.

## Known limitations (for the experimental note)

Kept identical to README "Term mapping (experimental)". Item 2 changed during implementation; items 8-17
were found during implementation.

1. Binary, encoded and split text is not mapped. An allowlisted binary that contains a term as plain text
   is excluded; compressed or encoded content (images, archives, base64, `%5A…`) and split strings
   (`'Zor'.'blax'`) are neither mapped nor detected.
2. In a modified file, lines the AI writes get the term's spelling used in that file when the file uses
   exactly one. If it uses several, the configured spelling is used and review warns
   `term-case-ambiguous`. New files get the configured spelling. Moved or duplicated lines count as
   AI-written.
3. Text you type into the AI session is not protected.
4. `case_sensitive: true` misses other casings.
5. A multi-word term split across lines is not mapped (warning only).
6. A line that holds both a term and an infrastructure name may raise a conflict. Apply that change
   manually.
7. External names (packages, database tables, API paths) change in the workspace unless listed in
   `except`.
8. Glued forms with no boundary (`MYZORBLAX_KEY`, `ZORBLAXSERVICE`, `zorblaxes`) are neither mapped nor
   detected. Placeholder names are still protected: a name that would contain a term gets a fingerprint
   name instead (`${AI_SAFE_SECRET_API_KEY_0DE7BF}`).
9. Integration turns a replacement back only when it is written exactly as configured: `productx` or an
   inflected `ProductXs` stays as the AI wrote it.
10. Unusual control characters (`\x1c`–`\x1f`) or zero-width characters between the words of a multi-word
    term are not mapped and not warned about. Line numbers in messages count `\n` only.
11. A term that also occurs in ai-safe's own generated text (skills, the generated `.claude/settings.json`,
    for example "Claude" or "Safe", or a term in your home or state directory path) makes `verify` fail
    (fail closed). Choose a different term.
12. Short terms made only of hex letters (for example "Cafe") can, very rarely, make `start` fail with
    "could not derive safe placeholder names".
13. `start` fails if a replacement already appears in the project, including inside an internal symlink
    target, even for a symlink that would later be rejected.
14. Placeholder-shaped literals that contain a term (`${AI_SAFE_SECRET_ZORBLAX_KEY}`) are removed from the
    workspace. This check does not cover commit subjects in `AI_SAFE_HISTORY.md` or merged team settings.
15. Paths the AI writes that contain a real term are shown as written in review output (the term came
    from the AI).
16. A new file in a directory that contains only excluded files gets the configured spelling for that
    directory.
17. Verify messages for excluded credential files show the matching exclude pattern from your config.
    Keep terms out of exclude patterns.

## Left to the builder

Internal helper names, message wording, and the exact regex construction, within the plan's interfaces.
