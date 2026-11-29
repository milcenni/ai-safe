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
| Matching | "Cara 3": a match needs a boundary at both ends. Boundaries are: start or end of text, a non-alphanumeric character, a lower→Upper camel transition, an acronym end (`CRMService`), or a letter↔digit transition. Multi-word terms match `[ \t]+` between words, within one line only. The reverse (replacement → term) is a case-sensitive plain substring, longest replacement first, so it undoes every forward match whatever the boundary was (`ZorblaxAPI` → `ProductXAPI` → `ZorblaxAPI`). |
| Order | credentials → infrastructure → terms. Terms never touch `${AI_SAFE_...}` or infra pseudonyms. |
| Placeholder names | Term mapping is applied to the key **while** the name is built (`CRM_API_KEY` → `AI_SAFE_SECRET_PRODUCT_X_API_KEY`). |
| Paths | Each path component is mapped. Directory and file renames are recorded in session state. |
| Integration alignment | The snapshot is aligned against the *forward-mapped original*, not against a reverse-mapped snapshot. Unchanged lines come from the original. AI-written lines are reverse-mapped: to the file's only spelling of the term, else to the configured term (see Known limitations, Integration). |
| Fail closed | `start` fails on: a missing or invalid rules file while enabled, duplicate terms or replacements, a replacement that contains a term or another rule's replacement, a replacement already present in the project (plain substring), a path component or symlink target whose mapping the reverse would not undo exactly, or a path collision. A file that still contains a term after mapping, or whose mapping the reverse would not undo exactly, is excluded. |
| Messages | Messages never print a term. They name the rule as `rule #N` (the replacement is not printed either). |
| State | `term-map.json` in the session state directory (rules, path map). It is restored by `resync`. |

## Approaches considered

1. **Reverse-map the snapshot before alignment (like infra).** Simple, but not invertible when `case_sensitive: false`. Unchanged lines then look changed and are treated as credential lines, which causes false conflicts. Rejected.
2. **Forward-map the original before alignment (chosen).** Exact, because forward mapping is deterministic and never changes the line count.
3. **Record every occurrence's original casing.** Exact as well, but heavier, and breaks once the AI edits the line. Not needed with approach 2.

Paths: rename them as well (chosen). Keeping the names leaks the term and breaks PSR-4 once namespaces are mapped.

## Known limitations (for the experimental note)

Kept identical to README "Term mapping (experimental)" (grouped by consequence; reverse mapping
changed to a plain substring in the final review).

*Workspace differs from the original*

- External names (packages, database tables, API paths) change in the workspace unless listed in
  `except`, so code that uses them may behave differently there.
- A file, directory or symlink target whose mapping could not be undone exactly is left out, or `start`
  fails (see above).

*The AI may still see a term*

- Binary, encoded and split text is not mapped. An allowlisted binary that contains a term as plain text
  is excluded; compressed or encoded content (images, archives, base64, `%5A…`) and split strings
  (`'Zor'.'blax'`) are neither mapped nor detected.
- Text you type into the AI session is not protected.
- `case_sensitive: true` misses other casings.
- A multi-word term split across lines is not mapped (warning only).
- Glued forms with no boundary (`MYZORBLAX_KEY`, `ZORBLAXSERVICE`, `zorblaxes`) are neither mapped nor
  detected. Placeholder names are still protected: a name that would contain a term gets a fingerprint
  name instead (`${AI_SAFE_SECRET_API_KEY_0DE7BF}`).
- Unusual control characters (`\x1c`–`\x1f`) or zero-width characters between the words of a multi-word
  term are not mapped and not warned about.
- Text kept by `except` stays visible to the AI. An `except` entry is matched within one path component, so
  an entry that contains `/` protects file contents only, not paths.
- `verify` and `review` report the line number of every term they find, so an AI that can run them could
  test guesses of a term.

*Integration*

- In a modified file, lines the AI writes get the term's spelling used in that file when the file uses
  exactly one (review warns `term-case-guessed` when that differs from the configured term). If it uses
  several, the configured spelling is used and review warns `term-case-ambiguous`. New files get the
  configured spelling. Moved or duplicated lines count as AI-written.
- Only the replacement exactly as configured is turned back: `productx` stays as the AI wrote it, while
  `ProductXs` becomes `Zorblaxs`.
- A line that holds both a term and an infrastructure name may raise a conflict. Apply that change
  manually.
- A new file in a directory that contains only excluded files gets the configured spelling for that
  directory.

*`start` or `verify` may refuse (fail closed)*

- A term that also occurs in ai-safe's own generated text (skills, the generated `.claude/settings.json`,
  for example "Claude" or "Safe", or a term in your home or state directory path) makes `verify` fail.
  Choose a different term.
- Short terms made only of hex characters (for example "Cafe"), especially two-letter ones, can rarely
  make `start` fail with "could not derive safe placeholder names".
- Placeholder-shaped literals that contain a term (`${AI_SAFE_SECRET_ZORBLAX_KEY}`) are removed from the
  workspace. In commit subjects in `AI_SAFE_HISTORY.md` and in merged team settings they are not removed;
  `verify` then fails.

*Output may show a term or pattern*

- Paths the AI writes that contain a real term are shown as written in review output (the term came
  from the AI).
- Verify messages for excluded credential files show the matching exclude pattern from your config.
  Keep terms out of exclude patterns.
- Line numbers in `start` and `verify` messages count `\n` only (review counts lines like Python's
  `str.splitlines`).

## Left to the builder

Internal helper names, message wording, and the exact regex construction, within the plan's interfaces.
