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
| Integration alignment | The snapshot is aligned against the *forward-mapped original*, not against a reverse-mapped snapshot. Unchanged lines come from the original. AI-written lines are reverse-mapped to the configured term. |
| Fail closed | `start` fails on: a missing or invalid rules file while enabled, overlapping or duplicate rules, a replacement already present in the project, or a path collision. A file that still contains a term after mapping is excluded. |
| Messages | Messages never print a term. They name the rule as `rule #N` plus the replacement. |
| State | `term-map.json` in the session state directory (rules, path map). It is restored by `resync`. |

## Approaches considered

1. **Reverse-map the snapshot before alignment (like infra).** Simple, but not invertible when `case_sensitive: false`. Unchanged lines then look changed and are treated as credential lines, which causes false conflicts. Rejected.
2. **Forward-map the original before alignment (chosen).** Exact, because forward mapping is deterministic and never changes the line count.
3. **Record every occurrence's original casing.** Exact as well, but heavier, and breaks once the AI edits the line. Not needed with approach 2.

Paths: rename them as well (chosen). Keeping the names leaks the term and breaks PSR-4 once namespaces are mapped.

## Known limitations (for the experimental note)

1. Binary, encoded and split text is not mapped and not detected.
2. Lines the AI writes are restored with the configured spelling (`CRM`), even where the project uses `Crm`.
3. Text the user types into the AI session is not protected.
4. `case_sensitive: true` misses other casings.
5. A multi-word term split across lines is not mapped (warning only).
6. A line that holds both a term and an infrastructure name may raise a conflict. Apply that change manually.
7. External names (packages, DB tables, API paths) change in the workspace unless listed in `except`.

## Left to the builder

Internal helper names, message wording, and the exact regex construction, within the plan's interfaces.
