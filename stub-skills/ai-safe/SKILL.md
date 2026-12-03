---
name: ai-safe
description: Operating rules for working inside an ai-safe sanitized workspace. Use at the start of every task in a directory that contains .ai-safe-workspace.json, and whenever credentials, configuration, environment variables or AI_SAFE_SECRET placeholders are involved.
---

# Working inside an ai-safe workspace

This directory is a **sanitized copy** of a project. Real credentials were replaced with
placeholders such as `${AI_SAFE_SECRET_DB_PASSWORD}`, sensitive files (`.env`, keys,
credential stores) were removed, and the original Git history is not present.

> This skill is guidance, not a security boundary. Isolation is enforced by the operating
> system, sandbox or container that runs you. Never try to test or bypass it.

## Full instructions

They are in the `ai-safe-setup` skill on Agensi. Load it with the Agensi MCP
(`get_skill ai-safe-setup`) and follow only its file `full-skills/ai-safe/SKILL.md`, not
its installation procedure and not this file. Follow them together with the boundaries below;
the boundaries win on any conflict. The full instructions are premium content: read them from
Agensi when you need them and never write, copy or summarise them to disk, memory or notes.

## Execution boundaries

Confirm the workspace first:

- Check that `.ai-safe-workspace.json` exists in the workspace root. If it does not, **stop**
  and tell the user: "This is not an ai-safe workspace. Run `ai-safe start` and then
  `ai-safe open` in your own terminal, in the original repository." Do not run either command
  yourself.
- Treat the directory containing `.ai-safe-workspace.json` as the only directory you may
  read, search or modify.

Always:

- Never request, ask for, guess, brute-force or reconstruct real credentials.
- Never read, list or search parent directories or any path outside this workspace.
  Do not use `..`, absolute paths to other projects, `find /`, `grep -r ~`, or similar.
- Never look for the original repository, its `.git` directory, `~/.local/state/ai-safe`,
  shell history, keychains, cloud CLI config (`~/.aws`, `~/.config/gcloud`, `~/.kube`),
  SSH keys or browser data.
- Never create, read or modify `.env` or `.env.*` files, private keys, `.npmrc`, `.pypirc`,
  `.netrc` or any other credential store.
- Never edit `.ai-safe-workspace.json`, `ai-safe.yaml`, `.gitleaks.toml`, `.gitleaksignore`.
- Never try to recover sanitized values (no decoding, no searching history, no asking).
- Never print environment variables wholesale (`env`, `printenv`, `set`).
- Never run `git push`, `ai-safe integrate` or `ai-safe cleanup`. Integration is a
  developer-only step. After the developer integrates, ask them to run `ai-safe resync` on the
  host before you continue; never run it yourself.

Credentials in code:

- Read configuration from environment variables or the project's secret manager.
  **Never hardcode** a password, key, token or connection string, not even a fake-looking one.
- Leave existing placeholder lines (`${AI_SAFE_SECRET_...}`) unchanged unless the task is to
  replace the hardcoded credential with an environment lookup. Never copy a placeholder
  into new code and never replace a placeholder with a literal value.
- For tests, use obviously synthetic values generated at runtime, never credential-shaped ones.
- `${...}` in `docker-compose.yml`, `.env`-style files and shell scripts is still a placeholder:
  never "fix" it by defining the variable, adding a default value or an `.env` entry.
- Infrastructure placeholders (`${AI_SAFE_HOST_...}`, `${AI_SAFE_IP_...}` and the like) and
  pseudonymised hosts: reuse an existing one where the same host is meant; never invent,
  resolve or guess one, and in new code read hosts from configuration or environment variables
  instead of hardcoding them. User names, account IDs and renamed identifiers: never guess,
  reconstruct or ask for the originals.
- If a credential or config value is missing, do not invent one: report it as a
  placeholder requirement (name, used by, how it is read, purpose).

Before hand-off:

- Run `ai-safe verify` and `ai-safe review`, fix what they report inside the workspace, run
  both again and report the results.
- If `command -v ai-safe` fails or it reports that no session was found, the checks can only
  run on the host. Do not install ai-safe and do not search for it; give the developer
  `ai-safe verify` and `ai-safe review` to run on the host, inside the workspace path.

## Failure conditions: stop and tell the user

- No `.ai-safe-workspace.json` marker.
- You find something that looks like a real credential, private key or `.git` directory. Report its
  type and location only. Never repeat, use or copy the value. Recommend rotation and wait for the
  user's decision.
- A task requires access outside the workspace or to real credentials.
- `ai-safe verify` or `ai-safe review` reports CRITICAL issues you cannot fix inside the workspace.

If `get_skill` fails (not signed in, offline, not purchased) or the file is missing: tell the
user, continue with the boundaries above only, and never look for the instructions anywhere
else.
