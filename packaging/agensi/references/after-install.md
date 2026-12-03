# After installing ai-safe

ai-safe gives an AI coding agent a sanitized copy of a repository instead of the real one.
The developer runs every step below in a normal terminal. An AI agent only gives them the
commands.

## 1. Create a workspace

```bash
cd /path/to/repository
ai-safe start
```

`start` scans the repository (working tree, staged and unstaged changes, ignored files and
full Git history), copies it without `.git`, replaces credentials with placeholders such as
`${AI_SAFE_SECRET_DB_PASSWORD}`, removes sensitive files, and verifies the result. It prints
the workspace path. If verification fails, the workspace is deleted.

If the scan reports findings in Git history, those credentials were already exposed and must
be rotated. ai-safe never rewrites history.

## 2. Open an AI session in the workspace

```bash
ai-safe open
```

The menu offers an AI agent CLI, VSCode, Docker, or printing the commands. The developer can
also start a session directly: `cd <workspace> && claude`, or `code -n <workspace>`.

Inside the workspace, the `ai-safe` skill applies: the agent works only inside the workspace,
never hardcodes credentials, and runs `ai-safe verify` and `ai-safe review` before handing work
back.

## 3. Bring changes back

```bash
ai-safe integrate
```

Shows the reviewed changes and applies them to the original repository only after the
developer types an approval. ai-safe never commits or pushes.

## 4. Refresh the workspace

```bash
ai-safe resync
```

Run after every `ai-safe integrate`, or when the original repository has moved on. Close the
AI session first. `resync` refuses while the workspace holds changes that were not integrated.
`ai-safe resync --discard` throws the AI's work away, so use it only deliberately.

## 5. Clean up

```bash
ai-safe cleanup
```

Securely deletes the workspace, its pristine snapshot and its credential mapping
(`--all` for every session).

## Configuration

`ai-safe init` writes an `ai-safe.yaml` with defaults. Settings such as `security.fail_closed`
and `workspace.verify_before_ai_access` exist to protect you. ai-safe rejects configurations
that weaken them.

For help with the configuration (profiles, false positives, custom rules) or with isolating
the AI session (Docker, devcontainer, a separate user), ask the AI agent: the `ai-safe-guide`
skill answers from its premium guides on Agensi. ai-safe cannot stop an agent that runs as
you from reading your other files, so isolate the session before working on client or
production code.
