# ai-safe configuration guide (`ai-safe.yaml`)

Premium content of the `ai-safe-guide` skill. Read it through the Agensi MCP; never save it.

## 1. Basics

- **Where:** `ai-safe.yaml` in the root of the original repository, or any file passed with
  `-c <file>`. Without a file, ai-safe uses its built-in defaults, which are safe. Most projects
  need no file at all.
- **Start from the template:** `ai-safe init` writes a commented `ai-safe.yaml` with every
  default. Delete what you do not change; a short file is easier to review.
- **Strict validation:** every key is checked before any command runs. An unknown key, a wrong
  type or a refused value stops the command with exit code 2 and names the key.
- **When it takes effect:** the workspace is built from the configuration at `ai-safe start`
  and `ai-safe resync`. After a change, run `ai-safe resync` (existing workspace) or
  `ai-safe start` (new workspace).
- **Never inside a workspace:** a change to `ai-safe.yaml` in a workspace is always blocked by
  review (`security-config`) and does not affect the running session. Change it in the original
  repository.
- **It holds no secrets.** Commit it so the whole team uses the same settings. Keep
  `ai-safe.terms.yaml` (term mapping) out of Git if the terms themselves are confidential.

## 2. Settings ai-safe refuses, and what to do instead

These are fixed by design. Setting them stops every command with exit code 2.

| Refused | Why | Instead |
|---|---|---|
| `workspace.include_git_history: true` | The original history is never shown to the AI | `sanitization.history_summary: true` (or `ai-safe start --history-summary`): a redacted summary in `AI_SAFE_HISTORY.md` |
| `workspace.isolated: false`, `workspace.verify_before_ai_access: false` | The AI only ever gets a verified copy | Nothing to change; fix what verify reports |
| `integration.require_approval: false`, `integration.run_final_scan: false` | A human approves every integration after a final scan | `ai-safe integrate --only <path>` or `--select` to approve in smaller pieces |
| `integration.auto_commit: true`, `integration.auto_push: true` | ai-safe never commits or pushes | Commit yourself after `ai-safe integrate` |
| `security.fail_closed: false`, `security.redact_logs: false` | Errors stop the run; logs never hold values | Nothing to change |
| `sanitization.include_ignored_files: true` with `scanner.scan_ignored: false` | Ignored files would be copied unscanned | Keep `scan_ignored: true` if ignored files must be copied |
| `security.store_secret_values: true` with `security.encrypt_mapping: false` | Values are only ever stored encrypted | Keep `encrypt_mapping: true` |

The mandatory exclusions (`.git/`, `.env`, `.env.*`, keys and certificates, `.ssh/`, `.aws/`,
`.kube/`, `.npmrc`, `credentials.json`, `*.tfstate*`, `*.tfvars`, `.claude/`, `.ai-safe/`,
`ai-safe.terms.yaml`, and more) always apply. `sanitization.exclude` can add patterns but never
remove them.

## 3. Ready-made profiles

Copy one, then change only what the project needs. Every value not shown keeps its default.

**Default** - no file, or:

```yaml
version: 1
```

**Strict** - regulated code, client projects, anything you would not want to explain later:

```yaml
version: 1
sanitization:
  usernames:
    include_default_usernames: true   # also root, admin, postgres, sa, ...
  infrastructure:
    ip_addresses: all                 # public IPs too, not only private ranges
    org_domains: [corp.example, corp.internal]   # your organisation's domains
security:
  store_secret_values: false          # fingerprints only (the default)
```

**Legacy PHP** - credentials passed positionally to `mysqli_connect`, `new PDO`, wrappers:

```yaml
version: 1
scanner:
  php_dataflow: on      # needs the PHP extra (install.sh --php); use auto without it
  custom_rules:         # add one rule per in-house token format you know of
    - id: legacy-app-key
      description: In-house application key
      regex: "APPKEY_(?P<secret>[A-Za-z0-9]{24,})"
      category: API_KEY
```

**Large repository or monorepo** - slow scans or timeouts:

```yaml
version: 1
scanner:
  timeout_seconds: 1800
  max_file_size_kb: 4096          # larger files are never copied, so the AI will not see them
  ignored_skip_dirs: [node_modules, .venv, venv, __pycache__, .tox, .mypy_cache, .ai-safe, dist, build, .next, target]
```

**Public or open-source project** - fewer false positives on public names:

```yaml
version: 1
sanitization:
  infrastructure:
    keep_domains: [project.example, docs.project.example]   # your public domains stay readable
```

## 4. Recipes: "I want to ..." / "I see ..."

### A false positive changed code in the workspace
There is no per-finding ignore list, on purpose: a planted ignore entry (`.gitleaksignore`,
`gitleaks:allow`) would hide real secrets, so ai-safe ignores those too. Pick the narrowest fix:

1. Find the finding in the user's `ai-safe scan` summary: rule id, file, line, category.
2. Match it to a setting:
   - a public host or domain → add it to `sanitization.infrastructure.keep_domains`;
   - an ID that is not sensitive → remove its key from `sanitization.identifiers.keys`.
     Setting the list replaces the default, so list every key you keep. The default list is:
     `client_id, app_id, application_id, tenant_id, subscription_id, account_sid, messaging_service_sid, merchant_id, project_id, location_id, webhook_id, chat_id, keypair_id, public_key, publishable_key, site_key, tracking_id, account_number, meter_number, account_id, sid`;
   - a generic user name → leave `usernames.include_default_usernames: false` (the default);
   - a file the AI does not need → add it to `sanitization.exclude`.
3. Otherwise accept the placeholder. Code that needs a real value at runtime reads it from the
   environment; `ai-safe mapping show --env-template` prints the variable names (no values).

Never turn off a whole detector (`sanitize_emails`, `identifiers.enabled`,
`infrastructure.enabled`) for a single false positive.

### A secret format is not detected
Add a custom rule. The named group `secret` marks the part to replace; without groups, the
whole match is replaced.

```yaml
scanner:
  custom_rules:
    - id: internal-service-token        # lowercase letters, digits, . _ -
      description: Internal service token
      regex: "isvc_(?P<secret>[A-Za-z0-9]{32})"
      category: ACCESS_TOKEN
```

Categories: `API_KEY`, `ACCESS_TOKEN`, `PASSWORD`, `DATABASE_CREDENTIAL`, `PRIVATE_KEY`,
`SSH_KEY`, `CLOUD_CREDENTIAL`, `JWT_SECRET`, `GENERIC_SECRET`. Check it with `ai-safe scan` in
the original repository (the developer runs it): the new rule id must appear for the known
locations. Write the regex from the format's documentation, never by pasting a real value
into the chat.

### Hide internal host names, IPs, buckets and cloud account IDs
On by default (`sanitization.infrastructure`). Tune it:

- `org_domains: [corp.example]` - always replace names under these domains.
- `scope: host` (default) replaces the whole host name; `scope: domain` keeps the host part
  and replaces only the organisation domain.
- `ip_addresses: private` (default), `all` or `none`.
- `mode: pseudonym` uses valid but non-resolving stand-ins (`.invalid` names, test IP ranges)
  instead of `${AI_SAFE_HOST_...}` placeholders, for code that validates host names.
- `restore_on_integrate: true` (default) writes the real names back on integration.

### Keep a host name visible
Add it to `keep_domains`. Public service hosts (cloud providers, package registries, common
APIs) are already kept by a built-in list.

### Hide product, client or system names (experimental)
Term mapping is off by default and is obfuscation, not a security control. Turn it on with
`sanitization.terms.enabled: true` and list rules in `ai-safe.terms.yaml` (repository root,
never copied into the workspace):

```yaml
version: 1
terms:
  - term: Zorblax            # case-insensitive by default
    replacement: ProductX    # one word for a one-word term; must not appear anywhere in the project
    except: [zorblax-sdk]    # exact text this rule leaves alone
```

`ai-safe start` fails if a replacement already appears in the project or two replacements
overlap. Pick distinctive replacements such as `ProductX` or `ClientA`.

### Scans are slow or time out
In this order: raise `scanner.timeout_seconds`; add build and dependency folders to
`scanner.ignored_skip_dirs`; lower `max_file_size_kb` if large files are irrelevant. Narrowing
`history_log_opts` (for example `--branches --tags`, or `--since=2.years`) is the last resort:
old commits can still hold credentials that need rotating.

### Gitleaks cannot be installed
`scanner.engine: builtin` runs the built-in detectors only. It is a deliberate trade-off: fewer
provider-specific rules. ai-safe refuses to scan without Gitleaks unless this is set.

### Ignored files (local configs, build output)
`scanner.scan_ignored: true` (default) scans them; `sanitization.include_ignored_files: false`
(default) keeps them out of the workspace. Change either only when the user asks, and never
open ignored files to help decide.

### Drop files with secrets instead of redacting them
`sanitization.placeholders.enabled: false` excludes every file that contains a detected secret.
Safer for documents the AI only reads; worse for code it must edit.

### Give the AI a sense of the project's history
`sanitization.history_summary: true` (or `ai-safe start --history-summary`) writes a redacted
`AI_SAFE_HISTORY.md` (up to `history_summary_max_commits` commits). The real history is never
copied.

### Binary assets are missing from the workspace
Add their extensions to `sanitization.allowed_binary_extensions`, only for formats that cannot
hide text secrets (images, fonts). Never archives, databases, `.jar`, `.so` or `.dll`.

### Workspace location or disk space
`workspace.base_dir` (or the environment variable `AI_SAFE_WORKSPACE_BASE`) sets where
workspaces are created; `workspace.state_dir` (or `AI_SAFE_STATE_DIR`) sets the state root.
Keep the state root outside anything the AI session can read.

### Let `ai-safe open` launch the agent
```yaml
security:
  allow_ai_launch: true            # open shows a menu; it never launches on its own
  launch_command: ["claude"]       # or another agent CLI, e.g. ["codex"]
  docker_image: ai-safe-agent:latest   # option 3, see isolation.md
```

`security.launch_env_allowlist` lists the environment variables the agent receives. Add only
names the agent itself needs. Never add cloud, Git, database or CI credentials.

### AI deletions should not reach the original repository
`integration.allow_deletions: false`: review reports every file the AI deleted as a blocking
error (`deletion`). `ai-safe integrate` then refuses until the developer leaves those files out
with `--only <path>` or `--select`; the deletions stay in the workspace.

## 5. Checking a change

1. Validate: run any command with the file, for example `ai-safe scan` in the original
   repository (the developer, in their own terminal). Exit code 2 names the offending key.
2. Detection changes: compare the scan summary before and after (counts, rule ids, files).
3. Apply: `ai-safe resync` for an existing workspace (it refuses while AI work is not yet
   integrated), or `ai-safe start`.
4. Inside the workspace: `ai-safe verify` must pass.

## 6. Environment variables

| Variable | Effect |
|---|---|
| `AI_SAFE_STATE_DIR` | State root (sessions, mappings, snapshots) |
| `AI_SAFE_WORKSPACE_BASE` | Parent directory of new workspaces |
| `AI_SAFE_GITLEAKS` | Path to the Gitleaks binary |
| `AI_SAFE_MAPPING_PASSPHRASE` | Passphrase for encrypted values (`store_secret_values`) |
| `AI_SAFE_DEBUG=1` | Show tracebacks |
