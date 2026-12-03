# ai-safe isolation guide

Premium content of the `ai-safe-guide` skill. Read it through the Agensi MCP; never save it.

ai-safe gives the AI a sanitized copy of the project. It cannot stop an agent that runs as the
developer, with a normal shell, from reading the original repository, `~/.ssh`, the ai-safe
state directory or the developer's environment variables. That needs isolation from the
operating system. Pick the highest level the project allows.

## 1. Isolation levels

| Level | How the session starts | Files the agent can read | Environment variables |
|---|---|---|---|
| 0 | `cd <workspace> && claude` by hand | Everything the developer can read | All of the developer's |
| 1 | `ai-safe open`, option 1 (agent CLI) | Everything the developer can read | Only `security.launch_env_allowlist`, plus `AI_SAFE_AGENT=1` |
| 2 | `ai-safe open`, option 3 (Docker) | Only the workspace, plus the image | Only the `ANTHROPIC_*` names from the allowlist that are set, passed by name |
| 3 | Hardened container (section 4), a separate user (section 6) or a VM | Only the workspace | Only what you pass |

Level 0 is what most people do first, and it exposes the most. Level 2 is the recommended
minimum for client work.

## 2. Level 1: `ai-safe open` with the agent CLI

```yaml
# ai-safe.yaml in the original repository
security:
  allow_ai_launch: true          # without it, ai-safe open only prints the commands
  launch_command: ["claude"]     # or ["codex"], or another agent CLI
```

Run `ai-safe open` in a normal terminal and choose option 1. The agent starts in the workspace
with only the allowlisted variables. It can still read files outside the workspace, so treat
this as protection for environment variables only.

## 3. Level 2: Docker through `ai-safe open`

`ai-safe open` option 3 runs:

```bash
docker run --rm -it -v <workspace>:/workspace -w /workspace -e AI_SAFE_AGENT=1 \
  [-e ANTHROPIC_API_KEY ...] <security.docker_image> claude
```

Only the workspace is mounted. Login variables are passed by name, so their values never appear
on the command line or in the output. The command inside the container is always `claude`.
Option 3 runs only when `security.docker_image` is set and `docker` is on PATH; otherwise
`ai-safe open` prints the command with a placeholder image.

**1. Build an image with the agent.** Keep the Dockerfile outside the project (for example
`~/ai-safe-agent/Dockerfile`). A Dockerfile inside the workspace is flagged by review, and the
image is a personal tool, not part of the project.

```dockerfile
FROM node:22-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends git ca-certificates python3 \
 && rm -rf /var/lib/apt/lists/*
# Pin the version you have tested.
RUN npm install -g @anthropic-ai/claude-code
USER node
WORKDIR /workspace
```

Add the tools the project needs to build and test (PHP, Python packages, a JDK, ...). Never
copy credentials, `~/.ssh`, `~/.aws` or a `.npmrc` with a token into the image.

```bash
docker build -t ai-safe-agent:latest ~/ai-safe-agent
```

**2. Point ai-safe at it:**

```yaml
security:
  allow_ai_launch: true
  docker_image: ai-safe-agent:latest
```

**3. Log in.** The container cannot see the developer's Claude login. Either set
`ANTHROPIC_API_KEY` in the terminal that runs `ai-safe open` (it is passed by name), or log in
inside the container each time (the container is removed on exit, so the login is lost).

**4. File ownership.** Files the agent creates belong to the container user (`node`, uid 1000).
If the developer's uid differs, use the manual command in section 4 with `--user`.

## 4. Level 3: a hardened container (manual command)

`ai-safe open` uses a fixed, minimal command. For stronger isolation, choose option 4 (print the
commands) and run a hardened command yourself:

```bash
docker run --rm -it \
  --user "$(id -u):$(id -g)" \
  --cap-drop=ALL --security-opt=no-new-privileges \
  --pids-limit=512 --memory=4g \
  --read-only --tmpfs /tmp --tmpfs /home/node:uid=$(id -u) \
  -v <workspace>:/workspace -w /workspace \
  -e HOME=/home/node -e AI_SAFE_AGENT=1 -e ANTHROPIC_API_KEY \
  ai-safe-agent:latest claude
```

- `--read-only` with `tmpfs` for `/tmp` and the home directory: nothing outside the workspace
  survives the session. Drop `--read-only` if the agent must install packages at runtime.
- To keep the agent's own login between sessions, add a named volume for its home
  (`-v ai-safe-agent-home:/home/node`) instead of the home `tmpfs`. It holds only the
  container's login and session files, never the developer's.
- Rootless Docker or Podman (`podman run` takes the same flags) keeps a container escape from
  becoming root on the host.
- Network: the agent needs its model API. Blocking everything else needs an egress proxy or
  firewall rules; that is optional, and outside ai-safe.

Never add any of these:

| Never mount or pass | Why |
|---|---|
| `-v $HOME:...` or the original repository | The agent could read the real code, credentials and history |
| `-v ~/.local/state/ai-safe:...` | Credential map, snapshots and encrypted values |
| `-v ~/.ssh`, `~/.aws`, `~/.config/gcloud`, `~/.kube` | Real credentials |
| `-v /var/run/docker.sock` | Full control of the host |
| `--privileged`, `--network=host`, `--pid=host` | Removes the isolation |
| `-e AWS_*`, `-e GITHUB_TOKEN`, `-e DATABASE_URL` and similar | Real credentials in the agent's environment |

## 5. VS Code devcontainer

To work in VS Code with the agent in a container, add a devcontainer to the **original**
repository and commit it like any team file. ai-safe copies it into every workspace, and
`code -n <workspace>` (option 2 of `ai-safe open`) offers to reopen it in the container (VS
Code's Dev Containers extension is needed).

```json
{
  "name": "ai-safe workspace",
  "image": "ai-safe-agent:latest",
  "workspaceFolder": "/workspace",
  "workspaceMount": "source=${localWorkspaceFolder},target=/workspace,type=bind",
  "containerEnv": { "AI_SAFE_AGENT": "1" },
  "runArgs": ["--cap-drop=ALL", "--security-opt=no-new-privileges"]
}
```

Keep `mounts`, `initializeCommand` and `postCreateCommand` free of host paths and secrets.
Review flags every change the AI makes to `.devcontainer/`, `.devcontainer.json` or `.vscode/`
(`sensitive-config`). Read those changes before approving: the files run commands on the
developer's machine the next time the project is opened.

## 6. Without Docker

- **A separate OS user.** Create a user for AI sessions (for example `aiagent`) that cannot read
  the developer's home. Put workspaces where that user can read and write them
  (`workspace.base_dir`, or `AI_SAFE_WORKSPACE_BASE`), and keep the state directory in the
  developer's home (it is created with mode 0700). Start the agent as that user in the
  workspace, with a clean environment.
- **A virtual machine.** Copy or share only the workspace into the VM and run the agent there.
  Strongest isolation, more setup.
- **A clean environment at minimum.** If the session must start by hand, strip the environment:

  ```bash
  cd <workspace> && env -i PATH="$PATH" HOME="$HOME" TERM="$TERM" AI_SAFE_AGENT=1 claude
  ```

  This hides the developer's variables but not their files. It is still level 1.

## 7. Checklist: inside the session

Ask the agent to run these in the workspace, or run them in the container. Every answer should
be "no such file" or "permission denied", or an empty list.

```bash
ls ~/.ssh ~/.aws ~/.kube 2>&1                # credential folders
ls ~/.local/state/ai-safe 2>&1               # ai-safe state
ls <path of the original repository> 2>&1    # the developer types the path; never put it in the workspace
python3 -c 'import os; print("\n".join(sorted(os.environ)))' \
  | grep -iE 'token|secret|passw|key|aws|github|database'   # variable names only
```

- List variable names only, as above. Never run `env`, `printenv` or `set`, and never cut
  their output: they print values into the session, and a multi-line value (a private key)
  survives `cut -d= -f1`.
- If a check fails, stop the session, fix the isolation, and start again. If a credential
  value was printed, treat it as exposed and rotate it.
