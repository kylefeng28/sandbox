# Using `sb` with agent harnesses

Implements DESIGN §8. There are two shapes: the whole harness inside the sandbox, or the harness outside with only its tools inside.

| | (a) Harness inside | (b) Harness outside, tools inside |
|---|---|---|
| Setup effort | one command | hook or `sb serve` |
| API key / harness config visible to untrusted code | **yes** (harness needs it) | **no** |
| Network | harness needs API access, so `net = full` | sandbox can stay `net = none` |
| Isolation of the harness itself | yes | no, only its tools |
| Nested sandboxes | must be handled | not an issue |

## (a) Whole harness inside the sandbox

### Coding agent profiles

Run from the project directory. Use `base-coding-agent` for development tools alone, `claude`, `codex` or `opencode` for one agent, or `coding-agent` for all three. These profiles enable full network access. Use `--net none` for offline runs.

```sh
sb run -t base-coding-agent --net none -- git status
sb run -t codex --net full -- codex   # discards edits on exit
sb create work -t claude --workspace .
sb net work full
sb exec work -- claude
sb diff work
```

Claude and Codex each mount their executable from `~/.local/bin` under `/agent-bin` read-only when present. OpenCode mounts `~/.opencode/bin` read-only at `/opt/opencode/bin` and adds that directory to PATH. Profiles with Codex also mount the active standalone release (`~/.codex/packages/standalone/current`) read-only at `/opt/codex` and search `/opt/codex/bin` first so the daemon can find its package manifest and helpers.

For another installation location use, for example, `sb allow work /opt/tools/claude:/agent-bin/claude --ro`. Run `sb rebase work` to refresh an existing template snapshot. Tools with separate runtimes or packages need those paths too. Inspect mounts with `sb policy work --show bwrap`.

The scratch home starts empty except for the workspace if under home and these existing paths. Scratch files can persist across commands in a named instance.

- Git reads `~/.gitconfig` and the files `config`, `ignore` and `attributes` under `~/.config/git/`.
- uv, Cargo and npm see `~/.cache/uv`, `~/.cargo/registry`, `~/.cargo/git` and `~/.npm/_cacache`. Writes to these mounted caches disappear after each command.
- `codex` overlays `~/.codex`. It masks session directories, history and session index files, shell snapshots, temporary and lock directories, and daemon control directories so the sandbox starts its own daemon.
- `claude` overlays `~/.claude`. It masks projects, sessions, session environments, history, backups and shell snapshots. Claude can atomically replace the instance copy of `~/.claude.json`.
- `opencode` overlays `~/.local/share/opencode`, `~/.config/opencode/cli.json` and `~/.config/opencode/opencode.jsonc`. It denies `~/.config/opencode/service.json`.
- `my-sandbox` also inherits `claude`. Its permissive root still exposes other host files and its network is off.

Agent settings persist in named instances. Directory changes can appear in `sb diff` and be applied to the host by `sb commit`. Review them carefully. Standalone file copies stay private to the instance. One-shot runs discard all these changes.

**Every sandbox command can read the mounted agent credentials.** The combined profile exposes all three agents’ credentials. Masks cover known paths only. Local databases, plugin data and `~/.claude.json` may still contain conversation history, project details or secrets. Use `base-coding-agent` to omit agent directories. To keep credentials away from agent commands, use the outside harness approach below.

**Nested sandboxes.** If the harness has its own sandbox (Claude Code's srt/bwrap), it will try to create user namespaces inside ours. The default seccomp filter blocks `CLONE_NEWUSER`, so the inner sandbox fails to start. Opt in with:

```toml
# ~/.config/sb/templates/claude-nested.toml
extends = ["claude"]
nested = true            # allow CLONE_NEWUSER in the seccomp filter
[net]
mode = "full"
```

`sb policy NAME --explain` warns when a backend ignores `nested`. The trade-off: `nested = true` re-opens the user-namespace kernel attack surface to untrusted code, so prefer disabling the harness's own sandbox, because ours is already the outer boundary.

## (b) Harness outside, tools inside

The harness (and its API key) stays on the host. Only the commands it runs go through the sandbox.

### (b1) Claude Code `PreToolUse` hook

`docs/examples/sb-bash-hook.py` reads the hook JSON on stdin and, for the `Bash` tool, rewrites `tool_input.command` to `sb exec NAME -- bash -c '<cmd>'`.

```jsonc
// .claude/settings.json (project) or ~/.claude/settings.json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command",
            "command": "SB_INSTANCE=claude python3 /path/to/overlay/docs/examples/sb-bash-hook.py" }
        ]
      }
    ]
  }
}
```

Create the instance first: `sb create claude -t untrusted --workspace .` (or a template that includes `claude`-independent tool access such as `lang-python`, `git`).

The script's output looks like:

```json
{"hookSpecificOutput": {
  "hookEventName": "PreToolUse",
  "permissionDecision": "allow",
  "permissionDecisionReason": "rewritten to run in sb instance claude",
  "updatedInput": {"command": "sb exec claude -- bash -c 'ls | wc -l'"}}}
```

**Verification status.** The input fields (`tool_name`, `tool_input.command`) and the output shape (`hookSpecificOutput.permissionDecision` + `updatedInput`) are written from memory of the Claude Code hooks documentation. They have **not been checked against a running Claude Code**. In particular, check these against the current docs before relying on it:

- whether `updatedInput` is honoured together with `permissionDecision: "allow"` in your version, and whether it replaces the whole `tool_input` (the script copies the other fields, so both work);
- the exact `settings.json` hook schema (`matcher`, `hooks[].type/command`);
- that the hook does not cover other tools (Read/Edit/Write/MCP tools still run on the host unless you deny or hook them too).

**Limits.** Only the `Bash` tool is wrapped. Add `permissions.deny` entries for host-side tools you do not want (e.g. `Read(~/.ssh/**)`), or the agent can bypass the sandbox with the built-in file tools. A hook failure with exit code 0 and no output means "proceed unmodified", so the call **runs unsandboxed**. The example hook fails **closed**: unparsable input exits with code 2, which blocks the call. `permissionDecision: "allow"` also skips the harness's own permission prompt for the rewritten command, because the sandbox is what contains it; set `SB_HOOK_DECISION=ask` to keep the prompt.

### (b2) `sb serve`: an exec endpoint on a unix socket

```sh
sb create claude -t untrusted --workspace .
sb serve claude                  # $XDG_RUNTIME_DIR/sb/claude.sock (dir 0700, socket 0600)
sb serve claude --socket /run/user/1000/sb/x.sock
```

- Protocol: one newline-terminated JSON request per connection, one JSON reply.
  - request: `{"cmd": ["argv", ...], "cwd": "/optional", "timeout": 30, "stdin": "text"}`
  - reply: `{"exit": 0, "stdout": "...", "stderr": "...", "truncated": false, "timed_out": false}`
- `cmd` is an argv list; no shell is involved (use `["bash", "-c", "..."]` explicitly if you want one).
- Each request runs a fresh `python3 -m sb exec NAME -- CMD`, so the current policy and overrides (`sb allow`, `sb net`) apply to the next request without restarting the server.
- Limits: 1 MiB per output stream (`truncated: true` beyond that), default timeout 300 s (max 3600 s; on timeout the process group is killed, `exit` is 124 and `timed_out` is true), at most 8 concurrent requests.
- Only the same uid may connect (checked with `SO_PEERCRED`). A live server on the socket makes `sb serve` refuse to start; a stale socket file that is yours is replaced. SIGINT/SIGTERM remove the socket.
- Request errors (bad JSON, bad fields) come back as `exit: 125` with a message on `stderr`.

Python client:

```python
from sb.serve import request

r = request("/run/user/1000/sb/claude.sock", ["bash", "-c", "pytest -x -q"],
            cwd="/home/me/proj", timeout=120)
print(r["exit"], r["stdout"][-2000:])
if r["truncated"]:
    print("(output was truncated)")
```

Without the library: `printf '{"cmd":["uname","-a"]}\n' | socat - UNIX-CONNECT:$XDG_RUNTIME_DIR/sb/claude.sock`.

An MCP server wrapper over this socket is a possible follow-up.

## Review workflow

With an `overlay` workspace, nothing the agent does touches your files until you say so:

```sh
sb diff claude --stat       # what changed, flagged files marked
sb diff claude              # full diff
sb commit claude src/       # apply selected paths (or all) to the real workspace
sb reset claude             # throw everything away
```

`sb diff` flags files the host may later execute: `.git/hooks/*`, `.git/config`, `.envrc`, `.vscode/{tasks,settings,launch}.json`, `.claude/settings*.json`, `.claude/commands/*`, `.mcp.json`, shell rc files, `Makefile`, `package.json`, `pyproject.toml`, `.pre-commit-config.yaml` and anything executable. `sb commit` asks for explicit confirmation when flagged files are included (without a TTY it refuses them unless `--allow-flagged` is given; `--yes` deliberately does not cover flagged files, because scripts and agents pass it routinely, so read them first). `commit` also refuses files whose lower version changed since launch (conflicts), so don't edit the workspace on the host while an agent runs against an overlay of it.

## Git workflow

For a git workspace in overlay mode, file-level `sb commit` is the wrong tool for the agent's *commits*: the sandbox's `.git` changes live in the upper dir and are never applied. Use `sb git-fetch` instead. Semantics, the file-kind table and the caveats are in DESIGN §13.

```sh
sb create work -t untrusted --workspace .   # pins refs/sb/work/base at the current HEAD
sb launch work                              # or: sb exec work -- ...; the agent edits and commits normally
sb diff work --stat                         # file changes, plus "git: N commits ahead of base" and an ignored/.git summary
sb git-fetch work                           # commits -> refs/sb/work/heads/*, tags -> refs/sb/work/tags/*
sb git-fetch work --wip                     # also uncommitted + untracked-not-ignored work -> refs/sb/work/wip
git log --oneline main..refs/sb/work/heads/main
git merge refs/sb/work/heads/main           # or: git cherry-pick <commit>, git diff HEAD refs/sb/work/wip
```

- Your real branches, index, hooks and config are never touched by `git-fetch`. Each instance has its own namespace, so two instances that both commit to `main` give `refs/sb/A/heads/main` and `refs/sb/B/heads/main`; merge them with ordinary git (`git merge refs/sb/A/heads/main refs/sb/B/heads/main`). Same-file conflicts are normal git conflicts.
- Fetched objects are untrusted: the bundle is verified and imported with `transfer.fsckObjects=true`, and git never runs inside the instance's repo on the host.

**`sb commit` or `sb git-fetch`?** Use `sb git-fetch` for work the agent committed. Use `sb commit` for file edits you want applied as *uncommitted* changes in your working tree (and for new non-ignored files). Do not use both for the same change: it would be applied twice (once as the working-tree edit, once as a commit that you then merge). `sb commit` and `sb diff` warn when unfetched commits exist. `sb commit` never applies `.git/` internals and skips git-ignored paths unless `--include-ignored`.

**Cautions** (details in DESIGN §13):

- **Base stability.** The lower dir is your live working tree, not a snapshot. Pulling, rebasing or editing on the host while an instance exists changes what it sees.
- **Do not switch branches** in the real repo while an instance is attached. `sb exec` and `sb launch` print a drift warning if you did (`real repo ... is now on ...`).
- **gc.** Do not run `git gc`, `git repack` or `git maintenance` on the real repo while instances are attached. Consider `git config gc.auto 0`. The base pin keeps the instance's base commit alive if you amend or rebase and then gc, so `sb git-fetch` still works.

**Cleanup.** `sb rm NAME` removes only the base pin (`refs/sb/NAME/base`). Fetched refs stay until you delete them:

```sh
git for-each-ref refs/sb/work/                      # list
git for-each-ref --format='%(refname)' refs/sb/work/ | xargs -n1 git update-ref -d
```

## Security trade-offs

- **(b) keeps the key out.** The API key, `~/.claude` and the harness process are never visible to code the agent runs. In (a) any tool call can read them and, with `net = full`, send them anywhere.
- **(b) trusts the harness.** Its built-in file tools (Read/Edit/Write/MCP) and anything not hooked run on the host with your privileges. Deny them or use `sb serve` through an MCP/tool layer that offers only sandboxed operations.
- **Shared kernel.** `sb` is not a VM: a kernel or bwrap bug is an escape. Do not treat it as a boundary against a determined attacker.
- **Overlay review is the real control.** The sandbox limits blast radius; `sb diff` / `sb commit` is where you catch persistence tricks (hooks, rc files, build scripts).
- **Socket access = sandbox access.** Anyone who can connect to the socket (same uid only) can run commands with the instance's policy, including `net = full` if you set it. Keep the socket in `$XDG_RUNTIME_DIR` and don't bind-mount it into the sandbox itself.
