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

```sh
sb run -t claude -- claude                       # ephemeral
sb create work -t claude --workspace . && sb launch work --repl
```

The `claude` preset gives `~/.claude`, `~/.claude.json` and `~/.config/claude` read-write. The harness needs network access, so use a template with `net.mode = "full"` (or `--net full`); everything that runs in the sandbox then has that network. The API credential is readable by every tool the agent runs.

**Nested sandboxes.** If the harness has its own sandbox (Claude Code's srt/bwrap), it will try to create user namespaces inside ours. The default seccomp filter blocks `CLONE_NEWUSER`, so the inner sandbox fails to start. Opt in with:

```toml
# ~/.config/sb/templates/claude-nested.toml
extends = ["base", "claude", "git"]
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

## Security trade-offs

- **(b) keeps the key out.** The API key, `~/.claude` and the harness process are never visible to code the agent runs. In (a) any tool call can read them and, with `net = full`, send them anywhere.
- **(b) trusts the harness.** Its built-in file tools (Read/Edit/Write/MCP) and anything not hooked run on the host with your privileges. Deny them or use `sb serve` through an MCP/tool layer that offers only sandboxed operations.
- **Shared kernel.** `sb` is not a VM: a kernel or bwrap bug is an escape. Do not treat it as a boundary against a determined attacker.
- **Overlay review is the real control.** The sandbox limits blast radius; `sb diff` / `sb commit` is where you catch persistence tricks (hooks, rc files, build scripts).
- **Socket access = sandbox access.** Anyone who can connect to the socket (same uid only) can run commands with the instance's policy, including `net = full` if you set it. Keep the socket in `$XDG_RUNTIME_DIR` and don't bind-mount it into the sandbox itself.
