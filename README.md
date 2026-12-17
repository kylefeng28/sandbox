# sb

Run agents and untrusted programs in a lightweight sandbox on Linux. No VM, no container.

`sb` wraps [bubblewrap](https://github.com/containers/bubblewrap) and overlayfs. A sandbox can read your workspace and the tools on your `PATH`, but its writes go to an overlay. You review the changes with `sb diff` and apply them with `sb commit`, or throw them away with `sb reset`.

By default a sandbox has no network, can't see your SSH keys, cloud credentials or browser profiles, and can't write anywhere outside its overlay.

## Quick start

```sh
# Install (from this repo), then check your machine supports it
uv tool install .          # or: pip install .   (or run `python3 -m sb` from the repo)
sb doctor

# Try an untrusted script once. Nothing it writes survives.
sb run -t untrusted -- sh ./install.sh

# Or keep a sandbox around and review what it did
sb create demo -t untrusted --workspace .
sb launch demo             # opens a shell inside; no network, empty $HOME
sb diff demo               # what changed?
sb commit demo             # apply it to the real directory (or: sb reset demo)
```

## Everyday use

**Test an unknown program**
```sh
sb run -t untrusted -- ./some-binary          # one-shot, ephemeral
sb run -t untrusted --net full -- npm test    # allow network for this run only
```

**Give an agent a reviewable workspace**
```sh
sb create agent -t my-sandbox --workspace ~/code/app
sb exec agent -- claude                       # or: sb launch agent
sb diff agent --stat
sb commit agent                               # flagged files (hooks, .envrc, ...) need --allow-flagged
```

Use `codex` for Codex, `coding-agent` for both agents, or `base-coding-agent` for development tools alone. All four profiles enable full network access and start with a scratch home. Sandbox commands can read credentials in mounted agent directories. The combined profile exposes both logins. See [agent setup and credential risks](docs/HARNESS.md#coding-agent-profiles).

**Change permissions as you go**
```sh
sb allow agent ~/data/reference --ro          # next command can read it
sb net agent full                             # turn the network on
sb deny agent ~/data/reference                # and hide it again
sb launch agent --repl                        # shell-like REPL: :allow, :deny, :net, :diff, :commit ...
```

**Mount a directory at a different path** (`SRC:DST`)
```sh
sb run --workspace ~/proj:/workspace -t untrusted -- make test
sb allow agent ~/data:/data --ro              # host ~/data appears at /data
```
`sb commit` writes back into the source. Denied paths stay hidden under the new location. See [Bind mounts](docs/TEMPLATES.md#bind-mounts-srcdst).

**See what a policy compiles to**
```sh
sb policy -t untrusted --show bwrap     # the bwrap command (env values hidden)
sb policy agent --show srt              # srt settings JSON; errors if srt can't honor the policy
sb run -t untrusted --dry-run -- make   # exact command `sb run` would exec, without running it
```
Output is specific to this host (`@PATH`, symlinks, existing paths); add `--show-runtime` for seccomp/limits layers.

**Git repositories**
```sh
sb git-fetch agent            # import the sandbox's commits as refs/sb/agent/heads/*
sb git-fetch agent --wip      # also uncommitted work, as refs/sb/agent/wip
git merge refs/sb/agent/heads/main
```
Use `sb git-fetch` for commits and `sb commit` for plain file changes, not both for the same work. Don't switch branches in the real repo while sandboxes exist (see [Git caveats](#git-workspaces)).

**Understand a decision**
```sh
sb policy agent                               # resolved policy
sb policy agent --explain ~/.ssh/id_ed25519   # which rule decided, and from which template
```

## Commands

| Command | What it does |
|---|---|
| `run` | One-shot sandboxed command; changes are discarded |
| `create` / `rm` / `ps` / `status` | Manage instances |
| `launch` / `exec` | Open a shell (or `--repl`) / run a command in an instance |
| `diff` / `commit` / `reset` | Review, apply or discard overlay changes |
| `allow` / `deny` / `unset` / `revoke` / `net` | Edit an instance's policy |
| `policy` | Show or explain the resolved policy |
| `template` | `ls`, `show`, `new`, `edit` templates |
| `git-fetch` / `git-hook` | Bring sandbox commits back; branch-switch warning hook |
| `fork` / `rebase` | Copy an instance with its changes / refresh it from its template |
| `serve` | Unix-socket exec endpoint so a harness outside can run tools inside |
| `learn` | Trace a command and propose a template (needs `strace`) |
| `doctor` | Check the environment |

<details>
<summary>Full <code>sb --help</code></summary>

```
usage: sb [-h] COMMAND ...

Semi-sandboxed environments (bwrap/srt + overlayfs).

positional arguments:
  COMMAND
    run        one-shot ephemeral sandboxed command
    template   manage templates (ls|show|new|edit)
    create     create a sandbox instance
    launch     launch a shell (or REPL) in a sandbox
    exec       run a command in a sandbox
    serve      serve a unix-socket exec endpoint for an instance
    ps         list sandbox instances
    status     show sandbox status
    allow      grant a path permission (PATH, or SRC:DST to bind-mount host
               SRC at DST)
    deny       deny a path
    unset      remove an inherited path rule (template/snapshot) by exact path
    net        set network mode
    revoke     remove a path override (by sandbox path / DST)
    policy     show or explain the resolved policy
    diff       show overlay changes
    commit     commit overlay changes to the real filesystem
    reset      discard overlay changes
    git-fetch  import a sandbox's git commits as refs/sb/NAME/* in the real
               repo
    git-hook   manage the post-checkout branch-switch warning hook
    fork       fork a sandbox instance
    rebase     rebase a sandbox onto current lower layers
    rm         remove a sandbox instance
    learn      trace a command and propose a policy
    doctor     check the environment
```

Per-command help: `sb COMMAND --help`. Key ones:

```
sb run [-t TEMPLATE] [--workspace SRC[:DST]] [--net {none,full}] [--backend {bwrap,srt,auto}] [--dry-run] -- CMD...
sb create NAME -t TEMPLATE [--workspace SRC[:DST]] [--backend {bwrap,srt}]
sb launch NAME [--repl] [--backend {bwrap,srt,auto}] [-- CMD...]
sb exec NAME [--backend {bwrap,srt,auto}] -- CMD...
sb allow NAME (PATH | SRC:DST) [--ro | --rw | --overlay]
sb diff NAME [--stat] [--include-non-workspace]
sb commit NAME [PATHS...] [--include-non-workspace] [--allow-flagged] [--force] [--include-ignored]
sb git-fetch NAME [--wip] [--dry-run]
sb policy [NAME | -t TEMPLATE] [--explain PATH] [--backend {bwrap,srt} --check] [--json] [--show {bwrap,srt} [--show-runtime] [--workspace SRC[:DST]]]
sb unset NAME PATH [--recursive]
sb template [ls|show|new|edit] [NAME] [--resolved] [--extends A,B] [--from NAME]
```
</details>

By default, `sb diff` shows full workspace changes and lists changed paths in other directory overlays.
`sb commit` applies only workspace changes. Pass `--include-non-workspace` to either command to
include other directory overlays. To apply just one outside file, use its absolute sandbox path,
for example `sb commit agent /data/result.txt --include-non-workspace`. Without paths, the flag
includes every directory overlay. Standalone `file-overlay` copies stay private.

## Templates

A template is a small TOML file that says what a sandbox may touch. Templates extend each other, so a typical one is a few lines:

```toml
extends = ["base", "coding-agent", "lang-python", "deny-secrets"]
root    = "permissive"

[workspace]
path = "$CWD"
mode = "overlay"            # writes are reviewable

[[path]]
path = "~/data/reference"
mode = "ro"

[net]
mode = "none"
```

```sh
sb template ls                        # built-ins: base, untrusted, claude, opencode, deny-secrets, ...
sb template show untrusted
sb template new mine --extends coding-agent
sb template edit mine                 # user templates live in ~/.config/sb/templates/
```

Full syntax, path modes, tokens, `unset`, env and limits: [docs/TEMPLATES.md](docs/TEMPLATES.md).

## Requirements

- Linux with unprivileged user namespaces, kernel 5.11+, and `bwrap` 0.11+ (needed for overlay support). `sb doctor` checks all of this.
- Python 3.11+. No Python dependencies.
- Optional: `git` (git workspaces), `strace` (`sb learn`), `srt` ([sandbox-runtime](https://github.com/anthropics/sandbox-runtime), alternative backend), `systemd-run --user` (resource limits).
- macOS: only the `srt` backend is intended to work, and it has not been tested. There is no overlayfs on macOS.

## Limits to know about

- This is a semi-sandbox. The kernel is shared, so it does not stop a kernel exploit. Use a VM for hostile code.
- Network is `none` or `full`. There is no domain allowlist yet.
- The `srt` backend can't do overlays, allowlist roots, `net full` or resource limits, and fails with an error instead of silently weakening the policy.

<a id="git-workspaces"></a>
## Git workspaces

For a git repo, the sandbox sees your live working tree and writes to an overlay. The sandbox's `.git` changes (including its commits) stay in the overlay: `sb commit` never applies `.git` internals and skips git-ignored files unless you pass `--include-ignored`. `sb git-fetch` is how commits come back, and only objects and refs cross, never hooks or config.

Because the overlay reads the live tree:

- **Don't switch branches in the real repo** while sandboxes exist. `sb create` warns, and offers to install a `post-checkout` hook that warns you if you do (`sb git-hook install|uninstall|status`).
- **Don't run `git gc`/`repack` in the real repo** while sandboxes exist. Each instance pins its base commit as `refs/sb/NAME/base`, and the sandbox disables auto-gc, but the lower directory still must not change underneath it.

What happens to each kind of file, and why, is in [docs/DESIGN.md §13](docs/DESIGN.md).

## More documentation

| File | Contents |
|---|---|
| [docs/TEMPLATES.md](docs/TEMPLATES.md) | Template syntax reference |
| [docs/HARNESS.md](docs/HARNESS.md) | Using `sb` with Claude Code and other harnesses, `sb serve`, git workflow |
| [docs/DESIGN.md](docs/DESIGN.md) | Design, threat model, backends, git semantics |
| [docs/TASKS.md](docs/TASKS.md) | Milestones, status and known gaps |
| [docs/HOTADD.md](docs/HOTADD.md) | Experiment: adding mounts to a running sandbox |

## Development

```sh
python3 -m unittest discover -s tests     # integration tests skip if bwrap is unavailable
```
