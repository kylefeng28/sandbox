# `sb` — Semi-sandbox manager

A tool for running agents, harnesses and untrusted programs in a **semi-sandboxed environment** on Linux (first) and macOS (later), without VMs or containers. It manages bubblewrap, overlayfs and (optionally) Anthropic's sandbox-runtime (`srt`) for you, with presets, per-instance state and dynamic policy changes.

> **Status:** M0–M4 implemented on Linux (bwrap and srt backends; native seatbelt backend for macOS added in M7.1); see [`TASKS.md`](TASKS.md). The seatbelt backend is tested on real macOS, and `sb learn` has only been tested against fixture traces because `strace` was unavailable. Known gaps are listed in [`TASKS.md`](TASKS.md#known-gaps).

## 1. Goals and non-goals

**Goals**

- Default access: the current workspace, the directories in `$PATH`, and what a harness needs to function (`~/.claude`, `~/.config/opencode`, `~/.aws`, ...).
- Read and write permissions are separate. Write is denied by default. Sensitive paths (SSH keys, GPG, browser profiles) are denied. Network is off by default.
- Reusable **templates** (presets) and named **instances** with their own overlay state.
- Safe workflow for untrusted code: run it, `sb diff` what it touched, then `sb commit` or `sb reset`.
- Change policy while working (allow or deny paths, toggle network) without losing state.
- Backends behind one policy model: **native bwrap** (Linux), **native seatbelt** (macOS) and **srt**.

**Non-goals**

- Not a defense against kernel exploits or real malware. The kernel is shared. Use a VM for that.
- Not a network filtering product. Network is `none` or `full` in v1.
- Not a container runtime. There are no images or registries.

**Threat model.** `sb` contains accidental damage, credential theft and sloppy or curious untrusted code. It does not contain a determined attacker with a kernel LPE, side channels, or access to a host service you explicitly exposed.

## 2. Core idea

A sandbox is **persistent state plus a policy, not a running process.**

- An *instance* is a directory: resolved policy, overlay upper dirs, scratch `$HOME`, logs.
- Each `launch` or `exec` compiles the policy into a fresh `bwrap` (or `srt`) invocation and runs it.
- A *template* is a composable preset. An instance snapshots its resolved template at creation. Dynamic edits go into a separate `overrides.toml`, so `sb rebase` can pull in template updates without losing them.

```
policy (TOML, layered)
   │  resolve: extends → expand tokens → resolve symlinks → sort by specificity
   ▼
Policy IR  (list of PathRule, NetPolicy, EnvPolicy, Limits)
   │
   ├──► BwrapBackend   → bwrap argv   (Linux, native, supports overlay)
   ├──► SrtBackend     → srt settings.json + `srt -- cmd`   (Linux + macOS)
   └──► SeatbeltBackend → SBPL profile + `sandbox-exec -f`   (macOS, native)
```

### Backend capability matrix

| Capability | bwrap (native) | srt | seatbelt (macOS, native) |
|---|---|---|---|
| ro / rw bind | yes | yes (allowRead / allowWrite) | yes |
| deny paths | yes (mask) | yes (denyRead) | yes |
| overlay / tmp-overlay | **yes** (bwrap ≥ 0.11) | no | **no** (seatbelt can neither overlay nor bind-mount; fails closed with an error naming the rule, see section 4) |
| allowlist root | yes | no | yes (reads denied by default; `stat`/path traversal is still allowed everywhere) |
| path remap (`SRC:DST`) | yes | no (fails closed) | no (fails closed; no mount namespace) |
| network `none` | yes (`--unshare-net`) | yes (empty `allowedDomains`) | yes |
| network `full` | yes | **no**: srt's schema rejects wildcard domains, only an explicit domain list works (not expressible in a policy; refused) | yes (`(allow network*)`) |
| sb seccomp filter | yes | no (srt applies its own filtering) | no |
| `[limits]` (memory/tasks/timeout) | yes | **no**: error (refused rather than run unlimited) | **no**: error (same) |
| `nested = true` | yes | ignored, warns only | ignored, warns only |

`backend = "auto"` (also `--backend auto`) picks **bwrap** on Linux when `bwrap` works, and **seatbelt** on macOS (`/usr/bin/sandbox-exec` must exist). srt stays selectable explicitly (`--backend srt`). If `auto` lands on seatbelt and the policy uses overlay, remapped paths or limits, selection fails with an explicit error instead of degrading silently. srt and seatbelt cannot be `execvp`'d (their temp settings/profile and temp dir need cleanup), so sb runs them as child processes and propagates the exit code (`128+N` for signal `N`).

**Seatbelt compilation.** The profile is `(deny default)` plus fixed process/sysctl/mach allowances and read-only system paths needed to exec binaries (`/usr/lib`, `/System/Library`, `/bin`, `/usr/bin`, dyld cache, a few `/dev` nodes and `/etc` files). SBPL is last-match-wins, so path rules are emitted shallow to deep and the deepest rule wins like in sb; glob denies are regexes emitted last. Rules use `subpath` (directories, or paths that do not exist yet), `literal` (existing files) and `regex` (globs), and both a rule path and its `realpath` are covered (seatbelt matches resolved paths). Limitations: `stat`/path traversal is allowed everywhere (file contents are protected, existence is not hidden); there is no private `/tmp` (each run gets a private rw `$TMPDIR`, removed afterwards); no seccomp filter or `[limits]`; no mount namespace, so a rule with `source != path` fails closed, and so does every overlay mode (`overlay`, `file-overlay`, `tmp-overlay`, `tmp-file-overlay`, workspace included): `check_backend` reports an error that names the rule and suggests `ro`/`rw`, or a `platform = "linux"` rule plus a darwin fallback. `sandbox-exec` is deprecated by Apple but still ships.

**Seatbelt base profile (M7.4).** Adapted from the agent-safehouse defaults; every grant carries a `; why` comment in the emitted profile. Beyond the process/mach/sysctl basics it grants only a *subset* of `/System` (`/System/Library`, Preboot, Cryptexes) and `/Library` (Apple, Frameworks, a few preference files), the `/dev` nodes, and selected `/private/etc` files. Toolchain locations (`/opt/homebrew`, `/usr/local`, Command Line Tools) are template rules (`base-macos`), not compiled in.

*Directory listings by `literal`.* Many tools `readdir()` directories they have no business reading: Claude Code lists every ancestor of its cwd at startup and blanks `PATH` when it cannot, XDG-aware tools probe `~/.config` and `~/.cache`. The profile therefore emits `(allow file-read* (literal DIR))` for `/`, `/private`, `/private/var`, `/private/etc`, `/etc`, `/var`, `/dev`, every ancestor of `$HOME`, `$HOME`, `~/.config`, `~/.cache`, and every ancestor of the workspace. A `literal` filter matches the directory entry only, so the directory can be listed (names visible) while nothing inside it becomes readable: `ls ~` works and `cat ~/note.txt` fails unless a rule names it. `~/.local` and `~/.local/share` get no grant because `stat` is already global and is all that probing needs. This replaces the reverted M7.3 `home = "ro-hidden"` approach: nothing walks, snapshots or hides `$HOME`. The listing block is emitted *before* the path rules, so a `deny` rule over a directory still wins. SBPL gotcha: a rule naming a specific operation (`file-read-metadata`, `file-read-data`) beats one naming the wildcard `file-read*` regardless of order, so the global metadata allow never fights the `file-read*` ro/rw/deny rules.

*Keychain.* When a rule under `~/Library/Keychains` exists (the opt-in `keychain` template), the backend also grants the Security framework's Mach services, the MDS database, the per-user `mds` cache dir, `com.apple.security` preferences and the `AppleDatabaseChanged` shm segment (see `keychain-access.md`). Verified with a scratch keychain: `security find-generic-password` and `add-generic-password` work inside the sandbox; without the rule they fail.

*Saved profiles.* `sandbox-exec -f` runs from a persisted file, `$XDG_DATA_HOME/sb/profiles/<template-or-instance>-<YYYYmmdd-HHMMSS>-<sha8>.sb` (0600, dir 0700), with a `latest.sb` symlink; the newest 20 are kept. Cleanup removes the temp dirs, not the profile. `--dry-run`, `policy --show` and any preview build the profile in memory and write nothing; they print the path a real run would use. `sb run/launch/exec -v` and `sb doctor` show where profiles go.

Where a backend cannot honor a rule, the compiler must **fail closed with a clear message**. It never silently drops a rule. `sb policy NAME --backend srt|seatbelt --check` lists what would be lost.

## 3. Path modes (the policy vocabulary)

| Mode | Meaning | bwrap primitive |
|---|---|---|
| `ro` | Read-only bind | `--ro-bind SRC DST` |
| `rw` | Read-write bind | `--bind SRC DST` |
| `overlay` | Reads see the real dir. Writes land in a persistent upper dir. | `--overlay-src`, `--overlay` |
| `tmp-overlay` | Same, but the upper dir is ephemeral. | `--tmp-overlay` |
| `deny` | Path appears nonexistent (masked) | `--tmpfs` over dirs, `--ro-bind /dev/null` over files |

**Source field and projection (bind mounts).** A rule may carry a `source` (TOML; `PathRule.src` in code): the HOST path exposed at the rule's `path`, the SANDBOX path. Without it the mount is the identity. Consumers must keep the two apart: `rule.path` keys the upper/work dirs, snapshots, `PATHS` arguments and `--chdir`; `rule.host_path` is the lower dir, the git repo root, the pin and the commit target. A `deny` applies to its own path and is **projected** onto every sandbox location that exposes the denied host path (glob denies are expanded against the sources). Allows are not projected. The srt backend fails closed on remapped rules. User docs: [TEMPLATES.md](TEMPLATES.md#bind-mounts-srcdst).

**Tokens:** `~`, `$WORKSPACE`, `$HOME`, `@PATH` (expands to every `$PATH` entry), `@harness` (the harness's declared dirs).

**Precedence:** the most specific (longest) path wins. On a tie, `deny` beats `overlay` beats `ro` beats `rw`. Rules are emitted to bwrap sorted by depth, because later mounts shadow earlier ones.

**Root styles**

| Style | How | Use for |
|---|---|---|
| `allowlist` | Build `/` from scratch: `/usr` (ro), `/bin`, `/lib*` symlinks, an `/etc` subset, `/proc`, a minimal `/dev`, tmpfs `/tmp` and `$HOME`. | Untrusted code |
| `permissive` | `--ro-bind / /`, then mask sensitive paths. | Trusted harnesses where compatibility matters |

## 4. Overlay is the killer feature

Three main uses:

1. **Testing installers** (`curl | sh`): `tmp-overlay` on `$HOME` and `/usr/local`, run it, then `sb diff` shows every file touched.
2. **Agent workspaces:** `overlay` on the workspace, then review with `sb diff`, apply with `sb commit [paths]`, or discard with `sb reset`.
3. **Parallel agents:** `sb fork sb1 sb2` clones the upper dirs so each agent has an isolated workspace.

### Persistent-escape files

Files in a writable workspace that the host later *executes* are an escape path. The diff must flag them and require explicit confirmation to commit:

`.git/hooks/*`, `.git/config`, `.envrc`, `.vscode/{tasks,settings,launch}.json`, `.claude/settings*.json`, `.claude/commands/*`, `.mcp.json`, `.bashrc`, `.zshrc`, `.profile`, `config.fish`, `Makefile`, `package.json` (scripts), `pyproject.toml`, `.pre-commit-config.yaml`, and anything executable.

### Layout

```
~/.local/share/sb/instances/<name>/
├── instance.toml      # resolved template snapshot (immutable except via rebase)
├── overrides.toml     # dynamic allow/deny edits
├── upper/<id>/        # overlay upper dirs (one per overlay rule)
├── work/<id>/         # overlayfs workdirs (same fs as upper)
├── home/              # scratch $HOME (if used)
├── logs/
└── state.json         # last launch, stale flag, backend, bwrap version
```

Templates live in `~/.config/sb/templates/*.toml`, with built-ins shipped in the package.

### Caveats

- bwrap overlay flags (`--overlay-src`, `--overlay`, `--tmp-overlay`, `--ro-overlay`) need **bwrap ≥ 0.11**. `sb doctor` checks.
- Unprivileged overlay needs kernel ≥ 5.11.
- Inside a user namespace, overlayfs uses **`user.overlay.*` xattrs** (`userxattr`). The diff tool must parse:
  - whiteouts: char device 0/0
  - opaque dirs: `user.overlay.opaque=y`
  - redirects, if present
- `upper` and `work` must be on the same filesystem and must not be on an overlayfs.
- **Modifying the lower dir while mounted is undefined behavior.** `commit` therefore checks that each lower file's mtime and size are unchanged since launch and reports conflicts. If you keep editing the workspace on the host, use a reflink snapshot instead of an overlay.
- **macOS has no overlayfs and seatbelt cannot bind-mount.** There is no emulation (an APFS `clonefile` emulation was previously tried in M7.2 and removed). On seatbelt every overlay mode (`overlay`, `file-overlay`, `tmp-overlay`, `tmp-file-overlay`, workspace included) and every `SRC:DST` remap is an error-severity issue in `explain.check_backend`, so `sb run`, `sb policy --check`/`--explain`/`--show seatbelt`, `--dry-run`, `sb create` and `--backend auto` fail with a message that names the rule and mode and suggests `ro`/`rw` rules, a `platform = "linux"` rule for the overlay plus a darwin fallback, or a different workspace mode. `sb/backends/clone.py` (M4.3) is a standalone, unwired helper kept as it was before M7.2.

## 5. Gotchas to handle

| Gotcha | Handling |
|---|---|
| `$PATH` entries are full of symlinks (`~/.local/bin` → uv, pipx, mise, cargo, nix dirs) | `resolve` step follows symlinks and mounts the real targets (ro). `sb doctor` reports unresolved links. |
| bwrap can't take globs | Expand at launch. Files created later aren't covered, which is another reason to use overlay and review. |
| Harness needs `~/.aws` but untrusted code mustn't see it | Different cred sets per template. For tool-only sandboxes the harness stays outside (see §8). |
| Env leaks (`AWS_*`, `GITHUB_TOKEN`, ...) | **Env allowlist** (`PATH`, `HOME`, `LANG`, `TERM`, ... plus template additions). Never a denylist. |
| TIOCSTI keystroke injection | `--new-session`. It drops the controlling tty, so interactive runs (stdin and stdout are TTYs) give the sandbox its own pty (`sb/ptybridge.py`). The slave is stdio, a stdlib helper inside the sandbox does `setsid` + `TIOCSCTTY` for job control, and the parent bridges the real tty (raw mode, SIGWINCH). The sandbox only sees the pty slave, so TIOCSTI can inject only into its own pty. This needs `python3` on the sandbox PATH; without it, the shell has no job control. Non-TTY runs are unchanged. |
| Host process visibility / ptrace | `--unshare-pid --proc /proc` |
| Orphans | `--die-with-parent` |
| Dangerous syscalls | seccomp: block `ptrace`, `io_uring_*`, `keyctl`, `userfaultfd`, `kexec_*`, `bpf`, and `unshare`/`clone` with `CLONE_NEWUSER` unless nested sandboxing is wanted |
| Sockets leaking authority | Never mount docker.sock, `SSH_AUTH_SOCK`, dbus, X11 or Wayland unless explicitly added |
| Resource exhaustion | `systemd-run --user --scope -p MemoryMax= -p TasksMax=` if available, else `prlimit` |
| Ubuntu 24.04+ AppArmor blocks unprivileged userns | `sb doctor` detects `kernel.apparmor_restrict_unprivileged_userns` |
| `/dev` | Minimal: `null zero full random urandom tty`, plus `pts` and `shm` |

## 6. Network (v1)

| Mode | Behavior |
|---|---|
| `none` (default) | `--unshare-net`. Only loopback inside. |
| `full` | Shares the host network namespace. DNS comes from `/etc/resolv.conf`, which is ro-bound. |

A later milestone may add a domain-allowlist proxy (the srt design: unix socket bridge plus filtering HTTP/SOCKS proxy). The policy schema reserves `net.mode = "proxy"` and `net.allow = [...]` now. In v1 it's an error with a pointer to this section.

## 7. Dynamic capabilities

bwrap's mount namespace is fixed at launch, so "dynamic" is layered. They're listed in recommended order.

1. **Per-command policy (v1).** A REPL (`sb launch NAME --repl`) runs each command in a fresh bwrap against the *current* policy. `:allow ~/data ro` or `:net full` applies to the next command, with no restart. State lives in the upper dirs, so nothing is lost. Long-lived processes and a bare `bash` session need a restart. `sb status` marks them **stale** (policy hash differs from launch hash).
2. **Hot-add via `nsenter` (experimental, Linux).** `open_tree(OPEN_TREE_CLONE)` on the host, `setns` into the sandbox user and mount namespaces, then `move_mount`. Add-only, and fiddly. Prototype in a late milestone.
3. **FUSE powerbox (stretch, probably Rust).** A policy-enforcing filesystem broker with live allow and deny and per-access prompts. Not in scope for the first versions.
4. **Rejected:** seccomp user-notify on `openat`. It's TOCTOU-prone and not a security boundary.

## 8. Harness integration

- **Whole harness inside the sandbox.** Simplest. If the harness has its own srt sandbox, nested bwrap needs the seccomp filter to allow `CLONE_NEWUSER`, `mount`, `umount2` and `pivot_root`. A template flag `nested = true` does that.
- **Harness outside, tools inside (better security).** The API key never enters the sandbox. Two routes:
  - a `PreToolUse` hook rewriting Bash calls to `sb exec NAME -- bash -c ...`
  - `sb serve`, an exec endpoint on a unix socket (an MCP server is a follow-up)

## 9. Configuration

Layered TOML. Example template, `~/.config/sb/templates/my-sandbox.toml`:

```toml
name    = "my-sandbox"
extends = ["base", "claude", "lang-python", "deny-secrets"]
backend = "bwrap"            # bwrap | srt | auto
root    = "permissive"       # allowlist | permissive

[workspace]
path = "$CWD"
mode = "overlay"             # rw | overlay | ro

[[path]]
path = "~/data/reference"
mode = "ro"

[[path]]
path = "~/.aws"
mode = "deny"

[net]
mode = "none"                # none | full   (proxy reserved)

[env]
allow = ["PATH", "HOME", "LANG", "TERM", "EDITOR"]
set   = { SB_ACTIVE = "1" }

[limits]
memory = "4G"
tasks  = 512
timeout = "2h"
```

Built-in presets:

| Preset | Contents |
|---|---|
| `base` | ro system dirs, `@PATH`, tmpfs `/tmp`, `/proc`, minimal `/dev`, net none, env allowlist |
| `claude`, `codex` | Agent executable and temporary agent directory overlays on top of `base-coding-agent` |
| `opencode` | `~/.config/opencode`, `~/.local/share/opencode` |
| `aws-ro` | `~/.aws` (ro) |
| `lang-python` / `lang-node` / `lang-rust` | caches and toolchain dirs (`~/.cache/uv`, `~/.npm`, `~/.cargo`, `~/.rustup`, ...) |
| `git` | `~/.gitconfig` (ro) |
| `deny-secrets` | `~/.ssh`, `~/.gnupg`, `~/.netrc`, browser profiles, `~/.config/gcloud`, keyrings, shell history, `**/.env*` |
| `untrusted` | allowlist root, `overlay` workspace (reviewable; `sb run` makes it ephemeral), empty scratch `$HOME` (the real home is not exposed), net none, strict env, seccomp, limits |

## 10. CLI sketch

```
sb run -t untrusted -- ./thing        # one-shot, ephemeral (the most common)
sb template ls | show | new | edit
sb create NAME [-t TEMPLATE] [--workspace .] [--backend bwrap|srt|seatbelt]
sb launch NAME [--repl] [-- cmd]      # default: a shell
sb exec NAME -- cmd
sb ps | status [NAME]
sb allow NAME PATH [--ro|--rw|--overlay]
sb deny  NAME PATH
sb net   NAME none|full
sb policy NAME [--explain PATH] [--backend srt|seatbelt --check]
sb diff NAME [--stat]
sb commit NAME [PATHS...] [--allow-flagged]   # flagged files need a TTY prompt or --allow-flagged; --yes never covers them
sb reset NAME [PATHS...]
sb fork NAME NEW
sb rebase NAME
sb rm NAME
sb learn -- cmd                       # trace file/network access, propose a policy
sb doctor
```

`sb learn` runs the program under `strace -f -e trace=%file,%network` inside a permissive sandbox, then emits a minimal preset (like firejail `--build` or `aa-genprof`).

## 11. Implementation language

**Python 3.11+, stdlib only** (`tomllib`, `argparse`, `subprocess`, `os`), run through `uv`, in a single package `sb/`. The hot path is policy resolution, building argv and `exec`, so Python is adequate. Rust is a later option for seccomp, FUSE and static distribution. Shell only for thin shims.

Suggested layout:

```
sb/
  __init__.py  __main__.py  cli.py
  policy.py     # TOML load, extends, token expansion, IR dataclasses, precedence
  resolve.py    # PATH symlink resolution, glob expansion
  backends/{base,bwrap,srt,seatbelt,clone}.py
  instance.py   # create/state/paths/overrides/fork/rebase
  overlay.py    # upperdir walking, whiteouts, diff, commit, reset
  doctor.py  repl.py  learn.py
  templates/*.toml
tests/
```

## 12. Testing strategy

- Unit tests for the policy engine (precedence, tokens, extends) with no bwrap needed.
- Golden tests for argv compilation.
- Integration tests (skipped automatically when `bwrap` or userns is unavailable) that assert real behavior: write blocked, deny hides, overlay captures writes, net none blocks.
- Overlay diff tests against real upper dirs from a bwrap run.

## 13. Git workspaces (overlay mode)

When the workspace is a git repository, overlay mode needs git-specific handling, because a file-level overlay knows nothing about commits, refs or the index. This section describes the semantics `sb` implements (milestone M5). A materialized-checkout design is deliberately **not** implemented; see "Backlog" below.

### How each kind of file is handled

The sandbox sees the live real working tree as the overlay's lower dir. Writes go to the instance's upper dir, never to the real dir.

| Kind of file in the real repo | In the sandbox | Coming back to the host |
|---|---|---|
| Tracked, unchanged | Visible from the real tree (lower). Edits are copied up into the upper dir. | `sb commit` applies the file-level change as an uncommitted modification. |
| Tracked, modified (uncommitted) | Visible as it is **right now** in the real tree. It is not a frozen snapshot, so later host edits also show through until the file is copied up. | Same as above. The conflict check reports files changed on the host since the instance first diverged from them. |
| Untracked, not ignored | Visible, same as tracked. | `sb commit` applies new files. `sb git-fetch --wip` also carries them as a commit. |
| Ignored (build output, `node_modules`, logs, `.env`) | Visible (copy-on-write). `deny-secrets` globs still hide secrets. Writes stay in the upper dir. | **Not applied by `sb commit` by default.** Shown in `sb diff` as `ignored`. `--include-ignored` opts in. |
| `.git/` internals (index, refs, objects, HEAD, logs, hooks, config) | Visible from the real repo. Writes, including every `git commit` made in the sandbox, are copied up into the upper dir, so the **real `.git` is never written by the sandbox**. | **Never applied by `sb commit`** (at any depth, so submodule git dirs are covered). `sb reset` discards them. They come back only through `sb git-fetch`. |
| Commits made inside the sandbox | Live in the upper dir's `.git`. | `sb git-fetch NAME` imports them as `refs/sb/NAME/heads/*` and `refs/sb/NAME/tags/*`. Nothing outside objects and refs crosses over. Hooks and config never do. |
| Uncommitted and untracked work, as git data | Upper-dir files. | `sb git-fetch --wip` records it as `refs/sb/NAME/wip` (a commit built from a temporary index inside the sandbox). |

Because each instance's refs are namespaced under `refs/sb/NAME/`, two instances that both commit to `main` do not collide. Merge or cherry-pick with ordinary git.

Use **either** `sb git-fetch` **or** `sb commit` for a given change, not both. `sb diff` summarizes unfetched commits (`git: 2 commits ahead of base; use sb git-fetch`), and `sb commit` warns when unfetched commits exist.

### Base stability caveats

- **The base is not frozen.** The lower dir is the live working tree. Switching branches, pulling, rebasing or committing on the host while an instance exists changes files underneath it. Overlayfs treats changes to the lower dir while mounted as undefined behavior. The commit-time conflict check catches *overwrites*, but nothing prevents drift or mixed views.
- **Do not switch branches in the real repo after creating a sandbox.** `sb create` prints this warning for git workspaces. It then offers (y/n, interactive only) to install a `post-checkout` hook in the real repo that warns when a branch switch happens while sandboxes are still attached. The hook is a static POSIX sh block (installed with `sb git-hook install`, honoring `core.hooksPath`, appended to an existing safe hook rather than replacing it, removed when the last sandbox is removed). It only fires for branch checkouts that change the commit (`$3 = 1` and old != new HEAD), so `git checkout -b new` at the same commit stays silent, and it never fails a checkout. It is never installed non-interactively. It reads the base pins (`refs/sb/*/base`), so it needs no `sb` binary. Hooks that end in `exec` or `exit` are never modified; `sb` prints manual instructions instead.
- **Copied-up files stay old.** Once a file is copied up (for example `.git/index` or a branch ref), the instance keeps its own version, even if the host later changes the original.
- **Branch recorded at creation.** `sb create` records the real repo's HEAD ref and commit. `sb launch` and `sb exec` warn if the real repo is now on a different branch.

### Garbage-collection caveats

- **Pin the base.** `sb create` runs the equivalent of `git update-ref refs/sb/NAME/base HEAD` in the real repo. Without it, amending or rebasing on the host and then running `git gc` can prune commits that the instance's new commits are built on. `sb rm` removes the pin.
- **No auto-gc in the sandbox.** The sandbox environment sets `gc.auto=0` and `maintenance.auto=false`, so a `git commit` cannot trigger a repack that rewrites many lower files through the overlay.
- **Do not run `git gc`, `git repack` or `git maintenance` on the real repo while sandboxes are attached.** They delete and replace loose objects and pack files in the lower dir, which is undefined behavior for overlayfs. Note that host-side `git commit` can trigger auto-gc. Consider `git config gc.auto 0` while instances are attached. `sb doctor` and `sb status` should say when pins exist.
- **Fetched objects are untrusted.** `sb git-fetch` verifies the bundle and fetches with `transfer.fsckObjects=true`. The host never runs git inside the instance's repo, because its config could execute commands (`core.fsmonitor`, `core.sshCommand`). Git runs inside the sandbox to create the bundle, and in the real repo to import it.

### Backlog (not implemented, not scheduled)

A **materialized checkout** mode would give each instance a private git dir with the real object store as a read-only alternate, a fixed base commit, and a checked-out worktree bind-mounted at the real workspace path. It would provide:

- a stable base that does not drift, and no dependence on the live lower dir;
- `--clean`: no untracked or ignored files from the real dir;
- `--ignored=cow|snapshot|none` for build artifacts, and carrying uncommitted tracked changes in as a snapshot (`git stash create`).

It depends on bind mounts whose source differs from the destination (with deny rules projected through the remap) so that absolute paths in venvs and build caches stay valid. That prerequisite now exists (§3, M6.2/M6.3: `SRC:DST`, remap-aware diff/commit/git-fetch/fork/rebase), so a materialized checkout can be mounted at the real workspace path. The overlay-based design above is the intended approach until drift or the missing clean mode causes real problems.
