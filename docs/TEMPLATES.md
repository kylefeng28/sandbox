# Template reference

A template is a TOML file describing what a sandbox may access. Templates are looked up in `~/.config/sb/templates/NAME.toml` first (`$XDG_CONFIG_HOME` is honored), then in the built-ins shipped with `sb`. A user template with the same name as a built-in shadows it.

```sh
sb template ls                    # names and where they come from
sb template show NAME             # the TOML source
sb template show NAME --resolved  # the flattened result after extends/unset
sb policy -t NAME --explain PATH  # why a path is allowed or denied, and by which template
```

## Example

```toml
description = "Python work with a reviewable workspace"
extends     = ["base", "lang-python", "git", "deny-secrets"]
backend     = "bwrap"            # bwrap | srt | auto
root        = "permissive"       # allowlist | permissive

[workspace]
path = "$CWD"
mode = "overlay"                 # rw | overlay | tmp-overlay | ro

[[path]]
path = "~/data/reference"
mode = "ro"

[net]
mode = "none"                    # none | full

[env]
allow = ["EDITOR"]
set   = { SB_ACTIVE = "1" }

[limits]
memory  = "4G"
tasks   = 512
timeout = "2h"
```

## Keys

| Key | Meaning |
|---|---|
| `name`, `description` | Informational. `description` shows in `sb template ls`. |
| `extends` | List of base templates, applied in order. Later ones and the file itself override earlier ones. |
| `backend` | `auto` (default; picks `bwrap` on Linux and `seatbelt` on macOS), `bwrap`, `seatbelt` or `srt`. |
| `root` | `allowlist`: build `/` from scratch (`/usr`, `/bin`, minimal `/etc`, scratch `$HOME`). Use for untrusted code. `permissive`: `--ro-bind / /` and mask secrets. Use for trusted harnesses. |
| `nested` | `true` allows user namespace creation and the mount operations needed by nested Bubblewrap. Off by default, enabled in `base-coding-agent`. |
| `[workspace]` | The working directory: `path` and `mode`. |
| `[[path]]` | Extra rules: `path` and `mode`, optionally `source`, `recursive` (unset) and `platform` (see [below](#platform-conditional-rules)). Repeatable. |
| `[net]` | `mode = "none"` or `"full"`. `"proxy"` is reserved and rejected. |
| `[env]` | `allow` (variables passed through), `set` (variables forced), `allow_secrets` (see below). |
| `[limits]` | `memory`, `tasks`, `timeout` (`30s`, `10m`, `2h`). Enforced with `systemd-run --user` when available, otherwise a weaker `prlimit` fallback with a warning. |

Unknown keys are errors, with a suggestion.

## Path modes

| Mode | Meaning |
|---|---|
| `ro` | Read-only |
| `rw` | Read-write on the real path |
| `overlay` | Reads see the real directory, writes land in a persistent overlay you review with `sb diff` |
| `tmp-overlay` | Same, but discarded when the command exits |
| `file-overlay` | Start with a private writable copy of a regular file and retain changes in the instance |
| `tmp-file-overlay` | Discard the private file copy when the command exits |
| `deny` | Hidden: the path appears not to exist |

When several rules match a path, the most specific (longest) path wins. On a tie, `deny` beats all overlay modes, which beat `ro` beats `rw`. In a one-shot `sb run`, `overlay` becomes `tmp-overlay` and `file-overlay` becomes `tmp-file-overlay`.

The four overlay modes need the bwrap backend. macOS seatbelt can neither overlay nor bind-mount, so a policy with an overlay mode (the `[workspace]` included) is rejected there with an error that names the rule. Use `ro`/`rw` rules instead, or keep the overlay in a rule with `platform = "linux"` and add a darwin fallback rule.

Use `overlay` and `tmp-overlay` only for directories. For regular files in existing templates, switch to `file-overlay` or `tmp-file-overlay`. In an allowlist
instance, a standalone `file-overlay` file under scratch home is copied once into
the private home. Applications can atomically replace it or delete it. These
copies are separate from directory `diff`, `commit` and `reset`. A matching
parent overlay handles its files directly. One-shot runs copy files into
temporary storage. Where the parent cannot safely hold a private copy, sb
bind-mounts a writable copy instead. In-place writes work there, but replacing
or deleting the mount point can fail.

## Bind mounts (SRC:DST)

A rule can expose a host directory at a **different** path inside the sandbox. `path` is the sandbox path and `source` is the host path. The key applies to `[workspace]` and to `[[path]]`:

```toml
[workspace]
source = "~/proj"        # host directory...
path   = "/workspace"    # ...appears here
mode   = "overlay"

[[path]]
path   = "/data"
source = "~/datasets/v2"
mode   = "ro"
```

On the CLI use `SRC:DST` (escape a literal colon in a path as `\:`):

```sh
sb run --workspace ~/proj:/workspace -t untrusted -- make test
sb create agent -t untrusted --workspace ~/proj:/workspace
sb allow agent ~/data:/data --ro          # grant a bind mount
sb revoke agent /data                     # revoke by the SANDBOX path
```

Everything that talks about "the path" in a rule (`sb diff`, `sb commit PATHS`, `--explain`) uses the **sandbox** path. `sb status` and `sb ps` show `SRC -> DST`. `sb commit` writes into SRC, never into DST on the host. A git workspace is pinned and fetched in SRC.

A typical use is a venv or build cache with absolute paths baked in: copy the tree, then mount the copy at the original path (`--workspace /copy:/orig`) and the absolute references keep resolving.

**Deny rules are projected.** A `deny` applies to its own path **and** to every sandbox location that exposes the denied host path. If `~` is mounted at `/mnt/h`, `deny ~/.ssh` also hides `/mnt/h/.ssh`. Glob denies (`**/.env*`) are expanded against the source directories.

**Not supported**

- The `srt` backend (it cannot remap paths). It fails closed with a clear error; use bwrap or mount at the original path.
- `sb allow` with a relative SRC (only `--workspace` accepts one).
- Sources or destinations that are globs or `@` tokens, a `deny` or `unset` rule with a `source`, and mounting over `/proc`, `/dev` or `/`.
- Projection of *allows*: granting `~/proj` at `/a` does not make `/b` (another mount of a parent) readable.
- `sb learn --workspace SRC:DST`.

## Tokens and globs

| Token | Expands to |
|---|---|
| `~`, `$HOME` | Your home directory |
| `$CWD`, `$WORKSPACE` | The current directory / the workspace path |
| `@PATH` | Every directory in `$PATH` (symlink targets such as uv or mise installs are mounted too) |

Relative paths are rejected. `deny` rules may use globs such as `**/.env*`. They are expanded when the sandbox starts, so files created later aren't covered. That is another reason to review overlay changes.

## Extending and removing rules

Rules from `extends` accumulate. To remove a rule you inherited, use `unset`:

```toml
extends = ["untrusted"]        # includes deny-secrets

[[path]]
path = "~/.mozilla"            # I want this one readable
mode = "unset"                 # drops earlier rules with exactly this path
# recursive = true             # also drops rules beneath it
```

- It affects only rules from bases and earlier entries in the same file. Rules added after it stay.
- Unsetting a `deny` is allowed, and `sb policy --explain` shows who removed it.
- It works in an instance's overrides too: `sb unset NAME PATH [--recursive]`, and `sb revoke NAME PATH` undoes it.
- You can't unset the workspace. Change `[workspace]` instead.

## Platform-conditional rules

A `[[path]]` entry (including `mode = "unset"`) may carry `platform = "darwin"`, `platform = "linux"` or a list such as `["linux", "darwin"]`. The entry applies only on those hosts; elsewhere it is dropped while the template is parsed, so merging, `unset`, `--explain`, previews and instance snapshots only ever see the active rules. Entries without `platform` apply everywhere, so existing templates behave exactly as before.

```toml
[[path]]
path = "~/.cache/pip"
mode = "rw"

[[path]]
path = "~/Library/Caches/pip"      # only exists on macOS
mode = "rw"
platform = "darwin"
```

- Choice made: a per-entry key rather than `[darwin]`/`[linux]` sub-tables or an `extends-if`, because rules stay next to the thing they refine, the existing merge order (`extends`, then file order) is unchanged, and there is one new key to learn. Scalars (`backend`, `net`, `[env] set`) are not conditional; when an agent needs a different backend or `PATH` on macOS, use a small overlay template that `extends` it (`claude-macos`, `codex-macos`) and `unset`s what seatbelt cannot do.
- Typos are errors (`platform = "darwn"`: did you mean `'darwin'`?), and an entry is validated even where it is inactive.
- Rules skipped on this host are kept as provenance only: `sb policy --explain PATH` ends with an `inactive:` line naming a skipped rule that would cover the path, and `Policy.inactive` lists them. They are never part of the policy hash.
- **Instances freeze the platform.** `sb create` snapshots the *resolved* policy, which contains only the active rules, so a snapshot behaves the same wherever it is read. Run `sb rebase NAME` to re-resolve a template on the current host.
- Tests and tools can resolve for another platform: `load_policy(..., platform="darwin")`.

On macOS, two things are not path rules and so live in the backend, not the templates: the directory-listing grants (`readdir` on `/`, ancestors of `$HOME`, `~/.config`, ...) and the Keychain IPC, which is granted when a rule opens `~/Library/Keychains` (see [`keychain`](#built-in-templates) and DESIGN §2).

## Environment variables

Only variables listed in `env.allow` are passed in. Even then, anything that looks like a secret (`AWS_*`, `*_TOKEN`, `*_SECRET`, `*_API_KEY`, `SSH_AUTH_SOCK`, ...) is dropped unless you also list it in `env.allow_secrets`. Values in `env.set` are always applied.

## Built-in templates

| Template | Purpose |
|---|---|
| `base` | Read-only system dirs and `$PATH`, no network, env allowlist |
| `base-macos` | `base` plus Homebrew, `/usr/local`, Command Line Tools (darwin rules; `backend = "auto"`) |
| `untrusted` | Allowlist root, reviewable workspace overlay, empty scratch `$HOME`, no network, limits |
| `coding-agent` | Combines `claude`, `codex` and `opencode`, including their logins |
| `deny-secrets` | Hides `~/.ssh`, `~/.gnupg`, `~/.netrc`, cloud config, browser profiles, keyrings, shell history, `**/.env*` |
| `base-coding-agent` | Scratch home, workspace overlay, read-only Git files, temporary uv, Cargo and npm cache overlays, full network |
| `codex`, `claude` | Extend `base-coding-agent` with the corresponding executable and [instance-local agent directory overlay](HARNESS.md#coding-agent-profiles) |
| `opencode` | OpenCode binaries, isolated configuration and data |
| `aws-ro` | `~/.aws`, read-only |
| `git` | `~/.gitconfig`, read-only; on macOS also Command Line Tools and global ignore/attributes files |
| `ssh` | `~/.ssh/config`, `config.d`, `known_hosts`, `allowed_signers` and `/etc/ssh`, read-only; never private keys |
| `keychain` | macOS only: read/write `~/Library/Keychains`. Opt-in, because the sandbox can then use the login keychain |
| `claude-macos`, `codex-macos` | The agents on macOS: extend `claude` / `codex`, switch to `backend = "auto"`, add `base-macos`, `git`, `ssh` (and `keychain` for Claude), replace remaps and file overlays seatbelt cannot do, and use a `rw` workspace instead of an overlay (seatbelt has no overlays) |
| `lang-python`, `lang-node`, `lang-rust` | Toolchains and caches (macOS adds `~/Library/Caches/...`, `~/Library/Python`, Command Line Tools) |
| `my-sandbox` | Example: trusted harness with an overlay workspace |

## Instances and templates

`sb create` copies the fully resolved template into the instance. Later edits to the template don't change existing instances until you run `sb rebase NAME`. Edits made with `sb allow`, `sb deny`, `sb unset` and `sb net` are kept separately in the instance's `overrides.toml` and survive a rebase.
