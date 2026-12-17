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
extends     = ["base", "claude", "lang-python", "git", "deny-secrets"]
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
| `backend` | `auto` (default; picks `bwrap` on Linux), `bwrap`, or `srt`. |
| `root` | `allowlist`: build `/` from scratch (`/usr`, `/bin`, minimal `/etc`, scratch `$HOME`). Use for untrusted code. `permissive`: `--ro-bind / /` and mask secrets. Use for trusted harnesses. |
| `nested` | `true` lets the sandbox create user namespaces (for harnesses that sandbox themselves). Off by default. |
| `[workspace]` | The working directory: `path` and `mode`. |
| `[[path]]` | Extra rules: `path` and `mode`. Repeatable. |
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
| `deny` | Hidden: the path appears not to exist |

When several rules match a path, the most specific (longest) path wins. On a tie, `deny` beats `overlay` beats `ro` beats `rw`. In a one-shot `sb run`, every `overlay` becomes `tmp-overlay`.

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

## Environment variables

Only variables listed in `env.allow` are passed in. Even then, anything that looks like a secret (`AWS_*`, `*_TOKEN`, `*_SECRET`, `*_API_KEY`, `SSH_AUTH_SOCK`, ...) is dropped unless you also list it in `env.allow_secrets`. Values in `env.set` are always applied.

## Built-in templates

| Template | Purpose |
|---|---|
| `base` | Read-only system dirs and `$PATH`, no network, env allowlist |
| `untrusted` | Allowlist root, reviewable workspace overlay, empty scratch `$HOME`, no network, limits |
| `deny-secrets` | Hides `~/.ssh`, `~/.gnupg`, `~/.netrc`, cloud config, browser profiles, keyrings, shell history, `**/.env*` |
| `claude`, `opencode` | The harness's own state directories (read-write) |
| `aws-ro` | `~/.aws`, read-only |
| `git` | `~/.gitconfig`, read-only |
| `lang-python`, `lang-node`, `lang-rust` | Toolchains and caches |
| `my-sandbox` | Example: trusted harness with an overlay workspace |

## Instances and templates

`sb create` copies the fully resolved template into the instance. Later edits to the template don't change existing instances until you run `sb rebase NAME`. Edits made with `sb allow`, `sb deny`, `sb unset` and `sb net` are kept separately in the instance's `overrides.toml` and survive a rebase.
