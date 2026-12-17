# Tasks

Tracking doc for subagents. See [`DESIGN.md`](DESIGN.md) for the full design.

**Conventions**

- Status: `[ ]` todo, `[~]` in progress, `[x]` done, `[-]` removed or superseded. Update this file in the same change as the work.
- Each task has an ID, an owner area (the files it may touch), and acceptance criteria. Stay in your owner area to avoid merge conflicts between parallel agents.
- Python 3.11+, stdlib only. Run tests with `uv run python -m unittest discover -s tests` (or `python3 -m unittest`).
- Integration tests must skip cleanly when `bwrap` or unprivileged userns is unavailable.
- Never delete or overwrite anything outside the repo and `$TMPDIR`. Tests use temp dirs and set `XDG_DATA_HOME` and `XDG_CONFIG_HOME` to them.

## M0: Skeleton, policy engine, bwrap `run`

| ID | Status | Task | Owner files | Acceptance |
|---|---|---|---|---|
| M0.1 | [x] | Project skeleton: `pyproject.toml`, `sb/` package, `python -m sb`, argparse CLI stubs for all commands in DESIGN §10 | `pyproject.toml`, `sb/__init__.py`, `sb/__main__.py`, `sb/cli.py` | `python -m sb --help` lists all commands. Unimplemented ones exit with code 2 and "not implemented". |
| M0.2 | [x] | Policy IR + TOML loader: dataclasses (`PathRule`, `NetPolicy`, `EnvPolicy`, `Limits`, `Policy`), `extends` resolution with cycle detection, token expansion (`~ $WORKSPACE $HOME $CWD @PATH`), precedence per DESIGN §3, policy hash | `sb/policy.py`, `tests/test_policy.py` | Unit tests cover precedence, ties, extends, cycles, tokens. |
| M0.3 | [x] | Built-in templates: `base`, `claude`, `opencode`, `aws-ro`, `lang-*`, `git`, `deny-secrets`, `untrusted`, plus a `my-sandbox` example. Lookup order: user dir, then built-ins. | `sb/templates/*.toml`, `sb/templates.py`, `tests/test_templates.py` | Every built-in loads and resolves. Nonexistent paths are tolerated. |
| M0.4 | [x] | Path resolver: follow symlinks for `@PATH` entries and mount real targets ro, glob expansion for deny patterns, and skip missing paths | `sb/resolve.py`, `tests/test_resolve.py` | Test with a temp tree containing symlink chains. |
| M0.5 | [x] | bwrap backend: IR → argv for `allowlist` and `permissive` roots, all path modes, env allowlist, `--unshare-all --die-with-parent --new-session`, net none/full, minimal `/dev`, `/proc` | `sb/backends/base.py`, `sb/backends/bwrap.py`, `tests/test_bwrap_argv.py` | Golden argv tests. Mount ordering by depth. |
| M0.6 | [x] | `sb run -t TEMPLATE [--workspace DIR] -- cmd` one-shot (tmp-overlay or ephemeral state), plus `sb doctor` (bwrap ≥ 0.11, userns, kernel, AppArmor restriction, srt and strace presence, overlay support probe) | `sb/cli.py` (run/doctor wiring only), `sb/doctor.py`, `tests/test_integration_run.py` | Integration tests: write outside the workspace is blocked, `~/.ssh` is hidden, net none blocks, workspace is writable in `rw` mode. |
| M0.7 | [x] | `sb template ls\|show\|new\|edit` (last CLI stub removed) | `sb/template_cmd.py`, `sb/cli.py` (template wiring only), `tests/test_template_cmd.py`, `tests/test_cli.py` | ls lists name/source/description, show `--resolved` flattens, new refuses overwrite, edit copies built-ins and validates. |

## M1: Instances and overlay

| ID | Status | Task | Owner files | Acceptance |
|---|---|---|---|---|
| M1.1 | [x] | Instance store: `create`, `rm`, `ps`, `status`, layout per DESIGN §4, `instance.toml` snapshot, `overrides.toml`, `state.json`, policy hash, stale detection | `sb/instance.py`, `tests/test_instance.py` | Create/rm round trip. XDG paths honored. |
| M1.2 | [x] | `launch` and `exec` on instances: compile via backend with persistent overlay upper/work dirs, record launch hash and a lower-file snapshot (mtime, size) for later conflict checks | `sb/launch.py`, `sb/backends/bwrap.py` (overlay parts only), `tests/test_launch.py` | Writes through an overlay land in `upper/` and the lower stays untouched. |
| M1.3 | [x] | Overlay walker and diff: parse upper dirs (added, modified, deleted via whiteout char dev 0/0, opaque dirs via `user.overlay.opaque`), `sb diff [--stat]` with unified text diffs, and flagging of persistent-escape files (DESIGN §4) | `sb/overlay.py`, `tests/test_overlay_diff.py` | Tests use real upper dirs produced by a bwrap run (skip if unavailable) plus synthetic fixtures. |
| M1.4 | [x] | `commit [PATHS]` and `reset [PATHS]`: apply to the lower, delete for whiteouts, conflict check against the launch snapshot, confirmation for flagged files unless `--yes`, atomic-ish copy preserving mode | `sb/overlay.py` (commit/reset), `tests/test_overlay_commit.py` | Conflict detected when the lower changed. Flagged files need confirmation. |
| M1.6 | [x] | **Bug:** a rule whose path is a symlink (e.g. `~/.claude` → `~/dotfiles/llm/claude`) makes bwrap fail with "Can't mount on symlink destination". Mount the real target at its real path and recreate the symlink at the rule path (`--symlink`), or otherwise handle it. Found by end-to-end run. | `sb/backends/bwrap.py`, `tests/test_bwrap_argv.py` | Golden and integration tests with a symlinked rule path, plus the end-to-end `create`/`exec`/`diff`/`commit` flow succeeding with the `my-sandbox` template on this machine. |
| M1.7 | [x] | Interactive `launch`: `--new-session` removes the controlling TTY so shells have no job control. Run interactive shells through a pty (stdlib `pty`) bridged to the user's terminal, and document the TIOCSTI trade-off. | `sb/launch.py`, `sb/backends/bwrap.py` (flag only), `tests/test_launch_pty.py` | Interactive shell has job control. Non-interactive runs keep `--new-session`. |
| M1.5 | [x] | `fork` (clone upper dirs, preferring reflink via `cp --reflink=auto`) and `rebase` (re-resolve the template, keep overrides) | `sb/instance.py` (fork/rebase), `tests/test_fork.py` | The forked instance sees the parent's changes and diverges independently. |

## M2: Hardening

| ID | Status | Task | Owner files | Acceptance |
|---|---|---|---|---|
| M2.1 | [x] | Strict env handling: allowlist enforcement, `set`, and scrubbing of well-known secret vars, with tests proving `AWS_*` and `GITHUB_TOKEN` don't leak | `sb/backends/bwrap.py` (env only), `tests/test_env.py` | Integration test. |
| M2.2 | [x] | seccomp filter generation without external deps (hand-built classic BPF, passed via `--seccomp FD`), the blocklist from DESIGN §5, and a `nested` flag | `sb/seccomp.py`, `tests/test_seccomp.py` | Blocked syscalls return EPERM inside the sandbox. A normal workload (python, git, gcc) still runs. |
| M2.3 | [x] | Resource limits: `systemd-run --user --scope` wrapper with a `prlimit` fallback, `timeout` | `sb/limits.py`, `tests/test_limits.py` | A memory or time limit kills a runaway process. |

## M3: Dynamic policy and tooling

| ID | Status | Task | Owner files | Acceptance |
|---|---|---|---|---|
| M3.1 | [x] | `allow`, `deny`, `net` commands editing `overrides.toml`, with a stale marker on running sandboxes | `sb/cli.py` (those commands), `sb/instance.py` (overrides API), `tests/test_overrides.py` | The policy hash changes and `status` shows stale. |
| M3.2 | [x] | `policy --explain PATH` (which rule decided, and why) and `policy --backend X --check` | `sb/explain.py`, `tests/test_explain.py` | Output names the winning rule and the layers it came from. |
| M3.3 | [x] | REPL: `sb launch NAME --repl`, per-command bwrap against the current policy, with `:allow :deny :net :policy :diff :commit :reset :quit` | `sb/repl.py`, `tests/test_repl.py` | Scripted stdin test: `:allow` takes effect on the next command. |
| M3.4 | [x] | `learn`: run under strace inside a permissive sandbox, parse the trace, and emit a minimal template TOML | `sb/learn.py`, `tests/test_learn.py` | Output template runs the same command successfully. |

## M4: srt backend and platform work

| ID | Status | Task | Owner files | Acceptance |
|---|---|---|---|---|
| M4.1 | [x] | srt backend: IR → srt settings JSON (read the srt README and source for the schema), run via `srt --settings`, and report rules it can't honor (overlay, allowlist root) with an error or a documented emulation | `sb/backends/srt.py`, `tests/test_srt_backend.py` | Golden JSON tests. An integration test is skipped if `srt` is missing. |
| M4.2 | [x] | Backend selection (`auto`) and `--backend` flag plumbing | `sb/backends/__init__.py`, `sb/cli.py` (flag only) | `auto` prefers bwrap on Linux and srt on macOS. |
| M4.3 | [x] | macOS overlay emulation: APFS `clonefile` copy of the workspace, with diff and commit reusing `overlay.py` interfaces | `sb/backends/clone.py` | Documented and unit tested with mocks. Can't be exercised on Linux. |
| M4.4 | [x] | `sb serve` (unix-socket exec endpoint) and a Claude Code `PreToolUse` hook example | `sb/serve.py`, `docs/HARNESS.md` | A client can exec in an instance over the socket. |
| M4.5 | [x] | Experimental hot-add via `nsenter` and `open_tree`/`move_mount` | `sb/hotadd.py`, `docs/HOTADD.md` | A documented prototype. It may conclude "not viable". |

## M5: Git-aware overlay workspaces

Semantics are specified in DESIGN §13 (file-kind table, base-stability and gc caveats). Overlay-based only: no worktrees, no private git dirs.

| ID | Status | Task | Owner files | Acceptance |
|---|---|---|---|---|
| M5.1 | [x] | `sb diff/commit/reset` git handling: skip `.git/` internals at any depth in `commit` (never applied), `reset` discards them, git-ignored paths not applied by default (`--include-ignored` opt-in; classify with `git check-ignore -z --stdin` run in the REAL repo, never in the upper dir), `diff` shows `ignored`/`.git` entries as a summary plus `git: N commits ahead of base` instead of binary noise, `commit` warns when unfetched commits exist | `sb/gitws.py` (detection and classification helpers), `sb/overlay.py` (minimal hooks), `sb/cli.py` (diff/commit/reset only), `tests/test_git_overlay.py` | Hooks and config in the upper dir are never applied. Ignored build output is not applied by default. Nested `.git` is skipped. |
| M5.2 | [x] | `sb git-fetch NAME [--wip] [--prefix]`: run `git bundle create` inside the sandbox (never run git inside the instance's repo on the host), `git bundle verify` plus fetch with `transfer.fsckObjects=true` in the real repo into `refs/sb/NAME/heads/*` and `refs/sb/NAME/tags/*`, `--wip` builds a commit from a temporary index inside the sandbox into `refs/sb/NAME/wip` | `sb/gitfetch.py`, `sb/cli.py` (new `git-fetch` subparser only), `tests/test_git_fetch.py` | Two instances committing to `main` produce separate namespaced refs. Hooks and config never cross. A bundle with malformed objects is rejected. |
| M5.3 | [x] | Base pin and drift detection: `create` records HEAD ref and commit in state and creates `refs/sb/NAME/base` in the real repo, `rm` deletes the pin, sandbox env sets `gc.auto=0` and `maintenance.auto=false` (via `GIT_CONFIG_COUNT`), `launch/exec` warn when the real repo's branch differs from the recorded one, `status`/`doctor` report pins and the gc caveat | `sb/gitpin.py` (pin and drift helpers), `sb/instance.py` (create/remove hooks only), `sb/launch.py` (env and warning only), `sb/doctor.py`, `tests/test_git_pin.py` | The pin survives an amend plus `git gc` on the host. The sandbox env has `gc.auto=0`. The warning appears after `git checkout other`. |
| M5.4 | [x] | End-to-end tests and docs: two instances committing to one repo then fetching and merging, malicious `.git/config` and hooks in the upper dir, amended-then-gc'd base, the DESIGN §13 table verified by test, `docs/HARNESS.md` git workflow section | `tests/test_git_e2e.py`, `docs/HARNESS.md` | Each table row in DESIGN §13 has a test. |
| M5.6 | [x] | `fork` pins `refs/sb/NEW/base` at the parent's recorded `git_base_commit` (not the repo HEAD), with rollback on failure; missing parent pin still pins if the object exists, else warns; `rebase` leaves pins alone | `sb/forkrebase.py`, `tests/test_fork.py` | The fork's pin survives `git gc --prune=now` after the base moved; `sb rm` of the fork removes only its own pin. |
| M5.5 | [x] | Branch-switch warning and `post-checkout` hook: `sb create` in a git workspace prints the "do not switch branches" warning, then (interactive only) asks y/n to install a managed `post-checkout` hook in the real repo (honor `core.hooksPath`, never overwrite an existing hook: add a marked block, or print manual instructions if unsafe). The hook is a static POSIX sh script that finds attached instances through `git for-each-ref refs/sb/*/base` (no `sb` binary needed) and warns on branch checkouts (`$3 = 1`, old HEAD != new HEAD). Also `sb git-hook install\|uninstall\|status`. Remove the managed block when the last pin is removed. Non-interactive: never install, print how. | `sb/githook.py`, `sb/cli.py` (new `git-hook` subparser), `sb/instance.py` (create/remove prompt only), `tests/test_git_hook.py` | A real repo test: create, install, `git checkout -b x` prints the warning, `sb rm` removes the block. An existing user hook is preserved. |

## M6: Path remapping and template unset

| ID | Status | Task | Owner files | Acceptance |
|---|---|---|---|---|
| M6.1 | [x] | Template **unset**: a child template can remove a path rule inherited from a base (`[[path]] path = "~/.aws" mode = "unset"` drops every previously accumulated rule with that exact path, after token expansion; optional `recursive = true` also drops rules beneath it). Also works in `overrides.toml` and via `sb unset NAME PATH`. `--explain` and `sb policy` show that a rule was unset and by which layer. | `sb/policy.py` (extends merge only), `sb/instance.py` (override application only), `sb/overrides.py`, `sb/explain.py`, `sb/cli.py` (new `unset` subparser), `tests/test_unset.py` | An `unset` in a child removes the parent's rule. Unsetting a `deny` is allowed but visible in `--explain`. Order matters (only earlier layers are affected). |
| M6.2 | [x] | **Bind mounts with SRC != DST, core**: `PathRule.source` (host path) with `path` as the sandbox path; `[workspace]` gets `source` too; CLI `sb allow NAME SRC:DST`, `sb run --workspace SRC[:DST]`. Deny rules apply to the sandbox path **and** are projected onto every sandbox location that exposes the denied host path. bwrap backend emits `--bind SRC DST` / ro / overlay with lower=SRC at DST, symlink handling (M1.6) applies to SRC. srt backend fails closed on remapped rules. `--explain` shows both paths. Instance snapshot round-trips `source`. | `sb/policy.py`, `sb/backends/bwrap.py`, `sb/backends/srt.py`, `sb/explain.py`, `sb/instance.py` (`policy_to_dict` only), `sb/overrides.py`, `sb/cli.py` (allow/run args only), `tests/test_bind_remap.py` | Remapped rw/ro/overlay work in a real sandbox. `deny-secrets` cannot be bypassed by remapping a parent (e.g. `~` at `/mnt/h`). |
| M6.3 | [x] | **Remap consumers audit** (after M6.2): every place that treats `rule.path` or the workspace path as a host path must use the source: overlay `diff/commit/reset` (lower dir), launch (upper/work dirs keyed by sandbox path), fork/rebase, git handling (`gitws`, `gitpin`, `gitfetch`, hook install: repo root is the SOURCE, git runs inside the sandbox at the DEST), `sb status`, `doctor`, `serve`, `repl`, `learn`. End-to-end test: a venv or absolute-path artifact survives when the workspace is bind-mounted at its original path from a different source. | the modules listed, `tests/test_bind_e2e.py` | All existing tests still pass. A remapped git workspace supports diff, commit, git-fetch, fork and rm. |

### M6.4: show the generated sandbox command

| ID | Status | Task | Owner files | Acceptance |
|---|---|---|---|---|
| M6.4 | [x] | Preview what a policy compiles to: `sb policy (-t TEMPLATE \| NAME) --show bwrap\|srt` prints the bwrap command (shell-quoted, one flag group per line) or the srt settings JSON, and `sb run --dry-run` prints the exact command that would run (workspace and `--net` overrides applied). The preview has no side effects (no upper/work dirs created, no temp files left behind, nothing executed), shows names but never values of allowed env vars, and says which run-time layers are omitted (seccomp fd, limits wrapper, pty helper) or includes them. Output depends on this host (`@PATH`, symlinks, which paths exist, expanded globs) and says so. | `sb/preview.py`, `sb/cli.py` (the `policy` and `run` args and handlers only), `sb/runner.py` (dry-run hook only), `tests/test_preview.py`, `README.md` (one short example) | Golden tests for bwrap output and srt JSON, no leftover files after a run, a template that srt cannot honor reports why instead of printing a partial config. |

## M7: native macOS

### M7.1 / M7.2

| ID | Status | Task | Owner files | Acceptance |
|---|---|---|---|---|
| M7.1 | [x] | Native seatbelt backend: Policy IR → SBPL profile run via `/usr/bin/sandbox-exec -f` as a child process (exit code `128+N`, temp profile and per-run `$TMPDIR` cleaned up). `(deny default)`, system paths to exec binaries, allowlist and permissive roots, ro/rw/deny (deepest wins, subpath/literal/regex, realpath also covered), net none/full, env scrubbing like bwrap. Fails closed on remapped rules, overlay modes, limits and seccomp. `auto` picks seatbelt on macOS; `srt` stays explicit. `sb policy --show seatbelt` and `sb run --dry-run --backend seatbelt` print the profile and argv. `sb doctor` probes `sandbox-exec`. | `sb/backends/seatbelt.py`, `sb/backends/__init__.py`, `sb/explain.py` (caps), `sb/preview.py`, `sb/runner.py`, `sb/launch.py`, `sb/doctor.py`, `sb/cli.py` (choices only), `tests/test_seatbelt.py` | Golden SBPL tests on any platform; real `sandbox-exec` tests on darwin (ls under `base`, write outside blocked, deny blocks reads, net none blocks). |
| M7.2 | [-] | **Removed (superseded).** Clone overlay on macOS was implemented (APFS clone wired into the seatbelt backend, `SB_OVERLAY_MAP`, `sb diff`/`commit`/`reset` through the clone) and then removed: seatbelt cannot bind-mount, so the sandbox never saw the clone at the rule path and the emulation was too hacky. Replaced by failing closed: overlay modes (workspace included) and `SRC:DST` remaps are errors on seatbelt, with a message that suggests `ro`/`rw` or a `platform = "linux"` rule plus a darwin fallback. `claude-macos` and `codex-macos` set the workspace to `rw`. `sb/backends/clone.py` is back to its unwired M4.3 form. | `sb/backends/seatbelt.py`, `sb/explain.py`, `tests/test_seatbelt_overlay.py` | Every overlay mode is rejected on seatbelt and accepted by bwrap. |

### M7.4: sane macOS defaults

| ID | Status | Task | Owner files | Acceptance |
|---|---|---|---|---|
| M7.4 | [x] | Seatbelt base profile ported from agent-safehouse (system subset, `/dev`, mach, same-sandbox signals, every grant commented); directory-listing `literal` grants on `/`, `$HOME` ancestors, `$HOME`, `~/.config`, `~/.cache`, and workspace ancestors (no walking or hiding of `$HOME`; replaces the reverted M7.3); keychain IPC when a rule opens `~/Library/Keychains`. Per-entry `platform = ...` on `[[path]]` (merge/unset/explain/preview/snapshot aware). New `base-macos`, `ssh`, `keychain`, `claude-macos`, `codex-macos`; darwin rules in `git`, `lang-*`, `codex`. Generated profiles persisted to `$XDG_DATA_HOME/sb/profiles/` (`latest.sb`, newest 20 kept, `-v`, `sb doctor`); previews write nothing. | `sb/backends/seatbelt.py`, `sb/policy.py`, `sb/explain.py`, `sb/preview.py`, `sb/doctor.py`, `sb/cli.py` (`-v` only), `sb/templates/*.toml`, `tests/test_seatbelt_defaults.py` | `ls /` and `ls ~` work but `cat ~/unlisted` fails; `~/.config` lists but `~/.config/secret` is unreadable; git/ssh paths per template; every cwd ancestor is listable; profile persisted and pruned; dry-run writes nothing. |

## Later (not scheduled)

- **Frozen private lower for git workspaces** (refinement of the item below, builds on M6): a materialized snapshot of the tracked tree (from `git clone --local`, which hardlinks objects and so survives host `gc`, or a bundle across filesystems; optionally overlaid with the host's current dirty state, or HEAD only for `--clean`) used as the overlay's read-only lower, bind-mounted at the real workspace path. Retires the branch-switch warning and hook for that mode. Not implemented.
- **Materialized checkout and `--clean` for git workspaces** (backlog, do not implement yet): private git dir with the real object store as a read-only alternate, fixed base commit, worktree bind-mounted at the real workspace path, `--clean` (no untracked/ignored files), `--ignored=cow|snapshot|none`, and carrying uncommitted tracked changes in via `git stash create`. Needs source-differs-from-destination bind mounts with deny rules projected through remaps. See DESIGN §13 "Backlog".
- Bind mounts where the sandbox path differs from the host path (`SRC:DEST`)
- Network `proxy` mode (domain allowlist, srt-style)
- FUSE powerbox
- Rust rewrite of hot paths

## Known gaps

- **macOS:** the seatbelt backend (M7.1, M7.4) is tested on real macOS. The M7.2 APFS-clone overlay emulation was removed: seatbelt can neither overlay nor bind-mount, so overlay modes (workspace included) and `SRC:DST` remaps fail closed with an error; templates need `ro`/`rw` or `platform = "linux"` overlay rules plus a darwin fallback (`claude-macos`/`codex-macos` use a `rw` workspace). `coding-agent`, `untrusted` and `opencode` (overlay workspace or overlay rules) are therefore not usable on seatbelt. Seatbelt limitations: `stat`/path traversal is allowed everywhere, no private `/tmp` (private `$TMPDIR` instead), no seccomp, no `[limits]`, no `SRC:DST` remap, and the mach-service allowlist was tuned against basic tools, git, ssh, curl, python, node and `security` only (some programs may need more; see the README for how to read sandbox denials). M7.4 additions: `$HOME`, its ancestors, `~/.config` and `~/.cache` are *listable* (names visible, contents not); setuid binaries such as `/bin/ps` cannot be exec'd; the SSH agent socket and `SSH_AUTH_SOCK` are not wired up by the `ssh` template; the `keychain` template exposes the whole login keychain; `claude`/`codex` need the `*-macos` variants because `claude.toml` and `codex.toml` select bwrap or use remaps and file overlays; `coding-agent` and `opencode` have no macOS variant yet; the `platform` key covers `[[path]]` only (not `[env]`, `[net]`, `backend`); `claude-macos` was only run as `claude --version`, no interactive login or API call was tried. The srt path on macOS is untested.
- **`sb learn`** has only run against hand-written strace fixtures (`strace` was not installed during development).
- **Deletes through the overlay** (whiteouts) are covered by unit tests, but were not exercised through the real CLI in the end-to-end review.
- **Interactive job control** (Ctrl-Z, `fg`) in `sb launch` was not tested by hand; the pty tests cover controlling-tty, window size, input and exit codes via `sb run`. `tty` prints `/dev/console` inside the sandbox (separate devpts).
- **srt backend:** `sb launch --backend srt` and `sb exec --backend srt` are not tested end to end; the REPL ignores `--backend`. srt cannot do net `full`, limits, overlay or an allowlist root (fails closed).
- **Hot-add** (`sb/hotadd.py`) is a documented prototype only (see `docs/HOTADD.md`); it needs pre-created mount points, does not re-check deny rules, and is not wired into the CLI.
- **Network `proxy` mode** (domain allowlist) is reserved in the schema and rejected.
- **Overlay redirect xattrs** are not parsed: a renamed directory shows as a new directory with all files added.
- **seccomp** syscall numbers for aarch64 were not verified on real hardware.
- **`allowlist` root exposes no real `$HOME`.** `$HOME` is an empty scratch dir unless a template adds rules; the `untrusted` template no longer layers the real home as an overlay.
- The `PreToolUse` hook schema in `docs/HARNESS.md` is written from memory and unverified against a running Claude Code.

### M5 known gaps

- Nested `.git` dirs are only skipped by `sb commit` when the workspace root itself has a `.git`; in a non-git workspace, `sub/.git/hooks/*` and `sub/.git/config` are still caught by the flagged-file check (need `--allow-flagged`).
- Interactive `sb create` prompt (y/n hook install) was only tested through an injected prompt function, not a real TTY. The hook was tested with dash/bash `sh` only.
- Real in-sandbox file deletion through the CLI is still untested (the e2e test uses a synthetic whiteout).
- `sb git-fetch` does not warn if you already `sb commit`-ed the same changes; only `sb commit` warns about unfetched commits.
- `.git` files (worktrees, submodule checkouts) are unsupported: reported, internals skipped, no pin or fetch.
- Fork of a parent on a detached HEAD or unborn branch, and the "repo directory gone" warning path, are untested.
