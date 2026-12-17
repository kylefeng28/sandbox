# Tasks

Tracking doc for subagents. See [`DESIGN.md`](DESIGN.md) for the full design.

**Conventions**

- Status: `[ ]` todo, `[~]` in progress, `[x]` done. Update this file in the same change as the work.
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

## Later (not scheduled)

- Network `proxy` mode (domain allowlist, srt-style)
- Native seatbelt backend
- FUSE powerbox
- Rust rewrite of hot paths

## Known gaps

- **macOS is untested.** The srt path and the `clonefile` overlay emulation (`sb/backends/clone.py`) are only exercised on Linux or through mocks. The clone overlay is not wired into backend selection yet.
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
