# Hot-adding a mount into a running bwrap sandbox (M4.5 experiment)

**Verdict: viable with caveats** — on Linux 6.12 / bwrap 0.12 / Python 3.13 / unprivileged userns it works for both `ro` and `rw`, but only via a two-helper recipe. Implementation: `sb/hotadd.py` (not wired into the CLI). Tests: `tests/test_hotadd.py`.

## Goal

Add a host path to an already-running sandbox (`sb allow NAME PATH` on a live instance) without restarting it. bwrap builds its mounts once at startup, so this has to be done from outside using the new mount API.

## What works (the recipe)

```
host process (unprivileged)
 ├─ helper A: unshare(CLONE_NEWUSER|CLONE_NEWNS)  → write uid/gid map (own uid → itself)
 │            open_tree(host_path, OPEN_TREE_CLONE|OPEN_TREE_CLOEXEC|AT_RECURSIVE)
 │            [ro] mount_setattr(fd, "", AT_EMPTY_PATH|AT_RECURSIVE, {RDONLY})
 │            send fd over a socketpair (SCM_RIGHTS), wait for ack
 └─ helper B: open /proc/<sandbox pid>/ns/{user,mnt}
              ioctl(mntns_fd, NS_GET_USERNS) → the userns that *owns* the mntns
              setns(that userns), then setns(mntns)
              recv fd → move_mount(fd, "", AT_FDCWD, "/target", MOVE_MOUNT_F_EMPTY_PATH)
```

The target must already exist inside the sandbox (an empty dir, or an empty file for a file mount). The proof tests use `--tmpfs /mnt --dir /mnt/hot`. The recipe also needs a pre-created mount point, so a template that wants hot-add has to reserve one (e.g. `--dir /sb/hot/0..N`) up front, with a writable tmpfs parent.

## What I tried and the exact results

| # | Attempt | Result on this machine |
|---|---|---|
| 1 | Host process: `open_tree(OPEN_TREE_CLONE)` directly, then `setns(user)`, `setns(mnt)`, `move_mount` | **`EPERM` at `open_tree`**. `OPEN_TREE_CLONE` needs `CAP_SYS_ADMIN` over the caller's *own* mount ns, which an unprivileged host process lacks. |
| 2 | `setns(user)`+`setns(mnt)` first (works), then `open_tree(O_PATH fd to host dir, "", AT_EMPTY_PATH|CLONE)` | **`EINVAL`**. The fd's mount belongs to the host mount namespace; cloning a foreign-ns mount is refused. |
| 3 | A (private userns+mntns) clones; fd passed to B; B `setns`es into the payload's own userns then mntns | **`EPERM` at `setns(mnt)`**. bwrap re-unshares a nested userns to drop caps: the payload's userns (`user:[…469]`) is a *child* of the userns that owns the mount ns, so it has no `CAP_SYS_ADMIN` over it. |
| 4 | As 3, but B first calls `ioctl(mntns_fd, NS_GET_USERNS)` and `setns`es into the **owning** userns, then the mntns | **Success.** `move_mount` returns 0; the sandboxed process sees the files. `ro` mode: writes fail with `EROFS`. `rw` mode: writes land on the host dir. |
| 5 | Target path missing in sandbox | `ENOENT` at `move_mount` (reported as `HotAddError(stage="move_mount", errno=ENOENT)`). |

Observed from inside the sandbox (a `sh` loop started before the mount existed): it saw `f.txt` appear at `/mnt/hot` once attached, read it, and (rw) wrote through to the host. All tests ran against temp dirs under `/var/tmp` only.

Not tested (stated from kernel semantics, not measured): a process whose cwd is *inside* the target dir keeps seeing the old (empty) directory; `chroot`ed or already-open fds are unaffected. Only path lookups started after the mount see it.

## Kernel / environment requirements

- Linux ≥ 5.2 for `open_tree`/`move_mount`; ≥ 5.12 for `mount_setattr` (used for `ro`). Tested on 6.12 only.
- Unprivileged user namespaces enabled (`kernel.unprivileged_userns_clone=1` / no AppArmor `userns` restriction, as on Ubuntu 24.04 — which would likely break helper A).
- Syscall numbers hardcoded for x86_64/aarch64 (428/429/442); other arches raise `HotAddError`.
- Same-uid: helpers only `setns` into namespaces owned by the invoking user. It cannot attach to another user's sandbox.
- Python ≥ 3.12 for `os.setns`/`os.unshare`. The helpers are plain `os.fork()` children (single-threaded, required for `setns(CLONE_NEWUSER)`).
- A seccomp filter on the *payload* is irrelevant (the mount is performed by our helper from outside), but our own process must not be under a seccomp policy that blocks `setns`/`unshare`.
- Only the unprivileged-userns case was tested; sandboxes run by real root or setuid bwrap are untested.
- srt backend: not tested. srt wraps bwrap, so it probably works the same way, but it uses its own proxy/network bits and a seccomp filter; treat as unknown.

## Security implications

- **The host dir becomes reachable** to every process in the sandbox that can resolve the target path. There is no policy re-evaluation: the caller (not `sb policy`) must decide. Any `deny` rules for sensitive subpaths (e.g. `~/.ssh` under a `$HOME` hot-add) must be applied as separate hot-added tmpfs/empty overlays — this recipe does not support that. Only add narrowly scoped dirs.
- **`rw` is real write access** to the host path. Prefer `ro`, or hot-add an overlay mount you created beforehand (point `open_tree` at the merged dir).
- **Races**: the sandboxed process can observe the mountpoint appear at any time and may have been polling the path (as the test does), or it can replace the mount-point dir with a symlink/another mount before `move_mount` resolves it (TOCTOU between `sb`'s decision and the attach). Mitigations: resolve the target via an fd opened by helper B inside the mntns (`move_mount` with a dirfd) and verify `fstat`; never place the mount point on a path the payload can rename (parent should be a payload-readonly dir). Not implemented.
- The payload may `umount` the hot mount if it holds `CAP_SYS_ADMIN` in its userns (bwrap drops caps by default, so no), and a mount propagated here has the *host's* flags unless `ro` is requested (`nosuid`/`nodev` are not set by this prototype; recommended to add).
- Helper A holds a clone of the host subtree (including submounts, since `AT_RECURSIVE`) for the duration; it lives only inside a throwaway namespace and is killed after the call.
- Entering the mntns owner userns gives helper B caps *inside that namespace only*. It does not grant host privilege.
- The mount is not recorded anywhere: it vanishes when the sandbox exits, so `overrides.toml` has to carry the intent for the next launch.

## Recommendation

**Viable with caveats.** Reasonable to ship as an opt-in `sb allow NAME PATH --live` for Linux/bwrap, provided:

1. Templates that want live-add reserve empty mount points (`--dir /sb/hot/N` under a payload-readonly tmpfs).
2. The call is `ro` by default, adds `nosuid,nodev`, and is recorded in `overrides.toml` for next launch.
3. `sb` re-validates the host path with the same policy checks as a normal rule (no `~/.ssh`, no `/`).
4. The TOCTOU hardening above is implemented, the srt backend is explicitly "not supported", and a feature gate falls back to "restart required" on any `HotAddError`.

Until then keep restart-to-apply as the default; this module is a prototype.

## API

```python
from sb import hotadd
pid = hotadd.find_sandbox_pid(bwrap_pid)          # first descendant in foreign user+mnt ns
hotadd.hot_add(pid, "/host/dir", "/mnt/hot", "ro")  # raises HotAddError(stage, errno)
```

`HotAddError.stage` is one of `precheck`, `unshare`, `idmap`, `open_tree`, `mount_setattr`, `send_fd`, `open_ns`, `recv_fd`, `ns_get_userns`, `setns_user`, `setns_mnt`, `move_mount`, `timeout`, `helper`, so a failure mode is attributable.
