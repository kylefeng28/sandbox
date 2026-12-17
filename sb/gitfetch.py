"""``sb git-fetch NAME [--wip] [--dry-run]``: import sandbox commits as refs (DESIGN §13).

Flow
----
1. Inside the sandbox (``python -m sb exec NAME -- sh -c SCRIPT ...``) git writes
   ``git bundle create <ws>/.git/sb-export-<rand>.bundle --branches --tags``.
   With ``--wip`` a commit is first built from a temporary index (so tracked
   changes and untracked, non-ignored files are included) and stored as the
   sandbox branch ``sb-wip``.
2. On the host the bundle is read from the instance upper dir as **data**
   (no symlinks, size cap), copied into a private temp dir, verified, and
   fetched into the REAL repo only, with ``fsckObjects`` enabled.  Git is never
   run with its cwd or ``--git-dir`` inside the instance dir, so a hostile
   ``.git/config`` or hook in the upper dir can never execute on the host.
3. Refs are written only under ``refs/sb/NAME/``:
   ``heads/*``, ``tags/*`` and ``wip``.
"""
from __future__ import annotations

import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Optional

from sb import instance as I

MAX_BUNDLE = 2 * 1024 ** 3
MAX_REFS = 5000
BUNDLE_RE = re.compile(r"^sb-export-[0-9a-f]{16}\.bundle$")
WIP_BRANCH = "sb-wip"

# Fixed script; values arrive as positional args ($1 workspace, $2 bundle name, $3 wip flag).
SCRIPT = r'''
set -eu
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0
export GIT_OPTIONAL_LOCKS=0 GIT_CONFIG_COUNT=2
export GIT_CONFIG_KEY_0=gc.auto GIT_CONFIG_VALUE_0=0
export GIT_CONFIG_KEY_1=maintenance.auto GIT_CONFIG_VALUE_1=false
if ! command -v git >/dev/null 2>&1; then
  echo "sb git-fetch: git is not available inside the sandbox" >&2
  exit 127
fi
ws=$1; bundle=$2; wip=$3
cd "$ws"
[ -d .git ] || { echo "sb git-fetch: $ws/.git is not a directory in the sandbox" >&2; exit 3; }
if [ "$wip" = 1 ]; then
  export GIT_AUTHOR_NAME=sb GIT_AUTHOR_EMAIL=sb@localhost
  export GIT_COMMITTER_NAME=sb GIT_COMMITTER_EMAIL=sb@localhost
  tmpd=$(mktemp -d)
  export GIT_INDEX_FILE="$tmpd/index"
  if git rev-parse --verify -q HEAD >/dev/null; then
    git read-tree HEAD
    tree_parent="-p HEAD"
  else
    git read-tree --empty
    tree_parent=""
  fi
  git add -A
  tree=$(git write-tree)
  # shellcheck disable=SC2086
  commit=$(git commit-tree "$tree" $tree_parent -m 'sb wip')
  unset GIT_INDEX_FILE
  rm -rf "$tmpd"
  git update-ref refs/heads/sb-wip "$commit"
fi
rc=0
git bundle create ".git/$bundle" --branches --tags >/dev/null || rc=$?
if [ "$wip" = 1 ]; then git update-ref -d refs/heads/sb-wip || true; fi
exit $rc
'''


class GitFetchError(RuntimeError):
    pass


# ------------------------------------------------------------------ guards

_REF_PREFIXES = (("refs/heads/", "heads/"), ("refs/tags/", "tags/"))


def dest_prefix(name: str) -> str:
    if not I.valid_name(name):
        raise GitFetchError(f"invalid instance name {name!r}")
    return f"refs/sb/{name}/"


def assert_dest(name: str, ref: str) -> str:
    """Refuse any destination ref outside ``refs/sb/NAME/`` (defense in depth)."""
    pre = dest_prefix(name)
    if (not ref.startswith(pre) or ".." in ref or "//" in ref or "@{" in ref
            or ref.endswith("/") or ref.endswith(".lock")
            or any(c in ref for c in " ~^:?*[\\\0\n\t")):
        raise GitFetchError(f"refusing to write ref {ref!r} outside {pre}")
    return ref


def map_ref(name: str, src: str, wip: bool = False) -> Optional[str]:
    """Destination ref for bundle ref ``src`` or None to skip it."""
    if src == f"refs/heads/{WIP_BRANCH}":
        return assert_dest(name, dest_prefix(name) + "wip") if wip else None
    for sp, dp in _REF_PREFIXES:
        if src.startswith(sp) and len(src) > len(sp):
            return assert_dest(name, dest_prefix(name) + dp + src[len(sp):])
    return None


def check_bundle_name(bname: str) -> str:
    if not BUNDLE_RE.match(bname):
        raise GitFetchError(f"bad bundle name {bname!r}")
    return bname


def bundle_path_in_upper(upper: str, bname: str) -> str:
    """Absolute path of the bundle in the upper dir, with symlink/escape checks."""
    check_bundle_name(bname)
    if os.path.islink(upper) or not os.path.isdir(upper):
        raise GitFetchError(f"upper dir {upper} missing or a symlink")
    gd = os.path.join(upper, ".git")
    if os.path.islink(gd) or not os.path.isdir(gd):
        raise GitFetchError("the sandbox produced no .git directory in the upper dir")
    p = os.path.join(gd, bname)
    if os.path.islink(p):
        raise GitFetchError("bundle is a symlink; refusing")
    real_up = os.path.realpath(upper)
    if os.path.dirname(os.path.realpath(p)) != os.path.join(real_up, ".git"):
        raise GitFetchError("bundle path escapes the upper dir; refusing")
    return p


def read_bundle(path: str, dest_dir: str) -> str:
    """Copy the (non-symlink, regular, capped) bundle to ``dest_dir``; returns the copy."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError as e:
        raise GitFetchError(f"cannot open bundle: {e.strerror}") from None
    with os.fdopen(fd, "rb") as src:
        st = os.fstat(src.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise GitFetchError("bundle is not a regular file")
        if st.st_size > MAX_BUNDLE:
            raise GitFetchError(f"bundle too large ({st.st_size} bytes > {MAX_BUNDLE})")
        out = os.path.join(dest_dir, "in.bundle")
        n = 0
        ofd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(ofd, "wb") as dst:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                n += len(chunk)
                if n > MAX_BUNDLE:
                    raise GitFetchError("bundle grew past the size cap")
                dst.write(chunk)
    return out


# ------------------------------------------------------------- host git

def _host_env() -> dict:
    env = dict(os.environ)
    for k in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
              "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_COMMON_DIR", "GIT_NAMESPACE"):
        env.pop(k, None)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["LC_ALL"] = "C"
    return env


def _git(repo: str, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    argv = ["git", "-C", repo, *args]
    try:
        r = subprocess.run(argv, env=_host_env(), shell=False, stdin=subprocess.DEVNULL,
                           capture_output=True, text=True, errors="replace", timeout=900)
    except FileNotFoundError:
        raise GitFetchError("git not found on the host") from None
    except subprocess.TimeoutExpired:
        raise GitFetchError(f"git {args[0]} timed out") from None
    if check and r.returncode != 0:
        raise GitFetchError(f"git {args[0]} failed: {(r.stderr or r.stdout).strip()}")
    return r


def list_bundle_refs(repo: str, bundle: str) -> list:
    out = _git(repo, "bundle", "list-heads", bundle).stdout
    refs = []
    for line in out.splitlines():
        parts = line.split(" ", 1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-f]{40,64}", parts[0]):
            raise GitFetchError(f"unexpected bundle header line {line!r}")
        refs.append((parts[0], parts[1]))
    if len(refs) > MAX_REFS:
        raise GitFetchError(f"bundle has too many refs ({len(refs)} > {MAX_REFS})")
    return refs


def _snapshot_refs(repo: str, name: str) -> dict:
    out = _git(repo, "for-each-ref", "--format=%(objectname) %(refname)",
               dest_prefix(name)).stdout
    d = {}
    for line in out.splitlines():
        sha, _, ref = line.partition(" ")
        d[ref] = sha
    return d


def plan(repo: str, name: str, bundle: str, wip: bool) -> list:
    """[(src_ref, dest_ref, sha)] for refs in the bundle, validated."""
    out = []
    for sha, src in list_bundle_refs(repo, bundle):
        if _git(repo, "check-ref-format", src, check=False).returncode != 0:
            raise GitFetchError(f"bundle contains invalid ref name {src!r}")
        dest = map_ref(name, src, wip)
        if dest is None:
            continue
        if _git(repo, "check-ref-format", dest, check=False).returncode != 0:
            raise GitFetchError(f"invalid destination ref {dest!r}")
        out.append((src, dest, sha))
    return out


def import_bundle(repo: str, name: str, bundle: str, wip: bool, dry_run: bool) -> list:
    """Verify + fetch.  Returns [(dest_ref, old_sha|None, new_sha)] for changed refs."""
    _git(repo, "bundle", "verify", bundle)
    pl = plan(repo, name, bundle, wip)
    if not pl:
        return []
    before = _snapshot_refs(repo, name)
    if dry_run:
        return [(d, before.get(d), s) for _, d, s in pl if before.get(d) != s]
    refspecs = [f"+{src}:{assert_dest(name, dest)}" for src, dest, _ in pl]
    _git(repo, "-c", "transfer.fsckObjects=true", "-c", "fetch.fsckObjects=true",
         "-c", "fetch.recurseSubmodules=false", "fetch", "--no-tags", "--no-write-fetch-head",
         "--", bundle, *refspecs)
    after = _snapshot_refs(repo, name)
    for ref in after:
        assert_dest(name, ref)
    return [(d, before.get(d), after.get(d)) for _, d, _ in pl
            if before.get(d) != after.get(d)]


# ---------------------------------------------------------- orchestration

def git_workspace(inst: I.Instance) -> tuple:
    """(sandbox path, host repo path, upper dir) of the overlay workspace that is a git repo.

    With a bind mount the two paths differ: git runs INSIDE the sandbox at the
    sandbox path (and the upper dir is keyed by it), but the REAL repo that
    receives refs is the bind source on the host."""
    pol = inst.policy()
    ws = pol.workspace
    if ws is None or ws.mode != "overlay":
        raise GitFetchError("this instance has no overlay workspace")
    gd = os.path.join(ws.host_path, ".git")
    if os.path.islink(gd) or not os.path.isdir(gd):
        raise GitFetchError(f"{ws.host_path} is not a git repository with a .git directory "
                            "(worktrees and submodule checkouts are not supported)")
    return ws.path, ws.host_path, str(inst.upper_dir(ws.path))


def _run_in_sandbox(name: str, ws: str, bname: str, wip: bool,
                    host_cwd: Optional[str] = None) -> subprocess.CompletedProcess:
    # ws is the sandbox path (script cd's there inside the sandbox); the host
    # process cwd must be a directory that exists on the host.
    argv = [sys.executable, "-m", "sb", "exec", name, "--", "sh", "-c", SCRIPT, "sb-git-fetch",
            ws, bname, "1" if wip else "0"]
    return subprocess.run(argv, cwd=host_cwd or ws, shell=False, stdin=subprocess.DEVNULL,
                          capture_output=True, text=True, errors="replace", timeout=3600)


def git_fetch(name: str, wip: bool = False, dry_run: bool = False) -> list:
    if not I.valid_name(name):
        raise GitFetchError(f"invalid instance name {name!r}")
    try:
        inst = I.load(name)
        ws, host_ws, upper = git_workspace(inst)
    except I.InstanceError as e:
        raise GitFetchError(str(e)) from None
    bname = f"sb-export-{secrets.token_hex(8)}.bundle"
    expected = os.path.join(upper, ".git", bname)
    tmp = tempfile.mkdtemp(prefix="sb-gitfetch-")
    try:
        r = _run_in_sandbox(name, ws, bname, wip, host_ws)
        if r.returncode == 127:
            raise GitFetchError("git is not available inside the sandbox (add it to the "
                                "template's readable paths)")
        if r.returncode != 0:
            raise GitFetchError("bundle creation in the sandbox failed "
                                f"(exit {r.returncode}): {(r.stderr or r.stdout).strip()[-800:]}")
        path = bundle_path_in_upper(upper, bname)
        copy = read_bundle(path, tmp)
        try:
            changes = import_bundle(host_ws, name, copy, wip, dry_run)  # REAL repo = source
        finally:
            _unlink_verified(path)
        return changes
    finally:
        if os.path.lexists(expected):
            _unlink_verified(expected)
        shutil.rmtree(tmp, ignore_errors=True)


def _unlink_verified(path: str) -> None:
    """Unlink exactly the bundle file (never follows a symlink, never a dir)."""
    if not BUNDLE_RE.match(os.path.basename(path)):
        return
    try:
        os.unlink(path)
    except OSError:
        pass


# --------------------------------------------------------------------- CLI

def cmd_git_fetch(args) -> int:
    try:
        changes = git_fetch(args.name, wip=args.wip, dry_run=args.dry_run)
    except GitFetchError as e:
        print(f"sb: git-fetch: {e}", file=sys.stderr)
        return 2
    except (subprocess.SubprocessError, OSError) as e:
        print(f"sb: git-fetch: {e}", file=sys.stderr)
        return 2
    verb = "would write" if args.dry_run else "wrote"
    if not changes:
        print("nothing new to fetch")
        return 0
    for ref, old, new in changes:
        o = old[:12] if old else "(new)"
        print(f"{verb} {ref}  {o} -> {new[:12]}")
    pre = dest_prefix(args.name)
    heads = [r for r, _, _ in changes if r.startswith(pre + "heads/")]
    if not args.dry_run:
        print("next steps:")
        for r in heads[:5]:
            print(f"  git merge {r}      # or: git cherry-pick <commit> / git log {r}")
        if any(r == pre + "wip" for r, _, _ in changes):
            print(f"  git diff HEAD {pre}wip      # uncommitted work as a commit")
    return 0
