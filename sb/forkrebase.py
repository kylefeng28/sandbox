"""``sb fork`` and ``sb rebase`` (DESIGN sections 2 and 4).

fork:   clone an instance (snapshot, overrides, overlay uppers, scratch home,
        state) under a new name; overlayfs work dirs are recreated empty.
rebase: re-resolve the instance's recorded template against the current
        template files and rewrite ``instance.toml``; overrides and uppers
        are kept.
"""
from __future__ import annotations

import dataclasses
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

from sb import instance as I
from sb import policy as P
from sb import templates, tomlw

COPY_DIRS = ("upper", "home")      # work/ and logs/ are recreated empty


def _cp_tree(src: Path, dst: Path) -> None:
    """Copy contents of dir ``src`` into existing dir ``dst`` preserving
    whiteout devices, xattrs, modes and times (``cp -a``, reflink if possible)."""
    cp = shutil.which("cp")
    if cp is None:
        raise I.InstanceError("cp not found")
    if sys.platform == "darwin":
        argv = [cp, "-Rpc", f"{src}/.", f"{dst}/"]
    else:
        argv = [cp, "-a", "--reflink=auto", f"{src}/.", f"{dst}/"]
    r = subprocess.run(argv, capture_output=True, text=True)
    if r.returncode != 0:
        raise I.InstanceError(f"copy {src} failed: {r.stderr.strip()}")


def fork(name: str, new: str) -> I.Instance:
    src = I.load(name)
    I._check_name(new)
    root = I.instances_root()
    dst = root / new
    if dst.exists() or dst.is_symlink():
        raise I.InstanceError(f"instance {new!r} already exists")
    try:
        dst.mkdir()
    except FileExistsError:
        raise I.InstanceError(f"instance {new!r} already exists") from None
    pinned_repo = None
    try:
        st0 = src.state()
        repo, base = st0.get("git_repo"), st0.get("git_base_commit")
        if repo and base:
            pinned_repo = _pin_fork(repo, new, base)
        for f in ("instance.toml", "overrides.toml"):
            if (src.path / f).exists():
                shutil.copy2(src.path / f, dst / f)
        for d in I.SUBDIRS:
            (dst / d).mkdir()
        for d in COPY_DIRS:
            if (src.path / d).is_dir():
                _cp_tree(src.path / d, dst / d)
        st = src.state()
        st.update(name=new, forked_from=name, launch_hash=None, last_launch=None,
                  created=time.strftime("%Y-%m-%dT%H:%M:%S%z"))
        st.pop("bwrap_version", None)
        inst = I.Instance(new, dst)
        inst.write_state(st)
        inst.policy()  # verify
        return inst
    except BaseException:
        if pinned_repo:
            I._git_detach(new, {"git_repo": pinned_repo}, quiet=True)
        I._remove_verified(dst)
        raise


def _pin_fork(repo: str, new: str, base: str):
    """Pin ``refs/sb/<new>/base`` at the parent's recorded base commit.

    Returns ``repo`` if a pin was created (so the caller can roll it back),
    else None (warning printed). Works even if the parent's own pin is gone,
    as long as the commit object still exists."""
    from sb import gitpin
    if not os.path.isdir(repo):
        I._warn(f"real repo {repo} is gone; base not pinned for {new}")
        return None
    try:
        gitpin.pin_base(repo, new, base)
    except gitpin.GitPinError as e:
        if "already exists" in str(e):
            raise I.InstanceError(f"git: {e}") from None
        I._warn(f"could not pin base {base[:12]} for {new}: {e}")
        return None
    return repo


# ------------------------------------------------------------------ rebase

def _rule_map(pol: P.Policy) -> dict:
    def lab(r):   # a changed bind source is a change too
        return f"{r.mode} (from {r.src})" if r.remapped else r.mode
    m = {r.path: lab(r) for r in pol.rules}
    if pol.workspace is not None:
        m[pol.workspace.path] = lab(pol.workspace)
    return m


def diff_policies(old: P.Policy, new: P.Policy) -> list:
    """Human-readable change lines between two policies."""
    out = []
    a, b = _rule_map(old), _rule_map(new)
    for p in sorted(b.keys() - a.keys()):
        out.append(f"+ {p} {b[p]}")
    for p in sorted(a.keys() - b.keys()):
        out.append(f"- {p} {a[p]}")
    for p in sorted(a.keys() & b.keys()):
        if a[p] != b[p]:
            out.append(f"~ {p} {a[p]} -> {b[p]}")
    for label, x, y in (("net", old.net.mode, new.net.mode), ("root", old.root, new.root),
                        ("nested", old.nested, new.nested),
                        ("env.allow", list(old.env.allow), list(new.env.allow)),
                        ("env.set", dict(old.env.set), dict(new.env.set)),
                        ("limits", old.limits, new.limits)):
        if x != y:
            out.append(f"~ {label}: {x} -> {y}")
    return out


def rebase(name: str) -> list:
    inst = I.load(name)
    st = inst.state()
    tpl = st.get("template")
    if not tpl:
        raise I.InstanceError(f"{name}: no template recorded in state.json")
    try:
        # keep the bind remap (workspace SRC:DST) across a rebase
        new = templates.load(tpl, workspace=st.get("workspace"),
                             workspace_source=st.get("workspace_source"))
    except (KeyError, P.PolicyError) as e:
        raise I.InstanceError(f"cannot rebase {name}: template {tpl!r}: "
                              f"{e.args[0] if isinstance(e, KeyError) else e}") from None
    if st.get("backend"):
        new = dataclasses.replace(new, backend=st["backend"])
    old = inst.base_policy()
    changes = diff_policies(old, new)
    text = tomlw.dumps(I.policy_to_dict(new))
    I._atomic_write(inst.snapshot_file, text)
    try:
        inst.policy()
    except BaseException:
        I._atomic_write(inst.snapshot_file, tomlw.dumps(I.policy_to_dict(old)))
        raise
    return changes


# ------------------------------------------------------------ CLI handlers

def cmd_fork(args) -> int:
    try:
        inst = fork(args.name, args.new)
    except (I.InstanceError, P.PolicyError) as e:
        return I._err(f"fork: {e}")
    print(f"forked {args.name} -> {inst.name}\n  {inst.path}")
    return 0


def cmd_rebase(args) -> int:
    try:
        changes = rebase(args.name)
    except (I.InstanceError, P.PolicyError) as e:
        return I._err(f"rebase: {e}")
    if not changes:
        print(f"rebased {args.name}: no rule changes")
    else:
        print(f"rebased {args.name}: {len(changes)} change(s)")
        for c in changes:
            print(f"  {c}")
    return 0
