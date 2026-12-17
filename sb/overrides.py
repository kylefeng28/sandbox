"""Dynamic capability edits: ``sb allow/deny/net/revoke`` (DESIGN §7, TASKS M3.1).

Edits ``overrides.toml`` of an instance (read-modify-write, atomic). Only
``[[path]]`` entries and ``[net]`` are accepted; a rule replaces any snapshot
rule with the identical path (see ``Instance.policy``).
"""
from __future__ import annotations

import os
import sys

from sb import instance as I
from sb import policy as P
from sb import tomlw


def normalize_path(path: str) -> str:
    """Expand ``~``; require an absolute path; normalize."""
    if not isinstance(path, str) or not path:
        raise I.InstanceError("empty path")
    p = os.path.expanduser(path)
    if not p.startswith("/"):
        raise I.InstanceError(f"path {path!r} must be absolute (or start with ~)")
    return os.path.normpath(p)


def _load(inst) -> dict:
    ov = inst.overrides()
    unknown = set(ov) - {"path", "net"}
    if unknown:
        raise I.InstanceError(f"{inst.overrides_file}: unknown keys {sorted(unknown)}")
    return ov


def _save(inst, ov: dict) -> None:
    if not ov.get("path"):
        ov.pop("path", None)
    I._atomic_write(inst.overrides_file, tomlw.dumps(ov))


def set_path(inst, path: str, mode: str, source: "str | None" = None) -> str:
    """Add/replace the override for ``path`` (the SANDBOX path); returns the
    normalized path. ``source``: host path to bind-mount there (``SRC:DST``)."""
    if mode not in P.MODES:
        raise I.InstanceError(f"invalid mode {mode!r} (expected one of {P.MODES})")
    p = normalize_path(path)
    entry = {"path": p, "mode": mode}
    if source is not None:
        if mode == "deny":
            raise I.InstanceError("a deny rule cannot have a source")
        s = normalize_path(source)
        if s != p:
            entry["source"] = s
    ov = _load(inst)
    if source is None and mode != "deny":
        # re-allowing a mounted destination without SRC keeps its source
        prev = next((e for e in ov.get("path", []) if _same(e, p) and e.get("source")), None)
        if prev is not None:
            entry["source"] = prev["source"]
    ov["path"] = [e for e in ov.get("path", []) if not _same(e, p)] + [entry]
    _save(inst, ov)
    inst.policy()  # validate the result
    return p


def set_unset(inst, path: str, recursive: bool = False) -> str:
    """Add/replace an ``unset`` override for ``path`` (drops the inherited
    rule with that exact path, and with ``recursive`` those beneath it)."""
    p = normalize_path(path)
    ov = _load(inst)
    entry = {"path": p, "mode": P.UNSET}
    if recursive:
        entry["recursive"] = True
    ov["path"] = [e for e in ov.get("path", []) if not _same(e, p)] + [entry]
    _save(inst, ov)
    inst.policy()  # validate the result (e.g. refuses the workspace path)
    return p


def _same(entry: dict, p: str):
    try:
        return normalize_path(entry.get("path", "")) == p
    except I.InstanceError:
        return False


def revoke_path(inst, path: str) -> bool:
    p = normalize_path(path)
    ov = _load(inst)
    old = ov.get("path", [])
    new = [e for e in old if not _same(e, p)]
    if len(new) == len(old):
        return False
    ov["path"] = new
    _save(inst, ov)
    return True


def set_net(inst, mode: str) -> None:
    if mode not in P.NET_MODES:
        raise I.InstanceError(f"invalid net mode {mode!r} (expected one of {P.NET_MODES})")
    ov = _load(inst)
    ov["net"] = {"mode": mode}
    _save(inst, ov)
    inst.policy()


# ------------------------------------------------------------- CLI handlers

def _report(inst) -> None:
    h = inst.policy_hash()
    print(f"policy hash: {h[:12]}")
    st = inst.state()
    if st.get("launch_hash") is None:
        print("no previous launch; changes apply to the next launch")
    elif inst.stale:
        print("running sandboxes are now STALE (policy differs from launch); "
              "new `sb exec`/`sb launch` picks it up, restart long-lived sessions")
    else:
        print("running sandboxes are up to date")


def _run(verb: str, args, fn) -> int:
    try:
        inst = I.load(args.name)
        msg = fn(inst)
        print(msg)
        _report(inst)
    except (I.InstanceError, P.PolicyError) as e:
        print(f"sb {verb}: {e}", file=sys.stderr)
        return 2
    return 0


def cmd_allow(args) -> int:
    mode = "rw" if args.rw else "overlay" if args.overlay else "ro"

    def fn(inst):
        src, dst = P.parse_bind(args.path)   # PATH or SRC:DST
        if dst is None:
            return f"allowed {set_path(inst, src, mode)} ({mode})"
        s = normalize_path(src)
        p = set_path(inst, dst, mode, source=s)
        return f"allowed {p} ({mode})" + (f" <- {s}" if s != p else "")
    return _run("allow", args, fn)


def cmd_deny(args) -> int:
    def fn(inst):
        p = set_path(inst, args.path, "deny")
        return f"denied {p}"
    return _run("deny", args, fn)


def cmd_unset(args) -> int:
    rec = bool(getattr(args, "recursive", False))

    def fn(inst):
        before = inst.policy()
        p = normalize_path(args.path)
        denied = [r for r in before.rules if P._unset_hits(p, r.path, r.path, rec) and r.mode == "deny"]
        try:
            set_unset(inst, p, rec)
        except (I.InstanceError, P.PolicyError):
            # do not leave a rejected entry behind
            revoke_path(inst, p)
            raise
        for r in denied:
            print(f"sb: note: removed deny rule {r.path} [{r.source or '-'}]; this widens access",
                  file=sys.stderr)
        n = len(before.rules) - len(inst.policy().rules)
        return (f"unset {p}{' (recursive)' if rec else ''}: "
                f"removed {n} rule{'s' if n != 1 else ''}" if n else
                f"unset {p}{' (recursive)' if rec else ''}: no matching rule (recorded)")
    return _run("unset", args, fn)


def cmd_net(args) -> int:
    def fn(inst):
        set_net(inst, args.mode)
        return f"net: {args.mode}"
    return _run("net", args, fn)


def cmd_revoke(args) -> int:
    def fn(inst):
        p = normalize_path(args.path)
        return f"revoked override for {p}" if revoke_path(inst, p) else f"no override for {p}"
    return _run("revoke", args, fn)
