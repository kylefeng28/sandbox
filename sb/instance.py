"""Instance store (DESIGN §4 layout, §7 dynamic capabilities).

Layout, under ``$XDG_DATA_HOME/sb/instances/<name>`` (default ``~/.local/share``)::

    instance.toml    resolved-template snapshot
    overrides.toml   dynamic edits, applied on top of the snapshot
    state.json       metadata + last-launch info (see below)
    upper/<id>/ work/<id>/ home/ logs/

Snapshot choice: ``instance.toml`` is the *fully flattened, token-expanded*
:class:`sb.policy.Policy` serialized with :mod:`sb.tomlw` (no ``extends``; all
paths absolute, except ``@PATH``, which stays for the resolver). So later
edits to user templates never change an existing instance (until ``rebase``),
and ``policy.load_policy(path_to_instance_toml, ...)`` round-trips it.
Provenance (``PathRule.source``) is collapsed to the template name.

``overrides.toml`` uses the same schema (``[[path]]`` entries, ``[net]``).
An override ``[[path]]`` *replaces* any snapshot rule with the identical
path, so ``allow rw`` can loosen an ``ro`` rule; other rules just add.

``state.json`` keys: ``name``, ``template``, ``workspace``, ``backend``
(as requested/snapshotted), ``created``, ``launch_hash`` (policy hash at last
launch, or null), ``last_launch``, ``bwrap_version``, ``lower_snapshot``
(M1.2). Unknown keys are preserved on update.

Public API: ``create``, ``load``, ``list_instances``, ``remove``,
``instances_root``, ``valid_name``, ``Instance`` (``.policy()``,
``.policy_hash()``, ``.upper_dir(path)``, ``.work_dir(path)``, ``.state()``,
``.update_state(**kw)``, ``.stale``, ``.summary()``).
"""
from __future__ import annotations

import dataclasses
import json
import os
import re
import shutil
import tempfile
import time
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from sb import policy as P
from sb import templates, tomlw
from sb.backends.base import rule_id

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
SUBDIRS = ("upper", "work", "home", "logs")


class InstanceError(RuntimeError):
    pass


def valid_name(name: str) -> bool:
    return isinstance(name, str) and bool(NAME_RE.match(name))


def _check_name(name: str) -> None:
    if not valid_name(name):
        raise InstanceError(f"invalid instance name {name!r} (must match {NAME_RE.pattern})")


def data_home() -> Path:
    return Path(os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share"))


def instances_root() -> Path:
    return data_home() / "sb" / "instances"


# ----------------------------------------------------------- serialization

def policy_to_dict(pol: P.Policy) -> dict:
    """Flattened template dict for ``pol`` (loadable by ``load_policy``)."""
    d: dict = {"name": pol.name or "<inline>", "backend": pol.backend,
               "root": pol.root, "nested": pol.nested}
    if pol.workspace is not None:
        d["workspace"] = {"path": pol.workspace.path, "mode": pol.workspace.mode,
                          **({"source": pol.workspace.src} if pol.workspace.remapped else {})}
    if pol.rules:
        d["path"] = [{"path": r.path, "mode": r.mode,
                      **({"source": r.src} if r.remapped else {})} for r in pol.rules]
    d["net"] = {"mode": pol.net.mode}
    d["env"] = {"allow": list(pol.env.allow), "set": dict(pol.env.set),
                "allow_secrets": list(pol.env.allow_secrets)}
    lim = {k: v for k, v in dataclasses.asdict(pol.limits).items() if v is not None}
    if lim:
        d["limits"] = lim
    return d


def _no_lookup(name: str) -> dict:
    raise KeyError(f"instance snapshots have no bases (asked for {name!r})")


def _atomic_write(path: Path, text: str) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix="." + path.name + ".")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _rmtree(path: Path) -> None:
    # overlayfs work dirs keep a mode-000 ``work`` subdir after a launch; the
    # chmod-aware walk handles those (shutil's onerror hook cannot: the failing
    # call is os.open/scandir, which it re-invoked with the wrong arguments).
    from sb import overlay
    try:
        overlay._chmod_rmtree(str(path))
        return
    except OSError:
        pass

    def onerr(func, p, exc):
        # overlay uppers can contain dirs without write/exec permission
        try:
            os.chmod(os.path.dirname(p), 0o700)
            os.chmod(p, 0o700)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=onerr)


# ---------------------------------------------------------------- Instance

@dataclass
class Instance:
    name: str
    path: Path

    # files
    @property
    def snapshot_file(self) -> Path:
        return self.path / "instance.toml"

    @property
    def overrides_file(self) -> Path:
        return self.path / "overrides.toml"

    @property
    def state_file(self) -> Path:
        return self.path / "state.json"

    @property
    def home_dir(self) -> Path:
        return self.path / "home"

    @property
    def logs_dir(self) -> Path:
        return self.path / "logs"

    def upper_dir(self, rule_path: str) -> Path:
        """``upper/<id>`` for an overlay rule path (id from ``rule_id``)."""
        return self.path / "upper" / rule_id(rule_path)

    def work_dir(self, rule_path: str) -> Path:
        return self.path / "work" / rule_id(rule_path)

    # policy
    def base_policy(self) -> P.Policy:
        return P.load_policy(self.snapshot_file, _no_lookup,
                             home=os.path.expanduser("~"), cwd="/")

    def overrides(self) -> dict:
        try:
            return tomllib.loads(self.overrides_file.read_text())
        except FileNotFoundError:
            return {}
        except tomllib.TOMLDecodeError as e:
            raise InstanceError(f"{self.overrides_file}: invalid TOML: {e}") from None

    def policy(self) -> P.Policy:
        """Snapshot with ``overrides.toml`` applied."""
        pol = self.base_policy()
        ov = self.overrides()
        unknown = set(ov) - {"path", "net"}
        if unknown:
            raise InstanceError(f"{self.overrides_file}: unknown keys {sorted(unknown)}")
        rules = list(pol.rules)
        ws = pol.workspace
        unsets = list(pol.unsets)
        for i, e in enumerate(ov.get("path", [])):
            if not isinstance(e, dict) or "path" not in e or "mode" not in e:
                raise InstanceError(f"overrides [[path]] #{i + 1} needs 'path' and 'mode'")
            p = os.path.normpath(os.path.expanduser(e["path"])) if not e["path"].startswith(("@", "**")) else e["path"]
            if not p.startswith(("/", "@", "**")):
                raise InstanceError(f"overrides path {e['path']!r} must be absolute")
            if e["mode"] == P.UNSET:
                if ws is not None and ws.path == p:
                    raise InstanceError(f"cannot unset the workspace path {p!r}; "
                                        "change it with [workspace] instead")
                rec = bool(e.get("recursive", False))
                hit = [x for x in rules if P._unset_hits(p, x.path, x.path, rec)]
                rules = [x for x in rules if x not in hit]
                unsets.append(P.UnsetRecord(p, "<overrides>", tuple(x.source for x in hit), rec))
                continue
            try:
                esrc = e.get("source")
                if esrc is not None:   # host path of a bind mount (SRC:DST)
                    if not isinstance(esrc, str):
                        raise InstanceError(f"overrides [[path]] #{i + 1}: 'source' must be a string")
                    esrc = os.path.normpath(os.path.expanduser(esrc))
                    if not esrc.startswith("/"):
                        raise InstanceError(f"overrides source {e['source']!r} must be absolute")
                else:
                    # no source given: keep the mount source of the rule being replaced
                    old = next((x for x in rules + ([ws] if ws is not None else []) if x.path == p), None)
                    if old is not None and old.remapped and e["mode"] != "deny":
                        esrc = old.src
                r = P.PathRule(path=p, mode=e["mode"], source="<overrides>",
                               src=None if esrc == p else esrc)
            except P.PolicyError as ex:
                raise InstanceError(str(ex)) from None
            rules = [x for x in rules if x.path != p]
            if ws is not None and ws.path == p:
                ws = r
            else:
                rules.append(r)
        net = pol.net
        if "net" in ov:
            try:
                net = P.NetPolicy(ov["net"].get("mode", net.mode))
            except P.PolicyError as ex:
                raise InstanceError(str(ex)) from None
        return dataclasses.replace(pol, rules=tuple(rules), workspace=ws, net=net,
                                   unsets=tuple(unsets))

    def policy_hash(self) -> str:
        return P.policy_hash(self.policy())

    # state
    def state(self) -> dict:
        try:
            return json.loads(self.state_file.read_text())
        except FileNotFoundError:
            return {}
        except json.JSONDecodeError as e:
            raise InstanceError(f"{self.state_file}: corrupt state: {e}") from None

    def write_state(self, state: dict) -> None:
        _atomic_write(self.state_file, json.dumps(state, indent=2, sort_keys=True) + "\n")

    def update_state(self, **kw) -> dict:
        st = self.state()
        st.update(kw)
        self.write_state(st)
        return st

    @property
    def stale(self) -> bool:
        """True if the policy changed since the last launch (needs relaunch)."""
        lh = self.state().get("launch_hash")
        return lh is not None and lh != self.policy_hash()

    def summary(self) -> dict:
        st = self.state()
        pol = self.policy()
        return {
            "name": self.name,
            "template": st.get("template", pol.name),
            "backend": st.get("backend", pol.backend),
            "workspace": st.get("workspace") or (pol.workspace.path if pol.workspace else None),
            "workspace_source": (pol.workspace.src if pol.workspace is not None
                                 and pol.workspace.remapped else None),
            "stale": self.stale,
        }


# ------------------------------------------------------------------ store

def load(name: str) -> Instance:
    _check_name(name)
    path = instances_root() / name
    if path.is_symlink() or not (path / "instance.toml").is_file():
        raise InstanceError(f"no such instance: {name}")
    return Instance(name, path)


def list_instances() -> list:
    root = instances_root()
    if not root.is_dir():
        return []
    out = []
    for e in sorted(root.iterdir()):
        if valid_name(e.name) and not e.is_symlink() and (e / "instance.toml").is_file():
            out.append(Instance(e.name, e))
    return out


def create(name: str, template: str, workspace: Optional[str] = None,
           backend: Optional[str] = None) -> Instance:
    _check_name(name)
    if backend is not None and backend not in P.BACKENDS:
        raise InstanceError(f"invalid backend {backend!r} (expected one of {P.BACKENDS})")
    try:
        ws, wsrc = P.parse_workspace_arg(workspace) if workspace else (None, None)  # SRC[:DST]
        pol = templates.load(template, workspace=ws, workspace_source=wsrc)
    except P.PolicyError as e:
        raise InstanceError(str(e)) from None
    if backend:
        pol = dataclasses.replace(pol, backend=backend)

    root = instances_root()
    root.mkdir(parents=True, exist_ok=True)
    path = root / name
    try:
        path.mkdir()
    except FileExistsError:
        raise InstanceError(f"instance {name!r} already exists") from None
    git_state: dict = {}
    try:
        for d in SUBDIRS:
            (path / d).mkdir()
        inst = Instance(name, path)
        _atomic_write(inst.snapshot_file, tomlw.dumps(policy_to_dict(pol)))
        _atomic_write(inst.overrides_file, "")
        # the repo lives at the bind SOURCE on the host, not at the sandbox path
        git_state = _git_attach(name, pol.workspace.host_path if pol.workspace else None)
        inst.write_state({
            "name": name, "template": template,
            "workspace": pol.workspace.path if pol.workspace else None,   # sandbox path
            "workspace_source": (pol.workspace.src if pol.workspace and pol.workspace.remapped
                                 else None),                              # host path if remapped
            "backend": pol.backend,
            "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "launch_hash": None, "last_launch": None,
            **git_state,
        })
        inst.base_policy()  # verify the snapshot round-trips
        if git_state.get("git_repo"):
            import sys
            from sb import githook
            githook.warn_and_offer(git_state["git_repo"], name,
                                   interactive=sys.stdin.isatty() and sys.stdout.isatty())
        return inst
    except BaseException:
        _git_detach(name, git_state)  # roll back the pin
        _remove_verified(path)
        raise


def _warn(msg: str) -> None:
    import sys
    print(f"sb: warning: {msg}", file=sys.stderr)


def _git_attach(name: str, workspace: Optional[str]) -> dict:
    """If ``workspace`` is a git repo, pin its base and return the state keys
    ``git_repo``, ``git_head_ref``, ``git_base_commit`` (else ``{}``)."""
    from sb import gitpin
    repo = gitpin.repo_root(workspace)
    if repo is None:
        return {}
    ref, commit = gitpin.current_head(repo)
    st = {"git_repo": str(repo), "git_head_ref": ref, "git_base_commit": commit}
    if commit is None:
        _warn(f"cannot read HEAD of {repo} (unborn branch or git missing); base not pinned")
        return st
    try:
        gitpin.pin_base(repo, name, commit)
    except gitpin.GitPinError as e:
        if "already exists" in str(e):
            raise InstanceError(f"git: {e}") from None
        _warn(f"could not pin base: {e}")
    return st


def _git_detach(name: str, git_state: dict, quiet: bool = False) -> None:
    """Best-effort removal of the base pin recorded in ``git_state``."""
    from sb import gitpin
    repo = git_state.get("git_repo")
    if not repo:
        return
    if not os.path.isdir(repo):
        if not quiet:
            _warn(f"real repo {repo} is gone; base pin not removed")
        return
    try:
        gitpin.unpin(repo, name)
    except gitpin.GitPinError as e:
        _warn(f"could not remove base pin in {repo}: {e}")
        return
    from sb import githook
    githook.remove_if_unused(repo)


def _remove_verified(path: Path) -> None:
    root = instances_root().resolve()
    if path.is_symlink():
        raise InstanceError(f"refusing to remove symlink {path}")
    real = path.resolve()
    if real.parent != root or not valid_name(real.name):
        raise InstanceError(f"refusing to remove {path}: not inside {root}")
    _rmtree(real)


def remove(name: str) -> None:
    _check_name(name)
    path = instances_root() / name
    if not (path.exists() or path.is_symlink()):
        raise InstanceError(f"no such instance: {name}")
    try:
        git_state = Instance(name, path).state()
    except InstanceError:
        git_state = {}
    _git_detach(name, git_state)
    _remove_verified(path)


# ------------------------------------------------------------- CLI handlers

def _err(msg: str) -> int:
    import sys
    print(f"sb: {msg}", file=sys.stderr)
    return 2


def cmd_create(args) -> int:
    if not args.template:
        return _err("create: -t/--template is required")
    try:
        inst = create(args.name, args.template, args.workspace, args.backend)
    except (InstanceError, P.PolicyError) as e:
        return _err(f"create: {e}")
    s = inst.summary()
    print(f"created {inst.name} (template {s['template']}, backend {s['backend']}, "
          f"workspace {_ws_label(s)})\n  {inst.path}")
    return 0


def _ws_label(s: dict) -> str:
    """``DST`` or, for a bind mount, ``SRC -> DST``."""
    if not s["workspace"]:
        return "-"
    return f"{s['workspace_source']} -> {s['workspace']}" if s.get("workspace_source") else s["workspace"]


def cmd_rm(args) -> int:
    try:
        remove(args.name)
    except InstanceError as e:
        return _err(f"rm: {e}")
    print(f"removed {args.name}")
    return 0


def _table(rows: list, header: list) -> str:
    rows = [header] + rows
    w = [max(len(r[i]) for r in rows) for i in range(len(header))]
    return "\n".join("  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip() for r in rows)


def cmd_ps(args) -> int:
    insts = list_instances()
    if not insts:
        print("no instances")
        return 0
    rows = []
    for i in insts:
        try:
            s = i.summary()
            rows.append([s["name"], str(s["template"]), str(s["backend"]),
                         _ws_label(s), "yes" if s["stale"] else "no"])
        except (InstanceError, P.PolicyError) as e:
            rows.append([i.name, "?", "?", f"<error: {e}>", "?"])
    print(_table(rows, ["NAME", "TEMPLATE", "BACKEND", "WORKSPACE", "STALE"]))
    return 0


def cmd_status(args) -> int:
    if not args.name:
        return cmd_ps(args)
    try:
        inst = load(args.name)
        pol = inst.policy()
        st = inst.state()
        s = inst.summary()
    except (InstanceError, P.PolicyError) as e:
        return _err(f"status: {e}")
    print(f"name:        {s['name']}")
    print(f"path:        {inst.path}")
    print(f"template:    {s['template']}")
    print(f"backend:     {s['backend']}")
    print(f"root:        {pol.root}")
    print(f"workspace:   {s['workspace'] or '-'}"
          + (f" ({pol.workspace.mode})" if pol.workspace else ""))
    if s.get("workspace_source"):
        print(f"ws source:   {s['workspace_source']}  (host path bind-mounted at the workspace)")
    print(f"net:         {pol.net.mode}")
    print(f"rules:       {len(pol.rules)} path rules, {len(inst.overrides().get('path', []))} override(s)")
    ovp = inst.overrides().get("path", [])
    if ovp or "net" in inst.overrides():
        print("overrides:")
        for e in ovp:
            print(f"  {e.get('mode', '?'):8} {e.get('path')}"
                  + (" (recursive)" if e.get("recursive") else ""))
        if "net" in inst.overrides():
            print(f"  net      {inst.overrides()['net'].get('mode')}")
    print(f"created:     {st.get('created', '-')}")
    print(f"last launch: {st.get('last_launch') or 'never'}")
    print(f"policy hash: {inst.policy_hash()[:12]}")
    print(f"stale:       {'yes (policy changed since last launch)' if s['stale'] else 'no'}")
    for line in _git_status_lines(inst.name, st):
        print(line)
    return 0


def _git_status_lines(name: str, st: dict) -> list:
    repo = st.get("git_repo")
    if not repo:
        return []
    from sb import gitpin
    ref, base = st.get("git_head_ref"), st.get("git_base_commit")
    lines = [f"git repo:    {repo}",
             f"git branch:  {ref or '(detached HEAD)'}  base {base[:12] if base else '(none)'}"]
    pinned = os.path.isdir(repo) and gitpin.pin_exists(repo, name)
    lines.append(f"git pin:     {'refs/sb/%s/base present' % name if pinned else 'MISSING (base not protected from gc)'}")
    d = gitpin.drift(ref, base, repo)
    if d:
        lines.append(f"git drift:   {d}")
    if pinned:
        lines.append(f"git caveat:  {gitpin.GC_CAVEAT}")
    return lines
