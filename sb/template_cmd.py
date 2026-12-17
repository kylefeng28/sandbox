"""``sb template ls | show | new | edit`` (DESIGN §9, §10)."""
from __future__ import annotations

import argparse
import os
import shlex
import shutil
import subprocess
import sys
import tomllib

from . import instance, policy as P, templates, tomlw


def _err(msg: str) -> int:
    print(f"sb: template: {msg}", file=sys.stderr)
    return 2


def _source(name: str) -> tuple[str, str, str]:
    """(text, origin, path-or-label) for a template; raises KeyError."""
    templates._check(name)
    f = templates.user_dir() / f"{name}.toml"
    if f.is_file():
        return f.read_text(), "user", str(f)
    b = templates._builtin_dir().joinpath(f"{name}.toml")
    if b.is_file():
        return b.read_text(), "builtin", f"builtin:{name}"
    raise KeyError(f"template {name!r} not found (looked in {templates.user_dir()} and built-ins)")


def _describe(text: str) -> str:
    try:
        d = tomllib.loads(text).get("description")
        if isinstance(d, str) and d.strip():
            return d.strip().splitlines()[0]
    except tomllib.TOMLDecodeError:
        pass
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            return s.lstrip("#").strip()
        break
    return ""


def _ls() -> int:
    rows = []
    for name, origin in templates.list_templates():
        try:
            desc = _describe(_source(name)[0])
        except (KeyError, OSError):
            desc = ""
        rows.append((name, origin, desc))
    w = max([len(r[0]) for r in rows] + [4])
    print(f"{'NAME':<{w}}  {'SOURCE':<7}  DESCRIPTION")
    for n, o, d in rows:
        print(f"{n:<{w}}  {o:<7}  {d}".rstrip())
    return 0


def _show(args) -> int:
    try:
        if args.resolved:
            pol = templates.load(args.name)
            print(tomlw.dumps(instance.policy_to_dict(pol)), end="")
        else:
            print(_source(args.name)[0], end="")
    except KeyError as e:
        return _err(e.args[0])
    except P.PolicyError as e:
        return _err(str(e))
    return 0


def _new(args) -> int:
    try:
        templates._check(args.name)
    except KeyError as e:
        return _err(e.args[0])
    dest = templates.user_dir() / f"{args.name}.toml"
    if dest.exists():
        return _err(f"{dest} already exists; refusing to overwrite (use 'sb template edit')")
    if args.from_:
        try:
            text = _source(args.from_)[0]
        except KeyError as e:
            return _err(e.args[0])
        data = tomllib.loads(text)
        if data.get("name") not in (None, args.name):
            # keep the file content, but point name at the new template
            data["name"] = args.name
            text = tomlw.dumps(data)
    else:
        ext = [e.strip() for e in (args.extends or "base").split(",") if e.strip()]
        for e in ext:
            try:
                _source(e)
            except KeyError as ex:
                return _err(ex.args[0])
        text = (f"# {args.name}: describe this template\n"
                f"name = {tomlw._str(args.name)}\n"
                f"description = \"\"\n"
                f"extends = [{', '.join(tomlw._str(e) for e in ext)}]\n\n"
                "[workspace]\npath = \"$CWD\"\nmode = \"overlay\"   # rw | overlay | ro\n\n"
                "# [[path]]\n# path = \"~/data\"\n# mode = \"ro\"\n\n"
                "[net]\nmode = \"none\"   # none | full\n")
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(text)
    try:
        templates.load(args.name)
    except P.PolicyError as e:
        print(f"sb: template: warning: {e}", file=sys.stderr)
    print(f"created {dest}")
    return 0


def _edit(args) -> int:
    try:
        text, origin, _ = _source(args.name)
    except KeyError as e:
        return _err(e.args[0])
    dest = templates.user_dir() / f"{args.name}.toml"
    if origin == "builtin":
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(text)
        print(f"copied built-in {args.name!r} to {dest}", file=sys.stderr)
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR") or "vi"
    rc = subprocess.call(shlex.split(editor) + [str(dest)])
    if rc != 0:
        return _err(f"editor exited with status {rc}")
    try:
        templates.load(args.name)
    except (P.PolicyError, tomllib.TOMLDecodeError) as e:
        return _err(f"{dest} is invalid: {e}")
    print(f"ok: {dest}")
    return 0


def run(args: argparse.Namespace) -> int:
    action = args.action
    if action == "ls":
        return _ls()
    if not args.name:
        return _err(f"'{action}' needs a template NAME")
    return {"show": _show, "new": _new, "edit": _edit}[action](args)
