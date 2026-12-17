"""Command line interface for sb (stubs; see docs/DESIGN.md section 10)."""
from __future__ import annotations

import argparse
import sys

NOT_IMPLEMENTED = 2


def _stub(name: str):
    def run(args: argparse.Namespace) -> int:
        print(f"sb {name}: not implemented", file=sys.stderr)
        return NOT_IMPLEMENTED

    return run


def _run_cmd(args: argparse.Namespace) -> int:
    from sb import runner
    return runner.run(args)


def _doctor_cmd(args: argparse.Namespace) -> int:
    from sb import doctor
    return doctor.run(args)


def _create_cmd(args: argparse.Namespace) -> int:
    from sb import instance
    return instance.cmd_create(args)


def _rm_cmd(args: argparse.Namespace) -> int:
    from sb import instance
    return instance.cmd_rm(args)


def _ps_cmd(args: argparse.Namespace) -> int:
    from sb import instance
    return instance.cmd_ps(args)


def _status_cmd(args: argparse.Namespace) -> int:
    from sb import instance
    return instance.cmd_status(args)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sb", description="Semi-sandboxed environments (bwrap/srt + overlayfs).")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    def add(name: str, help: str, *, cmd_rest: bool = False):
        sp = sub.add_parser(name, help=help, description=help)
        sp.set_defaults(func=_stub(name))
        if cmd_rest:
            sp.add_argument("cmd", nargs=argparse.REMAINDER, help="command to run (after --)")
        return sp

    sp = add("run", "one-shot ephemeral sandboxed command", cmd_rest=True)
    sp.add_argument("-t", "--template")
    sp.add_argument("--workspace", default=None)
    sp.add_argument("--net", choices=["none", "full"])
    sp.add_argument("--backend", choices=["bwrap", "srt"])
    sp.set_defaults(func=_run_cmd)

    sp = add("template", "manage templates (ls|show|new|edit)")
    sp.add_argument("action", nargs="?", choices=["ls", "show", "new", "edit"], default="ls")
    sp.add_argument("name", nargs="?")

    sp = add("create", "create a sandbox instance")
    sp.add_argument("name")
    sp.add_argument("-t", "--template")
    sp.add_argument("--workspace", default=".")
    sp.add_argument("--backend", choices=["bwrap", "srt"])
    sp.set_defaults(func=_create_cmd)

    sp = add("launch", "launch a shell (or REPL) in a sandbox", cmd_rest=True)
    sp.add_argument("name")
    sp.add_argument("--repl", action="store_true")

    sp = add("exec", "run a command in a sandbox", cmd_rest=True)
    sp.add_argument("name")

    sp = add("ps", "list sandbox instances")
    sp.set_defaults(func=_ps_cmd)
    sp = add("status", "show sandbox status")
    sp.add_argument("name", nargs="?")
    sp.set_defaults(func=_status_cmd)

    sp = add("allow", "grant a path permission")
    sp.add_argument("name")
    sp.add_argument("path")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--ro", action="store_true")
    g.add_argument("--rw", action="store_true")
    g.add_argument("--overlay", action="store_true")

    sp = add("deny", "deny a path")
    sp.add_argument("name")
    sp.add_argument("path")

    sp = add("net", "set network mode")
    sp.add_argument("name")
    sp.add_argument("mode", choices=["none", "full"])

    sp = add("policy", "show or explain the resolved policy")
    sp.add_argument("name")
    sp.add_argument("--explain", metavar="PATH")
    sp.add_argument("--backend", choices=["bwrap", "srt"])
    sp.add_argument("--check", action="store_true")

    sp = add("diff", "show overlay changes")
    sp.add_argument("name")
    sp.add_argument("--stat", action="store_true")

    sp = add("commit", "commit overlay changes to the real filesystem")
    sp.add_argument("name")
    sp.add_argument("paths", nargs="*")
    sp.add_argument("--yes", action="store_true")

    sp = add("reset", "discard overlay changes")
    sp.add_argument("name")
    sp.add_argument("paths", nargs="*")

    sp = add("fork", "fork a sandbox instance")
    sp.add_argument("name")
    sp.add_argument("new")

    sp = add("rebase", "rebase a sandbox onto current lower layers")
    sp.add_argument("name")

    sp = add("rm", "remove a sandbox instance")
    sp.add_argument("name")
    sp.set_defaults(func=_rm_cmd)

    add("learn", "trace a command and propose a policy", cmd_rest=True)
    sp = add("doctor", "check the environment")
    sp.set_defaults(func=_doctor_cmd)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 0
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
