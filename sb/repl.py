"""``sb launch NAME --repl``: per-command sandbox REPL (DESIGN §7, TASKS M3.3).

Every non-colon line is parsed with :mod:`shlex` and run in a *fresh* sandbox
via ``launch.run_instance`` which re-loads the instance, so policy edits made
with ``:allow`` / ``:deny`` / ``:net`` / ``:revoke`` apply to the next command.
Colon commands delegate to the existing CLI handlers through a constructed
``argparse.Namespace``.
"""
from __future__ import annotations

import argparse
import contextlib
import os
import shlex
import sys
from typing import Callable, Optional

from sb import instance as I
from sb import launch
from sb import policy as P
from sb.backends.base import BackendError

HELP = """\
commands (each other line runs in a fresh sandbox against the current policy):
  :allow PATH [ro|rw|overlay]   grant PATH (default ro)
  :deny PATH                    deny PATH
  :revoke PATH                  drop the override for PATH
  :net none|full                set network mode
  :policy [--explain PATH]      show the resolved policy / explain a path
  :diff [--stat] [--include-non-workspace]     review workspace changes
  :commit [PATHS] [--allow-flagged] [--include-non-workspace]     apply workspace changes
  :reset [PATHS]                discard overlay changes
  :status                       show instance status
  :help                         this text
  :quit | exit                  leave (also Ctrl-D)
  cd DIR                        change the working dir (inside the workspace)
"""


class Repl:
    def __init__(self, name: str, *, input_fn: Optional[Callable[[str], str]] = None,
                 out=None, err=None, runner=None, interactive: bool = False):
        self.name = name
        self.input = input_fn or input
        self.out = out or sys.stdout
        self.err = err or sys.stderr
        self.runner = runner or launch.run_instance
        self.interactive = interactive
        inst = I.load(name)
        pol = inst.policy()
        self.pol = pol
        # root/cwd live in the SANDBOX namespace (they are passed to --chdir);
        # anything checked on the host goes through _host()
        self.root = pol.workspace.path if pol.workspace else None
        self.cwd = self.root
        self.run_hash = inst.state().get("launch_hash")
        self.last_rc = 0

    # ------------------------------------------------------------ helpers
    def _say(self, msg: str, err: bool = False) -> None:
        print(msg, file=self.err if err else self.out)

    def prompt(self) -> str:
        star = ""
        try:
            h = I.load(self.name).policy_hash()
            if self.run_hash is not None and h != self.run_hash:
                star = "*"
        except (I.InstanceError, P.PolicyError):
            pass
        return f"sb:{self.name}{star}> "

    def _delegate(self, fn, **kw) -> int:
        ns = argparse.Namespace(name=self.name, **kw)
        with contextlib.redirect_stdout(self.out), contextlib.redirect_stderr(self.err):
            try:
                return int(fn(ns) or 0)
            except (I.InstanceError, P.PolicyError) as e:
                print(f"sb: {e}", file=sys.stderr)
                return 2

    # ------------------------------------------------------------- colon
    def colon(self, line: str) -> bool:
        """Handle a ``:`` command; returns False to quit."""
        from sb import cli, instance, overrides
        try:
            parts = shlex.split(line[1:])
        except ValueError as e:
            self._say(f"parse error: {e}", True)
            return True
        if not parts:
            return True
        cmd, a = parts[0], parts[1:]

        def usage(u):
            self._say(f"usage: :{u}", True)
            return True

        if cmd in ("quit", "q", "exit"):
            return False
        if cmd in ("help", "h", "?"):
            self.out.write(HELP)
        elif cmd == "allow":
            if not a or len(a) > 2 or (len(a) == 2 and a[1] not in ("ro", "rw", "overlay")):
                return usage("allow PATH [ro|rw|overlay]")
            mode = a[1] if len(a) == 2 else "ro"
            self._delegate(overrides.cmd_allow, path=a[0], rw=mode == "rw",
                           overlay=mode == "overlay")
        elif cmd == "deny":
            if len(a) != 1:
                return usage("deny PATH")
            self._delegate(overrides.cmd_deny, path=a[0])
        elif cmd == "revoke":
            if len(a) != 1:
                return usage("revoke PATH")
            self._delegate(overrides.cmd_revoke, path=a[0])
        elif cmd == "net":
            if len(a) != 1 or a[0] not in ("none", "full"):
                return usage("net none|full")
            self._delegate(overrides.cmd_net, mode=a[0])
        elif cmd == "policy":
            if a and not (len(a) == 2 and a[0] == "--explain"):
                return usage("policy [--explain PATH]")
            self._delegate(cli._policy_cmd, template=None, explain=a[1] if a else None,
                           check=False, backend=None, json=False)
        elif cmd == "diff":
            if set(a) - {"--stat", "--include-non-workspace"}:
                return usage("diff [--stat] [--include-non-workspace]")
            self._delegate(cli._diff_cmd, stat="--stat" in a,
                           include_non_workspace="--include-non-workspace" in a)
        elif cmd == "commit":
            yes = "--yes" in a
            force = "--force" in a
            allow_flagged = "--allow-flagged" in a
            paths = [x for x in a if x not in ("--yes", "--force", "--allow-flagged",
                                              "--include-non-workspace")]
            self._delegate(cli._commit_cmd, paths=paths, yes=yes, force=force,
                           allow_flagged=allow_flagged, include_non_workspace="--include-non-workspace" in a)
        elif cmd == "reset":
            self._delegate(cli._reset_cmd, paths=a)
        elif cmd == "status":
            self._delegate(instance.cmd_status)
        else:
            self._say(f"unknown command :{cmd} (try :help)", True)
        return True

    def _host(self, sandbox_path: str) -> str:
        """Host location backing a sandbox path (differs for SRC:DST binds)."""
        m = P.host_path_of(self.pol, sandbox_path)
        return m[0] if m else sandbox_path

    # ---------------------------------------------------------------- cd
    def _cd(self, args: list) -> None:
        if len(args) > 1:
            self._say("cd: too many arguments", True)
            return
        if self.root is None:
            self._say("cd: sandbox has no workspace", True)
            return
        target = args[0] if args else self.root
        target = os.path.normpath(os.path.join(self.cwd, os.path.expanduser(target)))
        root = self.root.rstrip("/")
        if target != root and not target.startswith(root + "/"):
            self._say(f"cd: {target}: outside the workspace", True)
        elif not os.path.isdir(self._host(target)):
            self._say(f"cd: {target}: not a directory", True)
        else:
            self.cwd = target

    # --------------------------------------------------------------- run
    def run_line(self, line: str) -> bool:
        """Process one input line; returns False when the REPL should exit."""
        line = line.strip()
        if not line or line.startswith("#"):
            return True
        if line.startswith(":"):
            return self.colon(line)
        try:
            argv = shlex.split(line)
        except ValueError as e:
            self._say(f"parse error: {e}", True)
            return True
        if argv[0] == "exit":
            return False
        if argv[0] == "cd":
            self._cd(argv[1:])
            return True
        self.out.flush()
        try:
            self.last_rc = self.runner(self.name, argv, cwd=self.cwd)
            self.run_hash = I.load(self.name).policy_hash()
        except KeyboardInterrupt:
            self._say("^C", True)
            self.last_rc = 130
        except (I.InstanceError, P.PolicyError, BackendError) as e:
            self._say(f"sb: {e}", True)
            self.last_rc = 2
        else:
            if self.last_rc != 0 and self.interactive:
                self._say(f"[exit {self.last_rc}]", True)
        return True

    def loop(self) -> int:
        while True:
            try:
                line = self.input(self.prompt())
            except EOFError:
                if self.interactive:
                    self._say("")
                return 0
            except KeyboardInterrupt:
                self._say("")
                continue
            if not self.run_line(line):
                return 0


def run(args) -> int:
    """Entry point for ``sb launch NAME --repl``."""
    try:
        import readline  # noqa: F401  (line editing + history for input())
    except ImportError:
        pass
    try:
        r = Repl(args.name, interactive=sys.stdin.isatty())
    except (I.InstanceError, P.PolicyError) as e:
        print(f"sb launch: {e}", file=sys.stderr)
        return 2
    if r.interactive:
        print(f"sb repl for {args.name} (:help for commands, :quit to leave)")
    return r.loop()
