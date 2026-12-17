"""Command line interface for sb (stubs; see docs/DESIGN.md section 10)."""
from __future__ import annotations

import argparse
import os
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


def _learn_cmd(args: argparse.Namespace) -> int:
    from sb import learn
    return learn.cmd_learn(args)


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


def _fork_cmd(args: argparse.Namespace) -> int:
    from sb import forkrebase
    return forkrebase.cmd_fork(args)


def _rebase_cmd(args: argparse.Namespace) -> int:
    from sb import forkrebase
    return forkrebase.cmd_rebase(args)


def _allow_cmd(args: argparse.Namespace) -> int:
    from sb import overrides
    return overrides.cmd_allow(args)


def _deny_cmd(args: argparse.Namespace) -> int:
    from sb import overrides
    return overrides.cmd_deny(args)


def _unset_cmd(args: argparse.Namespace) -> int:
    from sb import overrides
    return overrides.cmd_unset(args)


def _net_cmd(args: argparse.Namespace) -> int:
    from sb import overrides
    return overrides.cmd_net(args)


def _revoke_cmd(args: argparse.Namespace) -> int:
    from sb import overrides
    return overrides.cmd_revoke(args)


def _launch_cmd(args: argparse.Namespace) -> int:
    from sb import launch
    return launch.cmd_launch(args)


def _exec_cmd(args: argparse.Namespace) -> int:
    from sb import launch
    return launch.cmd_exec(args)


def _overlay_rules(inst, pol):
    """[(rule_path, lower_dir, upper_dir, work_dir)] for every persistent overlay rule.

    ``rule_path`` is the SANDBOX path (keys uppers, snapshots and user PATHS);
    ``lower_dir`` is the HOST directory (the bind source when remapped)."""
    rules = list(pol.rules)
    if pol.workspace is not None:
        rules.append(pol.workspace)
    seen, out = set(), []
    for r in rules:
        if r.mode == "overlay" and r.path not in seen:
            seen.add(r.path)
            out.append((r.path, r.host_path, str(inst.upper_dir(r.path)),
                        str(inst.work_dir(r.path))))
    return [(a, b, c, d) for a, b, c, d in out]


def _select(ws, rules, paths):
    """Route PATHS to rules: absolute -> containing rule; relative -> the
    workspace rule if it is an overlay, else every rule.  Returns
    {rule_path: [paths]} (rules without paths are omitted when PATHS given)."""
    if not paths:
        return {r[0]: None for r in rules}
    routed: dict = {}
    for p in paths:
        if p.startswith("/"):
            best = None
            for r in rules:
                base = r[0].rstrip("/")
                if (p == r[0] or p.startswith(base + "/")) and (best is None or len(r[0]) > len(best)):
                    best = r[0]
            if best is None:
                raise ValueError(f"{p!r} is not inside any overlay rule of this sandbox")
            routed.setdefault(best, []).append(p)
        else:
            targets = [r[0] for r in rules if r[0] == ws] or [r[0] for r in rules]
            for t in targets:
                routed.setdefault(t, []).append(p)
    from sb import overlay
    # PATHS are in the SANDBOX namespace; validate against the sandbox rule path
    # (raises ValueError on traversal) and hand on RULE-RELATIVE paths, because
    # overlay.commit/reset resolve them against the host lower dir, which
    # differs from the rule path for SRC:DST binds.
    return {rule: overlay.normalize_paths(ps, rule) for rule, ps in routed.items()}


def _load_for_overlay(name):
    from sb import instance
    try:
        inst = instance.load(name)
        pol = inst.policy()
        rules = _overlay_rules(inst, pol)
        ws = pol.workspace.path if pol.workspace and pol.workspace.mode == "overlay" else None
    except instance.InstanceError as e:
        print(f"sb: {e}", file=sys.stderr)
        return None, None, None
    if not rules:
        print(f"sb: {name} has no overlay rules", file=sys.stderr)
        return None, None, None
    return inst, rules, ws


def _git_summary(cl, upper, internals, ignored) -> str:
    """Compact diff section for git internals and ignored paths (never per-file diffs)."""
    from sb import gitws
    out = []
    if cl.unsupported:
        out.append(f"git: {gitws.UNSUPPORTED_MSG}\n")
    if internals:
        never = [c.rel_path for c in internals if c.flagged_reason]
        out.append(f"git internals: {len(internals)} path(s), never applied by `sb commit`\n")
        for r in never:
            out.append(f"  never applied: {r}\n")
        g = gitws.upper_git_dir(upper)
        note = gitws.unfetched_summary(g) if g else None
        if note:
            out.append(f"git: {note}; use sb git-fetch\n")
    if ignored:
        out.append(f"ignored: {len(ignored)} path(s) not applied by default "
                   f"(--include-ignored to opt in)\n")
    return "".join(out)


def _diff_cmd(args: argparse.Namespace) -> int:
    from sb import overlay
    inst, rules, ws = _load_for_overlay(args.name)
    if inst is None:
        return 2
    from sb import gitws
    total = 0
    for rule, lower, upper, _work in rules:
        changes = overlay.walk_upper(upper, lower) if os.path.isdir(upper) else []
        total += len(changes)
        if changes:
            if rule != ws and not args.include_non_workspace:
                print(f"== {rule} (outside workspace, use --include-non-workspace for details)")
                for change in changes:
                    print(f"  {change.kind:<15} {change.rel_path}")
                continue
            if len(rules) > 1:
                print(f"== {rule}")
            cl = gitws.Classifier(lower, upper)
            normal, internals, ignored = cl.partition(changes)
            sys.stdout.write(overlay.format_diff(normal, stat=args.stat))
            if cl.active:
                sys.stdout.write(_git_summary(cl, upper, internals, ignored))
    if not total:
        print("no changes")
    return 0


def _commit_cmd(args: argparse.Namespace) -> int:
    from sb import overlay, gitws
    inst, rules, ws = _load_for_overlay(args.name)
    if inst is None:
        return 2
    try:
        routed = _select(ws, rules, args.paths)
        if not args.include_non_workspace:
            if ws is None:
                raise ValueError("no workspace overlay to commit; use --include-non-workspace "
                                 "to apply other overlays")
            if args.paths and any(rule != ws for rule in routed):
                raise ValueError("paths outside the workspace require --include-non-workspace")
            routed = {ws: routed[ws]}
    except ValueError as e:
        print(f"sb: {e}", file=sys.stderr)
        return 2
    snaps = inst.state().get("lower_snapshot")
    if snaps is None and not args.force:
        print("sb: warning: no lower snapshot recorded (never launched?); "
              "skipping conflict check", file=sys.stderr)

    def confirm(flagged):
        # `--yes` deliberately does NOT cover flagged files: scripts and agents pass
        # it routinely, and these files (.git/hooks, .envrc, ...) run on the host later.
        if getattr(args, "allow_flagged", False):
            return True
        if not sys.stdin.isatty():
            print("sb: refusing flagged changes in non-interactive mode; review them "
                  "with `sb diff` and re-run with --allow-flagged (or commit the "
                  "other paths explicitly)", file=sys.stderr)
            return False
        print("These changes affect files the host may later execute:")
        for c in flagged:
            print(f"  {c.kind:<15} {c.rel_path}  [{c.flagged_reason}]")
        return input("Commit them anyway? [y/N] ").strip().lower() in ("y", "yes")

    rc = 0
    for rule, lower, upper, _work in rules:
        if rule not in routed or not os.path.isdir(upper):
            continue
        snap = None if snaps is None else snaps.get(rule, {})
        cl = gitws.Classifier(lower, upper, getattr(args, "include_ignored", False))
        try:
            res = overlay.commit(upper, lower, routed[rule], lower_snapshot=snap,
                                 confirm_flagged=confirm, force=args.force,
                                 skip=cl.skip_map if cl.active else None)
        except ValueError as e:
            print(f"sb: {e}", file=sys.stderr)
            return 2
        if cl.unsupported:
            print(f"sb: {gitws.UNSUPPORTED_MSG}", file=sys.stderr)
        for c in res.applied:
            print(f"committed {c.kind:<15} {c.rel_path}")
        gi = [c for c, why in res.skipped if why == "git internals"]
        ig = [c for c, why in res.skipped if why == "git-ignored"]
        for c in gi:
            if c.flagged_reason:    # hooks/config: always name them
                print(f"skipped (git internals)  {c.rel_path}  [never applied]")
        if gi:
            print(f"skipped (git internals): {len(gi)} path(s)")
        if ig:
            print(f"skipped (git-ignored): {len(ig)} path(s); --include-ignored to apply")
        g = gitws.upper_git_dir(upper) if cl.active else None
        if g is not None:
            n = gitws.reflog_entries(g) or (1 if gitws.unfetched_summary(g) else 0)
            if n:
                print(f"sb: {n} unfetched git changes; use sb git-fetch to import commits "
                      f"(do not also sb commit the same work)", file=sys.stderr)
        for c, why in res.conflicts:
            print(f"conflict  {c.rel_path}: {why} (use --force to overwrite)", file=sys.stderr)
        for c in res.refused_flagged:
            print(f"refused   {c.rel_path}: flagged ({c.flagged_reason})", file=sys.stderr)
        for c, why in res.errors:
            print(f"error     {c.rel_path}: {why}", file=sys.stderr)
        if not res.ok:
            rc = 1
    return rc


def _reset_cmd(args: argparse.Namespace) -> int:
    from sb import overlay
    inst, rules, ws = _load_for_overlay(args.name)
    if inst is None:
        return 2
    try:
        routed = _select(ws, rules, args.paths)
        n = 0
        for rule, _lower, upper, work in rules:
            if rule not in routed or not os.path.isdir(upper):
                continue
            n += overlay.reset(upper, routed[rule],
                               work_dir=work if routed[rule] is None else None)
    except ValueError as e:
        print(f"sb: {e}", file=sys.stderr)
        return 2
    print(f"discarded {n} entr{'y' if n == 1 else 'ies'}")
    return 0


def _policy_cmd(args: argparse.Namespace) -> int:
    import json
    from sb import explain as X, instance, policy as P, templates

    def err(msg):
        print(f"sb: policy: {msg}", file=sys.stderr)
        return 2

    if bool(args.name) == bool(args.template):
        return err("give exactly one of NAME or -t TEMPLATE")
    if getattr(args, "show", None):
        from sb import preview
        return preview.show(args)
    ov_file = None
    try:
        if args.name:
            inst = instance.load(args.name)
            pol = inst.policy()
            ov_file = inst.overrides_file
        else:
            pol = templates.load(args.template)
    except (instance.InstanceError, P.PolicyError) as e:
        return err(str(e))

    out: dict = {}
    text: list = []
    rc = 0
    if args.explain is None and not args.check:
        rules = P.effective_rules(pol)
        out = {"name": pol.name, "backend": pol.backend, "root": pol.root,
               "net": pol.net.mode, "env_allow": list(pol.env.allow),
               "env_set": dict(pol.env.set),
               "rules": [{"path": r.path, "mode": r.mode, "source": r.source,
                          **({"host_source": r.src} if r.remapped else {})} for r in rules]}
        text.append(f"policy:  {pol.name}\nbackend: {pol.backend}\nroot:    {pol.root}\n"
                    f"net:     {pol.net.mode}\n"
                    f"env allow: {', '.join(pol.env.allow) or '-'}")
        if pol.env.set:
            text.append("env set:   " + ", ".join(f"{k}={v}" for k, v in pol.env.set.items()))
        rows = [[r.mode, (f"{r.path}  <- {r.src}" if r.remapped else r.path), r.source or "-"]
                for r in rules]
        text.append(instance._table(rows, ["MODE", "PATH", "SOURCE"]))
        if pol.unsets:
            out["unsets"] = [{"path": u.path, "layer": u.layer, "recursive": u.recursive,
                              "removed_sources": list(u.removed_sources)} for u in pol.unsets]
            text.append("unset:\n" + "\n".join(
                "  " + X.describe_unset(u, pol) for u in pol.unsets))
    if args.explain is not None and getattr(args, "host_path", False):
        exs = X.explain_host(pol, os.path.abspath(os.path.expanduser(args.explain)),
                             overrides=ov_file)
        out["explain_host"] = [e.to_dict() for e in exs]
        text.append("\n\n".join(e.format() for e in exs) if exs else
                    f"host path {args.explain} is not exposed at any sandbox location")
    elif args.explain is not None:
        ex = X.explain(pol, os.path.abspath(os.path.expanduser(args.explain)), overrides=ov_file)
        out["explain"] = ex.to_dict()
        text.append(ex.format())
    if args.check:
        backend = args.backend or pol.backend
        try:
            issues = X.check_backend(pol, backend)
        except X.ExplainError as e:
            return err(str(e))
        out["check"] = {"backend": backend, "issues": [vars(i) for i in issues]}
        if not issues:
            text.append(f"check {backend}: ok, all rules can be honored")
        for i in issues:
            text.append(f"check {backend}: {i.severity.upper()} [{i.code}] {i.message}")
        if any(i.severity == "error" for i in issues):
            rc = 1
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print("\n".join(text))
    return rc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="sb", description="Semi-sandboxed environments (bwrap/seatbelt/srt + overlayfs).")
    sub = p.add_subparsers(dest="command", metavar="COMMAND")

    def add(name: str, help: str, *, cmd_rest: bool = False):
        sp = sub.add_parser(name, help=help, description=help)
        sp.set_defaults(func=_stub(name))
        if cmd_rest:
            sp.add_argument("cmd", nargs=argparse.REMAINDER, help="command to run (after --)")
        return sp

    sp = add("run", "one-shot ephemeral sandboxed command", cmd_rest=True)
    sp.add_argument("-t", "--template")
    sp.add_argument("--workspace", default=None, metavar="SRC[:DST]",
                    help="workspace directory; SRC:DST bind-mounts host SRC at DST in the sandbox")
    sp.add_argument("--net", choices=["none", "full"])
    sp.add_argument("--backend", choices=["bwrap", "srt", "seatbelt", "auto"])
    sp.add_argument("--dry-run", action="store_true", dest="dry_run",
                    help="print the command that would run (secrets hidden) without running it")
    sp.add_argument("-v", "--verbose", action="store_true",
                    help="seatbelt: print where the generated .sb profile was saved")
    sp.set_defaults(func=_run_cmd)

    sp = add("template", "manage templates (ls|show|new|edit)")
    sp.add_argument("action", nargs="?", choices=["ls", "show", "new", "edit"], default="ls")
    sp.add_argument("name", nargs="?")
    sp.add_argument("--resolved", action="store_true", help="show: print the flattened policy")
    sp.add_argument("--extends", help="new: comma-separated base templates (default: base)")
    sp.add_argument("--from", dest="from_", metavar="NAME", help="new: copy this template")
    sp.set_defaults(func=lambda a: __import__("sb.template_cmd", fromlist=["run"]).run(a))

    sp = add("create", "create a sandbox instance")
    sp.add_argument("name")
    sp.add_argument("-t", "--template")
    sp.add_argument("--workspace", default=".", metavar="SRC[:DST]",
                    help="workspace directory; SRC:DST bind-mounts host SRC at DST in the sandbox")
    sp.add_argument("--backend", choices=["bwrap", "srt", "seatbelt"])
    sp.set_defaults(func=_create_cmd)

    sp = add("launch", "launch a shell (or REPL) in a sandbox")
    sp.add_argument("name")
    sp.add_argument("--repl", action="store_true")
    sp.add_argument("-v", "--verbose", action="store_true",
                    help="seatbelt: print where the generated .sb profile was saved")
    sp.add_argument("--backend", choices=["bwrap", "srt", "seatbelt", "auto"], help="override the instance backend")
    sp.add_argument("cmd", nargs=argparse.REMAINDER, help="command to run (after --)")
    sp.set_defaults(func=_launch_cmd)

    sp = add("exec", "run a command in a sandbox")
    sp.add_argument("name")
    sp.add_argument("-v", "--verbose", action="store_true",
                    help="seatbelt: print where the generated .sb profile was saved")
    sp.add_argument("--backend", choices=["bwrap", "srt", "seatbelt", "auto"], help="override the instance backend")
    sp.add_argument("cmd", nargs=argparse.REMAINDER, help="command to run (after --)")
    sp.set_defaults(func=_exec_cmd)

    sp = add("serve", "serve a unix-socket exec endpoint for an instance")
    sp.add_argument("name")
    sp.add_argument("--socket", metavar="PATH", help="default: $XDG_RUNTIME_DIR/sb/NAME.sock")
    sp.set_defaults(func=lambda a: __import__("sb.serve", fromlist=["cmd_serve"]).cmd_serve(a))

    sp = add("ps", "list sandbox instances")
    sp.set_defaults(func=_ps_cmd)
    sp = add("status", "show sandbox status")
    sp.add_argument("name", nargs="?")
    sp.set_defaults(func=_status_cmd)

    sp = add("allow", "grant a path permission (PATH, or SRC:DST to bind-mount host SRC at DST)")
    sp.add_argument("name")
    sp.add_argument("path", metavar="PATH|SRC:DST")
    g = sp.add_mutually_exclusive_group()
    g.add_argument("--ro", action="store_true")
    g.add_argument("--rw", action="store_true")
    g.add_argument("--overlay", action="store_true")
    sp.set_defaults(func=_allow_cmd)

    sp = add("deny", "deny a path")
    sp.add_argument("name")
    sp.add_argument("path")
    sp.set_defaults(func=_deny_cmd)

    sp = add("unset", "remove an inherited path rule (template/snapshot) by exact path")
    sp.add_argument("name")
    sp.add_argument("path")
    sp.add_argument("--recursive", action="store_true",
                    help="also remove rules located beneath PATH")
    sp.set_defaults(func=_unset_cmd)

    sp = add("net", "set network mode")
    sp.add_argument("name")
    sp.add_argument("mode", choices=["none", "full"])
    sp.set_defaults(func=_net_cmd)

    sp = add("revoke", "remove a path override (by sandbox path / DST)")
    sp.add_argument("name")
    sp.add_argument("path", metavar="PATH|DST")
    sp.set_defaults(func=_revoke_cmd)

    sp = add("policy", "show or explain the resolved policy")
    sp.add_argument("name", nargs="?")
    sp.add_argument("-t", "--template", help="inspect a template directly (no instance)")
    sp.add_argument("--explain", metavar="PATH",
                    help="explain a SANDBOX path (reports the host path it maps to)")
    sp.add_argument("--host-path", action="store_true", dest="host_path",
                    help="with --explain: PATH is a HOST path; list every sandbox location exposing it")
    sp.add_argument("--backend", choices=["bwrap", "srt", "seatbelt"])
    sp.add_argument("--check", action="store_true")
    sp.add_argument("--json", action="store_true")
    sp.add_argument("--show", choices=["bwrap", "srt", "seatbelt"],
                    help="print the bwrap command / srt settings / seatbelt SBPL profile this policy compiles to (command: bash)")
    sp.add_argument("--show-runtime", action="store_true", dest="show_runtime",
                    help="with --show bwrap: include seccomp/limits layers")
    sp.add_argument("--workspace", default=None, metavar="SRC[:DST]",
                    help="with --show -t: workspace directory (default: cwd)")
    sp.set_defaults(func=_policy_cmd)

    sp = add("diff", "show workspace changes and list changes in other overlays")
    sp.add_argument("--include-non-workspace", action="store_true",
                    help="also show full diffs for other directory overlays")
    sp.add_argument("name")
    sp.add_argument("--stat", action="store_true")
    sp.set_defaults(func=_diff_cmd)

    sp = add("commit", "apply workspace overlay changes to the real filesystem")
    sp.add_argument("--include-non-workspace", action="store_true",
                    help="also allow changes from other directory overlays")
    sp.add_argument("name")
    sp.add_argument("paths", nargs="*")
    sp.add_argument("--yes", action="store_true",
                    help="accepted for scripts; does NOT confirm flagged changes (see --allow-flagged)")
    sp.add_argument("--allow-flagged", dest="allow_flagged", action="store_true",
                    help="also commit flagged persistent-escape files (.git/hooks, .envrc, ...); "
                         "review them with `sb diff` first")
    sp.add_argument("--force", action="store_true", help="overwrite lower files changed since launch")
    sp.add_argument("--include-ignored", dest="include_ignored", action="store_true",
                    help="git workspaces: also apply git-ignored paths (build output, node_modules)")
    sp.set_defaults(func=_commit_cmd)

    sp = add("reset", "discard overlay changes")
    sp.add_argument("name")
    sp.add_argument("paths", nargs="*")
    sp.set_defaults(func=_reset_cmd)

    sp = add("git-fetch", "import a sandbox's git commits as refs/sb/NAME/* in the real repo")
    sp.add_argument("name")
    sp.add_argument("--wip", action="store_true",
                    help="also record uncommitted and untracked work as refs/sb/NAME/wip")
    sp.add_argument("--dry-run", dest="dry_run", action="store_true",
                    help="create and verify the bundle, list refs, write nothing")
    sp.set_defaults(func=lambda a: __import__("sb.gitfetch", fromlist=["cmd_git_fetch"]).cmd_git_fetch(a))

    sp = add("git-hook", "manage the post-checkout branch-switch warning hook")
    sp.add_argument("action", choices=["install", "uninstall", "status"])
    sp.add_argument("--repo", default=None, help="repo root (default: current directory)")
    sp.set_defaults(func=lambda a: __import__("sb.githook", fromlist=["cmd_git_hook"]).cmd_git_hook(a))

    sp = add("fork", "fork a sandbox instance")
    sp.add_argument("name")
    sp.add_argument("new")
    sp.set_defaults(func=_fork_cmd)

    sp = add("rebase", "rebase a sandbox onto current lower layers")
    sp.add_argument("name")
    sp.set_defaults(func=_rebase_cmd)

    sp = add("rm", "remove a sandbox instance")
    sp.add_argument("name")
    sp.set_defaults(func=_rm_cmd)

    sp = add("learn", "trace a command and propose a policy", cmd_rest=True)
    sp.add_argument("-o", "--output", help="write the template here (default: stdout)")
    sp.add_argument("--workspace", default=None)
    sp.set_defaults(func=_learn_cmd)
    sp = add("doctor", "check the environment")
    sp.set_defaults(func=_doctor_cmd)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 2
    if getattr(args, "verbose", False):
        os.environ["SB_VERBOSE"] = "1"   # read by the seatbelt backend (profile path)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
