#!/usr/bin/env python3
"""Claude Code PreToolUse hook: run every Bash tool call inside an sb instance.

Reads the hook JSON on stdin; for ``tool_name == "Bash"`` it rewrites
``tool_input.command`` to ``sb exec NAME -- bash -c '<original command>'`` and
emits ``hookSpecificOutput.updatedInput``.  Other tools pass through untouched.

Environment:
  SB_INSTANCE  instance name (default: "claude")
  SB_BIN       the sb launcher, shell-split (default: "sb"; e.g. "python3 -m sb")
  SB_HOOK_DECISION  "allow" (default) skips the harness's permission prompt for the
               rewritten command, since the sandbox contains it; "ask" keeps the prompt.

Unparsable input exits 2 (blocks the call) so a broken hook never runs unsandboxed.

NOTE: not verified against a live Claude Code release; see docs/HARNESS.md.
Stdlib only.
"""
import json
import os
import shlex
import sys


def rewrite(payload: dict, instance: str, sb_bin: str = "sb", decision: str = "allow"):
    """Return the hook output dict, or None to leave the call alone."""
    if payload.get("tool_name") != "Bash":
        return None
    tool_input = payload.get("tool_input") or {}
    command = tool_input.get("command")
    if not isinstance(command, str) or not command.strip():
        return None
    # updatedInput replaces the whole tool_input, so keep the other fields.
    new_input = dict(tool_input)
    new_input["command"] = (f"{sb_bin} exec {shlex.quote(instance)} -- "
                            f"bash -c {shlex.quote(command)}")
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision,
        "permissionDecisionReason": f"rewritten to run in sb instance {instance}",
        "updatedInput": new_input,
    }}


def main() -> int:
    try:
        payload = json.load(sys.stdin)
    except ValueError:
        # Fail CLOSED: exit code 2 blocks the tool call.  Exiting 0 here would let
        # the command run unsandboxed.
        print("sb-bash-hook: unparsable hook input; refusing to run unsandboxed",
              file=sys.stderr)
        return 2
    decision = os.environ.get("SB_HOOK_DECISION", "allow")
    if decision not in ("allow", "ask"):
        print("sb-bash-hook: SB_HOOK_DECISION must be 'allow' or 'ask'", file=sys.stderr)
        return 2
    out = rewrite(payload, os.environ.get("SB_INSTANCE", "claude"),
                  os.environ.get("SB_BIN", "sb"), decision)
    if out is not None:
        json.dump(out, sys.stdout)
    return 0


if __name__ == "__main__":
    sys.exit(main())
