"""Policy explanation and backend capability checks (DESIGN §2, §10).

Public API::

    explain(policy, path, *, overrides=None) -> Explanation
    check_backend(policy, backend_name) -> list[Issue]
    BACKEND_CAPS                                   # the §2 matrix, as data
"""
from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field
from typing import Optional, Union

from sb import policy as P

# ------------------------------------------------------------ capability matrix
# DESIGN §2.  "seccomp" covers sb's own syscall filter, "rlimits" the
# [limits] table.  Modes/roots not listed are unsupported.
BACKEND_CAPS: dict = {
    "bwrap": {
        "modes": {"ro", "rw", "overlay", "tmp-overlay", "deny"},
        "roots": {"allowlist", "permissive"},
        "net": {"none", "full"},
        "seccomp": True,
        "rlimits": True,
    },
    "srt": {
        "modes": {"ro", "rw", "deny"},
        "roots": {"permissive"},
        # srt has no "allow everything" spelling (its schema rejects wildcard
        # domains); only an explicit domain list, which sb policy cannot express.
        "net": {"none"},
        "seccomp": False,
        "rlimits": False,
        "nested": False,
    },
}


class ExplainError(ValueError):
    pass


@dataclass(frozen=True)
class Issue:
    severity: str          # "error" (rule would be lost / unenforceable) or "warn"
    code: str              # overlay | root | seccomp | rlimits
    message: str
    rule: Optional[str] = None   # "MODE PATH" of the offending rule, if any


@dataclass
class LostRule:
    path: str
    mode: str
    source: str
    reason: str


@dataclass
class Explanation:
    path: str
    real_path: str
    is_symlink: bool
    winner: Optional[dict]          # {"path","mode","source"} or None
    source: str                     # human provenance of the winner
    reason: str                     # why the winner won
    losers: list = field(default_factory=list)       # [LostRule]
    real_winner: Optional[dict] = None   # decision for the resolved path, when it differs
    exists_in_sandbox: bool = False
    hidden: bool = True
    visibility: str = ""
    root: str = "allowlist"

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    def format(self) -> str:
        out = [f"path:        {self.path}"]
        if self.is_symlink:
            out.append(f"resolves to: {self.real_path}  (symlink)")
        if self.winner:
            w = self.winner
            out.append(f"decision:    {w['mode']} via rule {w['path']!r}")
            out.append(f"from:        {self.source}")
            out.append(f"why:         {self.reason}")
        else:
            out.append(f"decision:    no rule matches (root style: {self.root})")
        if self.real_winner:
            w = self.real_winner
            out.append(f"real path:   governed by {w['mode']} rule {w['path']!r} [{w['source']}]")
        elif self.is_symlink:
            out.append("real path:   no rule matches the resolved path")
        out.append(f"in sandbox:  {self.visibility}")
        if self.losers:
            out.append("also matched (lost):")
            for l in self.losers:
                out.append(f"  {l.mode:<11} {l.path}  [{l.source}]  - {l.reason}")
        return "\n".join(out)


# ------------------------------------------------------------------ helpers

def _rule_dict(r: P.PathRule) -> dict:
    return {"path": r.path, "mode": r.mode, "source": r.source}


def _provenance(rule: P.PathRule, overrides) -> str:
    src = rule.source or "<unknown>"
    if src == "<overrides>":
        where = f" ({overrides})" if isinstance(overrides, (str, os.PathLike)) else ""
        return f"override file{where}: dynamic edit (sb allow/deny)"
    if src == "<cli>":
        return "command line (--workspace)"
    return f"template/layer {src!r}"


def _lose_reason(loser: P.PathRule, winner: P.PathRule) -> str:
    ld, wd = P._depth(loser.path), P._depth(winner.path)
    if ld < wd:
        return f"less specific (depth {ld} < {wd})"
    if ld > wd:  # cannot happen for a winner, kept for completeness
        return f"deeper (depth {ld} > {wd})"
    lr, wr = P._RANK[loser.mode], P._RANK[winner.mode]
    if lr < wr:
        return (f"tie-break at depth {ld}: {winner.mode} outranks {loser.mode} "
                "(deny > overlay/tmp-overlay > ro > rw)")
    return f"tie at depth {ld} and rank: the later rule wins"


_SYS_DIRS = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")
_ETC = ("ld.so.cache", "ld.so.conf", "ld.so.conf.d", "ssl", "ca-certificates",
        "pki", "passwd", "group", "nsswitch.conf", "localtime", "alternatives",
        "hosts", "os-release", "terminfo")


def _under(path: str, base: str) -> bool:
    return path == base or path.startswith(base.rstrip("/") + "/")


def _base_visibility(policy: P.Policy, path: str) -> tuple:
    """(exists, description) for a path no rule covers."""
    if policy.root == "permissive":
        return True, "visible read-only (permissive root: ro-bind / /)"
    if any(_under(path, d) for d in _SYS_DIRS):
        return True, "visible read-only (allowlist base mount)"
    if any(_under(path, "/etc/" + n) for n in _ETC):
        return True, "visible read-only (allowlist /etc subset)"
    for d, what in (("/proc", "procfs"), ("/dev", "minimal /dev"), ("/tmp", "ephemeral tmpfs")):
        if _under(path, d):
            return True, f"visible ({what}, allowlist base mount)"
    home = os.path.expanduser("~")
    if _under(path, home):
        return False, "absent (allowlist root: $HOME is an empty tmpfs; writes are ephemeral)"
    return False, "absent (allowlist root: not mounted)"


def _visibility(policy: P.Policy, path: str, winner: Optional[P.PathRule]) -> tuple:
    """(exists, hidden, description)."""
    if winner is None:
        ex, d = _base_visibility(policy, path)
        return ex, not ex, d
    m = winner.mode
    if m == "deny":
        return False, True, "hidden (deny: masked; appears nonexistent)"
    on_host = os.path.lexists(path)
    if m == "ro":
        d = "visible read-only"
    elif m == "rw":
        d = "visible read-write"
    elif m == "overlay":
        d = "visible; writes go to the persistent overlay upper dir"
    else:
        d = "visible; writes go to an ephemeral overlay"
    if not on_host:
        if m == "ro":
            return False, False, d + " - but does not exist on the host, so nothing is mounted"
        return False, False, d + " - does not exist on the host (may be created in the sandbox)"
    return True, False, d


# ------------------------------------------------------------------ explain

def explain(policy: P.Policy, path: Union[str, os.PathLike], *,
            overrides: Union[str, os.PathLike, dict, None] = None) -> Explanation:
    """Explain how ``policy`` treats ``path``.

    ``overrides`` (path to / contents of ``overrides.toml``) only improves the
    provenance text; rules from the override layer are recognised by their
    ``<overrides>`` source (as set by ``Instance.policy()``).
    """
    p = os.path.normpath(os.path.abspath(str(path)))
    real = os.path.realpath(p)
    dec = P.decide(policy, p)

    matches = [r for r in P._all_rules(policy)
               if not r.path.startswith("@") and P._rule_matches(r.path, p)]
    losers: list = []
    seen_winner = False
    for r in matches:
        if dec and r is dec.rule and not seen_winner:
            seen_winner = True
            continue
        if dec:
            losers.append(LostRule(r.path, r.mode, r.source or "<unknown>",
                                   _lose_reason(r, dec.rule)))

    winner = dec.rule if dec else None
    if winner:
        if losers:
            reason = "most specific matching rule" if all(
                P._depth(winner.path) > P._depth(r.path) for r in
                (m for m in matches if m is not winner)) else \
                "wins the tie-break among equally specific rules"
        else:
            reason = "the only matching rule"
        source = _provenance(winner, overrides)
    else:
        reason, source = "", ""

    is_link = real != p
    real_win = None
    vis_path, vis_rule = p, winner
    if is_link:
        rd = P.decide(policy, real)
        real_win = _rule_dict(rd.rule) if rd else None
        # the backend mounts the resolved target, so it governs visibility
        vis_path, vis_rule = real, (rd.rule if rd else winner)
    exists, hidden, desc = _visibility(policy, vis_path, vis_rule)
    if is_link:
        desc += f"  [resolved via symlink to {real}]"
    return Explanation(
        path=p, real_path=real, is_symlink=is_link,
        winner=_rule_dict(winner) if winner else None,
        source=source, reason=reason, losers=losers, real_winner=real_win,
        exists_in_sandbox=exists, hidden=hidden, visibility=desc, root=policy.root)


# ------------------------------------------------------------ backend check

def check_backend(policy: P.Policy, backend_name: str) -> list:
    """Findings if ``policy`` were compiled for ``backend_name``.

    ``auto`` is checked as ``bwrap`` (the Linux default).  Unknown names raise
    :class:`ExplainError`.
    """
    name = "bwrap" if backend_name == "auto" else backend_name
    caps = BACKEND_CAPS.get(name)
    if caps is None:
        raise ExplainError(f"unknown backend {backend_name!r}; expected one of: "
                           f"{', '.join(sorted(BACKEND_CAPS))}")
    issues: list = []
    for r in P.effective_rules(policy):
        if r.mode not in caps["modes"]:
            hint = ""
            if r.mode in ("overlay", "tmp-overlay"):
                hint = "; the rule would be dropped (use the bwrap backend, or ro/rw)"
            issues.append(Issue("error", "overlay",
                                f"{name} cannot honor mode {r.mode!r} for {r.path}{hint}",
                                f"{r.mode} {r.path}"))
    if policy.root not in caps["roots"]:
        issues.append(Issue("error", "root",
                            f"{name} cannot build a {policy.root!r} root; "
                            "it only supports a permissive root (sensitive paths denied)"))
    if not caps["seccomp"]:
        issues.append(Issue("warn", "seccomp",
                            f"sb's seccomp filter is not applied by {name} "
                            "(srt manages its own syscall filtering)"))
    lim = {k: v for k, v in asdict(policy.limits).items() if v is not None}
    if lim and not caps["rlimits"]:
        issues.append(Issue("error", "rlimits",
                            f"[limits] {lim} cannot be enforced by {name} "
                            "(it would run unlimited)"))
    if policy.net.mode not in caps["net"]:
        issues.append(Issue("error", "net",
                            f"{name} does not support net mode {policy.net.mode!r}"
                            + ("; srt only takes an explicit domain list (its schema rejects wildcards)"
                               if name == "srt" and policy.net.mode == "full" else "")))
    if policy.nested and not caps.get("nested", True):
        issues.append(Issue("warn", "nested",
                            f"nested = true is ignored by {name} "
                            "(nested user namespaces stay blocked)"))
    return issues
