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
        "modes": {"ro", "rw", *P.OVERLAY_MODES, "deny"},
        "roots": {"allowlist", "permissive"},
        "net": {"none", "full"},
        "seccomp": True,
        "rlimits": True,
        "path_remap": True,    # PathRule.src != path (bind mounts)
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
        "path_remap": False,   # srt allows/denies host paths; it cannot mount elsewhere
    },
    # macOS sandbox-exec + generated SBPL.  Seatbelt can neither overlay nor
    # bind-mount, so no overlay modes and no remap (both fail closed).
    "seatbelt": {
        "modes": {"ro", "rw", "deny"},
        "roots": {"allowlist", "permissive"},
        "net": {"none", "full"},
        "seccomp": False,
        "rlimits": False,
        "nested": False,
        "path_remap": False,
    },
}


def _seatbelt_overlay_msg(mode: str, path: str) -> str:
    return (f"seatbelt (macOS) cannot overlay or bind-mount, so it cannot honor "
            f"{mode!r} for {path}. Use ro/rw rules instead, or keep the overlay in a rule with "
            'platform = "linux" and give darwin a ro/rw fallback rule, or (for the '
            "workspace) set the template's [workspace] mode to ro/rw")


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
    unset_notes: list = field(default_factory=list)   # [str] unset provenance for this path
    host_path: Optional[str] = None   # host path backing `path` when it is remapped
    host_rule: Optional[dict] = None  # the mount rule that remaps it
    inactive_notes: list = field(default_factory=list)   # [str] platform-conditional rules skipped here

    def to_dict(self) -> dict:
        d = asdict(self)
        return d

    def format(self) -> str:
        out = [f"path:        {self.path}"]
        if self.host_path:
            hr = self.host_rule or {}
            out.append(f"host path:   {self.host_path}  (bind mount {hr.get('src')} -> {hr.get('path')})")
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
        for n in self.unset_notes:
            out.append(f"unset:       {n}")
        for n in self.inactive_notes:
            out.append(f"inactive:    {n}")
        if self.losers:
            out.append("also matched (lost):")
            for l in self.losers:
                out.append(f"  {l.mode:<11} {l.path}  [{l.source}]  - {l.reason}")
        return "\n".join(out)


# ------------------------------------------------------------------ helpers

def _rule_dict(r: P.PathRule) -> dict:
    return {"path": r.path, "mode": r.mode, "source": r.source, "src": r.src}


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
    lr, wr = P.MODE_RANK[loser.mode], P.MODE_RANK[winner.mode]
    if lr < wr:
        return (f"tie-break at depth {ld}: {winner.mode} outranks {loser.mode} "
                "(deny > overlay modes > ro > rw)")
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


def _visibility(policy: P.Policy, path: str, winner: Optional[P.PathRule],
                host: Optional[str] = None) -> tuple:
    """(exists, hidden, description). ``host``: host path backing ``path``."""
    if winner is None:
        ex, d = _base_visibility(policy, path)
        return ex, not ex, d
    m = winner.mode
    if m == "deny":
        return False, True, "hidden (deny: masked; appears nonexistent)"
    on_host = os.path.lexists(host or path)
    if m == "ro":
        d = "visible read-only"
    elif m == "rw":
        d = "visible read-write"
    elif m == "file-overlay":
        d = "visible with an instance-local writable copy"
    elif m == "tmp-file-overlay":
        d = "visible with a temporary writable copy"
    elif m == "overlay":
        d = "visible; writes go to the persistent overlay upper dir"
    else:
        d = "visible; writes go to an ephemeral overlay"
    if not on_host:
        if m == "ro":
            return False, False, d + " - but does not exist on the host, so nothing is mounted"
        return False, False, d + " - does not exist on the host (may be created in the sandbox)"
    return True, False, d


# ------------------------------------------------------------------ unset

def _layer_label(layer: str) -> str:
    return "override file" if layer == "<overrides>" else f"template {layer}"


def describe_unset(u: "P.UnsetRecord", policy: P.Policy) -> str:
    """One line: who unset what, which rules went away, whether it came back."""
    s = f"{u.path}{' (recursive)' if u.recursive else ''} unset by {_layer_label(u.layer)}"
    if u.removed_sources:
        srcs = ", ".join(dict.fromkeys(x or "<unknown>" for x in u.removed_sources))
        s += f" (removed rule from {srcs})"
    else:
        s += " (matched no rule)"
    again = [r for r in P._all_rules(policy) if r.path == u.path]
    if again:
        s += f"; re-added later by {', '.join(dict.fromkeys(r.source or '<unknown>' for r in again))}"
    return s


def _unset_notes(policy: P.Policy, path: str) -> list:
    notes = []
    for u in policy.unsets:
        if path == u.path or (u.recursive and P._rule_matches(u.path, path)):
            notes.append(describe_unset(u, policy))
    return notes


def _inactive_notes(policy: P.Policy, path: str) -> list:
    """Rules that would cover ``path`` but are for another platform (M7.4)."""
    return [f"{r.mode} {r.path} from {_layer_label(r.layer)} applies only on "
            f"{'/'.join(r.platforms)} (this policy was resolved for {policy.platform or '?'})"
            for r in policy.inactive if P._rule_matches(r.path, path)]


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
        if dec and r == dec.rule and not seen_winner:   # == : projected rules are rebuilt per call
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

    hp = P.host_path_of(policy, p)
    remapped = hp is not None and hp[0] != p
    host_path = hp[0] if remapped else None
    # Symlink resolution below is done on host paths; for a remapped sandbox
    # path the sandbox path itself is not a host path, so it is skipped
    # (the source's own links are resolved by the backend).
    is_link = real != p and not remapped
    real_win = None
    vis_path, vis_rule = p, winner
    if is_link:
        rd = P.decide(policy, real)
        real_win = _rule_dict(rd.rule) if rd else None
        # the backend mounts the resolved target, so it governs visibility
        vis_path, vis_rule = real, (rd.rule if rd else winner)
    exists, hidden, desc = _visibility(policy, vis_path, vis_rule, host_path)
    if is_link:
        desc += f"  [resolved via symlink to {real}]"
    return Explanation(
        path=p, real_path=real if not remapped else (host_path or p), is_symlink=is_link,
        host_path=host_path, host_rule=_rule_dict(hp[1]) if remapped else None,
        winner=_rule_dict(winner) if winner else None,
        source=source, reason=reason, losers=losers, real_winner=real_win,
        exists_in_sandbox=exists, hidden=hidden, visibility=desc, root=policy.root,
        unset_notes=_unset_notes(policy, p), inactive_notes=_inactive_notes(policy, p))


def explain_host(policy: P.Policy, host_path: Union[str, os.PathLike], *,
                 overrides: Union[str, os.PathLike, dict, None] = None) -> list:
    """Explanations for every SANDBOX location that exposes the HOST path
    (``sb policy --explain HOST --host-path``). Empty when nothing mounts it."""
    hp = os.path.normpath(os.path.abspath(str(host_path)))
    return [explain(policy, sp, overrides=overrides)
            for sp in dict.fromkeys(sp for sp, _d in P.decide_host(policy, hp))]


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
            if name == "seatbelt" and r.mode in P.OVERLAY_MODES:
                issues.append(Issue("error", "overlay", _seatbelt_overlay_msg(r.mode, r.path),
                                    f"{r.mode} {r.path}"))
                continue
            hint = ""
            if r.mode in P.OVERLAY_MODES:
                hint = "; the rule would be dropped (use the bwrap backend, or ro/rw)"
            issues.append(Issue("error", "overlay",
                                f"{name} cannot honor mode {r.mode!r} for {r.path}{hint}",
                                f"{r.mode} {r.path}"))
    if not caps.get("path_remap", False):
        for r in P.effective_rules(policy):
            if r.remapped:
                if name == "seatbelt":
                    msg = (f"seatbelt (macOS) cannot bind-mount, so it cannot remap paths: "
                           f"{r.mode} {r.src}:{r.path}. Mount the source at its own path "
                           '(a plain ro/rw rule), or put the remap in a rule with '
                           'platform = "linux" and give darwin a plain fallback rule')
                else:
                    msg = (f"{name} cannot remap paths: {r.src} -> {r.path} "
                           "(use the bwrap backend, or mount at the original path)")
                issues.append(Issue("error", "path_remap", msg, f"{r.mode} {r.path}"))
    if policy.root not in caps["roots"]:
        issues.append(Issue("error", "root",
                            f"{name} cannot build a {policy.root!r} root; "
                            "it only supports a permissive root (sensitive paths denied)"))
    if not caps["seccomp"]:
        issues.append(Issue("warn", "seccomp",
                            f"sb's seccomp filter is not applied by {name} "
                            + ("(seatbelt has no syscall filter)" if name == "seatbelt"
                               else "(srt manages its own syscall filtering)")))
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
