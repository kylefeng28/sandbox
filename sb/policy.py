"""Policy IR, TOML loading, ``extends`` resolution, precedence (DESIGN §3, §9).

Public API::

    load_policy(source, lookup, *, home=None, cwd=None, workspace=None,
                expand_path_token=None) -> Policy
    effective_rules(policy) -> list[PathRule]      # sorted by depth, for mounts
    decide(policy, path) -> Decision | None        # winning rule + provenance
    policy_hash(policy) -> str
"""
from __future__ import annotations

import dataclasses
import difflib
import hashlib
import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional, Union

MODES = ("ro", "rw", "overlay", "tmp-overlay", "deny")
BACKENDS = ("bwrap", "srt", "auto")
ROOTS = ("allowlist", "permissive")
NET_MODES = ("none", "full")
# Tie-break rank on equal path depth: higher wins.
_RANK = {"deny": 4, "overlay": 3, "tmp-overlay": 3, "ro": 2, "rw": 1}

_TOP_KEYS = {"name", "description", "extends", "backend", "root", "workspace",
             "path", "net", "env", "limits", "nested"}
_GLOB_CHARS = set("*?[")


class PolicyError(ValueError):
    """Raised for any invalid policy / template."""


@dataclass(frozen=True)
class PathRule:
    path: str
    mode: str
    source: str = ""  # provenance: template/layer name (not part of the hash)

    def __post_init__(self):
        if self.mode not in MODES:
            raise PolicyError(_bad("mode", self.mode, MODES))


@dataclass(frozen=True)
class NetPolicy:
    mode: str = "none"

    def __post_init__(self):
        if self.mode == "proxy":
            raise PolicyError("net.mode = 'proxy' is not supported in v1 (use 'none' or 'full')")
        if self.mode not in NET_MODES:
            raise PolicyError(_bad("net.mode", self.mode, NET_MODES))


@dataclass(frozen=True)
class EnvPolicy:
    allow: tuple[str, ...] = ()
    set: dict = field(default_factory=dict)
    allow_secrets: tuple[str, ...] = ()


@dataclass(frozen=True)
class Limits:
    memory: Optional[str] = None
    tasks: Optional[int] = None
    timeout: Optional[str] = None


@dataclass(frozen=True)
class Policy:
    name: str = ""
    backend: str = "auto"
    root: str = "allowlist"
    workspace: Optional[PathRule] = None
    rules: tuple[PathRule, ...] = ()
    net: NetPolicy = field(default_factory=NetPolicy)
    env: EnvPolicy = field(default_factory=EnvPolicy)
    limits: Limits = field(default_factory=Limits)
    nested: bool = False


@dataclass(frozen=True)
class Decision:
    rule: PathRule
    provenance: str  # layer/template that contributed the winning rule


# --------------------------------------------------------------- helpers

def _bad(what: str, value, allowed: Iterable[str]) -> str:
    allowed = list(allowed)
    msg = f"invalid {what} {value!r}; expected one of: {', '.join(allowed)}"
    if isinstance(value, str):
        close = difflib.get_close_matches(value, allowed, n=1)
        if close:
            msg += f" (did you mean {close[0]!r}?)"
    return msg


def _check_keys(table: dict, allowed: Iterable[str], where: str, layer: str) -> None:
    allowed = set(allowed)
    for k in table:
        if k not in allowed:
            msg = f"{layer}: unknown key {k!r} in {where}"
            close = difflib.get_close_matches(k, allowed, n=1)
            if close:
                msg += f" (did you mean {close[0]!r}?)"
            msg += f"; allowed: {', '.join(sorted(allowed))}"
            raise PolicyError(msg)


def _is_glob(p: str) -> bool:
    return any(c in p for c in _GLOB_CHARS)


def _depth(p: str) -> int:
    return len([c for c in p.split("/") if c])


def _glob_regex(pat: str) -> "re.Pattern[str]":
    out, i = [], 0
    while i < len(pat):
        c = pat[i]
        if pat.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        if c == "*":
            if pat.startswith("**", i):
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(c))
        i += 1
    return re.compile("".join(out))


def _rule_matches(rule_path: str, path: str) -> bool:
    """Does ``rule_path`` (dir/file or glob) cover ``path``?"""
    if _is_glob(rule_path):
        rx = _glob_regex(rule_path.lstrip("/") if rule_path.startswith("**") else rule_path)
        target = path
        # glob matches path itself or any ancestor
        while True:
            if rx.fullmatch(target) or (rule_path.startswith("**") and rx.fullmatch(target.lstrip("/"))):
                return True
            if target in ("/", ""):
                return False
            target = os.path.dirname(target) or "/"
    return path == rule_path or rule_path == "/" or path.startswith(rule_path.rstrip("/") + "/")


# --------------------------------------------------------------- layers

@dataclass
class _Layer:
    """Merged, not-yet-expanded view of one template (and its bases)."""
    backend: Optional[str] = None
    root: Optional[str] = None
    workspace: Optional[PathRule] = None
    rules: list = field(default_factory=list)
    net: Optional[str] = None
    env_allow: list = field(default_factory=list)
    env_set: dict = field(default_factory=dict)
    env_allow_secrets: list = field(default_factory=list)
    limits: dict = field(default_factory=dict)
    nested: Optional[bool] = None
    name: str = ""

    def overlay(self, child: "_Layer") -> None:
        for attr in ("backend", "root", "workspace", "net", "nested"):
            v = getattr(child, attr)
            if v is not None:
                setattr(self, attr, v)
        self.rules.extend(child.rules)
        for a in child.env_allow:
            if a not in self.env_allow:
                self.env_allow.append(a)
        for a in child.env_allow_secrets:
            if a not in self.env_allow_secrets:
                self.env_allow_secrets.append(a)
        self.env_set.update(child.env_set)
        self.limits.update(child.limits)


def _parse_layer(data: dict, layer: str) -> tuple[_Layer, list[str]]:
    if not isinstance(data, dict):
        raise PolicyError(f"{layer}: template must be a table")
    _check_keys(data, _TOP_KEYS, "top level", layer)
    L = _Layer(name=layer)

    ext = data.get("extends", [])
    if isinstance(ext, str):
        ext = [ext]
    if not isinstance(ext, list) or not all(isinstance(e, str) for e in ext):
        raise PolicyError(f"{layer}: 'extends' must be a list of template names")

    if "backend" in data:
        if data["backend"] not in BACKENDS:
            raise PolicyError(f"{layer}: " + _bad("backend", data["backend"], BACKENDS))
        L.backend = data["backend"]
    if "root" in data:
        if data["root"] not in ROOTS:
            raise PolicyError(f"{layer}: " + _bad("root", data["root"], ROOTS))
        L.root = data["root"]
    if "nested" in data:
        if not isinstance(data["nested"], bool):
            raise PolicyError(f"{layer}: 'nested' must be a boolean")
        L.nested = data["nested"]

    if "workspace" in data:
        ws = data["workspace"]
        if not isinstance(ws, dict):
            raise PolicyError(f"{layer}: [workspace] must be a table")
        _check_keys(ws, {"path", "mode"}, "[workspace]", layer)
        mode = ws.get("mode", "rw")
        if mode not in MODES:
            raise PolicyError(f"{layer}: [workspace] " + _bad("mode", mode, MODES))
        L.workspace = PathRule(ws.get("path", "$CWD"), mode, layer)

    paths = data.get("path", [])
    if not isinstance(paths, list):
        raise PolicyError(f"{layer}: 'path' must be an array of tables ([[path]])")
    for i, p in enumerate(paths):
        if not isinstance(p, dict):
            raise PolicyError(f"{layer}: path[{i}] must be a table")
        _check_keys(p, {"path", "mode"}, f"[[path]] #{i + 1}", layer)
        if "path" not in p or "mode" not in p:
            raise PolicyError(f"{layer}: [[path]] #{i + 1} needs both 'path' and 'mode'")
        if not isinstance(p["path"], str):
            raise PolicyError(f"{layer}: [[path]] #{i + 1} 'path' must be a string")
        if p["mode"] not in MODES:
            raise PolicyError(f"{layer}: [[path]] #{i + 1} " + _bad("mode", p["mode"], MODES))
        L.rules.append(PathRule(p["path"], p["mode"], layer))

    if "net" in data:
        net = data["net"]
        if not isinstance(net, dict):
            raise PolicyError(f"{layer}: [net] must be a table")
        _check_keys(net, {"mode"}, "[net]", layer)
        if "mode" in net:
            try:
                L.net = NetPolicy(net["mode"]).mode
            except PolicyError as e:
                raise PolicyError(f"{layer}: {e}") from None

    if "env" in data:
        env = data["env"]
        if not isinstance(env, dict):
            raise PolicyError(f"{layer}: [env] must be a table")
        _check_keys(env, {"allow", "set", "allow_secrets"}, "[env]", layer)
        secrets = env.get("allow_secrets", [])
        if not isinstance(secrets, list) or not all(isinstance(a, str) for a in secrets):
            raise PolicyError(f"{layer}: env.allow_secrets must be a list of strings")
        L.env_allow_secrets = list(secrets)
        allow = env.get("allow", [])
        if not isinstance(allow, list) or not all(isinstance(a, str) for a in allow):
            raise PolicyError(f"{layer}: env.allow must be a list of strings")
        st = env.get("set", {})
        if not isinstance(st, dict) or not all(isinstance(v, str) for v in st.values()):
            raise PolicyError(f"{layer}: env.set must be a table of strings")
        L.env_allow = list(allow)
        L.env_set = dict(st)

    if "limits" in data:
        lim = data["limits"]
        if not isinstance(lim, dict):
            raise PolicyError(f"{layer}: [limits] must be a table")
        _check_keys(lim, {"memory", "tasks", "timeout"}, "[limits]", layer)
        for k in ("memory", "timeout"):
            if k in lim and not isinstance(lim[k], str):
                raise PolicyError(f"{layer}: limits.{k} must be a string like '4G' / '2h'")
        if "tasks" in lim and (not isinstance(lim["tasks"], int) or isinstance(lim["tasks"], bool)):
            raise PolicyError(f"{layer}: limits.tasks must be an integer")
        L.limits = dict(lim)
    return L, ext


Lookup = Callable[[str], dict]


def _resolve(name: str, data: dict, lookup: Lookup, stack: tuple) -> _Layer:
    layer, bases = _parse_layer(data, name)
    merged = _Layer(name=name)
    for b in bases:
        if b in stack or b == name:
            chain = " -> ".join(list(stack) + [name, b])
            raise PolicyError(f"extends cycle detected: {chain}")
        try:
            bdata = lookup(b)
        except (KeyError, FileNotFoundError) as e:
            raise PolicyError(f"{name}: cannot find base template {b!r} ({e})") from None
        merged.overlay(_resolve(b, bdata, lookup, stack + (name,)))
    merged.overlay(layer)
    return merged


# --------------------------------------------------------------- tokens

def _expand_tokens(path: str, home: str, cwd: str, workspace: str, where: str) -> str:
    if path == "~" or path.startswith("~/"):
        path = home + path[1:]
    for tok, val in (("$WORKSPACE", workspace), ("$HOME", home), ("$CWD", cwd)):
        path = re.sub(re.escape(tok) + r"(?![A-Za-z0-9_])", lambda m, v=val: v, path)
    if "$" in path.replace("$$", ""):
        m = re.search(r"\$\w+", path)
        raise PolicyError(f"{where}: unknown token {m.group(0) if m else '$'!r} in path {path!r}"
                          " (known: ~ $HOME $WORKSPACE $CWD @PATH)")
    return path


def _norm(path: str) -> str:
    if path.startswith("@"):
        return path
    if path.startswith("**"):
        return path  # unanchored glob, kept for the resolver
    if not path.startswith("/"):
        raise PolicyError(f"path {path!r} is not absolute (use ~, $HOME, $WORKSPACE or $CWD)")
    n = os.path.normpath(path)
    return "//" == n[:2] and n[1:] or n


def load_policy(source: Union[dict, str, os.PathLike], lookup: Lookup, *,
                home: Optional[str] = None, cwd: Optional[str] = None,
                workspace: Optional[str] = None,
                expand_path_token: Optional[Callable[[str], list]] = None) -> Policy:
    """Load, merge and expand a policy.

    ``source``: a template dict, a path to a TOML file, or (if str with no
    path separator and not an existing file) a template name via ``lookup``.
    ``lookup(name) -> dict`` fetches a template (raise KeyError/FileNotFoundError
    when missing). ``expand_path_token(token) -> [paths]`` expands tokens like
    ``@PATH``; without it such tokens stay in the rules for the resolver.
    ``workspace`` overrides the workspace path (the mode is kept).
    """
    home = home or os.path.expanduser("~")
    cwd = cwd or os.getcwd()

    if isinstance(source, dict):
        name, data = source.get("name", "<inline>"), source
    else:
        sp = str(source)
        if os.path.isfile(sp):
            try:
                data = tomllib.loads(Path(sp).read_text())
            except tomllib.TOMLDecodeError as e:
                raise PolicyError(f"{sp}: invalid TOML: {e}") from None
            name = data.get("name", Path(sp).stem)
        else:
            try:
                data = lookup(sp)
            except (KeyError, FileNotFoundError) as e:
                raise PolicyError(f"cannot find template {sp!r} ({e})") from None
            name = sp
    if not isinstance(name, str):
        raise PolicyError("'name' must be a string")

    L = _resolve(name, data, lookup, ())

    ws_rule = L.workspace
    if workspace is not None:
        ws_rule = PathRule(workspace, ws_rule.mode if ws_rule else "rw", "<cli>")
    if ws_rule is not None:
        wp = _expand_tokens(ws_rule.path, home, cwd, cwd, f"workspace ({ws_rule.source})")
        if not wp.startswith("/"):
            wp = os.path.join(cwd, wp)
        ws_rule = dataclasses.replace(ws_rule, path=_norm(wp))
    ws_path = ws_rule.path if ws_rule else cwd

    rules: list[PathRule] = []
    for r in L.rules:
        p = _expand_tokens(r.path, home, cwd, ws_path, f"rule from {r.source}")
        if p.startswith("@") and expand_path_token is not None:
            for ep in expand_path_token(p):
                rules.append(dataclasses.replace(r, path=_norm(ep)))
        else:
            rules.append(dataclasses.replace(r, path=_norm(p)))

    env_set = {k: _expand_tokens(v, home, cwd, ws_path, f"env.set.{k}") if "$" in v or v.startswith("~") else v
               for k, v in L.env_set.items()}
    return Policy(
        name=name,
        backend=L.backend or "auto",
        root=L.root or "allowlist",
        workspace=ws_rule,
        rules=tuple(rules),
        net=NetPolicy(L.net or "none"),
        env=EnvPolicy(tuple(L.env_allow), env_set, tuple(L.env_allow_secrets)),
        limits=Limits(**L.limits),
        nested=bool(L.nested),
    )


# --------------------------------------------------------------- precedence

def _all_rules(policy: Policy) -> list[PathRule]:
    out = list(policy.rules)
    if policy.workspace is not None:
        out.append(policy.workspace)
    return out


def _key(rule: PathRule) -> tuple:
    return (_depth(rule.path), _RANK[rule.mode])


def effective_rules(policy: Policy) -> list[PathRule]:
    """Rules with same-path conflicts resolved, sorted shallow -> deep.

    Emit mounts in this order: later (deeper) mounts shadow earlier ones.
    Among identical paths only the tie-break winner (deny > overlay/tmp-overlay
    > ro > rw; later layer wins a remaining tie) survives.
    """
    best: dict[str, PathRule] = {}
    for r in _all_rules(policy):
        cur = best.get(r.path)
        if cur is None or _RANK[r.mode] >= _RANK[cur.mode]:
            best[r.path] = r
    return sorted(best.values(), key=lambda r: (_depth(r.path), r.path))


def decide(policy: Policy, path: Union[str, os.PathLike]) -> Optional[Decision]:
    """The rule that governs ``path``: longest matching path wins; ties by
    deny > overlay/tmp-overlay > ro > rw. ``None`` if no rule covers it
    (the root style decides then)."""
    p = os.path.normpath(str(path))
    winner: Optional[PathRule] = None
    for r in _all_rules(policy):
        if r.path.startswith("@") or not _rule_matches(r.path, p):
            continue
        if winner is None or _key(r) >= _key(winner):
            winner = r
    return Decision(winner, winner.source) if winner else None


def policy_hash(policy: Policy) -> str:
    """Stable sha256 over the semantic content (ignores name/provenance/order)."""
    doc = {
        "backend": policy.backend,
        "root": policy.root,
        "rules": sorted([r.path, r.mode] for r in effective_rules(policy)),
        "workspace": [policy.workspace.path, policy.workspace.mode] if policy.workspace else None,
        "net": policy.net.mode,
        "env": {"allow": sorted(policy.env.allow), "set": dict(sorted(policy.env.set.items())),
                "allow_secrets": sorted(policy.env.allow_secrets)},
        "limits": dataclasses.asdict(policy.limits),
        "nested": policy.nested,
    }
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
