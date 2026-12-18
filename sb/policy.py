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
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, NamedTuple, Optional, Union

TEMPORARY_MODE = {"overlay": "tmp-overlay", "file-overlay": "tmp-file-overlay"}
OVERLAY_MODES = (*TEMPORARY_MODE, *TEMPORARY_MODE.values())
MODES = ("ro", "rw", *OVERLAY_MODES, "deny")
# Loader-only pseudo-mode: removes inherited rules; never a PathRule mode and
# never seen by backends.
UNSET = "unset"
LOADER_MODES = MODES + (UNSET,)
BACKENDS = ("bwrap", "srt", "seatbelt", "auto")
# ``platform = ...`` on a [[path]] entry (M7.4): the entry only applies on the
# listed platform(s); on any other host it is dropped while the template is
# parsed (so merge/unset/explain/snapshots only ever see the active rules).
PLATFORMS = ("linux", "darwin")
ROOTS = ("allowlist", "permissive")
NET_MODES = ("none", "full")
# Tie-break rank on equal path depth: higher wins.
MODE_RANK = {"deny": 4, **dict.fromkeys(OVERLAY_MODES, 3), "ro": 2, "rw": 1}

_TOP_KEYS = {"name", "description", "extends", "backend", "root", "workspace",
             "path", "net", "env", "limits", "nested"}
_GLOB_CHARS = set("*?[")


class PolicyError(ValueError):
    """Raised for any invalid policy / template."""


def current_platform() -> str:
    """``"darwin"`` / ``"linux"`` (else ``sys.platform``): what ``platform = ...``
    entries are matched against when ``load_policy`` gets no explicit platform."""
    return "darwin" if sys.platform == "darwin" else (
        "linux" if sys.platform.startswith("linux") else sys.platform)


@dataclass(frozen=True)
class PathRule:
    path: str
    mode: str
    source: str = ""  # provenance: template/layer name (not part of the hash)
    # Bind-mount source (M6.2): absolute HOST path exposed at the SANDBOX path
    # ``path``. ``None`` means identity (host path == ``path``). NOTE the
    # attribute is ``src`` because ``source`` is the (older) provenance field;
    # the TOML key is ``source``. Always construct with keyword arguments.
    src: Optional[str] = None

    def __post_init__(self):
        if self.mode not in MODES:
            raise PolicyError(_bad("mode", self.mode, MODES))
        if self.src is not None:
            _check_src(self)

    @property
    def host_path(self) -> str:
        """The host path this rule refers to (``src`` or, if identity, ``path``)."""
        return self.src if self.src else self.path

    @property
    def remapped(self) -> bool:
        return bool(self.src) and self.src != self.path


_NO_REMAP_DST = ("/proc", "/dev", "/sys")


def parse_workspace_arg(spec: str) -> tuple:
    """``--workspace SRC[:DST]`` -> ``(sandbox_path, host_source_or_None)``,
    both absolute and ``~``-expanded. ``SRC`` alone keeps today's meaning
    (``DST == SRC``, relative paths resolved against the cwd)."""
    src, dst = parse_bind(spec, allow_relative_src=True)
    s = os.path.abspath(os.path.expanduser(src))
    if dst is None:
        return s, None
    return os.path.abspath(os.path.expanduser(dst)), s


def _check_src(r: "PathRule") -> None:
    """Validation of ``PathRule.src`` (``src == path`` is normalized to identity
    by the loader; here only reject nonsense)."""
    # (tokens such as ~ / $HOME may still be unexpanded here; the loader checks
    # absoluteness after expansion)
    if not isinstance(r.src, str) or not r.src:
        raise PolicyError(f"rule {r.path!r}: source must be a non-empty string")
    if r.mode == "deny":
        raise PolicyError(f"rule {r.path!r}: a deny rule cannot have a source "
                          "(deny paths are host paths and are projected automatically)")
    if r.path.startswith("@") or _is_glob(r.path) or _is_glob(r.src):
        raise PolicyError(f"rule {r.path!r}: source cannot be combined with a glob or @token")
    if r.src != r.path and r.path.startswith("/"):
        for bad in _NO_REMAP_DST:
            if r.path == bad or r.path.startswith(bad + "/"):
                raise PolicyError(f"rule {r.path!r}: cannot mount a source under {bad}")
        if r.path == "/":
            raise PolicyError("cannot mount a source at '/'")


def parse_bind(spec: str, *, allow_relative_src: bool = False) -> tuple:
    """Split ``SRC[:DST]`` into ``(src, dst_or_None)``.

    The separator is the first unescaped ``:`` whose right-hand side starts
    with ``/`` or ``~`` (so ``/a:b/c:/d`` is src ``/a:b/c``, dst ``/d``); a
    literal colon can also be written ``\\:``. Several candidate separators are
    ambiguous and rejected. Both sides must be absolute or start with ``~``
    (``allow_relative_src`` additionally lets SRC be relative, for
    ``--workspace``). With no separator the result is ``(spec, None)``.
    """
    if not isinstance(spec, str) or not spec:
        raise PolicyError("empty path")
    # tokenise: positions of unescaped colons; unescape \:
    chars, cuts, i = [], [], 0
    while i < len(spec):
        c = spec[i]
        if c == "\\" and spec[i + 1:i + 2] == ":":
            chars.append(":")
            i += 2
            continue
        if c == ":":
            cuts.append(len(chars))
        chars.append(c)
        i += 1
    text = "".join(chars)
    cand = [k for k in cuts if text[k + 1:k + 2] in ("/", "~")]
    if len(cand) > 1:
        raise PolicyError(f"ambiguous SRC:DST {spec!r}: more than one ':' is followed by a path; "
                          "escape literal colons as '\\:'")
    if not cand:
        return text, None
    k = cand[0]
    src, dst = text[:k], text[k + 1:]
    if not src or not dst:
        raise PolicyError(f"invalid SRC:DST {spec!r}")
    for what, v in (("source", src), ("destination", dst)):
        if v == "~" or v.startswith(("~/", "/")):
            continue
        if what == "source" and allow_relative_src:
            continue
        raise PolicyError(f"{what} {v!r} must be absolute or start with ~ (in {spec!r})")
    return src, dst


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


class UnsetRecord(NamedTuple):
    """Provenance of a ``mode = "unset"`` entry (not part of the policy hash)."""
    path: str
    layer: str
    removed_sources: tuple = ()   # sources of the rules it removed (may repeat)
    recursive: bool = False


class InactiveRule(NamedTuple):
    """A ``[[path]]`` entry skipped because its ``platform`` does not match the
    host (provenance for ``--explain`` / ``template show``; never hashed)."""
    path: str
    mode: str
    layer: str
    platforms: tuple


@dataclass(frozen=True)
class _Unset:
    """Pending ``unset`` entry inside a merged layer (loader-internal)."""
    path: str
    layer: str
    recursive: bool = False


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
    unsets: tuple = ()   # tuple[UnsetRecord]; provenance only, never hashed
    platform: str = ""   # platform the ``platform = ...`` entries were resolved for
    inactive: tuple = ()   # tuple[InactiveRule]; provenance only, never hashed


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
    inactive: list = field(default_factory=list)   # InactiveRule: other-platform entries

    def overlay(self, child: "_Layer") -> None:
        for attr in ("backend", "root", "workspace", "net", "nested"):
            v = getattr(child, attr)
            if v is not None:
                setattr(self, attr, v)
        self.rules.extend(child.rules)
        self.inactive.extend(child.inactive)
        for a in child.env_allow:
            if a not in self.env_allow:
                self.env_allow.append(a)
        for a in child.env_allow_secrets:
            if a not in self.env_allow_secrets:
                self.env_allow_secrets.append(a)
        self.env_set.update(child.env_set)
        self.limits.update(child.limits)


def _parse_platforms(value, where: str, layer: str) -> tuple:
    """``platform = "darwin"`` or ``["linux", "darwin"]`` -> tuple of names."""
    vals = [value] if isinstance(value, str) else value
    if not isinstance(vals, list) or not vals or not all(isinstance(v, str) for v in vals):
        raise PolicyError(f"{layer}: {where} 'platform' must be a platform name or a "
                          f"non-empty list of them ({', '.join(PLATFORMS)})")
    for v in vals:
        if v not in PLATFORMS:
            raise PolicyError(f"{layer}: {where} " + _bad("platform", v, PLATFORMS))
    return tuple(dict.fromkeys(vals))


def _parse_layer(data: dict, layer: str, platform: Optional[str] = None) -> tuple[_Layer, list[str]]:
    platform = platform or current_platform()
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
        _check_keys(ws, {"path", "mode", "source"}, "[workspace]", layer)
        mode = ws.get("mode", "rw")
        if mode not in MODES:
            raise PolicyError(f"{layer}: [workspace] " + _bad("mode", mode, MODES))
        if "source" in ws and not isinstance(ws["source"], str):
            raise PolicyError(f"{layer}: [workspace] 'source' must be a string")
        try:
            L.workspace = PathRule(ws.get("path", "$CWD"), mode, layer, src=ws.get("source"))
        except PolicyError as e:
            raise PolicyError(f"{layer}: [workspace] {e}") from None

    paths = data.get("path", [])
    if not isinstance(paths, list):
        raise PolicyError(f"{layer}: 'path' must be an array of tables ([[path]])")
    for i, p in enumerate(paths):
        if not isinstance(p, dict):
            raise PolicyError(f"{layer}: path[{i}] must be a table")
        _check_keys(p, {"path", "mode", "recursive", "source", "platform"}, f"[[path]] #{i + 1}", layer)
        if "source" in p and not isinstance(p["source"], str):
            raise PolicyError(f"{layer}: [[path]] #{i + 1} 'source' must be a string")
        if "source" in p and p.get("mode") == UNSET:
            raise PolicyError(f"{layer}: [[path]] #{i + 1} an 'unset' entry cannot have a 'source'")
        if "path" not in p or "mode" not in p:
            raise PolicyError(f"{layer}: [[path]] #{i + 1} needs both 'path' and 'mode'")
        if not isinstance(p["path"], str):
            raise PolicyError(f"{layer}: [[path]] #{i + 1} 'path' must be a string")
        if p["mode"] not in LOADER_MODES:
            raise PolicyError(f"{layer}: [[path]] #{i + 1} " + _bad("mode", p["mode"], LOADER_MODES))
        if "recursive" in p:
            if p["mode"] != UNSET:
                raise PolicyError(f"{layer}: [[path]] #{i + 1} 'recursive' only applies to mode = \"unset\"")
            if not isinstance(p["recursive"], bool):
                raise PolicyError(f"{layer}: [[path]] #{i + 1} 'recursive' must be a boolean")
        if "platform" in p:
            plats = _parse_platforms(p["platform"], f"[[path]] #{i + 1}", layer)
            if platform not in plats:
                # not for this host: validated above, then dropped (kept only as provenance)
                L.inactive.append(InactiveRule(p["path"], p["mode"], layer, plats))
                continue
        if p["mode"] == UNSET:
            L.rules.append(_Unset(p["path"], layer, bool(p.get("recursive", False))))
        else:
            try:
                L.rules.append(PathRule(p["path"], p["mode"], layer, src=p.get("source")))
            except PolicyError as e:
                raise PolicyError(f"{layer}: [[path]] #{i + 1} {e}") from None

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


def _resolve(name: str, data: dict, lookup: Lookup, stack: tuple,
             platform: Optional[str] = None) -> _Layer:
    layer, bases = _parse_layer(data, name, platform)
    merged = _Layer(name=name)
    for b in bases:
        if b in stack or b == name:
            chain = " -> ".join(list(stack) + [name, b])
            raise PolicyError(f"extends cycle detected: {chain}")
        try:
            bdata = lookup(b)
        except (KeyError, FileNotFoundError) as e:
            raise PolicyError(f"{name}: cannot find base template {b!r} ({e})") from None
        merged.overlay(_resolve(b, bdata, lookup, stack + (name,), platform))
    merged.overlay(layer)
    return merged


# --------------------------------------------------------------- tokens

def _darwin_user_temp_dir() -> str:
    """macOS per-user temp dir (``confstr(_CS_DARWIN_USER_TEMP_DIR)``, the
    ``/var/folders/xx/yyy/T`` that ``$TMPDIR`` normally points at), resolved.
    Elsewhere a placeholder that never exists (rules using it are darwin-only)."""
    try:
        return os.path.realpath(os.confstr(65537))   # 65537 = _CS_DARWIN_USER_TEMP_DIR
    except (AttributeError, ValueError, OSError):
        return "/var/empty/sb-no-darwin-user-temp-dir"


def _expand_tokens(path: str, home: str, cwd: str, workspace: str, where: str) -> str:
    if path == "~" or path.startswith("~/"):
        path = home + path[1:]
    if "$DARWIN_USER_TEMP_DIR" in path:
        path = re.sub(r"\$DARWIN_USER_TEMP_DIR(?![A-Za-z0-9_])",
                      lambda m: _darwin_user_temp_dir(), path)
    for tok, val in (("$WORKSPACE", workspace), ("$HOME", home), ("$CWD", cwd)):
        path = re.sub(re.escape(tok) + r"(?![A-Za-z0-9_])", lambda m, v=val: v, path)
    if "$" in path.replace("$$", ""):
        m = re.search(r"\$\w+", path)
        raise PolicyError(f"{where}: unknown token {m.group(0) if m else '$'!r} in path {path!r}"
                          " (known: ~ $HOME $WORKSPACE $CWD $DARWIN_USER_TEMP_DIR @PATH)")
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
                workspace_source: Optional[str] = None,
                platform: Optional[str] = None,
                expand_path_token: Optional[Callable[[str], list]] = None) -> Policy:
    """Load, merge and expand a policy.

    ``source``: a template dict, a path to a TOML file, or (if str with no
    path separator and not an existing file) a template name via ``lookup``.
    ``lookup(name) -> dict`` fetches a template (raise KeyError/FileNotFoundError
    when missing). ``expand_path_token(token) -> [paths]`` expands tokens like
    ``@PATH``; without it such tokens stay in the rules for the resolver.
    ``workspace`` overrides the workspace (sandbox) path (the mode is kept);
    ``workspace_source`` is then the host directory mounted there (default:
    the same path). ``platform`` ("linux"/"darwin", default: this host) selects
    which ``[[path]] platform = ...`` entries are active.
    """
    platform = platform or current_platform()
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

    L = _resolve(name, data, lookup, (), platform)

    ws_rule = L.workspace
    if workspace is None and workspace_source is not None:
        raise PolicyError("workspace_source given without workspace")
    if workspace is not None:
        ws_rule = PathRule(workspace, ws_rule.mode if ws_rule else "rw", "<cli>",
                           src=workspace_source)
    ws_src = None
    if ws_rule is not None:
        wp = _expand_tokens(ws_rule.path, home, cwd, cwd, f"workspace ({ws_rule.source})")
        if not wp.startswith("/"):
            wp = os.path.join(cwd, wp)
        ws_rule = dataclasses.replace(ws_rule, path=_norm(wp))
        if ws_rule.src is not None:
            sp_ = _expand_tokens(ws_rule.src, home, cwd, cwd, f"workspace source ({ws_rule.source})")
            if not sp_.startswith("/"):
                sp_ = os.path.join(cwd, sp_)
            ws_src = _norm(sp_)
        ws_rule = _with_src(ws_rule, ws_rule.path, ws_src)
    ws_path = ws_rule.path if ws_rule else cwd
    ws_host = ws_rule.host_path if ws_rule else cwd   # $WORKSPACE inside a `source`

    # entries: (literal path after token expansion, rule); `unset` entries
    # are applied in order against what has accumulated so far.
    acc: list[tuple[str, PathRule]] = []
    unsets: list[UnsetRecord] = []
    for r in L.rules:
        if isinstance(r, _Unset):
            u = _norm(_expand_tokens(r.path, home, cwd, ws_path, f"unset from {r.layer}"))
            if r.path.strip() in ("$CWD", "$WORKSPACE") or (
                    ws_rule is not None and u == ws_rule.path):
                raise PolicyError(f"{r.layer}: cannot unset the workspace path {u!r}; "
                                  "change it with [workspace] instead")
            keep, removed = [], []
            for lit, x in acc:
                if _unset_hits(u, lit, x.path, r.recursive):
                    removed.append(x.source)
                else:
                    keep.append((lit, x))
            acc = keep
            unsets.append(UnsetRecord(u, r.layer, tuple(removed), r.recursive))
            continue
        p = _expand_tokens(r.path, home, cwd, ws_path, f"rule from {r.source}")
        lit = _norm(p)
        rsrc = None
        if r.src is not None:
            sx = _expand_tokens(r.src, home, cwd, ws_host, f"source of rule from {r.source}")
            if not sx.startswith("/"):
                raise PolicyError(f"rule from {r.source}: source {r.src!r} is not absolute "
                                  "(use ~, $HOME, $WORKSPACE or $CWD)")
            rsrc = _norm(sx)
        if p.startswith("@") and expand_path_token is not None:
            for ep in expand_path_token(p):
                acc.append((lit, dataclasses.replace(r, path=_norm(ep))))
        else:
            acc.append((lit, _with_src(r, lit, rsrc)))
    rules = [x for _, x in acc]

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
        unsets=tuple(unsets),
        platform=platform,
        inactive=tuple(L.inactive),
    )


def _unset_hits(u: str, literal: str, final: str, recursive: bool) -> bool:
    """Does an unset of ``u`` drop a rule (``literal`` pre-@PATH-expansion
    string, ``final`` resolved path)? Exact string match; with ``recursive``
    also plain (non-glob, non-token) rules located beneath ``u``."""
    if u in (literal, final):
        return True
    if recursive and not u.startswith(("@", "**")) and not _is_glob(u):
        base = u.rstrip("/") + "/"
        return (not final.startswith(("@", "**")) and not _is_glob(final)
                and final.startswith(base))
    return False


# --------------------------------------------------------------- precedence

def _with_src(rule: PathRule, path: str, src: Optional[str]) -> PathRule:
    """``rule`` at ``path`` with an expanded source (``src == path`` -> identity)."""
    return dataclasses.replace(rule, path=path, src=None if src in (None, path) else src)


def _base_rules(policy: Policy) -> list[PathRule]:
    out = list(policy.rules)
    if policy.workspace is not None:
        out.append(policy.workspace)
    return out


def _under(p: str, base: str) -> bool:
    return p == base or base == "/" or p.startswith(base.rstrip("/") + "/")


def _forms(p: str) -> list:
    """Textual and symlink-resolved forms of a host path (deduped)."""
    out = [p]
    try:
        rp = os.path.realpath(p)
    except (OSError, ValueError):
        rp = p
    if rp != p:
        out.append(rp)
    return out


def _rels(host: str, base: str) -> list:
    """Relative suffixes (``""`` = same path) of ``host`` below ``base``,
    over all textual/resolved forms of both."""
    out = []
    for h in _forms(host):
        for b in _forms(base):
            if _under(h, b):
                rel = h[len(b.rstrip("/")):] if b != "/" else h
                if rel not in out:
                    out.append(rel)
    return out


def _join(dest: str, rel: str) -> str:
    return dest.rstrip("/") + rel if dest != "/" else rel or "/"


def _projected(rules: list) -> list:
    """Deny rules at SANDBOX paths that mirror host-path denies onto every
    remapped mount (deny projection).

    For a mount with source S at D and a (non-glob) deny P:

    * P under or equal to S  -> deny at D + (P - S)  (P == S masks the mount);
    * S strictly under P     -> nothing: the deeper (narrower) explicit rule
      beats the shallower deny, exactly like an identity rule nested in a deny;
    * unrelated              -> nothing.

    Glob denies are expanded against the sources by the backend (they need
    the file system) via :func:`project_host_path`.
    """
    mounts = [r for r in rules if r.remapped and r.mode != "deny"]
    if not mounts:
        return []
    out, seen = [], set()
    for m in mounts:
        for d in rules:
            if d.mode != "deny" or d.path.startswith("@") or _is_glob(d.path):
                continue
            for rel in _rels(d.path, m.src):
                dest = _join(m.path, rel)
                if dest in seen:
                    continue
                seen.add(dest)
                out.append(PathRule(path=dest, mode="deny",
                                    source=f"projected from deny {d.path} via {m.path}"
                                           f" (source {m.src})"))
    return out


def _all_rules(policy: Policy) -> list[PathRule]:
    """Base rules + the workspace + denies projected onto remapped mounts."""
    base = _base_rules(policy)
    return base + _projected(base)


def project_host_path(policy: Policy, host_path: str) -> list:
    """``[(sandbox_path, mount_rule)]``: every sandbox location where
    ``host_path`` is exposed through a mount (identity rules map a path to
    itself). Deny rules and globs/@tokens are not mounts and are skipped."""
    out = []
    for r in _base_rules(policy):
        if r.mode == "deny" or r.path.startswith("@") or _is_glob(r.path):
            continue
        for rel in _rels(host_path, r.host_path):
            out.append((_join(r.path, rel), r))
    return out


def host_path_of(policy: Policy, sandbox_path: str) -> Optional[tuple]:
    """Map a sandbox path to ``(host_path, mount_rule)`` through the deepest
    mount covering it; ``None`` if no mount rule covers it."""
    best = None
    for r in _base_rules(policy):
        if r.mode == "deny" or r.path.startswith("@") or _is_glob(r.path):
            continue
        if _under(sandbox_path, r.path) and (best is None or _depth(r.path) >= _depth(best.path)):
            best = r
    if best is None:
        return None
    rel = sandbox_path[len(best.path.rstrip("/")):] if best.path != "/" else sandbox_path
    return _join(best.host_path, rel), best


def _key(rule: PathRule) -> tuple:
    return (_depth(rule.path), MODE_RANK[rule.mode])


def effective_rules(policy: Policy) -> list[PathRule]:
    """Rules with same-path conflicts resolved, sorted shallow -> deep.

    Emit mounts in this order: later (deeper) mounts shadow earlier ones.
    Among identical paths only the tie-break winner (deny > overlay modes
    > ro > rw; later layer wins a remaining tie) survives. Rules are keyed by
    SANDBOX path; denies projected onto remapped mounts are included (their
    ``source`` provenance says ``projected from deny ...``).
    """
    best: dict[str, PathRule] = {}
    for r in _all_rules(policy):
        cur = best.get(r.path)
        if cur is None or MODE_RANK[r.mode] >= MODE_RANK[cur.mode]:
            best[r.path] = r
    return sorted(best.values(), key=lambda r: (_depth(r.path), r.path))


def decide(policy: Policy, path: Union[str, os.PathLike]) -> Optional[Decision]:
    """The rule that governs ``path``: longest matching path wins; ties by
    deny > overlay modes > ro > rw. ``None`` if no rule covers it
    (the root style decides then)."""
    p = os.path.normpath(str(path))
    winner: Optional[PathRule] = None
    for r in _all_rules(policy):
        if r.path.startswith("@") or not _rule_matches(r.path, p):
            continue
        if winner is None or _key(r) >= _key(winner):
            winner = r
    return Decision(winner, winner.source) if winner else None


def decide_host(policy: Policy, host_path: Union[str, os.PathLike]) -> list:
    """Where is ``host_path`` visible? ``[(sandbox_path, Decision | None)]``,
    one entry per exposing mount, with the winning rule at that sandbox
    location (a deny wins where a host-path deny was projected)."""
    hp = os.path.normpath(str(host_path))
    out, seen = [], set()
    for sp, _m in project_host_path(policy, hp):
        if sp not in seen:
            seen.add(sp)
            out.append((sp, decide(policy, sp)))
    return out


def policy_hash(policy: Policy) -> str:
    """Stable sha256 over the semantic content (ignores name/provenance/order).
    ``src`` is part of a rule only when remapped, so identity policies hash as
    before."""
    def row(r):
        return [r.path, r.mode] + ([r.src] if r.remapped else [])

    doc = {
        "backend": policy.backend,
        "root": policy.root,
        "rules": sorted(row(r) for r in effective_rules(policy)),
        "workspace": row(policy.workspace) if policy.workspace else None,
        "net": policy.net.mode,
        "env": {"allow": sorted(policy.env.allow), "set": dict(sorted(policy.env.set.items())),
                "allow_secrets": sorted(policy.env.allow_secrets)},
        "limits": dataclasses.asdict(policy.limits),
        "nested": policy.nested,
    }
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
