"""Template lookup: user dir first, then built-ins (DESIGN §9)."""
from __future__ import annotations

import os
import tomllib
from importlib import resources
from pathlib import Path

from . import policy

_PKG = "sb.templates"


def user_dir() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return Path(base) / "sb" / "templates"


def _builtin_dir():
    # sb/templates is a data dir (no __init__); resolve relative to this file.
    return resources.files("sb").joinpath("templates")


def _check(name: str) -> None:
    if not name or "/" in name or "\\" in name or name.startswith("."):
        raise KeyError(f"invalid template name {name!r}")


def lookup(name: str) -> dict:
    """Return the raw template dict; raises KeyError if not found."""
    _check(name)
    f = user_dir() / f"{name}.toml"
    if f.is_file():
        return tomllib.loads(f.read_text())
    if name in ("claude-agent", "codex-agent"):
        return lookup(name.removesuffix("-agent"))
    b = _builtin_dir().joinpath(f"{name}.toml")
    if b.is_file():
        return tomllib.loads(b.read_text())
    raise KeyError(f"template {name!r} not found (looked in {user_dir()} and built-ins)")


def list_templates() -> list[tuple[str, str]]:
    """Sorted (name, origin) pairs; origin is 'user' or 'builtin'. User shadows built-in."""
    found: dict[str, str] = {}
    b = _builtin_dir()
    if b.is_dir():
        for e in b.iterdir():
            if e.name.endswith(".toml"):
                found[e.name[:-5]] = "builtin"
    u = user_dir()
    if u.is_dir():
        for e in u.glob("*.toml"):
            found[e.stem] = "user"
    return sorted(found.items())


def load(name_or_source, **kw) -> policy.Policy:
    kw.setdefault("lookup", lookup)
    lk = kw.pop("lookup")
    return policy.load_policy(name_or_source, lk, **kw)
