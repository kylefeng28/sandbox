"""Minimal TOML writer (stdlib only has a reader).

``dumps(data)`` supports str, bool, int, float, lists, nested dicts and lists
of dicts. Layout: scalar/array keys first, then ``[table]`` sections, with
lists of dicts written as ``[[array.of.tables]]``. Dicts inside a mixed list
(or inside an array that also holds non-dicts) are written as inline tables.
Output round-trips through ``tomllib.loads``. ``None`` values are skipped.
"""
from __future__ import annotations

import math
import re
from typing import Any

_BARE = re.compile(r"^[A-Za-z0-9_-]+$")
_ESC = {"\b": "\\b", "\t": "\\t", "\n": "\\n", "\f": "\\f", "\r": "\\r",
        '"': '\\"', "\\": "\\\\"}


def _str(s: str) -> str:
    out = []
    for ch in s:
        if ch in _ESC:
            out.append(_ESC[ch])
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append("\\u%04x" % ord(ch))
        else:
            out.append(ch)
    return '"' + "".join(out) + '"'


def _key(k: str) -> str:
    if not isinstance(k, str):
        raise TypeError(f"TOML keys must be strings, got {k!r}")
    return k if _BARE.match(k) else _str(k)


def _value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, float):
        if math.isnan(v):
            return "nan"
        if math.isinf(v):
            return "inf" if v > 0 else "-inf"
        return repr(v)
    if isinstance(v, str):
        return _str(v)
    if isinstance(v, (list, tuple)):
        return "[" + ", ".join(_value(x) for x in v) + "]"
    if isinstance(v, dict):
        items = [f"{_key(k)} = {_value(x)}" for k, x in v.items() if x is not None]
        return "{ " + ", ".join(items) + " }" if items else "{}"
    raise TypeError(f"cannot encode {type(v).__name__} as TOML")


def _is_aot(v: Any) -> bool:
    return isinstance(v, (list, tuple)) and len(v) > 0 and all(isinstance(x, dict) for x in v)


def _emit(table: dict, prefix: tuple, out: list) -> None:
    for k, v in table.items():
        if v is None or isinstance(v, dict) or _is_aot(v):
            continue
        out.append(f"{_key(k)} = {_value(v)}")
    for k, v in table.items():
        path = prefix + (k,)
        name = ".".join(_key(p) for p in path)
        if isinstance(v, dict):
            out.append("")
            out.append(f"[{name}]")
            _emit(v, path, out)
        elif _is_aot(v):
            for item in v:
                out.append("")
                out.append(f"[[{name}]]")
                _emit(item, path, out)


def dumps(data: dict) -> str:
    out: list = []
    _emit(data, (), out)
    text = "\n".join(out).strip("\n")
    return text + "\n" if text else ""
