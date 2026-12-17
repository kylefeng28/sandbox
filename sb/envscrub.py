"""Env scrubbing: drop well-known secret variables unless explicitly allowed."""
from __future__ import annotations

import fnmatch
from typing import Iterable, Mapping

SECRET_PATTERNS = (
    "AWS_*", "GITHUB_TOKEN", "GH_TOKEN", "ANTHROPIC_API_KEY", "OPENAI_API_KEY",
    "*_TOKEN", "*_SECRET", "*_PASSWORD", "*_API_KEY", "*_SECRET_KEY",
    "*_ACCESS_KEY", "SSH_AUTH_SOCK", "GPG_AGENT_INFO", "DBUS_SESSION_BUS_ADDRESS",
    "GOOGLE_APPLICATION_CREDENTIALS", "AZURE_*SECRET*", "NPM_TOKEN",
)


def is_secret_name(name: str) -> bool:
    up = name.upper()
    return any(fnmatch.fnmatchcase(up, p) for p in SECRET_PATTERNS)


def build_env(host: Mapping[str, str], allow: Iterable[str],
              allow_secrets: Iterable[str] = ()) -> dict:
    """Allowlisted host vars, minus secret-looking names not in allow_secrets."""
    ok = set(allow_secrets)
    out = {}
    for k in allow:
        if k in host and (k in ok or not is_secret_name(k)):
            out[k] = host[k]
    return out
