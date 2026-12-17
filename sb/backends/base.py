"""Backend interface (DESIGN §2): Policy IR -> a runnable command line."""
from __future__ import annotations

import abc
import re
from dataclasses import dataclass, field
from typing import Mapping, Optional, Sequence

from sb.policy import Policy


class BackendError(RuntimeError):
    """The backend cannot honor the policy (fail closed, never drop a rule)."""


def rule_id(path: str) -> str:
    """Stable directory-safe id of an overlay rule, used for ``upper/<id>/`` and
    ``work/<id>/``. ``/home/u/proj`` -> ``home_u_proj``; ``/`` -> ``root``."""
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", path.strip("/"))
    return s or "root"


@dataclass
class LaunchContext:
    """Per-launch state supplied by the caller (instance store or one-shot run).

    overlays:     rule id (see :func:`rule_id`) -> (upper_dir, work_dir) host
                  paths for ``overlay`` rules. ``tmp-overlay`` needs none.
    scratch_home: host dir bind-mounted rw on ``$HOME`` (instead of an empty
                  tmpfs / the real home).
    env:          extra variables set inside the sandbox (after the allowlist,
                  before ``policy.env.set``).
    """
    overlays: dict = field(default_factory=dict)
    scratch_home: Optional[str] = None
    env: dict = field(default_factory=dict)
    preview: bool = False


class Backend(abc.ABC):
    name = "?"

    @abc.abstractmethod
    def build_command(self, policy: Policy, cmd: Sequence[str], *,
                      env: Mapping[str, str],
                      instance_dirs: Optional[LaunchContext] = None,
                      seccomp_fd: Optional[int] = None) -> list:
        """Full argv (including the backend binary) that runs ``cmd`` under
        ``policy``. ``env`` is the *host* environment the allowlist filters.
        Raises :class:`BackendError` for rules that cannot be honored."""
