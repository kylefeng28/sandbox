"""Managed ``post-checkout`` hook warning about branch switches (DESIGN §13, M5.5).

The hook is a static POSIX sh block between marker lines, written into the
real repo's hooks dir (``core.hooksPath`` honored). It finds attached sandboxes
through ``refs/sb/*/base`` pins, needs no ``sb`` binary, no network, no eval,
and always exits 0 so a warning can never fail a checkout.

Every git call is a no-shell subprocess; nothing here follows a symlinked hook.
"""
from __future__ import annotations

import os
import re
import stat
import sys
import tempfile
from pathlib import Path
from typing import Callable, Optional

from sb import gitpin

BEGIN = "# >>> sb managed (do not edit) >>>"
END = "# <<< sb managed <<<"

BLOCK = f"""{BEGIN}
if [ "${{3:-}}" = 1 ] && [ "${{1:-}}" != "${{2:-}}" ]; then
  _sb_names=$(git for-each-ref --format='%(refname)' 'refs/sb/*/base' 2>/dev/null |
    while IFS= read -r _sb_ref; do
      _sb_n=${{_sb_ref#refs/sb/}}
      _sb_n=${{_sb_n%/base}}
      case "$_sb_n" in
        ''|[!a-z0-9]*|*[!a-z0-9._-]*) continue ;;
      esac
      printf '%s ' "$_sb_n"
    done)
  if [ -n "$_sb_names" ]; then
    echo "sb: warning: you switched branches while sandboxes are attached: ${{_sb_names% }}. Their overlay now sees a mixed working tree. Recreate them or switch back." >&2
  fi
  unset _sb_names
fi
{END}
"""

NEW_FILE_HEAD = "#!/bin/sh\n"
_SHEBANG_OK = re.compile(r"^#!\s*(/usr/bin/env\s+(-S\s+)?)?(/\S*/)?(ba)?sh(\s.*)?$")
_NAME_OK = re.compile(r"^[a-z0-9][a-z0-9._-]*$")


class GitHookError(RuntimeError):
    pass


def create_warning(repo) -> str:
    return (f"sb: warning: do not switch branches (git checkout/switch) in {repo} "
            "while sandboxes are attached; the workspace overlay reads the live "
            "working tree and a branch switch gives sandboxes a mixed view "
            "(see docs/DESIGN.md §13).")


def hooks_dir(repo) -> Path:
    r = gitpin._git(repo, "rev-parse", "--git-path", "hooks")
    if not r or r[0] != 0 or not r[1].strip():
        raise GitHookError(f"cannot resolve hooks dir of {repo} (is git available?)")
    p = Path(r[1].strip())
    return p if p.is_absolute() else Path(repo) / p


def hook_path(repo) -> Path:
    return hooks_dir(repo) / "post-checkout"


def _outside_note(repo, hooks: Path) -> Optional[str]:
    try:
        real = hooks.resolve()
        gitdir = (Path(repo) / ".git").resolve()
        if real == gitdir or gitdir in real.parents:
            return None
    except OSError:
        pass
    return (f"core.hooksPath points outside {repo}/.git ({hooks}); the hook there "
            "may be shared with other repositories")


def _read(path: Path) -> Optional[str]:
    if path.is_symlink():
        raise GitHookError(f"refusing to touch symlinked hook {path}")
    if not path.exists():
        return None
    if not path.is_file():
        raise GitHookError(f"{path} is not a regular file")
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        raise GitHookError(f"cannot read {path}: {e}") from None


def has_block(text: Optional[str]) -> bool:
    if not text:
        return False
    lines = text.splitlines()
    return BEGIN in lines and END in lines and lines.index(BEGIN) < lines.index(END)


def _strip_block(text: str) -> str:
    lines = text.splitlines(keepends=True)
    out, skipping = [], False
    for ln in lines:
        s = ln.rstrip("\r\n")
        if not skipping and s == BEGIN:
            skipping = True
            if out and out[-1].strip() == "":
                out.pop()  # the blank separator we added
            continue
        if skipping:
            if s == END:
                skipping = False
            continue
        out.append(ln)
    return "".join(out)


def _unsafe_reason(text: str) -> Optional[str]:
    lines = text.splitlines()
    if not lines or not lines[0].startswith("#!"):
        return "existing hook has no shebang"
    if not _SHEBANG_OK.match(lines[0].strip()):
        return f"existing hook is not a sh/bash script ({lines[0].strip()})"
    if "\0" in text:
        return "existing hook is binary"
    last = next((ln.strip() for ln in reversed(lines) if ln.strip()), "")
    if re.match(r"^(exec|exit)(\s|$)", last):
        return f"existing hook ends with '{last.split()[0]}', an appended block would never run"
    return None


def manual_instructions(path: Path) -> str:
    return (f"add the following block to {path} (before any final exec/exit), keeping it "
            f"executable:\n{BLOCK}")


def _write_atomic(path: Path, text: str, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".post-checkout.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, mode | stat.S_IXUSR | stat.S_IRUSR | stat.S_IWUSR)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def install(repo) -> Path:
    """Install/refresh the managed block. Raises GitHookError when unsafe."""
    path = hook_path(repo)
    text = _read(path)
    if text is None:
        _write_atomic(path, NEW_FILE_HEAD + "\n" + BLOCK, 0o755)
        return path
    mode = stat.S_IMODE(path.stat().st_mode)
    if has_block(text):
        base = _strip_block(text)
        if base.strip() in ("", NEW_FILE_HEAD.strip()):
            new = NEW_FILE_HEAD + "\n" + BLOCK
        else:
            new = base.rstrip("\n") + "\n\n" + BLOCK
        if new != text:
            _write_atomic(path, new, mode)
        return path
    why = _unsafe_reason(text)
    if why:
        raise GitHookError(f"{why}; not modifying {path}\n{manual_instructions(path)}")
    _write_atomic(path, text.rstrip("\n") + "\n\n" + BLOCK, mode)
    return path


def uninstall(repo) -> bool:
    """Remove only our block. True if something was removed."""
    path = hook_path(repo)
    text = _read(path)
    if not has_block(text):
        return False
    rest = _strip_block(text)
    mode = stat.S_IMODE(path.stat().st_mode)
    if rest.strip() in ("", NEW_FILE_HEAD.strip()):
        os.unlink(path)
    else:
        _write_atomic(path, rest, mode)
    return True


def status(repo) -> dict:
    path = hook_path(repo)
    try:
        installed = has_block(_read(path))
    except GitHookError:
        installed = False
    return {"installed": installed, "path": str(path),
            "pins": sorted(gitpin.list_pins(repo)),
            "note": _outside_note(repo, path.parent)}


def remove_if_unused(repo) -> None:
    """Drop our block when no sandbox pins remain. Best effort, warns only."""
    try:
        if gitpin.list_pins(repo):
            return
        uninstall(repo)
    except (GitHookError, OSError) as e:
        print(f"sb: warning: could not remove the post-checkout hook block in {repo}: {e}",
              file=sys.stderr)


def _default_prompt(msg: str) -> str:
    sys.stderr.write(msg)
    sys.stderr.flush()
    return input()


def warn_and_offer(repo, name: str, interactive: bool,
                   prompt: Optional[Callable[[str], str]] = None) -> None:
    """Always warn; offer to install the hook (interactive only). Never raises."""
    print(create_warning(repo), file=sys.stderr)
    try:
        st = status(repo)
        if st["installed"]:
            return
        cmd = f"sb git-hook install --repo {repo}"
        if not interactive:
            print(f"sb: hint: to be warned about branch switches, run: {cmd}", file=sys.stderr)
            return
        extra = f"\n  note: {st['note']}" if st["note"] else ""
        q = (f"Install a post-checkout hook in {repo} that warns if you switch branches "
             f"while sandboxes are attached? [y/N]{extra} ")
        try:
            ans = (prompt or _default_prompt)(q)
        except EOFError:
            ans = ""
        if ans.strip().lower() not in ("y", "yes"):
            print(f"sb: hint: you can install it later with: {cmd}", file=sys.stderr)
            return
        try:
            p = install(repo)
            print(f"sb: installed post-checkout hook block in {p}", file=sys.stderr)
        except GitHookError as e:
            print(f"sb: warning: hook not installed: {e}", file=sys.stderr)
    except Exception as e:  # a hook offer must never fail create
        print(f"sb: warning: branch-switch hook check failed: {e}", file=sys.stderr)


def cmd_git_hook(args) -> int:
    repo = Path(os.path.abspath(os.path.expanduser(args.repo or os.getcwd())))
    root = gitpin.repo_root(repo)
    if root is None:
        print(f"sb: {repo} is not the top of a git repository", file=sys.stderr)
        return 1
    try:
        if args.action == "install":
            p = install(root)
            print(f"installed: {p}")
            note = _outside_note(root, p.parent)
            if note:
                print(f"note: {note}")
        elif args.action == "uninstall":
            print("removed" if uninstall(root) else "not installed (nothing to remove)")
        else:
            st = status(root)
            print(f"installed: {'yes' if st['installed'] else 'no'}")
            print(f"hook: {st['path']}")
            print(f"attached instances: {', '.join(n for n in st['pins'] if _NAME_OK.match(n)) or '-'}")
            if st["note"]:
                print(f"note: {st['note']}")
    except GitHookError as e:
        print(f"sb: {e}", file=sys.stderr)
        return 1
    return 0
