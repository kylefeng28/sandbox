"""Run a sandboxed command on a pty bridged to the user's terminal (TASKS M1.7).

bwrap ``--new-session`` (setsid) drops the controlling terminal, which kills
job control in interactive shells, but it is what stops TIOCSTI keystroke
injection into the user's real terminal. We keep the flag and instead give the
sandbox its *own* pty: the slave is the child's stdin/stdout/stderr, and a tiny
stdlib helper run inside the sandbox re-acquires it as controlling tty
(``setsid`` + ``TIOCSCTTY``) before ``exec``. The sandbox only ever sees the pty
slave, never the real tty, so TIOCSTI can at worst inject into its own pty.

The parent puts the real tty in raw mode and copies bytes both ways, forwards
SIGWINCH, and always restores the tty.
"""
from __future__ import annotations

import errno
import fcntl
import os
import pty
import select
import shutil
import signal
import struct
import subprocess
import sys
import termios
import tty
from typing import Optional, Sequence

# Runs inside the sandbox as ``python3 -I -c HELPER cmd...``.
HELPER = (
    "import os,sys,fcntl,termios\n"
    "try: os.setsid()\n"
    "except OSError: pass\n"
    "try: fcntl.ioctl(0,termios.TIOCSCTTY,0)\n"
    "except OSError: pass\n"
    "a=sys.argv[1:]\n"
    "os.execvp(a[0],a)\n"
)


def have_tty() -> bool:
    try:
        return os.isatty(0) and os.isatty(1)
    except (OSError, ValueError):
        return False


def wrap_command(cmd: Sequence[str], env=None) -> list:
    """Prefix ``cmd`` with the ctty helper if python3 is found on the sandbox
    PATH; otherwise return it unchanged with a note on stderr."""
    path = (env or os.environ).get("PATH") or os.defpath
    py = shutil.which("python3", path=path)
    if not py:
        print("sb: python3 not found in the sandbox PATH; interactive shell will "
              "have no controlling terminal (no job control)", file=sys.stderr)
        return list(cmd)
    return ["python3", "-I", "-c", HELPER, *cmd]


def _copy_winsize(src: int, dst: int) -> None:
    try:
        ws = fcntl.ioctl(src, termios.TIOCGWINSZ, b"\0" * 8)
        fcntl.ioctl(dst, termios.TIOCSWINSZ, ws)
    except OSError:
        pass


def run_bridged(argv: list, **popen_kw) -> int:
    """Run ``argv`` with a fresh pty as its stdio, bridged to our tty (fd 0/1).
    Returns the exit code (``128+sig`` if killed). Extra kwargs (e.g.
    ``pass_fds``) go to ``Popen``."""
    master, slave = pty.openpty()
    _copy_winsize(1, master)
    try:
        proc = subprocess.Popen(argv, stdin=slave, stdout=slave, stderr=slave, **popen_kw)
    except BaseException:
        os.close(master)
        raise
    finally:
        os.close(slave)

    saved = termios.tcgetattr(0)
    old_handlers: dict = {}
    winch = []

    def on_winch(_s, _f):
        winch.append(1)

    def fwd(signum, _f):
        try:
            proc.send_signal(signum)
        except OSError:
            pass

    try:
        old_handlers[signal.SIGWINCH] = signal.signal(signal.SIGWINCH, on_winch)
        for s in (signal.SIGTERM, signal.SIGHUP):
            old_handlers[s] = signal.signal(s, fwd)
    except ValueError:  # not main thread
        pass
    try:
        tty.setraw(0)
        stdin_open = True
        while True:
            if winch:
                winch.clear()
                _copy_winsize(1, master)
            rl = [master] + ([0] if stdin_open else [])
            try:
                r, _, _ = select.select(rl, [], [], 0.1)
            except InterruptedError:
                continue
            except OSError as e:
                if e.errno == errno.EINTR:
                    continue
                raise
            if master in r:
                try:
                    data = os.read(master, 65536)
                except OSError:  # EIO: every slave fd closed
                    data = b""
                if not data:
                    break
                _write_all(1, data)
            if stdin_open and 0 in r:
                try:
                    data = os.read(0, 65536)
                except OSError:
                    data = b""
                if data:
                    _write_all(master, data)
                else:
                    stdin_open = False
                    try:  # propagate EOF (^D) to the sandbox's line discipline
                        os.write(master, termios.tcgetattr(master)[6][termios.VEOF])
                    except OSError:
                        pass
            if not r and proc.poll() is not None:
                _drain(master)
                break
        rc = proc.wait()
    finally:
        try:
            termios.tcsetattr(0, termios.TCSAFLUSH, saved)
        except termios.error:
            pass
        for s, h in old_handlers.items():
            signal.signal(s, h)
        os.close(master)
        if proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass
            proc.wait()
    return 128 - rc if rc < 0 else rc


def _write_all(fd: int, data: bytes) -> None:
    while data:
        try:
            n = os.write(fd, data)
        except InterruptedError:
            continue
        except OSError:
            return
        data = data[n:]


def _drain(master: int) -> None:
    while True:
        r, _, _ = select.select([master], [], [], 0)
        if not r:
            return
        try:
            data = os.read(master, 65536)
        except OSError:
            return
        if not data:
            return
        _write_all(1, data)
