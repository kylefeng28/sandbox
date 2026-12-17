"""Hand-built classic-BPF seccomp filter for bwrap's ``--seccomp FD`` (M2.2).

No external deps: the program is a packed array of ``struct sock_filter``
(``<HBBI``: code, jt, jf, k), which is exactly what bwrap reads from the fd.

Program shape::

    ld  arch ; jne <this arch> -> KILL        (other ABIs, e.g. i386 compat, die)
    ld  nr
    [x86_64] jge 0x40000000 -> KILL           (x32 ABI)
    jeq <blocked nr>  -> EPERM                (one per blocklisted syscall)
    jeq clone   -> check args[0] & CLONE_NEWUSER  (only when not nested)
    jeq unshare -> same check
    jeq clone3  -> ENOSYS                     (flags live in a struct we can't read;
                                               libc falls back to clone)
    ret ALLOW

Syscall numbers are hard-coded per arch below (no kernel headers needed).
"""
from __future__ import annotations

import os
import platform
import struct
from typing import Optional

# --- BPF / seccomp constants ------------------------------------------------
BPF_LD_W_ABS = 0x20     # BPF_LD | BPF_W | BPF_ABS
BPF_JEQ_K = 0x15        # BPF_JMP | BPF_JEQ | BPF_K
BPF_JGE_K = 0x35        # BPF_JMP | BPF_JGE | BPF_K
BPF_JSET_K = 0x45       # BPF_JMP | BPF_JSET | BPF_K
BPF_RET_K = 0x06        # BPF_RET | BPF_K

OFF_NR, OFF_ARCH, OFF_ARG0 = 0, 4, 16   # struct seccomp_data (arg0 low word, LE)

AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
RET_KILL_PROCESS = 0x80000000
RET_ALLOW = 0x7FFF0000
RET_ERRNO = 0x00050000
EPERM, ENOSYS = 1, 38
CLONE_NEWUSER = 0x10000000
X32_BIT = 0x40000000

# --- per-arch syscall tables --------------------------------------------------
_COMMON_NR = {  # same number on both archs (asm-generic ones added in 5.1)
    "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
    "clone3": 435,
}
SYSCALLS = {
    "x86_64": dict(_COMMON_NR, ptrace=101, process_vm_readv=310, process_vm_writev=311,
                   keyctl=250, add_key=248, request_key=249, userfaultfd=323,
                   kexec_load=246, kexec_file_load=320, bpf=321, perf_event_open=298,
                   mount=165, umount2=166, pivot_root=155, reboot=169,
                   swapon=167, swapoff=168, init_module=175, finit_module=313,
                   delete_module=176, open_by_handle_at=304,
                   clone=56, unshare=272),
    "aarch64": dict(_COMMON_NR, ptrace=117, process_vm_readv=270, process_vm_writev=271,
                    keyctl=219, add_key=217, request_key=218, userfaultfd=282,
                    kexec_load=104, kexec_file_load=294, bpf=280, perf_event_open=241,
                    mount=40, umount2=39, pivot_root=41, reboot=142,
                    swapon=224, swapoff=225, init_module=105, finit_module=273,
                    delete_module=106, open_by_handle_at=265,
                    clone=220, unshare=97),
}
# Denied with EPERM unless explicitly exempted below.
BLOCKLIST = (
    "ptrace", "process_vm_readv", "process_vm_writev",
    "io_uring_setup", "io_uring_enter", "io_uring_register",
    "keyctl", "add_key", "request_key", "userfaultfd",
    "kexec_load", "kexec_file_load", "bpf", "perf_event_open",
    "reboot", "swapon", "swapoff",
    "init_module", "finit_module", "delete_module", "open_by_handle_at",
)
# Inner bwrap needs these to construct and switch to its own root.
MOUNT_SYSCALLS = ("mount", "umount2", "pivot_root")
# Denied with EPERM only when args[0] has CLONE_NEWUSER (skipped when nested).
USERNS_CHECKED = ("clone", "unshare")


def normalize_arch(machine: Optional[str] = None) -> str:
    m = (machine or platform.machine()).lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(m, m)


def build_filter(arch: str, nested: bool = False, allow_ptrace: bool = False) -> bytes:
    """Return the packed ``sock_filter`` array for ``arch`` (x86_64 / aarch64)."""
    arch = normalize_arch(arch)
    if arch not in SYSCALLS:
        raise ValueError(f"seccomp: unsupported arch {arch!r}")
    nr = SYSCALLS[arch]
    # Instructions: (code, k, jt_label, jf_label); labels resolve to forward
    # offsets. A None label means "fall through" (offset 0).
    prog: list = []
    labels: dict = {}

    def ins(code, k=0, jt=None, jf=None):
        prog.append([code, k, jt, jf])

    def label(name):
        labels[name] = len(prog)

    ins(BPF_LD_W_ABS, OFF_ARCH)
    ins(BPF_JEQ_K, AUDIT_ARCH[arch], None, "kill")
    ins(BPF_LD_W_ABS, OFF_NR)
    if arch == "x86_64":
        ins(BPF_JGE_K, X32_BIT, "kill", None)
    for name in BLOCKLIST:
        if allow_ptrace and name == "ptrace":   # `sb learn` runs strace
            continue
        ins(BPF_JEQ_K, nr[name], "eperm", None)
    if not nested:
        for name in MOUNT_SYSCALLS:
            ins(BPF_JEQ_K, nr[name], "eperm", None)
        ins(BPF_JEQ_K, nr["clone3"], "enosys", None)
        for i, name in enumerate(USERNS_CHECKED):
            nxt = f"next{i}"
            ins(BPF_JEQ_K, nr[name], None, nxt)
            ins(BPF_LD_W_ABS, OFF_ARG0)
            ins(BPF_JSET_K, CLONE_NEWUSER, "eperm", "allow")
            label(nxt)
    label("allow")
    ins(BPF_RET_K, RET_ALLOW)
    label("eperm")
    ins(BPF_RET_K, RET_ERRNO | EPERM)
    label("enosys")
    ins(BPF_RET_K, RET_ERRNO | ENOSYS)
    label("kill")
    ins(BPF_RET_K, RET_KILL_PROCESS)

    out = bytearray()
    for pc, (code, k, jt, jf) in enumerate(prog):
        def off(lbl):
            if lbl is None:
                return 0
            d = labels[lbl] - pc - 1
            if not 0 <= d <= 255:
                raise ValueError(f"seccomp: jump out of range at pc={pc}")
            return d
        out += struct.pack("<HBBI", code, off(jt), off(jf), k)
    return bytes(out)


def enabled() -> bool:
    return (os.environ.get("SB_NO_SECCOMP") != "1" and os.name == "posix"
            and platform.system() == "Linux" and normalize_arch() in SYSCALLS)


def open_filter_fd(policy, allow_ptrace: bool = False) -> int:
    """Memfd holding the filter, rewound and inheritable (for bwrap ``--seccomp``)."""
    data = build_filter(normalize_arch(), bool(getattr(policy, "nested", False)),
                        allow_ptrace)
    fd = os.memfd_create("sb-seccomp", 0)
    os.write(fd, data)
    os.lseek(fd, 0, os.SEEK_SET)
    os.set_inheritable(fd, True)
    return fd


def setup(policy, allow_ptrace: bool = False) -> tuple:
    """Single wiring helper: ``(fd_or_None, subprocess_kwargs)``.

    Pass ``fd`` as ``seccomp_fd`` to ``build_command`` and ``**kwargs`` to
    ``subprocess.Popen``/``run`` (``pass_fds``). For ``os.execvp`` the fd is
    already inheritable. Returns ``(None, {})`` if disabled (``SB_NO_SECCOMP=1``)
    or the host arch/OS is unsupported.
    """
    if not enabled():
        return None, {}
    fd = open_filter_fd(policy, allow_ptrace)
    return fd, {"pass_fds": (fd,)}
