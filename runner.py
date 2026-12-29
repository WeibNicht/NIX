"""Trusted bootstrap executed inside Bubblewrap, before reading the job."""

import ctypes as c
import errno
import os
import sys


# Linux x86-64. No networking, process creation, exec, namespace changes,
# ptrace, ioctl, io_uring, BPF or kernel keyring operations.
ALLOWED = """
read write readv writev pread64 pwrite64 close lseek dup dup2 dup3 fcntl
open openat access faccessat faccessat2 stat fstat lstat newfstatat statx
getdents64 getcwd chdir fchdir readlink readlinkat
mkdir mkdirat unlink unlinkat rmdir rename renameat renameat2 truncate ftruncate
fsync fdatasync umask
brk mmap mprotect munmap mremap madvise
rt_sigaction rt_sigprocmask rt_sigreturn sigaltstack
futex sched_yield getrandom clock_gettime clock_getres clock_nanosleep
nanosleep gettimeofday time times getrusage
getpid getppid gettid getuid geteuid getgid getegid
exit exit_group
""".split()


def restrict():
    lib = c.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [c.c_uint32]
    lib.seccomp_init.restype = c.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [c.c_char_p]
    lib.seccomp_rule_add.argtypes = [c.c_void_p, c.c_uint32, c.c_int, c.c_uint]
    lib.seccomp_load.argtypes = [c.c_void_p]
    lib.seccomp_release.argtypes = [c.c_void_p]
    deny = 0x00050000 | errno.EPERM  # SCMP_ACT_ERRNO
    allow = 0x7FFF0000              # SCMP_ACT_ALLOW
    ctx = lib.seccomp_init(deny)
    if not ctx:
        raise RuntimeError
    try:
        for name in ALLOWED:
            num = lib.seccomp_syscall_resolve_name(name.encode("ascii"))
            if num < 0 or lib.seccomp_rule_add(ctx, allow, num, 0):
                raise RuntimeError
        if "execve" in ALLOWED:
            # CPython uses FIOCLEX when opening a script. Permit only that ioctl.
            class Compare(c.Structure):
                _fields_ = [("arg", c.c_uint), ("op", c.c_uint),
                            ("a", c.c_uint64), ("b", c.c_uint64)]
            lib.seccomp_rule_add_array.argtypes = [c.c_void_p, c.c_uint32, c.c_int, c.c_uint, c.POINTER(Compare)]
            if lib.seccomp_rule_add_array(ctx, allow, lib.seccomp_syscall_resolve_name(b"ioctl"),
                                          1, c.byref(Compare(1, 4, 0x5451, 0))):
                raise RuntimeError
        if lib.seccomp_load(ctx):
            raise RuntimeError
    finally:
        lib.seccomp_release(ctx)


if __name__ == "__main__":
    os.closerange(3, 2**31 - 1)
    if sys.argv[1:] == ["studio"]:
        # Separate profile for the offline build shell. No socket, ptrace,
        # mount, keyring, general ioctl or access to the host process tree.
        ALLOWED.extend("""
        uname execve clone fork vfork wait4 pipe pipe2 poll ppoll select pselect6
        set_tid_address set_robust_list rseq arch_prctl prlimit64 getrlimit
        getpgrp getpgid setpgid getgroups sched_getaffinity restart_syscall
        chmod fchmod fchmodat link linkat symlink symlinkat utimensat
        sendfile copy_file_range flock statfs fstatfs kill tgkill
        """.split())
    restrict()
    with open("/job.py", "rb") as job:
        source = job.read()
    sys.stderr = sys.stdout
    sys.stdout.buffer.write(b"NIX/1 ready\n")
    exec(compile(source, "/job.py", "exec"), {"__name__": "__main__", "__file__": "/job.py"})
