"""Launch one disposable, offline Python job. No fallback to host execution."""

import os
from pathlib import Path
import selectors
import subprocess
import sys
import time


MAX_OUTPUT = 16384
TIMEOUT = 4
READY = b"NIX/1 ready\n"
LIBDIR = "/usr/lib/x86_64-linux-gnu"
LIBS = """
ld-linux-x86-64.so.2 libc.so.6 libm.so.6 libz.so.1 libexpat.so.1
libffi.so.8 libseccomp.so.2 libcrypto.so.3 libssl.so.3 libbz2.so.1.0
liblzma.so.5 libsqlite3.so.0 libzstd.so.1 libuuid.so.1
""".split()


GAME = Path(__file__).resolve().parent / ".runtime" / "game"


def _command(fd, game=False, studio=False):
    version = f"python{sys.version_info.major}.{sys.version_info.minor}"
    argv = [
        "/usr/bin/prlimit", "--as=268435456", "--cpu=2", "--nofile=64",
        "--fsize=4194304", "--core=0", "--", "/usr/bin/bwrap",
        "--unshare-all", "--unshare-user", "--disable-userns",
        "--die-with-parent", "--new-session", "--cap-drop", "ALL",
        "--hostname", "nix", "--clearenv", "--setenv", "HOME", "/work",
        "--setenv", "LANG", "C.UTF-8", "--setenv", "TZ", "UTC",
        "--symlink", "usr/lib", "/lib",
        "--symlink", LIBDIR, "/lib64",
    ]
    if studio:
        from studio import extend
        extend(argv, version, LIBDIR)
    libs = LIBS
    if game:
        libs = LIBS + "libdl.so.2 libpthread.so.0 librt.so.1 libgcc_s.so.1 libstdc++.so.6".split()
        for directory in ("pygame", "pygame_ce.libs"):
            argv.extend(["--ro-bind", str(GAME / directory), "/game/" + directory])
        for option in ("SDL_VIDEODRIVER", "SDL_AUDIODRIVER"):
            argv.extend(["--setenv", option, "dummy"])
        argv.extend(["--setenv", "PYGAME_HIDE_SUPPORT_PROMPT", "1"])
    for path in [f"/usr/bin/{version}", f"/usr/lib/{version}",
                 *(f"{LIBDIR}/{lib}" for lib in libs)]:
        argv.extend(["--ro-bind", path, path])
    return argv + [
        "--ro-bind", str(Path(__file__).with_name("runner.py")), "/runner.py",
        "--file", str(fd), "/job.py",
        "--size", "67108864" if studio else "8388608", "--tmpfs", "/work", "--chdir", "/work",
        "--remount-ro", "/", "--",
        f"/usr/bin/{version}", "-I", "-S", "-B", "-u", "-X", "utf8", "/runner.py",
    ] + (["studio"] if studio else [])


def _collect(proc):
    # Drain only a bounded amount, even when the job never writes a newline.
    deadline = time.monotonic() + TIMEOUT
    data = bytearray()
    cap = MAX_OUTPUT + len(READY)
    with selectors.DefaultSelector() as poll:
        poll.register(proc.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not poll.select(remaining):
                return {"ok": False, "error": "timeout"}
            chunk = os.read(proc.stdout.fileno(), min(4096, cap + 1 - len(data)))
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > cap:
                return {"ok": False, "error": "output_limit"}
    status = proc.wait(timeout=max(0, deadline - time.monotonic()))
    if not data.startswith(READY):
        return {"ok": False, "error": "sandbox_unavailable"}
    result = {"ok": status == 0, "output": data[len(READY):].decode("utf-8", "replace")}
    if status:
        result["error"] = "job_failed"
    return result


def run_python(code, *, game=False, studio=False):
    if sys.platform != "linux" or os.uname().machine != "x86_64" or os.geteuid() == 0:
        return {"ok": False, "error": "sandbox_unavailable"}
    try:
        with os.fdopen(os.memfd_create("nix"), "w+b") as job:
            job.write(code.encode("utf-8"))
            job.seek(0)
            fd = job.fileno()
            with subprocess.Popen(
                _command(fd, game, studio), env={}, cwd="/", pass_fds=(fd,),
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            ) as proc:
                try:
                    return _collect(proc)
                finally:
                    if proc.poll() is None:
                        proc.kill()
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout"}
    except (OSError, subprocess.SubprocessError):
        return {"ok": False, "error": "sandbox_unavailable"}
