"""Build a disposable shell job using only filtered text and trusted tools."""
import json
from pathlib import Path

import sandbox
import workspace


WHEELS = Path(__file__).resolve().parent / ".runtime" / "wheels"


def extend(argv, version, libdir):
    argv.insert(1, "--nproc=256")
    argv.extend(["--symlink", "usr/bin", "/bin", "--dir", "/wheels",
                 "--dev-bind", "/dev/null", "/dev/null",
                 "--symlink", "/work/tmp", "/tmp",
                 "--symlink", version, "/usr/bin/python3"])
    for path in ["/usr/bin/busybox", "/usr/bin/git", libdir + "/libpcre2-8.so.0"]:
        argv.extend(["--ro-bind", path, path])
    for cmd in ("sh cat ls mkdir cp mv rm pwd echo printf touch sort uniq wc head tail "
                "grep sed awk cut find xargs diff tr env test true false sleep tar gzip").split():
        argv.extend(["--symlink", "busybox", "/usr/bin/" + cmd])
    env = dict(PATH="/usr/bin", GIT_CONFIG_NOSYSTEM="1", GIT_TERMINAL_PROMPT="0",
               GIT_AUTHOR_NAME="Studio", GIT_AUTHOR_EMAIL="studio@invalid",
               GIT_COMMITTER_NAME="Studio", GIT_COMMITTER_EMAIL="studio@invalid",
               PYTHONDONTWRITEBYTECODE="1", PIP_NO_INDEX="1", PIP_FIND_LINKS="/wheels",
               PIP_DISABLE_PIP_VERSION_CHECK="1")
    pip = sorted(Path("/usr/share/python-wheels").glob("pip-*.whl"))
    if pip:
        argv.extend(["--ro-bind", str(pip[-1]), "/pip.whl"])
        # Distribution pip loads a CA file even offline. Never mount the host trust store.
        ca = "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt"
        if Path(ca).is_file():
            argv.extend(["--ro-bind", ca, "/etc/ssl/certs/ca-certificates.crt"])
        env["PYTHONPATH"] = "/pip.whl"
    wheels = WHEELS
    if not wheels.is_symlink():
        for wheel in wheels.glob("*.whl"):
            if wheel.is_file() and not wheel.is_symlink():
                argv.extend(["--ro-bind", str(wheel), "/wheels/" + wheel.name])
    for key, value in env.items():
        argv.extend(["--setenv", key, value])


BOOT = """
import os, subprocess
from pathlib import Path
Path("tmp").mkdir()
Path("src").mkdir()
os.chdir("src")
def copy(files):
    for name, text in files.items():
        path = Path(name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text.encode())
copy(initial)
for args in (["init", "-q", "--template="], ["add", "."], ["commit", "-qm", "Snapshot", "--allow-empty"]):
    subprocess.run(["git", "-c", "maintenance.auto=false", *args], check=True, stderr=1)
copy(staged)
os.dup2(1, 2)
os.execv("/bin/sh", ["sh", "-c", command])
"""


def execute(session, command):
    original = json.loads((session / "snapshot.json").read_text(encoding="utf8"))
    def sources(files):
        return {r["path"]: r["text"] for r in files.values()}
    params = sources(original), sources(workspace.current(session)), command
    return sandbox.run_python("initial, staged, command = " + repr(params) + "\n" + BOOT, studio=True)
