"""Packet test only for a disposable, GitHub-hosted macOS VM."""
import ctypes
import fcntl
import os
from pathlib import Path
import select
import socket
import struct
import subprocess
import sys
import time

if (sys.platform != "darwin" or os.geteuid() != 0 or
        os.getenv("NIX_DISPOSABLE_RUNNER") != "github-hosted"):
    sys.exit("Requires a disposable macOS Actions runner")

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from unix_switch import mac

PF = "/sbin/pfctl"
UID = 59991


def run(*args, data=None):
    return subprocess.run(args, input=data, text=True, capture_output=True, check=True).stdout


def tunnel(n):
    # Darwin kernel control socket. Unit zero requests an unused utun device.
    sock = socket.socket(32, socket.SOCK_DGRAM, 2)
    info = fcntl.ioctl(sock, 0xc0644e03, struct.pack("I96s", 0, b"com.apple.net.utun_control"))
    addr = struct.pack("BBHII5I", 32, 32, 2, struct.unpack_from("I", info)[0], 0, *([0]*5))
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.connect(sock.fileno(), addr, len(addr)):
        raise OSError(ctypes.get_errno(), "utun connect")
    name = sock.getsockopt(2, 2, 64).split(b"\0")[0].decode()
    peer = f"192.0.2.{n+1}"
    run("/sbin/ifconfig", name, "inet", f"192.0.2.{n}", peer, "up")
    return sock, name, peer


def probe(device, uid, expected, title):
    sock, name, peer = device
    route = run("/sbin/route", "-n", "get", peer)
    if "interface: " + name not in route:
        raise RuntimeError("Unexpected route")
    payload = os.urandom(24)
    # Each probe uses a fresh source and destination port to avoid old PF states.
    code = """import socket,sys
with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
    try:
        s.sendto(bytes.fromhex(sys.argv[2]), (sys.argv[1], int(sys.argv[3])))
    except PermissionError:
        sys.exit(9)
"""
    result = subprocess.run([sys.executable, "-I", "-S", "-c", code, peer, payload.hex(),
                             str(30000 + int.from_bytes(payload[:2], "big") % 20000)],
                            user=uid, group=65534, extra_groups=[])
    if result.returncode not in (0, 9):
        raise RuntimeError("Sender failed")
    deadline = time.monotonic() + 2
    seen = False
    while time.monotonic() < deadline and select.select([sock], [], [], max(0, deadline-time.monotonic()))[0]:
        if sock.recv(65535).endswith(payload):
            seen = True
            break
    if seen != expected:
        raise AssertionError(title + ": packet " + ("escaped" if seen else "missing"))
    print("PASS", title, flush=True)


primary = tunnel(10)
fallback = tunnel(20)
probe(fallback, UID, True, "baseline")
# Only load filter rules into this disposable VM, never on the developer's computer.
policy = 'anchor "nix-guard/*"\n'
run(PF, "-n", "-R", "-f", "-", data=policy)
active = "Status: Enabled" in run(PF, "-s", "info")
try:
    run(PF, "-R", "-f", "-", data=policy)
    if not active:
        run(PF, "-e")
    mac(UID, "enable", primary[1])
    mac(UID, "status", primary[1])
    probe(primary, UID, True, "selected tunnel")
    probe(fallback, UID, False, "other interface blocked")
    primary[0].close()
    for _ in range(50):
        if primary[1] not in dict(socket.if_nameindex()).values():
            break
        time.sleep(.1)
    else:
        raise RuntimeError("Tunnel still present")
    probe(fallback, UID, False, "fallback blocked after disconnect")
    probe(fallback, UID + 1, True, "other UID unaffected")
    mac(UID, "disable", None)
    probe(fallback, UID, True, "access restored")
finally:
    primary[0].close()
    fallback[0].close()
    if not active:
        run(PF, "-d")
    run(PF, "-R", "-f", "/etc/pf.conf")
