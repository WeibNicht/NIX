"""Read-only socket sampling. Never issue DNS queries or persist endpoint data."""
from collections import Counter
import ipaddress
import sys
import time


def category(endpoint):
    ip = ipaddress.ip_address(endpoint.ip)
    scope = "loopback" if ip.is_loopback else "public" if ip.is_global else "other"
    return scope, int(endpoint.port)


def snapshot(roots, psutil):
    processes, current = {}, set()
    partial = False
    for root in roots:
        processes[root.pid] = root
        try:
            for child in root.children(recursive=True):
                processes[child.pid] = child
        except (psutil.Error, OSError):
            partial = True
    for process in processes.values():
        try:
            for conn in process.net_connections(kind="inet"):
                if not conn.raddr:
                    continue
                if conn.status == psutil.CONN_ESTABLISHED:
                    protocol = "TCP"
                elif conn.status == psutil.CONN_NONE:
                    protocol = "UDP"
                else:
                    continue
                scope, port = category(conn.raddr)
                current.add((process.pid, protocol, scope, port, conn.raddr.ip, tuple(conn.laddr)))
        except (psutil.Error, OSError, ValueError):
            partial = True
    return current, partial


def display(row, peers):
    pid, protocol, scope, port, address, _ = row
    peer = f"[{ipaddress.ip_address(address)}]" if peers else scope
    return f"pid={pid} {protocol} {peer}:{port}"


def observe(target, live=False, peers=False):
    try:
        import psutil
        if not hasattr(psutil.Process, "net_connections"):
            raise ImportError
    except ImportError:
        raise SystemExit('Install the monitor dependency with python -m pip install "psutil>=6"')
    target = str(target)
    peaks, previous = Counter(), set()
    partial = False
    try:
        client = psutil.Process(int(target)) if target.isdecimal() else None
        if live:
            print("Watching sockets | + observed, - no longer observed | Ctrl+C to stop", flush=True)
        waiting = None
        while True:
            if client is not None:
                if not client.is_running() or client.status() == psutil.STATUS_ZOMBIE:
                    break
                roots = [client]
            else:
                name = target.casefold().removesuffix(".exe")
                roots = [p for p in psutil.process_iter(["name"])
                         if (p.info["name"] or "").casefold().removesuffix(".exe") == name]
            if live and waiting != (not roots):
                print("Matched processes: " + str(len(roots)) if roots else "Waiting for process...", flush=True)
            waiting = not roots
            current, missing = snapshot(roots, psutil)
            if live and missing and not partial:
                print("Some process data is unavailable.", flush=True)
            partial |= missing
            peaks |= Counter(row[1:4] for row in current)
            if live:
                for sign, rows in (("+", current - previous), ("-", previous - current)):
                    for row in sorted(rows):
                        print(time.strftime("%H:%M:%S"), sign, display(row, peers), flush=True)
            previous = current
            time.sleep(.5)
    except (psutil.NoSuchProcess, KeyboardInterrupt):
        pass
    except (psutil.Error, OSError):
        partial = True
    print("Inspector | protocol / scope / peer port / peak simultaneous sockets")
    for key, count in sorted(peaks.items()):
        print(*key, count)
    if not peaks:
        print("No connected sockets observed.")
    if partial:
        print("Some process data was unavailable.")


if __name__ == "__main__":
    observe(sys.argv[1], live="--live" in sys.argv[2:], peers="--peers" in sys.argv[2:])
