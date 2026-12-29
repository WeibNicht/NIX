"""Unix kill switch for a dedicated, unprivileged agent account."""
import os
from pathlib import Path
import re
import socket
import subprocess
import sys


def command(argv, text=None):
    result = subprocess.run(argv, input=text, capture_output=True, text=True, timeout=15,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"})
    if result.returncode:
        raise SystemExit("Firewall command failed. Check privileges and kernel support. " +
                         result.stderr.strip()[:250])
    return result.stdout


def interface(name):
    if not name or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}", name) or name in ("lo", "lo0"):
        raise SystemExit("Specify a virtual VPN interface with --tunnel.")
    try:
        socket.if_nametoindex(name)
    except OSError:
        raise SystemExit("Tunnel unavailable. Existing rules were left in place.") from None
    if sys.platform == "linux":
        path = Path("/sys/class/net") / name
        if (path / "device").exists() or not (int((path / "flags").read_text(), 16) & 1):
            raise SystemExit("Choose an active virtual tunnel.")


def linux(uid, action, tunnel, nft):
    table = f"nix_guard_{uid}"
    def query(*args):
        return command([nft, "-n", *args])

    def exists():
        return "table inet " + table in query("list", "tables").splitlines()

    def read():
        output = query("list", "table", "inet", table)
        pattern = (rf'table inet {table} \{{ chain outbound \{{ type filter hook output '
                   rf'priority (?:filter \+ )?10; policy accept; meta skuid {uid} '
                   r'oifname != "([A-Za-z0-9_.-]+)" drop \} \}')
        match = re.fullmatch(pattern, " ".join(output.split()))
        if not match:
            raise SystemExit("Unexpected table contents. Refusing to change or claim protection.")
        return match[1]

    current = read() if exists() else None
    if action == "disable":
        if current:
            query("delete", "table", "inet", table)
        if exists():
            raise SystemExit("Table still present.")
        return "Rule absent."
    if action == "enable":
        tunnel = tunnel or current
        interface(tunnel)
        batch = (f"delete table inet {table}\n" if current else "") + (
            f"create table inet {table}\n"
            f"add chain inet {table} outbound {{ type filter hook output priority 10; policy accept; }}\n"
            f'add rule inet {table} outbound meta skuid {uid} oifname != "{tunnel}" drop\n')
        command([nft, "-f", "-"], batch)
        current = read()
    if not current:
        return "Rule absent."
    if tunnel and tunnel != current:
        raise SystemExit("Configured interface differs from requested tunnel.")
    return f"Active outbound block for UID {uid} outside {current}. Tunnel connectivity not tested."


def pf_policy(uid, tunnel):
    if not re.fullmatch(r"(?:utun|tun|wg)\d+", tunnel or ""):
        raise SystemExit("Use a numbered utun, tun or wg device.")
    return (f'block drop out quick on ! {tunnel} proto {{ tcp udp }} all '
            f'user {uid} label "nix-guard-{uid}"\n')


def mac(uid, action, tunnel):
    pf = "/sbin/pfctl"
    anchor = f"nix-guard/u{uid}"
    def rules():
        return command([pf, "-a", anchor, "-sr"]).strip()
    existing = rules()
    if existing and any("nix-guard-" + str(uid) + '"' not in line for line in existing.splitlines()):
        raise SystemExit("Foreign rules in reserved anchor. No changes made.")
    if action == "disable":
        if existing:
            command([pf, "-a", anchor, "-F", "rules"])
        if rules():
            raise SystemExit("Anchor still has rules.")
        return "Rule absent."
    if "Status: Enabled" not in command([pf, "-s", "info"]):
        raise SystemExit("PF is disabled. No system settings changed.")
    if not re.search(r'^anchor "nix-guard/\*"(?: all)?$', command([pf, "-sr"]), re.M):
        raise SystemExit('Requires an active dedicated anchor "nix-guard/*". Global PF rules were not changed.')
    if action == "enable":
        interface(tunnel)
        policy = pf_policy(uid, tunnel)
        command([pf, "-a", anchor, "-nf", "-"], policy)
        command([pf, "-a", anchor, "-f", "-"], policy)
    result = rules()
    if not result and action == "status":
        return "Rule absent."
    if not all("proto " + proto in result for proto in ("tcp", "udp")) or any(
            f'nix-guard-{uid}"' not in line or "block" not in line or "quick" not in line
            or (tunnel and not re.search(r"!\s*" + re.escape(tunnel) + r"\b", line))
            for line in result.splitlines()):
        raise SystemExit("Cannot verify the PF rules.")
    return "Experimental PF anchor loaded. Check rule ordering and active states separately."


def manage(account, action, tunnel):
    import pwd
    if not account:
        raise SystemExit("Specify --account with a dedicated agent username.")
    if os.geteuid() != 0:
        raise SystemExit("Run only the firewall command with sudo.")
    try:
        uid = pwd.getpwnam(account).pw_uid
    except KeyError:
        raise SystemExit("Unknown account.") from None
    if uid < (501 if sys.platform == "darwin" else 1000) or uid >= 65534:
        raise SystemExit("Choose a regular dedicated user, never a system account.")
    if action == "enable" and str(uid) == os.environ.get("SUDO_UID"):
        raise SystemExit("Do not apply the rule to the account running sudo.")
    if sys.platform == "darwin":
        return mac(uid, action, tunnel)
    nft = next((p for p in ("/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft") if Path(p).is_file()), None)
    if not nft:
        raise SystemExit("Install nftables using your Linux distribution's package manager.")
    return linux(uid, action, tunnel, nft)
