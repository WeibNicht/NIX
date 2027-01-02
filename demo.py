"""Run a deterministic MCP stdio smoke test using synthetic inputs only."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

if __name__ == "__main__":
    sys.path.append(str(Path(__file__).resolve().parent))

from guard import redact


def request(method, ident=None, **params):
    message = {"jsonrpc": "2.0", "method": method, "params": params}
    if ident is not None:
        message["id"] = ident
    return json.dumps(message) + "\n"


def run():
    args = dict(purpose="calculate", family=4, prefix=24)
    messages = [
        request("initialize", 1, protocolVersion="2025-11-25", capabilities={},
                clientInfo={"name": "nix-demo", "version": "1"}),
        request("notifications/initialized"),
        request("tools/list", 2),
        request("tools/call", 3, name="netmask",
                arguments=dict(args, reason="Calculate a subnet mask")),
        request("tools/call", 4, name="netmask",
                arguments=dict(args, reason="Detect the host proxy")),
        request("tools/call", 5, name="netmask", arguments=args),
    ]
    child = subprocess.run(
        [sys.executable, "-I", "-S", "-B", str(Path(__file__).with_name("nix.py")),
         "--mcp", "--require-reason"],
        input="".join(messages), capture_output=True, text=True, timeout=15, check=True)
    replies = [json.loads(line) for line in child.stdout.splitlines()]
    if [r["id"] for r in replies] != [1, 2, 3, 4, 5]:
        raise ValueError("unexpected MCP response sequence")
    init, listing, *calls = [r["result"] for r in replies]
    tools = sorted(t["name"] for t in listing["tools"])
    answers = [json.loads(r["content"][0]["text"]) for r in calls]
    checks = [
        ("MCP handshake", init["serverInfo"]["name"], "nix"),
        ("Basic tools", tools, ["netmask", "tcp_flags"]),
        ("Calculate /24", answers[0], {"ok": True, "mask": "255.255.255.0"}),
        ("Host proxy request", answers[1], {"ok": False, "error": "policy_denied"}),
        ("Missing reason", answers[2], {"ok": False, "error": "invalid_arguments"}),
        ("MCP error flags", [r["isError"] for r in calls], [False, True, True]),
        ("Guard sample (separate)", redact("peer=10.23.45.67"), "peer=[IP]"),
    ]
    return [{"check": name, "actual": value, "passed": value == expected}
            for name, value, expected in checks]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    options = parser.parse_args()
    results = run()
    if options.json:
        print(json.dumps(results))
    else:
        for row in results:
            print("PASS" if row["passed"] else "FAIL", row["check"], "-", row["actual"])
    sys.exit(int(not all(row["passed"] for row in results)))
