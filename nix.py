"""NIX/1 JSON Lines gateway and optional MCP stdio adapter."""

import argparse
import json
from pathlib import Path
import sys

if __name__ == "__main__":
    # With -I the current working directory and PYTHONPATH are excluded.
    sys.path.append(str(Path(__file__).resolve().parent))

from safeguards import unique
from policy import TOOLS, authorize, dispatch, permits


MAX_LINE = 65536
VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")


def reject_constant(_):
    raise ValueError


def rpc_error(code, message, request_id=None):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


class Gateway:
    def __init__(self, *, mcp=False, python_enabled=False, portable=False, require_reason=False,
                 session=None, ai=False, audit=None, ask=False):
        self.ask = ask
        self.session, self.ai, self.audit = session, ai, audit
        self.mcp = mcp
        self.python_enabled = python_enabled or portable
        self.portable = portable
        self.require_reason = require_reason
        self.phase = "new"

    def execute(self, name, args):
        result = dispatch(name, args, self.python_enabled, portable=self.portable,
                        require_reason=self.require_reason, session=self.session, ai=self.ai)
        self.record("call", name, result.get("error", result.get("state", "allow")))
        return result

    def record(self, stage, name, outcome):
        if self.audit:
            from datetime import datetime, timezone
            event = dict(time=datetime.now(timezone.utc).isoformat(timespec="seconds"), stage=stage,
                         tool=name if isinstance(name, str) and name in TOOLS else "unknown", outcome=outcome)
            with self.audit.open("a", encoding="utf8") as log:
                log.write(json.dumps(event) + "\n")

    def hook(self, raw):
        name = None
        error = "invalid_request"
        try:
            msg = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                             parse_constant=reject_constant)
            json.dumps(msg, ensure_ascii=False, allow_nan=False).encode("utf-8")
            if isinstance(msg, dict) and msg.get("hook_event_name") == "PreToolUse":
                name = msg.get("tool_name")
                if isinstance(name, str) and name.startswith("mcp__nix__"):
                    error = authorize(name.removeprefix("mcp__nix__"), msg.get("tool_input"),
                                      self.python_enabled, require_reason=True, session=self.session, ai=self.ai)
                else:
                    error = "outside_nix"
        except (ValueError, RecursionError):
            pass
        tool = name.removeprefix("mcp__nix__") if isinstance(name, str) else None
        confirm = self.ask and tool in ("python_offline", "project_read", "project_propose",
                                        "project_create", "project_search", "project_run", "project_shell")
        decision = "deny" if error else ("ask" if confirm else "allow")
        self.record("hook", tool, error or decision)
        return {"hookSpecificOutput": {
            "hookEventName": "PreToolUse", "permissionDecision": decision,
            "permissionDecisionReason": "NIX " + (error or ("confirm " + tool if confirm else "approved")),
        }}

    def handle(self, raw):
        try:
            msg = json.loads(raw.decode("utf-8"), object_pairs_hook=unique,
                             parse_constant=reject_constant)
            # Reject lone surrogate escapes, including in code and request IDs.
            json.dumps(msg, ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (ValueError, RecursionError):
            if self.mcp:
                return rpc_error(-32700, "Parse error")
            return {"ok": False, "error": "invalid_json"}
        if self.mcp:
            return self.handle_mcp(msg)
        if (not isinstance(msg, dict) or msg.keys() != {"v", "op", "args"}
                or type(msg["v"]) is not int or msg["v"] != 1):
            return {"ok": False, "error": "invalid_request"}
        return self.execute(msg["op"], msg["args"])

    def handle_mcp(self, msg):
        if (not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0"
                or not isinstance(msg.get("method"), str)):
            return rpc_error(-32600, "Invalid Request")
        method, params = msg["method"], msg.get("params", {})
        if "id" not in msg:
            if method == "notifications/initialized" and self.phase == "starting":
                self.phase = "ready"
            return None
        ident = msg["id"]
        if type(ident) not in (str, int):
            return rpc_error(-32600, "Invalid Request")
        if not isinstance(params, dict):
            return rpc_error(-32602, "Invalid params", ident)
        if method == "initialize" and self.phase == "new":
            version = params.get("protocolVersion")
            result = {
                "protocolVersion": version if version in VERSIONS else VERSIONS[0],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "nix", "version": "0.5.0"},
                "instructions": "Request each operation separately. Explain its purpose in reason. "
                                "Never request host identity, IP, routes, proxy or network access.",
            }
            self.phase = "starting"
        elif method == "ping":
            result = {}
        elif self.phase != "ready":
            return rpc_error(-32600, "Not initialized", ident)
        elif method == "tools/list":
            result = {"tools": [
                {"name": name, "description": op.description + (
                    " Portable Python subset, use print() for results, no filesystem."
                    if self.portable and name == "python_offline" else ""),
                 "inputSchema": op.schema(self.require_reason)}
                for name, op in TOOLS.items() if permits(name, self.python_enabled, self.session)
            ]}
        elif method == "tools/call":
            name = params.get("name")
            if not permits(name, self.python_enabled, self.session):
                return rpc_error(-32602, "Tool unavailable", ident)
            answer = self.execute(name, params.get("arguments"))
            result = {"isError": not answer["ok"],
                      "content": [{"type": "text", "text": json.dumps(answer)}]}
        else:
            return rpc_error(-32601, "Method not found", ident)
        return {"jsonrpc": "2.0", "id": ident, "result": result}

    def serve(self, stream, output):
        while raw := stream.readline(MAX_LINE + 1):
            if len(raw) > MAX_LINE:
                while raw and not raw.endswith(b"\n"):
                    raw = stream.readline(MAX_LINE + 1)
                answer = (rpc_error(-32600, "Request too large") if self.mcp
                          else {"ok": False, "error": "request_too_large"})
            else:
                answer = self.handle(raw)
            if answer is not None:
                output.write(json.dumps(answer, separators=(",", ":")) + "\n")
                output.flush()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--mcp", action="store_true", help="Use MCP stdio instead of NIX/1")
    mode.add_argument("--hook", action="store_true", help="Check an AI agent PreToolUse event")
    parser.add_argument("--require-reason", action="store_true")
    backend = parser.add_mutually_exclusive_group()
    backend.add_argument("--allow-python", action="store_true", help="Linux Bubblewrap backend")
    backend.add_argument("--portable", action="store_true", help="Portable Monty Python subset")
    parser.add_argument("--ai", action="store_true")
    parser.add_argument("--ask", action="store_true")
    parser.add_argument("--session", type=Path)
    parser.add_argument("--audit", type=Path)
    options = parser.parse_args()
    gateway = Gateway(mcp=options.mcp, ai=options.ai, session=options.session, audit=options.audit,
                      ask=options.ask, python_enabled=options.allow_python,
                      portable=options.portable, require_reason=options.require_reason)
    if options.hook:
        raw = sys.stdin.buffer.read(MAX_LINE * 2 + 1)
        print(json.dumps(gateway.hook(raw if len(raw) <= MAX_LINE * 2 else b"")))
    else:
        gateway.serve(sys.stdin.buffer, sys.stdout)
