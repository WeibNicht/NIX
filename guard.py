"""Advisory PreToolUse filter for the regular client. Never grants permissions."""
import json
from pathlib import Path
import re
import sys

from urllib.parse import unquote

if __name__ == "__main__":
    sys.path.append(str(Path(__file__).resolve().parent))

import rules

PRIVATE = re.compile(r"(?<![\w.-])(?:\.env(?:\.[\w.-]+)?|\.ssh|\.aws|\.azure|\.gnupg|\.netrc|\.npmrc|"
                     r"\.git-credentials|\.kube|\.nix-agent|id_rsa|id_ed25519|credentials\.json)(?![\w.-])"
                     r"|/etc/(?:shadow|passwd|resolv\.conf|hosts)\b|/proc/(?:net/|[^/]+/environ)"
                     r"|\.git/config\b|\.(?:pem|p12|pfx)\b")
LOOKUP = re.compile(r"\b(?:ipify|ifconfig\.(?:me|co|io)|icanhazip|ipinfo|ipapi|checkip|whatismyip|"
                    r"ident\.me|myip\.com|ipwho|api\.myip|ipecho|ip-api|ipconfig\.io|ipwhois|iplocation|ipcheck)\b|/cdn-cgi/trace"
                    r"|(?:httpbin\.org|httpbingo\.org|postman-echo\.com)/ip\b|myip\.opendns\.com"
                    r"|169\.254\.169\.254|metadata\.google\.internal")
HOST = re.compile(r"(?<![\w.-])(?:ipconfig|ifconfig|netstat|hostname|whoami|systeminfo|printenv|"
                  r"get-net\w+|get-computerinfo|win32_networkadapter\w*|getmac|route(?=\s+(?:print|-n)|$)|"
                  r"ip\s+(?:-[46]\s+)?(?:a|addr\w*|r|route|link)|netsh|nmcli|"
                  r"socket\.get(?:host|addr)\w*|os\.environ|process\.env|os\.getenv|"
                  r"getenv|http_proxy|https_proxy|all_proxy|no_proxy|ssh_connection|"
                  r"git\s+(?:remote\s+-v|config\s+(?:--global|--list|-l)))\b"
                  r"|\$env:|\benv:|(?:^|[;&|\n]\s*)(?:env|set|export)\s*(?:$|[;&|\n])"
                  r"|\$(?:home|user|username|userprofile|\w*proxy)\b|%\w+%")
SHELL = {"bash", "powershell", "shell", "terminal"}
FILES = {"read", "edit", "write", "notebookedit", "glob", "grep", "ls"}
WEB = {"webfetch", "websearch"}


def values(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from values(v)
    elif isinstance(obj, list):
        for v in obj:
            yield from values(v)


def normalize(text):
    return rules.normalize(unquote(text)).replace(chr(92), "/").replace(chr(0), "")


def decide(event, root, ask=False):
    name = event["tool_name"].lower()
    args = event["tool_input"]
    if event["hook_event_name"] != "PreToolUse" or not isinstance(args, dict):
        raise ValueError
    kind = ("shell" if name in SHELL else "file" if name in FILES else "web" if name in WEB
            else "mcp" if name.startswith("mcp__") else "other")
    if kind == "file":
        paths = [args[k] for k in ("file_path", "path", "notebook_path") if k in args]
        if not paths:
            if name not in {"grep", "glob", "ls"}:
                raise ValueError
            paths = [event.get("cwd", str(root))]
        data = [*paths, args.get("pattern", "")]
    else:
        paths = []
        data = [args["command"]] if kind == "shell" else [name, *values(args)]
        if kind == "mcp":
            for key in ("file_path", "path", "paths", "directory"):
                paths.extend(values(args.get(key)))
    for raw in paths:
        if normalize(raw).startswith("//") or raw.startswith("~"):
            return kind, "outside_project"
        path = root / Path(raw)
        if not path.resolve().is_relative_to(root.resolve(strict=True)):
            return kind, "outside_project"
    for raw in data:
        text = normalize(raw)
        if any(term in text for term in rules.BLOCKED):
            return kind, "local_rule"
        if kind == "shell":
            text = text.translate(str.maketrans("", "", "'\"\x60"))
        if PRIVATE.search(text) or (kind == "shell" and re.search(r"(?:^|[\s=])(?:~/|/home/|/users/|[a-z]:/users/)", text)):
            return kind, "private_path"
        if kind != "file" and LOOKUP.search(text):
            return kind, "ip_lookup"
        if kind in {"shell", "mcp"} and HOST.search(text):
            return kind, "host_info"
        if kind == "mcp" and re.search(r"(?:get|read|detect)[_-]?(?:my[_-]?|public[_-]?|external[_-]?)(?:ip\b|proxy|hostname)", text):
            return kind, "host_info"
    return kind, "confirm" if ask and kind != "file" else None


def redact(value):
    from safeguards import mask_addresses
    if isinstance(value, str):
        value = mask_addresses(value)
        value = re.sub(r"(?i)\b((?:https?|socks[45]?)://)[^/\s@]+@", r"\1[credentials]@", value)
        return re.sub(r"(?im)^(\s*(?:https?_proxy|all_proxy|no_proxy)\s*[:=]).*$", r"\1[hidden]", value)
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def post(event, log):
    result = event["tool_response"]
    clean = redact(result)
    if clean == result:
        return {}
    try:
        record(log, "output", "redact", "network_data")
    except OSError:
        pass
    return {"hookSpecificOutput": {"hookEventName": "PostToolUse", "updatedToolOutput": clean}}


def record(log, kind, decision, reason):
    if log is None:
        return
    from datetime import datetime, timezone
    with log.open("a", encoding="utf8") as stream:
        stream.write(json.dumps(dict(time=datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                     tool=kind, decision=decision, reason=reason)) + "\n")


def hook(raw, root, log, ask=False):
    from safeguards import unique
    try:
        event = json.loads(raw.decode("utf8"), object_pairs_hook=unique)
        if isinstance(event, dict) and event.get("hook_event_name") == "PostToolUse":
            return post(event, log)
        kind, reason = decide(event, root, ask)
    except (ValueError, TypeError, KeyError, AttributeError, OSError, RuntimeError):
        kind, reason = "unknown", "invalid_request"
    if not reason:
        return {}  # Preserve client permission prompts and denials.
    decision = "ask" if reason == "confirm" else "deny"
    try:
        record(log, kind, decision, reason)
    except OSError:
        decision, reason = "deny", "audit_unavailable"
    return {"hookSpecificOutput": dict(hookEventName="PreToolUse", permissionDecision=decision,
                                       permissionDecisionReason="NIX " + reason)}


if __name__ == "__main__":
    data = sys.stdin.buffer.read(1048577)
    plugin = sys.argv[1:] == ["--plugin"]
    root, log = (Path.cwd(), None) if plugin else (Path(sys.argv[1]), Path(sys.argv[2]))
    print(json.dumps(hook(data if len(data) <= 1048576 else b"", root, log, "--ask" in sys.argv[3:])))
