"""The same allowlist and input contract serve NIX/1 and MCP."""

from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network

import workspace
from safeguards import inspect_python, host_request, filter_result
import rules
from portable import run_portable
from sandbox import run_python


@dataclass(frozen=True)
class Operation:
    purpose: str
    description: str
    fields: dict

    def schema(self, require_reason=False):
        properties = {"purpose": {"type": "string", "enum": [self.purpose]}, **self.fields}
        required = [name for name in properties if name not in ("frames", "key")]
        properties["reason"] = {"type": "string", "minLength": 3, "maxLength": 512,
                                "description": "Explain the task and data source in English or Russian."}
        if require_reason:
            required.append("reason")
        return {
            "type": "object", "properties": properties, "required": required,
            "additionalProperties": False,
        }


FILE_ID = {"type": "integer", "minimum": 1, "maximum": 100}
TEXT = {"type": "string", "minLength": 1, "maxLength": 12000}
TOOLS = {
    "project_shell": Operation("shell", "Disposable offline BusyBox sh, python3, git diff against initial snapshot, "
                               "pip from /wheels only. Each call starts with staged files. Shell writes disappear. "
                               "Use project_propose or project_create to persist edits.",
                               {"command": {"type": "string", "minLength": 1, "maxLength": 4096}}),
    "project_list": Operation("list", "List the current project including pending changes.", {}),
    "project_read": Operation("read", "Read the latest staged version.", {"file_id": FILE_ID}),
    "project_search": Operation("search", "Find text, ignoring case. Up to 25 results as file_id:line text.",
                                {"query": {"type": "string", "minLength": 1, "maxLength": 128}}),
    "project_create": Operation("create", "Stage one new source file at the project root. Returns its ID.",
                                {"filename": {"type": "string", "minLength": 1, "maxLength": 77}, "text": TEXT}),
    "project_propose": Operation("edit", "Stage replacement text immediately for runs. Host writes need review.",
                                 {"file_id": FILE_ID, "text": TEXT}),
    "project_run": Operation("run", "Run staged Python offline. Linux supports scripts, unittest discovery, "
                             "headless pygame (frames and optional key) and WSGI GET /. Portable: one script.",
                             {"file_id": FILE_ID,
                              "mode": {"type": "string", "enum": ["script", "tests", "game", "wsgi"]},
                              "frames": {"type": "integer", "minimum": 1, "maximum": 60},
                              "key": {"type": "string", "enum": ["none", "left", "right", "up", "down", "space"]}}),
    "netmask": Operation(
        "calculate", "Calculate a mask from a supplied IPv4 or IPv6 prefix. No host data.",
        {"family": {"type": "integer", "enum": [4, 6]},
         "prefix": {"type": "integer", "minimum": 0, "maximum": 128}},
    ),
    "tcp_flags": Operation(
        "decode", "Decode the supplied TCP flags byte. No connections or packet capture.",
        {"byte": {"type": "integer", "minimum": 0, "maximum": 255}},
    ),
    "python_offline": Operation(
        "compute", "Run Python offline in a fresh temporary directory. No host files or network.",
        {"code": {"type": "string", "minLength": 1, "maxLength": 16384}},
    ),
}


def permits(name, python_enabled, session=None):
    return (isinstance(name, str) and name in TOOLS and name in rules.ENABLED
            and (not name.startswith("project_") or session is not None)
            and (name != "project_shell" or (python_enabled and (session / "studio.enabled").is_file()
                and {"project_read", "project_run", "python_offline"} <= set(rules.ENABLED)))
            and (name not in ("project_run", "project_search") or "project_read" in rules.ENABLED)
            and (name != "project_run" or (python_enabled and "python_offline" in rules.ENABLED))
            and (name != "project_create" or "project_propose" in rules.ENABLED)
            and (name != "python_offline" or python_enabled))


def blocked(text):
    normalized = rules.normalize(text)
    return any(term in normalized for term in rules.BLOCKED)


def valid(value, rule):
    if rule["type"] == "integer":
        if type(value) is not int:  # bool is not a protocol integer
            return False
        if "minimum" in rule and not rule["minimum"] <= value <= rule["maximum"]:
            return False
    elif rule["type"] == "string":
        if not isinstance(value, str):
            return False
        if "minLength" in rule and not rule["minLength"] <= len(value) <= rule["maxLength"]:
            return False
    else:
        return False
    return "enum" not in rule or value in rule["enum"]


def authorize(name, args, python_enabled=False, require_reason=False, *, session=None, ai=False):
    if not permits(name, python_enabled, session):
        return "denied"
    operation = TOOLS[name]
    schema = operation.schema(require_reason)
    fields = schema["properties"]
    if (not isinstance(args, dict) or not args.keys() <= fields.keys()
            or not args.keys() >= set(schema["required"])):
        return "invalid_arguments"
    if args["purpose"] != operation.purpose:
        return "purpose_denied"
    if not all(valid(v, fields[k]) for k, v in args.items()):
        return "invalid_arguments"
    if "reason" in args and len(args["reason"].strip()) < 3:
        return "invalid_arguments"
    if name == "netmask" and args["family"] == 4 and args["prefix"] > 32:
        return "invalid_arguments"
    if name == "project_run" and args["mode"] != "game" and ("frames" in args or "key" in args):
        return "invalid_arguments"
    if rules.BLOCKED and any(blocked(v) for v in args.values() if isinstance(v, str)):
        return "policy_denied"
    reason = args.get("reason", operation.purpose)
    if name == "project_shell" and (not args["command"].strip() or chr(0) in args["command"]
                                    or host_request(args["command"])):
        return "policy_denied"
    if host_request(reason):
        return "policy_denied"
    if name == "python_offline":
        error = inspect_python(args["code"])
        if error:
            return error
    if ai:
        import intent
        return intent.check(reason, args.get("code"))
    return None


def dispatch(name, args, python_enabled=False, *, require_reason=False, portable=False, session=None, ai=False):
    error = authorize(name, args, python_enabled, require_reason, session=session, ai=ai)
    if error:
        return {"ok": False, "error": error}

    if name.startswith("project_"):
        try:
            if name == "project_shell":
                if portable:
                    return {"ok": False, "error": "requires_linux_backend"}
                from studio import execute
                return filter_result(execute(session, args["command"]))
            if name == "project_run":
                return filter_result(workspace.run_project(session, args, portable, ai, blocked))
            return filter_result(workspace.operation(session, name, args))
        except (OSError, ValueError, KeyError):
            return {"ok": False, "error": "workspace_unavailable"}
    if name == "netmask":
        family, prefix = args["family"], args["prefix"]
        network = (IPv4Network if family == 4 else IPv6Network)((0, prefix))
        return {"ok": True, "mask": str(network.netmask)}
    if name == "tcp_flags":
        flags = "FIN SYN RST PSH ACK URG ECE CWR".split()
        return {"ok": True, "flags": [f for i, f in enumerate(flags) if args["byte"] & (1 << i)]}
    if name == "python_offline":
        if portable:
            return filter_result(run_portable(args["code"]))
        return filter_result(run_python(args["code"]))
    return {"ok": False, "error": "denied"}
