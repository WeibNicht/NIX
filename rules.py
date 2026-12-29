"""Trusted operator configuration. Invalid files prevent startup."""

import json
from pathlib import Path
import unicodedata


def normalize(value):
    return unicodedata.normalize("NFKC", value).casefold()


def validate(data):
    if not isinstance(data, dict) or data.keys() != {"tools", "deny_terms", "instructions"}:
        raise ValueError
    for key in ("tools", "deny_terms"):
        if not isinstance(data[key], list) or not all(
            isinstance(x, str) and x.strip() for x in data[key]
        ):
            raise ValueError
    if not set(data["tools"]) <= {"netmask", "tcp_flags", "python_offline", "project_list", "project_read",
                                  "project_propose", "project_create", "project_search", "project_run", "project_shell"}:
        raise ValueError
    if not isinstance(data["instructions"], str) or not data["instructions"].strip():
        raise ValueError
    return data


try:
    config = validate(json.loads(Path(__file__).with_name("rules.json").read_text(encoding="utf-8-sig")))
except (OSError, ValueError, RecursionError):
    raise SystemExit("NIX cannot load rules.json, execution denied.") from None

ENABLED = frozenset(config["tools"])
BLOCKED = tuple(normalize(t.strip()) for t in config["deny_terms"])
PROMPT = config["instructions"]
