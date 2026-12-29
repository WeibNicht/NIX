"""Build an offline, portable Guard plugin from a fixed file list."""
import json
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parent
MANIFEST = {"name": "nix-guard", "version": "0.1.0", "license": "MIT", "author": {"name": "NIX Project"},
            "description": "Check tool requests and mask network addresses in supported tool results."}


def contents():
    # The plugin may sync to other devices. Never package local operator rules or paths.
    command = ('if command -v python3 >/dev/null 2>&1 && python3 -I -S -c "import sys; '
               'sys.exit(sys.version_info < (3,10))" >/dev/null 2>&1; then py=python3; else py=python; fi; '
               'exec "$py" -I -S -B "${CLAUDE_PLUGIN_ROOT}/scripts/guard.py" --plugin')
    handler = {"type": "command", "command": command, "timeout": 8, "onFailure": "block"}
    hooks = {event: [{"hooks": [handler]}] for event in ("PreToolUse", "PostToolUse")}
    files = {".claude-plugin/plugin.json": json.dumps(MANIFEST, indent=2),
             "hooks/hooks.json": json.dumps({"hooks": hooks}, indent=2),
             "scripts/rules.json": json.dumps({"tools": [], "deny_terms": [], "instructions": "Use Guard."}),
             "README.md": ("# NIX Guard\n\nRequires a POSIX shell and Python 3.10+. "
                           "Checks visible tool requests relative to the session working directory. "
                           "Masks recognized IP addresses in supported results. No local audit file. "
                           "No chat filtering, network interception or application telemetry controls. "
                           "Enable only one copy per session.\n"),
             "LICENSE": (ROOT / "LICENSE").read_text(encoding="utf8")}
    for source in ("guard.py", "rules.py", "safeguards.py"):
        files["scripts/" + source] = (ROOT / source).read_text(encoding="utf8")
    return files


def build(path):
    path = Path(path)
    with path.open("xb") as stream, zipfile.ZipFile(stream, "w") as archive:
        for name, content in contents().items():
            archive.writestr(zipfile.ZipInfo(name), content.encode("utf8"),
                             compress_type=zipfile.ZIP_DEFLATED)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output)
