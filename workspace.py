"""Bounded session files. No host writes until the operator reviews the diff."""
import difflib
import json
import os
from pathlib import Path
import re
import stat
import sys
import tempfile

from safeguards import inspect_python, mask_addresses, sensitive

EXT = set(".py .js .ts .jsx .tsx .css .html .md .txt .rs .go .java .cs .c .cpp .h .sh".split())
PRIVATE = re.compile(r"(?i)secret|credential|password|private|token|config|auth|\.env|keyring")
LIMIT = 12000


def ordinary(path, directory=False):
    info = path.lstat()
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False
    if directory:
        return stat.S_ISDIR(info.st_mode)
    return stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= LIMIT


def snapshot(root, session):
    root = root.resolve(strict=True)
    if not root.is_dir() or root == Path.home() or root == root.parent:
        raise ValueError("Choose a project folder")
    files = {}
    for folder, dirs, names in os.walk(root):
        here = Path(folder)
        def allowed(name):
            return not (name.startswith(".") or PRIVATE.search(name) or sensitive(name)
                        or not name.isprintable() or len(name) > 120)
        dirs[:] = sorted(d for d in dirs if allowed(d) and d not in
                         {"node_modules", "vendor", "dist", "build", "__pycache__", "venv"}
                         and ordinary(here / d, True))
        for name in sorted(names):
            path = here / name
            rel = path.relative_to(root).as_posix()
            if not allowed(name) or path.suffix.lower() not in EXT or len(rel) > 240:
                continue
            try:
                if not ordinary(path) or path.resolve() != path or path.is_relative_to(Path(__file__).resolve().parent):
                    continue
                data = path.read_bytes().decode("utf8")
            except (OSError, UnicodeError):
                continue
            clean = mask_addresses(data)
            if "\x00" in data or sensitive(clean):
                continue
            files[str(len(files)+1)] = {"path": rel, "text": clean, "readonly": clean != data}
            if len(files) > 100:
                raise ValueError("Select a smaller folder (100 eligible files maximum)")
    (session / "snapshot.json").write_text(json.dumps(files), encoding="utf8")
    return files


def valid_filename(name):
    return (isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,76}", name)
            and Path(name).suffix.lower() in EXT and not PRIVATE.search(name)
            and not re.fullmatch(r"(?i)con|prn|aux|nul|com\d|lpt\d", name.split(".")[0])
            and not sensitive(name) and ".." not in name)


def additions(session, files):
    result = {}
    for i in range(len(files)+1, 101):
        meta = session / f"new-{i}.json"
        if not meta.exists():
            break
        name = json.loads(meta.read_text(encoding="utf8"))
        if not valid_filename(name):
            raise ValueError
        result[str(i)] = {"path": name, "text": "", "readonly": False, "new": True}
    return result


def current(session):
    files = json.loads((session / "snapshot.json").read_text(encoding="utf8"))
    files.update(additions(session, files))
    for key, item in files.items():
        edit = session / ("edit-" + key)
        if not item["readonly"] and edit.is_file():
            item["text"] = edit.read_bytes().decode()
    return files


def run_project(session, args, portable, ai, blocked):
    from sandbox import run_python, GAME
    from portable import run_portable
    files = current(session)
    item = files.get(str(args["file_id"]))
    if not item or not item["path"].endswith(".py"):
        return {"ok": False, "error": "choose_python_entry"}
    mode = args["mode"]
    if portable and mode != "script":
        return {"ok": False, "error": "requires_linux_backend"}
    if mode == "game" and not (GAME / "pygame").is_dir():
        return {"ok": False, "error": "game_runtime_missing"}
    sources = {}
    for key, record in files.items():
        if portable and record is not item:
            continue
        path, code = record["path"], record["text"]
        if path.endswith(".py"):
            if record["readonly"]:
                return {"ok": False, "error": "masked_file", "file_id": int(key)}
            error = inspect_python(code)
            if blocked(code):
                error = "policy_denied"
            if ai and not error:
                import intent
                error = intent.check(args.get("reason", "run"), code)
            if error:
                return {"ok": False, "error": error, "file_id": int(key)}
        sources[path] = code
    if portable:
        return run_portable(item["text"])
    # Only text data is serialized into the job. No host paths are mounted.
    harness = Path(__file__).with_name("project_job.py").read_text(encoding="utf8")
    params = (sources, item["path"], mode, args.get("frames", 10), args.get("key", "none"))
    return run_python(harness + "\nexecute(*" + repr(params) + ")\n", game=mode == "game")


def operation(session, name, args):
    files = current(session)
    if name == "project_list":
        return {"ok": True, "files": {k: v["path"] for k, v in files.items()}}
    if name == "project_search":
        needle = args["query"].casefold()
        lines = []
        for key, record in files.items():
            for index, line in enumerate(record["text"].splitlines(), 1):
                if needle in line.casefold():
                    lines.append(f"{key}:{index} {line[:140]}")
                    if len(lines) == 25:
                        return {"ok": True, "output": "\n".join(lines), "limited": True}
        return {"ok": True, "output": "\n".join(lines)}
    if name == "project_create":
        filename, text = args["filename"], args["text"]
        if (not valid_filename(filename) or len(files) >= 100 or len(text.encode()) > LIMIT
                or sensitive(text) or "\x00" in text
                or any(v["path"].casefold() == filename.casefold() for v in files.values())):
            return {"ok": False, "error": "unsafe_new_file"}
        key = str(len(files)+1)
        (session / ("edit-" + key)).write_bytes(text.encode())
        (session / f"new-{key}.json").write_text(json.dumps(filename), encoding="utf8")
        return {"ok": True, "file_id": int(key), "state": "pending_terminal_review"}
    key = str(args["file_id"])
    if key not in files:
        return {"ok": False, "error": "unknown_file"}
    if name == "project_read":
        return {"ok": True, "output": files[key]["text"], "readonly": files[key]["readonly"]}
    if files[key]["readonly"]:
        return {"ok": False, "error": "masked_file"}
    text = args["text"]
    if len(text.encode()) > LIMIT or sensitive(text) or "\x00" in text:
        return {"ok": False, "error": "unsafe_edit"}
    (session / ("edit-" + key)).write_bytes(text.encode())
    return {"ok": True, "state": "pending_terminal_review"}


def review(root, session, files):
    if not sys.stdin.isatty():
        return
    for key, entry in (files | additions(session, files)).items():
        edit = session / ("edit-" + key)
        if entry["readonly"] or not edit.exists():
            continue
        path = root / entry["path"]
        before, after = entry["text"], edit.read_bytes().decode()
        if before == after:
            continue
        print("Proposed change", ascii(entry["path"]))
        for line in difflib.unified_diff(before.splitlines(True), after.splitlines(True)):
            print(ascii(line)[1:-1])
        if input("Apply this file? Type yes to approve [no] ").strip() != "yes":
            continue
        if entry.get("new"):
            if not ordinary(root, True) or root.resolve() != root:
                print("Skipped. The root changed.")
                continue
            try:
                with path.open("xb") as out:
                    out.write(after.encode())
            except FileExistsError:
                print("Skipped. File already exists.")
            continue
        if not path.exists():
            print("Skipped. The original was removed.")
            continue
        if not ordinary(path) or path.resolve() != path or path.read_bytes() != before.encode():
            print("Skipped. The original changed.")
            continue
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
            tmp = Path(out.name)
            out.write(after.encode())
        try:
            tmp.chmod(stat.S_IMODE(path.stat().st_mode) & 0o777)
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)
