"""Install reversible, per-project native hooks without changing global preferences."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

from nix import unique


def local_only(project):
    # Absolute paths in the local settings must stay out of version control.
    name = ".claude/settings.local.json"
    def git(*args):
        return subprocess.run(["git", *args], cwd=project, capture_output=True, text=True)
    if git("rev-parse", "--is-inside-work-tree").returncode:
        raise ValueError("Cannot verify repository exclusions.")
    if not git("check-ignore", "-q", "--", name).returncode:
        return
    if git("ls-files", "--", name).stdout:
        raise ValueError("Local settings are tracked. Untrack them before enabling Guard.")
    exclude = git("rev-parse", "--git-path", "info/exclude")
    if exclude.returncode:
        raise ValueError("Cannot locate Git exclusions.")
    path = project / exclude.stdout.strip()
    if path.is_symlink() or path.parent.is_symlink():
        raise ValueError("Unsafe Git exclusion path.")
    path.parent.mkdir(exist_ok=True)
    with path.open("a", encoding="utf8") as out:
        out.write("\n.claude/settings.local.json\n")
    if git("check-ignore", "-q", "--", name).returncode:
        raise ValueError("Local settings must be ignored by Git.")


def update(project, enable, ask=False):
    from agent_nix import guard_settings, ROOT, PRIVACY
    project = project.resolve(strict=True)
    if not project.is_dir() or project in (Path.home(), project.parent) or project.is_relative_to(ROOT):
        raise ValueError("Select a separate project directory.")
    folder = project / ".claude"
    target = folder / "settings.local.json"
    if any(p.is_symlink() or p.resolve() != p for p in (folder, target)):
        raise ValueError("Refusing linked settings.")
    if not enable and not target.exists():
        return
    original = target.read_bytes() if target.exists() else b"{}"
    data = json.loads(original.decode("utf-8-sig"), object_pairs_hook=unique)
    if not isinstance(data, dict) or not isinstance(data.get("hooks", {}), dict):
        raise ValueError("Invalid settings.")
    if enable and data.get("disableAllHooks"):
        raise ValueError("Project hooks are disabled.")
    hooks = data.setdefault("hooks", {})
    log = Path.home() / ".nix-agent" / "guard.jsonl"
    new = guard_settings(project, log, ask)["hooks"]
    # Remember only the names we inserted, never the user's environment values.
    env = data.get("env", {})
    if not isinstance(env, dict):
        raise ValueError("Invalid project environment.")
    owned = set()
    for event, entries in new.items():
        groups = hooks.get(event, [])
        if not isinstance(groups, list):
            raise ValueError("Invalid hook settings.")
        retained = []
        for group in groups:
            if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                raise ValueError("Invalid hook group.")
            items = group["hooks"]
            if len(items) == 1 and isinstance(items[0], dict):
                args = items[0].get("args", [])
                if isinstance(args, list) and "--nix-project-guard" in args:
                    for arg in args:
                        if isinstance(arg, str) and arg.startswith("--nix-env="):
                            owned.update(arg.partition("=")[2].split(","))
                    continue
            retained.append(group)
        if enable:
            entries[0]["hooks"][0]["args"].append("--nix-project-guard")
            retained.extend(entries)
        if retained:
            hooks[event] = retained
        else:
            hooks.pop(event, None)
    owned = {k for k in owned if k in PRIVACY and env.get(k) == PRIVACY[k]}
    if enable:
        for key, value in PRIVACY.items():
            if key not in env:
                env[key] = value
                owned.add(key)
            elif env[key] != value:
                print("Existing project setting retained. Privacy opt-out may be inactive for " + key)
        data["env"] = env
        new["PreToolUse"][0]["hooks"][0]["args"].append("--nix-env=" + ",".join(sorted(owned)))
    else:
        for key in owned:
            del env[key]
        if owned and not env:
            data.pop("env", None)
    if not hooks:
        data.pop("hooks", None)
    if enable:
        if any((parent / ".git").exists() for parent in (project, *project.parents)):
            local_only(project)
        log.parent.mkdir(mode=0o700, exist_ok=True)
        log.touch(mode=0o600, exist_ok=True)
        folder.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as tmp:
        tmp.write((json.dumps(data, indent=2) + "\n").encode())
    try:
        if (target.read_bytes() if target.exists() else b"{}") != original:
            raise ValueError("Settings changed during installation.")
        os.replace(tmp.name, target)
    finally:
        Path(tmp.name).unlink(missing_ok=True)
