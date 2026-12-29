"""Start a separate AI agent process with a private, temporary NIX profile."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
ENTRY = ROOT / "nix.py"
PY = ["-I", "-S", "-B"]
if __name__ == "__main__":
    sys.path.append(str(ROOT))

from rules import PROMPT


PRIVACY = {
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
    "CLAUDE_CODE_ENABLE_TELEMETRY": "0",
    "DISABLE_TELEMETRY": "1",
    "DISABLE_ERROR_REPORTING": "1",
    "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1",
}


def session_env(parent):
    return {**parent, **PRIVACY}


def status(backend, distro=None, **options):
    """Check the configured MCP tool list locally, without starting the agent or running jobs."""
    from policy import TOOLS, permits

    try:
        mcp, _ = configs(backend, distro, **options)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise SystemExit("Cannot start the selected WSL distribution.") from None
    server = mcp["mcpServers"]["nix"]
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-11-25", "capabilities": {},
                    "clientInfo": {"name": "nix-status", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    request = "".join(json.dumps(m) + "\n" for m in messages).encode()
    expected = [name for name in TOOLS if permits(name, backend != "basic", options.get("session"))]
    try:
        result = subprocess.run([server["command"], *server["args"]], input=request,
                                capture_output=True, timeout=20, check=True)
        first, second = map(json.loads, result.stdout.splitlines())
        listed = second["result"]["tools"]
        if (first["result"]["serverInfo"]["name"] != "nix" or
                [tool["name"] for tool in listed] != expected or
                any("reason" not in tool["inputSchema"]["required"] for tool in listed)):
            raise ValueError
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError):
        raise SystemExit("Cannot verify the tool list. Check the runtime and rules.json.") from None
    location = "WSL" if distro else "local"
    print(f"AI agent profile | {backend} | {location}")
    print("Local classifier is " + ("enabled" if options.get("ai") else "disabled"))
    print("Verified MCP tools | " + (", ".join(expected) or "none available"))
    print("NIX checks each tool call and requires a reason.")
    print("The profile requests that optional telemetry, error reports and surveys be disabled.")
    print("Automatic updates and remote access may be unavailable.")
    print("The client connects to the model API. This check does not inspect network traffic.")


def executable():
    # Use a binary directly. Windows .cmd shims can lose the empty --tools argument.
    if os.name == "nt":
        path = shutil.which("claude.exe")
        shim = shutil.which("claude.cmd")
        if not path and shim:
            candidate = Path(shim).parent / "node_modules/@anthropic-ai/claude-code/bin/claude.exe"
            if candidate.is_file():
                path = str(candidate)
    else:
        path = shutil.which("claude")
    if not path:
        raise SystemExit("AI agent executable not found.")
    return path


def configs(backend, distro=None, *, ai=False, session=None, ask=False, audit=None):
    flags = {"basic": [], "portable": ["--portable"], "linux": ["--allow-python"]}[backend]
    command = sys.executable
    args = [*PY, str(ENTRY)]
    if distro is not None:
        if sys.platform != "win32" or not re.fullmatch(r"[a-zA-Z0-9][\w. -]{0,79}", distro):
            raise SystemExit("Choose a valid WSL distribution on Windows.")
        command = str(Path(os.environ["SystemRoot"]) / "System32/wsl.exe")
        prefix = ["-d", distro, "--exec"]
        path = subprocess.check_output(
            [command, *prefix, "/usr/bin/wslpath", "-a", "-u", str(ENTRY)], timeout=20
        ).decode("utf-8").strip()
        if not path.startswith("/") or "\n" in path:
            raise SystemExit("Cannot resolve the NIX path in WSL.")
        args = [*prefix, "/usr/bin/python3", *PY, path]
    elif backend == "linux" and sys.platform != "linux":
        raise SystemExit("Use --wsl Ubuntu for Bubblewrap on Windows or select --backend portable.")
    if ai:
        flags.append("--ai")
    hook_flags = flags.copy()
    if ask:
        hook_flags.append("--ask")
    for option, local in (("--session", session), ("--audit", audit)):
        if local is None:
            continue
        hook_flags.extend([option, str(local)])
        translated = str(local)
        if distro is not None:
            translated = subprocess.check_output(
                [command, *prefix, "/usr/bin/wslpath", "-a", "-u", str(local)], timeout=20
            ).decode().strip()
        flags.extend([option, translated])
    server = {"command": command, "args": [*args, "--mcp", "--require-reason", *flags]}
    hook = {"type": "command", "command": sys.executable,
            "args": [*PY, str(ENTRY), "--hook", *hook_flags], "timeout": 8, "onFailure": "block"}
    return {"mcpServers": {"nix": server}}, {"hooks": {"PreToolUse": [{"hooks": [hook]}]}}


def launch(backend, distro=None, *, prompt=None, env=None, ai=False, project=None,
           ask=False, audit=False, inspect=False, studio=False):
    import workspace
    client = executable()
    child_env = session_env(os.environ if env is None else env)
    if inspect:
        check = subprocess.run([sys.executable, "-I", "-c", "import psutil; assert hasattr(psutil.Process,'net_connections')"],
                               stderr=subprocess.DEVNULL)
        if check.returncode:
            raise SystemExit("Install psutil >= 6 in this Python environment to use --inspect.")
    with tempfile.TemporaryDirectory(prefix="nix-") as temp:
        base = Path(temp)
        if project:
            try:
                project = project.resolve(strict=True)
                if project.is_relative_to(ROOT):
                    raise ValueError("Choose a project folder outside NIX.")
                files = workspace.snapshot(project, base)
                if studio:
                    if backend != "linux":
                        raise ValueError("Studio requires Linux or WSL2.")
                    (base / "studio.enabled").touch()
            except OSError:
                raise SystemExit("Cannot open the selected project directory.") from None
            except ValueError as exc:
                raise SystemExit(str(exc)) from None
            print(f"NIX | {len(files)} files in snapshot. Review proposed edits after exit.", flush=True)
        log = None
        if audit:
            directory = Path.home() / ".nix-agent"
            directory.mkdir(mode=0o700, exist_ok=True)
            log = directory / (base.name + ".jsonl")
            log.touch(mode=0o600, exist_ok=False)
            print("Audit: ~/.nix-agent/" + log.name, flush=True)
        mcp, settings = configs(backend, distro, ai=ai, ask=ask, audit=log, session=base if project else None)
        for filename, data in (("mcp.json", mcp), ("settings.json", settings)):
            (base / filename).write_text(json.dumps(data), encoding="utf-8")
        argv = [client, "--restricted", "--tools", "", "--strict-mcp-config",
                "--disable-slash-commands", "--permission-mode", "default" if ask else "dontAsk",
                "--mcp-config", str(base / "mcp.json"), "--settings", str(base / "settings.json"),
                "--system-prompt", PROMPT]
        work = base / "session"
        work.mkdir()
        if prompt is not None:
            argv += ["--print", "--no-session-persistence", "--output-format", "json"]
            return subprocess.run(argv, cwd=work, env=child_env, input=prompt.encode(),
                                  capture_output=True, timeout=60)
        with subprocess.Popen(argv, cwd=work, env=child_env) as proc:
            watcher = None
            if inspect:
                watcher = subprocess.Popen([sys.executable, "-I", "-B", str(ROOT / "monitor.py"),
                                            str(proc.pid)], stdin=subprocess.DEVNULL)
            result = subprocess.CompletedProcess(argv, proc.wait())
            if watcher:
                watcher.wait(timeout=10)
        if project and result.returncode == 0:
            workspace.review(project, base, files)
        return result


def guard_settings(project, log, ask=False):
    args = [*PY, str(ROOT / "guard.py"), str(project), str(log)]
    if ask:
        args.append("--ask")
    hook = dict(type="command", command=sys.executable, args=args, timeout=8, onFailure="block")
    return {"hooks": {event: [{"hooks": [hook]}] for event in ("PreToolUse", "PostToolUse")}}


def guarded(project, ask=False):
    project = project.resolve(strict=True)
    if not project.is_dir() or project in (Path.home(), project.parent) or project.is_relative_to(ROOT):
        raise SystemExit("Choose a dedicated project directory outside NIX.")
    with tempfile.TemporaryDirectory(prefix="nix-guard-") as tmp:
        directory = Path.home() / ".nix-agent"
        directory.mkdir(mode=0o700, exist_ok=True)
        log = directory / (Path(tmp).name + ".jsonl")
        log.touch(mode=0o600, exist_ok=False)
        settings = Path(tmp) / "settings.json"
        settings.write_text(json.dumps(guard_settings(project, log, ask)), encoding="utf8")
        print("NIX Guard | Native tools run on this computer. No isolation or IP masking.", flush=True)
        print("Denied requests and prompts: ~/.nix-agent/" + log.name, flush=True)
        return subprocess.run([executable(), "--settings", str(settings)], cwd=project,
                              env=session_env(os.environ)).returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--backend", choices=["basic", "portable", "linux"], default="basic")
    parser.add_argument("--wsl", metavar="DISTRO", help="Run the gateway in this WSL distribution")
    parser.add_argument("--ai", action="store_true", help="Enable the optional local classifier")
    parser.add_argument("--workspace", type=Path, help="Share a filtered text snapshot of this directory")
    parser.add_argument("--dev", type=Path, metavar="DIR",
                        help="Project session with execution. Linux or Ubuntu WSL on Windows, portable on macOS")
    parser.add_argument("--ask", action="store_true", help="Ask before Python, reads and edit proposals")
    parser.add_argument("--audit", action="store_true", help="Record local decisions without arguments")
    parser.add_argument("--inspect", action="store_true", help="Show socket summary after exit")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--config", action="store_true", help="Print MCP config only, without hooks")
    mode.add_argument("--status", action="store_true", help="Check local tools and show privacy settings")
    parser.add_argument("--studio", action="store_true", help="Enable disposable offline shell with --dev DIR")
    parser.add_argument("--guard", type=Path, metavar="DIR", help="Native session with advisory checks only")
    mode.add_argument("--enable", type=Path, metavar="DIR", help="Install Guard for local project sessions")
    mode.add_argument("--disable", type=Path, metavar="DIR", help="Remove project Guard hooks")
    mode.add_argument("--watch", metavar="NAME_OR_PID", help="Watch live sockets of an app and its children")
    parser.add_argument("--peers", action="store_true", help="Show remote numeric addresses with --watch")
    mode.add_argument("--kill-switch", choices=["enable", "status", "disable"],
                      help="Manage the VPN kill switch")
    parser.add_argument("--tunnel", help="Exact VPN adapter name for the kill switch")
    parser.add_argument("--program", help="Absolute executable path instead of the default agent")
    parser.add_argument("--account", help="Dedicated agent account on Linux or macOS")
    options = parser.parse_args()
    if options.kill_switch:
        if options.backend != "basic" or any((options.dev, options.guard, options.workspace, options.wsl,
                options.studio, options.ai, options.inspect, options.ask, options.audit, options.peers)):
            parser.error("Use --kill-switch separately from session options.")
        if sys.platform in ("linux", "darwin"):
            if options.program or (options.kill_switch == "disable" and options.tunnel):
                parser.error("Use --account NAME on Unix. Disable takes no tunnel.")
            import unix_switch
            print(unix_switch.manage(options.account, options.kill_switch, options.tunnel))
            sys.exit(0)
        if sys.platform != "win32" or options.account is not None:
            parser.error("Use --program on Windows or --account on Linux and macOS.")
        if options.kill_switch == "disable" and options.tunnel is not None:
            parser.error("Disable uses the executable path only. Omit --tunnel.")
        program = options.program if options.program is not None else executable()
        if not Path(program).is_absolute() or Path(program).suffix.lower() != ".exe":
            parser.error("Choose an absolute .exe path.")
        ps = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        action = "Check" if options.kill_switch == "status" else options.kill_switch.title()
        args = [str(ps), "-NoProfile", "-NonInteractive", "-File", str(ROOT / "kill_switch/Kill-Switch.ps1"),
                "-Program", program, "-Action", action]
        if options.tunnel is not None:
            if not options.tunnel.strip() or options.tunnel.startswith("-"):
                parser.error("Invalid adapter name.")
            args.extend(["-Tunnel", options.tunnel])
        sys.exit(subprocess.call(args))
    if options.tunnel is not None or options.program is not None or options.account is not None:
        parser.error("--tunnel, --account and --program require --kill-switch.")
    if options.watch is not None:
        if (not options.watch.strip() or options.backend != "basic" or any((options.dev, options.guard,
                options.workspace, options.wsl, options.studio, options.ai, options.inspect, options.ask, options.audit))):
            parser.error("Use --watch NAME_OR_PID [--peers] alone.")
        argv = [sys.executable, "-I", "-B", str(ROOT / "monitor.py"), options.watch, "--live"]
        try:
            sys.exit(subprocess.call(argv + (["--peers"] if options.peers else [])))
        except KeyboardInterrupt:
            sys.exit(0)
    if options.peers:
        parser.error("--peers requires --watch")
    if options.enable or options.disable:
        if options.backend != "basic" or any((options.dev, options.guard, options.workspace, options.wsl,
                                              options.studio, options.ai, options.inspect, options.audit)):
            parser.error("Use --enable DIR [--ask] or --disable DIR alone.")
        from integration import update
        try:
            update(options.enable or options.disable, bool(options.enable), options.ask)
        except (OSError, ValueError) as error:
            sys.exit("Guard setup failed. " + str(error))
        print("Guard hooks " + ("installed" if options.enable else "removed") + ". Restart local code sessions.")
        sys.exit(0)
    if options.guard:
        if options.backend != "basic" or any((options.dev, options.workspace, options.wsl, options.config,
                                              options.status, options.studio, options.ai, options.inspect)):
            parser.error("Use --guard DIR with optional --ask or --audit only.")
        sys.exit(guarded(options.guard, options.ask))
    if options.studio and not options.dev:
        parser.error("--studio requires --dev DIR")
    if options.dev:
        if options.workspace or options.backend != "basic":
            parser.error("Use --dev DIR alone or select --workspace DIR with an explicit --backend.")
        options.workspace = options.dev
        options.backend = "portable" if sys.platform == "darwin" else "linux"
        if sys.platform == "win32" and not options.wsl:
            options.wsl = "Ubuntu"
    if (options.config or options.status) and any((options.audit, options.inspect, options.ask, options.workspace)):
        parser.error("Workspace, approval, audit and inspection options require a live session.")
    if options.status:
        sys.stdout.reconfigure(encoding="utf-8")
        status(options.backend, options.wsl, ai=options.ai)
    elif options.config:
        print(json.dumps(configs(options.backend, options.wsl, ai=options.ai)[0], indent=2))
    else:
        sys.exit(launch(options.backend, options.wsl, ai=options.ai, project=options.workspace,
                        studio=options.studio, ask=options.ask, audit=options.audit, inspect=options.inspect).returncode)
