"""Local end-to-end check of native permissions, using only synthetic files."""
import json
import os
from pathlib import Path
import subprocess
import sys
import shutil
import tempfile
import threading

from agent_nix import executable, session_env
from integration import update
from unittest.mock import patch
from check_agent import Fixture, ThreadingHTTPServer


def main():
    with tempfile.TemporaryDirectory() as tmp, ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as api:
        root = Path(tmp)
        project = root / "sample"
        project.mkdir()
        (project / "demo.txt").write_text("visible-fixture 10.23.45.67")
        (project / ".env").write_text("never-return-this")
        log = root / ".nix-agent" / "guard.jsonl"
        with patch.object(Path, "home", return_value=root):
            update(project, True)
        (project / "play.py").write_text("""import tkinter as tk
window = tk.Tk()
window.title('NIX test')
canvas = tk.Canvas(window, width=200, height=100)
canvas.pack()
ball = canvas.create_oval(10, 30, 30, 50, fill='navy')
def step(event):
    canvas.move(ball, 10, 0)
window.bind('<Right>', step)
window.update()
window.focus_force()
window.update()
window.event_generate('<Right>')
window.update()
assert canvas.coords(ball)[0] == 20 and window.winfo_viewable()
window.destroy()
print('window-ok fd12:3456::1')
""")
        mcp = root / "servers.json"
        server = (Path(__file__).resolve().parent / ".runtime/mcp-check/node_modules"
                  / "@modelcontextprotocol/server-filesystem/dist/index.js")
        if not server.is_file() or not shutil.which("node"):
            raise SystemExit("Install the filesystem test server as described in README.md")
        mcp.write_text(json.dumps({"mcpServers": {"sample": {"command": shutil.which("node"),
            "args": [str(server), str(project)]}}}))
        api.prefix, api.tools, api.results = "", set(), []
        api.calls = [("Read", {"file_path": str(project / name)}) for name in ("demo.txt", ".env")]
        api.calls.append(("Bash", {"command": "echo https://api.ipify.org"}))
        api.calls.append(("mcp__sample__read_text_file", {"path": str(project / "demo.txt")}))
        api.calls.append(("Bash", {"command": "python play.py"}))
        env = session_env({k: v for k, v in os.environ.items() if k.upper() in {
            "PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG",
            "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "SYSTEMDRIVE"}})
        env.update(ANTHROPIC_API_KEY="local-test-only", CLAUDE_CONFIG_DIR=str(root / "config"),
                   HOME=tmp, USERPROFILE=tmp, NO_PROXY="*", CLAUDE_CODE_MAX_RETRIES="0",
                   ANTHROPIC_BASE_URL=f"http://127.0.0.1:{api.server_port}")
        threading.Thread(target=api.serve_forever, daemon=True).start()
        env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
        env["ENABLE_TOOL_SEARCH"] = "false"
        try:
            run = subprocess.run([executable(), "--setting-sources", "local", "--print",
                                  "--no-session-persistence", "--allowedTools", "Read", "Bash(echo:*)",
                                  "Bash(python play.py)", "mcp__sample__read_text_file", "--mcp-config", str(mcp),
                                  "--strict-mcp-config"], input=b"Local test", cwd=project,
                                 env=env, capture_output=True, timeout=60)
        finally:
            api.shutdown()
        if run.returncode or len(api.results) != 5:
            raise SystemExit("Client check failed")
        for result, marker in zip(api.results, ("visible-fixture", "NIX private_path", "NIX ip_lookup", "visible-fixture", "window-ok")):
            if marker not in str(result) or "never-return-this" in str(result):
                raise SystemExit("Unexpected result for " + marker)
        for index in (0, 3, 4):
            result = str(api.results[index])
            if "[IP]" not in result or "10.23.45.67" in result or "fd12:3456" in result:
                raise SystemExit("Redaction failed at step " + str(index))
        if len(log.read_text().splitlines()) != 5:
            raise SystemExit("Audit mismatch")
        print("OK | Native Read allowed | private file denied | IP lookup denied | MCP and window OK | 3 redactions")


if __name__ == "__main__":
    main()
