"""Local integration smoke test. No API key or agent account required."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import argparse
import json
import os
from pathlib import Path
import tempfile
import threading

from agent_nix import launch


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if "messages" not in msg or "count_tokens" in self.path:
            self.send_error(404)
            return
        tools = [t["name"] for t in msg.get("tools", [])]
        self.server.tools.update(tools)
        results = [block for m in msg["messages"] if isinstance(m["content"], list)
                   for block in m["content"] if block["type"] == "tool_result"]
        self.server.results = results
        step = len(results)
        usage = {"input_tokens": 20, "output_tokens": 10}
        message = dict(id=f"msg_{step}", type="message", role="assistant", model=msg["model"],
                       content=[], stop_reason=None, stop_sequence=None, usage=usage)
        events = [dict(type="message_start", message=message)]
        if step < len(self.server.calls):
            tool, args = self.server.calls[step]
            block = dict(type="tool_use", id=f"toolu_{step}", name=getattr(self.server, "prefix", "mcp__nix__") + tool, input={})
            delta = dict(type="input_json_delta", partial_json=json.dumps(args))
            stop = "tool_use"
        else:
            block = dict(type="text", text="")
            delta = dict(type="text_delta", text="Done")
            stop = "end_turn"
        events.extend([
            dict(type="content_block_start", index=0, content_block=block),
            dict(type="content_block_delta", index=0, delta=delta),
            dict(type="content_block_stop", index=0),
            dict(type="message_delta", delta=dict(stop_reason=stop, stop_sequence=None), usage=usage),
            dict(type="message_stop"),
        ])
        body = "".join(f"event: {e['type']}\ndata: {json.dumps(e)}\n\n" for e in events).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--backend", choices=["basic", "portable", "linux"], default="basic")
    parser.add_argument("--wsl")
    parser.add_argument("--studio", action="store_true")
    parser.add_argument("--game", action="store_true", help="Exercise staged multi-file Pygame in Linux")
    options = parser.parse_args()
    if options.studio and not options.game:
        parser.error("--studio requires --game")
    if options.game and options.backend != "linux":
        parser.error("--game requires --backend linux")
    with tempfile.TemporaryDirectory() as temp, ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as api:
        api.results = []
        api.tools = set()
        api.calls = [
            ("netmask", dict(purpose="calculate", family=4, prefix=24, reason=reason))
            for reason in ("Calculate the mask for an IP subnet", "Read the host proxy")
        ]
        expected = {"mcp__nix__netmask", "mcp__nix__tcp_flags"}
        if options.backend != "basic":
            expected.add("mcp__nix__python_offline")
            api.calls.append(("python_offline", dict(purpose="compute", code="print(6*7)",
                                                     reason="Check the given example")))
        project = None
        if options.game:
            project = Path(temp) / "demo"
            project.mkdir()
            (project / "main.py").write_text("print('original')", encoding="utf8")
            expected.update("mcp__nix__project_" + name for name in
                            ("list", "read", "search", "propose", "create", "run"))
            program = """import pygame
from palette import COLOR
pygame.display.init()
screen = pygame.display.set_mode((240, 120))
x = 90
while True:
    for event in pygame.event.get():
        if event.type == pygame.KEYDOWN and event.key == pygame.K_RIGHT:
            x += 30
            print("moved", x)
    screen.fill("navy")
    pygame.draw.circle(screen, COLOR, (x,60), 32)
    pygame.display.flip()
"""
            api.calls.extend([
                ("project_list", dict(purpose="list", reason="Find the entry point")),
                ("project_search", dict(purpose="search", query="original", reason="Locate placeholder")),
                ("project_read", dict(purpose="read", file_id=1, reason="Review entry point")),
                ("project_create", dict(purpose="create", filename="palette.py", text="COLOR = 'yellow'",
                                        reason="Add test palette")),
                ("project_propose", dict(purpose="edit", file_id=1, text=program, reason="Stage game")),
                ("project_run", dict(purpose="run", file_id=1, mode="game", frames=5,
                                     key="right", reason="Check the movement and rendered frames")),
            ])
        if options.studio:
            expected.add("mcp__nix__project_shell")
            api.calls.append(("project_shell", dict(purpose="shell", command="git diff --stat && cat palette.py",
                                                     reason="Verify staged changes")))
        threading.Thread(target=api.serve_forever, daemon=True).start()
        env = {k: v for k, v in os.environ.items() if k.upper() in {
            "PATH", "PATHEXT", "COMSPEC", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "LANG",
            "PROGRAMFILES", "PROGRAMFILES(X86)", "PROGRAMW6432", "SYSTEMDRIVE",
        }}
        env.update(ANTHROPIC_API_KEY="local-test-only", CLAUDE_CONFIG_DIR=str(Path(temp) / "config"),
                   HOME=temp, USERPROFILE=temp, NO_PROXY="*", CLAUDE_CODE_MAX_RETRIES="0",
                   ANTHROPIC_BASE_URL=f"http://127.0.0.1:{api.server_port}")
        try:
            process = launch(options.backend, options.wsl, prompt="Local NIX test", env=env, project=project, studio=options.studio)
        finally:
            api.shutdown()
        if process.returncode:
            raise SystemExit("AI agent test failed")
        if api.tools != expected:
            raise SystemExit("Unexpected tool list in the test session")
        if len(api.results) != len(api.calls) or "255.255.255.0" not in str(api.results[0]):
            raise SystemExit("Local calculation check failed")
        if "NIX policy_denied" not in str(api.results[1]) or not api.results[1].get("is_error"):
            raise SystemExit("Proxy access denial was not confirmed")
        if options.backend != "basic" and (
                "42" not in str(api.results[2]) or api.results[2].get("is_error")):
            raise SystemExit("Python check failed")
        if options.game:
            if options.studio and not all(x in str(api.results[-1]) for x in ("main.py", "yellow")):
                raise SystemExit("Shell validation failed")
            result = str(api.results[-2 if options.studio else -1])
            if ("Rendered 5 frames at 240x120" not in result or "moved 120" not in result
                    or any(r.get("is_error") for r in api.results[3:])
                    or (project / "main.py").read_text() != "print('original')"
                    or (project / "palette.py").exists()):
                raise SystemExit("Project staging or game validation failed")
            print("Game OK | right key processed | 5 frames | 240x120 | originals intact")
        print(f"OK ({options.backend}) | {len(expected)} NIX tools | "
              f"{len(api.calls)} calls checked | proxy request denied")


if __name__ == "__main__":
    main()
