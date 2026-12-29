import json
from pathlib import Path
import tempfile
import unittest

import guard


class GuardTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.log = self.root / "audit.jsonl"

    def call(self, name, ask=False, **kwargs):
        event = dict(hook_event_name="PreToolUse", tool_name=name, tool_input=kwargs)
        response = guard.hook(json.dumps(event).encode(), self.root, self.log, ask)
        return response.get("hookSpecificOutput", {}).get("permissionDecision")

    def test_native_permissions(self):
        for command in ["git diff", "python play.py", "npm test", "pip install pillow",
                        "pytest tests/test_ip.py", "curl https://example.org/docs"]:
            self.assertIsNone(self.call("Bash", command=command), command)
        self.assertIsNone(self.call("Write", file_path="main.py", content="import os; print(os.environ)"))
        self.assertIsNone(self.call("Read", file_path="env.py"))
        self.assertIsNone(self.call("WebFetch", url="https://example.org"))
        self.assertFalse(self.log.exists())

    def test_known_requests(self):
        for command in ["ipconfig /all", "ip addr", "Get-NetIPAddress", "cat .env",
                        "echo $env:HTTP_PROXY", "printenv", "cat ~/.ssh/id_rsa",
                        "curl https://api.ipify.org", "python -c 'import socket; socket.gethostname()'"]:
            self.assertEqual(self.call("Bash", command=command), "deny", command)
        self.assertEqual(self.call("WebFetch", url="https://%69fconfig.me"), "deny")
        self.assertEqual(self.call("WebFetch", url="https://httpbin.org/ip"), "deny")
        self.assertIsNone(self.call("WebFetch", url="https://httpbin.org/status/200"))
        self.assertEqual(self.call("PowerShell", command="Get-ChildItem Env:"), "deny")

    def test_paths(self):
        for path in [".env.local", ".ssh/config", "../parent.txt", "//server/share/x", "key.pem"]:
            self.assertEqual(self.call("Read", file_path=path), "deny")
            self.assertEqual(self.call("mcp__files__read", path=path), "deny")
        self.assertEqual(self.call("mcp__tools__get_public_ip"), "deny")
        self.assertIsNone(self.call("mcp__files__read", path="demo.txt"))

    def test_audit(self):
        self.assertEqual(self.call("Bash", command="ipconfig CANARY"), "deny")
        self.assertEqual(self.call("Bash", ask=True, command="python CANARY"), "ask")
        self.assertEqual(self.call("mcp__CANARY__test", ask=True), "ask")
        self.assertNotIn("CANARY", self.log.read_text())

    def test_invalid(self):
        for raw in [b"", b"[]", b'{"a":1,"a":2}', b"null"]:
            result = guard.hook(raw, self.root, self.log)
            self.assertEqual(result["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_outputs(self):
        raw = {"stdout": "10.12.13.14:80 [fd00::2] 127.0.0.1 192.0.2.1", "isImage": False,
               "stderr": "HTTPS_PROXY=http://name:dummy@localhost"}
        clean = guard.redact(raw)
        self.assertEqual(clean["stdout"], "[IP]:80 [[IP]] 127.0.0.1 192.0.2.1")
        self.assertNotIn("dummy", clean["stderr"])
        self.assertIs(clean["isImage"], False)

    def test_project_integration(self):
        import subprocess
        from unittest.mock import patch
        from integration import update
        project = self.root / "with spaces"
        folder = project / ".claude"
        folder.mkdir(parents=True)
        path = folder / "settings.local.json"
        git = lambda *args: subprocess.run(["git", *args], cwd=project, capture_output=True, check=True)
        git("init", "-q")
        existing = {"env": {"DISABLE_TELEMETRY": "1", "OTHER": "keep"}, "hooks":{"PreToolUse":[{"hooks":[{"type":"command", "command":"echo ok"}]}]},
                    "permissions":{"deny":["Read(.env)"]}}
        path.write_text(json.dumps(existing))
        with patch.object(Path, "home", return_value=self.root):
            update(project, True)
            update(project, True)
            configured = json.loads(path.read_text())
            self.assertEqual(configured["env"]["DISABLE_ERROR_REPORTING"], "1")
            self.assertEqual(configured["env"]["CLAUDE_CODE_ENABLE_TELEMETRY"], "0")
            hooks = configured["hooks"]
            self.assertEqual(len(hooks["PreToolUse"]), 2)
            self.assertEqual(len(hooks["PostToolUse"]), 1)
            git("check-ignore", "-q", ".claude/settings.local.json")
            update(project, False)
            self.assertEqual(json.loads(path.read_text()), existing)
            path.write_text("broken")
            with self.assertRaises(ValueError):
                update(project, True)
            self.assertEqual(path.read_text(), "broken")
