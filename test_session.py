import io
import json
from pathlib import Path
import tempfile
import sys
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from nix import Gateway
import workspace
from safeguards import filter_result
from monitor import category


class SessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name).resolve()
        self.root = self.base / "example"
        self.root.mkdir()
        self.src = self.root / "main.py"
        self.src.write_bytes(b"print(1)\n")
        self.log = self.base / "audit.jsonl"
        self.agent = Gateway(session=self.base, audit=self.log, require_reason=True, ask=True, portable=True)

    def test_snapshot(self):
        for name in ("credentials.md", ".env", ".key.py", "auth.js"):
            (self.root / name).write_text("test")
        (self.root / "bad.py").write_text("password = 'dummy'")
        (self.root / "extra.txt").write_text("server 10.1.2.3")
        try:
            (self.root / "link.py").symlink_to(self.src)
        except OSError:
            pass
        workspace.snapshot(self.root, self.base)
        args = dict(purpose="list", reason="list project files")
        result = self.agent.execute("project_list", args)
        self.assertEqual(result["files"], {"1": "extra.txt", "2": "main.py"})
        self.assertFalse(Gateway().execute("project_list", args)["ok"])
        read = dict(purpose="read", reason="review source", file_id=1)
        self.assertEqual(self.agent.execute("project_read", read)["output"], "server [IP]")
        self.assertNotIn("10.1.2.3", (self.base / "snapshot.json").read_text())
        self.assertFalse(self.agent.execute("project_read", read | {"file_id": "../main.py"})["ok"])
        self.assertFalse(self.agent.execute("project_propose", read | dict(purpose="edit", text="x"))["ok"])

    def proposal(self):
        files = workspace.snapshot(self.root, self.base)
        args = dict(purpose="edit", file_id=1, text="print(2)\n", reason="change the test result")
        self.assertTrue(self.agent.execute("project_propose", args)["ok"])
        self.assertEqual(self.src.read_bytes(), b"print(1)\n")
        return files

    def review(self, files, answer):
        with patch("workspace.sys.stdin.isatty", return_value=True), patch("builtins.input", return_value=answer), \
                patch("sys.stdout", new_callable=io.StringIO):
            workspace.review(self.root, self.base, files)

    def test_review(self):
        files = self.proposal()
        self.review(files, "")
        self.assertEqual(self.src.read_bytes(), b"print(1)\n")
        self.review(files, "yes")
        self.assertEqual(self.src.read_bytes(), b"print(2)\n")
        self.assertNotIn("print", self.log.read_text())

    def test_changed_original(self):
        files = self.proposal()
        self.src.write_bytes(b"external change")
        self.review(files, "yes")
        self.assertEqual(self.src.read_bytes(), b"external change")

    def test_permission(self):
        def hook(code):
            event = dict(hook_event_name="PreToolUse", tool_name="mcp__nix__python_offline",
                         tool_input=dict(reason="test data", purpose="compute", code=code))
            return self.agent.hook(json.dumps(event).encode())["hookSpecificOutput"]["permissionDecision"]
        with patch("intent.load", side_effect=AssertionError):
            self.assertEqual(hook("print('192.0.2.1')"), "ask")
            self.assertEqual(hook("import socket as s"), "deny")
            self.assertEqual(hook("from os import environ as x"), "deny")
            self.assertEqual(hook("print("), "deny")
            self.assertEqual(hook("print('import socket')"), "ask")
        self.assertNotIn("192.0.2.1", self.log.read_text())

    def test_output(self):
        for s in ("127.0.0.1", "0.0.0.0", "::1", "192.0.2.9", "2001:db8::1"):
            self.assertEqual(filter_result({"output": s})["output"], s)
        for s in ("172.16.2.1", "fd00::abcd"):
            self.assertEqual(filter_result({"output": s})["output"], "[IP]")
        for s in ("api_key=example", "user@example.com", "/home/user/test", "Bearer dummy"):
            self.assertFalse(filter_result({"output": s})["ok"])

    def test_inspector(self):
        self.assertEqual(category(SimpleNamespace(ip="127.0.0.1", port=9000)), ("loopback", 9000))

    def call(self, action, purpose, **args):
        return self.agent.execute("project_" + action, dict(purpose=purpose, reason="verify project", **args))

    def test_staging(self):
        files = self.proposal()
        self.assertEqual(self.call("read", "read", file_id=1)["output"], "print(2)\n")
        self.assertIn("1:1 print(2)", self.call("search", "search", query="PRINT")["output"])
        for name in ("../bad.py", "/tmp/x.py", "CON.py", "private.py", ".env", "main.py", "x\\y.py"):
            self.assertFalse(self.call("create", "create", filename=name, text="test")["ok"])
        new = self.call("create", "create", filename="lib.py", text="x=5")
        self.assertEqual(new["file_id"], 2)
        self.assertFalse((self.root/"lib.py").exists())
        self.review(files, "yes")
        self.assertEqual((self.root/"lib.py").read_text(), "x=5")

    def test_new_file_conflict(self):
        files = workspace.snapshot(self.root, self.base)
        self.call("create", "create", filename="existing.py", text="x=5")
        (self.root/"existing.py").write_text("keep")
        self.review(files, "yes")
        self.assertEqual((self.root/"existing.py").read_text(), "keep")

    def test_project_policy(self):
        workspace.snapshot(self.root, self.base)
        self.call("propose", "edit", file_id=1, text="import socket")
        self.assertEqual(self.call("run", "run", file_id=1, mode="script")["error"], "unsafe_python")
        self.assertFalse(self.call("run", "run", file_id=1, mode="game", frames=999)["ok"])
        self.assertFalse(self.call("run", "run", file_id=1, mode="shell")["ok"])
        with patch("rules.ENABLED", {"project_run", "project_search", "python_offline"}):
            self.assertEqual(self.call("run", "run", file_id=1, mode="script")["error"], "denied")
            self.assertFalse(self.call("search", "search", query="print")["ok"])

    def test_portable_staged_script(self):
        import portable
        if not portable.BINARY.is_file():
            self.skipTest("Portable runtime missing")
        self.proposal()
        self.assertEqual(self.call("run", "run", file_id=1, mode="script")["output"], "2\n")
        self.assertFalse(self.call("run", "run", file_id=1, mode="game")["ok"])


@unittest.skipUnless(sys.platform == "linux", "Bubblewrap required")
class LinuxSessionTests(unittest.TestCase):
    setUp = SessionTests.setUp
    call = SessionTests.call

    def test_linux_project(self):
        self.agent.portable = False
        workspace.snapshot(self.root, self.base)
        self.call("create", "create", filename="helper.py", text="x=20")
        self.call("propose", "edit", file_id=1, text="from helper import x; print(x+2)")
        self.assertEqual(self.call("run", "run", mode="script", file_id=1)["output"], "22\n")
        self.call("create", "create", filename="test_math.py",
                  text="import unittest,helper\nclass T(unittest.TestCase):\n def test_x(self): self.assertEqual(helper.x,20)")
        self.assertIn("Ran 1 test", self.call("run", "run", mode="tests", file_id=1)["output"])
        self.call("propose", "edit", file_id=1,
                  text="def app(env,start):\n start('200 OK',[])\n return [b'hello']")
        self.assertIn("200 OK\nhello", self.call("run", "run", mode="wsgi", file_id=1)["output"])
        self.call("propose", "edit", file_id=2, text="import socket")
        self.assertEqual(self.call("run", "run", mode="script", file_id=1)["error"], "unsafe_python")
        self.assertEqual(self.src.read_bytes(), b"print(1)\n")
