import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
import zipfile

from build_plugin import build


class PluginTests(unittest.TestCase):
    def test_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "guard.zip"
            build(archive)
            with self.assertRaises(FileExistsError):
                build(archive)
            with zipfile.ZipFile(archive) as bundle:
                self.assertEqual(set(bundle.namelist()), {
                    ".claude-plugin/plugin.json", "hooks/hooks.json", "scripts/guard.py",
                    "scripts/rules.py", "scripts/rules.json", "scripts/safeguards.py", "README.md", "LICENSE"})
                self.assertEqual(json.loads(bundle.read("scripts/rules.json"))["deny_terms"], [])
                for name in bundle.namelist():
                    self.assertNotIn(str(Path.home()).encode(), bundle.read(name))

    def test_hook_commands(self):
        if os.name == "nt":
            git = shutil.which("git")
            shell = Path(git).parent.parent / "bin/bash.exe" if git else None
            if not shell or not shell.is_file():
                self.skipTest("Install Git Bash to exercise shell hooks")
        else:
            shell = "/bin/sh"
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "guard.zip"
            folder = Path(tmp) / "plugin folder"
            build(archive)
            with zipfile.ZipFile(archive) as bundle:
                bundle.extractall(folder)
            hooks = json.loads((folder / "hooks/hooks.json").read_text())["hooks"]

            def invoke(event, tool, args, **extra):
                cmd = hooks[event][0]["hooks"][0]["command"]
                payload = dict(tool_name=tool, hook_event_name=event, tool_input=args, **extra)
                result = subprocess.run([str(shell), "-c", cmd], cwd=tmp,
                                        env=dict(os.environ, CLAUDE_PLUGIN_ROOT=folder.as_posix()),
                                        input=json.dumps(payload), text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                return json.loads(result.stdout).get("hookSpecificOutput", {})

            for tool, args in [("Bash", {"command": "ipconfig"}),
                               ("WebFetch", {"url": "https://api.ipify.org"}),
                               ("Read", {"file_path": ".env"}),
                               ("mcp__demo__get_public_ip", {})]:
                self.assertEqual(invoke("PreToolUse", tool, args)["permissionDecision"], "deny")
            self.assertEqual(invoke("PreToolUse", "Read", {"file_path": "demo.txt"}), {})
            self.assertEqual(invoke("PreToolUse", "Bash", {"command": "git status"}), {})
            result = invoke("PostToolUse", "Bash", {}, tool_response={"stdout": "10.2.3.4 fd00::1"})
            self.assertEqual(result["updatedToolOutput"]["stdout"], "[IP] [IP]")
