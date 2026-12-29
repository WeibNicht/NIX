import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

import policy
import workspace


class Studio(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.src = self.base / "project"
        self.src.mkdir()
        (self.src / "main.py").write_text("print(42)\n")
        (self.src / ".env").write_text("hidden")
        (self.src / "note.txt").write_text("password=hidden")
        (self.src / "ip.txt").write_text("10.1.2.3")
        workspace.snapshot(self.src, self.base)
        self.flag = self.base / "studio.enabled"
        self.flag.touch()

    def shell(self, cmd, **kwargs):
        return policy.dispatch("project_shell", dict(purpose="shell", command=cmd, reason="Check build"),
                               True, session=self.base, **kwargs)

    def test_fail_closed(self):
        self.assertFalse(self.shell("ls", portable=True)["ok"])
        self.assertFalse(self.shell("read my public ip")["ok"])
        self.assertFalse(self.shell("  ")["ok"])
        self.assertFalse(policy.permits("project_shell", False, self.base))
        self.flag.unlink()
        self.assertEqual(self.shell("ls")["error"], "denied")

    @unittest.skipUnless(sys.platform == "linux", "Linux only")
    def test_git(self):
        workspace.operation(self.base, "project_propose", dict(file_id=2, text="print(99)\n"))
        result = self.shell("git diff && python3 main.py | cat && echo gone > main.py")
        self.assertTrue(result["ok"], result)
        self.assertIn("-print(42)", result["output"])
        self.assertIn("99\n", result["output"])
        self.assertEqual(self.shell("python3 main.py")["output"], "99\n")
        self.assertEqual((self.src / "main.py").read_text(), "print(42)\n")

    @unittest.skipUnless(sys.platform == "linux", "Linux only")
    def test_boundary(self):
        with patch.dict(os.environ, NIX_CANARY="hidden"):
            result = self.shell("""python3 - <<'PY'
import os, socket
assert 'NIX_CANARY' not in os.environ
assert os.environ['TZ'] == 'UTC'
for path in ['.env','note.txt','/etc/passwd','/etc/resolv.conf','/mnt/c','/home','/proc','/sys','/run']:
    assert not os.path.exists(path), path
assert open('ip.txt').read() == '[IP]'
for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX):
    try: socket.socket(family)
    except PermissionError: continue
    raise AssertionError
print('isolated')
PY""")
        self.assertEqual(result, dict(ok=True, output="isolated\n"))
        self.assertEqual(self.shell("echo 10.1.2.3")["output"], "[IP]\n")
        self.assertEqual(self.shell("echo password=hidden")["error"], "sensitive_output")
        self.assertEqual(self.shell("head -c 20000 /usr/bin/git")["error"], "output_limit")

    @unittest.skipUnless(sys.platform == "linux" and list(Path("/usr/share/python-wheels").glob("pip-*.whl")),
                         "Requires distro pip wheel")
    def test_wheel(self):
        import zipfile
        with zipfile.ZipFile(self.base / "nixfixture-1.0-py3-none-any.whl", "x") as z:
            z.writestr("nixfixture.py", "x=42")
            prefix = "nixfixture-1.0.dist-info/"
            z.writestr(prefix + "METADATA", "Metadata-Version: 2.1\nName: nixfixture\nVersion: 1.0\n")
            z.writestr(prefix + "WHEEL", "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
            z.writestr(prefix + "RECORD", "nixfixture.py,,\n")
        with patch("studio.WHEELS", self.base):
            result = self.shell('python3 -m pip install -t . nixfixture && python3 -c "import nixfixture;print(nixfixture.x)"')
            self.assertTrue(result["ok"], str(result)[-500:])
            self.assertTrue(result["output"].endswith("42\n"))
