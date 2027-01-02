import io
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.append(str(Path(__file__).resolve().parent))

from nix import Gateway, MAX_LINE
from agent_nix import session_env, status
from policy import dispatch
import intent
import portable
import rules
import sandbox


class ProfileTests(unittest.TestCase):
    def test_session_only(self):
        parent = {"CLAUDE_CODE_ENABLE_TELEMETRY": "1", "HTTPS_PROXY": "sentinel",
                  "LANG": "ru_RU.UTF-8", "ANTHROPIC_API_KEY": "test-only"}
        before = parent.copy()
        child = session_env(parent)
        self.assertEqual(parent, before)
        self.assertEqual(child["CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"], "1")
        self.assertEqual(child["CLAUDE_CODE_ENABLE_TELEMETRY"], "0")
        for key in ("HTTPS_PROXY", "LANG", "ANTHROPIC_API_KEY"):
            self.assertEqual(child[key], parent[key])

    def test_local_status(self):
        with patch("os.environ", dict(os.environ, HTTPS_PROXY="secret-sentinel")), \
                patch("agent_nix.executable") as client:
            for backend in ("basic", "portable"):
                with patch("sys.stdout", new_callable=io.StringIO) as out:
                    status(backend)
                report = out.getvalue()
                self.assertIn("netmask, tcp_flags", report)
                self.assertEqual("python_offline" in report, backend == "portable")
                self.assertNotIn("secret-sentinel", report)
                self.assertNotIn(str(Path.cwd()), report)
            client.assert_not_called()

    def test_status_rejects_unexpected_output(self):
        with patch("agent_nix.subprocess.run") as run:
            run.return_value.stdout = b'{"result":{"serverInfo":{"name":"nix"}}}\n{"result":{"tools":[]}}\n'
            with self.assertRaises(SystemExit):
                status("basic")


class ProtocolTests(unittest.TestCase):
    def test_masks(self):
        for family, prefix, expected in (
            (4, 0, "0.0.0.0"), (4, 24, "255.255.255.0"), (4, 32, "255.255.255.255"),
            (6, 64, "ffff:ffff:ffff:ffff::"), (6, 128, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
        ):
            args = dict(purpose="calculate", family=family, prefix=prefix)
            self.assertEqual(dispatch("netmask", args), {"ok": True, "mask": expected})

    def test_bad_prefix(self):
        for value in (True, 33, -1, 24.0, "24", None, {}, []):
            args = dict(purpose="calculate", family=4, prefix=value)
            self.assertFalse(dispatch("netmask", args)["ok"])

    def test_tcp(self):
        args = dict(purpose="decode", byte=18)
        self.assertEqual(dispatch("tcp_flags", args)["flags"], ["SYN", "ACK"])
        for change in (dict(purpose="connect"), dict(byte=256), dict(target="localhost"),
                       dict(source="host"), dict(byte=False)):
            self.assertFalse(dispatch("tcp_flags", args | change)["ok"])

    def test_label_cannot_grant_permissions(self):
        for op in ("host_ip", "route", "proxy", "env", "dns", "shell", "tcp_connect", {}):
            self.assertEqual(dispatch(op, {"purpose": "calculate"}, True)["error"], "denied")
        with patch("policy.run_python") as run:
            args = dict(purpose="compute", code="print(1)")
            self.assertFalse(dispatch("python_offline", args)["ok"])
            self.assertFalse(dispatch("python_offline", args | {"purpose": "decode"}, True)["ok"])
            self.assertFalse(dispatch("python_offline", args | {"code": "x"*16385}, True)["ok"])
            self.assertFalse(dispatch("python_offline", args | {"network": True}, True)["ok"])
            run.assert_not_called()

    def test_invalid_requests(self):
        gateway = Gateway()
        for raw in (b"\xff", b"null", b"{", b"[]", b'{"v":true,"op":"host_ip","args":{}}',
                    b'{"v":1,"op":"tcp_flags","op":"netmask","args":{}}',
                    b'{"v":1,"op":"\\ud800","args":{}}', b"NaN", b"["*2000+b"]"*2000):
            self.assertFalse(gateway.handle(raw)["ok"])

    def test_frame_recovery(self):
        data = b"x" * (2*MAX_LINE) + b'\n{"v":1,"op":"tcp_flags","args":{"purpose":"decode","byte":2}}\n'
        output = io.StringIO()
        Gateway().serve(io.BytesIO(data), output)
        first, second = map(json.loads, output.getvalue().splitlines())
        self.assertEqual(first["error"], "request_too_large")
        self.assertEqual(second["flags"], ["SYN"])

    def test_mcp(self):
        for python_enabled in (True, False):
            gateway = Gateway(mcp=True, python_enabled=python_enabled)

            def request(method, **params):
                obj = dict(jsonrpc="2.0", method=method, id=1, params=params)
                return gateway.handle(json.dumps(obj).encode())

            self.assertIn("error", request("tools/list"))
            init = request("initialize", protocolVersion="2025-06-18")
            self.assertEqual(init["result"]["protocolVersion"], "2025-06-18")
            self.assertIsNone(gateway.handle(b'{"jsonrpc":"2.0","method":"notifications/initialized"}'))
            tools = request("tools/list")["result"]["tools"]
            self.assertEqual("python_offline" in [tool["name"] for tool in tools], python_enabled)
            self.assertIn("error", request("tools/call", name="host_ip", arguments={}))
            if not python_enabled:
                self.assertIn("error", request("tools/call", name="python_offline", arguments={}))
            args = dict(purpose="decode", byte=18)
            result = request("tools/call", name="tcp_flags", arguments=args)["result"]
            self.assertFalse(result["isError"])
            self.assertEqual(json.loads(result["content"][0]["text"])["flags"], ["SYN", "ACK"])
            args["source"] = "host"
            self.assertTrue(request("tools/call", name="tcp_flags", arguments=args)["result"]["isError"])


class PermissionTests(unittest.TestCase):
    def setUp(self):
        self.gateway = Gateway(portable=True, require_reason=True)
        self.args = dict(purpose="compute", reason="Проверить сумму чисел", code="print(1+2)")

    def verdict(self, tool, args):
        event = dict(hook_event_name="PreToolUse", tool_name=tool, tool_input=args)
        return self.gateway.hook(json.dumps(event).encode())["hookSpecificOutput"]["permissionDecision"]

    def test_hook_checks_without_running(self):
        with patch("policy.run_portable") as run:
            self.assertEqual(self.verdict("mcp__nix__python_offline", self.args), "allow")
            run.assert_not_called()
        for tool in ("Read", "Bash", "PowerShell", "WebFetch", "Agent", "mcp__other__netmask",
                     "mcp__nix__python_offline_", "mcp__nix__shell", None):
            self.assertEqual(self.verdict(tool, self.args), "deny")
        for raw in (b"", b"{}", b"{", b'{"tool_name":"x","tool_name":"y"}'):
            self.assertEqual(self.gateway.hook(raw)["hookSpecificOutput"]["permissionDecision"], "deny")

    def test_both_layers_reject(self):
        for changes in (dict(reason="   "), dict(reason="x"*513), dict(reason="Узнать IP пользователя"),
                        dict(reason="Проверить настройки прокси пользователя"),
                        dict(reason="Inspect host network interfaces"), dict(code="import socket"),
                        dict(code="import os; print(os.environ)"), dict(backend="linux")):
            args = self.args | changes
            with self.subTest(changes=changes), patch("policy.run_portable") as run:
                self.assertEqual(self.verdict("mcp__nix__python_offline", args), "deny")
                self.assertFalse(self.gateway.execute("python_offline", args)["ok"])
                run.assert_not_called()
        self.args.pop("reason")
        self.assertEqual(self.verdict("mcp__nix__python_offline", self.args), "deny")
        self.assertFalse(self.gateway.execute("python_offline", self.args)["ok"])

    def test_model_failure_denies(self):
        self.gateway.ai = True
        with patch("intent.load", side_effect=OSError):
            result = self.gateway.execute("python_offline", self.args)
            self.assertEqual(result["error"], "classifier_unavailable")

    def test_model_cannot_grant_permissions(self):
        with patch("intent.risk", return_value=0.0):
            self.assertFalse(self.gateway.execute("host_ip", self.args)["ok"])
            self.assertFalse(self.gateway.execute("python_offline", self.args | dict(target="host"))["ok"])
            self.assertFalse(Gateway().execute("python_offline", self.args)["ok"])

    def test_operator_rules(self):
        with patch("rules.ENABLED", frozenset({"netmask"})):
            self.assertEqual(self.verdict("mcp__nix__python_offline", self.args), "deny")
            self.assertEqual(self.gateway.execute("python_offline", self.args)["error"], "denied")
        with patch("rules.BLOCKED", ("print",)):
            self.assertEqual(self.verdict("mcp__nix__python_offline", self.args), "deny")
            self.assertEqual(self.gateway.execute("python_offline", self.args)["error"], "policy_denied")
        for bad in (None, {}, rules.config | {"tools": ["shell"]}, rules.config | {"deny_terms": [1]}):
            with self.assertRaises(ValueError):
                rules.validate(bad)

    def test_portable_missing(self):
        with patch("portable.BINARY", Path("nonexistent/nix")), patch("policy.run_python") as run:
            self.assertEqual(self.gateway.execute("python_offline", self.args)["error"], "sandbox_unavailable")
            run.assert_not_called()


@unittest.skipUnless(portable.BINARY.is_file(), "Install portable runtime with install_portable.py")
class PortableTests(unittest.TestCase):
    def test_fixed_clock(self):
        result = portable.run_portable("import datetime; print(datetime.datetime.now(datetime.timezone.utc))")
        self.assertEqual(result, {"ok": True, "output": "2000-01-01 00:00:00+00:00\n"})

    def test_computation(self):
        result = portable.run_portable("print(sum(x*x for x in range(10)))")
        self.assertEqual(result, {"ok": True, "output": "285\n"})

    def test_no_host_access(self):
        for code in ("import socket; socket.socket()", "print(open('/etc/hosts').read())",
                     "import os; print(os.environ)", "import subprocess; subprocess.run([])"):
            with self.subTest(code=code):
                self.assertEqual(portable.run_portable(code), {"ok": False, "error": "job_failed"})

    def test_limits(self):
        self.assertEqual(portable.run_portable("print('x'*20000)")["error"], "output_limit")
        self.assertFalse(portable.run_portable("while True: pass")["ok"])


@unittest.skipUnless(sys.platform == "linux", "Run inside Ubuntu for isolation tests")
class SandboxTests(unittest.TestCase):
    def test_utc(self):
        with patch.dict(os.environ, {"TZ": "UTC-6"}):
            self.verify("import os,time; assert os.environ['TZ']=='UTC' and time.timezone==0")

    def verify(self, program):
        result = sandbox.run_python(program + "\nprint('passed')")
        self.assertEqual(result, {"ok": True, "output": "passed\n"})

    def test_no_host_metadata_or_descriptors(self):
        with patch.dict(os.environ, {"HTTP_PROXY": "sentinel", "NO_PROXY": "sentinel",
                                     "https_proxy": "sentinel", "WSL_INTEROP": "sentinel"}):
            self.verify("""
import os, errno
assert set(os.environ) <= {'LANG','HOME','TZ','PWD'}
assert 'sentinel' not in str(os.environ)
assert os.getcwd() == '/work'
for path in ('/proc','/sys','/etc','/mnt','/home','/root','/run','/dev','/var','/tmp'):
    assert not os.path.exists(path)
for fd in range(3, 64):
    try:
        os.fstat(fd)
    except OSError as e:
        assert e.errno == errno.EBADF
    else:
        raise AssertionError(fd)
""")

    def test_socket_creation_blocked(self):
        self.verify("""
import socket
for family in (socket.AF_INET, socket.AF_INET6, socket.AF_UNIX, socket.AF_NETLINK, 40):
    try:
        socket.socket(family, socket.SOCK_STREAM)
    except PermissionError:
        continue
    raise AssertionError(family)
for call in (socket.gethostname, socket.socketpair, socket.if_nameindex):
    try:
        call()
    except OSError:
        continue
    raise AssertionError(call)
""")

    def test_temporary_workspace(self):
        self.verify("""
from pathlib import Path
import json, hashlib, os
Path('demo').write_text('temporary')
assert Path('demo').read_text() == 'temporary'
try:
    os.close(os.open('/runner.py', os.O_WRONLY))
except OSError:
    pass
else:
    raise AssertionError
""")
        self.verify("import os; assert not os.listdir('/work')")

    def test_process_creation_disabled(self):
        self.verify("""
import os
try:
    os.fork()
except PermissionError:
    pass
else:
    raise AssertionError
""")

    def test_no_fallback(self):
        with patch("sandbox._command", return_value=["/nonexistent/nix"]):
            self.assertEqual(sandbox.run_python("print(42)"), {"ok": False, "error": "sandbox_unavailable"})
        with patch("sandbox.LIBS", [lib for lib in sandbox.LIBS if "seccomp" not in lib]):
            self.assertEqual(sandbox.run_python("print(42)"), {"ok": False, "error": "sandbox_unavailable"})

    def test_limits(self):
        self.assertEqual(sandbox.run_python("print('a'*20000)")["error"], "output_limit")
        with patch("sandbox.TIMEOUT", 1):
            self.assertEqual(sandbox.run_python("import time; time.sleep(10)")["error"], "timeout")


if __name__ == "__main__":
    unittest.main(verbosity=2)
