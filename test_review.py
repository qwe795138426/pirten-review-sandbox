import json
import sys
import bounded
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch

import gate
import review


def client_hello(name):
    out = ssl.MemoryBIO()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    client = ctx.wrap_bio(ssl.MemoryBIO(), out, server_hostname=name)
    try:
        client.do_handshake()
    except ssl.SSLWantReadError:
        return out.read()
    raise AssertionError("expected handshake")


class Offline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir="/workspace")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)
        self.project = self.path / "project"
        self.project.mkdir()
        self.file = self.project / "ok.py"
        self.file.write_text("print(42)")

    def test_key_absent(self):
        p = subprocess.run(["./pirten-review.sh", "--static-rlimits", "--verified-cloud-http-secret", "--approved-isolated-project",
                            str(self.project)], env={}, capture_output=True, input=b"review")
        self.assertNotEqual(p.returncode, 0)
        self.assertIn(b"Missing PIRTEN_API_KEY", p.stderr)
        self.assertFalse(p.stdout)

    def test_snapshot(self):
        self.assertEqual(review.materials(self.project), {"ok.py": "print(42)"})
        alias = self.path / "alias"
        alias.symlink_to(self.project)
        with patch.dict(os.environ, HOME=str(alias) + "/"):
            with self.assertRaises(ValueError):
                review.materials(self.project)
        with patch("os.listdir", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                review.materials(self.project)
        with patch("os.open", side_effect=OSError):
            with self.assertRaises(OSError):
                review.materials(self.project)

    def test_bad_entries(self):
        for name in (".git", ".env", "foo.key", "secret.txt", "Melodia.py"):
            bad = self.project / name
            bad.touch()
            with self.assertRaises(ValueError):
                review.materials(self.project)
            bad.unlink()
        link = self.project / "link.py"
        link.symlink_to(self.file)
        with self.assertRaises(ValueError):
            review.materials(self.project)
        link.unlink()
        link.hardlink_to(self.file)
        with self.assertRaises(ValueError):
            review.materials(self.project)
        link.unlink()
        for text in ("GPLv3", "Melodia", "x"*65537, "a\x00"):
            self.file.write_text(text)
            with self.assertRaises(ValueError):
                review.materials(self.project)

    def test_output(self):
        def events(text):
            return ("\n".join(json.dumps(e) for e in [
                {"type": "item.completed", "item": {"type": "error", "message": "hidden"}},
                {"type": "turn.started"},
                {"type": "item.completed", "item": {"type": "reasoning", "text": "hidden"}},
                {"type": "item.completed", "item": {"type": "agent_message", "text": text}},
                {"type": "turn.completed"}])).encode()
        self.assertEqual(json.loads(review.report(events("line 1\nline 2"))),
                         {"untrusted_review": "line 1\nline 2", "warning": "CLI reported a nonfatal error"})
        for bad in ("x"*32, "Bearer foo", "PIRTEN_API_KEY", "https://invalid.example",
                    "\x1b[31m", "hello\u202e", "x"*17000):
            with self.assertRaises(ValueError):
                review.report(events(bad))
        with self.assertRaises(ValueError):
            review.report(events("partial").rsplit(b"\n", 1)[0])

    def test_preflight(self):
        args = ["--approved-isolated-project", str(self.project)]
        for flags, expected in [(args, "Usage"), (["--resume"], "Resume disabled"),
                                (["--verified-cloud-http-secret"] + args, "Live default mode disabled"),
                                (["--static-rlimits", "--verified-cloud-http-secret"] + args, "Missing")]:
            p = subprocess.run(["./pirten-review.sh", *flags], input=b"review",
                               env={"PIRTEN_API_KEY": ""}, capture_output=True)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn(expected.encode(), p.stderr)
            self.assertFalse(p.stdout)

    def test_default_live_disabled(self):
        with self.assertRaises(ValueError):
            review.isolated(self.path, b"test", limited=False)

    def test_static_only(self):
        for kind in ("item.started", "item.updated", "item.completed"):
            for item in ("command_execution", "mcp_tool_call", "file_change", "unknown"):
                line = json.dumps({"type": kind, "item": {"type": item}}).encode()
                with self.assertRaises(review.StaticViolation):
                    review.reject_tools(line)
        with self.assertRaises(review.TurnFailure):
            review.report(b'{"type":"turn.failed"}')
        raw = b'{"type":"turn.started"}\n'
        for msg in ("first", "last"):
            raw += json.dumps({"type": "item.completed", "item": {
                "type": "agent_message", "text": msg}}).encode() + b"\n"
        result = review.report(raw + b'{"type":"turn.completed"}')
        self.assertEqual(json.loads(result)["untrusted_review"], "last")

    def test_resource_limits(self):
        review.resources(b"1073741824\n0\n100000 100000\n128\n")
        for bad in (b"", b"17179869184\nmax\n400000 100000\nmax\n",
                    b"1073741824\n0\n200000 100000\n128\n",
                    b"1073741824\n0\n100000 100000\nmax\n"):
            with self.assertRaises(review.ResourceLimits):
                review.resources(bad)

    def test_static_features(self):
        flags = b"shell_tool stable false\nshell_snapshot stable false\n" + (
            b"unified_exec_tty stable false\nmulti_agent deprecated false\n")
        review.verify_static(flags)
        for bad in (b"", flags.replace(b"false", b"true", 1), flags + flags):
            with self.assertRaises(review.StaticViolation):
                review.verify_static(bad)

    def test_process_profile_rejects_missing_probes(self):
        class State:
            upstream = None
            failed = threading.Event()

        for missing in ("check", "threads", "list"):
            calls = []

            def fake(*args, **kw):
                calls.append(args)
                self.assertFalse(kw.get("keyed"))
                outputs = {"create": b"b"*64, "check": b"rlimits-ok\n",
                           "threads": b"threads-only\n"}
                label = "create" if args[1] == "create" else args[-1]
                out = b"" if label == missing else outputs.get(label, b"")
                return subprocess.CompletedProcess(args, 0, out, b"")

            with self.assertRaises((review.ResourceLimits, review.StaticViolation)):
                review.session(fake, "fixture", self.path, State(), ("test.invalid", 1),
                               b"", b"test", limited=True)
            self.assertIn("--ulimit=cpu=60:60", calls[0])
            self.assertIn("--network=none", calls[0])
            self.assertIn("--cap-drop=ALL", calls[0])
            self.assertEqual(calls[-1], ("docker", "rm", "-f", "b"*64))

    def test_pipes(self):
        def child(code, **kwargs):
            return bounded.run([sys.executable, "-I", "-c", code],
                               env={}, cwd=self.path, **kwargs)
        for fd, size in ((1, 1048577), (2, 65537)):
            with self.assertRaises(bounded.OutputLimit):
                child(f"import os; os.write({fd}, b'x'*{size})")
        with self.assertRaises(TimeoutError):
            child("import time; time.sleep(20)", timeout=0.15)
        with self.assertRaises(review.StaticViolation):
            child("""import time
print('{"type":"item.started","item":{"type":"command_execution"}}', flush=True)
time.sleep(20)""", timeout=2, on_line=review.reject_tools)
        with self.assertRaises(subprocess.CalledProcessError):
            child("raise SystemExit(9)")
        ok = child("import sys; sys.stderr.write('x'*65536); print(len(sys.stdin.read()))",
                   data=b"y"*150000)
        self.assertEqual(ok.stdout.strip(), b"150000")

    def test_abort_cleanup(self):
        class State:
            upstream = None
            failed = threading.Event()
        for fault in (review.GateFailure, bounded.OutputLimit, TimeoutError,
                      review.ResourceLimits, subprocess.CalledProcessError):
            calls = []
            state = State()
            state.failed.clear()

            def fake(*args, **kw):
                calls.append(args)
                out = b""
                if args[1] == "create":
                    out = b"a"*64
                if "/bin/cat" in args:
                    if fault != review.ResourceLimits:
                        out = b"1073741824\n0\n100000 100000\n128\n"
                if kw.get("keyed"):
                    if fault == review.GateFailure:
                        state.failed.set()
                    elif fault == subprocess.CalledProcessError:
                        return subprocess.CompletedProcess(args, 3, b"", b"")
                    else:
                        raise fault()
                return subprocess.CompletedProcess(args, 0, out, b"")

            with self.assertRaises(fault):
                review.session(fake, "fixture", self.path, state, ("test.invalid", 1),
                               b"", b"test")
            self.assertIsNone(state.upstream)
            self.assertEqual(calls[-1], ("docker", "rm", "-f", "a"*64))
            if fault == review.ResourceLimits:
                self.assertFalse(any("PIRTEN_API_KEY" in call for call in calls))

    def test_proxy(self):
        for url in ("", "http://user@localhost:1", "socks://localhost:1",
                    "http://localhost:1/path"):
            with self.assertRaises(ValueError):
                gate.proxy_address(url)
        self.assertEqual(gate.proxy_address("http://localhost:123"), ("localhost", 123))

    def test_gate(self):
        path = str(self.path / "gate")
        with gate.Gate(path) as server, patch("socket.create_connection") as dial:
            server.upstream = ("platform.invalid", 123)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                for dest in (b"evil.example:443", b"api.pirten.com:80", b"api.pirten.com.:443",
                             b"api.pirten.com.evil:443", b"127.0.0.1:443"):
                    with socket.socket(socket.AF_UNIX) as s:
                        s.settimeout(2)
                        s.connect(path)
                        s.sendall(gate.CONNECT.replace(b"api.pirten.com:443", dest))
                        self.assertIn(b"403", gate.header(s))
                for name in (None, "other.invalid", "api.pirten.com.example"):
                    with socket.socket(socket.AF_UNIX) as s:
                        s.settimeout(2)
                        s.connect(path)
                        s.sendall(gate.CONNECT)
                        self.assertIn(b"200", gate.header(s))
                        s.sendall(client_hello(name))
                        self.assertEqual(s.recv(1), b"")
                dial.assert_not_called()
                a, b = socket.socketpair()
                dial.return_value = a
                with b, socket.socket(socket.AF_UNIX) as s:
                    b.settimeout(2)
                    s.settimeout(2)
                    s.connect(path)
                    s.sendall(gate.CONNECT)
                    self.assertIn(b"200", gate.header(s))
                    data = client_hello(gate.DOMAIN)
                    s.sendall(data)
                    self.assertEqual(gate.header(b), gate.CONNECT)
                    b.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                    self.assertEqual(b.recv(len(data)), data)
                    dial.assert_called_once_with(server.upstream, timeout=12)
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    unittest.main()
