"""Synthetic transport faults and source-only retention. No provider access."""
import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parent)]
import gate
from gate import Failure as F
from stub import BoundedGate, Budget, Local
import threading
from test_review import FakeSocket, client_hello
import run
from checkpoint import Store
from profile import Stop


class Delivery(unittest.TestCase):
    def test_fixed_cli_exit_categories(self):
        from subprocess import CompletedProcess
        for err,expected in [(b"memory allocation failed","allocation_error"),
                             (b"Failed to spawn thread","thread_error"),
                             (b"Resource temporarily unavailable","resource_unavailable"),
                             (b"raw message","nonzero")]:
            self.assertEqual(run.exit_category(CompletedProcess([],1,b"",err)),expected)
        self.assertEqual(run.exit_category(CompletedProcess([],0,b"",b"")),"ok")

    def test_results_require_exact_nonempty_match(self):
        peer=object.__new__(Local)
        peer.lock=threading.Lock()
        peer.issued={"a":"exec_command"}
        peer.matched=set()
        item=dict(type="function_call_output",call_id="a",output="code 0")
        for rows in ([],[dict(item,call_id="other")],[item,item],[dict(item,output="")]):
            with self.assertRaises(AssertionError):
                peer.observe_outputs(dict(input=rows))
        peer.observe_outputs(dict(input=[item]))
        self.assertEqual(peer.matched,{"a"})
        peer.issued["b"]="write_stdin"
        with self.assertRaises(AssertionError):
            peer.observe_outputs(dict(input=[item]))
        peer.observe_outputs(dict(input=[item,dict(item,call_id="b")]))
        self.assertEqual(peer.matched,{"a","b"})


class Retention(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.g=BoundedGate(Path(temp.name)/"socket")
        self.addCleanup(self.g.server_close)
        self.g.peer_pid=os.getpid()
        self.g.upstream=("fixture.invalid",443)
        self.s=Store(temp.name,"scope",run.check_outputs,self.g)
        for ctx in [patch.dict(os.environ,{"PIRTEN_API_KEY":"mock-placeholder"}),patch("builtins.print")]:
            ctx.start()
            self.addCleanup(ctx.stop)
        self.files={"solution.py":"x=1\n"}
        self.s.save(self.files)

    def outcome(self,retain,stop="gate_failed"):
        with self.assertRaises(Stop),run.checkpoint_outcome(self.g,self.s):
            raise Stop(stop)
        latest=self.s.path/"latest.json"
        self.assertEqual(latest.is_file(),retain)
        self.assertEqual((self.s.path/"quarantined").is_file(),not retain)
        if retain:
            self.assertEqual(json.loads(latest.read_text())["status"],"partial_unverified")
            self.assertEqual(self.s.restore(self.s.path.name),self.files)

    def test_confirmed_break_freezes_prior_snapshot(self):
        self.g.mark_failed(F.RELAY_PROXY_PIPE,verified_relay=True)
        self.s.save({"solution.py":"x=2\n"})
        self.outcome(True)

    def test_failure_during_write(self):
        def interrupt(_):
            self.g.mark_failed(F.RELAY_CLIENT_RESET,verified_relay=True)
        with patch.object(os,"fsync",interrupt):
            self.s.save({"solution.py":"x=3\n"})
        self.assertEqual(list(self.s.path.iterdir()),[self.s.path/"latest.json"])
        self.outcome(True)

    def test_label_without_relay_evidence(self):
        self.g.mark_failed(F.RELAY_PROXY_PIPE)
        self.outcome(False)

    def test_ambiguous_legacy_error(self):
        self.g.mark_failed(F.RELAY_IO,verified_relay=True)
        self.outcome(False)

    def test_missing_fault_evidence(self):
        self.outcome(False)

    def test_concurrent_credential_violation(self):
        self.g.mark_failed(F.RELAY_PROXY_PIPE,verified_relay=True)
        self.outcome(False,"credential_output")

    def test_cleanup_failure(self):
        self.g.mark_failed(F.RELAY_PROXY_RESET,verified_relay=True)
        self.outcome(False,"cleanup_container")

    def test_late_policy_failure_overrides_transport(self):
        self.g.mark_failed(F.RELAY_IDLE_TIMEOUT,verified_relay=True)
        self.g.mark_failed(F.CONNECT_POLICY)
        self.assertIs(self.g.failure,F.RELAY_IDLE_TIMEOUT)
        self.outcome(False)

    def test_preexisting_quarantine_is_final(self):
        self.s.quarantine()
        self.g.mark_failed(F.RELAY_CLIENT_PIPE,verified_relay=True)
        self.outcome(False)

    def test_late_unexpected_failure(self):
        with self.assertRaises(Stop),run.checkpoint_outcome(self.g,self.s):
            self.g.mark_failed(F.UNEXPECTED)
        self.assertFalse((self.s.path/"latest.json").exists())

    def test_peer_before_connect(self):
        self.g.peer_pid=-1
        self.reject(b"",F.PEER_MISMATCH)

    def test_wrong_sni(self):
        self.reject(gate.CONNECT+client_hello("other.invalid"),F.TLS_WRONG_SNI)

    def test_wrong_host(self):
        self.reject(gate.CONNECT.replace(b"api.",b"alt."),F.CONNECT_TARGET)

    def test_wrong_port(self):
        self.reject(gate.CONNECT.replace(b":443",b":444"),F.CONNECT_PORT)

    def reject(self,payload,expected):
        c,s=socket.socketpair()
        with c,s,patch.object(gate.socket,"create_connection") as dial:
            c.sendall(payload)
            self.g.process_request(s,None)
            self.g.server_close()
            dial.assert_not_called()
        self.assertIs(self.g.failure,expected)
        self.outcome(False)

    def test_reset_before_two_way_relay(self):
        client=FakeSocket(gate.CONNECT+client_hello(gate.DOMAIN))
        proxy=FakeSocket(b"HTTP/1.1 200 OK\r\n\r\n",read_error=ConnectionResetError())
        proxy.shutdown=lambda how: None  # FakeSocket has no OS descriptor.
        with patch.object(gate.socket,"create_connection",return_value=proxy), \
             patch("select.select",return_value=([proxy],[],[])):
            gate.Tunnel(client,None,self.g)
        self.assertIs(self.g.failure,F.RELAY_PROXY_RESET)
        self.outcome(False)

    def test_budget_after_verified_setup(self):
        b=Budget(FakeSocket(),0)
        with self.assertRaises(gate.Fault) as exc:
            b.sendall(b"x")
        self.assertIs(exc.exception.code,F.RELAY_BYTE_LIMIT)
        self.g.mark_failed(exc.exception.code,verified_relay=True)
        self.outcome(False)

    def test_io_directions(self):
        for sender,read,write,rst,pipe in [
            (0,F.RELAY_CLIENT_READ,F.RELAY_PROXY_WRITE,F.RELAY_CLIENT_RESET,F.RELAY_PROXY_PIPE),
            (1,F.RELAY_PROXY_READ,F.RELAY_CLIENT_WRITE,F.RELAY_PROXY_RESET,F.RELAY_CLIENT_PIPE)]:
            for operation,err,expected in [
                ("read",OSError(),read),("write",OSError(),write),
                ("read",ConnectionResetError(),rst),("write",BrokenPipeError(),pipe)]:
                src=FakeSocket(read_error=err) if operation=="read" else FakeSocket(b"data")
                dest=FakeSocket(write_errors={1:err})
                peers=(dest,src) if sender else (src,dest)
                with patch("select.select",return_value=([src],[],[])),self.assertRaises(gate.Fault) as exc:
                    gate.relay(*peers,record=self.g.count)
                self.assertIs(exc.exception.code,expected)
        with patch("select.select",side_effect=OSError()),self.assertRaises(gate.Fault) as exc:
            gate.relay(*peers,record=self.g.count)
        self.assertIs(exc.exception.code,F.RELAY_SELECT)

    def test_simultaneous_pipe_and_eof(self):
        # Real sockets, deterministic scheduling. After bytes in both directions,
        # deliver the final client write before the already queued proxy EOF.
        c,client=socket.socketpair()
        proxy,p=socket.socketpair()
        real_select=gate.select.select
        steps=iter((client,proxy,client))
        def schedule(readers,writers,errors,timeout):
            if not timeout:
                return real_select(readers,writers,errors,timeout)
            ready=next(steps)
            if ready is proxy:
                self.assertEqual(p.recv(1),b"a")
                p.sendall(b"b")
            elif self.g.snapshot()["tls_received"]:
                self.assertEqual(c.recv(1),b"b")
                p.close()
                c.sendall(b"z")
            return [ready],[],[]
        with c,client,proxy,p,patch("select.select",schedule):
            for sock in (c,client,proxy,p):
                sock.settimeout(1)
            c.sendall(b"a")
            gate.relay(client,proxy,record=self.g.count)
        self.assertEqual(self.g.snapshot()["proxy_pipe_eof"],1)
        self.assertFalse(self.g.failed.is_set())

    def test_pipe_without_confirmed_eof(self):
        for pending in (False,True):
            client=FakeSocket(b"a")
            proxy=FakeSocket(b"b",write_errors={2:BrokenPipeError()})
            def schedule(readers,*_):
                if len(readers)==1:
                    proxy.incoming=b"x"
                    return ([proxy] if pending else []),[],[]
                if not proxy.writes:
                    return [client],[],[]
                if not client.writes:
                    return [proxy],[],[]
                client.incoming=b"z"
                return [client],[],[]
            with patch("select.select",schedule),self.assertRaises(gate.Fault) as exc:
                gate.relay(client,proxy,record=self.g.count)
            self.assertIs(exc.exception.code,F.RELAY_PROXY_PIPE)

    def test_unclassified_socket_error(self):
        self.g.mark_failed(F.RELAY_PROXY_WRITE,verified_relay=True)
        self.outcome(False)


if __name__=="__main__":
    unittest.main()
