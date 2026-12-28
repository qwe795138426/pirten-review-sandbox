"""Local-only gate closure regressions. Never pass provider credentials."""
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parent)]
import gate
import run
import test_recovery as harness
from gate import Failure as F
from checkpoint import Store
from profile import Stop
from stub import BoundedGate
from test_review import client_hello


class DuringTool(harness.Recovery):
    """RST an idle persistent connection while a real second command runs."""
    case="reset"

    def step(self,request,index):
        if index==1:
            return super().step(request,index)
        assert index==2 and self.matched=={"call_1"}
        assert any(x["type"]=="function_call_output" and x["call_id"]=="call_1"
                   and "code 0" in x["output"] for x in request["input"])
        assert self.saved().is_file()
        cmd="""python3 -c 'import time; time.sleep(1.5)' && python3 test_solution.py"""
        return dict(type="function_call",id="fc_2",call_id="call_2",
                    name="exec_command",status="completed",
                    arguments=json.dumps(dict(cmd=cmd,yield_time_ms=5000)))

    def reply(self,tls,index,headers,payload):
        if index==2:
            # The local TCP server has SO_LINGER=0. Send a complete SSE
            # tool request, then reset the keep-alive link before tool exit.
            tls.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            headers=headers.replace(b"Connection: close",b"Connection: keep-alive")
        super().reply(tls,index,headers,payload)


def scenario(image):
    peers=[]
    gates=[]
    observed=[]
    before=set(run.folder.glob("native-state-*"))
    def saved():
        state,=set(run.folder.glob("native-state-*"))-before
        return state/"latest.json"
    def fixture(*args):
        obj=DuringTool(*args)
        obj.saved=saved
        peers.append(obj)
        return obj
    def bounded(*args):
        g=BoundedGate(*args)
        gates.append(g)
        return g
    progress=run.progress
    def observe(turn,line,start):
        progress(turn,line,start)
        if not observed:
            observed.append(turn)
        assert turn is observed[0]
    with patch.object(run,"Local",fixture),patch.object(run,"BoundedGate",bounded), \
         patch.object(run,"progress",observe),patch.object(run,"prompts",lambda end:iter([
             "Write the synthetic files and run the regression test."])):
        try:
            run.exercise(image)
        except Stop as exc:
            assert exc.code=="gate_failed",exc.code
        else:
            raise AssertionError("unexpected successful turn")
    peer,=peers
    g,=gates
    turn,=observed
    for thread in peer.threads:
        thread.join(6)
        assert not thread.is_alive()
    assert not peer.failed.is_set()
    stats=g.snapshot()
    print("offline delivery",dict(issued=len(peer.issued),matched=len(peer.matched),
        unmatched=len(peer.issued.keys()-peer.matched),dials=peer.count,
        local_denials=stats["closed_validated"]),flush=True)
    assert g.failure is F.RELAY_PROXY_RESET and not g.quarantine_required
    assert peer.count==peer.completed==stats["proxy_accepted"]==2
    assert peer.matched=={"call_1"} and peer.issued.keys()-peer.matched=={"call_2"}
    assert not turn.completed and list(turn.commands.values())==[0,0]
    assert stats["closed_validated"]>=1 and g.accepted==2+stats["closed_validated"]
    assert not (saved().parent/"quarantined").exists()
    snap=json.loads(saved().read_bytes())
    assert snap["status"]=="partial_unverified"
    assert snap["files"]=={"solution.py":"x=1\n","test_solution.py":"assert True\n"}
    print("PASS real offline CLI follow-up denied, prior synthetic files retained",flush=True)


class Closed(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name)
        self.g=BoundedGate(self.folder/"gate")
        self.addCleanup(self.g.server_close)
        self.g.peer_pid=os.getpid()
        self.g.upstream=("fixture.invalid",443)
        self.g.lifetime=1
        for ctx in (patch.dict(os.environ,{"PIRTEN_API_KEY":"synthetic-marker"}),
                    patch("builtins.print")):
            ctx.start()
            self.addCleanup(ctx.stop)
        self.store=Store(tmp.name,"spec",run.check_outputs,self.g)
        self.first={"solution.py":"x=1\n"}
        self.store.save(self.first)

    def interrupt(self):
        self.g.mark_failed(F.RELAY_CLIENT_RESET,verified_relay=True)

    def finish(self,policy=None,denials=0):
        g=self.g
        self.assertEqual(g.snapshot()["closed_validated"],denials)
        self.assertIs(g.failure,F.RELAY_CLIENT_RESET)
        self.assertIs(g.quarantine_reason,policy)
        self.assertEqual(g.quarantine_required,policy is not None)
        self.assertTrue(g.failed.is_set())
        self.store.save({"solution.py":"x=2\n"})
        with self.assertRaisesRegex(Stop,"gate_failed"),run.checkpoint_outcome(g,self.store):
            raise Stop("gate_failed")
        self.assertEqual((self.store.path/"latest.json").exists(),policy is None)
        self.assertEqual((self.store.path/"quarantined").exists(),policy is not None)
        if policy is None:
            self.assertEqual(self.store.restore(self.store.path.name),self.first)

    def attempt(self,payload=None):
        if payload is None:
            payload=gate.CONNECT+client_hello(gate.DOMAIN)
        c,s=socket.socketpair()
        with c,s,patch.object(gate.socket,"create_connection") as dial:
            c.settimeout(3)
            c.sendall(payload)
            c.shutdown(socket.SHUT_WR)
            self.g.process_request(s,None)
            self.g.server_close()
            dial.assert_not_called()

    def test_real_client_reset_after_authenticated_local_tls(self):
        # Linux AF_UNIX sends ECONNRESET on close with unread incoming data.
        # Leave a verified TLS reply queued, then close the client descriptor.
        cert,key=self.folder/"cert",self.folder/"key"
        subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt",
                        "ec_paramgen_curve:P-256","-nodes","-days","1","-subj",
                        "/CN="+gate.DOMAIN,"-addext","subjectAltName=DNS:"+gate.DOMAIN,
                        "-keyout",key,"-out",cert],env={"PATH":"/usr/bin:/bin"},
                       check=True,capture_output=True,timeout=8)
        server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert,key)
        server.num_tickets=0
        client=ssl.create_default_context(cafile=cert)
        ready=threading.Event()
        release=threading.Event()
        def serve(sock):
            with sock:
                sock.settimeout(3)
                self.assertEqual(gate.header(sock),gate.CONNECT)
                sock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                with server.wrap_socket(sock,server_side=True) as tls:
                    self.assertEqual(tls.recv(1),b"X")
                    self.store.save({"solution.py":"x=1\n"})
                    tls.sendall(b"Y")
                    ready.set()
                    self.assertTrue(release.wait(3))
        a,b=socket.socketpair()
        c,s=socket.socketpair()
        self.g.lifetime=5
        # Use a fresh store to require publication *during* this exchange.
        self.store=Store(self.folder,"spec",run.check_outputs,self.g)
        with ThreadPoolExecutor(1) as pool, a,b,c,s, \
             patch.object(gate.socket,"create_connection",return_value=a) as dial:
            future=pool.submit(serve,b)
            try:
                self.g.process_request(s,None)
                c.settimeout(3)
                c.sendall(gate.CONNECT)
                self.assertTrue(gate.header(c).startswith(b"HTTP/1.1 200 "))
                with client.wrap_socket(c,server_hostname=gate.DOMAIN) as tls:
                    self.assertTrue(tls.getpeercert())
                    tls.sendall(b"X")
                    self.assertTrue(ready.wait(2))
                    self.assertTrue(gate.select.select([tls],[],[],1)[0])
                self.assertTrue(self.g.failed.wait(2))
            finally:
                release.set()
            future.result(timeout=3)
            self.assertIs(self.g.failure,F.RELAY_CLIENT_RESET)
            dial.assert_called_once_with(self.g.upstream,timeout=12)
        # Same peer again, valid CONNECT and ClientHello. No upstream dial.
        self.attempt()
        self.assertEqual(self.g.snapshot()["proxy_accepted"],1)
        self.finish(denials=1)

    def test_peer(self):
        self.interrupt()
        self.g.peer_pid=-1
        self.attempt()
        self.finish(F.PEER_MISMATCH)

    def test_port(self):
        self.interrupt()
        self.attempt(gate.CONNECT.replace(b":443",b":8443"))
        self.finish(F.CONNECT_PORT)

    def test_host(self):
        self.interrupt()
        self.attempt(gate.CONNECT.replace(b"api.",b"other."))
        self.finish(F.CONNECT_TARGET)

    def test_extra_header(self):
        self.interrupt()
        self.attempt(gate.CONNECT[:-2]+b"Other: x\r\n\r\n")
        self.finish(F.CONNECT_TARGET)

    def test_wrong_sni(self):
        self.interrupt()
        self.attempt(gate.CONNECT+client_hello("other.invalid"))
        self.finish(F.TLS_WRONG_SNI)

    def test_missing_hello(self):
        self.interrupt()
        self.attempt(gate.CONNECT)
        self.finish(F.TLS_MALFORMED)

    def test_unconfirmed_header(self):
        self.interrupt()
        self.attempt(b"")
        self.finish(F.INITIAL_HEADER_EOF)

    def test_budget(self):
        self.interrupt()
        self.g.byte_limit=10
        self.attempt()
        self.finish(F.RELAY_BYTE_LIMIT)

    def test_slots(self):
        self.interrupt()
        for _ in range(self.g.capacity):
            self.assertTrue(self.g.slots.acquire(False))
        self.attempt()
        self.finish(F.CONCURRENCY_LIMIT)

    def test_total_attempt_limit(self):
        self.interrupt()
        self.g.accepted=128
        self.attempt()
        self.finish(F.CONNECTION_LIMIT)

    def test_valid_attempt_cannot_clear_policy(self):
        self.interrupt()
        self.g.mark_failed(F.UNEXPECTED)
        self.attempt()
        self.finish(F.UNEXPECTED,1)

    def test_policy_after_valid_denial(self):
        self.interrupt()
        self.attempt()
        self.g.mark_failed(F.PEER_MISMATCH)
        self.finish(F.PEER_MISMATCH,1)

    def test_before_dial_failure_while_reading_hello(self):
        c,s=socket.socketpair()
        with c,s,patch.object(gate.socket,"create_connection") as dial:
            c.settimeout(3)
            self.g.process_request(s,None)
            c.sendall(gate.CONNECT)
            self.assertTrue(gate.header(c).startswith(b"HTTP/1.1 200 "))
            self.interrupt()
            c.sendall(client_hello(gate.DOMAIN))
            self.assertEqual(c.recv(1),b"")
            self.g.server_close()
            dial.assert_not_called()
        self.finish(denials=1)

    def test_previously_admitted_dial_returns_after_failure(self):
        a,b=socket.socketpair()
        def pending(*args,**kwargs):
            self.interrupt()
            return a
        c,s=socket.socketpair()
        with a,b,c,s,patch.object(gate.socket,"create_connection",pending):
            c.sendall(gate.CONNECT+client_hello(gate.DOMAIN))
            self.g.process_request(s,None)
            self.g.server_close()
            b.settimeout(1)
            self.assertEqual(b.recv(1),b"")  # never sent even a proxy header
        self.finish()

    def concurrent_fault(self,reason,issue,expected):
        self.interrupt()
        turn=run.Turn(None)
        turn.issue=issue
        with patch.object(run,"execute_turn",return_value=(reason,False)), \
             patch.object(run,"collect_sources",return_value=({},{})), \
             self.assertRaisesRegex(Stop,expected),run.checkpoint_outcome(self.g,self.store):
            run.recover([],None,30,turn,0,[],"fixture",self.g,threading.Event(),0,100)
        self.assertTrue(self.store.blocked)
        self.assertTrue((self.store.path/"quarantined").is_file())

    def test_concurrent_resource_failure(self):
        self.concurrent_fault("cli_resource",None,"resource_limit")

    def test_concurrent_unknown_event(self):
        self.concurrent_fault("cli_exit","event_unknown","cli_io")

    def test_other_open_proxy_stopped(self):
        a,b=socket.socketpair()
        with a,b,self.g.watch_proxy(a):
            self.interrupt()
            b.settimeout(1)
            self.assertEqual(b.recv(1),b"")
        self.assertFalse(self.g.proxies)
        self.finish()


if __name__=="__main__":
    assert __debug__
    if sys.argv[1:]==["--integration"]:
        harness.main(scenario)
    else:
        unittest.main()
