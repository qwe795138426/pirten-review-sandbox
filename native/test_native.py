"""Local socketpairs only. No client data reaches a network."""
import os
import json
import subprocess
import time
import uuid
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parent)]
from stub import BoundedGate, Budget
import run
from checkpoint import Store
from profile import Stop, Turn, parse, safe_text
import gate
import artifact
from test_review import client_hello


class Tests(unittest.TestCase):
    def exercise(self, payload, *, pid=os.getpid(), accepted=0, lifetime=.4):
        with tempfile.TemporaryDirectory() as d, BoundedGate(Path(d)/"test") as g:
            g.upstream=("fixture.invalid",443)
            g.peer_pid=pid
            g.accepted=accepted
            g.lifetime=lifetime
            c,s=socket.socketpair()
            with c,s,patch.object(gate.socket,"create_connection") as dial:
                c.sendall(payload)
                g.process_request(s,None)
                g.server_close()
                dial.assert_not_called()
            self.assertTrue(g.failed.is_set())
            return g.failure

    def test_late_tunnel_failure(self):
        with tempfile.TemporaryDirectory() as d, BoundedGate(Path(d)/"test") as g:
            g.peer_pid=os.getpid()
            g.upstream=("fixture.invalid",443)
            g.lifetime=.1
            c,s=socket.socketpair()
            with c,s:
                c.sendall(b"C")
                g.process_request(s,None)
                self.assertFalse(g.failed.is_set())
                with self.assertRaisesRegex(RuntimeError,"gate failed"):
                    g.drain()
                self.assertIs(g.failure,gate.Failure.TUNNEL_DEADLINE)

    def test_drain_timeout_releases_slots(self):
        with tempfile.TemporaryDirectory() as d, BoundedGate(Path(d)/"test") as g:
            g.slots.acquire()
            with self.assertRaises(TimeoutError):
                g.drain(.01)
            g.slots.release()
            g.drain(.1)

    def test_concurrent_cap(self):
        with tempfile.TemporaryDirectory() as d, BoundedGate(Path(d)/"test") as g:
            g.peer_pid=os.getpid()
            for _ in range(4):
                self.assertTrue(g.slots.acquire(blocking=False))
            c,s=socket.socketpair()
            with c,s:
                g.process_request(s,None)
            self.assertIs(g.failure,gate.Failure.CONCURRENCY_LIMIT)

    def test_wrong_peer(self):
        self.assertIs(self.exercise(b"",pid=-1),gate.Failure.PEER_MISMATCH)

    def test_connection_cap(self):
        self.assertIs(self.exercise(b"",accepted=128),gate.Failure.CONNECTION_LIMIT)

    def test_wrong_host(self):
        self.assertIs(self.exercise(gate.CONNECT.replace(b"api.",b"other.")),gate.Failure.CONNECT_TARGET)

    def test_wrong_port(self):
        self.assertIs(self.exercise(gate.CONNECT.replace(b"443",b"444")),gate.Failure.CONNECT_PORT)

    def test_sni(self):
        self.assertIs(self.exercise(gate.CONNECT+client_hello("example.invalid")),gate.Failure.TLS_WRONG_SNI)

    def test_deadline(self):
        self.assertIs(self.exercise(b"C",lifetime=.03),gate.Failure.TUNNEL_DEADLINE)

    def test_shared_bytes(self):
        c,s=socket.socketpair()
        with c,s:
            b=Budget(s,4)
            c.sendall(b"aa")
            self.assertEqual(b.recv(2),b"aa")
            b.sendall(b"bb")
            with self.assertRaises(gate.Fault):
                b.sendall(b"x")
            c.sendall(b"x")
            with self.assertRaises(gate.Fault):
                b.recv(1)


class ArtifactTests(unittest.TestCase):
    def test_process_scan_errors_fail_closed(self):
        with patch.object(artifact.os,"getuid",return_value=65533), \
             patch.object(artifact.os,"getcwd",return_value="/work"), \
             patch.object(artifact.os,"listdir",side_effect=PermissionError()), \
             patch.object(artifact,"read_source") as read:
            with self.assertRaises(SystemExit) as error:
                artifact.collect()
            self.assertEqual(error.exception.code,72)
            read.assert_not_called()

    def test_reject_bad_sibling_without_following(self):
        with tempfile.TemporaryDirectory() as root:
            fd=os.open(root,os.O_DIRECTORY|os.O_RDONLY)
            self.addCleanup(os.close,fd)
            (Path(root)/"solution.py").write_text("ok")
            sibling=Path(root)/"test_solution.py"
            for reason,make in [("symlink",lambda:sibling.symlink_to("solution.py")),
                                ("not_regular",lambda:os.mkfifo(sibling)),
                                ("size",lambda:sibling.write_bytes(b"a"*32769)),
                                ("utf8",lambda:sibling.write_bytes(b"\xff"))]:
                make()
                self.assertEqual(artifact.sources(fd,os.getuid()),
                    dict(files={"solution.py":"ok"},rejected={"test_solution.py":reason}))
                sibling.unlink()

    def test_regular_only(self):
        with tempfile.TemporaryDirectory() as d:
            target=Path(d)/"solution.py"
            fd=os.open(d,os.O_DIRECTORY|os.O_RDONLY)
            self.addCleanup(os.close,fd)
            target.write_bytes(b"def suffix(xs,w,r):\n    return xs[max(0,len(xs)-w-r):]\n")
            artifact.read_source(fd,"solution.py",os.getuid())
            with self.assertRaisesRegex(artifact.FileRejected,"owner"):
                artifact.read_source(fd,"solution.py",os.getuid()+1)
            alias=Path(d)/"alias"
            alias.hardlink_to(target)
            with self.assertRaisesRegex(artifact.FileRejected,"link_count"):
                artifact.read_source(fd,"solution.py",os.getuid())
            target.unlink()
            target.symlink_to(alias)
            with self.assertRaises(OSError):
                artifact.read_source(fd,"solution.py",os.getuid())
            target.unlink()
            os.mkfifo(target)
            with self.assertRaises(AssertionError):
                artifact.read_source(fd,"solution.py",os.getuid())
            target.unlink()
            for n in (32769,65536):
                target.write_bytes(b"x"*n)
                with self.assertRaises(AssertionError):
                    artifact.read_source(fd,"solution.py",os.getuid())


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        ctx=patch.dict(os.environ,{"PIRTEN_API_KEY":"private-fixture"})
        ctx.start()
        self.addCleanup(ctx.stop)
        self.store=Store(self.root,"spec",run.check_outputs)

    def test_atomic_recovery(self):
        with patch("builtins.print"):
            self.store.save({"solution.py":"a=1"})
            with patch("checkpoint.os.replace",side_effect=OSError()),self.assertRaises(OSError):
                self.store.save({"solution.py":"a=2"})
            self.store.save({"test_solution.py":"assert True"})
        new=Store(self.root,"spec",run.check_outputs)
        self.assertEqual(new.restore(self.store.path.name),{"solution.py":"a=1","test_solution.py":"assert True"})
        with self.assertRaises(AssertionError):
            Store(self.root,"different",run.check_outputs).restore(self.store.path.name)
        self.store.quarantine()
        with self.assertRaises(FileNotFoundError):
            new.restore(self.store.path.name)

    def test_checkpoint_denies_secrets_and_links(self):
        with self.assertRaisesRegex(Stop,"credential_output"):
            self.store.save({"solution.py":"private-fixture"})
        for name in ["../other","native-state-0000000000000000/x"]:
            with self.assertRaises(AssertionError):
                self.store.restore(name)
        with patch("builtins.print"):
            self.store.save({"solution.py":"x=1"})
        path=self.store.path/"latest.json"
        (self.root/"alias").hardlink_to(path)
        with self.assertRaises(AssertionError):
            self.store.restore(self.store.path.name)
        path.unlink()
        path.symlink_to(self.root/"alias")
        with self.assertRaises(OSError):
            self.store.restore(self.store.path.name)

    def test_stable_read_rejects_replacement_or_mutation(self):
        path=self.root/"solution.py"
        path.write_bytes(b"abc")
        fd=os.open(self.root,os.O_DIRECTORY|os.O_RDONLY)
        self.addCleanup(os.close,fd)
        read=os.read
        def change(f,n):
            data=read(f,n)
            path.write_bytes(b"different")
            return data
        with patch("artifact.os.read",side_effect=change),self.assertRaisesRegex(artifact.FileRejected,"changed"):
            artifact.read_source(fd,path.name,os.getuid())

    def test_usage_and_idle_budget(self):
        turn=Turn(None)
        turn.tokens=180000
        budget=run.SessionUsage()
        with patch("builtins.print") as notice:
            self.assertFalse(budget.update(turn,1))
            notice.assert_called_once()
            turn.tokens=70000
            self.assertTrue(budget.update(turn,2))
        with patch("run.select.select",return_value=([],[],[])) as wait, \
             patch("run.time.monotonic",return_value=100):
            self.assertEqual(list(run.read_prompts(0,1600)),[])
            self.assertEqual(wait.call_args.args[-1],900)
            self.assertEqual(list(run.read_prompts(0,200)),[])
            self.assertEqual(wait.call_args.args[-1],100)


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.uid=str(uuid.uuid4())
        tool={"type":"command_execution","id":"tool1"}
        self.events=[
            dict(type="thread.started",thread_id=self.uid),
            dict(type="turn.started"),
            dict(type="item.started",item=dict(tool,status="in_progress")),
            dict(type="item.completed",item=dict(tool,status="completed",exit_code=0)),
            dict(type="item.completed",item=dict(type="agent_message",text="Task complete")),
            dict(type="turn.completed")]

    def result(self,thread=None):
        return parse(b"\n".join(json.dumps(x).encode() for x in self.events),thread)

    def test_partial_progress_only(self):
        turn=Turn(None)
        self.events[2]["item"]["command"]="private command"
        self.events[3]["item"]["aggregated_output"]="private output"
        with patch.dict(os.environ,{"PIRTEN_API_KEY":"test-secret"}),patch("builtins.print") as emit:
            for event in self.events[:-1]:
                run.progress(turn,json.dumps(event).encode(),time.monotonic())
            self.assertEqual(turn.thread,self.uid)
            self.assertEqual(emit.call_count,2)
            expected=[dict(event="command_started",started=1,completed=0),
                      dict(event="command_completed",started=1,completed=1,exit_code=0)]
            for call,want in zip(emit.call_args_list,expected):
                obj=json.loads(call.args[0])
                self.assertGreaterEqual(obj.pop("elapsed_ms"),0)
                self.assertEqual(obj,want)
                self.assertTrue(call.kwargs["flush"])
            self.assertEqual(turn.partial("turn_deadline"),dict(status="partial_unverified",
                reason="turn_deadline",command_exits=[0],pending=0))
            with self.assertRaises(AssertionError):
                turn.finish()

    def test_no_exit_code_is_not_success(self):
        for code in (None,-1):
            turn=Turn(None)
            self.events[3]["item"].update(exit_code=code,status="failed")
            for evt in self.events:
                turn.feed(json.dumps(evt))
            self.assertEqual(turn.problem(),"command_unconfirmed")
            self.assertEqual(turn.partial("turn_failed")["command_exits"],[])
            with self.assertRaises(AssertionError):
                turn.finish()

    def test_pending_and_failed_turn(self):
        turn=Turn(None)
        for evt in self.events[:3]+[dict(type="turn.failed",error={"message":"hidden"})]:
            turn.feed(json.dumps(evt))
        self.assertEqual(turn.partial("cli_exit"),dict(status="partial_unverified",
            reason="cli_exit",command_exits=[],pending=1))
        with self.assertRaises(AssertionError):
            turn.finish()

    def test_partial_leakage(self):
        marker='secret-"quoted'
        with patch.dict(os.environ,{"PIRTEN_API_KEY":marker}),patch("builtins.print") as emit:
            with self.assertRaisesRegex(Stop,"credential_output"):
                run.progress(Turn(None),marker.encode(),time.monotonic())
            report=Turn(None).partial("turn_deadline")
            report["untrusted_sources"]={"solution.py":marker}
            with self.assertRaisesRegex(Stop,"credential_output"):
                run.checked_report(report)
            emit.assert_not_called()

    def test_abort_checks_unfinished_pipes(self):
        with patch.dict(os.environ,{"PIRTEN_API_KEY":"synthetic-abort-marker"}):
            for fd in (1,2):
                script=f'import os,time; os.write({fd},b"synthetic-abort-marker"); time.sleep(3)'
                with self.assertRaisesRegex(Stop,"credential_output"):
                    run.bounded.run([sys.executable,"-I","-c",script],cwd=here,env={},
                                    on_abort=run.check_outputs,timeout=.3)

    def test_stream_limits(self):
        with self.assertRaisesRegex(Stop,"event_limit"):
            Turn(None).feed(b"x"*131073)
        turn=Turn(None)
        for evt in self.events[:2]:
            turn.feed(json.dumps(evt))
        for _ in range(510):
            turn.feed('{"type":"item.updated","item":{"type":"reasoning"}}')
        with self.assertRaisesRegex(Stop,"event_limit"):
            turn.feed('{"type":"turn.completed"}')

    def test_original_counter_shape_and_no_invented_exits(self):
        turn=Turn(None)
        for evt in self.events[:2]:
            turn.observe(json.dumps(evt))
        for i in range(17):
            item=dict(type="command_execution",id=str(i))
            turn.observe(json.dumps(dict(type="item.started",item=item)))
            final=dict(item,exit_code=None if i<6 else 0,status="failed" if i<6 else "completed")
            progress=turn.observe(json.dumps(dict(type="item.completed",item=final)))
            self.assertEqual(progress["event"],"command_unconfirmed" if i<6 else "command_completed")
        for evt in self.events[4:]:
            turn.observe(json.dumps(evt))
        with patch.dict(os.environ,{"PIRTEN_API_KEY":"synthetic-marker"}):
            reason,report=run.assemble(turn,None,{"solution.py":"x=1"},[])
        self.assertEqual(reason,"command_unconfirmed")
        self.assertEqual(report["command_exits"],[0]*11)
        self.assertEqual(report["pending"],0)
        self.assertEqual(report["unconfirmed"],6)
        self.assertNotIn("untrusted_reply",report)

    def test_bad_event_still_detects_later_violation(self):
        turn=Turn(None)
        for evt in self.events[:2]:
            turn.observe(json.dumps(evt))
        turn.observe(b'{"type":')
        self.assertEqual(turn.problem(),"event_invalid")
        with self.assertRaisesRegex(Stop,"intercepted_file"):
            turn.observe('{"type":"item.started","item":{"type":"file_change"}}')

    def test_bad_reply_keeps_safe_code(self):
        for value in ("https://invalid","x"*16385):
            turn=Turn(None)
            self.events[4]["item"]["text"]=value
            for evt in self.events:
                turn.observe(json.dumps(evt))
            with patch.dict(os.environ,{"PIRTEN_API_KEY":"synthetic-marker"}):
                reason,report=run.assemble(turn,None,{"solution.py":"x=1"},[])
                self.assertEqual(reason,"reply_rejected")
                self.assertNotIn(value,run.checked_report(report))
                self.assertEqual(report["untrusted_sources"],{"solution.py":"x=1"})

    def test_collector_errors_never_use_untrusted_diagnostics(self):
        with patch.dict(os.environ,{"PIRTEN_API_KEY":"synthetic-marker"}):
            for status,code in [(71,"writers_alive"),(72,"process_scan"),(73,"dispatch_integrity"),
                                (74,"collector_io"),(255,"collector_exit"),(0,"collector_protocol")]:
                result=subprocess.CompletedProcess([],status,b"private",b"private")
                with patch.object(run,"run",return_value=result),self.assertRaises(Stop) as caught:
                    run.collect_sources([],"fixture")
                self.assertEqual(run.diagnostic(caught.exception),code)
            for exc,code in [(TimeoutError(),"collector_timeout"),(OSError(),"collector_io")]:
                with patch.object(run,"run",side_effect=exc),self.assertRaises(Stop) as caught:
                    run.collect_sources([],"fixture")
                self.assertEqual(caught.exception.code,code)
        self.assertEqual(run.diagnostic(ValueError("private")),"internal_error")

    def test_per_file_recovery_and_decoded_leak(self):
        marker='synthetic-"marker'
        with patch.dict(os.environ,{"PIRTEN_API_KEY":marker}):
            for bad in (marker,"https://invalid"):
                data=dict(files={"solution.py":"ok","test_solution.py":bad},rejected={})
                result=subprocess.CompletedProcess([],0,json.dumps(data).encode(),b"")
                with patch.object(run,"run",return_value=result):
                    if bad==marker:
                        with self.assertRaisesRegex(Stop,"credential_output"):
                            run.collect_sources([],"fixture")
                    else:
                        self.assertEqual(run.collect_sources([],"fixture"),({"solution.py":"ok"},{"test_solution.py":"url"}))

    def test_gate_and_resource_failure_block_even_partial_export(self):
        from unittest.mock import Mock
        g=Mock(accepted=1)
        g.failed.is_set.return_value=False
        limit=Mock()
        limit.is_set.return_value=False
        with patch.object(run,"execute_turn",return_value=("cli_exit",False)), \
             patch.object(run,"collect_sources",return_value=({"solution.py":"ok"},[])), \
             patch.object(run,"checked_report") as encode:
            for failure,code in [(RuntimeError(),"gate_failed"),(TimeoutError(),"gate_timeout"),
                                 (None,"resource_limit")]:
                limit.is_set.return_value=failure is None
                g.drain.side_effect=failure
                with self.assertRaisesRegex(Stop,code):
                    run.recover([],None,30,Turn(None),0,[],"fixture",g,limit,0,100)
            encode.assert_not_called()

    def test_malformed_reply_or_unfinished_event_never_published(self):
        turn=Turn(None)
        for evt in self.events[:3]+self.events[4:]:
            turn.observe(json.dumps(evt))
        with patch.dict(os.environ,{"PIRTEN_API_KEY":"synthetic-marker"}):
            reason,report=run.assemble(turn,None,{"solution.py":"ok"},[])
            self.assertEqual(reason,"command_incomplete")
            self.assertEqual(report["pending"],1)
            self.assertNotIn("untrusted_reply",report)
            turn.final="synthetic-marker"
            with self.assertRaisesRegex(Stop,"credential_output"):
                run.assemble(turn,"cli_exit",{},[])

    def test_exact_id(self):
        self.assertEqual(self.result(self.uid)[1]["command_exits"],[0])
        with self.assertRaisesRegex(Stop,"thread_identity"):
            self.result(str(uuid.uuid4()))

    def test_end_required(self):
        self.events.pop()
        with self.assertRaises(AssertionError):
            self.result()

    def test_no_other_tool(self):
        for field,value in (("type","mcp_tool_call"),("type","unknown")):
            item=self.events[2]["item"]
            prior=item[field]
            item[field]=value
            with self.assertRaisesRegex(Stop,"tool_policy"):
                self.result()
            item[field]=prior

    def test_patch_stops_even_after_successful_command(self):
        for phase in ("started","updated","completed"):
            self.events.insert(4,dict(type="item."+phase,item={"id":"p","type":"file_change"}))
            for expected in (None,self.uid):
                with self.assertRaisesRegex(ValueError,"intercepted"):
                    self.result(expected)
            self.events.pop(4)

    def test_placeholder_in_raw_and_decoded_output(self):
        marker='fixture-"token'
        with patch.dict(os.environ,{"PIRTEN_API_KEY":marker}):
            for streams in [(marker.encode(),b""),(b"",marker.encode())]:
                with self.assertRaisesRegex(Stop,"credential_output"):
                    run.check_outputs(*streams)
            for reply,source in ((marker,"ok"),("ok",marker)):
                report={"untrusted_reply":reply,"untrusted_sources":{"solution.py":source}}
                self.assertNotIn(marker,json.dumps(report))
                with self.assertRaisesRegex(Stop,"credential_output"):
                    run.checked_report(report)

    def test_failure_not_success(self):
        item=self.events[3]["item"]
        item["exit_code"]=7
        with self.assertRaises(AssertionError):
            self.result()
        item["status"]="failed"
        with self.assertRaises(AssertionError):
            self.result()
        self.assertEqual(self.result(self.uid)[1]["command_exits"],[7])

    def test_input(self):
        r,w=os.pipe()
        try:
            os.write(w,b'"test here"\n"and here"\n')
            os.close(w)
            self.assertEqual(list(run.read_prompts(r,time.monotonic()+1)),["test here","and here"])
        finally:
            os.close(r)
        for text in ["PIRTEN_API_KEY","x"*32769,{"thread_id":"last"},""]:
            with self.assertRaises((ValueError,AssertionError)):
                safe_text(text)

    def test_launch_requires_explicit_scope_and_binding(self):
        args=[here.parent/"pirten-review.sh","--native-window-rewind","--verified-cloud-http-secret",
              "--approved-isolated-project"]
        for cmd in (args,args[:2],args+["--last"],args+["/tmp"],args+["--turn-seconds=1801"]):
            result=subprocess.run(cmd,capture_output=True,timeout=3,env={"PATH":"/usr/bin:/bin"})
            self.assertNotEqual(result.returncode,0)
            self.assertFalse(result.stdout)
            if cmd==args:
                self.assertIn(b"Missing domain-bound",result.stderr)


if __name__=="__main__":
    unittest.main()
