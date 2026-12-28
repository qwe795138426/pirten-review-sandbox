"""Official pinned CLI against an in-memory TLS peer. No provider credentials."""
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import socket
import struct
import sys
import tempfile
import time
from unittest.mock import patch

here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parent)]
import run
from stub import Local
from test_sources import SCOPE


def reset_pair():
    # A private loopback TCP peer is needed to exercise a kernel RST on close.
    with socket.socket() as listener:
        listener.bind(("127.0.0.1",0))
        listener.listen(1)
        listener.settimeout(3)
        client=socket.socket()
        client.settimeout(3)
        client.connect(listener.getsockname())
        server,_=listener.accept()
        server.setsockopt(socket.SOL_SOCKET,socket.SO_LINGER,struct.pack("ii",1,0))
        return client,server


class Recovery(Local):
    case="overlap"

    def dial(self,address,timeout):
        if self.case=="reset" and self.count==1:
            with patch.object(socket,"socketpair",reset_pair):
                return super().dial(address,timeout)
        return super().dial(address,timeout)

    def step(self,request,index):
        if index==1:
            time.sleep(11)
        results={v["call_id"]:v["output"] for v in request["input"]
                 if v["type"]=="function_call_output"}
        def command(cmd,wait=5000):
            return dict(type="function_call",name="exec_command",id=f"fc_{index}",
                        call_id=f"call_{index}",status="completed",
                        arguments=json.dumps(dict(cmd=cmd,yield_time_ms=wait)))
        def poll(key):
            sid=int(re.search(r"session ID (\d+)",results[key])[1])
            return dict(type="function_call",name="write_stdin",id=f"fc_{index}",
                        call_id=f"call_{index}",status="completed",
                        arguments=json.dumps(dict(session_id=sid,chars="",yield_time_ms=20000)))
        if self.case=="ordinary":
            if index==1:
                return command("printf 'x=1\\n' > solution.py; exit 7")
            if index==3:
                history=json.dumps(request["input"])
                assert history.count("Test command recovery.")==history.count("Check corrected result.")==1
                time.sleep(11)
                return command("test -s solution.py && printf 'assert True\\n' > test_solution.py")
            assert (index==2 and "code 7" in results["call_1"]) or (index==4 and "code 0" in results["call_3"])
            return dict(type="message",id=f"msg_{index}",role="assistant",status="completed",
                        content=[dict(type="output_text",text="fixture done",annotations=[])])
        if self.case!="overlap":
            if self.case=="scope" and index==1:
                script="".join("printf %s "+shlex.quote(body)+" > "+name+" && "
                               for name,body in SCOPE.items())
                return command(script+"python3 test_solution.py")
            if self.case=="restart" and index==1:
                return command("test -s solution.py && test -s test_solution.py && python3 test_solution.py")
            if self.case=="cancel":
                if index==1:
                    return command("printf 'x=1\n' > solution.py; printf 'assert True\n' > test_solution.py; "
                                   "exec python3 -c 'import os,signal; os.kill(os.getpid(),signal.SIGTERM)'")
                assert index==2 and "code 143" in results["call_1"]
                return dict(type="message",id="msg_end",role="assistant",status="completed",
                            content=[dict(type="output_text",text="Command terminated.",annotations=[])])
            if index==1:
                extra={"collector":"; rm dispatch","file":"; printf 'https://invalid' > test_solution.py"}
                return command("printf 'x=1\\n' > solution.py; printf 'assert True\\n' > test_solution.py"+
                               extra.get(self.case,""))
            assert index==2 and "code 0" in results["call_1"]
            if self.case=="reset":
                # Require a committed, pre-existing snapshot before injecting
                # the RST. The separate fsync race test verifies no late save.
                end=time.monotonic()+3
                while not (self.current_state()/"latest.json").is_file():
                    assert time.monotonic()<end
                    time.sleep(.01)
            if self.case in ("disconnect","reset"):
                return None
            return dict(type="message",id="msg_end",role="assistant",status="completed",
                        content=[dict(type="output_text",text="fixture done",annotations=[])])
        if index==1:
            return command("printf 'x=1\\n' > solution.py; printf 'assert True\\n' > test_solution.py; "
                           "exec python3 -c 'import time; time.sleep(4); print(123)'",100)
        if index==2:
            assert "session ID " in results["call_1"]
            return command("exit 7",100)
        if index==3:
            assert "session ID " in results["call_2"]
            return poll("call_1")
        if index==4:
            return poll("call_2")
        if index==5:
            assert "123" in results["call_3"] and "code 7" in results["call_4"]
            time.sleep(11)
            return command("exec python3 -c 'import time; time.sleep(30)'",20000)
        if index==6:
            assert "code 124" in results["call_5"]
            return command("python3 test_solution.py")
        assert index==7 and "code 0" in results["call_6"]
        return dict(type="message",id="msg_7",role="assistant",status="completed",
                    content=[dict(type="output_text",text="fixture done",annotations=[])])

    def verify(self):
        for t in self.threads:
            t.join(6)
            assert not t.is_alive()
        self.verify_outputs()
        assert not self.failed.is_set()
        assert self.count=={"overlap":7,"ordinary":4}.get(self.case,2)
        assert self.completed==self.count-int(self.case in ("disconnect","reset","truncated"))


def scenario(image,case):
    print("fixture",case,flush=True)
    Recovery.case=case
    before=set(run.folder.glob("native-state-*"))
    seen=[]
    peers=[]
    def fixture(*args):
        peer=Recovery(*args)
        peer.current_state=lambda: next(iter(set(run.folder.glob("native-state-*"))-before))
        peers.append(peer)
        return peer
    progress=run.progress

    def inject(turn,line,start):
        # Boundary fault injection only. All tools actually execute through the CLI.
        if json.loads(line)["type"]=="turn.completed":
            if case=="pause":
                # Interrupt the host before any final collector can run.
                raise KeyboardInterrupt()
            if case=="unknown":
                progress(turn,b'{"type":"unknown.fixture"}',start)
            if case=="incomplete":
                return
        progress(turn,line,start)

    def verify_report(initial,reason,report):
        if case=="ordinary":
            assert report["command_exits"]==([7] if initial else [0])
            if initial:
                assert reason=="no_successful_command" and report["resume_available"]
            else:
                assert not reason and report["untrusted_sources"]["solution.py"]=="x=1\n"
            seen.append(reason)
            return False
        assert initial
        expected={"cancel":"no_successful_command","truncated":"cli_exit","scope":None,"restart":None,"delayed":None,"overlap":None,"unknown":"event_unknown","incomplete":"event_incomplete",
                  "file":"source_rejected","disconnect":"cli_exit"}
        assert reason==expected[case]
        assert report["command_exits"]==({"overlap":[0,7,124,0],"cancel":[143]}.get(case,[0]))
        files=report["untrusted_sources"]
        if case=="scope":
            assert files==SCOPE
            seen.append(reason)
            return False
        assert files["solution.py"]=="x=1\n"
        if case=="file":
            assert report["source_reasons"]=={"test_solution.py":"url"}
            assert report["rejected_sources"]==["test_solution.py"] and len(files)==1
        else:
            assert files["test_solution.py"]=="assert True\n"
        if reason:
            assert report["status"]=="partial_unverified" and report["resume_available"]==(case=="cancel")
            assert "untrusted_reply" not in report
        seen.append(reason)
        return False

    prompts=["Test command recovery."]
    if case=="ordinary":
        prompts.append("Check corrected result.")
    with patch.object(run,"Local",fixture),patch.object(run,"prompts",lambda end:iter(prompts)), \
         patch.object(run,"progress",inject),patch.object(run,"offline_report",verify_report):
        try:
            run.exercise(image)
        except KeyboardInterrupt:
            assert case=="pause" and not seen
            peers[0].verify()
        except run.Stop as exc:
            # exercise() normally verifies the peer only on success.
            assert len(peers)==1
            peers[0].verify()
            if case=="reset":
                assert exc.code=="gate_failed" and not seen
            elif case=="collector":
                assert exc.code=="dispatch_integrity" and not seen
            else:
                assert exc.code=="session_ended" and len(seen)==1 and seen[0]
        else:
            if case=="ordinary":
                assert seen==["no_successful_command",None]
            else:
                assert case in ("overlap","restart","delayed","scope") and seen==[None]
    state,=set(run.folder.glob("native-state-*"))-before
    if case=="reset":
        saved=json.loads((state/"latest.json").read_text())
        assert saved["status"]=="partial_unverified"
        assert saved["files"]=={"solution.py":"x=1\n","test_solution.py":"assert True\n"}
        assert not (state/"quarantined").exists()
    elif case=="collector":
        assert not (state/"latest.json").exists()
    elif case=="scope":
        assert json.loads((state/"latest.json").read_text())["files"]==SCOPE
    else:
        assert json.loads((state/"latest.json").read_text())["files"]["solution.py"]=="x=1\n"
    (run.folder/"only").rmdir()
    print("PASS",case,flush=True)
    if case=="pause":
        run.restore_name=state.name
        try:
            scenario(image,"restart")
        finally:
            run.restore_name=None


def main(single_scenario=None):
    assert __debug__ and not os.environ.get("PIRTEN_API_KEY")
    run.live=run.interrupt_check=run.busy_check=False
    run.turn_seconds=90
    with tempfile.TemporaryDirectory(dir="/workspace",prefix="native-check-") as tmp:
        run.folder=Path(tmp)
        run.env=dict(PATH="/usr/local/bin:/usr/bin:/bin",DOCKER_CONFIG=tmp,
                     DOCKER_HOST="unix:///var/run/docker.sock")
        os.environ.clear()
        os.environ.update(run.env)
        os.environ["PIRTEN_API_KEY"]="offline-"+secrets.token_hex(16)
        assert int(Path("/sys/fs/cgroup/memory.max").read_text()) >= 16 << 30
        assert int(Path("/sys/fs/cgroup/memory.current").read_text()) < 2 << 30
        assert b"name=rootless" in run.run("docker","info","--format","{{json .SecurityOptions}}").stdout
        image=run.build()
        try:
            if single_scenario is not None:
                return single_scenario(image)
            cases=["scope","cancel","truncated","reset","pause","ordinary","delayed","overlap","disconnect","unknown","incomplete","file","collector"]
            for case in sys.argv[1:] or cases:
                assert case in cases
                scenario(image,case)
        finally:
            run.run("docker","image","remove",image)


if __name__=="__main__":
    main()
