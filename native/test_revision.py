"""Offline exact-ID revision. Never import files from a prior live attempt."""
from pathlib import Path
import json
import os
import sys
import tempfile
import time
import unittest
import uuid
from unittest.mock import patch

here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parent)]
import run
import test_recovery as harness
from profile import METADATA_NOTICE,Stop,Turn,safe_source,TextRejected
from checkpoint import Store

TASK="Implement a synthetic length check and test the 64-character boundary."
FEEDBACK=("The test file was not exported due to opaque_sequence. Rewrite test_solution.py "
          "from scratch with short descriptive names and runtime-generated synthetic "
          "boundary data, no secrets. Run the tests again.")
SOLUTION="def fits(value): return len(value) <= 64\n"
FIXED="from solution import fits\nassert fits('x' * 64)\nassert not fits('x' * 65)\n"
BOUNDARY='assert len("'+'x'*64+'") == 64\n'


class Peer(harness.Recovery):
    def step(self,request,index):
        history=json.dumps(request["input"])
        assert history.count(TASK)==1 and history.count(FEEDBACK)==int(index>=3)
        assert "x"*48 not in history
        if index in (2,4):
            outputs=[e["output"] for e in request["input"] if e["type"]=="function_call_output"
                     and e["call_id"]==f"call_{index-1}"]
            assert len(outputs)==1 and "code 0" in outputs[0] and "passed" in outputs[0]
            return dict(type="message",id=f"msg_{index}",role="assistant",status="completed",
                        content=[dict(type="output_text",text="Boundary checks passed.",annotations=[])])
        assert index in (1,3)
        time.sleep(11)
        if index==1:
            cmd="""printf '%s\\n' 'def fits(value): return len(value) <= 64' > solution.py &&
python3 - <<'END'
from pathlib import Path
line = 'assert len("' + 'x' * 64 + '") == 64'
Path('test_solution.py').write_text(line + '\\nfrom solution import fits\\nassert fits("ok")\\n')
END
python3 -B test_solution.py && echo passed"""
        else:
            cmd="test ! -e test_solution.py && test -s solution.py && cat > test_solution.py <<'END'\n"+FIXED+"END\npython3 -B test_solution.py && echo passed"
        return dict(type="function_call",name="exec_command",id=f"fc_{index}",
                    call_id=f"call_{index}",status="completed",
                    arguments=json.dumps(dict(cmd=cmd,yield_time_ms=5000)))

    def verify(self):
        for thread in self.threads:
            thread.join(6)
            assert not thread.is_alive()
        assert not self.failed.is_set() and self.count==self.completed==4
        assert len(self.matched)==2
        self.verify_outputs()


def scenario(image):
    seen=[]
    ids=[]
    def inputs(end):
        r,w=os.pipe()
        try:
            reader=run.read_prompts(r,end,single=True)
            os.write(w,json.dumps(TASK).encode()+b"\n")
            yield next(reader)
            assert seen==["source_rejected"]
            os.write(w,json.dumps(FEEDBACK).encode()+b"\n")
            yield next(reader)
        finally:
            os.close(w)
            os.close(r)
    observe=run.progress
    def progress(turn,line,start):
        observe(turn,line,start)
        if json.loads(line)["type"]=="turn.completed":
            assert turn.completed and turn.thread and turn.expected==(ids[0] if ids else None)
            ids.append(turn.thread)
    def confirm(initial,reason,report):
        assert report["command_exits"]==[0]
        files={"solution.py":SOLUTION}
        if initial:
            assert reason=="source_rejected" and report["status"]=="partial_unverified"
            assert report["source_reasons"]=={"test_solution.py":"opaque_sequence"}
            assert report["pending"]==0 and report["resume_available"]
            assert "untrusted_reply" not in report and "x"*48 not in json.dumps(report)
        else:
            assert reason is None and len(ids)==2 and ids[0]==ids[1]
            files["test_solution.py"]=FIXED
        assert report["untrusted_sources"]==files
        snap,=run.folder.glob("native-state-*/latest.json")
        assert json.loads(snap.read_bytes())["files"]==files
        print("PASS snapshot",len(files),"files",flush=True)
        seen.append(reason)
        return False
    with patch.object(run,"Local",Peer),patch.object(run,"prompts",inputs), \
         patch.object(run,"progress",progress),patch.object(run,"offline_report",confirm):
        run.exercise(image)
    assert seen==["source_rejected",None]
    print("PASS exact-ID test rewrite and actual rerun",flush=True)


class Policy(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        for ctx in [patch.dict(os.environ,{"PIRTEN_API_KEY":"synthetic-marker"}),patch("builtins.print")]:
            ctx.start()
            self.addCleanup(ctx.stop)
        self.store=Store(temp.name,"spec",run.check_outputs)
        self.files={"solution.py":SOLUTION}
        self.store.save(self.files)
        self.turn=Turn(None)
        self.turn.thread=str(uuid.uuid4())
        self.turn.started=self.turn.completed=True
        self.turn.done=1
        self.turn.lines=6
        self.turn.commands={"first":0}
        self.turn.final="Finished."
        self.turn.cli_status="ok"
        self.turn.revisable_test=True
        self.report={"untrusted_sources":self.files,
                     "source_reasons":{"test_solution.py":"opaque_sequence"}}
        self.end=time.monotonic()+600

    def allowed(self):
        return run.allow_revision(self.turn,self.report,self.store,self.end)

    def classify(self,value):
        data=dict(files={**self.files,"test_solution.py":value},rejected={})
        files,issues=run.filter_sources(data)
        self.assertEqual(files,self.files)
        return issues.revisable

    def test_format_remains_rejected(self):
        with self.assertRaisesRegex(TextRejected,"opaque_sequence"):
            safe_source(BOUNDARY)
        self.assertTrue(self.classify(BOUNDARY))
        self.assertTrue(self.classify(""))
        self.assertTrue(self.allowed())

    def test_no_guessing(self):
        for value in ("x"*64,"def test_"+"word_"*12+"(): pass",
                      BOUNDARY.replace("64","63"),BOUNDARY.replace("x","y"),
                      BOUNDARY+"# https://invalid",BOUNDARY+"# "+"a"*48,
                      BOUNDARY+"# sk-"+"b"*30,BOUNDARY+'API_KEY="fixture"',
                      BOUNDARY+"# AIza"+"z"*35,BOUNDARY+"# PIRTEN_API_KEY"):
            self.assertFalse(self.classify(value))

    def test_exact_marker(self):
        with self.assertRaisesRegex(Stop,"credential_output"):
            self.classify(BOUNDARY+"# synthetic-marker")
        with self.assertRaisesRegex(Stop,"credential_output"):
            run.progress(self.turn,b"synthetic-marker",time.monotonic())

    def test_bad_turn(self):
        for k,v in (("completed",False),("thread",None),("expected",str(uuid.uuid4())),
                    ("done",0),("no_exit",{"last"}),("issue","event_unknown"),
                    ("warning",True),("failed",True),("cli_status","nonzero"),
                    ("final","x"*64),("revision_safe",False),("revisable_test",False)):
            with self.subTest(k=k),patch.object(self.turn,k,v):
                self.assertFalse(self.allowed())

    def test_stale_or_quarantined_snapshot(self):
        self.store.save({"solution.py":"other=0"})
        self.assertFalse(self.allowed())
        self.store.quarantine()
        self.assertFalse(self.allowed())

    def test_queued_feedback(self):
        r,w=os.pipe()
        try:
            os.write(w,(json.dumps(TASK)+"\n"+json.dumps(FEEDBACK)+"\n").encode())
            with self.assertRaisesRegex(Stop,"input"):
                next(run.read_prompts(r,self.end,single=True))
        finally:
            os.close(r)
            os.close(w)

    def test_only_pinned_notice(self):
        for message in (METADATA_NOTICE,METADATA_NOTICE+"!",None):
            turn=Turn(None)
            turn.thread=self.turn.thread
            event=json.dumps(dict(type="item.completed",item=dict(type="error",message=message)))
            turn.feed(event)
            self.assertTrue(turn.warning)
            self.assertEqual(turn.revision_safe,message==METADATA_NOTICE)
            turn.feed(event)
            self.assertFalse(turn.revision_safe)

    def test_nonformat_reason(self):
        self.report["source_reasons"]={"test_solution.py":"suspected_secret"}
        self.assertFalse(self.allowed())
        self.report["source_reasons"]={"solution.py":"opaque_sequence"}
        self.assertFalse(self.allowed())

    def test_remaining_time(self):
        self.end=time.monotonic()+410
        self.assertFalse(self.allowed())

    def test_visible_history(self):
        self.turn.completed=False
        self.turn.feed(json.dumps(dict(type="item.completed",
            item=dict(type="agent_message",text="x"*64))).encode())
        self.assertFalse(self.turn.revision_safe)


if __name__=="__main__":
    assert __debug__
    if sys.argv[1:]==["--integration"]:
        harness.main(scenario)
    else:
        unittest.main()
