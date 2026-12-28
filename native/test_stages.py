"""Local CLI integration only. Each follow-up depends on prior validated evidence."""
import json
from pathlib import Path
import shlex
import sys
import time
from unittest.mock import patch

here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parent)]
import run
import test_recovery as fixtures

INITIAL="Implement a Gemini fixture host check with case-insensitive DNS comparison."
FEEDBACK="The owner requires exact spelling. Reproduce the uppercase acceptance and fix it."
NEXT="Use that checked host in a new shell-free Gemini argument builder. Test both paths."
BASE="""def approved(host):
    return host.lower() == 'gemini.example.invalid'
"""
TEST="""from solution import approved
assert approved('gemini.example.invalid')
assert not approved('other.example.invalid')
"""
EXACT=BASE.replace("host.lower()", "host")
REGRESSION=TEST+"assert not approved('GEMINI.example.invalid')\n"
BUILDER="""
def build(host):
    if not approved(host):
        raise ValueError('unapproved')
    return ['gemini', '--output-format', 'stream-json']
"""
TEST_BUILDER="""
from solution import build
assert build('gemini.example.invalid') == ['gemini', '--output-format', 'stream-json']
try:
    build('GEMINI.example.invalid')
except ValueError:
    pass
else:
    raise AssertionError('host check missing')
"""
EXPECTED=[(BASE,TEST),(EXACT,REGRESSION),(EXACT+BUILDER,REGRESSION+TEST_BUILDER)]


def edit(name,body,append=False):
    return "printf %s "+shlex.quote(body)+(" >> " if append else " > ")+name+" && "


class Stages(fixtures.Recovery):
    def step(self,request,index):
        history=json.dumps(request["input"])
        for question,start in [(INITIAL,1),(FEEDBACK,3),(NEXT,6)]:
            assert history.count(question)==int(index>=start)
        if index in (1,3,6):
            time.sleep(11)  # Let transient CLI startup threads retire.
        else:
            prior=next(v["output"] for v in request["input"] if
                       v.get("type")=="function_call_output" and v.get("call_id")==f"call_{index-1}")
            if index==4:
                assert "code 1" in prior and "AssertionError" in prior
            else:
                assert "code 0" in prior
                return dict(type="message",id=f"msg_{index}",role="assistant",status="completed",
                            content=[dict(type="output_text",text="Local tests passed.",annotations=[])])
        action={
            1:edit("solution.py",BASE)+edit("test_solution.py",TEST),
            3:edit("test_solution.py",REGRESSION),
            4:edit("solution.py",EXACT),
            6:edit("solution.py",BUILDER,True)+edit("test_solution.py",TEST_BUILDER,True),
        }[index]
        return dict(type="function_call",name="exec_command",id=f"fc_{index}",
                    call_id=f"call_{index}",status="completed",
                    arguments=json.dumps(dict(cmd=action+"python3 -B test_solution.py",yield_time_ms=5000)))

    def verify(self):
        for thread in self.threads:
            thread.join(6)
            assert not thread.is_alive()
        self.verify_outputs()
        assert not self.failed.is_set() and self.count==self.completed==7


def scenario(image):
    completed=[]
    identities=[]
    original=run.progress
    def observe(turn,line,start):
        original(turn,line,start)
        if json.loads(line)["type"]=="turn.completed":
            assert turn.completed and turn.thread and turn.expected==(identities[0] if identities else None)
            identities.append(turn.thread)
    def prompts(end):
        yield INITIAL
        assert completed==[[0]]
        yield FEEDBACK
        assert completed==[[0],[1,0]]
        yield NEXT
    def verify(initial,reason,report):
        n=len(completed)
        if reason:
            print("stage failed",n+1,reason,flush=True)
            raise run.Stop("session_ended")
        assert initial==(n==0)
        assert len(identities)==n+1 and len(set(identities))==1
        assert report["command_exits"]==[[0],[1,0],[0]][n]
        files=dict(zip(("solution.py","test_solution.py"),EXPECTED[n]))
        assert report["untrusted_sources"]==files
        path,=run.folder.glob("native-state-*/latest.json")
        saved=json.loads(path.read_text())
        assert saved["files"]==files and saved["status"]=="partial_unverified"
        completed.append(report["command_exits"])
        print("PASS stage",n+1,"exits",completed[-1],"snapshot matches",flush=True)
        return False
    with patch.object(run,"Local",Stages),patch.object(run,"prompts",prompts), \
         patch.object(run,"progress",observe),patch.object(run,"offline_report",verify):
        run.exercise(image)
    assert len(completed)==3
    print("PASS exact-ID follow-ups, correction, next task and normal exit",flush=True)


if __name__=="__main__":
    assert __debug__ and len(sys.argv)==1
    fixtures.main(scenario)
