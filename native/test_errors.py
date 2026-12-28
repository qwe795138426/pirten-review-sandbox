"""Pinned CLI error handling using synthetic TLS replies and no live network."""
from pathlib import Path
import json
import os
import sys
import unittest
from unittest.mock import patch

here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parent)]
import run
import test_recovery as harness
from stub import Local

from profile import Turn, Stop
from diagnostics import classify

CASES={401:(401,"authentication"),403:(403,"access_denied"),
       429:(429,"rate_or_quota"),500:(None,"capacity_hint"),
       503:(503,"server_http"),"suspended":(403,"access_denied"),
       "sse":(None,"stream_failure"),"truncated":(None,"stream_incomplete"),
       "bad":(None,"stream_incomplete"),"disconnect":(None,"connection_error")}


class ErrorPeer(Local):
    def step(self,request,index):
        assert index==1 and not self.issued
        if self.case=="disconnect":
            return None
        return dict(type="message")

    def reply(self,tls,index,headers,payload):
        case=self.case
        code=case if type(case) is int else (403 if case=="suspended" else 200)
        reason={401:"Unauthorized",403:"Forbidden",429:"Too Many Requests",
                500:"Internal Server Error",503:"Service Unavailable",200:"OK"}[code]
        error=dict(type="invalid_request_error",code="synthetic",message="synthetic-private-phrase")
        if case=="suspended":
            error.update(code="account_suspended",message="Account suspended synthetic-private-phrase")
        if code!=200:
            content="application/json"
            data=json.dumps(dict(error=error)).encode()
        else:
            content="text/event-stream"
            if case=="bad":
                data=b"event: response.created\ndata: {invalid\n\n"
            else:
                event=dict(type="response.created",response=dict(id="resp_1",object="response",output=[]))
                if case=="sse":
                    event["type"]="response.failed"
                    event["response"].update(status="failed",error=error)
                data=("event: "+event["type"]+"\ndata: "+json.dumps(event)+"\n\n").encode()
        tls.sendall((f"HTTP/1.1 {code} {reason}\r\nContent-Type: {content}\r\n"
                     f"Connection: close\r\nContent-Length: {len(data)}\r\n\r\n").encode()+data)

    def verify(self):
        for t in self.threads:
            t.join(5)
            assert not t.is_alive()
        assert not self.failed.is_set() and self.count==1 and not self.issued


def scenario(image):
    for case,(status,category) in CASES.items():
        ErrorPeer.case=case
        reports=[]
        rows=[]
        def receive(initial,reason,result):
            assert initial and reason=="cli_exit" and not result["resume_available"]
            assert not result["command_exits"] and not result["untrusted_sources"]
            assert "untrusted_reply" not in result and "synthetic-private-phrase" not in json.dumps(result)
            reports.append(True)
            return False
        def emit(*args,**kwargs):
            assert "synthetic-private-phrase" not in str(args)
            if args[0]=="transport":
                rows.append(json.loads(args[1]))
        with patch.object(run,"Local",ErrorPeer),patch.object(run,"prompts",lambda end:iter([
             "Run a synthetic local test."])),patch.object(run,"offline_report",receive), \
             patch.object(run,"print",emit,create=True):
            try:
                run.exercise(image)
            except run.Stop as error:
                assert error.code=="session_ended" and reports==[True],error.code
            else:
                raise AssertionError("unexpected success")
        (run.folder/"only").rmdir()
        row,=rows
        detail=row["exit_detail"]
        print("fixture",case,detail,row["elapsed_ms"],flush=True)
        assert row["connect_accepted"]==row["sni_validated"]==row["proxy_accepted"]==1
        assert not row["failure"] and row["cli_status"]=="nonzero"
        assert not row["turn_completed"] and not row["command_starts"]
        assert detail==dict(http_status=status,category=category,pause_hint=case=="suspended",
                            phase="before_tool",action="stop_no_replay")
    print("PASS",len(CASES),"local CLI failure cases")


class Diagnostics(unittest.TestCase):
    def setUp(self):
        self.turn=Turn(None)
        self.turn.thread="fixture"
        self.turn.started=True

    def error(self,msg):
        self.turn.feed(json.dumps(dict(type="error",message=msg)))
        self.turn.feed(json.dumps(dict(type="turn.failed",error=dict(message=msg))))
        return self.turn.evidence.summary(self.turn)

    def test_prefix_only(self):
        for text in ("401","Unexpected status 40377","unexpected status 401a",
                     "raw unexpected status 403 Forbidden","status: 429","unexpected status 499",
                     "stream disconnected before completion: unexpected status 401 Unauthorized"):
            self.assertIsNone(classify(text)[0])
        self.assertEqual(classify("unexpected status 403 Forbidden: unexpected status 500")[0],403)

    def test_status_and_hint_independent(self):
        for msg in ("Account suspended","account_is_disabled","service has been paused",
                    "access temporarily disabled","api-key-deactivated","账号已暂停","服务被停用"):
            self.assertEqual(classify("unexpected status 403 Forbidden: "+msg),(403,"access_denied",True))
        self.assertEqual(classify("account suspended"),(None,"unknown",True))
        self.assertEqual(classify("unexpected status 503 Service Unavailable"),(503,"server_http",False))

    def test_no_raw_or_conflicting(self):
        first=self.error("unexpected status 401 Unauthorized: hidden contents")
        self.assertNotIn("hidden",str(first))
        other=self.error("unexpected status 429 Too Many Requests: account suspended")
        self.assertEqual(other,dict(http_status=None,category="conflicting",pause_hint=True,
                                    phase="before_tool",action="stop_no_replay"))
        self.assertNotIn("hidden",str(vars(self.turn.evidence)))

    def test_not_from_tools_or_assistant(self):
        for typ in ("agent_message","reasoning","error"):
            text="unexpected status 403 Forbidden: Account suspended"
            self.turn.feed(json.dumps(dict(type="item.completed",item=dict(type=typ,message=text,text=text))))
        self.assertEqual(self.turn.evidence.summary(self.turn),dict(http_status=None,
            category="unknown",pause_hint=False,phase="after_message",action="stop_no_replay"))

    def test_no_raw_marker(self):
        with patch.dict(os.environ,{"PIRTEN_API_KEY":'fake-"slot'}),patch("builtins.print") as out:
            for evt in [dict(type="error",message='fake-"slot'),
                        dict(type="turn.failed",error=dict(message='fake-"slot'))]:
                with self.assertRaisesRegex(Stop,"credential_output"):
                    run.progress(self.turn,json.dumps(evt).encode(),0)
            out.assert_not_called()

    def test_invalid_and_unknown(self):
        for msg in ("inconclusive",None,42,[],{}):
            self.assertEqual(classify(msg),(None,"unknown",False))
        self.turn.observe(b"{")
        self.assertEqual(self.error("unexpected status 401 Unauthorized")["category"],"event_protocol")

    def test_phases(self):
        self.turn.started=False
        self.assertEqual(self.error("")["phase"],"before_turn")
        self.turn.started=True
        self.turn.commands["id"]=None
        self.assertEqual(self.error("")["phase"],"tool_pending")
        self.turn.done=1
        self.assertEqual(self.error("")["phase"],"after_tool")
        self.turn.completed=True
        self.assertEqual(self.turn.evidence.summary(self.turn)["phase"],"after_turn")


if __name__=="__main__":
    if sys.argv[1:]==["--integration"]:
        harness.main(scenario)
    else:
        unittest.main()
