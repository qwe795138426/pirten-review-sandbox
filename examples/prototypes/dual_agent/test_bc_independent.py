"""Additional independent B/C regression checks, no real runtime."""
from dataclasses import replace
import unittest
from solution import OwnerApproval, OwnerApprovals
from launch_plan import create_task, SessionBinding
from coordinator import *
from test_bc import G,C,GID,CID,Fake,oracle,context,public_task

class AlwaysEqual:
    def __eq__(self, other):
        return True
    def __ne__(self, other):
        return False

class IndependentBC(unittest.TestCase):
    def pair(self):
        ctx=context()
        task=public_task()
        g,c=Fake(G,GID,buggy=True),Fake(C,CID)
        e=Coordinator(ctx,task,g,c)
        a=e.begin_initial(G,now_ms=0,timeout_ms=100)
        b=e.begin_initial(C,now_ms=0,timeout_ms=100)
        return ctx,task,g,c,e,a,b

    def test_evidence_requires_a_canonical_typed_session_id(self):
        _,_,g,_,e,a,_=self.pair()
        real=oracle(g,a)
        for bad in (AlwaysEqual(), 5, None, "latest", GID.upper(), GID+" "):
            with self.subTest(bad_type=type(bad).__name__), self.assertRaises(ProtocolError):
                replace(real,session_id=bad)
        self.assertIsNone(e.verified_summary(G))
        e.verify_candidate(real)
        self.assertEqual(e.verified_summary(G).tests,real.tests)

    def test_bad_evidence_cannot_spoof_the_session_binding(self):
        _,_,g,_,e,a,_=self.pair()
        real=oracle(g,a)
        with self.assertRaises(ProtocolError):
            e.verify_candidate(replace(real,session_id=AlwaysEqual()))
        self.assertIsNone(e.verified_summary(G))
        e.verify_candidate(real)

    def test_no_final_winner_until_both_lanes_are_settled(self):
        for mode in ("cancel","timeout","adapter-error"):
            with self.subTest(mode=mode):
                ctx,_,g,c,e,a,b=self.pair()
                av,bv=oracle(g,a),oracle(c,b)
                e.verify_candidate(av); e.verify_candidate(bv)
                if mode=="adapter-error":
                    g.raise_error=True
                    with self.assertRaises(ProtocolError):
                        e.begin_review(G,now_ms=1,timeout_ms=10)
                else:
                    g.pending=True
                    e.begin_review(G,now_ms=1,timeout_ms=10)
                    if mode=="cancel":
                        e.cancel(G,2)
                    else:
                        self.assertEqual(e.expire(11),(G,))
                self.assertTrue(e.snapshot(G).blocked)
                with self.assertRaises(ProtocolError):
                    e.choose(C)
                self.assertIsNone(e.winner)
                # A valid independent passing candidate stays available; only
                # task finalization is blocked until explicit recovery.
                self.assertEqual(e.verified_summary(C).tests,bv.tests)
                g.raise_error=False
                e.confirm_recovery(G,SessionBinding(ctx,G,GID),
                                   confirmed_stopped=True,independently_rechecked=av)
                self.assertEqual(e.choose(C),bv)

    def test_public_input_rejects_windows_absolute_paths(self):
        task=public_task()
        for prose in ("Read C:/private/example.txt",r"Read \\server\private\example.txt",
                      r"Read C:\private\example.txt","Read /private/example.txt"):
            with self.subTest(prose=prose), self.assertRaises(ProtocolError):
                replace(task,specification=prose)

    def test_same_task_id_peer_config_change_rejects_old_result_and_evidence(self):
        old=context()
        other_c=replace(old.codex,model_id="codex-changed")
        c_approval=OwnerApproval(other_c.worker_kind,other_c.model_id,other_c.hostname,
                               other_c.client_type,other_c.project_id,
                               other_c.credential_variable,other_c.api_version,other_c.protocol)
        other=create_task(old.task_id,old.gemini,other_c,
                          OwnerApprovals(old.approvals.gemini,c_approval),old.trusted_base)
        task=public_task()
        g1,c1=Fake(G,GID,buggy=True),Fake(C,CID)
        g2,c2=Fake(G,GID,buggy=True),Fake(C,CID)
        first=Coordinator(old,task,g1,c1)
        second=Coordinator(other,task,g2,c2)
        g2.pending=True
        a=first.begin_initial(G,now_ms=0,timeout_ms=100)
        b=second.begin_initial(G,now_ms=0,timeout_ms=100)
        self.assertNotEqual(a.request_sha256,b.request_sha256)
        before=second.snapshot(G)
        with self.assertRaises(ProtocolError):
            second.submit(g1.response(a),1)
        self.assertEqual(second.snapshot(G),before)
        second.submit(g2.response(b),1)
        with self.assertRaises(ProtocolError):
            second.verify_candidate(oracle(g1,a))
        second.verify_candidate(oracle(g2,b))
