"""Independent offline acceptance for deterministic Scope B/C."""
import hashlib
import json
from dataclasses import replace
import unittest
from unittest.mock import patch
from pathlib import Path
from solution import (ClientType, CodexWorkerConfig, GeminiWorkerConfig,
                      OwnerApproval, OwnerApprovals, WorkerKind)
from launch_plan import SessionBinding, create_task
from coordinator import *

G = WorkerKind.GEMINI
C = WorkerKind.CODEX
GID = "12345678-1234-4234-8234-123456789abc"
CID = "0199a213-81c0-7800-8aa1-bbab2a035a53"
OTHER = "22345678-1234-4234-8234-123456789abc"
SYNTHETIC_CASES = (
    ("zero-width", [7, 8], 0, []),
    ("duplicates", [1, 2, 2], 2, [2, 2]),
    ("empty", [], 2, []),
    ("oversize", [9], 5, [9]),
)


def context(task_id="task-a", base="/temporary/approved-bc"):
    g = GeminiWorkerConfig("gemini-fixture", "gemini.example.invalid",
                           ClientType.GEMINI_CLI, "g-project", "GEMINI_API_KEY", "v1")
    c = CodexWorkerConfig("codex-fixture", "codex.example.invalid",
                          ClientType.CODEX_CLI, "c-project", "CODEX_API_KEY", "v1")
    def approval(w):
        return OwnerApproval(w.worker_kind, w.model_id, w.hostname, w.client_type,
                             w.project_id, w.credential_variable, w.api_version, w.protocol)
    return create_task(task_id, g, c, OwnerApprovals(approval(g), approval(c)),
                       base)


def public_task(task_id="task-a"):
    return PublicTask(task_id, "Return the last w values; w is nonnegative. Preserve order.",
                      tuple(Fixture(tid, repr((values, n)), json_digest(expected))
                            for tid, values, n, expected in SYNTHETIC_CASES),
                      (ArtifactPolicy("candidate.py", ArtifactKind.SOURCE, 4096),))


class Fake:
    """Each independent fake has a separate synthetic in-memory workspace.

    No peer references or artifact reads. The trusted oracle reads each fake's
    known synthetic function separately and hashes its independently held text.
    """
    def __init__(self, kind, sid, buggy=False):
        self.kind = kind
        self.sid = sid
        self.buggy = buggy
        self.calls = []
        self.pending = False
        self.raise_error = False
        self.exit_code = 0
        self.marker = True
        self.source = None
        self.fn = None

    def implement(self):
        if self.buggy:
            self.source = b"def last(values,w): return values[-w:]\n"
            self.fn = lambda values, w: values[-w:]
        else:
            self.source = b"def last(values,w): return values[-w:] if w else []\n"
            self.fn = lambda values, w: values[-w:] if w else []

    def artifact(self):
        return Artifact("candidate.py", ArtifactKind.SOURCE, len(self.source),
                        hashlib.sha256(self.source).hexdigest())

    def response(self, request):
        if self.exit_code != 0 or not self.marker:
            payload = None
        elif request.phase is Phase.REVIEW:
            payload = Review(tuple(Finding(t.test_id, t.expected_sha256, t.observed_sha256)
                                   for t in request.peer_summary.tests if t.outcome is Outcome.FAIL))
        else:
            if request.phase is Phase.CORRECTION:
                if request.feedback.finding.test_id != "zero-width":
                    raise AssertionError("unexpected fixture correction")
                self.buggy = False
            self.implement()
            payload = Candidate((self.artifact(),))
        return Envelope(request.public_task.task_id, request.public_task.sha256,
                        self.kind, request.phase, request.sequence, self.sid,
                        self.exit_code, self.marker, payload, request.request_sha256)

    def invoke(self, request):
        self.calls.append(request)
        if self.raise_error:
            raise RuntimeError("SYNTHETIC_SECRET_VALUE")
        return None if self.pending else self.response(request)


def oracle(fake, request):
    """Actually evaluate all local synthetic cases, not a worker PASS marker."""
    tests = []
    for tid, values, width, expected in SYNTHETIC_CASES:
        observed = fake.fn(list(values), width)
        passed = observed == expected
        tests.append(TestEvidence(tid, json_digest(expected), json_digest(observed),
                                  Outcome.PASS if passed else Outcome.FAIL, 0 if passed else 1))
    return VerifiedCandidate(request.public_task.task_id, request.public_task.sha256,
                             fake.kind, fake.sid, request.sequence, (fake.artifact(),), tuple(tests), request.request_sha256)


def wire(e):
    if type(e.payload) is Candidate:
        payload = {"artifacts": [{"name": a.name, "kind": a.kind.value,
                                  "size": a.size, "sha256": a.sha256} for a in e.payload.artifacts]}
    elif type(e.payload) is Review:
        payload = {"findings": [{"test_id": f.test_id, "expected_sha256": f.expected_sha256,
                                  "observed_sha256": f.observed_sha256} for f in e.payload.findings]}
    else:
        payload = None
    return dict(task_id=e.task_id, task_sha256=e.task_sha256, agent_id=e.agent_id.value,
                phase=e.phase.value, sequence=e.sequence, session_id=e.session_id,
                exit_code=e.exit_code, completed=e.completed, payload=payload, request_sha256=e.request_sha256)


def encode(e):
    return json.dumps(wire(e), separators=(",", ":")).encode("utf-8")


class BCAcceptance(unittest.TestCase):
    def setup(self):
        self.ctx = context()
        self.task = public_task()
        self.g = Fake(G, GID, buggy=True)
        self.c = Fake(C, CID)
        self.engine = Coordinator(self.ctx, self.task, self.g, self.c)

    def verified_pair(self):
        self.setup()
        a = self.engine.begin_initial(G, now_ms=0, timeout_ms=100)
        b = self.engine.begin_initial(C, now_ms=0, timeout_ms=100)
        av, bv = oracle(self.g, a), oracle(self.c, b)
        self.engine.verify_candidate(av)
        self.engine.verify_candidate(bv)
        return av, bv

    def test_actual_disagreement_cross_review_and_owner_correction(self):
        self.setup()
        e = self.engine
        a = e.begin_initial(G, now_ms=0, timeout_ms=100)
        with self.assertRaises(ProtocolError):
            e.begin_review(G, now_ms=0, timeout_ms=100)
        b = e.begin_initial(C, now_ms=0, timeout_ms=100)
        self.assertEqual(a.public_task.sha256, b.public_task.sha256)
        self.assertIsNone(a.peer_summary)
        self.assertIsNone(b.peer_summary)
        self.assertIsNone(a.feedback)
        self.assertIsNone(b.feedback)
        for own, peer in ((a, b), (b, a)):
            self.assertFalse(hasattr(own.plan, "context"))
            self.assertNotIn(peer.plan.cwd, repr(own))
            self.assertNotIn(peer.plan.state_dir, repr(own))
            self.assertEqual(own.plan.operation, "start")
            self.assertIsNone(own.plan.session_id)
            self.assertIsInstance(own.plan.argv, list)
            self.assertNotIn(own.plan.credential_slot, own.plan.public_env)
            argv = own.plan.argv
            argv.append("invented")
            self.assertNotIn("invented", own.plan.argv)
            env = own.plan.public_env
            env["INVENTED"] = "value"
            self.assertNotIn("INVENTED", own.plan.public_env)
        av, bv = oracle(self.g, a), oracle(self.c, b)
        self.assertEqual([t.test_id for t in av.tests if t.outcome is Outcome.FAIL], ["zero-width"])
        self.assertTrue(all(t.outcome is Outcome.PASS for t in bv.tests))
        e.verify_candidate(av)
        e.verify_candidate(bv)
        with self.assertRaises(ProtocolError):
            e.choose(G)
        r = e.begin_review(C, now_ms=1, timeout_ms=100)
        self.assertEqual(r.plan.session_id, CID)
        self.assertIn(CID, r.plan.argv)
        self.assertNotIn(GID, repr(r))
        self.assertEqual(r.peer_summary.artifacts, av.artifacts)
        self.assertEqual(r.peer_summary.tests, av.tests)
        self.assertFalse(hasattr(r.peer_summary, "session_id"))
        self.assertEqual(e.review_report(C).peer_id, G)
        self.assertEqual(e.review_report(C).peer_sequence, a.sequence)
        self.assertEqual([f.test_id for f in e.review_report(C).findings], ["zero-width"])
        self.assertEqual(e.verified_summary(G).tests, av.tests)
        r2 = e.begin_review(G, now_ms=2, timeout_ms=100)
        self.assertEqual(r2.plan.session_id, GID)
        with self.assertRaises(ProtocolError):
            e.begin_review(G, now_ms=2, timeout_ms=100)
        with self.assertRaises(ProtocolError):
            e.begin_correction(G, "duplicates", now_ms=2, timeout_ms=100)
        fix = e.begin_correction(G, "zero-width", now_ms=3, timeout_ms=100)
        self.assertEqual(fix.plan.operation, "resume")
        self.assertEqual(fix.plan.session_id, GID)
        self.assertIn(GID, fix.plan.argv)
        self.assertNotIn(CID, repr(fix))
        self.assertEqual(fix.feedback.finding.test_id, "zero-width")
        self.assertEqual(fix.feedback.source_sequence, a.sequence)
        with self.assertRaises(ProtocolError):
            e.choose(G)
        repaired = oracle(self.g, fix)
        self.assertTrue(all(t.outcome is Outcome.PASS for t in repaired.tests))
        e.verify_candidate(repaired)
        self.assertEqual(e.choose(G), repaired)
        self.assertEqual(e.winner, G)
        self.assertEqual([x.plan.operation for x in self.g.calls], ["start", "resume", "resume"])
        self.assertEqual([x.plan.operation for x in self.c.calls], ["start", "resume"])
        self.assertEqual(len(e.history), 5)
        self.assertTrue(all(x.state is AttemptState.COMPLETE for x in e.history))

    def test_duplicate_stale_wrong_task_role_phase_sequence_reject_without_mutation(self):
        self.setup()
        e = self.engine
        self.g.pending = self.c.pending = True
        a = e.begin_initial(G, now_ms=0, timeout_ms=100)
        b = e.begin_initial(C, now_ms=0, timeout_ms=100)
        valid = self.g.response(a)
        snapshot, history = e.snapshot(G), e.history
        bad = (
            replace(valid, task_id="other-task"),
            replace(valid, task_sha256="f"*64),
            replace(valid, request_sha256="e"*64),
            replace(valid, sequence=2),
            replace(valid, phase=Phase.REVIEW, payload=Review(())),
            replace(valid, session_id="x"*36),
        )
        for response in bad:
            with self.subTest(response=response.phase), self.assertRaises(ProtocolError):
                e.submit(response, 1)
            self.assertEqual(e.snapshot(G), snapshot)
            self.assertEqual(e.history, history)
        with self.assertRaises(ProtocolError):
            e.submit(valid, 1, expected=C)
        self.assertEqual(e.snapshot(G), snapshot)
        e.submit(encode(valid), 1)
        for duplicate in (valid, replace(valid, payload=Candidate((replace(valid.payload.artifacts[0], size=1),)))):
            before = e.snapshot(G)
            with self.assertRaises(ProtocolError):
                e.submit(duplicate, 1)
            self.assertEqual(e.snapshot(G), before)
        wrong_peer = replace(self.c.response(b), session_id=GID)
        snap_c = e.snapshot(C)
        with self.assertRaises(ProtocolError):
            e.submit(wrong_peer, 1)
        self.assertEqual(e.snapshot(C), snap_c)
        e.submit(self.c.response(b), 1)
        self.assertEqual(len(e.history), 2)

    def test_same_task_id_different_context_request_is_rejected(self):
        self.setup()
        self.g.pending = True
        req = self.engine.begin_initial(G, now_ms=0, timeout_ms=100)
        other_g, other_c = Fake(G,GID,buggy=True), Fake(C,CID)
        other_g.pending = True
        other = Coordinator(context(base="/temporary/other"), self.task, other_g, other_c)
        other_req = other.begin_initial(G, now_ms=0, timeout_ms=100)
        self.assertNotEqual(req.request_sha256, other_req.request_sha256)
        before = self.engine.snapshot(G)
        with self.assertRaises(ProtocolError):
            self.engine.submit(other_g.response(other_req), 1)
        self.assertEqual(self.engine.snapshot(G), before)
        self.engine.submit(self.g.response(req), 1)

    def test_resume_wrong_session_and_new_finding_rejected(self):
        self.verified_pair()
        e = self.engine
        self.c.pending = True
        r = e.begin_review(C, now_ms=1, timeout_ms=100)
        valid = self.c.response(r)
        before = e.snapshot(C)
        for wrong in (replace(valid, session_id=OTHER),
                      replace(valid, session_id=GID),
                      replace(valid, payload=Review((Finding("duplicates", "1"*64, "2"*64),)))):
            with self.assertRaises(ProtocolError):
                e.submit(wrong, 2)
            self.assertEqual(e.snapshot(C), before)
        e.submit(valid, 2)
        self.assertEqual(e.snapshot(C).session_id, CID)

    def test_strict_json_unknown_fields_duplicate_keys_and_bounds(self):
        self.setup()
        self.g.pending = True
        a = self.engine.begin_initial(G, now_ms=0, timeout_ms=100)
        valid = self.g.response(a)
        raw = encode(valid)
        for length in (MAX_WIRE-1, MAX_WIRE):
            self.assertEqual(parse_envelope(raw+b" "*(length-len(raw))), valid)
        malformed = [
            raw+b" "*(MAX_WIRE+1-len(raw)),
            b'{"task_id":"a","task_id":"b"}',
            b'{"bad":'+b'['*5000+b'0'+b']'*5000+b'}',
            b"\xff",
            b'{"a":'+b"9"*5000+b'}',
            json.dumps(dict(wire(valid), sequence=True)).encode(),
            json.dumps(dict(wire(valid), completed=1)).encode(),
            json.dumps(dict(wire(valid), extra="secret")).encode(),
            json.dumps(dict(wire(valid), agent_id="https://bad.invalid")).encode(),
            json.dumps(dict(wire(valid), session_id="a"*35+"\u0000")).encode(),
            json.dumps(dict(wire(valid), payload={"artifacts":[
                dict(wire(valid)["payload"]["artifacts"][0], name="../peer")]})).encode(),
            json.dumps(dict(wire(valid), payload={"artifacts":[
                dict(wire(valid)["payload"]["artifacts"][0], kind="source", size=True)]})).encode(),
            json.dumps(dict(wire(valid), payload={"artifacts":[
                dict(wire(valid)["payload"]["artifacts"][0], api_key="SYNTHETIC_SECRET_VALUE")]})).encode(),
        ]
        before = self.engine.snapshot(G)
        for value in malformed:
            with self.subTest(length=len(value)), self.assertRaises(ProtocolError) as cm:
                self.engine.submit(value, 1)
            self.assertNotIn("SYNTHETIC_SECRET_VALUE", str(cm.exception))
            self.assertEqual(self.engine.snapshot(G), before)
        self.engine.submit(raw, 1)

    def test_public_input_utf8_bounds_and_artifact_whitelist(self):
        self.setup()
        t = self.task
        for prose in ("visit https://bad.invalid", "read /private", "key API_KEY=abc",
                      "sk-abcdef1234", "bad\rline", "bad\ud800"):
            with self.subTest(prose=repr(prose)), self.assertRaises(ProtocolError):
                replace(t, specification=prose)
        self.assertTrue(replace(t, specification="中"*8000).sha256)
        with self.assertRaises(ProtocolError):
            replace(t, specification="中"*11000)
        with self.assertRaises(ProtocolError):
            replace(t, fixtures=t.fixtures*5)
        for name in ("../peer.py", "/a.py", "nested/a.py", "a\\b.py", "a.py\n", "https://bad.invalid"):
            with self.subTest(name=name), self.assertRaises(ProtocolError):
                Artifact(name, ArtifactKind.SOURCE, 1, "1"*64)
        self.g.pending = True
        r = self.engine.begin_initial(G, now_ms=0, timeout_ms=100)
        good = self.g.response(r)
        art = good.payload.artifacts[0]
        for bad in (replace(art, name="extra.py"), replace(art, kind=ArtifactKind.SUMMARY),
                    replace(art, size=4097)):
            before = self.engine.snapshot(G)
            with self.assertRaises(ProtocolError):
                self.engine.submit(replace(good, payload=Candidate((bad,))), 1)
            self.assertEqual(self.engine.snapshot(G), before)
        self.engine.submit(good, 1)

    def test_trusted_evidence_not_worker_claim(self):
        self.setup()
        req = self.engine.begin_initial(G, now_ms=0, timeout_ms=100)
        verified = oracle(self.g, req)
        before = self.engine.snapshot(G)
        for wrong in (replace(verified, task_id="other-task"),
                      replace(verified, sequence=2),
                      replace(verified, request_sha256="e"*64),
                      replace(verified, session_id=CID),
                      replace(verified, artifacts=(replace(verified.artifacts[0], sha256="a"*64),)),
                      replace(verified, tests=verified.tests[1:]),
                      replace(verified, tests=(replace(verified.tests[0], expected_sha256="a"*64),)+verified.tests[1:])):
            with self.assertRaises(ProtocolError):
                self.engine.verify_candidate(wrong)
            self.assertEqual(self.engine.snapshot(G), before)
        with self.assertRaises(ProtocolError):
            TestEvidence("fake", "1"*64, "1"*64, Outcome.PASS, 1)
        with self.assertRaises(ProtocolError):
            TestEvidence("fake", "1"*64, "2"*64, Outcome.PASS, 0)
        self.engine.verify_candidate(verified)
        with self.assertRaises(ProtocolError):
            self.engine.verify_candidate(verified)

    def test_cancel_initial_late_result_timeout_and_no_restart(self):
        self.setup()
        e = self.engine
        self.g.pending = self.c.pending = True
        a = e.begin_initial(G, now_ms=0, timeout_ms=100)
        b = e.begin_initial(C, now_ms=0, timeout_ms=10)
        e.cancel(G, 1)
        self.assertEqual(e.expire(9), ())
        self.assertEqual(e.expire(10), (C,))
        self.assertEqual(e.snapshot(G).next_sequence, 2)
        self.assertTrue(e.snapshot(G).blocked)
        self.assertIsNone(e.snapshot(G).session_id)
        for fake, req in ((self.g, a), (self.c, b)):
            with self.assertRaises(ProtocolError):
                e.submit(fake.response(req), 10)
            with self.assertRaises(ProtocolError):
                e.begin_initial(fake.kind, now_ms=10, timeout_ms=100)
        self.assertEqual(len(self.g.calls), 1)
        self.assertEqual(len(self.c.calls), 1)
        self.assertEqual([r.state for r in e.history], [AttemptState.CANCELLED, AttemptState.TIMEOUT])

    def test_known_session_recovery_explicit_recheck_no_silent_replay(self):
        av, bv = self.verified_pair()
        e = self.engine
        self.g.pending = True
        canceled = e.begin_correction(G, "zero-width", now_ms=1, timeout_ms=100)
        e.cancel(G, 2)
        calls = len(self.g.calls)
        before = e.snapshot(G)
        for binding in (SessionBinding(self.ctx, C, CID), SessionBinding(self.ctx,G,OTHER),
                        SessionBinding(context("other-task"), G, GID)):
            with self.assertRaises(ProtocolError):
                e.confirm_recovery(G, binding, confirmed_stopped=True, independently_rechecked=av)
        # Independently rerun the fake oracle on its untouched prior workspace.
        recheck = oracle(self.g, self.g.calls[0])
        self.assertEqual(recheck, av)
        same = SessionBinding(self.ctx, G, GID)
        with self.assertRaises(ProtocolError):
            e.confirm_recovery(G, same, confirmed_stopped=False, independently_rechecked=recheck)
        with self.assertRaises(ProtocolError):
            e.confirm_recovery(G, same, confirmed_stopped=True, independently_rechecked=bv)
        self.assertEqual(e.snapshot(G), before)
        e.confirm_recovery(G, same, confirmed_stopped=True, independently_rechecked=recheck)
        self.assertEqual(len(self.g.calls), calls)
        self.g.pending = False
        corrected = e.begin_correction(G, "zero-width", now_ms=3, timeout_ms=100)
        self.assertGreater(corrected.sequence, canceled.sequence)
        self.assertEqual(corrected.plan.session_id, GID)
        # Late old result constructed without invoking a worker again.
        late = Envelope(self.task.task_id, self.task.sha256, G, Phase.CORRECTION,
                        canceled.sequence, GID, 0, True, Candidate((self.g.artifact(),)), canceled.request_sha256)
        with self.assertRaises(ProtocolError):
            e.submit(late, 4)
        e.verify_candidate(oracle(self.g, corrected))
        e.choose(G)

    def test_adapter_error_failed_completion_and_malformed_response_no_replay(self):
        for mode in ("exception", "nonzero", "incomplete", "bad"):
            self.setup()
            if mode == "exception":
                self.g.raise_error = True
            elif mode == "nonzero":
                self.g.exit_code = 7
            elif mode == "incomplete":
                self.g.marker = False
            else:
                self.g.invoke = lambda req: b'{"secret":"SYNTHETIC_SECRET_VALUE"}'
            with self.subTest(mode=mode), self.assertRaises(ProtocolError) as cm:
                self.engine.begin_initial(G, now_ms=0, timeout_ms=100)
            self.assertNotIn("SYNTHETIC_SECRET_VALUE", str(cm.exception))
            self.assertTrue(self.engine.snapshot(G).blocked)
            self.assertIsNone(self.engine.snapshot(G).last_candidate_sequence)
            with self.assertRaises(ProtocolError):
                self.engine.begin_initial(G, now_ms=1, timeout_ms=100)
            self.assertEqual(len(self.engine.history), 1)

    def test_deadline_on_late_submit_and_monotonic_clock(self):
        self.setup()
        self.g.pending = True
        req = self.engine.begin_initial(G, now_ms=100, timeout_ms=5)
        with self.assertRaises(ProtocolError):
            self.engine.expire(99)
        with self.assertRaises(ProtocolError):
            self.engine.submit(self.g.response(req), 105)
        self.assertEqual(self.engine.history[-1].state, AttemptState.TIMEOUT)
        self.assertTrue(self.engine.snapshot(G).blocked)

    def test_pure_no_runtime_io(self):
        self.setup()
        with patch("subprocess.Popen", side_effect=AssertionError("unexpected process")), \
             patch("socket.socket", side_effect=AssertionError("unexpected network")), \
             patch("pathlib.Path.open", side_effect=AssertionError("unexpected file read")), \
             patch("pathlib.Path.mkdir", side_effect=AssertionError("unexpected file creation")), \
             patch("pathlib.Path.resolve", side_effect=AssertionError("unexpected fs resolution")), \
             patch("os.getenv", side_effect=AssertionError("unexpected credential access")):
            a = self.engine.begin_initial(G, now_ms=0, timeout_ms=100)
            b = self.engine.begin_initial(C, now_ms=0, timeout_ms=100)
            self.engine.verify_candidate(oracle(self.g, a))
            self.engine.verify_candidate(oracle(self.c, b))
            self.engine.choose(C)


if __name__ == "__main__":
    unittest.main()
