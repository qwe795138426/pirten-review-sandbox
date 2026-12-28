"""Deterministic fixtures and invariant tests for solution.py."""
from collections import Counter
import copy
import json
from pathlib import Path
import random
import subprocess
import sys
import unittest

from solution import InputError, Scheduler, simulate, validate


def policy(window=10, slots=1, quota=20, pear=None):
    return {"window": window, "lanes": {
        "orchard": {"slots": slots, "quota": quota,
                    "routes": {"pear": pear, "plum": None}},
        "harbor": {"slots": 1, "quota": 20, "routes": {"pear": None}},
    }, "events": []}


def add(at, job_id, tenant, lane="orchard", route="pear", deadline=50, attempts=2):
    return {"at": at, "op": "add", "id": job_id, "tenant": tenant,
            "lane": lane, "route": route, "deadline": deadline,
            "max_attempts": attempts}


def finish(at, job_id, attempt=1, outcome="ok", **extra):
    return {"at": at, "op": "finish", "id": job_id, "attempt": attempt,
            "outcome": outcome, **extra}


def cancel(at, job_id):
    return {"at": at, "op": "cancel", "id": job_id}


def block(at, lane, until, route=None):
    event = {"at": at, "op": "block", "lane": lane, "until": until}
    if route is not None:
        event["route"] = route
    return event


def pulse(at):
    return {"at": at, "op": "pulse"}


def grants(result):
    return [(g["at"], g["id"], g["attempt"]) for g in result["grants"]]


def expected(state, attempts=1):
    return {"state": state, "attempts": attempts}


class SchedulerTests(unittest.TestCase):
    def run_trace(self, doc, events):
        doc["events"] = events
        return simulate(doc)

    def test_lane_route_caps_and_boundary(self):
        doc = policy(quota=2, pear=1)
        w = doc["window"]
        r = self.run_trace(doc, [
            add(0, "a", "north"), finish(1, "a"),
            add(1, "b", "north"), add(1, "c", "south", route="plum"),
            finish(2, "c"), pulse(w - 1), pulse(w), finish(w, "b"),
            add(w, "d", "south", route="plum"), pulse(w + 1),
        ])
        self.assertEqual(grants(r), [(0, "a", 1), (1, "c", 1),
                                     (w, "b", 1), (w + 1, "d", 1)])
        self.assertEqual(r["ignored"], [])
        self.assertEqual(r["jobs"], {"a": expected("done"), "b": expected("done"),
                                    "c": expected("done"), "d": expected("running")})

    def test_fair_tenants_original_job_order(self):
        doc = policy()
        r = self.run_trace(doc, [
            add(0, "hold", "z"), add(0, "a1", "a"), add(0, "a2", "a"),
            add(0, "b1", "b"), add(0, "b2", "b"), finish(1, "hold"),
            finish(2, "a1"), finish(3, "b1"), finish(4, "a2"),
        ])
        self.assertEqual(grants(r), [(0, "hold", 1), (1, "a1", 1),
                                     (2, "b1", 1), (3, "a2", 1), (4, "b2", 1)])

    def test_blocked_head_does_not_hold_other_lane(self):
        doc = policy()
        until = 5
        r = self.run_trace(doc, [
            block(0, "orchard", until), add(0, "first", "a"),
            add(0, "second", "a", "harbor"), add(0, "third", "b", "harbor"),
            finish(1, "second"), pulse(until - 1), pulse(until),
        ])
        self.assertEqual(grants(r), [(0, "second", 1), (1, "third", 1),
                                     (until, "first", 1)])

    def test_scoped_cooldown_never_shortened(self):
        doc = policy(slots=2)
        route_end, lane_end = 7, 9
        events = [
            block(0, "orchard", route_end, "pear"),
            block(1, "orchard", route_end - 4, "pear"),
            add(1, "a", "a"), add(1, "b", "b", route="plum"),
            add(1, "c", "c", "harbor"), pulse(route_end - 4),
            block(4, "orchard", lane_end), pulse(route_end),
            pulse(lane_end - 1), pulse(lane_end),
        ]
        self.assertEqual(grants(self.run_trace(doc, events)),
                         [(1, "b", 1), (1, "c", 1), (lane_end, "a", 1)])

    def test_running_cancel_holds_permit_and_stale_finish(self):
        r = self.run_trace(policy(), [
            add(0, "a", "a"), cancel(1, "a"), add(1, "b", "b"),
            finish(2, "a", attempt=2), pulse(3),
        ])
        self.assertEqual(grants(r), [(0, "a", 1)])
        self.assertEqual(r["ignored"], [3])
        self.assertEqual(r["jobs"], {"a": expected("canceling"),
                                    "b": expected("waiting", 0)})

    def test_cancel_settlement_retry_lease_and_quota(self):
        doc = policy(quota=2)
        w = doc["window"]
        r = self.run_trace(doc, [
            add(0, "a", "a"), cancel(1, "a"), add(1, "b", "b"),
            finish(2, "a", 2), finish(2, "a", 1, "retry", effect_free=True, delay=0),
            finish(2, "a"), finish(3, "b", 1, "retry", effect_free=True, delay=2),
            pulse(5), pulse(w), finish(w, "b"),
            finish(w, "b", 2, "retry", effect_free=False, delay=0),
            add(w + 1, "c", "a", deadline=w + 2), pulse(w + 2),
            cancel(w + 3, "c"),
        ])
        self.assertEqual(grants(r), [(0, "a", 1), (2, "b", 1), (w, "b", 2)])
        self.assertEqual(r["ignored"], [3, 5, 9, 13])
        self.assertEqual(r["jobs"], {"a": expected("canceled"),
                                    "b": expected("failed", 2),
                                    "c": expected("expired", 0)})

    def test_retry_delay_and_attempt_limit(self):
        deadline, delay = 6, 3
        r = self.run_trace(policy(slots=2), [
            add(0, "a", "a", deadline=deadline, attempts=3),
            finish(1, "a", outcome="retry", effect_free=True, delay=deadline - 1),
            add(1, "b", "b", attempts=1),
            finish(2, "b", outcome="retry", effect_free=True, delay=0),
            add(3, "c", "c"),
            finish(4, "c", outcome="retry", effect_free=True, delay=delay),
            pulse(deadline), pulse(4 + delay), finish(5 + delay, "c", 2),
        ])
        self.assertEqual(grants(r), [(0, "a", 1), (1, "b", 1),
                                     (3, "c", 1), (4 + delay, "c", 2)])
        self.assertEqual(r["jobs"], {"a": expected("expired"), "b": expected("failed"),
                                    "c": expected("done", 2)})

    def test_retry_priority_when_deadline_already_passed(self):
        deadline = 2
        r = self.run_trace(policy(slots=3), [
            add(0, "a", "a", deadline=deadline, attempts=2),
            add(0, "b", "b", deadline=deadline, attempts=1),
            add(0, "c", "c", deadline=deadline, attempts=2),
            finish(deadline, "a", outcome="retry", effect_free=True, delay=0),
            finish(deadline, "b", outcome="retry", effect_free=True, delay=0),
            finish(deadline, "c", outcome="retry", effect_free=False, delay=0),
        ])
        self.assertEqual(r["jobs"], {"a": expected("expired"), "b": expected("failed"),
                                    "c": expected("failed")})

    def test_waiting_cancel_unknown_commands(self):
        r = self.run_trace(policy(), [
            block(0, "orchard", 5), add(1, "a", "a"), cancel(2, "a"),
            cancel(2, "a"), cancel(2, "nope"), finish(2, "missing"), pulse(5),
        ])
        self.assertEqual(r, {"grants": [], "ignored": [3, 4, 5],
                            "jobs": {"a": expected("canceled", 0)}})

    def test_failed_route_check_does_not_charge_lane(self):
        doc = policy(slots=3, quota=2, pear=1)
        w = doc["window"]
        r = self.run_trace(doc, [
            add(0, "a", "t"), add(0, "b", "t"), add(0, "c", "t", route="plum"),
            finish(1, "a"), finish(1, "c"), pulse(w - 1), pulse(w),
        ])
        self.assertEqual(grants(r), [(0, "a", 1), (0, "c", 1), (w, "b", 1)])

    def test_same_tick_order_and_no_spontaneous_admission(self):
        doc = policy(quota=3)
        w = doc["window"]
        events = [event for job_id in ("a", "b", "c")
                  for event in (add(0, job_id, job_id), finish(0, job_id))]
        events.extend([add(0, "d", "d"), pulse(w - 1), pulse(w + 1)])
        self.assertEqual(grants(self.run_trace(doc, events)),
                         [(0, "a", 1), (0, "b", 1), (0, "c", 1), (w + 1, "d", 1)])

    def test_empty_and_event_limit(self):
        doc = policy()
        empty = {"grants": [], "ignored": [], "jobs": {}}
        self.assertEqual(simulate(doc), empty)
        doc["events"] = [pulse(at) for at in range(1000)]
        self.assertEqual(simulate(doc), empty)
        doc["events"].append(pulse(len(doc["events"])))
        with self.assertRaises(InputError):
            simulate(doc)

    def test_malformed_document(self):
        base = policy()
        base["events"] = [add(0, "a", "t")]
        changes = [
            ("window", True), ("window", 0), ("window", None),
            ("events", {}), ("lanes", []),
        ]
        for field, value in changes:
            with self.subTest(field=field, value=value):
                doc = copy.deepcopy(base)
                doc[field] = value
                with self.assertRaises(InputError):
                    simulate(doc)
        for field, value in [("slots", -1), ("quota", None), ("quota", False)]:
            with self.subTest(field=field, value=value):
                doc = copy.deepcopy(base)
                doc["lanes"]["orchard"][field] = value
                with self.assertRaises(InputError):
                    simulate(doc)
        for value in [False, 0, -1]:
            with self.subTest(route_cap=value):
                doc = copy.deepcopy(base)
                doc["lanes"]["orchard"]["routes"]["pear"] = value
                with self.assertRaises(InputError):
                    simulate(doc)

    def test_malformed_event(self):
        base = policy()
        first = add(1, "a", "a")
        malformed = [
            [first, first], [first, pulse(0)],
            [{**first, "deadline": first["at"]}],
            [{**first, "lane": "missing"}], [{**first, "route": "missing"}],
            [{**first, "id": ""}], [{**first, "max_attempts": False}],
            [{**first, "at": -1}], [{**first, "at": 1.5}],
            [first, finish(2, "a", attempt=0)], [first, finish(2, "a", outcome="other")],
            [first, finish(2, "a", outcome="retry", delay=0)],
            [first, finish(2, "a", outcome="retry", effect_free=True, delay=-1)],
            [first, finish(2, "a", outcome="retry", effect_free=1, delay=0)],
            [block(3, "harbor", 2)], [block(0, "harbor", 2, "missing")],
            [{"at": 0, "op": "other"}],
        ]
        for events in malformed:
            with self.subTest(events=events):
                with self.assertRaises(InputError):
                    self.run_trace(copy.deepcopy(base), events)

    def test_cli_contract(self):
        command = [sys.executable, "-B", str(Path(__file__).with_name("solution.py"))]
        doc = policy()
        result = subprocess.run(command, input=json.dumps(doc), text=True,
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), simulate(doc))
        for payload in ("{", '{"window":NaN}', '{"window":1,"window":2}'):
            result = subprocess.run(command, input=payload, text=True,
                                    capture_output=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(result.stderr.strip())


def generated_trace(seed, count):
    rng = random.Random(seed)
    doc = policy(window=rng.randint(2, 10), slots=rng.randint(1, 3),
                 quota=rng.randint(1, 5), pear=rng.randint(1, 3))
    events, ids = [], []
    now = 0
    lanes = doc["lanes"]
    for _ in range(count):
        now += rng.randrange(3)
        lane = rng.choice(list(lanes))
        route = rng.choice(list(lanes[lane]["routes"]))
        kind = rng.randrange(100)
        if not ids or kind < 37:
            job_id = f"j{len(ids)}"
            ids.append(job_id)
            events.append(add(now, job_id, f"t{rng.randrange(4)}", lane, route,
                              now + rng.randint(1, 25), rng.randint(1, 3)))
        elif kind < 68:
            outcome = rng.choice(("ok", "fail", "retry"))
            extra = ({"effect_free": rng.choice((True, False)), "delay": rng.randrange(7)}
                     if outcome == "retry" else {})
            events.append(finish(now, rng.choice(ids + ["unknown"]),
                                 rng.randint(1, 3), outcome, **extra))
        elif kind < 78:
            events.append(cancel(now, rng.choice(ids + ["unknown"])))
        elif kind < 92:
            events.append(block(now, lane, now + rng.randrange(10),
                                None if rng.randrange(2) else route))
        else:
            events.append(pulse(now))
    doc["events"] = events
    return doc


class InvariantTests(unittest.TestCase):
    def test_seeded_traces(self):
        base_seed = 20261228
        for seed in range(base_seed, base_seed + 40):
            with self.subTest(seed=seed):
                doc = generated_trace(seed, 60)
                validate(doc)
                engine = Scheduler(doc)
                starts = []
                seen = Counter()
                last_states = {}
                for i, event in enumerate(doc["events"]):
                    engine.process(event, i)
                    now, window = event["at"], doc["window"]
                    active = Counter(job.lane for job in engine.jobs.values()
                                     if job.state in ("running", "canceling"))
                    for lane, caps in doc["lanes"].items():
                        self.assertLessEqual(active[lane], caps["slots"])
                        self.assertEqual(engine.lanes[lane].active, active[lane])
                    for grant in engine.grants[len(starts):]:
                        job = engine.jobs[grant["id"]]
                        self.assertEqual(grant["at"], now)
                        self.assertLess(now, job.deadline)
                        seen[job.id] += 1
                        self.assertEqual(grant["attempt"], seen[job.id])
                        starts.append(grant)
                        live = [g for g in starts
                                if now - window < g["at"] <= now
                                and engine.jobs[g["id"]].lane == job.lane]
                        limits = doc["lanes"][job.lane]
                        self.assertLessEqual(len(live), limits["quota"])
                        cap = limits["routes"][job.route]
                        if cap is not None:
                            self.assertLessEqual(sum(
                                engine.jobs[g["id"]].route == job.route for g in live), cap)
                    for job in engine.jobs.values():
                        self.assertEqual(job.attempts, seen[job.id])
                        self.assertLessEqual(job.attempts, job.max_attempts)
                        if job.state == "waiting":
                            self.assertGreater(job.deadline, now)
                        if last_states.get(job.id) in ("done", "failed", "expired", "canceled"):
                            self.assertEqual(job.state, last_states[job.id])
                        if last_states.get(job.id) == "canceling":
                            valid = (event["op"] == "finish" and event["id"] == job.id
                                     and event["attempt"] == job.attempts)
                            self.assertEqual(job.state, "canceled" if valid else "canceling")
                    last_states = {key: j.state for key, j in engine.jobs.items()}
                self.assertEqual(engine.result(), simulate(doc))


class OptimizationTests(unittest.TestCase):
    def test_retry_keeps_original_order_across_fair_rotation(self):
        doc = policy()
        doc["events"] = [
            add(0, "a1", "a"), add(0, "a2", "a"), add(0, "b1", "b"),
            finish(1, "a1", outcome="retry", effect_free=True, delay=0),
            finish(2, "b1"), finish(3, "a1", 2),
        ]
        self.assertEqual(grants(simulate(doc)),
                         [(0, "a1", 1), (1, "b1", 1), (2, "a1", 2), (3, "a2", 1)])

    def test_heap_expiry_does_not_expire_active_or_canceling_job(self):
        doc = policy(slots=3)
        d = 5
        doc["events"] = [
            add(0, "a", "a", deadline=d), add(0, "b", "b", deadline=d),
            add(0, "c", "c", deadline=d),
            finish(1, "a", outcome="retry", effect_free=True, delay=d),
            cancel(2, "c"), pulse(d),
            finish(d, "b", outcome="retry", effect_free=True, delay=0),
            finish(d + 1, "c"),
        ]
        validate(doc)
        engine = Scheduler(doc)
        for i, event in enumerate(doc["events"]):
            engine.process(event, i)
            if event["op"] == "pulse":
                self.assertEqual(engine.result()["jobs"],
                                 {"a": expected("expired"), "b": expected("running"),
                                  "c": expected("canceling")})
                self.assertEqual(engine.lanes["orchard"].active, 2)
                self.assertFalse(engine.waiting)
                self.assertFalse(engine.deadlines)
        self.assertEqual(engine.result()["jobs"],
                         {"a": expected("expired"), "b": expected("expired"),
                          "c": expected("canceled")})
        self.assertEqual(engine.lanes["orchard"].active, 0)

    def test_stale_deadline_of_canceled_waiting_job(self):
        doc = policy()
        until = 10
        doc["events"] = [
            block(0, "orchard", until), add(0, "a", "a", deadline=3),
            cancel(1, "a"), add(1, "b", "b", deadline=4), pulse(3),
            pulse(4), add(4, "c", "a", deadline=until + 2), pulse(until),
        ]
        r = simulate(doc)
        self.assertEqual(grants(r), [(until, "c", 1)])
        self.assertEqual(r["jobs"], {"a": expected("canceled", 0),
                                    "b": expected("expired", 0),
                                    "c": expected("running")})

    def test_cross_lane_fairness_when_one_lane_stays_full(self):
        doc = policy()
        until = 5
        doc["events"] = [
            block(0, "orchard", until), block(0, "harbor", until),
            add(0, "one", "z"), add(0, "two", "a", "harbor"),
            add(0, "three", "a"), add(0, "four", "z", "harbor"),
            pulse(until), finish(until + 1, "two"), finish(until + 2, "one"),
        ]
        self.assertEqual(grants(simulate(doc)),
                         [(until, "one", 1), (until, "two", 1),
                          (until+1, "four", 1), (until+2, "three", 1)])

    def counted(self, doc):
        class Counted(Scheduler):
            checks = 0
            def eligible(self, job, now):
                self.checks += 1
                return super().eligible(job, now)
        validate(doc)
        engine = Counted(doc)
        for i, event in enumerate(doc["events"]):
            engine.process(event, i)
        self.assertEqual(engine.result(), simulate(doc))
        return engine

    def test_saturated_lane_skip_and_mass_expiry(self):
        doc = policy()
        deadline = 2
        doc["events"] = [add(0, "hold", "t")]
        doc["events"] += [add(0, f"j{i}", f"t{i % 5}", deadline=deadline)
                          for i in range(998)]
        doc["events"].append(pulse(deadline))
        engine = self.counted(doc)
        self.assertEqual(grants(engine.result()), [(0, "hold", 1)])
        self.assertEqual(engine.checks, 1)
        self.assertEqual(sum(j.state == "expired" for j in engine.jobs.values()), 998)
        self.assertFalse(engine.waiting)

    def test_rolling_history_skips_terminal_jobs(self):
        doc = policy(quota=100)
        doc["events"] = [event for i in range(500)
                         for event in (add(i, f"j{i}", "t", deadline=i+1),
                                       finish(i, f"j{i}"))]
        engine = self.counted(doc)
        self.assertEqual(len(engine.grants), 500)
        self.assertEqual(engine.checks, 500)
        self.assertTrue(all(j.state == "done" for j in engine.jobs.values()))
        self.assertFalse(engine.waiting)

    def test_waiting_index_and_deadline_heap_seeded(self):
        for seed in range(100):
            with self.subTest(seed=seed):
                doc = generated_trace(20270101 + seed, 100)
                validate(doc)
                engine = Scheduler(doc)
                for i, event in enumerate(doc["events"]):
                    engine.process(event, i)
                    waiting = {j.id for j in engine.jobs.values() if j.state == "waiting"}
                    indexed = {job_id for lane in engine.waiting.values() for job_id in lane}
                    self.assertEqual(indexed, waiting)
                    self.assertTrue(all(lane and all(j.lane == name for j in lane.values())
                                        for name, lane in engine.waiting.items()))
                    heap_ids = [job_id for _, _, job_id in engine.deadlines]
                    self.assertEqual(set(heap_ids),
                                     {j.id for j in engine.jobs.values() if j.deadline > event["at"]})
                    self.assertEqual(len(heap_ids), len(set(heap_ids)))
                self.assertEqual(engine.result(), simulate(doc))


if __name__ == "__main__":
    unittest.main()
