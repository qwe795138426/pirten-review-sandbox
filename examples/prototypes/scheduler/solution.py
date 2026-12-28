"""Offline virtual-time admission simulation.

Usage: python3 solution.py < input.json
Tests: python3 -m unittest -v test_solution
Each event expires waiting jobs, applies its operation, and admits the
least-recently-served eligible tenant's oldest eligible job repeatedly.
Active counts and rolling queues bound history maintenance. A per-lane
waiting index skips lanes unavailable to every job, and a deadline heap
expires waiting jobs without scanning completed or blocked work. For E
events, J jobs and G grants (G <= E), worst-case admission scans remain
O((E+G)*J), expiry costs O(J log J), rolling queues O(G) amortized, and
memory is O(lanes+routes+J+G).
No clocks, I/O beyond stdin/stdout/stderr, real jobs or external effects.
"""
from collections import deque
from dataclasses import dataclass, field
import heapq
import json
import sys


class InputError(ValueError):
    """Invalid trace or policy."""


def require(condition, message):
    if not condition:
        raise InputError(message)


def obj(value, name):
    require(isinstance(value, dict), f"{name} must be an object")
    return value


def integer(value, name, minimum=0):
    require(type(value) is int and value >= minimum,
            f"{name} must be an integer >= {minimum}")
    return value


def identifier(value, name):
    require(isinstance(value, str) and bool(value),
            f"{name} must be a nonempty string")
    return value


def validate(doc):
    """Check all required input fields before simulation."""
    obj(doc, "input")
    integer(doc.get("window"), "window", 1)
    lanes = obj(doc.get("lanes"), "lanes")
    for lane_name, lane in lanes.items():
        identifier(lane_name, "lane name")
        obj(lane, lane_name)
        integer(lane.get("slots"), "slots", 1)
        integer(lane.get("quota"), "quota", 1)
        for route, cap in obj(lane.get("routes"), "routes").items():
            identifier(route, "route name")
            if cap is not None:
                integer(cap, "route cap", 1)

    events = doc.get("events")
    require(isinstance(events, list) and len(events) <= 1000,
            "events must be an array of at most 1000 events")
    previous = 0
    seen_ids = set()
    for index, event in enumerate(events):
        obj(event, f"event {index}")
        at = integer(event.get("at"), f"event {index} at")
        require(at >= previous, f"event {index} time decreases")
        previous = at
        op = event.get("op")
        require(op in ("add", "finish", "cancel", "block", "pulse"),
                f"event {index} has unknown op")
        if op in ("add", "finish", "cancel"):
            job_id = identifier(event.get("id"), "id")
        if op in ("add", "block"):
            lane = identifier(event.get("lane"), "lane")
            require(lane in lanes, f"unknown lane: {lane}")
            if op == "add" or "route" in event:
                route = identifier(event.get("route"), "route")
                require(route in lanes[lane]["routes"], f"unknown route: {route}")
        if op == "add":
            require(job_id not in seen_ids, f"duplicate job id: {job_id}")
            seen_ids.add(job_id)
            identifier(event.get("tenant"), "tenant")
            integer(event.get("deadline"), "deadline", at + 1)
            integer(event.get("max_attempts"), "max_attempts", 1)
        elif op == "finish":
            integer(event.get("attempt"), "attempt", 1)
            outcome = event.get("outcome")
            require(outcome in ("ok", "fail", "retry"), "invalid finish outcome")
            if outcome == "retry":
                require(type(event.get("effect_free")) is bool,
                        "retry requires boolean effect_free")
                integer(event.get("delay"), "retry delay")
        elif op == "block":
            integer(event.get("until"), "block until", at)


@dataclass
class Lane:
    slots: int
    quota: int
    caps: dict
    active: int = 0
    starts: deque = field(default_factory=deque)
    route_starts: dict = field(init=False)
    blocked: int = 0
    route_blocks: dict = field(default_factory=dict)

    def __post_init__(self):
        self.route_starts = {r: deque() for r, cap in self.caps.items()
                             if cap is not None}

    @staticmethod
    def prune(queue, cutoff):
        while queue and queue[0] <= cutoff:
            queue.popleft()

    def available_lane(self, now, window):
        if self.active >= self.slots or self.blocked > now:
            return False
        self.prune(self.starts, now - window)
        return len(self.starts) < self.quota

    def available(self, route, now, window):
        if not self.available_lane(now, window):
            return False
        if self.route_blocks.get(route, 0) > now:
            return False
        if self.caps[route] is not None:
            history = self.route_starts[route]
            self.prune(history, now - window)
            if len(history) >= self.caps[route]:
                return False
        return True

    def grant(self, route, now):
        self.active += 1
        self.starts.append(now)
        if route in self.route_starts:
            self.route_starts[route].append(now)


@dataclass
class Job:
    id: str
    tenant: str
    lane: str
    route: str
    deadline: int
    max_attempts: int
    order: int
    ready_at: int
    state: str = "waiting"
    attempts: int = 0


class Scheduler:
    def __init__(self, doc):
        self.window = doc["window"]
        self.lanes = {name: Lane(p["slots"], p["quota"], p["routes"])
                      for name, p in doc["lanes"].items()}
        self.jobs = {}
        # Only waiting jobs appear in this per-lane index. Empty lanes drop out.
        self.waiting = {}
        # One immutable deadline per original job, even across retries.
        self.deadlines = []
        self.first_tenant = {}
        self.last_grant = {}
        self.grants = []
        self.ignored = []

    def enqueue(self, job):
        self.waiting.setdefault(job.lane, {})[job.id] = job

    def dequeue(self, job):
        lane_jobs = self.waiting[job.lane]
        del lane_jobs[job.id]
        if not lane_jobs:
            del self.waiting[job.lane]

    def expire(self, now):
        while self.deadlines and self.deadlines[0][0] <= now:
            _, _, job_id = heapq.heappop(self.deadlines)
            job = self.jobs[job_id]
            if job.state == "waiting":
                self.dequeue(job)
                job.state = "expired"
            # A running/terminal job is not expired. A future retry after
            # its deadline is handled by finish(), so the entry is spent.

    def eligible(self, job, now):
        return (job.state == "waiting"
                and job.ready_at <= now < job.deadline
                and self.lanes[job.lane].available(job.route, now, self.window))

    def rank(self, job):
        return (self.last_grant.get(job.tenant, 0),
                self.first_tenant[job.tenant], job.order)

    def admit(self, now):
        while True:
            candidates = (j for lane, jobs in self.waiting.items()
                          if self.lanes[lane].available_lane(now, self.window)
                          for j in jobs.values() if self.eligible(j, now))
            job = min(candidates, key=self.rank, default=None)
            if job is None:
                return
            # All eligibility checks passed. Index and resource transitions
            # happen only here; queue iteration order never changes ranking.
            self.dequeue(job)
            self.lanes[job.lane].grant(job.route, now)
            job.attempts += 1
            job.state = "running"
            self.grants.append({"at": now, "id": job.id, "attempt": job.attempts})
            self.last_grant[job.tenant] = len(self.grants)

    def finish(self, event, now, index):
        job = self.jobs.get(event["id"])
        if (job is None or job.state not in ("running", "canceling")
                or job.attempts != event["attempt"]):
            self.ignored.append(index)
            return
        self.lanes[job.lane].active -= 1
        outcome = event["outcome"]
        if job.state == "canceling":
            job.state = "canceled"
        elif outcome == "ok":
            job.state = "done"
        elif outcome == "fail":
            job.state = "failed"
        elif not event["effect_free"] or job.attempts >= job.max_attempts:
            job.state = "failed"
        elif job.deadline <= now:
            job.state = "expired"
        else:
            job.state = "waiting"
            job.ready_at = now + event["delay"]
            self.enqueue(job)

    def process(self, event, index):
        now = event["at"]
        self.expire(now)

        op = event["op"]
        if op == "add":
            tenant = event["tenant"]
            self.first_tenant.setdefault(tenant, len(self.first_tenant))
            job = Job(event["id"], tenant, event["lane"], event["route"],
                      event["deadline"], event["max_attempts"], len(self.jobs),
                      now)
            self.jobs[job.id] = job
            self.enqueue(job)
            heapq.heappush(self.deadlines, (job.deadline, job.order, job.id))
        elif op == "finish":
            self.finish(event, now, index)
        elif op == "cancel":
            job = self.jobs.get(event["id"])
            if job is not None and job.state == "waiting":
                self.dequeue(job)
                job.state = "canceled"
            elif job is not None and job.state == "running":
                job.state = "canceling"
            else:
                self.ignored.append(index)
        elif op == "block":
            lane = self.lanes[event["lane"]]
            until = event["until"]
            if "route" in event:
                route = event["route"]
                lane.route_blocks[route] = max(lane.route_blocks.get(route, 0),
                                               until)
            else:
                lane.blocked = max(lane.blocked, until)

        self.admit(now)

    def result(self):
        return {"grants": self.grants, "ignored": self.ignored,
                "jobs": {job_id: {"state": job.state, "attempts": job.attempts}
                         for job_id, job in self.jobs.items()}}


def simulate(doc):
    validate(doc)
    engine = Scheduler(doc)
    for index, event in enumerate(doc["events"]):
        engine.process(event, index)
    return engine.result()


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate object key: {key}")
        result[key] = value
    return result


def invalid_constant(name):
    raise InputError(f"invalid JSON constant: {name}")


def main():
    try:
        doc = json.load(sys.stdin, object_pairs_hook=unique_object,
                        parse_constant=invalid_constant)
        answer = simulate(doc)
    except (ValueError, RecursionError) as exc:
        print(f"invalid input: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(answer, ensure_ascii=True, allow_nan=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
