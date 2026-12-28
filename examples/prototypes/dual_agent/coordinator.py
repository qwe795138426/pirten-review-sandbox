"""B/C: deterministic, offline-only coordination of two typed launch plans.

Included adapters are synchronous fake interfaces; an adapter returning None
models pending work. The owner drives the monotonic clock and timeout events.
No filesystem or provider access. The trusted owner must separately enforce
real process cancellation, isolation, artifact validation and evidence integrity.
Worker reports are claims, not authority. There is no raw-text relay.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import hashlib
import json
import re
from typing import Protocol
from uuid import UUID, RFC_4122
from launch_plan import TaskContext, LaunchPlan, SessionBinding, TransportRequirement, confirm_session
from solution import WorkerKind, ConfigurationError

MAX_WIRE = 16384
MAX_TASK_BYTES = 32768
MAX_ARTIFACT_BYTES = 32768
MAX_ARTIFACTS = 4
MAX_FIXTURES = 16
MAX_ATTEMPTS = 16
MAX_TIMEOUT_MS = 600000
KINDS = (WorkerKind.GEMINI, WorkerKind.CODEX)
_IDENT = re.compile(r"[a-z][a-z0-9-]{0,47}\Z")
_FILENAME = re.compile(r"[a-z][a-z0-9_-]{0,47}\.(?:py|json|txt|md)\Z")
_HASH = re.compile(r"[a-f0-9]{64}\Z")
# Public task prose is owner-approved. These are conservative sanity checks,
# not a general secret detector. Worker output uses a closed vocabulary instead.
_UNSAFE_PROSE = re.compile(
    r"(?i)(?:https?://|www\.|[a-z][a-z0-9+.-]*://|"
    r"\b(?:sk-|AIza)[A-Za-z0-9_-]{6,}|"
    r"\b[A-Z][A-Z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD)\s*=|"
    r"(?:^|[\s'\"(])(?:/|[A-Za-z]:[/\\]|\\\\)|\.\.[/\\])"
)


class ProtocolError(ValueError):
    """Fixed diagnostics: never echo untrusted values."""


class Phase(str, Enum):
    INITIAL = "initial"
    REVIEW = "review"
    CORRECTION = "correction"


class ArtifactKind(str, Enum):
    SOURCE = "source"
    SUMMARY = "summary"


class Outcome(str, Enum):
    PASS = "pass"
    FAIL = "fail"


class AttemptState(str, Enum):
    PENDING = "pending"
    COMPLETE = "complete"
    FAILED = "failed"
    CANCELLED = "cancelled"
    TIMEOUT = "timeout"
    ADAPTER_ERROR = "adapter-error"
    PROTOCOL_ERROR = "protocol-error"


def fail(reason: str):
    raise ProtocolError(reason)


def exact(value, cls, reason):
    if type(value) is not cls:
        fail(reason)
    return value


def bounded_int(value, minimum, maximum, reason):
    if type(value) is not int or not minimum <= value <= maximum:
        fail(reason)
    return value


def ident(value):
    if type(value) is not str or not _IDENT.fullmatch(value):
        fail("invalid bounded identifier")
    return value


def digest(value):
    if type(value) is not str or not _HASH.fullmatch(value):
        fail("invalid SHA-256 digest")
    return value


def filename(value):
    if type(value) is not str or not _FILENAME.fullmatch(value):
        fail("invalid approved flat artifact name")
    return value


def canonical_session(value):
    if type(value) is not str or len(value) != 36:
        fail("invalid trusted session identifier")
    try:
        result = UUID(value)
    except ValueError:
        fail("invalid trusted session identifier")
    if str(result) != value or result.int == 0 or result.variant != RFC_4122:
        fail("invalid trusted session identifier")
    return value


def utf8(value: object) -> bytes:
    if type(value) is not str:
        fail("expected text")
    try:
        return value.encode("utf-8", "strict")
    except UnicodeError:
        fail("invalid UTF-8 text")


def public_text(value, cap):
    data = utf8(value)
    if not 0 < len(data) <= cap:
        fail("public text exceeds byte bound or is empty")
    if any(not (c.isprintable() or c in "\n\t") for c in value):
        fail("invalid public text characters")
    if _UNSAFE_PROSE.search(value):
        fail("public text contains forbidden route, path or credential-like data")
    return value


def tuple_of(value, cls, lo, hi, reason):
    if type(value) is not tuple or not lo <= len(value) <= hi:
        fail(reason)
    if any(type(v) is not cls for v in value):
        fail(reason)
    return value


def worker(value):
    return exact(value, WorkerKind, "invalid worker identity")


def json_digest(value):
    """Trusted synthetic fixtures may hash JSON-representable expected values."""
    return hashlib.sha256(json.dumps(value, ensure_ascii=False, sort_keys=True,
                                    separators=(",", ":"), allow_nan=False).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Fixture:
    test_id: str
    public_case: str
    expected_sha256: str

    def __post_init__(self):
        ident(self.test_id)
        public_text(self.public_case, 4096)
        digest(self.expected_sha256)


@dataclass(frozen=True)
class ArtifactPolicy:
    name: str
    kind: ArtifactKind
    max_bytes: int

    def __post_init__(self):
        filename(self.name)
        exact(self.kind, ArtifactKind, "invalid artifact kind")
        bounded_int(self.max_bytes, 1, MAX_ARTIFACT_BYTES, "invalid artifact bound")


@dataclass(frozen=True)
class PublicTask:
    task_id: str
    specification: str
    fixtures: tuple[Fixture, ...]
    artifacts: tuple[ArtifactPolicy, ...]

    def __post_init__(self):
        ident(self.task_id)
        public_text(self.specification, MAX_TASK_BYTES)
        tuple_of(self.fixtures, Fixture, 1, MAX_FIXTURES, "invalid fixture set")
        tuple_of(self.artifacts, ArtifactPolicy, 1, MAX_ARTIFACTS, "invalid artifact policy")
        if len({f.test_id for f in self.fixtures}) != len(self.fixtures):
            fail("duplicate fixture")
        if len({a.name for a in self.artifacts}) != len(self.artifacts):
            fail("duplicate artifact policy")
        if len(self._wire()) > MAX_TASK_BYTES:
            fail("combined public input exceeds byte limit")

    def _wire(self):
        return json.dumps([self.task_id, self.specification,
                           [(f.test_id, f.public_case, f.expected_sha256) for f in self.fixtures],
                           [(a.name, a.kind.value, a.max_bytes) for a in self.artifacts]],
                          ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    @property
    def sha256(self):
        return hashlib.sha256(self._wire()).hexdigest()


@dataclass(frozen=True)
class Artifact:
    name: str
    kind: ArtifactKind
    size: int
    sha256: str

    def __post_init__(self):
        filename(self.name)
        exact(self.kind, ArtifactKind, "invalid artifact kind")
        bounded_int(self.size, 1, MAX_ARTIFACT_BYTES, "invalid artifact size")
        digest(self.sha256)


@dataclass(frozen=True)
class Candidate:
    artifacts: tuple[Artifact, ...]

    def __post_init__(self):
        tuple_of(self.artifacts, Artifact, 1, MAX_ARTIFACTS, "invalid candidate artifact set")
        if len({a.name for a in self.artifacts}) != len(self.artifacts):
            fail("duplicate artifact in candidate")


@dataclass(frozen=True)
class TestEvidence:
    test_id: str
    expected_sha256: str
    observed_sha256: str
    outcome: Outcome
    exit_code: int

    def __post_init__(self):
        ident(self.test_id)
        digest(self.expected_sha256)
        digest(self.observed_sha256)
        exact(self.outcome, Outcome, "invalid test outcome")
        bounded_int(self.exit_code, 0, 255, "invalid trusted test status")
        if self.outcome is Outcome.PASS:
            if self.exit_code != 0 or self.expected_sha256 != self.observed_sha256:
                fail("pass evidence contradicts trusted observation")
        elif self.exit_code == 0 or self.expected_sha256 == self.observed_sha256:
            fail("failure evidence must identify a reproducible output mismatch")


@dataclass(frozen=True)
class Finding:
    test_id: str
    expected_sha256: str
    observed_sha256: str

    def __post_init__(self):
        ident(self.test_id)
        digest(self.expected_sha256)
        digest(self.observed_sha256)
        if self.expected_sha256 == self.observed_sha256:
            fail("finding lacks a concrete mismatch")


@dataclass(frozen=True)
class Review:
    findings: tuple[Finding, ...]

    def __post_init__(self):
        tuple_of(self.findings, Finding, 0, MAX_FIXTURES, "invalid findings")
        if len({f.test_id for f in self.findings}) != len(self.findings):
            fail("duplicate finding")


@dataclass(frozen=True)
class Envelope:
    task_id: str
    task_sha256: str
    agent_id: WorkerKind
    phase: Phase
    sequence: int
    session_id: str
    exit_code: int
    completed: bool
    payload: Candidate | Review | None
    request_sha256: str

    def __post_init__(self):
        ident(self.task_id)
        digest(self.task_sha256)
        digest(self.request_sha256)
        worker(self.agent_id)
        exact(self.phase, Phase, "invalid phase")
        bounded_int(self.sequence, 1, MAX_ATTEMPTS, "invalid sequence")
        # Session syntax and context binding are checked via confirm_session.
        if type(self.session_id) is not str or len(self.session_id) != 36:
            fail("invalid session identifier")
        bounded_int(self.exit_code, 0, 255, "invalid completion status")
        exact(self.completed, bool, "invalid completion marker")
        if self.exit_code == 0 and self.completed:
            expected = Review if self.phase is Phase.REVIEW else Candidate
            exact(self.payload, expected, "incorrect phase payload")
        elif self.payload is not None:
            fail("incomplete or failed result cannot assert a candidate")


def _keys(value, names):
    if type(value) is not dict or set(value) != set(names):
        fail("unknown or missing JSON fields")
    return value


def _enum(cls, value):
    if type(value) is not str:
        fail("invalid enum representation")
    try:
        return cls(value)
    except ValueError:
        fail("unknown enum value")


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            fail("duplicate JSON key")
        result[key] = value
    return result


def parse_envelope(raw: bytes) -> Envelope:
    """Strict typed ingress; no arbitrary extra fields or nested text payloads."""
    if type(raw) is not bytes or not 0 < len(raw) <= MAX_WIRE:
        fail("invalid wire byte length")
    try:
        value = json.loads(raw.decode("utf-8", "strict"), object_pairs_hook=_unique_pairs,
                           parse_constant=lambda _: fail("nonfinite JSON constant"))
    except (UnicodeError, ValueError, RecursionError):
        fail("invalid envelope JSON")
    obj = _keys(value, ("task_id", "task_sha256", "agent_id", "phase", "sequence",
                        "session_id", "exit_code", "completed", "payload", "request_sha256"))
    phase = _enum(Phase, obj["phase"])
    payload = obj["payload"]
    if payload is not None:
        if phase is Phase.REVIEW:
            items = _keys(payload, ("findings",))["findings"]
            if type(items) is not list or len(items) > MAX_FIXTURES:
                fail("invalid finding array")
            payload = Review(tuple(Finding(**_keys(x, ("test_id", "expected_sha256",
                                                         "observed_sha256"))) for x in items))
        else:
            items = _keys(payload, ("artifacts",))["artifacts"]
            if type(items) is not list or len(items) > MAX_ARTIFACTS:
                fail("invalid artifact array")
            values = []
            for x in items:
                a = _keys(x, ("name", "kind", "size", "sha256"))
                values.append(Artifact(a["name"], _enum(ArtifactKind, a["kind"]), a["size"], a["sha256"]))
            payload = Candidate(tuple(values))
    return Envelope(obj["task_id"], obj["task_sha256"], _enum(WorkerKind, obj["agent_id"]),
                    phase, obj["sequence"], obj["session_id"], obj["exit_code"],
                    obj["completed"], payload, obj["request_sha256"])


@dataclass(frozen=True)
class VerifiedCandidate:
    """From independently trusted artifact inspection and fixture execution.

    The coordinator does not open paths or execute untrusted candidates. A real
    verifier must safely read approved single-link regular files, validate
    actual size/hash/type and execute fixture tests in its own isolation.
    """
    task_id: str
    task_sha256: str
    agent_id: WorkerKind
    session_id: str
    sequence: int
    artifacts: tuple[Artifact, ...]
    tests: tuple[TestEvidence, ...]
    request_sha256: str

    def __post_init__(self):
        ident(self.task_id)
        digest(self.task_sha256)
        digest(self.request_sha256)
        worker(self.agent_id)
        bounded_int(self.sequence, 1, MAX_ATTEMPTS, "invalid evidence sequence")
        canonical_session(self.session_id)
        Candidate(self.artifacts)
        tuple_of(self.tests, TestEvidence, 1, MAX_FIXTURES, "invalid trusted tests")
        if len({t.test_id for t in self.tests}) != len(self.tests):
            fail("duplicate trusted test")


@dataclass(frozen=True)
class ReviewedSummary:
    """Closed vocabulary, independent trusted observations only; no state paths."""
    agent_id: WorkerKind
    sequence: int
    artifacts: tuple[Artifact, ...]
    tests: tuple[TestEvidence, ...]


@dataclass(frozen=True)
class ReviewReport:
    peer_id: WorkerKind
    peer_sequence: int
    findings: tuple[Finding, ...]


@dataclass(frozen=True)
class Feedback:
    """Owner-selected specific failure from the target's verified candidate."""
    source_sequence: int
    finding: Finding


@dataclass(frozen=True)
class WorkerLaunch:
    """Only this worker's metadata: deliberately no full pair TaskContext."""
    agent_id: WorkerKind
    operation: str
    _argv: tuple[str, ...]
    _env: tuple[tuple[str, str], ...]
    cwd: str
    state_dir: str
    credential_slot: str
    session_id: str | None
    transport: TransportRequirement

    @classmethod
    def from_plan(cls, plan: LaunchPlan):
        return cls(plan.kind, plan.operation, tuple(plan.argv),
                   tuple(plan.public_env.items()), str(plan.cwd), str(plan.state_dir),
                   plan.credential_slot, plan.session.session_id if plan.session else None,
                   plan.transport)

    @property
    def argv(self):
        return list(self._argv)

    @property
    def public_env(self):
        return dict(self._env)


@dataclass(frozen=True)
class Invocation:
    plan: WorkerLaunch
    public_task: PublicTask
    phase: Phase
    sequence: int
    deadline_ms: int
    peer_summary: ReviewedSummary | None = None
    feedback: Feedback | None = None

    @property
    def request_sha256(self):
        # Bind the public task, exact per-worker approved launch view, phase and
        # attempt. This prevents mixing same task IDs with differing plans.
        p = self.plan
        t = p.transport
        review = None if self.peer_summary is None else [
            self.peer_summary.agent_id.value, self.peer_summary.sequence,
            [(a.name, a.kind.value, a.size, a.sha256) for a in self.peer_summary.artifacts],
            [(x.test_id, x.expected_sha256, x.observed_sha256, x.outcome.value, x.exit_code)
             for x in self.peer_summary.tests]]
        feedback = None if self.feedback is None else [
            self.feedback.source_sequence, self.feedback.finding.test_id,
            self.feedback.finding.expected_sha256, self.feedback.finding.observed_sha256]
        return json_digest([self.public_task.sha256, p.agent_id.value, p.operation,
                            p.cwd, p.state_dir, p.argv, p.public_env, p.credential_slot,
                            p.session_id, t.client.value, t.protocol.value, t.hostname,
                            t.model_id, t.api_version, self.phase.value, self.sequence,
                            self.deadline_ms, review, feedback])


class FakeAdapter(Protocol):
    def invoke(self, request: Invocation) -> Envelope | bytes | None:
        """Return a result or None to model pending work; no real process."""
        ...


@dataclass(frozen=True)
class Record:
    agent_id: WorkerKind
    phase: Phase
    sequence: int
    state: AttemptState


@dataclass(frozen=True)
class WorkerSnapshot:
    agent_id: WorkerKind
    session_id: str | None
    next_sequence: int
    pending: Phase | None
    blocked: bool
    last_candidate_sequence: int | None
    verified_sequence: int | None


class _Lane:
    def __init__(self):
        self.started = False
        self.session = None
        self.next_sequence = 1
        self.pending = None
        self.blocked = False
        self.candidate = None
        self.verified = None
        self.reviewed = None


class Coordinator:
    """Owner-driven deterministic state machine; no auto retry or implicit launch."""

    def __init__(self, context: TaskContext, public_task: PublicTask,
                 gemini: FakeAdapter, codex: FakeAdapter):
        exact(context, TaskContext, "expected exact typed task context")
        exact(public_task, PublicTask, "expected immutable public task")
        if context.task_id != public_task.task_id or gemini is codex:
            fail("task mismatch or adapters must be independent")
        self._context = context
        self._task = public_task
        self._adapters = dict(zip(KINDS, (gemini, codex)))
        self._lanes = {k: _Lane() for k in KINDS}
        self._records: list[Record] = []
        self._clock = 0
        self._winner = None
        self._dispatching = False

    @property
    def history(self):
        return tuple(self._records)

    @property
    def winner(self):
        return self._winner

    def snapshot(self, kind: WorkerKind):
        lane = self._lanes[worker(kind)]
        return WorkerSnapshot(kind, lane.session.session_id if lane.session else None,
                              lane.next_sequence, lane.pending.phase if lane.pending else None,
                              lane.blocked, lane.candidate.sequence if lane.candidate else None,
                              lane.verified.sequence if lane.verified else None)

    def review_report(self, kind: WorkerKind):
        return self._lanes[worker(kind)].reviewed

    def verified_summary(self, kind: WorkerKind):
        v = self._lanes[worker(kind)].verified
        return None if v is None else ReviewedSummary(v.agent_id, v.sequence, v.artifacts, v.tests)

    def _now(self, now_ms):
        bounded_int(now_ms, self._clock, (1 << 53)-1, "invalid monotonic clock")
        return now_ms

    def _owner(self, now_ms):
        self._now(now_ms)
        if self._dispatching:
            fail("adapter cannot reenter coordinator")
        if self._winner is not None:
            fail("task already selected")

    def _verify_artifacts(self, artifacts):
        policies = {a.name: a for a in self._task.artifacts}
        if not artifacts:
            fail("no artifact evidence")
        for art in artifacts:
            p = policies.get(art.name)
            if p is None or art.kind is not p.kind or art.size > p.max_bytes:
                fail("artifact is not approved by the task")

    def _both_verified(self):
        return all(self._lanes[k].verified is not None for k in KINDS)

    def _begin(self, kind, phase, now_ms, timeout_ms, peer=None, feedback=None):
        self._owner(now_ms)
        worker(kind)
        bounded_int(timeout_ms, 1, MAX_TIMEOUT_MS, "invalid attempt timeout")
        bounded_int(now_ms + timeout_ms, 1, (1 << 53)-1, "deadline exceeds clock range")
        lane = self._lanes[kind]
        if lane.pending or lane.blocked or len(self._records) >= 2 * MAX_ATTEMPTS:
            fail("worker blocked, busy or attempt limit reached")
        if lane.next_sequence > MAX_ATTEMPTS:
            fail("per-worker attempt limit reached")
        if phase is Phase.INITIAL:
            if lane.started:
                fail("worker already started; no implicit restart")
            session = None
        else:
            if not lane.session or not self._both_verified():
                fail("both independent candidates must be verified first")
            if any(l.pending or l.blocked for l in self._lanes.values()):
                fail("follow-up requires both workers settled and unblocked")
            session = lane.session
        plan = LaunchPlan(self._context, kind, session)
        invocation = Invocation(WorkerLaunch.from_plan(plan), self._task, phase, lane.next_sequence,
                                now_ms + timeout_ms, peer, feedback)
        self._clock = now_ms
        lane.started = True
        lane.pending = invocation
        self._dispatching = True
        try:
            response = self._adapters[kind].invoke(invocation)
        except Exception:
            self._retire(kind, AttemptState.ADAPTER_ERROR)
            raise ProtocolError("fake adapter raised; owner intervention required") from None
        finally:
            self._dispatching = False
        if response is not None:
            try:
                self.submit(response, now_ms, expected=kind)
            except ProtocolError:
                if lane.pending is invocation:
                    self._retire(kind, AttemptState.PROTOCOL_ERROR)
                raise
        return invocation

    def begin_initial(self, kind, *, now_ms, timeout_ms):
        return self._begin(kind, Phase.INITIAL, now_ms, timeout_ms)

    def _peer(self, kind):
        return KINDS[1] if worker(kind) is KINDS[0] else KINDS[0]

    def begin_review(self, kind, *, now_ms, timeout_ms):
        self._owner(now_ms)
        peer = self._lanes[self._peer(kind)]
        if not self._both_verified():
            fail("both independent candidates must be verified before review")
        if self._lanes[kind].reviewed is not None:
            fail("review already completed; no synthetic review rounds")
        v = peer.verified
        summary = ReviewedSummary(v.agent_id, v.sequence, v.artifacts, v.tests)
        return self._begin(kind, Phase.REVIEW, now_ms, timeout_ms, peer=summary)

    def begin_correction(self, kind, test_id, *, now_ms, timeout_ms):
        """Owner explicitly selects a verified failure; no automatic correction."""
        self._owner(now_ms)
        ident(test_id)
        lane = self._lanes[worker(kind)]
        v = lane.verified
        if not self._both_verified() or v is None:
            fail("correction requires both independently verified candidates")
        observed = next((t for t in v.tests if t.test_id == test_id
                         and t.outcome is Outcome.FAIL), None)
        if observed is None:
            fail("feedback must select a concrete verified failure")
        feedback = Feedback(v.sequence, Finding(test_id, observed.expected_sha256,
                                                observed.observed_sha256))
        return self._begin(kind, Phase.CORRECTION, now_ms, timeout_ms, feedback=feedback)

    def _retire(self, kind, state):
        lane = self._lanes[kind]
        invocation = lane.pending
        self._records.append(Record(kind, invocation.phase, invocation.sequence, state))
        lane.pending = None
        lane.next_sequence += 1
        lane.blocked = state is not AttemptState.COMPLETE

    def submit(self, response: Envelope | bytes, now_ms, *, expected=None):
        """Validate exact identity, current phase, sequence and result before mutation."""
        self._owner(now_ms)
        envelope = parse_envelope(response) if type(response) is bytes else exact(
            response, Envelope, "expected typed envelope")
        kind = envelope.agent_id
        if expected is not None and kind is not worker(expected):
            fail("adapter responded for another worker")
        lane = self._lanes[kind]
        pending = lane.pending
        if envelope.task_id != self._task.task_id or envelope.task_sha256 != self._task.sha256:
            fail("envelope belongs to another task")
        if (not pending or envelope.sequence != lane.next_sequence
                or envelope.phase is not pending.phase or envelope.request_sha256 != pending.request_sha256):
            fail("stale, duplicate, skipped or wrong-phase envelope")
        if now_ms >= pending.deadline_ms:
            self._clock = now_ms
            self._retire(kind, AttemptState.TIMEOUT)
            fail("attempt deadline exceeded")
        try:
            # Reconstruct the private exact plan; the adapter did not receive
            # the pair context or the other worker's paths.
            plan = LaunchPlan(self._context, kind, lane.session if pending.phase is not Phase.INITIAL else None)
            binding = confirm_session(plan, envelope.session_id)
        except ConfigurationError:
            fail("session mismatch or invalid session identifier")
        peer = self._lanes[self._peer(kind)]
        if peer.session and binding.session_id == peer.session.session_id:
            fail("worker session collides with peer session")
        completed = envelope.exit_code == 0 and envelope.completed
        if completed and envelope.phase is Phase.REVIEW:
            summary = pending.peer_summary
            true_findings = {(t.test_id, t.expected_sha256, t.observed_sha256)
                             for t in summary.tests if t.outcome is Outcome.FAIL}
            for finding in envelope.payload.findings:
                if (finding.test_id, finding.expected_sha256, finding.observed_sha256) not in true_findings:
                    fail("finding does not cite independently verified evidence")
        elif completed:
            self._verify_artifacts(envelope.payload.artifacts)
        # From here all semantic input validation succeeded.
        self._clock = now_ms
        lane.session = binding
        if not completed:
            self._retire(kind, AttemptState.FAILED)
            fail("adapter did not complete successfully; no automatic replay")
        if envelope.phase is Phase.REVIEW:
            lane.reviewed = ReviewReport(pending.peer_summary.agent_id,
                                         pending.peer_summary.sequence, envelope.payload.findings)
        else:
            lane.candidate = envelope
            lane.verified = None  # A correction is not success until reverified.
        self._retire(kind, AttemptState.COMPLETE)

    def verify_candidate(self, evidence: VerifiedCandidate):
        """Only trusted outer caller may attest actual artifact checks and tests."""
        self._owner(self._clock)
        exact(evidence, VerifiedCandidate, "expected trusted typed evidence")
        lane = self._lanes[evidence.agent_id]
        c = lane.candidate
        if (c is None or lane.pending or lane.blocked or lane.verified is not None
                or evidence.task_id != self._task.task_id or evidence.task_sha256 != self._task.sha256
                or evidence.session_id != c.session_id or evidence.sequence != c.sequence
                or evidence.request_sha256 != c.request_sha256 or evidence.artifacts != c.payload.artifacts):
            fail("trusted evidence does not match current unverified candidate")
        self._verify_artifacts(evidence.artifacts)
        fixtures = {f.test_id: f.expected_sha256 for f in self._task.fixtures}
        if {t.test_id: t.expected_sha256 for t in evidence.tests} != fixtures:
            fail("trusted evidence must cover the exact public fixture set")
        lane.verified = evidence

    def expire(self, now_ms):
        self._owner(now_ms)
        self._clock = now_ms
        expired = []
        for kind in KINDS:
            lane = self._lanes[kind]
            if lane.pending and now_ms >= lane.pending.deadline_ms:
                self._retire(kind, AttemptState.TIMEOUT)
                expired.append(kind)
        return tuple(expired)

    def cancel(self, kind, now_ms):
        self._owner(now_ms)
        lane = self._lanes[worker(kind)]
        if not lane.pending:
            fail("no pending attempt to cancel")
        self._clock = now_ms
        self._retire(kind, AttemptState.CANCELLED)

    def confirm_recovery(self, kind, binding: SessionBinding, *, confirmed_stopped: bool,
                         independently_rechecked: VerifiedCandidate):
        """Explicit owner attestation ONLY; not a means to start or replay work.

        Initial interruption may have created unknown state; this coordinator
        never guesses or restarts. With known prior candidate and binding, the
        owner can confirm actual attempt stopped and independently recheck the
        last confirmed artifact and tests unchanged. Caller must then choose a
        real, independently verified feedback item or review, not repeat the
        retired sequence. No candidate/verification data is changed here.
        """
        self._owner(self._clock)
        lane = self._lanes[worker(kind)]
        if (type(binding) is not SessionBinding or type(confirmed_stopped) is not bool
                or not confirmed_stopped or not lane.blocked or lane.pending
                or lane.verified is None or lane.session is None or binding != lane.session
                or type(independently_rechecked) is not VerifiedCandidate
                or independently_rechecked != lane.verified):
            fail("recovery needs exact known session and trusted stopped attestation")
        lane.blocked = False

    def choose(self, kind):
        self._owner(self._clock)
        lane = self._lanes[worker(kind)]
        if (not self._both_verified() or any(l.pending or l.blocked for l in self._lanes.values())
                or any(t.outcome is not Outcome.PASS for t in lane.verified.tests)):
            fail("choice requires settled workers and an independently verified passing result")
        self._winner = kind
        return lane.verified


__all__ = ["Artifact", "ArtifactKind", "ArtifactPolicy", "AttemptState",
           "Candidate", "Coordinator", "Envelope", "Feedback", "Finding", "Fixture",
           "Invocation", "MAX_WIRE", "Outcome", "Phase", "ProtocolError",
           "PublicTask", "Record", "Review", "ReviewReport", "ReviewedSummary", "TestEvidence",
           "VerifiedCandidate", "WorkerLaunch", "WorkerSnapshot", "json_digest", "parse_envelope"]
