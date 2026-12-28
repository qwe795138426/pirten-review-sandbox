"""A2: pure, typed dry-run launch plans; no process, filesystem or network IO.

A verified outer adapter is required before any real run. In particular, it
must resolve the owner-approved API dialect/base path and credential slot,
verify client binary/version/flags, check the real private directories, and
enforce host/mount/command isolation. This module cannot enforce those things.
"""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from typing import Optional, Protocol as AdapterProtocol
from uuid import UUID, RFC_4122

from solution import (
    ClientType, CodexWorkerConfig, ConfigurationError, DirectoryPlan,
    GeminiWorkerConfig, OwnerApprovals, Protocol, WorkerConfig,
    WorkerDirectories, WorkerKind, _credential_name, _identifier,
    _plan_root, plan_directories, validate_pair,
)


def _fail(reason: str) -> None:
    # Never interpolate caller data into diagnostics.
    raise ConfigurationError(reason)


def _kind(kind: WorkerKind) -> None:
    if type(kind) is not WorkerKind:
        _fail("worker kind must be a typed WorkerKind")


def _specific_model(config: WorkerConfig) -> None:
    # A1 already verifies syntax and exact owner approval. Do not implicitly
    # choose adaptive aliases when the outer task requires a concrete model.
    if config.model_id.lower() in {"auto", "latest", "default", "pro", "flash", "flash-lite"}:
        _fail("model must be a specific approved identifier, not an adaptive alias")


def _task_directories(task_id: str, gemini: GeminiWorkerConfig,
                      codex: CodexWorkerConfig, approvals: OwnerApprovals,
                      base: Path) -> DirectoryPlan:
    # Validate before reading typed metadata. Include every approved nonsecret
    # config field; role and project IDs remain distinct even when identical
    # model/host settings are used. No environment values are read or hashed.
    validate_pair(gemini, codex, approvals)
    metadata = [
        (config.worker_kind.value, config.model_id, config.hostname,
         config.protocol.value, config.client_type.value, config.api_version,
         config.project_id, config.credential_variable)
        for config in (gemini, codex)
    ]
    canonical = json.dumps(["launch-plan-config-v1", metadata],
                           ensure_ascii=True, separators=(",", ":")).encode("ascii")
    namespace = "config-" + sha256(canonical).hexdigest()
    return plan_directories(gemini, codex, approvals,
                            base / ("task-" + task_id) / namespace)


@dataclass(frozen=True)
class TaskContext:
    """A pair's task ID and exact owner-approved configuration/directory binding."""
    task_id: str
    gemini: GeminiWorkerConfig
    codex: CodexWorkerConfig
    approvals: OwnerApprovals
    trusted_base: Path
    directories: DirectoryPlan

    def __post_init__(self) -> None:
        _identifier(self.task_id, "task_id")
        if not isinstance(self.trusted_base, Path):
            _fail("trusted base must be a Path")
        base = _plan_root(self.trusted_base)
        validate_pair(self.gemini, self.codex, self.approvals)
        for config in (self.gemini, self.codex):
            _specific_model(config)
        expected = _task_directories(self.task_id, self.gemini, self.codex,
                                     self.approvals, base)
        if type(self.directories) is not DirectoryPlan or self.directories != expected:
            _fail("directory plan does not match the exact task and worker pair")
        # Test all generated public environment collisions before an adapter
        # ever receives a plan, including constants added in A2.
        for kind in (WorkerKind.GEMINI, WorkerKind.CODEX):
            _public_env(self.config(kind), self.directories.for_worker(kind))

    def config(self, kind: WorkerKind) -> WorkerConfig:
        _kind(kind)
        return self.gemini if kind is WorkerKind.GEMINI else self.codex


def create_task(task_id: str, gemini: GeminiWorkerConfig,
                codex: CodexWorkerConfig, approvals: OwnerApprovals,
                trusted_base: str | Path) -> TaskContext:
    _identifier(task_id, "task_id")
    base = _plan_root(trusted_base)
    dirs = _task_directories(task_id, gemini, codex, approvals, base)
    return TaskContext(task_id, gemini, codex, approvals, base, dirs)


def _session_id(value: object) -> str:
    # Both current official CLIs expose full UUIDs; deliberately forbid their
    # alternative name/index/latest selectors, and ambiguous normalization.
    if type(value) is not str or len(value) != 36:
        _fail("session ID must be a canonical full UUID")
    try:
        parsed = UUID(value)
    except (ValueError, AttributeError):
        _fail("session ID must be a canonical full UUID")
        raise AssertionError("unreachable")
    if str(parsed) != value or parsed.int == 0 or parsed.variant != RFC_4122:
        _fail("session ID must be a canonical non-nil RFC UUID")
    return value


@dataclass(frozen=True)
class SessionBinding:
    """Observed session ID from the trusted adapter, bound to the full task."""
    context: TaskContext
    kind: WorkerKind
    session_id: str

    def __post_init__(self) -> None:
        if type(self.context) is not TaskContext:
            _fail("session requires a typed task context")
        _kind(self.kind)
        _session_id(self.session_id)


@dataclass(frozen=True)
class TransportRequirement:
    """Metadata only: not a URL/dialect guess or a verified transport."""
    client: ClientType
    protocol: Protocol
    hostname: str
    model_id: str
    api_version: Optional[str]
    credential_name: str
    # A2 never sets an actual endpoint or invents provider authentication.
    # A nonstandard Gemini credential slot especially needs verified mapping.
    requires_runtime_verification: bool = True


_PROVIDER_RUNTIME_NAMES = frozenset({
    "GOOGLE_GENAI_API_VERSION", "GOOGLE_GEMINI_BASE_URL", "GOOGLE_VERTEX_BASE_URL",
    "GOOGLE_CLOUD_PROJECT", "GOOGLE_CLOUD_PROJECT_ID", "GOOGLE_CLOUD_LOCATION",
    "GEMINI_SANDBOX", "GEMINI_SANDBOX_IMAGE", "GEMINI_SANDBOX_PROXY_COMMAND",
    "GEMINI_SYSTEM_MD", "GEMINI_WRITE_SYSTEM_MD", "GEMINI_CLI_SYSTEM_SETTINGS_PATH",
    "OPENAI_BASE_URL", "OPENAI_API_BASE", "OPENAI_ORG_ID", "OPENAI_PROJECT_ID",
    "CODEX_INSTALL_DIR", "GEMINI_MODEL", "GEMINI_MODEL_NAME", "GEMINI_BASE_URL",
    "GEMINI_API_URL", "GEMINI_API_BASE_URL", "GEMINI_API_ENDPOINT", "GEMINI_API_VERSION",
    "GOOGLE_GENAI_USE_VERTEXAI", "GOOGLE_MODEL", "GOOGLE_GENAI_MODEL",
    "CODEX_MODEL", "CODEX_MODEL_PROVIDER", "CODEX_BASE_URL", "CODEX_API_BASE_URL",
    "OPENAI_MODEL", "OPENAI_ORGANIZATION", "OPENAI_PROJECT",
})


def _public_env(config: WorkerConfig, dirs: WorkerDirectories) -> dict[str, str]:
    state = dirs.state_dir
    values = {
        "PATH": "/usr/local/bin:/usr/bin:/bin",
        "HOME": str(state),
        "TMPDIR": str(state / "tmp"),
        "XDG_CONFIG_HOME": str(state / "config"),
        "XDG_CACHE_HOME": str(state / "cache"),
        "XDG_DATA_HOME": str(state / "data"),
        "LANG": "C.UTF-8",
        "TERM": "dumb",
        "NO_COLOR": "1",
    }
    values["GEMINI_CLI_HOME" if config.worker_kind is WorkerKind.GEMINI
           else "CODEX_HOME"] = str(state)
    _credential_name(config.credential_variable)
    if (config.credential_variable in values or config.credential_variable in _PROVIDER_RUNTIME_NAMES
            or config.credential_variable.startswith(("GEMINI_TELEMETRY_", "OTEL_", "SEATBELT_"))):
        _fail("credential variable collides with a fixed public environment name")
    return values


@dataclass(frozen=True)
class LaunchPlan:
    """Immutable source of a fresh argv list and sterile public environment.

    The caller must send a genuine approved prompt on non-TTY stdin. No
    credential value, inherited environment or user-supplied flags accepted.
    A resume plan does not prove a session exists: check it before launch.
    """
    context: TaskContext
    kind: WorkerKind
    session: Optional[SessionBinding] = None

    def __post_init__(self) -> None:
        if type(self.context) is not TaskContext:
            _fail("launch requires a typed task context")
        _kind(self.kind)
        if self.session is not None:
            if (type(self.session) is not SessionBinding or
                    self.session.context != self.context or self.session.kind is not self.kind):
                _fail("session belongs to a different task, worker or exact configuration")
            _session_id(self.session.session_id)

    @property
    def operation(self) -> str:
        return "resume" if self.session is not None else "start"

    @property
    def config(self) -> WorkerConfig:
        return self.context.config(self.kind)

    @property
    def directory(self) -> WorkerDirectories:
        return self.context.directories.for_worker(self.kind)

    @property
    def cwd(self) -> Path:
        return self.directory.work_dir

    @property
    def state_dir(self) -> Path:
        return self.directory.state_dir

    @property
    def stdin_mode(self) -> str:
        return "approved-utf8-prompt-non-tty"

    @property
    def credential_slot(self) -> str:
        return self.config.credential_variable

    @property
    def public_env(self) -> dict[str, str]:
        return _public_env(self.config, self.directory)

    @property
    def transport(self) -> TransportRequirement:
        c = self.config
        return TransportRequirement(c.client_type, c.protocol, c.hostname,
                                    c.model_id, c.api_version, c.credential_variable)

    @property
    def argv(self) -> list[str]:
        if self.kind is WorkerKind.GEMINI:
            # Non-TTY stdin triggers headless mode; no prompt or secret in argv.
            # Preserve sandbox and normal approval handling, never skip trust.
            args = ["gemini", "--model", self.config.model_id,
                    "--output-format", "stream-json", "--sandbox",
                    "--approval-mode", "default"]
            if self.session is not None:
                args += ["--resume", self.session.session_id]
            return args
        # Explicit work/sandbox options before resume per official docs. Do
        # not add extra writable roots, skip trust/rules, or create a new
        # session implicitly. A non-Git workdir may require adapter preflight.
        args = ["codex", "--ask-for-approval", "on-request", "exec", "--json",
                "--model", self.config.model_id,
                "--sandbox", "workspace-write", "--cd", str(self.cwd),
                "-c", "sandbox_workspace_write.network_access=false",
                "-c", "sandbox_workspace_write.writable_roots=[]",
                "-c", "sandbox_workspace_write.exclude_tmpdir_env_var=true",
                "-c", "sandbox_workspace_write.exclude_slash_tmp=true",
                "-c", 'web_search="disabled"',
                "-c", 'shell_environment_policy.inherit="none"']
        if self.session is not None:
            args += ["resume", self.session.session_id]
        return args + ["-"]


def confirm_session(plan: LaunchPlan, observed_id: str) -> SessionBinding:
    """Validate an adapter-observed full ID; resume cannot silently restart."""
    if type(plan) is not LaunchPlan:
        _fail("expected a typed launch plan")
    sid = _session_id(observed_id)
    if plan.session is not None:
        if sid != plan.session.session_id:
            _fail("resumed session ID differs from the exact existing session")
        return plan.session
    return SessionBinding(plan.context, plan.kind, sid)


class TrustedDryRunAdapter(AdapterProtocol):
    """Injected preview boundary only, never an executable credential adapter.

    A later owner-controlled real adapter must independently verify binary,
    CLI syntax, host/dialect/base path, credential NAME mapping, private
    directories, actual session existence/state and no unauthorized routes.
    Gemini uses API-key authentication/possible endpoint options specific
    to the installed client and must not assume arbitrary OpenAI-compatible
    URLs or credential aliases. Codex custom providers also need a verified
    provider configuration. Stop if sandbox or approval is unavailable.
    No agent command may receive the credential slot's value.
    """

    def preview(self, plan: LaunchPlan, argv: list[str],
                public_env: dict[str, str], credential_slot: str) -> None:
        """Inspect metadata only; must not start a process or retrieve a key."""
        ...


def preview_launch(context: TaskContext, kind: WorkerKind,
                   adapter: TrustedDryRunAdapter,
                   session: Optional[SessionBinding] = None) -> LaunchPlan:
    """Build and hand the exact argv list/env metadata to a trusted fake adapter."""
    plan = LaunchPlan(context, kind, session)
    adapter.preview(plan, plan.argv, plan.public_env, plan.credential_slot)
    return plan


__all__ = [
    "TaskContext", "SessionBinding", "TransportRequirement", "LaunchPlan",
    "TrustedDryRunAdapter", "create_task", "confirm_session", "preview_launch",
]
