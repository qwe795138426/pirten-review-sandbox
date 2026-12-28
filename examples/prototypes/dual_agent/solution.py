"""Typed, offline planning primitives for two independently isolated workers.

This module validates owner-approved metadata and returns a pure directory plan.
It deliberately does not build commands, environments, resume instructions, or
perform filesystem, network, or credential operations.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Optional, Tuple, Union


class ConfigurationError(ValueError):
    """Raised when worker metadata is malformed or not explicitly approved."""


class WorkerKind(str, Enum):
    GEMINI = "gemini"
    CODEX = "codex"


class ClientType(str, Enum):
    GEMINI_CLI = "gemini-cli"
    CODEX_CLI = "codex-cli"


class Protocol(str, Enum):
    HTTPS = "https"


_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\Z")
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\Z")
_CREDENTIAL_NAME = re.compile(r"[A-Z][A-Z0-9_]*\Z")
_MAX_TEXT = 128

# Credential slots must not replace the runtime's own isolation and loader
# settings. The trusted launcher must also reject collisions with its complete
# fixed environment and approve the exact credential name before injection.
_RESERVED_ENV_NAMES = frozenset({
    "PATH", "HOME", "SHELL", "TMP", "TEMP", "TMPDIR", "PWD", "OLDPWD",
    "ENV", "IFS", "CDPATH", "LANG", "USER", "LOGNAME", "TERM",
    "CODEX_HOME", "GEMINI_HOME", "GEMINI_CLI_HOME",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "GOOGLE_APPLICATION_CREDENTIALS",
    "RUST_LOG", "RUST_BACKTRACE",
})
_RESERVED_ENV_PREFIXES = (
    "LD_", "DYLD_", "PYTHON", "NODE_", "BASH_", "GIT_CONFIG", "XDG_",
    "SSL_", "SSH_", "LC_", "DOCKER_", "OPENSSL_", "CURL_", "REQUESTS_",
)


def _error(field: str, reason: str) -> None:
    raise ConfigurationError(f"{field}: {reason}")


def _enum(value: object, enum_type: type[Enum], field: str) -> None:
    if not isinstance(value, enum_type):
        _error(field, "unsupported typed value")


def _identifier(value: object, field: str) -> None:
    if not isinstance(value, str) or not value:
        _error(field, "must be a non-empty identifier")
    if len(value) > _MAX_TEXT or ".." in value:
        _error(field, "contains a traversal or length violation")
    if not _IDENTIFIER.fullmatch(value):
        _error(field, "contains an unsafe character")


def _hostname(value: object) -> None:
    if not isinstance(value, str) or not value or len(value) > 253:
        _error("hostname", "must be a non-empty hostname")
    if any(character.isspace() for character in value):
        _error("hostname", "contains whitespace")
    labels = value.split(".")
    if (len(labels) < 2 or not any("a" <= char <= "z" for char in labels[-1])
            or any(len(label) > 63 or not _HOST_LABEL.fullmatch(label) for label in labels)):
        _error("hostname", "must be a canonical DNS hostname, not an IP or local alias")


def _credential_name(value: object) -> None:
    if not isinstance(value, str) or not value:
        _error("credential_variable", "must be a variable name, not a value")
    if len(value) > _MAX_TEXT or not _CREDENTIAL_NAME.fullmatch(value):
        _error("credential_variable", "must contain only uppercase variable-name characters")
    if value in _RESERVED_ENV_NAMES or value.startswith(_RESERVED_ENV_PREFIXES):
        _error("credential_variable", "is reserved for runtime configuration")


def _validate_worker_fields(
    *,
    kind: WorkerKind,
    model_id: object,
    hostname: object,
    client_type: object,
    project_id: object,
    credential_variable: object,
    api_version: object,
    protocol: object,
) -> None:
    _enum(kind, WorkerKind, "worker_kind")
    _identifier(model_id, "model_id")
    _hostname(hostname)
    _enum(client_type, ClientType, "client_type")
    expected_client = (
        ClientType.GEMINI_CLI
        if kind is WorkerKind.GEMINI
        else ClientType.CODEX_CLI
    )
    if client_type is not expected_client:
        _error("client_type", "does not match the worker kind")
    _identifier(project_id, "project_id")
    _credential_name(credential_variable)
    if api_version is not None:
        _identifier(api_version, "api_version")
    _enum(protocol, Protocol, "protocol")
    if protocol is not Protocol.HTTPS:
        _error("protocol", "is not supported")


@dataclass(frozen=True)
class GeminiWorkerConfig:
    """Nonsecret, typed configuration for one Gemini CLI worker."""

    model_id: str
    hostname: str
    client_type: ClientType
    project_id: str
    credential_variable: str
    api_version: Optional[str] = None
    protocol: Protocol = Protocol.HTTPS

    @property
    def worker_kind(self) -> WorkerKind:
        return WorkerKind.GEMINI

    def __post_init__(self) -> None:
        _validate_worker_fields(
            kind=WorkerKind.GEMINI,
            model_id=self.model_id,
            hostname=self.hostname,
            client_type=self.client_type,
            project_id=self.project_id,
            credential_variable=self.credential_variable,
            api_version=self.api_version,
            protocol=self.protocol,
        )


@dataclass(frozen=True)
class CodexWorkerConfig:
    """Nonsecret, typed configuration for one Codex CLI worker."""

    model_id: str
    hostname: str
    client_type: ClientType
    project_id: str
    credential_variable: str
    api_version: Optional[str] = None
    protocol: Protocol = Protocol.HTTPS

    @property
    def worker_kind(self) -> WorkerKind:
        return WorkerKind.CODEX

    def __post_init__(self) -> None:
        _validate_worker_fields(
            kind=WorkerKind.CODEX,
            model_id=self.model_id,
            hostname=self.hostname,
            client_type=self.client_type,
            project_id=self.project_id,
            credential_variable=self.credential_variable,
            api_version=self.api_version,
            protocol=self.protocol,
        )


WorkerConfig = Union[GeminiWorkerConfig, CodexWorkerConfig]


@dataclass(frozen=True)
class OwnerApproval:
    """One exact owner-approved worker configuration, without a secret value."""

    kind: WorkerKind
    model_id: str
    hostname: str
    client_type: ClientType
    project_id: str
    credential_variable: str
    api_version: Optional[str] = None
    protocol: Protocol = Protocol.HTTPS

    def __post_init__(self) -> None:
        _validate_worker_fields(
            kind=self.kind,
            model_id=self.model_id,
            hostname=self.hostname,
            client_type=self.client_type,
            project_id=self.project_id,
            credential_variable=self.credential_variable,
            api_version=self.api_version,
            protocol=self.protocol,
        )


@dataclass(frozen=True)
class OwnerApprovals:
    """The two explicit approvals required before a pair can be planned."""

    gemini: OwnerApproval
    codex: OwnerApproval

    def __post_init__(self) -> None:
        if not isinstance(self.gemini, OwnerApproval):
            _error("gemini_approval", "must be an OwnerApproval")
        if not isinstance(self.codex, OwnerApproval):
            _error("codex_approval", "must be an OwnerApproval")
        if self.gemini.kind is not WorkerKind.GEMINI:
            _error("gemini_approval", "has the wrong worker kind")
        if self.codex.kind is not WorkerKind.CODEX:
            _error("codex_approval", "has the wrong worker kind")


@dataclass(frozen=True)
class WorkerDirectories:
    """Distinct paths assigned to one worker; no path is created here."""

    worker_kind: WorkerKind
    work_dir: Path
    state_dir: Path

    def __post_init__(self) -> None:
        _enum(self.worker_kind, WorkerKind, "worker_kind")
        if not isinstance(self.work_dir, Path) or not isinstance(self.state_dir, Path):
            _error("directory", "must be a pathlib.Path")
        _plan_root(self.work_dir)
        _plan_root(self.state_dir)
        if (self.work_dir.is_relative_to(self.state_dir)
                or self.state_dir.is_relative_to(self.work_dir)):
            _error("directory", "work and state paths must be disjoint, not nested")


@dataclass(frozen=True)
class DirectoryPlan:
    """Pure pair plan rooted at the pair-specific project namespace."""

    root: Path
    workers: Tuple[WorkerDirectories, WorkerDirectories]

    def __post_init__(self) -> None:
        if not isinstance(self.root, Path):
            _error("root", "must be a pathlib.Path")
        _plan_root(self.root)
        if type(self.workers) is not tuple or len(self.workers) != 2:
            _error("workers", "must contain exactly two workers in an immutable tuple")
        if any(type(worker) is not WorkerDirectories for worker in self.workers):
            _error("workers", "must contain typed WorkerDirectories")
        kinds = tuple(worker.worker_kind for worker in self.workers)
        if set(kinds) != {WorkerKind.GEMINI, WorkerKind.CODEX}:
            _error("workers", "must contain one Gemini and one Codex worker")
        for worker in self.workers:
            expected_work = self.root / worker.worker_kind.value / "work"
            expected_state = self.root / worker.worker_kind.value / "state"
            if worker.work_dir != expected_work or worker.state_dir != expected_state:
                _error("workers", "paths do not belong to the declared plan root")
        paths = tuple(
            path
            for worker in self.workers
            for path in (worker.work_dir, worker.state_dir)
        )
        if len(set(paths)) != len(paths):
            _error("workers", "writable directories must all be distinct")

    @property
    def gemini(self) -> WorkerDirectories:
        return self.for_worker(WorkerKind.GEMINI)

    @property
    def codex(self) -> WorkerDirectories:
        return self.for_worker(WorkerKind.CODEX)

    def for_worker(self, kind: WorkerKind) -> WorkerDirectories:
        _enum(kind, WorkerKind, "worker_kind")
        for worker in self.workers:
            if worker.worker_kind is kind:
                return worker
        _error("worker_kind", "is not present in this pair")
        raise AssertionError("unreachable")


ISOLATION_ASSUMPTIONS = (
    "A trusted adapter creates each planned directory with private permissions.",
    "The adapter must securely canonicalize and validate actual paths, reject links or aliases, and prevent reuse across tasks; this is only a lexical plan.",
    "The owner controls worker identity, host mounts, and the approved transport.",
    "A worker cannot read or write the other worker's work or state directory.",
    "This plan is not a security boundary and performs no filesystem or network action.",
)


def _config_for_kind(config: WorkerConfig, kind: WorkerKind) -> None:
    if kind is WorkerKind.GEMINI and not isinstance(config, GeminiWorkerConfig):
        _error("config", "is not a GeminiWorkerConfig")
    if kind is WorkerKind.CODEX and not isinstance(config, CodexWorkerConfig):
        _error("config", "is not a CodexWorkerConfig")


def validate_worker(config: WorkerConfig, approval: OwnerApproval) -> None:
    """Require every config field to equal its exact owner approval."""

    if not isinstance(config, (GeminiWorkerConfig, CodexWorkerConfig)):
        _error("config", "must be a typed worker configuration")
    if not isinstance(approval, OwnerApproval):
        _error("approval", "must be an OwnerApproval")
    _config_for_kind(config, approval.kind)
    if config.worker_kind is not approval.kind:
        _error("approval", "has the wrong worker kind")
    fields = (
        ("model_id", config.model_id, approval.model_id),
        ("hostname", config.hostname, approval.hostname),
        ("client_type", config.client_type, approval.client_type),
        ("project_id", config.project_id, approval.project_id),
        ("credential_variable", config.credential_variable, approval.credential_variable),
        ("api_version", config.api_version, approval.api_version),
        ("protocol", config.protocol, approval.protocol),
    )
    for field, actual, expected in fields:
        if actual != expected:
            _error(field, "is not explicitly approved")


def validate_pair(
    gemini: GeminiWorkerConfig,
    codex: CodexWorkerConfig,
    approvals: OwnerApprovals,
) -> None:
    """Validate both typed workers against the two explicit approvals."""

    if not isinstance(approvals, OwnerApprovals):
        _error("approvals", "must be an OwnerApprovals pair")
    if not isinstance(gemini, GeminiWorkerConfig):
        _error("gemini", "must be a GeminiWorkerConfig")
    if not isinstance(codex, CodexWorkerConfig):
        _error("codex", "must be a CodexWorkerConfig")
    validate_worker(gemini, approvals.gemini)
    validate_worker(codex, approvals.codex)


def _plan_root(root: object) -> Path:
    if isinstance(root, Path):
        root_path = root
    elif isinstance(root, str):
        root_path = Path(root)
    else:
        _error("root", "must be a path")
    if root_path.anchor != "/" or root_path == Path("/"):
        _error("root", "must be an absolute non-root path with an unambiguous anchor")
    if "\x00" in str(root_path):
        _error("root", "contains a NUL character")
    for part in root_path.parts:
        if part == root_path.anchor:
            continue
        if part in (".", "..") or not _IDENTIFIER.fullmatch(part):
            _error("root", "contains traversal or shell-unsafe path text")
    return root_path


def plan_directories(
    gemini: GeminiWorkerConfig,
    codex: CodexWorkerConfig,
    approvals: OwnerApprovals,
    root: Union[str, Path],
) -> DirectoryPlan:
    """Validate the pair and plan four distinct paths in a project-pair namespace.

    The supplied root is the trusted base; the returned plan root is the
    pair-specific directory. Reusing the same pair IDs deliberately yields the
    same plan; independent tasks require distinct owner-approved IDs or bases.
    """

    validate_pair(gemini, codex, approvals)
    base = _plan_root(root)
    # Both project IDs contribute to all four directories, even when only one
    # worker project changes. Separate path components avoid concatenation
    # ambiguities and no filesystem action is performed here.
    root_path = base / ("gemini-" + gemini.project_id) / ("codex-" + codex.project_id)
    workers = (
        WorkerDirectories(
            WorkerKind.GEMINI,
            root_path / WorkerKind.GEMINI.value / "work",
            root_path / WorkerKind.GEMINI.value / "state",
        ),
        WorkerDirectories(
            WorkerKind.CODEX,
            root_path / WorkerKind.CODEX.value / "work",
            root_path / WorkerKind.CODEX.value / "state",
        ),
    )
    return DirectoryPlan(root_path, workers)


__all__ = [
    "ClientType",
    "CodexWorkerConfig",
    "ConfigurationError",
    "DirectoryPlan",
    "GeminiWorkerConfig",
    "ISOLATION_ASSUMPTIONS",
    "OwnerApproval",
    "OwnerApprovals",
    "Protocol",
    "WorkerConfig",
    "WorkerDirectories",
    "WorkerKind",
    "plan_directories",
    "validate_pair",
    "validate_worker",
]
