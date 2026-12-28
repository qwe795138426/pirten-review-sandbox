"""Regression tests for deterministic full-config directory binding."""
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from solution import (ClientType, ConfigurationError, OwnerApproval,
                      OwnerApprovals, Protocol, WorkerKind)
from launch_plan import create_task, preview_launch, LaunchPlan, confirm_session
from test_a2 import fixture, Recorder, GID


def approved(config):
    return OwnerApproval(config.worker_kind, config.model_id, config.hostname,
                         config.client_type, config.project_id,
                         config.credential_variable, config.api_version,
                         config.protocol)


def changed(original, kind, **fields):
    g, c = original.gemini, original.codex
    if kind is WorkerKind.GEMINI:
        g = replace(g, **fields)
    else:
        c = replace(c, **fields)
    a = OwnerApprovals(approved(g), approved(c))
    return create_task(original.task_id, g, c, a, original.trusted_base)


def paths(ctx):
    return {p for w in ctx.directories.workers for p in (w.work_dir, w.state_dir)}


class ConfigBindingRegression(unittest.TestCase):
    def test_reserved_runtime_names_both_clients(self):
        original = fixture()
        for kind in (WorkerKind.GEMINI, WorkerKind.CODEX):
            for name in ("GEMINI_MODEL", "CODEX_MODEL", "GEMINI_BASE_URL",
                         "GEMINI_API_VERSION", "GOOGLE_GENAI_USE_VERTEXAI",
                         "CODEX_MODEL_PROVIDER", "OPENAI_MODEL",
                         "OPENAI_ORGANIZATION", "CODEX_BASE_URL"):
                with self.subTest(kind=kind,name=name), self.assertRaises(ConfigurationError):
                    changed(original, kind, credential_variable=name)
        # Ordinary explicitly approved credential NAMEs remain usable.
        self.assertEqual(changed(original, WorkerKind.GEMINI,
                                 credential_variable="CUSTOM_GEMINI_API_KEY").gemini.credential_variable,
                         "CUSTOM_GEMINI_API_KEY")
        self.assertEqual(changed(original, WorkerKind.CODEX,
                                 credential_variable="CUSTOM_CODEX_API_KEY").codex.credential_variable,
                         "CUSTOM_CODEX_API_KEY")

    def test_any_approved_config_change_rekeys_all_directories(self):
        original = fixture()
        cases = [
            {"model_id":"another-model"},
            {"hostname":"another.example.invalid"},
            {"api_version":"v2"},
            {"api_version":None},
            {"credential_variable":"CUSTOM_API_KEY"},
            {"project_id":"another-project"},
        ]
        for kind in (WorkerKind.GEMINI, WorkerKind.CODEX):
            for fields in cases:
                with self.subTest(kind=kind,fields=fields):
                    other = changed(original, kind, **fields)
                    self.assertFalse(paths(original)&paths(other))
                    self.assertEqual(other, changed(original,kind,**fields))

    def test_no_reuse_via_direct_context_construction(self):
        original = fixture()
        for kind in (WorkerKind.GEMINI, WorkerKind.CODEX):
            other = changed(original, kind, hostname="different.example.invalid")
            with self.subTest(kind=kind), self.assertRaises(ConfigurationError):
                replace(other, directories=original.directories)
            bound = confirm_session(LaunchPlan(original,kind), GID)
            fake = Recorder()
            with self.assertRaises(ConfigurationError):
                preview_launch(other,kind,fake,bound)
            self.assertEqual(fake.calls, [])

    def test_pure_stable_and_no_raw_metadata_path(self):
        with patch.object(Path,"mkdir",side_effect=AssertionError("write")), \
                patch.object(Path,"resolve",side_effect=AssertionError("read")), \
                patch.object(Path,"open",side_effect=AssertionError("IO")):
            a,b=fixture(),fixture()
            self.assertEqual(a.directories,b.directories)
            for kind in (WorkerKind.GEMINI,WorkerKind.CODEX):
                other=changed(a,kind,credential_variable="CUSTOM_SENTINEL_API_KEY")
                self.assertNotIn("CUSTOM_SENTINEL_API_KEY",str(other.directories.root))
                self.assertFalse(paths(a)&paths(other))

    def test_unsupported_client_protocol_still_rejected(self):
        original=fixture()
        for kind, wrong in ((WorkerKind.GEMINI,ClientType.CODEX_CLI),
                            (WorkerKind.CODEX,ClientType.GEMINI_CLI)):
            with self.subTest(kind=kind),self.assertRaises(ConfigurationError):
                changed(original,kind,client_type=wrong)
            with self.subTest(kind=kind),self.assertRaises(ConfigurationError):
                changed(original,kind,protocol="http")
