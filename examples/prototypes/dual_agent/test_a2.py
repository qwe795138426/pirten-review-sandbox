"""Independent deterministic A2 acceptance; uses fake adapters only."""
import os
import socket
import subprocess
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from solution import (ClientType, CodexWorkerConfig, ConfigurationError,
                      GeminiWorkerConfig, OwnerApproval, OwnerApprovals,
                      Protocol, WorkerKind, plan_directories)
from launch_plan import (TaskContext, SessionBinding, LaunchPlan, create_task,
                         confirm_session, preview_launch)

GID = "12345678-1234-4234-8234-123456789abc"
CID = "0199a213-81c0-7800-8aa1-bbab2a035a53"
OTHER = "22345678-1234-4234-8234-123456789abc"


def fixture(task="task-a", base="/temporary/approved", **changes):
    g = GeminiWorkerConfig("gemini-fixture", "gemini.example.invalid",
                           ClientType.GEMINI_CLI, "g-project", "GEMINI_API_KEY", "v1")
    c = CodexWorkerConfig("codex-fixture", "codex.example.invalid",
                          ClientType.CODEX_CLI, "c-project", "CODEX_API_KEY", "v1")
    if changes:
        g = replace(g, **changes)
    def approval(w):
        return OwnerApproval(w.worker_kind, w.model_id, w.hostname, w.client_type,
                             w.project_id, w.credential_variable, w.api_version, w.protocol)
    return create_task(task, g, c, OwnerApprovals(approval(g), approval(c)), base)


class Recorder:
    def __init__(self):
        self.calls = []
    def preview(self, plan, argv, public_env, credential_slot):
        self.calls.append((plan, argv, public_env, credential_slot))


class A2Acceptance(unittest.TestCase):
    def test_capture_gemini_start_and_resume(self):
        ctx, fake = fixture(), Recorder()
        p = preview_launch(ctx, WorkerKind.GEMINI, fake)
        self.assertEqual(p.operation, "start")
        self.assertEqual(fake.calls[-1][1], [
            "gemini", "--model", "gemini-fixture", "--output-format", "stream-json",
            "--sandbox", "--approval-mode", "default"])
        binding = confirm_session(p, GID)
        q = preview_launch(ctx, WorkerKind.GEMINI, fake, binding)
        self.assertEqual(q.operation, "resume")
        self.assertEqual(fake.calls[-1][1], p.argv + ["--resume", GID])
        self.assertEqual(confirm_session(q, GID), binding)
        self.assertEqual(q.cwd, p.cwd)
        self.assertEqual(q.state_dir, p.state_dir)
        self.assertEqual(len(fake.calls), 2)
    def test_capture_codex_start_and_resume(self):
        ctx, fake = fixture(), Recorder()
        p = preview_launch(ctx, WorkerKind.CODEX, fake)
        expected = ["codex", "--ask-for-approval", "on-request", "exec", "--json",
                    "--model", "codex-fixture", "--sandbox", "workspace-write",
                    "--cd", str(ctx.directories.codex.work_dir),
                    "-c", "sandbox_workspace_write.network_access=false",
                    "-c", "sandbox_workspace_write.writable_roots=[]",
                    "-c", "sandbox_workspace_write.exclude_tmpdir_env_var=true",
                    "-c", "sandbox_workspace_write.exclude_slash_tmp=true",
                    "-c", 'web_search="disabled"',
                    "-c", 'shell_environment_policy.inherit="none"']
        self.assertEqual(fake.calls[-1][1], expected + ["-"])
        binding = confirm_session(p, CID)
        q = preview_launch(ctx, WorkerKind.CODEX, fake, binding)
        self.assertEqual(fake.calls[-1][1], expected + ["resume", CID, "-"])
        self.assertEqual(confirm_session(q, CID), binding)
        self.assertEqual(q.cwd, p.cwd)
        self.assertNotIn("--last", q.argv)
        self.assertNotIn("--ephemeral", q.argv)
        self.assertNotIn("--danger-full-access", q.argv)
        self.assertFalse(any("bypass" in x or "yolo" in x for x in q.argv))
    def test_sterile_environment_and_exact_transport_metadata(self):
        ctx, fake = fixture(), Recorder()
        for kind, name, key in ((WorkerKind.GEMINI, "GEMINI_API_KEY", "GEMINI_CLI_HOME"),
                                (WorkerKind.CODEX, "CODEX_API_KEY", "CODEX_HOME")):
            with self.subTest(kind=kind):
                p = preview_launch(ctx, kind, fake)
                _, argv, env, slot = fake.calls[-1]
                self.assertIs(type(argv), list)
                self.assertEqual(slot, name)
                self.assertNotIn(name, env)
                self.assertNotIn(name, argv)
                self.assertEqual(env[key], str(p.state_dir))
                self.assertEqual(env["HOME"], str(p.state_dir))
                self.assertEqual(env["TMPDIR"], str(p.state_dir/"tmp"))
                self.assertEqual(set(env), {
                    "PATH","HOME","TMPDIR","XDG_CONFIG_HOME","XDG_CACHE_HOME",
                    "XDG_DATA_HOME","LANG","TERM","NO_COLOR",key})
                self.assertEqual(p.transport.hostname, p.config.hostname)
                self.assertEqual(p.transport.protocol, Protocol.HTTPS)
                self.assertEqual(p.transport.api_version, "v1")
                self.assertEqual(p.transport.credential_name, name)
                self.assertEqual(p.transport.client, p.config.client_type)
                self.assertEqual(p.transport.model_id, p.config.model_id)
                self.assertTrue(p.transport.requires_runtime_verification)
                self.assertEqual(p.stdin_mode, "approved-utf8-prompt-non-tty")
    def test_returned_mutable_args_do_not_modify_plan(self):
        p = LaunchPlan(fixture(), WorkerKind.CODEX)
        argv, env = p.argv, p.public_env
        argv.append("--unsafe")
        env["HOME"] = "/unexpected"
        self.assertNotIn("--unsafe", p.argv)
        self.assertEqual(p.public_env["HOME"], str(p.state_dir))
    def test_cross_task_and_role_session_rejected_before_adapter(self):
        ctx, fake = fixture(), Recorder()
        g = confirm_session(LaunchPlan(ctx, WorkerKind.GEMINI), GID)
        for other, kind in ((ctx, WorkerKind.CODEX),
                            (fixture("task-b"), WorkerKind.GEMINI),
                            (fixture(base="/other/approved"), WorkerKind.GEMINI),
                            (fixture(model_id="changed-fixture"), WorkerKind.GEMINI)):
            with self.subTest(task=other.task_id,kind=kind), self.assertRaises(ConfigurationError):
                preview_launch(other, kind, fake, g)
        self.assertEqual(fake.calls, [])
        with self.assertRaises(ConfigurationError):
            confirm_session(LaunchPlan(ctx, WorkerKind.GEMINI, g), OTHER)
    def test_invalid_or_ambiguous_session_ids(self):
        ctx = fixture()
        for kind in (WorkerKind.GEMINI, WorkerKind.CODEX):
            for bad in ("", "latest", "1", "--last", GID.upper(), GID+" ",
                        GID.replace("-", ""), "00000000-0000-0000-0000-000000000000",
                        "{"+GID+"}", "12345678-1234-4234-1234-123456789abc", 1, None):
                with self.subTest(kind=kind,bad=bad), self.assertRaises(ConfigurationError):
                    confirm_session(LaunchPlan(ctx,kind), bad)
    def test_distinct_project_and_task_paths(self):
        a,b=fixture("task-a"),fixture("task-b")
        paths=lambda x:{p for d in x.directories.workers for p in (d.work_dir,d.state_dir)}
        self.assertEqual(len(paths(a)),4)
        self.assertFalse(paths(a)&paths(b))
        for p in paths(a):
            for q in paths(a)-{p}:
                self.assertFalse(p.is_relative_to(q))
        with self.assertRaises(ConfigurationError):
            replace(a,directories=b.directories)
        # A1 pair root without task namespace cannot be substituted.
        wrong=plan_directories(a.gemini,a.codex,a.approvals,a.trusted_base)
        with self.assertRaises(ConfigurationError):
            replace(a,directories=wrong)
    def test_invalid_metadata_and_credential_collision(self):
        for fields in ({"model_id":"auto"},{"model_id":"model;echo"},{"project_id":"../peer"},
                       {"credential_variable":"NO_COLOR"},{"credential_variable":"PATH"},
                       {"credential_variable":"GOOGLE_GEMINI_BASE_URL"},
                       {"credential_variable":"GEMINI_SANDBOX"},
                       {"credential_variable":"OPENAI_BASE_URL"},
                       {"credential_variable":"NAME=synthetic"},{"hostname":"host.invalid."},
                       {"protocol":"http"},{"client_type":ClientType.CODEX_CLI}):
            with self.subTest(fields=fields), self.assertRaises(ConfigurationError):
                fixture(**fields)
        for task in ("../peer","--flag","task;echo",""):
            with self.subTest(task=task),self.assertRaises(ConfigurationError):
                fixture(task)
        ctx=fixture()
        with self.assertRaises(ConfigurationError):
            replace(ctx,gemini=replace(ctx.gemini,hostname="unapproved.invalid"))
        with self.assertRaises(ConfigurationError):
            replace(ctx,gemini=replace(ctx.gemini,api_version="v9"))
        with self.assertRaises(ConfigurationError):
            LaunchPlan(ctx,"gemini")
    def test_pure_no_process_network_fs_or_env_read(self):
        fake, sentinel = Recorder(), "synthetic-fixture-not-a-key"
        with patch.object(os, "environ", {"UNRELATED_TEST_VAR":sentinel}), \
                patch.object(os, "getenv", side_effect=AssertionError("env read")), \
                patch.object(os, "system", side_effect=AssertionError("process launch")), \
                patch.object(subprocess, "Popen", side_effect=AssertionError("process launch")), \
                patch.object(socket, "socket", side_effect=AssertionError("network")), \
                patch.object(Path, "mkdir", side_effect=AssertionError("filesystem write")), \
                patch.object(Path, "resolve", side_effect=AssertionError("filesystem read")), \
                patch.object(Path, "open", side_effect=AssertionError("filesystem IO")):
            ctx=fixture()
            for kind in (WorkerKind.GEMINI,WorkerKind.CODEX):
                p=preview_launch(ctx,kind,fake)
                self.assertNotIn(sentinel,repr(fake.calls[-1]))
                self.assertNotIn("UNRELATED_TEST_VAR",p.public_env)
    def test_adapter_exception_propagates_without_retry(self):
        class Failing(Recorder):
            def preview(self,*args):
                super().preview(*args)
                raise RuntimeError("synthetic preview failure")
        fake=Failing()
        with self.assertRaisesRegex(RuntimeError,"synthetic preview failure"):
            preview_launch(fixture(),WorkerKind.CODEX,fake)
        self.assertEqual(len(fake.calls),1)
