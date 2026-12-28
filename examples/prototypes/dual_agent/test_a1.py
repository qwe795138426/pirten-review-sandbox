import unittest
from dataclasses import replace
from pathlib import Path
from solution import *

class A1Acceptance(unittest.TestCase):
    def pair(self, gproj="g-task-a", cproj="c-task-a", **changes):
        g=GeminiWorkerConfig("gemini-fixture","gemini.example.invalid",ClientType.GEMINI_CLI,gproj,"GEMINI_API_KEY","v1")
        c=CodexWorkerConfig("codex-fixture","codex.example.invalid",ClientType.CODEX_CLI,cproj,"CODEX_API_KEY")
        if changes: g=replace(g,**changes)
        def approved(w):
            return OwnerApproval(w.worker_kind,w.model_id,w.hostname,w.client_type,w.project_id,w.credential_variable,w.api_version,w.protocol)
        return g,c,OwnerApprovals(approved(g),approved(c))
    def plan(self,*ids,root="/tmp/trusted-plan"):
        return plan_directories(*self.pair(*ids),root)
    def paths(self,p):
        return {w.work_dir for w in p.workers}|{w.state_dir for w in p.workers}

    def test_normal_pair_and_exact_approval(self):
        g,c,a=self.pair()
        validate_pair(g,c,a)
        for kwargs in ({"model_id":"other"},{"hostname":"other.invalid"},{"credential_variable":"OTHER_API_KEY"},{"project_id":"different"},{"api_version":"v2"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ConfigurationError):
                validate_worker(replace(g,**kwargs),a.gemini)
        p=self.plan()
        self.assertEqual(len(self.paths(p)),4)
        self.assertEqual(p,self.plan())
    def test_project_pair_namespace_changes_all_paths(self):
        original=self.plan()
        for g,c in (("g-task-b","c-task-b"),("g-task-a","c-task-b"),("g-task-b","c-task-a")):
            with self.subTest(g=g,c=c):
                self.assertFalse(self.paths(original)&self.paths(self.plan(g,c)))
    def test_workers_immutable_and_typed(self):
        p=self.plan()
        self.assertIsInstance(p.workers,tuple)
        with self.assertRaises(ConfigurationError):
            DirectoryPlan(p.root,list(p.workers))
        with self.assertRaises(ConfigurationError):
            DirectoryPlan(p.root,(p.gemini,object()))
    def test_direct_nested_worker_paths(self):
        for a,b in (("/tmp/work","/tmp/work/state"),("/tmp/state/work","/tmp/state")):
            with self.subTest(a=a,b=b), self.assertRaises(ConfigurationError):
                WorkerDirectories(WorkerKind.GEMINI,Path(a),Path(b))
    def test_reserved_env_names_rejected(self):
        for name in ("PATH","HOME","SHELL","TMPDIR","CODEX_HOME","HTTPS_PROXY","SSL_CERT_FILE","LD_PRELOAD","PYTHONPATH","NODE_OPTIONS","BASH_ENV","GIT_CONFIG_COUNT","XDG_CONFIG_HOME","GOOGLE_APPLICATION_CREDENTIALS"):
            with self.subTest(name=name), self.assertRaises(ConfigurationError):
                self.pair(credential_variable=name)
    def test_bad_credential_values_and_identifiers(self):
        for field,value in (("credential_variable","KEY=synthetic"),("credential_variable","sk-synthetic"),("credential_variable",""),("project_id","../peer"),("project_id","--flag"),("model_id","model;echo"),("api_version","v1/path"),("hostname","https://host.invalid"),("hostname","host.invalid."),("hostname","bad@host.invalid")):
            with self.subTest(field=field,value=value), self.assertRaises(ConfigurationError):
                self.pair(**{field:value})
    def test_dns_label_length_and_literal_address(self):
        for host in ("a"*64+".invalid","127.0.0.1","localhost","123"):
            with self.subTest(host=host), self.assertRaises(ConfigurationError):
                self.pair(hostname=host)
    def test_broad_or_ambiguous_roots_rejected(self):
        for root in ("/","//tmp/isolated","relative","/tmp/../out"):
            with self.subTest(root=root), self.assertRaises(ConfigurationError):
                self.plan(root=root)
    def test_pure_directory_planning(self):
        import unittest.mock as m
        with m.patch("pathlib.Path.mkdir",side_effect=AssertionError("unexpected creation")), m.patch("pathlib.Path.resolve",side_effect=AssertionError("unexpected resolution")):
            self.plan()
