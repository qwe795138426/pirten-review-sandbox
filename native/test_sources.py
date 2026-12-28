"""Independent offline launch-plan examples. No access to rejected artifacts."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parent)]
import run
from profile import TextRejected,Stop,safe_text,safe_source
from checkpoint import Store
from review import clean

SCOPE={
    "solution.py":'''"""独立离线启动计划示例。"""
from dataclasses import dataclass

@dataclass(frozen=True)
class Plan:
    args: list[str]
    credential_env: str
    endpoint: str

def plans():
    return (
        Plan(["codex", "--ask-for-approval", "never", "exec", "--json"],
             "OPENAI_API_KEY", "https://codex.example.invalid/v1"),
        Plan(["gemini", "--output-format", "stream-json"],
             "GEMINI_API_KEY", "https://gemini.example.invalid/v1beta"),
    )
''',
    "test_solution.py":'''from solution import plans
codex, gemini = plans()
assert codex.args[1] == '--ask-for-approval'
assert codex.credential_env == 'OPENAI_API_KEY'
assert gemini.credential_env == 'GEMINI_API_KEY'
assert gemini.endpoint == 'https://gemini.example.invalid/v1beta'
assert codex.endpoint != gemini.endpoint
'''
}


class SourceTests(unittest.TestCase):
    def setUp(self):
        context=patch.dict(os.environ,{"PIRTEN_API_KEY":'synthetic-"marker'})
        context.start()
        self.addCleanup(context.stop)

    def test_scope_round_trip(self):
        with tempfile.TemporaryDirectory() as d,patch("builtins.print"):
            accepted,reasons=run.filter_sources(dict(files=SCOPE,rejected={}))
            self.assertEqual(accepted,SCOPE)
            self.assertFalse(reasons)
            store=Store(d,"scope",run.check_outputs)
            store.save(accepted)
            self.assertEqual(store.restore(store.path.name),SCOPE)
            report=dict(untrusted_sources=accepted)
            self.assertEqual(json.loads(run.checked_report(report)),report)

    def test_strict_non_source_and_reserved_name(self):
        option='"--ask-for-approval"'
        with self.assertRaises(TextRejected):
            clean(option.encode(),32768)
        for value in (option,'"https://codex.example.invalid/v1"'):
            with self.assertRaises(TextRejected):
                safe_text(value)
            self.assertEqual(safe_source(value),value)
        for text in ("OPENAI_API_KEY","GEMINI_API_KEY","GOOGLE_API_KEY","--output-format","测试✓"):
            self.assertEqual(safe_source(text),text)
        with self.assertRaisesRegex(TextRejected,"reserved_name"):
            safe_source("PIRTEN_API_KEY")

    def test_no_generic_exemption(self):
        for text in ('"--ask-for-approval-more"', '"sk-for-approval"',
                     '"--ask-for-approval"\n'+'sk-'+'z'*16,
                     'Bearer "--ask-for-approval"', 'ghp_'+'x'*20,
                     'github_pat_'+'x'*16, '-----BEGIN PRIVATE KEY-----',
                     'AIza'+'q'*35,'offline-'+'a'*32):
            with self.assertRaisesRegex(TextRejected,"suspected_secret"):
                safe_source(text)
        for suffix in ("?key=abc","#key","/extra","@other.invalid",":1234"):
            with self.assertRaisesRegex(TextRejected,"url"):
                safe_source('"https://codex.example.invalid/v1'+suffix+'"')
        for text in ("https://invalid","http://example.invalid","https://other.invalid",
                     '"https://codex.example.invalid/v1"\n"https://else.invalid"'):
            with self.assertRaisesRegex(TextRejected,"url"):
                safe_source(text)
        for text in ('GEMINI_API_KEY="opaque"', '{"OPENAI_API_KEY":"test-value"}',
                     "api_key = 'fixture'", "access_token: 'example'"):
            with self.assertRaisesRegex(TextRejected,"credential_assignment"):
                safe_source(text)

    def test_python_dividers_only(self):
        for char in "-=":
            divider="    # "+char*72
            self.assertEqual(safe_source(divider),divider)
            with self.assertRaisesRegex(TextRejected,"opaque_sequence"):
                safe_text(divider)
            for text in ('"""\n'+divider+'\n"""', 'x=1 '+divider,divider+'x',
                         divider+'\n'+'x'*48,divider+'\n"""',divider+'\n# '+('=-'*28)):
                with self.assertRaisesRegex(TextRejected,"opaque_sequence"):
                    safe_source(text)
            with self.assertRaisesRegex(TextRejected,"suspected_secret"):
                safe_source(divider+'\n# ghp_'+'x'*32)
            with self.assertRaisesRegex(TextRejected,"credential_assignment"):
                safe_source(divider+'\nGEMINI_API_KEY="fake"')
            with self.assertRaisesRegex(Stop,"credential_output"):
                run.filter_sources(dict(files={"solution.py":divider+'\n# synthetic-"marker'},rejected={}))

    def test_boundary_and_identifier_remain_strict(self):
        for text in ('x'*47,'model = "x" * 128','# '+'.'*72):
            self.assertEqual(safe_source(text),text)
        for text in ("def test_reject_resume_for_another_independent_worker_session(): pass",
                     'x'*47+'=1','key = "'+'a'*48+'"',
                     '# ZUx2klcAL0iLtV1g1GAo6gsMivL9GSeL/VWlPZ8/8z2aypVB'):
            with self.assertRaisesRegex(TextRejected,"opaque_sequence"):
                safe_source(text)

    def test_reasons(self):
        for value,reason in [("","empty"),("x"*32769,"size"),("x"*48,"opaque_sequence"),
                             ("a\\b\x00","control_character"),("\ud800","utf8"),
                             ("GPLv3","restricted_material"),("Melodia","restricted_material"),
                             ("AmaFloat","restricted_material")]:
            with self.assertRaisesRegex(TextRejected,reason):
                safe_source(value)
        with self.assertRaisesRegex(Stop,"credential_output"):
            run.filter_sources(dict(files={"solution.py":'synthetic-"marker'},rejected={}))

    def test_untrusted_reason_never_echoed(self):
        for invalid in (dict(files={},rejected={"solution.py":"private"}),
                        dict(files={},rejected={"other.py":"size"}),
                        dict(files=SCOPE,rejected={"solution.py":"size"})):
            with self.assertRaises(AssertionError):
                run.filter_sources(invalid)
        files,reasons=run.filter_sources(dict(files={"solution.py":SCOPE["solution.py"],
                            "test_solution.py":'GEMINI_API_KEY="do-not-emit"'},rejected={}))
        turn=run.Turn(None)
        reason,report=run.assemble(turn,"cli_exit",files,reasons)
        self.assertEqual(report["source_reasons"],{"test_solution.py":"credential_assignment"})
        self.assertNotIn("do-not-emit",run.checked_report(report))


if __name__=="__main__":
    unittest.main()
