"""Single pinned CLI and immutable config. No workspace-controlled CLI cwd."""
import io
import json
import tokenize
import re
import tomllib
import uuid
from review import clean, TextRejected
from diagnostics import ExitEvidence

DIGEST="b8c20a7af7f4608bd02dea61981fa42de10e49101ae19bfa9bff1ed6bc400ec0"
DISABLED=("apps","plugins","daemon_auto_start","hooks","browser_use","computer_use",
          "unified_exec_tty","remote_plugin","workspace_dependencies","goals","view_image",
          "api_key_model_discovery","multi_agent","shell_snapshot","unbounded_connection_retries",
          "code_mode_host","skill_mcp_dependency_install","image_generation","sleep_tool")
FLAGS=["--no-daemon",*[o for f in DISABLED for o in ("--disable",f)]]
ENV=["HOME=/scratch","CODEX_HOME=/scratch/state","PATH=/bin:/usr/bin","SHELL=/bin/sh",
     "TMPDIR=/scratch","RAYON_NUM_THREADS=1","TOKIO_WORKER_THREADS=1","RUST_LOG=off",
     "MALLOC_ARENA_MAX=1","RUST_MIN_STACK=786432","HTTPS_PROXY=http://127.0.0.1:18888",
     "CODEX_PROXY_CERT=/fixture.crt","SSL_CERT_FILE=/fixture.crt"]
CONFIG='''model="gpt-6.3-astra"
model_provider="pirten"
model_reasoning_effort="high"
sqlite_home="/scratch/state"
web_search="disabled"
developer_instructions="""Work only on the independent algorithm exercise in spec.md.
Use exec_command with ordinary sh commands, python3 and tests. The working directory
for each command is /work. Use relative paths, no external access. Implement solution.py
and test_solution.py. Run the tests and report results and remaining issues concisely.
Use shell heredocs or Python for edits. Never call apply_patch. Commands do not persist an interactive stdin."""
[analytics]
enabled=false
[model_providers.pirten]
name="Pirten"
base_url="https://api.pirten.com/v1"
env_key="PIRTEN_API_KEY"
wire_api="responses"
supports_websockets=false
requires_openai_auth=false
request_max_retries=0
stream_max_retries=0
stream_idle_timeout_ms=420000
[shell_environment_policy]
inherit="none"
[shell_environment_policy.set]
PATH="/bin:/usr/bin"
HOME="/work"
TMPDIR="/work"
'''


def overrides(settings,prefix=""):
    # Only public constants from this module. Never put credentials in argv.
    for key,value in settings.items():
        path=prefix+key
        if isinstance(value,dict):
            yield from overrides(value,path+".")
        else:
            yield "-c"
            yield path+"="+json.dumps(value)


FLAGS.extend(overrides(tomllib.loads(CONFIG)))


def validate_features(data):
    settings={line.split()[0]:line.split()[-1] for line in data.decode().splitlines() if line.strip()}
    assert settings.get("shell_tool")==settings.get("unified_exec")=="true"
    assert all(settings.get(flag)=="false" for flag in DISABLED)


# Only reserved, non-routable literals for the independent Python exercise.
# No general URL, host, query, path or credential exception.
_FIXTURE_URLS=("https://gemini.example.invalid/v1beta","https://codex.example.invalid/v1")


_OPAQUE=re.compile(r"(?i)[a-z0-9_+/=-]{48,}")


def only_dividers(text):
    # Narrow exception for a standalone Python comment consisting solely of
    # a repeated dash or equals sign. Never exempt an identifier or a string.
    try:
        dividers={t.start[0] for t in tokenize.generate_tokens(io.StringIO(text).readline)
                  if t.type==tokenize.COMMENT and
                  re.fullmatch(r"[ \t]*#[ \t]*(?:={48,}|-{48,})[ \t]*\r?\n?",t.line)}
    except (SyntaxError,tokenize.TokenError,ValueError,OverflowError):
        return False
    return all(i in dividers for i,line in enumerate(text.split("\n"),1)
               if _OPAQUE.search(line))


class FixtureRejected(TextRejected):
    """Still rejected. The outer process only learns a boolean and a category."""


def synthetic_boundary(text):
    # Prove a narrow, literal length assertion at the original filter, before
    # dropping the source. No generic exemption for strings or identifiers.
    if "://" in text:
        return False
    for line in text.split("\n"):
        if not _OPAQUE.search(line):
            continue
        m=re.fullmatch(r"""[ \t]*assert len\((["'])(x{48,256})\1\) == ([0-9]{2,3})[ \t]*""",line)
        if not m or len(m[2])!=int(m[3]):
            return False
    return True


def safe_text(value,size=32768,*,source=False):
    if not isinstance(value,str):
        raise TextRejected("format")
    try:
        data=value.encode()
    except UnicodeError:
        raise TextRejected("utf8") from None
    text=clean(data,size,source=source)
    if re.search(r"(?i)amafloat",text):
        raise TextRejected("restricted_material")
    if re.search(r"(?i)PIRTEN_API_KEY",text):
        raise TextRejected("reserved_name")
    if re.search(r"(?i)offline-[a-f0-9]{32}|AIza[\w-]{35}",text):
        raise TextRejected("suspected_secret")
    # Accept variable names as data. Reject literal values even when short.
    if re.search(r"""(?ix)\b(?:[a-z0-9_]+_)?(?:api_key|access_token|auth_token|client_secret)
                   \b["']?\s*[:=]\s*(?:[rubf]{0,2}["'][^"'\s]|[a-z0-9_-]{12,})""",text):
        raise TextRejected("credential_assignment")
    if _OPAQUE.search(text) and not (source and only_dividers(text)):
        if source and synthetic_boundary(text):
            raise FixtureRejected("opaque_sequence")
        raise TextRejected("opaque_sequence")
    for match in re.finditer("://",text):
        start=match.start()-len("https")
        if not (source and start>=1 and any(
                text.startswith(q+url+q,start-1) for q in ("'",'"') for url in _FIXTURE_URLS)):
            raise TextRejected("url")
    return text


def safe_source(value):
    return safe_text(value,source=True)


class Stop(ValueError):
    """Only a fixed reason crosses the public diagnostic boundary."""
    codes=frozenset("""
        setup input isolation checkpoint_io restore_rejected worker_start cli_start cli_io cli_output_limit credential_output
        thread_identity event_limit tool_policy intercepted_file resource_limit
        writers_alive process_scan dispatch_integrity collector_io collector_exit
        collector_timeout collector_protocol gate_failed gate_timeout report_output
        cleanup_container cleanup_image session_ended internal_error
    """.split())

    def __init__(self,code):
        self.code=code if code in self.codes else "internal_error"
        super().__init__(self.code)


# Pinned CLI uses built-in metadata for this custom model. Preserve the
# public warning flag. No other error item is eligible for a test rewrite.
METADATA_NOTICE=("Model metadata for `gpt-6.3-astra` not found. Defaulting to fallback "
                 "metadata; this can degrade performance and cause issues.")


class Turn:
    """Retain only bounded validation state. Never publish raw tool records."""
    def __init__(self,expected):
        self.expected=expected
        self.thread=self.final=None
        self.started=self.completed=self.failed=self.warning=False
        self.issue=None
        self.evidence=ExitEvidence()
        self.metadata_notice=False
        self.revision_safe=True
        self.revisable_test=False
        self.commands={}
        self.no_exit=set()
        self.lines=self.done=self.messages=0
        self.tokens=None

    def observe(self,line,check=None):
        # Keep draining the bounded CLI on non-security format errors. Killing
        # the docker client on a callback exception can orphan the inner CLI.
        try:
            return self.feed(line,check)
        except Stop:
            raise
        except (ValueError,TypeError,KeyError,AttributeError,AssertionError,RecursionError):
            self.issue=self.issue or "event_invalid"

    def feed(self,line,check=None):
        self.lines+=1
        if self.lines>512 or len(line)>131072:
            raise Stop("event_limit")
        event=json.loads(line)
        kind=event["type"]
        if "item" in event:
            typ=event["item"]["type"]
            if typ=="file_change":
                raise Stop("intercepted_file")
            if typ not in ("command_execution","agent_message","error","reasoning"):
                raise Stop("tool_policy")
        if self.completed and kind!="thread.started":
            self.issue=self.issue or "event_invalid"
            return
        if kind=="thread.started":
            thread=event.get("thread_id")
            try:
                valid=str(uuid.UUID(thread))==thread and self.expected in (None,thread)
            except (TypeError,ValueError,AttributeError):
                valid=False
            if not valid or self.thread or self.lines!=1:
                raise Stop("thread_identity")
            self.thread=thread
        elif self.thread is None:
            raise Stop("thread_identity")
        elif kind=="turn.started":
            assert not self.started and not self.failed
            self.started=True
        elif kind=="turn.completed":
            assert self.started
            self.completed=True
            usage=event.get("usage")
            if isinstance(usage,dict):
                count=usage.get("input_tokens")
                if type(count) is int and 0<=count<=10**9:
                    self.tokens=count
        elif kind in ("turn.failed","error"):
            self.failed=True
            self.evidence.observe(event,check)
        else:
            if kind not in ("item.started","item.updated","item.completed"):
                self.issue=self.issue or "event_unknown"
                return
            assert not self.completed
            item=event["item"]
            typ=item["type"]
            # An exact-ID resume can include earlier command text and outputs.
            # Never enable a repair based on opaque or suspect visible history.
            for field in ("command","aggregated_output","text"):
                if field in item and item[field]!="":
                    try:
                        safe_text(item[field],131072)
                    except TextRejected:
                        self.revision_safe=False
            if typ=="command_execution":
                assert self.started
                key=item["id"]
                if kind=="item.started":
                    assert key not in self.commands
                    self.commands[key]=None
                    return dict(event="command_started",started=len(self.commands),completed=self.done)
                assert key in self.commands and self.commands[key] is None and key not in self.no_exit
                if kind=="item.completed":
                    code=item.get("exit_code")
                    if (code is None or code==-1) and item["status"]=="failed":
                        # No observed process exit. Do not invent a code or resume.
                        self.no_exit.add(key)
                        self.warning=True
                        return dict(event="command_unconfirmed",started=len(self.commands),
                                    completed=self.done,unconfirmed=len(self.no_exit))
                    assert type(code) is int and 0<=code<=255
                    assert item["status"]==("completed" if not code else "failed")
                    self.commands[key]=code
                    self.done+=1
                    return dict(event="command_completed",started=len(self.commands),
                                completed=self.done,exit_code=code)
            elif typ=="agent_message" and kind=="item.completed":
                self.final=item["text"]
                self.messages+=1
            elif typ=="error":
                if (kind=="item.completed" and not self.warning and not self.commands
                        and not self.messages and item.get("message")==METADATA_NOTICE):
                    self.metadata_notice=True
                else:
                    self.revision_safe=False
                self.warning=True
            else:
                assert typ in ("agent_message","reasoning")

    def problem(self):
        if self.issue:
            return self.issue
        if self.failed:
            return "turn_failed"
        if not self.completed or self.lines<4:
            return "event_incomplete"
        if self.done+len(self.no_exit)!=len(self.commands):
            return "command_incomplete"
        if self.no_exit:
            return "command_unconfirmed"
        if not self.expected and 0 not in self.commands.values():
            return "no_successful_command"
        if not isinstance(self.final,str):
            return "reply_missing"

    def finish(self):
        assert self.problem() is None
        return self.thread,dict(untrusted_reply=safe_text(self.final,16384),
                                command_exits=list(self.commands.values()),warning=self.warning)

    def partial(self,reason):
        assert reason in ("turn_deadline","cli_exit","turn_failed","event_unknown","event_invalid",
                          "event_incomplete","command_incomplete","command_unconfirmed",
                          "no_successful_command","reply_missing","reply_rejected",
                          "source_rejected","cli_resource","cli_no_transport")
        report=dict(status="partial_unverified",reason=reason,
                    command_exits=[v for v in self.commands.values() if v is not None],
                    pending=len(self.commands)-self.done-len(self.no_exit))
        if self.no_exit:
            report["unconfirmed"]=len(self.no_exit)
        return report


def parse(raw,expected):
    turn=Turn(expected)
    for line in raw.splitlines():
        turn.feed(line)
    return turn.finish()
