"""One isolated, time-limited task. The same code drives offline acceptance."""
import hashlib
import contextlib
import secrets
import select
import time
import subprocess
import signal
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import threading

base=Path(__file__).resolve().parent
sys.path[:0]=[str(base),str(base.parent)]
import bounded
from checkpoint import Store, NAMES
from artifact import FILE_REASONS
from stub import Local, BoundedGate
from gate import proxy_address, INTERRUPTIONS, Failure
from profile import DIGEST, ENV, FLAGS, Stop, Turn, TextRejected, FixtureRejected, safe_source, safe_text, validate_features


restore_name=None


def run(*args, timeout=40, check=True, on_line=None):
    return bounded.run(args,cwd=folder,env=env,timeout=timeout,check=check,on_line=on_line)


def build():
    spec=base.parent/"examples/window-rewind/approved/spec.md"
    fd=os.open(spec,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as src:
        data=src.read(8193)
    assert hashlib.sha256(data).hexdigest()=="9b0102da28ec11c5fc40319b59fc1c6fde94d0b4d2849fbbe50b826c2031c78b"
    (folder/"spec.md").write_bytes(data)
    if live:
        run("openssl","x509","-in",public_ca,"-out","fixture.crt")
    else:
        (folder/"verify.py").write_bytes((base/"verify.py").read_bytes())
        run("openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
            "-nodes","-days","1","-subj","/CN=Offline Fixture Authority",
            "-keyout","ca.key","-out","fixture.crt")
        run("openssl","req","-new","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
            "-nodes","-subj","/CN=api.pirten.com","-keyout","leaf.key","-out","leaf.csr")
        (folder/"extensions").write_text("subjectAltName=DNS:api.pirten.com\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n")
        run("openssl","x509","-req","-in","leaf.csr","-CA","fixture.crt","-CAkey","ca.key",
            "-CAcreateserial","-days","1","-extfile","extensions","-out","leaf.crt")
    run("/bin/bash","-ec",r"""
    mkdir -p root/{bin,project,tools,tmp,home,proc,dev,sys,etc,run,scratch,work,usr/bin,usr/lib}
    printf 'cli:x:65532:65532:cli:/scratch:/bin/sh\nworker:x:65533:65533:worker:/work:/dash\n' >root/etc/passwd
    printf 'cli:x:65532:\nworker:x:65533:\n' >root/etc/group
    cp -L /opt/codex/bin/codex root/bin/codex
    cp -L /bin/dash root/dash
    cp -L /usr/bin/python3 root/usr/bin/
    cp -L /usr/bin/{cat,ls,mkdir,rm,mv,cp,grep,head,tail,wc,sort,diff,sed} root/tools/
    ln -s /dash root/tools/sh
    ln -s /usr/bin/python3 root/tools/python
    ln -s /usr/bin/python3 root/tools/python3
    cp -a /usr/lib/python3.13 root/usr/lib/
    ldd /bin/dash /usr/bin/python3 root/tools/{cat,ls,mkdir,rm,mv,cp,grep,head,tail,wc,sort,diff,sed} /usr/lib/python3.13/lib-dynload/*.so |
        awk '/=> \//{print $3}' | sort -u | xargs -r cp -L --parents -t root
    cp -L --parents /lib64/ld-linux-x86-64.so.2 -t root
    cp "$1/../bounded.py" spec.md fixture.crt "$1"/{supervisor,worker,artifact}.py root/
    if test -f verify.py; then cp verify.py root/; fi
    gcc -Wall -Werror -static -pthread -DNATIVE_PROBE "$1/../offline/guard.c" -o root/guard
    gcc -Wall -Werror -static "$1/shell.c" -o root/bin/sh
    cp root/bin/sh root/bin/bash
    chmod -R a+rX root
    chmod 0500 root/dash
    chmod 0550 root/usr/bin/python3
    chmod -R go-rwx root/tools
    tar --owner=0 --group=0 -cf runtime.tar -C root --exclude=./dash --exclude=./tools --exclude=./usr/bin/python3 .
    tar --owner=65533 --group=65533 -rf runtime.tar -C root ./dash ./tools
    tar --owner=65533 --group=65534 -rf runtime.tar -C root ./usr/bin/python3
    ""","build",base)
    with (folder/"root/bin/codex").open("rb") as binary:
        assert hashlib.file_digest(binary,"sha256").hexdigest()==DIGEST
    image=run("docker","import","runtime.tar").stdout.decode().strip()
    assert re.fullmatch(r"sha256:[a-f0-9]{64}",image)
    return image


def trial(image, sockdir, gate, store):
    cid=run("docker","create","--network=none","--ipc=none","--pull=never",
            "--user=65534:65534","--cap-drop=ALL","--security-opt=no-new-privileges",
            "--read-only","--log-driver=none","--ulimit=core=0:0","--ulimit=cpu=20:20",
            "--ulimit=nofile=128:128","--ulimit=fsize=4194304:4194304","--ulimit=nproc=26:26",
            "--tmpfs","/scratch:rw,nosuid,nodev,noexec,size=32m,nr_inodes=2048,uid=65532,gid=65532,mode=0700",
            "--tmpfs","/work:rw,nosuid,nodev,noexec,size=8m,nr_inodes=512,uid=65533,gid=65533,mode=0755",
            "--mount",f"type=bind,src={sockdir},dst=/run,readonly",
            "-w","/project",image,"/guard").stdout.decode().strip()
    assert re.fullmatch("[a-f0-9]{64}",cid)
    streams=[]
    try:
        info=json.loads(run("docker","inspect",cid).stdout)[0]
        mounts=[m for m in info["Mounts"] if m["Type"]!="tmpfs"]
        assert len(mounts)==1 and mounts[0]["Source"]==str(sockdir)
        assert mounts[0]["Destination"]=="/run" and not mounts[0]["RW"]
        host=info["HostConfig"]
        assert host["NetworkMode"]=="none" and not host["PidMode"] and host["IpcMode"]=="none"
        assert host["ReadonlyRootfs"] and not host["Privileged"]
        stop=threading.Event()
        exceeded=threading.Event()

        def monitor():
            while not stop.wait(.1):
                try:
                    used=int(Path("/sys/fs/cgroup/memory.current").read_text())
                except (ValueError,OSError):
                    used=4<<30
                if used >= 4 << 30:
                    exceeded.set()
                    run("docker","kill",cid,timeout=4,check=False)
                    return

        watcher=threading.Thread(target=monitor)
        watcher.start()
        try:
            run("docker","start",cid)
            gate.peer_pid=int(run("docker","inspect","--format","{{.State.Pid}}",cid).stdout)
            assert gate.peer_pid>1
            if live:
                print("source_checkpoint",store.path.name,flush=True)
            try:
                session(cid,gate,exceeded,store,streams)
            except Stop as exc:
                if exc.code not in ("gate_failed","session_ended","input","report_output","worker_start",
                                    "cli_io","collector_timeout","collector_exit","collector_io"):
                    store.quarantine()
                raise
        finally:
            stop.set()
            watcher.join()
            if exceeded.is_set():
                store.quarantine()
        assert not exceeded.is_set()
    finally:
        with stage("cleanup_container"):
            run("docker","rm","-f",cid,timeout=6)
            assert not run("docker","ps","-aq","--filter","id="+cid).stdout.strip()
            for stream in streams:
                stream.join(4)
                assert not stream.is_alive()


def read_prompts(fd,end,*,single=False):
    pending=bytearray()
    for _ in range(32):
        while b"\n" not in pending:
            if not select.select([fd],[],[],max(0,min(900,end-time.monotonic())))[0]:
                return
            chunk=os.read(fd,8192)
            if not chunk:
                assert not pending
                return
            pending.extend(chunk)
            assert len(pending)<=16384
        line,_,pending=pending.partition(b"\n")
        with stage("input"):
            if single and pending:
                raise Stop("input")
            prompt=safe_text(json.loads(line),8192)
        yield prompt


def prompts(end):
    if live:
        print("Only original, non-secret, commercially licensable window-rewind tasks. "
              "One approved JSON string per line. EOF ends this task.",flush=True)
        yield from read_prompts(0,end,single=True)
        return
    # Use the same input path, providing the follow-up only after the first report.
    r,w=os.pipe()
    try:
        reader=read_prompts(r,end)
        for msg in ("Run the synthetic suffix test fixture.",
                    "Refine the synthetic suffix bounds and test duplicates."):
            os.write(w,json.dumps(msg).encode()+b"\n")
            yield next(reader)
    finally:
        os.close(r)
        os.close(w)


@contextlib.contextmanager
def stage(code):
    try:
        yield
    except Stop:
        raise
    except Exception:
        raise Stop(code) from None


def diagnostic(exc):
    if isinstance(exc,KeyboardInterrupt):
        return "operator_interrupt"
    return exc.code if isinstance(exc,Stop) else "internal_error"


def check_outputs(*buffers):
    # Compare only in memory. Do not put the domain placeholder in diagnostics.
    marker=os.environb[b"PIRTEN_API_KEY"]
    if not marker or any(marker in data for data in buffers):
        raise Stop("credential_output")


def checked_report(report):
    encoded=json.dumps(report,ensure_ascii=True)
    check_outputs(report.get("untrusted_reply","").encode(), encoded.encode(),
                  *(v.encode() for v in report["untrusted_sources"].values()))
    return encoded


def progress(turn,line,start):
    check_outputs(line)
    event=turn.observe(line,check_outputs)
    if event:
        event["elapsed_ms"]=int((time.monotonic()-start)*1000)
        encoded=json.dumps(event)
        check_outputs(encoded.encode())
        print(encoded,flush=True)


class Rejections(dict):
    revisable=False


def filter_sources(data):
    # Treat the worker protocol as untrusted, including every diagnostic value.
    assert isinstance(data,dict) and set(data)=={"files","rejected"}
    files,rejected=data["files"],data["rejected"]
    assert isinstance(files,dict) and isinstance(rejected,dict)
    assert set(files).isdisjoint(rejected) and set(files).union(rejected)<=NAMES
    assert set(rejected.values())<=FILE_REASONS
    reasons=Rejections(rejected)
    accepted={}
    for name,value in files.items():
        assert isinstance(value,str)
        check_outputs(value.encode("utf-8","surrogatepass"))
        try:
            accepted[name]=safe_source(value)
        except TextRejected as exc:
            reasons[name]=exc.code
            if name=="test_solution.py" and (isinstance(exc,FixtureRejected) or value==""):
                reasons.revisable=True
    reasons.revisable &= len(reasons)==1
    return accepted,reasons


def collect_sources(worker,cid):
    try:
        collected=run(*worker,cid,"/guard","collect",timeout=6,check=False)
    except (TimeoutError,subprocess.TimeoutExpired):
        raise Stop("collector_timeout") from None
    except Exception:
        raise Stop("collector_io") from None
    check_outputs(collected.stdout,collected.stderr)
    if collected.returncode:
        raise Stop({71:"writers_alive",72:"process_scan",73:"dispatch_integrity",
                    74:"collector_io"}.get(collected.returncode,"collector_exit"))
    with stage("collector_protocol"):
        return filter_sources(json.loads(collected.stdout))


def assemble(turn,reason,files,rejected):
    # Filtering one field must never cause unfiltered fallback output.
    if isinstance(turn.final,str):
        check_outputs(turn.final.encode("utf-8","surrogatepass"))
    reason=reason or turn.problem()
    if not reason and rejected:
        reason="source_rejected"
    if not reason:
        try:
            _,report=turn.finish()
        except (ValueError,AssertionError):
            reason="reply_rejected"
    if reason:
        report=turn.partial(reason)
        if rejected:
            report["rejected_sources"]=sorted(rejected)
            report["source_reasons"]=rejected
    report["untrusted_sources"]=files
    return reason,report


def exit_category(result):
    if not result.returncode:
        return "ok"
    data=result.stderr.lower()
    if b"memory allocation" in data or b"cannot allocate memory" in data:
        return "allocation_error"
    if b"spawn thread" in data or b"spawn a thread" in data:
        return "thread_error"
    if b"temporarily unavailable" in data:
        return "resource_unavailable"
    return "nonzero"


def execute_turn(command,prompt,seconds,turn,start):
    try:
        result=bounded.run(command,cwd=folder,env=None,timeout=seconds+3,check=False,
                           data=prompt.encode(),on_line=lambda line:progress(turn,line,start),
                           on_abort=check_outputs)
    except (TimeoutError,subprocess.TimeoutExpired):
        return "turn_deadline",False
    except bounded.OutputLimit:
        raise Stop("cli_output_limit") from None
    check_outputs(result.stdout,result.stderr)
    turn.cli_status=exit_category(result)
    clean=result.stdout.endswith(b"\n")
    if result.returncode==128+signal.SIGALRM and time.monotonic()-start>=seconds:
        return "turn_deadline",clean
    if result.returncode:
        if turn.cli_status in ("allocation_error","thread_error","resource_unavailable"):
            return "cli_resource",False
        return "cli_exit",False
    return (None if clean else "event_incomplete"),clean


def recover(command,prompt,seconds,turn,start,worker,cid,gate,exceeded,before,end):
    with stage("cli_io"):
        reason,clean=execute_turn(command,prompt,seconds,turn,start)
    if exceeded.is_set():
        raise Stop("resource_limit")
    files,rejected=collect_sources(worker,cid)
    try:
        gate.drain()
    except TimeoutError:
        raise Stop("gate_timeout") from None
    except RuntimeError:
        if not gate.failed.is_set():
            gate.mark_failed(Failure.UNEXPECTED)
            raise Stop("gate_failed") from None
    if gate.failed.is_set():
        # A verified reset must not mask a simultaneous resource or
        # event-protocol fault and make an ambiguous checkpoint eligible.
        if reason=="cli_resource" or exceeded.is_set():
            raise Stop("resource_limit")
        if turn.issue:
            raise Stop("cli_io")
        raise Stop("gate_failed")
    if gate.accepted<=before:
        # CLI startup/restore may fail before dialing. No verified turn, but
        # no gate violation either. Retain only the validated source checkpoint.
        reason="cli_resource" if reason=="cli_resource" else "cli_no_transport"
        clean=False
    if exceeded.is_set():
        raise Stop("resource_limit")
    with stage("report_output"):
        reason,report=assemble(turn,reason,files,rejected)
        if reason:
            stopped_cleanly=(reason=="turn_deadline" and not turn.completed and turn.done
                             and turn.done==len(turn.commands))
            turn.revisable_test=bool(reason=="source_rejected" and clean
                and getattr(rejected,"revisable",False) and set(files)=={"solution.py"})
            ordinary=(reason=="no_successful_command" and turn.completed
                      and not turn.no_exit and turn.done==len(turn.commands))
            report["resume_available"]=bool((stopped_cleanly or ordinary) and clean
                and not rejected and turn.started and not turn.failed and not turn.issue
                and turn.thread and end-time.monotonic()>40)
        encoded=checked_report(report)
    return reason,report,encoded


def start_worker(worker,cid,store,seed,gate,exceeded,end):
    # Attach to the worker launched BEFORE the keyed CLI. No concurrent polling
    # execs, new mounts, network endpoints or credentials for the worker.
    def receive(line):
        check_outputs(line)
        changes=json.loads(line)
        if changes is None:
            thread.revision_safe=False
            print("checkpoint_budget",flush=True)
            return
        accepted,reasons=filter_sources(changes)
        if reasons:
            if not reasons.revisable:
                thread.revision_safe=False
            notice=json.dumps(reasons,sort_keys=True)
            check_outputs(notice.encode())
            print("checkpoint_rejected",notice,flush=True)
        if not gate.failed.is_set() and not exceeded.is_set():
            store.save(accepted)

    def stream():
        try:
            proc=bounded.run([*worker,"-i",cid,"/guard"],cwd=folder,env=env,
                             data=json.dumps(seed).encode()+b"\n",on_line=receive,
                             on_abort=check_outputs,timeout=max(1,end-time.monotonic()+5),
                             check=False)
            check_outputs(proc.stdout,proc.stderr)
            if proc.returncode not in (0,137):
                thread.revision_safe=False
                print("worker_exit",flush=True)
        except Exception as exc:
            thread.fault=diagnostic(exc) if isinstance(exc,Stop) else "checkpoint_io"
            with contextlib.suppress(Exception):
                store.quarantine()
            with contextlib.suppress(Exception):
                run("docker","kill",cid,timeout=4,check=False)

    thread=threading.Thread(target=stream,daemon=True)
    thread.fault=None
    thread.revision_safe=True
    thread.start()
    return thread


class SessionUsage:
    """Observable hints only. A TLS connection is not a model call."""
    def __init__(self):
        self.items=self.tokens=0
        self.unknown=False

    def update(self,turn,tunnels):
        self.items+=len(turn.commands)+turn.messages
        self.unknown |= turn.tokens is None
        self.tokens+=turn.tokens or 0
        limit=self.tokens>=250000 or tunnels>=100
        if self.items>=78 or self.tokens>=180000 or tunnels>=78:
            print("handoff_due",json.dumps(dict(items=self.items,connections=tunnels,
                  reported_input=self.tokens,usage_incomplete=self.unknown)),flush=True)
        return limit


# Accepted only as a new, externally supplied user line after a repairable
# partial. Never submitted by the launcher, never a replay of the first task.
REVISION=("The test file was not exported due to {reason}. Rewrite test_solution.py "
          "from scratch with short descriptive names and runtime-generated synthetic "
          "boundary data, no secrets. Run the tests again.")


def allow_revision(turn,report,store,end):
    if not (turn.revisable_test and turn.revision_safe
            and (not turn.warning or turn.metadata_notice)
            and turn.started and turn.completed and not turn.problem() and not turn.no_exit
            and turn.done==len(turn.commands) and 0 in turn.commands.values()
            and turn.thread and turn.expected in (None,turn.thread)
            and getattr(turn,"cli_status",None)=="ok" and not store.blocked
            and end-time.monotonic()>420):
        return False
    try:
        safe_text(turn.final,16384)
    except TextRejected:
        return False
    # Recheck the independently committed sibling only. Do not read the test.
    if report.get("source_reasons") not in ({"test_solution.py":"opaque_sequence"},
                                            {"test_solution.py":"empty"}):
        return False
    files=report["untrusted_sources"]
    return (set(files)=={"solution.py"} and store.files==files
            and store.restore(store.path.name)==files)


def session(cid,gate,exceeded,store,streams):
    cli=["docker","exec","-i","-u","65532:65532","-w","/project",
         *[s for x in ENV for s in ("-e",x)]]
    worker=["docker","exec","-w","/work","-u","65533:65533"]
    with stage("cli_start"):
        run(*cli,cid,"/guard","init")
        flags=run(*cli,cid,"/guard","features",*FLAGS,"features","list")
        validate_features(flags.stdout)
    print("pinned CLI and feature checks passed",flush=True)
    end=time.monotonic()+3600
    thread=None
    interrupted=False
    revision=None
    revision_safe=True
    usage=SessionUsage()
    with stage("restore_rejected"):
        seed=store.restore(restore_name) if restore_name else {}
        store.save(seed)
    for request_number,prompt in enumerate(prompts(end),1):
        if revision is not None:
            if prompt!=revision or end-time.monotonic()<=420:
                raise Stop("session_ended")
            revision=None
            revision_safe=False  # at most one explicit repair per session
        if exceeded.is_set():
            raise Stop("resource_limit")
        if gate.failed.is_set():
            raise Stop("gate_failed")
        if end-time.monotonic()<=30:
            raise Stop("session_ended")
        with stage("worker_start"):
            stream=start_worker(worker,cid,store,seed,gate,exceeded,end)
            streams.append(stream)
            seed={}
            run(*cli,cid,"/guard","ready",timeout=8)
        initial=thread is None
        seconds=min(int(end-time.monotonic())-15,turn_seconds)
        if seconds<15:
            raise Stop("session_ended")
        if (interrupt_check or busy_check) and initial:
            seconds=19
        args=["/guard","run",str(seconds),*FLAGS,"--ask-for-approval","never","exec","--sandbox","danger-full-access"]
        if thread:
            args.append("resume")
        args.extend(["--skip-git-repo-check","--ignore-user-config","--ignore-rules","--json"])
        if thread:
            args.append(thread)
        args.append("-")
        before=gate.accepted
        start=time.monotonic()
        prior=gate.snapshot()
        def transport(outcome):
            delta={k:v-prior[k] for k,v in gate.snapshot().items()}
            # Local CLI events cannot attest to receipt of results by a server.
            delta.update(cli_status=getattr(turn,"cli_status","unobserved"),
                         command_starts=len(turn.commands),command_exits=turn.done,
                         unconfirmed=len(turn.no_exit),pending=len(turn.commands)-turn.done-len(turn.no_exit),
                         assistant_messages=turn.messages,turn_completed=turn.completed,
                         tool_delivery="unverified" if turn.commands else "no_local_commands")
            if turn.failed or turn.issue or delta["cli_status"] not in ("ok","unobserved"):
                delta["exit_detail"]=turn.evidence.summary(turn)
            print("transport",json.dumps(dict(delta,elapsed_ms=int((time.monotonic()-start)*1000),
                outcome=outcome,failure=gate.failure.value if gate.failure else None)),flush=True)

        turn=Turn(thread)
        try:
            reason,report,encoded=recover([*cli,"-e","PIRTEN_API_KEY",cid,*args],prompt,
                seconds,turn,start,worker,cid,gate,exceeded,before,end)
            stream.join(4)
            if stream.fault or stream.is_alive():
                raise Stop(stream.fault or "checkpoint_io")
        except KeyboardInterrupt:
            transport("operator_interrupt")
            raise
        except Exception as exc:
            if stream.fault:
                transport(stream.fault)
                raise Stop(stream.fault) from None
            transport(diagnostic(exc))
            raise
        if exceeded.is_set() or gate.failed.is_set():
            code="resource_limit" if exceeded.is_set() else "gate_failed"
            transport(code)
            raise Stop(code)
        with stage("checkpoint_io"):
            store.save(report["untrusted_sources"])
        transport(reason or "turn_complete")
        handoff=usage.update(turn,gate.accepted)
        revision_safe &= turn.revision_safe and stream.revision_safe
        if (reason=="source_rejected" and revision_safe and not handoff
                and request_number<32 and not (live and select.select([0],[],[],0)[0])):
            with stage("checkpoint_io"):
                if allow_revision(turn,report,store,end):
                    # No writers or active keyed CLI. Unlink the unexported
                    # test in private tmpfs before any new command can run.
                    run(*worker,cid,"/guard","discard-test",timeout=4)
                    if exceeded.is_set() or gate.failed.is_set():
                        raise Stop("isolation")
                    revision=REVISION.format(reason=report["source_reasons"]["test_solution.py"])
                    report["resume_available"]=True
                    encoded=checked_report(report)
        if handoff and reason:
            report["resume_available"]=False
            encoded=checked_report(report)
        thread=turn.thread
        interrupted=bool(reason)
        if live:
            with stage("report_output"):
                print(encoded,flush=True)
        else:
            if offline_report(initial,reason,report):
                return
        if handoff:
            print("source_handoff_required",flush=True)
            break
        if interrupted:
            if not report["resume_available"]:
                raise Stop("session_ended")
    if thread is None or interrupted:
        raise Stop("session_ended")


def offline_report(initial,reason,report):
    files=report["untrusted_sources"]
    if busy_check:
        assert initial and reason=="turn_deadline" and not report["resume_available"]
        assert report["status"]=="partial_unverified" and report["pending"]==1
        assert report["command_exits"]==[7,0] and set(files)=={"solution.py","test_solution.py"}
        print("fixture partial_unverified, worker stopped, no resume",flush=True)
        return True
    if interrupt_check and initial:
        assert reason=="turn_deadline" and report["status"]=="partial_unverified"
        assert report["resume_available"] and "untrusted_reply" not in report
        print("fixture partial_unverified, exact-ID follow-up available",flush=True)
    else:
        assert not reason
    print("fixture command exit codes",report["command_exits"],flush=True)
    assert report["command_exits"]==([7,0,0] if initial else [0])
    assert "test_solution.py" in files
    body="xs[-(w+r):]" if initial else "xs[max(0,len(xs)-w-r):]"
    assert files["solution.py"]==f"def suffix(xs,w,r):\n    return {body}\n"


@contextlib.contextmanager
def checkpoint_outcome(gate,store):
    # Outermost scope: container removed, worker joined, Unix listener and
    # all tunnel threads closed before deciding whether a failure was isolated.
    try:
        yield
    except BaseException as exc:
        if gate.failed.is_set() or diagnostic(exc)=="gate_failed":
            if (diagnostic(exc)=="gate_failed" and gate.failed.is_set()
                    and gate.failure in INTERRUPTIONS and not gate.quarantine_required
                    and not store.blocked):
                if store.files:
                    print("checkpoint_retained partial_unverified",flush=True)
                else:
                    print("checkpoint_absent",flush=True)
            else:
                store.quarantine()
                print("checkpoint_quarantined",gate.quarantine_reason.value
                      if gate.quarantine_reason else diagnostic(exc),flush=True)
            # After all handler threads joined. No address, header or content.
            print("gate_final",json.dumps(dict(
                first=gate.failure.value if gate.failure else None,
                closed_validated=gate.snapshot()["closed_validated"],
                policy=gate.quarantine_reason.value if gate.quarantine_reason else None)),
                flush=True)
        raise
    if gate.failed.is_set():
        store.quarantine()
        raise Stop("gate_failed")


def exercise(image):
    local=None if live else Local(folder,interrupt_check,busy_check)
    sockdir=folder/"only"
    sockdir.mkdir()
    sockdir.chmod(0o755)
    path=sockdir/"only.sock"
    store=Store("/workspace" if live else folder,
                hashlib.sha256((folder/"spec.md").read_bytes()).hexdigest(),check_outputs)
    gate=BoundedGate(path)
    store.gate=gate
    with checkpoint_outcome(gate,store), (local.install() if local else contextlib.nullcontext()), gate:
        gate.upstream=upstream if live else ("fixture.invalid",443)
        path.chmod(0o666)
        thread=threading.Thread(target=gate.serve_forever)
        thread.start()
        try:
            with stage("isolation"):
                trial(image,sockdir,gate,store)
        finally:
            gate.shutdown()
            thread.join()
            path.unlink()
    if local:
        local.verify()
    assert not gate.failed.is_set()


if __name__=="__main__":
    scope=["--native-window-rewind","--verified-cloud-http-secret","--approved-isolated-project"]
    busy_check=sys.argv[1:]==["--busy-check"]
    interrupt_check=sys.argv[1:]==["--interrupt-check"]
    turn_seconds=1800
    live=sys.argv[1:4]==scope and len(sys.argv)<=6
    if live and sys.argv[-1].startswith("--restore-sources="):
        restore_name=sys.argv.pop().split("=",1)[1]
        if not re.fullmatch(r"native-state-[0-9a-f]{16}",restore_name):
            raise SystemExit("Invalid source checkpoint.")
    if live and len(sys.argv)>5:
        raise SystemExit("Invalid arguments.")
    if live and len(sys.argv)==5:
        option=re.fullmatch(r"--turn-seconds=([0-9]{2,4})",sys.argv[4])
        if not option or not 30<=int(option[1])<=1800:
            raise SystemExit("Invalid turn deadline (30..1800 seconds).")
        turn_seconds=int(option[1])
    if not __debug__ or (not live and not busy_check and not interrupt_check and len(sys.argv)!=1):
        raise SystemExit("Use the dedicated launcher.")
    if live:
        sys.excepthook=lambda _,exc,tb: print("Stopped",diagnostic(exc),file=sys.stderr)
        def manual_stop(*_):
            raise KeyboardInterrupt()
        signal.signal(signal.SIGTERM,manual_stop)
        signal.signal(signal.SIGHUP,manual_stop)
    if live and not os.environ.get("PIRTEN_API_KEY"):
        raise SystemExit("Missing domain-bound HTTP secret.")
    if not live:
        assert "PIRTEN_API_KEY" not in os.environ
    with tempfile.TemporaryDirectory(dir="/workspace",prefix="native-") as tmp:
        folder=Path(tmp)
        env=dict(PATH="/usr/local/bin:/usr/bin:/bin",DOCKER_CONFIG=tmp,
                 DOCKER_HOST="unix:///var/run/docker.sock")
        if live:
            with stage("setup"):
                upstream=proxy_address(os.environ["HTTPS_PROXY"])
                public_ca=os.environ["CODEX_PROXY_CERT"]
                assert public_ca.startswith("/")
        for key in list(os.environ):
            if key!="PIRTEN_API_KEY":
                del os.environ[key]
        os.environ.update(env)
        if not live:
            os.environ["PIRTEN_API_KEY"]="offline-"+secrets.token_hex(16)
        with stage("resource_limit"):
            assert int(Path("/sys/fs/cgroup/memory.max").read_text()) >= 16 << 30
            assert int(Path("/sys/fs/cgroup/memory.current").read_text()) < 2 << 30
        with stage("setup"):
            assert b"name=rootless" in run("docker","info","--format","{{json .SecurityOptions}}").stdout
            image=build()
        try:
            exercise(image)
        finally:
            with stage("cleanup_image"):
                run("docker","image","remove",image)
    if busy_check:
        print("PASS offline mid-command interruption and cleanup")
    else:
        print("Session cleaned up" if live else "PASS offline interactive session, exact-ID resume, cleanup")
