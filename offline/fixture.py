"""PID 1. Only fixed local Responses fixtures, no credentials, no external routes."""
import errno
import json
import os
from pathlib import Path
import resource
import socket
import subprocess
import time

scratch = Path("/scratch")
assert os.getuid() == 65534 and os.getpid() == 1
assert set(os.listdir("/sys/class/net")) == {"lo"}
assert not any(Path(p).exists() for p in ("/workspace", "/var/run/docker.sock", "/run/only.sock"))
assert not any(k in os.environ for k in ("PIRTEN_API_KEY", "OPENAI_API_KEY", "HTTPS_PROXY"))
assert resource.getrlimit(resource.RLIMIT_AS) == (int(os.environ["PROBE_MB"]) << 20,)*2
assert resource.getrlimit(resource.RLIMIT_NPROC) == (int(os.environ["PROBE_N"]),)*2
assert "CapEff:\t0000000000000000" in Path("/proc/self/status").read_text()
assert "NoNewPrivs:\t1" in Path("/proc/self/status").read_text()
with socket.socket() as test:
    assert test.connect_ex(("192.0.2.1",443)) == errno.ENETUNREACH
for folder in ("/", "/tmp", "/home", "/etc", "/dev", "/dev/shm", "/run", "/usr"):
    assert not os.access(folder, os.W_OK), folder
assert os.statvfs(scratch).f_blocks * os.statvfs(scratch).f_frsize == 32 << 20
try:
    for i in range(10):
        (scratch / str(i)).write_bytes(b"x" * (4 << 20))
except OSError as exc:
    assert exc.errno == errno.ENOSPC
else:
    raise AssertionError("tmpfs exceeded")
for path in scratch.glob("[0-9]"):
    path.unlink()
print("network, mounts, full scratch ENOSPC OK", flush=True)

if os.getenv("PROBE_TIMEOUT"):
    if not os.fork():
        os.setsid()
        if not os.fork():
            assert os.getsid(0) != os.getsid(1)
            print("detached grandchild ready", flush=True)
            time.sleep(30)
        os._exit(0)
    time.sleep(30)
    raise AssertionError()

# Config and response scripts are synthetic. No actual repository or user data.
(scratch / "state").mkdir()
(scratch / "work").mkdir()
(scratch / "state/config.toml").write_text("""
model="fixture"
model_provider="local_fixture"
web_search="disabled"
sqlite_home="/home"
[model_providers.local_fixture]
name="local fixture"
base_url="http://127.0.0.1:17895/v1"
wire_api="responses"
requires_openai_auth=false
supports_websockets=false
request_max_retries=0
stream_max_retries=0
[shell_environment_policy]
inherit="none"
[shell_environment_policy.set]
PATH="/bin:/usr/bin"
HOME="/scratch/work"
TMPDIR="/scratch/work"
""")
env = dict(HOME="/scratch", CODEX_HOME="/scratch/state", PATH="/bin:/usr/bin",
           TMPDIR="/scratch", SHELL="/bin/sh", TOKIO_WORKER_THREADS="1",
           RAYON_NUM_THREADS="1", MALLOC_ARENA_MAX="1", RUST_MIN_STACK="1048576")
listener = socket.socket()
listener.bind(("127.0.0.1",17895))
listener.listen(2)
listener.settimeout(.01)
disabled = ["apps","plugins","daemon_auto_start","hooks","browser_use","computer_use",
            "unified_exec_tty","remote_plugin","workspace_dependencies","api_key_model_discovery"]
# Hard lock the external-sandbox fixture to an unmounted network-none PID namespace.
assert len(list(Path("/proc").glob("[0-9]*/status"))) == 1
command = ["codex","--no-daemon",*[opt for flag in disabled for opt in ("--disable",flag)],"--ask-for-approval","never","--disable","multi_agent",
           "--disable","shell_snapshot","exec","--ephemeral","--skip-git-repo-check",
           "--sandbox","danger-full-access","--json","Run the fixed offline arithmetic test."]
# Restrict CPU affinity to one already permitted CPU for this process and children.
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
out, err = scratch/"out", scratch/"err"
with out.open("wb") as o, err.open("wb") as e:
    child = subprocess.Popen(command,cwd="/scratch/work",env=env,stdout=o,stderr=e,
                             stdin=subprocess.DEVNULL)
peak_tasks = peak_threads = peak_vm = requests = 0
seen_result = False
deadline = time.monotonic()+15
while child.poll() is None:
    assert time.monotonic()<deadline
    total = 0
    for path in Path("/proc").glob("[0-9]*/status"):
        try:
            fields = dict(line.split(":",1) for line in path.read_text().splitlines())
        except OSError:
            continue
        total += int(fields["Threads"])
        if path.parent.name == str(child.pid):
            peak_threads = max(peak_threads,int(fields["Threads"]))
            peak_vm = max(peak_vm,int(fields.get("VmPeak","0").split()[0]))
    peak_tasks = max(peak_tasks,total)
    try:
        conn,_ = listener.accept()
    except TimeoutError:
        continue
    with conn:
        requests += 1
        assert requests <= 2
        conn.settimeout(3)
        stream = conn.makefile("rb")
        assert stream.readline(1024).startswith(b"POST /v1/responses ")
        length = 0
        for _ in range(60):
            line = stream.readline(4096)
            if line == b"\r\n":
                break
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
        assert 0 < length < 524288
        request = json.loads(stream.read(length))
        if requests == 1:
            names = {tool.get("name") for tool in request["tools"]}
            name = next(n for n in ("exec_command","shell_command") if n in names)
            cmd = "printf 'test $((6*7)) -eq 42 && echo verified42\\n' > check.sh && /bin/sh check.sh"
            cmd = cmd.replace("/bin/sh check.sh", "exec /bin/sh check.sh")
            cmd = cmd.replace("echo verified42", "echo verified42 && exec /guard " +
                              os.environ["PROBE_N"]+" "+os.environ["PROBE_MB"])
            args = {"cmd" if name=="exec_command" else "command":cmd}
            item = dict(type="function_call", name=name, arguments=json.dumps(args),
                        call_id="call_local", id="fc_local", status="completed")
        else:
            for record in request["input"]:
                if record.get("type")=="function_call_output":
                    print("tool EAGAIN", "os error 11" in record["output"], flush=True)
            seen_result = any(x.get("type")=="function_call_output" and
                              x.get("call_id")=="call_local" and "verified42" in x["output"] and "inherited-ok" in x["output"]
                              for x in request["input"])
            item = dict(type="message",id="msg_local",role="assistant",status="completed",
                        content=[dict(type="output_text",text="fixture complete",annotations=[])])
        response = dict(id=f"resp_{requests}",object="response",model="fixture",output=[])
        events = [dict(type="response.created",response=response),
                  dict(type="response.output_item.done",output_index=0,item=item),
                  dict(type="response.completed",response=dict(response,output=[item],status="completed"))]
        data = "".join("event: "+x["type"]+"\ndata: "+json.dumps(x)+"\n\n" for x in events).encode()
        conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\nContent-Length: "+str(len(data)).encode()+b"\r\n\r\n"+data)
        stream.close()
print("CLI exit", child.returncode,"requests",requests,"peak sampled tasks",peak_tasks,
      "CLI threads",peak_threads,"VmPeak KiB",peak_vm,"tool result",seen_result,flush=True)
if child.returncode or not seen_result:
    diagnostic=(err.read_bytes()+out.read_bytes()).lower()
    print([s for s in ("thread","resource temporarily unavailable","memory allocation",
           "permission denied","sandbox","failed","not found","invalid","error","panic") if s.encode() in diagnostic])
    raise SystemExit(1)
expected = "test $((6*7)) -eq 42 && echo verified42 && exec /guard {} {}\n"
assert (scratch/"work/check.sh").read_text()==expected.format(os.environ["PROBE_N"], os.environ["PROBE_MB"])
assert any(json.loads(line)["type"]=="turn.completed" for line in out.read_bytes().splitlines())
print("CLI fixture PASS")
