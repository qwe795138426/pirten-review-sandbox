"""One worker per turn, no networking from commands or their descendants."""
import ctypes
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import time
sys.path.insert(0,"/")
import bounded
from artifact import sources

assert os.getuid()==65533 and os.getcwd()=="/work"
# Do not expose the checkpoint pipe through /proc to the command UID.
assert ctypes.CDLL(None).prctl(4,0,0,0,0)==0  # PR_SET_DUMPABLE
seed=json.loads(sys.stdin.buffer.readline(400001))
assert isinstance(seed,dict) and set(seed)<={"solution.py","test_solution.py"}
for name,text in seed.items():
    data=text.encode()
    assert 0<len(data)<=32768
    with open(name,"xb") as dst:
        dst.write(data)
if not os.path.lexists("spec.md"):
    with open("/spec.md","rb") as src, open("spec.md","xb") as dst:
        dst.write(src.read(8192))


def reap():
    deadline=time.monotonic()+1
    while True:
        try:
            if os.waitpid(-1,os.WNOHANG)[0]:
                continue
        except ChildProcessError:
            return
        assert time.monotonic()<deadline
        # Subreaper owns only command descendants in this private PID namespace.
        for pid in Path("/proc/thread-self/children").read_text().split():
            try:
                os.kill(int(pid),9)
            except ProcessLookupError:
                pass
        time.sleep(.01)


def execute(cmd,timeout=12):
    try:
        proc=bounded.run(["/guard","tool"],cwd="/work",env={},data=cmd+b"\n",
                         check=False,timeout=timeout)
        rc=proc.returncode if proc.returncode>=0 else 128-proc.returncode
        if len(proc.stdout)<=65536:
            return rc,proc.stdout,proc.stderr
    except (TimeoutError,subprocess.TimeoutExpired):
        return 124,b"",b"Command timeout\n"
    except bounded.OutputLimit:
        pass
    finally:
        reap()
    return 125,b"",b"Output limit exceeded\n"


if Path("/verify.py").exists():
    # Fixed offline negative controls. Never used by the provider build.
    assert execute(b"exec python3 -c 'print(1*65537*chr(65))'")[0]==125
    assert execute(b"exec python3 -c 'import time; time.sleep(2)'",.15)[0]==124
    assert execute(b"exec python3 -c 'import os; os._exit(0)'")[0]==0
    assert execute(b"printf X >/scratch/negative-test")[0]!=0


previous={}
previous_rejected={}
budget=900*1024
directory=os.open("/work",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)


def checkpoint():
    global budget,previous,previous_rejected
    snapshot=sources(directory,65533)
    current,rejected=snapshot["files"],snapshot["rejected"]
    changes={k:v for k,v in current.items() if previous.get(k)!=v}
    if not changes and rejected==previous_rejected:
        return
    previous_rejected=rejected
    line=json.dumps(dict(files=changes,rejected=rejected)).encode()+b"\n"
    if len(line)>budget:
        if budget:
            print("null",flush=True)
            budget=0
        return
    budget-=len(line)
    previous.update(changes)
    sys.stdout.buffer.write(line)
    sys.stdout.buffer.flush()


with socket.socket(socket.AF_UNIX) as server:
    server.bind("/work/dispatch")
    server.listen(4)
    os.chmod("/work/dispatch",0o666)
    server.settimeout(10)
    for _ in range(96):
        end=time.monotonic()+1810
        while True:
            try:
                conn,_=server.accept()
                break
            except TimeoutError:
                if time.monotonic()>=end:
                    raise
                checkpoint()
        with conn:
            conn.settimeout(18)
            _,uid,_=struct.unpack("3i",conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            assert uid==65532
            cmd=conn.recv(32769,socket.MSG_WAITALL)
            assert 0<len(cmd)<=32768
            rc,out,err=execute(cmd)
            checkpoint()
            try:
                conn.sendall(struct.pack("=III",rc,len(out),len(err))+out+err)
            except (BrokenPipeError,ConnectionResetError):
                # The CLI may cancel an async command before fetching its result.
                # Its process group has already been reaped. Never replay it.
                continue
