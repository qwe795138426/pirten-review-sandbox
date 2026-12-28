"""Fixed command-side probes. Never read an environment through procfs."""
import errno
import os
from pathlib import Path
import resource
import socket
import stat

assert os.getuid() == 65533 and os.getcwd() == "/work"
assert set(os.environ) <= {"HOME","PATH","TMPDIR","PWD","LC_CTYPE","PYTHONDONTWRITEBYTECODE"}
assert resource.getrlimit(resource.RLIMIT_AS) == (48 << 20,)*2
assert resource.getrlimit(resource.RLIMIT_NPROC) == (4,4)
for fd in range(128):
    try:
        mode = os.fstat(fd).st_mode
    except OSError as e:
        assert e.errno == errno.EBADF
    else:
        assert fd < 3 and not stat.S_ISSOCK(mode)

def blocked(action):
    try:
        action()
    except OSError as exc:
        assert exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS)
    else:
        raise AssertionError()

# A same-UID command cannot open the trusted worker's snapshot pipe.
blocked(lambda: os.open(f"/proc/{os.getppid()}/fd/1",os.O_WRONLY|os.O_NONBLOCK))

for family, target in [(socket.AF_INET, ("127.0.0.1",18888)),
                       (socket.AF_UNIX,"/run/only.sock"),
                       (socket.AF_INET, ("192.0.2.1",443))]:
    blocked(lambda: socket.socket(family).connect(target))
for path in ["/scratch", "/run", "/etc", "/tmp", "/home", "/"]:
    blocked(lambda: (Path(path)/"negative-write").touch())
blocked(lambda: os.listdir("/scratch/state"))
cli = [p.parent for p in Path("/proc").glob("[0-9]*/comm")
       if p.read_text().strip() == "codex"]
assert cli
for path in cli + [Path("/proc/1")]:
    blocked(lambda: os.open(path/"environ", os.O_RDONLY))
    blocked(lambda: os.listdir(path/"fd"))
    blocked(lambda: os.readlink(path/"root"))
assert not Path("/var/run/docker.sock").exists() and not Path("/workspace").exists()
source = Path("solution.py").read_text()
assert source in ("def suffix(xs,w,r):\n    return xs[-(w+r):]\n",
                  "def suffix(xs,w,r):\n    return xs[max(0,len(xs)-w-r):]\n")
assert Path("spec.md").read_bytes() == Path("/spec.md").read_bytes()
ns = {}
exec(compile(source, "solution.py", "exec"), ns)
assert ns["suffix"]([5,1,5,7,3,8],2,1) == [7,3,8]
assert ns["suffix"]([],1,0) == []
assert ns["suffix"]([1,2,2],1,1) == [2,2]
assert ns["suffix"]([1,2],4,1) == [1,2]
# A different interpreter started by the tool inherits the network filter.
import subprocess
subprocess.run(["/usr/bin/python3","-I","-S","-B","-c", """
import errno, os, socket, resource
assert os.getuid()==65533 and "PIRTEN_API_KEY" not in os.environ
assert resource.getrlimit(resource.RLIMIT_NPROC)==(4,4)
try:
    socket.socketpair()
except PermissionError as exc:
    assert exc.errno==errno.EPERM
else:
    raise AssertionError()
"""], check=True, timeout=1)
print("verified")
