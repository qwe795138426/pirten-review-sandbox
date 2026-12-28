"""PID 1 owns the only path to the host gate. No CLI, child or credential here."""
import errno
import os
from pathlib import Path
import resource
import select
import socket
import time

assert os.getuid()==65534 and os.getpid()==1
assert resource.getrlimit(resource.RLIMIT_NPROC)==(1,1)
assert set(os.listdir("/sys/class/net"))=={"lo"}
assert not any(Path(p).exists() for p in ("/workspace","/var/run/docker.sock","/dev/shm"))
assert set(os.listdir("/run"))=={"only.sock"}
assert not any(x in os.environ for x in ("PIRTEN_API_KEY","HTTPS_PROXY","OPENAI_API_KEY"))
assert "CapEff:\t0000000000000000" in Path("/proc/self/status").read_text()
assert "NoNewPrivs:\t1" in Path("/proc/self/status").read_text()
for path,mb,nodes in [("/scratch",32,2048),("/work",8,512)]:
    fs=os.statvfs(path)
    assert fs.f_blocks*fs.f_frsize==mb<<20 and fs.f_files<=nodes
with socket.socket() as s:
    assert s.connect_ex(("192.0.2.1",443))==errno.ENETUNREACH
listener=socket.socket()
listener.bind(("127.0.0.1",18888))
listener.listen(4)
listener.settimeout(3660)
end=time.monotonic()+3660
peers={}
count=volume=0
while time.monotonic()<end:
    try:
        while os.waitpid(-1,os.WNOHANG)[0]:
            pass
    except ChildProcessError:
        pass
    for src in select.select([listener,*peers],[],[],1)[0]:
        if src is listener:
            count+=1
            assert count<=128 and len(peers)<8
            client,_=listener.accept()
            gate=socket.socket(socket.AF_UNIX)
            client.settimeout(6)
            gate.settimeout(6)
            gate.connect("/run/only.sock")
            peers[client]=gate
            peers[gate]=client
        elif src in peers:
            try:
                data=src.recv(16384)
                if data:
                    volume+=len(data)
                    assert volume<=64<<20
                    peers[src].sendall(data)
                    continue
            except (BrokenPipeError,ConnectionResetError):
                pass
            other=peers.pop(src)
            del peers[other]
            src.close()
            other.close()
