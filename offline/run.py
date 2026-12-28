"""Build a disposable image from fixed public runtime files and self-authored probes."""
from pathlib import Path
import json
import sys
import tempfile
import subprocess

if not __debug__ or sys.argv[1:] not in ([], ["--matrix"]):
    raise SystemExit("Use python3 -I -B offline/run.py [--matrix] without -O")

base=Path(__file__).resolve().parent
sys.path.insert(0,str(base.parent))
import bounded

def run(*args,timeout=40,check=True,on_line=None):
    return bounded.run(args,cwd=tmp,env=env,timeout=timeout,check=check,on_line=on_line)

def trial(n,mb,hang=False):
    print(f"Testing {n} x {mb} MiB",flush=True)
    container=run("docker","create","--pull=never","--network=none","--ipc=none",
        "--user=65534:65534","--cap-drop=ALL","--security-opt=no-new-privileges",
        "--read-only","--log-driver=none","--ulimit=core=0:0","--ulimit=cpu=20:20",
        "--ulimit=nofile=128:128","--ulimit=fsize=4194304:4194304",f"--ulimit=nproc={n}:{n}",
        "--tmpfs","/scratch:rw,nosuid,nodev,noexec,size=32m,nr_inodes=2048,uid=65534,gid=65534,mode=0700",
        "-e",f"PROBE_N={n}","-e",f"PROBE_MB={mb}","-e",f"PROBE_TIMEOUT={'1' if hang else ''}",
        "-w","/scratch",image,"/guard").stdout.decode().strip()
    ready=[]
    def observe(line):
        if line==b"detached grandchild ready":
            # PID 1 and a separate-session grandchild have both reported ready.
            ready.append(True)
    try:
        info=json.loads(run("docker","inspect",container).stdout)[0]
        assert not any(m["Type"]!="tmpfs" for m in info["Mounts"])
        assert not info["HostConfig"]["PidMode"] and info["HostConfig"]["NetworkMode"]=="none"
        assert info["HostConfig"]["ReadonlyRootfs"] and info["HostConfig"]["IpcMode"]=="none"
        try:
            result=run("docker","start","-a",container,check=False,timeout=3 if hang else 22,on_line=observe)
        except (TimeoutError,subprocess.TimeoutExpired):
            print("wall timeout",flush=True)
            assert hang and ready
            run("docker","kill","--signal=KILL",container,timeout=5)
            assert run("docker","wait",container,timeout=5).stdout.strip()==b"137"
            assert run("docker","inspect","--format","{{.State.Pid}}",container).stdout.strip()==b"0"
            return True
        print(result.stdout.decode(),flush=True)
        if result.stderr:
            print("fixture diagnostics suppressed",flush=True)
        return not hang and result.returncode==0 and b"CLI fixture PASS" in result.stdout
    finally:
        run("docker","rm","-f",container)
        assert not run("docker","ps","-aq","--filter","id="+container).stdout.strip()
        print("container removed", "after PID namespace stop (137)" if ready else "", flush=True)

with tempfile.TemporaryDirectory(dir="/workspace",prefix="offline-check-") as tmp:
    env=dict(PATH="/usr/local/bin:/usr/bin:/bin",DOCKER_CONFIG=tmp,DOCKER_HOST="unix:///var/run/docker.sock")
    assert int(Path("/sys/fs/cgroup/memory.max").read_text()) >= 16 << 30
    assert int(Path("/sys/fs/cgroup/memory.current").read_text()) < 4 << 30
    assert b"name=rootless" in run("docker","info","--format","{{json .SecurityOptions}}").stdout
    run("/bin/bash","-ec",r"""
    mkdir -p root/{bin,tmp,home,proc,dev,sys,etc,run,scratch,usr/bin,usr/lib}
    printf 'probe:x:65534:65534:probe:/scratch:/bin/sh\n' >root/etc/passwd
    printf 'probe:x:65534:\n' >root/etc/group
    cp -L /opt/codex/bin/codex root/bin/codex
    cp -L /bin/dash root/bin/sh
    cp -L /bin/bash /bin/cat root/bin/
    cp -L /usr/bin/python3 root/usr/bin/
    cp -a /usr/lib/python3.13 root/usr/lib/
    ldd /bin/dash /bin/bash /bin/cat /usr/bin/python3 /usr/lib/python3.13/lib-dynload/*.so |
        awk '/=> \//{print $3}' | sort -u | xargs -r cp -L --parents -t root
    cp -L --parents /lib64/ld-linux-x86-64.so.2 -t root
    cp "$1/fixture.py" root/
    gcc -Wall -Werror -pthread -static "$1/guard.c" -o root/guard
    chmod -R a+rX root
    tar --owner=0 --group=0 -cf runtime.tar -C root .
    ""","build",base)
    image=run("docker","import","runtime.tar").stdout.decode().strip()
    try:
        if not trial(12,512,True):
            raise SystemExit("timeout not enforced")
        profiles = [(10,512),(12,512),(12,768),(14,512),(16,512)] if sys.argv[1:] else []
        for n,mb in profiles:
            print("Exploratory tool outcome", trial(n,mb))
        runs = [trial(18,512) for _ in range(3)]
        print("18 x 512 MiB actual CLI checks passed",sum(runs),"/",len(runs))
        if not all(runs):
            raise SystemExit(1)
    finally:
        run("docker","image","remove",image)
