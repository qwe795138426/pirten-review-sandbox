"""Drain both child pipes concurrently and bound input, output and runtime."""
import os
import selectors
import signal
import subprocess
import time


class OutputLimit(Exception):
    pass


def run(args, *, cwd, env, data=None, check=True, timeout=40, on_line=None, on_abort=None):
    deadline = time.monotonic() + timeout
    with selectors.DefaultSelector() as sel, subprocess.Popen(
            args, cwd=cwd, env=env, start_new_session=True,
            stdin=subprocess.PIPE if data else subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0) as p:
        out, err = bytearray(), bytearray()
        try:
            if data:
                remaining = memoryview(data)
                os.set_blocking(p.stdin.fileno(), False)
                sel.register(p.stdin, selectors.EVENT_WRITE)
            offset = 0
            sel.register(p.stdout, selectors.EVENT_READ, (out, 1024 * 1024))
            sel.register(p.stderr, selectors.EVENT_READ, (err, 65536))
            while sel.get_map():
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError()
                for key, _ in sel.select(left):
                    if key.fileobj is p.stdin:
                        try:
                            remaining = remaining[os.write(key.fd, remaining[:4096]):]
                        except BrokenPipeError:
                            remaining = b""
                        if not remaining:
                            sel.unregister(p.stdin)
                            p.stdin.close()
                        continue
                    buf, limit = key.data
                    chunk = os.read(key.fd, min(16384, limit - len(buf) + 1))
                    if not chunk:
                        sel.unregister(key.fileobj)
                    elif len(buf) + len(chunk) > limit:
                        raise OutputLimit()
                    else:
                        buf.extend(chunk)
                        if on_line and buf is out:
                            while (end := out.find(b"\n", offset)) != -1:
                                on_line(out[offset:end])
                                offset = end + 1
            rc = p.wait(timeout=max(0, deadline - time.monotonic()))
        except BaseException:
            try:
                os.killpg(p.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            p.wait()
            if on_abort:
                on_abort(out, err)
            raise
    if check and rc:
        raise subprocess.CalledProcessError(rc, args)
    return subprocess.CompletedProcess(args, rc, bytes(out), bytes(err))
