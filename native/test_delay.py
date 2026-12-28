"""Offline TLS timeout regression. Use --long for a real 125-second pause."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time

here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parent)]
import gate
from stub import BoundedGate


def compare(long=False):
    delay,old=(125,120) if long else (.4,.2)
    with tempfile.TemporaryDirectory() as tmp, ThreadPoolExecutor(4) as pool:
        folder=Path(tmp)
        cert,key=folder/"cert",folder/"key"
        subprocess.run(["openssl","req","-x509","-newkey","ec","-pkeyopt",
                        "ec_paramgen_curve:P-256","-nodes","-days","1","-subj",
                        "/CN="+gate.DOMAIN,"-addext","subjectAltName=DNS:"+gate.DOMAIN,
                        "-keyout",key,"-out",cert],env={"PATH":"/usr/bin:/bin"},
                       check=True,capture_output=True,timeout=10)
        server=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server.load_cert_chain(cert,key)
        client=ssl.create_default_context(cafile=cert)
        workers=[]

        def serve(sock):
            with sock:
                sock.settimeout(5)
                assert gate.header(sock)==gate.CONNECT
                sock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                with server.wrap_socket(sock,server_side=True) as tls:
                    assert tls.recv(1)==b"x"
                    time.sleep(delay)
                    try:
                        tls.sendall(b"y")
                    except (ssl.SSLError,BrokenPipeError,ConnectionResetError):
                        pass  # The old channel must already be closed.

        def dial(address,timeout):
            assert address==("fixture.invalid",443)
            a,b=socket.socketpair()
            a.settimeout(5)
            workers.append(pool.submit(serve,b))
            return a

        def trial(label,idle):
            with BoundedGate(folder/label) as g:
                g.peer_pid=os.getpid()
                g.upstream=("fixture.invalid",443)
                if label=="old":
                    g.lifetime=180
                g.idle_timeout=idle
                c,s=socket.socketpair()
                with c:
                    g.process_request(s,None)
                    c.settimeout(delay+5)
                    c.sendall(gate.CONNECT)
                    assert gate.header(c).startswith(b"HTTP/1.1 200 ")
                    with client.wrap_socket(c,server_hostname=gate.DOMAIN) as tls:
                        start=time.monotonic()
                        tls.sendall(b"x")
                        try:
                            response=tls.recv(1)
                        except (BrokenPipeError,ConnectionResetError,ssl.SSLEOFError):
                            if label!="old":
                                raise
                            response=b""
                        elapsed=time.monotonic()-start
                g.server_close()
                stats=g.snapshot()
                print(label,round(elapsed,3),g.failure,stats,flush=True)
                assert all(stats[k]==1 for k in ("connect_accepted","sni_validated","proxy_accepted"))
                assert stats["tls_sent"]>0 and stats["tls_received"]>0
                if label=="old":
                    assert response==b"" and g.failure==gate.Failure.RELAY_IDLE_TIMEOUT
                    assert old-.05<=elapsed<delay
                else:
                    assert response==b"y" and not g.failed.is_set() and elapsed>=delay-.05

        with patch.object(gate,"socket",SimpleNamespace(create_connection=dial)):
            runs=[pool.submit(trial,"old",old),pool.submit(trial,"new",BoundedGate.idle_timeout)]
            for task in runs:
                task.result(timeout=delay+10)
            assert len(workers)==2
            for task in workers:
                task.result(timeout=5)


if __name__=="__main__":
    assert __debug__ and sys.argv[1:] in ([],["--long"])
    compare(bool(sys.argv[1:]))
