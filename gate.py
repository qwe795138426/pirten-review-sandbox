"""One fixed CONNECT destination. No HTTP body inspection or TLS termination."""
import select
import socket
import socketserver
import ssl
import threading
from urllib.parse import urlsplit

DOMAIN = "api.pirten.com"
CONNECT = b"CONNECT api.pirten.com:443 HTTP/1.1\r\nHost: api.pirten.com:443\r\n\r\n"


def proxy_address(value):
    p = urlsplit(value)
    if (p.scheme != "http" or not p.hostname or p.username is not None
            or p.path not in ("", "/") or p.query or p.fragment or not p.port):
        raise ValueError("unsupported platform proxy")
    return p.hostname, p.port


def header(sock):
    buf = bytearray()
    while len(buf) < 4096:
        data = sock.recv(1)
        if not data:
            break
        buf.extend(data)
        if buf.endswith(b"\r\n\r\n"):
            return bytes(buf)
    raise ValueError("invalid header")


def exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ValueError("short TLS record")
        buf.extend(chunk)
    return bytes(buf)


def hello(sock):
    # Accept one complete ClientHello record only. Never return local TLS bytes.
    prefix = exact(sock, 5)
    n = int.from_bytes(prefix[3:], "big")
    if len(prefix) != 5 or prefix[:2] != b"\x16\x03" or not 4 < n <= 16384:
        raise ValueError("invalid TLS")
    body = exact(sock, n)
    if len(body) != n or body[0] != 1 or int.from_bytes(body[1:4], "big") != n-4:
        raise ValueError("invalid ClientHello")
    names = []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.sni_callback = lambda obj, name, context: names.append(name)
    inp = ssl.MemoryBIO()
    inp.write(prefix + body)
    # With no server certificate, OpenSSL stops after inspecting the SNI.
    try:
        ctx.wrap_bio(inp, ssl.MemoryBIO(), server_side=True).do_handshake()
    except ssl.SSLError:
        pass
    if names != [DOMAIN]:
        raise ValueError("wrong SNI")
    return prefix + body


class Gate(socketserver.ThreadingUnixStreamServer):
    daemon_threads = False
    upstream = None

    def handle_error(self, request, client_address):
        # No exception strings, headers or upstream diagnostics in logs.
        self.failed.set()

    def __init__(self, path):
        self.failed = threading.Event()
        super().__init__(str(path), Tunnel)


class Tunnel(socketserver.BaseRequestHandler):
    def handle(self):
        client = self.request
        client.settimeout(10)
        if header(client).lower() != CONNECT.lower():
            if self.server.upstream is not None:
                self.server.failed.set()
            client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            return
        client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        upstream = self.server.upstream
        if upstream is None:  # offline container policy probe
            return
        record = hello(client)
        with socket.create_connection(upstream, timeout=12) as proxy:
            proxy.sendall(CONNECT)
            if not header(proxy).startswith((b"HTTP/1.1 200 ", b"HTTP/1.0 200 ")):
                raise ValueError("platform denied CONNECT")
            proxy.sendall(record)
            while True:
                ready = select.select([client, proxy], [], [], 120)[0]
                if not ready:
                    raise TimeoutError()
                for src in ready:
                    data = src.recv(65536)
                    if not data:
                        return
                    (proxy if src is client else client).sendall(data)
