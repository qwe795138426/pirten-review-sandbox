"""One fixed CONNECT destination. No HTTP body inspection or TLS termination."""
from enum import Enum
import select
import socket
import socketserver
import ssl
import threading
from urllib.parse import urlsplit

DOMAIN = "api.pirten.com"
CONNECT = b"CONNECT api.pirten.com:443 HTTP/1.1\r\nHost: api.pirten.com:443\r\n\r\n"


class Failure(Enum):
    INITIAL_HEADER_EOF = "initial_header_eof"
    INITIAL_HEADER_INVALID = "initial_header_invalid"
    CONNECT_POLICY = "connect_policy"
    TLS_MALFORMED = "tls_malformed"
    TLS_WRONG_SNI = "tls_wrong_sni"
    PLATFORM_HEADER_EOF = "platform_header_eof"
    PLATFORM_HEADER_INVALID = "platform_header_invalid"
    PLATFORM_CONNECT_REJECTED = "platform_connect_rejected"
    CONNECT_TIMEOUT = "connect_timeout"
    READ_TIMEOUT = "read_timeout"
    WRITE_TIMEOUT = "write_timeout"
    INITIAL_IO = "initial_io"
    TLS_IO = "tls_io"
    PLATFORM_CONNECT_IO = "platform_connect_io"
    PLATFORM_HEADER_IO = "platform_header_io"
    PLATFORM_WRITE_IO = "platform_write_io"
    RELAY_IO = "relay_io"
    RELAY_IDLE_TIMEOUT = "relay_idle_timeout"
    UNEXPECTED = "unexpected"


class Fault(ValueError):
    def __init__(self, code):
        super().__init__()
        self.code = code


def io(action, timeout_code, error_code):
    try:
        return action()
    except TimeoutError:
        raise Fault(timeout_code) from None
    except OSError:
        raise Fault(error_code) from None


def proxy_address(value):
    p = urlsplit(value)
    if (p.scheme != "http" or not p.hostname or p.username is not None
            or p.path not in ("", "/") or p.query or p.fragment or not p.port):
        raise ValueError("unsupported platform proxy")
    return p.hostname, p.port


def header(sock, eof=Failure.INITIAL_HEADER_EOF, invalid=Failure.INITIAL_HEADER_INVALID):
    buf = bytearray()
    while len(buf) < 4096:
        data = sock.recv(1)
        if not data:
            raise Fault(eof)
        buf.extend(data)
        if buf.endswith(b"\r\n\r\n"):
            return bytes(buf)
    raise Fault(invalid)


def exact(sock, size):
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise Fault(Failure.TLS_MALFORMED)
        buf.extend(chunk)
    return bytes(buf)


def hello(sock):
    # Accept one complete ClientHello record only. Never return local TLS bytes.
    prefix = exact(sock, 5)
    n = int.from_bytes(prefix[3:], "big")
    if len(prefix) != 5 or prefix[:2] != b"\x16\x03" or not 4 < n <= 16384:
        raise Fault(Failure.TLS_MALFORMED)
    body = exact(sock, n)
    if len(body) != n or body[0] != 1 or int.from_bytes(body[1:4], "big") != n-4:
        raise Fault(Failure.TLS_MALFORMED)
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
        raise Fault(Failure.TLS_WRONG_SNI)
    return prefix + body


class Gate(socketserver.ThreadingUnixStreamServer):
    daemon_threads = False
    upstream = None

    def mark_failed(self, code):
        with self.failure_lock:
            if self.failure is None:
                self.failure = code if isinstance(code, Failure) else Failure.UNEXPECTED
            self.failed.set()

    def handle_error(self, request, client_address):
        # Never log exception strings, headers or upstream diagnostics.
        self.mark_failed(Failure.UNEXPECTED)

    def __init__(self, path):
        self.failed = threading.Event()
        self.failure_lock = threading.Lock()
        self.failure = None
        super().__init__(str(path), Tunnel)


def relay(client, proxy):
    # Enter only after policy verification and successful first-record forwarding.
    while True:
        ready = io(lambda: select.select([client, proxy], [], [], 120)[0],
                   Failure.RELAY_IDLE_TIMEOUT, Failure.RELAY_IO)
        if not ready:
            raise Fault(Failure.RELAY_IDLE_TIMEOUT)
        for src in ready:
            try:
                data = src.recv(65536)
            except ConnectionResetError:
                return
            except TimeoutError:
                raise Fault(Failure.READ_TIMEOUT) from None
            except OSError:
                raise Fault(Failure.RELAY_IO) from None
            if not data:
                return
            try:
                (proxy if src is client else client).sendall(data)
            except ConnectionResetError:
                return
            except TimeoutError:
                raise Fault(Failure.WRITE_TIMEOUT) from None
            except OSError:
                raise Fault(Failure.RELAY_IO) from None


class Tunnel(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.tunnel()
        except Fault as exc:
            self.server.mark_failed(exc.code)

    def tunnel(self):
        client = self.request
        upstream = self.server.upstream
        io(lambda: client.settimeout(10), Failure.READ_TIMEOUT, Failure.INITIAL_IO)
        received = io(lambda: header(client), Failure.READ_TIMEOUT, Failure.INITIAL_IO)
        if received.lower() != CONNECT.lower():
            if upstream is not None:
                self.server.mark_failed(Failure.CONNECT_POLICY)
            io(lambda: client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n"),
               Failure.WRITE_TIMEOUT, Failure.INITIAL_IO)
            return
        io(lambda: client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n"),
           Failure.WRITE_TIMEOUT, Failure.INITIAL_IO)
        if upstream is None:  # offline container policy probe
            return
        record = io(lambda: hello(client), Failure.READ_TIMEOUT, Failure.TLS_IO)
        with io(lambda: socket.create_connection(upstream, timeout=12),
                Failure.CONNECT_TIMEOUT, Failure.PLATFORM_CONNECT_IO) as proxy:
            io(lambda: proxy.sendall(CONNECT), Failure.WRITE_TIMEOUT, Failure.PLATFORM_WRITE_IO)
            response = io(lambda: header(proxy, Failure.PLATFORM_HEADER_EOF,
                                        Failure.PLATFORM_HEADER_INVALID),
                          Failure.READ_TIMEOUT, Failure.PLATFORM_HEADER_IO)
            if not response.startswith((b"HTTP/1.1 200 ", b"HTTP/1.0 200 ")):
                raise Fault(Failure.PLATFORM_CONNECT_REJECTED)
            io(lambda: proxy.sendall(record), Failure.WRITE_TIMEOUT, Failure.PLATFORM_WRITE_IO)
            relay(client, proxy)
