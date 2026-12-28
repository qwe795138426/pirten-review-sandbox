"""One fixed CONNECT destination. No HTTP body inspection or TLS termination."""
from contextlib import nullcontext
from enum import Enum
import re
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
    PEER_MISMATCH = "peer_mismatch"
    CONNECTION_LIMIT = "connection_limit"
    CONCURRENCY_LIMIT = "concurrency_limit"
    CONNECT_TARGET = "connect_target"
    CONNECT_PORT = "connect_port"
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
    RELAY_SELECT = "relay_select"
    RELAY_CLIENT_READ = "relay_client_read"
    RELAY_PROXY_READ = "relay_proxy_read"
    RELAY_CLIENT_WRITE = "relay_client_write"
    RELAY_PROXY_WRITE = "relay_proxy_write"
    RELAY_CLIENT_RESET = "relay_client_reset"
    RELAY_PROXY_RESET = "relay_proxy_reset"
    RELAY_CLIENT_PIPE = "relay_client_pipe"
    RELAY_PROXY_PIPE = "relay_proxy_pipe"
    RELAY_BYTE_LIMIT = "relay_byte_limit"
    TUNNEL_DEADLINE = "tunnel_deadline"
    RELAY_IDLE_TIMEOUT = "relay_idle_timeout"
    UNEXPECTED = "unexpected"


# Only the post-CONNECT, post-SNI relay may attest to these conditions.
# This is transport evidence. TLS certificate verification belongs to the CLI.
INTERRUPTIONS = frozenset({
    Failure.RELAY_CLIENT_RESET, Failure.RELAY_PROXY_RESET,
    Failure.RELAY_CLIENT_PIPE, Failure.RELAY_PROXY_PIPE, Failure.RELAY_IDLE_TIMEOUT,
})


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

    def mark_failed(self, code, *, verified_relay=False):
        with self.failure_lock:
            if self.failure is None:
                self.failure = code if isinstance(code, Failure) else Failure.UNEXPECTED
            if not verified_relay or code not in INTERRUPTIONS:
                self.quarantine_required = True
                if getattr(self, "quarantine_reason", None) is None:
                    self.quarantine_reason = code if isinstance(code, Failure) else Failure.UNEXPECTED
            self.failed.set()

    def handle_error(self, request, client_address):
        # Never log exception strings, headers or upstream diagnostics.
        self.mark_failed(Failure.UNEXPECTED)

    def __init__(self, path):
        self.failed = threading.Event()
        self.failure_lock = threading.Lock()
        self.failure = None
        self.quarantine_required = False
        self.quarantine_reason = None
        super().__init__(str(path), Tunnel)


def relay(client, proxy, idle_timeout=120, record=None, stopped=None):
    # Enter only after policy verification and successful first-record forwarding.
    sent = received = False
    while True:
        if stopped is not None and stopped.is_set():
            return
        ready = io(lambda: select.select([client, proxy], [], [], idle_timeout)[0],
                   Failure.RELAY_IDLE_TIMEOUT, Failure.RELAY_SELECT if record else Failure.RELAY_IO)
        if not ready:
            raise Fault(Failure.RELAY_IDLE_TIMEOUT)
        for src in ready:
            local = src is client
            try:
                data = src.recv(65536)
            except ConnectionResetError:
                if not record:
                    return
                raise Fault(Failure.RELAY_CLIENT_RESET if local else Failure.RELAY_PROXY_RESET) from None
            except TimeoutError:
                raise Fault(Failure.READ_TIMEOUT) from None
            except OSError:
                code = Failure.RELAY_CLIENT_READ if local else Failure.RELAY_PROXY_READ
                raise Fault(code if record else Failure.RELAY_IO) from None
            if stopped is not None and stopped.is_set():
                return
            if not data:
                if record:
                    record("client_eof" if local else "proxy_eof", 1)
                return
            try:
                (proxy if local else client).sendall(data)
            except ConnectionResetError:
                if not record:
                    return
                raise Fault(Failure.RELAY_PROXY_RESET if local else Failure.RELAY_CLIENT_RESET) from None
            except BrokenPipeError:
                # A concurrent close can make a final write race an already
                # pending EOF. Require actual EOF on that same socket. No peek
                # at cleartext, no retry. The CLI still has to confirm the turn.
                dst = proxy if local else client
                if record and sent and received:
                    ready_now = io(lambda: select.select([dst], [], [], 0)[0],
                                   Failure.READ_TIMEOUT, Failure.RELAY_SELECT)
                    if ready_now and io(lambda: dst.recv(1), Failure.READ_TIMEOUT,
                                        Failure.RELAY_PROXY_READ if local else Failure.RELAY_CLIENT_READ) == b"":
                        record("proxy_pipe_eof" if local else "client_pipe_eof", 1)
                        return
                code = Failure.RELAY_PROXY_PIPE if local else Failure.RELAY_CLIENT_PIPE
                raise Fault(code if record else Failure.RELAY_IO) from None
            except TimeoutError:
                raise Fault(Failure.WRITE_TIMEOUT) from None
            except OSError:
                code = Failure.RELAY_PROXY_WRITE if local else Failure.RELAY_CLIENT_WRITE
                raise Fault(code if record else Failure.RELAY_IO) from None
            if record:
                sent |= local
                received |= not local
                record("tls_sent" if local else "tls_received",len(data))


class Tunnel(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.tunnel()
        except Fault as exc:
            self.server.mark_failed(exc.code)

    def tunnel(self):
        client = self.request
        upstream = self.server.upstream
        count = getattr(self.server, "count", None)
        io(lambda: client.settimeout(10), Failure.READ_TIMEOUT, Failure.INITIAL_IO)
        received = io(lambda: header(client), Failure.READ_TIMEOUT, Failure.INITIAL_IO)
        if received.lower() != CONNECT.lower():
            if upstream is not None:
                code = Failure.CONNECT_POLICY
                if count:
                    # Classification only. The exact CONNECT check above is
                    # the sole allow rule. Never reflect the rejected header.
                    code = Failure.CONNECT_TARGET
                    if re.fullmatch(rb"connect api\.pirten\.com:[0-9]+ http/1\.1\r\nhost: api\.pirten\.com:[0-9]+\r\n\r\n",
                                    received.lower()):
                        code = Failure.CONNECT_PORT
                self.server.mark_failed(code)
            io(lambda: client.sendall(b"HTTP/1.1 403 Forbidden\r\n\r\n"),
               Failure.WRITE_TIMEOUT, Failure.INITIAL_IO)
            return
        io(lambda: client.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n"),
           Failure.WRITE_TIMEOUT, Failure.INITIAL_IO)
        if upstream is None:  # offline container policy probe
            return
        if count:
            count("connect_accepted")
        record = io(lambda: hello(client), Failure.READ_TIMEOUT, Failure.TLS_IO)
        if count:
            count("sni_validated")
            # Native only. A failed gate can validate a local ClientHello
            # for diagnosis but can never admit another upstream connection.
            if self.server.closed_after_policy():
                return
        with io(lambda: socket.create_connection(upstream, timeout=12),
                Failure.CONNECT_TIMEOUT, Failure.PLATFORM_CONNECT_IO) as proxy, (
                self.server.watch_proxy(proxy) if count else nullcontext()):
            if count and self.server.failed.is_set():
                return
            io(lambda: proxy.sendall(CONNECT), Failure.WRITE_TIMEOUT, Failure.PLATFORM_WRITE_IO)
            response = io(lambda: header(proxy, Failure.PLATFORM_HEADER_EOF,
                                        Failure.PLATFORM_HEADER_INVALID),
                          Failure.READ_TIMEOUT, Failure.PLATFORM_HEADER_IO)
            if not response.startswith((b"HTTP/1.1 200 ", b"HTTP/1.0 200 ")):
                raise Fault(Failure.PLATFORM_CONNECT_REJECTED)
            if count:
                count("proxy_accepted")
            if count and self.server.failed.is_set():
                return
            io(lambda: proxy.sendall(record), Failure.WRITE_TIMEOUT, Failure.PLATFORM_WRITE_IO)
            if count:
                count("tls_sent",len(record))
            directions = set()

            def track(key, n):
                if key in ("tls_sent", "tls_received"):
                    directions.add(key)
                count(key, n)

            try:
                relay(client, proxy, getattr(self.server,"idle_timeout",120),
                      track if count else None, self.server.failed if count else None)
            except Fault as exc:
                if not count:
                    raise
                self.server.mark_failed(exc.code, verified_relay=len(directions)==2)
