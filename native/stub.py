"""No IP server, DNS, or real upstream. The original gate dials an in-memory peer."""
from contextlib import contextmanager
import errno
import json
import re
import socket
import ssl
import time
import struct
import threading
from types import SimpleNamespace
from unittest.mock import patch
import gate


class Local:
    def __init__(self, folder, interrupt=False, busy=False):
        self.busy=busy
        self.interrupt=interrupt
        self.closed=False
        self.ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(folder/"leaf.crt",folder/"leaf.key")
        self.count=0
        self.completed=0
        self.failed=threading.Event()
        self.threads=[]
        self.lock=threading.Lock()
        self.issued={}
        self.matched=set()

    def observe_outputs(self,request):
        # Only the local TLS fixture sees cleartext. Historical outputs may
        # legitimately recur across requests. Each fresh call must be matched
        # exactly once in the very next request before generating another step.
        outputs=[x for x in request["input"] if x["type"]=="function_call_output"]
        ids=[x["call_id"] for x in outputs]
        with self.lock:
            assert len(set(ids))==len(ids) and set(ids)<=self.issued.keys()
            assert self.issued.keys()-self.matched<=set(ids)
            assert all(isinstance(x["output"],str) and x["output"].strip() for x in outputs)
            self.matched.update(ids)

    def verify_outputs(self):
        missing=self.issued.keys()-self.matched
        assert missing==({"call_3"} if self.busy else set())
        print("fixture delivery",dict(sse_completed=self.completed,issued=len(self.issued),
            matched=len(self.matched),pending=len(missing),
            exec_command=list(self.issued.values()).count("exec_command"),
            write_stdin=list(self.issued.values()).count("write_stdin")),flush=True)

    def dial(self, address, timeout):
        assert address==("fixture.invalid",443)
        with self.lock:
            self.count+=1
            assert self.count<=8
            a,b=socket.socketpair()
            a.settimeout(4)
            b.settimeout(4)
            t=threading.Thread(target=self.serve,args=(b,self.count))
            self.threads.append(t)
            t.start()
            return a

    def serve(self, sock, index):
        try:
            with sock:
                assert gate.header(sock)==gate.CONNECT
                sock.sendall(b"HTTP/1.1 200 OK\r\n\r\n")
                with self.ctx.wrap_socket(sock,server_side=True) as tls:
                    head=gate.header(tls)
                    assert head.startswith(b"POST /v1/responses HTTP/1.1\r\n")
                    assert re.search(rb"(?im)^authorization: Bearer offline-[0-9a-f]{32}\r$",head)
                    n=int(re.search(rb"(?im)^content-length: (\d+)\r$",head)[1])
                    assert 0<n<=524288
                    request=json.loads(gate.exact(tls,n))
                    self.observe_outputs(request)
                    item=self.step(request,index)
                    if item is None:  # Offline disconnect fixture.
                        return
                    if self.interrupt and index==6:
                        # Withhold the final response until the real CLI is stopped.
                        tls.settimeout(20)
                        try:
                            assert tls.recv(1)==b""
                        except (BrokenPipeError,ConnectionResetError):
                            pass
                        self.closed=True
                        return
                    response=dict(id=f"resp_{index}",object="response",output=[])
                    events=[dict(type="response.created",response=response),
                            dict(type="response.output_item.done",output_index=0,item=item),
                            dict(type="response.completed",response=dict(response,output=[item],status="completed"))]
                    truncated=getattr(self,"case",None)=="truncated" and index==2
                    if truncated:
                        events.pop()  # Valid SSE prefix, no response.completed.
                    if item["type"]=="function_call":
                        with self.lock:
                            assert item["call_id"] not in self.issued
                            self.issued[item["call_id"]]=item["name"]
                    payload="".join("event: "+x["type"]+"\ndata: "+json.dumps(x)+"\n\n" for x in events).encode()
                    headers=b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\nContent-Length: "+str(len(payload)).encode()+b"\r\n\r\n"
                    if getattr(self,"case",None)=="delayed":
                        tls.sendall(headers)
                        for offset in range(0,len(payload),128):
                            time.sleep(.3)
                            tls.sendall(payload[offset:offset+128])
                    else:
                        self.reply(tls,index,headers,payload)
                    with self.lock:
                        self.completed+=int(not truncated)
        except Exception as e:
            if isinstance(e,ssl.SSLError):
                reason=e.reason if e.reason in {
                    "TLSV1_ALERT_UNKNOWN_CA","SSLV3_ALERT_BAD_CERTIFICATE",
                    "SSLV3_ALERT_CERTIFICATE_EXPIRED","SSLV3_ALERT_CERTIFICATE_UNKNOWN",
                    "UNEXPECTED_EOF_WHILE_READING","TLSV1_ALERT_INTERNAL_ERROR"} else "other_tls"
                print("fixture TLS",index,reason,flush=True)
            else:
                print("fixture stage",index,type(e).__name__,flush=True)
            self.failed.set()

    def reply(self,tls,index,headers,payload):
        tls.sendall(headers+payload)

    def step(self,request,index):
        assert {(t["type"],t.get("name")) for t in request["tools"]}=={
            ("function","exec_command"),("function","write_stdin"),("function","request_user_input")}
        if index not in (1,7):
            time.sleep(.35)  # Small local response delay between tool calls.
            result=next(v["output"] for v in request["input"]
                        if v.get("type")=="function_call_output" and v.get("call_id")==f"call_{index-1}")
            if "temporarily unavailable" in str(result):
                print("fixture resource unavailable",flush=True)
        name="exec_command"
        if index==1:
            time.sleep(11)  # Let transient startup threads retire under the real UID cap.
            args={"cmd":"test -s spec.md && printf 'unfinished\\n' > solution.py; echo intentional-failure >&2; exit 7"}
        elif index in (2,7):
            if index==2:
                assert "intentional-failure" in result and "code 7" in result
            else:
                history=json.dumps(request["input"])
                for text in ("Refine the synthetic suffix bounds and test duplicates.",
                             "Run the synthetic suffix test fixture.","verified","async-ready"):
                    assert text in history
                assert history.count("Run the synthetic suffix test fixture.")==1
                assert history.count("Refine the synthetic suffix bounds and test duplicates.")==1
                time.sleep(11)  # Let transient startup threads retire under the real UID cap.
            body="xs[-(w+r):]" if index==2 else "xs[max(0,len(xs)-w-r):]"
            cmd=("test -s solution.py && printf '%s\\n' 'def suffix(xs,w,r):' "
                 f"'    return {body}' > solution.py && exec /usr/bin/python3 -I -B -S /verify.py")
            args={"cmd":cmd}
            if index==7:
                args.update(shell="/usr/bin/python3",login=False)
        elif index==3:
            assert "verified" in result
            args={"cmd":"""printf 'from solution import suffix\\nassert suffix([3,3],1,1)==[3,3]\\n' > test_solution.py &&
python3 test_solution.py && exec python3 -c 'import time; time.sleep(1); print("async-ready")'""",
                  "yield_time_ms":100}
            if self.busy:
                args["yield_time_ms"]=30000
                args["cmd"]=args["cmd"].replace("time.sleep(1)","time.sleep(11)")
        elif index==4:
            match=re.search(r"session ID (\d+)", result)
            assert match
            name="write_stdin"
            args={"session_id":int(match[1]),"chars":"","yield_time_ms":3000}
        elif index==5:
            assert "async-ready" in result
            name="request_user_input"
            args={"questions":[{"header":"Fixture","id":"test","question":"Choose test coverage",
                                "options":[{"label":"Basic","description":"Use basic tests"},
                                           {"label":"Full","description":"Include edge cases"}]}]}
        elif index in (6,8):
            if index==6:
                assert any(w in result for w in ("not available","unavailable","not supported"))
            else:
                assert "verified" in result
            return dict(type="message",id=f"msg_{index}",role="assistant",status="completed",
                        content=[dict(type="output_text",text="fixture done",annotations=[])])
        else:
            raise AssertionError()
        return dict(type="function_call",name=name,id=f"fc_{index}",call_id=f"call_{index}",
                    arguments=json.dumps(args),status="completed")

    def install(self):
        # Change only this test process's gate module binding. All upstream
        # dials become socketpairs before a container can start.
        return patch.object(gate,"socket",SimpleNamespace(create_connection=self.dial))

    def verify(self):
        for t in self.threads:
            t.join(6)
            assert not t.is_alive()
        self.verify_outputs()
        assert self.closed==self.interrupt and not self.failed.is_set()
        if self.busy:
            assert self.count==self.completed==3
        else:
            assert self.count==8 and self.completed==8-int(self.interrupt)


class BoundedGate(gate.Gate):
    capacity = request_queue_size = 4
    peer_pid = None
    accepted = 0
    byte_limit = 8 << 20
    idle_timeout = 360
    lifetime = 900

    def __init__(self,path):
        super().__init__(path)
        self.slots=threading.BoundedSemaphore(self.capacity)
        self.proxies=set()
        self.totals=dict(closed_validated=0,connect_accepted=0,sni_validated=0,proxy_accepted=0,
                         tls_sent=0,tls_received=0,client_eof=0,proxy_eof=0,
                         client_pipe_eof=0,proxy_pipe_eof=0)

    def closed_after_policy(self):
        # Admission is serialized with both failure and checkpoint publication.
        # This counter is NOT a failure code or a reason to clear quarantine.
        with self.failure_lock:
            if not self.failed.is_set():
                return False
            self.totals["closed_validated"]+=1
            return True

    @contextmanager
    def watch_proxy(self,proxy):
        # A previously admitted dial can finish after a different tunnel
        # failed. Before any proxy write recheck the latch in Tunnel.tunnel.
        with self.failure_lock:
            self.proxies.add(proxy)
        try:
            yield
        finally:
            with self.failure_lock:
                self.proxies.discard(proxy)

    def mark_failed(self,code,*,verified_relay=False):
        super().mark_failed(code,verified_relay=verified_relay)
        with self.failure_lock:
            active=tuple(self.proxies)
        for proxy in active:
            try:
                proxy.shutdown(socket.SHUT_RDWR)
            except OSError as exc:
                # The peer may have reset, or the owner already closed it.
                if exc.errno not in (errno.ENOTCONN,errno.EBADF):
                    super().mark_failed(gate.Failure.UNEXPECTED)

    def count(self,key,n=1):
        with self.failure_lock:
            self.totals[key]+=n

    def snapshot(self):
        with self.failure_lock:
            return self.totals.copy()

    def drain(self,timeout=2):
        # A slot is held through the tunnel handler and its deadline callback.
        end=time.monotonic()+timeout
        held=0
        try:
            for _ in range(self.capacity):
                if not self.slots.acquire(timeout=max(0,end-time.monotonic())):
                    raise TimeoutError("gate drain")
                held+=1
            if self.failed.is_set():
                raise RuntimeError("gate failed")
        finally:
            for _ in range(held):
                self.slots.release()

    def process_request(self, request, address):
        self.accepted+=1
        pid, _, _=struct.unpack("3i",request.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
        if pid<=1 or pid!=self.peer_pid:
            code=gate.Failure.PEER_MISMATCH
        elif self.accepted>128:
            code=gate.Failure.CONNECTION_LIMIT
        elif not self.slots.acquire(blocking=False):
            code=gate.Failure.CONCURRENCY_LIMIT
        else:
            # Never infer policy from the failure latch. Bound and validate
            # even a late local attempt before refusing it at the dial gate.
            super().process_request(request,address)
            return
        self.mark_failed(code)
        self.shutdown_request(request)

    def process_request_thread(self, request, address):
        def expire():
            self.mark_failed(gate.Failure.TUNNEL_DEADLINE)
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        timer=threading.Timer(min(2,self.lifetime) if self.failed.is_set() else self.lifetime,expire)
        timer.start()
        try:
            super().process_request_thread(Budget(request,self.byte_limit),address)
        finally:
            timer.cancel()
            timer.join()
            self.slots.release()


class Budget:
    def __init__(self, sock, cap):
        self.sock,self.left=sock,cap

    def __getattr__(self, name):
        return getattr(self.sock,name)

    def consume(self,n):
        self.left-=n
        if self.left<0:
            raise gate.Fault(gate.Failure.RELAY_BYTE_LIMIT)

    def recv(self,n):
        data=self.sock.recv(min(n,self.left+1))
        self.consume(len(data))
        return data

    def sendall(self,data):
        self.consume(len(data))
        self.sock.sendall(data)
