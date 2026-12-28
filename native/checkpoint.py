"""Private, source-only recovery on the trusted host. No CLI state or logs."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import threading

from artifact import read_source
from profile import safe_source

NAMES={"solution.py","test_solution.py"}
LIMIT=400000


class Store:
    def __init__(self,root,spec,check,gate=None):
        self.gate=gate
        self.path=Path(root)/("native-state-"+secrets.token_hex(8))
        self.path.mkdir(mode=0o700)
        self.spec=spec
        self.check=check
        self.files={}
        self.lock=threading.Lock()
        self.blocked=False

    def validate(self,files):
        assert isinstance(files,dict) and set(files)<=NAMES
        for text in files.values():
            self.check(text.encode())
            safe_source(text)

    def save(self,files):
        with self.lock:
            if self.blocked:
                return
            self.validate(files)
            merged=self.files | files
            if merged==self.files:
                return
            # Keep the last approved version per file. A sibling may be incomplete.
            data=json.dumps(dict(status="partial_unverified",spec=self.spec,files=merged),
                            sort_keys=True).encode()
            assert len(data)<=LIMIT
            self.check(data)
            fd,tmp=tempfile.mkstemp(dir=self.path)
            try:
                with os.fdopen(fd,"wb") as out:
                    out.write(data)
                    out.flush()
                    os.fsync(out.fileno())
                # Serialize publication with the first failed tunnel. Even an
                # already validated write in flight must not publish afterwards.
                with self.gate.failure_lock if self.gate else contextlib.nullcontext():
                    if self.gate and self.gate.failed.is_set():
                        return
                    os.replace(tmp,self.path/"latest.json")
                directory=os.open(self.path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:
                    os.fsync(directory)
                finally:
                    os.close(directory)
            finally:
                Path(tmp).unlink(missing_ok=True)
            self.files=merged
            print("checkpoint",len(merged),hashlib.sha256(data).hexdigest(),flush=True)

    def quarantine(self):
        with self.lock:
            self.blocked=True
            try:
                os.replace(self.path/"latest.json",self.path/"quarantined")
            except FileNotFoundError:
                pass

    def restore(self,name):
        assert re.fullmatch(r"native-state-[0-9a-f]{16}",name)
        directory=os.open(self.path.parent/name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            info=os.fstat(directory)
            assert info.st_uid==os.getuid() and stat.S_IMODE(info.st_mode)==0o700
            raw=read_source(directory,"latest.json",os.getuid(),LIMIT)
        finally:
            os.close(directory)
        self.check(raw.encode())
        record=json.loads(raw)
        assert set(record)=={"status","spec","files"} and record["spec"]==self.spec
        assert record["status"]=="partial_unverified" and record["files"]
        self.validate(record["files"])
        return record["files"]
