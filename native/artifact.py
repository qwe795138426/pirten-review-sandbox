"""Stop the current worker, then collect only explicitly named small sources."""
import errno
import json
import os
import stat
import time


FILE_REASONS=frozenset({"symlink","not_regular","link_count","owner","size",
                        "changed","utf8","file_io"})


class FileRejected(AssertionError):
    pass


def identity(info):
    return (info.st_dev,info.st_ino,info.st_mode,info.st_uid,info.st_nlink,
            info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def read_source(directory, name, uid, limit=32768):
    fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=directory)
    try:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise FileRejected("not_regular")
        if info.st_nlink!=1:
            raise FileRejected("link_count")
        if info.st_uid!=uid:
            raise FileRejected("owner")
        if info.st_size>limit:
            raise FileRejected("size")
        data=os.read(fd,limit+1)
        try:
            current=os.stat(name,dir_fd=directory,follow_symlinks=False)
        except FileNotFoundError:
            raise FileRejected("changed") from None
        if (len(data)!=info.st_size or identity(info)!=identity(os.fstat(fd))
                or identity(info)!=identity(current)):
            raise FileRejected("changed")
        return data.decode()
    finally:
        os.close(fd)


def stop_writers():
    assert os.getuid()==65533 and os.getpid()!=1 and os.getcwd()=="/work"
    deadline=time.monotonic()+2
    while True:
        running=False
        # glob can silently skip unreadable directories. Never infer quiescence
        # from a failed scan. Only a process disappearing is expected.
        for name in os.listdir("/proc"):
            if not name.isdecimal() or int(name)==os.getpid():
                continue
            try:
                with open("/proc/"+name+"/status","rb") as src:
                    fields={k:v for k,_,v in (row.partition(b":") for row in src)}
                if fields[b"State"].split()[0]==b"Z":
                    continue
                uid=int(fields[b"Uid"].split()[0])
                if int(name)==1:
                    assert uid==65534
                    continue
                assert uid in (65532,65533)
                running=True
                if uid==65533:
                    os.kill(int(name),9)
            except (ProcessLookupError,FileNotFoundError):
                continue
        if not running:
            return
        if time.monotonic()>=deadline:
            raise TimeoutError()
        time.sleep(.02)


def sources(directory,uid):
    files={}
    rejected={}
    for name in ("solution.py","test_solution.py"):
        try:
            files[name]=read_source(directory,name,uid)
        except FileNotFoundError:
            continue
        except FileRejected as exc:
            rejected[name]=exc.args[0]
        except UnicodeDecodeError:
            rejected[name]="utf8"
        except OSError as exc:
            rejected[name]="symlink" if exc.errno==errno.ELOOP else "file_io"
    return dict(files=files,rejected=rejected)


def collect():
    try:
        stop_writers()
    except TimeoutError:
        raise SystemExit(71)
    except Exception:
        raise SystemExit(72)
    try:
        info=os.lstat("dispatch")
        assert stat.S_ISSOCK(info.st_mode) and info.st_uid==65533
        os.unlink("dispatch")
    except Exception:
        raise SystemExit(73)
    directory=os.open("/work",os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        return sources(directory,65533)
    finally:
        os.close(directory)


if __name__=="__main__":
    try:
        print(json.dumps(collect()))
    except Exception:
        raise SystemExit(74)
