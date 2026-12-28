// Fixed offline probe only. No arbitrary command or provider option.
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#define DENY(nr) BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_##nr,0,1), \
    BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM)
static void restrict_calls(void) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K,0x40000000,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        DENY(unshare), DENY(setns), DENY(mount), DENY(pivot_root),
        DENY(setuid), DENY(setreuid), DENY(setresuid), DENY(setfsuid),
        DENY(setgid), DENY(setregid), DENY(setresgid), DENY(setfsgid), DENY(setgroups),
        DENY(memfd_create), DENY(memfd_secret), DENY(shmget), DENY(shmat),
        DENY(semget), DENY(msgget), DENY(mq_open), DENY(io_uring_setup),
        DENY(ptrace), DENY(process_vm_writev), DENY(process_vm_readv),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone3,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|ENOSYS),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_clone,0,3),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,args[0])),
        BPF_JUMP(BPF_JMP|BPF_JSET|BPF_K,CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWIPC|
                 CLONE_NEWNET|CLONE_NEWUTS|CLONE_NEWPID|CLONE_NEWCGROUP,0,1),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {sizeof f/sizeof *f, f};
    assert(prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)==1);
    assert(!prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &p));
}

static void check(int key, rlim_t value) {
    struct rlimit r;
    assert(!getrlimit(key,&r) && r.rlim_cur==value && r.rlim_max==value);
    r.rlim_max++;
    assert(setrlimit(key,&r)==-1 && errno==EPERM);
}
static void *hold(void *arg) {
    char c;
    assert(read(*(int*)arg,&c,1)==0);
    return NULL;
}

static void saturation(int n) {
    int pipefd[2], status;
    assert(!pipe(pipefd));
    pthread_t threads[27];
    pthread_attr_t attr;
    assert(!pthread_attr_init(&attr));
    assert(!pthread_attr_setstacksize(&attr,128*1024));
    for(int i=0;i<n-1;i++)
        assert(!pthread_create(&threads[i],&attr,hold,&pipefd[0]));
    assert(pthread_create(&threads[n-1],&attr,hold,&pipefd[0])==EAGAIN);
    pid_t extra=fork();
    if(!extra) _exit(90);
    assert(extra==-1 && errno==EAGAIN);
    close(pipefd[1]);
    for(int i=0;i<n-1;i++) assert(!pthread_join(threads[i],NULL));
    close(pipefd[0]);
    // Next saturate with separate, idle processes. Stop at the first unexpected result.
    assert(!pipe(pipefd));
    pid_t children[26];
    for(int i=0;i<n-1;i++) {
        children[i]=fork();
        assert(children[i]>=0);
        if(!children[i]) {
            close(pipefd[1]);
            hold(&pipefd[0]);
            _exit(0);
        }
    }
    extra=fork();
    if(!extra) _exit(91);
    assert(extra==-1 && errno==EAGAIN);
    close(pipefd[1]);
    for(int i=0;i<n-1;i++)
        assert(waitpid(children[i],&status,0)==children[i] && status==0);
    close(pipefd[0]);
    // A separate child checks inheritance down two generations.
    pid_t child=fork();
    assert(child>=0);
    if(!child) {
        pid_t grand=fork();
        assert(grand>=0);
        if(!grand) {
            check(RLIMIT_NPROC,n);
            check(RLIMIT_AS,atol(getenv("PROBE_MB"))<<20);
            check(RLIMIT_CPU,20);
            assert(setuid(0)==-1 && errno==EPERM);
            assert(unshare(CLONE_NEWUSER)==-1 && errno==EPERM);
            assert(memfd_create("probe",0)==-1 && errno==EPERM);
            _exit(0);
        }
        assert(waitpid(grand,&status,0)==grand && status==0);
        _exit(0);
    }
    assert(waitpid(child,&status,0)==child && status==0);
}
#ifdef NATIVE_PROBE
#include "../native/entry.h"
#else
int main(int argc, char **argv) {
    // Execute this branch from the real CLI tool, after both exec boundaries.
    if(argc==3 && getpid()!=1) {
        assert(getuid()==65534 && geteuid()==65534);
        assert(!getenv("PIRTEN_API_KEY") && !getenv("OPENAI_API_KEY"));
        check(RLIMIT_NPROC,atoi(argv[1]));
        check(RLIMIT_AS,atol(argv[2])<<20);
        check(RLIMIT_CPU,20);
        check(RLIMIT_NOFILE,128);
        check(RLIMIT_FSIZE,4<<20);
        check(RLIMIT_CORE,0);
        assert(memfd_create("check",0)==-1 && errno==EPERM);
        assert(unshare(CLONE_NEWNS)==-1 && errno==EPERM);
        assert(open("/outside",O_CREAT|O_WRONLY,0600)==-1 && errno==EROFS);
        usleep(150000);
        puts("inherited-ok");
        return 0;
    }
    assert(getuid()==65534 && getpid()==1 && !getenv("PIRTEN_API_KEY"));
    int n=atoi(getenv("PROBE_N")), mb=atoi(getenv("PROBE_MB"));
    assert(n>=10 && n<=18 && mb>=448 && mb<=768 && n*mb<=9216);
    rlim_t as=(rlim_t)mb<<20;
    struct rlimit limit={as,as};
    assert(!setrlimit(RLIMIT_AS,&limit));
    restrict_calls();
    check(RLIMIT_AS,as);
    check(RLIMIT_NPROC,n);
    check(RLIMIT_CPU,20);
    check(RLIMIT_CORE,0);
    check(RLIMIT_FSIZE,4<<20);
    check(RLIMIT_NOFILE,128);
    assert(mmap(NULL,as+4096,PROT_NONE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0)==MAP_FAILED && errno==ENOMEM);
    saturation(n);
    printf("uid tasks=%d AS=%d MiB, fork/thread EAGAIN, raise EPERM, inheritance OK\n",n,mb);
    fflush(stdout);
    execl("/usr/bin/python3","python3","-I","-B","-S","/fixture.py",(char*)NULL);
    return 1;
}
#endif
