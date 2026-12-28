#include <string.h>
#include <sys/stat.h>
// PID 1 owns transport only. No interpreter is readable by the CLI account.
static void deny_network(void) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        DENY(socket), DENY(socketpair), DENY(connect), DENY(bind), DENY(listen),
        DENY(accept), DENY(accept4), DENY(sendmsg), DENY(recvmsg), DENY(pidfd_getfd),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW),
    };
    struct sock_fprog p = {sizeof f/sizeof *f, f};
    assert(!prctl(PR_SET_SECCOMP,SECCOMP_MODE_FILTER,&p));
}

int main(int argc, char **argv) {
    int worker=getuid()==65533, cli=getuid()==65532;
    assert((worker || cli || getuid()==65534) && geteuid()==getuid());
    assert(!getenv("OPENAI_API_KEY") && !getenv("GITHUB_TOKEN"));
    int keyed=cli && argc>2 && !strcmp(argv[1],"run");
    assert(keyed ? (getenv("PIRTEN_API_KEY") && *getenv("PIRTEN_API_KEY"))
                 : !getenv("PIRTEN_API_KEY"));
    const int n=cli?26:(worker?4:1);
    const long mb=cli?530:(worker?48:64);
    const struct rlimit space={mb<<20,mb<<20}, tasks={n,n};
    assert(!setrlimit(RLIMIT_AS,&space) && !setrlimit(RLIMIT_NPROC,&tasks));
    restrict_calls();
    check(RLIMIT_NPROC,n);
    check(RLIMIT_AS,mb<<20);
    check(RLIMIT_NOFILE,128);
    check(RLIMIT_CPU,20);
    check(RLIMIT_CORE,0);
    check(RLIMIT_FSIZE,4<<20);
    assert(!close_range(3,~0U,0));
    if(cli) {
        cpu_set_t allowed;
        assert(!sched_getaffinity(0,sizeof allowed,&allowed));
        int i=0;
        while(i<CPU_SETSIZE && !CPU_ISSET(i,&allowed)) i++;
        assert(i<CPU_SETSIZE);
        CPU_ZERO(&allowed);
        CPU_SET(i,&allowed);
        assert(!sched_setaffinity(0,sizeof allowed,&allowed));
        assert(getgid()==65532 && access("/usr/bin/python3",R_OK)<0 &&
               access("/dash",R_OK)<0 && access("/work",W_OK)<0);
        if(argc==2 && !strcmp(argv[1],"ready")) {
            struct stat st;
            for(int i=0;i<100;i++) {
                if(lstat("/work/dispatch",&st)==0) {
                    assert(S_ISSOCK(st.st_mode) && st.st_uid==65533);
                    return 0;
                }
                usleep(20000);
            }
            return 1;
        }
        if(argc==2 && !strcmp(argv[1],"init")) {
            assert(!setenv("PROBE_MB","530",1));
            saturation(n);
            assert(!mkdir("/scratch/state",0700));
            return 0;
        }
        assert(argc>2 && (keyed || !strcmp(argv[1],"features")));
        // alarm survives execv, consumes no extra task and is not inherited by forks.
        if(keyed) {
            char *end;
            long seconds=strtol(argv[2],&end,10);
            assert(!*end && seconds>=10 && seconds<=1800 && argc>3);
            assert(signal(SIGALRM,SIG_DFL)!=SIG_ERR && alarm(seconds)==0);
            argv++;
        }
        argv[1]="codex";
        execv("/bin/codex",argv+1);
        return errno;
    }
    if(worker && argc==2 && !strcmp(argv[1],"tool")) {
        deny_network();
        assert(!chdir("/work"));
        char *env[]={"HOME=/work","TMPDIR=/work","PATH=/tools:/usr/bin","PYTHONDONTWRITEBYTECODE=1",NULL};
        execle("/dash","sh","-s",NULL,env);
        return errno;
    }
    if(worker && argc==2 && !strcmp(argv[1],"discard-test")) {
        deny_network();
        struct stat st;
        const char *path="/work/test_solution.py";
        assert(!lstat(path,&st) && S_ISREG(st.st_mode) && st.st_uid==65533);
        assert(st.st_nlink==1 && st.st_size<=32768);
        assert(!unlink(path));
        return 0;
    }
    if(worker && argc==2 && !strcmp(argv[1],"collect")) {
        deny_network();
        execl("/usr/bin/python3","python3","-I","-S","-B","/artifact.py",(char*)NULL);
        return errno;
    }
    assert(argc==1);
    if(worker) {
        assert(!setenv("PROBE_MB","48",1));
        saturation(n);
        assert(!prctl(PR_SET_CHILD_SUBREAPER,1,0,0,0));
    } else {
        assert(getpid()==1);
    }
    execl("/usr/bin/python3","python3","-I","-S","-B",
          worker?"/worker.py":"/supervisor.py",(char*)NULL);
    return 1;
}
