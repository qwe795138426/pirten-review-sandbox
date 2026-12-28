#include <unistd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <netinet/in.h>
#include <stdio.h>
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <string.h>
#include <poll.h>
#include <sys/statvfs.h>

#include <stdlib.h>
#include <fcntl.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/sched.h>
#include <stddef.h>
#include <pthread.h>

#ifdef NDEBUG
#error "Preflight requires assertions"
#endif

#define MIB (1024UL * 1024)
#define AS_LIMIT (1024 * MIB)

static void verify_limit(int resource, rlim_t value) {
    struct rlimit r;
    assert(!getrlimit(resource, &r));
    assert(r.rlim_cur == value && r.rlim_max == value);
}

// Docker does not support --ulimit as. Lower both limits before execve.
// All other values must already have been applied by Docker.
static void constrain(rlim_t address_space) {
    struct rlimit r = {address_space, address_space};
    struct rlimit old;
    assert(!getrlimit(RLIMIT_AS, &old) && old.rlim_cur >= address_space);
    assert(!setrlimit(RLIMIT_AS, &r));
    verify_limit(RLIMIT_AS, address_space);
    verify_limit(RLIMIT_CPU, 60);
    verify_limit(RLIMIT_NPROC, 64);
    verify_limit(RLIMIT_NOFILE, 256);
    verify_limit(RLIMIT_FSIZE, 16 * MIB);
    verify_limit(RLIMIT_CORE, 0);
}

// Disposable, unkeyed check process only. Never touch large allocations.
static void negative_checks(void) {
    assert(mmap(NULL, AS_LIMIT + 4096, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS,
                -1, 0) == MAP_FAILED && errno == ENOMEM);
    assert(dup2(STDOUT_FILENO, 256) == -1 && errno == EBADF);
    int fd = open("/tmp/limit", O_CREAT | O_EXCL | O_WRONLY, 0600);
    assert(fd >= 0 && !unlink("/tmp/limit"));
    signal(SIGXFSZ, SIG_IGN);
    assert(pwrite(fd, "x", 1, 16 * MIB) == -1 && errno == EFBIG);
    close(fd);
    // Reduce this process's task allowance only, then attempt exactly one fork.
    struct rlimit one = {1, 1};
    assert(!setrlimit(RLIMIT_NPROC, &one));
    pid_t pid = fork();
    if (!pid) _exit(1);
    assert(pid == -1 && errno == EAGAIN);
}

// Stack a stricter filter on the existing Docker policy, without changing it.
// Linux x86-64 only. clone3 takes a pointer that classic BPF cannot inspect.
// ENOSYS lets libc use the directly inspectable clone ABI for threads.
static void threads_only(void) {
    struct sock_filter rules[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_fork, 4, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_vfork, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_THREAD, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog filter = {sizeof rules / sizeof rules[0], rules};
    assert(prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1);
    assert(!prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter));
}

static void *thread_probe(void *arg) { return arg; }

static void verify_filter(void) {
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, thread_probe, NULL));
    assert(!pthread_join(thread, NULL));
    pid_t pid = fork();
    if (!pid) _exit(1);
    assert(pid == -1 && errno == EPERM);
}

// Transport only. The host checks CONNECT and TLS before opening an upstream.
static struct sockaddr_in local;

static void check(void) {
    alarm(10);
    assert(getuid() == 65534 && !getenv("PIRTEN_API_KEY"));
    struct statvfs st;
    assert(!statvfs("/review", &st) && (st.f_flag & ST_RDONLY));
    assert(!statvfs("/home", &st) && st.f_blocks * st.f_frsize == 64UL * 1024 * 1024);
    assert(!statvfs("/tmp", &st) && st.f_blocks * st.f_frsize == 32UL * 1024 * 1024);
    char buf[8192] = {0};
    FILE *status = fopen("/proc/self/status", "r");
    assert(status && fread(buf, 1, sizeof(buf)-1, status));
    assert(strstr(buf, "CapBnd:\t0000000000000000") &&
           strstr(buf, "CapEff:\t0000000000000000") &&
           strstr(buf, "NoNewPrivs:\t1") && strstr(buf, "Seccomp:\t2"));
    struct sockaddr_in remote = local;
    remote.sin_addr.s_addr = htonl(0xc0000201); // TEST-NET-1
    remote.sin_port = htons(443);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    assert(connect(fd, (void*)&remote, sizeof remote) < 0 && errno == ENETUNREACH);
    const char *targets[] = {"invalid.example:443", "api.pirten.com:80",
        "api.pirten.com.example:443", "127.0.0.1:443", "api.pirten.com:443"};
    for (int i = 0; i < 5; i++) {
        int c = socket(AF_INET, SOCK_STREAM, 0);
        assert(!connect(c, (void*)&local, sizeof local));
        dprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", targets[i], targets[i]);
        assert(recv(c, buf, 12, MSG_WAITALL) == 12);
        assert(!memcmp(buf+9, i == 4 ? "200" : "403", 3));
        close(c);
    }
}

static void relay(int client) {
    int s = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un path = {.sun_family=AF_UNIX, .sun_path="/run/only.sock"};
    if (connect(s, (void*)&path, sizeof path)) return;
    struct pollfd f[] = {{s,POLLIN,0}, {client,POLLIN,0}};
    while (poll(f, 2, 120000) > 0) {
        for (int i = 0; i < 2; i++) {
            if (!f[i].revents) continue;
            char buf[16384];
            ssize_t n = read(f[i].fd, buf, sizeof buf);
            if (n <= 0) return;
            for (ssize_t off = 0; off < n;) {
                ssize_t wrote = write(f[1-i].fd, buf+off, n-off);
                if (wrote <= 0) return;
                off += wrote;
            }
        }
    }
}

int main(int argc, char **argv) {
    local.sin_family = AF_INET;
    local.sin_port = htons(18888);
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (argc >= 2 && !strcmp(argv[1], "limited")) {
        argc--;
        argv++;
        constrain(argc == 1 ? 32 * MIB : AS_LIMIT);
        if (argc > 2 && !strcmp(argv[1], "codex")) {
            threads_only();
            execv("/bin/codex", argv + 1);
            return 1;
        }
        if (argc == 2 && !strcmp(argv[1], "check")) {
            check();
            negative_checks();
            puts("rlimits-ok");
            return 0;
        }
        if (argc == 2 && !strcmp(argv[1], "diagnostic")) {
            // Only the fixed offline sandbox probe; no task input or secret.
            assert(!getenv("PIRTEN_API_KEY"));
            execl("/bin/codex", "codex", "sandbox", "linux", "-c",
                  "sandbox_mode=\"read-only\"", "--", "/bin/sh", "-ec",
                  "test ! -w /home && echo protected", (char *)NULL);
            return 1;
        }
        if (argc == 2 && !strcmp(argv[1], "threads")) {
            threads_only();
            verify_filter();
            puts("threads-only");
            return 0;
        }
        if (argc != 1) return 1;
        threads_only();
    }
    if (argc == 2 && !strcmp(argv[1], "check")) {
        check();
        return 0;
    }
    signal(SIGPIPE, SIG_IGN);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (bind(listener, (void*)&local, sizeof local) || listen(listener, 8)) return 1;
    for (;;) {
        int client = accept(listener, NULL, NULL);
        if (client < 0) return 1;
        // Only one connection at a time; no per-connection processes.
        relay(client);
        close(client);
    }
}
