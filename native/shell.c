// Native CLI shell entry point. Commands run exclusively by UID 65533.
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static void transfer(int fd, void *buf, size_t n, int writing) {
    char *p=buf;
    while(n) {
        ssize_t k=writing?write(fd,p,n):read(fd,p,n);
        if(k<0 && errno==EINTR) continue;
        assert(k>0);
        n-=k;
        p+=k;
    }
}

int main(int argc,char **argv) {
    if(argc!=3 || (strcmp(argv[1],"-c") && strcmp(argv[1],"-lc")) ||
       !*argv[2] || strlen(argv[2])>32768) return 64;
    assert(getuid()==65532 && !getenv("PIRTEN_API_KEY") && !getenv("HTTPS_PROXY"));
    assert(!getenv("OPENAI_API_KEY") && !getenv("CODEX_PROXY_CERT"));
    for(int fd=3;fd<128;fd++) assert(fcntl(fd,F_GETFD)<0);
    assert(!close_range(3,~0U,0) && !clearenv());
    alarm(35);
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0);
    struct sockaddr_un a={.sun_family=AF_UNIX,.sun_path="/work/dispatch"};
    assert(!connect(fd,(void*)&a,sizeof a));
    struct ucred peer;
    socklen_t len=sizeof peer;
    assert(!getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) && peer.uid==65533);
    transfer(fd,argv[2],strlen(argv[2]),1);
    assert(!shutdown(fd,SHUT_WR));
    unsigned int header[3];
    transfer(fd,header,sizeof header,0);
    assert(header[0]<=255 && header[1]<=65536 && header[2]<=65536);
    for(int i=1;i<=2;i++) {
        char buf[65536];
        transfer(fd,buf,header[i],0);
        transfer(i,buf,header[i],1);
    }
    return header[0];
}
