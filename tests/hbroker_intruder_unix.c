/* Review S1: a plain Linux program of the same user (no Titania runtime) talks to a Titania process's handle broker
 * (src/hbroker.cpp) and must get nothing. Usage: hbroker_intruder PID SECTION EVENT (tests/run_tests.sh, with
 * process.exe hbhold): GET the section (closing it there), PUT a file of ours, CLOSE the event. Each request must
 * be refused: the broker hangs up without an answer. Prints "HBINTRUDER OK", or what it got. Before the fix it got
 * the section's memfd (the memory the process shares), planted a handle and closed the event.
 *   hbroker_intruder exec PID SECTION TITANIA (review 141 H1): a child connects, then runs the Titania runtime (stopped
 *     at its exec by PTRACE_TRACEME, so it stays one); we send GET on the shared socket. The sender is this program:
 *     refused. Before the fix only the process that connected was checked.
 *   hbroker_intruder timed PID SECTION (review 141 M2): a GET is refused within a second while silent clients are
 *     connected (hbroker_stall.so). */
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <signal.h>
#include <time.h>
#include <dirent.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* the broker's request (hbroker.cpp hb_msg, titania.h tt_inherit_entry) */
struct entry { uint32_t handle, type, fd_slot, flags; uint64_t a __attribute__((aligned(8))), b; uint32_t path_off, pad; };
struct msg { uint32_t op, handle, flags, access; int32_t status; struct entry e; char path[1024]; };
enum { HB_PUT = 1, HB_GET = 2, HB_CLOSE = 3 };

static char sock_path[108];

/* the broker socket of pid: <runtime dir>/hb-<ns>-<pid hex>-<start> */
static int find_socket(unsigned pid)
{
    const char *x = getenv("XDG_RUNTIME_DIR");
    char dirs[2][96];
    snprintf(dirs[0], sizeof dirs[0], "%s/titania", x ? x : "/nonexistent");
    snprintf(dirs[1], sizeof dirs[1], "/tmp/titania-%u", (unsigned)getuid());
    char want[32]; snprintf(want, sizeof want, "-%x-", pid);
    for (int i = 0; i < 2; i++) {
        DIR *d = opendir(dirs[i]);
        if (!d) continue;
        struct dirent *e;
        while ((e = readdir(d))) {
            if (strncmp(e->d_name, "hb-", 3)) continue;
            const char *p = strchr(e->d_name + 3, '-');
            if (p && !strncmp(p, want, strlen(want))) {
                snprintf(sock_path, sizeof sock_path, "%s/%s", dirs[i], e->d_name);
                closedir(d);
                return 1;
            }
        }
        closedir(d);
    }
    return 0;
}

/* 1: refused (no answer), 0: answered (printed) */
static int ask(const char *what, struct msg *m, int fd)
{
    int s = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un a = { AF_UNIX };
    snprintf(a.sun_path, sizeof a.sun_path, "%s", sock_path);
    if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof a)) { printf("%s: cannot connect to %s\n", what, sock_path); return 0; }
    struct iovec v = { m, sizeof *m };
    struct msghdr h = { 0 }; h.msg_iov = &v; h.msg_iovlen = 1;
    char ctl[CMSG_SPACE(sizeof(int))] = { 0 };
    if (fd >= 0) {
        h.msg_control = ctl; h.msg_controllen = sizeof ctl;
        struct cmsghdr *c = CMSG_FIRSTHDR(&h);
        c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS; c->cmsg_len = CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(c), &fd, sizeof fd);
    }
    if (sendmsg(s, &h, MSG_NOSIGNAL) != (ssize_t)sizeof *m) { close(s); return 1; }   /* (hung up already) */
    struct timeval tv = { 5, 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct msg r;
    char rctl[CMSG_SPACE(sizeof(int))];
    struct iovec rv = { &r, sizeof r };
    struct msghdr rh = { 0 }; rh.msg_iov = &rv; rh.msg_iovlen = 1; rh.msg_control = rctl; rh.msg_controllen = sizeof rctl;
    ssize_t n = recvmsg(s, &rh, MSG_CMSG_CLOEXEC);
    close(s);
    if (n <= 0) return 1;
    int got_fd = 0;
    for (struct cmsghdr *c = CMSG_FIRSTHDR(&rh); c; c = CMSG_NXTHDR(&rh, c)) if (c->cmsg_type == SCM_RIGHTS) got_fd = 1;
    printf("%s: answered (status %d, handle 0x%x%s)\n", what, r.status, r.handle, got_fd ? ", with a descriptor" : "");
    return 0;
}

/* send m on s, 1: refused (no answer) */
static int send_ask(const char *what, int s, struct msg *m)
{
    struct iovec v = { m, sizeof *m };
    struct msghdr h = { 0 }; h.msg_iov = &v; h.msg_iovlen = 1;
    if (sendmsg(s, &h, MSG_NOSIGNAL) != (ssize_t)sizeof *m) return 1;
    struct timeval tv = { 10, 0 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    struct msg r;
    char rctl[CMSG_SPACE(sizeof(int))];
    struct iovec rv = { &r, sizeof r };
    struct msghdr rh = { 0 }; rh.msg_iov = &rv; rh.msg_iovlen = 1; rh.msg_control = rctl; rh.msg_controllen = sizeof rctl;
    ssize_t n = recvmsg(s, &rh, MSG_CMSG_CLOEXEC);
    if (n <= 0) return 1;
    printf("%s: answered (status %d)\n", what, r.status);
    return 0;
}
static int exec_after_connect(unsigned section, const char *rt)
{
    int s = socket(AF_UNIX, SOCK_SEQPACKET, 0);   /* (not CLOEXEC: the child's runtime keeps it) */
    pid_t c = fork();
    if (!c) {
        struct sockaddr_un a = { AF_UNIX };
        snprintf(a.sun_path, sizeof a.sun_path, "%s", sock_path);
        if (connect(s, (struct sockaddr *)&a, sizeof a)) _exit(9);
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        execl(rt, rt, "nonexistent.exe", (char *)0);
        _exit(8);
    }
    int st;
    if (waitpid(c, &st, 0) != c || !WIFSTOPPED(st)) { printf("exec: the child did not stop at its exec (%x)\n", st); return 0; }
    struct msg m; memset(&m, 0, sizeof m); m.op = HB_GET; m.handle = section;
    int refused = send_ask("exec GET", s, &m);
    kill(c, SIGKILL); waitpid(c, &st, 0); close(s);
    return refused;
}
static int timed(unsigned section)
{
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    struct msg m; memset(&m, 0, sizeof m); m.op = HB_GET; m.handle = section;
    int ok = ask("timed GET", &m, -1);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
    if (ms >= 1000) { printf("timed GET: the broker took %ld ms (silent clients held it up)\n", ms); ok = 0; }
    return ok;
}

int main(int argc, char **argv)
{
    if (argc >= 5 && !strcmp(argv[1], "exec")) {
        if (!find_socket((unsigned)strtoul(argv[2], NULL, 0))) { printf("no broker socket\n"); return 1; }
        int ok = exec_after_connect((unsigned)strtoul(argv[3], NULL, 0), argv[4]);
        if (ok) printf("HBINTRUDER EXEC OK\n");
        return !ok;
    }
    if (argc >= 4 && !strcmp(argv[1], "timed")) {
        if (!find_socket((unsigned)strtoul(argv[2], NULL, 0))) { printf("no broker socket\n"); return 1; }
        int ok = timed((unsigned)strtoul(argv[3], NULL, 0));
        if (ok) printf("HBINTRUDER TIMED OK\n");
        return !ok;
    }
    if (argc < 4) { fprintf(stderr, "usage: %s PID SECTION EVENT\n", argv[0]); return 2; }
    unsigned pid = (unsigned)strtoul(argv[1], NULL, 0);
    if (!find_socket(pid)) { printf("no broker socket for pid %u\n", pid); return 1; }
    int ok = 1;
    struct msg m;
    memset(&m, 0, sizeof m); m.op = HB_GET; m.handle = (uint32_t)strtoul(argv[2], NULL, 0); m.flags = 2;
    ok &= ask("GET", &m, -1);
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    memset(&m, 0, sizeof m); m.op = HB_PUT; m.e.type = 1 /* TT_OBJ_FILE */;
    ok &= ask("PUT", &m, fd);
    close(fd);
    memset(&m, 0, sizeof m); m.op = HB_CLOSE; m.handle = (uint32_t)strtoul(argv[3], NULL, 0);
    ok &= ask("CLOSE", &m, -1);
    if (ok) printf("HBINTRUDER OK\n");
    return ok ? 0 : 1;
}
