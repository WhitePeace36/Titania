/* Review 141 M2 / H1 (run_tests.sh, with process.exe hbhold): LD_PRELOADed into a Titania runtime (so the broker
 * takes its connections for a Titania process's), it opens HB_STALL_N connections to the broker of HB_STALL_PID,
 * sends nothing, creates the file HB_STALL_READY and waits to be killed. Before the fix the one listener thread
 * waited 250 ms on each such client, so every request to that process waited N x 250 ms. */
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int find_socket(unsigned pid, char *out, size_t n)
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
            const char *p = strncmp(e->d_name, "hb-", 3) ? NULL : strchr(e->d_name + 3, '-');
            if (p && !strncmp(p, want, strlen(want))) { snprintf(out, n, "%s/%s", dirs[i], e->d_name); closedir(d); return 1; }
        }
        closedir(d);
    }
    return 0;
}

__attribute__((constructor)) static void stall(void)
{
    const char *pid = getenv("HB_STALL_PID"), *cnt = getenv("HB_STALL_N"), *ready = getenv("HB_STALL_READY");
    if (!pid || !cnt || !ready) return;
    struct sockaddr_un a = { AF_UNIX };
    if (!find_socket((unsigned)strtoul(pid, NULL, 0), a.sun_path, sizeof a.sun_path)) _exit(3);
    for (int i = 0, n = atoi(cnt); i < n; i++) {
        int s = socket(AF_UNIX, SOCK_SEQPACKET, 0);
        if (s < 0 || connect(s, (struct sockaddr *)&a, sizeof a)) _exit(4);
    }
    close(open(ready, O_WRONLY | O_CREAT | O_TRUNC, 0600));
    for (;;) pause();
}
