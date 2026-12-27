/* LD_PRELOAD helper for test_newworld_frametrace_1440 memfd:
 * Copies own_wait.so into an anonymous memfd ("nw_eac_test.so"), dlopen()s it via
 * /proc/self/fd/<N> (matching EAC's .so loading pattern), closes <N> and reuses it
 * with /dev/null, then forwards frame_trace_own_wait() into the memfd-loaded library. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

void frame_trace_own_wait(void)
{
    static void (*real_wait)(void);
    static int tried;
    if (!tried) {
        tried = 1;
        Dl_info di;
        if (!dladdr((void *)frame_trace_own_wait, &di) || !di.dli_fname) return;
        char src_path[1024];
        snprintf(src_path, sizeof src_path, "%s", di.dli_fname);
        char *slash = strrchr(src_path, '/');
        if (!slash || (size_t)(slash - src_path) + sizeof("/own_wait.so") >= sizeof src_path) return;
        strcpy(slash + 1, "own_wait.so");
        int sfd = open(src_path, O_RDONLY | O_CLOEXEC);
        if (sfd < 0) return;
        int mfd = memfd_create("nw_eac_test.so", MFD_CLOEXEC);
        if (mfd < 0) { close(sfd); return; }
        char buf[4096];
        ssize_t n;
        while ((n = read(sfd, buf, sizeof buf)) > 0) {
            ssize_t off = 0;
            while (off < n) {
                ssize_t w = write(mfd, buf + off, (size_t)(n - off));
                if (w <= 0) { off = -1; break; }
                off += w;
            }
            if (off < 0) break;
        }
        close(sfd);
        char fd_path[64];
        snprintf(fd_path, sizeof fd_path, "/proc/self/fd/%d", mfd);
        void *h = dlopen(fd_path, RTLD_NOW | RTLD_LOCAL);
        close(mfd);
        /* Deliberately reuse the closed fd number with /dev/null so library_name()
         * cannot be fooled by a stale or recycled /proc/self/fd/<N> symlink. */
        int decoy = open("/dev/null", O_RDONLY | O_CLOEXEC);
        (void)decoy;
        if (h) real_wait = (void (*)(void))dlsym(h, "frame_trace_own_wait");
    }
    if (real_wait) real_wait();
}
