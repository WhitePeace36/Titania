#pragma once
/* Numbers out of /proc files that programs ask for every frame (meminfo, self/status, self/statm). */
#include "titania.h"
#include "keep_errno.h"
#include "try_alloc.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <string_view>
#include <unistd.h>

/* A file of /proc that stays open: opening and closing it costs a third of a read. *kept: a static, 0 at first. The file of
 * /proc/self is the process's that opened it, so a forked child opens its own. -1: no descriptor */
static inline int tt_proc_kept_fd(uint64_t *kept, const char *path)
{
    uint64_t k = __atomic_load_n(kept, __ATOMIC_ACQUIRE);   /* pid << 32 | descriptor */
    DWORD pid = tt_self_pid();
    if (__builtin_expect((DWORD)(k >> 32) == pid, 1)) return (int)(uint32_t)k;
    int fd;
    do { fd = open(path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    if (__atomic_compare_exchange_n(kept, &k, (uint64_t)pid << 32 | (uint32_t)fd, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return fd;
    close(fd);   /* another thread was first */
    return (int)(uint32_t)k;
}

/* The numbers of n lines "Name:   123 kB" of the open file fd, read from its start; the names with their colon, in the
 * file's order (no line is compared with names already met, nothing behind the last one is looked at). A missing one: -1 */
static inline void tt_proc_numbers(int fd, const std::string_view *names, int n, long long *v)
{
    for (int i = 0; i < n; i++) v[i] = -1;
    if (fd < 0) return;
    char buf[2048]; size_t have = 0; off_t off = 0; int next = 0;
    for (bool eof = false; next < n && !eof; ) {
        ssize_t r = pread(fd, buf + have, sizeof buf - 1 - have, off);   /* room for an added '\n' */
        if (r < 0 && errno == EINTR) continue;
        if (r > 0) { have += (size_t)r; off += r; }
        else { if (!have) return; buf[have++] = '\n'; eof = true; }   /* a last line without its newline */
        char *s = buf, *e;
        while (next < n && (e = (char *)memchr(s, '\n', (size_t)(buf + have - s)))) {
            for (int i = next; i < n; i++) {
                const size_t l = names[i].size();
                if (*s != names[i][0] || (size_t)(e - s) < l || s[l - 1] != ':' || memcmp(s, names[i].data(), l)) continue;
                const char *d = s + l;
                while (*d == ' ' || *d == '\t') d++;
                long long x = 0;
                for (; *d >= '0' && *d <= '9'; d++) x = x * 10 + (*d - '0');
                v[i] = x; next = i + 1;
                break;
            }
            s = e + 1;
        }
        have = (size_t)(buf + have - s);   /* a line in two parts */
        if (have >= sizeof buf - 1) {
            /* Skip rest of an overlong /proc line (e.g. long Groups: list) without stopping the scan. */
            have = 0;
            while (!eof) {
                ssize_t sr = pread(fd, buf, sizeof buf - 1, off);
                if (sr < 0 && errno == EINTR) continue;
                if (sr <= 0) { eof = true; break; }
                off += sr;
                if (char *nl = (char *)memchr(buf, '\n', (size_t)sr)) {
                    have = (size_t)(buf + sr - (nl + 1));
                    memmove(buf, nl + 1, have);
                    break;
                }
            }
            continue;
        }
        memmove(buf, s, have);
    }
}

namespace tt {
/* Read an entire kept /proc fd from offset 0 into a stack buffer, spilling to heap dynamically if larger. */
struct ProcReadBuf {
    char sbo[8192];
    std::string heap;
    char *data = sbo;
    size_t len = 0;

    bool read(int fd)
    {
        tt::KeepErrno keep_err;
        len = 0;
        data = sbo;
        if (fd < 0) return false;
        off_t off = 0;
        for (;;) {
            if (data == sbo) {
                size_t room = sizeof(sbo) - 1 - len;
                if (room == 0) {
                    size_t cap = sizeof(sbo) * 2;
                    if (!tt::try_str_reset_resize(heap, cap)) return false;
                    memcpy(&heap[0], sbo, len);
                    data = &heap[0];
                    continue;
                }
                ssize_t r = pread(fd, sbo + len, room, off);
                if (r < 0) { if (errno == EINTR) continue; return false; }
                if (r == 0) { sbo[len] = '\0'; return true; }
                len += (size_t)r;
                off += r;
            } else {
                if (len == heap.size()) {
                    size_t cap = heap.size();
                    if (cap > SIZE_MAX / 2) return false;
                    cap *= 2;
                    if (!tt::try_str_reserve(heap, cap)) return false;
                    heap.resize(cap);
                    data = &heap[0];
                }
                ssize_t r = pread(fd, &heap[len], heap.size() - len, off);
                if (r < 0) { if (errno == EINTR) continue; return false; }
                if (r == 0) {
                    heap.resize(len);
                    data = &heap[0];
                    return true;
                }
                len += (size_t)r;
                off += r;
            }
        }
    }

    template <typename Fn>
    void for_each_line(Fn &&fn)
    {
        char *p = data, *end = data + len;
        while (p < end) {
            char *nl = (char *)memchr(p, '\n', (size_t)(end - p));
            char *le = nl ? nl : end;
            char saved = *le;
            *le = '\0';
            bool cont = fn(p, (size_t)(le - p));
            *le = saved;
            if (!cont) break;
            p = nl ? nl + 1 : end;
        }
    }
};
} // namespace tt
