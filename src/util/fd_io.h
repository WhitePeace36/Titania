#pragma once
/* EINTR-safe, short-I/O-safe, off_t-overflow-checked POSIX fd I/O helpers. */
#include "fd_sync.h"
#include "keep_errno.h"
#include "open_eintr.h"
#include "try_alloc.h"
#include <errno.h>
#include <fcntl.h>
#include <limits>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <vector>

static inline bool tt_fd_off_add(uint64_t base, size_t add, off_t *out)
{
    constexpr uint64_t kMaxOff = (uint64_t)std::numeric_limits<off_t>::max();
    if (base > kMaxOff || (uint64_t)add > kMaxOff - base) {
        errno = EOVERFLOW;
        return false;
    }
    *out = (off_t)(base + (uint64_t)add);
    return true;
}

static inline ssize_t tt_read_some_fd(int fd, void *buf, size_t n)
{
    ssize_t r;
    do { r = ::read(fd, buf, n); } while (r < 0 && errno == EINTR);
    return r;
}

static inline bool tt_read_all_fd(int fd, void *buf, size_t n, size_t *got = nullptr)
{
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < n) {
        ssize_t r = ::read(fd, p + done, n - done);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (got) *got = done;
            return false;
        }
        if (r == 0) break;
        done += (size_t)r;
    }
    if (got) { *got = done; return true; }
    return done == n;
}

static inline bool tt_write_all_fd(int fd, const void *buf, size_t n)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < n) {
        ssize_t w = ::write(fd, p + done, n - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) {
            errno = EIO;
            return false;
        }
        done += (size_t)w;
    }
    return true;
}

static inline ssize_t tt_pread_some(int fd, void *buf, size_t n, uint64_t off)
{
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < n) {
        off_t pos = 0;
        if (!tt_fd_off_add(off, done, &pos)) return -1;
        ssize_t r = ::pread(fd, p + done, n - done, pos);
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (r == 0) break;
        done += (size_t)r;
    }
    return (ssize_t)done;
}

static inline bool tt_pread_all(int fd, void *buf, size_t n, uint64_t off)
{
    ssize_t r = tt_pread_some(fd, buf, n, off);
    return r >= 0 && (size_t)r == n;
}

static inline bool tt_pwrite_all(int fd, const void *buf, size_t n, uint64_t off)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < n) {
        off_t pos = 0;
        if (!tt_fd_off_add(off, done, &pos)) return false;
        ssize_t w = ::pwrite(fd, p + done, n - done, pos);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (w == 0) {
            errno = EIO;
            return false;
        }
        done += (size_t)w;
    }
    return true;
}

/* Open a regular file read-only without blocking on FIFOs/devices (O_NONBLOCK | O_CLOEXEC, optional O_NOFOLLOW),
 * verify S_ISREG via fstat, and return the fd (or -1 with errno set: EISDIR/EINVAL for non-regular). */
static inline int tt_open_regular_ro(const char *path, struct stat *st_out = nullptr, bool nofollow = false)
{
    if (!path) { errno = EINVAL; return -1; }
    int flags = O_RDONLY | O_NONBLOCK | O_CLOEXEC | (nofollow ? O_NOFOLLOW : 0);
    int fd = tt_open_eintr(path, flags);
    if (fd < 0) return -1;
    struct stat st;
    if (::fstat(fd, &st) != 0) { int e = errno; ::close(fd); errno = e; return -1; }
    if (!S_ISREG(st.st_mode)) { ::close(fd); errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL; return -1; }
    if (st_out) *st_out = st;
    return fd;
}

static inline bool tt_fd_buf_reserve(std::string &out, size_t want) noexcept
{
    return tt::try_str_reserve(out, want);
}

static inline bool tt_fd_buf_reserve(std::vector<uint8_t> &out, size_t want) noexcept
{
    if (want <= out.capacity()) return true;
    if (want > out.max_size()) return false;
    if (out.empty() && out.capacity()) std::vector<uint8_t>().swap(out);
    if (!tt::try_alloc_probe(want)) return false;
    out.reserve(want);
    return true;
}

template <class Buf>
static inline bool tt_read_regular_file_buf(const char *path, Buf &out, size_t max_bytes, bool nofollow)
{
    out.clear();
    struct stat st;
    int fd = tt_open_regular_ro(path, &st, nofollow);
    if (fd < 0) return false;
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        ::close(fd);
        errno = EFBIG;
        return false;
    }
    if (st.st_size > 0 && !tt_fd_buf_reserve(out, (size_t)st.st_size)) {
        ::close(fd);
        Buf().swap(out);
        errno = ENOMEM;
        return false;
    }
    uint8_t buf[2048];
    size_t total = 0;
    using Elem = typename Buf::value_type;
    for (;;) {
        size_t room = max_bytes - total;
        size_t want = room < sizeof(buf) ? room : sizeof(buf);
        if (want == 0) {
            uint8_t extra;
            ssize_t r = tt_read_some_fd(fd, &extra, 1);
            int e = errno;
            ::close(fd);
            if (r == 0) return true;
            out.clear();
            errno = (r > 0) ? EFBIG : e;
            return false;
        }
        ssize_t r = tt_read_some_fd(fd, buf, want);
        if (r < 0) { int e = errno; ::close(fd); out.clear(); errno = e; return false; }
        if (r == 0) break;
        size_t need = total + (size_t)r;
        if (need > out.capacity()) {
            if (need > out.max_size()) { ::close(fd); Buf().swap(out); errno = ENOMEM; return false; }
            size_t cap = out.capacity();
            size_t grow = cap ? (cap <= max_bytes / 2u ? cap * 2u : max_bytes) : need;
            if (grow < need) grow = need;
            if (grow > out.max_size()) grow = out.max_size();
            if (!tt_fd_buf_reserve(out, grow) && (grow == need || !tt_fd_buf_reserve(out, need))) {
                ::close(fd);
                Buf().swap(out);
                errno = ENOMEM;
                return false;
            }
        }
        out.insert(out.end(), (const Elem *)buf, (const Elem *)buf + (size_t)r);
        total = need;
    }
    ::close(fd);
    return true;
}

/* Read an entire regular file up to max_bytes without blocking on FIFOs or OOMing on /dev/zero. */
static inline bool tt_read_regular_file(const char *path, std::vector<uint8_t> &out, size_t max_bytes, bool nofollow = false)
{
    return tt_read_regular_file_buf(path, out, max_bytes, nofollow);
}

static inline bool tt_read_regular_file(const char *path, std::string &out, size_t max_bytes, bool nofollow = false)
{
    return tt_read_regular_file_buf(path, out, max_bytes, nofollow);
}

/* Sync parent directory of `path` (stripping trailing '/' and preserving caller errno).
 * Returns 0 on success (or EROFS/EACCES/EPERM/EINVAL/ENOTSUP), or the open/sync errno. */
static inline int tt_sync_parent_dir(const char *path)
{
    tt::KeepErrno keep_errno;
    if (!path || !*path) return 0;
    size_t len = strlen(path);
    while (len > 1 && path[len - 1] == '/') len--;
    size_t sl = len;
    while (sl > 0 && path[sl - 1] != '/') sl--;
    char sbuf[512];
    std::string hbuf;
    const char *dir = ".";
    if (sl > 0) {
        size_t dlen = sl - 1;
        while (dlen > 0 && path[dlen - 1] == '/') dlen--;
        if (dlen == 0) {
            dir = "/";
        } else if (dlen < sizeof(sbuf)) {
            memcpy(sbuf, path, dlen);
            sbuf[dlen] = '\0';
            dir = sbuf;
        } else {
            if (!tt::try_str_reset_resize(hbuf, dlen)) return ENOMEM;
            memcpy(&hbuf[0], path, dlen);
            dir = hbuf.c_str();
        }
    }
    int dfd = tt_open_eintr(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0) return (errno == EACCES || errno == EPERM) ? 0 : errno;
    int e = tt_fd_sync(dfd, false);
    ::close(dfd);
    return (e && e != EROFS) ? e : 0;
}
