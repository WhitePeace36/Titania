#pragma once
/* EINTR-safe, short-I/O-safe, off_t-overflow-checked POSIX fd I/O helpers. */
#include <errno.h>
#include <fcntl.h>
#include <limits>
#include <stddef.h>
#include <stdint.h>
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

/* Open a regular file read-only without blocking on FIFOs/devices (O_NONBLOCK | O_CLOEXEC),
 * verify S_ISREG via fstat, and return the fd (or -1 with errno set: EISDIR/EINVAL for non-regular). */
static inline int tt_open_regular_ro(const char *path, struct stat *st_out = nullptr)
{
    if (!path) { errno = EINVAL; return -1; }
    int fd;
    do { fd = ::open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    struct stat st;
    if (::fstat(fd, &st) != 0) { int e = errno; ::close(fd); errno = e; return -1; }
    if (!S_ISREG(st.st_mode)) { ::close(fd); errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL; return -1; }
    if (st_out) *st_out = st;
    return fd;
}

/* Read an entire regular file up to max_bytes without blocking on FIFOs or OOMing on /dev/zero. */
static inline bool tt_read_regular_file(const char *path, std::vector<uint8_t> &out, size_t max_bytes)
{
    out.clear();
    struct stat st;
    int fd = tt_open_regular_ro(path, &st);
    if (fd < 0) return false;
    if (st.st_size < 0 || (uint64_t)st.st_size > (uint64_t)max_bytes) {
        ::close(fd);
        errno = EFBIG;
        return false;
    }
    if (st.st_size > 0) out.reserve((size_t)st.st_size);
    uint8_t buf[8192];
    size_t total = 0;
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
        out.insert(out.end(), buf, buf + (size_t)r);
        total += (size_t)r;
    }
    ::close(fd);
    return true;
}

/* Open/create a regular file write-only without blocking on FIFOs, verify S_ISREG, and truncate (EINTR-safe). */
static inline int tt_open_regular_wo(const char *path)
{
    if (!path) { errno = EINVAL; return -1; }
    int fd;
    do { fd = ::open(path, O_WRONLY | O_CREAT | O_NONBLOCK | O_CLOEXEC, 0666); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    struct stat st;
    if (::fstat(fd, &st) != 0) { int e = errno; ::close(fd); errno = e; return -1; }
    if (!S_ISREG(st.st_mode)) { ::close(fd); errno = S_ISDIR(st.st_mode) ? EISDIR : EINVAL; return -1; }
    int fr;
    do { fr = ::ftruncate(fd, 0); } while (fr < 0 && errno == EINTR);
    if (fr != 0) { int e = errno; ::close(fd); errno = e; return -1; }
    return fd;
}

/* Write a regular file without blocking on FIFOs (verifies S_ISREG before truncating). */
static inline bool tt_write_regular_file(const char *path, const void *data, size_t len)
{
    int fd = tt_open_regular_wo(path);
    if (fd < 0) return false;
    bool ok = len == 0 || tt_write_all_fd(fd, data, len);
    int we = errno;
    int cr = ::close(fd);
    if (!ok) { errno = we; return false; }
    return cr == 0;
}
