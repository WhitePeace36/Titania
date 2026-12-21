#pragma once
/* EINTR-safe, short-I/O-safe, off_t-overflow-checked POSIX fd I/O helpers. */
#include <errno.h>
#include <limits>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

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
