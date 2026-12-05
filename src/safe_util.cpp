/*
 * Shared safe runtime primitives (declared in include/titania.h):
 *   - tt_write_file_atomic: crash-safe atomic file persistence (random O_EXCL|O_NOFOLLOW temp,
 *     EINTR-safe write loop, optional fsync, close, rename, cleanup on error)
 *   - tt_safe_strnlen: page-wise non-faulting guest string length probe (1 syscall / 4 KiB page)
 *   - tt_nt_timeout_to_rel_ns / tt_nt_timeout_to_ms: overflow-safe single-clock NT timeout conversion
 */
#include "titania.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static uint64_t random_u64()
{
    uint64_t r = 0;
    size_t got = 0;
    uint8_t *p = reinterpret_cast<uint8_t *>(&r);
    while (got < sizeof r) {
        ssize_t n = syscall(SYS_getrandom, p + got, sizeof r - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            struct timespec ts{};
            clock_gettime(CLOCK_MONOTONIC, &ts);
            r ^= static_cast<uint64_t>(ts.tv_nsec) ^ (static_cast<uint64_t>(ts.tv_sec) << 32) ^
                 (static_cast<uint64_t>(getpid()) << 16);
            break;
        }
        if (n == 0) break;
        got += static_cast<size_t>(n);
    }
    static uint32_t seq;
    r ^= static_cast<uint64_t>(__atomic_add_fetch(&seq, 1, __ATOMIC_RELAXED));
    return r;
}

bool tt_write_file_atomic(const char *path, const void *data, size_t n, unsigned mode, bool do_fsync)
{
    if (!path || !*path || (n && !data)) {
        errno = EINVAL;
        return false;
    }
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            errno = S_ISDIR(st.st_mode) ? EISDIR : EPERM;
            return false;
        }
    } else if (errno != ENOENT) {
        return false;
    }

    const char *sl = strrchr(path, '/');
    size_t dir_len = sl ? static_cast<size_t>(sl - path + 1) : 0;
    size_t base_len = strlen(path + dir_len);
    mode_t create_mode = static_cast<mode_t>(mode & 0777u);

    std::string tmp;
    int fd = -1;
    for (int tries = 0; tries < 16; tries++) {
        char sfx[32];
        snprintf(sfx, sizeof sfx, ".tt-tmp.%016llx", static_cast<unsigned long long>(random_u64()));
        if (base_len <= 220) tmp = std::string(path) + sfx;
        else tmp = std::string(path, dir_len) + sfx;
        fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, create_mode);
        if (fd >= 0) break;
        if (errno != EEXIST) return false;
    }
    if (fd < 0) {
        errno = EEXIST;
        return false;
    }

    const uint8_t *p = static_cast<const uint8_t *>(data);
    size_t done = 0;
    bool ok = true;
    int saved_err = 0;
    while (done < n) {
        ssize_t w = write(fd, p + done, n - done);
        if (w < 0) {
            if (errno == EINTR) continue;
            saved_err = errno;
            ok = false;
            break;
        }
        if (w == 0) {
            saved_err = EIO;
            ok = false;
            break;
        }
        done += static_cast<size_t>(w);
    }
    if (ok && do_fsync) {
        while (fsync(fd) != 0) {
            if (errno == EINTR) continue;
            if (errno == EINVAL) break;   /* filesystem does not support fsync */
            saved_err = errno;
            ok = false;
            break;
        }
    }
    if (close(fd) != 0) {
        if (ok) saved_err = errno;
        ok = false;
    }
    if (!ok || rename(tmp.c_str(), path) != 0) {
        if (ok) saved_err = errno;
        unlink(tmp.c_str());
        errno = saved_err;
        return false;
    }
    return true;
}

bool tt_safe_strnlen(const void *p, size_t unit, size_t max, size_t *len)
{
    if (!p || (unit != 1 && unit != 2)) return false;
    if (max == 0) {
        if (len) *len = 0;
        return true;
    }
    uintptr_t a = reinterpret_cast<uintptr_t>(p);
    uintptr_t last_page = 0;
    bool have_page = false;
    size_t n = 0;
    while (n < max) {
        if (a > UINTPTR_MAX - (unit - 1)) return false;
        uintptr_t p0 = a & ~static_cast<uintptr_t>(4095);
        uintptr_t p1 = (a + (unit - 1)) & ~static_cast<uintptr_t>(4095);
        if (!have_page || p0 != last_page) {
            if (!tt_mem_readable(reinterpret_cast<const void *>(a), 1)) return false;
            last_page = p0;
            have_page = true;
        }
        if (p1 != p0) {
            if (!tt_mem_readable(reinterpret_cast<const void *>(p1), 1)) return false;
            last_page = p1;
        }
        size_t rem_units = max - n;
        if (p1 == p0) {
            size_t page_rem = 4096u - static_cast<size_t>(a & 4095u);
            size_t chunk = page_rem / unit;
            if (chunk > rem_units) chunk = rem_units;
            const uint8_t *cur = reinterpret_cast<const uint8_t *>(a);
            if (unit == 1) {
                const void *z = memchr(cur, 0, chunk);
                if (z) {
                    if (len) *len = n + static_cast<size_t>(static_cast<const uint8_t *>(z) - cur);
                    return true;
                }
            } else {
                for (size_t i = 0; i < chunk; i++) {
                    uint16_t ch;
                    memcpy(&ch, cur + i * 2, 2);
                    if (ch == 0) {
                        if (len) *len = n + i;
                        return true;
                    }
                }
            }
            n += chunk;
            if (n == max) {
                if (len) *len = n;
                return true;
            }
            size_t adv = chunk * unit;
            if (adv > UINTPTR_MAX - a) return false;
            a += adv;
        } else {
            /* unit == 2 straddling a 4 KiB page boundary: both p0 and p1 are readable */
            uint16_t ch;
            memcpy(&ch, reinterpret_cast<const void *>(a), 2);
            if (ch == 0) {
                if (len) *len = n;
                return true;
            }
            n++;
            if (n == max) {
                if (len) *len = n;
                return true;
            }
            if (2u > UINTPTR_MAX - a) return false;
            a += 2u;
        }
    }
    if (len) *len = n;
    return true;
}

static uint64_t nt_timeout_rel_100ns(const int64_t *timeout)
{
    int64_t v = 0;
    memcpy(&v, timeout, sizeof v);
    if (v == 0) return 0;
    if (v < 0) return 0ull - static_cast<uint64_t>(v);   /* unsigned negation: safe for INT64_MIN */
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    constexpr uint64_t EPOCH_BIAS = 116444736000000000ull;   /* 1601-01-01 to 1970-01-01 in 100 ns */
    uint64_t now = EPOCH_BIAS;
    uint64_t nsec_100 = static_cast<uint64_t>(ts.tv_nsec >= 0 ? ts.tv_nsec / 100 : 0);
    if (ts.tv_sec >= 0) {
        uint64_t sec_100 = 0;
        if (!tt::checked_mul(static_cast<uint64_t>(ts.tv_sec), 10000000ull, &sec_100) ||
            !tt::checked_add(now, sec_100, &now) ||
            !tt::checked_add(now, nsec_100, &now))
            return 0;
    } else {
        uint64_t neg_s = 0ull - static_cast<uint64_t>(ts.tv_sec);
        uint64_t sub = 0;
        if (!tt::checked_mul(neg_s, 10000000ull, &sub) || sub >= now) now = nsec_100;
        else now = (now - sub) + nsec_100;
    }
    uint64_t abs = static_cast<uint64_t>(v);
    return abs > now ? abs - now : 0ull;
}

int64_t tt_nt_timeout_to_rel_ns(const int64_t *timeout)
{
    if (!timeout) return -1;
    uint64_t rel_100ns = nt_timeout_rel_100ns(timeout);
    constexpr uint64_t MAX_REL_100NS = static_cast<uint64_t>(INT64_MAX) / 100ull;
    if (rel_100ns > MAX_REL_100NS) return INT64_MAX;
    return static_cast<int64_t>(rel_100ns * 100ull);
}

DWORD tt_nt_timeout_to_ms(const int64_t *timeout)
{
    if (!timeout) return INFINITE;
    uint64_t rel_100ns = nt_timeout_rel_100ns(timeout);
    if (rel_100ns == 0) return 0;
    constexpr uint64_t MAX_FINITE_100NS = static_cast<uint64_t>(INFINITE - 1u) * 10000ull;
    if (rel_100ns > MAX_FINITE_100NS) return INFINITE;
    return static_cast<DWORD>((rel_100ns + 9999ull) / 10000ull);
}
