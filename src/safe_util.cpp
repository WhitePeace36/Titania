/*
 * Shared safe runtime primitives (declared in include/titania.h):
 *   - tt_write_file_atomic: crash-safe atomic file persistence (random O_EXCL|O_NOFOLLOW temp,
 *     EINTR-safe write loop, optional fsync, close, rename, cleanup on error)
 *   - tt_safe_strnlen: page-wise non-faulting guest string length probe (1 syscall / 4 KiB page)
 *   - tt_nt_timeout_to_rel_ns / tt_nt_timeout_to_ms: overflow-safe single-clock NT timeout conversion
 */
#include "titania.h"
#include "util/base64.h"
#include "util/completing.h"
#include "util/fd_sync.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "nt_due.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/magic.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/vfs.h>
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
        do {
            fd = open(tmp.c_str(), O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, create_mode);
        } while (fd < 0 && errno == EINTR);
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
    /* CRS-1: pre-back small tmpfs files with 4 KB pages via tt_fd_fill before writing so tmpfs huge=always
     * does not fault a 2 MiB huge page for tiny atomic caches (vk-gpu-names, pipe sidecars, long SDs). */
    if (n > 0) {
        struct stat tst;
        struct statfs sf;
        if (fstat(fd, &tst) == 0 && tst.st_blksize > 4096 && n < static_cast<size_t>(tst.st_blksize) &&
            fstatfs(fd, &sf) == 0 && sf.f_type == TMPFS_MAGIC) {
            if (!tt_fd_fill(fd, n)) {
                saved_err = errno;
                ok = false;
            }
        }
    }
    while (ok && done < n) {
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
        int e = tt_fd_sync(fd, false);
        if (e) {
            saved_err = e;
            ok = false;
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
    if (do_fsync) {
        std::string dir = dir_len ? std::string(path, dir_len) : std::string(".");
        int dfd;
        do {
            dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        } while (dfd < 0 && errno == EINTR);
        if (dfd >= 0) {
            int e = tt_fd_sync(dfd, false);
            close(dfd);
            if (e && e != EROFS) {
                errno = e;
                return false;
            }
        }
    }
    return true;
}

/* Out-of-line WINAPI fault-safe scalar stores for tt_probe_write_val (include/titania.h):
 * pass values in registers so callers never take &v (avoiding -fstack-protector-strong canaries
 * and BB0 XMM6-15 spills), while keeping all tt_peek_table relocations in non-COMDAT .text. */
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_probe_poke_u8(void *dst, uint8_t v)
{
    __asm__ goto("1: movb %1, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(dst), "q"(v) : "memory" : fault);
    return true;
fault:
    return false;
}
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_probe_poke_u16(void *dst, uint16_t v)
{
    __asm__ goto("1: movw %1, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(dst), "r"(v) : "memory" : fault);
    return true;
fault:
    return false;
}
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_probe_poke_u32(void *dst, uint32_t v)
{
    __asm__ goto("1: movl %1, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(dst), "r"(v) : "memory" : fault);
    return true;
fault:
    return false;
}
extern "C" WINAPI __attribute__((no_stack_protector)) bool tt_probe_poke_u64(void *dst, uint64_t v)
{
#ifdef __x86_64__
    __asm__ goto("1: movq %1, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(dst), "r"(v) : "memory" : fault);
    return true;
fault:
    return false;
#else
    if (8u > 4096u - ((uintptr_t)dst & 4095u) && !tt_mem_writable(dst, 8u)) return false;
    uint32_t lo = (uint32_t)v, hi = (uint32_t)(v >> 32);
    __asm__ goto("1: movl %1, (%0)\n"
                 "2: movl %2, 4(%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n"
                 ".long 1b - .\n.long %l[fault] - .\n"
                 ".long 2b - .\n.long %l[fault] - .\n"
                 ".popsection\n"
                 : : "r"(dst), "r"(lo), "r"(hi) : "memory" : fault);
    return true;
fault:
    return false;
#endif
}

/* Single-fetch fault-safe COM vtable slot lookup for include/com.h (tt::com_qi_guest):
 * snapshots vtbl and slot fn once in non-COMDAT .text (0 Check 49 relocs) and verifies tt_code_callable(fn). */
WINAPI bool tt_code_callable(const void *p);
extern "C" WINAPI __attribute__((noinline, no_stack_protector)) void *tt_com_outer_slot_fn(const void *u, size_t slot)
{
    if (!u || !tt_mem_readable(u, sizeof(void *))) return nullptr;
    void *vtbl = nullptr;
    if (!tt_peek_ptr(u, &vtbl) || !vtbl) return nullptr;
    if (slot > (SIZE_MAX / sizeof(void *)) - 1u) return nullptr;
    if (!tt_mem_readable(vtbl, (slot + 1) * sizeof(void *))) return nullptr;
    void *fn = nullptr;
    if (!tt_peek_ptr(static_cast<const uint8_t *>(vtbl) + slot * sizeof(void *), &fn)) return nullptr;
    return tt_code_callable(fn) ? fn : nullptr;
}

WINAPI __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns")))
bool tt_safe_strnlen(const void *p, size_t unit, size_t max, size_t *len)
{
    if (__builtin_expect(!p || (unit != 1 && unit != 2), 0)) {
        tt_set_probe_fault(reinterpret_cast<uintptr_t>(p));
        return false;
    }
    if (max == 0) {
        if (len) *len = 0;
        return true;
    }
    alignas(8) uint16_t wbuf[128];
    const uint8_t *cbuf = reinterpret_cast<const uint8_t *>(wbuf);
    uintptr_t a = reinterpret_cast<uintptr_t>(p);
    size_t n = 0;
    while (n < max) {
        if (__builtin_expect(a > UINTPTR_MAX - (unit - 1), 0)) {
            tt_set_probe_fault(a);
            return false;
        }
        size_t rem_units = max - n;
        size_t chunk = 1;
        if (unit == 1 || (a & 4095u) <= 4094u) {
            size_t page_rem = 4096u - static_cast<size_t>(a & 4095u);
            chunk = page_rem / unit;
            size_t buf_units = sizeof(wbuf) / unit;
            if (chunk > buf_units) chunk = buf_units;
            if (chunk > rem_units) chunk = rem_units;
        }
        if (!tt_peek_copy(wbuf, reinterpret_cast<const void *>(a), chunk * unit)) return false;
        if (unit == 1) {
            size_t i = 0;
            for (; i + 8 <= chunk; i += 8) {
                uint64_t v;
                memcpy(&v, cbuf + i, 8);
                if ((v - 0x0101010101010101ULL) & ~v & 0x8080808080808080ULL) break;
            }
            for (; i < chunk; i++) {
                if (cbuf[i] == 0) {
                    if (len) *len = n + i;
                    return true;
                }
            }
        } else {
            for (size_t i = 0; i < chunk; i++) {
                if (wbuf[i] == 0) {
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
        if (__builtin_expect(adv > UINTPTR_MAX - a, 0)) {
            tt_set_probe_fault(a);
            return false;
        }
        a += adv;
    }
    if (len) *len = n;
    return true;
}

template <typename StrT>
static inline __attribute__((always_inline)) tt_probe_str_status
peek_cstr_impl(const void *p, StrT &out, size_t max_units, bool clamp_user)
{
    constexpr size_t unit = sizeof(typename StrT::value_type);
    out.clear();
    if (__builtin_expect(!p, 0)) { tt_set_probe_fault(0); return TT_PROBE_STR_NULL; }
    if (!max_units) return TT_PROBE_STR_TOO_LONG;
    uintptr_t a = reinterpret_cast<uintptr_t>(p);
    size_t scan = max_units;
    bool clamped = false;
    if (clamp_user) {
        uintptr_t umax = tt_probe_user_max();
        if (__builtin_expect(a > umax, 0)) { tt_set_probe_fault(a); return TT_PROBE_STR_FAULT; }
        uintptr_t rem = umax - a;
        size_t user_units = (rem < UINTPTR_MAX) ? static_cast<size_t>((rem + 1) / unit) : static_cast<size_t>(rem / unit);
        if (__builtin_expect(!user_units, 0)) { tt_set_probe_fault(a); return TT_PROBE_STR_FAULT; }
        if (user_units < scan) {
            scan = user_units;
            clamped = true;
        }
    }
    alignas(2) uint16_t wbuf[128];
    const uint8_t *cbuf = reinterpret_cast<const uint8_t *>(wbuf);
    size_t n = 0;
    while (n < scan) {
        if (__builtin_expect(a > UINTPTR_MAX - (unit - 1), 0)) {
            tt_set_probe_fault(a);
            out.clear();
            return TT_PROBE_STR_FAULT;
        }
        size_t rem_units = scan - n;
        size_t chunk = 1;
        if constexpr (unit == 1) {
            size_t page_rem = 4096u - static_cast<size_t>(a & 4095u);
            chunk = page_rem;
            constexpr size_t buf_units = sizeof(wbuf);
            if (chunk > buf_units) chunk = buf_units;
            if (chunk > rem_units) chunk = rem_units;
        } else if ((a & 4095u) <= 4094u) {
            size_t page_rem = 4096u - static_cast<size_t>(a & 4095u);
            chunk = page_rem / unit;
            constexpr size_t buf_units = sizeof(wbuf) / unit;
            if (chunk > buf_units) chunk = buf_units;
            if (chunk > rem_units) chunk = rem_units;
        }
        if (!tt_peek_copy(wbuf, reinterpret_cast<const void *>(a), chunk * unit)) {
            out.clear();
            return TT_PROBE_STR_FAULT;
        }
        size_t take = chunk;
        bool found_nul = false;
        if constexpr (unit == 1) {
            const void *z = memchr(cbuf, 0, chunk);
            if (z) {
                take = static_cast<size_t>(static_cast<const uint8_t *>(z) - cbuf);
                found_nul = true;
            }
        } else {
            for (size_t i = 0; i < chunk; i++) {
                if (wbuf[i] == 0) {
                    take = i;
                    found_nul = true;
                    break;
                }
            }
        }
        if (take) {
            size_t need = 0;
            if (__builtin_add_overflow(out.size(), take, &need) || !tt::try_str_reserve(out, need)) {
                out.clear();
                return TT_PROBE_STR_OOM;
            }
            out.append(reinterpret_cast<const typename StrT::value_type *>(wbuf), take);
        }
        if (found_nul) return TT_PROBE_STR_OK;
        n += chunk;
        if (n == scan) {
            out.clear();
            if (clamped) { tt_set_probe_fault(a + chunk * unit); return TT_PROBE_STR_FAULT; }
            return TT_PROBE_STR_TOO_LONG;
        }
        size_t adv = chunk * unit;
        if (__builtin_expect(adv > UINTPTR_MAX - a, 0)) {
            tt_set_probe_fault(a);
            out.clear();
            return TT_PROBE_STR_FAULT;
        }
        a += adv;
    }
    out.clear();
    if (clamped) { tt_set_probe_fault(a); return TT_PROBE_STR_FAULT; }
    return TT_PROBE_STR_TOO_LONG;
}

WINAPI tt_probe_str_status tt_peek_cstr_u8(const char *p, std::string &out, size_t max_units, bool clamp_user)
{
    return peek_cstr_impl(p, out, max_units, clamp_user);
}

WINAPI tt_probe_str_status tt_peek_cstr_u16(const WCHAR *p, std::u16string &out, size_t max_units, bool clamp_user)
{
    return peek_cstr_impl(p, out, max_units, clamp_user);
}

static uint64_t nt_timeout_rel_100ns(const int64_t *timeout)
{
    int64_t v = 0;
    memcpy(&v, timeout, sizeof v);
    return v <= 0 ? tt_due_100ns(v, 0) : tt_kuser_until_100ns(static_cast<uint64_t>(v));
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
    return tt_due_ms(nt_timeout_rel_100ns(timeout), INFINITE - 1u);
}

extern const char TT_BASE64_TABLE[65] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void tt_completing::undo_waiter(void *arg)
{
    auto *self = static_cast<tt_completing *>(arg);
    if (!self) return;
    pthread_mutex_t *m = __atomic_load_n(&self->wait_m, __ATOMIC_ACQUIRE);
    if (!m) return;
    tt::PlainLock l(*m);
    if (self->waiters) self->waiters--;
}

WINAPI __attribute__((noinline, cold)) void tt_completing::wait_slow(pthread_cond_t *c, pthread_mutex_t *m)
{
    while (under_way && !tt_process_only_exiter()) {
        pthread_mutex_unlock(m);
        {
            tt::UnwindUndo u(nullptr, undo_waiter, /*at_end=*/true);
            pthread_mutex_lock(m);
            if (under_way && !tt_process_only_exiter()) {
                __atomic_store_n(&wait_m, m, __ATOMIC_RELEASE);
                waiters++;
                u.held(this);
                while (under_way && !tt_process_only_exiter()) tt_cond_wait_look(c, m);
                waiters--;
                u.end();
            }
            pthread_mutex_unlock(m);
        }
        pthread_mutex_lock(m);
    }
}
