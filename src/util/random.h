/* src/util/random.h: EINTR/short-read-safe getrandom() helper */
#pragma once

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/random.h>
#include <sys/syscall.h>
#include <unistd.h>

extern bool tt_vm_cow_materialize(void *addr, size_t len);   /* kernel32_vm.cpp */

/* Fill buf with len random bytes, retrying on EINTR, CoW EFAULT, and short reads.
 * Uses SYS_getrandom directly (not glibc's vDSO getrandom) so unwritable guest buffers return EFAULT instead of SIGSEGV. */
static inline bool tt_getrandom_full(void *buf, size_t len, unsigned flags = 0)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    bool cow_retried = false;
    while (off < len) {
        ssize_t r = (ssize_t)syscall(SYS_getrandom, p + off, len - off, flags);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EFAULT && !cow_retried) {
                cow_retried = true;
                (void)tt_vm_cow_materialize(p + off, len - off);   /* PRACE-2: retry once even if another thread materialized first */
                continue;
            }
            return false;
        }
        if (r == 0) return false;
        off += (size_t)r;
        cow_retried = false;
    }
    return true;
}

#ifdef __x86_64__
extern "C" {
__attribute__((ms_abi, visibility("hidden"))) long tt_host_syscall3_ms(long nr, long a1, long a2, long a3);
}

static inline __attribute__((ms_abi, noinline, cold)) void tt_getrandom_cow_cold_(void *addr, size_t len)
{
    int saved = errno;
    (void)tt_vm_cow_materialize(addr, len);   /* PRACE-2: retry once even if another thread materialized first */
    errno = saved;
}
#endif

/* Zero-XMM-spill, errno-preserving ms_abi getrandom() helper for hot WINAPI paths (PH1-ABI-05). */
static inline __attribute__((
#ifdef __x86_64__
    ms_abi,
#else
    stdcall,
#endif
    no_stack_protector)) bool tt_getrandom_full_ms(void *buf, size_t len, unsigned flags = 0)
{
#ifdef __x86_64__
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    bool cow_retried = false;
    while (off < len) {
        long r = tt_host_syscall3_ms(SYS_getrandom, (long)(uintptr_t)(p + off), (long)(len - off), (long)flags);
        if (__builtin_expect(r < 0, 0)) {
            if (r == -EINTR) continue;
            if (r == -EFAULT && !cow_retried) {
                cow_retried = true;
                tt_getrandom_cow_cold_(p + off, len - off);
                continue;
            }
            return false;
        }
        if (__builtin_expect(r == 0, 0)) return false;
        off += (size_t)r;
        cow_retried = false;
    }
    return true;
#else
    int saved = errno;
    bool ok = tt_getrandom_full(buf, len, flags);
    errno = saved;
    return ok;
#endif
}
