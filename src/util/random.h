/* src/util/random.h: EINTR/short-read-safe getrandom() helper */
#pragma once

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/random.h>

extern bool tt_vm_cow_materialize(void *addr, size_t len);   /* kernel32_vm.cpp */

/* Fill buf with len random bytes, retrying on EINTR, CoW EFAULT, and short reads. Returns true iff all len bytes were read. */
static inline bool tt_getrandom_full(void *buf, size_t len, unsigned flags = 0)
{
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    bool cow_retried = false;
    while (off < len) {
        ssize_t r = getrandom(p + off, len - off, flags);
        if (r < 0) {
            if (errno == EINTR) continue;
            if (errno == EFAULT && !cow_retried) {
                cow_retried = true;
                if (tt_vm_cow_materialize(p + off, len - off)) continue;
            }
            return false;
        }
        if (r == 0) return false;
        off += (size_t)r;
    }
    return true;
}
