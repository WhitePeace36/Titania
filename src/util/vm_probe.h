/* Non-faulting VM-table buffer validators: avoid walking and faulting/dirtying every 4 KiB page of
 * large caller-supplied buffers on hot audio/HTTP/ACM/render entry points (SIB-PH1-ALC-12).
 * Uses tt_vm_known_as / tt_vm_range_writable (lock-free seqlock RB-tree lookup in kernel32_vm.cpp)
 * on the fast path, VirtualQuery for read-only/mixed regions, and falls back to tt_mem_* only for
 * untracked host buffers or PAGE_GUARD consumption. */
#pragma once
#include "vm_known.h"
#include <stddef.h>
#include <stdint.h>

extern bool tt_vm_cow_materialize(void *addr, size_t len);        /* src/kernel32_vm.cpp */
extern bool tt_vm_ws_materialize(const void *addr, size_t len);   /* src/kernel32_vm.cpp */

namespace tt_vm_probe_detail {

struct mbi_t {
    void *base;
    void *alloc_base;
    DWORD alloc_prot;
    SIZE_T region_size;
    DWORD state;
    DWORD protect;
    DWORD type;
};
static_assert(sizeof(mbi_t) == (sizeof(void *) == 8 ? 48 : 28), "MEMORY_BASIC_INFORMATION layout");

typedef SIZE_T (WINAPI *vq_fn_t)(const void *, mbi_t *, SIZE_T);

static inline vq_fn_t vq_fn()
{
    static const vq_fn_t fn = (vq_fn_t)tt_builtin_lookup("kernel32", "VirtualQuery");
    return fn;
}

static inline bool vq_walk(uintptr_t cur, uintptr_t end, bool write, bool host_syscall)
{
    vq_fn_t vq = vq_fn();
    if (!vq) return write ? tt_mem_writable((void *)cur, end - cur) : tt_mem_readable((const void *)cur, end - cur);
    const DWORD mask = write ? 0xCCu /* RW | WC | ERW | EWC */ : 0xFEu /* R..EWC */;
    while (cur < end) {
        mbi_t mbi = {};
        if (!vq((const void *)cur, &mbi, sizeof(mbi))) return false;
        if (mbi.state != 0x1000u /* MEM_COMMIT */) return false;
        if (mbi.protect & 0x100u /* PAGE_GUARD */) {
            if (write) (void)tt_touch_write_byte((void *)cur);
            else { uint8_t b; (void)tt_peek_u8((const void *)cur, &b); }
            return false;
        }
        if (!(mbi.protect & mask)) return false;
        uintptr_t next = 0;
        if (!mbi.region_size || __builtin_add_overflow((uintptr_t)mbi.base, (uintptr_t)mbi.region_size, &next) || next <= cur)
            return false;
        uintptr_t step_end = next < end ? next : end;
        if (write && host_syscall) {
            if (mbi.protect & 0x88u /* WRITECOPY | EXECUTE_WRITECOPY */)
                tt_vm_cow_materialize((void *)cur, step_end - cur);
            (void)tt_vm_ws_materialize((const void *)cur, step_end - cur);
        }
        cur = step_end;
    }
    return true;
}

} // namespace tt_vm_probe_detail

static inline bool tt_vm_buf_writable(void *p, size_t n, bool host_syscall = false, bool user_only = false)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    if (user_only) {
        uintptr_t max = tt_probe_user_max();
        if (a > max || last > max) return false;
    }
    const int lvl = host_syscall ? TT_MEM_READY : TT_MEM_WRITABLE;
    if (tt_vm_known_as(p, n, lvl)) return true;
    int w = tt_vm_range_writable(p, n);
    if (w > 0) {
        if (!host_syscall || tt_vm_known_as(p, n, TT_MEM_READY)) return true;
        tt_vm_cow_materialize(p, n);
        if (tt_vm_ws_materialize(p, n)) w = tt_vm_range_writable(p, n);
        return w > 0;
    }
    if (w < 0) return tt_mem_writable(p, n);
    if (tt_vm_ws_materialize(p, n) && tt_vm_range_writable(p, n) > 0) {
        if (host_syscall) tt_vm_cow_materialize(p, n);
        return true;
    }
    return tt_vm_probe_detail::vq_walk(a, last + 1, true, host_syscall);
}

static inline bool tt_vm_buf_readable(const void *p, size_t n, bool user_only = false)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    if (user_only) {
        uintptr_t max = tt_probe_user_max();
        if (a > max || last > max) return false;
    }
    if (tt_vm_known_as(p, n, TT_MEM_WRITABLE)) return true;
    int w = tt_vm_range_writable(p, n);
    if (w > 0) return true;
    if (w < 0) return tt_mem_readable(p, n);
    return tt_vm_probe_detail::vq_walk(a, last + 1, false, false);
}
