/* Non-faulting VM-table buffer validators: avoid walking and faulting/dirtying every 4 KiB page of
 * large caller-supplied buffers on hot audio/HTTP/ACM/render entry points (SIB-PH1-ALC-12).
 * Uses tt_vm_known_as / tt_vm_range_writable (lock-free seqlock RB-tree lookup in kernel32_vm.cpp)
 * on the fast path, internal tt_virtual_query for read-only/mixed regions, and falls back to
 * tt_mem_* only for untracked host buffers or PAGE_GUARD consumption. */
#pragma once
#include "vm_known.h"
#include <stddef.h>
#include <stdint.h>

extern "C" bool tt_lazy_export_dir(const void *addr, size_t len); /* src/loader.cpp */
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

static inline bool vq_walk(uintptr_t a, uintptr_t end, bool write, bool host_syscall)
{
    const DWORD mask = write ? 0xCCu /* RW | WC | ERW | EWC */ : 0xFEu /* R..EWC */;
    bool need_cow = false;
    uintptr_t cur = a;
    while (cur < end) {
        mbi_t mbi = {};
        DWORD err = 0;
        if (!tt_virtual_query((const void *)cur, &mbi, sizeof(mbi), &err)) return false;
        if (mbi.state != 0x1000u /* MEM_COMMIT */) return false;
        if (mbi.protect & 0x100u /* PAGE_GUARD */) {
            bool ok;
            if (write) ok = tt_touch_write_byte((void *)cur);
            else { uint8_t b; ok = tt_peek_u8((const void *)cur, &b); }
            if (!ok) return false;
            uintptr_t next_pg = (cur | 4095u) + 1;
            if (next_pg <= cur || next_pg >= end) break;
            cur = next_pg;
            continue;
        }
        if (!(mbi.protect & mask)) return false;
        if (write && (mbi.protect & 0x88u /* WRITECOPY | EXECUTE_WRITECOPY */))
            need_cow = true;
        uintptr_t next = 0;
        if (!mbi.region_size || __builtin_add_overflow((uintptr_t)mbi.base, (uintptr_t)mbi.region_size, &next) || next <= cur)
            return false;
        cur = next < end ? next : end;
    }
    if (host_syscall) {
        (void)tt_lazy_export_dir((const void *)a, end - a);
        if (write && need_cow) tt_vm_cow_materialize((void *)a, end - a);
        (void)tt_vm_ws_materialize((const void *)a, end - a);
    }
    return true;
}

} // namespace tt_vm_probe_detail

static inline bool tt_vm_buf_writable(void *p, size_t n, bool host_syscall = false, bool user_only = false)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, end = 0;
    if (__builtin_add_overflow(a, n, &end)) return false;
    if (user_only) {
        uintptr_t max = tt_probe_user_max();
        if (a > max || end - 1 > max) return false;
    }
    const int lvl = host_syscall ? TT_MEM_READY : TT_MEM_WRITABLE;
    if (tt_vm_known_as(p, n, lvl)) return true;
    int w = tt_vm_range_writable(p, n);
    if (w > 0) {
        if (!host_syscall || tt_vm_known_as(p, n, TT_MEM_READY)) return true;
        (void)tt_lazy_export_dir(p, n);
        tt_vm_cow_materialize(p, n);
        if (tt_vm_ws_materialize(p, n)) w = tt_vm_range_writable(p, n);
        return w > 0;
    }
    if (w < 0) return tt_mem_writable(p, n);
    return tt_vm_probe_detail::vq_walk(a, end, true, host_syscall);
}

static inline bool tt_vm_buf_readable(const void *p, size_t n, bool user_only = false)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, end = 0;
    if (__builtin_add_overflow(a, n, &end)) return false;
    if (user_only) {
        uintptr_t max = tt_probe_user_max();
        if (a > max || end - 1 > max) return false;
    }
    if (tt_vm_known_as(p, n, TT_MEM_WRITABLE)) return true;
    int w = tt_vm_range_writable(p, n);
    if (w > 0) return true;
    if (w < 0) return tt_mem_readable(p, n);
    return tt_vm_probe_detail::vq_walk(a, end, false, false);
}
