/*
 * atlthunk.dll: W^X-clean executable window-procedure thunk allocator.
 *
 * Implements AtlThunk_AllocateData, AtlThunk_InitData, AtlThunk_DataToCode, and
 * AtlThunk_FreeData for both x86_64 and i386.
 *
 * W^X design: each 4 KiB slab is backed by an anonymous memfd dual-mapped as
 * PROT_READ|PROT_WRITE (for writing thunk instructions) and PROT_READ|PROT_EXEC
 * (for executing thunks as WNDPROC) — neither mapping is ever RWX. If memfd_create
 * is unavailable, falls back to a private RWX page (matching Windows PAGE_EXECUTE_READWRITE
 * without stripping PROT_EXEC from sibling thunks), or a 1-slot-per-page RW<->RX page.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

namespace {

constexpr size_t THUNK_PAGE_SIZE = 4096;
constexpr size_t THUNK_SLOT_SIZE = 32;
constexpr size_t THUNK_SLOTS_PER_PAGE = THUNK_PAGE_SIZE / THUNK_SLOT_SIZE;

struct ThunkSlab {
    BYTE *rw_base = nullptr;
    BYTE *rx_base = nullptr;
    bool dual_mapped = false;
    bool need_mprotect = false;
    uint64_t used_mask[2] = { 0, 0 }; /* 128 slots */
};

pthread_mutex_t g_thunk_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<ThunkSlab> g_slabs;

#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif

bool alloc_slab(ThunkSlab &slab)
{
    /* MFD_EXEC keeps the memfd executable under vm.memfd_noexec=1; Linux < 6.3 rejects it with EINVAL. */
    int fd = memfd_create("titania_atlthunk", MFD_CLOEXEC | MFD_EXEC);
    if (fd < 0 && errno == EINVAL) fd = memfd_create("titania_atlthunk", MFD_CLOEXEC);
    if (fd >= 0) {
        if (tt_fd_fill(fd, THUNK_PAGE_SIZE)) {
            void *rw = tt_vm_mmap_user(THUNK_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            void *rx = tt_vm_mmap_user(THUNK_PAGE_SIZE, PROT_READ | PROT_EXEC,  MAP_SHARED, fd, 0);
            close(fd);
            if (rw != MAP_FAILED && rx != MAP_FAILED) {
                memset(rw, 0xCC, THUNK_PAGE_SIZE);
                slab.rw_base = (BYTE *)rw;
                slab.rx_base = (BYTE *)rx;
                slab.dual_mapped = true;
                slab.need_mprotect = false;
                return true;
            }
            if (rw != MAP_FAILED) munmap(rw, THUNK_PAGE_SIZE);
            if (rx != MAP_FAILED) munmap(rx, THUNK_PAGE_SIZE);
        } else {
            close(fd);
        }
    }
    /* Fallback 1: private RWX page (never toggles PROT_EXEC, safe for concurrent sibling thunks) */
    void *p = tt_vm_mmap_user(THUNK_PAGE_SIZE, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p != MAP_FAILED) {
        memset(p, 0xCC, THUNK_PAGE_SIZE);
        slab.rw_base = (BYTE *)p;
        slab.rx_base = (BYTE *)p;
        slab.dual_mapped = false;
        slab.need_mprotect = false;
        return true;
    }
    /* Fallback 2: 1-slot-per-page RW <-> RX toggle when kernel forbids both memfd exec and RWX */
    p = tt_vm_mmap_user(THUNK_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return false;
    memset(p, 0xCC, THUNK_PAGE_SIZE);
    if (mprotect(p, THUNK_PAGE_SIZE, PROT_READ | PROT_EXEC) != 0) {
        munmap(p, THUNK_PAGE_SIZE);
        return false;
    }
    slab.rw_base = (BYTE *)p;
    slab.rx_base = (BYTE *)p;
    slab.dual_mapped = false;
    slab.need_mprotect = true;
    return true;
}

bool find_slot(const void *thunk, size_t &slab_idx, size_t &slot_idx)
{
    uintptr_t addr = (uintptr_t)thunk;
    for (size_t i = 0; i < g_slabs.size(); i++) {
        uintptr_t base = (uintptr_t)g_slabs[i].rx_base;
        if (addr >= base && addr < base + THUNK_PAGE_SIZE) {
            uintptr_t off = addr - base;
            if ((off & (THUNK_SLOT_SIZE - 1)) != 0) return false;
            size_t s = off / THUNK_SLOT_SIZE;
            bool used = (g_slabs[i].used_mask[s / 64] & (1ull << (s % 64))) != 0;
            if (!used) return false;
            slab_idx = i;
            slot_idx = s;
            return true;
        }
    }
    return false;
}

} /* anonymous namespace */

static WINAPI void *tt_AtlThunk_AllocateData(void)
{
    tt::SysvScopedLock lk(g_thunk_lock);
    for (auto &slab : g_slabs) {
        if (slab.need_mprotect) continue; /* mprotect slabs stay 1-slot-per-page so PROT_EXEC is never stripped from siblings */
        for (size_t s = 0; s < THUNK_SLOTS_PER_PAGE; s++) {
            uint64_t bit = 1ull << (s % 64);
            if (!(slab.used_mask[s / 64] & bit)) {
                slab.used_mask[s / 64] |= bit;
                return slab.rx_base + s * THUNK_SLOT_SIZE;
            }
        }
    }
    if (!tt::try_vec_grow(g_slabs, g_slabs.size() + 1u)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    ThunkSlab fresh;
    if (!alloc_slab(fresh)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    fresh.used_mask[0] |= 1ull;
    void *ret = fresh.rx_base;
    g_slabs.push_back(fresh);
    return ret;
}

static WINAPI void tt_AtlThunk_InitData(void *thunk, void *proc, SIZE_T first_param)
{
    if (!thunk) return;
    tt::SysvScopedLock lk(g_thunk_lock);
    size_t si = 0, slot = 0;
    if (!find_slot(thunk, si, slot)) return;
    ThunkSlab &slab = g_slabs[si];

    BYTE code[THUNK_SLOT_SIZE];
    memset(code, 0xCC, sizeof(code));
#if TT_64
    /* Win64 ms_abi WNDPROC: RCX = first arg (HWND). Replace RCX with first_param and jump to proc.
     *   48 B9 <imm64 first_param>   ; movabs rcx, first_param
     *   48 B8 <imm64 proc>          ; movabs rax, proc
     *   FF E0                       ; jmp rax */
    uint64_t p1 = (uint64_t)first_param;
    uint64_t fn = (uint64_t)(uintptr_t)proc;
    code[0] = 0x48; code[1] = 0xB9;
    memcpy(code + 2, &p1, 8);
    code[10] = 0x48; code[11] = 0xB8;
    memcpy(code + 12, &fn, 8);
    code[20] = 0xFF; code[21] = 0xE0;
#else
    /* Win32 stdcall WNDPROC: [esp+4] = first arg (HWND). Replace [esp+4] with first_param and jump to proc.
     *   C7 44 24 04 <imm32 first_param> ; mov dword ptr [esp+4], first_param
     *   B8 <imm32 proc>                 ; mov eax, proc
     *   FF E0                           ; jmp eax */
    uint32_t p1 = (uint32_t)first_param;
    uint32_t fn = (uint32_t)(uintptr_t)proc;
    code[0] = 0xC7; code[1] = 0x44; code[2] = 0x24; code[3] = 0x04;
    memcpy(code + 4, &p1, 4);
    code[8] = 0xB8;
    memcpy(code + 9, &fn, 4);
    code[13] = 0xFF; code[14] = 0xE0;
#endif

    BYTE *dst = slab.rw_base + slot * THUNK_SLOT_SIZE;
    BYTE *exec_addr = slab.rx_base + slot * THUNK_SLOT_SIZE;
    if (slab.need_mprotect) {
        if (mprotect(slab.rw_base, THUNK_PAGE_SIZE, PROT_READ | PROT_WRITE) != 0) return;
        memcpy(dst, code, THUNK_SLOT_SIZE);
        mprotect(slab.rw_base, THUNK_PAGE_SIZE, PROT_READ | PROT_EXEC);
    } else {
        memcpy(dst, code, THUNK_SLOT_SIZE);
    }
    __builtin___clear_cache((char *)exec_addr, (char *)(exec_addr + THUNK_SLOT_SIZE));
}

static WINAPI void *tt_AtlThunk_DataToCode(void *thunk)
{
    if (!thunk) return nullptr;
    tt::SysvScopedLock lk(g_thunk_lock);
    size_t si = 0, slot = 0;
    if (!find_slot(thunk, si, slot)) return nullptr;
    return g_slabs[si].rx_base + slot * THUNK_SLOT_SIZE;
}

static WINAPI void tt_AtlThunk_FreeData(void *thunk)
{
    if (!thunk) return;
    tt::SysvScopedLock lk(g_thunk_lock);
    size_t si = 0, slot = 0;
    if (!find_slot(thunk, si, slot)) return;
    ThunkSlab &slab = g_slabs[si];
    slab.used_mask[slot / 64] &= ~(1ull << (slot % 64));
    if (slab.used_mask[0] == 0 && slab.used_mask[1] == 0) {
        if (slab.dual_mapped && slab.rw_base)
            munmap(slab.rw_base, THUNK_PAGE_SIZE);
        if (slab.rx_base)
            munmap(slab.rx_base, THUNK_PAGE_SIZE);
        g_slabs.erase(g_slabs.begin() + (ptrdiff_t)si);
        return;
    }
    /* Non-empty slab here is guaranteed !need_mprotect (dual-mapped or RWX), so rw_base is writable without mprotect */
    memset(slab.rw_base + slot * THUNK_SLOT_SIZE, 0xCC, THUNK_SLOT_SIZE);
}

TT_EXPORTS("atlthunk", atlthunk,
    TT_X(AtlThunk_AllocateData),
    TT_X(AtlThunk_InitData),
    TT_X(AtlThunk_DataToCode),
    TT_X(AtlThunk_FreeData))
