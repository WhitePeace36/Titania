/* A 32-bit program that has used up its address space gets errors for its own requests and goes on, as on Windows. The runtime's C++ code
 * takes its memory from the same 4 GiB and cannot go on without (bug: "terminate called after throwing an instance of std::bad_alloc").
 * So some address space (no memory) is kept from the start: a failed operator new gives a piece of it back and tries again. From then on
 * new address space for the program is refused with ERROR_NOT_ENOUGH_MEMORY until the reserve is whole again.
 * Nothing is checked while there is memory: the refusal is another function behind tt_virtual_alloc_call.
 * shortcut: a program that makes the runtime take more than all pieces while nothing is free still ends with std::bad_alloc; malloc's callers
 * check for NULL themselves */
#ifndef __x86_64__
#include "titania.h"
#include <errno.h>
#include <new>
#include <sys/mman.h>

typedef void *(*alloc_fn)(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err);
extern alloc_fn tt_virtual_alloc_call;   /* frame_trace.cpp: VirtualAlloc and NtAllocateVirtualMemory */
void *tt_virtual_alloc(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err);
void tt_vm_hide_range(const void *base, size_t size);

static constexpr size_t PIECE = 2u << 20;   /* malloc takes 1 MiB at a time */
static void *pieces[8];                     /* atomic, NULL: given back */
static alloc_fn usual = tt_virtual_alloc;   /* atomic */

static void *map_piece(void) { return mmap(NULL, PIECE, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0); }
static bool make_whole(void)
{
    for (void *&at : pieces) {
        if (__atomic_load_n(&at, __ATOMIC_ACQUIRE)) continue;
        void *p = map_piece(), *none = NULL;
        if (p == MAP_FAILED) return false;
        tt_vm_hide_range(p, PIECE);
        if (!__atomic_compare_exchange_n(&at, &none, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) { tt_vm_unhide_range(p, PIECE); munmap(p, PIECE); }
    }
    return true;
}
static void *alloc_when_short(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err);
static void refuse_from_now(void)
{
    alloc_fn was = __atomic_exchange_n(&tt_virtual_alloc_call, &alloc_when_short, __ATOMIC_ACQ_REL);
    if (was != alloc_when_short) __atomic_store_n(&usual, was, __ATOMIC_RELEASE);
}
static void *alloc_when_short(void *addr, SIZE_T size, DWORD type, DWORD prot, DWORD *err)
{
    const alloc_fn go = __atomic_load_n(&usual, __ATOMIC_ACQUIRE);
    if (addr && !(type & 0x2000 /* MEM_RESERVE */)) return go(addr, size, type, prot, err);   /* takes no address space */
    const int e = errno;
    __atomic_store_n(&tt_virtual_alloc_call, go, __ATOMIC_RELEASE);   /* (first: a piece given back meanwhile sets it again) */
    const bool whole = make_whole();
    errno = e;
    if (whole) return go(addr, size, type, prot, err);
    refuse_from_now();
    *err = ERROR_NOT_ENOUGH_MEMORY;
    return NULL;
}
/* operator new found no memory, on any thread and under any lock */
static void give_back(void)
{
    for (void *&at : pieces)
        if (void *p = __atomic_exchange_n(&at, NULL, __ATOMIC_ACQ_REL)) {
            refuse_from_now();
            tt_vm_unhide_range(p, PIECE);   /* (static tables, nothing allocates under their lock; first: the place may be another's at once) */
            munmap(p, PIECE);
            return;
        }
    std::__throw_bad_alloc();
}
/* before the address space above a program's 2 GiB is closed (kernel32_vm.cpp): the reserve lies there and costs such a program nothing */
void tt_host_reserve_init(void)
{
    for (void *&at : pieces) if (void *p = map_piece(); p != MAP_FAILED) { at = p; tt_vm_hide_range(p, PIECE); }
    std::set_new_handler(give_back);
}
#endif
