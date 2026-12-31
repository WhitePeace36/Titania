#pragma once
/* The module that a stack walk was in last: most frames lie in the module of the one before, which needs no search then. For one
 * walk on the walker's own stack, and only until a module comes or goes (tt_modtab_seq). */
#include "module_lookup.h"

struct tt_walk_module {
    uintptr_t base = 0;
    size_t size = 0;
    unsigned seq = 1;          /* the module list it was found in (always even) */
    bool builtin = false;
    void *pdata = nullptr;     /* x64: its unwind table, once a frame's entry was looked up (seh.cpp lookup_entry) */
    DWORD npdata = 0;
    bool holds(uintptr_t pc) const { return pc - base < size && __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE) == seq; }
    bool find(uintptr_t pc)   /* pc lies in a module */
    {
        if (holds(pc)) return true;
        *this = {};
        const unsigned s = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        return tt::with_module_by_addr((void *)pc, [&](tt_module *m) {
            if (!m) return false;
            if (!(s & 1) && __atomic_load_n(&tt_modtab_cur, __ATOMIC_RELAXED)) { base = (uintptr_t)m->base; size = m->size; seq = s; builtin = m->builtin; }
            return true;
        });
    }
};

extern "C" WINAPI bool tt_pc_is_guest_code(uintptr_t pc, tt_walk_module &in);   /* seh.cpp / seh32.cpp */
#ifdef __x86_64__
extern "C" WINAPI bool tt_seh_unwind_step(CONTEXT *ctx, ULONG_PTR lo, ULONG_PTR hi, tt_walk_module &in);   /* seh.cpp */
#endif
