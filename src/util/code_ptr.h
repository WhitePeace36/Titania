/* Can code run at an address the program gave (a callback, a handler)? */
#pragma once
#include "titania.h"

static inline bool tt_code_executable(const void *p)
{
    if (!p) return false;
    struct {
        void *BaseAddress, *AllocationBase;
        DWORD AllocationProtect;
#if TT_64
        WORD PartitionId, Pad;
#endif
        SIZE_T RegionSize;
        DWORD State, Protect, Type;
    } mbi{};
    DWORD err = 0;
    return tt_virtual_query(p, &mbi, sizeof(mbi), &err) >= sizeof(mbi) &&
           mbi.State == 0x1000u /* MEM_COMMIT */ && (mbi.Protect & 0xF0u /* PAGE_EXECUTE* */) && !(mbi.Protect & 0x100u /* PAGE_GUARD */);
}

/* Guest-or-builtin callback address check (handles i386 non-LAA Titania builtins above 2 GiB as well as guest code). */
static inline bool tt_code_callable(const void *p)
{
    return p && (tt_code_is_titania(p) || tt_code_executable(p));
}
