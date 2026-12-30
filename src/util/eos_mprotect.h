#pragma once
#include <sys/mman.h>
#ifdef __x86_64__
#include <sys/syscall.h>
#include <unistd.h>
extern bool tt_anticheat_eos_game(void);
extern bool tt_anticheat_game_named(void);
/* Route internal/pre-PRCTL#3 mprotect() through raw SYS_mprotect on EOS game children so EAC's
 * libc!mprotect hook sees only Proton-style image mprotect() calls from ntdll.so. */
static inline int tt_eos_mprotect(void *addr, size_t len, int prot)
{
    return tt_anticheat_eos_game() ? (int)syscall(SYS_mprotect, addr, len, prot) : mprotect(addr, len, prot);
}
static inline int tt_eos_pre_p3_mprotect(void *addr, size_t len, int prot)
{
    return (tt_anticheat_eos_game() && !tt_anticheat_game_named())
        ? (int)syscall(SYS_mprotect, addr, len, prot) : mprotect(addr, len, prot);
}
#else
static inline int tt_eos_mprotect(void *addr, size_t len, int prot) { return mprotect(addr, len, prot); }
static inline int tt_eos_pre_p3_mprotect(void *addr, size_t len, int prot) { return mprotect(addr, len, prot); }
#endif
