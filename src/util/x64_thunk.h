#pragma once
/* x86-64 builtin images: the code behind "call rel32" at +24 of an export thunk (loader.cpp emits it), and which
 * function-table slot such a call reads. No allocation, no locks: also used by the fault handler. */
#include <stdint.h>
#include <string.h>

namespace tt {
/* The thunks of one image share it. The displacements sit where the dispatcher before it ("pop r11 ... jmp [r10 + r11]")
 * had them. It returns to the "jmp r11" behind the call, so calls and returns pair up for the CPU's return predictor
 * (and for shadow stacks); the pop made the CPU mispredict the return of every builtin function. */
inline constexpr uint8_t x64_thunk_disp[32] = {
    0x66, 0x90,                                  /* 00: xchg ax, ax */
    0x4C, 0x8D, 0x15, 0, 0, 0, 0,                /* 02: lea r10, [rip + d1]     ; the first thunk's return address */
    0x4C, 0x8B, 0x1C, 0x24,                      /* 09: mov r11, [rsp]          ; this thunk's */
    0x4D, 0x29, 0xD3,                            /* 0D: sub r11, r10            ; index * 32 */
    0x4C, 0x8D, 0x15, 0, 0, 0, 0,                /* 10: lea r10, [rip + d2]     ; the function table */
    0x49, 0xC1, 0xEB, 0x02,                      /* 17: shr r11, 2              ; index * 8 */
    0x4F, 0x8B, 0x1C, 0x1A,                      /* 1B: mov r11, [r10 + r11] */
    0xC3,                                        /* 1F: ret                     ; to the thunk's "jmp r11" */
};
inline constexpr uint8_t x64_jmp_r11[3] = { 0x41, 0xFF, 0xE3 };

/* The slot read by a call that returns to ret_at, from the 32 bytes p of its target at disp_at (both as RVAs or both as
 * addresses). false: not a dispatcher. The form with the pop is in files of an older runtime. */
inline bool x64_thunk_slot(const uint8_t *p, int64_t disp_at, int64_t ret_at, int64_t *slot)
{
    static constexpr uint8_t old_disp[27] = {
        0x41, 0x5B, 0x4C, 0x8D, 0x15, 0, 0, 0, 0, 0x4D, 0x29, 0xD3, 0x49, 0xC1, 0xEB, 0x02,
        0x4C, 0x8D, 0x15, 0, 0, 0, 0, 0x43, 0xFF, 0x24, 0x1A,
    };
    auto same = [p](const uint8_t *q, unsigned from, unsigned to) { return !memcmp(p + from, q + from, to - from); };
    int32_t d1, d2;
    memcpy(&d1, p + 5, 4);
    memcpy(&d2, p + 19, 4);
    if ((same(x64_thunk_disp, 0, 5) && same(x64_thunk_disp, 9, 19) && same(x64_thunk_disp, 23, 32)) ||
        (same(old_disp, 0, 5) && same(old_disp, 9, 19) && same(old_disp, 23, 27))) {
        int64_t off = ret_at - (disp_at + 9 + d1);
        if (off < 0 || off % 32) return false;
        *slot = disp_at + 23 + d2 + off / 4;
        return true;
    }
    if (same(old_disp, 0, 5) && p[9] == 0x41 && p[10] == 0xFF && p[11] == 0x22) {   /* kernel32's GetProcAddress: pop r11; lea r10, [rip + d]; jmp [r10] */
        *slot = disp_at + 9 + d1;
        return true;
    }
    return false;
}
}
