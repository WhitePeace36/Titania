/* Is an address a return address? */
#pragma once
#include <stdint.h>

namespace tt {

/* is there a call instruction right in front of ra? "call rel32", or one of the "call *r/m" forms (FF /2), whose length by
 * its ModRM byte must end exactly at ra. Reads ra[-7] to ra[-1]: where those may not be readable, pass the end of a copy. */
[[maybe_unused]] static bool call_before(const uint8_t *ra)
{
    if (ra[-5] == 0xE8) return true;
    for (int n = 2; n <= 7; n++) {
        if (ra[-n] != 0xFF || (ra[-n + 1] >> 3 & 7) != 2) continue;
        int mod = ra[-n + 1] >> 6, rm = ra[-n + 1] & 7, len = 2;
        if (mod != 3 && rm == 4) { len++; if (mod == 0 && n >= 3 && (ra[-n + 2] & 7) == 5) len += 4; }   /* SIB (base-less: disp32) */
        if (mod == 1) len++; else if (mod == 2 || (mod == 0 && rm == 5)) len += 4;
        if (len == n) return true;
    }
    return false;
}

/* i386: libc makes most of its system calls in the vDSO's __kernel_vsyscall, which is "int $0x80; ret", or "push %ecx; push %edx;
 * push %ebp; ...; int $0x80; pop %ebp; ..." where the CPU has something faster. How many words lie on top of the return address to
 * its caller during the call, by the first byte after it */
constexpr int vsyscall_pushed(uint8_t after) { return after == 0xC3 ? 0 : 3; }
static_assert(vsyscall_pushed(0xC3 /* ret */) == 0 && vsyscall_pushed(0x5D /* pop %ebp */) == 3);

}
