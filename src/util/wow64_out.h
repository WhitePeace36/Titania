#pragma once
/* The output handle of an Nt call that fails, for a 32-bit program. WoW64 converts the OBJECT_ATTRIBUTES first (a wrong
 * Length or an unreadable name or descriptor ends the call there and keeps *out), then makes the call with a handle of its own
 * and writes that back whatever the result: 0 when it failed. Windows 11 26100: q1440.out.* (13 kinds of object),
 * q1440.change.NtCreateEvent.*, q1440.openid.*, tests/wave_1217 and wave_830 on x86. A 64-bit call keeps *out.
 * Pass the call's result through it on the way out; a call that succeeds costs one comparison. */
#include "titania.h"

/* a creation refuses an OBJECT_ATTRIBUTES at an odd address in a 64-bit process (80000002; recorded for 12 kinds, sweep272) */
static inline bool tt_oa_misaligned(const void *oa) { return TT_64 && ((uintptr_t)oa & 1); }

#if !TT_64
extern WINAPI bool tt_probe_peek_copy(void *dst, const void *src, size_t n);
extern WINAPI bool tt_probe_poke_copy(void *dst, const void *src, size_t n);

static inline bool tt_wow64_user_ok(const void *p, size_t n)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + n - 1u;
    return a != 0 && a <= max && last >= a && last <= max;
}

static inline bool tt_wow64_peek(void *dst, const void *src, size_t n)
{
    return tt_wow64_user_ok(src, n) && (!n || tt_probe_peek_copy(dst, src, n));
}

static inline bool tt_wow64_probe_pages(const void *p, size_t n)
{
    if (!n) return true;
    if (!tt_wow64_user_ok(p, n)) return false;
    uintptr_t cur = (uintptr_t)p;
    uintptr_t last = cur + n - 1u;
    for (;;) {
        BYTE b = 0;
        if (!tt_probe_peek_copy(&b, (const void *)cur, 1)) return false;
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1u;
    }
}

static inline void tt_wow64_out_fail(HANDLE *out, const void *oa)
{
    if (oa) {
        tt_oa_raw a = {};
        if (!tt_wow64_peek(&a, oa, sizeof a) || a.Length != sizeof a) return;
        UNICODE_STRING n = {};
        if (a.ObjectName && (!tt_wow64_peek(&n, a.ObjectName, sizeof n) || (n.Length && !tt_wow64_probe_pages(n.Buffer, n.Length)))) return;
        BYTE sd20[20];
        if (a.SecurityDescriptor && !tt_wow64_peek(sd20, a.SecurityDescriptor, sizeof sd20)) return;
    }
    const HANDLE zero = NULL;
    if (tt_wow64_user_ok(out, sizeof zero)) (void)tt_probe_poke_copy(out, &zero, sizeof zero);
}
#endif

template <class S> static inline S tt_wow64_out(S st, HANDLE *out, const void *oa)
{
#if TT_64
    (void)out; (void)oa;
#else
    if (__builtin_expect((int32_t)st < 0, 0)) tt_wow64_out_fail(out, oa);
#endif
    return st;
}
