#pragma once
/* The output handle of an Nt call that fails, for a 32-bit program. WoW64 converts the OBJECT_ATTRIBUTES first (a wrong
 * Length or an unreadable descriptor ends the call there and keeps *out), then makes the call with a handle of its own
 * and writes that back whatever the result: 0 when it failed. Windows 11 26100: q1440.change.NtCreateEvent.*,
 * q1440.openid.*, tests/wave_1217 and wave_830 on x86. A 64-bit call keeps *out.
 * Pass the call's result through it on the way out; a call that succeeds costs one comparison. */
#include "titania.h"

template <class S> static inline S tt_wow64_out(S st, HANDLE *out, const void *oa)
{
#if TT_64
    (void)out; (void)oa;
#else
    if (__builtin_expect((int32_t)st >= 0, 1)) return st;
    /* shortcut: a name that is taken (C0000035) or of another type (C0000024) keeps *out as on x64; delete this line if
     * Windows writes 0 there too (RUN17-QUESTIONS 312, with the lines of tests/ntdll.c test_sections) */
    if ((uint32_t)st == 0xC0000035u || (uint32_t)st == 0xC0000024u) return st;
    NTSTATUS bad = 0;
    if (oa) {
        tt_oa_raw a;
        if (!tt_probe_read_val((const tt_oa_raw *)oa, &a, &bad) || a.Length != sizeof a) return st;
        if (a.ObjectName && !tt_probe_read_range(a.ObjectName, sizeof(UNICODE_STRING), &bad)) return st;
        if (a.SecurityDescriptor && !tt_probe_read_range(a.SecurityDescriptor, 20 /* SECURITY_DESCRIPTOR */, &bad)) return st;
    }
    const HANDLE zero = NULL;
    if (tt_probe_write_range(out, sizeof zero, &bad)) memcpy(out, &zero, sizeof zero);
#endif
    return st;
}
