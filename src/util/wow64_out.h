#pragma once
/* The output handle of an Nt call that fails, for a 32-bit program. WoW64 converts the OBJECT_ATTRIBUTES first (a wrong
 * Length or an unreadable descriptor ends the call there and keeps *out), then makes the call with a handle of its own
 * and writes that back whatever the result: 0 when it failed. Windows 11 26100: q1440.change.NtCreateEvent.*,
 * q1440.openid.*, tests/wave_1217 and wave_830 on x86. A 64-bit call keeps *out.
 * Call it once *out is known to be writable, before anything else is checked. */
#include "titania.h"

static inline void tt_wow64_zero_handle(HANDLE *out, const void *oa)
{
#if TT_64
    (void)out; (void)oa;
#else
    if (oa) {
        tt_oa_raw a; NTSTATUS st = 0;
        if (!tt_probe_read_val((const tt_oa_raw *)oa, &a, &st) || a.Length != sizeof a) return;
        if (a.ObjectName && !tt_probe_read_range(a.ObjectName, sizeof(UNICODE_STRING), &st)) return;
        if (a.SecurityDescriptor && !tt_probe_read_range(a.SecurityDescriptor, 20 /* SECURITY_DESCRIPTOR */, &st)) return;
    }
    const HANDLE zero = NULL;
    memcpy(out, &zero, sizeof zero);
#endif
}
