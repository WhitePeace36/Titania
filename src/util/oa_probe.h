/*
 * Unified guest OBJECT_ATTRIBUTES probing and private-copy helper shared by
 * NtCreate/OpenSection, NtCreate/OpenPartition, NtCreate/OpenJobObject, and
 * NtCreateUserProcess.
 */
#pragma once

#include "titania.h"
#include "read_once.h"
#include "sd_probe.h"
#include "try_alloc.h"
#include "wow64_out.h"
#include <string.h>
#include <vector>

struct tt_probed_oa {
    bool present = false;
    tt_oa_raw oa = {};
    UNICODE_STRING us = {};
    std::vector<WCHAR> buf;
    tt_oa_raw local_oa = {};
};

static inline NTSTATUS tt_probe_oa_copy(const void *oa, tt_probed_oa *out,
                                        bool capture_sd, bool reject_root_pseudo = false,
                                        bool check_header = true)
{
    out->present = false;
    out->buf.clear();
    if (!oa) return 0 /* STATUS_SUCCESS */;
    if (capture_sd && tt_oa_misaligned(oa))
        return (NTSTATUS)0x80000002u /* STATUS_DATATYPE_MISALIGNMENT */;
    NTSTATUS st = STATUS_ACCESS_VIOLATION;
    if (!tt_sd_probe_peek(&out->oa, oa, sizeof(tt_oa_raw), &st)) return st;
    if (check_header && !tt_oa_header_ok(out->oa.Length, out->oa.Attributes))
        return (NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */;
    out->local_oa = out->oa;
    if (!capture_sd) out->local_oa.SecurityDescriptor = NULL;
    if (out->oa.ObjectName) {
        if (!tt_sd_probe_peek(&out->us, out->oa.ObjectName, sizeof(UNICODE_STRING), &st)) return st;
        if (out->us.Length && ((uintptr_t)out->us.Buffer & 1u))
            return (NTSTATUS)0x80000002u /* STATUS_DATATYPE_MISALIGNMENT */;
        if ((out->us.Length & 1u) || out->us.Length >= 0xFFFEu)
            return (NTSTATUS)0xC0000033u /* STATUS_OBJECT_NAME_INVALID */;
        if (out->us.Length) {
            if (!capture_sd && out->us.Length > out->us.MaximumLength) {
                /* Open calls probe Buffer before rejecting Length > MaximumLength (sweep272). */
                if (!tt_sd_probe_pages(out->us.Buffer, out->us.Length, &st)) return st;
                return (NTSTATUS)0xC0000033u /* STATUS_OBJECT_NAME_INVALID */;
            }
            if (!tt_sd_probe_user_ok(out->us.Buffer, out->us.Length, &st)) return st;
            if (!tt::try_vec_grow(out->buf, out->us.Length / 2))
                return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
            out->buf.resize(out->us.Length / 2);
            if (!tt_sd_probe_peek(out->buf.data(), out->us.Buffer, out->us.Length, &st)) {
                out->buf.clear();
                return st;
            }
            out->us.Buffer = out->buf.data();
        } else {
            out->us.Buffer = NULL;
        }
        out->local_oa.ObjectName = &out->us;
    }
    if (capture_sd && out->oa.SecurityDescriptor) {
        if (!tt_probe_sd_read(out->oa.SecurityDescriptor, &st)) return st;
    }
    if (out->oa.SecurityQualityOfService) {
        BYTE qos[12];
        if (!tt_sd_probe_peek(qos, out->oa.SecurityQualityOfService, sizeof(qos), &st))
            return st;
    }
    if (reject_root_pseudo && out->local_oa.RootDirectory) {
        LONG_PTR rv = (LONG_PTR)out->local_oa.RootDirectory;
        if (rv == -1 || rv == -2 || rv == -4 || rv == -5 || rv == -6)
            return (NTSTATUS)0xC0000024u /* STATUS_OBJECT_TYPE_MISMATCH */;
    }
    out->present = true;
    return 0 /* STATUS_SUCCESS */;
}
