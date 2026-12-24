/*
 * Shared zero-syscall, TOCTOU-safe guest SID / ACL / SECURITY_DESCRIPTOR read
 * probes and private-copy helpers (using tt_probe_read_range + tt_read_once).
 */
#pragma once

#include "titania.h"
#include "read_once.h"
#include "sid.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <vector>

static inline bool tt_probe_sid_read(const void *sid, NTSTATUS *status)
{
    if (!tt_probe_read_range(sid, 8, status)) return false;
    BYTE hdr[2];
    tt_read_once(hdr, sid);
    if (hdr[0] != 1u || hdr[1] > 15u) return true; /* downstream sid_valid() rejects invalid SID */
    return tt_probe_read_range(sid, 8u + 4u * (size_t)hdr[1], status);
}

static inline bool tt_probe_acl_read(const void *acl, NTSTATUS *status)
{
    if (!tt_probe_read_range(acl, 8, status)) return false;
    WORD sz = 0;
    tt_read_once(sz, (const BYTE *)acl + 2);
    if (sz < 8u) return true; /* downstream acl_ok() rejects invalid ACL */
    return tt_probe_read_range(acl, sz, status);
}

static inline bool tt_probe_sd_read(const void *sd, NTSTATUS *status)
{
    if (!tt_probe_read_range(sd, 4, status)) return false;
    DWORD hdr = 0;
    tt_read_once(hdr, sd);
    const BYTE rev = (BYTE)hdr;
    const WORD ctrl = (WORD)(hdr >> 16);
    if (ctrl & 0x8000u /* SE_SELF_RELATIVE */) {
        if (!tt_probe_read_range(sd, 20, status)) return false;
        if (rev != 1u) return true;
        DWORD off[4];
        tt_read_once(off, (const BYTE *)sd + 4);
        /* Match sd_copy: reject malformed offsets (< 20 or unaligned) before probing parts. */
        for (int i = 0; i < 4; i++)
            if (off[i] && (off[i] < 20u || (off[i] & 3u))) return true;
        const uintptr_t base = (uintptr_t)sd;
        const uintptr_t umax = tt_probe_user_max();
        for (int i = 0; i < 4; i++) {
            if (!off[i]) continue;
            if (i == 2 && !(ctrl & 0x10u /* SE_SACL_PRESENT */)) continue;
            if (i == 3 && !(ctrl & 0x04u /* SE_DACL_PRESENT */)) continue;
            if ((uintptr_t)off[i] > umax - base) {
                if (status) *status = STATUS_ACCESS_VIOLATION;
                return false;
            }
            const void *part = (const BYTE *)sd + off[i];
            if (i < 2) { if (!tt_probe_sid_read(part, status)) return false; }
            else { if (!tt_probe_acl_read(part, status)) return false; }
        }
        return true;
    }
    constexpr size_t abs_sz = TT_64 ? 40 : 20;
    constexpr size_t ptr_off = TT_64 ? 8 : 4;
    if (!tt_probe_read_range(sd, abs_sz, status)) return false;
    if (rev != 1u) return true;
    const void *ptrs[4];
    tt_read_once(ptrs, (const BYTE *)sd + ptr_off);
    if (ptrs[0] && !tt_probe_sid_read(ptrs[0], status)) return false;
    if (ptrs[1] && !tt_probe_sid_read(ptrs[1], status)) return false;
    if ((ctrl & 0x10u) && ptrs[2] && !tt_probe_acl_read(ptrs[2], status)) return false;
    if ((ctrl & 0x04u) && ptrs[3] && !tt_probe_acl_read(ptrs[3], status)) return false;
    return true;
}

/* Probe and copy a guest binary SID into a private vector, re-verifying Revision
 * and SubAuthorityCount after the full copy against concurrent guest mutation. */
static inline bool tt_sid_probe_copy(const void *sid, std::vector<BYTE> &out, DWORD *err = nullptr)
{
    out.clear();
    if (!sid) { if (err) *err = 87u /* ERROR_INVALID_PARAMETER */; return false; }
    NTSTATUS st = 0;
    if (!tt_probe_read_range(sid, 8, &st)) { if (err) *err = 998u /* ERROR_NOACCESS */; return false; }
    BYTE hdr[2];
    tt_read_once(hdr, sid);
    if (hdr[0] != 1u || hdr[1] > 15u) { if (err) *err = 1337u /* ERROR_INVALID_SID */; return false; }
    const size_t len = 8u + 4u * (size_t)hdr[1];
    if (!tt_probe_read_range(sid, len, &st)) { if (err) *err = 998u /* ERROR_NOACCESS */; return false; }
    out.resize(len);
    memcpy(out.data(), sid, len);
    BYTE check[2];
    tt_read_once(check, out.data());
    if (check[0] != 1u || check[1] != hdr[1]) {
        out.clear();
        if (err) *err = 1337u /* ERROR_INVALID_SID */;
        return false;
    }
    return true;
}

/* Probe, privately copy, and format a guest binary SID as UTF-16 "S-1-...". */
static inline bool tt_sid_probe_to_u16(const void *sid, std::u16string &out, DWORD *err = nullptr)
{
    out.clear();
    std::vector<BYTE> copy;
    if (!tt_sid_probe_copy(sid, copy, err)) return false;
    out = tt_sid_format_u16(copy.data(), copy.size());
    if (out.empty()) {
        if (err) *err = 1337u /* ERROR_INVALID_SID */;
        return false;
    }
    return true;
}
