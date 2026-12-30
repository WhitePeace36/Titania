/*
 * Shared zero-syscall, fault-safe guest SID / ACL / SECURITY_DESCRIPTOR read
 * probes and private-copy helpers (using out-of-line tt_probe_peek_copy).
 */
#pragma once

#include "titania.h"
#include "read_once.h"
#include "sid.h"
#include "try_alloc.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <vector>

extern WINAPI bool tt_probe_peek_copy(void *dst, const void *src, size_t n);

static inline bool tt_sd_probe_user_ok(const void *p, size_t n, NTSTATUS *status)
{
    if (!n) return true;
    uintptr_t a = (uintptr_t)p;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + n - 1u;
    if (!a || a > max || last < a || last > max) {
        if (status) *status = STATUS_ACCESS_VIOLATION;
        return false;
    }
    return true;
}

static inline bool tt_sd_probe_peek(void *dst, const void *src, size_t n, NTSTATUS *status)
{
    if (!n) return true;
    if (!tt_sd_probe_user_ok(src, n, status)) return false;
    tt_peek_fault_vm = 0;
    if (!tt_probe_peek_copy(dst, src, n)) {
        if (status) *status = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
        return false;
    }
    return true;
}

static inline bool tt_sd_probe_pages(const void *p, size_t n, NTSTATUS *status)
{
    if (!n) return true;
    if (!tt_sd_probe_user_ok(p, n, status)) return false;
    uintptr_t cur = (uintptr_t)p;
    uintptr_t last = cur + n - 1u;
    for (;;) {
        BYTE b = 0;
        tt_peek_fault_vm = 0;
        if (!tt_probe_peek_copy(&b, (const void *)cur, 1)) {
            if (status) *status = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 /* STATUS_GUARD_PAGE_VIOLATION */ : STATUS_ACCESS_VIOLATION;
            return false;
        }
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1u;
    }
}

static inline bool tt_probe_sid_read(const void *sid, NTSTATUS *status)
{
    BYTE head[8];
    if (!tt_sd_probe_peek(head, sid, sizeof(head), status)) return false;
    if (head[0] != 1u || head[1] > 15u || !head[1]) return true; /* downstream sid_valid() rejects invalid SID */
    return tt_sd_probe_pages(sid, 8u + 4u * (size_t)head[1], status);
}

static inline bool tt_probe_acl_read(const void *acl, NTSTATUS *status)
{
    BYTE hdr[8];
    if (!tt_sd_probe_peek(hdr, acl, sizeof(hdr), status)) return false;
    WORD sz = 0;
    memcpy(&sz, hdr + 2, sizeof(sz));
    if (sz <= 8u) return true; /* sz < 8 rejected by downstream acl_ok(); sz == 8 already read */
    return tt_sd_probe_pages(acl, sz, status);
}

static inline bool tt_probe_sd_read(const void *sd, NTSTATUS *status)
{
    DWORD hdr = 0;
    if (!tt_sd_probe_peek(&hdr, sd, sizeof(hdr), status)) return false;
    const BYTE rev = (BYTE)hdr;
    const WORD ctrl = (WORD)(hdr >> 16);
    if (ctrl & 0x8000u /* SE_SELF_RELATIVE */) {
        DWORD raw[5];
        if (!tt_sd_probe_peek(raw, sd, sizeof(raw), status)) return false;
        if (rev != 1u) return true;
        const DWORD *off = raw + 1;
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
    BYTE abs_buf[abs_sz];
    if (!tt_sd_probe_peek(abs_buf, sd, abs_sz, status)) return false;
    if (rev != 1u) return true;
    const void *ptrs[4];
    memcpy(ptrs, abs_buf + ptr_off, sizeof(ptrs));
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
    BYTE head[8];
    if (!tt_sd_probe_peek(head, sid, sizeof(head), &st)) { if (err) *err = 998u /* ERROR_NOACCESS */; return false; }
    if (head[0] != 1u || head[1] > 15u) { if (err) *err = 1337u /* ERROR_INVALID_SID */; return false; }
    const size_t len = 8u + 4u * (size_t)head[1];
    if (!tt_sd_probe_user_ok(sid, len, &st)) { if (err) *err = 998u /* ERROR_NOACCESS */; return false; }
    if (!tt::try_vec_grow(out, len)) { if (err) *err = 8u /* ERROR_NOT_ENOUGH_MEMORY */; return false; }
    out.resize(len);
    if (!tt_sd_probe_peek(out.data(), sid, len, &st)) {
        out.clear();
        if (err) *err = 998u /* ERROR_NOACCESS */;
        return false;
    }
    if (out[0] != 1u || out[1] != head[1]) {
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
