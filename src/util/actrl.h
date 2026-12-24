/*
 * Shared LocalAlloc-backed ACL -> ACTRL_ALIST and SID -> string converters for
 * Get(Named)SecurityInfoExA/W (advapi32_ext.cpp) and
 * ConvertSecurityDescriptorToAccess(Named)A/W (advapi32_sec_audit_ext.cpp).
 */
#pragma once

#include "titania.h"
#include "sid.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <type_traits>
#include <vector>

template <class C>
static inline C *tt_sid_to_local_str(const BYTE *sid)
{
    char buf[256];
    int n = tt_sid_format_a(sid, buf, sizeof buf);
    if (n <= 0) return nullptr;
    C *r = (C *)tt_local_alloc(((size_t)n + 1u) * sizeof(C), true);
    if (r) for (int i = 0; i <= n; i++) r[i] = (C)(unsigned char)buf[i];
    return r;
}

template <class ALIST>
static inline ALIST *tt_acl_to_actrl_alist(const BYTE *acl_raw, WORD ctrl, bool is_sacl)
{
    using PENTRY = std::remove_pointer_t<decltype(ALIST::pPropertyAccessList)>;
    using ELIST  = std::remove_pointer_t<decltype(PENTRY::pAccessEntryList)>;
    using ENTRY  = std::remove_pointer_t<decltype(ELIST::pAccessList)>;

    std::vector<const BYTE *> aces;
    size_t sid_bytes = 0;
    if (acl_raw) {
        WORD acl_sz = 0, ace_cnt = 0;
        memcpy(&acl_sz, acl_raw + 2, 2);
        memcpy(&ace_cnt, acl_raw + 4, 2);
        if (acl_sz >= 8u) {
            const BYTE *p = acl_raw + 8u;
            const BYTE *end = acl_raw + acl_sz;
            for (WORD i = 0; i < ace_cnt; i++) {
                if ((size_t)(end - p) < 4u) break;
                WORD sz = 0;
                memcpy(&sz, p + 2, 2);
                if (sz < 4u || (size_t)(end - p) < sz) break;
                if (p[0] <= 3u && sz >= 16u && tt_sid_valid(p + 8u, (size_t)sz - 8u)) {
                    size_t padded = (tt_sid_byte_len(p + 8u) + 7u) & ~7u;
                    if (__builtin_add_overflow(sid_bytes, padded, &sid_bytes)) return nullptr;
                    aces.push_back(p);
                }
                p += sz;
            }
        }
    }

    size_t entries_bytes = 0, total = 0;
    if (__builtin_mul_overflow(aces.size(), sizeof(ENTRY), &entries_bytes)) return nullptr;
    const size_t hdr_bytes = sizeof(ALIST) + sizeof(PENTRY) + sizeof(ELIST);
    if (__builtin_add_overflow(hdr_bytes, entries_bytes, &total) ||
        __builtin_add_overflow(total, sid_bytes, &total))
        return nullptr;

    BYTE *blk = (BYTE *)tt_local_alloc(total, true);
    if (!blk) return nullptr;
    auto *al = reinterpret_cast<ALIST *>(blk);
    auto *pe = reinterpret_cast<PENTRY *>(al + 1);
    auto *el = reinterpret_cast<ELIST *>(pe + 1);
    auto *en = reinterpret_cast<ENTRY *>(el + 1);
    BYTE *sb = reinterpret_cast<BYTE *>(en + aces.size());

    al->cEntries = 1;
    al->pPropertyAccessList = pe;
    pe->lpProperty = nullptr;
    pe->pAccessEntryList = el;
    pe->fListFlags = (ctrl & (is_sacl ? 0x2000u /* SE_SACL_PROTECTED */ : 0x1000u /* SE_DACL_PROTECTED */))
                     ? 1u /* ACTRL_ACCESS_PROTECTED */ : 0u;
    el->cEntries = (ULONG)aces.size();
    el->pAccessList = aces.empty() ? nullptr : en;

    for (size_t i = 0; i < aces.size(); i++) {
        const BYTE *a = aces[i];
        size_t sl = tt_sid_byte_len(a + 8u);
        memcpy(sb, a + 8u, sl);
        en[i].Trustee.TrusteeForm = 0; /* TRUSTEE_IS_SID */
        en[i].Trustee.TrusteeType = 0;
        en[i].Trustee.ptstrName = reinterpret_cast<decltype(en[i].Trustee.ptstrName)>(sb);
        DWORD mask = 0;
        memcpy(&mask, a + 4u, 4);
        en[i].Access = mask;
        en[i].Inheritance = a[1] & 0x1Fu;
        if (!is_sacl)
            en[i].fAccessFlags = (a[0] == 1u) ? 2u /* ACTRL_ACCESS_DENIED */ : 1u /* ACTRL_ACCESS_ALLOWED */;
        else
            en[i].fAccessFlags = ((a[1] & 0x40u) ? 4u /* ACTRL_AUDIT_SUCCESS */ : 0u) |
                                 ((a[1] & 0x80u) ? 8u /* ACTRL_AUDIT_FAILURE */ : 0u);
        sb += (sl + 7u) & ~7u;
    }
    return al;
}
