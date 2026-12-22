/*
 * Service-account profile root lookup (S-1-5-18 LocalSystem, S-1-5-19 LocalService,
 * S-1-5-20 NetworkService) from a token's TokenUser SID, anchored at GetSystemWindowsDirectoryW.
 */
#pragma once
#include "titania.h"
#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <string>

static inline const char *tt_service_profile_tail(HANDLE token)
{
    if (!token) return nullptr;
    typedef BOOL (WINAPI *gti_t)(HANDLE, int, void *, DWORD, DWORD *);
    static void *gti_slot_;
    gti_t const gti = (gti_t)tt_cached_builtin(&gti_slot_, "advapi32", "GetTokenInformation");
    if (!gti) return nullptr;
    alignas(8) uint8_t buf[128] = {};
    DWORD n = 0, saved = tt_get_last_error();
    BOOL ok = gti(token, 1 /* TokenUser */, buf, sizeof buf, &n);
    tt_set_last_error(saved);
    if (!ok || n < sizeof(void *) + sizeof(DWORD) || n > sizeof(buf)) return nullptr;
    struct TU_ { void *sid; DWORD attrs; };
    struct SID_ { BYTE rev, sub_cnt, auth[6]; DWORD sub[1]; };
    const TU_ *tu = (const TU_ *)buf;
    uintptr_t base = (uintptr_t)buf, sp = (uintptr_t)tu->sid;
    if (sp < base || sp - base > n || n - (sp - base) < 12u) return nullptr;
    const SID_ *sid = (const SID_ *)tu->sid;
    static const BYTE nt_auth[6] = { 0, 0, 0, 0, 0, 5 };
    if (sid->rev != 1 || sid->sub_cnt != 1 || memcmp(sid->auth, nt_auth, 6) != 0) return nullptr;
    DWORD rid = 0;
    memcpy(&rid, sid->sub, sizeof rid);
    if (rid == 18u) return "\\system32\\config\\systemprofile";
    if (rid == 19u) return "\\ServiceProfiles\\LocalService";
    if (rid == 20u) return "\\ServiceProfiles\\NetworkService";
    return nullptr;
}

static inline bool tt_service_profile_root_u16(HANDLE token, std::u16string *out)
{
    if (!out) return false;
    const char *tail = tt_service_profile_tail(token);
    if (!tail) return false;
    typedef UINT (WINAPI *gswd_t)(WCHAR *, UINT);
    static void *gswd_slot_;
    gswd_t const gswd = (gswd_t)tt_cached_builtin(&gswd_slot_, "kernel32", "GetSystemWindowsDirectoryW");
    WCHAR windir[MAX_PATH] = {};
    DWORD saved = tt_get_last_error();
    UINT wn = gswd ? gswd(windir, MAX_PATH) : 0;
    tt_set_last_error(saved);
    std::u16string root = (wn && wn < MAX_PATH) ? std::u16string((const char16_t *)windir, wn) : std::u16string(u"C:\\windows");
    while (root.size() > 3 && (root.back() == u'\\' || root.back() == u'/')) root.pop_back();
    for (const char *p = tail; *p; p++) root.push_back((char16_t)(unsigned char)*p);
    *out = std::move(root);
    return true;
}

static inline bool tt_service_profile_root_u8(HANDLE token, char *out, size_t n)
{
    if (!out || !n) return false;
    std::u16string root;
    if (!tt_service_profile_root_u16(token, &root)) return false;
    int cap = n > (size_t)INT_MAX ? INT_MAX : (int)n;
    int un = tt_utf16_to_utf8((const WCHAR *)root.data(), (int)root.size(), out, cap);
    if (un <= 0 || (size_t)un >= n) return false;
    out[un] = 0;
    return true;
}
