/*
 * utildll.dll: Windows Terminal Services & System Utility Helpers (35 exports).
 */
#include "titania.h"
#include "util/guest_copy.h"
#include <stdio.h>
#include <string.h>
#include <list>
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

using HKEY = HANDLE;
struct ELAPSEDTIME_ {
    USHORT days;
    USHORT hours;
    USHORT minutes;
    USHORT seconds;
};
static_assert(sizeof(ELAPSEDTIME_) == 8);

struct FILETIME_ {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
};

struct SYSTEMTIME_ {
    WORD wYear;
    WORD wMonth;
    WORD wDayOfWeek;
    WORD wDay;
    WORD wHour;
    WORD wMinute;
    WORD wSecond;
    WORD wMilliseconds;
};

pthread_mutex_t g_util_lock = PTHREAD_MUTEX_INITIALIZER;
std::list<std::string> g_sid_user_lru;
std::unordered_map<std::string, std::pair<std::u16string, std::list<std::string>::iterator>> g_sid_user_cache;
std::set<void *> g_anon_compare_lists;
uintptr_t g_anon_next_id = 0x55540001u;

static const WCHAR kUnknown[] = { 'U','n','k','n','o','w','n',0 };

static size_t copy_ascii_to_wbuf(const char *src, WCHAR *dst, size_t cchDst)
{
    if (!dst || cchDst == 0) return 0;
    size_t n = strlen(src);
    if (n >= cchDst) n = cchDst - 1;
    for (size_t i = 0; i < n; i++) dst[i] = (WCHAR)(unsigned char)src[i];
    dst[n] = 0;
    return n;
}

static bool sid_bytes(const void *pSid, std::string *out)
{
    if (!pSid || !tt_mem_readable(pSid, 8)) return false;
    const BYTE *b = (const BYTE *)pSid;
    if (b[0] != 1 /* SID_REVISION */ || b[1] > 15) return false;
    size_t len = 8u + (size_t)b[1] * 4u;
    if (!tt_mem_readable(pSid, len)) return false;
    out->assign((const char *)b, len);
    return true;
}

static bool lookup_user_from_sid_uncached(const void *pSid, std::u16string *outUser)
{
    typedef BOOL (WINAPI *las_t)(const WCHAR *, const void *, WCHAR *, DWORD *, WCHAR *, DWORD *, DWORD *);
    static void *s_;
    auto las = (las_t)tt_cached_builtin(&s_, "advapi32", "LookupAccountSidW");
    if (!las) return false;
    WCHAR name[256] = {}, domain[256] = {};
    DWORD nlen = 256, dlen = 256, use = 0;
    if (!las(nullptr, pSid, name, &nlen, domain, &dlen, &use)) return false;
    if (dlen > 0 && domain[0]) {
        outUser->assign((const char16_t *)domain, dlen);
        outUser->push_back(u'\\');
        outUser->append((const char16_t *)name, nlen);
    } else {
        outUser->assign((const char16_t *)name, nlen);
    }
    return true;
}

static DWORD util_reg_read_str(HKEY root, const WCHAR *subkey, const WCHAR *valName, WCHAR *buf, DWORD *cchBuf)
{
    if (!cchBuf || !tt_mem_writable(cchBuf, sizeof(DWORD))) return ERROR_INVALID_PARAMETER;
    size_t bytes = 0;
    if (*cchBuf) {
        if (!buf || __builtin_mul_overflow((size_t)*cchBuf, sizeof(WCHAR), &bytes) || bytes > 0xFFFFFFFFu ||
            !tt_mem_writable(buf, bytes))
            return ERROR_INVALID_PARAMETER;
    }
    typedef LONG (WINAPI *ro_t)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
    typedef LONG (WINAPI *rq_t)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rc_t)(HKEY);
    static void *s_o, *s_q, *s_c;
    auto ro = (ro_t)tt_cached_builtin(&s_o, "advapi32", "RegOpenKeyExW");
    auto rq = (rq_t)tt_cached_builtin(&s_q, "advapi32", "RegQueryValueExW");
    auto rc = (rc_t)tt_cached_builtin(&s_c, "advapi32", "RegCloseKey");
    if (!ro || !rq || !rc) return ERROR_FILE_NOT_FOUND;
    HKEY hk = nullptr;
    LONG err = ro(root, subkey, 0, 0x20019u /* KEY_READ */, &hk);
    if (err != 0) return (DWORD)err;
    DWORD type = 0, cb = (DWORD)bytes;
    err = rq(hk, valName, nullptr, &type, (BYTE *)buf, &cb);
    rc(hk);
    if ((err == 0 || err == ERROR_MORE_DATA) && (type == 1u || type == 2u)) {
        *cchBuf = cb / sizeof(WCHAR) + (cb % sizeof(WCHAR) != 0);
        return (DWORD)err;
    }
    return err ? (DWORD)err : ERROR_FILE_NOT_FOUND;
}

} /* anonymous namespace */

/* ================================================================== Time & Date Helpers */

static WINAPI ULONG tt_CalculateDiffTime(ULONG FirstTime, ULONG SecondTime)
{
    return (SecondTime >= FirstTime) ? (SecondTime - FirstTime) : 0u;
}

static WINAPI ULONG tt_CalculateElapsedTime(const FILETIME_ *pStartTime, const FILETIME_ *pEndTime,
                                            ELAPSEDTIME_ *pElapsedTime)
{
    if (!pStartTime || !pEndTime || !pElapsedTime ||
        !tt_mem_readable(pStartTime, sizeof(FILETIME_)) ||
        !tt_mem_readable(pEndTime, sizeof(FILETIME_)) ||
        !tt_mem_writable(pElapsedTime, sizeof(ELAPSEDTIME_))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    uint64_t t1 = ((uint64_t)pStartTime->dwHighDateTime << 32) | pStartTime->dwLowDateTime;
    uint64_t t2 = ((uint64_t)pEndTime->dwHighDateTime << 32) | pEndTime->dwLowDateTime;
    uint64_t secs = (t2 > t1) ? ((t2 - t1) / 10000000ULL) : 0ULL;
    uint64_t rem = secs;
    uint64_t days = rem / 86400ULL;
    rem %= 86400ULL;
    pElapsedTime->days = (days > 0xFFFFULL) ? 0xFFFFu : (USHORT)days;
    pElapsedTime->hours = (USHORT)(rem / 3600ULL);
    rem %= 3600ULL;
    pElapsedTime->minutes = (USHORT)(rem / 60ULL);
    pElapsedTime->seconds = (USHORT)(rem % 60ULL);
    return (secs > 0xFFFFFFFFULL) ? 0xFFFFFFFFu : (ULONG)secs;
}

static WINAPI INT tt_CompareElapsedTime(const ELAPSEDTIME_ *pTime1, const ELAPSEDTIME_ *pTime2, BOOL bCompareSeconds)
{
    ELAPSEDTIME_ t1{}, t2{};
    if (!pTime1 || !pTime2 ||
        !tt_peek_copy(&t1, pTime1, sizeof(t1)) ||
        !tt_peek_copy(&t2, pTime2, sizeof(t2))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    /* Win11 26100 (p8r7/util_time): 3rd arg is bCompareSeconds and return value is signed field diff t1 - t2. */
    if (t1.days != t2.days) return (INT)t1.days - (INT)t2.days;
    if (t1.hours != t2.hours) return (INT)t1.hours - (INT)t2.hours;
    if (t1.minutes != t2.minutes) return (INT)t1.minutes - (INT)t2.minutes;
    if (bCompareSeconds) return (INT)t1.seconds - (INT)t2.seconds;
    return 0;
}

static WINAPI USHORT tt_ElapsedTimeString(const ELAPSEDTIME_ *pElapsedTime, BOOL bIncludeSeconds,
                                          WCHAR *pBuffer, USHORT cchBuffer)
{
    if (!pElapsedTime || !pBuffer || cchBuffer == 0 ||
        !tt_mem_readable(pElapsedTime, sizeof(ELAPSEDTIME_)) ||
        !tt_mem_writable(pBuffer, (size_t)cchBuffer * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    char tmp[64];
    if (pElapsedTime->days > 0) {
        if (bIncludeSeconds)
            snprintf(tmp, sizeof(tmp), "%u+%02u:%02u:%02u",
                     pElapsedTime->days, pElapsedTime->hours, pElapsedTime->minutes, pElapsedTime->seconds);
        else
            snprintf(tmp, sizeof(tmp), "%u+%02u:%02u",
                     pElapsedTime->days, pElapsedTime->hours, pElapsedTime->minutes);
    } else if (bIncludeSeconds) {
        snprintf(tmp, sizeof(tmp), "%u:%02u:%02u",
                 pElapsedTime->hours, pElapsedTime->minutes, pElapsedTime->seconds);
    } else {
        snprintf(tmp, sizeof(tmp), "%u:%02u",
                 pElapsedTime->hours, pElapsedTime->minutes);
    }
    copy_ascii_to_wbuf(tmp, pBuffer, cchBuffer);
    return 0; /* Win11 26100 returns 0 (ERROR_SUCCESS), not string length */
}

static WINAPI USHORT tt_DateTimeString(const FILETIME_ *pTime, WCHAR *pBuffer, USHORT cchBuffer)
{
    if (!pTime || !pBuffer || cchBuffer == 0 ||
        !tt_mem_readable(pTime, sizeof(FILETIME_)) ||
        !tt_mem_writable(pBuffer, (size_t)cchBuffer * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    typedef BOOL (WINAPI *ft2loc_t)(const FILETIME_ *, FILETIME_ *);
    typedef BOOL (WINAPI *ft2st_t)(const FILETIME_ *, SYSTEMTIME_ *);
    static void *s_l, *s_s;
    auto ft2loc = (ft2loc_t)tt_cached_builtin(&s_l, "kernel32", "FileTimeToLocalFileTime");
    auto ft2st = (ft2st_t)tt_cached_builtin(&s_s, "kernel32", "FileTimeToSystemTime");
    FILETIME_ lft = *pTime;
    if (ft2loc) ft2loc(pTime, &lft);
    SYSTEMTIME_ st = {};
    if (!ft2st || !ft2st(&lft, &st)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    char tmp[64];
    snprintf(tmp, sizeof(tmp), "%04u-%02u-%02u %02u:%02u:%02u",
             st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    return (USHORT)copy_ascii_to_wbuf(tmp, pBuffer, cchBuffer);
}

static WINAPI USHORT tt_CurrentDateTimeString(WCHAR *pBuffer, USHORT cchBuffer)
{
    if (!pBuffer || cchBuffer == 0 || !tt_mem_writable(pBuffer, (size_t)cchBuffer * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    typedef void (WINAPI *gst_t)(FILETIME_ *);
    static void *s_;
    auto gst = (gst_t)tt_cached_builtin(&s_, "kernel32", "GetSystemTimeAsFileTime");
    FILETIME_ ft = {};
    if (gst) gst(&ft);
    return tt_DateTimeString(&ft, pBuffer, cchBuffer);
}

/* ================================================================== String Lookup & Messages */

static WINAPI const WCHAR *tt_GetUnknownString(void)
{
    return kUnknown;
}

static WINAPI const WCHAR *tt_StrConnectState(ULONG ConnectState, BOOL bShort)
{
    static const WCHAR s_active[] = { 'A','c','t','i','v','e',0 };
    static const WCHAR s_conn[]   = { 'C','o','n','n','e','c','t','e','d',0 };
    static const WCHAR s_conns[]  = { 'C','o','n','n',0 };
    static const WCHAR s_connq[]  = { 'C','o','n','n','e','c','t','Q','u','e','r','y',0 };
    static const WCHAR s_connqs[] = { 'C','o','n','n','Q',0 };
    static const WCHAR s_shadow[] = { 'S','h','a','d','o','w',0 };
    static const WCHAR s_disc[]   = { 'D','i','s','c','o','n','n','e','c','t','e','d',0 };
    static const WCHAR s_discs[]  = { 'D','i','s','c',0 };
    static const WCHAR s_idle[]   = { 'I','d','l','e',0 };
    static const WCHAR s_listen[] = { 'L','i','s','t','e','n',0 };
    static const WCHAR s_reset[]  = { 'R','e','s','e','t',0 };
    static const WCHAR s_down[]   = { 'D','o','w','n',0 };
    static const WCHAR s_init[]   = { 'I','n','i','t',0 };
    switch (ConnectState) {
    case 0: return s_active;
    case 1: return bShort ? s_conns : s_conn;
    case 2: return bShort ? s_connqs : s_connq;
    case 3: return s_shadow;
    case 4: return bShort ? s_discs : s_disc;
    case 5: return s_idle;
    case 6: return s_listen;
    case 7: return s_reset;
    case 8: return s_down;
    case 9: return s_init;
    default: return kUnknown;
    }
}

static WINAPI const WCHAR *tt_StrAsyncConnectState(ULONG State, BOOL bShort)
{
    static const WCHAR s_idle[]    = { 'I','d','l','e',0 };
    static const WCHAR s_conn[]    = { 'C','o','n','n','e','c','t','e','d',0 };
    static const WCHAR s_conns[]   = { 'C','o','n','n',0 };
    static const WCHAR s_dial[]    = { 'D','i','a','l','i','n','g',0 };
    static const WCHAR s_dials[]   = { 'D','i','a','l',0 };
    static const WCHAR s_listen[]  = { 'L','i','s','t','e','n',0 };
    static const WCHAR s_reset[]   = { 'R','e','s','e','t',0 };
    static const WCHAR s_down[]    = { 'D','o','w','n',0 };
    switch (State) {
    case 0: return s_idle;
    case 1: return bShort ? s_conns : s_conn;
    case 2: return bShort ? s_dials : s_dial;
    case 3: return s_listen;
    case 4: return s_reset;
    case 5: return s_down;
    default: return kUnknown;
    }
}

static WINAPI const WCHAR *tt_StrProcessState(ULONG State)
{
    static const WCHAR s_init[]  = { 'I','n','i','t','i','a','l','i','z','e','d',0 };
    static const WCHAR s_ready[] = { 'R','e','a','d','y',0 };
    static const WCHAR s_run[]   = { 'R','u','n','n','i','n','g',0 };
    static const WCHAR s_stby[]  = { 'S','t','a','n','d','b','y',0 };
    static const WCHAR s_term[]  = { 'T','e','r','m','i','n','a','t','e','d',0 };
    static const WCHAR s_wait[]  = { 'W','a','i','t',0 };
    static const WCHAR s_tran[]  = { 'T','r','a','n','s','i','t','i','o','n',0 };
    switch (State) {
    case 0: return s_init;
    case 1: return s_ready;
    case 2: return s_run;
    case 3: return s_stby;
    case 4: return s_term;
    case 5: return s_wait;
    case 6: return s_tran;
    default: return kUnknown;
    }
}

static WINAPI const WCHAR *tt_StrSdClass(ULONG SdClass)
{
    static const WCHAR s_async[]   = { 'A','s','y','n','c',0 };
    static const WCHAR s_network[] = { 'N','e','t','w','o','r','k',0 };
    static const WCHAR s_console[] = { 'C','o','n','s','o','l','e',0 };
    switch (SdClass) {
    case 0: return s_async;
    case 1: return s_network;
    case 2: return s_console;
    default: return kUnknown;
    }
}

static WINAPI const WCHAR *tt_StrSystemWaitReason(ULONG Reason)
{
    static const WCHAR s_exec[]    = { 'E','x','e','c','u','t','i','v','e',0 };
    static const WCHAR s_fpage[]   = { 'F','r','e','e','P','a','g','e',0 };
    static const WCHAR s_pagein[]  = { 'P','a','g','e','I','n',0 };
    static const WCHAR s_pool[]    = { 'P','o','o','l','A','l','l','o','c','a','t','i','o','n',0 };
    static const WCHAR s_delay[]   = { 'D','e','l','a','y','E','x','e','c','u','t','i','o','n',0 };
    static const WCHAR s_susp[]    = { 'S','u','s','p','e','n','d','e','d',0 };
    static const WCHAR s_user[]    = { 'U','s','e','r','R','e','q','u','e','s','t',0 };
    static const WCHAR s_lpc[]     = { 'L','p','c','R','e','q','u','e','s','t',0 };
    static const WCHAR s_lpcrep[]  = { 'L','p','c','R','e','p','l','y',0 };
    static const WCHAR s_vm[]      = { 'V','i','r','t','u','a','l','M','e','m','o','r','y',0 };
    static const WCHAR s_pageout[] = { 'P','a','g','e','O','u','t',0 };
    switch (Reason) {
    case 0: return s_exec;
    case 1: return s_fpage;
    case 2: return s_pagein;
    case 3: return s_pool;
    case 4: return s_delay;
    case 5: return s_susp;
    case 6: return s_user;
    case 16: return s_lpc;
    case 17: return s_lpcrep;
    case 18: return s_vm;
    case 19: return s_pageout;
    default: return kUnknown;
    }
}

static WINAPI BOOL tt_GetSystemMessageW(DWORD dwMessageId, WCHAR *pBuffer, DWORD cchBuffer)
{
    size_t bytes = 0;
    if (!pBuffer || cchBuffer == 0 || __builtin_mul_overflow((size_t)cchBuffer, sizeof(WCHAR), &bytes) ||
        !tt_mem_writable(pBuffer, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    pBuffer[0] = 0;
    typedef DWORD (WINAPI *fmw_t)(DWORD, const void *, DWORD, DWORD, WCHAR *, DWORD, void *);
    static void *s_;
    auto fmw = (fmw_t)tt_cached_builtin(&s_, "kernel32", "FormatMessageW");
    if (!fmw) return FALSE;
    DWORD n = fmw(0x00001200u /* FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS */,
                  nullptr, dwMessageId, 0, pBuffer, cchBuffer, nullptr);
    return n > 0 ? TRUE : FALSE;
}

static WINAPI BOOL tt_GetSystemMessageA(DWORD dwMessageId, char *pBuffer, DWORD cchBuffer)
{
    if (!pBuffer || cchBuffer == 0 || !tt_mem_writable(pBuffer, cchBuffer)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    pBuffer[0] = 0;
    typedef DWORD (WINAPI *fma_t)(DWORD, const void *, DWORD, DWORD, char *, DWORD, void *);
    static void *s_;
    auto fma = (fma_t)tt_cached_builtin(&s_, "kernel32", "FormatMessageA");
    if (!fma) return FALSE;
    DWORD n = fma(0x00001200u, nullptr, dwMessageId, 0, pBuffer, cchBuffer, nullptr);
    return n > 0 ? TRUE : FALSE;
}

static WINAPI void tt_StandardErrorMessage(const WCHAR *pPrefix, DWORD dwError)
{
    if (pPrefix) {
        size_t len = 0;
        if (!tt_safe_wcsnlen(pPrefix, 4096, &len)) return;
    }
    WCHAR msg[256] = {};
    tt_GetSystemMessageW(dwError, msg, 256);
}

/* ================================================================== User, SID, Admin, Domain & WinStation */

static WINAPI BOOL tt_GetUserFromSid(const void *pSid, WCHAR *pUserName, ULONG *pcchUserName)
{
    if (!pcchUserName || !tt_mem_writable(pcchUserName, sizeof(ULONG))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string key;
    if (!sid_bytes(pSid, &key)) {
        tt_set_last_error(ERROR_INVALID_SID);
        return FALSE;
    }
    std::u16string user;
    if (!lookup_user_from_sid_uncached(pSid, &user)) {
        tt_set_last_error(1332u /* ERROR_NONE_MAPPED */);
        return FALSE;
    }
    ULONG need = (ULONG)(user.size() + 1);
    if (!pUserName || *pcchUserName < need) {
        *pcchUserName = need;
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(pUserName, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!user.empty()) memcpy(pUserName, user.data(), user.size() * sizeof(WCHAR));
    pUserName[user.size()] = 0;
    *pcchUserName = (ULONG)user.size();
    return TRUE;
}

static WINAPI void tt_CachedGetUserFromSid(const void *pSid, WCHAR *pUserName, ULONG *pcchUserName)
{
    if (!pcchUserName || !tt_mem_writable(pcchUserName, sizeof(ULONG))) return;
    std::string key;
    std::u16string user;
    if (!sid_bytes(pSid, &key)) {
        /* Win11 26100 writes L"(unknown)" (*pcchUserName = 9) for NULL/invalid SIDs */
        user = u"(unknown)";
    } else {
        bool found = false;
        {
            tt::ScopedLock lk(g_util_lock);
            auto it = g_sid_user_cache.find(key);
            if (it != g_sid_user_cache.end()) {
                user = it->second.first;
                g_sid_user_lru.splice(g_sid_user_lru.end(), g_sid_user_lru, it->second.second);
                found = true;
            }
        }
        if (!found) {
            if (lookup_user_from_sid_uncached(pSid, &user)) {
                tt::ScopedLock lk(g_util_lock);
                auto it = g_sid_user_cache.find(key);
                if (it != g_sid_user_cache.end()) {
                    it->second.first = user;
                    g_sid_user_lru.splice(g_sid_user_lru.end(), g_sid_user_lru, it->second.second);
                } else {
                    if (g_sid_user_cache.size() >= 512 && !g_sid_user_lru.empty()) {
                        g_sid_user_cache.erase(g_sid_user_lru.front());
                        g_sid_user_lru.pop_front();
                    }
                    g_sid_user_lru.push_back(key);
                    g_sid_user_cache.emplace(key, std::make_pair(user, std::prev(g_sid_user_lru.end())));
                }
            } else {
                user = u"(unknown)";
            }
        }
    }
    ULONG need = (ULONG)(user.size() + 1);
    if (!pUserName || *pcchUserName < need) {
        *pcchUserName = need;
        return;
    }
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(pUserName, bytes))
        return;
    memcpy(pUserName, user.data(), user.size() * sizeof(WCHAR));
    pUserName[user.size()] = 0;
    *pcchUserName = (ULONG)user.size();
}

static WINAPI BOOL tt_TestUserForAdmin(void)
{
    typedef HANDLE (WINAPI *gcp_t)(void);
    typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, HANDLE *);
    typedef BOOL (WINAPI *gti_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *s_p, *s_o, *s_g, *s_c;
    auto gcp = (gcp_t)tt_cached_builtin(&s_p, "kernel32", "GetCurrentProcess");
    auto opt = (opt_t)tt_cached_builtin(&s_o, "advapi32", "OpenProcessToken");
    auto gti = (gti_t)tt_cached_builtin(&s_g, "advapi32", "GetTokenInformation");
    auto ch = (ch_t)tt_cached_builtin(&s_c, "kernel32", "CloseHandle");
    if (!gcp || !opt || !gti || !ch) return FALSE;
    HANDLE tok = nullptr;
    if (!opt(gcp(), 0x0008u /* TOKEN_QUERY */, &tok)) return FALSE;
    DWORD elev = 0, ret = 0;
    BOOL ok = gti(tok, 20u /* TokenElevation */, &elev, sizeof(elev), &ret);
    ch(tok);
    return (ok && elev != 0) ? TRUE : FALSE;
}

static WINAPI BOOL tt_IsPartOfDomain(void)
{
    typedef DWORD (WINAPI *ngj_t)(const WCHAR *, WCHAR **, DWORD *);
    typedef DWORD (WINAPI *nbf_t)(void *);
    static void *s_j, *s_f;
    auto ngj = (ngj_t)tt_cached_builtin(&s_j, "netapi32", "NetGetJoinInformation");
    auto nbf = (nbf_t)tt_cached_builtin(&s_f, "netapi32", "NetApiBufferFree");
    if (!ngj || !nbf) return FALSE;
    WCHAR *name = nullptr;
    DWORD status = 0;
    if (ngj(nullptr, &name, &status) != 0) return FALSE;
    if (name) nbf(name);
    return (status == 3u /* NetSetupDomainName */) ? TRUE : FALSE;
}

static WINAPI DWORD tt_CtxGetAnyDCName(const WCHAR *pServerName, const WCHAR *pDomainName, WCHAR **ppDCName)
{
    size_t len = 0;
    if ((pServerName && !tt_safe_wcsnlen(pServerName, 256, &len)) ||
        (pDomainName && !tt_safe_wcsnlen(pDomainName, 256, &len)) ||
        !ppDCName || !tt_mem_writable(ppDCName, sizeof(*ppDCName)))
        return ERROR_INVALID_PARAMETER;
    *ppDCName = nullptr;
    return 1355u /* ERROR_NO_SUCH_DOMAIN */;
}

static WINAPI BOOL tt_QueryCurrentWinStation(WCHAR *pWinStationName, WCHAR *pUserName, ULONG *pSessionId, ULONG *pFlags)
{
    if ((pWinStationName && !tt_mem_writable(pWinStationName, 33 * sizeof(WCHAR))) ||
        (pUserName && !tt_mem_writable(pUserName, 21 * sizeof(WCHAR))) ||
        (pSessionId && !tt_mem_writable(pSessionId, sizeof(ULONG))) ||
        (pFlags && !tt_mem_writable(pFlags, sizeof(ULONG)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pWinStationName) {
        static const char16_t con[] = u"Console";
        memcpy(pWinStationName, con, sizeof(con));
    }
    if (pUserName) {
        typedef BOOL (WINAPI *gun_t)(WCHAR *, DWORD *);
        static void *s_;
        auto gun = (gun_t)tt_cached_builtin(&s_, "advapi32", "GetUserNameW");
        WCHAR tmp[256] = {};
        DWORD ulen = 256;
        if (gun && gun(tmp, &ulen) && ulen > 0) {
            size_t c = (ulen - 1 < 20) ? (ulen - 1) : 20;
            memcpy(pUserName, tmp, c * sizeof(WCHAR));
            pUserName[c] = 0;
        } else {
            pUserName[0] = 0;
        }
    }
    if (pSessionId) *pSessionId = 1u;
    if (pFlags) *pFlags = 0u;
    return TRUE;
}

static WINAPI BOOL tt_InitializeAnonymousUserCompareList(void **ppList)
{
    if (!ppList || !tt_mem_writable(ppList, sizeof(*ppList))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    void *tok = nullptr;
    {
        tt::ScopedLock lk(g_util_lock);
        tok = (void *)(g_anon_next_id++);
        g_anon_compare_lists.insert(tok);
    }
    *ppList = tok;
    return TRUE;
}

static WINAPI BOOL tt_HaveAnonymousUsersChanged(void *pList)
{
    if (!pList) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock lk(g_util_lock);
    if (!g_anon_compare_lists.count(pList)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    tt_set_last_error(ERROR_SUCCESS);
    return FALSE;
}

static WINAPI BOOL tt_EnumerateMultiUserServers(const WCHAR *pDomainName, void **ppServerList, DWORD *pCount)
{
    if (pDomainName) {
        size_t len = 0;
        if (!tt_safe_wcsnlen(pDomainName, 256, &len)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    if (!ppServerList || !pCount ||
        !tt_mem_writable(ppServerList, sizeof(*ppServerList)) ||
        !tt_mem_writable(pCount, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *ppServerList = nullptr;
    *pCount = 0;
    tt_set_last_error(ERROR_SUCCESS);
    return TRUE;
}

/* ================================================================== Async, Modem & Network Device Helpers */

static WINAPI BOOL tt_FormDecoratedAsyncDeviceName(WCHAR *pDecoratedName, const WCHAR *pDeviceName, const WCHAR *pPortName)
{
    size_t dlen = 0, plen = 0;
    if (!pDecoratedName || !pDeviceName || !pPortName ||
        !tt_safe_wcsnlen(pDeviceName, 128, &dlen) || !tt_safe_wcsnlen(pPortName, 64, &plen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t total = dlen + plen + 4; /* " (" + ")" + NUL */
    if (!tt_mem_writable(pDecoratedName, total * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t pos = 0;
    if (dlen) { memcpy(pDecoratedName + pos, pDeviceName, dlen * sizeof(WCHAR)); pos += dlen; }
    pDecoratedName[pos++] = ' ';
    pDecoratedName[pos++] = '(';
    if (plen) { memcpy(pDecoratedName + pos, pPortName, plen * sizeof(WCHAR)); pos += plen; }
    pDecoratedName[pos++] = ')';
    pDecoratedName[pos] = 0;
    return TRUE;
}

static WINAPI BOOL tt_ParseDecoratedAsyncDeviceName(const WCHAR *pDecoratedName, WCHAR *pDeviceName, WCHAR *pPortName)
{
    size_t len = 0;
    if (!pDecoratedName || !tt_safe_wcsnlen(pDecoratedName, 256, &len) || len == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Look for trailing " (<port>)" */
    const WCHAR *openp = nullptr;
    for (size_t i = len; i > 0; i--) {
        if (pDecoratedName[i - 1] == '(') { openp = pDecoratedName + (i - 1); break; }
    }
    if (!openp || pDecoratedName[len - 1] != ')') {
        tt_set_last_error(ERROR_INVALID_DATA);
        return FALSE;
    }
    size_t dlen = (size_t)(openp - pDecoratedName);
    while (dlen > 0 && pDecoratedName[dlen - 1] == ' ') dlen--;
    const WCHAR *pstart = openp + 1;
    size_t plen = (size_t)((pDecoratedName + len - 1) - pstart);
    if (pDeviceName) {
        if (!tt_mem_writable(pDeviceName, (dlen + 1) * sizeof(WCHAR))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (dlen) memcpy(pDeviceName, pDecoratedName, dlen * sizeof(WCHAR));
        pDeviceName[dlen] = 0;
    }
    if (pPortName) {
        if (!tt_mem_writable(pPortName, (plen + 1) * sizeof(WCHAR))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (plen) memcpy(pPortName, pstart, plen * sizeof(WCHAR));
        pPortName[plen] = 0;
    }
    return TRUE;
}

static WINAPI BOOL tt_GetAssociatedPortName(const WCHAR *pDeviceName, WCHAR *pPortName, ULONG cchPortName)
{
    size_t len = 0, bytes = 0;
    if (!pDeviceName || !tt_safe_wcsnlen(pDeviceName, 256, &len) || !pPortName || cchPortName == 0 ||
        __builtin_mul_overflow((size_t)cchPortName, sizeof(WCHAR), &bytes) || !tt_mem_writable(pPortName, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WCHAR port[257] = {};
    if (tt_ParseDecoratedAsyncDeviceName(pDeviceName, nullptr, port)) {
        size_t plen = tt_wcslen(port);
        if (plen + 1 > cchPortName) {
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
            return FALSE;
        }
        memcpy(pPortName, port, (plen + 1) * sizeof(WCHAR));
        return TRUE;
    }
    pPortName[0] = 0;
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return FALSE;
}

static WINAPI DWORD tt_AsyncDeviceEnumerate(void **ppEntries, DWORD *pCount)
{
    if (!ppEntries || !pCount ||
        !tt_mem_writable(ppEntries, sizeof(*ppEntries)) ||
        !tt_mem_writable(pCount, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    *ppEntries = nullptr;
    *pCount = 0;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_NetBIOSDeviceEnumerate(void **ppEntries, DWORD *pCount)
{
    if (!ppEntries || !pCount ||
        !tt_mem_writable(ppEntries, sizeof(*ppEntries)) ||
        !tt_mem_writable(pCount, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    *ppEntries = nullptr;
    *pCount = 0;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_NetworkDeviceEnumerate(void **ppEntries, DWORD *pCount)
{
    if (!ppEntries || !pCount ||
        !tt_mem_writable(ppEntries, sizeof(*ppEntries)) ||
        !tt_mem_writable(pCount, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    *ppEntries = nullptr;
    *pCount = 0;
    return ERROR_SUCCESS;
}

static WINAPI BOOL tt_ConfigureModem(const WCHAR *pModemName, HWND hWnd)
{
    (void)hWnd;
    size_t len = 0;
    if (!pModemName || !tt_safe_wcsnlen(pModemName, 256, &len) || len == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_InstallModem(HWND hWnd)
{
    if (hWnd) {
        typedef BOOL (WINAPI *iw_t)(HWND);
        static void *s_;
        auto iw = (iw_t)tt_cached_builtin(&s_, "user32", "IsWindow");
        if (iw && !iw(hWnd)) {
            tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
            return FALSE;
        }
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI BOOL tt_SetupAsyncCdConfig(const WCHAR *pDeviceName, void *pCdConfig)
{
    size_t len = 0;
    if (!pDeviceName || !tt_safe_wcsnlen(pDeviceName, 256, &len) || len == 0 ||
        !pCdConfig || !tt_mem_writable(pCdConfig, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

static WINAPI DWORD tt_RegGetNetworkDeviceName(const WCHAR *pDeviceKey, WCHAR *pBuffer, DWORD *pcchBuffer)
{
    size_t len = 0;
    if (!pDeviceKey || !tt_safe_wcsnlen(pDeviceKey, 256, &len) || len == 0)
        return ERROR_INVALID_PARAMETER;
    static const WCHAR val[] = { 'D','e','v','i','c','e','N','a','m','e',0 };
    return util_reg_read_str((HKEY)(ULONG_PTR)0x80000002u /* HKEY_LOCAL_MACHINE */, pDeviceKey, val, pBuffer, pcchBuffer);
}

static WINAPI DWORD tt_RegGetNetworkServiceName(const WCHAR *pServiceKey, WCHAR *pBuffer, DWORD *pcchBuffer)
{
    size_t len = 0;
    if (!pServiceKey || !tt_safe_wcsnlen(pServiceKey, 256, &len) || len == 0)
        return ERROR_INVALID_PARAMETER;
    static const WCHAR val[] = { 'S','e','r','v','i','c','e','N','a','m','e',0 };
    return util_reg_read_str((HKEY)(ULONG_PTR)0x80000002u /* HKEY_LOCAL_MACHINE */, pServiceKey, val, pBuffer, pcchBuffer);
}

static WINAPI DWORD tt_WinEnumerateDevices(const WCHAR *pDeviceClass, void **ppEntries, DWORD *pCount)
{
    if (pDeviceClass) {
        size_t len = 0;
        if (!tt_safe_wcsnlen(pDeviceClass, 256, &len)) return ERROR_INVALID_PARAMETER;
    }
    if (!ppEntries || !pCount ||
        !tt_mem_writable(ppEntries, sizeof(*ppEntries)) ||
        !tt_mem_writable(pCount, sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    *ppEntries = nullptr;
    *pCount = 0;
    return ERROR_SUCCESS;
}

TT_EXPORTS("utildll", utildll,
    TT_X(AsyncDeviceEnumerate), TT_X(CachedGetUserFromSid), TT_X(CalculateDiffTime),
    TT_X(CalculateElapsedTime), TT_X(CompareElapsedTime), TT_X(ConfigureModem),
    TT_X(CtxGetAnyDCName), TT_X(CurrentDateTimeString), TT_X(DateTimeString),
    TT_X(ElapsedTimeString), TT_X(EnumerateMultiUserServers), TT_X(FormDecoratedAsyncDeviceName),
    TT_X(GetAssociatedPortName), TT_X(GetSystemMessageA), TT_X(GetSystemMessageW),
    TT_X(GetUnknownString), TT_X(GetUserFromSid), TT_X(HaveAnonymousUsersChanged),
    TT_X(InitializeAnonymousUserCompareList), TT_X(InstallModem), TT_X(IsPartOfDomain),
    TT_X(NetBIOSDeviceEnumerate), TT_X(NetworkDeviceEnumerate), TT_X(ParseDecoratedAsyncDeviceName),
    TT_X(QueryCurrentWinStation), TT_X(RegGetNetworkDeviceName), TT_X(RegGetNetworkServiceName),
    TT_X(SetupAsyncCdConfig), TT_X(StandardErrorMessage), TT_X(StrAsyncConnectState),
    TT_X(StrConnectState), TT_X(StrProcessState), TT_X(StrSdClass),
    TT_X(StrSystemWaitReason), TT_X(TestUserForAdmin), TT_X(WinEnumerateDevices))
