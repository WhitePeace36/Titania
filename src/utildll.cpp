/*
 * utildll.dll: Windows Terminal Services & System Utility Helpers (35 exports).
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/try_alloc.h"
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <list>
#include <map>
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

struct ASYNC_DEVICE_NAME_ {
    WCHAR DeviceName[129]; /* +0x000 (DEVICENAME_LENGTH + 1) */
    WCHAR ModemName[129];  /* +0x102 */
};
static_assert(offsetof(ASYNC_DEVICE_NAME_, ModemName) == 0x102);

pthread_mutex_t g_util_lock = PTHREAD_MUTEX_INITIALIZER;
std::list<std::string> g_sid_user_lru;
std::unordered_map<std::string, std::pair<std::u16string, std::list<std::string>::iterator>> g_sid_user_cache;
constexpr uintptr_t kAnonListBase = 0x55540001u;
uintptr_t g_anon_next_id = kAnonListBase;

enum UtilStrId : uint8_t {
    USTR_UNKNOWN = 0,
    USTR_ACTIVE, USTR_CONNECTED, USTR_CONN, USTR_CONNECTQUERY, USTR_CONNQ, USTR_SHADOW,
    USTR_DISCONNECTED, USTR_DISC, USTR_IDLE, USTR_LISTEN, USTR_RESET, USTR_DOWN, USTR_INIT,
    USTR_DIALING, USTR_DIAL,
    USTR_INITIALIZED, USTR_READY, USTR_RUNNING, USTR_STANDBY, USTR_TERMINATED, USTR_WAIT, USTR_TRANSITION,
    USTR_ASYNC, USTR_NETWORK, USTR_CONSOLE,
    USTR_EXECUTIVE, USTR_FREEPAGE, USTR_PAGEIN, USTR_POOLALLOCATION, USTR_DELAYEXECUTION,
    USTR_SUSPENDED, USTR_USERREQUEST, USTR_LPCREQUEST, USTR_LPCREPLY, USTR_VIRTUALMEMORY, USTR_PAGEOUT,
    USTR_COUNT
};
static const char *const k_util_strs[USTR_COUNT] = {
    "Unknown",
    "Active", "Connected", "Conn", "ConnectQuery", "ConnQ", "Shadow",
    "Disconnected", "Disc", "Idle", "Listen", "Reset", "Down", "Init",
    "Dialing", "Dial",
    "Initialized", "Ready", "Running", "Standby", "Terminated", "Wait", "Transition",
    "Async", "Network", "Console",
    "Executive", "FreePage", "PageIn", "PoolAllocation", "DelayExecution",
    "Suspended", "UserRequest", "LpcRequest", "LpcReply", "VirtualMemory", "PageOut",
};
struct UtilStrSlab {
    uint16_t off[USTR_COUNT];
    WCHAR chars[1];
};
static UtilStrSlab *g_util_str_slab = nullptr;

static const WCHAR *util_guest_wstr(UtilStrId id)
{
    UtilStrSlab *slab = __atomic_load_n(&g_util_str_slab, __ATOMIC_ACQUIRE);
    if (!slab) {
        size_t total_w = 0;
        for (size_t i = 0; i < USTR_COUNT; i++) total_w += strlen(k_util_strs[i]) + 1u;
        size_t bytes = offsetof(UtilStrSlab, chars) + total_w * sizeof(WCHAR);
        auto *p = static_cast<UtilStrSlab *>(tt_heap_alloc(bytes, false));
        if (!p) return nullptr;
        size_t cur = 0;
        for (size_t i = 0; i < USTR_COUNT; i++) {
            p->off[i] = (uint16_t)cur;
            const char *s = k_util_strs[i];
            while (*s) p->chars[cur++] = (WCHAR)(unsigned char)*s++;
            p->chars[cur++] = 0;
        }
        UtilStrSlab *exp = nullptr;
        if (!__atomic_compare_exchange_n(&g_util_str_slab, &exp, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            tt_heap_free(p);
            slab = exp;
        } else {
            slab = p;
        }
    }
    return slab->chars + slab->off[id < USTR_COUNT ? id : USTR_UNKNOWN];
}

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

static WINAPI ULONG64 tt_CalculateDiffTime(ULONG64 FirstTime, ULONG64 SecondTime)
{
    /* Win11 26100 utildll!CalculateDiffTime (@16): unsigned 100ns diff divided by 10^7 seconds. */
    return (SecondTime - FirstTime) / 10000000ULL;
}

static WINAPI void tt_CalculateElapsedTime(const FILETIME_ *pStartTime, ELAPSEDTIME_ *pElapsedTime)
{
    /* Win11 26100 utildll!CalculateElapsedTime (@8): 2-arg void; zeroes *pElapsedTime and
     * computes elapsed time from *pStartTime (converted to local FILETIME) to current local time. */
    if (!pElapsedTime) return;
    ELAPSEDTIME_ out{};
    if (!tt_poke_copy(pElapsedTime, &out, sizeof(out))) return;
    FILETIME_ startFt{};
    if (!pStartTime || !tt_peek_copy(&startFt, pStartTime, sizeof(startFt))) return;
    if (startFt.dwLowDateTime == 0 && startFt.dwHighDateTime == 0) return;

    typedef void (WINAPI *glt_t)(SYSTEMTIME_ *);
    typedef BOOL (WINAPI *ft2loc_t)(const FILETIME_ *, FILETIME_ *);
    typedef BOOL (WINAPI *st2ft_t)(const SYSTEMTIME_ *, FILETIME_ *);
    static void *s_glt, *s_ft2loc, *s_st2ft;
    auto glt = (glt_t)tt_cached_builtin(&s_glt, "kernel32", "GetLocalTime");
    auto ft2loc = (ft2loc_t)tt_cached_builtin(&s_ft2loc, "kernel32", "FileTimeToLocalFileTime");
    auto st2ft = (st2ft_t)tt_cached_builtin(&s_st2ft, "kernel32", "SystemTimeToFileTime");
    if (!glt || !ft2loc || !st2ft) return;

    SYSTEMTIME_ st{};
    glt(&st);
    FILETIME_ localStart{}, localNow{};
    if (!ft2loc(&startFt, &localStart) || !st2ft(&st, &localNow)) return;

    ULONG64 tStart = ((ULONG64)localStart.dwHighDateTime << 32) | localStart.dwLowDateTime;
    ULONG64 tNow = ((ULONG64)localNow.dwHighDateTime << 32) | localNow.dwLowDateTime;
    uint32_t secs = (uint32_t)tt_CalculateDiffTime(tStart, tNow);
    out.days = (USHORT)(secs / 86400u);
    secs %= 86400u;
    out.hours = (USHORT)(secs / 3600u);
    secs %= 3600u;
    out.minutes = (USHORT)(secs / 60u);
    out.seconds = (USHORT)(secs % 60u);
    tt_poke_copy(pElapsedTime, &out, sizeof(out));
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
    return util_guest_wstr(USTR_UNKNOWN);
}

static WINAPI const WCHAR *tt_StrConnectState(ULONG ConnectState, BOOL bShort)
{
    UtilStrId id = USTR_UNKNOWN;
    switch (ConnectState) {
    case 0: id = USTR_ACTIVE; break;
    case 1: id = bShort ? USTR_CONN : USTR_CONNECTED; break;
    case 2: id = bShort ? USTR_CONNQ : USTR_CONNECTQUERY; break;
    case 3: id = USTR_SHADOW; break;
    case 4: id = bShort ? USTR_DISC : USTR_DISCONNECTED; break;
    case 5: id = USTR_IDLE; break;
    case 6: id = USTR_LISTEN; break;
    case 7: id = USTR_RESET; break;
    case 8: id = USTR_DOWN; break;
    case 9: id = USTR_INIT; break;
    default: id = USTR_UNKNOWN; break;
    }
    return util_guest_wstr(id);
}

static WINAPI const WCHAR *tt_StrAsyncConnectState(ULONG State, BOOL bShort)
{
    UtilStrId id = USTR_UNKNOWN;
    switch (State) {
    case 0: id = USTR_IDLE; break;
    case 1: id = bShort ? USTR_CONN : USTR_CONNECTED; break;
    case 2: id = bShort ? USTR_DIAL : USTR_DIALING; break;
    case 3: id = USTR_LISTEN; break;
    case 4: id = USTR_RESET; break;
    case 5: id = USTR_DOWN; break;
    default: id = USTR_UNKNOWN; break;
    }
    return util_guest_wstr(id);
}

static WINAPI const WCHAR *tt_StrProcessState(ULONG State)
{
    UtilStrId id = USTR_UNKNOWN;
    switch (State) {
    case 0: id = USTR_INITIALIZED; break;
    case 1: id = USTR_READY; break;
    case 2: id = USTR_RUNNING; break;
    case 3: id = USTR_STANDBY; break;
    case 4: id = USTR_TERMINATED; break;
    case 5: id = USTR_WAIT; break;
    case 6: id = USTR_TRANSITION; break;
    default: id = USTR_UNKNOWN; break;
    }
    return util_guest_wstr(id);
}

static WINAPI const WCHAR *tt_StrSdClass(ULONG SdClass)
{
    UtilStrId id = USTR_UNKNOWN;
    switch (SdClass) {
    case 0: id = USTR_ASYNC; break;
    case 1: id = USTR_NETWORK; break;
    case 2: id = USTR_CONSOLE; break;
    default: id = USTR_UNKNOWN; break;
    }
    return util_guest_wstr(id);
}

static WINAPI const WCHAR *tt_StrSystemWaitReason(ULONG Reason)
{
    UtilStrId id = USTR_UNKNOWN;
    switch (Reason) {
    case 0: id = USTR_EXECUTIVE; break;
    case 1: id = USTR_FREEPAGE; break;
    case 2: id = USTR_PAGEIN; break;
    case 3: id = USTR_POOLALLOCATION; break;
    case 4: id = USTR_DELAYEXECUTION; break;
    case 5: id = USTR_SUSPENDED; break;
    case 6: id = USTR_USERREQUEST; break;
    case 16: id = USTR_LPCREQUEST; break;
    case 17: id = USTR_LPCREPLY; break;
    case 18: id = USTR_VIRTUALMEMORY; break;
    case 19: id = USTR_PAGEOUT; break;
    default: id = USTR_UNKNOWN; break;
    }
    return util_guest_wstr(id);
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
            if (it != g_sid_user_cache.end() && tt::try_str_reserve(user, it->second.first.size())) {
                user.assign(it->second.first);
                g_sid_user_lru.splice(g_sid_user_lru.end(), g_sid_user_lru, it->second.second);
                found = true;
            }
        }
        if (!found) {
            if (lookup_user_from_sid_uncached(pSid, &user)) {
                std::string map_key, lru_key;
                std::u16string map_user;
                if (tt::try_str_reserve(map_key, key.size()) &&
                    tt::try_str_reserve(lru_key, key.size()) &&
                    tt::try_str_reserve(map_user, user.size())) {
                    map_key.assign(key);
                    lru_key.assign(key);
                    map_user.assign(user);
                    tt::ScopedLock lk(g_util_lock);
                    auto it = g_sid_user_cache.find(key);
                    if (it != g_sid_user_cache.end()) {
                        it->second.first = std::move(map_user);
                        g_sid_user_lru.splice(g_sid_user_lru.end(), g_sid_user_lru, it->second.second);
                    } else if (g_sid_user_cache.size() >= 512 && !g_sid_user_lru.empty()) {
                        auto lit = g_sid_user_lru.begin();
                        auto vit = g_sid_user_cache.find(*lit);
                        if (vit != g_sid_user_cache.end()) {
                            auto nh = g_sid_user_cache.extract(vit);
                            *lit = std::move(lru_key);
                            g_sid_user_lru.splice(g_sid_user_lru.end(), g_sid_user_lru, lit);
                            nh.key() = std::move(map_key);
                            nh.mapped().first = std::move(map_user);
                            nh.mapped().second = lit;
                            auto ins = g_sid_user_cache.insert(std::move(nh));
                            if (!ins.inserted) {
                                ins.position->second.first = std::move(ins.node.mapped().first);
                                g_sid_user_lru.splice(g_sid_user_lru.end(), g_sid_user_lru, ins.position->second.second);
                                g_sid_user_lru.erase(lit);
                            }
                        }
                    } else {
                        size_t bc = g_sid_user_cache.bucket_count();
                        size_t next_b = (g_sid_user_cache.size() + 1u >= bc) ? (bc > 16u ? bc : 16u) : 0u;
                        size_t rehash_b = 0, need = 0;
                        if (tt::checked_mul(next_b, 3u * sizeof(void *), &rehash_b) &&
                            tt::checked_add(rehash_b, sizeof(decltype(g_sid_user_cache)::value_type) + sizeof(std::string) + 128u, &need) &&
                            tt::try_alloc_probe(need)) {
                            g_sid_user_lru.push_back(std::move(lru_key));
                            g_sid_user_cache.emplace(std::move(map_key), std::make_pair(std::move(map_user), std::prev(g_sid_user_lru.end())));
                        }
                    }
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
        if (g_anon_next_id == UINTPTR_MAX) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        tok = (void *)(g_anon_next_id++);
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
    bool valid = false;
    {
        tt::ScopedLock lk(g_util_lock);
        uintptr_t id = (uintptr_t)pList;
        valid = (id >= kAnonListBase && id < g_anon_next_id);
    }
    if (!valid) {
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

static WINAPI LONG tt_FormDecoratedAsyncDeviceName(WCHAR *pOut, DWORD cchOut, const ASYNC_DEVICE_NAME_ *pDev)
{
    /* Win11 26100 utildll!FormDecoratedAsyncDeviceName (@12):
     * StringCchPrintfW(pOut, cchOut, L"%s - %s", pDev->DeviceName, pDev->ModemName) if ModemName[0] != 0,
     * else StringCchCopyW(pOut, cchOut, pDev->DeviceName). STRSAFE_MAX_CCH == 0x7FFFFFFF. */
    if (!pOut || !pDev || cchOut == 0 || cchOut > 0x7FFFFFFFu)
        return (LONG)0x80070057u /* STRSAFE_E_INVALID_PARAMETER */;

    const WCHAR *pModem = (const WCHAR *)((const BYTE *)pDev + 0x102);
    uint16_t modem0 = 0;
    if (!tt_peek_u16(pModem, &modem0))
        return (LONG)0x80070057u;

    size_t maxChars = (size_t)cchOut - 1u;
    std::u16string out;
    bool truncated = false;
    auto append_guest = [&](const WCHAR *src) -> bool {
        for (size_t i = 0; ; i++) {
            uint16_t ch = 0;
            if (!tt_peek_u16(src + i, &ch)) return false;
            if (ch == 0) return true;
            if (out.size() < maxChars) {
                out.push_back((char16_t)ch);
            } else {
                truncated = true;
                return true;
            }
        }
    };
    auto append_lit = [&](const char16_t *lit, size_t n) {
        for (size_t i = 0; i < n; i++) {
            if (out.size() < maxChars) out.push_back(lit[i]);
            else { truncated = true; break; }
        }
    };

    if (!append_guest(pDev->DeviceName))
        return (LONG)0x80070057u;
    if (modem0 != 0) {
        append_lit(u" - ", 3);
        if (!truncated && !append_guest(pModem))
            return (LONG)0x80070057u;
    }

    out.push_back(0);
    if (!tt_poke_copy(pOut, out.data(), out.size() * sizeof(WCHAR)))
        return (LONG)0x80070057u;
    return truncated ? (LONG)0x8007007Au /* STRSAFE_E_INSUFFICIENT_BUFFER */ : (LONG)0;
}

static WINAPI void tt_ParseDecoratedAsyncDeviceName(const WCHAR *pDecorated, ASYNC_DEVICE_NAME_ *pDev)
{
    /* Win11 26100 utildll!ParseDecoratedAsyncDeviceName (@8):
     * Copies up to first ' ' into pDev->DeviceName (+0x000), skips ' ' + separator token + ' ',
     * copies remainder into pDev->ModemName (+0x102), NUL-terminating both. */
    if (!pDecorated || !pDev) return;

    /* Stream-parse, clamping both fields at 128 WCHARs + NUL so hostile inputs never write past the 516-byte struct. */
    WCHAR devBuf[129], modemBuf[129];
    size_t devLen = 0, modemLen = 0;
    int field = 0; /* 0 DeviceName, 1 separator token, 2 ModemName (keeps its spaces) */
    for (size_t i = 0; ; i++) {
        uint16_t ch = 0;
        if (!tt_peek_u16(pDecorated + i, &ch)) return;
        if (ch == 0) break;
        if (field < 2 && ch == u' ') field++;
        else if (field == 0 && devLen < 128) devBuf[devLen++] = ch;
        else if (field == 2 && modemLen < 128) modemBuf[modemLen++] = ch;
    }
    devBuf[devLen] = 0;
    modemBuf[modemLen] = 0;
    if (!tt_poke_copy(pDev->DeviceName, devBuf, (devLen + 1) * sizeof(WCHAR))) return;
    tt_poke_copy((BYTE *)pDev + 0x102, modemBuf, (modemLen + 1) * sizeof(WCHAR));
}

static WINAPI BOOL tt_GetAssociatedPortName(const WCHAR *pDeviceName, WCHAR *pPortName, ULONG cchPortName)
{
    size_t len = 0, bytes = 0;
    if (!pDeviceName || !tt_safe_wcsnlen(pDeviceName, 256, &len) || !pPortName || cchPortName == 0 ||
        __builtin_mul_overflow((size_t)cchPortName, sizeof(WCHAR), &bytes) || !tt_mem_writable(pPortName, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (len > 0 && pDeviceName[len - 1] == ')') {
        const WCHAR *openp = nullptr;
        for (size_t i = len; i > 0; i--) {
            if (pDeviceName[i - 1] == '(') { openp = pDeviceName + (i - 1); break; }
        }
        if (openp) {
            const WCHAR *pstart = openp + 1;
            size_t plen = (size_t)((pDeviceName + len - 1) - pstart);
            if (plen + 1 > cchPortName) {
                tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
                return FALSE;
            }
            if (plen) memmove(pPortName, pstart, plen * sizeof(WCHAR));
            pPortName[plen] = 0;
            return TRUE;
        }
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
