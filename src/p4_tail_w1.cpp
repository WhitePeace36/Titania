/*
 * Phase 2 Wave 2I — P4 Tail Burn-Down Wave 1:
 *   - rtutils (46 exports): Tracing printf/vprintf/dump/console, RouterLog*, LogError/LogEvent,
 *     RouterAssert, MprSetupProtocolEnum/Free, QueueWorkItem, SetIoCompletionProc,
 *     WaitEvent/WaitEventBinding/WaitTimer/WTFree/DebugPrintWaitWorkerThreads.
 *   - winbrand (14 exports): BrandingFormatStringForEdition, BrandingLoad*, GetHinstanceByNamespace,
 *     GetInstalledEULAPath, GetEULAInCurrentUILanguage, GetEULAFile/Ex, InstallEULA.
 *   - pidgen (5 exports): PIDGenA/W, SetupPIDGenA/W, VerifyPIDSequenceW.
 *   - odbc32 (4 exports): ODBSetTryWaitValue, ODBCSharedPerfMon, ODBCSharedTraceFlag, ODBCSharedVSFlag.
 *   - winsqlite3 (2 exports): sqlite3_win32_is_nt, sqlite3_unsupported_selecttrace.
 *   - mmcndmgr (2 exports): CreateExecutivePlatform, GetAllocCounters (_GetAllocCounters@0).
 *   - gameux (1 export): GameUxShimW.
 *   - odbccu32 (1 export): ReleaseCLStmtResources.
 */
#include "titania.h"
#include "com.h"
#include "util/ascii.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/fnv1a.h"
#include "util/guid.h"
#include "util/k32_alloc.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <new>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

extern "C" bool tt_rtutils_trace_query(DWORD dwTraceID, DWORD *outFlags);
extern int tt_dbg_vsnprintf(char *buf, size_t size, const char *fmt, const void *args);

namespace tt_p4_tail_w1 {

#define P4_API(dll, name, ...) ({ static void *slot_ = nullptr; (__VA_ARGS__)tt_cached_builtin(&slot_, "" dll, "" name); })

static LPWSTR alloc_local_wstr(const std::u16string &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &bytes)) return nullptr;
    LPWSTR p = (LPWSTR)tt_LocalAlloc(0x0040u /* LPTR */, bytes);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

static LPWSTR alloc_global_wstr(const std::u16string &s)
{
    size_t bytes = 0;
    if (!tt::checked_mul(s.size() + 1u, sizeof(WCHAR), &bytes)) return nullptr;
    LPWSTR p = (LPWSTR)tt_GlobalAlloc(0x0040u /* GPTR */, bytes);
    if (!p) return nullptr;
    if (!s.empty()) memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

/* ==========================================================================
 * 1. RTUTILS (46 exports)
 * ========================================================================== */

static constexpr DWORD RT_TRACE_USE_CONSOLE = 0x00000002u;
static constexpr DWORD RT_TIMER_INACTIVE    = 3u;
static constexpr DWORD RT_TIMER_ACTIVE      = 4u;

struct RT_LIST_ENTRY_ {
    RT_LIST_ENTRY_ *Flink;
    RT_LIST_ENTRY_ *Blink;
};

static inline void rt_init_list_head(RT_LIST_ENTRY_ *head)
{
    head->Flink = head;
    head->Blink = head;
}

typedef void (WINAPI *RT_WORKERFUNCTION_)(PVOID);
typedef void (WINAPI *RT_IO_COMPLETION_)(DWORD, DWORD, void *);

struct WT_EVENT_ENTRY_;
struct WAIT_THREAD_ENTRY_;

struct WT_TIMER_ENTRY_ {
    alignas(8) int64_t te_Timeout;
    RT_WORKERFUNCTION_ te_Function;
    PVOID te_Context;
    DWORD te_ContextSz;
    BOOL te_RunInServer;
    DWORD te_Status;
    DWORD te_ServerId;
    WAIT_THREAD_ENTRY_ *teP_wte;
    RT_LIST_ENTRY_ te_ServerLinks;
    RT_LIST_ENTRY_ te_Links;
    BOOL te_Flag;
    DWORD te_TimerId;
};
static_assert(offsetof(WT_TIMER_ENTRY_, te_Timeout) == 0, "WT_TIMER_ENTRY_::te_Timeout alignment");

struct WT_WORK_ITEM_ {
    RT_WORKERFUNCTION_ wi_Function;
    PVOID wi_Context;
    DWORD wi_ContextSz;
    BOOL wi_RunInServer;
    WT_EVENT_ENTRY_ *wiP_ee;
    RT_LIST_ENTRY_ wi_ServerLinks;
    RT_LIST_ENTRY_ wi_Links;
};

struct WT_EVENT_ENTRY_ {
    HANDLE ee_Event;
    BOOL ee_bManualReset;
    BOOL ee_bInitialState;
    BOOL ee_bDeleteEvent;
    DWORD ee_Status;
    BOOL ee_bHighPriority;
    RT_LIST_ENTRY_ eeL_wi;
    BOOL ee_bSignalSingle;
    BOOL ee_bOwnerSelf;
    INT ee_ArrayIndex;
    DWORD ee_ServerId;
    WAIT_THREAD_ENTRY_ *eeP_wte;
    RT_LIST_ENTRY_ ee_ServerLinks;
    RT_LIST_ENTRY_ ee_Links;
    DWORD ee_RefCount;
    BOOL ee_bFlag;
    DWORD ee_EventId;
};

struct MPR_PROTOCOL_0_ {
    DWORD dwProtocolId;
    WCHAR wszProtocol[41];
    WCHAR wszDLLName[49];
};
static_assert(sizeof(MPR_PROTOCOL_0_) == 184, "MPR_PROTOCOL_0_ size mismatch");

struct RouterLogClient_ {
    std::string source;
    uint64_t event_count;
};

struct WtEventMeta_ {
    HANDLE owned_event;
};
struct WtBindingMeta_ {
    WT_EVENT_ENTRY_ *owner;
    void *owned_ctx;
    bool registered;
};
struct WtTimerMeta_ {
    void *owned_ctx;
    bool registered;
};

static pthread_mutex_t g_rt_mu = PTHREAD_MUTEX_INITIALIZER;
static uintptr_t g_next_rlog_id = 0x524C0001u;
static std::unordered_map<uintptr_t, RouterLogClient_> g_rlog_clients;
static std::unordered_set<void *> g_mpr_proto_allocs;
static std::unordered_map<WT_EVENT_ENTRY_ *, WtEventMeta_> g_wt_events;
static std::unordered_map<WT_TIMER_ENTRY_ *, WtTimerMeta_> g_wt_timers;
static std::unordered_map<WT_WORK_ITEM_ *, WtBindingMeta_> g_wt_bindings;
static std::unordered_set<WT_EVENT_ENTRY_ *> g_wt_reg_events;
static DWORD g_next_wt_id = 1;

static bool probe_substr_array_a(DWORD count, LPSTR *arr)
{
    if (count == 0) return true;
    if (!arr) return false;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(LPSTR), &bytes) || !tt_mem_readable(arr, bytes))
        return false;
    std::string tmp;
    for (DWORD i = 0; i < count; i++) {
        LPSTR s = nullptr;
        if (!tt_probe_peek_copy(&s, &arr[i], sizeof(s))) return false;
        if (s && !tt_read_guest_astr(s, tmp)) return false;
    }
    return true;
}

static bool probe_substr_array_w(DWORD count, LPWSTR *arr)
{
    if (count == 0) return true;
    if (!arr) return false;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(LPWSTR), &bytes) || !tt_mem_readable(arr, bytes))
        return false;
    std::u16string tmp;
    for (DWORD i = 0; i < count; i++) {
        LPWSTR s = nullptr;
        if (!tt_probe_peek_copy(&s, &arr[i], sizeof(s))) return false;
        if (s && !tt_read_guest_wstr(s, tmp)) return false;
    }
    return true;
}

} // namespace tt_p4_tail_w1

void tt_rt_sanitize_fmt(const std::string &in, bool is_wide, std::string &out, size_t &arg_bytes)
{
    out.clear();
    out.reserve(in.size() + 16);
    arg_bytes = 0;
    size_t i = 0, n = in.size();
    while (i < n) {
        if (in[i] != '%') { out.push_back(in[i++]); continue; }
        if (i + 1 < n && in[i + 1] == '%') { out.append("%%"); i += 2; continue; }
        size_t start = i++;
        while (i < n && (in[i] == '-' || in[i] == '+' || in[i] == ' ' || in[i] == '#' || in[i] == '0')) i++;
        while (i < n && (in[i] == '*' || (in[i] >= '0' && in[i] <= '9'))) {
            if (in[i] == '*') arg_bytes += sizeof(void *);
            i++;
        }
        if (i < n && in[i] == '.') {
            i++;
            while (i < n && (in[i] == '*' || (in[i] >= '0' && in[i] <= '9'))) {
                if (in[i] == '*') arg_bytes += sizeof(void *);
                i++;
            }
        }
        size_t mod_start = i;
        bool has_len = false, is_64 = false;
        while (i < n) {
            if (in[i] == 'l') { has_len = true; if (i + 1 < n && in[i + 1] == 'l') { is_64 = true; i += 2; } else i++; }
            else if (in[i] == 'h') { has_len = true; if (i + 1 < n && in[i + 1] == 'h') i += 2; else i++; }
            else if (in[i] == 'F' || in[i] == 'N') { i++; }
            else if (in[i] == 'w' || in[i] == 'j' || in[i] == 'z' || in[i] == 't' || in[i] == 'L') { has_len = true; if (in[i] == 'j' || in[i] == 'L') is_64 = true; i++; }
            else if (in[i] == 'I') {
                has_len = true; i++;
                if (i + 1 < n && in[i] == '6' && in[i + 1] == '4') { is_64 = true; i += 2; }
                else if (i + 1 < n && in[i] == '3' && in[i + 1] == '2') { i += 2; }
            } else break;
        }
        if (i >= n) { out.push_back('%'); out.append(in, start, n - start); break; }
        char conv = in[i++];
        if (conv == 'n') {
            /* Never allow guest %n writes inside trace formatting. */
            out.push_back('%');
            out.append(in, start, i - start);
            continue;
        }
        bool is_fp = (conv == 'f' || conv == 'F' || conv == 'e' || conv == 'E' || conv == 'g' || conv == 'G' || conv == 'a' || conv == 'A');
        arg_bytes += (TT_64 || is_fp || is_64) ? 8u : 4u;
        if (is_wide && !has_len && (conv == 's' || conv == 'c')) {
            out.append(in, start, mod_start - start);
            out.push_back('l');
            out.push_back(conv);
        } else if (is_wide && !has_len && (conv == 'S' || conv == 'C')) {
            out.append(in, start, mod_start - start);
            out.push_back('h');
            out.push_back((char)(conv - 'A' + 'a'));
        } else {
            out.append(in, start, i - start);
        }
    }
}

namespace tt_p4_tail_w1 {

static void rt_format_vprintf_a(LPCSTR fmt, tt_va_list ap)
{
    if (!__builtin_expect(tt_debug, 0)) return;
    std::string raw;
    if (!tt_peek_guest_astr(fmt, raw)) return;
    std::string safe_fmt;
    size_t arg_bytes = 0;
    tt_rt_sanitize_fmt(raw, false, safe_fmt, arg_bytes);
    if (arg_bytes > 0 && (!ap || !tt_mem_readable((const void *)ap, arg_bytes))) {
        TT_TRACE("rtutils: %s (bad va_list)\n", raw.c_str());
        return;
    }
    char buf[512];
    int n = tt_dbg_vsnprintf(buf, sizeof(buf) - 1, safe_fmt.c_str(), (const void *)ap);
    if (n >= -1) {
        size_t out_n = (n < 0 || (size_t)n >= sizeof(buf)) ? (sizeof(buf) - 1) : (size_t)n;
        buf[out_n] = 0;
        TT_TRACE("rtutils: %s\n", buf);
    }
}

static void rt_format_vprintf_w(LPCWSTR fmt, tt_va_list ap)
{
    if (!__builtin_expect(tt_debug, 0)) return;
    std::u16string wraw;
    if (!tt_peek_guest_wstr(fmt, wraw)) return;
    std::string raw = tt_u16_to_utf8(wraw);
    std::string safe_fmt;
    size_t arg_bytes = 0;
    tt_rt_sanitize_fmt(raw, true, safe_fmt, arg_bytes);
    if (arg_bytes > 0 && (!ap || !tt_mem_readable((const void *)ap, arg_bytes))) {
        TT_TRACE("rtutils: %s (bad va_list)\n", raw.c_str());
        return;
    }
    char buf[512];
    int n = tt_dbg_vsnprintf(buf, sizeof(buf) - 1, safe_fmt.c_str(), (const void *)ap);
    if (n >= -1) {
        size_t out_n = (n < 0 || (size_t)n >= sizeof(buf)) ? (sizeof(buf) - 1) : (size_t)n;
        buf[out_n] = 0;
        TT_TRACE("rtutils: %s\n", buf);
    }
}

static DWORD rt_trace_get_console_impl(DWORD dwTraceID, HANDLE *lphConsole)
{
    if (!lphConsole || !tt_mem_writable(lphConsole, sizeof(HANDLE))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    *lphConsole = nullptr;
    DWORD flags = 0;
    if (!tt_rtutils_trace_query(dwTraceID, &flags)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return ERROR_INVALID_PARAMETER;
    }
    if (flags & RT_TRACE_USE_CONSOLE) {
        typedef HANDLE (WINAPI *get_std_t)(DWORD);
        auto fn = P4_API("kernel32", "GetStdHandle", get_std_t);
        if (fn) {
            HANDLE h = fn((DWORD)-11 /* STD_OUTPUT_HANDLE */);
            if (h && h != INVALID_HANDLE_VALUE) *lphConsole = h;
        }
    }
    return 0u;
}

/* ==========================================================================
 * 2. WINBRAND (14 exports)
 * ========================================================================== */

static std::u16string winbrand_edition_display(const std::u16string &ed)
{
    if (ed.empty()) return u"Pro";
    std::string a = tt_u16_to_utf8(ed);
    if (tt_ascii_strcasecmp(a.c_str(), "Professional") == 0 || tt_ascii_strcasecmp(a.c_str(), "Pro") == 0) return u"Pro";
    if (tt_ascii_strcasecmp(a.c_str(), "Core") == 0 || tt_ascii_strcasecmp(a.c_str(), "Home") == 0) return u"Home";
    if (tt_ascii_strcasecmp(a.c_str(), "Enterprise") == 0) return u"Enterprise";
    if (tt_ascii_strcasecmp(a.c_str(), "Education") == 0) return u"Education";
    return ed;
}

static bool winbrand_format_impl(const std::u16string &fmt, const std::u16string &edition, std::u16string &out)
{
    std::u16string ed = winbrand_edition_display(edition);
    static const char16_t kLongPrefix[] = u"Microsoft Windows 11 ";
    constexpr size_t kLongPrefixLen = sizeof(kLongPrefix) / sizeof(char16_t) - 1;
    std::u16string long_name;
    size_t long_len = 0;
    if (!tt::checked_add(kLongPrefixLen, ed.size(), &long_len) || !tt::try_str_reserve(long_name, long_len))
        return false;
    long_name.assign(kLongPrefix, kLongPrefixLen);
    long_name.append(ed);

    static const char16_t kShortVal[]     = u"Windows 11";
    static const char16_t kGenericVal[]   = u"Windows";
    static const char16_t kCopyrightVal[] = u"Copyright Microsoft Corporation. All rights reserved.";
    struct Tok { const char16_t *k; size_t kl; const char16_t *v; size_t vl; };
    const Tok toks[] = {
        { u"%WINDOWS_LONG%",      14, long_name.data(), long_name.size() },
        { u"%WINDOWS_SHORT%",     15, kShortVal,        sizeof(kShortVal) / sizeof(char16_t) - 1 },
        { u"%WINDOWS_PRODUCT%",   17, kShortVal,        sizeof(kShortVal) / sizeof(char16_t) - 1 },
        { u"%WINDOWS_GENERIC%",   17, kGenericVal,      sizeof(kGenericVal) / sizeof(char16_t) - 1 },
        { u"%WINDOWS_COPYRIGHT%", 19, kCopyrightVal,    sizeof(kCopyrightVal) / sizeof(char16_t) - 1 },
    };
    out.clear();
    if (!tt::try_str_reserve(out, fmt.size())) return false;
    size_t i = 0, copy_from = 0, n = fmt.size();
    while (i < n) {
        size_t pct = fmt.find(u'%', i);
        if (pct == std::u16string::npos) break;
        const Tok *matched = nullptr;
        for (const auto &t : toks) {
            if (pct + t.kl <= n && memcmp(fmt.data() + pct, t.k, t.kl * sizeof(char16_t)) == 0) {
                matched = &t;
                break;
            }
        }
        if (matched) {
            size_t chunk = pct - copy_from, need = 0;
            if (!tt::checked_add(out.size(), chunk, &need) ||
                !tt::checked_add(need, matched->vl, &need) ||
                !tt::try_str_reserve(out, need))
                return false;
            if (chunk) out.append(fmt.data() + copy_from, chunk);
            if (matched->vl) out.append(matched->v, matched->vl);
            i = pct + matched->kl;
            copy_from = i;
        } else {
            i = pct + 1;
        }
    }
    if (copy_from < n) {
        size_t tail = n - copy_from, need = 0;
        if (!tt::checked_add(out.size(), tail, &need) || !tt::try_str_reserve(out, need))
            return false;
        out.append(fmt.data() + copy_from, tail);
    }
    return true;
}

static std::u16string winbrand_string_for_id(UINT uID, const std::u16string &edition)
{
    std::u16string ed = winbrand_edition_display(edition);
    switch (uID) {
    case 10: return u"Windows 11";
    case 11: return u"Microsoft Windows 11 " + ed;
    case 12: return u"Windows 11 " + ed;
    case 13: return u"Microsoft Corporation";
    case 14: return u"Copyright Microsoft Corporation. All rights reserved.";
    default: return u"Microsoft Windows 11 " + ed;
    }
}

static int winbrand_copy_out(const std::u16string &s, LPWSTR lpBuffer, int cchBufferMax)
{
    if (!lpBuffer || cchBufferMax <= 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cchBufferMax, sizeof(WCHAR), &bytes) || !tt_mem_writable(lpBuffer, bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    size_t copy_n = s.size();
    if (copy_n >= (size_t)cchBufferMax) copy_n = (size_t)cchBufferMax - 1u;
    if (copy_n > 0) memcpy(lpBuffer, s.data(), copy_n * sizeof(WCHAR));
    lpBuffer[copy_n] = 0;
    return (int)copy_n;
}

/* ==========================================================================
 * 3. PIDGEN (5 exports)
 * ========================================================================== */

static bool pidgen_is_valid_key(const std::string &key)
{
    size_t alnum = 0;
    for (char c : key) {
        if (c == '-') continue;
        unsigned char uc = (unsigned char)c;
        if ((uc >= '0' && uc <= '9') || (uc >= 'A' && uc <= 'Z') || (uc >= 'a' && uc <= 'z')) {
            alnum++;
        } else {
            return false;
        }
    }
    return alnum == 25u;
}

static bool pidgen_fill_outputs(const std::string &key, const std::string &mpc,
                                bool is_oem, char pid2_out[24], BYTE *lpbPid3,
                                DWORD *lpdwSeq, BOOL *pfCCP, BOOL *pfPSS)
{
    if (lpbPid3) {
        if (!tt_mem_writable(lpbPid3, sizeof(DWORD))) return false;
        DWORD cb = 0;
        memcpy(&cb, lpbPid3, sizeof(DWORD));
        if (cb < 164u || !tt_mem_writable(lpbPid3, 164u)) return false;
    }
    if (lpdwSeq && !tt_mem_writable(lpdwSeq, sizeof(DWORD))) return false;
    if (pfCCP && !tt_mem_writable(pfCCP, sizeof(BOOL))) return false;
    if (pfPSS && !tt_mem_writable(pfPSS, sizeof(BOOL))) return false;

    std::string m = mpc.size() >= 5 ? mpc.substr(0, 5) : std::string("55274");
    uint32_t h = TT_FNV1A_32_OFFSET;
    for (char c : key) {
        unsigned char uc = (unsigned char)c;
        if (uc >= 'a' && uc <= 'z') uc = (unsigned char)(uc - 'a' + 'A');
        h = (h ^ uc) * TT_FNV1A_32_PRIME;
    }
    uint32_t mid = (h % 9000000u) + 1000000u;
    uint32_t tail = ((h >> 12) % 90000u) + 10000u;
    snprintf(pid2_out, 24, "%.5s-%s-%07u-%05u", m.c_str(), is_oem ? "OEM" : "640",
             (unsigned)mid, (unsigned)tail);
    if (lpbPid3) {
        memset(lpbPid3, 0, 164u);
        DWORD out_cb = 164u;
        DWORD ver = 3u;
        memcpy(lpbPid3 + 0, &out_cb, sizeof(DWORD));
        memcpy(lpbPid3 + 4, &ver, sizeof(DWORD));
        memcpy(lpbPid3 + 8, pid2_out, 24);
    }
    if (lpdwSeq) *lpdwSeq = (h % 999999u) + 1u;
    if (pfCCP) *pfCCP = FALSE;
    if (pfPSS) *pfPSS = FALSE;
    return true;
}

/* ==========================================================================
 * 4. MMCNDMGR (2 exports) — Named-namespace COM ExecutivePlatform + AllocCounters
 * ========================================================================== */

struct MmcAllocCounters_ {
    uint32_t struct_size;
    uint32_t alloc_count;
    uint32_t free_count;
    uint32_t live_objects;
};

static MmcAllocCounters_ *g_mmc_alloc_counters = nullptr;

static MmcAllocCounters_ *mmc_alloc_counters()
{
    MmcAllocCounters_ *c = __atomic_load_n(&g_mmc_alloc_counters, __ATOMIC_ACQUIRE);
    if (c) return c;
    auto *p = static_cast<MmcAllocCounters_ *>(tt_heap_alloc(sizeof(MmcAllocCounters_), true));
    if (!p) return nullptr;
    p->struct_size = sizeof(MmcAllocCounters_);
    MmcAllocCounters_ *exp = nullptr;
    if (!__atomic_compare_exchange_n(&g_mmc_alloc_counters, &exp, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return exp;
    }
    return p;
}

class MmcExecutivePlatform final : public tt::IUnknown {
    std::atomic<ULONG> ref_{1};
public:
    MmcExecutivePlatform()
    {
        if (MmcAllocCounters_ *c = mmc_alloc_counters()) {
            __atomic_fetch_add(&c->alloc_count, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_add(&c->live_objects, 1u, __ATOMIC_RELAXED);
        }
    }
    ~MmcExecutivePlatform()
    {
        if (MmcAllocCounters_ *c = mmc_alloc_counters()) {
            __atomic_fetch_add(&c->free_count, 1u, __ATOMIC_RELAXED);
            __atomic_fetch_sub(&c->live_objects, 1u, __ATOMIC_RELAXED);
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &riid, void **ppv) override
    {
        static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        if (!ppv || !tt_mem_writable(ppv, sizeof(void *))) return E_POINTER;
        *ppv = nullptr;
        const GUID *g = tt_refiid_ptr(riid);
        if (!g || !tt_mem_readable(g, sizeof(GUID))) return E_INVALIDARG;
        if (tt_guid_eq(*g, kIID_IUnknown)) {
            *ppv = static_cast<tt::IUnknown *>(this);
            AddRef();
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return ref_.fetch_add(1, std::memory_order_relaxed) + 1; }
    ULONG WINAPI Release() override
    {
        ULONG r = ref_.fetch_sub(1, std::memory_order_acq_rel) - 1;
        if (r == 0) delete this;
        return r;
    }
};

/* ==========================================================================
 * 5. Shared data globals for odbc32 & winsqlite3
 * ========================================================================== */
#ifdef __x86_64__
static DWORD g_odbc_shared_perf_mon   = 0;
static DWORD g_odbc_shared_trace_flag = 0;
static DWORD g_odbc_shared_vs_flag    = 0;
static int   g_sqlite3_unsupported_selecttrace = 0;
#endif

} // namespace tt_p4_tail_w1

using namespace tt_p4_tail_w1;

extern "C" {

/* ---- rtutils: Tracing ---- */

static WINAPI DWORD tt_TraceGetConsoleA(DWORD dwTraceID, HANDLE *lphConsole)
{
    return rt_trace_get_console_impl(dwTraceID, lphConsole);
}

static WINAPI DWORD tt_TraceGetConsoleW(DWORD dwTraceID, HANDLE *lphConsole)
{
    return rt_trace_get_console_impl(dwTraceID, lphConsole);
}

static WINAPI DWORD tt_TraceVprintfExA(DWORD dwTraceID, DWORD dwFlags, LPCSTR lpszFormat, tt_va_list arglist)
{
    (void)dwFlags;
    if (!lpszFormat || !tt_safe_cstrnlen(lpszFormat, SIZE_MAX, nullptr)) return ERROR_INVALID_PARAMETER;
    if (!tt_rtutils_trace_query(dwTraceID, nullptr)) return ERROR_INVALID_PARAMETER;
    rt_format_vprintf_a(lpszFormat, arglist);
    return 0u;
}

static WINAPI DWORD tt_TraceVprintfExW(DWORD dwTraceID, DWORD dwFlags, LPCWSTR lpszFormat, tt_va_list arglist)
{
    (void)dwFlags;
    if (!lpszFormat || !tt_safe_cwcsnlen(lpszFormat, SIZE_MAX / sizeof(WCHAR), nullptr)) return ERROR_INVALID_PARAMETER;
    if (!tt_rtutils_trace_query(dwTraceID, nullptr)) return ERROR_INVALID_PARAMETER;
    rt_format_vprintf_w(lpszFormat, arglist);
    return 0u;
}

static CDECL DWORD tt_TracePrintfA(DWORD dwTraceID, LPCSTR lpszFormat, ...)
{
    tt_va_list ap;
    tt_va_start(ap, lpszFormat);
    DWORD r = tt_TraceVprintfExA(dwTraceID, 0, lpszFormat, ap);
    tt_va_end(ap);
    return r;
}

static CDECL DWORD tt_TracePrintfW(DWORD dwTraceID, LPCWSTR lpszFormat, ...)
{
    tt_va_list ap;
    tt_va_start(ap, lpszFormat);
    DWORD r = tt_TraceVprintfExW(dwTraceID, 0, lpszFormat, ap);
    tt_va_end(ap);
    return r;
}

static CDECL DWORD tt_TracePrintfExA(DWORD dwTraceID, DWORD dwFlags, LPCSTR lpszFormat, ...)
{
    tt_va_list ap;
    tt_va_start(ap, lpszFormat);
    DWORD r = tt_TraceVprintfExA(dwTraceID, dwFlags, lpszFormat, ap);
    tt_va_end(ap);
    return r;
}

static CDECL DWORD tt_TracePrintfExW(DWORD dwTraceID, DWORD dwFlags, LPCWSTR lpszFormat, ...)
{
    tt_va_list ap;
    tt_va_start(ap, lpszFormat);
    DWORD r = tt_TraceVprintfExW(dwTraceID, dwFlags, lpszFormat, ap);
    tt_va_end(ap);
    return r;
}

static WINAPI DWORD tt_TraceDumpExA(DWORD dwTraceID, DWORD dwFlags, BYTE *lpbBytes, DWORD dwByteCount,
                                    DWORD dwGroupSize, BOOL bAddressPrefix, LPCSTR lpszPrefix)
{
    (void)dwFlags; (void)bAddressPrefix;
    if (lpszPrefix && !tt_safe_cstrnlen(lpszPrefix, SIZE_MAX, nullptr)) return ERROR_INVALID_PARAMETER;
    if (dwByteCount > 0 && (!lpbBytes || !tt_mem_readable(lpbBytes, dwByteCount)))
        return ERROR_INVALID_PARAMETER;
    if (dwGroupSize != 0 && dwGroupSize != 1 && dwGroupSize != 2 && dwGroupSize != 4)
        return ERROR_INVALID_PARAMETER;
    if (!tt_rtutils_trace_query(dwTraceID, nullptr)) return ERROR_INVALID_PARAMETER;
    return 0u;
}

static WINAPI DWORD tt_TraceDumpExW(DWORD dwTraceID, DWORD dwFlags, BYTE *lpbBytes, DWORD dwByteCount,
                                    DWORD dwGroupSize, BOOL bAddressPrefix, LPCWSTR lpszPrefix)
{
    (void)dwFlags; (void)bAddressPrefix;
    if (lpszPrefix && !tt_safe_cwcsnlen(lpszPrefix, SIZE_MAX / sizeof(WCHAR), nullptr)) return ERROR_INVALID_PARAMETER;
    if (dwByteCount > 0 && (!lpbBytes || !tt_mem_readable(lpbBytes, dwByteCount)))
        return ERROR_INVALID_PARAMETER;
    if (dwGroupSize != 0 && dwGroupSize != 1 && dwGroupSize != 2 && dwGroupSize != 4)
        return ERROR_INVALID_PARAMETER;
    if (!tt_rtutils_trace_query(dwTraceID, nullptr)) return ERROR_INVALID_PARAMETER;
    return 0u;
}

/* ---- rtutils: RouterLog & Legacy Log API ---- */

static WINAPI HANDLE tt_RouterLogRegisterA(LPCSTR lpszSource)
{
    std::string src;
    bool oom = false;
    if (!tt_peek_guest_astr(lpszSource, src, false, &oom) || src.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::string u8 = tt_u16_to_utf8(tt_acp_to_u16(src));
    uintptr_t h = 0;
    {
        tt::SysvScopedLock lk(g_rt_mu);
        if (tt::try_hash_insert_probe(g_rlog_clients)) {
            h = g_next_rlog_id++;
            g_rlog_clients.emplace(h, RouterLogClient_{ std::move(u8), 0 });
        }
    }
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return (HANDLE)h;
}

static WINAPI HANDLE tt_RouterLogRegisterW(LPCWSTR lpszSource)
{
    std::u16string w;
    bool oom = false;
    if (!tt_peek_guest_wstr(lpszSource, w, false, &oom) || w.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    std::string src = tt_u16_to_utf8(w);
    uintptr_t h = 0;
    {
        tt::SysvScopedLock lk(g_rt_mu);
        if (tt::try_hash_insert_probe(g_rlog_clients)) {
            h = g_next_rlog_id++;
            g_rlog_clients.emplace(h, RouterLogClient_{ std::move(src), 0 });
        }
    }
    if (!h) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    return (HANDLE)h;
}

static WINAPI void tt_RouterLogDeregisterA(HANDLE hLogHandle)
{
    if (!hLogHandle) return;
    tt::ScopedLock lk(g_rt_mu);
    g_rlog_clients.erase((uintptr_t)hLogHandle);
}

static WINAPI void tt_RouterLogDeregisterW(HANDLE hLogHandle)
{
    tt_RouterLogDeregisterA(hLogHandle);
}

static void rlog_bump_event(HANDLE hLogHandle)
{
    if (!hLogHandle) return;
    tt::SysvScopedLock lk(g_rt_mu);
    auto it = g_rlog_clients.find((uintptr_t)hLogHandle);
    if (it != g_rlog_clients.end()) it->second.event_count++;
}

static WINAPI void tt_RouterLogEventA(HANDLE hLogHandle, DWORD dwEventType, DWORD dwMessageId,
                                      DWORD dwSubStringCount, LPSTR *plpszSubStringArray, DWORD dwErrorCode)
{
    (void)dwEventType; (void)dwMessageId; (void)dwErrorCode;
    if (!hLogHandle || !probe_substr_array_a(dwSubStringCount, plpszSubStringArray)) return;
    rlog_bump_event(hLogHandle);
}

static WINAPI void tt_RouterLogEventW(HANDLE hLogHandle, DWORD dwEventType, DWORD dwMessageId,
                                      DWORD dwSubStringCount, LPWSTR *plpszSubStringArray, DWORD dwErrorCode)
{
    (void)dwEventType; (void)dwMessageId; (void)dwErrorCode;
    if (!hLogHandle || !probe_substr_array_w(dwSubStringCount, plpszSubStringArray)) return;
    rlog_bump_event(hLogHandle);
}

static WINAPI void tt_RouterLogEventDataA(HANDLE hLogHandle, DWORD dwEventType, DWORD dwMessageId,
                                          DWORD dwSubStringCount, LPSTR *plpszSubStringArray,
                                          DWORD dwDataBytes, BYTE *lpDataBytes)
{
    (void)dwEventType; (void)dwMessageId;
    if (!hLogHandle || !probe_substr_array_a(dwSubStringCount, plpszSubStringArray)) return;
    if (dwDataBytes > 0 && (!lpDataBytes || !tt_mem_readable(lpDataBytes, dwDataBytes))) return;
    rlog_bump_event(hLogHandle);
}

static WINAPI void tt_RouterLogEventDataW(HANDLE hLogHandle, DWORD dwEventType, DWORD dwMessageId,
                                          DWORD dwSubStringCount, LPWSTR *plpszSubStringArray,
                                          DWORD dwDataBytes, BYTE *lpDataBytes)
{
    (void)dwEventType; (void)dwMessageId;
    if (!hLogHandle || !probe_substr_array_w(dwSubStringCount, plpszSubStringArray)) return;
    if (dwDataBytes > 0 && (!lpDataBytes || !tt_mem_readable(lpDataBytes, dwDataBytes))) return;
    rlog_bump_event(hLogHandle);
}

static WINAPI void tt_RouterLogEventStringA(HANDLE hLogHandle, DWORD dwEventType, DWORD dwMessageId,
                                            DWORD dwSubStringCount, LPSTR *plpszSubStringArray,
                                            DWORD dwErrorCode, DWORD dwErrorIndex)
{
    (void)dwEventType; (void)dwMessageId; (void)dwErrorCode; (void)dwErrorIndex;
    if (!hLogHandle || !probe_substr_array_a(dwSubStringCount, plpszSubStringArray)) return;
    rlog_bump_event(hLogHandle);
}

static WINAPI void tt_RouterLogEventStringW(HANDLE hLogHandle, DWORD dwEventType, DWORD dwMessageId,
                                            DWORD dwSubStringCount, LPWSTR *plpszSubStringArray,
                                            DWORD dwErrorCode, DWORD dwErrorIndex)
{
    (void)dwEventType; (void)dwMessageId; (void)dwErrorCode; (void)dwErrorIndex;
    if (!hLogHandle || !probe_substr_array_w(dwSubStringCount, plpszSubStringArray)) return;
    rlog_bump_event(hLogHandle);
}

static WINAPI void tt_RouterLogEventValistExA(HANDLE hLogHandle, DWORD dwEventType, DWORD dwErrorCode,
                                              DWORD dwMessageId, LPCSTR ptszFormat, tt_va_list arglist)
{
    (void)dwEventType; (void)dwErrorCode; (void)dwMessageId;
    if (!hLogHandle) return;
    if (ptszFormat && !tt_safe_cstrnlen(ptszFormat, SIZE_MAX, nullptr)) return;
    if (ptszFormat) rt_format_vprintf_a(ptszFormat, arglist);
    rlog_bump_event(hLogHandle);
}

static WINAPI void tt_RouterLogEventValistExW(HANDLE hLogHandle, DWORD dwEventType, DWORD dwErrorCode,
                                              DWORD dwMessageId, LPCWSTR ptszFormat, tt_va_list arglist)
{
    (void)dwEventType; (void)dwErrorCode; (void)dwMessageId;
    if (!hLogHandle) return;
    if (ptszFormat && !tt_safe_cwcsnlen(ptszFormat, SIZE_MAX / sizeof(WCHAR), nullptr)) return;
    if (ptszFormat) rt_format_vprintf_w(ptszFormat, arglist);
    rlog_bump_event(hLogHandle);
}

static CDECL void tt_RouterLogEventExA(HANDLE hLogHandle, DWORD dwEventType, DWORD dwErrorCode,
                                       DWORD dwMessageId, LPCSTR ptszFormat, ...)
{
    tt_va_list ap;
    tt_va_start(ap, ptszFormat);
    tt_RouterLogEventValistExA(hLogHandle, dwEventType, dwErrorCode, dwMessageId, ptszFormat, ap);
    tt_va_end(ap);
}

static CDECL void tt_RouterLogEventExW(HANDLE hLogHandle, DWORD dwEventType, DWORD dwErrorCode,
                                       DWORD dwMessageId, LPCWSTR ptszFormat, ...)
{
    tt_va_list ap;
    tt_va_start(ap, ptszFormat);
    tt_RouterLogEventValistExW(hLogHandle, dwEventType, dwErrorCode, dwMessageId, ptszFormat, ap);
    tt_va_end(ap);
}

static WINAPI void tt_LogErrorA(DWORD dwMessageId, DWORD cNumberOfSubStrings, LPSTR *plpwsSubStrings, DWORD dwErrorCode)
{
    (void)dwMessageId; (void)dwErrorCode;
    if (!probe_substr_array_a(cNumberOfSubStrings, plpwsSubStrings)) return;
    if (__builtin_expect(tt_debug, 0))
        TT_TRACE("rtutils!LogErrorA(msg=%u, count=%u, err=%u)\n", (unsigned)dwMessageId, (unsigned)cNumberOfSubStrings, (unsigned)dwErrorCode);
}

static WINAPI void tt_LogErrorW(DWORD dwMessageId, DWORD cNumberOfSubStrings, LPWSTR *plpwsSubStrings, DWORD dwErrorCode)
{
    (void)dwMessageId; (void)dwErrorCode;
    if (!probe_substr_array_w(cNumberOfSubStrings, plpwsSubStrings)) return;
    if (__builtin_expect(tt_debug, 0))
        TT_TRACE("rtutils!LogErrorW(msg=%u, count=%u, err=%u)\n", (unsigned)dwMessageId, (unsigned)cNumberOfSubStrings, (unsigned)dwErrorCode);
}

static WINAPI void tt_LogEventA(DWORD wEventType, DWORD dwMessageId, DWORD cNumberOfSubStrings, LPSTR *plpwsSubStrings)
{
    (void)wEventType; (void)dwMessageId;
    if (!probe_substr_array_a(cNumberOfSubStrings, plpwsSubStrings)) return;
    if (__builtin_expect(tt_debug, 0))
        TT_TRACE("rtutils!LogEventA(type=%u, msg=%u, count=%u)\n", (unsigned)wEventType, (unsigned)dwMessageId, (unsigned)cNumberOfSubStrings);
}

static WINAPI void tt_LogEventW(DWORD wEventType, DWORD dwMessageId, DWORD cNumberOfSubStrings, LPWSTR *plpwsSubStrings)
{
    (void)wEventType; (void)dwMessageId;
    if (!probe_substr_array_w(cNumberOfSubStrings, plpwsSubStrings)) return;
    if (__builtin_expect(tt_debug, 0))
        TT_TRACE("rtutils!LogEventW(type=%u, msg=%u, count=%u)\n", (unsigned)wEventType, (unsigned)dwMessageId, (unsigned)cNumberOfSubStrings);
}

static WINAPI void tt_RouterAssert(LPSTR pszFailedAssertion, LPSTR pszFileName, DWORD dwLineNumber, LPSTR pszMessage)
{
    if (!__builtin_expect(tt_debug, 0)) return;
    std::string a, f, m;
    if (pszFailedAssertion) tt_peek_guest_astr(pszFailedAssertion, a);
    if (pszFileName) tt_peek_guest_astr(pszFileName, f);
    if (pszMessage) tt_peek_guest_astr(pszMessage, m);
    TT_TRACE("rtutils!RouterAssert(%s @ %s:%u): %s\n", a.c_str(), f.c_str(), (unsigned)dwLineNumber, m.c_str());
}

/* ---- rtutils: MprSetupProtocolEnum / Free ---- */

static WINAPI DWORD tt_MprSetupProtocolEnum(DWORD dwTransportId, BYTE **lplpBuffer, DWORD *lpdwEntriesRead)
{
    BYTE *zb = nullptr; DWORD zc = 0;
    if (!lplpBuffer || !lpdwEntriesRead ||
        !tt_probe_poke_copy(lplpBuffer, &zb, sizeof zb) ||
        !tt_probe_poke_copy(lpdwEntriesRead, &zc, sizeof zc))
        return ERROR_INVALID_PARAMETER;
    if (dwTransportId != 0x21u /* PID_IP */) return 0u;
    MPR_PROTOCOL_0_ *arr = (MPR_PROTOCOL_0_ *)tt_LocalAlloc(0x0040u /* LPTR */, 2u * sizeof(MPR_PROTOCOL_0_));
    if (!arr) return ERROR_NOT_ENOUGH_MEMORY;
    arr[0].dwProtocolId = 8u; /* PROTO_IP_RIP */
    const char16_t *p0 = u"IPRIP2";
    const char16_t *d0 = u"iprip2.dll";
    memcpy(arr[0].wszProtocol, p0, 7u * sizeof(WCHAR));
    memcpy(arr[0].wszDLLName, d0, 11u * sizeof(WCHAR));
    arr[1].dwProtocolId = 9999u; /* PROTO_IP_BOOTP */
    const char16_t *p1 = u"IPBOOTP";
    const char16_t *d1 = u"ipbootp.dll";
    memcpy(arr[1].wszProtocol, p1, 8u * sizeof(WCHAR));
    memcpy(arr[1].wszDLLName, d1, 12u * sizeof(WCHAR));
    {
        tt::SysvScopedLock lk(g_rt_mu);
        if (!tt::try_hash_insert_probe(g_mpr_proto_allocs)) {
            lk.unlock();
            tt_LocalFree(arr);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        g_mpr_proto_allocs.insert(arr);
    }
    BYTE *pub = (BYTE *)arr;
    DWORD cnt = 2u;
    if (!tt_probe_poke_copy(lplpBuffer, &pub, sizeof pub) || !tt_probe_poke_copy(lpdwEntriesRead, &cnt, sizeof cnt)) {
        bool owned = false;
        {
            tt::SysvScopedLock lk(g_rt_mu);
            owned = g_mpr_proto_allocs.erase(arr) > 0;
        }
        if (owned) tt_LocalFree(arr);
        return ERROR_INVALID_PARAMETER;
    }
    return 0u;
}

static WINAPI DWORD tt_MprSetupProtocolFree(LPVOID lpBuffer)
{
    if (!lpBuffer) return ERROR_INVALID_PARAMETER;
    bool owned = false;
    {
        tt::ScopedLock lk(g_rt_mu);
        owned = g_mpr_proto_allocs.erase(lpBuffer) > 0;
    }
    if (!owned) return ERROR_INVALID_PARAMETER;
    tt_LocalFree(lpBuffer);
    return 0u;
}

/* ---- rtutils: QueueWorkItem / SetIoCompletionProc ---- */

struct RtWorkThunk_ {
    RT_WORKERFUNCTION_ fn;
    PVOID ctx;
};

static WINAPI DWORD rt_work_trampoline(PVOID param)
{
    RtWorkThunk_ *t = (RtWorkThunk_ *)param;
    RT_WORKERFUNCTION_ fn = t->fn;
    PVOID ctx = t->ctx;
    delete t;
    fn(ctx);
    return 0;
}

static WINAPI DWORD tt_QueueWorkItem(RT_WORKERFUNCTION_ functionptr, PVOID context, BOOL serviceinalertablethread)
{
    if (!functionptr || !tt_code_callable((const void *)functionptr)) return ERROR_INVALID_PARAMETER;
    typedef BOOL (WINAPI *quwi_t)(DWORD (WINAPI *)(PVOID), PVOID, ULONG);
    auto fn = P4_API("kernel32", "QueueUserWorkItem", quwi_t);
    if (!fn) return ERROR_NOT_ENOUGH_MEMORY;
    RtWorkThunk_ *t = new (std::nothrow) RtWorkThunk_{ functionptr, context };
    if (!t) return ERROR_NOT_ENOUGH_MEMORY;
    ULONG flags = serviceinalertablethread ? 0x00000001u /* WT_EXECUTEINIOTHREAD */ : 0u;
    if (!fn(rt_work_trampoline, t, flags)) {
        delete t;
        DWORD err = tt_get_last_error();
        return err ? err : 31u /* ERROR_GEN_FAILURE */;
    }
    return 0u;
}

static WINAPI DWORD tt_SetIoCompletionProc(HANDLE FileHandle, RT_IO_COMPLETION_ CompletionProc)
{
    if (!FileHandle || FileHandle == INVALID_HANDLE_VALUE || !CompletionProc ||
        !tt_code_callable((const void *)CompletionProc))
        return ERROR_INVALID_PARAMETER;
    typedef BOOL (WINAPI *bind_io_t)(HANDLE, RT_IO_COMPLETION_, ULONG);
    auto fn = P4_API("kernel32", "BindIoCompletionCallback", bind_io_t);
    if (!fn) return ERROR_CALL_NOT_IMPLEMENTED;
    if (!fn(FileHandle, CompletionProc, 0)) {
        DWORD err = tt_get_last_error();
        return err ? err : ERROR_INVALID_HANDLE;
    }
    return 0u;
}

/* ---- rtutils: Wait Worker Thread / Event / Timer API (14 exports) ---- */

static WINAPI WT_EVENT_ENTRY_ *tt_CreateWaitEvent(HANDLE pEvent, void *lpEventAttributes,
                                                  BOOL bManualReset, BOOL bInitialState,
                                                  LPCWSTR lpName, BOOL bHighPriority,
                                                  RT_WORKERFUNCTION_ pFunction, PVOID pContext,
                                                  DWORD dwContextSz, BOOL bRunInServerContext)
{
    if (pEvent == INVALID_HANDLE_VALUE) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return nullptr;
    }
    if (dwContextSz > 0 && (!pContext || !tt_mem_readable(pContext, dwContextSz))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    HANDLE hEv = pEvent;
    BOOL own_ev = FALSE;
    if (!hEv) {
        typedef HANDLE (WINAPI *cev_w_t)(void *, BOOL, BOOL, LPCWSTR);
        auto cev = P4_API("kernel32", "CreateEventW", cev_w_t);
        if (!cev) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
        hEv = cev(lpEventAttributes, bManualReset, bInitialState, lpName);
        if (!hEv) return nullptr;
        own_ev = TRUE;
    }
    WT_EVENT_ENTRY_ *pee = (WT_EVENT_ENTRY_ *)tt_LocalAlloc(0x0040u /* LPTR */, sizeof(WT_EVENT_ENTRY_));
    if (!pee) {
        if (own_ev) {
            typedef BOOL (WINAPI *ch_t)(HANDLE);
            if (auto ch = P4_API("kernel32", "CloseHandle", ch_t)) ch(hEv);
        }
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    pee->ee_Event = hEv;
    pee->ee_bManualReset = bManualReset;
    pee->ee_bInitialState = bInitialState;
    pee->ee_bDeleteEvent = own_ev;
    pee->ee_bHighPriority = bHighPriority;
    rt_init_list_head(&pee->eeL_wi);
    rt_init_list_head(&pee->ee_ServerLinks);
    rt_init_list_head(&pee->ee_Links);
    pee->ee_RefCount = 1;
    WT_WORK_ITEM_ *wi = nullptr;
    void *wi_owned_ctx = nullptr;
    if (pFunction) {
        wi = (WT_WORK_ITEM_ *)tt_LocalAlloc(0x0040u, sizeof(WT_WORK_ITEM_));
        if (!wi) {
            tt_LocalFree(pee);
            if (own_ev) {
                typedef BOOL (WINAPI *ch_t)(HANDLE);
                if (auto ch = P4_API("kernel32", "CloseHandle", ch_t)) ch(hEv);
            }
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        wi->wi_Function = pFunction;
        wi->wi_ContextSz = dwContextSz;
        wi->wi_RunInServer = bRunInServerContext;
        wi->wiP_ee = pee;
        if (dwContextSz > 0) {
            wi_owned_ctx = tt_LocalAlloc(0x0040u, dwContextSz);
            if (!wi_owned_ctx) {
                tt_LocalFree(wi);
                tt_LocalFree(pee);
                if (own_ev) {
                    typedef BOOL (WINAPI *ch_t)(HANDLE);
                    if (auto ch = P4_API("kernel32", "CloseHandle", ch_t)) ch(hEv);
                }
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return nullptr;
            }
            memcpy(wi_owned_ctx, pContext, dwContextSz);
            wi->wi_Context = wi_owned_ctx;
        } else {
            wi->wi_Context = pContext;
        }
        rt_init_list_head(&wi->wi_ServerLinks);
        wi->wi_Links.Flink = &pee->eeL_wi;
        wi->wi_Links.Blink = pee->eeL_wi.Blink;
        pee->eeL_wi.Blink->Flink = &wi->wi_Links;
        pee->eeL_wi.Blink = &wi->wi_Links;
    }
    DWORD ev_id = 0;
    bool oom = false;
    {
        tt::SysvScopedLock lk(g_rt_mu);
        size_t need = 0, need_bi = 0;
        if (!tt::hash_insert_probe_bytes(g_wt_events, &need) ||
            (wi && (!tt::hash_insert_probe_bytes(g_wt_bindings, &need_bi) ||
                    __builtin_add_overflow(need, need_bi, &need))) ||
            !tt::try_alloc_probe(need)) {
            oom = true;
        } else {
            ev_id = g_next_wt_id++;
            g_wt_events.emplace(pee, WtEventMeta_{ own_ev ? hEv : nullptr });
            if (wi) g_wt_bindings.emplace(wi, WtBindingMeta_{ pee, wi_owned_ctx, false });
        }
    }
    if (oom) {
        if (wi_owned_ctx) tt_LocalFree(wi_owned_ctx);
        if (wi) tt_LocalFree(wi);
        tt_LocalFree(pee);
        if (own_ev) {
            typedef BOOL (WINAPI *ch_t)(HANDLE);
            if (auto ch = P4_API("kernel32", "CloseHandle", ch_t)) ch(hEv);
        }
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    pee->ee_EventId = ev_id;
    return pee;
}

static WINAPI WT_WORK_ITEM_ *tt_CreateWaitEventBinding(WT_EVENT_ENTRY_ *pee, RT_WORKERFUNCTION_ pFunction,
                                                       PVOID pContext, DWORD dwContextSz, BOOL bRunInServerContext)
{
    if (!pee || !pFunction) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (dwContextSz > 0 && (!pContext || !tt_mem_readable(pContext, dwContextSz))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    {
        tt::SysvScopedLock lk(g_rt_mu);
        if (!g_wt_events.count(pee)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return nullptr;
        }
    }
    WT_WORK_ITEM_ *wi = (WT_WORK_ITEM_ *)tt_LocalAlloc(0x0040u, sizeof(WT_WORK_ITEM_));
    if (!wi) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    wi->wi_Function = pFunction;
    wi->wi_ContextSz = dwContextSz;
    wi->wi_RunInServer = bRunInServerContext;
    wi->wiP_ee = pee;
    void *owned_ctx = nullptr;
    if (dwContextSz > 0) {
        owned_ctx = tt_LocalAlloc(0x0040u, dwContextSz);
        if (!owned_ctx) {
            tt_LocalFree(wi);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        memcpy(owned_ctx, pContext, dwContextSz);
        wi->wi_Context = owned_ctx;
    } else {
        wi->wi_Context = pContext;
    }
    rt_init_list_head(&wi->wi_ServerLinks);
    rt_init_list_head(&wi->wi_Links);
    bool attached = false;
    bool oom = false;
    {
        tt::SysvScopedLock lk(g_rt_mu);
        if (g_wt_events.count(pee)) {
            if (!tt::try_hash_insert_probe(g_wt_bindings)) {
                oom = true;
            } else {
                RT_LIST_ENTRY_ head{};
                if (tt_peek_copy(&head, &pee->eeL_wi, sizeof(head)) && head.Blink) {
                    RT_LIST_ENTRY_ *bl = head.Blink;
                    RT_LIST_ENTRY_ bl_val{};
                    if (tt_peek_copy(&bl_val, bl, sizeof(bl_val))) {
                        RT_LIST_ENTRY_ node = { &pee->eeL_wi, bl };
                        RT_LIST_ENTRY_ *new_node = &wi->wi_Links;
                        if (tt_poke_copy(&wi->wi_Links, &node, sizeof(node))) {
                            tt_poke_copy(&bl->Flink, &new_node, sizeof(new_node));
                            tt_poke_copy(&pee->eeL_wi.Blink, &new_node, sizeof(new_node));
                        }
                    }
                }
                g_wt_bindings[wi] = { pee, owned_ctx, false };
                attached = true;
            }
        }
    }
    if (!attached) {
        if (owned_ctx) tt_LocalFree(owned_ctx);
        tt_LocalFree(wi);
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    return wi;
}

static WINAPI WT_TIMER_ENTRY_ *tt_CreateWaitTimer(RT_WORKERFUNCTION_ pFunction, PVOID pContext,
                                                  DWORD dwContextSz, BOOL bRunInServerContext)
{
    if (!pFunction) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (dwContextSz > 0 && (!pContext || !tt_mem_readable(pContext, dwContextSz))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    WT_TIMER_ENTRY_ *pte = (WT_TIMER_ENTRY_ *)tt_LocalAlloc(0x0040u, sizeof(WT_TIMER_ENTRY_));
    if (!pte) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    pte->te_Function = pFunction;
    pte->te_ContextSz = dwContextSz;
    pte->te_RunInServer = bRunInServerContext;
    pte->te_Status = RT_TIMER_INACTIVE;
    void *owned_ctx = nullptr;
    if (dwContextSz > 0) {
        owned_ctx = tt_LocalAlloc(0x0040u, dwContextSz);
        if (!owned_ctx) {
            tt_LocalFree(pte);
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        memcpy(owned_ctx, pContext, dwContextSz);
        pte->te_Context = owned_ctx;
    } else {
        pte->te_Context = pContext;
    }
    rt_init_list_head(&pte->te_ServerLinks);
    rt_init_list_head(&pte->te_Links);
    DWORD tm_id = 0;
    bool oom = false;
    {
        tt::SysvScopedLock lk(g_rt_mu);
        if (!tt::try_hash_insert_probe(g_wt_timers)) {
            oom = true;
        } else {
            tm_id = g_next_wt_id++;
            g_wt_timers[pte] = { owned_ctx, false };
        }
    }
    if (oom) {
        if (owned_ctx) tt_LocalFree(owned_ctx);
        tt_LocalFree(pte);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    pte->te_TimerId = tm_id;
    return pte;
}

static WINAPI DWORD tt_RegisterWaitEventBinding(WT_WORK_ITEM_ *pwiWorkItem)
{
    if (!pwiWorkItem) return ERROR_INVALID_PARAMETER;
    tt::ScopedLock lk(g_rt_mu);
    auto it = g_wt_bindings.find(pwiWorkItem);
    if (it == g_wt_bindings.end() || !g_wt_events.count(it->second.owner))
        return ERROR_INVALID_PARAMETER;
    it->second.registered = true;
    return 0u;
}

static WINAPI DWORD tt_DeRegisterWaitEventBinding(WT_WORK_ITEM_ *pwiWorkItem)
{
    if (!pwiWorkItem) return ERROR_INVALID_PARAMETER;
    bool owned = false;
    void *owned_ctx = nullptr;
    {
        tt::SysvScopedLock lk(g_rt_mu);
        auto it = g_wt_bindings.find(pwiWorkItem);
        if (it != g_wt_bindings.end()) {
            RT_LIST_ENTRY_ links{};
            if (tt_peek_copy(&links, &pwiWorkItem->wi_Links, sizeof(links))) {
                RT_LIST_ENTRY_ *fl = links.Flink;
                RT_LIST_ENTRY_ *bl = links.Blink;
                if (fl && bl && fl != &pwiWorkItem->wi_Links && bl != &pwiWorkItem->wi_Links) {
                    RT_LIST_ENTRY_ fl_val{}, bl_val{};
                    if (tt_peek_copy(&fl_val, fl, sizeof(fl_val)) &&
                        tt_peek_copy(&bl_val, bl, sizeof(bl_val)) &&
                        bl_val.Flink == &pwiWorkItem->wi_Links &&
                        fl_val.Blink == &pwiWorkItem->wi_Links) {
                        tt_poke_copy(&bl->Flink, &fl, sizeof(fl));
                        tt_poke_copy(&fl->Blink, &bl, sizeof(bl));
                    }
                }
                RT_LIST_ENTRY_ self = { &pwiWorkItem->wi_Links, &pwiWorkItem->wi_Links };
                tt_poke_copy(&pwiWorkItem->wi_Links, &self, sizeof(self));
            }
            owned = true;
            owned_ctx = it->second.owned_ctx;
            g_wt_bindings.erase(it);
        }
    }
    if (!owned) return ERROR_INVALID_PARAMETER;
    if (owned_ctx) tt_LocalFree(owned_ctx);
    tt_LocalFree(pwiWorkItem);
    return 0u;
}

static WINAPI DWORD tt_DeRegisterWaitEventBindingSelf(WT_WORK_ITEM_ *pwiWorkItem)
{
    return tt_DeRegisterWaitEventBinding(pwiWorkItem);
}

static WINAPI DWORD tt_RegisterWaitEventsTimers(RT_LIST_ENTRY_ *pLEventsToAdd, RT_LIST_ENTRY_ *pLTimersToAdd)
{
    if (!pLEventsToAdd && !pLTimersToAdd) return ERROR_INVALID_PARAMETER;
    std::vector<WT_EVENT_ENTRY_ *> evs;
    std::vector<WT_TIMER_ENTRY_ *> tms;
    if (pLEventsToAdd) {
        if (!tt_mem_readable(pLEventsToAdd, sizeof(RT_LIST_ENTRY_))) return ERROR_INVALID_PARAMETER;
        RT_LIST_ENTRY_ *cur = pLEventsToAdd->Flink;
        for (int limit = 0; cur && cur != pLEventsToAdd && limit < 4096; limit++) {
            if (!tt_mem_readable(cur, sizeof(RT_LIST_ENTRY_))) return ERROR_INVALID_PARAMETER;
            evs.push_back((WT_EVENT_ENTRY_ *)((char *)cur - offsetof(WT_EVENT_ENTRY_, ee_Links)));
            cur = cur->Flink;
        }
    }
    if (pLTimersToAdd) {
        if (!tt_mem_readable(pLTimersToAdd, sizeof(RT_LIST_ENTRY_))) return ERROR_INVALID_PARAMETER;
        RT_LIST_ENTRY_ *cur = pLTimersToAdd->Flink;
        for (int limit = 0; cur && cur != pLTimersToAdd && limit < 4096; limit++) {
            if (!tt_mem_readable(cur, sizeof(RT_LIST_ENTRY_))) return ERROR_INVALID_PARAMETER;
            tms.push_back((WT_TIMER_ENTRY_ *)((char *)cur - offsetof(WT_TIMER_ENTRY_, te_Links)));
            cur = cur->Flink;
        }
    }
    tt::SysvScopedLock lk(g_rt_mu);
    size_t added = 0;
    for (size_t i = 0; i < evs.size(); ++i) {
        auto *ee = evs[i];
        if (!g_wt_events.count(ee) || g_wt_reg_events.count(ee)) continue;
        if (!tt::try_hash_insert_probe(g_wt_reg_events)) {
            for (size_t j = 0; j < added; ++j) g_wt_reg_events.erase(evs[j]);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        g_wt_reg_events.insert(ee);
        evs[added++] = ee;
    }
    for (auto *te : tms) {
        auto it = g_wt_timers.find(te);
        if (it != g_wt_timers.end()) it->second.registered = true;
    }
    return 0u;
}

static WINAPI DWORD tt_DeRegisterWaitEventsTimers(RT_LIST_ENTRY_ *pLEvents, RT_LIST_ENTRY_ *pLTimers)
{
    if (!pLEvents && !pLTimers) return ERROR_INVALID_PARAMETER;
    std::vector<WT_EVENT_ENTRY_ *> evs;
    std::vector<WT_TIMER_ENTRY_ *> tms;
    if (pLEvents) {
        if (!tt_mem_readable(pLEvents, sizeof(RT_LIST_ENTRY_))) return ERROR_INVALID_PARAMETER;
        RT_LIST_ENTRY_ *cur = pLEvents->Flink;
        for (int limit = 0; cur && cur != pLEvents && limit < 4096; limit++) {
            if (!tt_mem_readable(cur, sizeof(RT_LIST_ENTRY_))) return ERROR_INVALID_PARAMETER;
            evs.push_back((WT_EVENT_ENTRY_ *)((char *)cur - offsetof(WT_EVENT_ENTRY_, ee_Links)));
            cur = cur->Flink;
        }
    }
    if (pLTimers) {
        if (!tt_mem_readable(pLTimers, sizeof(RT_LIST_ENTRY_))) return ERROR_INVALID_PARAMETER;
        RT_LIST_ENTRY_ *cur = pLTimers->Flink;
        for (int limit = 0; cur && cur != pLTimers && limit < 4096; limit++) {
            if (!tt_mem_readable(cur, sizeof(RT_LIST_ENTRY_))) return ERROR_INVALID_PARAMETER;
            tms.push_back((WT_TIMER_ENTRY_ *)((char *)cur - offsetof(WT_TIMER_ENTRY_, te_Links)));
            cur = cur->Flink;
        }
    }
    {
        tt::SysvScopedLock lk(g_rt_mu);
        for (auto *ee : evs) g_wt_reg_events.erase(ee);
        for (auto *te : tms) {
            auto it = g_wt_timers.find(te);
            if (it != g_wt_timers.end()) {
                it->second.registered = false;
                DWORD st = RT_TIMER_INACTIVE;
                tt_poke_copy(&te->te_Status, &st, sizeof(st));
            }
        }
    }
    return 0u;
}

static WINAPI DWORD tt_DeRegisterWaitEventsTimersSelf(RT_LIST_ENTRY_ *pLEvents, RT_LIST_ENTRY_ *pLTimers)
{
    return tt_DeRegisterWaitEventsTimers(pLEvents, pLTimers);
}

static WINAPI DWORD tt_UpdateWaitTimer(WT_TIMER_ENTRY_ *pte, int64_t *time)
{
    if (!pte || !time || !tt_mem_readable(time, sizeof(int64_t)) ||
        !tt_mem_writable(pte, sizeof(WT_TIMER_ENTRY_)))
        return ERROR_INVALID_PARAMETER;
    int64_t tval = 0;
    memcpy(&tval, time, sizeof(int64_t));
    {
        tt::SysvScopedLock lk(g_rt_mu);
        if (!g_wt_timers.count(pte)) return ERROR_INVALID_PARAMETER;
        DWORD st = RT_TIMER_ACTIVE;
        if (!tt_poke_copy(&pte->te_Timeout, &tval, sizeof(tval)) ||
            !tt_poke_copy(&pte->te_Status, &st, sizeof(st)))
            return ERROR_INVALID_PARAMETER;
    }
    return 0u;
}

static WINAPI void tt_WTFreeEvent(WT_EVENT_ENTRY_ *peeEvent)
{
    if (!peeEvent) return;
    HANDLE owned_ev = nullptr;
    bool first = true;
    for (;;) {
        std::pair<WT_WORK_ITEM_ *, void *> batch[32];
        size_t n = 0;
        {
            tt::SysvScopedLock lk(g_rt_mu);
            if (first) {
                g_wt_reg_events.erase(peeEvent);
                auto eit = g_wt_events.find(peeEvent);
                if (eit == g_wt_events.end()) return;
                owned_ev = eit->second.owned_event;
                g_wt_events.erase(eit);
                first = false;
            }
            for (auto it = g_wt_bindings.begin(); it != g_wt_bindings.end() && n < 32; ) {
                if (it->second.owner == peeEvent) {
                    batch[n++] = { it->first, it->second.owned_ctx };
                    it = g_wt_bindings.erase(it);
                } else {
                    ++it;
                }
            }
        }
        for (size_t i = 0; i < n; ++i) {
            if (batch[i].second) tt_LocalFree(batch[i].second);
            tt_LocalFree(batch[i].first);
        }
        if (n < 32) break;
    }
    if (owned_ev) {
        typedef BOOL (WINAPI *ch_t)(HANDLE);
        if (auto ch = P4_API("kernel32", "CloseHandle", ch_t)) ch(owned_ev);
    }
    tt_LocalFree(peeEvent);
}

static WINAPI void tt_WTFreeTimer(WT_TIMER_ENTRY_ *pteTimer)
{
    if (!pteTimer) return;
    void *owned_ctx = nullptr;
    {
        tt::SysvScopedLock lk(g_rt_mu);
        auto it = g_wt_timers.find(pteTimer);
        if (it == g_wt_timers.end()) return;
        owned_ctx = it->second.owned_ctx;
        g_wt_timers.erase(it);
    }
    if (owned_ctx) tt_LocalFree(owned_ctx);
    tt_LocalFree(pteTimer);
}

static WINAPI void tt_DebugPrintWaitWorkerThreads(DWORD dwDebugLevel)
{
    if (!__builtin_expect(tt_debug, 0)) return;
    size_t nev = 0, ntm = 0, nbd = 0;
    {
        tt::ScopedLock lk(g_rt_mu);
        nev = g_wt_events.size();
        ntm = g_wt_timers.size();
        nbd = g_wt_bindings.size();
    }
    TT_TRACE("rtutils!DebugPrintWaitWorkerThreads(lvl=%u): events=%zu timers=%zu bindings=%zu\n",
             (unsigned)dwDebugLevel, nev, ntm, nbd);
}

/* ---- winbrand (14 exports) ---- */

static WINAPI LPWSTR tt_BrandingFormatStringForEdition(LPCWSTR pszFormat, LPCWSTR pszEdition, DWORD dwFlags)
{
    (void)dwFlags;
    std::u16string fmt, ed, out;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszFormat, fmt, false, &oom) ||
        !tt_peek_guest_wstr(pszEdition, ed, true, &oom)) {
        if (oom) tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    if (!winbrand_format_impl(fmt, ed, out)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    return alloc_global_wstr(out);
}

static WINAPI int tt_BrandingLoadString(LPCWSTR pszBrand, UINT uID, LPWSTR lpBuffer, int cchBufferMax)
{
    std::u16string brand;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszBrand, brand, false, &oom) || brand.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return 0;
    }
    return winbrand_copy_out(winbrand_string_for_id(uID, u""), lpBuffer, cchBufferMax);
}

static WINAPI int tt_BrandingLoadStringForEdition(LPCWSTR pszBrand, UINT uID, LPCWSTR pszEdition,
                                                  LPWSTR lpBuffer, int cchBufferMax, DWORD dwFlags)
{
    (void)dwFlags;
    std::u16string brand, ed;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszBrand, brand, false, &oom) || brand.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return 0;
    }
    if (!tt_peek_guest_wstr(pszEdition, ed, true, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return 0;
    }
    return winbrand_copy_out(winbrand_string_for_id(uID, ed), lpBuffer, cchBufferMax);
}

static WINAPI int tt_BrandingLoadNeutralStringForEdition(LPCWSTR pszBrand, UINT uID, LPCWSTR pszEdition,
                                                         LPWSTR lpBuffer, int cchBufferMax)
{
    return tt_BrandingLoadStringForEdition(pszBrand, uID, pszEdition, lpBuffer, cchBufferMax, 0);
}

static WINAPI HANDLE tt_BrandingLoadImage(LPCWSTR pszBrand, UINT uID, UINT type, int cx, int cy, UINT fuLoad)
{
    (void)uID; (void)fuLoad;
    std::u16string brand;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszBrand, brand, false, &oom) || brand.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    if (type == 0u /* IMAGE_BITMAP */) {
        int w = cx > 0 ? cx : 32;
        int h = cy > 0 ? cy : 32;
        typedef HANDLE (WINAPI *cbmp_t)(int, int, UINT, UINT, const void *);
        auto fn = P4_API("gdi32", "CreateBitmap", cbmp_t);
        return fn ? fn(w, h, 1, 32, nullptr) : nullptr;
    }
    if (type == 1u /* IMAGE_ICON */) {
        typedef HICON (WINAPI *licon_t)(HINSTANCE, LPCWSTR);
        auto fn = P4_API("user32", "LoadIconW", licon_t);
        return fn ? (HANDLE)fn(nullptr, (LPCWSTR)(uintptr_t)32512u /* IDI_APPLICATION */) : nullptr;
    }
    if (type == 2u /* IMAGE_CURSOR */) {
        typedef HCURSOR (WINAPI *lcur_t)(HINSTANCE, LPCWSTR);
        auto fn = P4_API("user32", "LoadCursorW", lcur_t);
        return fn ? (HANDLE)fn(nullptr, (LPCWSTR)(uintptr_t)32512u /* IDC_ARROW */) : nullptr;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return nullptr;
}

static WINAPI HANDLE tt_BrandingLoadBitmap(LPCWSTR pszBrand, UINT uID)
{
    return tt_BrandingLoadImage(pszBrand, uID, 0u, 0, 0, 0);
}

static WINAPI HICON tt_BrandingLoadIcon(LPCWSTR pszBrand, UINT uID)
{
    return (HICON)tt_BrandingLoadImage(pszBrand, uID, 1u, 0, 0, 0);
}

static WINAPI HCURSOR tt_BrandingLoadCursor(LPCWSTR pszBrand, UINT uID)
{
    return (HCURSOR)tt_BrandingLoadImage(pszBrand, uID, 2u, 0, 0, 0);
}

static WINAPI HINSTANCE tt_GetHinstanceByNamespace(LPCWSTR pszNamespace)
{
    std::u16string ns;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszNamespace, ns, false, &oom) || ns.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return nullptr;
    }
    typedef HMODULE (WINAPI *gmhw_t)(LPCWSTR);
    auto fn = P4_API("kernel32", "GetModuleHandleW", gmhw_t);
    return fn ? (HINSTANCE)fn((LPCWSTR)u"winbrand.dll") : nullptr;
}

static HRESULT winbrand_build_eula_path(const std::u16string &root, const std::u16string &ed,
                                        const std::u16string &chan, const std::u16string &lang,
                                        LPWSTR *ppszPath)
{
    if (!ppszPath || !tt_mem_writable(ppszPath, sizeof(LPWSTR))) return E_INVALIDARG;
    *ppszPath = nullptr;
    std::u16string base = root.empty() ? std::u16string(u"C:\\Windows\\System32") : root;
    std::u16string l    = lang.empty() ? std::u16string(u"en-US") : lang;
    std::u16string ch   = chan.empty() ? std::u16string(u"Retail") : chan;
    std::u16string e    = ed.empty()   ? std::u16string(u"Professional") : ed;
    std::u16string full = base + u"\\" + l + u"\\Licenses\\" + ch + u"\\" + e + u"\\license.rtf";
    LPWSTR out = alloc_local_wstr(full);
    if (!out) return E_OUTOFMEMORY;
    *ppszPath = out;
    return S_OK;
}

static WINAPI HRESULT tt_GetInstalledEULAPath(LPWSTR *ppszPath)
{
    return winbrand_build_eula_path(u"", u"", u"", u"", ppszPath);
}

static WINAPI HRESULT tt_GetEULAInCurrentUILanguage(LPWSTR *ppszPath)
{
    return winbrand_build_eula_path(u"", u"", u"", u"en-US", ppszPath);
}

static WINAPI HRESULT tt_GetEULAFile(LPCWSTR pszEdition, LPCWSTR pszChannel, LPCWSTR pszLang,
                                     DWORD dwFlags, LPWSTR *ppszPath)
{
    (void)dwFlags;
    if (!ppszPath || !tt_mem_writable(ppszPath, sizeof(LPWSTR))) return E_INVALIDARG;
    *ppszPath = nullptr;
    std::u16string ed, ch, lg;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszEdition, ed, true, &oom) ||
        !tt_peek_guest_wstr(pszChannel, ch, true, &oom) ||
        !tt_peek_guest_wstr(pszLang, lg, true, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    return winbrand_build_eula_path(u"", ed, ch, lg, ppszPath);
}

static WINAPI HRESULT tt_GetEULAFileEx(LPCWSTR pszRoot, LPCWSTR pszEdition, LPCWSTR pszChannel,
                                       LPCWSTR pszLang, DWORD dwFlags, LPWSTR *ppszPath)
{
    (void)dwFlags;
    if (!ppszPath || !tt_mem_writable(ppszPath, sizeof(LPWSTR))) return E_INVALIDARG;
    *ppszPath = nullptr;
    std::u16string root, ed, ch, lg;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszRoot, root, true, &oom) ||
        !tt_peek_guest_wstr(pszEdition, ed, true, &oom) ||
        !tt_peek_guest_wstr(pszChannel, ch, true, &oom) ||
        !tt_peek_guest_wstr(pszLang, lg, true, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    return winbrand_build_eula_path(root, ed, ch, lg, ppszPath);
}

static WINAPI HRESULT tt_InstallEULA(LPCWSTR pszSource, LPCWSTR pszDest, LPCWSTR pszEdition, DWORD dwFlags)
{
    (void)dwFlags;
    std::u16string src, dst, ed;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszSource, src, false, &oom) || src.empty())
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (!tt_peek_guest_wstr(pszDest, dst, true, &oom) ||
        !tt_peek_guest_wstr(pszEdition, ed, true, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    return S_OK;
}

/* ---- pidgen (5 exports) ---- */

static WINAPI BOOL tt_PIDGenA(LPSTR lpstrSecureCdKey, LPCSTR lpstrMpc, LPCSTR lpstrSku, LPCSTR lpstrOemId,
                              LPSTR lpstrLocal24, BYTE *lpbPublicKey, DWORD dwcbPublicKey, DWORD dwKeyIdx,
                              BOOL fOem, LPSTR lpstrPid2, BYTE *lpbPid3, DWORD *lpdwSeq,
                              BOOL *pfCCP, BOOL *pfPSS)
{
    (void)lpstrLocal24; (void)dwKeyIdx;
    std::string key, mpc, sku, oem;
    if (!tt_peek_guest_astr(lpstrSecureCdKey, key) || !pidgen_is_valid_key(key)) return FALSE;
    if (!tt_peek_guest_astr(lpstrMpc, mpc, true)) return FALSE;
    if (!tt_peek_guest_astr(lpstrSku, sku, true)) return FALSE;
    if (!tt_peek_guest_astr(lpstrOemId, oem, true)) return FALSE;
    if (dwcbPublicKey > 0 && (!lpbPublicKey || !tt_mem_readable(lpbPublicKey, dwcbPublicKey))) return FALSE;
    if (lpstrPid2 && !tt_mem_writable(lpstrPid2, 24u)) return FALSE;
    char pid2[24] = {};
    if (!pidgen_fill_outputs(key, mpc, fOem || !oem.empty(), pid2, lpbPid3, lpdwSeq, pfCCP, pfPSS))
        return FALSE;
    if (lpstrPid2) memcpy(lpstrPid2, pid2, 24u);
    return TRUE;
}

static WINAPI BOOL tt_PIDGenW(LPWSTR lpstrSecureCdKey, LPCWSTR lpstrMpc, LPCWSTR lpstrSku, LPCWSTR lpstrOemId,
                              LPWSTR lpstrLocal24, BYTE *lpbPublicKey, DWORD dwcbPublicKey, DWORD dwKeyIdx,
                              BOOL fOem, LPWSTR lpstrPid2, BYTE *lpbPid3, DWORD *lpdwSeq,
                              BOOL *pfCCP, BOOL *pfPSS)
{
    (void)lpstrLocal24; (void)dwKeyIdx;
    std::u16string wkey, wmpc, wsku, woem;
    if (!tt_peek_guest_wstr(lpstrSecureCdKey, wkey)) return FALSE;
    std::string key = tt_u16_to_utf8(wkey);
    if (!pidgen_is_valid_key(key)) return FALSE;
    if (!tt_peek_guest_wstr(lpstrMpc, wmpc, true)) return FALSE;
    if (!tt_peek_guest_wstr(lpstrSku, wsku, true)) return FALSE;
    if (!tt_peek_guest_wstr(lpstrOemId, woem, true)) return FALSE;
    if (dwcbPublicKey > 0 && (!lpbPublicKey || !tt_mem_readable(lpbPublicKey, dwcbPublicKey))) return FALSE;
    if (lpstrPid2 && !tt_mem_writable(lpstrPid2, 24u * sizeof(WCHAR))) return FALSE;
    char pid2[24] = {};
    if (!pidgen_fill_outputs(key, tt_u16_to_utf8(wmpc), fOem || !woem.empty(), pid2, lpbPid3, lpdwSeq, pfCCP, pfPSS))
        return FALSE;
    if (lpstrPid2) {
        for (size_t i = 0; i < 24u; i++) lpstrPid2[i] = (WCHAR)(unsigned char)pid2[i];
    }
    return TRUE;
}

static WINAPI BOOL tt_SetupPIDGenA(LPSTR lpstrSecureCdKey, LPCSTR lpstrRpc, LPCSTR lpstrSku, BOOL fOem,
                                   LPSTR lpstrPid2, BYTE *lpbPid3, BOOL *pfCCP)
{
    return tt_PIDGenA(lpstrSecureCdKey, lpstrRpc, lpstrSku, fOem ? "OEM" : nullptr,
                      nullptr, nullptr, 0, 0, fOem, lpstrPid2, lpbPid3, nullptr, pfCCP, nullptr);
}

static WINAPI BOOL tt_SetupPIDGenW(LPWSTR lpstrSecureCdKey, LPCWSTR lpstrRpc, LPCWSTR lpstrSku, BOOL fOem,
                                   LPWSTR lpstrPid2, BYTE *lpbPid3, BOOL *pfCCP)
{
    return tt_PIDGenW(lpstrSecureCdKey, lpstrRpc, lpstrSku, fOem ? (LPCWSTR)u"OEM" : nullptr,
                      nullptr, nullptr, 0, 0, fOem, lpstrPid2, lpbPid3, nullptr, pfCCP, nullptr);
}

static WINAPI DWORD tt_VerifyPIDSequenceW(BOOL fOem, DWORD dwSeq, LPCWSTR pszSKU)
{
    (void)fOem;
    std::u16string sku;
    bool oom = false;
    if (!tt_peek_guest_wstr(pszSKU, sku, false, &oom) || sku.empty() || dwSeq == 0)
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    return 0u;
}

/* ---- odbc32 (4 exports) & odbccu32 (1 export) ---- */

static WINAPI BOOL tt_ODBSetTryWaitValue(DWORD val)
{
    typedef BOOL (WINAPI *set_tw_t)(DWORD);
    auto fn = P4_API("odbc32", "ODBCSetTryWaitValue", set_tw_t);
    return fn ? fn(val) : FALSE;
}

static WINAPI short tt_ReleaseCLStmtResources(void *hstmt)
{
    if (!hstmt) return -2 /* SQL_INVALID_HANDLE */;
    typedef short (WINAPI *free_stmt_t)(void *, unsigned short);
    auto fn = P4_API("odbccu32", "SQLFreeStmt", free_stmt_t);
    return fn ? fn(hstmt, 0 /* SQL_CLOSE */) : 0 /* SQL_SUCCESS */;
}

/* ---- winsqlite3 (2 exports) ---- */

static WINAPI int tt_sqlite3_win32_is_nt(void)
{
    return 1;
}

/* ---- mmcndmgr (2 exports) ---- */

static WINAPI HRESULT tt_CreateExecutivePlatform(void **ppOut)
{
    if (!ppOut || !tt_mem_writable(ppOut, sizeof(void *))) return E_POINTER;
    *ppOut = nullptr;
    auto *obj = new (std::nothrow) MmcExecutivePlatform();
    if (!obj) return E_OUTOFMEMORY;
    *ppOut = static_cast<tt::IUnknown *>(obj);
    return S_OK;
}

static WINAPI void *tt_GetAllocCounters(void)
{
    return mmc_alloc_counters();
}

/* ---- gameux (1 export) ---- */

static WINAPI void tt_GameUxShimW(HWND hwnd, HINSTANCE hinst, LPWSTR lpszCmdLine, int nCmdShow)
{
    (void)hwnd; (void)hinst; (void)nCmdShow;
    if (!__builtin_expect(tt_debug, 0) || !lpszCmdLine) return;
    std::u16string cmd;
    if (!tt_peek_guest_wstr(lpszCmdLine, cmd)) return;
    std::string u8 = tt_u16_to_utf8(cmd);
    TT_TRACE("gameux!GameUxShimW(%s)\n", u8.c_str());
}

} // extern "C"

TT_EXPORTS("rtutils", rtutils_tail_w1,
    TT_X(CreateWaitEvent),
    TT_X(CreateWaitEventBinding),
    TT_X(CreateWaitTimer),
    TT_X(DeRegisterWaitEventBinding),
    TT_X(DeRegisterWaitEventBindingSelf),
    TT_X(DeRegisterWaitEventsTimers),
    TT_X(DeRegisterWaitEventsTimersSelf),
    TT_X(DebugPrintWaitWorkerThreads),
    TT_X(LogErrorA),
    TT_X(LogErrorW),
    TT_X(LogEventA),
    TT_X(LogEventW),
    TT_X(MprSetupProtocolEnum),
    TT_X(MprSetupProtocolFree),
    TT_X(QueueWorkItem),
    TT_X(RegisterWaitEventBinding),
    TT_X(RegisterWaitEventsTimers),
    TT_X(RouterAssert),
    TT_X(RouterLogDeregisterA),
    TT_X(RouterLogDeregisterW),
    TT_X(RouterLogEventA),
    TT_X(RouterLogEventDataA),
    TT_X(RouterLogEventDataW),
    TT_X(RouterLogEventExA),
    TT_X(RouterLogEventExW),
    TT_X(RouterLogEventStringA),
    TT_X(RouterLogEventStringW),
    TT_X(RouterLogEventValistExA),
    TT_X(RouterLogEventValistExW),
    TT_X(RouterLogEventW),
    TT_X(RouterLogRegisterA),
    TT_X(RouterLogRegisterW),
    TT_X(SetIoCompletionProc),
    TT_X(TraceDumpExA),
    TT_X(TraceDumpExW),
    TT_X(TraceGetConsoleA),
    TT_X(TraceGetConsoleW),
    TT_X(TracePrintfA),
    TT_X(TracePrintfExA),
    TT_X(TracePrintfExW),
    TT_X(TracePrintfW),
    TT_X(TraceVprintfExA),
    TT_X(TraceVprintfExW),
    TT_X(UpdateWaitTimer),
    TT_X(WTFreeEvent),
    TT_X(WTFreeTimer))

TT_EXPORTS("winbrand", winbrand_tail_w1,
    TT_X(BrandingFormatStringForEdition),
    TT_X(BrandingLoadBitmap),
    TT_X(BrandingLoadCursor),
    TT_X(BrandingLoadIcon),
    TT_X(BrandingLoadImage),
    TT_X(BrandingLoadNeutralStringForEdition),
    TT_X(BrandingLoadString),
    TT_X(BrandingLoadStringForEdition),
    TT_X(GetEULAFile),
    TT_X(GetEULAFileEx),
    TT_X(GetEULAInCurrentUILanguage),
    TT_X(GetHinstanceByNamespace),
    { "GetHinstanceByNameSpace", (void *)tt_GetHinstanceByNamespace },
    TT_X(GetInstalledEULAPath),
    TT_X(InstallEULA))

TT_EXPORTS("pidgen", pidgen_tail_w1,
    TT_X(PIDGenA),
    TT_X(PIDGenW),
    TT_X(SetupPIDGenA),
    TT_X(SetupPIDGenW),
    TT_X(VerifyPIDSequenceW))

TT_EXPORTS("odbc32", odbc32_tail_w1,
    TT_X(ODBSetTryWaitValue)
#ifdef __x86_64__
    , { "ODBCSharedPerfMon",   (void *)&g_odbc_shared_perf_mon },
    { "ODBCSharedTraceFlag", (void *)&g_odbc_shared_trace_flag },
    { "ODBCSharedVSFlag",    (void *)&g_odbc_shared_vs_flag }
#endif
)

TT_EXPORTS("odbccu32", odbccu32_tail_w1,
    TT_X(ReleaseCLStmtResources))

TT_EXPORTS("winsqlite3", winsqlite3_tail_w1,
    TT_X(sqlite3_win32_is_nt)
#ifdef __x86_64__
    , { "sqlite3_unsupported_selecttrace", (void *)&g_sqlite3_unsupported_selecttrace }
#endif
)

#ifndef __x86_64__
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
struct TailW1LowData {
    DWORD odbc_perf_mon;
    DWORD odbc_trace_flag;
    DWORD odbc_vs_flag;
    int sqlite3_selecttrace;
};
static tt_export odbc32_tail_data_exp[3];
static tt_export_table odbc32_tail_data_tab = { "odbc32", odbc32_tail_data_exp, 3, NULL };
static tt_export winsqlite3_tail_data_exp[1];
static tt_export_table winsqlite3_tail_data_tab = { "winsqlite3", winsqlite3_tail_data_exp, 1, NULL };
__attribute__((constructor)) static void tail_w1_data_init(void)
{
    auto *d = static_cast<TailW1LowData *>(tt_low_data_alloc(sizeof(TailW1LowData), alignof(TailW1LowData)));
    if (!d) return;
    memset(d, 0, sizeof(*d));
    odbc32_tail_data_exp[0] = { "ODBCSharedPerfMon",   (void *)&d->odbc_perf_mon };
    odbc32_tail_data_exp[1] = { "ODBCSharedTraceFlag", (void *)&d->odbc_trace_flag };
    odbc32_tail_data_exp[2] = { "ODBCSharedVSFlag",    (void *)&d->odbc_vs_flag };
    tt_register_exports(&odbc32_tail_data_tab);
    winsqlite3_tail_data_exp[0] = { "sqlite3_unsupported_selecttrace", (void *)&d->sqlite3_selecttrace };
    tt_register_exports(&winsqlite3_tail_data_tab);
}
#endif

TT_EXPORTS("mmcndmgr", mmcndmgr_tail_w1,
    TT_X(CreateExecutivePlatform),
    TT_X(GetAllocCounters),
    { "_GetAllocCounters@0", (void *)tt_GetAllocCounters })

TT_EXPORTS("gameux", gameux_tail_w1,
    TT_X(GameUxShimW))
