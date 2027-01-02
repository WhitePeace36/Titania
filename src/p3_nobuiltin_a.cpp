/*
 * P3 no-builtin DLL batch 1 (270 exports across 5 isolated system DLLs):
 *   1. wdscore.dll  (95 exports): Windows Deployment Services logging, partial messages,
 *                                 task stacks, collections, blackboard, and pub/sub work queues.
 *   2. regapi.dll   (69 exports): Remote Desktop / Terminal Services registry config store
 *                                 (server handles, WinStations, PD/WD/CD, user configs, policies).
 *   3. feclient.dll (50 exports): EFS File Encryption Client & Enterprise Data Protection (EDP).
 *   4. drmclien.dll (28 exports): Windows Media DRM Client v1/v2 & CDRMLiteCrypto.
 *   5. odbcbcp.dll  (28 exports): SQL Server ODBC Bulk Copy Program (BCP) & server enum.
 */
#include "titania.h"
#include "util/code_ptr.h"
#include "util/fd_io.h"
#include "util/file_save.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/k32_alloc.h"
#include "util/read_once.h"
#include "util/readlink_str.h"
#include "util/retire_drain.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "com.h"
#include "nls.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <cstdint>
#include <deque>
#include <list>
#include <map>
#include <memory>
#include <new>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

extern int tt_dbg_vsnprintf(char *buf, size_t size, const char *fmt, const void *args);

/* Exported globals for wdscore.dll (non-code data exports in synthetic PE EAT). */
#ifdef __x86_64__
static HMODULE g_wdscore_Kernel32 = nullptr;
static BOOL g_wdscore_bEnableDiagnosticMode = TRUE;
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
struct WdscoreLowData {
    HMODULE kernel32;
    BOOL enable_diag;
};
static WdscoreLowData *g_wdscore_low = nullptr;
static WdscoreLowData *wdscore_low_data(void)
{
    WdscoreLowData *cur = __atomic_load_n(&g_wdscore_low, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<WdscoreLowData *>(tt_low_data_alloc(sizeof(WdscoreLowData), alignof(WdscoreLowData)));
    if (!p) return nullptr;
    p->kernel32 = nullptr;
    p->enable_diag = TRUE;
    WdscoreLowData *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_wdscore_low, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif

namespace {

constexpr DWORD kErrSuccess = 0;
constexpr DWORD kErrFileNotFound = 2;
constexpr DWORD kErrPathNotFound = 3;
constexpr DWORD kErrAccessDenied = 5;
constexpr DWORD kErrInvalidHandle = 6;
constexpr DWORD kErrNotEnoughMemory = 8;
constexpr DWORD kErrReadFault = 30;
constexpr DWORD kErrWriteFault = 29;
constexpr DWORD kErrNotSupported = 50;
constexpr DWORD kErrInvalidParameter = 87;
constexpr DWORD kErrInsufficientBuffer = 122;
constexpr DWORD kErrAlreadyExists = 183;
constexpr DWORD kErrMoreData = 234;
constexpr DWORD kErrNoMoreItems = 259;
constexpr DWORD kErrNotFound = 1168;
constexpr DWORD kErrNoUserKeys = 6006;
constexpr DWORD kErrFileNotEncrypted = 6007;

constexpr HRESULT kEHandle = (HRESULT)0x80070006u;
constexpr HRESULT kEAbort  = (HRESULT)0x80004004u;
constexpr HRESULT kDrmENoLicense = (HRESULT)0xC00D2711u;
constexpr HRESULT kDrmERightsNotAvailable = (HRESULT)0xC00D2712u;

static inline HRESULT hr_from_win32(DWORD err)
{
    if (err == 0) return S_OK;
    return (HRESULT)(0x80070000u | (err & 0xFFFFu));
}

static bool read_cstr(const char *p, size_t max_chars, std::string *out)
{
    (void)max_chars;
    return out && tt_peek_guest_astr(p, *out);
}

static bool read_wstr(const WCHAR *p, size_t max_chars, std::u16string *out)
{
    (void)max_chars;
    return out && tt_peek_guest_wstr(p, *out);
}

static std::u16string to_lower_w(const std::u16string &s)
{
    std::u16string out;
    if (!tt::try_str_reserve(out, s.size())) return out;
    for (char16_t ch : s) out.push_back((char16_t)tt_downcase16_hot((WCHAR)ch));
    return out;
}

static bool write_cstr_checked(const std::string &s, char *dst, size_t cap)
{
    if (!dst || cap == 0 || !tt_mem_writable(dst, cap)) return false;
    size_t n = std::min(s.size(), cap - 1);
    char nul = '\0';
    if ((n && !tt_poke_copy(dst, s.data(), n)) || !tt_poke_copy(dst + n, &nul, 1)) return false;
    return s.size() < cap;
}

static bool write_wstr_checked(const std::u16string &s, WCHAR *dst, size_t cap)
{
    if (!dst || cap == 0 || !tt_probe_write_array(dst, cap, sizeof(WCHAR))) return false;
    size_t n = std::min(s.size(), cap - 1);
    WCHAR nul = 0;
    if ((n && !tt_poke_copy(dst, s.data(), n * sizeof(WCHAR))) || !tt_poke_copy(dst + n, &nul, sizeof(nul))) return false;
    return s.size() < cap;
}

static void refresh_kernel32_handle()
{
#ifdef __x86_64__
    if (g_wdscore_Kernel32) return;
    typedef HMODULE (WINAPI *gmha_t)(const char *);
    static void *s_;
    auto fn = (gmha_t)tt_cached_builtin(&s_, "kernel32", "GetModuleHandleA");
    if (fn) g_wdscore_Kernel32 = fn("kernel32.dll");
#else
    WdscoreLowData *d = wdscore_low_data();
    if (!d || d->kernel32) return;
    typedef HMODULE (WINAPI *gmha_t)(const char *);
    static void *s_;
    auto fn = (gmha_t)tt_cached_builtin(&s_, "kernel32", "GetModuleHandleA");
    if (fn) d->kernel32 = fn("kernel32.dll");
#endif
}

static DWORD check_win_path_exists(const std::u16string &wpath, std::string *unix_out)
{
    if (wpath.empty()) return kErrInvalidParameter;
    std::string utf8 = tt_u16_to_utf8(wpath);
    if (utf8.empty()) return kErrInvalidParameter;
    char *upath = tt_win_to_unix(utf8.c_str());
    if (!upath) return kErrPathNotFound;
    struct stat st{};
    int rc = stat(upath, &st);
    int saved_errno = errno;
    if (rc == 0) {
        if (unix_out) *unix_out = upath;
        free(upath);
        return kErrSuccess;
    }
    free(upath);
    return (saved_errno == ENOTDIR) ? kErrPathNotFound
         : (saved_errno == EACCES)  ? kErrAccessDenied : kErrFileNotFound;
}

/* =========================================================================
 * 1. wdscore.dll (95 exports)
 * ========================================================================= */

enum WdsDataType : DWORD {
    WDS_DATA_NONE    = 0,
    WDS_DATA_STRINGW = 1,
    WDS_DATA_STRINGA = 2,
    WDS_DATA_BINARY  = 3,
    WDS_DATA_UINT32  = 4,
    WDS_DATA_UINT64  = 5,
};

struct WdsDataGuest {
    DWORD dwType;
    DWORD cbSize;
    union {
        DWORD dwVal;
        ULONGLONG ullVal;
        void *pvData;
    };
};

struct WdsDataStored {
    DWORD type = WDS_DATA_NONE;
    ULONGLONG num = 0;
    std::vector<BYTE> bytes;
};

struct WdsPartialMsg {
    DWORD severity = 0;
    std::string text;
};

struct WdsLogObj {
    HMODULE hmod = nullptr;
    DWORD flags = 0;
    std::u16string log_dir;
    bool stock_registered = false;
    std::map<std::string, void *> providers;
    std::vector<std::string> entries;
};

struct WdsCollection {
    std::vector<WdsDataStored> items;
};

struct WdsColEnum {
    void *col = nullptr;
    size_t idx = 0;
};

struct WdsBlackboard {
    std::u16string file_path;
    DWORD flags = 0;
    std::map<std::pair<std::u16string, std::u16string>, WdsDataStored> entries;
    std::set<std::pair<std::u16string, std::u16string>> locked;
};

struct WdsBBEnum {
    std::vector<std::pair<std::u16string, std::u16string>> keys;
    std::vector<WdsDataStored> vals;
    size_t idx = 0;
};

struct WdsSubscriber {
    ULONG_PTR cookie = 0;
    DWORD group = 0;
    std::u16string event_name;
    DWORD priority = 0;
    void *callback = nullptr;
    void *ctx = nullptr;
    DWORD flags = 0;
};

struct WdsQueuedEvent {
    DWORD group = 0;
    std::u16string event_name;
    WdsDataStored data;
    DWORD flags = 0;
};

pthread_mutex_t g_wds_lock = PTHREAD_MUTEX_INITIALIZER;
WORD g_wds_ui_lang = 0x0409;
bool g_wds_initialized = false;
bool g_wds_exit_enabled = true;
bool g_wds_exit_requested = false;
DWORD g_wds_exit_code = 0;
DWORD g_wds_cur_exec_group = 0;
DWORD g_wds_next_exec_group = 0;
std::set<DWORD> g_wds_locked_groups;
std::vector<std::u16string> g_wds_major_tasks;
std::vector<std::u16string> g_wds_minor_tasks;
std::vector<std::u16string> g_wds_modules;
std::vector<std::u16string> g_wds_usmt_stacks;

WdsLogObj *g_wds_setup_log = nullptr;
WdsBlackboard *g_wds_default_bb = nullptr;
std::unordered_set<void *> g_wds_logs;
std::unordered_set<void *> g_wds_partial_msgs;
std::unordered_set<void *> g_wds_data_allocs;
std::unordered_set<void *> g_wds_seq_allocs;
std::unordered_set<void *> g_wds_collections;
std::unordered_map<void *, uint64_t> g_wds_col_enums;
std::unordered_set<void *> g_wds_blackboards;
std::unordered_map<void *, uint64_t> g_wds_bb_enums;
uint64_t g_wds_enum_gen = 0;
std::vector<WdsSubscriber> g_wds_subscribers;
std::vector<WdsQueuedEvent> g_wds_queue;
std::vector<WdsQueuedEvent> g_wds_offline_queue;
ULONG_PTR g_wds_next_cookie = 0x57440001u;
static void wds_free_owned_ptr(void *ptr);
static void *wds_guest_owned_ptr(const WdsDataGuest &g);

static bool wds_read_guest_data(const void *pData, WdsDataStored *out)
{
    WdsDataGuest g{};
    if (!pData || !tt_probe_peek_copy(&g, pData, sizeof(g))) return false;
    out->type = g.dwType;
    out->num = 0;
    out->bytes.clear();
    switch (g.dwType) {
    case WDS_DATA_NONE:
        return true;
    case WDS_DATA_UINT32:
        out->num = g.dwVal;
        return true;
    case WDS_DATA_UINT64:
        out->num = g.ullVal;
        return true;
    case WDS_DATA_BINARY:
    case WDS_DATA_STRINGA:
    case WDS_DATA_STRINGW:
        if (g.cbSize > 0) {
            if (!g.pvData || !tt_mem_readable(g.pvData, g.cbSize)) return false;
            if (!tt::try_vec_grow(out->bytes, g.cbSize)) return false;
            out->bytes.resize(g.cbSize);
            if (!tt_probe_peek_copy(out->bytes.data(), g.pvData, g.cbSize)) {
                out->bytes.clear();
                return false;
            }
        }
        return true;
    default:
        return false;
    }
}

static bool wds_write_guest_data(const WdsDataStored &src, void *pData)
{
    if (!pData || !tt_mem_writable(pData, sizeof(WdsDataGuest))) return false;
    WdsDataGuest g{};
    g.dwType = src.type;
    void *dup = nullptr;
    switch (src.type) {
    case WDS_DATA_NONE:
        g.cbSize = 0;
        break;
    case WDS_DATA_UINT32:
        g.cbSize = sizeof(DWORD);
        g.dwVal = (DWORD)src.num;
        break;
    case WDS_DATA_UINT64:
        g.cbSize = sizeof(ULONGLONG);
        g.ullVal = src.num;
        break;
    case WDS_DATA_BINARY:
    case WDS_DATA_STRINGA:
    case WDS_DATA_STRINGW: {
        g.cbSize = (DWORD)src.bytes.size();
        if (!src.bytes.empty()) {
            dup = tt_heap_alloc(src.bytes.size(), false);
            if (!dup) return false;
            memcpy(dup, src.bytes.data(), src.bytes.size());
            {
                tt::SysvScopedLock lk(g_wds_lock);
                if (!tt::try_hash_insert_probe(g_wds_data_allocs)) {
                    tt_heap_free(dup);
                    return false;
                }
                g_wds_data_allocs.insert(dup);
            }
            g.pvData = dup;
        }
        break;
    }
    default:
        return false;
    }
    if (!tt_probe_poke_copy(pData, &g, sizeof(g))) {
        if (dup) {
            bool owned = false;
            {
                tt::SysvScopedLock lk(g_wds_lock);
                owned = g_wds_data_allocs.erase(dup) != 0;
            }
            if (owned) tt_heap_free(dup);
        }
        return false;
    }
    return true;
}

static WdsPartialMsg *wds_alloc_partial_msg(DWORD severity, std::string text)
{
    auto *m = new (std::nothrow) WdsPartialMsg();
    if (!m) {
        tt_set_last_error(kErrNotEnoughMemory);
        return nullptr;
    }
    m->severity = severity;
    m->text = std::move(text);
    bool inserted = false;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (tt::try_hash_insert_probe(g_wds_partial_msgs)) {
            g_wds_partial_msgs.insert(m);
            inserted = true;
        }
    }
    if (!inserted) {
        delete m;
        tt_set_last_error(kErrNotEnoughMemory);
        return nullptr;
    }
    return m;
}

static std::string wds_vformat_w(const WCHAR *fmt, void *ap)
{
    typedef int (CDECL *vsnwp_t)(WCHAR *, size_t, const WCHAR *, void *);
    static void *s_;
    auto fn = (vsnwp_t)tt_cached_builtin(&s_, "msvcrt", "_vsnwprintf");
    WCHAR wbuf[1024] = {};
    if (fn) {
        fn(wbuf, 1023, fmt, ap);
        wbuf[1023] = 0;
    } else {
        std::u16string tmp;
        if (read_wstr(fmt, 1023, &tmp)) {
            memcpy(wbuf, tmp.data(), tmp.size() * sizeof(WCHAR));
            wbuf[tmp.size()] = 0;
        }
    }
    size_t len = 0;
    while (len < 1023 && wbuf[len]) len++;
    return tt_u16_to_utf8(std::u16string(reinterpret_cast<const char16_t *>(wbuf), len));
}

static WINAPI void *tt_ConstructPartialMsgVA(DWORD dwSeverity, const char *pszFormat, void *vaList)
{
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_setup_log) return nullptr;
    }
    std::string fmt;
    if (!read_cstr(pszFormat, 4096, &fmt)) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    char buf[1024] = {};
    if (vaList) {
        tt_dbg_vsnprintf(buf, sizeof(buf), fmt.c_str(), vaList);
    } else {
        snprintf(buf, sizeof(buf), "%s", fmt.c_str());
    }
    buf[sizeof(buf) - 1] = '\0';
    return wds_alloc_partial_msg(dwSeverity, tt_u16_to_utf8(tt_acp_to_u16(buf)));
}

static WINAPI void *tt_ConstructPartialMsgVW(DWORD dwSeverity, const WCHAR *pwszFormat, void *vaList)
{
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_setup_log) return nullptr;
    }
    std::u16string fmt;
    if (!read_wstr(pwszFormat, 4096, &fmt)) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    std::string text = vaList
        ? wds_vformat_w(reinterpret_cast<const WCHAR *>(fmt.c_str()), vaList)
        : tt_u16_to_utf8(fmt);
    return wds_alloc_partial_msg(dwSeverity, std::move(text));
}

static CDECL void *tt_ConstructPartialMsgIfA(BOOL bCond, DWORD dwSeverity, const char *pszFormat, ...)
{
    if (!bCond) return nullptr;
    std::string fmt;
    if (!read_cstr(pszFormat, 4096, &fmt)) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    char buf[1024] = {};
    tt_va_list ap;
    tt_va_start(ap, pszFormat);
    tt_dbg_vsnprintf(buf, sizeof(buf), fmt.c_str(), (const void *)ap);
    tt_va_end(ap);
    buf[sizeof(buf) - 1] = '\0';
    return wds_alloc_partial_msg(dwSeverity, tt_u16_to_utf8(tt_acp_to_u16(buf)));
}

static CDECL void *tt_ConstructPartialMsgIfW(BOOL bCond, DWORD dwSeverity, const WCHAR *pwszFormat, ...)
{
    if (!bCond) return nullptr;
    std::u16string fmt;
    if (!read_wstr(pwszFormat, 4096, &fmt)) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    tt_va_list ap;
    tt_va_start(ap, pwszFormat);
    std::string text = wds_vformat_w(reinterpret_cast<const WCHAR *>(fmt.c_str()), (void *)ap);
    tt_va_end(ap);
    return wds_alloc_partial_msg(dwSeverity, std::move(text));
}

static WINAPI void *tt_CurrentIP(void)
{
    return __builtin_return_address(0);
}

static WINAPI BOOL tt_StartMajorTask(const WCHAR *pwszName)
{
    std::u16string name;
    if (!read_wstr(pwszName, 1024, &name) || name.empty()) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_setup_log && !g_wds_initialized) return TRUE;
    if (!tt::try_vec_grow(g_wds_major_tasks, g_wds_major_tasks.size() + 1u)) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    g_wds_major_tasks.push_back(std::move(name));
    return TRUE;
}

static WINAPI BOOL tt_EndMajorTask(void)
{
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_setup_log && !g_wds_initialized) return FALSE;
    if (g_wds_major_tasks.empty()) {
        tt_set_last_error(kErrNotFound);
        return FALSE;
    }
    g_wds_major_tasks.pop_back();
    return TRUE;
}

struct TlGuestBuf {
    void *p = nullptr;
    size_t cap = 0;
    ~TlGuestBuf() { if (p) tt_heap_free(p); }
    void *assign(const void *src, size_t n) {
        if (n > cap || !p) {
            void *np = p ? tt_heap_realloc(p, n, false) : tt_heap_alloc(n, false);
            if (!np) return p;
            p = np;
            cap = n;
        }
        memcpy(p, src, n);
        return p;
    }
};
thread_local TlGuestBuf tl_wds_major_w;
thread_local TlGuestBuf tl_wds_major_a;
thread_local TlGuestBuf tl_wds_minor_w;
thread_local TlGuestBuf tl_wds_minor_a;

static WINAPI const WCHAR *tt_GetMajorTask(void)
{
    std::u16string top;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_major_tasks.empty()) {
            if (!tt::try_str_reserve(top, g_wds_major_tasks.back().size())) {
                tt_set_last_error(kErrNotEnoughMemory);
                return nullptr;
            }
            top = g_wds_major_tasks.back();
        }
    }
    return reinterpret_cast<const WCHAR *>(tl_wds_major_w.assign(top.c_str(), (top.size() + 1) * sizeof(WCHAR)));
}

static WINAPI const char *tt_GetMajorTaskA(void)
{
    std::u16string top;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_major_tasks.empty()) {
            if (!tt::try_str_reserve(top, g_wds_major_tasks.back().size())) {
                tt_set_last_error(kErrNotEnoughMemory);
                return nullptr;
            }
            top = g_wds_major_tasks.back();
        }
    }
    std::string a = tt_u16_to_acp(top);
    return reinterpret_cast<const char *>(tl_wds_major_a.assign(a.c_str(), a.size() + 1));
}

static WINAPI BOOL tt_StartMinorTask(const WCHAR *pwszName)
{
    std::u16string name;
    if (!read_wstr(pwszName, 1024, &name) || name.empty()) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_setup_log && !g_wds_initialized) return FALSE;
    if (!tt::try_vec_grow(g_wds_minor_tasks, g_wds_minor_tasks.size() + 1u)) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    g_wds_minor_tasks.push_back(std::move(name));
    return TRUE;
}

static WINAPI BOOL tt_EndMinorTask(void)
{
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_setup_log && !g_wds_initialized) return FALSE;
    if (g_wds_minor_tasks.empty()) {
        tt_set_last_error(kErrNotFound);
        return FALSE;
    }
    g_wds_minor_tasks.pop_back();
    return TRUE;
}

static WINAPI const WCHAR *tt_GetMinorTask(void)
{
    std::u16string top;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_minor_tasks.empty()) {
            if (!tt::try_str_reserve(top, g_wds_minor_tasks.back().size())) {
                tt_set_last_error(kErrNotEnoughMemory);
                return nullptr;
            }
            top = g_wds_minor_tasks.back();
        }
    }
    return reinterpret_cast<const WCHAR *>(tl_wds_minor_w.assign(top.c_str(), (top.size() + 1) * sizeof(WCHAR)));
}

static WINAPI const char *tt_GetMinorTaskA(void)
{
    std::u16string top;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_minor_tasks.empty()) top = g_wds_minor_tasks.back();
    }
    std::string a = tt_u16_to_acp(top);
    return reinterpret_cast<const char *>(tl_wds_minor_a.assign(a.c_str(), a.size() + 1));
}

static WINAPI BOOL tt_WdsEnableDiagnosticMode(BOOL bEnable)
{
    tt::ScopedLock lk(g_wds_lock);
#ifdef __x86_64__
    g_wdscore_bEnableDiagnosticMode = bEnable ? TRUE : FALSE;
#else
    if (WdscoreLowData *d = wdscore_low_data()) d->enable_diag = bEnable ? TRUE : FALSE;
#endif
    return TRUE;
}

static WINAPI BOOL tt_WdsIsDiagnosticModeEnabled(void)
{
    tt::ScopedLock lk(g_wds_lock);
#ifdef __x86_64__
    return g_wdscore_bEnableDiagnosticMode;
#else
    WdscoreLowData *d = wdscore_low_data();
    return d ? d->enable_diag : FALSE;
#endif
}

static WINAPI DWORD tt_WdsSetAssertFlags(DWORD dwFlags)
{
    /* Retail Win11 wdscore.dll treats WdsSetAssertFlags as a void no-op (GetAssertFlags stays 0). */
#if TT_64
    return dwFlags ? dwFlags : 1u;
#else
    (void)dwFlags;
    return 0u;
#endif
}

static WINAPI DWORD tt_WdsGetAssertFlags(void)
{
    return 0u;
}

static WINAPI BOOL tt_WdsSetUILanguage(WORD langId)
{
    tt::ScopedLock lk(g_wds_lock);
    g_wds_ui_lang = langId ? langId : 0x0409;
    return TRUE;
}

static WINAPI DWORD tt_WdsTempDir(WCHAR *pwszBuf, DWORD cchBuf)
{
    typedef DWORD (WINAPI *gtp_t)(DWORD, WCHAR *);
    static void *s_;
    auto gtp = (gtp_t)tt_cached_builtin(&s_, "kernel32", "GetTempPathW");
    WCHAR sbo[512] = {};
    WCHAR *tp = sbo;
    std::vector<WCHAR> heap_tp;
    DWORD cap = 512;
    DWORD len = gtp ? gtp(cap, tp) : 0;
    while (gtp && len >= cap) {
        if (len == UINT32_MAX) { len = 0; break; }
        size_t want = (size_t)len + 1u;
        if (!tt::try_vec_grow(heap_tp, want)) { len = 0; break; }
        heap_tp.resize(want);
        tp = heap_tp.data();
        cap = (DWORD)want;
        len = gtp(cap, tp);
    }
    std::u16string dir;
    if (len > 0 && len < cap) {
        if (!tt::try_str_reserve(dir, len)) {
            tt_set_last_error(kErrNotEnoughMemory);
            return 0;
        }
        dir.assign(reinterpret_cast<const char16_t *>(tp), len);
    } else {
        dir = u"C:\\Windows\\Temp\\";
    }
    if (!pwszBuf || cchBuf == 0) return (DWORD)(dir.size() + 1);
    if (!write_wstr_checked(dir, pwszBuf, cchBuf)) {
        tt_set_last_error(kErrInsufficientBuffer);
        return 0;
    }
    return (DWORD)dir.size();
}

static WINAPI DWORD tt_WdsGetTempDir(WCHAR *pwszBuf, DWORD cchBuf, DWORD dwFlags)
{
    (void)dwFlags;
    return tt_WdsTempDir(pwszBuf, cchBuf);
}

static WINAPI void *tt_WdsSeqAlloc(SIZE_T cb, DWORD dwFlags)
{
    if (cb == 0 || dwFlags == 0) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    void *p = tt_heap_alloc(cb, true);
    if (!p) { tt_set_last_error(kErrNotEnoughMemory); return nullptr; }
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_seq_allocs.count(p) && !tt::try_hash_insert_probe(g_wds_seq_allocs)) {
            lk.unlock();
            tt_heap_free(p);
            tt_set_last_error(kErrNotEnoughMemory);
            return nullptr;
        }
        g_wds_seq_allocs.insert(p);
    }
    return p;
}

static WINAPI BOOL tt_WdsSeqFree(void *pv)
{
    if (!pv) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    bool owned = false;
    {
        tt::ScopedLock lk(g_wds_lock);
        auto it = g_wds_seq_allocs.find(pv);
        if (it != g_wds_seq_allocs.end()) {
            g_wds_seq_allocs.erase(it);
            owned = true;
        }
    }
    if (!owned) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    tt_heap_free(pv);
    return TRUE;
}

static WINAPI BOOL tt_WdsInitializeDataUInt32(void *pData, DWORD dwVal)
{
    if (!pData) return TRUE;
    WdsDataStored s;
    s.type = WDS_DATA_UINT32;
    s.num = dwVal;
    if (!wds_write_guest_data(s, pData)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WdsInitializeDataUInt64(void *pData, ULONGLONG ullVal)
{
    WdsDataStored s;
    s.type = WDS_DATA_UINT64;
    s.num = ullVal;
    if (!wds_write_guest_data(s, pData)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WdsInitializeDataBinary(void *pData, const void *pvBuf, DWORD cbBuf)
{
    if (!pData || (cbBuf > 0 && (!pvBuf || !tt_mem_readable(pvBuf, cbBuf)))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsDataStored s;
    s.type = WDS_DATA_BINARY;
    if (cbBuf > 0) {
        if (!tt::try_vec_grow(s.bytes, cbBuf)) { tt_set_last_error(kErrNotEnoughMemory); return FALSE; }
        s.bytes.resize(cbBuf);
        if (!tt_peek_copy(s.bytes.data(), pvBuf, cbBuf)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    }
    if (!wds_write_guest_data(s, pData)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WdsInitializeDataStringA(void *pData, const char *psz)
{
    std::string str;
    if (!pData || !read_cstr(psz, 65536, &str)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsDataStored s;
    s.type = WDS_DATA_STRINGA;
    s.bytes.assign(str.begin(), str.end());
    s.bytes.push_back(0);
    if (!wds_write_guest_data(s, pData)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WdsInitializeDataStringW(void *pData, const WCHAR *pwsz)
{
    std::u16string str;
    if (!pData || !read_wstr(pwsz, 65536, &str)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsDataStored s;
    s.type = WDS_DATA_STRINGW;
    size_t cb = 0;
    if (!tt::checked_mul(str.size() + 1, sizeof(WCHAR), &cb) || !tt::try_vec_grow(s.bytes, cb)) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    s.bytes.resize(cb);
    memcpy(s.bytes.data(), str.c_str(), cb);
    if (!wds_write_guest_data(s, pData)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WdsDuplicateData(const void *pSrc, void *pDst)
{
    WdsDataStored s;
    if (!wds_read_guest_data(pSrc, &s) || !wds_write_guest_data(s, pDst)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsFreeData(void *pData)
{
    if (!pData || !tt_mem_writable(pData, sizeof(WdsDataGuest))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsDataGuest g{};
    if (!tt_peek_copy(&g, pData, sizeof(g))) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    void *to_free = nullptr;
    if ((g.dwType == WDS_DATA_BINARY || g.dwType == WDS_DATA_STRINGA || g.dwType == WDS_DATA_STRINGW) && g.pvData) {
        tt::SysvScopedLock lk(g_wds_lock);
        auto it = g_wds_data_allocs.find(g.pvData);
        if (it != g_wds_data_allocs.end()) {
            to_free = *it;
            g_wds_data_allocs.erase(it);
        }
    }
    tt_heap_free(to_free);
    if (!tt_poke_zero(pData, sizeof(WdsDataGuest))) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
#if TT_64
    return TRUE;
#else
    return FALSE;
#endif
}

static WINAPI void *tt_WdsAllocCollection(void)
{
    auto *c = new (std::nothrow) WdsCollection();
    if (!c) { tt_set_last_error(kErrNotEnoughMemory); return nullptr; }
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!tt::try_hash_insert_probe(g_wds_collections)) {
            lk.unlock();
            delete c;
            tt_set_last_error(kErrNotEnoughMemory);
            return nullptr;
        }
        g_wds_collections.insert(c);
    }
    return c;
}

static WINAPI BOOL tt_WdsFreeCollection(void *hCol)
{
    WdsCollection *c = nullptr;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        auto it = g_wds_collections.find(hCol);
        if (it != g_wds_collections.end()) {
            c = static_cast<WdsCollection *>(*it);
            g_wds_collections.erase(it);
        }
    }
    if (!c) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
    delete c;
    return TRUE;
}

static bool try_copy_wds_data(const WdsDataStored &src, WdsDataStored &dst) noexcept
{
    if (!tt::try_vec_grow(dst.bytes, src.bytes.size())) return false;
    dst.type = src.type;
    dst.num = src.num;
    dst.bytes = src.bytes;
    return true;
}

static WINAPI BOOL tt_WdsCollectionAddValue(void *hCol, const void *pData, DWORD dwFlags)
{
    WdsDataStored s;
    if (!hCol || dwFlags == 0 || !wds_read_guest_data(pData, &s)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_collections.count(hCol)) {
        tt_set_last_error(kErrInvalidHandle);
        return FALSE;
    }
    auto *col = static_cast<WdsCollection *>(hCol);
    if (!tt::try_vec_grow(col->items, col->items.size() + 1u)) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    col->items.push_back(std::move(s));
    return TRUE;
}

static WINAPI BOOL tt_WdsCollectionGetValue(void *hCol, DWORD dwIndex, void *pDataOut)
{
    if (!hCol || !pDataOut) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    WdsDataStored copy;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_collections.count(hCol)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        auto *c = static_cast<WdsCollection *>(hCol);
        if (dwIndex >= c->items.size()) { tt_set_last_error(kErrNoMoreItems); return FALSE; }
        if (!try_copy_wds_data(c->items[dwIndex], copy)) {
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
    }
    if (!wds_write_guest_data(copy, pDataOut)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    return TRUE;
}

struct WdsColEnumGuest {
    void *hInternal;
    WdsDataGuest current;
};

static WINAPI BOOL tt_WdsEnumFirstCollectionValue(void *hCol, void *pEnumOut)
{
    if (!hCol || !pEnumOut || !tt_mem_writable(pEnumOut, sizeof(WdsColEnumGuest))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    if (!tt_poke_zero(pEnumOut, sizeof(WdsColEnumGuest))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsDataStored first;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_collections.count(hCol)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        auto *c = static_cast<WdsCollection *>(hCol);
        if (c->items.empty()) { tt_set_last_error(kErrNoMoreItems); return FALSE; }
        first = c->items[0];
    }
    auto *en = new (std::nothrow) WdsColEnum();
    if (!en) { tt_set_last_error(kErrNotEnoughMemory); return FALSE; }
    en->col = hCol;
    en->idx = 1;
    WdsColEnumGuest g{};
    if (!wds_write_guest_data(first, &g.current)) {
        delete en;
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    uint64_t gen = 0;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!tt::try_hash_insert_probe(g_wds_col_enums)) {
            lk.unlock();
            wds_free_owned_ptr(wds_guest_owned_ptr(g.current));
            delete en;
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
        gen = ++g_wds_enum_gen;
        g_wds_col_enums.emplace(en, gen);
    }
    g.hInternal = en;
    if (!tt_poke_copy(pEnumOut, &g, sizeof(g))) {
        bool owned = false;
        {
            tt::SysvScopedLock lk(g_wds_lock);
            auto it = g_wds_col_enums.find(en);
            if (it != g_wds_col_enums.end() && it->second == gen) {
                g_wds_col_enums.erase(it);
                owned = true;
            }
        }
        wds_free_owned_ptr(wds_guest_owned_ptr(g.current));
        if (owned) delete en;
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsEnumNextCollectionValue(void *pEnum)
{
    if (!pEnum || !tt_mem_writable(pEnum, sizeof(WdsColEnumGuest))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsColEnumGuest g{};
    if (!tt_peek_copy(&g, pEnum, sizeof(g))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    void *hEnum = g.hInternal;
    WdsDataStored item;
    bool done = false;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_col_enums.count(hEnum)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        auto *en = static_cast<WdsColEnum *>(hEnum);
        if (!g_wds_collections.count(en->col)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        auto *c = static_cast<WdsCollection *>(en->col);
        if (en->idx >= c->items.size()) {
            done = true;
            g_wds_col_enums.erase(hEnum);
        } else {
            item = c->items[en->idx++];
        }
    }
    if (done) {
        delete static_cast<WdsColEnum *>(hEnum);
        g.hInternal = nullptr;
        (void)tt_poke_copy(pEnum, &g, sizeof(g));
        tt_set_last_error(kErrNoMoreItems);
        return FALSE;
    }
    if (!wds_write_guest_data(item, &g.current)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    if (!tt_poke_copy(pEnum, &g, sizeof(g))) {
        wds_free_owned_ptr(wds_guest_owned_ptr(g.current));
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsPackCollection(void *hCol, void *pDataOut)
{
    if (!hCol || !pDataOut || !tt_mem_writable(pDataOut, sizeof(WdsDataGuest))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    std::vector<WdsDataStored> items;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_collections.count(hCol)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        items = static_cast<WdsCollection *>(hCol)->items;
    }
    WdsDataStored packed;
    packed.type = WDS_DATA_BINARY;
    auto push_u32 = [&](DWORD v) {
        BYTE b[4]; memcpy(b, &v, 4); packed.bytes.insert(packed.bytes.end(), b, b + 4);
    };
    auto push_u64 = [&](ULONGLONG v) {
        BYTE b[8]; memcpy(b, &v, 8); packed.bytes.insert(packed.bytes.end(), b, b + 8);
    };
    push_u32(0x43534457u /* 'WDSC' */);
    push_u32((DWORD)items.size());
    for (const auto &it : items) {
        push_u32(it.type);
        push_u64(it.num);
        push_u32((DWORD)it.bytes.size());
        packed.bytes.insert(packed.bytes.end(), it.bytes.begin(), it.bytes.end());
    }
    if (!wds_write_guest_data(packed, pDataOut)) { tt_set_last_error(kErrNotEnoughMemory); return FALSE; }
    return TRUE;
}

static WINAPI void *tt_WdsUnpackCollection(const void *pData)
{
    if (!pData) { tt_raise_av(); return nullptr; }
    WdsDataStored raw_data;
    if (!wds_read_guest_data(pData, &raw_data) || raw_data.type != WDS_DATA_BINARY || raw_data.bytes.size() < 8) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    const auto &raw = raw_data.bytes;
    size_t pos = 0;
    auto read_u32 = [&](DWORD *v) -> bool {
        if (pos + 4 > raw.size()) return false;
        memcpy(v, raw.data() + pos, 4);
        pos += 4;
        return true;
    };
    auto read_u64 = [&](ULONGLONG *v) -> bool {
        if (pos + 8 > raw.size()) return false;
        memcpy(v, raw.data() + pos, 8);
        pos += 8;
        return true;
    };
    DWORD magic = 0, count = 0;
    if (!read_u32(&magic) || magic != 0x43534457u || !read_u32(&count) || (size_t)count > (raw.size() - pos) / 16u) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    auto *c = new (std::nothrow) WdsCollection();
    if (!c) { tt_set_last_error(kErrNotEnoughMemory); return nullptr; }
    if (count && !tt::try_vec_grow(c->items, (size_t)count)) {
        delete c;
        tt_set_last_error(kErrNotEnoughMemory);
        return nullptr;
    }
    for (DWORD i = 0; i < count; i++) {
        WdsDataStored item;
        DWORD blen = 0;
        if (!read_u32(&item.type) || !read_u64(&item.num) || !read_u32(&blen) || blen > raw.size() - pos) {
            delete c;
            tt_set_last_error(kErrInvalidParameter);
            return nullptr;
        }
        if (blen > 0) {
            if (!tt::try_vec_grow(item.bytes, blen)) {
                delete c;
                tt_set_last_error(kErrNotEnoughMemory);
                return nullptr;
            }
            item.bytes.assign(raw.begin() + (ptrdiff_t)pos, raw.begin() + (ptrdiff_t)(pos + blen));
            pos += blen;
        }
        c->items.push_back(std::move(item));
    }
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!tt::try_hash_insert_probe(g_wds_collections)) {
            lk.unlock();
            delete c;
            tt_set_last_error(kErrNotEnoughMemory);
            return nullptr;
        }
        g_wds_collections.insert(c);
    }
    return c;
}

static WINAPI BOOL tt_WdsSetupLogInit(HMODULE hMod, DWORD dwFlags, const WCHAR *pwszLogDir)
{
    refresh_kernel32_handle();
    std::u16string dir;
    if (pwszLogDir && !read_wstr(pwszLogDir, 1024, &dir)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_setup_log) {
        auto *nl = new (std::nothrow) WdsLogObj();
        if (!nl) { tt_set_last_error(kErrNotEnoughMemory); return FALSE; }
        if (!tt::try_hash_insert_probe(g_wds_logs)) {
            lk.unlock();
            delete nl;
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
        g_wds_setup_log = nl;
        g_wds_logs.insert(g_wds_setup_log);
    }
    g_wds_setup_log->hmod = hMod;
    g_wds_setup_log->flags = dwFlags;
    g_wds_setup_log->log_dir = std::move(dir);
    return TRUE;
}

static WINAPI BOOL tt_WdsGenericSetupLogInit(const WCHAR *pwszLogFile, DWORD dwFlags)
{
    return tt_WdsSetupLogInit(nullptr, dwFlags, pwszLogFile);
}

static WINAPI BOOL tt_WdsSetupLogDestroy(void)
{
    WdsLogObj *old = nullptr;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        old = g_wds_setup_log;
        g_wds_setup_log = nullptr;
        if (old) g_wds_logs.erase(old);
    }
    delete old;
    return TRUE;
}

static WINAPI void *tt_WdsGetSetupLog(void)
{
    tt::ScopedLock lk(g_wds_lock);
    return g_wds_setup_log;
}

static WINAPI HRESULT tt_WdsLogCreate(const WCHAR *pwszLogFile, DWORD dwFlags, void **phLog)
{
    if (!phLog) return S_OK;
    void *null_h = nullptr;
    if (!tt_probe_poke_copy(phLog, &null_h, sizeof(null_h))) return E_INVALIDARG;
    if (!pwszLogFile) return S_OK; /* Win11 26100: NULL log file -> S_OK with *phLog == NULL */
    std::u16string path;
    if (!read_wstr(pwszLogFile, 1024, &path)) return E_INVALIDARG;
    auto *obj = new (std::nothrow) WdsLogObj();
    if (!obj) return E_OUTOFMEMORY;
    obj->flags = dwFlags;
    obj->log_dir = std::move(path);
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!tt::try_hash_insert_probe(g_wds_logs)) {
            lk.unlock();
            delete obj;
            return E_OUTOFMEMORY;
        }
        g_wds_logs.insert(obj);
    }
    void *out_h = obj;
    if (!tt_probe_poke_copy(phLog, &out_h, sizeof(out_h))) {
        bool owned = false;
        {
            tt::SysvScopedLock lk(g_wds_lock);
            owned = g_wds_logs.erase(obj) != 0;
        }
        if (owned) delete obj;
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI void tt_WdsLogDestroy(void *hLog)
{
    WdsLogObj *obj = nullptr;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        auto it = g_wds_logs.find(hLog);
        if (it != g_wds_logs.end()) {
            obj = static_cast<WdsLogObj *>(*it);
            g_wds_logs.erase(it);
            if (g_wds_setup_log == obj) g_wds_setup_log = nullptr;
        }
    }
    delete obj;
}

static std::string guid_key(const GUID *g)
{
    return std::string(reinterpret_cast<const char *>(g), sizeof(GUID));
}

static WINAPI BOOL tt_WdsLogRegisterProvider(const GUID *pGuid, void *pProvider)
{
    GUID g{};
    if (!pGuid || !tt_peek_copy(&g, pGuid, sizeof(g))) return FALSE;
    std::string gk = guid_key(&g);
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_setup_log) {
        auto *nl = new (std::nothrow) WdsLogObj();
        if (!nl) return FALSE;
        size_t need_logs = 0;
        constexpr size_t kProvNode = sizeof(decltype(nl->providers)::value_type) + sizeof(void *) * 4u + 64u;
        size_t total = 0;
        if (!tt::hash_insert_probe_bytes(g_wds_logs, &need_logs) ||
            __builtin_add_overflow(need_logs, kProvNode, &total) ||
            !tt::try_alloc_probe(total)) {
            lk.unlock();
            delete nl;
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
        g_wds_setup_log = nl;
        g_wds_logs.insert(g_wds_setup_log);
        g_wds_setup_log->providers.emplace(std::move(gk), pProvider);
        return TRUE;
    }
    auto it = g_wds_setup_log->providers.find(gk);
    if (it != g_wds_setup_log->providers.end()) {
        it->second = pProvider;
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(g_wds_setup_log->providers)::value_type) + sizeof(void *) * 4u + 64u)) {
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
        g_wds_setup_log->providers.emplace(std::move(gk), pProvider);
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsLogUnRegisterProvider(const GUID *pGuid)
{
    if (!pGuid) return TRUE; /* Win11 26100: NULL returns TRUE */
    GUID g{};
    if (!tt_peek_copy(&g, pGuid, sizeof(g))) return FALSE;
    std::string gk = guid_key(&g);
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_setup_log) return FALSE;
    return g_wds_setup_log->providers.erase(gk) ? TRUE : FALSE;
}

static WINAPI HRESULT tt_WdsLogRegStockProviders(void)
{
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_setup_log) {
        auto *nl = new (std::nothrow) WdsLogObj();
        if (!nl) return E_OUTOFMEMORY;
        if (!tt::try_hash_insert_probe(g_wds_logs)) {
            lk.unlock();
            delete nl;
            return E_OUTOFMEMORY;
        }
        g_wds_setup_log = nl;
        g_wds_logs.insert(g_wds_setup_log);
    }
    g_wds_setup_log->stock_registered = true;
    return S_OK;
}

static WINAPI HRESULT tt_WdsLogUnRegStockProviders(void)
{
    tt::ScopedLock lk(g_wds_lock);
    if (g_wds_setup_log) g_wds_setup_log->stock_registered = false;
    return S_OK;
}

static BOOL wds_set_log_message_u8(void *pPartialMsg, DWORD dwSeverity, const std::string &mod,
                                   const std::string &fn, DWORD dwLine, const std::string &file, void *pvIP)
{
    WdsPartialMsg *m = nullptr;
    std::string msg;
    bool oom = false;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        auto it = g_wds_partial_msgs.find(pPartialMsg);
        if (it != g_wds_partial_msgs.end()) {
            m = static_cast<WdsPartialMsg *>(*it);
            g_wds_partial_msgs.erase(it);
            msg = std::move(m->text);
            if (dwSeverity == 0) dwSeverity = m->severity;
        }
        if (g_wds_setup_log) {
            size_t n1 = 0, n2 = 0, need = 0;
            std::string line;
            if (tt::checked_add(mod.size(), fn.size(), &n1) &&
                tt::checked_add(n1, msg.size(), &n2) &&
                tt::checked_add(n2, (size_t)2u, &need) &&
                tt::try_str_reserve(line, need) &&
                tt::try_vec_grow(g_wds_setup_log->entries, g_wds_setup_log->entries.size() + 1u)) {
                line.append(mod); line.push_back(':'); line.append(fn); line.push_back(' '); line.append(msg);
                g_wds_setup_log->entries.push_back(std::move(line));
            } else {
                oom = true;
            }
        }
    }
    delete m;
    (void)dwLine; (void)file; (void)pvIP;
    if (oom) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    TT_TRACE("wdscore[0x%x] %s!%s: %s\n", (unsigned)dwSeverity, mod.c_str(), fn.c_str(), msg.c_str());
    return TRUE;
}

static WINAPI BOOL tt_WdsSetLogMessageA(void *pPartialMsg, DWORD dwSeverity, const char *pszModule,
                                        const char *pszFunc, DWORD dwLine, const char *pszFile, void *pvIP)
{
    std::string mod, fn, file;
    if (pszModule && !read_cstr(pszModule, 256, &mod)) return FALSE;
    if (pszFunc && !read_cstr(pszFunc, 256, &fn)) return FALSE;
    if (pszFile && !read_cstr(pszFile, 512, &file)) return FALSE;
    return wds_set_log_message_u8(pPartialMsg, dwSeverity,
                                  tt_u16_to_utf8(tt_acp_to_u16(mod)),
                                  tt_u16_to_utf8(tt_acp_to_u16(fn)),
                                  dwLine, tt_u16_to_utf8(tt_acp_to_u16(file)), pvIP);
}

static WINAPI BOOL tt_WdsSetLogMessageW(void *pPartialMsg, DWORD dwSeverity, const WCHAR *pwszModule,
                                        const WCHAR *pwszFunc, DWORD dwLine, const WCHAR *pwszFile, void *pvIP)
{
    std::u16string mod, fn, file;
    if (pwszModule && !read_wstr(pwszModule, 256, &mod)) return FALSE;
    if (pwszFunc && !read_wstr(pwszFunc, 256, &fn)) return FALSE;
    if (pwszFile && !read_wstr(pwszFile, 512, &file)) return FALSE;
    return wds_set_log_message_u8(pPartialMsg, dwSeverity,
                                  tt_u16_to_utf8(mod), tt_u16_to_utf8(fn),
                                  dwLine, tt_u16_to_utf8(file), pvIP);
}

static WINAPI BOOL tt_WdsSetupLogMessageA(void *pPartialMsg, DWORD dwSeverity, const char *pszModule,
                                          const char *pszMsgType, const char *pszFunc, const char *pszFile,
                                          DWORD dwLine, void *pvIP, DWORD dwLastError,
                                          void *pvReserved, DWORD dwReserved)
{
    (void)pszMsgType; (void)dwLastError; (void)pvReserved; (void)dwReserved;
    return tt_WdsSetLogMessageA(pPartialMsg, dwSeverity, pszModule, pszFunc, dwLine, pszFile, pvIP);
}

static WINAPI BOOL tt_WdsSetupLogMessageW(void *pPartialMsg, DWORD dwSeverity, const WCHAR *pwszModule,
                                          const WCHAR *pwszMsgType, const WCHAR *pwszFunc, const WCHAR *pwszFile,
                                          DWORD dwLine, void *pvIP, DWORD dwLastError,
                                          void *pvReserved, DWORD dwReserved)
{
    (void)pwszMsgType; (void)dwLastError; (void)pvReserved; (void)dwReserved;
    return tt_WdsSetLogMessageW(pPartialMsg, dwSeverity, pwszModule, pwszFunc, dwLine, pwszFile, pvIP);
}

static WINAPI BOOL tt_WdsLogStructuredException(const void *pExceptionPointers)
{
    if (!pExceptionPointers || !tt_mem_readable(pExceptionPointers, sizeof(void *) * 2)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    std::string entry;
    if (!tt::try_str_reserve(entry, 19u)) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    entry.assign("StructuredException", 19u);
    tt::SysvScopedLock lk(g_wds_lock);
    if (g_wds_setup_log) {
        if (!tt::try_vec_grow(g_wds_setup_log->entries, g_wds_setup_log->entries.size() + 1u)) {
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
        g_wds_setup_log->entries.push_back(std::move(entry));
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsAddUsmtLogStack(const WCHAR *pwszPath, DWORD dwFlags, void *pReserved)
{
    std::u16string path;
    if (!read_wstr(pwszPath, 1024, &path) || path.empty()) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    (void)dwFlags; (void)pReserved;
    tt::SysvScopedLock lk(g_wds_lock);
    if (!tt::try_vec_grow(g_wds_usmt_stacks, g_wds_usmt_stacks.size() + 1u)) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    g_wds_usmt_stacks.push_back(std::move(path));
    return TRUE;
}

static WINAPI void *tt_WdsCreateBlackboard(const WCHAR *pwszFile, DWORD dwFlags, DWORD dwReserved)
{
    (void)dwReserved;
    if (!pwszFile && dwFlags == 0) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    std::u16string path;
    if (pwszFile && !read_wstr(pwszFile, 1024, &path)) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    auto *bb = new (std::nothrow) WdsBlackboard();
    if (!bb) { tt_set_last_error(kErrNotEnoughMemory); return nullptr; }
    bb->file_path = std::move(path);
    bb->flags = dwFlags;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!tt::try_hash_insert_probe(g_wds_blackboards)) {
            lk.unlock();
            delete bb;
            tt_set_last_error(kErrNotEnoughMemory);
            return nullptr;
        }
        g_wds_blackboards.insert(bb);
    }
    return bb;
}

static WINAPI BOOL tt_WdsDestroyBlackboard(void *hBB)
{
    WdsBlackboard *bb = nullptr;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        auto it = g_wds_blackboards.find(hBB);
        if (it != g_wds_blackboards.end()) {
            bb = static_cast<WdsBlackboard *>(*it);
            g_wds_blackboards.erase(it);
            if (g_wds_default_bb == bb) g_wds_default_bb = nullptr;
        }
    }
    if (!bb) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
    delete bb;
    return TRUE;
}

static WINAPI BOOL tt_WdsValidBlackboard(void *hBB)
{
    if (!hBB) return FALSE;
    tt::ScopedLock lk(g_wds_lock);
    return g_wds_blackboards.count(hBB) ? TRUE : FALSE;
}

static std::pair<std::u16string, std::u16string> bb_key(const std::u16string &ns, const std::u16string &k)
{
    return { to_lower_w(ns), to_lower_w(k) };
}

static WINAPI BOOL tt_WdsSetBlackboardValue(void *hBB, const WCHAR *pwszNs, const WCHAR *pwszKey, const void *pData)
{
    std::u16string ns, key;
    WdsDataStored val;
    if (!hBB || !read_wstr(pwszNs, 512, &ns) || !read_wstr(pwszKey, 512, &key) || !wds_read_guest_data(pData, &val)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    auto kk = bb_key(ns, key);
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_blackboards.count(hBB)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
    auto *bb = static_cast<WdsBlackboard *>(hBB);
    if (bb->locked.count(kk)) { tt_set_last_error(kErrAccessDenied); return FALSE; }
    bb->entries[std::move(kk)] = std::move(val);
    return TRUE;
}

static WINAPI BOOL tt_WdsGetBlackboardValue(void *hBB, const WCHAR *pwszNs, const WCHAR *pwszKey, void *pDataOut)
{
    std::u16string ns, key;
    if (!hBB || !pDataOut || !read_wstr(pwszNs, 512, &ns) || !read_wstr(pwszKey, 512, &key)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsDataStored copy;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_blackboards.count(hBB)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        auto *bb = static_cast<WdsBlackboard *>(hBB);
        auto it = bb->entries.find(bb_key(ns, key));
        if (it == bb->entries.end()) { tt_set_last_error(kErrNotFound); return FALSE; }
        copy = it->second;
    }
    if (!wds_write_guest_data(copy, pDataOut)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WdsGetBlackboardStringA(void *hBB, const WCHAR *pwszNs, const WCHAR *pwszKey, char *pszOut, DWORD cchOut)
{
    std::u16string ns, key;
    if (!hBB || !pszOut || cchOut == 0 || !read_wstr(pwszNs, 512, &ns) || !read_wstr(pwszKey, 512, &key)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsDataStored copy;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_blackboards.count(hBB)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        auto *bb = static_cast<WdsBlackboard *>(hBB);
        auto it = bb->entries.find(bb_key(ns, key));
        if (it == bb->entries.end()) { tt_set_last_error(kErrNotFound); return FALSE; }
        copy = it->second;
    }
    std::string out;
    if (copy.type == WDS_DATA_STRINGA && !copy.bytes.empty()) {
        size_t n = strnlen(reinterpret_cast<const char *>(copy.bytes.data()), copy.bytes.size());
        out.assign(reinterpret_cast<const char *>(copy.bytes.data()), n);
    } else if (copy.type == WDS_DATA_STRINGW && copy.bytes.size() >= 2) {
        size_t wc = copy.bytes.size() / 2;
        std::u16string w(reinterpret_cast<const char16_t *>(copy.bytes.data()), wc);
        while (!w.empty() && w.back() == 0) w.pop_back();
        out = tt_u16_to_acp(w);
    } else {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    if (!write_cstr_checked(out, pszOut, cchOut)) { tt_set_last_error(kErrInsufficientBuffer); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WdsGetBlackboardStringW(void *hBB, const WCHAR *pwszNs, const WCHAR *pwszKey, WCHAR *pwszOut, DWORD cchOut)
{
    std::u16string ns, key;
    if (!hBB || !pwszOut || cchOut == 0 || !read_wstr(pwszNs, 512, &ns) || !read_wstr(pwszKey, 512, &key)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsDataStored copy;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_blackboards.count(hBB)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        auto *bb = static_cast<WdsBlackboard *>(hBB);
        auto it = bb->entries.find(bb_key(ns, key));
        if (it == bb->entries.end()) { tt_set_last_error(kErrNotFound); return FALSE; }
        copy = it->second;
    }
    std::u16string out;
    if (copy.type == WDS_DATA_STRINGW && copy.bytes.size() >= 2) {
        size_t wc = copy.bytes.size() / 2;
        out.assign(reinterpret_cast<const char16_t *>(copy.bytes.data()), wc);
        while (!out.empty() && out.back() == 0) out.pop_back();
    } else if (copy.type == WDS_DATA_STRINGA && !copy.bytes.empty()) {
        size_t n = strnlen(reinterpret_cast<const char *>(copy.bytes.data()), copy.bytes.size());
        out = tt_acp_to_u16(std::string(reinterpret_cast<const char *>(copy.bytes.data()), n));
    } else {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    if (!write_wstr_checked(out, pwszOut, cchOut)) { tt_set_last_error(kErrInsufficientBuffer); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WdsGetBlackboardBinaryData(void *hBB, const WCHAR *pwszNs, const WCHAR *pwszKey,
                                                  void *pvOut, DWORD *pcbOut, DWORD dwFlags)
{
    (void)dwFlags;
    std::u16string ns, key;
    if (!hBB || !pcbOut || !tt_mem_writable(pcbOut, sizeof(DWORD)) ||
        !read_wstr(pwszNs, 512, &ns) || !read_wstr(pwszKey, 512, &key)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    std::vector<BYTE> data;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_blackboards.count(hBB)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        auto *bb = static_cast<WdsBlackboard *>(hBB);
        auto it = bb->entries.find(bb_key(ns, key));
        if (it == bb->entries.end()) { tt_set_last_error(kErrNotFound); return FALSE; }
        data = it->second.bytes;
    }
    DWORD cap = *pcbOut;
    *pcbOut = (DWORD)data.size();
    if (!pvOut || cap < data.size()) {
        tt_set_last_error(kErrInsufficientBuffer);
        return FALSE;
    }
    if (!data.empty()) {
        if (!tt_poke_copy(pvOut, data.data(), data.size())) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsGetBlackboardUintPtr(void *hBB, const WCHAR *pwszNs, const WCHAR *pwszKey, ULONG_PTR *pValOut)
{
    std::u16string ns, key;
    if (!hBB || !pValOut || !tt_mem_writable(pValOut, sizeof(ULONG_PTR)) ||
        !read_wstr(pwszNs, 512, &ns) || !read_wstr(pwszKey, 512, &key)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsDataStored copy;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_blackboards.count(hBB)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        auto *bb = static_cast<WdsBlackboard *>(hBB);
        auto it = bb->entries.find(bb_key(ns, key));
        if (it == bb->entries.end()) { tt_set_last_error(kErrNotFound); return FALSE; }
        copy = it->second;
    }
    if (copy.type != WDS_DATA_UINT32 && copy.type != WDS_DATA_UINT64) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    *pValOut = (ULONG_PTR)copy.num;
    return TRUE;
}

static WINAPI BOOL tt_WdsDeleteBlackboardValue(void *hBB, const WCHAR *pwszNs, const WCHAR *pwszKey)
{
    std::u16string ns, key;
    if (!hBB || !read_wstr(pwszNs, 512, &ns) || !read_wstr(pwszKey, 512, &key)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    auto kk = bb_key(ns, key);
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_blackboards.count(hBB)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
    auto *bb = static_cast<WdsBlackboard *>(hBB);
    if (bb->locked.count(kk)) { tt_set_last_error(kErrAccessDenied); return FALSE; }
    if (!bb->entries.erase(kk)) { tt_set_last_error(kErrNotFound); return FALSE; }
    return TRUE;
}

static WINAPI BOOL tt_WdsLockBlackboardValue(void *hBB, const WCHAR *pwszNs, const WCHAR *pwszKey, DWORD dwFlags)
{
    (void)dwFlags;
    std::u16string ns, key;
    if (!hBB || !read_wstr(pwszNs, 512, &ns) || !read_wstr(pwszKey, 512, &key)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    auto kk = bb_key(ns, key);
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_blackboards.count(hBB)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
    auto *bb = static_cast<WdsBlackboard *>(hBB);
    if (!bb->entries.count(kk)) { tt_set_last_error(kErrNotFound); return FALSE; }
    if (!bb->locked.count(kk)) {
        if (!tt::try_alloc_probe(sizeof(decltype(bb->locked)::value_type) + sizeof(void *) * 4u + 64u)) {
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
        bb->locked.insert(std::move(kk));
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsCopyBlackboardItemsEx(void *hSrcBB, void *hDstBB, const WCHAR *pwszSrcNs,
                                               const WCHAR *pwszDstNs, DWORD dwFlags, void *pReserved)
{
    (void)pReserved;
    std::u16string src_ns, dst_ns;
    bool has_src = false, has_dst = false;
    if (pwszSrcNs) { if (!read_wstr(pwszSrcNs, 512, &src_ns)) return FALSE; has_src = true; src_ns = to_lower_w(src_ns); }
    if (pwszDstNs) { if (!read_wstr(pwszDstNs, 512, &dst_ns)) return FALSE; has_dst = true; dst_ns = to_lower_w(dst_ns); }
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_blackboards.count(hSrcBB) || !g_wds_blackboards.count(hDstBB)) {
        tt_set_last_error(kErrInvalidHandle);
        return FALSE;
    }
    auto *src = static_cast<WdsBlackboard *>(hSrcBB);
    auto *dst = static_cast<WdsBlackboard *>(hDstBB);
    std::vector<std::pair<std::pair<std::u16string, std::u16string>, WdsDataStored>> copied;
    for (const auto &kv : src->entries) {
        if (has_src && kv.first.first != src_ns) continue;
        const std::u16string &tns = has_dst ? dst_ns : kv.first.first;
        std::u16string k1, k2;
        WdsDataStored val;
        if (!tt::try_str_reserve(k1, tns.size()) ||
            !tt::try_str_reserve(k2, kv.first.second.size()) ||
            !try_copy_wds_data(kv.second, val) ||
            !tt::try_vec_grow(copied, copied.size() + 1u)) {
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
        k1 = tns;
        k2 = kv.first.second;
        copied.push_back({ { std::move(k1), std::move(k2) }, std::move(val) });
    }
    size_t new_nodes = 0;
    for (const auto &it : copied) {
        if ((dwFlags & 1u) && dst->entries.count(it.first)) continue;
        if (!dst->locked.count(it.first) && !dst->entries.count(it.first)) new_nodes++;
    }
    size_t probe_bytes = 0;
    constexpr size_t kEntryNode = sizeof(decltype(dst->entries)::value_type) + sizeof(void *) * 4u + 64u;
    if (new_nodes > 0 &&
        (__builtin_mul_overflow(new_nodes, kEntryNode, &probe_bytes) || !tt::try_alloc_probe(probe_bytes))) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    for (auto &it : copied) {
        if ((dwFlags & 1u) && dst->entries.count(it.first)) continue;
        if (dst->locked.count(it.first)) continue;
        auto dit = dst->entries.find(it.first);
        if (dit != dst->entries.end()) dit->second = std::move(it.second);
        else dst->entries.emplace(std::move(it.first), std::move(it.second));
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsCopyBlackboardItems(void *hSrcBB, void *hDstBB, const WCHAR *pwszNs, DWORD dwFlags)
{
    return tt_WdsCopyBlackboardItemsEx(hSrcBB, hDstBB, pwszNs, pwszNs, dwFlags, nullptr);
}

struct WdsBBEnumGuest {
    void *hInternal;
    WdsDataGuest current;
};

static WINAPI void *tt_WdsEnumFirstBlackboardItem(void *hBB, const WCHAR *pwszNs, const WCHAR *pwszFilter,
                                                   void *pEnumOut, DWORD dwFlags)
{
    (void)dwFlags;
    if (pEnumOut && !tt_mem_writable(pEnumOut, sizeof(WdsBBEnumGuest))) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    if (pEnumOut && !tt_poke_zero(pEnumOut, sizeof(WdsBBEnumGuest))) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    std::u16string ns, flt;
    bool has_ns = false;
    if (pwszNs) { if (!read_wstr(pwszNs, 512, &ns)) { tt_set_last_error(kErrInvalidParameter); return nullptr; } has_ns = true; ns = to_lower_w(ns); }
    if (pwszFilter && !read_wstr(pwszFilter, 512, &flt)) { tt_set_last_error(kErrInvalidParameter); return nullptr; }
    auto *en = new (std::nothrow) WdsBBEnum();
    if (!en) { tt_set_last_error(kErrNotEnoughMemory); return nullptr; }
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_blackboards.count(hBB)) { lk.unlock(); delete en; tt_set_last_error(kErrInvalidHandle); return nullptr; }
        auto *bb = static_cast<WdsBlackboard *>(hBB);
        for (const auto &kv : bb->entries) {
            if (has_ns && kv.first.first != ns) continue;
            std::u16string k1, k2;
            WdsDataStored v{};
            v.type = kv.second.type;
            v.num = kv.second.num;
            if (!tt::try_str_reserve(k1, kv.first.first.size()) ||
                !tt::try_str_reserve(k2, kv.first.second.size()) ||
                !tt::try_vec_grow(v.bytes, kv.second.bytes.size()) ||
                !tt::try_vec_grow(en->keys, en->keys.size() + 1u) ||
                !tt::try_vec_grow(en->vals, en->vals.size() + 1u)) {
                lk.unlock();
                delete en;
                tt_set_last_error(kErrNotEnoughMemory);
                return nullptr;
            }
            k1 = kv.first.first;
            k2 = kv.first.second;
            v.bytes = kv.second.bytes;
            en->keys.push_back({ std::move(k1), std::move(k2) });
            en->vals.push_back(std::move(v));
        }
    }
    if (en->vals.empty()) {
        delete en;
        tt_set_last_error(kErrNoMoreItems);
        return nullptr;
    }
    WdsBBEnumGuest g{};
    if (pEnumOut) {
        if (!wds_write_guest_data(en->vals[0], &g.current)) {
            delete en;
            tt_set_last_error(kErrInvalidParameter);
            return nullptr;
        }
        g.hInternal = en;
    }
    en->idx = 1;
    uint64_t gen = 0;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!tt::try_hash_insert_probe(g_wds_bb_enums)) {
            lk.unlock();
            if (pEnumOut) wds_free_owned_ptr(wds_guest_owned_ptr(g.current));
            delete en;
            tt_set_last_error(kErrNotEnoughMemory);
            return nullptr;
        }
        gen = ++g_wds_enum_gen;
        g_wds_bb_enums.emplace(en, gen);
    }
    if (pEnumOut && !tt_poke_copy(pEnumOut, &g, sizeof(g))) {
        bool owned = false;
        {
            tt::SysvScopedLock lk(g_wds_lock);
            auto it = g_wds_bb_enums.find(en);
            if (it != g_wds_bb_enums.end() && it->second == gen) {
                g_wds_bb_enums.erase(it);
                owned = true;
            }
        }
        wds_free_owned_ptr(wds_guest_owned_ptr(g.current));
        if (owned) delete en;
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    return en;
}

static WINAPI BOOL tt_WdsEnumNextBlackboardItem(void *pEnum)
{
    if (!pEnum) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    void *hEnum = pEnum;
    bool is_guest_struct = false;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_bb_enums.count(hEnum)) is_guest_struct = true;
    }
    WdsBBEnumGuest g{};
    if (is_guest_struct) {
        if (!tt_mem_writable(pEnum, sizeof(WdsBBEnumGuest)) || !tt_peek_copy(&g, pEnum, sizeof(g))) {
            tt_set_last_error(kErrInvalidHandle);
            return FALSE;
        }
        hEnum = g.hInternal;
    }
    WdsDataStored item;
    bool done = false;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        if (!g_wds_bb_enums.count(hEnum)) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
        auto *en = static_cast<WdsBBEnum *>(hEnum);
        if (en->idx >= en->vals.size()) done = true;
        else item = en->vals[en->idx++];
    }
    if (done) { tt_set_last_error(kErrNoMoreItems); return FALSE; }
    if (is_guest_struct) {
        if (!wds_write_guest_data(item, &g.current)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
        if (!tt_poke_copy(pEnum, &g, sizeof(g))) {
            wds_free_owned_ptr(wds_guest_owned_ptr(g.current));
            tt_set_last_error(kErrInvalidParameter);
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsAbortBlackboardItemEnum(void *hEnum)
{
    WdsBBEnum *en = nullptr;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        auto it = g_wds_bb_enums.find(hEnum);
        if (it != g_wds_bb_enums.end()) {
            en = static_cast<WdsBBEnum *>(it->first);
            g_wds_bb_enums.erase(it);
        }
    }
    if (!en) { tt_set_last_error(kErrInvalidHandle); return FALSE; }
    delete en;
    return TRUE;
}

static WINAPI BOOL tt_WdsInitialize(const WCHAR *pwszConfig, DWORD dwFlags, const WCHAR *pwszLogDir,
                                    const WCHAR *pwszBBFile, void *pReserved1, void *pReserved2, void *pReserved3)
{
    refresh_kernel32_handle();
    std::u16string cfg, ldir, bbf;
    if (pwszConfig && !read_wstr(pwszConfig, 1024, &cfg)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    if (pwszLogDir && !read_wstr(pwszLogDir, 1024, &ldir)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    if (pwszBBFile && !read_wstr(pwszBBFile, 1024, &bbf)) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    (void)dwFlags; (void)pReserved1; (void)pReserved2; (void)pReserved3;
    WdsBlackboard *new_bb = nullptr;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        g_wds_initialized = true;
        g_wds_exit_requested = false;
        g_wds_exit_code = 0;
        if (!g_wds_default_bb) {
            new_bb = new (std::nothrow) WdsBlackboard();
            if (new_bb && tt::try_hash_insert_probe(g_wds_blackboards)) {
                g_wds_default_bb = new_bb;
                g_wds_blackboards.insert(g_wds_default_bb);
                new_bb = nullptr;
            }
        }
    }
    delete new_bb;
    return TRUE;
}

static WINAPI BOOL tt_WdsTerminate(void)
{
    tt::SysvScopedLock lk(g_wds_lock);
    g_wds_initialized = false;
    g_wds_queue.clear();
    g_wds_offline_queue.clear();
    g_wds_subscribers.clear();
    g_wds_locked_groups.clear();
    return TRUE;
}

static WINAPI BOOL tt_WdsAddModule(const WCHAR *pwszModule, DWORD dwFlags, const WCHAR *pwszAlias, void *pReserved)
{
    std::u16string mod, alias;
    if (!read_wstr(pwszModule, 1024, &mod) || mod.empty()) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    if (pwszAlias && !read_wstr(pwszAlias, 512, &alias)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    (void)dwFlags; (void)pReserved;
    tt::SysvScopedLock lk(g_wds_lock);
    if (!tt::try_vec_grow(g_wds_modules, g_wds_modules.size() + 1u)) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    g_wds_modules.push_back(std::move(mod));
    return TRUE;
}

static DWORD *g_wds_ptr_stub_guest = nullptr;

static DWORD *wds_ptr_stub_cell(void)
{
    DWORD *c = __atomic_load_n(&g_wds_ptr_stub_guest, __ATOMIC_ACQUIRE);
    if (c) return c;
    auto *p = static_cast<DWORD *>(tt_heap_alloc(sizeof(DWORD), true));
    if (!p) return nullptr;
    DWORD *exp = nullptr;
    if (!__atomic_compare_exchange_n(&g_wds_ptr_stub_guest, &exp, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return exp;
    }
    return p;
}

static WINAPI void *tt_WdsGetPointer(DWORD dwIndex)
{
    {
        tt::ScopedLock lk(g_wds_lock);
        switch (dwIndex) {
        case 0: return g_wds_setup_log;
        case 1: return g_wds_default_bb;
#ifdef __x86_64__
        case 2: return (void *)g_wdscore_Kernel32;
#else
        case 2: { WdscoreLowData *d = wdscore_low_data(); return d ? (void *)d->kernel32 : nullptr; }
#endif
        default: break;
        }
    }
    return wds_ptr_stub_cell();
}

static WINAPI BOOL tt_WdsEnableExitEx(BOOL bEnable, DWORD dwFlags)
{
    (void)dwFlags;
    tt::ScopedLock lk(g_wds_lock);
    BOOL prev = g_wds_exit_enabled ? TRUE : FALSE;
    g_wds_exit_enabled = (bEnable != FALSE);
    return prev;
}

static WINAPI BOOL tt_WdsEnableExit(BOOL bEnable)
{
    return tt_WdsEnableExitEx(bEnable, 0);
}

static WINAPI BOOL tt_WdsExitImmediatelyEx(DWORD dwExitCode, DWORD dwFlags)
{
    (void)dwFlags;
    tt::ScopedLock lk(g_wds_lock);
    if (!g_wds_exit_enabled) return FALSE;
    g_wds_exit_requested = true;
    g_wds_exit_code = dwExitCode;
    return TRUE;
}

static WINAPI BOOL tt_WdsExitImmediately(DWORD dwExitCode)
{
    return tt_WdsExitImmediatelyEx(dwExitCode, 0);
}

static WINAPI BOOL tt_WdsGetCurrentExecutionGroup(DWORD *pdwGroup, DWORD *pdwFlags)
{
    if (!pdwGroup || !tt_mem_writable(pdwGroup, sizeof(DWORD))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    if (pdwFlags && !tt_mem_writable(pdwFlags, sizeof(DWORD))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    DWORD grp = 0, flg = 0;
    {
        tt::ScopedLock lk(g_wds_lock);
        if (!g_wds_initialized) return FALSE;
        grp = g_wds_cur_exec_group;
        flg = g_wds_locked_groups.count(grp) ? 1u : 0u;
    }
    *pdwGroup = grp;
    if (pdwFlags) *pdwFlags = flg;
    return TRUE;
}

static WINAPI BOOL tt_WdsSetNextExecutionGroup(DWORD dwGroup)
{
    tt::ScopedLock lk(g_wds_lock);
    if (g_wds_locked_groups.count(g_wds_cur_exec_group)) {
        tt_set_last_error(kErrAccessDenied);
        return FALSE;
    }
    g_wds_next_exec_group = dwGroup;
    return TRUE;
}

static WINAPI BOOL tt_WdsLockExecutionGroup(void)
{
    tt::SysvScopedLock lk(g_wds_lock);
    if (!g_wds_locked_groups.count(g_wds_cur_exec_group)) {
        if (!tt::try_alloc_probe(sizeof(decltype(g_wds_locked_groups)::value_type) + sizeof(void *) * 4u + 64u)) {
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
        g_wds_locked_groups.insert(g_wds_cur_exec_group);
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsUnlockExecutionGroup(void)
{
    tt::SysvScopedLock lk(g_wds_lock);
    return g_wds_locked_groups.erase(g_wds_cur_exec_group) ? TRUE : FALSE;
}

static WINAPI BOOL tt_WdsInitializeCallbackArray(void *pCallbacks, DWORD dwCount, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pCallbacks || dwCount == 0 || dwCount > 65536u || !tt_probe_write_array(pCallbacks, dwCount, sizeof(void *)) ||
        !tt_poke_zero(pCallbacks, (size_t)dwCount * sizeof(void *))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    return TRUE;
}

static WINAPI ULONG_PTR tt_WdsSubscribeEx(DWORD dwGroup, const WCHAR *pwszEvent, DWORD dwPriority,
                                          void *pfnCallback, void *pvCtx)
{
    std::u16string ev;
    if (!read_wstr(pwszEvent, 512, &ev) || ev.empty() || !pfnCallback || !tt_code_callable(pfnCallback)) {
        tt_set_last_error(kErrInvalidParameter);
        return 0;
    }
    WdsSubscriber sub;
    sub.group = dwGroup;
    sub.event_name = to_lower_w(ev);
    sub.priority = dwPriority;
    sub.callback = pfnCallback;
    sub.ctx = pvCtx;
    tt::SysvScopedLock lk(g_wds_lock);
    if (!tt::try_vec_grow(g_wds_subscribers, g_wds_subscribers.size() + 1u)) {
        tt_set_last_error(kErrNotEnoughMemory);
        return 0;
    }
    sub.cookie = g_wds_next_cookie++;
    g_wds_subscribers.push_back(std::move(sub));
    return sub.cookie;
}

static WINAPI BOOL tt_WdsUnsubscribeEx(ULONG_PTR cookie, DWORD dwGroup, const WCHAR *pwszEvent, DWORD dwFlags)
{
    (void)dwGroup; (void)dwFlags;
    std::u16string ev;
    if (pwszEvent && !read_wstr(pwszEvent, 512, &ev)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    if (cookie == 0) { tt_set_last_error(kErrInvalidParameter); return FALSE; }
    tt::SysvScopedLock lk(g_wds_lock);
    for (auto it = g_wds_subscribers.begin(); it != g_wds_subscribers.end(); ++it) {
        if (it->cookie == cookie) {
            g_wds_subscribers.erase(it);
            return TRUE;
        }
    }
    tt_set_last_error(kErrNotFound);
    return FALSE;
}

static WINAPI BOOL tt_WdsUnsubscribe(ULONG_PTR cookie)
{
    return tt_WdsUnsubscribeEx(cookie, 0, nullptr, 0);
}

static WINAPI BOOL tt_WdsDeleteEvent(const WCHAR *pwszEvent)
{
    std::u16string ev;
    if (!read_wstr(pwszEvent, 512, &ev) || ev.empty()) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    std::u16string key = to_lower_w(ev);
    tt::SysvScopedLock lk(g_wds_lock);
    size_t before = g_wds_queue.size() + g_wds_offline_queue.size();
    auto pred = [&](const WdsQueuedEvent &q) { return q.event_name == key; };
    g_wds_queue.erase(std::remove_if(g_wds_queue.begin(), g_wds_queue.end(), pred), g_wds_queue.end());
    g_wds_offline_queue.erase(std::remove_if(g_wds_offline_queue.begin(), g_wds_offline_queue.end(), pred), g_wds_offline_queue.end());
    if (g_wds_queue.size() + g_wds_offline_queue.size() == before) {
        tt_set_last_error(kErrNotFound);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsPublishEx(DWORD dwGroup, const WCHAR *pwszEvent, const void *pData, DWORD dwFlags,
                                   DWORD dwParam1, DWORD dwParam2, DWORD dwParam3)
{
    (void)dwParam1; (void)dwParam2; (void)dwParam3;
    std::u16string ev;
    if (!read_wstr(pwszEvent, 512, &ev) || ev.empty()) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsQueuedEvent q;
    q.group = dwGroup;
    q.event_name = to_lower_w(ev);
    q.flags = dwFlags;
    if (pData && !wds_read_guest_data(pData, &q.data)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_wds_lock);
    if (!tt::try_vec_grow(g_wds_queue, g_wds_queue.size() + 1u)) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    g_wds_queue.push_back(std::move(q));
    return TRUE;
}

static WINAPI BOOL tt_WdsPublish(const WCHAR *pwszEvent, const void *pData, DWORD dwFlags,
                                 DWORD dwParam1, DWORD dwParam2, DWORD dwParam3)
{
    DWORD grp = 0;
    {
        tt::ScopedLock lk(g_wds_lock);
        grp = g_wds_cur_exec_group;
    }
    return tt_WdsPublishEx(grp, pwszEvent, pData, dwFlags, dwParam1, dwParam2, dwParam3);
}

static WINAPI BOOL tt_WdsPublishOffline(const WCHAR *pwszEvent, const void *pData, DWORD dwFlags,
                                        DWORD dwParam1, DWORD dwParam2, DWORD dwParam3)
{
    (void)dwParam1; (void)dwParam2; (void)dwParam3;
    std::u16string ev;
    if (!read_wstr(pwszEvent, 512, &ev) || ev.empty()) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    WdsQueuedEvent q;
    q.event_name = to_lower_w(ev);
    q.flags = dwFlags;
    if (pData && !wds_read_guest_data(pData, &q.data)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    tt::SysvScopedLock lk(g_wds_lock);
    if (!tt::try_vec_grow(g_wds_offline_queue, g_wds_offline_queue.size() + 1u)) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    g_wds_offline_queue.push_back(std::move(q));
    return TRUE;
}

typedef DWORD (WINAPI *wds_cb_t)(DWORD dwEventId, void *pData, void *pvCtx);

static void wds_free_owned_ptr(void *ptr)
{
    if (!ptr) return;
    void *to_free = nullptr;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        auto it = g_wds_data_allocs.find(ptr);
        if (it != g_wds_data_allocs.end()) {
            to_free = *it;
            g_wds_data_allocs.erase(it);
        }
    }
    tt_heap_free(to_free);
}

static void *wds_guest_owned_ptr(const WdsDataGuest &g)
{
    if ((g.dwType == WDS_DATA_BINARY || g.dwType == WDS_DATA_STRINGA || g.dwType == WDS_DATA_STRINGW) && g.pvData)
        return g.pvData;
    return nullptr;
}

struct WdsDispatchState {
    std::vector<WdsSubscriber> subs;
    WdsDataStored data;
    WdsDataGuest *gd = nullptr;
    void *owned_ptr = nullptr;
};

static void wds_dispatch_cleanup(void *p)
{
    auto *st = static_cast<WdsDispatchState *>(p);
    if (!st) return;
    wds_free_owned_ptr(st->owned_ptr);
    tt_heap_free(st->gd);
    delete st;
}

static DWORD wds_dispatch_event(DWORD dwGroup, std::u16string ev_lower, WdsDataStored &&data)
{
    auto *st = new (std::nothrow) WdsDispatchState();
    if (!st) return 0;
    st->gd = static_cast<WdsDataGuest *>(tt_heap_alloc(sizeof(WdsDataGuest), true));
    if (!st->gd) { delete st; return 0; }
    st->data = std::move(data);
    bool oom = false;
    {
        tt::SysvScopedLock lk(g_wds_lock);
        for (const auto &s : g_wds_subscribers) {
            if ((s.group == 0 || dwGroup == 0 || s.group == dwGroup) && s.event_name == ev_lower) {
                WdsSubscriber copy{};
                if (!tt::try_str_reserve(copy.event_name, s.event_name.size()) ||
                    !tt::try_vec_grow(st->subs, st->subs.size() + 1u)) {
                    oom = true;
                    break;
                }
                copy.cookie = s.cookie;
                copy.group = s.group;
                copy.event_name = s.event_name;
                copy.priority = s.priority;
                copy.callback = s.callback;
                copy.ctx = s.ctx;
                copy.flags = s.flags;
                st->subs.push_back(std::move(copy));
            }
        }
    }
    if (oom) { tt_heap_free(st->gd); delete st; return 0; }
    ev_lower.clear();
    ev_lower.shrink_to_fit();
    std::stable_sort(st->subs.begin(), st->subs.end(), [](const WdsSubscriber &a, const WdsSubscriber &b) {
        return a.priority < b.priority;
    });
    DWORD last_rc = 0;
    tt::UnwindUndo undo(st, wds_dispatch_cleanup);
    for (const auto &s : st->subs) {
        memset(st->gd, 0, sizeof(*st->gd));
        if (wds_write_guest_data(st->data, st->gd)) {
            st->owned_ptr = wds_guest_owned_ptr(*st->gd);
            auto fn = reinterpret_cast<wds_cb_t>(s.callback);
            {
                tt::AppCall ac;
                last_rc = fn(dwGroup, st->gd, s.ctx);
            }
            void *p = st->owned_ptr;
            st->owned_ptr = nullptr;
            wds_free_owned_ptr(p);
            memset(st->gd, 0, sizeof(*st->gd));
        }
    }
    undo.end();
    tt_heap_free(st->gd);
    delete st;
    return last_rc;
}

static WINAPI BOOL tt_WdsPublishImmediateEx(DWORD dwGroup, const WCHAR *pwszEvent, const void *pData,
                                            DWORD dwFlags, DWORD *pdwResult)
{
    std::u16string ev_lower;
    {
        std::u16string ev;
        if (!read_wstr(pwszEvent, 512, &ev) || ev.empty()) {
            tt_set_last_error(kErrInvalidParameter);
            return FALSE;
        }
        if (pdwResult && !tt_mem_writable(pdwResult, sizeof(DWORD))) {
            tt_set_last_error(kErrInvalidParameter);
            return FALSE;
        }
        ev_lower = to_lower_w(ev);
    }
    WdsDataStored data;
    if (pData && !wds_read_guest_data(pData, &data)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    (void)dwFlags;
    DWORD rc = wds_dispatch_event(dwGroup, std::move(ev_lower), std::move(data));
    if (pdwResult && !tt_poke_copy(pdwResult, &rc, sizeof rc)) {
        tt_set_last_error(998u /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsPublishImmediateAsynch(DWORD dwGroup, const WCHAR *pwszEvent, const void *pData,
                                                DWORD dwFlags, DWORD dwParam1, DWORD dwParam2)
{
    (void)dwParam1; (void)dwParam2;
    return tt_WdsPublishImmediateEx(dwGroup, pwszEvent, pData, dwFlags, nullptr);
}

static WINAPI BOOL tt_WdsExecuteWorkQueueEx(DWORD dwStartGroup, DWORD dwEndGroup, DWORD dwFlags,
                                            void *pParam1, void *pParam2, void *pParam3, void *pParam4)
{
    (void)dwEndGroup; (void)dwFlags; (void)pParam1; (void)pParam2; (void)pParam3; (void)pParam4;
    for (;;) {
        WdsQueuedEvent next;
        bool found = false;
        {
            tt::SysvScopedLock lk(g_wds_lock);
            if (g_wds_exit_requested) break;
            if (g_wds_queue.empty()) break;
            size_t pick = 0;
            if (dwStartGroup != 0) {
                for (size_t i = 0; i < g_wds_queue.size(); i++) {
                    if (g_wds_queue[i].group == dwStartGroup) { pick = i; break; }
                }
            }
            next = std::move(g_wds_queue[pick]);
            g_wds_queue.erase(g_wds_queue.begin() + (ptrdiff_t)pick);
            g_wds_cur_exec_group = next.group ? next.group : g_wds_next_exec_group;
            found = true;
        }
        if (!found) break;
        wds_dispatch_event(next.group, std::move(next.event_name), std::move(next.data));
    }
    return TRUE;
}

static WINAPI BOOL tt_WdsExecuteWorkQueue2(DWORD dwStartGroup, DWORD dwEndGroup, DWORD dwFlags,
                                           void *pParam1, void *pParam2, void *pParam3)
{
    return tt_WdsExecuteWorkQueueEx(dwStartGroup, dwEndGroup, dwFlags, pParam1, pParam2, pParam3, nullptr);
}

static WINAPI BOOL tt_WdsExecuteWorkQueue(DWORD dwStartGroup, DWORD dwEndGroup, DWORD dwFlags,
                                          void *pParam1, void *pParam2, void *pParam3)
{
    return tt_WdsExecuteWorkQueueEx(dwStartGroup, dwEndGroup, dwFlags, pParam1, pParam2, pParam3, nullptr);
}

typedef BOOL (WINAPI *wds_iter_cb_t)(const WCHAR *pwszEvent, void *pData, void *pvCtx);

struct WdsIterState {
    std::vector<WdsQueuedEvent> snap;
    WdsDataGuest *gd = nullptr;
    WCHAR *ev_buf = nullptr;
    void *owned_ptr = nullptr;
};

static void wds_iter_cleanup(void *p)
{
    auto *st = static_cast<WdsIterState *>(p);
    if (!st) return;
    wds_free_owned_ptr(st->owned_ptr);
    tt_heap_free(st->ev_buf);
    tt_heap_free(st->gd);
    delete st;
}

static BOOL wds_iterate_queue_common(bool offline, DWORD dwGroup, const WCHAR *pwszFilter,
                                     void *pfnIter, void *pvCtx)
{
    if (!pfnIter || !tt_code_callable(pfnIter)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    auto *st = new (std::nothrow) WdsIterState();
    if (!st) {
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    st->gd = static_cast<WdsDataGuest *>(tt_heap_alloc(sizeof(WdsDataGuest), true));
    if (!st->gd) {
        delete st;
        tt_set_last_error(kErrNotEnoughMemory);
        return FALSE;
    }
    {
        std::u16string flt;
        bool has_flt = false;
        if (pwszFilter) {
            if (!read_wstr(pwszFilter, 512, &flt)) {
                tt_heap_free(st->gd);
                delete st;
                tt_set_last_error(kErrInvalidParameter);
                return FALSE;
            }
            has_flt = !flt.empty();
            flt = to_lower_w(flt);
        }
        bool oom = false;
        {
            tt::SysvScopedLock lk(g_wds_lock);
            const auto &src = offline ? g_wds_offline_queue : g_wds_queue;
            for (const auto &q : src) {
                if (dwGroup != 0 && q.group != dwGroup) continue;
                if (has_flt && q.event_name != flt) continue;
                WdsQueuedEvent copy{};
                if (!tt::try_str_reserve(copy.event_name, q.event_name.size()) ||
                    !try_copy_wds_data(q.data, copy.data) ||
                    !tt::try_vec_grow(st->snap, st->snap.size() + 1u)) {
                    oom = true;
                    break;
                }
                copy.group = q.group;
                copy.event_name = q.event_name;
                copy.flags = q.flags;
                st->snap.push_back(std::move(copy));
            }
        }
        if (oom) {
            tt_heap_free(st->gd);
            delete st;
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
    }
    auto fn = reinterpret_cast<wds_iter_cb_t>(pfnIter);
    tt::UnwindUndo undo(st, wds_iter_cleanup);
    for (const auto &q : st->snap) {
        size_t ev_bytes = (q.event_name.size() + 1) * sizeof(WCHAR);
        st->ev_buf = static_cast<WCHAR *>(tt_heap_alloc(ev_bytes, false));
        if (!st->ev_buf) {
            undo.end();
            wds_iter_cleanup(st);
            tt_set_last_error(kErrNotEnoughMemory);
            return FALSE;
        }
        memcpy(st->ev_buf, q.event_name.c_str(), ev_bytes);
        memset(st->gd, 0, sizeof(*st->gd));
        if (wds_write_guest_data(q.data, st->gd)) {
            st->owned_ptr = wds_guest_owned_ptr(*st->gd);
            BOOL cont = FALSE;
            {
                tt::AppCall ac;
                cont = fn(st->ev_buf, st->gd, pvCtx);
            }
            void *p = st->owned_ptr;
            st->owned_ptr = nullptr;
            wds_free_owned_ptr(p);
            WCHAR *eb = st->ev_buf;
            st->ev_buf = nullptr;
            tt_heap_free(eb);
            memset(st->gd, 0, sizeof(*st->gd));
            if (!cont) break;
        } else {
            WCHAR *eb = st->ev_buf;
            st->ev_buf = nullptr;
            tt_heap_free(eb);
        }
    }
    undo.end();
    wds_iter_cleanup(st);
    return TRUE;
}

static WINAPI BOOL tt_WdsIterateQueue(DWORD dwGroup, const WCHAR *pwszEvent, void *pfnIter, void *pvCtx,
                                      DWORD dwFlags, void *pParam1, void *pParam2)
{
    (void)dwFlags; (void)pParam1; (void)pParam2;
    return wds_iterate_queue_common(false, dwGroup, pwszEvent, pfnIter, pvCtx);
}

static WINAPI BOOL tt_WdsIterateOfflineQueue(DWORD dwGroup, const WCHAR *pwszEvent, void *pfnIter, void *pvCtx,
                                             DWORD dwFlags, void *pParam1, void *pParam2)
{
    (void)dwFlags; (void)pParam1; (void)pParam2;
    return wds_iterate_queue_common(true, dwGroup, pwszEvent, pfnIter, pvCtx);
}

/* =========================================================================
 * 2. regapi.dll (69 exports)
 * ========================================================================= */

struct RegWinStationRec {
    std::u16string name;
    std::vector<BYTE> config;
    std::vector<BYTE> security;
    std::map<std::u16string, DWORD> num_values;
    std::map<std::u16string, std::u16string> str_values;
    DWORD shadow = 0;
};

struct RegDriverRec {
    std::u16string name;
    std::vector<BYTE> config;
};

struct RegServerState {
    std::u16string server_name;
    std::map<std::u16string, RegWinStationRec> winstations;
    std::map<std::u16string, RegDriverRec> pds;
    std::map<std::u16string, RegDriverRec> wds;
    std::map<std::u16string, RegDriverRec> cds;
    std::map<std::u16string, std::vector<BYTE>> user_configs;
    std::vector<BYTE> default_user_config;
};

pthread_mutex_t g_regapi_lock = PTHREAD_MUTEX_INITIALIZER;
RegServerState g_regapi_local;
bool g_regapi_local_seeded = false;
std::unordered_set<void *> g_regapi_servers;
std::unordered_map<void *, void *> g_regapi_cmdlists;

static void regapi_seed_server(RegServerState &s)
{
    auto add_ws = [&](const std::u16string &name, DWORD wd_flag) {
        RegWinStationRec ws;
        ws.name = name;
        ws.config.assign(64, 0);
        ws.num_values[u"fenablerd"] = wd_flag;
        ws.num_values[u"maxinstancecount"] = 0xFFFFFFFFu;
        ws.str_values[u"comment"] = u"Titania Terminal Services";
        s.winstations[to_lower_w(name)] = std::move(ws);
    };
    add_ws(u"Console", 1);
    add_ws(u"RDP-Tcp", 1);

    RegDriverRec pd;
    pd.name = u"tcp";
    pd.config.assign(32, 0);
    s.pds[u"tcp"] = pd;

    RegDriverRec wd;
    wd.name = u"rdpwd";
    wd.config.assign(32, 0);
    s.wds[u"rdpwd"] = wd;

    RegDriverRec cd;
    cd.name = u"tdtcp";
    cd.config.assign(32, 0);
    s.cds[u"tdtcp"] = cd;

    s.default_user_config.assign(128, 0);
}

static RegServerState *regapi_resolve_locked(HANDLE hServer)
{
    if (!g_regapi_local_seeded) {
        g_regapi_local.server_name = u"LOCALHOST";
        regapi_seed_server(g_regapi_local);
        g_regapi_local_seeded = true;
    }
    if (!hServer) return &g_regapi_local;
    if (!g_regapi_servers.count(hServer)) return nullptr;
    return static_cast<RegServerState *>(hServer);
}

static WINAPI HANDLE tt_RegOpenServerW(const WCHAR *pwszServerName)
{
    std::u16string name;
    if (pwszServerName && !read_wstr(pwszServerName, 256, &name)) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    auto *srv = new (std::nothrow) RegServerState();
    if (!srv) { tt_set_last_error(kErrNotEnoughMemory); return nullptr; }
    srv->server_name = name.empty() ? u"LOCALHOST" : std::move(name);
    regapi_seed_server(*srv);
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        if (!tt::try_hash_insert_probe(g_regapi_servers)) {
            lk.unlock();
            delete srv;
            tt_set_last_error(kErrNotEnoughMemory);
            return nullptr;
        }
        g_regapi_servers.insert(srv);
    }
    return srv;
}

static WINAPI HANDLE tt_RegOpenServerA(const char *pszServerName)
{
    std::string name;
    if (pszServerName && !read_cstr(pszServerName, 256, &name)) {
        tt_set_last_error(kErrInvalidParameter);
        return nullptr;
    }
    std::u16string w = tt_acp_to_u16(name);
    return tt_RegOpenServerW(pszServerName ? reinterpret_cast<const WCHAR *>(w.c_str()) : nullptr);
}

static WINAPI DWORD tt_RegCloseServer(HANDLE hServer)
{
    RegServerState *srv = nullptr;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto it = g_regapi_servers.find(hServer);
        if (it != g_regapi_servers.end()) {
            srv = static_cast<RegServerState *>(*it);
            g_regapi_servers.erase(it);
        }
    }
    if (!srv) return kErrInvalidHandle;
    delete srv;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegBuildNumberQuery(HANDLE hServer, DWORD *pdwBuild)
{
    if (!hServer) { tt_raise_av(); return kErrInvalidHandle; }
    if (!pdwBuild || !tt_mem_writable(pdwBuild, sizeof(DWORD))) return kErrInvalidParameter;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        if (!regapi_resolve_locked(hServer)) return kErrInvalidHandle;
    }
    *pdwBuild = 26100u;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegGetTServerVersion(HANDLE hServer, DWORD *pdwVersion)
{
    if (!hServer) { tt_raise_av(); return kErrInvalidHandle; }
    if (!pdwVersion || !tt_mem_writable(pdwVersion, sizeof(DWORD))) return kErrInvalidParameter;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        if (!regapi_resolve_locked(hServer)) return kErrInvalidHandle;
    }
    *pdwVersion = 0x000A0000u;
    return kErrSuccess;
}

static WINAPI BOOL tt_RegIsTServer(const WCHAR *pwszServerName)
{
    std::u16string name;
    if (pwszServerName && !read_wstr(pwszServerName, 256, &name)) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_RegQueryOEMId(WCHAR *pwszOemId, DWORD cchOemId)
{
    if (!pwszOemId || cchOemId == 0) return kErrInvalidParameter;
    if (!write_wstr_checked(u"MS-TS", pwszOemId, cchOemId)) return kErrInsufficientBuffer;
    return kErrSuccess;
}

static WINAPI BOOL tt_RegDenyTSConnectionsPolicy(void)
{
    typedef LONG (WINAPI *rok_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rqv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rck_t)(HANDLE);
    static void *s1, *s2, *s3;
    auto rok = (rok_t)tt_cached_builtin(&s1, "advapi32", "RegOpenKeyExW");
    auto rqv = (rqv_t)tt_cached_builtin(&s2, "advapi32", "RegQueryValueExW");
    auto rck = (rck_t)tt_cached_builtin(&s3, "advapi32", "RegCloseKey");
    if (rok && rqv && rck) {
        static const char16_t kPath[] = u"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services";
        static const char16_t kVal[] = u"fDenyTSConnections";
        HANDLE hk = nullptr;
        if (rok((HANDLE)(ULONG_PTR)0x80000002u, reinterpret_cast<const WCHAR *>(kPath), 0, 0x20019u, &hk) == 0 && hk) {
            DWORD type = 0, val = 1, cb = sizeof(val);
            LONG rc = rqv(hk, reinterpret_cast<const WCHAR *>(kVal), nullptr, &type, reinterpret_cast<BYTE *>(&val), &cb);
            rck(hk);
            if (rc == 0 && type == 4u /* REG_DWORD */ && cb == sizeof(DWORD))
                return val != 0 ? TRUE : FALSE;
        }
    }
    return FALSE;
}

static WINAPI DWORD tt_RegGetMachinePolicyEx(BOOL bForce, HANDLE hServer, void *pPolicy, DWORD *pdwStatus)
{
    (void)bForce;
    if (!pPolicy || !tt_mem_writable(pPolicy, sizeof(DWORD))) return kErrInvalidParameter;
    if (pdwStatus && !tt_mem_writable(pdwStatus, sizeof(DWORD))) return kErrInvalidParameter;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        if (!regapi_resolve_locked(hServer)) return kErrInvalidHandle;
    }
    DWORD zero = 0;
    if (!tt_poke_copy(pPolicy, &zero, sizeof(zero))) return kErrInvalidParameter;
    if (pdwStatus && !tt_poke_copy(pdwStatus, &zero, sizeof(zero))) return kErrInvalidParameter;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegGetMachinePolicy(HANDLE hServer, void *pPolicy)
{
    return tt_RegGetMachinePolicyEx(FALSE, hServer, pPolicy, nullptr);
}

static WINAPI DWORD tt_RegGetUserPolicy(const WCHAR *pwszUser, void *pPolicy, void *pMerged)
{
    std::u16string user;
    if (pwszUser && !read_wstr(pwszUser, 256, &user)) return kErrInvalidParameter;
    if (!pPolicy || !tt_mem_writable(pPolicy, sizeof(DWORD))) return kErrInvalidParameter;
    if (pMerged && !tt_mem_writable(pMerged, sizeof(DWORD))) return kErrInvalidParameter;
    DWORD zero = 0;
    if (!tt_poke_copy(pPolicy, &zero, sizeof(zero))) return kErrInvalidParameter;
    if (pMerged && !tt_poke_copy(pMerged, &zero, sizeof(zero))) return kErrInvalidParameter;
    return kErrSuccess;
}

static WINAPI BOOL tt_RegIsMachineInHelpMode(void)
{
    typedef LONG (WINAPI *rok_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rqv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rck_t)(HANDLE);
    static void *s1, *s2, *s3;
    auto rok = (rok_t)tt_cached_builtin(&s1, "advapi32", "RegOpenKeyExW");
    auto rqv = (rqv_t)tt_cached_builtin(&s2, "advapi32", "RegQueryValueExW");
    auto rck = (rck_t)tt_cached_builtin(&s3, "advapi32", "RegCloseKey");
    if (rok && rqv && rck) {
        static const char16_t kPath[] = u"SYSTEM\\CurrentControlSet\\Control\\Terminal Server";
        static const char16_t kVal[] = u"fAllowToGetHelp";
        HANDLE hk = nullptr;
        if (rok((HANDLE)(ULONG_PTR)0x80000002u, reinterpret_cast<const WCHAR *>(kPath), 0, 0x20019u, &hk) == 0 && hk) {
            DWORD type = 0, val = 0, cb = sizeof(val);
            LONG rc = rqv(hk, reinterpret_cast<const WCHAR *>(kVal), nullptr, &type, reinterpret_cast<BYTE *>(&val), &cb);
            rck(hk);
            if (rc == 0 && type == 4u /* REG_DWORD */ && cb == sizeof(DWORD))
                return val != 0 ? TRUE : FALSE;
        }
    }
    return FALSE;
}

static WINAPI DWORD tt_RegIsMachinePolicyAllowHelp(DWORD *pdwAllow)
{
    if (pdwAllow && !tt_mem_writable(pdwAllow, sizeof(DWORD)))
        return FALSE;
    typedef LONG (WINAPI *rok_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rqv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rck_t)(HANDLE);
    static void *s1, *s2, *s3;
    auto rok = (rok_t)tt_cached_builtin(&s1, "advapi32", "RegOpenKeyExW");
    auto rqv = (rqv_t)tt_cached_builtin(&s2, "advapi32", "RegQueryValueExW");
    auto rck = (rck_t)tt_cached_builtin(&s3, "advapi32", "RegCloseKey");
    if (rok && rqv && rck) {
        static const char16_t kPath[] = u"SOFTWARE\\Policies\\Microsoft\\Windows NT\\Terminal Services";
        static const char16_t kVal[] = u"fAllowToGetHelp";
        HANDLE hk = nullptr;
        if (rok((HANDLE)(ULONG_PTR)0x80000002u, reinterpret_cast<const WCHAR *>(kPath), 0, 0x20019u, &hk) == 0 && hk) {
            DWORD type = 0, val = 0, cb = sizeof(val);
            LONG rc = rqv(hk, reinterpret_cast<const WCHAR *>(kVal), nullptr, &type, reinterpret_cast<BYTE *>(&val), &cb);
            rck(hk);
            if (rc == 0 && type == 4u /* REG_DWORD */ && cb == sizeof(DWORD)) {
                if (pdwAllow) {
                    DWORD out = (val != 0) ? 1u : 0u;
                    if (!tt_poke_copy(pdwAllow, &out, sizeof(out))) return FALSE;
                }
                return TRUE;
            }
        }
    }
    return FALSE;
}

static WINAPI DWORD tt_WaitForTSConnectionsPolicyChanges(HANDLE hEvent)
{
    if (!hEvent) return kErrInvalidHandle;
    typedef DWORD (WINAPI *wfso_t)(HANDLE, DWORD);
    static void *s_;
    auto wfso = (wfso_t)tt_cached_builtin(&s_, "kernel32", "WaitForSingleObject");
    if (wfso && wfso(hEvent, 0) == 0xFFFFFFFFu /* WAIT_FAILED */)
        return kErrInvalidHandle;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegQueryUtilityCommandList(DWORD *pdwCount, WCHAR ***pppList)
{
    if (!pdwCount || !pppList) { tt_raise_av(true); return kErrInvalidParameter; }
    WCHAR **zl = nullptr; DWORD zc = 0;
    if (!tt_probe_poke_copy(pppList, &zl, sizeof zl) || !tt_probe_poke_copy(pdwCount, &zc, sizeof zc))
        return kErrInvalidParameter;
    WCHAR **arr = static_cast<WCHAR **>(tt_heap_alloc(2 * sizeof(WCHAR *), true));
    if (!arr) return kErrNotEnoughMemory;
    WCHAR *cmd = static_cast<WCHAR *>(tt_heap_alloc(8 * sizeof(WCHAR), true));
    if (!cmd) { tt_heap_free(arr); return kErrNotEnoughMemory; }
    static const char16_t kCmd[] = u"cmd.exe";
    memcpy(cmd, kCmd, sizeof(kCmd));
    arr[0] = cmd;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        if (!tt::try_hash_insert_probe(g_regapi_cmdlists)) {
            lk.unlock();
            tt_heap_free(cmd);
            tt_heap_free(arr);
            return kErrNotEnoughMemory;
        }
        g_regapi_cmdlists[arr] = cmd;
    }
    DWORD cnt = 1;
    if (!tt_probe_poke_copy(pppList, &arr, sizeof arr) || !tt_probe_poke_copy(pdwCount, &cnt, sizeof cnt)) {
        void *saved_cmd = nullptr;
        bool owned = false;
        {
            tt::SysvScopedLock lk(g_regapi_lock);
            auto it = g_regapi_cmdlists.find(arr);
            if (it != g_regapi_cmdlists.end()) {
                saved_cmd = it->second;
                g_regapi_cmdlists.erase(it);
                owned = true;
            }
        }
        if (owned) {
            if (saved_cmd) tt_heap_free(saved_cmd);
            tt_heap_free(arr);
        }
        return kErrInvalidParameter;
    }
    return kErrSuccess;
}

static WINAPI DWORD tt_RegFreeUtilityCommandList(WCHAR **ppList)
{
    if (!ppList) return kErrSuccess;
    void *saved_cmd = nullptr;
    bool owned = false;
    {
        tt::ScopedLock lk(g_regapi_lock);
        auto it = g_regapi_cmdlists.find(ppList);
        if (it != g_regapi_cmdlists.end()) {
            saved_cmd = it->second;
            g_regapi_cmdlists.erase(it);
            owned = true;
        }
    }
    if (!owned) return kErrInvalidParameter;
    tt_heap_free(saved_cmd);
    tt_heap_free(ppList);
    return kErrSuccess;
}

/* Generic PD / WD / CD driver helpers */
enum RegDrvKind { REG_DRV_PD, REG_DRV_WD, REG_DRV_CD };

static std::map<std::u16string, RegDriverRec> &drv_map(RegServerState *srv, RegDrvKind k)
{
    return k == REG_DRV_PD ? srv->pds : (k == REG_DRV_WD ? srv->wds : srv->cds);
}

static DWORD reg_drv_create_w(RegDrvKind k, HANDLE hServer, const WCHAR *pwszName, BOOL bCreate,
                              const void *pCfg, DWORD cbCfg)
{
    std::u16string name;
    if (!read_wstr(pwszName, 256, &name) || name.empty()) return kErrInvalidParameter;
    if (cbCfg > 0 && (!pCfg || !tt_mem_readable(pCfg, cbCfg))) return kErrInvalidParameter;
    if (cbCfg > 0 && !tt::try_alloc_probe(cbCfg)) return kErrNotEnoughMemory;
    std::vector<BYTE> blob(cbCfg);
    if (cbCfg > 0 && !tt_peek_copy(blob.data(), pCfg, cbCfg)) return kErrInvalidParameter;
    auto key = to_lower_w(name);
    tt::SysvScopedLock lk(g_regapi_lock);
    auto *srv = regapi_resolve_locked(hServer);
    if (!srv) return kErrInvalidHandle;
    auto &m = drv_map(srv, k);
    auto it = m.find(key);
    if (!bCreate && it == m.end()) return kErrNotFound;
    if (it != m.end()) {
        it->second = { std::move(name), std::move(blob) };
    } else {
        if (!tt::try_alloc_probe(sizeof(std::remove_reference_t<decltype(m)>::value_type) + sizeof(void *) * 4u + 64u))
            return kErrNotEnoughMemory;
        m.emplace(std::move(key), RegDriverRec{ std::move(name), std::move(blob) });
    }
    return kErrSuccess;
}

static DWORD reg_drv_delete_w(RegDrvKind k, HANDLE hServer, const WCHAR *pwszName)
{
    std::u16string name;
    if (!read_wstr(pwszName, 256, &name) || name.empty()) return kErrInvalidParameter;
    auto key = to_lower_w(name);
    tt::SysvScopedLock lk(g_regapi_lock);
    auto *srv = regapi_resolve_locked(hServer);
    if (!srv) return kErrInvalidHandle;
    return drv_map(srv, k).erase(key) ? kErrSuccess : kErrNotFound;
}

static DWORD reg_drv_query_w(RegDrvKind k, HANDLE hServer, const WCHAR *pwszName, void *pCfg, DWORD cbCfg, DWORD *pcbRet)
{
    std::u16string name;
    if (!read_wstr(pwszName, 256, &name) || name.empty()) return kErrInvalidParameter;
    if (pcbRet && !tt_mem_writable(pcbRet, sizeof(DWORD))) return kErrInvalidParameter;
    auto key = to_lower_w(name);
    std::vector<BYTE> blob;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(hServer);
        if (!srv) return kErrInvalidHandle;
        auto &m = drv_map(srv, k);
        auto it = m.find(key);
        if (it == m.end()) return kErrNotFound;
        if (!tt::try_vec_grow(blob, it->second.config.size())) return kErrNotEnoughMemory;
        blob = it->second.config;
    }
    if (pcbRet) *pcbRet = (DWORD)blob.size();
    if (!pCfg || cbCfg < blob.size()) return kErrInsufficientBuffer;
    if (!blob.empty()) {
        if (!tt_poke_copy(pCfg, blob.data(), blob.size())) return kErrInvalidParameter;
    }
    return kErrSuccess;
}

static DWORD reg_drv_enum_w(RegDrvKind k, HANDLE hServer, DWORD *pIndex, DWORD *pEntries,
                            WCHAR *pBuf, DWORD *pcbBuf)
{
    if (!pIndex || !tt_mem_writable(pIndex, sizeof(DWORD)) ||
        !pEntries || !tt_mem_writable(pEntries, sizeof(DWORD)) ||
        !pcbBuf || !tt_mem_writable(pcbBuf, sizeof(DWORD)))
        return kErrInvalidParameter;
    std::vector<std::u16string> names;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(hServer);
        if (!srv) return kErrInvalidHandle;
        const auto &m = drv_map(srv, k);
        if (!tt::try_vec_grow(names, m.size())) return kErrNotEnoughMemory;
        for (const auto &kv : m) {
            std::u16string s;
            if (!tt::try_str_reserve(s, kv.second.name.size())) return kErrNotEnoughMemory;
            s = kv.second.name;
            names.push_back(std::move(s));
        }
    }
    DWORD start = *pIndex;
    if (start >= names.size()) { *pEntries = 0; return kErrNoMoreItems; }
    DWORD cap = *pcbBuf;
    size_t needed = 0;
    for (size_t i = start; i < names.size(); i++) needed += (names[i].size() + 1) * sizeof(WCHAR);
    needed += sizeof(WCHAR);
    *pcbBuf = (DWORD)needed;
    if (!pBuf || cap < needed) { *pEntries = 0; return kErrMoreData; }
    if (!tt_mem_writable(pBuf, needed)) return kErrInvalidParameter;
    BYTE *dst = reinterpret_cast<BYTE *>(pBuf);
    DWORD count = 0;
    for (size_t i = start; i < names.size(); i++) {
        size_t cb = (names[i].size() + 1) * sizeof(WCHAR);
        if (!tt_poke_copy(dst, names[i].c_str(), cb)) return kErrInvalidParameter;
        dst += cb;
        count++;
    }
    WCHAR nul = 0;
    if (!tt_poke_copy(dst, &nul, sizeof(WCHAR))) return kErrInvalidParameter;
    DWORD idx_out = (DWORD)names.size();
    if (!tt_poke_copy(pIndex, &idx_out, sizeof(idx_out))) return kErrInvalidParameter;
    if (!tt_poke_copy(pEntries, &count, sizeof(count))) return kErrInvalidParameter;
    return kErrSuccess;
}

static DWORD reg_drv_enum_a(RegDrvKind k, HANDLE hServer, DWORD *pIndex, DWORD *pEntries,
                            char *pBuf, DWORD *pcbBuf)
{
    if (!pIndex || !tt_mem_writable(pIndex, sizeof(DWORD)) ||
        !pEntries || !tt_mem_writable(pEntries, sizeof(DWORD)) ||
        !pcbBuf || !tt_mem_writable(pcbBuf, sizeof(DWORD)))
        return kErrInvalidParameter;
    std::vector<std::u16string> wnames;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(hServer);
        if (!srv) return kErrInvalidHandle;
        const auto &m = drv_map(srv, k);
        if (!tt::try_vec_grow(wnames, m.size())) return kErrNotEnoughMemory;
        for (const auto &kv : m) {
            std::u16string s;
            if (!tt::try_str_reserve(s, kv.second.name.size())) return kErrNotEnoughMemory;
            s = kv.second.name;
            wnames.push_back(std::move(s));
        }
    }
    std::vector<std::string> names;
    if (!tt::try_vec_grow(names, wnames.size())) return kErrNotEnoughMemory;
    for (const auto &w : wnames) names.push_back(tt_u16_to_acp(w));
    DWORD start = *pIndex;
    if (start >= names.size()) { *pEntries = 0; return kErrNoMoreItems; }
    DWORD cap = *pcbBuf;
    size_t needed = 0;
    for (size_t i = start; i < names.size(); i++) needed += names[i].size() + 1;
    needed += 1;
    *pcbBuf = (DWORD)needed;
    if (!pBuf || cap < needed) { *pEntries = 0; return kErrMoreData; }
    if (!tt_mem_writable(pBuf, needed)) return kErrInvalidParameter;
    char *dst = pBuf;
    DWORD count = 0;
    for (size_t i = start; i < names.size(); i++) {
        if (!tt_poke_copy(dst, names[i].c_str(), names[i].size() + 1)) return kErrInvalidParameter;
        dst += names[i].size() + 1;
        count++;
    }
    char nul = '\0';
    if (!tt_poke_copy(dst, &nul, 1)) return kErrInvalidParameter;
    DWORD idx_out = (DWORD)names.size();
    if (!tt_poke_copy(pIndex, &idx_out, sizeof(idx_out)) || !tt_poke_copy(pEntries, &count, sizeof(count)))
        return kErrInvalidParameter;
    return kErrSuccess;
}

static DWORD reg_read_acp_name(const char *n, std::u16string &w)
{
    std::string s;
    bool oom = false;
    if (!tt_peek_guest_astr(n, s, false, &oom)) return oom ? kErrNotEnoughMemory : kErrInvalidParameter;
    if (!tt_acp_to_u16(s, w)) return kErrNotEnoughMemory;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegCdCreateW(HANDLE h, const WCHAR *n, BOOL c, const void *p, DWORD cb) { return reg_drv_create_w(REG_DRV_CD, h, n, c, p, cb); }
static WINAPI DWORD tt_RegCdCreateA(HANDLE h, const char *n, BOOL c, const void *p, DWORD cb) { std::u16string w; if (DWORD e = reg_read_acp_name(n, w)) return e; return reg_drv_create_w(REG_DRV_CD, h, reinterpret_cast<const WCHAR *>(w.c_str()), c, p, cb); }
static WINAPI DWORD tt_RegCdDeleteW(HANDLE h, const WCHAR *n) { return reg_drv_delete_w(REG_DRV_CD, h, n); }
static WINAPI DWORD tt_RegCdDeleteA(HANDLE h, const char *n) { std::u16string w; if (DWORD e = reg_read_acp_name(n, w)) return e; return reg_drv_delete_w(REG_DRV_CD, h, reinterpret_cast<const WCHAR *>(w.c_str())); }
static WINAPI DWORD tt_RegCdQueryW(HANDLE h, const WCHAR *n, void *p, DWORD cb, DWORD *r) { return reg_drv_query_w(REG_DRV_CD, h, n, p, cb, r); }
static WINAPI DWORD tt_RegCdQueryA(HANDLE h, const char *n, void *p, DWORD cb, DWORD *r) { std::u16string w; if (DWORD e = reg_read_acp_name(n, w)) return e; return reg_drv_query_w(REG_DRV_CD, h, reinterpret_cast<const WCHAR *>(w.c_str()), p, cb, r); }
static WINAPI DWORD tt_RegCdEnumerateW(HANDLE h, DWORD *i, DWORD *e, WCHAR *b, DWORD *cb) { return reg_drv_enum_w(REG_DRV_CD, h, i, e, b, cb); }
static WINAPI DWORD tt_RegCdEnumerateA(HANDLE h, DWORD *i, DWORD *e, char *b, DWORD *cb) { return reg_drv_enum_a(REG_DRV_CD, h, i, e, b, cb); }

static WINAPI DWORD tt_RegPdCreateW(HANDLE h, const WCHAR *n, BOOL c, const void *p, DWORD cb) { return reg_drv_create_w(REG_DRV_PD, h, n, c, p, cb); }
static WINAPI DWORD tt_RegPdCreateA(HANDLE h, const char *n, BOOL c, const void *p, DWORD cb) { std::u16string w; if (DWORD e = reg_read_acp_name(n, w)) return e; return reg_drv_create_w(REG_DRV_PD, h, reinterpret_cast<const WCHAR *>(w.c_str()), c, p, cb); }
static WINAPI DWORD tt_RegPdDeleteW(HANDLE h, const WCHAR *n) { return reg_drv_delete_w(REG_DRV_PD, h, n); }
static WINAPI DWORD tt_RegPdDeleteA(HANDLE h, const char *n) { std::u16string w; if (DWORD e = reg_read_acp_name(n, w)) return e; return reg_drv_delete_w(REG_DRV_PD, h, reinterpret_cast<const WCHAR *>(w.c_str())); }
static WINAPI DWORD tt_RegPdQueryW(HANDLE h, const WCHAR *n, void *p, DWORD cb, DWORD *r) { return reg_drv_query_w(REG_DRV_PD, h, n, p, cb, r); }
static WINAPI DWORD tt_RegPdQueryA(HANDLE h, const char *n, void *p, DWORD cb, DWORD *r) { std::u16string w; if (DWORD e = reg_read_acp_name(n, w)) return e; return reg_drv_query_w(REG_DRV_PD, h, reinterpret_cast<const WCHAR *>(w.c_str()), p, cb, r); }
static WINAPI DWORD tt_RegPdEnumerateW(HANDLE h, DWORD *i, DWORD *e, WCHAR *b, DWORD *cb) { return reg_drv_enum_w(REG_DRV_PD, h, i, e, b, cb); }
static WINAPI DWORD tt_RegPdEnumerateA(HANDLE h, DWORD *i, DWORD *e, char *b, DWORD *cb) { return reg_drv_enum_a(REG_DRV_PD, h, i, e, b, cb); }

static WINAPI DWORD tt_RegWdCreateW(HANDLE h, const WCHAR *n, BOOL c, const void *p, DWORD cb) { return reg_drv_create_w(REG_DRV_WD, h, n, c, p, cb); }
static WINAPI DWORD tt_RegWdCreateA(HANDLE h, const char *n, BOOL c, const void *p, DWORD cb) { std::u16string w; if (DWORD e = reg_read_acp_name(n, w)) return e; return reg_drv_create_w(REG_DRV_WD, h, reinterpret_cast<const WCHAR *>(w.c_str()), c, p, cb); }
static WINAPI DWORD tt_RegWdDeleteW(HANDLE h, const WCHAR *n) { return reg_drv_delete_w(REG_DRV_WD, h, n); }
static WINAPI DWORD tt_RegWdDeleteA(HANDLE h, const char *n) { std::u16string w; if (DWORD e = reg_read_acp_name(n, w)) return e; return reg_drv_delete_w(REG_DRV_WD, h, reinterpret_cast<const WCHAR *>(w.c_str())); }
static WINAPI DWORD tt_RegWdQueryW(HANDLE h, const WCHAR *n, void *p, DWORD cb, DWORD *r) { return reg_drv_query_w(REG_DRV_WD, h, n, p, cb, r); }
static WINAPI DWORD tt_RegWdQueryA(HANDLE h, const char *n, void *p, DWORD cb, DWORD *r) { std::u16string w; if (DWORD e = reg_read_acp_name(n, w)) return e; return reg_drv_query_w(REG_DRV_WD, h, reinterpret_cast<const WCHAR *>(w.c_str()), p, cb, r); }
static WINAPI DWORD tt_RegWdEnumerateW(HANDLE h, DWORD *i, DWORD *e, WCHAR *b, DWORD *cb) { return reg_drv_enum_w(REG_DRV_WD, h, i, e, b, cb); }
static WINAPI DWORD tt_RegWdEnumerateA(HANDLE h, DWORD *i, DWORD *e, char *b, DWORD *cb) { return reg_drv_enum_a(REG_DRV_WD, h, i, e, b, cb); }

/* WinStation config store */
static WINAPI DWORD tt_RegWinStationCreateW(HANDLE hServer, const WCHAR *pwszName, BOOL bCreate,
                                              const void *pCfg, DWORD cbCfg)
{
    std::u16string name;
    if (!read_wstr(pwszName, 256, &name) || name.empty()) return kErrInvalidParameter;
    if (cbCfg > 0 && (!pCfg || !tt_mem_readable(pCfg, cbCfg))) return kErrInvalidParameter;
    std::vector<BYTE> blob;
    if (cbCfg > 0) {
        if (!tt::try_vec_grow(blob, cbCfg)) return kErrNotEnoughMemory;
        blob.resize(cbCfg);
        if (!tt_peek_copy(blob.data(), pCfg, cbCfg)) return kErrInvalidParameter;
    }
    auto key = to_lower_w(name);
    tt::SysvScopedLock lk(g_regapi_lock);
    auto *srv = regapi_resolve_locked(hServer);
    if (!srv) return kErrInvalidHandle;
    auto it = srv->winstations.find(key);
    if (!bCreate && it == srv->winstations.end()) return kErrNotFound;
    if (it == srv->winstations.end()) {
        if (!tt::try_alloc_probe(sizeof(decltype(srv->winstations)::value_type) + 128u))
            return kErrNotEnoughMemory;
        RegWinStationRec ws;
        ws.name = std::move(name);
        ws.config = std::move(blob);
        srv->winstations.emplace(std::move(key), std::move(ws));
    } else {
        it->second.config = std::move(blob);
    }
    return kErrSuccess;
}

static WINAPI DWORD tt_RegWinStationCreateA(HANDLE hServer, const char *pszName, BOOL bCreate,
                                              const void *pCfg, DWORD cbCfg)
{
    std::u16string w;
    if (DWORD e = reg_read_acp_name(pszName, w)) return e;
    return tt_RegWinStationCreateW(hServer, reinterpret_cast<const WCHAR *>(w.c_str()), bCreate, pCfg, cbCfg);
}

static WINAPI DWORD tt_RegWinStationDeleteW(HANDLE hServer, const WCHAR *pwszName)
{
    std::u16string name;
    if (!read_wstr(pwszName, 256, &name) || name.empty()) return kErrInvalidParameter;
    auto key = to_lower_w(name);
    tt::SysvScopedLock lk(g_regapi_lock);
    auto *srv = regapi_resolve_locked(hServer);
    if (!srv) return kErrInvalidHandle;
    return srv->winstations.erase(key) ? kErrSuccess : kErrNotFound;
}

static WINAPI DWORD tt_RegWinStationDeleteA(HANDLE hServer, const char *pszName)
{
    std::u16string w;
    if (DWORD e = reg_read_acp_name(pszName, w)) return e;
    return tt_RegWinStationDeleteW(hServer, reinterpret_cast<const WCHAR *>(w.c_str()));
}

static WINAPI DWORD tt_RegWinStationQueryEx(HANDLE hServer, const WCHAR *pwszName, void *pCfg,
                                             DWORD cbCfg, DWORD *pcbRet, BOOL bExtended)
{
    (void)bExtended;
    std::u16string name;
    if (!read_wstr(pwszName, 256, &name) || name.empty()) return kErrInvalidParameter;
    if (pcbRet && !tt_mem_writable(pcbRet, sizeof(DWORD))) return kErrInvalidParameter;
    if (!pCfg || cbCfg < 128u) return kErrInsufficientBuffer;
    auto key = to_lower_w(name);
    std::vector<BYTE> blob;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(hServer);
        if (!srv) return kErrInvalidHandle;
        auto it = srv->winstations.find(key);
        if (it == srv->winstations.end()) return kErrFileNotFound;
        if (!tt::try_vec_grow(blob, it->second.config.size())) return kErrNotEnoughMemory;
        blob = it->second.config;
    }
    if (pcbRet) *pcbRet = (DWORD)blob.size();
    if (!pCfg || cbCfg < blob.size()) return kErrInsufficientBuffer;
    if (!blob.empty()) {
        if (!tt_poke_copy(pCfg, blob.data(), blob.size())) return kErrInvalidParameter;
    }
    return kErrSuccess;
}

static WINAPI DWORD tt_RegWinStationQueryW(HANDLE hServer, const WCHAR *pwszName, void *pCfg,
                                            DWORD cbCfg, DWORD *pcbRet)
{
    return tt_RegWinStationQueryEx(hServer, pwszName, pCfg, cbCfg, pcbRet, FALSE);
}

static WINAPI DWORD tt_RegWinStationQueryA(HANDLE hServer, const char *pszName, void *pCfg,
                                            DWORD cbCfg, DWORD *pcbRet)
{
    std::string s;
    if (!read_cstr(pszName, 256, &s)) return kErrInvalidParameter;
    auto w = tt_acp_to_u16(s);
    return tt_RegWinStationQueryEx(hServer, reinterpret_cast<const WCHAR *>(w.c_str()), pCfg, cbCfg, pcbRet, FALSE);
}

static WINAPI DWORD tt_RegWinStationEnumerateW(HANDLE hServer, DWORD *pIndex, DWORD *pEntries,
                                                WCHAR *pBuf, DWORD *pcbBuf)
{
    if (!pIndex || !pEntries || !pcbBuf) { tt_raise_av(); return kErrInvalidParameter; }
    if (!tt_mem_writable(pIndex, sizeof(DWORD)) ||
        !tt_mem_writable(pEntries, sizeof(DWORD)) ||
        !tt_mem_writable(pcbBuf, sizeof(DWORD)))
        return kErrInvalidParameter;
    std::vector<std::u16string> names;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(hServer);
        if (!srv) return kErrInvalidHandle;
        if (!tt::try_vec_grow(names, srv->winstations.size())) return kErrNotEnoughMemory;
        for (const auto &kv : srv->winstations) {
            std::u16string s;
            if (!tt::try_str_reserve(s, kv.second.name.size())) return kErrNotEnoughMemory;
            s = kv.second.name;
            names.push_back(std::move(s));
        }
    }
    DWORD start = *pIndex;
    if (start >= names.size()) { *pEntries = 0; return kErrNoMoreItems; }
    DWORD cap = *pcbBuf;
    size_t needed = 0;
    for (size_t i = start; i < names.size(); i++) needed += (names[i].size() + 1) * sizeof(WCHAR);
    needed += sizeof(WCHAR);
    *pcbBuf = (DWORD)needed;
    if (!pBuf || cap < needed) { *pEntries = 0; return kErrMoreData; }
    if (!tt_mem_writable(pBuf, needed)) return kErrInvalidParameter;
    BYTE *dst = reinterpret_cast<BYTE *>(pBuf);
    DWORD count = 0;
    for (size_t i = start; i < names.size(); i++) {
        size_t cb = (names[i].size() + 1) * sizeof(WCHAR);
        if (!tt_poke_copy(dst, names[i].c_str(), cb)) return kErrInvalidParameter;
        dst += cb;
        count++;
    }
    WCHAR nul = 0;
    if (!tt_poke_copy(dst, &nul, sizeof(WCHAR))) return kErrInvalidParameter;
    DWORD idx_out = (DWORD)names.size();
    if (!tt_poke_copy(pIndex, &idx_out, sizeof(idx_out))) return kErrInvalidParameter;
    if (!tt_poke_copy(pEntries, &count, sizeof(count))) return kErrInvalidParameter;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegWinStationEnumerateA(HANDLE hServer, DWORD *pIndex, DWORD *pEntries,
                                                char *pBuf, DWORD *pcbBuf)
{
    if (!pIndex || !pEntries || !pcbBuf) { tt_raise_av(); return kErrInvalidParameter; }
    if (!tt_mem_writable(pIndex, sizeof(DWORD)) ||
        !tt_mem_writable(pEntries, sizeof(DWORD)) ||
        !tt_mem_writable(pcbBuf, sizeof(DWORD)))
        return kErrInvalidParameter;
    std::vector<std::u16string> wnames;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(hServer);
        if (!srv) return kErrInvalidHandle;
        if (!tt::try_vec_grow(wnames, srv->winstations.size())) return kErrNotEnoughMemory;
        for (const auto &kv : srv->winstations) {
            std::u16string s;
            if (!tt::try_str_reserve(s, kv.second.name.size())) return kErrNotEnoughMemory;
            s = kv.second.name;
            wnames.push_back(std::move(s));
        }
    }
    std::vector<std::string> names;
    if (!tt::try_vec_grow(names, wnames.size())) return kErrNotEnoughMemory;
    for (const auto &w : wnames) names.push_back(tt_u16_to_acp(w));
    DWORD start = *pIndex;
    if (start >= names.size()) { *pEntries = 0; return kErrNoMoreItems; }
    DWORD cap = *pcbBuf;
    size_t needed = 0;
    for (size_t i = start; i < names.size(); i++) needed += names[i].size() + 1;
    needed += 1;
    *pcbBuf = (DWORD)needed;
    if (!pBuf || cap < needed) { *pEntries = 0; return kErrMoreData; }
    if (!tt_mem_writable(pBuf, needed)) return kErrInvalidParameter;
    char *dst = pBuf;
    DWORD count = 0;
    for (size_t i = start; i < names.size(); i++) {
        if (!tt_poke_copy(dst, names[i].c_str(), names[i].size() + 1)) return kErrInvalidParameter;
        dst += names[i].size() + 1;
        count++;
    }
    char nul = '\0';
    if (!tt_poke_copy(dst, &nul, 1)) return kErrInvalidParameter;
    DWORD idx_out = (DWORD)names.size();
    if (!tt_poke_copy(pIndex, &idx_out, sizeof(idx_out)) || !tt_poke_copy(pEntries, &count, sizeof(count)))
        return kErrInvalidParameter;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegWinStationQueryNumValueW(HANDLE hServer, const WCHAR *pwszName,
                                                    const WCHAR *pwszValName, DWORD *pdwVal)
{
    if (!pwszName || !pwszValName || !pdwVal) return kErrFileNotFound;
    std::u16string name, val;
    if (!read_wstr(pwszName, 256, &name) || !read_wstr(pwszValName, 256, &val) ||
        !tt_mem_writable(pdwVal, sizeof(DWORD)))
        return kErrInvalidParameter;
    auto nkey = to_lower_w(name), vkey = to_lower_w(val);
    DWORD found = 0;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(hServer);
        if (!srv) return kErrInvalidHandle;
        auto it = srv->winstations.find(nkey);
        if (it == srv->winstations.end()) return kErrFileNotFound;
        auto vit = it->second.num_values.find(vkey);
        if (vit == it->second.num_values.end()) return kErrFileNotFound;
        found = vit->second;
    }
    *pdwVal = found;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegWinStationSetNumValueW(HANDLE hServer, const WCHAR *pwszName,
                                                  const WCHAR *pwszValName, DWORD dwVal)
{
    std::u16string name, val;
    if (!read_wstr(pwszName, 256, &name) || !read_wstr(pwszValName, 256, &val) || val.empty())
        return kErrInvalidParameter;
    auto nkey = to_lower_w(name), vkey = to_lower_w(val);
    tt::SysvScopedLock lk(g_regapi_lock);
    auto *srv = regapi_resolve_locked(hServer);
    if (!srv) return kErrInvalidHandle;
    auto it = srv->winstations.find(nkey);
    if (it == srv->winstations.end()) return kErrNotFound;
    auto vit = it->second.num_values.find(vkey);
    if (vit != it->second.num_values.end()) {
        vit->second = dwVal;
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(it->second.num_values)::value_type) + sizeof(void *) * 4u + 64u))
            return kErrNotEnoughMemory;
        it->second.num_values.emplace(std::move(vkey), dwVal);
    }
    return kErrSuccess;
}

static WINAPI DWORD tt_RegWinStationQueryValueW(HANDLE hServer, const WCHAR *pwszName,
                                                 const WCHAR *pwszValName, WCHAR *pBuf,
                                                 DWORD cbBuf, DWORD *pcbRet)
{
    std::u16string name, val;
    if (!read_wstr(pwszName, 256, &name) || !read_wstr(pwszValName, 256, &val))
        return kErrInvalidParameter;
    if (pcbRet && !tt_mem_writable(pcbRet, sizeof(DWORD))) return kErrInvalidParameter;
    auto nkey = to_lower_w(name), vkey = to_lower_w(val);
    std::u16string found;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(hServer);
        if (!srv) return kErrInvalidHandle;
        auto it = srv->winstations.find(nkey);
        if (it == srv->winstations.end()) return kErrFileNotFound;
        auto vit = it->second.str_values.find(vkey);
        if (vit == it->second.str_values.end()) return kErrFileNotFound;
        if (!tt::try_str_reserve(found, vit->second.size())) return kErrNotEnoughMemory;
        found = vit->second;
    }
    DWORD needed = (DWORD)((found.size() + 1) * sizeof(WCHAR));
    if (pcbRet) *pcbRet = needed;
    if (!pBuf || cbBuf < needed) return kErrInsufficientBuffer;
    if (!tt_poke_copy(pBuf, found.c_str(), needed)) return kErrInvalidParameter;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegWinStationQuerySecurityW(HANDLE hServer, const WCHAR *pwszName,
                                                    void *pSD, DWORD cbSD, DWORD *pcbRet)
{
    std::u16string name;
    if (!read_wstr(pwszName, 256, &name) || name.empty()) return kErrInvalidParameter;
    if (pcbRet && !tt_mem_writable(pcbRet, sizeof(DWORD))) return kErrInvalidParameter;
    auto key = to_lower_w(name);
    std::vector<BYTE> sd;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(hServer);
        if (!srv) return kErrInvalidHandle;
        auto it = srv->winstations.find(key);
        if (it == srv->winstations.end()) return kErrNotFound;
        if (!tt::try_vec_grow(sd, it->second.security.size())) return kErrNotEnoughMemory;
        sd = it->second.security;
    }
    if (sd.empty()) {
        /* Self-relative minimal SECURITY_DESCRIPTOR (revision 1, SE_SELF_RELATIVE = 0x8000). */
        sd.assign(20, 0);
        sd[0] = 1; sd[3] = 0x80;
    }
    if (pcbRet) *pcbRet = (DWORD)sd.size();
    if (!pSD || cbSD < sd.size()) return kErrInsufficientBuffer;
    if (!tt_poke_copy(pSD, sd.data(), sd.size())) return kErrInvalidParameter;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegWinStationQuerySecurityA(HANDLE hServer, const char *pszName,
                                                    void *pSD, DWORD cbSD, DWORD *pcbRet)
{
    std::string s;
    if (!read_cstr(pszName, 256, &s)) return kErrInvalidParameter;
    auto w = tt_acp_to_u16(s);
    return tt_RegWinStationQuerySecurityW(hServer, reinterpret_cast<const WCHAR *>(w.c_str()), pSD, cbSD, pcbRet);
}

static WINAPI DWORD tt_RegWinStationSetSecurityW(HANDLE hServer, const WCHAR *pwszName,
                                                  const void *pSD, DWORD cbSD)
{
    std::u16string name;
    if (!read_wstr(pwszName, 256, &name) || name.empty() || cbSD == 0 ||
        !pSD || !tt_mem_readable(pSD, cbSD))
        return kErrInvalidParameter;
    if (!tt::try_alloc_probe(cbSD)) return kErrNotEnoughMemory;
    std::vector<BYTE> sd(cbSD);
    if (!tt_peek_copy(sd.data(), pSD, cbSD)) return kErrInvalidParameter;
    auto key = to_lower_w(name);
    tt::SysvScopedLock lk(g_regapi_lock);
    auto *srv = regapi_resolve_locked(hServer);
    if (!srv) return kErrInvalidHandle;
    auto it = srv->winstations.find(key);
    if (it == srv->winstations.end()) return kErrNotFound;
    it->second.security = std::move(sd);
    return kErrSuccess;
}

static WINAPI DWORD tt_RegWinStationSetSecurityA(HANDLE hServer, const char *pszName,
                                                  const void *pSD, DWORD cbSD)
{
    std::string s;
    if (!read_cstr(pszName, 256, &s)) return kErrInvalidParameter;
    auto w = tt_acp_to_u16(s);
    return tt_RegWinStationSetSecurityW(hServer, reinterpret_cast<const WCHAR *>(w.c_str()), pSD, cbSD);
}

static WINAPI DWORD tt_RegWinStationQueryDefaultSecurity(void *pSD, DWORD cbSD, DWORD *pcbRet)
{
    if (pcbRet && !tt_mem_writable(pcbRet, sizeof(DWORD))) return kErrInvalidParameter;
    BYTE def_sd[20] = {};
    def_sd[0] = 1; def_sd[3] = 0x80;
    if (pcbRet) *pcbRet = sizeof(def_sd);
    if (!pSD || cbSD < sizeof(def_sd)) return kErrInsufficientBuffer;
    if (!tt_poke_copy(pSD, def_sd, sizeof(def_sd))) return kErrInvalidParameter;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegWinStationAccessCheck(HANDLE hServer, const WCHAR *pwszName, DWORD dwAccess)
{
    std::u16string name;
    if (!read_wstr(pwszName, 256, &name) || name.empty()) return kErrInvalidParameter;
    (void)dwAccess;
    auto key = to_lower_w(name);
    tt::SysvScopedLock lk(g_regapi_lock);
    auto *srv = regapi_resolve_locked(hServer);
    if (!srv) return kErrInvalidHandle;
    return srv->winstations.count(key) ? kErrSuccess : kErrNotFound;
}

static WINAPI DWORD tt_RegConsoleShadowQueryW(HANDLE hServer, const WCHAR *pwszName, DWORD *pdwShadow)
{
    std::u16string name;
    if (!read_wstr(pwszName, 256, &name) || !pdwShadow || !tt_mem_writable(pdwShadow, sizeof(DWORD)))
        return kErrInvalidParameter;
    auto key = to_lower_w(name);
    DWORD shadow = 0;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(hServer);
        if (!srv) return kErrInvalidHandle;
        auto it = srv->winstations.find(key);
        if (it == srv->winstations.end()) return kErrInsufficientBuffer;
        shadow = it->second.shadow;
    }
    *pdwShadow = shadow;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegConsoleShadowQueryA(HANDLE hServer, const char *pszName, DWORD *pdwShadow)
{
    std::string s;
    if (!read_cstr(pszName, 256, &s)) return kErrInvalidParameter;
    auto w = tt_acp_to_u16(s);
    return tt_RegConsoleShadowQueryW(hServer, reinterpret_cast<const WCHAR *>(w.c_str()), pdwShadow);
}

/* User config APIs */
static DWORD reg_default_user_config_query(const WCHAR *pwszServer, void *pCfg, DWORD cbCfg,
                                           DWORD *pcbRet, DWORD min_size)
{
    std::u16string srv_name;
    if (pwszServer && !read_wstr(pwszServer, 256, &srv_name)) return kErrInvalidParameter;
    if (pcbRet && !tt_mem_writable(pcbRet, sizeof(DWORD))) return kErrInvalidParameter;
    std::vector<BYTE> def;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(nullptr);
        if (!tt::try_vec_grow(def, srv->default_user_config.size())) return kErrNotEnoughMemory;
        def = srv->default_user_config;
    }
    DWORD needed = (def.size() > min_size) ? (DWORD)def.size() : min_size;
    if (!pCfg || cbCfg < needed) return kErrInsufficientBuffer;
    if (!tt_poke_zero(pCfg, needed)) return kErrInvalidParameter;
    if (!def.empty() && !tt_poke_copy(pCfg, def.data(), def.size())) return kErrInvalidParameter;
    if (pcbRet && !tt_poke_copy(pcbRet, &needed, sizeof(needed))) return kErrInvalidParameter;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegDefaultUserConfigQueryW(const WCHAR *pwszServer, void *pCfg, DWORD cbCfg, DWORD *pcbRet)
{
    /* Win11 USERCONFIGW is > 2048 bytes (0x9C8 = 2504). */
    return reg_default_user_config_query(pwszServer, pCfg, cbCfg, pcbRet, 2504u);
}

static WINAPI DWORD tt_RegDefaultUserConfigQueryA(const char *pszServer, void *pCfg, DWORD cbCfg, DWORD *pcbRet)
{
    std::string s;
    if (pszServer && !read_cstr(pszServer, 256, &s)) return kErrInvalidParameter;
    auto w = tt_acp_to_u16(s);
    /* Win11 USERCONFIGA fits within 2048 bytes (~1280). */
    return reg_default_user_config_query(pszServer ? reinterpret_cast<const WCHAR *>(w.c_str()) : nullptr,
                                         pCfg, cbCfg, pcbRet, 1280u);
}

static WINAPI DWORD tt_RegUserConfigSet(const WCHAR *pwszServer, const WCHAR *pwszUser,
                                         const void *pCfg, DWORD cbCfg)
{
    std::u16string srv_name, user;
    if (pwszServer && !read_wstr(pwszServer, 256, &srv_name)) return kErrInvalidParameter;
    if (!read_wstr(pwszUser, 256, &user) || user.empty()) return kErrInvalidParameter;
    if (cbCfg == 0 || !pCfg || !tt_mem_readable(pCfg, cbCfg)) return kErrInvalidParameter;
    std::vector<BYTE> blob;
    if (!tt::try_vec_grow(blob, cbCfg)) return kErrNotEnoughMemory;
    blob.resize(cbCfg);
    if (!tt_peek_copy(blob.data(), pCfg, cbCfg)) return kErrInvalidParameter;
    auto ukey = to_lower_w(user);
    tt::SysvScopedLock lk(g_regapi_lock);
    auto *srv = regapi_resolve_locked(nullptr);
    auto it = srv->user_configs.find(ukey);
    if (it != srv->user_configs.end()) {
        it->second = std::move(blob);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(srv->user_configs)::value_type) + 128u))
            return kErrNotEnoughMemory;
        srv->user_configs.emplace(std::move(ukey), std::move(blob));
    }
    return kErrSuccess;
}

static WINAPI DWORD tt_RegUserConfigQuery(const WCHAR *pwszServer, const WCHAR *pwszUser,
                                           void *pCfg, DWORD cbCfg, DWORD *pcbRet)
{
    if (!pwszUser || !pcbRet) { tt_raise_av(); return kErrInvalidParameter; }
    std::u16string srv_name, user;
    if (pwszServer && !read_wstr(pwszServer, 256, &srv_name)) return kErrInvalidParameter;
    if (!read_wstr(pwszUser, 256, &user) || user.empty()) return kErrInvalidParameter;
    if (pcbRet && !tt_mem_writable(pcbRet, sizeof(DWORD))) return kErrInvalidParameter;
    auto ukey = to_lower_w(user);
    std::vector<BYTE> blob;
    {
        tt::SysvScopedLock lk(g_regapi_lock);
        auto *srv = regapi_resolve_locked(nullptr);
        auto it = srv->user_configs.find(ukey);
        const auto &src = (it != srv->user_configs.end()) ? it->second : srv->default_user_config;
        if (!tt::try_vec_grow(blob, src.size())) return kErrNotEnoughMemory;
        blob = src;
    }
    if (pcbRet) *pcbRet = (DWORD)blob.size();
    if (!pCfg || cbCfg < blob.size()) return kErrInsufficientBuffer;
    if (!tt_poke_copy(pCfg, blob.data(), blob.size())) return kErrInvalidParameter;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegUserConfigDelete(const WCHAR *pwszServer, const WCHAR *pwszUser)
{
    std::u16string srv_name, user;
    if (pwszServer && !read_wstr(pwszServer, 256, &srv_name)) return kErrInvalidParameter;
    if (!read_wstr(pwszUser, 256, &user) || user.empty()) return kErrInvalidParameter;
    auto ukey = to_lower_w(user);
    tt::SysvScopedLock lk(g_regapi_lock);
    auto *srv = regapi_resolve_locked(nullptr);
    return srv->user_configs.erase(ukey) ? kErrSuccess : kErrNotFound;
}

static WINAPI DWORD tt_RegUserConfigRename(const WCHAR *pwszServer, const WCHAR *pwszOldUser, const WCHAR *pwszNewUser)
{
    std::u16string srv_name, old_u, new_u;
    if (pwszServer && !read_wstr(pwszServer, 256, &srv_name)) return kErrInvalidParameter;
    if (!read_wstr(pwszOldUser, 256, &old_u) || old_u.empty() ||
        !read_wstr(pwszNewUser, 256, &new_u) || new_u.empty())
        return kErrInvalidParameter;
    auto ok = to_lower_w(old_u), nk = to_lower_w(new_u);
    tt::SysvScopedLock lk(g_regapi_lock);
    auto *srv = regapi_resolve_locked(nullptr);
    auto it = srv->user_configs.find(ok);
    if (it == srv->user_configs.end()) return kErrNotFound;
    if (ok != nk) {
        if (srv->user_configs.count(nk)) return kErrAlreadyExists;
        auto nh = srv->user_configs.extract(it);
        nh.key() = std::move(nk);
        srv->user_configs.insert(std::move(nh));
    }
    return kErrSuccess;
}

static WINAPI DWORD tt_RegSAMUserConfig(const WCHAR *pwszServer, const WCHAR *pwszUser,
                                         void *pCfg, DWORD cbCfg, DWORD *pcbRet)
{
    return tt_RegUserConfigQuery(pwszServer, pwszUser, pCfg, cbCfg, pcbRet);
}

static WINAPI DWORD tt_RegGetUserConfigFromUserParameters(const WCHAR *pwszParams, void *pCfg,
                                                           DWORD cbCfg, DWORD *pcbRet)
{
    std::u16string params;
    if (pwszParams && !read_wstr(pwszParams, 4096, &params)) return kErrInvalidParameter;
    if (pcbRet && !tt_mem_writable(pcbRet, sizeof(DWORD))) return kErrInvalidParameter;
    DWORD needed = 128;
    if (pcbRet) *pcbRet = needed;
    if (!pCfg || cbCfg < needed) return kErrInsufficientBuffer;
    if (!tt_poke_zero(pCfg, needed)) return kErrInvalidParameter;
    return kErrSuccess;
}

static WINAPI DWORD tt_RegMergeUserConfigWithUserParameters(const void *pCfg, DWORD cbCfg,
                                                             WCHAR *pwszParams, DWORD *pcchParams)
{
    if (!pCfg || cbCfg == 0 || !tt_mem_readable(pCfg, cbCfg) ||
        !pcchParams || !tt_mem_writable(pcchParams, sizeof(DWORD)))
        return kErrInvalidParameter;
    DWORD cap = *pcchParams;
    *pcchParams = 1;
    if (!pwszParams || cap < 1) return kErrInsufficientBuffer;
    if (!tt_mem_writable(pwszParams, sizeof(WCHAR))) return kErrInvalidParameter;
    pwszParams[0] = 0;
    return kErrSuccess;
}

/* =========================================================================
 * 3. feclient.dll (50 exports)
 * ========================================================================= */

typedef DWORD (WINAPI *fe_export_cb_t)(BYTE *pbData, void *pvCbCtx, ULONG ulLength);
typedef DWORD (WINAPI *fe_import_cb_t)(BYTE *pbData, void *pvCbCtx, ULONG *pulLength);

struct FeRawCtx {
    int fd = -1;
    ULONG flags = 0;
    bool is_dir = false;
};

struct EdpCredKey {
    DWORD type;
    std::u16string account;
    std::u16string identity;
    bool operator<(const EdpCredKey &o) const {
        if (type != o.type) return type < o.type;
        if (account != o.account) return account < o.account;
        return identity < o.identity;
    }
};

pthread_mutex_t g_fe_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_set<void *> g_fe_raw_ctxs;
std::unordered_set<void *> g_fe_edp_allocs;
std::unordered_set<void *> g_fe_unlock_ctxs;
std::map<EdpCredKey, std::u16string> g_edp_creds;
std::map<std::string, std::u16string> g_edp_containers;
std::map<std::pair<std::string, DWORD>, std::u16string> g_edp_grants;
std::map<DWORD, std::vector<BYTE>> g_edp_cred_info;
std::vector<std::u16string> g_edp_enforced_owners;
std::vector<std::u16string> g_edp_revoked_owners;
std::vector<std::pair<std::u16string, DWORD>> g_edp_learning_events;
DWORD g_edp_cred_svc_state = 1;

static WCHAR *edp_dup_wstr(const std::u16string &s)
{
    size_t cb = (s.size() + 1) * sizeof(WCHAR);
    auto *p = static_cast<WCHAR *>(tt_heap_alloc(cb, false));
    if (!p) return nullptr;
    memcpy(p, s.c_str(), cb);
    {
        tt::SysvScopedLock lk(g_fe_lock);
        if (!tt::try_hash_insert_probe(g_fe_edp_allocs)) {
            lk.unlock();
            tt_heap_free(p);
            return nullptr;
        }
        g_fe_edp_allocs.insert(p);
    }
    return p;
}

static WINAPI DWORD tt_EfsClientEncryptFileEx(const WCHAR *pwszFile, const WCHAR *pwszProtector)
{
    std::u16string path, prot;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty()) return kErrInvalidParameter;
    if (pwszProtector && !read_wstr(pwszProtector, 4096, &prot)) return kErrInvalidParameter;
    DWORD exists = check_win_path_exists(path, nullptr);
    if (exists != kErrSuccess) return (exists == kErrFileNotFound) ? kErrAccessDenied : exists;
    return kErrNotSupported;
}

static WINAPI DWORD tt_EfsClientDecryptFile(const WCHAR *pwszFile, DWORD dwRecovery)
{
    (void)dwRecovery;
    std::u16string path;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty()) return kErrInvalidParameter;
    DWORD exists = check_win_path_exists(path, nullptr);
    if (exists != kErrSuccess) return exists;
    return kErrSuccess;
}

static WINAPI BOOL tt_EfsClientFileEncryptionStatus(const WCHAR *pwszFile, DWORD *pdwStatus)
{
    std::u16string path;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty() ||
        !pdwStatus || !tt_mem_writable(pdwStatus, sizeof(DWORD))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    DWORD exists = check_win_path_exists(path, nullptr);
    if (exists != kErrSuccess) {
        tt_set_last_error(exists);
        return FALSE;
    }
    *pdwStatus = 0 /* FILE_ENCRYPTABLE */;
    return TRUE;
}

static WINAPI DWORD tt_EfsClientOpenFileRaw(const WCHAR *pwszFile, ULONG ulFlags, void **ppContext)
{
    if (!ppContext) return kErrInvalidParameter;
    void *null_ctx = nullptr;
    if (!tt_probe_poke_copy(ppContext, &null_ctx, sizeof(null_ctx))) return kErrInvalidParameter;
    std::u16string path;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty()) return kErrInvalidParameter;
    std::string utf8 = tt_u16_to_utf8(path);
    char *upath = tt_win_to_unix(utf8.c_str());
    if (!upath) return kErrPathNotFound;
    bool is_import = (ulFlags & 0x01u /* CREATE_FOR_IMPORT */) != 0;
    bool is_dir = (ulFlags & 0x02u /* CREATE_FOR_DIR */) != 0;
    if (ulFlags & ~0x07u) {
        /* Win11 26100 S149-OPEN-15: missing path fails ERROR_ACCESS_DENIED before bad-flags rejection. */
        struct stat st{};
        int rc = stat(upath, &st);
        int se = errno;
        free(upath);
        if (rc != 0)
            return (se == ENOTDIR) ? kErrPathNotFound : kErrAccessDenied;
        return kErrInvalidParameter;
    }
    int fd = -1;
    int saved_errno = 0;
    if (is_dir) {
        if (is_import) {
            if (mkdir(upath, 0700) != 0 && errno != EEXIST) {
                saved_errno = errno;
                free(upath);
                return (saved_errno == ENOENT || saved_errno == ENOTDIR) ? kErrPathNotFound : kErrAccessDenied;
            }
        }
        do { fd = open(upath, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
        saved_errno = errno;
    } else {
        do {
            fd = is_import
                ? open(upath, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600)
                : open(upath, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
        } while (fd < 0 && errno == EINTR);
        saved_errno = errno;
    }
    free(upath);
    if (fd < 0) {
        return (saved_errno == ENOENT) ? kErrAccessDenied
             : (saved_errno == ENOTDIR) ? kErrPathNotFound : kErrAccessDenied;
    }
    struct stat st{};
    int trunc_rc = 0;
    if (fstat(fd, &st) != 0 || (is_dir ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode))) {
        close(fd);
        return kErrAccessDenied;
    }
    if (is_import && !is_dir) {
        do { trunc_rc = ftruncate(fd, 0); } while (trunc_rc < 0 && errno == EINTR);
        if (trunc_rc != 0) {
            close(fd);
            return kErrAccessDenied;
        }
    }
    auto *ctx = new (std::nothrow) FeRawCtx();
    if (!ctx) { close(fd); return kErrNotEnoughMemory; }
    ctx->fd = fd;
    ctx->flags = ulFlags;
    ctx->is_dir = is_dir;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        if (!tt::try_hash_insert_probe(g_fe_raw_ctxs)) {
            lk.unlock();
            close(fd);
            delete ctx;
            return kErrNotEnoughMemory;
        }
        g_fe_raw_ctxs.insert(ctx);
    }
    void *out_ctx = ctx;
    if (!tt_probe_poke_copy(ppContext, &out_ctx, sizeof(out_ctx))) {
        bool owned = false;
        {
            tt::SysvScopedLock lk(g_fe_lock);
            owned = g_fe_raw_ctxs.erase(ctx) != 0;
        }
        if (owned) {
            close(ctx->fd);
            delete ctx;
        }
        return kErrInvalidParameter;
    }
    return kErrSuccess;
}

struct FeRawCallState {
    int fd = -1;
    BYTE *buf = nullptr;
    size_t buf_sz = 0;
    FeRawCallState *next_retired = nullptr;
};
static FeRawCallState *g_fe_retired = nullptr;
static void fe_drain_retired();
TT_RETIRE_DRAIN_HOOK(g_fe_raw_drain_hook, fe_drain_retired)

static void fe_repush_retired(void *p)
{
    auto *list = static_cast<FeRawCallState *>(p);
    if (!list) return;
    FeRawCallState *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    FeRawCallState *h = __atomic_load_n(&g_fe_retired, __ATOMIC_RELAXED);
    do { tail->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_fe_retired, &h, list, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&g_fe_raw_drain_hook);
}

static void fe_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_fe_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_fe_raw_drain_hook);
        return;
    }
    tt::UnwindUndo repush(nullptr, fe_repush_retired, /*at_end=*/true);
    FeRawCallState *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_fe_retired, (FeRawCallState *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        FeRawCallState *cur = list;
        {
            tt::NoStop ns;
            list = cur->next_retired;
            repush.held(list);
            cur->next_retired = nullptr;
        }
        delete cur;
    }
    repush.end();
}

static void fe_raw_free_buf(void *p)
{
    auto *st = static_cast<FeRawCallState *>(p);
    if (!st) return;
    size_t sz = st->buf_sz;
    BYTE *b = __atomic_exchange_n(&st->buf, (BYTE *)nullptr, __ATOMIC_ACQ_REL);
    if (b) {
        size_t w = 0;
        tt_poke_zero(b, sz, &w);
        tt_heap_free(b);
    }
}

static void fe_raw_cleanup_host(void *p)
{
    auto *st = static_cast<FeRawCallState *>(p);
    if (!st) return;
    const bool defer = tt_unwind_ending || tt_nosuspend;
    if (!defer) {
        size_t sz = st->buf_sz;
        BYTE *b = __atomic_exchange_n(&st->buf, (BYTE *)nullptr, __ATOMIC_ACQ_REL);
        if (b) { size_t w = 0; tt_poke_zero(b, sz, &w); }
    }
    if (st->fd >= 0) { close(st->fd); st->fd = -1; }
    if (defer) {
        FeRawCallState *h = __atomic_load_n(&g_fe_retired, __ATOMIC_RELAXED);
        do { st->next_retired = h; }
        while (!__atomic_compare_exchange_n(&g_fe_retired, &h, st, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&g_fe_raw_drain_hook);
    } else {
        delete st;
    }
}

static WINAPI DWORD tt_EfsClientReadFileRaw(fe_export_cb_t pfnExport, void *pvCbCtx, void *pvCtx)
{
    fe_drain_retired();
    if (!pfnExport || !tt_code_callable(reinterpret_cast<const void *>(pfnExport)) || !pvCtx)
        return kErrInvalidParameter;
    tt::UnwindUndo undo_host(nullptr, fe_raw_cleanup_host, true);
    FeRawCallState *st = nullptr;
    bool wrong_mode = false;
    bool is_dir = false;
    bool oom = false;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        if (g_fe_raw_ctxs.count(pvCtx)) {
            auto *c = static_cast<FeRawCtx *>(pvCtx);
            if (c->flags & 0x01u) wrong_mode = true;
            else if (c->fd >= 0) {
                st = new (std::nothrow) FeRawCallState();
                if (!st) {
                    oom = true;
                } else {
                    int fd = fcntl(c->fd, F_DUPFD_CLOEXEC, 0);
                    if (fd >= 0) {
                        st->fd = fd;
                        is_dir = c->is_dir;
                        undo_host.held(st);
                    } else {
                        delete st;
                        st = nullptr;
                    }
                }
            }
        }
    }
    if (wrong_mode) return kErrInvalidParameter;
    if (oom) return kErrNotEnoughMemory;
    if (!st) return kErrInvalidHandle;
    auto drop_host_atomic = [&]() __attribute__((always_inline)) {
        FeRawCallState *dead = st;
        st = nullptr;
        {
            tt::NoStop ns;
            undo_host.end();
            if (dead->fd >= 0) { close(dead->fd); dead->fd = -1; }
        }
        delete dead;
    };
    st->buf = static_cast<BYTE *>(tt_heap_alloc(65536, true));
    if (!st->buf) { drop_host_atomic(); return kErrNotEnoughMemory; }
    st->buf_sz = 65536;
    DWORD res = kErrSuccess;
    tt::UnwindUndo undo_buf(st, fe_raw_free_buf);
    if (is_dir) {
        tt::AppCall ac;
        res = pfnExport(st->buf, pvCbCtx, 0);
    } else {
        for (;;) {
            ssize_t n = read(st->fd, st->buf, st->buf_sz);
            if (n < 0 && errno == EINTR) continue;
            if (n < 0) { res = kErrReadFault; break; }
            DWORD rc = kErrSuccess;
            {
                tt::AppCall ac;
                rc = pfnExport(st->buf, pvCbCtx, (ULONG)n);
            }
            if (rc != kErrSuccess) { res = rc; break; }
            if (n == 0) break;
        }
    }
    undo_buf.end();
    fe_raw_free_buf(st);
    drop_host_atomic();
    return res;
}

static DWORD fe_write_raw_common(fe_import_cb_t pfnImport, void *pvCbCtx, void *pvCtx,
                                 const void *pvHdr, ULONG cbHdr)
{
    fe_drain_retired();
    if (!pfnImport || !tt_code_callable(reinterpret_cast<const void *>(pfnImport)) || !pvCtx)
        return kErrInvalidParameter;
    if (cbHdr > 0 && (!pvHdr || !tt_mem_readable(pvHdr, cbHdr)))
        return kErrInvalidParameter;
    tt::UnwindUndo undo_host(nullptr, fe_raw_cleanup_host, true);
    FeRawCallState *st = nullptr;
    bool wrong_mode = false;
    bool is_dir = false;
    bool oom = false;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        if (g_fe_raw_ctxs.count(pvCtx)) {
            auto *c = static_cast<FeRawCtx *>(pvCtx);
            if ((c->flags & 0x01u) == 0) wrong_mode = true;
            else if (c->fd >= 0) {
                st = new (std::nothrow) FeRawCallState();
                if (!st) {
                    oom = true;
                } else {
                    int fd = fcntl(c->fd, F_DUPFD_CLOEXEC, 0);
                    if (fd >= 0) {
                        st->fd = fd;
                        is_dir = c->is_dir;
                        undo_host.held(st);
                    } else {
                        delete st;
                        st = nullptr;
                    }
                }
            }
        }
    }
    if (wrong_mode) return kErrInvalidParameter;
    if (oom) return kErrNotEnoughMemory;
    if (!st) return kErrInvalidHandle;
    auto drop_host_atomic = [&]() __attribute__((always_inline)) {
        FeRawCallState *dead = st;
        st = nullptr;
        {
            tt::NoStop ns;
            undo_host.end();
            if (dead->fd >= 0) { close(dead->fd); dead->fd = -1; }
        }
        delete dead;
    };
    if (cbHdr > 0 && !is_dir) {
        BYTE chunk[4096];
        ULONG off = 0;
        bool ok = true;
        while (off < cbHdr) {
            ULONG n = cbHdr - off;
            if (n > sizeof(chunk)) n = sizeof(chunk);
            if (!tt_peek_copy(chunk, static_cast<const BYTE *>(pvHdr) + off, n)) {
                explicit_bzero(chunk, sizeof(chunk));
                drop_host_atomic();
                return kErrInvalidParameter;
            }
            if (!tt_write_all_fd(st->fd, chunk, n)) { ok = false; break; }
            off += n;
        }
        explicit_bzero(chunk, sizeof(chunk));
        if (!ok) { drop_host_atomic(); return kErrWriteFault; }
    }
    st->buf = static_cast<BYTE *>(tt_heap_alloc(65536 + sizeof(ULONG), true));
    if (!st->buf) { drop_host_atomic(); return kErrNotEnoughMemory; }
    st->buf_sz = 65536;
    ULONG *len_p = reinterpret_cast<ULONG *>(st->buf + 65536);
    DWORD res = kErrSuccess;
    tt::UnwindUndo undo_buf(st, fe_raw_free_buf);
    for (;;) {
        *len_p = (ULONG)st->buf_sz;
        DWORD rc = kErrSuccess;
        {
            tt::AppCall ac;
            rc = pfnImport(st->buf, pvCbCtx, len_p);
        }
        ULONG len = *len_p;
        if (rc != kErrSuccess) { res = rc; break; }
        if (len == 0) break;
        if (len > st->buf_sz) { res = kErrInvalidParameter; break; }
        if (!is_dir && !tt_write_all_fd(st->fd, st->buf, len)) { res = kErrWriteFault; break; }
    }
    undo_buf.end();
    fe_raw_free_buf(st);
    drop_host_atomic();
    return res;
}

static WINAPI DWORD tt_EfsClientWriteFileRaw(fe_import_cb_t pfnImport, void *pvCbCtx, void *pvCtx)
{
    return fe_write_raw_common(pfnImport, pvCbCtx, pvCtx, nullptr, 0);
}

static WINAPI DWORD tt_EfsClientWriteFileWithHeaderRaw(fe_import_cb_t pfnImport, void *pvCbCtx, void *pvCtx,
                                                       const void *pvHdr, ULONG cbHdr,
                                                       ULONG ulReserved1, ULONG ulReserved2, ULONG ulReserved3)
{
    (void)ulReserved1; (void)ulReserved2; (void)ulReserved3;
    return fe_write_raw_common(pfnImport, pvCbCtx, pvCtx, pvHdr, cbHdr);
}

static WINAPI void tt_EfsClientCloseFileRaw(void *pvCtx)
{
    if (!pvCtx) return;
    FeRawCtx *ctx = nullptr;
    {
        tt::ScopedLock lk(g_fe_lock);
        auto it = g_fe_raw_ctxs.find(pvCtx);
        if (it != g_fe_raw_ctxs.end()) {
            ctx = static_cast<FeRawCtx *>(*it);
            g_fe_raw_ctxs.erase(it);
        }
    }
    if (ctx) {
        if (ctx->fd >= 0) close(ctx->fd);
        delete ctx;
    }
}

static WINAPI DWORD tt_EfsClientCopyFileRaw(const WCHAR *pwszSrc, const WCHAR *pwszDst, DWORD dwFlags)
{
    std::u16string src, dst;
    if (!read_wstr(pwszSrc, 32768, &src) || src.empty() || !read_wstr(pwszDst, 32768, &dst) || dst.empty())
        return kErrInvalidParameter;
    (void)dwFlags;
    DWORD exists = check_win_path_exists(src, nullptr);
    if (exists != kErrSuccess) return exists;
    return kErrNotSupported;
}

static WINAPI DWORD tt_EfsClientDuplicateEncryptionInfo(const WCHAR *pwszSrc, const WCHAR *pwszDst,
                                                        DWORD dwCreation, DWORD dwAttrs,
                                                        const void *pSA)
{
    std::u16string src, dst;
    if (!read_wstr(pwszSrc, 32768, &src) || src.empty() || !read_wstr(pwszDst, 32768, &dst) || dst.empty())
        return kErrInvalidParameter;
    (void)dwCreation; (void)dwAttrs; (void)pSA;
    DWORD exists = check_win_path_exists(src, nullptr);
    if (exists != kErrSuccess) return exists;
    return kErrNotSupported;
}

static WINAPI DWORD tt_EfsClientQueryProtectors(const WCHAR *pwszFile, void **ppProtectors)
{
    if (!ppProtectors || !tt_mem_writable(ppProtectors, sizeof(void *))) return kErrInvalidParameter;
    *ppProtectors = nullptr;
    std::u16string path;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty()) return kErrInvalidParameter;
    DWORD exists = check_win_path_exists(path, nullptr);
    if (exists != kErrSuccess) return exists;
    return kErrFileNotEncrypted;
}

static WINAPI void tt_EfsClientFreeProtectorList(void *pProtectors)
{
    if (!pProtectors) return;
    bool owned = false;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        owned = g_fe_edp_allocs.erase(pProtectors) != 0;
    }
    if (owned) tt_heap_free(pProtectors);
}

static WINAPI DWORD tt_EfsClientGetKeyInfo(const WCHAR *pwszFile, DWORD dwInfoClass, void **ppKeyInfo)
{
    if (!ppKeyInfo || !tt_mem_writable(ppKeyInfo, sizeof(void *))) return kErrInvalidParameter;
    *ppKeyInfo = nullptr;
    std::u16string path;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty()) return kErrInvalidParameter;
    (void)dwInfoClass;
    DWORD exists = check_win_path_exists(path, nullptr);
    if (exists != kErrSuccess) return exists;
    return kErrFileNotEncrypted;
}

static WINAPI void tt_EfsClientFreeKeyInfo(void *pKeyInfo)
{
    tt_EfsClientFreeProtectorList(pKeyInfo);
}

static WINAPI DWORD tt_EfsClientGetEncryptedFileVersion(const WCHAR *pwszFile, DWORD *pdwVersion, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pdwVersion || !tt_mem_writable(pdwVersion, sizeof(DWORD))) return kErrInvalidParameter;
    *pdwVersion = 0;
    std::u16string path;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty()) return kErrInvalidParameter;
    DWORD exists = check_win_path_exists(path, nullptr);
    if (exists != kErrSuccess) return (exists == kErrFileNotFound) ? kErrAccessDenied : exists;
    return kErrFileNotEncrypted;
}

static WINAPI DWORD tt_EfsReprotectFile(const WCHAR *pwszFile, const WCHAR *pwszProtector, DWORD dwFlags)
{
    std::u16string path, prot;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty()) return kErrInvalidParameter;
    if (pwszProtector && !read_wstr(pwszProtector, 4096, &prot)) return kErrInvalidParameter;
    (void)dwFlags;
    DWORD exists = check_win_path_exists(path, nullptr);
    if (exists != kErrSuccess) return exists;
    return kErrNotSupported;
}

static WINAPI DWORD tt_EfsUtilGetCurrentKey(void *pKeyBuf, DWORD *pcbKey, DWORD *pdwFlags, DWORD dwReserved)
{
    (void)dwReserved;
    if (!pcbKey || !tt_mem_writable(pcbKey, sizeof(DWORD))) return kErrInvalidParameter;
    if (pdwFlags && !tt_mem_writable(pdwFlags, sizeof(DWORD))) return kErrInvalidParameter;
    (void)pKeyBuf;
    *pcbKey = 0;
    if (pdwFlags) *pdwFlags = 0;
    return kErrNoUserKeys;
}

struct FeClientDispatch {
    DWORD version;
    void *open_raw;
    void *read_raw;
    void *write_raw;
    void *close_raw;
    void *encrypt_ex;
    void *decrypt;
    void *status;
    void *query_protectors;
    void *free_protectors;
};

static FeClientDispatch g_fe_dispatch = {
    1,
    (void *)tt_EfsClientOpenFileRaw,
    (void *)tt_EfsClientReadFileRaw,
    (void *)tt_EfsClientWriteFileRaw,
    (void *)tt_EfsClientCloseFileRaw,
    (void *)tt_EfsClientEncryptFileEx,
    (void *)tt_EfsClientDecryptFile,
    (void *)tt_EfsClientFileEncryptionStatus,
    (void *)tt_EfsClientQueryProtectors,
    (void *)tt_EfsClientFreeProtectorList,
};

static WINAPI BOOL tt_FeClientInitialize(DWORD dwVersion, void **ppDispatch)
{
    if (!ppDispatch) { tt_raise_av(true); return FALSE; }
    if (!tt_mem_writable(ppDispatch, sizeof(void *))) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    *ppDispatch = nullptr;
    if (dwVersion == 0) {
        tt_set_last_error(kErrInvalidParameter);
        return FALSE;
    }
    *ppDispatch = &g_fe_dispatch;
    return TRUE;
}

static WINAPI void tt_EdpFree(void *pv)
{
    tt_EfsClientFreeProtectorList(pv);
}

static WINAPI HRESULT tt_EdpCredentialCreate(DWORD dwType, const WCHAR *pwszAccount,
                                              const WCHAR *pwszIdentity, const WCHAR *pwszCredName)
{
    std::u16string acct, id, cname;
    if (!read_wstr(pwszAccount, 512, &acct) || acct.empty() ||
        !read_wstr(pwszIdentity, 512, &id) || id.empty() ||
        !read_wstr(pwszCredName, 512, &cname) || cname.empty())
        return E_INVALIDARG;
    EdpCredKey k{ dwType, to_lower_w(acct), to_lower_w(id) };
    tt::SysvScopedLock lk(g_fe_lock);
    auto it = g_edp_creds.find(k);
    if (it != g_edp_creds.end()) {
        it->second = std::move(cname);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(g_edp_creds)::value_type) + 96u))
            return E_OUTOFMEMORY;
        g_edp_creds.emplace(std::move(k), std::move(cname));
    }
    return S_OK;
}

static WINAPI HRESULT tt_EdpCredentialExists(DWORD dwType, const WCHAR *pwszAccount,
                                              const WCHAR *pwszIdentity, BOOL *pbExists)
{
    std::u16string acct, id;
    if (!read_wstr(pwszAccount, 512, &acct) || !read_wstr(pwszIdentity, 512, &id) ||
        !pbExists || !tt_mem_writable(pbExists, sizeof(BOOL)))
        return E_INVALIDARG;
    EdpCredKey k{ dwType, to_lower_w(acct), to_lower_w(id) };
    BOOL found = FALSE;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        found = g_edp_creds.count(k) ? TRUE : FALSE;
    }
    *pbExists = found;
    return S_OK;
}

static WINAPI HRESULT tt_EdpCredentialQuery(DWORD dwType, const WCHAR *pwszAccount,
                                             const WCHAR *pwszIdentity, WCHAR **ppwszCredName)
{
    if (!ppwszCredName || !tt_mem_writable(ppwszCredName, sizeof(void *))) return E_INVALIDARG;
    *ppwszCredName = nullptr;
    std::u16string acct, id;
    if (!read_wstr(pwszAccount, 512, &acct) || !read_wstr(pwszIdentity, 512, &id))
        return E_INVALIDARG;
    EdpCredKey ck{ dwType, to_lower_w(acct), to_lower_w(id) };
    std::u16string found;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        auto it = g_edp_creds.find(ck);
        if (it == g_edp_creds.end()) return hr_from_win32(kErrNotFound);
        if (!tt::try_str_reserve(found, it->second.size())) return E_OUTOFMEMORY;
        found = it->second;
    }
    WCHAR *dup = edp_dup_wstr(found);
    if (!dup) return E_OUTOFMEMORY;
    *ppwszCredName = dup;
    return S_OK;
}

static WINAPI HRESULT tt_EdpCredentialDelete(DWORD dwType, const WCHAR *pwszAccount,
                                              const WCHAR *pwszIdentity, const WCHAR *pwszCredName, DWORD dwFlags)
{
    (void)dwFlags;
    std::u16string acct, id, cname;
    if (!read_wstr(pwszAccount, 512, &acct) || !read_wstr(pwszIdentity, 512, &id))
        return E_INVALIDARG;
    if (pwszCredName && !read_wstr(pwszCredName, 512, &cname)) return E_INVALIDARG;
    EdpCredKey k{ dwType, to_lower_w(acct), to_lower_w(id) };
    tt::SysvScopedLock lk(g_fe_lock);
    return g_edp_creds.erase(k) ? S_OK : hr_from_win32(kErrNotFound);
}

static WINAPI HRESULT tt_EdpConsumerCredentialCreate(const WCHAR *pwszAccount, const WCHAR *pwszIdentity,
                                                      const WCHAR *pwszCredName)
{
    return tt_EdpCredentialCreate(0x100u, pwszAccount, pwszIdentity, pwszCredName);
}

static WINAPI HRESULT tt_EdpConsumerCredentialQuery(const WCHAR *pwszAccount, const WCHAR *pwszIdentity,
                                                     WCHAR **ppwszCredName)
{
    return tt_EdpCredentialQuery(0x100u, pwszAccount, pwszIdentity, ppwszCredName);
}

static WINAPI HRESULT tt_EdpContainerizeFile(const WCHAR *pwszFile, const WCHAR *pwszIdentity, DWORD dwFlags,
                                              void *pReserved1, void *pReserved2)
{
    std::u16string path, id;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty() || !read_wstr(pwszIdentity, 512, &id) || id.empty())
        return E_INVALIDARG;
    (void)dwFlags; (void)pReserved1; (void)pReserved2;
    std::string upath;
    DWORD exists = check_win_path_exists(path, &upath);
    if (exists != kErrSuccess) return hr_from_win32(exists);
    tt::SysvScopedLock lk(g_fe_lock);
    auto it = g_edp_containers.find(upath);
    if (it != g_edp_containers.end()) {
        it->second = std::move(id);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(g_edp_containers)::value_type) + 96u))
            return E_OUTOFMEMORY;
        g_edp_containers.emplace(std::move(upath), std::move(id));
    }
    return S_OK;
}

static WINAPI HRESULT tt_EdpDecontainerizeFile(const WCHAR *pwszFile, DWORD dwFlags, void *pReserved)
{
    std::u16string path;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty()) return E_INVALIDARG;
    (void)dwFlags; (void)pReserved;
    std::string upath;
    DWORD exists = check_win_path_exists(path, &upath);
    if (exists != kErrSuccess) return hr_from_win32(exists);
    tt::SysvScopedLock lk(g_fe_lock);
    g_edp_containers.erase(upath);
    return S_OK;
}

static WINAPI HRESULT tt_EdpUnprotectFile(const WCHAR *pwszFile, DWORD dwFlags)
{
    return tt_EdpDecontainerizeFile(pwszFile, dwFlags, nullptr);
}

static WINAPI HRESULT tt_EdpGetContainerIdentity(const WCHAR *pwszFile, WCHAR **ppwszIdentity)
{
    if (!pwszFile) { tt_raise_av(); return E_INVALIDARG; }
    if (!ppwszIdentity || !tt_mem_writable(ppwszIdentity, sizeof(void *))) return E_INVALIDARG;
    *ppwszIdentity = nullptr;
    std::u16string path;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty()) return E_INVALIDARG;
    std::string upath;
    DWORD exists = check_win_path_exists(path, &upath);
    if (exists != kErrSuccess) return hr_from_win32(exists);
    std::u16string found;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        auto it = g_edp_containers.find(upath);
        if (it == g_edp_containers.end()) return hr_from_win32(kErrFileNotEncrypted);
        if (!tt::try_str_reserve(found, it->second.size())) return E_OUTOFMEMORY;
        found = it->second;
    }
    WCHAR *dup = edp_dup_wstr(found);
    if (!dup) return E_OUTOFMEMORY;
    *ppwszIdentity = dup;
    return S_OK;
}

static WINAPI HRESULT tt_EdpAllowFileAccessForProcess(const WCHAR *pwszFile, DWORD dwPid, const WCHAR *pwszIdentity)
{
    std::u16string path, id;
    if (!read_wstr(pwszFile, 32768, &path) || path.empty() || dwPid == 0) return E_INVALIDARG;
    if (pwszIdentity && !read_wstr(pwszIdentity, 512, &id)) return E_INVALIDARG;
    std::string upath;
    DWORD exists = check_win_path_exists(path, &upath);
    if (exists != kErrSuccess) return hr_from_win32(exists);
    tt::SysvScopedLock lk(g_fe_lock);
    std::pair<std::string, DWORD> gkey{ std::move(upath), dwPid };
    auto it = g_edp_grants.find(gkey);
    if (it != g_edp_grants.end()) {
        it->second = std::move(id);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(g_edp_grants)::value_type) + 128u))
            return E_OUTOFMEMORY;
        g_edp_grants.emplace(std::move(gkey), std::move(id));
    }
    return S_OK;
}

static WINAPI HRESULT tt_EdpIsConsumerDataProtectionSupported(BOOL *pbSupported)
{
    if (!pbSupported || !tt_mem_writable(pbSupported, sizeof(BOOL))) return E_INVALIDARG;
    *pbSupported = FALSE;
    return S_OK;
}

static WINAPI HRESULT tt_EdpIsConsumerDataProtectionEnforced(BOOL *pbEnforced)
{
    if (!pbEnforced || !tt_mem_writable(pbEnforced, sizeof(BOOL))) return E_INVALIDARG;
    *pbEnforced = FALSE;
    return S_OK;
}

static WINAPI HRESULT tt_EdpDplPolicyEnabledForUser(const void *pSid, BOOL *pbEnabled)
{
    if (!pbEnabled || !tt_mem_writable(pbEnabled, sizeof(BOOL))) return E_INVALIDARG;
    if (pSid && !tt_mem_readable(pSid, 8)) return E_INVALIDARG;
    *pbEnabled = FALSE;
    return S_OK;
}

static WINAPI HRESULT tt_EdpDplStartCredServiceIfDplEnabledForUser(const void *pSid)
{
    if (pSid && !tt_mem_readable(pSid, 8)) return E_INVALIDARG;
    tt::ScopedLock lk(g_fe_lock);
    g_edp_cred_svc_state = 1;
    return S_OK;
}

static WINAPI HRESULT tt_EdpGetCredServiceState(DWORD *pdwState, DWORD *p2, DWORD *p3, DWORD *p4,
                                                 DWORD *p5, DWORD *p6, DWORD *p7, DWORD *p8, DWORD *p9)
{
    if (!pdwState || !tt_mem_writable(pdwState, sizeof(DWORD))) return E_INVALIDARG;
    DWORD *opt[8] = { p2, p3, p4, p5, p6, p7, p8, p9 };
    for (DWORD *p : opt) {
        if (p && !tt_mem_writable(p, sizeof(DWORD))) return E_INVALIDARG;
    }
    DWORD st = 0;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        st = g_edp_cred_svc_state;
    }
    *pdwState = st;
    for (DWORD *p : opt) if (p) *p = 0;
    return S_OK;
}

static WINAPI HRESULT tt_EdpSetCredServiceInfo(DWORD dwInfoType, const void *pvData, DWORD cbData,
                                                DWORD dwFlags, void *pReserved)
{
    (void)dwFlags; (void)pReserved;
    if (cbData > 0 && (!pvData || !tt_mem_readable(pvData, cbData)))
        return E_INVALIDARG;
    if (cbData > 0 && !tt::try_alloc_probe(cbData)) return E_OUTOFMEMORY;
    std::vector<BYTE> data(cbData);
    if (cbData > 0 && !tt_peek_copy(data.data(), pvData, cbData)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_fe_lock);
    auto it = g_edp_cred_info.find(dwInfoType);
    if (it != g_edp_cred_info.end()) {
        it->second = std::move(data);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(g_edp_cred_info)::value_type) + sizeof(void *) * 4u + 64u))
            return E_OUTOFMEMORY;
        g_edp_cred_info.emplace(dwInfoType, std::move(data));
    }
    return S_OK;
}

static WINAPI HRESULT tt_EdpQueryCredServiceInfo(DWORD dwInfoType, void *pvOut, DWORD *pcbOut,
                                                  DWORD dwFlags, void *pReserved)
{
    (void)dwFlags; (void)pReserved;
    if (!pcbOut || !tt_mem_writable(pcbOut, sizeof(DWORD))) return E_INVALIDARG;
    std::vector<BYTE> data;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        auto it = g_edp_cred_info.find(dwInfoType);
        if (it == g_edp_cred_info.end()) return hr_from_win32(kErrNotFound);
        if (!tt::try_vec_grow(data, it->second.size())) return E_OUTOFMEMORY;
        data = it->second;
    }
    DWORD cap = *pcbOut;
    *pcbOut = (DWORD)data.size();
    if (!pvOut || cap < data.size()) return hr_from_win32(kErrMoreData);
    if (!data.empty()) {
        if (!tt_poke_copy(pvOut, data.data(), data.size())) return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_EdpDplUpgradePinInfo(const void *pSid, const void *pPinInfo, DWORD cbPinInfo, DWORD dwFlags)
{
    (void)pSid; (void)pPinInfo; (void)cbPinInfo; (void)dwFlags;
    return hr_from_win32(kErrNotSupported);
}

static WINAPI HRESULT tt_EdpDplUpgradeVerifyUser(const void *pSid, BOOL *pbVerified, DWORD dwFlags, void *pReserved)
{
    (void)dwFlags; (void)pReserved;
    if (!pbVerified || !tt_mem_writable(pbVerified, sizeof(BOOL))) return E_INVALIDARG;
    if (pSid && !tt_mem_readable(pSid, 8)) return E_INVALIDARG;
    *pbVerified = FALSE;
    return S_OK;
}

static WINAPI HRESULT tt_EdpDplUserCredentialsSet(const void *pSid, const void *pCreds, DWORD cbCreds, DWORD dwFlags)
{
    (void)dwFlags;
    if (!pCreds || cbCreds == 0 || !tt_mem_readable(pCreds, cbCreds))
        return E_INVALIDARG;
    if (pSid && !tt_mem_readable(pSid, 8)) return E_INVALIDARG;
    tt::ScopedLock lk(g_fe_lock);
    g_edp_cred_svc_state = 2;
    return S_OK;
}

static WINAPI HRESULT tt_EdpDplUserUnlockStart(const void *pSid, void **ppCtx, DWORD dwFlags,
                                                void *pReserved1, void *pReserved2)
{
    (void)dwFlags; (void)pReserved1; (void)pReserved2;
    if (!tt_probe_out_ptr(ppCtx)) return E_INVALIDARG;
    if (pSid && !tt_mem_readable(pSid, 8)) return E_INVALIDARG;
    auto *ctx = new (std::nothrow) DWORD(1);
    if (!ctx) return E_OUTOFMEMORY;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        if (!tt::try_hash_insert_probe(g_fe_unlock_ctxs)) {
            lk.unlock();
            delete ctx;
            return E_OUTOFMEMORY;
        }
        g_fe_unlock_ctxs.insert(ctx);
    }
    void *val = ctx;
    if (!tt_poke_copy(ppCtx, &val, sizeof val)) {
        tt::SysvScopedLock lk(g_fe_lock);
        if (g_fe_unlock_ctxs.erase(ctx)) delete ctx;
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_EdpDplUserUnlockComplete(void *pCtx, DWORD dwFlags, void *pReserved)
{
    (void)dwFlags; (void)pReserved;
    DWORD *ctx = nullptr;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        auto it = g_fe_unlock_ctxs.find(pCtx);
        if (it != g_fe_unlock_ctxs.end()) {
            ctx = static_cast<DWORD *>(*it);
            g_fe_unlock_ctxs.erase(it);
        }
    }
    if (!ctx) return kEHandle;
    delete ctx;
    return S_OK;
}

static HRESULT edp_query_owner_ids(const std::vector<std::u16string> &owners, WCHAR **ppwszIds, DWORD *pcIds)
{
    if (!ppwszIds || !tt_mem_writable(ppwszIds, sizeof(void *))) return E_INVALIDARG;
    *ppwszIds = nullptr;
    if (!pcIds || !tt_mem_writable(pcIds, sizeof(DWORD))) return E_INVALIDARG;
    *pcIds = 0;
    if (owners.empty()) return hr_from_win32(kErrNotFound);
    std::u16string joined;
    for (size_t i = 0; i < owners.size(); i++) {
        if (i) joined.push_back(u';');
        joined.append(owners[i]);
    }
    WCHAR *dup = edp_dup_wstr(joined);
    if (!dup) return E_OUTOFMEMORY;
    *ppwszIds = dup;
    *pcIds = (DWORD)owners.size();
    return S_OK;
}

static WINAPI HRESULT tt_EdpQueryDplEnforcedPolicyOwnerIds(WCHAR **ppwszIds, DWORD *pcIds)
{
    std::vector<std::u16string> snap;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        snap = g_edp_enforced_owners;
    }
    return edp_query_owner_ids(snap, ppwszIds, pcIds);
}

static WINAPI HRESULT tt_EdpQueryRevokedPolicyOwnerIds(const WCHAR *pwszFilter, WCHAR **ppwszIds, DWORD *pcIds)
{
    std::u16string flt;
    if (pwszFilter && !read_wstr(pwszFilter, 512, &flt)) {
        if (ppwszIds && tt_mem_writable(ppwszIds, sizeof(void *))) *ppwszIds = nullptr;
        if (pcIds && tt_mem_writable(pcIds, sizeof(DWORD))) *pcIds = 0;
        return E_INVALIDARG;
    }
    std::vector<std::u16string> snap;
    {
        tt::SysvScopedLock lk(g_fe_lock);
        snap = g_edp_revoked_owners;
    }
    return edp_query_owner_ids(snap, ppwszIds, pcIds);
}

static WINAPI HRESULT tt_EdpWriteLogSiteLearningEvents(const WCHAR *pwszSite, const WCHAR *pwszIdentity, DWORD dwFlags)
{
    std::u16string site, id;
    if (!read_wstr(pwszSite, 1024, &site) || site.empty()) return E_INVALIDARG;
    if (pwszIdentity && !read_wstr(pwszIdentity, 512, &id)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_fe_lock);
    if (!tt::try_vec_grow(g_edp_learning_events, g_edp_learning_events.size() + 1))
        return E_OUTOFMEMORY;
    g_edp_learning_events.push_back({ std::move(site), dwFlags });
    return S_OK;
}

static WINAPI HRESULT tt_EdpPurgeAppLearningEvents(const WCHAR *pwszAppId)
{
    std::u16string app;
    if (pwszAppId && !read_wstr(pwszAppId, 512, &app)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_fe_lock);
    if (app.empty()) {
        g_edp_learning_events.clear();
    } else {
        auto u16_ieq = [](const std::u16string &a, const std::u16string &b) noexcept {
            if (a.size() != b.size()) return false;
            for (size_t i = 0; i < a.size(); ++i) {
                char16_t ca = a[i], cb = b[i];
                if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
                if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
                if (ca != cb) return false;
            }
            return true;
        };
        g_edp_learning_events.erase(
            std::remove_if(g_edp_learning_events.begin(), g_edp_learning_events.end(),
                           [&](const auto &e) { return u16_ieq(e.first, app); }),
            g_edp_learning_events.end());
    }
    return S_OK;
}

static WINAPI HRESULT tt_EdpRmsClearKeys(void)
{
    tt::SysvScopedLock lk(g_fe_lock);
    g_edp_cred_info.clear();
    return S_OK;
}

struct FeDpapiBlob { DWORD cbData; BYTE *pbData; };
static BYTE g_fe_lock_entropy[] = "Titania FE LockSession";

static WINAPI DWORD tt_GetLockSessionWrappedKey(const void *pIn, DWORD cbIn, void *pOut, DWORD *pcbOut,
                                                DWORD dwFlags, void *pRes1, void *pRes2)
{
    (void)dwFlags; (void)pRes1; (void)pRes2;
    if (!pcbOut || !tt_mem_writable(pcbOut, sizeof(DWORD))) return kErrInvalidParameter;
    if (!pIn || cbIn == 0 || !tt_mem_readable(pIn, cbIn)) {
        *pcbOut = 0;
        return kErrInvalidParameter;
    }
    DWORD cap = *pcbOut;
    using prot_t = BOOL (WINAPI *)(FeDpapiBlob *, const WCHAR *, FeDpapiBlob *, void *, void *, DWORD, FeDpapiBlob *);
    auto prot = (prot_t)tt_builtin_lookup("crypt32", "CryptProtectData");
    if (!prot) { *pcbOut = 0; return kErrNotSupported; }
    std::vector<BYTE> in_copy;
    if (!tt::try_vec_grow(in_copy, cbIn)) { *pcbOut = 0; return 8u /* ERROR_NOT_ENOUGH_MEMORY */; }
    in_copy.resize(cbIn);
    if (!tt_peek_copy(in_copy.data(), pIn, cbIn)) { *pcbOut = 0; return kErrInvalidParameter; }
    FeDpapiBlob in_b{ cbIn, in_copy.data() };
    FeDpapiBlob ent_b{ (DWORD)sizeof(g_fe_lock_entropy), g_fe_lock_entropy };
    FeDpapiBlob out_b{ 0, nullptr };
    BOOL ok = prot(&in_b, (const WCHAR *)u"FE LockSession Key", &ent_b, nullptr, nullptr,
                   1u /* CRYPTPROTECT_UI_FORBIDDEN */, &out_b);
    explicit_bzero(in_copy.data(), in_copy.size());
    if (!ok || !out_b.pbData) {
        *pcbOut = 0;
        return kErrAccessDenied;
    }
    DWORD need = out_b.cbData;
    *pcbOut = need;
    if (!pOut || cap < need) {
        tt_LocalFree(out_b.pbData);
        return kErrInsufficientBuffer;
    }
    if (!tt_poke_copy(pOut, out_b.pbData, need)) {
        tt_LocalFree(out_b.pbData);
        return kErrInvalidParameter;
    }
    tt_LocalFree(out_b.pbData);
    return kErrSuccess;
}

static WINAPI DWORD tt_GetLockSessionUnwrappedKey(const void *pIn, DWORD cbIn, void *pOut, DWORD *pcbOut,
                                                  DWORD dwFlags, void *pRes1, void *pRes2)
{
    (void)dwFlags; (void)pRes1; (void)pRes2;
    if (!pcbOut || !tt_mem_writable(pcbOut, sizeof(DWORD))) return kErrInvalidParameter;
    if (!pIn || cbIn == 0 || !tt_mem_readable(pIn, cbIn)) {
        *pcbOut = 0;
        return kErrInvalidParameter;
    }
    DWORD cap = *pcbOut;
    using unprot_t = BOOL (WINAPI *)(FeDpapiBlob *, WCHAR **, FeDpapiBlob *, void *, void *, DWORD, FeDpapiBlob *);
    auto unprot = (unprot_t)tt_builtin_lookup("crypt32", "CryptUnprotectData");
    if (!unprot) { *pcbOut = 0; return kErrNotSupported; }
    std::vector<BYTE> in_copy;
    if (!tt::try_vec_grow(in_copy, cbIn)) { *pcbOut = 0; return 8u /* ERROR_NOT_ENOUGH_MEMORY */; }
    in_copy.resize(cbIn);
    if (!tt_peek_copy(in_copy.data(), pIn, cbIn)) { *pcbOut = 0; return kErrInvalidParameter; }
    FeDpapiBlob in_b{ cbIn, in_copy.data() };
    FeDpapiBlob ent_b{ (DWORD)sizeof(g_fe_lock_entropy), g_fe_lock_entropy };
    FeDpapiBlob out_b{ 0, nullptr };
    BOOL ok = unprot(&in_b, nullptr, &ent_b, nullptr, nullptr, 1u /* CRYPTPROTECT_UI_FORBIDDEN */, &out_b);
    if (!ok || !out_b.pbData) {
        *pcbOut = 0;
        return kErrAccessDenied;
    }
    DWORD need = out_b.cbData;
    *pcbOut = need;
    if (!pOut || cap < need) {
        explicit_bzero(out_b.pbData, out_b.cbData);
        tt_LocalFree(out_b.pbData);
        return kErrInsufficientBuffer;
    }
    if (!tt_poke_copy(pOut, out_b.pbData, need)) {
        explicit_bzero(out_b.pbData, out_b.cbData);
        tt_LocalFree(out_b.pbData);
        return kErrInvalidParameter;
    }
    explicit_bzero(out_b.pbData, out_b.cbData);
    tt_LocalFree(out_b.pbData);
    return kErrSuccess;
}

static WINAPI HRESULT tt_OefsCheckSupport(const WCHAR *pwszPath, BOOL *pbSupported)
{
    std::u16string path;
    if (!read_wstr(pwszPath, 32768, &path) || path.empty() ||
        !pbSupported || !tt_mem_writable(pbSupported, sizeof(BOOL)))
        return E_INVALIDARG;
    *pbSupported = FALSE;
    return S_OK;
}

/* =========================================================================
 * 4. drmclien.dll (28 exports + DllRegisterServer/DllUnregisterServer)
 * ========================================================================= */

#if TT_64
#define DRM_THISCALL WINAPI
#else
#define DRM_THISCALL __attribute__((thiscall))
#endif

struct DrmLicenseRec {
    std::string key_id;
    std::vector<BYTE> data;
    DWORD rights = 0xFFFFFFFFu;
    bool allow_pm_xfer = true;
};

struct DrmBindSession {
    std::string key_id;
    DWORD rights = 0;
    uint32_t key_seed = 0;
};

struct DrmCryptoObj {
    DWORD app_sec = 1000;
    BYTE pubkey[32] = {};
};

pthread_mutex_t g_drm_lock = PTHREAD_MUTEX_INITIALIZER;
DWORD g_drm_app_sec = 1000;
std::u16string g_drm_store_path = u"drmv2.lic";
std::vector<BYTE> g_drm_app_cert;
std::map<std::string, DrmLicenseRec> g_drm_licenses;
std::unordered_map<void *, DrmCryptoObj> g_drm_cryptos;

static bool drm_put_license_locked(std::string kid, DrmLicenseRec rec)
{
    auto it = g_drm_licenses.find(kid);
    if (it != g_drm_licenses.end()) {
        it->second = std::move(rec);
        return true;
    }
    if (!tt::try_alloc_probe(sizeof(decltype(g_drm_licenses)::value_type) + 128u))
        return false;
    g_drm_licenses.emplace(std::move(kid), std::move(rec));
    return true;
}

constexpr int kDrmBindKind = 0x44524D42; /* 'DRMB' */
static void drm_bind_destroy(void *p) { delete static_cast<DrmBindSession *>(p); }

static uint32_t drm_fnv1a(const void *p, size_t n)
{
    uint32_t h = tt_fnv1a_32(p, n);
    return h ? h : 0xA5A55A5Au;
}

static bool drm_fnv1a_guest(const BYTE *src, DWORD len, uint32_t *out)
{
    uint32_t h = 2166136261u;
    BYTE chunk[4096];
    for (DWORD off = 0; off < len; ) {
        DWORD take = std::min<DWORD>(len - off, sizeof chunk);
        if (!tt_peek_copy(chunk, src + off, take)) return false;
        for (DWORD i = 0; i < take; i++) {
            h ^= chunk[i];
            h *= 16777619u;
        }
        off += take;
    }
    *out = h ? h : 0xA5A55A5Au;
    return true;
}

static void drm_xor_stream(BYTE *dst, const BYTE *src, DWORD len, uint32_t seed)
{
    uint32_t st = seed ? seed : 0x5A3C961Du;
    for (DWORD i = 0; i < len; i++) {
        st ^= st << 13;
        st ^= st >> 17;
        st ^= st << 5;
        dst[i] = src[i] ^ (BYTE)(st & 0xFFu);
    }
}

static WINAPI HRESULT tt_drm_GetVersion(DWORD *pdwVersion)
{
    if (!pdwVersion || !tt_mem_writable(pdwVersion, sizeof(DWORD))) return E_INVALIDARG;
    *pdwVersion = 0x00020001u;
    return S_OK;
}

static WINAPI HRESULT tt_SetAppSec(DWORD dwAppSec)
{
    if (dwAppSec == 0) return E_INVALIDARG;
    tt::ScopedLock lk(g_drm_lock);
    g_drm_app_sec = dwAppSec;
    return S_OK;
}

static WINAPI HRESULT tt_SetLicenseStore(const WCHAR *pwszPath, DWORD dwFlags)
{
    std::u16string path;
    if (!read_wstr(pwszPath, 1024, &path) || path.empty()) return E_INVALIDARG;
    (void)dwFlags;
    tt::SysvScopedLock lk(g_drm_lock);
    g_drm_store_path = std::move(path);
    return S_OK;
}

static WINAPI HRESULT tt_InitAppCerts(const void *pbCert, DWORD cbCert)
{
    if (!pbCert || cbCert == 0 || !tt_mem_readable(pbCert, cbCert))
        return E_INVALIDARG;
    if (!tt::try_alloc_probe(cbCert)) return E_OUTOFMEMORY;
    std::vector<BYTE> cert(cbCert);
    if (!tt_peek_copy(cert.data(), pbCert, cbCert)) return E_INVALIDARG;
    tt::ScopedLock lk(g_drm_lock);
    g_drm_app_cert = std::move(cert);
    return S_OK;
}

static WINAPI HRESULT tt_GetPMLicenseFileName(WCHAR *pwszBuf, DWORD *pcchBuf)
{
    if (!pcchBuf || !tt_mem_writable(pcchBuf, sizeof(DWORD))) return E_INVALIDARG;
    std::u16string path;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        path = g_drm_store_path;
    }
    DWORD cap = *pcchBuf;
    *pcchBuf = (DWORD)(path.size() + 1);
    if (!pwszBuf || cap < path.size() + 1) return hr_from_win32(kErrInsufficientBuffer);
    if (!write_wstr_checked(path, pwszBuf, cap)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_GetPMLicenseSize(const char *pszKeyId, DWORD *pcbSize)
{
    std::string kid;
    if (!read_cstr(pszKeyId, 256, &kid) || kid.empty() || !pcbSize || !tt_mem_writable(pcbSize, sizeof(DWORD)))
        return E_INVALIDARG;
    DWORD sz = 0;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        auto it = g_drm_licenses.find(kid);
        if (it != g_drm_licenses.end()) { sz = (DWORD)it->second.data.size(); found = true; }
    }
    *pcbSize = sz;
    return found ? S_OK : kDrmENoLicense;
}

static WINAPI HRESULT tt_CreatePMLicense(const char *pszKeyId, const BYTE *pbData, DWORD cbData)
{
    std::string kid;
    if (!read_cstr(pszKeyId, 256, &kid) || kid.empty() || cbData == 0 ||
        !pbData || !tt_mem_readable(pbData, cbData))
        return E_INVALIDARG;
    DrmLicenseRec rec;
    rec.key_id = kid;
    if (!tt::try_vec_grow(rec.data, cbData)) return E_OUTOFMEMORY;
    rec.data.resize(cbData);
    if (!tt_peek_copy(rec.data.data(), pbData, cbData)) return E_INVALIDARG;
    tt::SysvScopedLock lk(g_drm_lock);
    return drm_put_license_locked(std::move(kid), std::move(rec)) ? S_OK : E_OUTOFMEMORY;
}

static WINAPI HRESULT tt_GenerateNewLicense(const char *pszKeyId, const BYTE *pbSeed, DWORD cbSeed,
                                             BYTE *pbLicOut, DWORD *pcbLicOut)
{
    std::string kid;
    if (!read_cstr(pszKeyId, 256, &kid) || kid.empty() ||
        !pcbLicOut || !tt_mem_writable(pcbLicOut, sizeof(DWORD)))
        return E_INVALIDARG;
    if (cbSeed > 0 && (!pbSeed || !tt_mem_readable(pbSeed, cbSeed)))
        return E_INVALIDARG;
    uint32_t h = drm_fnv1a(kid.data(), kid.size());
    if (cbSeed > 0) {
        uint32_t sh = 0;
        if (!drm_fnv1a_guest(pbSeed, cbSeed, &sh)) return E_INVALIDARG;
        h ^= sh;
    }
    std::string xml = "<LIC><KID>" + kid + "</KID><SIG>" + std::to_string(h) + "</SIG></LIC>";
    DrmLicenseRec rec;
    rec.key_id = kid;
    rec.data.assign(xml.begin(), xml.end());
    {
        tt::SysvScopedLock lk(g_drm_lock);
        if (!drm_put_license_locked(std::move(kid), std::move(rec))) return E_OUTOFMEMORY;
    }
    DWORD cap = *pcbLicOut;
    *pcbLicOut = (DWORD)xml.size();
    if (!pbLicOut || cap < xml.size()) return hr_from_win32(kErrInsufficientBuffer);
    if (!tt_poke_copy(pbLicOut, xml.data(), xml.size())) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_RequestLicense(const char *pszHeader, char *pszChallenge, DWORD *pcbChallenge)
{
    std::string hdr;
    if (!read_cstr(pszHeader, 8192, &hdr) || hdr.empty() ||
        !pcbChallenge || !tt_mem_writable(pcbChallenge, sizeof(DWORD)))
        return E_INVALIDARG;
    std::string ch = "<CHALLENGE><HDR>" + hdr.substr(0, 64) + "</HDR></CHALLENGE>";
    DWORD cap = *pcbChallenge;
    *pcbChallenge = (DWORD)(ch.size() + 1);
    if (!pszChallenge || cap < ch.size() + 1) return hr_from_win32(kErrInsufficientBuffer);
    if (!write_cstr_checked(ch, pszChallenge, cap)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_ProcessResponse(const BYTE *pbResponse, DWORD cbResponse, DWORD *pdwResult)
{
    if (!pbResponse || cbResponse == 0 || !tt_mem_readable(pbResponse, cbResponse))
        return E_INVALIDARG;
    if (pdwResult && !tt_mem_writable(pdwResult, sizeof(DWORD))) return E_INVALIDARG;
    std::string resp;
    if (!tt::try_str_reset_resize(resp, cbResponse)) return E_OUTOFMEMORY;
    if (!tt_peek_copy(resp.data(), pbResponse, cbResponse)) return E_INVALIDARG;
    std::string kid = "response_" + std::to_string(drm_fnv1a(resp.data(), resp.size()));
    size_t a = resp.find("<KID>"), b = resp.find("</KID>");
    if (a != std::string::npos && b != std::string::npos && b > a + 5) {
        size_t klen = b - (a + 5);
        if (!tt::try_str_reset_resize(kid, klen)) return E_OUTOFMEMORY;
        memcpy(kid.data(), resp.data() + a + 5, klen);
    }
    DrmLicenseRec rec;
    if (!tt::try_str_reserve(rec.key_id, kid.size()) || !tt::try_vec_grow(rec.data, cbResponse))
        return E_OUTOFMEMORY;
    rec.key_id = kid;
    rec.data.assign(resp.begin(), resp.end());
    {
        tt::SysvScopedLock lk(g_drm_lock);
        if (!drm_put_license_locked(std::move(kid), std::move(rec))) return E_OUTOFMEMORY;
    }
    if (pdwResult) *pdwResult = 0;
    return S_OK;
}

static WINAPI HRESULT tt_CanDecryptEx(const char *pszKeyId, DWORD dwRights, BOOL *pfCanDecrypt)
{
    std::string kid;
    if (!read_cstr(pszKeyId, 256, &kid) || kid.empty() ||
        !pfCanDecrypt || !tt_mem_writable(pfCanDecrypt, sizeof(BOOL)))
        return E_INVALIDARG;
    BOOL ok = FALSE;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        auto it = g_drm_licenses.find(kid);
        ok = (it != g_drm_licenses.end() && (it->second.rights & dwRights) == dwRights) ? TRUE : FALSE;
    }
    *pfCanDecrypt = ok;
    return S_OK;
}

static WINAPI HRESULT tt_CanDecrypt(const char *pszKeyId, BOOL *pfCanDecrypt)
{
    return tt_CanDecryptEx(pszKeyId, 1u, pfCanDecrypt);
}

static WINAPI HRESULT tt_BindEx(const char *pszKeyId, DWORD dwRights, HANDLE *phBind)
{
    if (!tt_probe_out_ptr(phBind)) return E_INVALIDARG;
    std::string kid;
    if (!read_cstr(pszKeyId, 256, &kid) || kid.empty()) return E_INVALIDARG;
    uint32_t seed = 0;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        auto it = g_drm_licenses.find(kid);
        if (it == g_drm_licenses.end()) return kDrmENoLicense;
        if ((it->second.rights & dwRights) != dwRights) return kDrmERightsNotAvailable;
        seed = drm_fnv1a(it->second.data.data(), it->second.data.size()) ^ drm_fnv1a(kid.data(), kid.size());
    }
    auto *sess = new (std::nothrow) DrmBindSession{ std::move(kid), dwRights, seed };
    if (!sess) return E_OUTOFMEMORY;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete sess; return E_OUTOFMEMORY; }
    o->u.custom.kind = kDrmBindKind;
    o->u.custom.data = sess;
    o->u.custom.destroy = drm_bind_destroy;
    HANDLE h = tt_handle_alloc(o);
    if (!h) {
        tt_object_release(o);
        return E_OUTOFMEMORY;
    }
    if (!tt_poke_copy(phBind, &h, sizeof h)) {
        tt_handle_close_if(h, o);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI HRESULT tt_Bind(const char *pszKeyId, HANDLE *phBind)
{
    return tt_BindEx(pszKeyId, 1u, phBind);
}

static HRESULT drm_cipher_common(HANDLE hBind, BYTE *pbData, DWORD cbData)
{
    if (!hBind || !pbData || cbData == 0 || !tt_mem_writable(pbData, cbData))
        return E_INVALIDARG;
    tt::Ref o = tt::handle(hBind, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != kDrmBindKind || !o->u.custom.data) return kEHandle;
    uint32_t seed = 0;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        seed = static_cast<DrmBindSession *>(o->u.custom.data)->key_seed;
    }
    if (!tt::try_alloc_probe(cbData)) return E_OUTOFMEMORY;
    std::vector<BYTE> tmp(cbData);
    if (!tt_peek_copy(tmp.data(), pbData, cbData)) return E_INVALIDARG;
    drm_xor_stream(tmp.data(), tmp.data(), cbData, seed);
    if (!tt_poke_copy(pbData, tmp.data(), cbData)) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_Encrypt(HANDLE hBind, BYTE *pbData, DWORD cbData)
{
    return drm_cipher_common(hBind, pbData, cbData);
}

static WINAPI HRESULT tt_Decrypt(HANDLE hBind, BYTE *pbData, DWORD cbData)
{
    return drm_cipher_common(hBind, pbData, cbData);
}

static WINAPI HRESULT tt_KeyExchange(HANDLE hBind, const BYTE *pbClientKey, DWORD cbClientKey,
                                      BYTE *pbServerKey, DWORD *pcbServerKey)
{
    if (!hBind || !pbClientKey || cbClientKey == 0 || cbClientKey > 4096u ||
        !tt_mem_readable(pbClientKey, cbClientKey) ||
        !pcbServerKey || !tt_mem_writable(pcbServerKey, sizeof(DWORD)))
        return E_INVALIDARG;
    tt::Ref o = tt::handle(hBind, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != kDrmBindKind || !o->u.custom.data) return kEHandle;
    uint32_t c_hash = drm_fnv1a(pbClientKey, cbClientKey);
    uint32_t new_seed = 0;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        auto *sess = static_cast<DrmBindSession *>(o->u.custom.data);
        sess->key_seed ^= c_hash;
        new_seed = sess->key_seed;
    }
    BYTE srv_key[16];
    for (int i = 0; i < 4; i++) {
        uint32_t v = new_seed ^ (uint32_t)(0x9E3779B9u * (unsigned)(i + 1));
        memcpy(srv_key + i * 4, &v, 4);
    }
    DWORD cap = *pcbServerKey;
    *pcbServerKey = sizeof(srv_key);
    if (!pbServerKey || cap < sizeof(srv_key)) return hr_from_win32(kErrInsufficientBuffer);
    if (!tt_poke_copy(pbServerKey, srv_key, sizeof(srv_key))) return E_INVALIDARG;
    return S_OK;
}

static WINAPI HRESULT tt_QueryXferToPM(const char *pszKeyId, DWORD dwRights, BOOL *pfAllowed)
{
    std::string kid;
    if (!read_cstr(pszKeyId, 256, &kid) || kid.empty() || !pfAllowed || !tt_mem_writable(pfAllowed, sizeof(BOOL)))
        return E_INVALIDARG;
    BOOL allowed = FALSE;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        auto it = g_drm_licenses.find(kid);
        if (it != g_drm_licenses.end()) {
            found = true;
            allowed = (it->second.allow_pm_xfer && (it->second.rights & dwRights) == dwRights) ? TRUE : FALSE;
        }
    }
    *pfAllowed = allowed;
    return found ? S_OK : kDrmENoLicense;
}

/* CDRMLiteCrypto C++ methods */
static DRM_THISCALL void *drm_crypto_ctor(void *self)
{
    if (!self || !tt_mem_writable(self, sizeof(void *))) return self;
    DrmCryptoObj obj;
    for (size_t i = 0; i < sizeof(obj.pubkey); i++) obj.pubkey[i] = (BYTE)(0x40u + i);
    tt::SysvScopedLock lk(g_drm_lock);
    obj.app_sec = g_drm_app_sec;
    auto it = g_drm_cryptos.find(self);
    if (it != g_drm_cryptos.end()) {
        it->second = obj;
    } else if (tt::try_hash_insert_probe(g_drm_cryptos)) {
        g_drm_cryptos.emplace(self, obj);
    }
    return self;
}

static DRM_THISCALL void drm_crypto_dtor(void *self)
{
    if (!self) return;
    tt::SysvScopedLock lk(g_drm_lock);
    g_drm_cryptos.erase(self);
}

static DRM_THISCALL HRESULT drm_crypto_get_public_key(void *self, void *pPkCert)
{
    if (!self || !pPkCert || !tt_mem_writable(pPkCert, 32)) return E_INVALIDARG;
    BYTE key[32];
    {
        tt::SysvScopedLock lk(g_drm_lock);
        auto it = g_drm_cryptos.find(self);
        if (it == g_drm_cryptos.end()) return kEHandle;
        memcpy(key, it->second.pubkey, sizeof(key));
    }
    if (!tt_poke_copy(pPkCert, key, sizeof(key))) return E_INVALIDARG;
    return S_OK;
}

static DRM_THISCALL HRESULT drm_crypto_encrypt_fast(void *self, const char *pszKeyId, DWORD cbData,
                                                    BYTE *pbIn, BYTE *pbOut)
{
    std::string kid;
    if (!self || !read_cstr(pszKeyId, 256, &kid) || kid.empty() || cbData == 0 ||
        !pbIn || !tt_mem_readable(pbIn, cbData) || !pbOut || !tt_mem_writable(pbOut, cbData))
        return E_INVALIDARG;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        if (!g_drm_cryptos.count(self)) return kEHandle;
    }
    if (!tt::try_alloc_probe(cbData)) return E_OUTOFMEMORY;
    std::vector<BYTE> buf(cbData);
    if (!tt_peek_copy(buf.data(), pbIn, cbData)) return E_INVALIDARG;
    drm_xor_stream(buf.data(), buf.data(), cbData, drm_fnv1a(kid.data(), kid.size()));
    if (!tt_poke_copy(pbOut, buf.data(), cbData)) return E_INVALIDARG;
    return S_OK;
}

static DRM_THISCALL HRESULT drm_crypto_encrypt_indirect_fast(void *self, const char *pszKeyId, DWORD cbData,
                                                             BYTE *pbIn, BYTE *pbOut)
{
    return drm_crypto_encrypt_fast(self, pszKeyId, cbData, pbIn, pbOut);
}

static DRM_THISCALL HRESULT drm_crypto_generate_new_license_ex(void *self, DWORD dwFlags, BYTE *pbSeed,
                                                               BYTE *pbKeyId, BYTE *pbContentKey,
                                                               char **ppszLicense, char **ppszHeader, BYTE *pbOut)
{
    (void)dwFlags; (void)pbContentKey; (void)pbOut;
    if (ppszLicense) {
        if (!tt_mem_writable(ppszLicense, sizeof(char *))) return E_INVALIDARG;
        *ppszLicense = nullptr;
    }
    if (ppszHeader) {
        if (!tt_mem_writable(ppszHeader, sizeof(char *))) return E_INVALIDARG;
        *ppszHeader = nullptr;
    }
    std::string kid;
    if (!self || !pbKeyId || !read_cstr(reinterpret_cast<const char *>(pbKeyId), 256, &kid) || kid.empty())
        return E_INVALIDARG;
    if (pbSeed && !tt_mem_readable(pbSeed, 16)) return E_INVALIDARG;
    DrmLicenseRec rec;
    rec.key_id = kid;
    rec.data.assign(kid.begin(), kid.end());
    {
        tt::SysvScopedLock lk(g_drm_lock);
        if (!g_drm_cryptos.count(self)) return kEHandle;
        if (!drm_put_license_locked(std::move(kid), std::move(rec))) return E_OUTOFMEMORY;
    }
    return S_OK;
}

static DRM_THISCALL HRESULT drm_crypto_get_licenses(void *self, const char *pszKeyId, void *pLicenses,
                                                    DWORD *pcLicenses, DWORD dwFlags, void *pv1, void *pv2, BYTE *pbOut)
{
    (void)pLicenses; (void)dwFlags; (void)pv1; (void)pv2; (void)pbOut;
    std::string kid;
    if (!self || !read_cstr(pszKeyId, 256, &kid) || !pcLicenses || !tt_mem_writable(pcLicenses, sizeof(DWORD)))
        return E_INVALIDARG;
    DWORD cnt = 0;
    HRESULT hr = S_OK;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        if (!g_drm_cryptos.count(self)) return kEHandle;
        if (kid.empty()) {
            cnt = (DWORD)g_drm_licenses.size();
        } else if (!g_drm_licenses.count(kid)) {
            hr = kDrmENoLicense;
        } else {
            cnt = 1;
        }
    }
    *pcLicenses = cnt;
    return hr;
}

static DRM_THISCALL HRESULT drm_crypto_backup_licenses(void *self, DWORD dwFlags, WCHAR *pwszPath,
                                                       void *pUnk, BOOL *pfCancel, void *pvCtx)
{
    (void)dwFlags; (void)pUnk; (void)pvCtx;
    std::u16string path;
    if (!self || !read_wstr(pwszPath, 1024, &path) || path.empty()) return E_INVALIDARG;
    if (pfCancel && !tt_mem_readable(pfCancel, sizeof(BOOL))) return E_INVALIDARG;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        if (!g_drm_cryptos.count(self)) return kEHandle;
    }
    if (pfCancel && *pfCancel) return kEAbort;
    return S_OK;
}

static DRM_THISCALL HRESULT drm_crypto_restore_licenses(void *self, DWORD dwFlags, BYTE *pbData,
                                                        WCHAR *pwszPath, void *pUnk, BOOL *pfCancel, void *pvCtx)
{
    (void)dwFlags; (void)pbData; (void)pUnk; (void)pvCtx;
    std::u16string path;
    if (!self || !read_wstr(pwszPath, 1024, &path) || path.empty()) return E_INVALIDARG;
    if (pfCancel && !tt_mem_readable(pfCancel, sizeof(BOOL))) return E_INVALIDARG;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        if (!g_drm_cryptos.count(self)) return kEHandle;
    }
    if (pfCancel && *pfCancel) return kEAbort;
    return S_OK;
}

static DRM_THISCALL HRESULT drm_crypto_query_xfer_to_pm_ex(void *self, const char *pszKeyId, DWORD dwRights,
                                                           DWORD *pdwStatus, BYTE *pbPmId, DWORD cbPmId,
                                                           BYTE *pbCert, DWORD cbCert, DWORD *pdwOut, BYTE *pbOut)
{
    (void)pbOut;
    std::string kid;
    if (!self || !read_cstr(pszKeyId, 256, &kid) || kid.empty() ||
        !pdwStatus || !tt_mem_writable(pdwStatus, sizeof(DWORD)))
        return E_INVALIDARG;
    if (cbPmId > 0 && (!pbPmId || !tt_mem_readable(pbPmId, cbPmId))) return E_INVALIDARG;
    if (cbCert > 0 && (!pbCert || !tt_mem_readable(pbCert, cbCert))) return E_INVALIDARG;
    if (pdwOut && !tt_mem_writable(pdwOut, sizeof(DWORD))) return E_INVALIDARG;
    DWORD st = 0;
    bool found = false;
    {
        tt::SysvScopedLock lk(g_drm_lock);
        if (!g_drm_cryptos.count(self)) return kEHandle;
        auto it = g_drm_licenses.find(kid);
        if (it != g_drm_licenses.end()) {
            found = true;
            st = (it->second.allow_pm_xfer && (it->second.rights & dwRights) == dwRights) ? 1u : 0u;
        }
    }
    *pdwStatus = st;
    if (!found) return kDrmENoLicense;
    if (pdwOut) *pdwOut = 0;
    return S_OK;
}

static WINAPI HRESULT tt_drm_DllRegisterServer(void) { return S_OK; }
static WINAPI HRESULT tt_drm_DllUnregisterServer(void) { return S_OK; }

/* =========================================================================
 * 5. odbcbcp.dll (28 exports)
 * ========================================================================= */

constexpr INT BCP_SUCCEED = 1;
constexpr INT BCP_FAIL    = 0;
constexpr INT BCP_DB_IN   = 1;
constexpr INT BCP_DB_OUT  = 2;

struct BcpColBind {
    const BYTE *varaddr = nullptr;
    INT prefix_len = 0;
    LONG var_len = 0;
    std::vector<BYTE> term;
    INT var_type = 0;
};

struct BcpColFmt {
    BYTE data_type = 47 /* SQLCHAR */;
    INT indicator_len = 0;
    LONG data_len = 0;
    std::vector<BYTE> term;
    INT server_col = 0;
    DWORD collation_id = 0;
    std::string collation;
};

struct BcpSession {
    std::u16string table;
    std::u16string data_file;
    std::u16string error_file;
    INT direction = BCP_DB_IN;
    LONG batch_rows = 0;
    LONG total_rows = 0;
    size_t pending_text_bytes = 0;
    std::map<INT, BcpColBind> bindings;
    std::vector<BcpColFmt> col_fmts;
    std::map<INT, ULONG_PTR> options;
};

struct BcpServerEnum {
    std::vector<std::u16string> servers;
    size_t idx = 0;
};

pthread_mutex_t g_bcp_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HANDLE, BcpSession> g_bcp_sessions;
std::unordered_set<void *> g_bcp_enums;

static WINAPI BOOL tt_LibMain(HINSTANCE hInst, DWORD fdwReason, void *lpvReserved)
{
    (void)hInst; (void)lpvReserved;
    return fdwReason <= 3u ? TRUE : FALSE;
}

static WINAPI HANDLE tt_SQLInitEnumServers(WCHAR *pwchServerName, WCHAR *pwchInstanceName)
{
    std::u16string srv, inst;
    if (pwchServerName && !read_wstr(pwchServerName, 256, &srv)) return nullptr;
    if (pwchInstanceName && !read_wstr(pwchInstanceName, 256, &inst)) return nullptr;
    auto *en = new (std::nothrow) BcpServerEnum();
    if (!en) return nullptr;
    if (!srv.empty()) {
        std::u16string entry = srv;
        if (!inst.empty()) { entry.push_back(u'\\'); entry.append(inst); }
        en->servers.push_back(std::move(entry));
    }
    {
        tt::SysvScopedLock lk(g_bcp_lock);
        if (!tt::try_hash_insert_probe(g_bcp_enums)) {
            lk.unlock();
            delete en;
            return nullptr;
        }
        g_bcp_enums.insert(en);
    }
    return en;
}

static WINAPI INT tt_SQLGetNextEnumeration(HANDLE hEnum, BYTE *prgEnumData, INT *pcbEnumData)
{
    if (!pcbEnumData || !tt_mem_writable(pcbEnumData, sizeof(INT))) return 3 /* ENUM_INVALID_PARAM */;
    INT cap = 0;
    tt_read_once(cap, pcbEnumData);
    std::u16string next;
    bool have = false;
    INT needed = 0;
    {
        tt::SysvScopedLock lk(g_bcp_lock);
        if (!g_bcp_enums.count(hEnum)) return 2 /* ENUM_INVALID_HANDLE */;
        auto *en = static_cast<BcpServerEnum *>(hEnum);
        if (en->idx < en->servers.size()) {
            const auto &cur = en->servers[en->idx];
            if (!tt::try_str_reserve(next, cur.size())) return 3;
            next = cur;
            needed = (INT)((next.size() + 1) * sizeof(WCHAR));
            have = true;
        }
    }
    if (!have) { *pcbEnumData = 0; return 1 /* ENUM_NO_MORE_DATA */; }
    *pcbEnumData = needed;
    if (!prgEnumData || cap < needed || !tt_mem_writable(prgEnumData, (size_t)needed))
        return 3 /* ENUM_INVALID_PARAM */;
    bool advanced = false;
    {
        tt::SysvScopedLock lk(g_bcp_lock);
        if (!g_bcp_enums.count(hEnum)) return 2 /* ENUM_INVALID_HANDLE */;
        auto *en = static_cast<BcpServerEnum *>(hEnum);
        if (en->idx >= en->servers.size()) {
            have = false;
        } else {
            const auto &cur = en->servers[en->idx];
            INT cur_needed = (INT)((cur.size() + 1) * sizeof(WCHAR));
            if (cap >= cur_needed) {
                if (!tt::try_str_reserve(next, cur.size())) return 3;
                next = cur;
                needed = cur_needed;
                en->idx++;
                advanced = true;
            } else {
                needed = cur_needed;
            }
        }
    }
    if (!have) { *pcbEnumData = 0; return 1 /* ENUM_NO_MORE_DATA */; }
    *pcbEnumData = needed;
    if (!advanced || !tt_poke_copy(prgEnumData, next.c_str(), (size_t)needed)) return 3 /* ENUM_INVALID_PARAM */;
    return 0 /* ENUM_SUCCESS */;
}

static WINAPI INT tt_SQLCloseEnumServers(HANDLE hEnum)
{
    BcpServerEnum *en = nullptr;
    {
        tt::SysvScopedLock lk(g_bcp_lock);
        auto it = g_bcp_enums.find(hEnum);
        if (it != g_bcp_enums.end()) {
            en = static_cast<BcpServerEnum *>(*it);
            g_bcp_enums.erase(it);
        }
    }
    if (!en) return 2 /* ENUM_INVALID_HANDLE */;
    delete en;
    return 0 /* ENUM_SUCCESS */;
}

static WINAPI SHORT tt_SQLLinkedServers(HANDLE hstmt)
{
    if (!hstmt) return -1 /* SQL_ERROR */;
    return 100 /* SQL_NO_DATA */;
}

static WINAPI SHORT tt_SQLLinkedCatalogsA(HANDLE hstmt, const char *pServerName, SHORT cbServerName)
{
    if (!hstmt || !pServerName) return -1;
    size_t max_c = (cbServerName == -3 /* SQL_NTS */ || cbServerName <= 0) ? 256u : (size_t)cbServerName;
    if (cbServerName > 0) {
        if (!tt_mem_readable(pServerName, max_c)) return -1;
    } else {
        std::string tmp;
        if (!read_cstr(pServerName, max_c, &tmp)) return -1;
    }
    return 100 /* SQL_NO_DATA */;
}

static WINAPI SHORT tt_SQLLinkedCatalogsW(HANDLE hstmt, const WCHAR *pServerName, SHORT cbServerName)
{
    if (!hstmt || !pServerName) return -1;
    if (cbServerName > 0) {
        if (!tt_probe_read_array(pServerName, (size_t)cbServerName, sizeof(WCHAR))) return -1;
    } else {
        std::u16string tmp;
        if (!read_wstr(pServerName, 256, &tmp)) return -1;
    }
    return 100 /* SQL_NO_DATA */;
}

static WINAPI INT tt_bcp_initW(HANDLE hdbc, const WCHAR *szTable, const WCHAR *szDataFile,
                               const WCHAR *szErrorFile, INT eDirection)
{
    if (!hdbc || (eDirection != BCP_DB_IN && eDirection != BCP_DB_OUT)) return BCP_FAIL;
    std::u16string tbl, dfile, efile;
    if (!read_wstr(szTable, 512, &tbl) || tbl.empty()) return BCP_FAIL;
    if (szDataFile && !read_wstr(szDataFile, 1024, &dfile)) return BCP_FAIL;
    if (szErrorFile && !read_wstr(szErrorFile, 1024, &efile)) return BCP_FAIL;
    BcpSession sess;
    sess.table = std::move(tbl);
    sess.data_file = std::move(dfile);
    sess.error_file = std::move(efile);
    sess.direction = eDirection;
    tt::SysvScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it != g_bcp_sessions.end()) {
        it->second = std::move(sess);
    } else {
        if (!tt::try_hash_insert_probe(g_bcp_sessions)) return BCP_FAIL;
        g_bcp_sessions.emplace(hdbc, std::move(sess));
    }
    return BCP_SUCCEED;
}

static WINAPI INT tt_bcp_initA(HANDLE hdbc, const char *szTable, const char *szDataFile,
                               const char *szErrorFile, INT eDirection)
{
    std::string tbl, dfile, efile;
    if (!hdbc || !read_cstr(szTable, 512, &tbl) || tbl.empty()) return BCP_FAIL;
    if (szDataFile && !read_cstr(szDataFile, 1024, &dfile)) return BCP_FAIL;
    if (szErrorFile && !read_cstr(szErrorFile, 1024, &efile)) return BCP_FAIL;
    auto wt = tt_acp_to_u16(tbl), wd = tt_acp_to_u16(dfile), we = tt_acp_to_u16(efile);
    return tt_bcp_initW(hdbc, reinterpret_cast<const WCHAR *>(wt.c_str()),
                        szDataFile ? reinterpret_cast<const WCHAR *>(wd.c_str()) : nullptr,
                        szErrorFile ? reinterpret_cast<const WCHAR *>(we.c_str()) : nullptr,
                        eDirection);
}

static WINAPI INT tt_bcp_bind(HANDLE hdbc, const BYTE *pData, INT cbIndicator, LONG cbData,
                              const BYTE *pTerm, INT cbTerm, INT eDataType, INT idxServerCol)
{
    if (!hdbc || idxServerCol < 1 || cbIndicator < 0 || cbTerm < 0 || cbTerm > 256) return BCP_FAIL;
    if (cbTerm > 0 && (!pTerm || !tt_mem_readable(pTerm, (size_t)cbTerm))) return BCP_FAIL;
    if (pData && cbData > 0 && !tt_mem_readable(pData, (size_t)cbData)) return BCP_FAIL;
    BcpColBind bind;
    bind.varaddr = pData;
    bind.prefix_len = cbIndicator;
    bind.var_len = cbData;
    if (cbTerm > 0) bind.term.assign(pTerm, pTerm + cbTerm);
    bind.var_type = eDataType;
    tt::SysvScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return BCP_FAIL;
    auto bit = it->second.bindings.find(idxServerCol);
    if (bit != it->second.bindings.end()) {
        bit->second = std::move(bind);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(it->second.bindings)::value_type) + sizeof(void *) * 4u + 64u))
            return BCP_FAIL;
        it->second.bindings.emplace(idxServerCol, std::move(bind));
    }
    return BCP_SUCCEED;
}

static WINAPI INT tt_bcp_colptr(HANDLE hdbc, const BYTE *pData, INT idxServerCol)
{
    if (!hdbc || idxServerCol < 1) return BCP_FAIL;
    if (pData && !tt_mem_readable(pData, 1)) return BCP_FAIL;
    tt::ScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return BCP_FAIL;
    auto bit = it->second.bindings.find(idxServerCol);
    if (bit == it->second.bindings.end()) return BCP_FAIL;
    bit->second.varaddr = pData;
    return BCP_SUCCEED;
}

static WINAPI INT tt_bcp_collen(HANDLE hdbc, LONG cbData, INT idxServerCol)
{
    if (!hdbc || idxServerCol < 1 || cbData < -1) return BCP_FAIL;
    tt::SysvScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return BCP_FAIL;
    auto bit = it->second.bindings.find(idxServerCol);
    if (bit == it->second.bindings.end()) return BCP_FAIL;
    bit->second.var_len = cbData;
    return BCP_SUCCEED;
}

static WINAPI INT tt_bcp_columns(HANDLE hdbc, INT nColumns)
{
    if (!hdbc || nColumns < 1 || nColumns > 4096) return BCP_FAIL;
    tt::SysvScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return BCP_FAIL;
    if (!tt::try_vec_grow(it->second.col_fmts, (size_t)nColumns)) return BCP_FAIL;
    it->second.col_fmts.assign((size_t)nColumns, BcpColFmt{});
    for (INT i = 0; i < nColumns; i++) it->second.col_fmts[(size_t)i].server_col = i + 1;
    return BCP_SUCCEED;
}

static WINAPI INT tt_bcp_colfmt(HANDLE hdbc, INT idxUserCol, BYTE eUserDataType, INT cbIndicator,
                                LONG cbUserData, const BYTE *pTerm, INT cbTerm, INT idxServerCol)
{
    if (!hdbc || idxUserCol < 1 || cbIndicator < 0 || cbTerm < 0 || cbTerm > 256 || idxServerCol < 0)
        return BCP_FAIL;
    if (cbTerm > 0 && (!pTerm || !tt_mem_readable(pTerm, (size_t)cbTerm))) return BCP_FAIL;
    BcpColFmt fmt;
    fmt.data_type = eUserDataType;
    fmt.indicator_len = cbIndicator;
    fmt.data_len = cbUserData;
    if (cbTerm > 0) fmt.term.assign(pTerm, pTerm + cbTerm);
    fmt.server_col = idxServerCol;
    tt::SysvScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return BCP_FAIL;
    if ((size_t)idxUserCol > it->second.col_fmts.size()) return BCP_FAIL;
    it->second.col_fmts[(size_t)(idxUserCol - 1)] = std::move(fmt);
    return BCP_SUCCEED;
}

static WINAPI INT tt_bcp_getcolfmt(HANDLE hdbc, INT field, INT property, void *pValue, INT cbValue, INT *pcbLen)
{
    if (!hdbc || field < 1 || !pValue || cbValue < 0 || !pcbLen || !tt_mem_writable(pcbLen, sizeof(INT)))
        return BCP_FAIL;
    BcpColFmt fmt;
    {
        tt::SysvScopedLock lk(g_bcp_lock);
        auto it = g_bcp_sessions.find(hdbc);
        if (it == g_bcp_sessions.end() || (size_t)field > it->second.col_fmts.size()) return BCP_FAIL;
        const auto &src = it->second.col_fmts[(size_t)(field - 1)];
        if (!tt::try_vec_grow(fmt.term, src.term.size()) ||
            !tt::try_str_reserve(fmt.collation, src.collation.size()))
            return BCP_FAIL;
        fmt = src;
    }
    auto write_bytes = [&](const void *src, size_t n) -> INT {
        INT need = (INT)n;
        if (cbValue < need) {
            if (cbValue > 0 && !tt_mem_writable(pValue, (size_t)cbValue)) return BCP_FAIL;
            (void)tt_probe_poke_copy(pcbLen, &need, sizeof(need));
            return BCP_FAIL;
        }
        if (n > 0 && (!tt_mem_writable(pValue, n) || !tt_probe_poke_copy(pValue, src, n)))
            return BCP_FAIL;
        if (!tt_probe_poke_copy(pcbLen, &need, sizeof(need)))
            return BCP_FAIL;
        return BCP_SUCCEED;
    };
    auto write_int = [&](INT v) -> INT { return write_bytes(&v, sizeof(v)); };
    switch (property) {
    case 1 /* BCP_FMT_TYPE */:          return write_int((INT)fmt.data_type);
    case 2 /* BCP_FMT_INDICATOR_LEN */: return write_int(fmt.indicator_len);
    case 3 /* BCP_FMT_DATA_LEN */:      return write_int((INT)fmt.data_len);
    case 4 /* BCP_FMT_TERMINATOR */:    return write_bytes(fmt.term.data(), fmt.term.size());
    case 5 /* BCP_FMT_SERVER_COL */:    return write_int(fmt.server_col);
    case 6 /* BCP_FMT_COLLATION */:     return write_bytes(fmt.collation.data(), fmt.collation.size());
    case 7 /* BCP_FMT_COLLATION_ID */:  return write_int((INT)fmt.collation_id);
    default: return BCP_FAIL;
    }
}

static WINAPI INT tt_bcp_setcolfmt(HANDLE hdbc, INT field, INT property, const void *pValue, INT cbValue)
{
    if (!hdbc || field < 1 || (!pValue && cbValue > 0) || cbValue < 0 || cbValue > 1024) return BCP_FAIL;
    if (cbValue > 0 && !tt_mem_readable(pValue, (size_t)cbValue)) return BCP_FAIL;
    std::vector<BYTE> raw;
    if (cbValue > 0) {
        if (!tt::try_vec_grow(raw, (size_t)cbValue)) return BCP_FAIL;
        raw.resize((size_t)cbValue);
        if (!tt_probe_peek_copy(raw.data(), pValue, (size_t)cbValue)) return BCP_FAIL;
    }
    std::string coll;
    if (property == 6 && !raw.empty()) {
        if (!tt::try_str_reset_resize(coll, raw.size())) return BCP_FAIL;
        memcpy(&coll[0], raw.data(), raw.size());
    }
    auto read_int = [&](INT *out) -> bool {
        if (raw.size() < sizeof(INT)) return false;
        memcpy(out, raw.data(), sizeof(INT));
        return true;
    };
    tt::SysvScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end() || (size_t)field > it->second.col_fmts.size()) return BCP_FAIL;
    auto &fmt = it->second.col_fmts[(size_t)(field - 1)];
    INT v = 0;
    switch (property) {
    case 1: if (!read_int(&v)) return BCP_FAIL; fmt.data_type = (BYTE)v; return BCP_SUCCEED;
    case 2: if (!read_int(&v)) return BCP_FAIL; fmt.indicator_len = v; return BCP_SUCCEED;
    case 3: if (!read_int(&v)) return BCP_FAIL; fmt.data_len = v; return BCP_SUCCEED;
    case 4: fmt.term = std::move(raw); return BCP_SUCCEED;
    case 5: if (!read_int(&v)) return BCP_FAIL; fmt.server_col = v; return BCP_SUCCEED;
    case 6: fmt.collation = std::move(coll); return BCP_SUCCEED;
    case 7: if (!read_int(&v)) return BCP_FAIL; fmt.collation_id = (DWORD)v; return BCP_SUCCEED;
    default: return BCP_FAIL;
    }
}

static WINAPI INT tt_bcp_control(HANDLE hdbc, INT eOption, void *iValue)
{
    if (!hdbc || eOption < 1 || eOption > 32) return BCP_FAIL;
    if (eOption == 19 /* BCPROWCOUNT */) {
        if (!iValue || !tt_mem_writable(iValue, sizeof(LONG_PTR))) return BCP_FAIL;
        LONG total = 0;
        {
            tt::SysvScopedLock lk(g_bcp_lock);
            auto it = g_bcp_sessions.find(hdbc);
            if (it == g_bcp_sessions.end()) return BCP_FAIL;
            total = it->second.total_rows;
        }
        *static_cast<LONG_PTR *>(iValue) = (LONG_PTR)total;
        return BCP_SUCCEED;
    }
    tt::SysvScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return BCP_FAIL;
    auto oit = it->second.options.find(eOption);
    if (oit != it->second.options.end()) {
        oit->second = reinterpret_cast<ULONG_PTR>(iValue);
    } else {
        if (!tt::try_alloc_probe(sizeof(decltype(it->second.options)::value_type) + sizeof(void *) * 4u + 64u))
            return BCP_FAIL;
        it->second.options.emplace(eOption, reinterpret_cast<ULONG_PTR>(iValue));
    }
    return BCP_SUCCEED;
}

static WINAPI INT tt_bcp_sendrow(HANDLE hdbc)
{
    if (!hdbc) return BCP_FAIL;
    std::vector<std::pair<const BYTE *, LONG>> to_probe;
    {
        tt::SysvScopedLock lk(g_bcp_lock);
        auto it = g_bcp_sessions.find(hdbc);
        if (it == g_bcp_sessions.end() || it->second.direction != BCP_DB_IN) return BCP_FAIL;
        if (!tt::try_vec_grow(to_probe, it->second.bindings.size())) return BCP_FAIL;
        for (const auto &kv : it->second.bindings) {
            if (kv.second.varaddr && kv.second.var_len > 0)
                to_probe.push_back({ kv.second.varaddr, kv.second.var_len });
        }
    }
    for (const auto &pr : to_probe) {
        if (!tt_mem_readable(pr.first, (size_t)pr.second)) return BCP_FAIL;
    }
    tt::SysvScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return BCP_FAIL;
    it->second.batch_rows++;
    it->second.total_rows++;
    return BCP_SUCCEED;
}

static WINAPI LONG tt_bcp_batch(HANDLE hdbc)
{
    if (!hdbc) return 0;
    tt::ScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return -1;
    LONG committed = it->second.batch_rows;
    it->second.batch_rows = 0;
    return committed;
}

static WINAPI LONG tt_bcp_done(HANDLE hdbc)
{
    if (!hdbc) return -1;
    tt::SysvScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return -1;
    LONG remaining = it->second.batch_rows;
    g_bcp_sessions.erase(it);
    return remaining;
}

static WINAPI INT tt_bcp_moretext(HANDLE hdbc, LONG cbData, const BYTE *pData)
{
    if (!hdbc || cbData < 0) return BCP_FAIL;
    if (cbData > 0 && (!pData || !tt_mem_readable(pData, (size_t)cbData))) return BCP_FAIL;
    tt::ScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return BCP_FAIL;
    it->second.pending_text_bytes += (size_t)cbData;
    return BCP_SUCCEED;
}

static WINAPI INT tt_bcp_exec(HANDLE hdbc, LONG *pnRowsProcessed)
{
    if (!hdbc) return BCP_FAIL;
    if (pnRowsProcessed && !tt_mem_writable(pnRowsProcessed, sizeof(LONG))) return BCP_FAIL;
    std::u16string dfile;
    INT dir = BCP_DB_IN;
    {
        tt::SysvScopedLock lk(g_bcp_lock);
        auto it = g_bcp_sessions.find(hdbc);
        if (it == g_bcp_sessions.end()) return BCP_FAIL;
        dfile = it->second.data_file;
        dir = it->second.direction;
    }
    if (dfile.empty()) return BCP_FAIL;
    std::string utf8 = tt_u16_to_utf8(dfile);
    char *upath = tt_win_to_unix(utf8.c_str());
    if (!upath) return BCP_FAIL;
    LONG rows = 0;
    if (dir == BCP_DB_IN) {
        int fd;
        do { fd = open(upath, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
        free(upath);
        if (fd < 0) return BCP_FAIL;
        struct stat st{};
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
            close(fd);
            return BCP_FAIL;
        }
        char buf[2048];
        bool partial = false;
        for (;;) {
            ssize_t r;
            do { r = read(fd, buf, sizeof(buf)); } while (r < 0 && errno == EINTR);
            if (r < 0) { close(fd); return BCP_FAIL; }
            if (r == 0) break;
            for (ssize_t i = 0; i < r; i++) {
                if (buf[i] == '\n') {
                    if (rows < INT32_MAX) rows++;
                    partial = false;
                } else {
                    partial = true;
                }
            }
        }
        if (partial && rows < INT32_MAX) rows++;
        close(fd);
    } else {
        /* there is no server behind it, so no rows: a file that holds something is not emptied for them (bug) */
        int fd;
        do { fd = open(upath, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0644); } while (fd < 0 && errno == EINTR);
        free(upath);
        if (fd < 0) return BCP_FAIL;
        struct stat st{};
        if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size) {
            close(fd);
            return BCP_FAIL;
        }
        close(fd);
    }
    {
        tt::SysvScopedLock lk(g_bcp_lock);
        auto it = g_bcp_sessions.find(hdbc);
        if (it != g_bcp_sessions.end()) it->second.total_rows += rows;
    }
    if (pnRowsProcessed) *pnRowsProcessed = rows;
    return BCP_SUCCEED;
}

static WINAPI INT tt_bcp_writefmtW(HANDLE hdbc, const WCHAR *szFormatFile)
{
    std::u16string path;
    if (!hdbc || !read_wstr(szFormatFile, 1024, &path) || path.empty()) return BCP_FAIL;
    std::vector<BcpColFmt> fmts;
    {
        tt::SysvScopedLock lk(g_bcp_lock);
        auto it = g_bcp_sessions.find(hdbc);
        if (it == g_bcp_sessions.end()) return BCP_FAIL;
        fmts = it->second.col_fmts;
    }
    std::string out = "10.0\n" + std::to_string(fmts.size()) + "\n";
    char line[96];
    for (size_t i = 0; i < fmts.size(); i++) {
        snprintf(line, sizeof line, "%zu %u %d %ld %d\n", i + 1, (unsigned)fmts[i].data_type,
                 fmts[i].indicator_len, (long)fmts[i].data_len, fmts[i].server_col);
        out += line;
    }
    return tt_save_file((const WCHAR *)path.c_str(), out.data(), out.size()) ? BCP_FAIL : BCP_SUCCEED;
}

static WINAPI INT tt_bcp_writefmtA(HANDLE hdbc, const char *szFormatFile)
{
    std::string s;
    if (!read_cstr(szFormatFile, 1024, &s)) return BCP_FAIL;
    auto w = tt_acp_to_u16(s);
    return tt_bcp_writefmtW(hdbc, reinterpret_cast<const WCHAR *>(w.c_str()));
}

static WINAPI INT tt_bcp_readfmtW(HANDLE hdbc, const WCHAR *szFormatFile)
{
    std::u16string path;
    if (!hdbc || !read_wstr(szFormatFile, 1024, &path) || path.empty()) return BCP_FAIL;
    {
        tt::SysvScopedLock lk(g_bcp_lock);
        if (!g_bcp_sessions.count(hdbc)) return BCP_FAIL;
    }
    std::string utf8 = tt_u16_to_utf8(path);
    char *upath = tt_win_to_unix(utf8.c_str());
    if (!upath) return BCP_FAIL;
    int fd;
    do { fd = open(upath, O_RDONLY | O_CLOEXEC | O_NONBLOCK); } while (fd < 0 && errno == EINTR);
    free(upath);
    if (fd < 0) return BCP_FAIL;
    struct stat st{};
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0) {
        close(fd);
        return BCP_FAIL;
    }
    FILE *f = fdopen(fd, "rb");
    if (!f) { close(fd); return BCP_FAIL; }
    std::string line;
    unsigned long ncols = 0;
    if (!tt_getline_str(f, line) || !tt_getline_str(f, line) || sscanf(line.c_str(), "%lu", &ncols) != 1) {
        fclose(f);
        return BCP_FAIL;
    }
    std::vector<BcpColFmt> fmts;
    for (unsigned long i = 0; i < ncols; i++) {
        unsigned long idx = 0;
        unsigned dtype = 47;
        int ind = 0, scol = (int)(i + 1);
        long dlen = 0;
        if (!tt_getline_str(f, line) ||
            sscanf(line.c_str(), "%lu %u %d %ld %d", &idx, &dtype, &ind, &dlen, &scol) != 5 ||
            !tt::try_vec_grow(fmts, fmts.size() + 1u)) {
            fclose(f);
            return BCP_FAIL;
        }
        BcpColFmt c;
        c.data_type = (BYTE)dtype;
        c.indicator_len = ind;
        c.data_len = (LONG)dlen;
        c.server_col = scol;
        fmts.push_back(std::move(c));
    }
    fclose(f);
    tt::SysvScopedLock lk(g_bcp_lock);
    auto it = g_bcp_sessions.find(hdbc);
    if (it == g_bcp_sessions.end()) return BCP_FAIL;
    it->second.col_fmts = std::move(fmts);
    return BCP_SUCCEED;
}

static WINAPI INT tt_bcp_readfmtA(HANDLE hdbc, const char *szFormatFile)
{
    std::string s;
    if (!read_cstr(szFormatFile, 1024, &s)) return BCP_FAIL;
    auto w = tt_acp_to_u16(s);
    return tt_bcp_readfmtW(hdbc, reinterpret_cast<const WCHAR *>(w.c_str()));
}

struct dbprtype_entry { INT type; const char *a; const char16_t *w; };
static const dbprtype_entry k_dbprtypes[] = {
    { 34,  "image",            u"image" },
    { 35,  "text",             u"text" },
    { 36,  "uniqueidentifier", u"uniqueidentifier" },
    { 37,  "varbinary",        u"varbinary" },
    { 39,  "varchar",          u"varchar" },
    { 45,  "binary",           u"binary" },
    { 47,  "char",             u"char" },
    { 48,  "tinyint",          u"tinyint" },
    { 50,  "bit",              u"bit" },
    { 52,  "smallint",         u"smallint" },
    { 56,  "int",              u"int" },
    { 58,  "smalldatetime",    u"smalldatetime" },
    { 59,  "real",             u"real" },
    { 60,  "money",            u"money" },
    { 61,  "datetime",         u"datetime" },
    { 62,  "float",            u"float" },
    { 106, "decimal",          u"decimal" },
    { 108, "numeric",          u"numeric" },
    { 122, "smallmoney",       u"smallmoney" },
    { 127, "bigint",           u"bigint" },
    { 165, "varbinary",        u"varbinary" },
    { 167, "varchar",          u"varchar" },
    { 173, "binary",           u"binary" },
    { 175, "char",             u"char" },
    { 231, "nvarchar",         u"nvarchar" },
    { 239, "nchar",            u"nchar" },
    { -1,  "",                 u"" },
};
constexpr size_t k_dbprtype_count = sizeof(k_dbprtypes) / sizeof(k_dbprtypes[0]);
static char *g_dbprtype_a_guest[k_dbprtype_count] = {};
static WCHAR *g_dbprtype_w_guest[k_dbprtype_count] = {};

static size_t dbprtype_index(INT nType)
{
    for (size_t i = 0; i + 1u < k_dbprtype_count; i++)
        if (k_dbprtypes[i].type == nType) return i;
    return k_dbprtype_count - 1u;
}

static WINAPI const char *tt_dbprtypeA(INT nType)
{
    size_t idx = dbprtype_index(nType);
    char *cur = __atomic_load_n(&g_dbprtype_a_guest[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    const char *lit = k_dbprtypes[idx].a;
    size_t bytes = strlen(lit) + 1u;
    char *p = static_cast<char *>(tt_heap_alloc(bytes, false));
    if (!p) return nullptr;
    memcpy(p, lit, bytes);
    char *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_dbprtype_a_guest[idx], &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}

static WINAPI const WCHAR *tt_dbprtypeW(INT nType)
{
    size_t idx = dbprtype_index(nType);
    WCHAR *cur = __atomic_load_n(&g_dbprtype_w_guest[idx], __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    const char16_t *lit = k_dbprtypes[idx].w;
    size_t n = 0;
    while (lit[n]) n++;
    size_t bytes = (n + 1u) * sizeof(WCHAR);
    WCHAR *p = static_cast<WCHAR *>(tt_heap_alloc(bytes, false));
    if (!p) return nullptr;
    memcpy(p, lit, bytes);
    WCHAR *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_dbprtype_w_guest[idx], &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(p);
        return expected;
    }
    return p;
}

} /* namespace */

/* =========================================================================
 * Export tables (5 isolated builtin DLLs, 270 exports total)
 * ========================================================================= */

TT_EXPORTS("wdscore", wdscore,
    TT_X(ConstructPartialMsgIfA), TT_X(ConstructPartialMsgIfW),
    TT_X(ConstructPartialMsgVA), TT_X(ConstructPartialMsgVW),
    TT_X(CurrentIP),
    TT_X(EndMajorTask), TT_X(EndMinorTask),
    TT_X(GetMajorTask), TT_X(GetMajorTaskA),
    TT_X(GetMinorTask), TT_X(GetMinorTaskA),
    TT_X(StartMajorTask), TT_X(StartMinorTask),
    TT_X(WdsAbortBlackboardItemEnum), TT_X(WdsAddModule), TT_X(WdsAddUsmtLogStack),
    TT_X(WdsAllocCollection), TT_X(WdsCollectionAddValue), TT_X(WdsCollectionGetValue),
    TT_X(WdsCopyBlackboardItems), TT_X(WdsCopyBlackboardItemsEx),
    TT_X(WdsCreateBlackboard), TT_X(WdsDeleteBlackboardValue), TT_X(WdsDeleteEvent),
    TT_X(WdsDestroyBlackboard), TT_X(WdsDuplicateData),
    TT_X(WdsEnableDiagnosticMode), TT_X(WdsEnableExit), TT_X(WdsEnableExitEx),
    TT_X(WdsEnumFirstBlackboardItem), TT_X(WdsEnumFirstCollectionValue),
    TT_X(WdsEnumNextBlackboardItem), TT_X(WdsEnumNextCollectionValue),
    TT_X(WdsExecuteWorkQueue), TT_X(WdsExecuteWorkQueue2), TT_X(WdsExecuteWorkQueueEx),
    TT_X(WdsExitImmediately), TT_X(WdsExitImmediatelyEx),
    TT_X(WdsFreeCollection), TT_X(WdsFreeData),
    TT_X(WdsGenericSetupLogInit), TT_X(WdsGetAssertFlags),
    TT_X(WdsGetBlackboardBinaryData), TT_X(WdsGetBlackboardStringA),
    TT_X(WdsGetBlackboardStringW), TT_X(WdsGetBlackboardUintPtr),
    TT_X(WdsGetBlackboardValue), TT_X(WdsGetCurrentExecutionGroup),
    TT_X(WdsGetPointer), TT_X(WdsGetSetupLog), TT_X(WdsGetTempDir),
    TT_X(WdsInitialize), TT_X(WdsInitializeCallbackArray),
    TT_X(WdsInitializeDataBinary), TT_X(WdsInitializeDataStringA),
    TT_X(WdsInitializeDataStringW), TT_X(WdsInitializeDataUInt32),
    TT_X(WdsInitializeDataUInt64), TT_X(WdsIsDiagnosticModeEnabled),
    TT_X(WdsIterateOfflineQueue), TT_X(WdsIterateQueue),
    TT_X(WdsLockBlackboardValue), TT_X(WdsLockExecutionGroup),
    TT_X(WdsLogCreate), TT_X(WdsLogDestroy),
    TT_X(WdsLogRegStockProviders), TT_X(WdsLogRegisterProvider),
    TT_X(WdsLogStructuredException), TT_X(WdsLogUnRegStockProviders),
    TT_X(WdsLogUnRegisterProvider), TT_X(WdsPackCollection),
    TT_X(WdsPublish), TT_X(WdsPublishEx),
    TT_X(WdsPublishImmediateAsynch), TT_X(WdsPublishImmediateEx),
    TT_X(WdsPublishOffline), TT_X(WdsSeqAlloc), TT_X(WdsSeqFree),
    TT_X(WdsSetAssertFlags), TT_X(WdsSetBlackboardValue),
    TT_X(WdsSetLogMessageA), TT_X(WdsSetLogMessageW),
    TT_X(WdsSetNextExecutionGroup), TT_X(WdsSetUILanguage),
    TT_X(WdsSetupLogDestroy), TT_X(WdsSetupLogInit),
    TT_X(WdsSetupLogMessageA), TT_X(WdsSetupLogMessageW),
    TT_X(WdsSubscribeEx), TT_X(WdsTempDir), TT_X(WdsTerminate),
    TT_X(WdsUnlockExecutionGroup), TT_X(WdsUnpackCollection),
    TT_X(WdsUnsubscribe), TT_X(WdsUnsubscribeEx),
    TT_X(WdsValidBlackboard)
#ifdef __x86_64__
    , { "g_Kernel32", (void *)&g_wdscore_Kernel32 },
    { "g_bEnableDiagnosticMode", (void *)&g_wdscore_bEnableDiagnosticMode }
#endif
)

#ifndef __x86_64__
static tt_export wdscore_data_exp[2];
static tt_export_table wdscore_data_tab = { "wdscore", wdscore_data_exp, 2, NULL };
__attribute__((constructor)) static void wdscore_data_init(void)
{
    WdscoreLowData *d = wdscore_low_data();
    if (!d) return;
    wdscore_data_exp[0] = { "g_Kernel32",              (void *)&d->kernel32 };
    wdscore_data_exp[1] = { "g_bEnableDiagnosticMode", (void *)&d->enable_diag };
    tt_register_exports(&wdscore_data_tab);
}
#endif

TT_EXPORTS("regapi", regapi,
    TT_X(RegBuildNumberQuery),
    TT_X(RegCdCreateA), TT_X(RegCdCreateW), TT_X(RegCdDeleteA), TT_X(RegCdDeleteW),
    TT_X(RegCdEnumerateA), TT_X(RegCdEnumerateW), TT_X(RegCdQueryA), TT_X(RegCdQueryW),
    TT_X(RegCloseServer),
    TT_X(RegConsoleShadowQueryA), TT_X(RegConsoleShadowQueryW),
    TT_X(RegDefaultUserConfigQueryA), TT_X(RegDefaultUserConfigQueryW),
    TT_X(RegDenyTSConnectionsPolicy), TT_X(RegFreeUtilityCommandList),
    TT_X(RegGetMachinePolicy), TT_X(RegGetMachinePolicyEx),
    TT_X(RegGetTServerVersion), TT_X(RegGetUserConfigFromUserParameters),
    TT_X(RegGetUserPolicy), TT_X(RegIsMachineInHelpMode),
    TT_X(RegIsMachinePolicyAllowHelp), TT_X(RegIsTServer),
    TT_X(RegMergeUserConfigWithUserParameters),
    TT_X(RegOpenServerA), TT_X(RegOpenServerW),
    TT_X(RegPdCreateA), TT_X(RegPdCreateW), TT_X(RegPdDeleteA), TT_X(RegPdDeleteW),
    TT_X(RegPdEnumerateA), TT_X(RegPdEnumerateW), TT_X(RegPdQueryA), TT_X(RegPdQueryW),
    TT_X(RegQueryOEMId), TT_X(RegQueryUtilityCommandList),
    TT_X(RegSAMUserConfig),
    TT_X(RegUserConfigDelete), TT_X(RegUserConfigQuery),
    TT_X(RegUserConfigRename), TT_X(RegUserConfigSet),
    TT_X(RegWdCreateA), TT_X(RegWdCreateW), TT_X(RegWdDeleteA), TT_X(RegWdDeleteW),
    TT_X(RegWdEnumerateA), TT_X(RegWdEnumerateW), TT_X(RegWdQueryA), TT_X(RegWdQueryW),
    TT_X(RegWinStationAccessCheck),
    TT_X(RegWinStationCreateA), TT_X(RegWinStationCreateW),
    TT_X(RegWinStationDeleteA), TT_X(RegWinStationDeleteW),
    TT_X(RegWinStationEnumerateA), TT_X(RegWinStationEnumerateW),
    TT_X(RegWinStationQueryA), TT_X(RegWinStationQueryDefaultSecurity),
    TT_X(RegWinStationQueryEx), TT_X(RegWinStationQueryNumValueW),
    TT_X(RegWinStationQuerySecurityA), TT_X(RegWinStationQuerySecurityW),
    TT_X(RegWinStationQueryValueW), TT_X(RegWinStationQueryW),
    TT_X(RegWinStationSetNumValueW),
    TT_X(RegWinStationSetSecurityA), TT_X(RegWinStationSetSecurityW),
    TT_X(WaitForTSConnectionsPolicyChanges))

TT_EXPORTS("feclient", feclient,
    TT_X(EdpAllowFileAccessForProcess),
    TT_X(EdpConsumerCredentialCreate), TT_X(EdpConsumerCredentialQuery),
    TT_X(EdpContainerizeFile),
    TT_X(EdpCredentialCreate), TT_X(EdpCredentialDelete),
    TT_X(EdpCredentialExists), TT_X(EdpCredentialQuery),
    TT_X(EdpDecontainerizeFile),
    TT_X(EdpDplPolicyEnabledForUser), TT_X(EdpDplStartCredServiceIfDplEnabledForUser),
    TT_X(EdpDplUpgradePinInfo), TT_X(EdpDplUpgradeVerifyUser),
    TT_X(EdpDplUserCredentialsSet), TT_X(EdpDplUserUnlockComplete),
    TT_X(EdpDplUserUnlockStart), TT_X(EdpFree),
    TT_X(EdpGetContainerIdentity), TT_X(EdpGetCredServiceState),
    TT_X(EdpIsConsumerDataProtectionEnforced), TT_X(EdpIsConsumerDataProtectionSupported),
    TT_X(EdpPurgeAppLearningEvents), TT_X(EdpQueryCredServiceInfo),
    TT_X(EdpQueryDplEnforcedPolicyOwnerIds), TT_X(EdpQueryRevokedPolicyOwnerIds),
    TT_X(EdpRmsClearKeys), TT_X(EdpSetCredServiceInfo),
    TT_X(EdpUnprotectFile), TT_X(EdpWriteLogSiteLearningEvents),
    TT_X(EfsClientCloseFileRaw), TT_X(EfsClientCopyFileRaw),
    TT_X(EfsClientDecryptFile), TT_X(EfsClientDuplicateEncryptionInfo),
    TT_X(EfsClientEncryptFileEx), TT_X(EfsClientFileEncryptionStatus),
    TT_X(EfsClientFreeKeyInfo), TT_X(EfsClientFreeProtectorList),
    TT_X(EfsClientGetEncryptedFileVersion), TT_X(EfsClientGetKeyInfo),
    TT_X(EfsClientOpenFileRaw), TT_X(EfsClientQueryProtectors),
    TT_X(EfsClientReadFileRaw), TT_X(EfsClientWriteFileRaw),
    TT_X(EfsClientWriteFileWithHeaderRaw), TT_X(EfsReprotectFile),
    TT_X(EfsUtilGetCurrentKey), TT_X(FeClientInitialize),
    TT_X(GetLockSessionUnwrappedKey), TT_X(GetLockSessionWrappedKey),
    TT_X(OefsCheckSupport))

TT_EXPORTS("drmclien", drmclien,
    TT_X(Bind), TT_X(BindEx),
    TT_X(CanDecrypt), TT_X(CanDecryptEx),
    TT_X(CreatePMLicense), TT_X(Decrypt), TT_X(Encrypt),
    TT_X(GenerateNewLicense), TT_X(GetPMLicenseFileName), TT_X(GetPMLicenseSize),
    { "GetVersion", (void *)tt_drm_GetVersion },
    TT_X(InitAppCerts), TT_X(KeyExchange), TT_X(ProcessResponse),
    TT_X(QueryXferToPM), TT_X(RequestLicense),
    TT_X(SetAppSec), TT_X(SetLicenseStore),
    { "??0CDRMLiteCrypto@@QAE@XZ", (void *)drm_crypto_ctor },
    { "??1CDRMLiteCrypto@@QAE@XZ", (void *)drm_crypto_dtor },
    { "?BackupLicenses@CDRMLiteCrypto@@QAEJKPAGPAUIUnknown@@PAHPAX@Z", (void *)drm_crypto_backup_licenses },
    { "?EncryptFast@CDRMLiteCrypto@@QAEJPBDKPAE1@Z", (void *)drm_crypto_encrypt_fast },
    { "?EncryptIndirectFast@CDRMLiteCrypto@@QAEJPBDKPAE1@Z", (void *)drm_crypto_encrypt_indirect_fast },
    { "?GenerateNewLicenseEx@CDRMLiteCrypto@@QAEJKPAE00PAPAD10@Z", (void *)drm_crypto_generate_new_license_ex },
    { "?GetLicenses@CDRMLiteCrypto@@QAEJPBDPAUPMLICENSE@@PAKKPAX2PAE@Z", (void *)drm_crypto_get_licenses },
    { "?GetPublicKey@CDRMLiteCrypto@@QAEJPAUPKCERT@@@Z", (void *)drm_crypto_get_public_key },
    { "?QueryXferToPMEx@CDRMLiteCrypto@@QAEJPBDKPAKPAEK2K12@Z", (void *)drm_crypto_query_xfer_to_pm_ex },
    { "?RestoreLicenses@CDRMLiteCrypto@@QAEJKPAEPAGPAUIUnknown@@PAHPAX@Z", (void *)drm_crypto_restore_licenses },
    { "DllRegisterServer", (void *)tt_drm_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_drm_DllUnregisterServer })

TT_EXPORTS("odbcbcp", odbcbcp,
    TT_X(LibMain),
    TT_X(SQLCloseEnumServers), TT_X(SQLGetNextEnumeration), TT_X(SQLInitEnumServers),
    TT_X(SQLLinkedCatalogsA), TT_X(SQLLinkedCatalogsW), TT_X(SQLLinkedServers),
    TT_X(bcp_batch), TT_X(bcp_bind), TT_X(bcp_colfmt), TT_X(bcp_collen),
    TT_X(bcp_colptr), TT_X(bcp_columns), TT_X(bcp_control), TT_X(bcp_done),
    TT_X(bcp_exec), TT_X(bcp_getcolfmt), TT_X(bcp_initA), TT_X(bcp_initW),
    TT_X(bcp_moretext), TT_X(bcp_readfmtA), TT_X(bcp_readfmtW),
    TT_X(bcp_sendrow), TT_X(bcp_setcolfmt), TT_X(bcp_writefmtA), TT_X(bcp_writefmtW),
    TT_X(dbprtypeA), TT_X(dbprtypeW))
