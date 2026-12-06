/*
 * wer.dll: Windows Error Reporting (WER) API.
 * Report lifecycle (WerReportCreate, WerReportSetParameter, WerReportSetUIOption, WerReportAddFile,
 * WerReportAddDump, WerReportSubmit, WerReportCloseHandle) and excluded-application registry list
 * (WerAddExcludedApplication, WerRemoveExcludedApplication). Offline/local semantics: reports are
 * validated and recorded in memory without phoning home.
 */
#include "titania.h"
#include <cstring>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

constexpr LONG WER_S_OK                   = 0;
constexpr LONG WER_E_INVALIDARG           = (LONG)0x80070057u;
constexpr LONG WER_E_ACCESSDENIED         = (LONG)0x80070005u;
constexpr LONG WER_E_ENVVAR_NOT_FOUND     = (LONG)0x800700CBu; /* HRESULT_FROM_WIN32(ERROR_ENVVAR_NOT_FOUND) */
constexpr LONG WER_E_LENGTH_EXCEEDED_     = (LONG)0x80070503u; /* HRESULT_FROM_WIN32(ERROR_PARAMETER_QUOTA_EXCEEDED) */

constexpr size_t WER_MAX_EVENT_NAME_LEN    = 64;
constexpr size_t WER_MAX_SIG_NAME_LEN      = 128;
constexpr size_t WER_MAX_PARAM_LEN         = 260;
constexpr DWORD  WER_MAX_PARAM_COUNT_      = 10;

constexpr int WER_REPORT_INVALID_          = 5;
constexpr int WER_UI_FIRST_                = 1;
constexpr int WER_UI_MAX_                  = 12;
constexpr int WER_FILE_TYPE_FIRST_         = 1;
constexpr int WER_FILE_TYPE_MAX_           = 10;
constexpr int WER_DUMP_TYPE_FIRST_         = 1;
constexpr int WER_DUMP_TYPE_MAX_           = 5;
constexpr int WER_CONSENT_FIRST_           = 1;
constexpr int WER_CONSENT_DENIED_          = 3;
constexpr int WER_CONSENT_MAX_             = 5;

constexpr int WER_SUBMIT_DISABLED_         = 5; /* WerDisabled */
constexpr int WER_SUBMIT_CANCELLED_        = 6; /* WerReportCancelled */

constexpr DWORD WER_FILE_ALLOWED_FLAGS     = 0x7u; /* DELETE_WHEN_DONE | ANONYMOUS_DATA | COMPRESSED */
constexpr DWORD WER_DUMP_ALLOWED_FLAGS     = 0x3u; /* NOHEAP_ONQUEUE | AUXILIARY */

struct WER_REPORT_INFORMATION_ {
    DWORD  dwSize;
    HANDLE hProcess;
    WCHAR  wzConsentKey[64];
    WCHAR  wzFriendlyEventName[128];
    WCHAR  wzApplicationName[128];
    WCHAR  wzApplicationPath[260];
    WCHAR  wzDescription[512];
    HWND   hwndParent;
};
static_assert(sizeof(WER_REPORT_INFORMATION_) == (TT_64 ? 2208 : 2196), "WER_REPORT_INFORMATION ABI size");

struct WER_REPORT_INFORMATION_V3_ : WER_REPORT_INFORMATION_ {
    WCHAR wzNamespacePartner[64];
    WCHAR wzNamespaceGroup[64];
};
static_assert(sizeof(WER_REPORT_INFORMATION_V3_) == (TT_64 ? 2464 : 2452), "WER_REPORT_INFORMATION_V3 ABI size");

struct WER_REPORT_INFORMATION_V4_ : WER_REPORT_INFORMATION_V3_ {
    BYTE   rgbApplicationIdentity[16];
    HANDLE hSnapshot;
    HANDLE hDeleteFilesImpersonationToken;
};
static_assert(sizeof(WER_REPORT_INFORMATION_V4_) == (TT_64 ? 2496 : 2476), "WER_REPORT_INFORMATION_V4 ABI size");

struct WER_REPORT_INFORMATION_V5_ : WER_REPORT_INFORMATION_V4_ {
    DWORD submitResultMax;
};
static_assert(sizeof(WER_REPORT_INFORMATION_V5_) == (TT_64 ? 2504 : 2480), "WER_REPORT_INFORMATION_V5 ABI size");

struct WER_EXCEPTION_INFORMATION_ {
    void *pExceptionPointers;
    BOOL  bClientPointers;
};
static_assert(sizeof(WER_EXCEPTION_INFORMATION_) == (TT_64 ? 16 : 8), "WER_EXCEPTION_INFORMATION ABI size");

struct WER_DUMP_CUSTOM_OPTIONS_ {
    DWORD dwSize;
    DWORD dwMask;
    DWORD dwDumpFlags;
    BOOL  bOnlyThisThread;
    DWORD dwExceptionThreadFlags;
    DWORD dwOtherThreadFlags;
    DWORD dwExceptionThreadExFlags;
    DWORD dwOtherThreadExFlags;
    DWORD dwPreferredModuleFlags;
    DWORD dwOtherModuleFlags;
    WCHAR wzPreferredModuleList[256];
};
static_assert(sizeof(WER_DUMP_CUSTOM_OPTIONS_) == 552, "WER_DUMP_CUSTOM_OPTIONS ABI size");

struct WER_DUMP_CUSTOM_OPTIONS_V2_ : WER_DUMP_CUSTOM_OPTIONS_ {
    DWORD dwPreferredModuleResetFlags;
    DWORD dwOtherModuleResetFlags;
};
static_assert(sizeof(WER_DUMP_CUSTOM_OPTIONS_V2_) == 560, "WER_DUMP_CUSTOM_OPTIONS_V2 ABI size");

struct WER_DUMP_CUSTOM_OPTIONS_V3_ : WER_DUMP_CUSTOM_OPTIONS_V2_ {
    void  *pvDumpKey;
    HANDLE hSnapshot;
    DWORD  dwThreadID;
};
static_assert(sizeof(WER_DUMP_CUSTOM_OPTIONS_V3_) == (TT_64 ? 584 : 572), "WER_DUMP_CUSTOM_OPTIONS_V3 ABI size");

struct WerParam {
    bool set = false;
    std::u16string name;
    std::u16string value;
};

struct WerFileEntry {
    std::u16string path;
    int type = 0;
    DWORD flags = 0;
};

struct WerDumpEntry {
    DWORD pid = 0;
    int dump_type = 0;
    DWORD flags = 0;
    bool has_exception = false;
};

struct WerReport {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::u16string event_type;
    int report_type = 0;
    WER_REPORT_INFORMATION_ info = {};
    bool has_info = false;
    WerParam params[WER_MAX_PARAM_COUNT_];
    std::u16string ui_options[WER_UI_MAX_];
    std::vector<WerFileEntry> files;
    std::vector<WerDumpEntry> dumps;
    bool submitted = false;

    ~WerReport() { pthread_mutex_destroy(&lock); }
};

pthread_mutex_t wer_table_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, std::shared_ptr<WerReport>> wer_table;
uint64_t wer_next_id = 1;

std::shared_ptr<WerReport> lookup_wer_report(HANDLE h)
{
    if (!h) return nullptr;
    pthread_mutex_lock(&wer_table_lock);
    auto it = wer_table.find((uintptr_t)h);
    std::shared_ptr<WerReport> rep;
    if (it != wer_table.end()) rep = it->second;
    pthread_mutex_unlock(&wer_table_lock);
    return rep;
}

bool read_guest_wstr(const WCHAR *s, size_t max_chars, std::u16string &out, bool *exceeded)
{
    if (exceeded) *exceeded = false;
    if (!s) return false;
    size_t len = 0;
    if (!tt_safe_wcsnlen(s, max_chars + 1, &len)) return false;
    if (len > max_chars) {
        if (exceeded) *exceeded = true;
        return false;
    }
    out.assign((const char16_t *)s, len);
    return true;
}

LONG hresult_from_win32(LONG err)
{
    if (err == 0) return WER_S_OK;
    return (err < 0) ? err : (LONG)(0x80070000u | ((uint32_t)err & 0xFFFFu));
}

bool excluded_basename(const WCHAR *exe_name, std::u16string &out)
{
    if (!exe_name) return false;
    size_t len = 0;
    /* MSDN: maximum length is MAX_PATH (260 WCHARs including NUL) */
    if (!tt_safe_wcsnlen(exe_name, 260, &len) || len == 0 || len >= 260) return false;
    std::u16string full((const char16_t *)exe_name, len);
    size_t pos = full.find_last_of(u"\\/");
    std::u16string base = (pos == std::u16string::npos) ? std::move(full) : full.substr(pos + 1);
    if (base.empty() || base == u"." || base == u"..") return false;
    out = std::move(base);
    return true;
}

const char16_t WER_EXCLUDED_REG_PATH[] = u"Software\\Microsoft\\Windows\\Windows Error Reporting\\ExcludedApplications";

} // namespace

static WINAPI LONG tt_WerReportCreate(const WCHAR *pwzEventType, int repType,
                                      WER_REPORT_INFORMATION_ *pReportInformation, HANDLE *phReportHandle)
{
    if (phReportHandle) {
        if (!tt_mem_writable(phReportHandle, sizeof(HANDLE))) return WER_E_INVALIDARG;
        *phReportHandle = nullptr;
    }
    if (!phReportHandle || !pwzEventType) return WER_E_INVALIDARG;
    if (repType < 0 || repType >= WER_REPORT_INVALID_) return WER_E_INVALIDARG;

    std::u16string ev;
    if (!read_guest_wstr(pwzEventType, WER_MAX_EVENT_NAME_LEN, ev, nullptr) || ev.empty())
        return WER_E_INVALIDARG;

    if (pReportInformation) {
        if (!tt_mem_readable(pReportInformation, sizeof(DWORD))) return WER_E_INVALIDARG;
        DWORD sz = pReportInformation->dwSize;
        if (sz != sizeof(WER_REPORT_INFORMATION_) &&
            sz != sizeof(WER_REPORT_INFORMATION_V3_) &&
            sz != sizeof(WER_REPORT_INFORMATION_V4_) &&
            sz != sizeof(WER_REPORT_INFORMATION_V5_)) {
            return WER_E_INVALIDARG;
        }
        if (!tt_mem_readable(pReportInformation, sz)) return WER_E_INVALIDARG;
    }

    auto rep = std::make_shared<WerReport>();
    rep->event_type = std::move(ev);
    rep->report_type = repType;
    if (pReportInformation) {
        memcpy(&rep->info, pReportInformation, sizeof(WER_REPORT_INFORMATION_));
        rep->has_info = true;
    }

    pthread_mutex_lock(&wer_table_lock);
    uintptr_t hval = 0;
    for (;;) {
        uint64_t id = wer_next_id++;
        if (id == 0) id = wer_next_id++;
        uintptr_t cand = (uintptr_t)((id << 4) | 0x7u);
        if (cand != 0 && wer_table.find(cand) == wer_table.end()) {
            hval = cand;
            wer_table.emplace(hval, std::move(rep));
            break;
        }
    }
    pthread_mutex_unlock(&wer_table_lock);

    *phReportHandle = (HANDLE)hval;
    return WER_S_OK;
}

static WINAPI LONG tt_WerReportSetParameter(HANDLE hReportHandle, DWORD dwparamID,
                                            const WCHAR *pwzName, const WCHAR *pwzValue)
{
    auto rep = lookup_wer_report(hReportHandle);
    if (!rep) return WER_E_INVALIDARG;
    if (dwparamID >= WER_MAX_PARAM_COUNT_ || !pwzValue) return WER_E_INVALIDARG;

    std::u16string name;
    if (pwzName) {
        bool exceeded = false;
        if (!read_guest_wstr(pwzName, WER_MAX_SIG_NAME_LEN, name, &exceeded))
            return exceeded ? WER_E_LENGTH_EXCEEDED_ : WER_E_INVALIDARG;
    } else {
        name = std::u16string(u"P") + (char16_t)(u'0' + dwparamID);
    }

    std::u16string val;
    bool val_exceeded = false;
    if (!read_guest_wstr(pwzValue, WER_MAX_PARAM_LEN, val, &val_exceeded))
        return val_exceeded ? WER_E_LENGTH_EXCEEDED_ : WER_E_INVALIDARG;

    pthread_mutex_lock(&rep->lock);
    rep->params[dwparamID].set = true;
    rep->params[dwparamID].name = std::move(name);
    rep->params[dwparamID].value = std::move(val);
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerReportSetUIOption(HANDLE hReportHandle, int repUITypeID, const WCHAR *pwzValue)
{
    auto rep = lookup_wer_report(hReportHandle);
    if (!rep) return WER_E_INVALIDARG;
    if (repUITypeID < WER_UI_FIRST_ || repUITypeID >= WER_UI_MAX_) return WER_E_INVALIDARG;

    std::u16string val;
    if (pwzValue) {
        size_t len = 0;
        if (!tt_safe_wcsnlen(pwzValue, 1024, &len)) return WER_E_INVALIDARG;
        val.assign((const char16_t *)pwzValue, len);
    }
    pthread_mutex_lock(&rep->lock);
    rep->ui_options[repUITypeID] = std::move(val);
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerReportAddFile(HANDLE hReportHandle, const WCHAR *pwzPath, int repFileType, DWORD dwFileFlags)
{
    auto rep = lookup_wer_report(hReportHandle);
    if (!rep) return WER_E_INVALIDARG;
    if (!pwzPath) return WER_E_INVALIDARG;
    if (repFileType < WER_FILE_TYPE_FIRST_ || repFileType >= WER_FILE_TYPE_MAX_) return WER_E_INVALIDARG;
    if (dwFileFlags & ~WER_FILE_ALLOWED_FLAGS) return WER_E_INVALIDARG;

    size_t len = 0;
    if (!tt_safe_wcsnlen(pwzPath, 32768, &len) || len == 0) return WER_E_INVALIDARG;

    WerFileEntry entry;
    entry.path.assign((const char16_t *)pwzPath, len);
    entry.type = repFileType;
    entry.flags = dwFileFlags;

    pthread_mutex_lock(&rep->lock);
    rep->files.push_back(std::move(entry));
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerReportAddDump(HANDLE hReportHandle, HANDLE hProcess, HANDLE hThread, int dumpType,
                                       WER_EXCEPTION_INFORMATION_ *pExceptionParam,
                                       WER_DUMP_CUSTOM_OPTIONS_ *pDumpCustomOptions, DWORD dwFlags)
{
    (void)hThread;
    auto rep = lookup_wer_report(hReportHandle);
    if (!rep) return WER_E_INVALIDARG;
    if (!hProcess) return WER_E_INVALIDARG;
    if (dumpType < WER_DUMP_TYPE_FIRST_ || dumpType >= WER_DUMP_TYPE_MAX_) return WER_E_INVALIDARG;
    if (dwFlags & ~WER_DUMP_ALLOWED_FLAGS) return WER_E_INVALIDARG;

    if (pExceptionParam && !tt_mem_readable(pExceptionParam, sizeof(WER_EXCEPTION_INFORMATION_)))
        return WER_E_INVALIDARG;

    if (pDumpCustomOptions) {
        if (!tt_mem_readable(pDumpCustomOptions, sizeof(DWORD))) return WER_E_INVALIDARG;
        DWORD sz = pDumpCustomOptions->dwSize;
        if (sz != sizeof(WER_DUMP_CUSTOM_OPTIONS_) &&
            sz != sizeof(WER_DUMP_CUSTOM_OPTIONS_V2_) &&
            sz != sizeof(WER_DUMP_CUSTOM_OPTIONS_V3_)) {
            return WER_E_INVALIDARG;
        }
        if (!tt_mem_readable(pDumpCustomOptions, sz)) return WER_E_INVALIDARG;
    }

    static void *gpid_slot;
    typedef DWORD (WINAPI *get_pid_t)(HANDLE);
    auto get_pid = (get_pid_t)tt_cached_builtin(&gpid_slot, "kernel32", "GetProcessId");
    DWORD pid = get_pid ? get_pid(hProcess) : 0;
    if (!pid) return WER_E_INVALIDARG;

    WerDumpEntry entry;
    entry.pid = pid;
    entry.dump_type = dumpType;
    entry.flags = dwFlags;
    entry.has_exception = (pExceptionParam && pExceptionParam->pExceptionPointers != nullptr);

    pthread_mutex_lock(&rep->lock);
    rep->dumps.push_back(entry);
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerReportSubmit(HANDLE hReportHandle, int consent, DWORD dwFlags, int *pSubmitResult)
{
    (void)dwFlags;
    auto rep = lookup_wer_report(hReportHandle);
    if (!rep) return WER_E_INVALIDARG;
    if (consent < WER_CONSENT_FIRST_ || consent >= WER_CONSENT_MAX_) return WER_E_INVALIDARG;
    if (pSubmitResult && !tt_mem_writable(pSubmitResult, sizeof(int))) return WER_E_INVALIDARG;

    pthread_mutex_lock(&rep->lock);
    rep->submitted = true;
    size_t nfiles = rep->files.size();
    size_t ndumps = rep->dumps.size();
    pthread_mutex_unlock(&rep->lock);

    TT_TRACE("wer: WerReportSubmit(handle=%p, consent=%d, files=%zu, dumps=%zu) -> offline/disabled\n",
             hReportHandle, consent, nfiles, ndumps);

    if (pSubmitResult)
        *pSubmitResult = (consent == WER_CONSENT_DENIED_) ? WER_SUBMIT_CANCELLED_ : WER_SUBMIT_DISABLED_;
    return WER_S_OK;
}

static WINAPI LONG tt_WerReportCloseHandle(HANDLE hReportHandle)
{
    if (!hReportHandle) return WER_E_INVALIDARG;
    std::shared_ptr<WerReport> doomed;
    pthread_mutex_lock(&wer_table_lock);
    auto it = wer_table.find((uintptr_t)hReportHandle);
    if (it != wer_table.end()) {
        doomed = std::move(it->second);
        wer_table.erase(it);
    }
    pthread_mutex_unlock(&wer_table_lock);
    if (!doomed) return WER_E_INVALIDARG;
    doomed.reset();
    return WER_S_OK;
}

static WINAPI LONG tt_WerAddExcludedApplication(const WCHAR *pwzExeName, BOOL bAllUsers)
{
    std::u16string base;
    if (!excluded_basename(pwzExeName, base)) return WER_E_INVALIDARG;

    static void *create_slot, *set_slot, *close_slot;
    typedef LONG (WINAPI *reg_create_t)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *reg_set_t)(HANDLE, const WCHAR *, DWORD, DWORD, const void *, DWORD);
    typedef LONG (WINAPI *reg_close_t)(HANDLE);
    auto rcreate = (reg_create_t)tt_cached_builtin(&create_slot, "advapi32", "RegCreateKeyExW");
    auto rset    = (reg_set_t)tt_cached_builtin(&set_slot, "advapi32", "RegSetValueExW");
    auto rclose  = (reg_close_t)tt_cached_builtin(&close_slot, "advapi32", "RegCloseKey");
    if (!rcreate || !rset || !rclose) return WER_E_ACCESSDENIED;

    HANDLE root = (HANDLE)(ULONG_PTR)(bAllUsers ? 0x80000002u /* HKLM */ : 0x80000001u /* HKCU */);
    HANDLE hkey = nullptr;
    LONG r = rcreate(root, (const WCHAR *)WER_EXCLUDED_REG_PATH, 0, nullptr, 0, 0x20006u /* KEY_WRITE */, nullptr, &hkey, nullptr);
    if (r != 0) return hresult_from_win32(r);

    DWORD one = 1;
    r = rset(hkey, (const WCHAR *)base.c_str(), 0, 4 /* REG_DWORD */, &one, sizeof(one));
    rclose(hkey);
    return hresult_from_win32(r);
}

static WINAPI LONG tt_WerRemoveExcludedApplication(const WCHAR *pwzExeName, BOOL bAllUsers)
{
    std::u16string base;
    if (!excluded_basename(pwzExeName, base)) return WER_E_INVALIDARG;

    static void *open_slot, *del_slot, *close_slot;
    typedef LONG (WINAPI *reg_open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *reg_del_t)(HANDLE, const WCHAR *);
    typedef LONG (WINAPI *reg_close_t)(HANDLE);
    auto ropen  = (reg_open_t)tt_cached_builtin(&open_slot, "advapi32", "RegOpenKeyExW");
    auto rdel   = (reg_del_t)tt_cached_builtin(&del_slot, "advapi32", "RegDeleteValueW");
    auto rclose = (reg_close_t)tt_cached_builtin(&close_slot, "advapi32", "RegCloseKey");
    if (!ropen || !rdel || !rclose) return WER_E_ACCESSDENIED;

    HANDLE root = (HANDLE)(ULONG_PTR)(bAllUsers ? 0x80000002u /* HKLM */ : 0x80000001u /* HKCU */);
    HANDLE hkey = nullptr;
    LONG r = ropen(root, (const WCHAR *)WER_EXCLUDED_REG_PATH, 0, 0x0002u /* KEY_SET_VALUE */, &hkey);
    if (r == 2 /* ERROR_FILE_NOT_FOUND */) return WER_E_ENVVAR_NOT_FOUND;
    if (r != 0) return hresult_from_win32(r);

    r = rdel(hkey, (const WCHAR *)base.c_str());
    rclose(hkey);
    if (r == 2 /* ERROR_FILE_NOT_FOUND */) return WER_E_ENVVAR_NOT_FOUND;
    return hresult_from_win32(r);
}

TT_EXPORTS("wer", wer,
    TT_X(WerReportCreate),
    TT_X(WerReportSetParameter),
    TT_X(WerReportSetUIOption),
    TT_X(WerReportAddFile),
    TT_X(WerReportAddDump),
    TT_X(WerReportSubmit),
    TT_X(WerReportCloseHandle),
    TT_X(WerAddExcludedApplication),
    TT_X(WerRemoveExcludedApplication))
