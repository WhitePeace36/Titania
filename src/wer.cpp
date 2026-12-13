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
    std::vector<std::pair<std::u16string, std::u16string>> sec_params;
    std::unordered_map<std::u16string, std::u16string> dyn_params;
    std::unordered_map<std::u16string, std::u16string> texts;
    std::u16string appcompat_data;
    std::u16string upload_token;
    DWORD flags = 0;
    int final_consent = WER_CONSENT_DENIED_;
    uint64_t report_time = 0;
    uint64_t upload_time = 0;
    void *callback = nullptr;
    void *callback_ctx = nullptr;
    bool submitted = false;
    bool cancelled = false;

    ~WerReport() { pthread_mutex_destroy(&lock); }
};

struct WerStoreObj {
    DWORD store_type = 0; /* 0=UserQueue, 1=UserArchive, 2=MachineQueue, 3=MachineArchive */
    DWORD enum_idx = 0;
};

struct WerStringObj {
    std::u16string data;
};

pthread_mutex_t wer_table_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, std::shared_ptr<WerReport>> wer_table;
std::unordered_map<uintptr_t, std::shared_ptr<WerStoreObj>> wer_store_table;
std::unordered_map<uintptr_t, std::unique_ptr<WerStringObj>> wer_string_table;
uint64_t wer_next_id = 1;

HANDLE alloc_wer_string(const std::u16string &s)
{
    auto obj = std::make_unique<WerStringObj>();
    obj->data = s;
    pthread_mutex_lock(&wer_table_lock);
    uintptr_t hval = 0;
    for (;;) {
        uint64_t id = wer_next_id++;
        if (id == 0) id = wer_next_id++;
        uintptr_t cand = (uintptr_t)((id << 4) | 0xBu);
        if (cand != 0 && wer_string_table.find(cand) == wer_string_table.end()) {
            hval = cand;
            wer_string_table.emplace(hval, std::move(obj));
            break;
        }
    }
    pthread_mutex_unlock(&wer_table_lock);
    return (HANDLE)hval;
}

std::shared_ptr<WerStoreObj> lookup_wer_store(HANDLE h)
{
    if (!h) return nullptr;
    pthread_mutex_lock(&wer_table_lock);
    auto it = wer_store_table.find((uintptr_t)h);
    std::shared_ptr<WerStoreObj> st;
    if (it != wer_store_table.end()) st = it->second;
    pthread_mutex_unlock(&wer_table_lock);
    return st;
}

LONG open_wer_store(DWORD store_type, HANDLE *phStore)
{
    if (!phStore || !tt_mem_writable(phStore, sizeof(HANDLE))) return WER_E_INVALIDARG;
    auto st = std::make_shared<WerStoreObj>();
    st->store_type = store_type;
    pthread_mutex_lock(&wer_table_lock);
    uintptr_t hval = 0;
    for (;;) {
        uint64_t id = wer_next_id++;
        if (id == 0) id = wer_next_id++;
        uintptr_t cand = (uintptr_t)((id << 4) | 0x3u);
        if (cand != 0 && wer_store_table.find(cand) == wer_store_table.end()) {
            hval = cand;
            wer_store_table.emplace(hval, std::move(st));
            break;
        }
    }
    pthread_mutex_unlock(&wer_table_lock);
    *phStore = (HANDLE)hval;
    return WER_S_OK;
}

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
    auto bad = [&]() -> LONG { tt_set_last_error(ERROR_SUCCESS); return WER_E_INVALIDARG; };
    if (phReportHandle) {
        if (!tt_mem_writable(phReportHandle, sizeof(HANDLE))) return bad();
        *phReportHandle = nullptr;
    }
    if (!phReportHandle || !pwzEventType) return bad();
    if (repType < 0 || repType >= WER_REPORT_INVALID_) return bad();

    std::u16string ev;
    if (!read_guest_wstr(pwzEventType, WER_MAX_EVENT_NAME_LEN, ev, nullptr) || ev.empty())
        return bad();

    if (pReportInformation) {
        if (!tt_mem_readable(pReportInformation, sizeof(DWORD))) return bad();
        DWORD sz = pReportInformation->dwSize;
        if (sz != sizeof(WER_REPORT_INFORMATION_) &&
            sz != sizeof(WER_REPORT_INFORMATION_V3_) &&
            sz != sizeof(WER_REPORT_INFORMATION_V4_) &&
            sz != sizeof(WER_REPORT_INFORMATION_V5_)) {
            return bad();
        }
        if (!tt_mem_readable(pReportInformation, sz)) return bad();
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
    if (!rep) {
        if (hReportHandle) tt_set_last_error(ERROR_PATH_NOT_FOUND);
        return WER_E_INVALIDARG;
    }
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

/* ---- Sysprep / Setup ---- */

static WINAPI LONG tt_WerSysprepCleanup(void)    { return WER_S_OK; }
static WINAPI LONG tt_WerSysprepGeneralize(void) { return WER_S_OK; }
static WINAPI LONG tt_WerSysprepSpecialize(void) { return WER_S_OK; }
static WINAPI LONG tt_WerUnattendedSetup(void)   { return WER_S_OK; }

/* ---- WerString helpers ---- */

static WINAPI const WCHAR *tt_WerpGetWerStringData(HANDLE hStr)
{
    if (!hStr) return nullptr;
    pthread_mutex_lock(&wer_table_lock);
    auto it = wer_string_table.find((uintptr_t)hStr);
    const WCHAR *res = (it != wer_string_table.end()) ? (const WCHAR *)it->second->data.c_str() : nullptr;
    pthread_mutex_unlock(&wer_table_lock);
    return res;
}

static WINAPI LONG tt_WerpDestroyWerString(HANDLE hStr)
{
    if (!hStr) return WER_E_INVALIDARG;
    std::unique_ptr<WerStringObj> doomed;
    pthread_mutex_lock(&wer_table_lock);
    auto it = wer_string_table.find((uintptr_t)hStr);
    if (it != wer_string_table.end()) {
        doomed = std::move(it->second);
        wer_string_table.erase(it);
    }
    pthread_mutex_unlock(&wer_table_lock);
    return doomed ? WER_S_OK : WER_E_INVALIDARG;
}

/* ---- Store APIs ---- */

static WINAPI LONG tt_WerpCreateMachineStore(void) { return WER_S_OK; }

static WINAPI LONG tt_WerpOpenUserQueue(DWORD flags, HANDLE *phStore)      { (void)flags; return open_wer_store(0, phStore); }
static WINAPI LONG tt_WerpOpenUserArchive(DWORD flags, HANDLE *phStore)    { (void)flags; return open_wer_store(1, phStore); }
static WINAPI LONG tt_WerpOpenMachineQueue(DWORD flags, HANDLE *phStore)   { (void)flags; return open_wer_store(2, phStore); }
static WINAPI LONG tt_WerpOpenMachineArchive(DWORD flags, HANDLE *phStore) { (void)flags; return open_wer_store(3, phStore); }

static WINAPI LONG tt_WerpCloseStore(HANDLE hStore)
{
    if (!hStore) return WER_E_INVALIDARG;
    std::shared_ptr<WerStoreObj> doomed;
    pthread_mutex_lock(&wer_table_lock);
    auto it = wer_store_table.find((uintptr_t)hStore);
    if (it != wer_store_table.end()) {
        doomed = std::move(it->second);
        wer_store_table.erase(it);
    }
    pthread_mutex_unlock(&wer_table_lock);
    return doomed ? WER_S_OK : WER_E_INVALIDARG;
}

static WINAPI LONG tt_WerpGetStoreType(HANDLE hStore, DWORD *pType)
{
    auto st = lookup_wer_store(hStore);
    if (!st || !pType || !tt_mem_writable(pType, sizeof(DWORD))) return WER_E_INVALIDARG;
    *pType = st->store_type;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetStoreLocation(HANDLE hStore, WCHAR *buf, DWORD *pcchBuf)
{
    auto st = lookup_wer_store(hStore);
    if (!st || !pcchBuf || !tt_mem_writable(pcchBuf, sizeof(DWORD))) return WER_E_INVALIDARG;
    const char16_t *loc = (st->store_type == 0 || st->store_type == 2)
        ? u"C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportQueue"
        : u"C:\\ProgramData\\Microsoft\\Windows\\WER\\ReportArchive";
    std::u16string s(loc);
    DWORD need = (DWORD)(s.size() + 1);
    if (!buf || *pcchBuf < need) {
        *pcchBuf = need;
        return hresult_from_win32(ERROR_INSUFFICIENT_BUFFER);
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return WER_E_INVALIDARG;
    memcpy(buf, s.data(), s.size() * sizeof(WCHAR));
    buf[s.size()] = 0;
    *pcchBuf = need;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpEnumerateStoreStart(HANDLE hStore)
{
    auto st = lookup_wer_store(hStore);
    if (!st) return WER_E_INVALIDARG;
    st->enum_idx = 0;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpEnumerateStoreNext(HANDLE hStore, WCHAR **ppwszReportKey)
{
    auto st = lookup_wer_store(hStore);
    if (!st || !ppwszReportKey || !tt_mem_writable(ppwszReportKey, sizeof(WCHAR *))) return WER_E_INVALIDARG;
    *ppwszReportKey = nullptr;
    return hresult_from_win32(18 /* ERROR_NO_MORE_FILES */);
}

static WINAPI LONG tt_WerpDeleteReport(HANDLE hStore, const WCHAR *pwszReportKey)
{
    auto st = lookup_wer_store(hStore);
    std::u16string key;
    if (!st || !read_guest_wstr(pwszReportKey, 260, key, nullptr) || key.empty()) return WER_E_INVALIDARG;
    return hresult_from_win32(ERROR_FILE_NOT_FOUND);
}

static WINAPI LONG tt_WerpLoadReport(HANDLE hStore, const WCHAR *pwszReportKey, DWORD flags, HANDLE *phReport)
{
    (void)flags;
    if (phReport) {
        if (!tt_mem_writable(phReport, sizeof(HANDLE))) return WER_E_INVALIDARG;
        *phReport = nullptr;
    }
    auto st = lookup_wer_store(hStore);
    std::u16string key;
    if (!st || !phReport || !read_guest_wstr(pwszReportKey, 260, key, nullptr) || key.empty()) return WER_E_INVALIDARG;
    return hresult_from_win32(ERROR_FILE_NOT_FOUND);
}

static WINAPI LONG tt_WerpArchiveReport(HANDLE hReport, DWORD flags, void *pReserved1, void *pReserved2, void *pReserved3)
{
    (void)flags; (void)pReserved1; (void)pReserved2; (void)pReserved3;
    auto rep = lookup_wer_report(hReport);
    if (!rep) return WER_E_INVALIDARG;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpSubmitReportFromStore(HANDLE hStore, const WCHAR *key, DWORD flags,
                                                void *pCallback, void *pCtx, int *pResult, void *pReserved)
{
    (void)flags; (void)pCallback; (void)pCtx; (void)pReserved;
    auto st = lookup_wer_store(hStore);
    std::u16string k;
    if (!st || !read_guest_wstr(key, 260, k, nullptr) || k.empty()) return WER_E_INVALIDARG;
    if (pResult) {
        if (!tt_mem_writable(pResult, sizeof(int))) return WER_E_INVALIDARG;
        *pResult = WER_SUBMIT_DISABLED_;
    }
    return hresult_from_win32(ERROR_FILE_NOT_FOUND);
}

static WINAPI LONG tt_WerpSvcReportFromMachineQueue(const WCHAR *key, DWORD flags)
{
    (void)flags;
    std::u16string k;
    if (key && !read_guest_wstr(key, 260, k, nullptr)) return WER_E_INVALIDARG;
    return WER_S_OK;
}

/* ---- Internal Report Mutation & Query APIs ---- */

static WINAPI LONG tt_WerpAddAppCompatData(HANDLE hReport, const WCHAR *pwzType, const WCHAR *pwzData)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string t, d;
    if (!rep || !read_guest_wstr(pwzType, 260, t, nullptr) || !read_guest_wstr(pwzData, 4096, d, nullptr))
        return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    rep->appcompat_data = std::move(d);
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpAddFile(HANDLE hReport, const WCHAR *pwzPath, int repFileType, DWORD dwFileFlags,
                                  void *pReserved1, void *pReserved2)
{
    (void)pReserved1; (void)pReserved2;
    return tt_WerReportAddFile(hReport, pwzPath, repFileType, dwFileFlags);
}

static WINAPI LONG tt_WerpAddMemoryBlock(HANDLE hReport, void *pvAddress, DWORD dwSize)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pvAddress || !dwSize || !tt_mem_readable(pvAddress, dwSize)) return WER_E_INVALIDARG;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpAddRegisteredDataToReport(HANDLE hReport, HANDLE hProcess)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !hProcess) return WER_E_INVALIDARG;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpAddSecondaryParameter(HANDLE hReport, const WCHAR *pwzName, const WCHAR *pwzValue)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string n, v;
    if (!rep || !read_guest_wstr(pwzName, 260, n, nullptr) || !read_guest_wstr(pwzValue, 1024, v, nullptr))
        return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    rep->sec_params.emplace_back(std::move(n), std::move(v));
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpAddTextToReport(HANDLE hReport, const WCHAR *pwzKey, const WCHAR *pwzValue)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string k, v;
    if (!rep || !read_guest_wstr(pwzKey, 260, k, nullptr) || !read_guest_wstr(pwzValue, 4096, v, nullptr))
        return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    rep->texts[std::move(k)] = std::move(v);
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetTextFromReport(HANDLE hReport, const WCHAR *pwzKey, HANDLE *phStr)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string k;
    if (!rep || !phStr || !tt_mem_writable(phStr, sizeof(HANDLE)) || !read_guest_wstr(pwzKey, 260, k, nullptr))
        return WER_E_INVALIDARG;
    *phStr = nullptr;
    std::u16string val;
    bool found = false;
    pthread_mutex_lock(&rep->lock);
    auto it = rep->texts.find(k);
    if (it != rep->texts.end()) { val = it->second; found = true; }
    pthread_mutex_unlock(&rep->lock);
    if (!found) return hresult_from_win32(ERROR_FILE_NOT_FOUND);
    *phStr = alloc_wer_string(val);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetEventType(HANDLE hReport, HANDLE *phStr)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !phStr || !tt_mem_writable(phStr, sizeof(HANDLE))) return WER_E_INVALIDARG;
    std::u16string ev;
    pthread_mutex_lock(&rep->lock);
    ev = rep->event_type;
    pthread_mutex_unlock(&rep->lock);
    *phStr = alloc_wer_string(ev);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpSetEventName(HANDLE hReport, const WCHAR *pwzEventName)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string ev;
    if (!rep || !read_guest_wstr(pwzEventName, WER_MAX_EVENT_NAME_LEN, ev, nullptr) || ev.empty())
        return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    rep->event_type = std::move(ev);
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetNumFiles(HANDLE hReport, DWORD *pCount)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pCount || !tt_mem_writable(pCount, sizeof(DWORD))) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    *pCount = (DWORD)rep->files.size();
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetNumSecParams(HANDLE hReport, DWORD *pCount)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pCount || !tt_mem_writable(pCount, sizeof(DWORD))) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    *pCount = (DWORD)rep->sec_params.size();
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetNumSigParams(HANDLE hReport, DWORD *pCount)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pCount || !tt_mem_writable(pCount, sizeof(DWORD))) return WER_E_INVALIDARG;
    DWORD cnt = 0;
    pthread_mutex_lock(&rep->lock);
    for (DWORD i = 0; i < WER_MAX_PARAM_COUNT_; i++) if (rep->params[i].set) cnt++;
    pthread_mutex_unlock(&rep->lock);
    *pCount = cnt;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetFileByIndex(HANDLE hReport, DWORD idx, HANDLE *phPath, int *pType, DWORD *pFlags, void *pReserved)
{
    (void)pReserved;
    auto rep = lookup_wer_report(hReport);
    if (!rep || !phPath || !tt_mem_writable(phPath, sizeof(HANDLE))) return WER_E_INVALIDARG;
    if (pType && !tt_mem_writable(pType, sizeof(int))) return WER_E_INVALIDARG;
    if (pFlags && !tt_mem_writable(pFlags, sizeof(DWORD))) return WER_E_INVALIDARG;
    *phPath = nullptr;
    WerFileEntry e;
    pthread_mutex_lock(&rep->lock);
    if (idx >= rep->files.size()) { pthread_mutex_unlock(&rep->lock); return WER_E_INVALIDARG; }
    e = rep->files[idx];
    pthread_mutex_unlock(&rep->lock);
    *phPath = alloc_wer_string(e.path);
    if (pType) *pType = e.type;
    if (pFlags) *pFlags = e.flags;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetFilePathByIndex(HANDLE hReport, DWORD idx, HANDLE *phPath)
{
    return tt_WerpGetFileByIndex(hReport, idx, phPath, nullptr, nullptr, nullptr);
}

static WINAPI LONG tt_WerpGetSecParamByIndex(HANDLE hReport, DWORD idx, HANDLE *phName, HANDLE *phVal)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !phName || !tt_mem_writable(phName, sizeof(HANDLE)) ||
        !phVal || !tt_mem_writable(phVal, sizeof(HANDLE))) return WER_E_INVALIDARG;
    *phName = nullptr; *phVal = nullptr;
    std::pair<std::u16string, std::u16string> kv;
    pthread_mutex_lock(&rep->lock);
    if (idx >= rep->sec_params.size()) { pthread_mutex_unlock(&rep->lock); return WER_E_INVALIDARG; }
    kv = rep->sec_params[idx];
    pthread_mutex_unlock(&rep->lock);
    *phName = alloc_wer_string(kv.first);
    *phVal = alloc_wer_string(kv.second);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetSigParamByIndex(HANDLE hReport, DWORD idx, HANDLE *phName, HANDLE *phVal)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || idx >= WER_MAX_PARAM_COUNT_ ||
        !phName || !tt_mem_writable(phName, sizeof(HANDLE)) ||
        !phVal || !tt_mem_writable(phVal, sizeof(HANDLE))) return WER_E_INVALIDARG;
    *phName = nullptr; *phVal = nullptr;
    WerParam p;
    pthread_mutex_lock(&rep->lock);
    p = rep->params[idx];
    pthread_mutex_unlock(&rep->lock);
    if (!p.set) return hresult_from_win32(ERROR_FILE_NOT_FOUND);
    *phName = alloc_wer_string(p.name);
    *phVal = alloc_wer_string(p.value);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetUIParamByIndex(HANDLE hReport, DWORD idx, HANDLE *phVal)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || idx >= WER_UI_MAX_ || !phVal || !tt_mem_writable(phVal, sizeof(HANDLE))) return WER_E_INVALIDARG;
    std::u16string v;
    pthread_mutex_lock(&rep->lock);
    v = rep->ui_options[idx];
    pthread_mutex_unlock(&rep->lock);
    *phVal = alloc_wer_string(v);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetDynamicParameter(HANDLE hReport, const WCHAR *pwzName, WCHAR *buf, DWORD *pcchBuf)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string n;
    if (!rep || !pcchBuf || !tt_mem_writable(pcchBuf, sizeof(DWORD)) || !read_guest_wstr(pwzName, 260, n, nullptr))
        return WER_E_INVALIDARG;
    std::u16string val;
    bool found = false;
    pthread_mutex_lock(&rep->lock);
    auto it = rep->dyn_params.find(n);
    if (it != rep->dyn_params.end()) { val = it->second; found = true; }
    pthread_mutex_unlock(&rep->lock);
    if (!found) return hresult_from_win32(ERROR_FILE_NOT_FOUND);
    DWORD need = (DWORD)(val.size() + 1);
    if (!buf || *pcchBuf < need) { *pcchBuf = need; return hresult_from_win32(ERROR_INSUFFICIENT_BUFFER); }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return WER_E_INVALIDARG;
    memcpy(buf, val.data(), val.size() * sizeof(WCHAR));
    buf[val.size()] = 0;
    *pcchBuf = need;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpSetDynamicParameter(HANDLE hReport, const WCHAR *pwzName, const WCHAR *pwzValue, DWORD flags)
{
    (void)flags;
    auto rep = lookup_wer_report(hReport);
    std::u16string n, v;
    if (!rep || !read_guest_wstr(pwzName, 260, n, nullptr) || !read_guest_wstr(pwzValue, 1024, v, nullptr))
        return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    rep->dyn_params[std::move(n)] = std::move(v);
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetReportFlags(HANDLE hReport, DWORD *pFlags)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pFlags || !tt_mem_writable(pFlags, sizeof(DWORD))) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    *pFlags = rep->flags;
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpSetReportFlags(HANDLE hReport, DWORD flags)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    rep->flags = flags;
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetReportInformation(HANDLE hReport, WER_REPORT_INFORMATION_ *pInfo)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pInfo || !tt_mem_writable(pInfo, sizeof(WER_REPORT_INFORMATION_))) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    memcpy(pInfo, &rep->info, sizeof(WER_REPORT_INFORMATION_));
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpSetReportInformation(HANDLE hReport, WER_REPORT_INFORMATION_ *pInfo)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pInfo || !tt_mem_readable(pInfo, sizeof(WER_REPORT_INFORMATION_))) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    memcpy(&rep->info, pInfo, sizeof(WER_REPORT_INFORMATION_));
    rep->has_info = true;
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetReportTime(HANDLE hReport, uint64_t *pTime)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pTime || !tt_mem_writable(pTime, sizeof(uint64_t))) return WER_E_INVALIDARG;
    uint64_t t = 0;
    pthread_mutex_lock(&rep->lock);
    t = rep->report_time;
    pthread_mutex_unlock(&rep->lock);
    memcpy(pTime, &t, sizeof(t));
    return WER_S_OK;
}

static WINAPI LONG tt_WerpSetReportTime(HANDLE hReport, const uint64_t *pTime)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pTime || !tt_mem_readable(pTime, sizeof(uint64_t))) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    memcpy(&rep->report_time, pTime, sizeof(uint64_t));
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetReportType(HANDLE hReport, int *pType)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pType || !tt_mem_writable(pType, sizeof(int))) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    *pType = rep->report_type;
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetUploadTime(HANDLE hReport, uint64_t *pTime)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pTime || !tt_mem_writable(pTime, sizeof(uint64_t))) return WER_E_INVALIDARG;
    uint64_t t = 0;
    pthread_mutex_lock(&rep->lock);
    t = rep->upload_time;
    pthread_mutex_unlock(&rep->lock);
    memcpy(pTime, &t, sizeof(t));
    return WER_S_OK;
}

static WINAPI LONG tt_WerpSetReportUploadContextToken(HANDLE hReport, const WCHAR *pwzToken)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string tok;
    if (!rep || !read_guest_wstr(pwzToken, 1024, tok, nullptr)) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    rep->upload_token = std::move(tok);
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetBucketId(HANDLE hReport, DWORD *pBucketId)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pBucketId || !tt_mem_writable(pBucketId, sizeof(DWORD))) return WER_E_INVALIDARG;
    *pBucketId = 0;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetResponseId(HANDLE hReport, WCHAR *buf, DWORD *pcchBuf)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pcchBuf || !tt_mem_writable(pcchBuf, sizeof(DWORD))) return WER_E_INVALIDARG;
    if (buf && *pcchBuf) {
        if (!tt_mem_writable(buf, sizeof(WCHAR))) return WER_E_INVALIDARG;
        buf[0] = 0;
    }
    *pcchBuf = 0;
    return hresult_from_win32(ERROR_FILE_NOT_FOUND);
}

static WINAPI LONG tt_WerpGetResponseUrl(HANDLE hReport, HANDLE *phStr)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !phStr || !tt_mem_writable(phStr, sizeof(HANDLE))) return WER_E_INVALIDARG;
    *phStr = nullptr;
    return hresult_from_win32(ERROR_FILE_NOT_FOUND);
}

static WINAPI LONG tt_WerpGetReportConsent(HANDLE hReport, int consent, int *pResult)
{
    (void)consent;
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pResult || !tt_mem_writable(pResult, sizeof(int))) return WER_E_INVALIDARG;
    *pResult = WER_CONSENT_DENIED_;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetReportFinalConsent(HANDLE hReport, int *pConsent)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pConsent || !tt_mem_writable(pConsent, sizeof(int))) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    int c = rep->final_consent;
    pthread_mutex_unlock(&rep->lock);
    *pConsent = c;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpSetCallBack(HANDLE hReport, void *pCallback, void *pCtx)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    rep->callback = pCallback;
    rep->callback_ctx = pCtx;
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpReportCancel(HANDLE hReport)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    rep->cancelled = true;
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpCancelUpload(HANDLE hReport)           { return tt_WerpReportCancel(hReport); }
static WINAPI LONG tt_WerpCancelResponseDownload(HANDLE hReport) { return tt_WerpReportCancel(hReport); }

static WINAPI LONG tt_WerpDownloadResponse(HANDLE hReport, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7)
{
    (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7;
    auto rep = lookup_wer_report(hReport);
    if (!rep) return WER_E_INVALIDARG;
    return hresult_from_win32(ERROR_NOT_SUPPORTED);
}

static WINAPI LONG tt_WerpDownloadResponseTemplate(HANDLE hReport, void *a2, void *a3)
{
    (void)a2; (void)a3;
    auto rep = lookup_wer_report(hReport);
    if (!rep) return WER_E_INVALIDARG;
    return hresult_from_win32(ERROR_NOT_SUPPORTED);
}

static WINAPI LONG tt_WerpExtractReportFiles(HANDLE hReport, const WCHAR *destDir, DWORD flags)
{
    (void)flags;
    auto rep = lookup_wer_report(hReport);
    std::u16string d;
    if (!rep || !read_guest_wstr(destDir, 260, d, nullptr) || d.empty()) return WER_E_INVALIDARG;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpIsDisabled(DWORD *pDisabled, void *pReserved)
{
    (void)pReserved;
    if (!pDisabled || !tt_mem_writable(pDisabled, sizeof(DWORD))) return WER_E_INVALIDARG;
    *pDisabled = 1;
    return WER_S_OK;
}

static WINAPI BOOL tt_WerpIsTransportAvailable(void) { return FALSE; }

static WINAPI LONG tt_WerpRestartApplication(HANDLE hProcess, DWORD dwFlags, const WCHAR *pwzCmdLine, DWORD dwTimeout, void *pReserved)
{
    (void)dwFlags; (void)pwzCmdLine; (void)dwTimeout; (void)pReserved;
    if (!hProcess) return WER_E_INVALIDARG;
    return hresult_from_win32(ERROR_NOT_SUPPORTED);
}

static WINAPI LONG tt_WerpShowNXNotification(void *pInfo)
{
    (void)pInfo;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpShowSecondLevelConsent(HANDLE hReport, HWND hwnd, int *pConsent)
{
    (void)hwnd;
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pConsent || !tt_mem_writable(pConsent, sizeof(int))) return WER_E_INVALIDARG;
    *pConsent = WER_CONSENT_DENIED_;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpShowUpsellUI(HANDLE hReport, HWND hwnd)
{
    (void)hwnd;
    auto rep = lookup_wer_report(hReport);
    if (!rep) return WER_E_INVALIDARG;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpPromtUser(HANDLE hReport, HWND hwnd, DWORD flags, int *pResult)
{
    (void)hwnd; (void)flags;
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pResult || !tt_mem_writable(pResult, sizeof(int))) return WER_E_INVALIDARG;
    *pResult = WER_SUBMIT_CANCELLED_;
    return WER_S_OK;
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
    TT_X(WerRemoveExcludedApplication),
    TT_X(WerSysprepCleanup),
    TT_X(WerSysprepGeneralize),
    TT_X(WerSysprepSpecialize),
    TT_X(WerUnattendedSetup),
    TT_X(WerpAddAppCompatData),
    TT_X(WerpAddFile),
    TT_X(WerpAddMemoryBlock),
    TT_X(WerpAddRegisteredDataToReport),
    TT_X(WerpAddSecondaryParameter),
    TT_X(WerpAddTextToReport),
    TT_X(WerpArchiveReport),
    TT_X(WerpCancelResponseDownload),
    TT_X(WerpCancelUpload),
    TT_X(WerpCloseStore),
    TT_X(WerpCreateMachineStore),
    TT_X(WerpDeleteReport),
    TT_X(WerpDestroyWerString),
    TT_X(WerpDownloadResponse),
    TT_X(WerpDownloadResponseTemplate),
    TT_X(WerpEnumerateStoreNext),
    TT_X(WerpEnumerateStoreStart),
    TT_X(WerpExtractReportFiles),
    TT_X(WerpGetBucketId),
    TT_X(WerpGetDynamicParameter),
    TT_X(WerpGetEventType),
    TT_X(WerpGetFileByIndex),
    TT_X(WerpGetFilePathByIndex),
    TT_X(WerpGetNumFiles),
    TT_X(WerpGetNumSecParams),
    TT_X(WerpGetNumSigParams),
    TT_X(WerpGetReportConsent),
    TT_X(WerpGetReportFinalConsent),
    TT_X(WerpGetReportFlags),
    TT_X(WerpGetReportInformation),
    TT_X(WerpGetReportTime),
    TT_X(WerpGetReportType),
    TT_X(WerpGetResponseId),
    TT_X(WerpGetResponseUrl),
    TT_X(WerpGetSecParamByIndex),
    TT_X(WerpGetSigParamByIndex),
    TT_X(WerpGetStoreLocation),
    TT_X(WerpGetStoreType),
    TT_X(WerpGetTextFromReport),
    TT_X(WerpGetUIParamByIndex),
    TT_X(WerpGetUploadTime),
    TT_X(WerpGetWerStringData),
    TT_X(WerpIsDisabled),
    TT_X(WerpIsTransportAvailable),
    TT_X(WerpLoadReport),
    TT_X(WerpOpenMachineArchive),
    TT_X(WerpOpenMachineQueue),
    TT_X(WerpOpenUserArchive),
    TT_X(WerpOpenUserQueue),
    TT_X(WerpPromtUser),
    TT_X(WerpReportCancel),
    TT_X(WerpRestartApplication),
    TT_X(WerpSetCallBack),
    TT_X(WerpSetDynamicParameter),
    TT_X(WerpSetEventName),
    TT_X(WerpSetReportFlags),
    TT_X(WerpSetReportInformation),
    TT_X(WerpSetReportTime),
    TT_X(WerpSetReportUploadContextToken),
    TT_X(WerpShowNXNotification),
    TT_X(WerpShowSecondLevelConsent),
    TT_X(WerpShowUpsellUI),
    TT_X(WerpSubmitReportFromStore),
    TT_X(WerpSvcReportFromMachineQueue))
