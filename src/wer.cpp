/*
 * wer.dll: Windows Error Reporting (WER) API.
 * Report lifecycle (WerReportCreate, WerReportSetParameter, WerReportSetUIOption, WerReportAddFile,
 * WerReportAddDump, WerReportSubmit, WerReportCloseHandle) and excluded-application registry list
 * (WerAddExcludedApplication, WerRemoveExcludedApplication). Offline/local semantics: reports are
 * validated and recorded in memory without phoning home.
 */
#include "titania.h"
#include "util/dir_rm.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/locked_copy.h"
#include "util/try_alloc.h"
#include <algorithm>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <memory>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

constexpr LONG WER_S_OK                   = 0;
constexpr LONG WER_E_INVALIDARG           = (LONG)0x80070057u;
constexpr LONG WER_E_ACCESSDENIED         = (LONG)0x80070005u;
constexpr LONG WER_E_ENVVAR_NOT_FOUND     = (LONG)0x800700CBu; /* HRESULT_FROM_WIN32(ERROR_ENVVAR_NOT_FOUND) */
constexpr LONG WER_E_LENGTH_EXCEEDED_     = (LONG)0x80070503u; /* HRESULT_FROM_WIN32(ERROR_PARAMETER_QUOTA_EXCEEDED) */
constexpr LONG WER_E_OUTOFMEMORY_         = (LONG)0x8007000Eu;
constexpr LONG WER_E_NO_MORE_FILES_       = (LONG)0x80070012u; /* HRESULT_FROM_WIN32(ERROR_NO_MORE_FILES) */
constexpr LONG WER_E_PATH_NOT_FOUND_      = (LONG)0x80070003u;   /* no such report folder (Win11) */
constexpr LONG WER_E_INSUFFICIENT_BUFFER_ = (LONG)0x8007007Au; /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */

constexpr size_t WER_MAX_EVENT_NAME_LEN    = 64;
constexpr size_t WER_MAX_SIG_NAME_LEN      = 128;
constexpr size_t WER_MAX_PARAM_LEN         = 260;
constexpr DWORD  WER_MAX_PARAM_COUNT_      = 10;

constexpr int WER_REPORT_INVALID_          = 5;
constexpr int WER_UI_FIRST_                = 1;
constexpr int WER_UI_MAX_                  = 11;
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
    LONG refs = 1;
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
    LONG refs = 1;
    DWORD store_type = 0; /* 0=UserQueue, 1=UserArchive, 2=MachineQueue, 3=MachineArchive */
    DWORD enum_idx = 0;
    std::vector<std::string> keys;   /* WerStoreGetFirst/NextReportKey snapshot (wer_table_lock) */
    size_t key_pos = 0;
    bool keys_valid = false;
};

template <class T>
class WerRef {
    T *p_ = nullptr;
public:
    WerRef() = default;
    explicit WerRef(T *p) : p_(p) {}
    WerRef(const WerRef &o) : p_(o.p_) { if (p_) __atomic_add_fetch(&p_->refs, 1, __ATOMIC_RELAXED); }
    WerRef(WerRef &&o) noexcept : p_(o.p_) { o.p_ = nullptr; }
    ~WerRef() { reset(); }
    WerRef &operator=(const WerRef &o)
    {
        T *np = o.p_;
        if (np != p_) {
            if (np) __atomic_add_fetch(&np->refs, 1, __ATOMIC_RELAXED);
            reset(np);
        }
        return *this;
    }
    WerRef &operator=(WerRef &&o) noexcept
    {
        if (this != &o) {
            T *np = o.p_;
            o.p_ = nullptr;
            reset(np);
        }
        return *this;
    }
    void reset(T *raw = nullptr)
    {
        T *old = p_;
        p_ = raw;
        if (old && __atomic_sub_fetch(&old->refs, 1, __ATOMIC_ACQ_REL) == 0) delete old;
    }
    T *get() const { return p_; }
    T *operator->() const { return p_; }
    explicit operator bool() const { return p_ != nullptr; }
};

struct WerStringObj {
    std::u16string data;
};

pthread_mutex_t wer_table_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, WerRef<WerReport>> wer_table;
std::unordered_map<uintptr_t, WerRef<WerStoreObj>> wer_store_table;
std::unordered_map<uintptr_t, std::unique_ptr<WerStringObj>> wer_string_table;
uint64_t wer_next_id = 1;

HANDLE alloc_wer_string(const std::u16string &s)
{
    std::unique_ptr<WerStringObj> obj(new (std::nothrow) WerStringObj());
    if (!obj || !tt::try_str_reserve(obj->data, s.size())) return nullptr;
    obj->data = s;
    uintptr_t hval = 0;
    pthread_mutex_lock(&wer_table_lock);
    if (tt::try_hash_insert_probe(wer_string_table)) {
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
    }
    pthread_mutex_unlock(&wer_table_lock);
    return (HANDLE)hval;
}

WerRef<WerStoreObj> lookup_wer_store(HANDLE h)
{
    if (!h) return {};
    pthread_mutex_lock(&wer_table_lock);
    auto it = wer_store_table.find((uintptr_t)h);
    WerRef<WerStoreObj> st;
    if (it != wer_store_table.end()) st = it->second;
    pthread_mutex_unlock(&wer_table_lock);
    return st;
}

LONG open_wer_store(DWORD store_type, HANDLE *phStore)
{
    if (!phStore || !tt_mem_writable(phStore, sizeof(HANDLE))) return WER_E_INVALIDARG;
    WerRef<WerStoreObj> st(new (std::nothrow) WerStoreObj());
    if (!st) return WER_E_OUTOFMEMORY_;
    st->store_type = store_type;
    WerStoreObj *raw = st.get();
    pthread_mutex_lock(&wer_table_lock);
    if (!tt::try_hash_insert_probe(wer_store_table)) {
        pthread_mutex_unlock(&wer_table_lock);
        return WER_E_OUTOFMEMORY_;
    }
    uintptr_t hval = 0;
    for (;;) {
        uint64_t id = wer_next_id++;
        if (id == 0) id = wer_next_id++;
        uintptr_t cand = (uintptr_t)((id << 4) | 0x3u);
        if (cand != 0 && wer_store_table.find(cand) == wer_store_table.end()) {
            hval = cand;
            wer_store_table.emplace(hval, st);
            break;
        }
    }
    pthread_mutex_unlock(&wer_table_lock);
    HANDLE out_h = (HANDLE)hval;
    if (!tt_poke_copy(phStore, &out_h, sizeof(HANDLE))) {
        WerRef<WerStoreObj> drop;
        pthread_mutex_lock(&wer_table_lock);
        auto it = wer_store_table.find(hval);
        if (it != wer_store_table.end() && it->second.get() == raw) {
            drop = std::move(it->second);
            wer_store_table.erase(it);
        }
        pthread_mutex_unlock(&wer_table_lock);
        return WER_E_INVALIDARG;
    }
    return WER_S_OK;
}

WerRef<WerReport> lookup_wer_report(HANDLE h)
{
    if (!h) return {};
    pthread_mutex_lock(&wer_table_lock);
    auto it = wer_table.find((uintptr_t)h);
    WerRef<WerReport> rep;
    if (it != wer_table.end()) rep = it->second;
    pthread_mutex_unlock(&wer_table_lock);
    return rep;
}

bool read_guest_wstr(const WCHAR *s, size_t max_chars, std::u16string &out, bool *exceeded)
{
    if (exceeded) *exceeded = false;
    size_t limit = max_chars < SIZE_MAX ? max_chars + 1 : SIZE_MAX;
    tt_probe_str_status st = tt_peek_cstr_u16(s, out, limit, false);
    if (st == TT_PROBE_STR_OK) return true;
    if (st == TT_PROBE_STR_TOO_LONG && exceeded) *exceeded = true;
    return false;
}

LONG hresult_from_win32(LONG err)
{
    if (err == 0) return WER_S_OK;
    return (err < 0) ? err : (LONG)(0x80070000u | ((uint32_t)err & 0xFFFFu));
}

/* Windows path of a report store (internal type numbering above): each report is a folder holding Report.wer
 * under %LOCALAPPDATA% (user) or %ProgramData% (machine) \Microsoft\Windows\WER\Report{Queue,Archive} */
std::string store_win_dir(DWORD type)
{
    bool machine = type >= 2;
    char *env = tt_env_get(machine ? "ProgramData" : "LOCALAPPDATA");
    std::string w = env && env[0] ? env : (machine ? "C:\\ProgramData" : "");
    free(env);
    if (w.empty()) {   /* no LOCALAPPDATA: the profile's default */
        const char *user = tt_user_name();
        w = std::string("C:\\users\\") + (user ? user : "") + "\\AppData\\Local";
    }
    while (w.size() > 3 && (w.back() == '\\' || w.back() == '/')) w.pop_back();
    return w + ((type == 0 || type == 2) ? "\\Microsoft\\Windows\\WER\\ReportQueue" : "\\Microsoft\\Windows\\WER\\ReportArchive");
}

std::string store_unix_dir(DWORD type)
{
    char *u = tt_win_to_unix(store_win_dir(type).c_str());
    std::string r = u ? u : "";
    free(u);
    return r;
}

/* the on-disk name of dir's Report.wer (any case), empty when there is none */
std::string report_wer_path(const std::string &dir)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return {};
    std::string found;
    while (dirent *e = readdir(d)) {
        if (!strcasecmp(e->d_name, "Report.wer")) { found = dir + "/" + e->d_name; break; }
    }
    closedir(d);
    struct stat st;
    if (!found.empty() && (lstat(found.c_str(), &st) || !S_ISREG(st.st_mode))) found.clear();
    return found;
}

/* the store's reports (folders with a Report.wer; symlinks are not followed), sorted by name */
std::vector<std::string> store_report_keys(DWORD type)
{
    std::vector<std::string> keys;
    std::string dir = store_unix_dir(type);
    DIR *d = dir.empty() ? nullptr : opendir(dir.c_str());
    if (!d) return keys;
    while (dirent *e = readdir(d)) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        std::string p = dir + "/" + e->d_name;
        struct stat st;
        if (lstat(p.c_str(), &st) || !S_ISDIR(st.st_mode) || report_wer_path(p).empty()) continue;
        keys.push_back(e->d_name);
    }
    closedir(d);
    std::sort(keys.begin(), keys.end());
    return keys;
}

/* bytes and regular files under root (no symlinks followed; (dev,ino)-checked against bind-mount cycles) */
void tree_usage(const std::string &root, ULONGLONG &bytes, DWORD &files, std::vector<std::string> *names)
{
    struct stat rst;
    if (lstat(root.c_str(), &rst)) return;
    if (S_ISREG(rst.st_mode)) { bytes += (ULONGLONG)rst.st_size; files++; return; }
    if (!S_ISDIR(rst.st_mode)) return;
    std::set<std::pair<dev_t, ino_t>> visited;
    if (!tt::try_alloc_probe(sizeof(std::pair<dev_t, ino_t>) + 64u)) return;
    visited.insert({ rst.st_dev, rst.st_ino });
    DIR *rd = opendir(root.c_str());
    if (!rd) return;
    std::vector<std::string> stk;
    while (dirent *re = readdir(rd)) {
        if (!strcmp(re->d_name, ".") || !strcmp(re->d_name, "..")) continue;
        DWORD before = files;
        std::string child = root + "/" + re->d_name;
        struct stat cst;
        if (lstat(child.c_str(), &cst)) continue;
        if (S_ISREG(cst.st_mode)) {
            bytes += (ULONGLONG)cst.st_size;
            files++;
        } else if (S_ISDIR(cst.st_mode) && visited.find({ cst.st_dev, cst.st_ino }) == visited.end()) {
            if (tt::try_alloc_probe(sizeof(std::pair<dev_t, ino_t>) + 64u)) {
                visited.insert({ cst.st_dev, cst.st_ino });
                stk.clear();
                if (tt::try_vec_grow(stk, 1)) stk.push_back(std::move(child));
                while (!stk.empty()) {
                    std::string cur = std::move(stk.back());
                    stk.pop_back();
                    DIR *d = opendir(cur.c_str());
                    if (!d) continue;
                    while (dirent *e = readdir(d)) {
                        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
                        std::string next = cur + "/" + e->d_name;
                        struct stat st;
                        if (lstat(next.c_str(), &st)) continue;
                        if (S_ISREG(st.st_mode)) {
                            bytes += (ULONGLONG)st.st_size;
                            files++;
                        } else if (S_ISDIR(st.st_mode)) {
                            if (visited.find({ st.st_dev, st.st_ino }) != visited.end()) continue;
                            if (!tt::try_alloc_probe(sizeof(std::pair<dev_t, ino_t>) + 64u)) continue;
                            visited.insert({ st.st_dev, st.st_ino });
                            if (tt::try_vec_grow(stk, stk.size() + 1)) stk.push_back(std::move(next));
                        }
                    }
                    closedir(d);
                }
            }
        }
        if (names && files != before) {
            if (tt::try_vec_grow(*names, names->size() + 1)) names->push_back(re->d_name);
        }
    }
    closedir(rd);
}

/* removes p and what is under it; never follows a symlink out of the store */
void tree_remove(const std::string &p)
{
    tt_dir_remove_tree(p.c_str(), 8);
}

/* strings WerStore* hand out (report keys, V2/V3 file name lists): freed by WerFreeString, which ignores others */
std::unordered_set<const void *> wer_out_strings;

WCHAR *wer_out_alloc(size_t chars)
{
    size_t bytes = 0;
    if (!tt::checked_mul(chars, sizeof(WCHAR), &bytes)) return nullptr;
    WCHAR *w = (WCHAR *)tt_heap_alloc(bytes, true);
    if (!w) return nullptr;
    pthread_mutex_lock(&wer_table_lock);
    if (!tt::try_hash_insert_probe(wer_out_strings)) {
        pthread_mutex_unlock(&wer_table_lock);
        tt_heap_free(w);
        return nullptr;
    }
    wer_out_strings.insert(w);
    pthread_mutex_unlock(&wer_table_lock);
    return w;
}

WCHAR *wer_out_string(const std::string &utf8)
{
    tt::U16 w(utf8.c_str());
    if (!w.c_str()) return nullptr;
    size_t n = tt_wcslen(w.c_str());
    WCHAR *out = wer_out_alloc(n + 1);
    if (out) memcpy(out, w.c_str(), (n + 1) * sizeof(WCHAR));
    return out;
}

/* a report key from the program: one folder name of the store (no separators, no dot names) */
bool read_report_key(const WCHAR *key, std::string &out)
{
    std::u16string k;
    if (!tt_peek_guest_wstr(key, k) || k.empty()) return false;
    for (char16_t c : k) if (c == u'\\' || c == u'/' || c == u':') return false;
    if (k == u"." || k == u"..") return false;
    char *u = tt_w2u((const WCHAR *)k.c_str(), (int)k.size());
    if (!u) return false;
    out = u;
    free(u);
    return true;
}

/* Report.wer: "Key=Value" lines, UTF-16LE with a BOM (Windows writes it so) or UTF-8; keys lowercased */
bool parse_report_wer(const std::string &path, std::unordered_map<std::string, std::u16string> &kv)
{
    std::string raw;
    if (!tt_read_regular_file(path.c_str(), raw, 4u << 20, /*nofollow=*/true)) return false;
    std::u16string text;
    if (raw.size() >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE) {
        for (size_t i = 2; i + 1 < raw.size(); i += 2)
            text.push_back((char16_t)((unsigned char)raw[i] | ((unsigned char)raw[i + 1] << 8)));
    } else {
        size_t off = raw.size() >= 3 && !memcmp(raw.data(), "\xEF\xBB\xBF", 3) ? 3 : 0;
        tt::U16 w(raw.c_str() + off, (int)(raw.size() - off));
        if (w.c_str()) text.assign((const char16_t *)w.c_str(), tt_wcslen(w.c_str()));
    }
    size_t pos = 0;
    while (pos < text.size()) {
        size_t eol = text.find(u'\n', pos);
        if (eol == std::u16string::npos) eol = text.size();
        std::u16string line = text.substr(pos, eol - pos);
        pos = eol + 1;
        if (!line.empty() && line.back() == u'\r') line.pop_back();
        size_t eq = line.find(u'=');
        if (eq == std::u16string::npos || eq == 0) continue;
        std::string key;
        for (size_t i = 0; i < eq; i++) {
            char16_t c = line[i];
            key.push_back(c < 0x80 ? (char)((c >= 'A' && c <= 'Z') ? c + 32 : c) : '?');
        }
        kv[key] = line.substr(eq + 1);
    }
    return true;
}

bool excluded_basename(const WCHAR *exe_name, std::u16string &out)
{
    /* MSDN: maximum length is MAX_PATH (260 WCHARs including NUL) */
    std::u16string full;
    if (!read_guest_wstr(exe_name, 259, full, nullptr) || full.empty()) return false;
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
        HANDLE nullh = nullptr;
        if (!tt_mem_writable(phReportHandle, sizeof(HANDLE)) ||
            !tt_poke_copy(phReportHandle, &nullh, sizeof(HANDLE)))
            return bad();
    }
    if (!phReportHandle || !pwzEventType) return bad();
    if (repType < 0 || repType >= WER_REPORT_INVALID_) return bad();

    std::u16string ev;
    if (!read_guest_wstr(pwzEventType, WER_MAX_EVENT_NAME_LEN, ev, nullptr) || ev.empty())
        return bad();

    WER_REPORT_INFORMATION_ info_snap{};
    if (pReportInformation) {
        DWORD sz = 0;
        if (!tt_mem_readable(pReportInformation, sizeof(DWORD)) ||
            !tt_peek_copy(&sz, &pReportInformation->dwSize, sizeof(DWORD)))
            return bad();
        if (sz != sizeof(WER_REPORT_INFORMATION_) &&
            sz != sizeof(WER_REPORT_INFORMATION_V3_) &&
            sz != sizeof(WER_REPORT_INFORMATION_V4_) &&
            sz != sizeof(WER_REPORT_INFORMATION_V5_)) {
            return bad();
        }
        if (!tt_mem_readable(pReportInformation, sz) ||
            !tt_peek_copy(&info_snap, pReportInformation, sizeof(WER_REPORT_INFORMATION_)))
            return bad();
    }
    /* 64 characters pass the length check but not the copy into WCHAR[64] (Win11: STRSAFE_E_INSUFFICIENT_BUFFER) */
    if (ev.size() == WER_MAX_EVENT_NAME_LEN) return (LONG)0x8007007Au;

    WerRef<WerReport> rep(new (std::nothrow) WerReport());
    if (!rep) return WER_E_OUTOFMEMORY_;
    rep->event_type = std::move(ev);
    rep->report_type = repType;
    if (pReportInformation) {
        rep->info = info_snap;
        rep->has_info = true;
    }

    WerReport *raw = rep.get();
    pthread_mutex_lock(&wer_table_lock);
    if (!tt::try_hash_insert_probe(wer_table)) {
        pthread_mutex_unlock(&wer_table_lock);
        return WER_E_OUTOFMEMORY_;
    }
    uintptr_t hval = 0;
    for (;;) {
        uint64_t id = wer_next_id++;
        if (id == 0) id = wer_next_id++;
        uintptr_t cand = (uintptr_t)((id << 4) | 0x7u);
        if (cand != 0 && wer_table.find(cand) == wer_table.end()) {
            hval = cand;
            wer_table.emplace(hval, rep);
            break;
        }
    }
    pthread_mutex_unlock(&wer_table_lock);

    HANDLE out_h = (HANDLE)hval;
    if (!tt_poke_copy(phReportHandle, &out_h, sizeof(HANDLE))) {
        WerRef<WerReport> drop;
        pthread_mutex_lock(&wer_table_lock);
        auto it = wer_table.find(hval);
        if (it != wer_table.end() && it->second.get() == raw) {
            drop = std::move(it->second);
            wer_table.erase(it);
        }
        pthread_mutex_unlock(&wer_table_lock);
        return bad();
    }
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
        if (!tt_peek_guest_wstr(pwzValue, val)) return WER_E_INVALIDARG;
        size_t nul = val.find(u'\0');
        if (nul != std::u16string::npos) val.resize(nul);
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

    WerFileEntry entry;
    if (!tt_peek_guest_wstr(pwzPath, entry.path)) return WER_E_INVALIDARG;
    size_t nul = entry.path.find(u'\0');
    if (nul != std::u16string::npos) entry.path.resize(nul);
    if (entry.path.empty()) return (LONG)0x8007007Bu;   /* HRESULT_FROM_WIN32(ERROR_INVALID_NAME) (Win11) */
    entry.type = repFileType;
    entry.flags = dwFileFlags;

    pthread_mutex_lock(&rep->lock);
    if (!tt::try_vec_grow(rep->files, rep->files.size() + 1)) {
        pthread_mutex_unlock(&rep->lock);
        return WER_E_OUTOFMEMORY_;
    }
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
    if (!tt::try_vec_grow(rep->dumps, rep->dumps.size() + 1)) {
        pthread_mutex_unlock(&rep->lock);
        return WER_E_OUTOFMEMORY_;
    }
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
    size_t nfiles = tt_debug ? rep->files.size() : 0, ndumps = tt_debug ? rep->dumps.size() : 0;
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
    WerRef<WerReport> doomed;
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
    WerRef<WerStoreObj> doomed;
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
    tt::U16 loc(store_win_dir(st->store_type).c_str());   /* user stores live in the profile, not ProgramData */
    if (!loc.c_str()) return WER_E_OUTOFMEMORY_;
    std::u16string s((const char16_t *)loc.c_str());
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
    __atomic_store_n(&st->enum_idx, 0u, __ATOMIC_RELEASE);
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
    if (!st || !tt_peek_guest_wstr(pwszReportKey, key) || key.empty()) return WER_E_INVALIDARG;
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
    if (!st || !phReport || !tt_peek_guest_wstr(pwszReportKey, key) || key.empty()) return WER_E_INVALIDARG;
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
    if (!st || !tt_peek_guest_wstr(key, k) || k.empty()) return WER_E_INVALIDARG;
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
    if (key && !tt_peek_guest_wstr(key, k)) return WER_E_INVALIDARG;
    return WER_S_OK;
}

/* ---- Public report store (werapi.h WerStore*, Windows 10 1607+) ----
 * The report key is the report folder's name; metadata comes from its Report.wer. Nothing is uploaded: no WER
 * transport exists here (WerReportSubmit answers WerDisabled the same way). */

constexpr DWORD E_STORE_INVALID_ = 4;   /* REPORT_STORE_TYPES: USER_ARCHIVE, USER_QUEUE, MACHINE_ARCHIVE, MACHINE_QUEUE */

struct WER_GUID_ { DWORD Data1; WORD Data2, Data3; BYTE Data4[8]; };
struct WER_FILETIME_ { DWORD dwLowDateTime, dwHighDateTime; };
struct WER_REPORT_PARAMETER_ { WCHAR Name[129]; WCHAR Value[260]; };
struct WER_REPORT_SIGNATURE_ { WCHAR EventName[65]; WER_REPORT_PARAMETER_ Parameters[10]; };
struct WER_REPORT_METADATA_V3_ {
    WER_REPORT_SIGNATURE_ Signature;
    WER_GUID_ BucketId;
    WER_GUID_ ReportId;
    WER_FILETIME_ CreationTime;
    alignas(8) ULONGLONG SizeInBytes;
    /* V2 */
    WCHAR CabId[260];
    DWORD ReportStatus;
    WER_GUID_ ReportIntegratorId;
    DWORD NumberOfFiles;
    DWORD SizeOfFileNames;
    WCHAR *FileNames;
    /* V3 */
    WCHAR FriendlyEventName[128];
    WCHAR ApplicationName[128];
    WCHAR ApplicationPath[260];
    WCHAR Description[512];
    WCHAR BucketIdString[260];
    alignas(8) ULONGLONG LegacyBucketId;
};
constexpr size_t WER_META_V1_SIZE = offsetof(WER_REPORT_METADATA_V3_, CabId);
constexpr size_t WER_META_V2_SIZE = (offsetof(WER_REPORT_METADATA_V3_, FileNames) + sizeof(WCHAR *) + 7) & ~(size_t)7;
static_assert(WER_META_V1_SIZE == 7960, "WER_REPORT_METADATA_V1 ABI size");
static_assert(WER_META_V2_SIZE == (TT_64 ? 8520 : 8512), "WER_REPORT_METADATA_V2 ABI size");
static_assert(sizeof(WER_REPORT_METADATA_V3_) == (TT_64 ? 11104 : 11096), "WER_REPORT_METADATA_V3 ABI size");

static void put_field(WCHAR *dst, size_t cap, const std::u16string &v)
{
    size_t n = std::min(v.size(), cap - 1);
    memcpy(dst, v.data(), n * sizeof(WCHAR));
    dst[n] = 0;
}

/* "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}", "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", or 32 bare hex digits */
static bool parse_guid16(const std::u16string &v, WER_GUID_ *g)
{
    if (!g) return false;
    if (tt_guid_parse_w(v.data(), v.size(), g, TT_GUID_BRACES_OPT)) return true;
    if (v.size() != 32u) return false;
    uint32_t d1 = 0, d2 = 0, d3 = 0;
    if (!tt_guid_parse_hex(v.data(), 8, &d1) ||
        !tt_guid_parse_hex(v.data() + 8, 4, &d2) ||
        !tt_guid_parse_hex(v.data() + 12, 4, &d3))
        return false;
    WER_GUID_ tmp{};
    tmp.Data1 = d1; tmp.Data2 = (WORD)d2; tmp.Data3 = (WORD)d3;
    for (int i = 0; i < 8; i++) {
        uint32_t b = 0;
        if (!tt_guid_parse_hex(v.data() + 16 + 2 * i, 2, &b)) return false;
        tmp.Data4[i] = (BYTE)b;
    }
    *g = tmp;
    return true;
}

static ULONGLONG parse_u64(const std::u16string &v)
{
    ULONGLONG r = 0;
    for (char16_t c : v) {
        if (c < u'0' || c > u'9') break;
        r = r * 10 + (ULONGLONG)(c - u'0');
    }
    return r;
}

/* the report folder of key in the store (unix path), empty when the store has no such report */
static std::string store_report_dir(const WerRef<WerStoreObj> &st, const std::string &key)
{
    std::string dir = store_unix_dir(st->store_type);
    if (dir.empty()) return {};
    std::string p = dir + "/" + key;
    struct stat sb;
    if (lstat(p.c_str(), &sb) || !S_ISDIR(sb.st_mode) || report_wer_path(p).empty()) return {};
    return p;
}

static WINAPI LONG tt_WerStoreOpen(DWORD repStoreType, HANDLE *phReportStore)
{
    static const DWORD internal_type[E_STORE_INVALID_] = { 1, 0, 3, 2 };
    if (!phReportStore || !tt_mem_writable(phReportStore, sizeof(HANDLE))) return WER_E_INVALIDARG;
    *phReportStore = nullptr;
    /* Win11 opens only the machine stores here: the user stores are E_INVALIDARG (WerpOpenUser* still open them) */
    if (repStoreType >= E_STORE_INVALID_ || repStoreType < 2 /* E_STORE_MACHINE_ARCHIVE */) return WER_E_INVALIDARG;
    return open_wer_store(internal_type[repStoreType], phReportStore);
}

static WINAPI void tt_WerStoreClose(HANDLE hReportStore) { tt_WerpCloseStore(hReportStore); }

static LONG store_next_key(HANDLE hReportStore, const WCHAR **ppszReportKey, bool restart)
{
    auto st = lookup_wer_store(hReportStore);
    if (!st || !ppszReportKey || !tt_mem_writable(ppszReportKey, sizeof(WCHAR *))) return WER_E_INVALIDARG;
    *ppszReportKey = nullptr;
    if (restart) {
        std::vector<std::string> keys = store_report_keys(st->store_type);   /* the directory scan runs unlocked */
        pthread_mutex_lock(&wer_table_lock);
        st->keys = std::move(keys);
        st->key_pos = 0;
        st->keys_valid = true;
        pthread_mutex_unlock(&wer_table_lock);
    }
    std::string key;
    pthread_mutex_lock(&wer_table_lock);
    bool started = st->keys_valid, have = started && st->key_pos < st->keys.size();
    if (have) key = st->keys[st->key_pos++];
    pthread_mutex_unlock(&wer_table_lock);
    if (!started) return store_next_key(hReportStore, ppszReportKey, true);   /* Next before First: from the start */
    if (!have) return restart ? WER_S_OK : WER_E_NO_MORE_FILES_;   /* an empty store: First is S_OK with no key (Win11) */
    WCHAR *out = wer_out_string(key);
    if (!out) return WER_E_OUTOFMEMORY_;
    *ppszReportKey = out;
    return WER_S_OK;
}

static WINAPI LONG tt_WerStoreGetFirstReportKey(HANDLE hReportStore, const WCHAR **ppszReportKey)
{
    return store_next_key(hReportStore, ppszReportKey, true);
}

static WINAPI LONG tt_WerStoreGetNextReportKey(HANDLE hReportStore, const WCHAR **ppszReportKey)
{
    return store_next_key(hReportStore, ppszReportKey, false);
}

static WINAPI void tt_WerFreeString(const WCHAR *pwszStr)
{
    if (!pwszStr) return;
    pthread_mutex_lock(&wer_table_lock);
    bool ours = wer_out_strings.erase(pwszStr) != 0;
    pthread_mutex_unlock(&wer_table_lock);
    if (ours) tt_heap_free((void *)pwszStr);
}

static LONG store_query_metadata(HANDLE hReportStore, const WCHAR *pszReportKey, void *out, size_t out_size)
{
    auto st = lookup_wer_store(hReportStore);
    std::string key;
    if (!st || !out || !tt_mem_writable(out, out_size) || !read_report_key(pszReportKey, key)) return WER_E_INVALIDARG;
    std::string dir = store_report_dir(st, key);
    std::unordered_map<std::string, std::u16string> kv;
    if (dir.empty() || !parse_report_wer(report_wer_path(dir), kv)) return WER_E_PATH_NOT_FOUND_;
    const std::u16string none;
    auto get = [&](const char *k) -> const std::u16string & { auto it = kv.find(k); return it == kv.end() ? none : it->second; };

    std::unique_ptr<WER_REPORT_METADATA_V3_> m(new (std::nothrow) WER_REPORT_METADATA_V3_());
    if (!m) return WER_E_OUTOFMEMORY_;
    put_field(m->Signature.EventName, 65, get("eventtype"));
    for (int i = 0; i < 10; i++) {
        std::string n = "sig[" + std::to_string(i) + "]";
        put_field(m->Signature.Parameters[i].Name, 129, get((n + ".name").c_str()));
        put_field(m->Signature.Parameters[i].Value, 260, get((n + ".value").c_str()));
    }
    parse_guid16(get("response.bucketid"), &m->BucketId);
    parse_guid16(get("reportidentifier"), &m->ReportId);
    ULONGLONG ft = parse_u64(get("eventtime"));
    m->CreationTime.dwLowDateTime = (DWORD)ft;
    m->CreationTime.dwHighDateTime = (DWORD)(ft >> 32);
    std::vector<std::string> names;
    DWORD files = 0;
    tree_usage(dir, m->SizeInBytes, files, &names);
    m->ReportStatus = (DWORD)parse_u64(get("reportstatus"));
    parse_guid16(get("integratorreportidentifier"), &m->ReportIntegratorId);
    put_field(m->FriendlyEventName, 128, get("friendlyeventname"));
    put_field(m->ApplicationName, 128, get("appname"));
    put_field(m->ApplicationPath, 260, get("apppath"));
    put_field(m->Description, 512, get("reportdescription"));
    put_field(m->BucketIdString, 260, get("response.bucketid"));
    m->LegacyBucketId = parse_u64(get("response.legacybucketid"));
    if (out_size > WER_META_V1_SIZE) {
        /* Caller-allocated double-NUL-terminated list; SizeOfFileNames is a count of WCHARs (two-call pattern). */
        DWORD caller_cap = 0;
        WCHAR *caller_buf = nullptr;
        memcpy(&caller_cap, (const char *)out + offsetof(WER_REPORT_METADATA_V3_, SizeOfFileNames), sizeof caller_cap);
        memcpy(&caller_buf, (const char *)out + offsetof(WER_REPORT_METADATA_V3_, FileNames), sizeof caller_buf);
        std::u16string list;
        for (const std::string &n : names) {
            tt::U16 w(n.c_str());
            if (w.c_str()) { list.append((const char16_t *)w.c_str(), tt_wcslen(w.c_str())); list.push_back(0); }
        }
        list.push_back(0);
        m->NumberOfFiles = (DWORD)names.size();
        m->SizeOfFileNames = (DWORD)list.size();
        m->FileNames = caller_buf;
        if (!caller_buf || caller_cap < list.size()) {
            memcpy(out, m.get(), out_size);
            return WER_E_INSUFFICIENT_BUFFER_;
        }
        size_t bytes = 0;
        if (__builtin_mul_overflow(list.size(), sizeof(WCHAR), &bytes) || !tt_mem_writable(caller_buf, bytes))
            return WER_E_INVALIDARG;
        memcpy(caller_buf, list.data(), bytes);
    }
    memcpy(out, m.get(), out_size);
    return WER_S_OK;
}

static WINAPI LONG tt_WerStoreQueryReportMetadataV1(HANDLE hReportStore, const WCHAR *pszReportKey, void *pReportMetadata)
{
    return store_query_metadata(hReportStore, pszReportKey, pReportMetadata, WER_META_V1_SIZE);
}

static WINAPI LONG tt_WerStoreQueryReportMetadataV2(HANDLE hReportStore, const WCHAR *pszReportKey, void *pReportMetadata)
{
    return store_query_metadata(hReportStore, pszReportKey, pReportMetadata, WER_META_V2_SIZE);
}

static WINAPI LONG tt_WerStoreQueryReportMetadataV3(HANDLE hReportStore, const WCHAR *pszReportKey, void *pReportMetadata)
{
    return store_query_metadata(hReportStore, pszReportKey, pReportMetadata, sizeof(WER_REPORT_METADATA_V3_));
}

static WINAPI LONG tt_WerStoreGetReportCount(HANDLE hReportStore, DWORD *pdwReportCount)
{
    auto st = lookup_wer_store(hReportStore);
    if (!st || !pdwReportCount || !tt_mem_writable(pdwReportCount, sizeof(DWORD))) return WER_E_INVALIDARG;
    *pdwReportCount = (DWORD)store_report_keys(st->store_type).size();
    return WER_S_OK;
}

static WINAPI LONG tt_WerStoreGetSizeOnDisk(HANDLE hReportStore, ULONGLONG *pqwSizeInBytes)
{
    auto st = lookup_wer_store(hReportStore);
    if (!st || !pqwSizeInBytes || !tt_mem_writable(pqwSizeInBytes, sizeof(ULONGLONG))) return WER_E_INVALIDARG;
    std::string dir = store_unix_dir(st->store_type);
    ULONGLONG bytes = 0;
    DWORD files = 0;
    for (const std::string &k : store_report_keys(st->store_type)) tree_usage(dir + "/" + k, bytes, files, nullptr);
    memcpy(pqwSizeInBytes, &bytes, sizeof bytes);   /* ULONGLONG at 4 mod 8 in i386 callers */
    return WER_S_OK;
}

/* removes the reports of the calling user's stores (the machine stores belong to the WER service) */
static WINAPI LONG tt_WerStorePurge(void)
{
    for (DWORD type : { 0u, 1u }) {
        std::string dir = store_unix_dir(type);
        if (dir.empty()) continue;
        for (const std::string &k : store_report_keys(type)) tree_remove(dir + "/" + k);
    }
    return WER_S_OK;
}

static WINAPI LONG tt_WerStoreUploadReport(HANDLE hReportStore, const WCHAR *pszReportKey, DWORD dwFlags, int *pSubmitResult)
{
    (void)dwFlags;
    auto st = lookup_wer_store(hReportStore);
    std::string key;
    if (!st || !read_report_key(pszReportKey, key)) return WER_E_INVALIDARG;
    if (pSubmitResult && !tt_mem_writable(pSubmitResult, sizeof(int))) return WER_E_INVALIDARG;
    if (store_report_dir(st, key).empty()) return WER_E_PATH_NOT_FOUND_;
    if (pSubmitResult) *pSubmitResult = WER_SUBMIT_DISABLED_;
    return WER_S_OK;
}

/* ---- Internal Report Mutation & Query APIs ---- */

static WINAPI LONG tt_WerpAddAppCompatData(HANDLE hReport, const WCHAR *pwzType, const WCHAR *pwzData)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string t, d;
    if (!rep || !tt_peek_guest_wstr(pwzType, t) || !tt_peek_guest_wstr(pwzData, d))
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
    if (!rep || !tt_peek_guest_wstr(pwzName, n) || !tt_peek_guest_wstr(pwzValue, v))
        return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    if (!tt::try_vec_grow(rep->sec_params, rep->sec_params.size() + 1)) {
        pthread_mutex_unlock(&rep->lock);
        return WER_E_OUTOFMEMORY_;
    }
    rep->sec_params.emplace_back(std::move(n), std::move(v));
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpAddTextToReport(HANDLE hReport, const WCHAR *pwzKey, const WCHAR *pwzValue)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string k, v;
    if (!rep || !tt_peek_guest_wstr(pwzKey, k) || !tt_peek_guest_wstr(pwzValue, v))
        return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    auto it = rep->texts.find(k);
    if (it != rep->texts.end()) {
        it->second = std::move(v);
    } else {
        if (!tt::try_hash_insert_probe(rep->texts)) {
            pthread_mutex_unlock(&rep->lock);
            return WER_E_OUTOFMEMORY_;
        }
        rep->texts.emplace(std::move(k), std::move(v));
    }
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetTextFromReport(HANDLE hReport, const WCHAR *pwzKey, HANDLE *phStr)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string k;
    if (!rep || !phStr || !tt_mem_writable(phStr, sizeof(HANDLE)) || !tt_peek_guest_wstr(pwzKey, k))
        return WER_E_INVALIDARG;
    *phStr = nullptr;
    std::u16string val;
    bool found = false;
    pthread_mutex_lock(&rep->lock);
    auto it = rep->texts.find(k);
    if (it != rep->texts.end()) { val = it->second; found = true; }
    pthread_mutex_unlock(&rep->lock);
    if (!found) return hresult_from_win32(ERROR_FILE_NOT_FOUND);
    HANDLE h = alloc_wer_string(val);
    if (!h) return WER_E_OUTOFMEMORY_;
    *phStr = h;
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
    HANDLE h = alloc_wer_string(ev);
    if (!h) return WER_E_OUTOFMEMORY_;
    *phStr = h;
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
    DWORD cnt = (DWORD)rep->files.size();
    pthread_mutex_unlock(&rep->lock);
    memcpy(pCount, &cnt, sizeof(cnt));
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetNumSecParams(HANDLE hReport, DWORD *pCount)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pCount || !tt_mem_writable(pCount, sizeof(DWORD))) return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    DWORD cnt = (DWORD)rep->sec_params.size();
    pthread_mutex_unlock(&rep->lock);
    memcpy(pCount, &cnt, sizeof(cnt));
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
    HANDLE h = alloc_wer_string(e.path);
    if (!h) return WER_E_OUTOFMEMORY_;
    *phPath = h;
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
    HANDLE hn = alloc_wer_string(kv.first);
    if (!hn) return WER_E_OUTOFMEMORY_;
    HANDLE hv = alloc_wer_string(kv.second);
    if (!hv) { tt_WerpDestroyWerString(hn); return WER_E_OUTOFMEMORY_; }
    *phName = hn;
    *phVal = hv;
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
    HANDLE hn = alloc_wer_string(p.name);
    if (!hn) return WER_E_OUTOFMEMORY_;
    HANDLE hv = alloc_wer_string(p.value);
    if (!hv) { tt_WerpDestroyWerString(hn); return WER_E_OUTOFMEMORY_; }
    *phName = hn;
    *phVal = hv;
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
    HANDLE h = alloc_wer_string(v);
    if (!h) return WER_E_OUTOFMEMORY_;
    *phVal = h;
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetDynamicParameter(HANDLE hReport, const WCHAR *pwzName, WCHAR *buf, DWORD *pcchBuf)
{
    auto rep = lookup_wer_report(hReport);
    std::u16string n;
    if (!rep || !pcchBuf || !tt_mem_writable(pcchBuf, sizeof(DWORD)) || !tt_peek_guest_wstr(pwzName, n))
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
    if (!rep || !tt_peek_guest_wstr(pwzName, n) || !tt_peek_guest_wstr(pwzValue, v))
        return WER_E_INVALIDARG;
    pthread_mutex_lock(&rep->lock);
    auto it = rep->dyn_params.find(n);
    if (it != rep->dyn_params.end()) {
        it->second = std::move(v);
    } else {
        if (!tt::try_hash_insert_probe(rep->dyn_params)) {
            pthread_mutex_unlock(&rep->lock);
            return WER_E_OUTOFMEMORY_;
        }
        rep->dyn_params.emplace(std::move(n), std::move(v));
    }
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetReportFlags(HANDLE hReport, DWORD *pFlags)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pFlags || !tt_mem_writable(pFlags, sizeof(DWORD))) return WER_E_INVALIDARG;
    DWORD flags = tt::locked_copy(rep->lock, rep->flags);
    memcpy(pFlags, &flags, sizeof(flags));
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
    WER_REPORT_INFORMATION_ info = tt::locked_copy(rep->lock, rep->info);
    memcpy(pInfo, &info, sizeof(info));
    return WER_S_OK;
}

static WINAPI LONG tt_WerpSetReportInformation(HANDLE hReport, WER_REPORT_INFORMATION_ *pInfo)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pInfo || !tt_mem_readable(pInfo, sizeof(WER_REPORT_INFORMATION_))) return WER_E_INVALIDARG;
    WER_REPORT_INFORMATION_ info{};
    memcpy(&info, pInfo, sizeof(info));
    pthread_mutex_lock(&rep->lock);
    rep->info = info;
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
    uint64_t t = 0;
    memcpy(&t, pTime, sizeof(t));
    pthread_mutex_lock(&rep->lock);
    rep->report_time = t;
    pthread_mutex_unlock(&rep->lock);
    return WER_S_OK;
}

static WINAPI LONG tt_WerpGetReportType(HANDLE hReport, int *pType)
{
    auto rep = lookup_wer_report(hReport);
    if (!rep || !pType || !tt_mem_writable(pType, sizeof(int))) return WER_E_INVALIDARG;
    int type = tt::locked_copy(rep->lock, rep->report_type);
    memcpy(pType, &type, sizeof(type));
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
    if (!rep || !tt_peek_guest_wstr(pwzToken, tok)) return WER_E_INVALIDARG;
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
    if (!rep || !tt_peek_guest_wstr(destDir, d) || d.empty()) return WER_E_INVALIDARG;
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
    std::u16string app;
    if (!tt_peek_guest_wstr((const WCHAR *)pInfo, app) || app.empty())
        return WER_E_INVALIDARG;
    TT_TRACE("wer: WerpShowNXNotification app len=%zu (headless)\n", app.size());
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
    TT_X(WerpSvcReportFromMachineQueue),
    TT_X(WerStoreOpen), TT_X(WerStoreClose), TT_X(WerStoreGetFirstReportKey), TT_X(WerStoreGetNextReportKey),
    TT_X(WerStoreQueryReportMetadataV1), TT_X(WerStoreQueryReportMetadataV2), TT_X(WerStoreQueryReportMetadataV3),
    TT_X(WerFreeString), TT_X(WerStoreGetReportCount), TT_X(WerStoreGetSizeOnDisk), TT_X(WerStorePurge),
    TT_X(WerStoreUploadReport))
