/*
 * advpack.dll: Advanced INF installer engine (all 81 Windows exports) + real
 *   PendingFileRenameOperations / reboot-token tracking (NeedRebootInit / NeedReboot).
 *   - INF engine: OpenINFEngine, CloseINFEngine, TranslateInfString, TranslateInfStringEx
 *   - File operations: AdvInstallFile, DelNode, DelNodeRunDLL32, ExtractFiles,
 *     AddDelBackupEntry, FileSaveMarkNotExist, FileSaveRestore, FileSaveRestoreOnINF,
 *     GetVersionFromFile, GetVersionFromFileEx
 *   - Install & execution: DoInfInstall, ExecuteCab, LaunchINFSection, LaunchINFSectionEx,
 *     RunSetupCommand, RegisterOCX, RebootCheckOnInstall, SetPerUserSecValues,
 *     UserInstStubWrapper, UserUnInstStubWrapper
 *   - Registry: RegInstall, RegSaveRestore, RegSaveRestoreOnINF, RegRestoreAll
 *   - Security / reboot: IsNTAdmin, NeedRebootInit, NeedReboot
 *
 * sfc.dll & sfc_os.dll: Windows Resource Protection / System Restore APIs:
 *   - SfcIsFileProtected, SfcIsKeyProtected (real WRP protected-key table check),
 *     SfcGetNextProtectedFile, SfcConnectToServer, SfpVerifyFile,
 *     SRSetRestorePoint / SRSetRestorePointA / SRSetRestorePointW
 */
#include "titania.h"
#include "msi.h"
#include "com_server.h"
#include "util/box_vec.h"
#include "util/code_ptr.h"
#include "util/copy_over.h"
#include "util/fnv1a.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/reg_list.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <atomic>
#include <cstring>
#include <memory>
#include <mutex>
#include <set>
#include <sys/stat.h>
#include <string>
#include <unistd.h>
#include <unordered_map>
#include <vector>

extern void tt_ci_cache_invalidate_dir(const char *unix_path);   /* process_env.cpp */
bool tt_in_drive_c_w(const WCHAR *win, bool allow_leaf_symlink);   /* setupapi_inf.cpp */

bool tt_builtin_stub_file(const char *unix_path);   /* src/builtin_programs.cpp */

bool tt_host_protected(const WCHAR *dir);   /* shell_fileop.cpp: a folder no recursive delete empties ($HOME, the host's /, ...) */

using msi::api;
using msi::ansi_to_u16;
using msi::u16_to_ansi;
using msi::wz;
using msi::wc;
using msi::u8;

typedef HANDLE HKEY;

namespace {

/* ------------------------------------------------------------------ constants & structs */

constexpr unsigned MAX_PATH_ = 260;

constexpr LONG HR_S_OK = 0;
constexpr LONG HR_S_FALSE = 1;
constexpr LONG HR_S_ASYNCHRONOUS = 0x000401E8;
constexpr LONG HR_E_FAIL = (LONG)0x80004005;
constexpr LONG HR_E_INVALIDARG = (LONG)0x80070057;
constexpr LONG HR_E_OUTOFMEMORY = (LONG)0x8007000E;
constexpr LONG HR_E_NOT_SUFFICIENT_BUFFER = (LONG)0x8007007A;
constexpr LONG HR_SPAPI_E_LINE_NOT_FOUND = (LONG)0x800F0102;

constexpr DWORD ERR_SUCCESS = 0;
constexpr DWORD ERR_FILE_NOT_FOUND = 2;
constexpr DWORD ERR_PATH_NOT_FOUND = 3;
constexpr DWORD ERR_INVALID_HANDLE = 6;
constexpr DWORD ERR_INVALID_DATA = 13;
constexpr DWORD ERR_NO_MORE_FILES = 18;
constexpr DWORD ERR_INVALID_PARAMETER = 87;
constexpr DWORD ERR_INSUFFICIENT_BUFFER = 122;
constexpr DWORD ERR_MORE_DATA = 234;
constexpr DWORD ERR_NO_MORE_ITEMS = 259;

constexpr LONG hr_from_w32(DWORD e) { return e == 0 ? 0 : (LONG)(0x80070000U | (e & 0xFFFFU)); }
constexpr LONG adv_hr(DWORD e)
{
    if (!e) return 0;
    if (e & 0xE0000000U) return (LONG)((e & 0xFFFFU) | 0x800F0000U);
    return hr_from_w32(e);
}

/* advpub.h flags */
constexpr DWORD RSC_FLAG_INF = 1;
constexpr DWORD RSC_FLAG_QUIET = 4;
constexpr DWORD RSC_FLAG_NGCONV = 8;

constexpr DWORD LIS_QUIET = 1;
constexpr DWORD LIS_NOGRPCONV = 2;

constexpr DWORD AIF_NOVERSIONCHECK = 0x00000004;
constexpr DWORD AIF_FORCE_FILE_IN_USE = 0x00000008;
constexpr DWORD AIF_NOOVERWRITE = 0x00000010;
constexpr DWORD AIF_REPLACEONLY = 0x00000400;
constexpr DWORD AIF_QUIET = 0x20000000;

constexpr DWORD ADN_DEL_IF_EMPTY = 0x00000001;
constexpr DWORD ADN_DONT_DEL_SUBDIRS = 0x00000002;
constexpr DWORD ADN_DONT_DEL_DIR = 0x00000004;
constexpr DWORD ADN_DEL_UNC_PATHS = 0x00000008;

constexpr DWORD AADBE_ADD_ENTRY = 0x01;
constexpr DWORD AADBE_DEL_ENTRY = 0x02;

constexpr DWORD IE4_RESTORE = 0x00000001;
constexpr DWORD IE4_BACKNEW = 0x00000002;
constexpr DWORD IE4_NODELETENEW = 0x00000004;
constexpr DWORD IE4_REGSECTION = 0x00000080;
constexpr DWORD IE4_REMOVREGBKDATA = 0x00001000;

constexpr DWORD SPINST_INIFILES = 2;
constexpr DWORD SPINST_REGISTRY = 4;
constexpr DWORD SPINST_FILES = 0x10;
constexpr DWORD SPINST_REGSVR = 0x40;
constexpr DWORD SP_COPY_REPLACEONLY = 2;
constexpr DWORD SP_COPY_NEWER_OR_SAME = 4;
constexpr DWORD SP_COPY_NOOVERWRITE = 8;

constexpr UINT SPFILENOTIFY_DELETEERROR = 7;
constexpr UINT SPFILENOTIFY_RENAMEERROR = 10;
constexpr UINT SPFILENOTIFY_COPYERROR = 13;
constexpr UINT SPFILENOTIFY_FILEINCABINET = 17;
constexpr UINT SPFILENOTIFY_FILEEXTRACTED = 19;
constexpr UINT FILEOP_ABORT = 0;
constexpr UINT FILEOP_DOIT = 1;
constexpr UINT FILEOP_SKIP = 2;

constexpr DWORD INF_STYLE_OLDNT = 1;
constexpr DWORD INF_STYLE_WIN4 = 2;

constexpr INT ADV_SUCCESS = 0;
constexpr INT ADV_FAILURE = 1;

const HKEY HKCR_ = (HKEY)(uintptr_t)(intptr_t)(int32_t)0x80000000;
const HKEY HKCU_ = (HKEY)(uintptr_t)(intptr_t)(int32_t)0x80000001;
const HKEY HKLM_ = (HKEY)(uintptr_t)(intptr_t)(int32_t)0x80000002;
const HKEY HKU_  = (HKEY)(uintptr_t)(intptr_t)(int32_t)0x80000003;
const HKEY HKCC_ = (HKEY)(uintptr_t)(intptr_t)(int32_t)0x80000005;

struct INFCONTEXT_ { void *Inf, *CurrentInf; UINT Section, Line; };
struct FILEPATHS_W_ { const WCHAR *Target, *Source; UINT Win32Error; DWORD Flags; };
#if !TT_64
#pragma pack(push, 1)
#endif
struct FILE_IN_CABINET_INFO_W_ {
    const WCHAR *NameInCabinet;
    DWORD FileSize, Win32Error;
    WORD DosDate, DosTime, DosAttribs;
    WCHAR FullTargetName[MAX_PATH_];
};
#if !TT_64
#pragma pack(pop)
#endif
static_assert(sizeof(FILE_IN_CABINET_INFO_W_) == (TT_64 ? 544 : 538), "FILE_IN_CABINET_INFO_W size");
static_assert(offsetof(FILE_IN_CABINET_INFO_W_, FileSize) == (TT_64 ? 8 : 4), "FILE_IN_CABINET_INFO_W FileSize offset");
static_assert(offsetof(FILE_IN_CABINET_INFO_W_, DosDate) == (TT_64 ? 16 : 12), "FILE_IN_CABINET_INFO_W DosDate offset");
static_assert(offsetof(FILE_IN_CABINET_INFO_W_, FullTargetName) == (TT_64 ? 22 : 18), "FILE_IN_CABINET_INFO_W FullTargetName offset");
typedef UINT (WINAPI *sp_file_cb_t)(void *, UINT, UINT_PTR, UINT_PTR);

struct STRENTRYA_ { char *pszName; char *pszValue; };
struct STRENTRYW_ { WCHAR *pszName; WCHAR *pszValue; };
struct STRTABLEA_ { DWORD cEntries; STRENTRYA_ *pse; };
struct STRTABLEW_ { DWORD cEntries; STRENTRYW_ *pse; };

struct CABINFOA_ {
    char *pszCab;
    char *pszInf;
    char *pszSection;
    char szSrcPath[MAX_PATH_];
    DWORD dwFlags;
};
struct CABINFOW_ {
    WCHAR *pszCab;
    WCHAR *pszInf;
    WCHAR *pszSection;
    WCHAR szSrcPath[MAX_PATH_];
    DWORD dwFlags;
};

struct PERUSERSECTIONA_ {
    char szGUID[59];
    char szDispName[128];
    char szLocale[10];
    char szStub[MAX_PATH_ * 4];
    char szVersion[32];
    char szCompID[128];
    DWORD dwIsInstalled;
    BOOL bRollback;
};
struct PERUSERSECTIONW_ {
    WCHAR szGUID[59];
    WCHAR szDispName[128];
    WCHAR szLocale[10];
    WCHAR szStub[MAX_PATH_ * 4];
    WCHAR szVersion[32];
    WCHAR szCompID[128];
    DWORD dwIsInstalled;
    BOOL bRollback;
};

struct SETUPCOMMAND_PARAMSA_ {
    HANDLE hwnd;
    const char *title;
    const char *inf_name;
    const char *dir;
    const char *section_name;
};

struct WIN32_FIND_DATAW_ {
    DWORD dwFileAttributes;
    DWORD ft0, ft1, ft2, ft3, ft4, ft5;
    DWORD nFileSizeHigh, nFileSizeLow, dwReserved0, dwReserved1;
    WCHAR cFileName[MAX_PATH_];
    WCHAR cAlternateFileName[14];
};
struct STARTUPINFOW_ {
    DWORD cb;
    WCHAR *lpReserved, *lpDesktop, *lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    WORD wShowWindow, cbReserved2;
    BYTE *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
};
struct PROCESS_INFORMATION_ {
    HANDLE hProcess, hThread;
    DWORD dwProcessId, dwThreadId;
};

struct PROTECTED_FILE_DATA_ {
    WCHAR FileName[MAX_PATH_];
    DWORD FileNumber;
};

#pragma pack(push, 1)
struct RESTOREPOINTINFOA_ {
    DWORD dwEventType;
    DWORD dwRestorePtType;
    int64_t llSequenceNumber;
    char szDescription[64];
};
struct RESTOREPOINTINFOW_ {
    DWORD dwEventType;
    DWORD dwRestorePtType;
    int64_t llSequenceNumber;
    WCHAR szDescription[256];
};
struct STATEMGRSTATUS_ {
    DWORD nStatus;
    int64_t llSequenceNumber;
};
#pragma pack(pop)

#ifdef __x86_64__
static_assert(sizeof(CABINFOA_) == 288, "CABINFOA x64 size");
static_assert(sizeof(CABINFOW_) == 552, "CABINFOW x64 size");
static_assert(sizeof(STRTABLEA_) == 16, "STRTABLEA x64 size");
#else
static_assert(sizeof(CABINFOA_) == 276, "CABINFOA i386 size");
static_assert(sizeof(CABINFOW_) == 536, "CABINFOW i386 size");
static_assert(sizeof(STRTABLEA_) == 8, "STRTABLEA i386 size");
#endif
static_assert(sizeof(PERUSERSECTIONA_) == 1408, "PERUSERSECTIONA size");
static_assert(sizeof(PERUSERSECTIONW_) == 2804, "PERUSERSECTIONW size");
static_assert(sizeof(RESTOREPOINTINFOA_) == 80, "RESTOREPOINTINFOA size");
static_assert(sizeof(RESTOREPOINTINFOW_) == 528, "RESTOREPOINTINFOW size");
static_assert(sizeof(STATEMGRSTATUS_) == 12, "STATEMGRSTATUS size");

/* ------------------------------------------------------------------ Win32 helpers */

template <class F> F k32(const char *n) { return api<F>("kernel32", n); }
template <class F> F adv(const char *n) { return api<F>("advapi32", n); }
template <class F> F sp(const char *n) { return api<F>("setupapi", n); }
DWORD last_err() { return k32<DWORD (WINAPI *)(void)>("GetLastError")(); }

bool probe_wstr(const WCHAR *s, ustr &out)
{
    return tt_peek_guest_wstr(s, out, true);
}

bool probe_astr(const char *s, ustr &out, size_t *raw_len_out = nullptr)
{
    out.clear();
    if (raw_len_out) *raw_len_out = 0;
    if (!s) return true;
    std::string tmp;
    if (!tt_peek_guest_astr(s, tmp)) return false;
    if (!tmp.empty() && !tt_acp_to_u16(tmp.data(), tmp.size(), out)) return false;
    if (raw_len_out) *raw_len_out = tmp.size();
    return true;
}

bool probe_wmultisz(const WCHAR *s, std::vector<ustr> &out)
{
    out.clear();
    if (!s) return true;
    const WCHAR *p = s;
    for (;;) {
        ustr elem;
        if (!probe_wstr(p, elem)) return false;
        if (elem.empty()) return true;
        size_t step = elem.size() + 1;
        out.push_back(std::move(elem));
        p += step;
    }
}

bool probe_amultisz(const char *s, std::vector<ustr> &out)
{
    out.clear();
    if (!s) return true;
    const char *p = s;
    for (;;) {
        ustr elem;
        size_t len = 0;
        if (!probe_astr(p, elem, &len)) return false;
        if (len == 0) return true;
        out.push_back(std::move(elem));
        p += len + 1;
    }
}

ustr fold(const ustr &s)
{
    ustr r = s;
    for (char16_t &c : r) if (c < 128 && c >= 'A' && c <= 'Z') c = (char16_t)(c + ('a' - 'A'));
    return r;
}
bool ieq(const ustr &a, const ustr &b) { return fold(a) == fold(b); }

ustr trim_ws(const ustr &s)
{
    size_t a = 0, b = s.size();
    while (a < b && (s[a] == ' ' || s[a] == '\t')) a++;
    while (b > a && (s[b - 1] == ' ' || s[b - 1] == '\t')) b--;
    return s.substr(a, b - a);
}

ustr strip_single_quotes(const ustr &s)
{
    if (s.size() >= 2 && s.front() == u'\'' && s.back() == u'\'') return s.substr(1, s.size() - 2);
    return s;
}

ustr join_path(const ustr &a, const ustr &b)
{
    if (a.empty()) return b;
    if (b.empty()) return a;
    ustr r = a;
    if (r.back() != u'\\' && r.back() != u'/') r += u'\\';
    size_t i = 0;
    while (i < b.size() && (b[i] == u'\\' || b[i] == u'/')) i++;
    return r + b.substr(i);
}

bool is_full_path(const ustr &p)
{
    if (p.size() < 3) return false;
    if (p[1] == u':' && (p[2] == u'\\' || p[2] == u'/')) return true;
    if (p[0] == u'\\' && p[1] == u'\\') return true;
    return false;
}

ustr win_dir()
{
    WCHAR b[MAX_PATH_] = {};
    UINT n = k32<UINT (WINAPI *)(WCHAR *, UINT)>("GetWindowsDirectoryW")(b, MAX_PATH_);
    return n ? ustr((const char16_t *)b, n) : u"C:\\windows";
}

ustr cur_dir()
{
    WCHAR b[MAX_PATH_] = {};
    DWORD n = k32<DWORD (WINAPI *)(DWORD, WCHAR *)>("GetCurrentDirectoryW")(MAX_PATH_, b);
    return n ? ustr((const char16_t *)b, n) : u"C:\\";
}

DWORD file_attrs(const ustr &p)
{
    return k32<DWORD (WINAPI *)(const WCHAR *)>("GetFileAttributesW")(wc(p));
}

bool path_exists(const ustr &p) { return file_attrs(p) != 0xFFFFFFFFU; }

bool make_dirs_w(const ustr &dir)
{
    ustr p = dir;
    while (p.size() > 3 && (p.back() == u'\\' || p.back() == u'/')) p.pop_back();
    if (p.size() <= 3 || path_exists(p)) return true;
    size_t s = p.find_last_of(u"\\/");
    if (s != ustr::npos && s >= 2) make_dirs_w(p.substr(0, s));
    return k32<BOOL (WINAPI *)(const WCHAR *, void *)>("CreateDirectoryW")(wc(p), nullptr) || path_exists(p);
}

/* Split comma-separated parameter string (supporting optional double-quoted tokens) */
bool next_param(const ustr &s, size_t &pos, char16_t sep, bool quoted, ustr &tok, bool &has_tok)
{
    has_tok = false;
    tok.clear();
    if (pos > s.size()) return false;
    if (pos == s.size()) { pos = s.size() + 1; return false; }
    size_t i = pos;
    if (quoted && s[i] == u'"') {
        size_t endq = s.find(u'"', i + 1);
        if (endq != ustr::npos) {
            tok = s.substr(i + 1, endq - (i + 1));
            size_t next_sep = s.find(sep, endq + 1);
            pos = (next_sep == ustr::npos) ? s.size() + 1 : next_sep + 1;
            has_tok = !tok.empty();
            return true;
        }
    }
    size_t next_sep = s.find(sep, i);
    if (next_sep == ustr::npos) {
        tok = s.substr(i);
        pos = s.size() + 1;
    } else {
        tok = s.substr(i, next_sep - i);
        pos = next_sep + 1;
    }
    has_tok = !tok.empty();
    return true;
}

int parse_int_u16(const ustr &s)
{
    std::string a = u8(trim_ws(s));
    return a.empty() ? 0 : (int)strtol(a.c_str(), nullptr, 0);
}

HKEY parse_root_key(const ustr &root)
{
    ustr r = fold(trim_ws(root));
    if (r == u"hklm" || r == u"hkey_local_machine") return HKLM_;
    if (r == u"hkcu" || r == u"hkey_current_user") return HKCU_;
    if (r == u"hkcr" || r == u"hkey_classes_root") return HKCR_;
    if (r == u"hku"  || r == u"hkey_users") return HKU_;
    if (r == u"hkcc" || r == u"hkey_current_config") return HKCC_;
    return nullptr;
}

/* ------------------------------------------------------------------ IsNTAdmin & NeedRebootInit / NeedReboot */

std::atomic<uint32_t> g_reboot_gen{1};

/* Compute a deterministic 32-bit fingerprint of HKLM\SYSTEM\CurrentControlSet\Control\Session Manager
 * PendingFileRenameOperations combined with our internal reboot generation counter. */
DWORD compute_reboot_token()
{
    uint32_t h = TT_FNV1A_32_OFFSET ^ g_reboot_gen.load(std::memory_order_acquire);
    HKEY hk = nullptr;
    auto reg_open = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *)>("RegOpenKeyExW");
    auto reg_query = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("RegQueryValueExW");
    auto reg_close = adv<LONG (WINAPI *)(HKEY)>("RegCloseKey");
    static const char16_t sm_key[] = u"SYSTEM\\CurrentControlSet\\Control\\Session Manager";
    if (reg_open(HKLM_, (const WCHAR *)sm_key, 0, 0x20019 /* KEY_READ */, &hk) == 0 && hk) {
        static const char16_t val_names[2][32] = { u"PendingFileRenameOperations", u"PendingFileRenameOperations2" };
        for (int vi = 0; vi < 2; vi++) {
            DWORD type = 0, sz = 0;
            if (reg_query(hk, (const WCHAR *)val_names[vi], nullptr, &type, nullptr, &sz) == 0 && sz > 0) {
                std::vector<BYTE> buf;
                if (tt::try_vec_grow(buf, sz)) {
                    buf.resize(sz);
                    if (reg_query(hk, (const WCHAR *)val_names[vi], nullptr, &type, buf.data(), &sz) == 0) {
                        h ^= (uint32_t)vi + 0x9e3779b9u;
                        h = tt_fnv1a_32_update(h, buf.data(), sz);
                    }
                }
            }
        }
        reg_close(hk);
    }
    return (DWORD)h;
}

WINAPI BOOL tt_IsNTAdmin(DWORD reserved, DWORD *preserved)
{
    (void)reserved; (void)preserved;
    /* S-1-5-32-544 */
    struct { BYTE rev, count, auth[6]; DWORD sub[2]; } sid = { 1, 2, { 0, 0, 0, 0, 0, 5 }, { 32, 544 } };
    BOOL member = FALSE;
    if (!adv<BOOL (WINAPI *)(HANDLE, const void *, BOOL *)>("CheckTokenMembership")(nullptr, &sid, &member)) return FALSE;
    return member;
}

WINAPI DWORD tt_NeedRebootInit(void)
{
    return compute_reboot_token();
}

WINAPI BOOL tt_NeedReboot(DWORD dwRebootCheck)
{
    return compute_reboot_token() != dwRebootCheck ? TRUE : FALSE;
}

/* ------------------------------------------------------------------ GetVersionFromFile(Ex) */

LONG version_from_file(const WCHAR *file, DWORD *ms, DWORD *ls, BOOL version)
{
    if (!ms || !ls || !tt_mem_writable(ms, sizeof(DWORD)) || !tt_mem_writable(ls, sizeof(DWORD)))
        return HR_E_INVALIDARG;
    *ms = *ls = 0;
    ustr path;
    if (!file) return HR_E_INVALIDARG;
    if (!probe_wstr(file, path)) return HR_E_INVALIDARG;
    typedef DWORD (WINAPI *size_t_)(const WCHAR *, DWORD *);
    typedef BOOL (WINAPI *info_t)(const WCHAR *, DWORD, DWORD, void *);
    typedef BOOL (WINAPI *query_t)(const void *, const WCHAR *, void **, UINT *);
    DWORD h = 0, n = api<size_t_>("version", "GetFileVersionInfoSizeW")(wc(path), &h);
    if (!n) { tt_set_last_error(ERR_PATH_NOT_FOUND); return HR_S_OK; }
    void *b = malloc(n);
    if (!b) return HR_S_OK;
    if (api<info_t>("version", "GetFileVersionInfoW")(wc(path), h, n, b)) {
        void *p = nullptr;
        UINT l = 0;
        if (version) {
            static const char16_t root[] = u"\\";
            if (api<query_t>("version", "VerQueryValueW")(b, (const WCHAR *)root, &p, &l) && p && l >= 16) {
                const DWORD *fi = (const DWORD *)p;
                *ms = fi[2]; *ls = fi[3];
            }
        } else {
            static const char16_t tr[] = u"\\VarFileInfo\\Translation";
            if (api<query_t>("version", "VerQueryValueW")(b, (const WCHAR *)tr, &p, &l) && p && l >= 4) {
                const WORD *lc = (const WORD *)p;
                *ms = lc[0]; *ls = lc[1];
            }
        }
    }
    free(b);
    return HR_S_OK;
}

WINAPI LONG tt_GetVersionFromFileExW(const WCHAR *file, DWORD *ms, DWORD *ls, BOOL version)
{
    return version_from_file(file, ms, ls, version);
}
WINAPI LONG tt_GetVersionFromFileExA(const char *file, DWORD *ms, DWORD *ls, BOOL version)
{
    if (!file) return version_from_file(nullptr, ms, ls, version);
    ustr w;
    if (!probe_astr(file, w)) return HR_E_INVALIDARG;
    return version_from_file(wc(w), ms, ls, version);
}
WINAPI LONG tt_GetVersionFromFileW(const WCHAR *file, DWORD *ms, DWORD *ls, BOOL version)
{
    return tt_GetVersionFromFileExW(file, ms, ls, version);
}
WINAPI LONG tt_GetVersionFromFileA(const char *file, DWORD *ms, DWORD *ls, BOOL version)
{
    if (!file && !ms && !ls) return HR_S_OK;
    return tt_GetVersionFromFileExA(file, ms, ls, version);
}

/* ------------------------------------------------------------------ INF engine helpers */

bool get_inf_field(INFCONTEXT_ *ctx, DWORD idx, ustr &out)
{
    auto get_str = sp<BOOL (WINAPI *)(INFCONTEXT_ *, DWORD, WCHAR *, DWORD, DWORD *)>("SetupGetStringFieldW");
    DWORD req = 0;
    if (!get_str(ctx, idx, nullptr, 0, &req) || !req) return false;
    std::vector<WCHAR> buf;
    if (!tt::try_vec_grow(buf, req)) return false;
    buf.resize(req);
    if (!get_str(ctx, idx, buf.data(), req, &req)) return false;
    size_t len = req ? req - 1 : 0;
    if (!tt::try_str_reserve(out, len)) return false;
    out.assign((const char16_t *)buf.data(), len);
    return true;
}

bool get_inf_line_text(INFCONTEXT_ *ctx, void *hinf, const ustr *sec, const ustr *key, ustr &out)
{
    auto get_lt = sp<BOOL (WINAPI *)(INFCONTEXT_ *, void *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, DWORD *)>("SetupGetLineTextW");
    DWORD req = 0;
    if (!get_lt(ctx, hinf, sec ? wc(*sec) : nullptr, key ? wc(*key) : nullptr, nullptr, 0, &req) || !req) return false;
    std::vector<WCHAR> buf;
    if (!tt::try_vec_grow(buf, req)) return false;
    buf.resize(req);
    if (!get_lt(ctx, hinf, sec ? wc(*sec) : nullptr, key ? wc(*key) : nullptr, buf.data(), req, &req)) return false;
    size_t len = req ? req - 1 : 0;
    if (!tt::try_str_reserve(out, len)) return false;
    out.assign((const char16_t *)buf.data(), len);
    return true;
}

ustr get_custom_dest_dir(void *hinf, const ustr &sec_name)
{
    auto find_first = sp<BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, INFCONTEXT_ *)>("SetupFindFirstLineW");
    INFCONTEXT_ ctx = {};
    if (!find_first(hinf, wc(sec_name), nullptr, &ctx)) return ustr();
    ustr prefix, key, val, fallback;
    get_inf_field(&ctx, 1, prefix); prefix = strip_single_quotes(prefix);
    get_inf_field(&ctx, 2, key);    key = strip_single_quotes(key);
    get_inf_field(&ctx, 3, val);    val = strip_single_quotes(val);
    get_inf_field(&ctx, 5, fallback); fallback = strip_single_quotes(fallback);

    HKEY root = parse_root_key(prefix);
    if (root) {
        HKEY hk = nullptr;
        auto reg_open = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *)>("RegOpenKeyExW");
        auto reg_query = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("RegQueryValueExW");
        auto reg_close = adv<LONG (WINAPI *)(HKEY)>("RegCloseKey");
        if (reg_open(root, wc(key), 0, 0x20019 /* KEY_READ */, &hk) == 0 && hk) {
            DWORD type = 0, sz = 0;
            if (reg_query(hk, wc(val), nullptr, &type, nullptr, &sz) == 0 && sz >= sizeof(WCHAR)) {
                size_t nch = 0, nbytes = 0;
                if (tt::checked_add((size_t)(sz / sizeof(WCHAR)), (size_t)2, &nch) &&
                    tt::checked_mul(nch, sizeof(WCHAR), &nbytes) && tt::can_alloc_hw(nbytes)) {
                    std::unique_ptr<WCHAR[]> buf(new (std::nothrow) WCHAR[nch]());
                    if (buf && reg_query(hk, wc(val), nullptr, &type, (BYTE *)buf.get(), &sz) == 0) {
                        reg_close(hk);
                        return wz(buf.get());
                    }
                }
            }
            reg_close(hk);
        }
    }
    return fallback;
}

void set_ldids(void *hinf, const ustr *install_sec, const ustr *working_dir, std::vector<DWORD> *out_ldids)
{
    if (!install_sec || install_sec->empty()) return;
    ustr key_cd = u"CustomDestination";
    ustr cd_sec;
    if (!get_inf_line_text(nullptr, hinf, install_sec, &key_cd, cd_sec) || cd_sec.empty()) return;

    auto find_first = sp<BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, INFCONTEXT_ *)>("SetupFindFirstLineW");
    auto find_next = sp<BOOL (WINAPI *)(INFCONTEXT_ *, INFCONTEXT_ *)>("SetupFindNextLine");
    auto set_dirid = sp<BOOL (WINAPI *)(void *, DWORD, const WCHAR *)>("SetupSetDirectoryIdW");
    INFCONTEXT_ ctx = {};
    if (!find_first(hinf, wc(cd_sec), nullptr, &ctx)) return;
    do {
        ustr line;
        if (!get_inf_line_text(&ctx, nullptr, nullptr, nullptr, line)) continue;
        ustr key_part, val_part;
        size_t eq = line.find(u'=');
        if (eq == ustr::npos) {
            if (!get_inf_field(&ctx, 0, key_part)) continue;
            val_part = line;
        } else {
            key_part = line.substr(0, eq);
            val_part = line.substr(eq + 1);
        }
        val_part = trim_ws(val_part);
        size_t comma = val_part.find(u',');
        if (comma != ustr::npos) val_part = trim_ws(val_part.substr(0, comma));

        ustr dest;
        if (working_dir && !working_dir->empty() && ieq(val_part, u"SourceDir"))
            dest = *working_dir;
        else
            dest = get_custom_dest_dir(hinf, val_part);

        size_t pos = 0;
        ustr tok;
        bool has_tok = false;
        while (next_param(key_part, pos, u',', false, tok, has_tok)) {
            if (!has_tok) continue;
            int ldid = parse_int_u16(tok);
            if (set_dirid(hinf, (DWORD)ldid, wc(dest)) && out_ldids)
                out_ldids->push_back((DWORD)ldid);
        }
    } while (find_next(&ctx, &ctx));
}

void clear_ldids(void *hinf, const std::vector<DWORD> &ldids)
{
    if (ldids.empty()) return;
    auto set_dirid = sp<BOOL (WINAPI *)(void *, DWORD, const WCHAR *)>("SetupSetDirectoryIdW");
    for (DWORD ldid : ldids) set_dirid(hinf, ldid, nullptr);
}

/* ------------------------------------------------------------------ OpenINFEngine / CloseINFEngine / TranslateInfString(Ex) */

struct AdvHinfEntry {
    uint64_t gen = 0;
    std::vector<DWORD> ldids;
};
static pthread_mutex_t g_adv_hinf_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_adv_hinf_gen = 0;
static std::unordered_map<void *, AdvHinfEntry> g_adv_hinf_handles;

static bool adv_hinf_valid(void *h)
{
    if (!h || h == (void *)-1) return false;
    tt::ScopedLock l(g_adv_hinf_lock);
    return g_adv_hinf_handles.count(h) > 0;
}

WINAPI LONG tt_OpenINFEngineW(const WCHAR *inf_file, const WCHAR *install_sec, DWORD flags, void **phinf, void *reserved)
{
    (void)flags; (void)reserved;
    ustr inf, sec;
    if (!inf_file || !phinf || !tt_poke(phinf, (void *)nullptr)) return HR_E_INVALIDARG;
    if (!probe_wstr(inf_file, inf)) return HR_E_INVALIDARG;
    if (inf.empty()) { tt_set_last_error(ERR_FILE_NOT_FOUND); return hr_from_w32(ERR_FILE_NOT_FOUND); }
    if (install_sec && !probe_wstr(install_sec, sec)) return HR_E_INVALIDARG;

    void *h = sp<void *(WINAPI *)(const WCHAR *, const WCHAR *, UINT, UINT *)>("SetupOpenInfFileW")(
        wc(inf), nullptr, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
    if (h == (void *)-1) {
        DWORD e = last_err();
        if (!e) e = ERR_FILE_NOT_FOUND;
        tt_set_last_error(e);
        return hr_from_w32(e);
    }
    std::vector<DWORD> ldids;
    set_ldids(h, install_sec ? &sec : nullptr, nullptr, &ldids);
    uint64_t my_gen = 0;
    {
        tt::ScopedLock l(g_adv_hinf_lock);
        if (!g_adv_hinf_handles.count(h) && !tt::try_hash_insert_probe(g_adv_hinf_handles)) {
            l.unlock();
            clear_ldids(h, ldids);
            sp<void (WINAPI *)(void *)>("SetupCloseInfFile")(h);
            return (HRESULT)0x8007000Eu; /* E_OUTOFMEMORY */
        }
        my_gen = ++g_adv_hinf_gen;
        g_adv_hinf_handles[h] = AdvHinfEntry{ my_gen, std::move(ldids) };
    }
    if (!tt_poke(phinf, h)) {
        std::vector<DWORD> rb_ldids;
        bool erased = false;
        {
            tt::ScopedLock l(g_adv_hinf_lock);
            auto it = g_adv_hinf_handles.find(h);
            if (it != g_adv_hinf_handles.end() && it->second.gen == my_gen) {
                rb_ldids = std::move(it->second.ldids);
                g_adv_hinf_handles.erase(it);
                erased = true;
            }
        }
        if (erased) {
            clear_ldids(h, rb_ldids);
            sp<void (WINAPI *)(void *)>("SetupCloseInfFile")(h);
        }
        return HR_E_INVALIDARG;
    }
    return HR_S_OK;
}

WINAPI LONG tt_OpenINFEngineA(const char *inf_file, const char *install_sec, DWORD flags, void **phinf, void *reserved)
{
    ustr inf, sec;
    if (!inf_file || !phinf) return HR_E_INVALIDARG;
    if (!probe_astr(inf_file, inf)) return HR_E_INVALIDARG;
    if (install_sec && !probe_astr(install_sec, sec)) return HR_E_INVALIDARG;
    return tt_OpenINFEngineW(wc(inf), install_sec ? wc(sec) : nullptr, flags, phinf, reserved);
}

WINAPI LONG tt_CloseINFEngine(void *hinf)
{
    if (!hinf || hinf == (void *)-1) return HR_E_INVALIDARG;
    std::vector<DWORD> ldids;
    {
        tt::ScopedLock l(g_adv_hinf_lock);
        auto it = g_adv_hinf_handles.find(hinf);
        if (it == g_adv_hinf_handles.end()) return HR_E_INVALIDARG;
        ldids = std::move(it->second.ldids);
        g_adv_hinf_handles.erase(it);
    }
    clear_ldids(hinf, ldids);
    sp<void (WINAPI *)(void *)>("SetupCloseInfFile")(hinf);
    return HR_S_OK;
}

WINAPI LONG tt_TranslateInfStringExW(void *hinf, const WCHAR *inf_file, const WCHAR *trans_sec, const WCHAR *trans_key,
                                     WCHAR *buf, DWORD buf_sz, DWORD *req_sz, void *reserved)
{
    (void)reserved;
    ustr inf, sec, key;
    if (!adv_hinf_valid(hinf) || !inf_file || !trans_sec || !trans_key) return HR_E_INVALIDARG;
    if (!probe_wstr(inf_file, inf) || !probe_wstr(trans_sec, sec) || !probe_wstr(trans_key, key)) return HR_E_INVALIDARG;
    if (req_sz && !tt_mem_writable(req_sz, sizeof(DWORD))) return HR_E_INVALIDARG;
    if (buf && buf_sz) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)buf_sz, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes)) return HR_E_INVALIDARG;
    }
    DWORD needed = 0;
    auto get_lt = sp<BOOL (WINAPI *)(INFCONTEXT_ *, void *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, DWORD *)>("SetupGetLineTextW");
    BOOL ok = get_lt(nullptr, hinf, wc(sec), wc(key), buf, buf_sz, &needed);
    if (req_sz) *req_sz = needed;
    if (!ok) {
        if (needed > buf_sz) return HR_E_NOT_SUFFICIENT_BUFFER;
        return HR_SPAPI_E_LINE_NOT_FOUND;
    }
    return HR_S_OK;
}

WINAPI LONG tt_TranslateInfStringExA(void *hinf, const char *inf_file, const char *trans_sec, const char *trans_key,
                                     char *buf, DWORD buf_sz, DWORD *req_sz, void *reserved)
{
    ustr inf, sec, key;
    if (!adv_hinf_valid(hinf) || !inf_file || !trans_sec || !trans_key || !req_sz) return HR_E_INVALIDARG;
    if (!probe_astr(inf_file, inf) || !probe_astr(trans_sec, sec) || !probe_astr(trans_key, key)) return HR_E_INVALIDARG;
    if (!tt_mem_writable(req_sz, sizeof(DWORD))) return HR_E_INVALIDARG;
    if (buf && buf_sz && !tt_mem_writable(buf, buf_sz)) return HR_E_INVALIDARG;

    DWORD wlen = 0;
    LONG hr = tt_TranslateInfStringExW(hinf, wc(inf), wc(sec), wc(key), nullptr, 0, &wlen, reserved);
    if (hr != HR_S_OK) return hr;
    size_t wn = wlen ? (size_t)wlen : 1u;
    std::vector<WCHAR> wbuf;
    if (!tt::try_vec_grow(wbuf, wn)) return HR_E_OUTOFMEMORY;
    wbuf.assign(wn, 0);
    hr = tt_TranslateInfStringExW(hinf, wc(inf), wc(sec), wc(key), wbuf.data(), wlen, &wlen, reserved);
    if (hr != HR_S_OK) return hr;
    std::string a = u16_to_ansi(wz(wbuf.data()));
    DWORD need = (DWORD)a.size() + 1;
    /* Win11 advpack!TranslateInfStringExA uses the caller's *pdwRequiredSize as the ANSI output capacity. */
    DWORD eff_sz = (buf && *req_sz < buf_sz) ? *req_sz : buf_sz;
    *req_sz = need;
    if (!buf) return HR_S_OK;
    if (eff_sz < need) return HR_E_NOT_SUFFICIENT_BUFFER;
    memcpy(buf, a.c_str(), need);
    return HR_S_OK;
}

WINAPI LONG tt_TranslateInfStringW(const WCHAR *inf_file, const WCHAR *inst_sec, const WCHAR *trans_sec, const WCHAR *trans_key,
                                   WCHAR *buf, DWORD buf_sz, DWORD *req_sz, void *reserved)
{
    ustr inf, isec, tsec, tkey;
    if (!inf_file || !trans_sec || !trans_key || !req_sz || !tt_mem_writable(req_sz, sizeof(DWORD))) return HR_E_INVALIDARG;
    if (!probe_wstr(inf_file, inf) || !probe_wstr(trans_sec, tsec) || !probe_wstr(trans_key, tkey)) return HR_E_INVALIDARG;
    if (inst_sec && !probe_wstr(inst_sec, isec)) return HR_E_INVALIDARG;

    void *hinf = nullptr;
    LONG hr = tt_OpenINFEngineW(wc(inf), inst_sec ? wc(isec) : nullptr, 0, &hinf, reserved);
    if (hr != HR_S_OK) return hr;
    hr = tt_TranslateInfStringExW(hinf, wc(inf), wc(tsec), wc(tkey), buf, buf_sz, req_sz, reserved);
    tt_CloseINFEngine(hinf);
    return hr;
}

WINAPI LONG tt_TranslateInfStringA(const char *inf_file, const char *inst_sec, const char *trans_sec, const char *trans_key,
                                   char *buf, DWORD buf_sz, DWORD *req_sz, void *reserved)
{
    ustr inf, isec, tsec, tkey;
    if (!inf_file || !trans_sec || !trans_key || !req_sz || !tt_mem_writable(req_sz, sizeof(DWORD))) return HR_E_INVALIDARG;
    if (!probe_astr(inf_file, inf) || !probe_astr(trans_sec, tsec) || !probe_astr(trans_key, tkey)) return HR_E_INVALIDARG;
    if (inst_sec && !probe_astr(inst_sec, isec)) return HR_E_INVALIDARG;

    void *hinf = nullptr;
    LONG hr = tt_OpenINFEngineW(wc(inf), inst_sec ? wc(isec) : nullptr, 0, &hinf, reserved);
    if (hr != HR_S_OK) return hr;
    DWORD wlen = 0;
    hr = tt_TranslateInfStringExW(hinf, wc(inf), wc(tsec), wc(tkey), nullptr, 0, &wlen, reserved);
    if (hr == HR_S_OK) {
        size_t wn = wlen ? (size_t)wlen : 1u;
        std::vector<WCHAR> wbuf;
        if (!tt::try_vec_grow(wbuf, wn)) {
            hr = HR_E_OUTOFMEMORY;
        } else {
            wbuf.assign(wn, 0);
            hr = tt_TranslateInfStringExW(hinf, wc(inf), wc(tsec), wc(tkey), wbuf.data(), wlen, &wlen, reserved);
        }
        if (hr == HR_S_OK) {
            std::string a = u16_to_ansi(wz(wbuf.data()));
            DWORD need = (DWORD)a.size() + 1;
            *req_sz = need;
            if (buf) {
                if (buf_sz < need) hr = HR_E_NOT_SUFFICIENT_BUFFER;
                else if (!tt_mem_writable(buf, need)) hr = HR_E_INVALIDARG;
                else memcpy(buf, a.c_str(), need);
            }
        }
    }
    tt_CloseINFEngine(hinf);
    return hr;
}

/* ------------------------------------------------------------------ DelNode / DelNodeRunDLL32 */

bool canonicalize_del_path(const ustr &raw, ustr &full_out)
{
    auto get_full = k32<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("GetFullPathNameW");
    DWORD need = get_full(wc(raw), 0, nullptr, nullptr);
    if (!need) return false;
    size_t cap = (size_t)need + 1;
    if (cap > UINT32_MAX) return false;
    std::unique_ptr<WCHAR[]> buf(new (std::nothrow) WCHAR[cap]());
    if (!buf) return false;
    DWORD got = get_full(wc(raw), (DWORD)cap, buf.get(), nullptr);
    if (!got || got >= cap) return false;
    full_out.assign((const char16_t *)buf.get(), got);
    return true;
}

bool is_protected_del_path(const ustr &canonical)
{
    /* Normalize slashes, collapse duplicates, and strip extended/NT prefixes for guard checks. */
    ustr p;
    p.reserve(canonical.size());
    bool is_unc = (canonical.size() >= 2 && (canonical[0] == u'\\' || canonical[0] == u'/') &&
                   (canonical[1] == u'\\' || canonical[1] == u'/'));
    for (size_t i = 0; i < canonical.size(); i++) {
        char16_t c = (canonical[i] == u'/') ? u'\\' : canonical[i];
        if (c < 128 && c >= 'A' && c <= 'Z') c = (char16_t)(c + ('a' - 'A'));
        if (c == u'\\' && !p.empty() && p.back() == u'\\' && !(is_unc && p.size() == 1)) continue;
        p += c;
    }
    if (p.rfind(u"\\\\?\\unc\\", 0) == 0) { p = u"\\\\" + p.substr(8); is_unc = true; }
    else if (p.rfind(u"\\\\?\\", 0) == 0 || p.rfind(u"\\\\.\\", 0) == 0 || p.rfind(u"\\??\\", 0) == 0) {
        p = p.substr(4);
        is_unc = false;
    }
    while (p.size() > 3 && p.back() == u'\\') p.pop_back();
    if (is_unc) {
        /* Reject \\server or \\server\share roots */
        size_t s1 = p.find(u'\\', 2);
        if (s1 == ustr::npos) return true;
        size_t s2 = p.find(u'\\', s1 + 1);
        if (s2 == ustr::npos) return true;
        return false;
    }
    if (p.size() <= 3) return true; /* drive root like C:\ or Z:\ */
    ustr wd = fold(win_dir());
    for (char16_t &c : wd) if (c == u'/') c = u'\\';
    while (wd.size() > 3 && wd.back() == u'\\') wd.pop_back();
    if (p == wd || p == wd + u"\\system32" || p == wd + u"\\syswow64") return true;
    return false;
}

static bool delnode_dir_id(const ustr &path, std::pair<dev_t, ino_t> &id)
{
    tt::U8 u8(wc(path));
    char *u = u8.c_str() ? tt_win_to_unix(u8.c_str()) : nullptr;
    if (!u) return false;
    struct stat st;
    bool ok = !lstat(u, &st) && S_ISDIR(st.st_mode);
    free(u);
    if (ok) id = { st.st_dev, st.st_ino };
    return ok;
}

LONG delnode_recurse(const ustr &root_path, DWORD flags, bool root_is_root)
{
    auto set_attr = k32<BOOL (WINAPI *)(const WCHAR *, DWORD)>("SetFileAttributesW");
    auto del_file = k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW");
    auto rem_dir  = k32<BOOL (WINAPI *)(const WCHAR *)>("RemoveDirectoryW");
    auto find_first = k32<HANDLE (WINAPI *)(const WCHAR *, void *)>("FindFirstFileW");
    auto find_next  = k32<BOOL (WINAPI *)(HANDLE, void *)>("FindNextFileW");
    auto find_close = k32<BOOL (WINAPI *)(HANDLE)>("FindClose");

    struct Frame { ustr path; DWORD attr; bool is_root; bool expanded; bool has_id; std::pair<dev_t, ino_t> did; };
    std::vector<Frame> stack;
    std::set<std::pair<dev_t, ino_t>> active;
    if (!tt::try_vec_grow(stack, 1)) return HR_E_OUTOFMEMORY;
    stack.push_back({ root_path, 0, root_is_root, false, false, {} });

    while (!stack.empty()) {
        const size_t top = stack.size() - 1;
        if (!stack[top].expanded) {
            ustr path = stack[top].path;
            bool is_root = stack[top].is_root;
            DWORD attr = file_attrs(path);
            if (attr == 0xFFFFFFFFU) return HR_E_FAIL;
            if (attr & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */) {
                /* Never traverse through directory symlinks / junctions (FILE_ATTRIBUTE_REPARSE_POINT). */
                if (attr & 0x400 /* FILE_ATTRIBUTE_REPARSE_POINT */) {
                    stack.pop_back();
                    if (is_root && (flags & ADN_DONT_DEL_DIR)) continue;
                    if (!rem_dir(wc(path))) return HR_E_FAIL;
                    continue;
                }
                if (tt_host_protected(wc(path))) return HR_E_FAIL;
                std::pair<dev_t, ino_t> did{};
                if (delnode_dir_id(path, did)) {
                    if (active.count(did)) return HR_E_FAIL;
                    if (!tt::try_alloc_probe(sizeof(did) + 64u)) return HR_E_OUTOFMEMORY;
                    active.insert(did);
                    stack[top].has_id = true;
                    stack[top].did = did;
                }
                stack[top].attr = attr;
                stack[top].expanded = true;
                if (!(flags & ADN_DEL_IF_EMPTY)) {
                    ustr pattern = join_path(path, u"*");
                    WIN32_FIND_DATAW_ fd = {};
                    HANDLE hf = find_first(wc(pattern), &fd);
                    if (hf != (HANDLE)-1) {
                        std::vector<Frame> kids;
                        bool ok = true;
                        do {
                            ustr nm = wz(fd.cFileName);
                            if (nm == u"." || nm == u"..") continue;
                            /* a host name Windows cannot have: as a Win32 path it is another file, or this folder again */
                            if (nm.empty() || nm.back() == u'.' || nm.back() == u' ' || nm.find(u'\\') != ustr::npos) { ok = false; break; }
                            bool is_dir = (fd.dwFileAttributes & 0x10) != 0;
                            if (is_dir && (flags & ADN_DONT_DEL_SUBDIRS)) continue;
                            if (!tt::try_vec_grow(kids, kids.size() + 1)) { ok = false; break; }
                            kids.push_back({ join_path(path, nm), 0, false, false, false, {} });
                        } while (find_next(hf, &fd));
                        find_close(hf);
                        if (!ok) return HR_E_FAIL;
                        if (!kids.empty()) {
                            size_t need = 0;
                            if (!tt::checked_add(stack.size(), kids.size(), &need) || !tt::try_vec_grow(stack, need))
                                return HR_E_OUTOFMEMORY;
                            for (size_t i = kids.size(); i-- > 0;)
                                stack.push_back(std::move(kids[i]));
                        }
                    }
                }
            } else {
                stack.pop_back();
                /* Try deleting first: a file symlink has no read-only bit of its own (share.cpp), so we never
                 * touch its target's mode or attributes (review 590 L2, rev-601 L2-R). */
                if (del_file(wc(path))) continue;
                if (!(attr & 1) || (attr & 0x400u)) return HR_E_FAIL;
                tt::U8 u8(wc(path));
                char *u = u8.c_str() ? tt_win_to_unix(u8.c_str()) : nullptr;
                struct stat st;
                bool reg = u && !lstat(u, &st) && S_ISREG(st.st_mode);
                free(u);
                if (!reg) return HR_E_FAIL;
                set_attr(wc(path), attr & ~1u);
                if (del_file(wc(path))) continue;
                set_attr(wc(path), attr);
                return HR_E_FAIL;
            }
        } else {
            Frame cur = std::move(stack.back());
            stack.pop_back();
            if (cur.has_id) active.erase(cur.did);
            if (cur.is_root && (flags & ADN_DONT_DEL_DIR)) continue;
            if (cur.attr & 1) set_attr(wc(cur.path), 0x80 /* FILE_ATTRIBUTE_NORMAL */);
            if (!rem_dir(wc(cur.path))) return HR_E_FAIL;
        }
    }
    return HR_S_OK;
}

WINAPI LONG tt_DelNodeW(const WCHAR *path, DWORD flags)
{
    ustr p;
    if (!path || !probe_wstr(path, p) || p.empty()) return HR_E_FAIL;
    bool raw_unc = (p.size() >= 2 && (p[0] == u'\\' || p[0] == u'/') && (p[1] == u'\\' || p[1] == u'/'));
    if (raw_unc && !(flags & ADN_DEL_UNC_PATHS)) return HR_E_FAIL;
    ustr canon;
    if (!canonicalize_del_path(p, canon)) return HR_E_FAIL;
    if (is_protected_del_path(canon)) return HR_E_FAIL;
    return delnode_recurse(canon, flags, true);
}

WINAPI LONG tt_DelNodeA(const char *path, DWORD flags)
{
    ustr p;
    if (!path || !probe_astr(path, p) || p.empty()) return HR_E_FAIL;
    return tt_DelNodeW(wc(p), flags);
}

WINAPI LONG tt_DelNodeRunDLL32W(HANDLE hwnd, HANDLE hinst, WCHAR *cmdline, INT show)
{
    (void)hwnd; (void)hinst; (void)show;
    ustr cmd;
    if (!cmdline || !probe_wstr(cmdline, cmd) || cmd.empty()) return HR_E_FAIL;
    size_t pos = 0;
    ustr fname, fstr;
    bool has_f = false, has_fl = false;
    next_param(cmd, pos, u',', true, fname, has_f);
    next_param(cmd, pos, u',', true, fstr, has_fl);
    DWORD flags = has_fl ? (DWORD)parse_int_u16(fstr) : 0;
    return has_f ? tt_DelNodeW(wc(fname), flags) : HR_E_FAIL;
}

WINAPI LONG tt_DelNodeRunDLL32A(HANDLE hwnd, HANDLE hinst, char *cmdline, INT show)
{
    ustr cmd;
    if (!cmdline || !probe_astr(cmdline, cmd) || cmd.empty()) return HR_E_FAIL;
    return tt_DelNodeRunDLL32W(hwnd, hinst, (WCHAR *)wc(cmd), show);
}

/* ------------------------------------------------------------------ AdvInstallFile */

WINAPI UINT adv_quiet_cb(void *, UINT notif, UINT_PTR p1, UINT_PTR)
{
    if (notif == SPFILENOTIFY_COPYERROR || notif == SPFILENOTIFY_RENAMEERROR || notif == SPFILENOTIFY_DELETEERROR) {
        if (p1) tt_set_last_error(((const FILEPATHS_W_ *)p1)->Win32Error);
        return FILEOP_ABORT;
    }
    return FILEOP_DOIT;
}
WINAPI UINT adv_queue_cb(void *ctx, UINT notif, UINT_PTR p1, UINT_PTR p2)
{
    if (!notif || notif == SPFILENOTIFY_RENAMEERROR || notif == SPFILENOTIFY_DELETEERROR || notif == SPFILENOTIFY_COPYERROR)
        return sp<sp_file_cb_t>("SetupDefaultQueueCallbackW")(ctx, notif, p1, p2);
    return FILEOP_DOIT;
}

WINAPI LONG tt_AdvInstallFileW(HANDLE hwnd, const WCHAR *src_dir, const WCHAR *src_file,
                               const WCHAR *dst_dir, const WCHAR *dst_file, DWORD flags, DWORD reserved)
{
    (void)reserved;
    ustr sdir, sfile, ddir, dfile;
    if (!src_dir || !src_file || !dst_dir) return HR_E_INVALIDARG;
    if (!probe_wstr(src_dir, sdir) || !probe_wstr(src_file, sfile) || !probe_wstr(dst_dir, ddir)) return HR_E_INVALIDARG;
    if (dst_file && !probe_wstr(dst_file, dfile)) return HR_E_INVALIDARG;
    if (sdir.empty() || sfile.empty() || ddir.empty()) return HR_E_INVALIDARG;
    if (hwnd && !api<BOOL (WINAPI *)(HANDLE)>("user32", "IsWindow")(hwnd)) {
        tt_set_last_error(1400 /* ERROR_INVALID_WINDOW_HANDLE */);
        return hr_from_w32(1400);
    }
    if (dfile.empty()) dfile = sfile;

    DWORD sp_flags = 0;
    if (flags & AIF_NOOVERWRITE) sp_flags |= SP_COPY_NOOVERWRITE;
    if (flags & AIF_REPLACEONLY) sp_flags |= SP_COPY_REPLACEONLY;
    if (!(flags & AIF_NOVERSIONCHECK)) sp_flags |= SP_COPY_NEWER_OR_SAME;

    void *q = sp<void *(WINAPI *)(void)>("SetupOpenFileQueue")();
    if (q == (void *)-1) return hr_from_w32(last_err());

    DWORD err = 0;
    void *ctx = nullptr;
    if (!sp<BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, DWORD)>("SetupQueueCopyW")(
            q, wc(sdir), nullptr, wc(sfile), nullptr, nullptr, wc(ddir), wc(dfile), sp_flags)) {
        err = last_err();
    } else {
        ctx = sp<void *(WINAPI *)(HANDLE, HANDLE, UINT, DWORD, void *)>("SetupInitDefaultQueueCallbackEx")(hwnd, (HANDLE)-1, 0, 0, nullptr);
        if (!ctx) {
            err = last_err();
        } else {
            sp_file_cb_t cb = (flags & AIF_QUIET) ? adv_quiet_cb : adv_queue_cb;
            if (!sp<BOOL (WINAPI *)(HANDLE, void *, sp_file_cb_t, void *)>("SetupCommitFileQueueW")(hwnd, q, cb, ctx)) {
                err = last_err();
                bool is_in_use_err = (err == 32 /* ERROR_SHARING_VIOLATION */ ||
                                      err == 33 /* ERROR_LOCK_VIOLATION */ ||
                                      err == 5  /* ERROR_ACCESS_DENIED */);
                if ((flags & AIF_FORCE_FILE_IN_USE) && is_in_use_err) {
                    ustr src_full = join_path(sdir, sfile);
                    ustr dst_full = join_path(ddir, dfile);
                    if (path_exists(src_full) && make_dirs_w(ddir)) {
                        WCHAR tmp_stage[MAX_PATH_] = {};
                        if (k32<UINT (WINAPI *)(const WCHAR *, const WCHAR *, UINT, WCHAR *)>("GetTempFileNameW")(
                                wc(ddir), (const WCHAR *)u"adv", 0, tmp_stage)) {
                            if (tt_copy_file_over(wc(src_full), tmp_stage, FALSE) &&
                                k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, DWORD)>("MoveFileExW")(tmp_stage, wc(dst_full), 5)) {
                                g_reboot_gen.fetch_add(1, std::memory_order_acq_rel);
                                err = 0;
                            } else {
                                k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(tmp_stage);
                            }
                        }
                    }
                }
            }
        }
    }
    if (ctx) sp<void (WINAPI *)(void *)>("SetupTermDefaultQueueCallback")(ctx);
    sp<BOOL (WINAPI *)(void *)>("SetupCloseFileQueue")(q);
    return hr_from_w32(err);
}

WINAPI LONG tt_AdvInstallFileA(HANDLE hwnd, const char *src_dir, const char *src_file,
                               const char *dst_dir, const char *dst_file, DWORD flags, DWORD reserved)
{
    ustr sdir, sfile, ddir, dfile;
    if (!src_dir || !src_file || !dst_dir) return HR_E_INVALIDARG;
    if (!probe_astr(src_dir, sdir) || !probe_astr(src_file, sfile) || !probe_astr(dst_dir, ddir)) return HR_E_INVALIDARG;
    if (dst_file && !probe_astr(dst_file, dfile)) return HR_E_INVALIDARG;
    return tt_AdvInstallFileW(hwnd, wc(sdir), wc(sfile), wc(ddir), dst_file ? wc(dfile) : nullptr, flags, reserved);
}

/* ------------------------------------------------------------------ ExtractFiles (via SetupIterateCabinetW) */

struct CabExtractCtx {
    ustr expand_dir;
    bool has_filter = false;
    bool dry_run = false;
    std::vector<ustr> wanted;
    std::set<size_t> extracted_idx;
    bool failed = false;
};

WINAPI UINT cab_extract_cb(void *arg, UINT notif, UINT_PTR p1, UINT_PTR)
{
    CabExtractCtx *c = (CabExtractCtx *)arg;
    if (notif == SPFILENOTIFY_FILEINCABINET) {
        FILE_IN_CABINET_INFO_W_ *fi = (FILE_IN_CABINET_INFO_W_ *)p1;
        ustr nm = wz(fi->NameInCabinet);
        if (c->has_filter) {
            bool found = false;
            for (size_t i = 0; i < c->wanted.size(); i++) {
                if (ieq(c->wanted[i], nm)) { c->extracted_idx.insert(i); found = true; break; }
            }
            if (!found) return FILEOP_SKIP;
            if (c->dry_run) return FILEOP_SKIP;
        }
        /* Reject path traversal out of expand_dir */
        if (nm.find(u"..") != ustr::npos || (!nm.empty() && (nm[0] == u'\\' || nm[0] == u'/')) ||
            (nm.size() >= 2 && nm[1] == u':')) {
            c->failed = true;
            return FILEOP_ABORT;
        }
        ustr dst = join_path(c->expand_dir, nm);
        if (dst.size() >= MAX_PATH_) { c->failed = true; return FILEOP_ABORT; }
        size_t sl = dst.find_last_of(u"\\/");
        if (sl != ustr::npos) make_dirs_w(dst.substr(0, sl));
        memcpy(fi->FullTargetName, dst.c_str(), (dst.size() + 1) * sizeof(WCHAR));
        return FILEOP_DOIT;
    }
    if (notif == SPFILENOTIFY_FILEEXTRACTED) {
        FILEPATHS_W_ *fp = (FILEPATHS_W_ *)p1;
        if (fp->Win32Error) c->failed = true;
        return fp->Win32Error;
    }
    return 0;
}

WINAPI LONG tt_ExtractFilesW(const WCHAR *cab_name, const WCHAR *expand_dir, DWORD flags,
                             const WCHAR *file_list, void *lreserved, DWORD reserved)
{
    (void)flags; (void)lreserved; (void)reserved;
    ustr cab, dir, flist;
    if (!cab_name || !expand_dir) return HR_E_INVALIDARG;
    if (!probe_wstr(cab_name, cab) || !probe_wstr(expand_dir, dir)) return HR_E_INVALIDARG;
    if (file_list && !probe_wstr(file_list, flist)) return HR_E_INVALIDARG;
    if (cab.empty() || dir.empty()) return HR_E_FAIL;
    if (!path_exists(dir)) { tt_set_last_error(ERR_PATH_NOT_FOUND); return hr_from_w32(ERR_PATH_NOT_FOUND); }
    if (!path_exists(cab)) return HR_E_FAIL;

    CabExtractCtx ctx;
    ctx.expand_dir = dir;
    if (file_list) {
        /* Trim leading/trailing spaces, tabs, colons; split on colons. */
        size_t a = 0, b = flist.size();
        while (a < b && (flist[a] == u' ' || flist[a] == u'\t' || flist[a] == u':')) a++;
        while (b > a && (flist[b - 1] == u' ' || flist[b - 1] == u'\t' || flist[b - 1] == u':')) b--;
        if (a >= b) return HR_E_FAIL;
        ctx.has_filter = true;
        size_t cur = a;
        while (cur < b) {
            size_t col = flist.find(u':', cur);
            if (col == ustr::npos || col > b) col = b;
            ustr item = flist.substr(cur, col - cur);
            if (!item.empty()) ctx.wanted.push_back(item);
            cur = col + 1;
        }
        if (ctx.wanted.empty()) return HR_E_FAIL;
    }

    auto iter_cab = sp<BOOL (WINAPI *)(const WCHAR *, DWORD, sp_file_cb_t, void *)>("SetupIterateCabinetW");
    if (ctx.has_filter) {
        ctx.dry_run = true;
        BOOL pok = iter_cab(wc(cab), 0, cab_extract_cb, &ctx);
        if (!pok || ctx.failed || ctx.extracted_idx.size() != ctx.wanted.size()) return HR_E_FAIL;
        ctx.dry_run = false;
        ctx.extracted_idx.clear();
    }
    BOOL ok = iter_cab(wc(cab), 0, cab_extract_cb, &ctx);
    if (!ok || ctx.failed) return HR_E_FAIL;
    if (ctx.has_filter && ctx.extracted_idx.size() != ctx.wanted.size()) return HR_E_FAIL;
    return HR_S_OK;
}

WINAPI LONG tt_ExtractFilesA(const char *cab_name, const char *expand_dir, DWORD flags,
                             const char *file_list, void *lreserved, DWORD reserved)
{
    ustr cab, dir, flist;
    if (!cab_name || !expand_dir) return HR_E_INVALIDARG;
    if (!probe_astr(cab_name, cab) || !probe_astr(expand_dir, dir)) return HR_E_INVALIDARG;
    if (file_list && !probe_astr(file_list, flist)) return HR_E_INVALIDARG;
    return tt_ExtractFilesW(wc(cab), wc(dir), flags, file_list ? wc(flist) : nullptr, lreserved, reserved);
}

/* ------------------------------------------------------------------ Backup / FileSaveRestore */

bool is_safe_base_name(const ustr &b)
{
    if (b.empty() || b == u"." || b == u"..") return false;
    for (char16_t c : b) {
        if (c == u'\\' || c == u'/' || c == u':') return false;
    }
    return true;
}

ustr backup_ini_path(const ustr *dir, const ustr &base)
{
    ustr d = (dir && !dir->empty()) ? *dir : win_dir();
    return join_path(d, base + u".ini");
}

WINAPI LONG tt_AddDelBackupEntryW(const WCHAR *file_list, const WCHAR *backup_dir, const WCHAR *base_name, DWORD flags)
{
    std::vector<ustr> files;
    ustr bdir, bname;
    if (!file_list) return HR_S_OK;
    if (!probe_wmultisz(file_list, files)) return HR_E_INVALIDARG;
    if (files.empty()) return HR_S_OK;
    if (backup_dir && !probe_wstr(backup_dir, bdir)) return HR_E_INVALIDARG;
    if (!base_name || !probe_wstr(base_name, bname)) return HR_E_INVALIDARG;
    if (bname.empty()) return HR_S_OK;
    if (!is_safe_base_name(bname)) return HR_E_INVALIDARG;

    ustr ini = backup_ini_path(backup_dir ? &bdir : nullptr, bname);
    auto set_attr = k32<BOOL (WINAPI *)(const WCHAR *, DWORD)>("SetFileAttributesW");
    auto write_ini = k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *)>("WritePrivateProfileStringW");
    set_attr(wc(ini), 0x80 /* FILE_ATTRIBUTE_NORMAL */);
    static const char16_t sec[] = u"backup";
    static const char16_t val_add[] = u"-1,0,0,0,0,0,-1";
    const WCHAR *val = (flags & AADBE_ADD_ENTRY) ? (const WCHAR *)val_add : nullptr;
    if (flags & (AADBE_ADD_ENTRY | AADBE_DEL_ENTRY)) {
        for (const ustr &f : files) write_ini((const WCHAR *)sec, wc(f), val, wc(ini));   /* (recorded: no folder for it is no error) */
    }
    set_attr(wc(ini), 0x03 /* FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN */);
    return HR_S_OK;
}

WINAPI LONG tt_AddDelBackupEntryA(const char *file_list, const char *backup_dir, const char *base_name, DWORD flags)
{
    std::vector<ustr> files;
    ustr bdir, bname;
    if (!file_list) return HR_S_OK;
    if (!probe_amultisz(file_list, files)) return HR_E_INVALIDARG;
    if (files.empty()) return HR_S_OK;
    if (backup_dir && !probe_astr(backup_dir, bdir)) return HR_E_INVALIDARG;
    if (!base_name || !probe_astr(base_name, bname)) return HR_E_INVALIDARG;
    if (bname.empty()) return HR_S_OK;
    if (!is_safe_base_name(bname)) return HR_E_INVALIDARG;

    std::vector<WCHAR> wlist;
    for (const ustr &f : files) {
        wlist.insert(wlist.end(), f.begin(), f.end());
        wlist.push_back(0);
    }
    wlist.push_back(0);
    return tt_AddDelBackupEntryW(wlist.data(), backup_dir ? wc(bdir) : nullptr, wc(bname), flags);
}

WINAPI LONG tt_FileSaveMarkNotExistW(WCHAR *file_list, WCHAR *dir, WCHAR *base_name)
{
    return tt_AddDelBackupEntryW(file_list, dir, base_name, AADBE_DEL_ENTRY);
}
WINAPI LONG tt_FileSaveMarkNotExistA(char *file_list, char *dir, char *base_name)
{
    return tt_AddDelBackupEntryA(file_list, dir, base_name, AADBE_DEL_ENTRY);
}

/* Before overwriting f: if f is a leaf symlink strictly inside drive_c, unlink it so the copy
 * creates a regular file inside drive_c without touching the external target; if f is a regular
 * file, clear FILE_ATTRIBUTE_READONLY (never call SetFileAttributesW on a symlink). */
void prepare_overwrite_adv(const ustr &win, bool unlink_symlink)
{
    char *u = tt_win_to_unix(u8(win).c_str());
    if (!u) return;
    struct stat st;
    if (!lstat(u, &st)) {
        if (S_ISLNK(st.st_mode)) {
            struct stat ts{};
            if (unlink_symlink && (stat(u, &ts) != 0 || !S_ISDIR(ts.st_mode)) &&
                tt_in_drive_c_w(wc(win), true) && unlink(u) == 0)
                tt_ci_cache_invalidate_dir(u);
        } else if (S_ISREG(st.st_mode)) {
            if (!(st.st_mode & 0200) && tt_in_drive_c_w(wc(win), true)) chmod(u, (st.st_mode | 0200) & 07777);
            k32<BOOL (WINAPI *)(const WCHAR *, DWORD)>("SetFileAttributesW")(wc(win), 0x80);
        }
    }
    free(u);
}

LONG file_save_restore_impl(const std::vector<ustr> *files, const ustr *dir, const ustr &base, DWORD flags)
{
    if (!is_safe_base_name(base)) return HR_E_INVALIDARG;
    ustr bdir = (dir && !dir->empty()) ? *dir : win_dir();
    make_dirs_w(bdir);
    ustr ini = join_path(bdir, base + u".ini");
    auto set_attr = k32<BOOL (WINAPI *)(const WCHAR *, DWORD)>("SetFileAttributesW");
    auto write_ini = k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *)>("WritePrivateProfileStringW");
    auto get_ini = k32<DWORD (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, DWORD, const WCHAR *)>("GetPrivateProfileStringW");
    auto copy_file = tt_copy_file_over;
    auto del_file = k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW");
    static const char16_t sec[] = u"backup";
    static const char16_t marker_new[] = u"-1,0,0,0,0,0,-1";

    set_attr(wc(ini), 0x80);

    if (!(flags & IE4_RESTORE)) {
        if (!files || files->empty()) { set_attr(wc(ini), 0x03); return HR_S_OK; }
        LONG hr = HR_S_OK;
        uint32_t id = 1;   /* the next free number: the ones before are other programs' backups */
        for (const ustr &f : *files) {
            if (path_exists(f)) {
                ustr bak;
                BOOL ok;
                do bak = join_path(bdir, base + u"_" + msi::itos((int)id++) + u".bak");
                while (!(ok = copy_file(wc(f), wc(bak), TRUE)) && last_err() == 80 /* ERROR_FILE_EXISTS */);
                if (ok && !write_ini((const WCHAR *)sec, wc(f), wc(bak), wc(ini))) { del_file(wc(bak)); ok = FALSE; }
                if (!ok) { set_attr(wc(ini), 0x03); return HR_E_FAIL; }
            } else if (flags & IE4_BACKNEW) {
                if (!write_ini((const WCHAR *)sec, wc(f), (const WCHAR *)marker_new, wc(ini))) hr = HR_E_FAIL;
            }
        }
        set_attr(wc(ini), 0x03);
        return hr;
    }

    /* Restore mode: preserve backup file and INI entry if copy/delete fails. */
    std::vector<ustr> targets;
    if (files && !files->empty()) {
        targets = *files;
    } else {
        DWORD cap = 4096;
        std::unique_ptr<WCHAR[]> keys;
        DWORD n = 0;
        for (;;) {
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)cap, sizeof(WCHAR), &bytes) || !tt::can_alloc_hw(bytes))
                return HR_E_OUTOFMEMORY;
            keys.reset(new (std::nothrow) WCHAR[cap]());
            if (!keys) return HR_E_OUTOFMEMORY;
            n = get_ini((const WCHAR *)sec, nullptr, (const WCHAR *)u"", keys.get(), cap, wc(ini));
            if (n < cap - 2u || cap == UINT32_MAX) break;
            cap = cap <= UINT32_MAX / 2u ? cap * 2u : UINT32_MAX;
        }
        size_t i = 0;
        while (i < n && keys[i]) {
            ustr k = wz(keys.get() + i);
            if (!k.empty()) targets.push_back(k);
            i += k.size() + 1;
        }
    }
    LONG hr = HR_S_OK;
    for (const ustr &f : targets) {
        DWORD vcap = MAX_PATH_ * 2;
        std::unique_ptr<WCHAR[]> val_dyn;
        WCHAR val_sbo[MAX_PATH_ * 2] = {};
        WCHAR *val = val_sbo;
        DWORD n = get_ini((const WCHAR *)sec, wc(f), (const WCHAR *)u"", val, vcap, wc(ini));
        while (n >= vcap - 1u && vcap < UINT32_MAX) {
            DWORD next_cap = vcap <= UINT32_MAX / 2u ? vcap * 2u : UINT32_MAX;
            size_t bytes = 0;
            if (!tt::checked_mul((size_t)next_cap, sizeof(WCHAR), &bytes) || !tt::can_alloc_hw(bytes))
                return HR_E_OUTOFMEMORY;
            val_dyn.reset(new (std::nothrow) WCHAR[next_cap]());
            if (!val_dyn) return HR_E_OUTOFMEMORY;
            val = val_dyn.get();
            vcap = next_cap;
            n = get_ini((const WCHAR *)sec, wc(f), (const WCHAR *)u"", val, vcap, wc(ini));
        }
        if (!n) continue;
        ustr v = wz(val);
        bool entry_done = true;
        if (v == u"-1,0,0,0,0,0,-1") {
            if (!(flags & IE4_NODELETENEW) && path_exists(f)) {
                prepare_overwrite_adv(f, false);
                if (!del_file(wc(f))) { hr = HR_E_FAIL; entry_done = false; }
            }
        } else if (path_exists(v)) {
            prepare_overwrite_adv(f, true);
            if (copy_file(wc(v), wc(f), FALSE)) {
                del_file(wc(v));
            } else {
                hr = HR_E_FAIL;
                entry_done = false;
            }
        }
        if (entry_done) write_ini((const WCHAR *)sec, wc(f), nullptr, wc(ini));
    }
    set_attr(wc(ini), 0x03);
    return hr;
}

WINAPI LONG tt_FileSaveRestoreW(HANDLE hdlg, WCHAR *file_list, WCHAR *dir, WCHAR *base_name, DWORD flags)
{
    (void)hdlg;
    std::vector<ustr> files;
    ustr bdir, bname;
    if (file_list && !probe_wmultisz(file_list, files)) return HR_E_INVALIDARG;
    if (dir && !probe_wstr(dir, bdir)) return HR_E_INVALIDARG;
    if (base_name && !probe_wstr(base_name, bname)) return HR_E_INVALIDARG;
    if (bname.empty()) {
        if (!flags) tt_set_last_error(ERR_FILE_NOT_FOUND);
        return HR_S_OK;
    }
    if (!is_safe_base_name(bname)) return HR_E_INVALIDARG;
    return file_save_restore_impl(file_list ? &files : nullptr, dir ? &bdir : nullptr, bname, flags);
}

WINAPI LONG tt_FileSaveRestoreA(HANDLE hdlg, char *file_list, char *dir, char *base_name, DWORD flags)
{
    (void)hdlg;
    std::vector<ustr> files;
    ustr bdir, bname;
    if (file_list && !probe_amultisz(file_list, files)) return HR_E_INVALIDARG;
    if (dir && !probe_astr(dir, bdir)) return HR_E_INVALIDARG;
    if (base_name && !probe_astr(base_name, bname)) return HR_E_INVALIDARG;
    if (bname.empty()) {
        if (!flags) tt_set_last_error(ERR_FILE_NOT_FOUND);
        return HR_S_OK;
    }
    if (!is_safe_base_name(bname)) return HR_E_INVALIDARG;
    return file_save_restore_impl(file_list ? &files : nullptr, dir ? &bdir : nullptr, bname, flags);
}

WINAPI LONG tt_FileSaveRestoreOnINFW(HANDLE hwnd, const WCHAR *title, const WCHAR *inf_file, const WCHAR *section,
                                     const WCHAR *backup_dir, const WCHAR *base_file, DWORD flags)
{
    (void)hwnd; (void)title;
    ustr inf, sec, bdir, bname;
    if (!inf_file || !base_file) return HR_E_INVALIDARG;
    if (!probe_wstr(inf_file, inf) || !probe_wstr(base_file, bname) || inf.empty()) return HR_E_INVALIDARG;
    if (section && !probe_wstr(section, sec)) return HR_E_INVALIDARG;
    if (backup_dir && !probe_wstr(backup_dir, bdir)) return HR_E_INVALIDARG;
    if (sec.empty()) sec = u"DefaultInstall";

    void *hinf = sp<void *(WINAPI *)(const WCHAR *, const WCHAR *, UINT, UINT *)>("SetupOpenInfFileW")(
        wc(inf), nullptr, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
    if (hinf == (void *)-1) {
        DWORD e = last_err();
        if (!e) e = ERR_FILE_NOT_FOUND;
        tt_set_last_error(e);
        return hr_from_w32(e);
    }
    if (!is_safe_base_name(bname)) {
        sp<void (WINAPI *)(void *)>("SetupCloseInfFile")(hinf);
        return HR_E_INVALIDARG;
    }

    std::vector<ustr> files;
    auto find_first = sp<BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, INFCONTEXT_ *)>("SetupFindFirstLineW");
    auto find_next = sp<BOOL (WINAPI *)(INFCONTEXT_ *, INFCONTEXT_ *)>("SetupFindNextLine");
    auto find_match = sp<BOOL (WINAPI *)(INFCONTEXT_ *, const WCHAR *, INFCONTEXT_ *)>("SetupFindNextMatchLineW");
    auto field_cnt = sp<DWORD (WINAPI *)(INFCONTEXT_ *)>("SetupGetFieldCount");
    auto get_target = sp<BOOL (WINAPI *)(void *, INFCONTEXT_ *, const WCHAR *, WCHAR *, DWORD, DWORD *)>("SetupGetTargetPathW");

    const char16_t *directives[2] = { u"CopyFiles", u"DelFiles" };
    for (int di = 0; di < 2; di++) {
        INFCONTEXT_ c = {};
        if (find_first(hinf, wc(sec), (const WCHAR *)directives[di], &c)) {
            do {
                DWORD fc = field_cnt(&c);
                for (DWORD i = 1; i <= fc; i++) {
                    ustr fsec;
                    if (!get_inf_field(&c, i, fsec) || fsec.empty()) continue;
                    WCHAR tdir[MAX_PATH_] = {};
                    if (!get_target(hinf, nullptr, wc(fsec), tdir, MAX_PATH_, nullptr)) continue;
                    ustr td = wz(tdir);
                    INFCONTEXT_ fc_ctx = {};
                    if (find_first(hinf, wc(fsec), nullptr, &fc_ctx)) {
                        do {
                            ustr dst_fn;
                            if (get_inf_field(&fc_ctx, 1, dst_fn) && !dst_fn.empty())
                                files.push_back(join_path(td, dst_fn));
                        } while (find_next(&fc_ctx, &fc_ctx));
                    }
                }
            } while (find_match(&c, (const WCHAR *)directives[di], &c));
        }
    }
    sp<void (WINAPI *)(void *)>("SetupCloseInfFile")(hinf);
    return file_save_restore_impl(&files, backup_dir ? &bdir : nullptr, bname, flags);
}

WINAPI LONG tt_FileSaveRestoreOnINFA(HANDLE hwnd, const char *title, const char *inf_file, const char *section,
                                     const char *backup_dir, const char *base_file, DWORD flags)
{
    ustr t, inf, sec, bdir, bname;
    if (!inf_file || !base_file) return HR_E_INVALIDARG;
    if (title && !probe_astr(title, t)) return HR_E_INVALIDARG;
    if (!probe_astr(inf_file, inf) || !probe_astr(base_file, bname)) return HR_E_INVALIDARG;
    if (section && !probe_astr(section, sec)) return HR_E_INVALIDARG;
    if (backup_dir && !probe_astr(backup_dir, bdir)) return HR_E_INVALIDARG;
    return tt_FileSaveRestoreOnINFW(hwnd, title ? wc(t) : nullptr, wc(inf), section ? wc(sec) : nullptr,
                                    backup_dir ? wc(bdir) : nullptr, wc(bname), flags);
}

/* ------------------------------------------------------------------ Process / OCX / PerUser helpers */

LONG launch_exe_w(const ustr &cmd, const ustr *dir, HANDLE *ph_exe)
{
    if (ph_exe) {
        if (!tt_mem_writable(ph_exe, sizeof(HANDLE))) return HR_E_INVALIDARG;
        *ph_exe = nullptr;
    }
    if (dir && !dir->empty()) {
        DWORD attr = k32<DWORD (WINAPI *)(const WCHAR *)>("GetFileAttributesW")(wc(*dir));
        if (attr == 0xFFFFFFFFu || !(attr & 0x10u /* FILE_ATTRIBUTE_DIRECTORY */))
            return hr_from_w32(267 /* ERROR_DIRECTORY */);
    }
    size_t cmd_n = 0;
    std::vector<WCHAR> cmd_buf;
    if (!tt::checked_add(cmd.size(), (size_t)1, &cmd_n) || !tt::try_vec_grow(cmd_buf, cmd_n))
        return HR_E_OUTOFMEMORY;
    cmd_buf.resize(cmd_n);
    memcpy(cmd_buf.data(), cmd.c_str(), cmd_n * sizeof(WCHAR));
    STARTUPINFOW_ si = {};
    si.cb = sizeof(si);
    PROCESS_INFORMATION_ pi = {};
    if (!k32<BOOL (WINAPI *)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *)>("CreateProcessW")(
            nullptr, cmd_buf.data(), nullptr, nullptr, FALSE, 0x04000200U /* CREATE_DEFAULT_ERROR_MODE | CREATE_NEW_PROCESS_GROUP */,
            nullptr, (dir && !dir->empty()) ? wc(*dir) : nullptr, &si, &pi)) {
        return hr_from_w32(last_err());
    }
    k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(pi.hThread);
    if (ph_exe) {
        *ph_exe = pi.hProcess;
        return HR_S_ASYNCHRONOUS;
    }
    k32<DWORD (WINAPI *)(HANDLE, DWORD)>("WaitForSingleObject")(pi.hProcess, 0xFFFFFFFFU);
    k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(pi.hProcess);
    return HR_S_OK;
}

LONG do_ocx_reg(HANDLE hmod, bool do_reg, const ustr &flags, const ustr &param)
{
    auto get_proc = k32<void *(WINAPI *)(HANDLE, const char *)>("GetProcAddress");
    typedef LONG (WINAPI *reg_fn_t)(void);
    typedef LONG (WINAPI *inst_fn_t)(BOOL, const WCHAR *);
    bool call_reg, call_inst;
    {
        ustr fl = fold(trim_ws(flags));
        call_reg = (fl.find(u'n') == ustr::npos);
        call_inst = (fl.find(u'i') != ustr::npos || fl.find(u'n') != ustr::npos);
    }

    LONG hr = HR_S_OK;
    tt::UnwindUndo ole_undo(nullptr, [](void *p) {
        if (p) if (auto f = (void (WINAPI *)(void))tt_builtin_lookup("ole32", "OleUninitialize")) f();
    });
    tt_ole_scope ole;
    if (ole.in) ole_undo.held((void *)1);
    if (call_reg) {
        reg_fn_t fn = (reg_fn_t)get_proc(hmod, do_reg ? "DllRegisterServer" : "DllUnregisterServer");
        if (!fn || !tt_code_callable((const void *)fn)) hr = HR_E_FAIL;
        else { tt::AppCall app; hr = fn(); }
    }
    if (hr >= 0 && call_inst) {
        inst_fn_t fn = (inst_fn_t)get_proc(hmod, "DllInstall");
        if (!fn || !tt_code_callable((const void *)fn)) hr = HR_E_FAIL;
        else if (param.empty()) {
            tt::AppCall app;
            hr = fn(do_reg ? TRUE : FALSE, nullptr);
        } else {
            size_t nbytes = (param.size() + 1) * sizeof(WCHAR);
            WCHAR *gparam = (WCHAR *)tt_heap_alloc(nbytes, false);
            if (!gparam) hr = (LONG)0x8007000Eu /* E_OUTOFMEMORY */;
            else {
                memcpy(gparam, wc(param), nbytes);
                tt::UnwindUndo p_undo(gparam, tt_heap_free);
                { tt::AppCall app; hr = fn(do_reg ? TRUE : FALSE, gparam); }
                p_undo.end();
                tt_heap_free(gparam);
            }
        }
    }
    ole_undo.end();
    return hr;
}

[[gnu::noinline]] LONG load_and_reg_ocx(const ustr &file, bool do_reg, const ustr &flags, const ustr &param)
{
    HANDLE hm = k32<HANDLE (WINAPI *)(const WCHAR *, HANDLE, DWORD)>("LoadLibraryExW")(wc(file), nullptr, 8 /* LOAD_WITH_ALTERED_SEARCH_PATH */);
    if (!hm) return HR_E_FAIL;
    tt::UnwindUndo lib_undo(hm, [](void *p) {
        if (p) k32<BOOL (WINAPI *)(HANDLE)>("FreeLibrary")(p);
    });
    LONG hr = do_ocx_reg(hm, do_reg, flags, param);
    lib_undo.end();
    k32<BOOL (WINAPI *)(HANDLE)>("FreeLibrary")(hm);
    return hr;
}

WINAPI LONG tt_RegisterOCX(HANDLE hwnd, HANDLE hinst, const char *cmdline, INT show)
{
    (void)hwnd; (void)hinst; (void)show;
    struct RegArgs { ustr file, flags, param; };
    tt::Box<RegArgs> args;
    if (!args) return HR_E_OUTOFMEMORY;
    {
        ustr cmd;
        if (!cmdline || !probe_astr(cmdline, cmd) || cmd.empty()) return HR_E_FAIL;
        size_t pos = 0;
        bool hf = false, hfl = false, hp = false;
        next_param(cmd, pos, u',', true, args->file, hf);
        next_param(cmd, pos, u',', true, args->flags, hfl);
        next_param(cmd, pos, u',', true, args->param, hp);
        if (!hf) return HR_E_FAIL;
    }

    return load_and_reg_ocx(args->file, true, args->flags, args->param);
}

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static const char16_t kActiveSetupKey[] = u"SOFTWARE\\Microsoft\\Active Setup\\Installed Components";

static LONG set_per_user_sec_values_w_snap(const PERUSERSECTIONW_ &s)
{
    ustr guid;
    size_t n = 0;
    while (n < 59 && s.szGUID[n]) n++;
    guid.assign((const char16_t *)s.szGUID, n);
    if (guid.empty()) return HR_S_OK;

    auto reg_create = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *)>("RegCreateKeyExW");
    auto reg_query = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("RegQueryValueExW");
    auto reg_set = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)>("RegSetValueExW");
    auto reg_close = adv<LONG (WINAPI *)(HKEY)>("RegCloseKey");

    HKEY setup = nullptr, gkey = nullptr;
    if (reg_create(HKLM_, (const WCHAR *)kActiveSetupKey, 0, nullptr, 0, 0x20006 /* KEY_WRITE */, nullptr, &setup, nullptr) != 0)
        return HR_E_FAIL;
    if (reg_create(setup, wc(guid), 0, nullptr, 0, 0xF003F /* KEY_ALL_ACCESS */, nullptr, &gkey, nullptr) != 0) {
        reg_close(setup);
        return HR_E_FAIL;
    }
    auto get_sz = [&](const char16_t *vname, ustr &out) -> bool {
        DWORD tp = 0, cb = 0;
        if (reg_query(gkey, vname ? (const WCHAR *)vname : nullptr, nullptr, &tp, nullptr, &cb) != 0 ||
            (tp != 1 && tp != 2) || cb < sizeof(WCHAR)) return false;
        size_t nch = 0;
        if (!tt::checked_add((size_t)(cb / sizeof(WCHAR)), (size_t)1, &nch)) return false;
        std::vector<WCHAR> buf;
        if (!tt::try_vec_grow(buf, nch)) return false;
        buf.assign(nch, 0);
        if (reg_query(gkey, vname ? (const WCHAR *)vname : nullptr, nullptr, &tp, (BYTE *)buf.data(), &cb) != 0) return false;
        size_t len = 0;
        while (len < buf.size() && buf[len]) len++;
        if (!tt::try_str_reserve(out, len)) return false;
        out.assign((const char16_t *)buf.data(), len);
        return true;
    };
    auto set_ustr = [&](const char16_t *vname, const ustr &sv) {
        reg_set(gkey, vname ? (const WCHAR *)vname : nullptr, 0, 1 /* REG_SZ */,
                (const BYTE *)sv.c_str(), (DWORD)((sv.size() + 1) * sizeof(WCHAR)));
    };
    auto set_sz = [&](const char16_t *vname, const WCHAR *arr, size_t cap) {
        size_t l = 0;
        while (l < cap && arr[l]) l++;
        if (l > 0) set_ustr(vname, ustr((const char16_t *)arr, l));
    };
    bool do_rollback = false;
    if (s.bRollback) {
        ustr old_ver, old_disp, old_loc, old_stub;
        if (get_sz(u"Version", old_ver) && !old_ver.empty()) {
            size_t vl = 0; while (vl < 32 && s.szVersion[vl]) vl++;
            ustr new_ver((const char16_t *)s.szVersion, vl);
            auto parse_ver = [](const ustr &v, DWORD p[4]) {
                p[0] = p[1] = p[2] = p[3] = 0;
                int idx = 0;
                for (char16_t c : v) {
                    if (c == u',' || c == u'.') { if (++idx >= 4) break; }
                    else if (c >= u'0' && c <= u'9') p[idx] = p[idx] * 10 + (DWORD)(c - u'0');
                }
            };
            DWORD ov[4], nv[4];
            parse_ver(old_ver, ov); parse_ver(new_ver, nv);
            int cmp = 0;
            for (int i = 0; i < 4 && !cmp; i++) cmp = (nv[i] > ov[i]) ? 1 : (nv[i] < ov[i] ? -1 : 0);
            if (cmp > 0) {
                do_rollback = true;
                if (get_sz(nullptr, old_disp)) set_ustr(u"OldDisplayName", old_disp);
                if (get_sz(u"Locale", old_loc)) set_ustr(u"OldLocale", old_loc);
                if (get_sz(u"StubPath", old_stub)) set_ustr(u"OldStubPath", old_stub);
                set_ustr(u"OldVersion", old_ver);
            }
        }
    }
    if (do_rollback) {
        set_sz(u"RealStubPath", s.szStub, MAX_PATH_ * 4);
        set_ustr(u"StubPath", ustr(u"rundll32.exe advpack.dll,UserInstStubWrapper ") + guid);
    } else {
        set_sz(u"StubPath", s.szStub, MAX_PATH_ * 4);
    }
    set_sz(u"Version", s.szVersion, 32);
    set_sz(u"Locale", s.szLocale, 10);
    set_sz(u"ComponentID", s.szCompID, 128);
    set_sz(nullptr, s.szDispName, 128);
    DWORD inst = s.dwIsInstalled;
    reg_set(gkey, (const WCHAR *)u"IsInstalled", 0, 4 /* REG_DWORD */, (const BYTE *)&inst, sizeof(DWORD));
    reg_close(gkey);
    reg_close(setup);
    return HR_S_OK;
}

WINAPI LONG tt_SetPerUserSecValuesW(PERUSERSECTIONW_ *pu)
{
    PERUSERSECTIONW_ *raw = (PERUSERSECTIONW_ *)malloc(sizeof(*raw));
    if (!raw) return HR_E_OUTOFMEMORY;
    if (!pu || !tt_peek_copy(raw, pu, sizeof(*raw))) {
        free(raw);
        ULONG_PTR info[2] = { 0, (ULONG_PTR)pu };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return HR_E_INVALIDARG;
    }
    tt::Malloc<PERUSERSECTIONW_> snap(raw);
    return set_per_user_sec_values_w_snap(*snap.get());
}

WINAPI LONG tt_SetPerUserSecValuesA(PERUSERSECTIONA_ *pu)
{
    PERUSERSECTIONA_ *raw = (PERUSERSECTIONA_ *)malloc(sizeof(*raw));
    if (!raw) return HR_E_OUTOFMEMORY;
    if (!pu || !tt_peek_copy(raw, pu, sizeof(*raw))) {
        free(raw);
        ULONG_PTR info[2] = { 0, (ULONG_PTR)pu };
        tt_RaiseException(0xC0000005u /* STATUS_ACCESS_VIOLATION */, 0, 2, info);
        return HR_E_INVALIDARG;
    }
    tt::Malloc<PERUSERSECTIONA_> pa(raw);
    tt::Malloc<PERUSERSECTIONW_> pw((PERUSERSECTIONW_ *)calloc(1, sizeof(PERUSERSECTIONW_)));
    if (!pw) return HR_E_OUTOFMEMORY;
    auto cvt = [](const char *src, size_t cap, WCHAR *dst) {
        size_t n = 0;
        while (n < cap && src[n]) n++;
        ustr u = ansi_to_u16(std::string(src, n).c_str());
        size_t cp = std::min(u.size(), cap - 1);
        memcpy(dst, u.c_str(), cp * sizeof(WCHAR));
        dst[cp] = 0;
    };
    const PERUSERSECTIONA_ &a = *pa.get();
    PERUSERSECTIONW_ &w = *pw.get();
    cvt(a.szGUID, 59, w.szGUID);
    cvt(a.szDispName, 128, w.szDispName);
    cvt(a.szLocale, 10, w.szLocale);
    cvt(a.szStub, MAX_PATH_ * 4, w.szStub);
    cvt(a.szVersion, 32, w.szVersion);
    cvt(a.szCompID, 128, w.szCompID);
    w.dwIsInstalled = a.dwIsInstalled;
    w.bRollback = a.bRollback;
    return set_per_user_sec_values_w_snap(w);
}

WINAPI LONG tt_advpack_user_inst_wrapper_w(HANDLE hwnd, HANDLE hinst, WCHAR *parms, INT show)
{
    (void)hwnd; (void)hinst; (void)show;
    ustr guid;
    if (!parms || !probe_wstr(parms, guid) || guid.empty()) return HR_E_INVALIDARG;

    auto reg_open = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *)>("RegOpenKeyExW");
    auto reg_query = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("RegQueryValueExW");
    auto reg_close = adv<LONG (WINAPI *)(HKEY)>("RegCloseKey");

    HKEY setup = nullptr, gkey = nullptr;
    if (reg_open(HKLM_, (const WCHAR *)kActiveSetupKey, 0, 0x20019, &setup) != 0) return HR_S_OK;
    if (reg_open(setup, wc(guid), 0, 0x20019, &gkey) != 0) { reg_close(setup); return HR_S_OK; }

    DWORD type = 0, sz = 0;
    LONG hr = HR_S_OK;
    if (reg_query(gkey, (const WCHAR *)u"RealStubPath", nullptr, &type, nullptr, &sz) == 0 &&
        (type == 1 /* REG_SZ */ || type == 2 /* REG_EXPAND_SZ */) && sz >= sizeof(WCHAR)) {
        size_t nch = (size_t)sz / sizeof(WCHAR) + 2;
        std::unique_ptr<WCHAR[]> buf(new (std::nothrow) WCHAR[nch]());
        if (buf && reg_query(gkey, (const WCHAR *)u"RealStubPath", nullptr, &type, (BYTE *)buf.get(), &sz) == 0 &&
            (type == 1 || type == 2) && sz >= sizeof(WCHAR) && buf[0]) {
            buf[std::min<size_t>(sz / sizeof(WCHAR), nch - 1)] = 0;
            ustr cmd = wz(buf.get());
            if (type == 2 /* REG_EXPAND_SZ */) {
                auto exp = k32<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>("ExpandEnvironmentStringsW");
                DWORD need = exp(wc(cmd), nullptr, 0);
                if (need > 0) {
                    std::unique_ptr<WCHAR[]> eb(new (std::nothrow) WCHAR[need]());
                    DWORD got = eb ? exp(wc(cmd), eb.get(), need) : 0;
                    if (got > 0 && got <= need) cmd = wz(eb.get());
                }
            }
            hr = launch_exe_w(cmd, nullptr, nullptr);
        }
    }
    reg_close(gkey);
    reg_close(setup);
    return hr;
}

WINAPI LONG tt_advpack_user_inst_wrapper_a(HANDLE hwnd, HANDLE hinst, char *parms, INT show)
{
    ustr g;
    if (!parms || !probe_astr(parms, g)) return HR_E_INVALIDARG;
    return tt_advpack_user_inst_wrapper_w(hwnd, hinst, (WCHAR *)wc(g), show);
}

WINAPI LONG tt_advpack_user_uninst_wrapper_w(HANDLE hwnd, HANDLE hinst, WCHAR *parms, INT show)
{
    (void)hwnd; (void)hinst; (void)show;
    ustr guid;
    if (!parms || !probe_wstr(parms, guid) || guid.empty() || guid.find(u'\\') != guid.npos) return HR_E_INVALIDARG;   /* ("\": all components) */

    auto reg_open = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *)>("RegOpenKeyExW");
    auto reg_query = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("RegQueryValueExW");
    auto reg_close = adv<LONG (WINAPI *)(HKEY)>("RegCloseKey");
    auto reg_del = adv<LONG (WINAPI *)(HKEY, const WCHAR *)>("RegDeleteTreeW");

    HKEY setup = nullptr, gkey = nullptr;
    if (reg_open(HKLM_, (const WCHAR *)kActiveSetupKey, 0, 0x20019, &setup) != 0) return HR_S_OK;
    if (reg_open(setup, wc(guid), 0, 0x20019, &gkey) != 0) { reg_close(setup); return HR_S_OK; }

    DWORD type = 0, sz = 0;
    LONG hr = HR_S_OK;
    if (reg_query(gkey, (const WCHAR *)u"RealStubPath", nullptr, &type, nullptr, &sz) == 0 &&
        (type == 1 /* REG_SZ */ || type == 2 /* REG_EXPAND_SZ */) && sz >= sizeof(WCHAR)) {
        size_t nch = (size_t)sz / sizeof(WCHAR) + 2;
        std::unique_ptr<WCHAR[]> buf(new (std::nothrow) WCHAR[nch]());
        if (buf && reg_query(gkey, (const WCHAR *)u"RealStubPath", nullptr, &type, (BYTE *)buf.get(), &sz) == 0 &&
            (type == 1 || type == 2) && sz >= sizeof(WCHAR) && buf[0]) {
            buf[std::min<size_t>(sz / sizeof(WCHAR), nch - 1)] = 0;
            ustr cmd = wz(buf.get());
            if (type == 2 /* REG_EXPAND_SZ */) {
                auto exp = k32<DWORD (WINAPI *)(const WCHAR *, WCHAR *, DWORD)>("ExpandEnvironmentStringsW");
                DWORD need = exp(wc(cmd), nullptr, 0);
                if (need > 0) {
                    std::unique_ptr<WCHAR[]> eb(new (std::nothrow) WCHAR[need]());
                    DWORD got = eb ? exp(wc(cmd), eb.get(), need) : 0;
                    if (got > 0 && got <= need) cmd = wz(eb.get());
                }
            }
            hr = launch_exe_w(cmd, nullptr, nullptr);
        }
    }
    reg_close(gkey);
    reg_close(setup);
    /* Remove per-user Active Setup entry under HKCU */
    ustr cu_path = ustr(kActiveSetupKey) + u"\\" + guid;
    reg_del(HKCU_, wc(cu_path));
    return hr;
}

WINAPI LONG tt_advpack_user_uninst_wrapper_a(HANDLE hwnd, HANDLE hinst, char *parms, INT show)
{
    ustr g;
    if (!parms || !probe_astr(parms, g)) return HR_E_INVALIDARG;
    return tt_advpack_user_uninst_wrapper_w(hwnd, hinst, (WCHAR *)wc(g), show);
}

/* ------------------------------------------------------------------ Advanced INF install engine */

struct AdvInstallInfo {
    void *hinf = (void *)-1;
    ustr inf_path;
    ustr inf_filename;
    ustr install_sec;
    ustr working_dir;
    DWORD flags = 0;
    std::vector<DWORD> ldids;
};

template <class Fn>
LONG iterate_sec_fields(void *hinf, const ustr &sec, const ustr &key, Fn &&fn)
{
    auto find_first = sp<BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, INFCONTEXT_ *)>("SetupFindFirstLineW");
    auto find_match = sp<BOOL (WINAPI *)(INFCONTEXT_ *, const WCHAR *, INFCONTEXT_ *)>("SetupFindNextMatchLineW");
    auto field_cnt = sp<DWORD (WINAPI *)(INFCONTEXT_ *)>("SetupGetFieldCount");
    INFCONTEXT_ ctx = {};
    if (!find_first(hinf, wc(sec), wc(key), &ctx)) return HR_S_OK;
    do {
        DWORD count = field_cnt(&ctx);
        for (DWORD i = 1; i <= count; i++) {
            ustr fld;
            if (!get_inf_field(&ctx, i, fld)) return HR_E_FAIL;
            LONG hr = fn(fld);
            if (hr != HR_S_OK) return hr;
        }
    } while (find_match(&ctx, wc(key), &ctx));
    return HR_S_OK;
}

LONG adv_install_init(const ustr &inf_in, const ustr *sec_in, const ustr *wdir_in, DWORD flags, AdvInstallInfo &info, bool search_wdir = true)
{
    size_t sl = inf_in.find_last_of(u"\\/");
    info.inf_filename = (sl == ustr::npos) ? inf_in : inf_in.substr(sl + 1);
    info.install_sec = (sec_in && !sec_in->empty()) ? *sec_in : u"DefaultInstall";

    if (sl != ustr::npos) {
        info.working_dir = inf_in.substr(0, sl);
    } else if (!search_wdir) {
        info.working_dir = join_path(win_dir(), u"INF");
    } else if (wdir_in && !wdir_in->empty()) {
        info.working_dir = *wdir_in;
    } else {
        ustr cd = cur_dir();
        if (path_exists(join_path(cd, inf_in))) info.working_dir = cd;
        else info.working_dir = join_path(win_dir(), u"INF");
    }
    info.inf_path = join_path(info.working_dir, info.inf_filename);
    /* Bare names with !search_wdir (RunSetupCommand) go straight to SetupOpenInfFileW (%windir%\inf then system32). */
    const ustr &open_path = (sl != ustr::npos || !search_wdir) ? inf_in : info.inf_path;

    info.hinf = sp<void *(WINAPI *)(const WCHAR *, const WCHAR *, UINT, UINT *)>("SetupOpenInfFileW")(
        wc(open_path), nullptr, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
    if (info.hinf == (void *)-1) return adv_hr(last_err());
    set_ldids(info.hinf, &info.install_sec, &info.working_dir, &info.ldids);
    info.flags = flags;
    return HR_S_OK;
}

void adv_install_cleanup(AdvInstallInfo &info)
{
    if (info.hinf && info.hinf != (void *)-1) {
        clear_ldids(info.hinf, info.ldids);
        info.ldids.clear();
        sp<void (WINAPI *)(void *)>("SetupCloseInfFile")(info.hinf);
        info.hinf = (void *)-1;
    }
}

LONG adv_install_run(AdvInstallInfo &info)
{
    auto find_first = sp<BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, INFCONTEXT_ *)>("SetupFindFirstLineW");
    auto find_next = sp<BOOL (WINAPI *)(INFCONTEXT_ *, INFCONTEXT_ *)>("SetupFindNextLine");
    auto get_int = sp<BOOL (WINAPI *)(INFCONTEXT_ *, DWORD, INT *)>("SetupGetIntField");

    /* 1. SetupAPI-level install (files + registry/ini/regsvr) */
    void *qctx = sp<void *(WINAPI *)(HANDLE, HANDLE, UINT, DWORD, void *)>("SetupInitDefaultQueueCallbackEx")(
        nullptr, (HANDLE)-1, 0, 0, nullptr);
    if (!qctx) return adv_hr(last_err());
    auto inst_sec = sp<BOOL (WINAPI *)(HANDLE, void *, const WCHAR *, UINT, HKEY, const WCHAR *, UINT, sp_file_cb_t, void *, void *, void *)>("SetupInstallFromInfSectionW");
    auto def_cb = sp<sp_file_cb_t>("SetupDefaultQueueCallbackW");
    BOOL ok = inst_sec(nullptr, info.hinf, wc(info.install_sec), SPINST_FILES, nullptr, wc(info.working_dir),
                       SP_COPY_NEWER_OR_SAME, def_cb, qctx, nullptr, nullptr);
    DWORD e = ok ? 0 : last_err();
    sp<void (WINAPI *)(void *)>("SetupTermDefaultQueueCallback")(qctx);
    if (!ok) return adv_hr(e);

    if (!inst_sec(nullptr, info.hinf, wc(info.install_sec), SPINST_INIFILES | SPINST_REGISTRY | SPINST_REGSVR,
                  HKLM_, nullptr, 0, nullptr, nullptr, nullptr, nullptr))
        return adv_hr(last_err());

    /* 2. CheckAdminRights */
    INFCONTEXT_ c = {};
    if (find_first(info.hinf, wc(info.install_sec), (const WCHAR *)u"CheckAdminRights", &c)) {
        INT chk = 0;
        if (get_int(&c, 1, &chk) && chk == 1 && !tt_IsNTAdmin(0, nullptr)) return HR_E_FAIL;
    }

    /* 3. RunPreSetupCommands */
    auto run_cmds = [&](const ustr &cmd_sec) -> LONG {
        INFCONTEXT_ cc = {};
        if (!find_first(info.hinf, wc(cmd_sec), nullptr, &cc)) return HR_S_OK;
        LONG hr = HR_S_OK;
        do {
            ustr line;
            if (!get_inf_line_text(&cc, nullptr, nullptr, nullptr, line) || line.empty()) continue;
            if (launch_exe_w(line, &info.working_dir, nullptr) != HR_S_OK) hr = HR_E_FAIL;
        } while (find_next(&cc, &cc));
        return hr;
    };
    LONG hr = iterate_sec_fields(info.hinf, info.install_sec, u"RunPreSetupCommands", run_cmds);
    if (hr != HR_S_OK) return hr;

    /* 4. RegisterOCXs / UnRegisterOCXs */
    auto reg_ocxs = [&](const ustr &ocx_sec, bool do_reg) -> LONG {
        INFCONTEXT_ cc = {};
        if (!find_first(info.hinf, wc(ocx_sec), nullptr, &cc)) return HR_S_OK;
        LONG r = HR_S_OK;
        do {
            ustr fname, fl, prm;
            if (!get_inf_field(&cc, 1, fname) || fname.empty() || fname[0] == u'@') continue;
            get_inf_field(&cc, 2, fl);
            get_inf_field(&cc, 3, prm);
            LONG oh = load_and_reg_ocx(fname, do_reg, fl, prm);
            if (oh < 0) { r = HR_E_FAIL; break; }
        } while (find_next(&cc, &cc));
        return r;
    };
    hr = iterate_sec_fields(info.hinf, info.install_sec, u"RegisterOCXs", [&](const ustr &s) { return reg_ocxs(s, true); });
    if (hr != HR_S_OK) return hr;
    hr = iterate_sec_fields(info.hinf, info.install_sec, u"UnRegisterOCXs", [&](const ustr &s) { return reg_ocxs(s, false); });
    if (hr != HR_S_OK) return hr;

    /* 5. PerUserInstall */
    hr = iterate_sec_fields(info.hinf, info.install_sec, u"PerUserInstall", [&](const ustr &psec) -> LONG {
        PERUSERSECTIONW_ pu = {};
        auto load_fld = [&](const ustr &k, WCHAR *dst, size_t cap) {
            ustr v;
            if (get_inf_line_text(nullptr, info.hinf, &psec, &k, v)) {
                size_t n = std::min(v.size(), cap - 1);
                memcpy(dst, v.c_str(), n * sizeof(WCHAR));
                dst[n] = 0;
            }
        };
        load_fld(u"DisplayName", pu.szDispName, 128);
        load_fld(u"Version", pu.szVersion, 32);
        load_fld(u"ComponentID", pu.szCompID, 128);
        load_fld(u"GUID", pu.szGUID, 59);
        load_fld(u"Locale", pu.szLocale, 10);
        load_fld(u"StubPath", pu.szStub, MAX_PATH_ * 4);
        INFCONTEXT_ ic = {};
        if (find_first(info.hinf, wc(psec), (const WCHAR *)u"IsInstalled", &ic)) {
            INT iv = 0;
            if (get_int(&ic, 1, &iv)) pu.dwIsInstalled = (DWORD)iv;
        }
        return tt_SetPerUserSecValuesW(&pu);
    });
    if (hr != HR_S_OK) return hr;

    /* 6. RunPostSetupCommands */
    hr = iterate_sec_fields(info.hinf, info.install_sec, u"RunPostSetupCommands", run_cmds);
    if (hr != HR_S_OK) return hr;

    /* 7. DelDirs */
    hr = iterate_sec_fields(info.hinf, info.install_sec, u"DelDirs", [&](const ustr &dsec) -> LONG {
        INFCONTEXT_ dc = {};
        if (!find_first(info.hinf, wc(dsec), nullptr, &dc)) return HR_S_OK;
        LONG r = HR_S_OK;
        do {
            ustr d;
            if (get_inf_line_text(&dc, nullptr, nullptr, nullptr, d) && !d.empty()) {
                if (tt_DelNodeW(wc(d), ADN_DEL_IF_EMPTY) != HR_S_OK) r = HR_E_FAIL;
            }
        } while (find_next(&dc, &dc));
        return r;
    });
    return hr;
}

LONG adv_install_exec(const ustr &inf_in, const ustr *sec_in, const ustr *wdir_in, DWORD flags, bool search_wdir = true)
{
    auto *info = new (std::nothrow) AdvInstallInfo;
    if (!info) return HR_E_OUTOFMEMORY;
    tt::UnwindUndo info_undo(info, [](void *p) {
        auto *ai = static_cast<AdvInstallInfo *>(p);
        adv_install_cleanup(*ai);
        delete ai;
    });
    LONG hr = adv_install_init(inf_in, sec_in, wdir_in, flags, *info, search_wdir);
    if (hr == HR_S_OK) hr = adv_install_run(*info);
    info_undo.end();
    adv_install_cleanup(*info);
    delete info;
    return hr;
}

WINAPI LONG tt_DoInfInstall(const SETUPCOMMAND_PARAMSA_ *setup)
{
    if (!setup || !tt_mem_readable(setup, sizeof(*setup))) return HR_E_INVALIDARG;
    ustr title, inf, dir, sec;
    if (!setup->inf_name || !probe_astr(setup->inf_name, inf) || inf.empty()) return HR_E_INVALIDARG;
    if (setup->title && !probe_astr(setup->title, title)) return HR_E_INVALIDARG;
    if (setup->dir && !probe_astr(setup->dir, dir)) return HR_E_INVALIDARG;
    if (setup->section_name && !probe_astr(setup->section_name, sec)) return HR_E_INVALIDARG;

    return adv_install_exec(inf, setup->section_name ? &sec : nullptr, setup->dir ? &dir : nullptr, 0);
}

WINAPI LONG tt_ExecuteCabW(HANDLE hwnd, CABINFOW_ *pcab, void *reserved)
{
    (void)hwnd; (void)reserved;
    if (!pcab || !tt_mem_readable(pcab, sizeof(*pcab))) return HR_E_INVALIDARG;
    ustr cab, inf, sec, src;
    if (pcab->pszCab && !probe_wstr(pcab->pszCab, cab)) return HR_E_INVALIDARG;
    if (!pcab->pszInf || !probe_wstr(pcab->pszInf, inf) || inf.empty()) return HR_E_INVALIDARG;
    if (pcab->pszSection && !probe_wstr(pcab->pszSection, sec)) return HR_E_INVALIDARG;
    size_t sl = 0;
    while (sl < MAX_PATH_ && pcab->szSrcPath[sl]) sl++;
    src.assign((const char16_t *)pcab->szSrcPath, sl);

    if (!cab.empty() && !inf.empty() && !src.empty()) {
        tt_ExtractFilesW(wc(cab), wc(src), 0, wc(inf), nullptr, 0);
    }
    return adv_install_exec(inf, pcab->pszSection ? &sec : nullptr, src.empty() ? nullptr : &src, pcab->dwFlags);
}

WINAPI LONG tt_ExecuteCabA(HANDLE hwnd, CABINFOA_ *pcab, void *reserved)
{
    if (!pcab || !tt_mem_readable(pcab, sizeof(*pcab))) return HR_E_INVALIDARG;
    ustr cab, inf, sec;
    if (pcab->pszCab && !probe_astr(pcab->pszCab, cab)) return HR_E_INVALIDARG;
    if (!pcab->pszInf || !probe_astr(pcab->pszInf, inf)) return HR_E_INVALIDARG;
    if (pcab->pszSection && !probe_astr(pcab->pszSection, sec)) return HR_E_INVALIDARG;
    size_t sl = 0;
    while (sl < MAX_PATH_ && pcab->szSrcPath[sl]) sl++;
    ustr src = ansi_to_u16(std::string(pcab->szSrcPath, sl).c_str());

    CABINFOW_ w = {};
    w.pszCab = pcab->pszCab ? (WCHAR *)wc(cab) : nullptr;
    w.pszInf = (WCHAR *)wc(inf);
    w.pszSection = pcab->pszSection ? (WCHAR *)wc(sec) : nullptr;
    size_t cp = std::min(src.size(), (size_t)(MAX_PATH_ - 1));
    memcpy(w.szSrcPath, src.c_str(), cp * sizeof(WCHAR));
    w.szSrcPath[cp] = 0;
    w.dwFlags = pcab->dwFlags;
    return tt_ExecuteCabW(hwnd, &w, reserved);
}

WINAPI INT tt_LaunchINFSectionW(HANDLE hwnd, HANDLE hinst, WCHAR *cmdline, INT show)
{
    (void)hwnd; (void)hinst; (void)show;
    ustr cmd;
    if (!cmdline || !probe_wstr(cmdline, cmd) || cmd.empty()) return ADV_FAILURE;
    size_t pos = 0;
    ustr inf, sec, fstr;
    bool hi = false, hs = false, hf = false;
    next_param(cmd, pos, u',', true, inf, hi);
    next_param(cmd, pos, u',', true, sec, hs);
    next_param(cmd, pos, u',', true, fstr, hf);
    if (!hi) return ADV_FAILURE;

    DWORD flags = 0;
    if (hf) {
        DWORD in_f = (DWORD)parse_int_u16(fstr);
        if (in_f & LIS_QUIET) flags |= RSC_FLAG_QUIET;
        if (in_f & LIS_NOGRPCONV) flags |= RSC_FLAG_NGCONV;
    }
    LONG hr = adv_install_exec(inf, hs ? &sec : nullptr, nullptr, flags);
    return hr >= 0 ? ADV_SUCCESS : ADV_FAILURE;
}

WINAPI INT tt_LaunchINFSectionA(HANDLE hwnd, HANDLE hinst, char *cmdline, INT show)
{
    ustr cmd;
    if (!cmdline || !probe_astr(cmdline, cmd) || cmd.empty()) return ADV_FAILURE;
    return tt_LaunchINFSectionW(hwnd, hinst, (WCHAR *)wc(cmd), show);
}

WINAPI LONG tt_LaunchINFSectionExW(HANDLE hwnd, HANDLE hinst, WCHAR *cmdline, INT show)
{
    (void)hinst; (void)show;
    ustr cmd;
    if (!cmdline || !probe_wstr(cmdline, cmd) || cmd.empty()) return ADV_FAILURE;
    size_t pos = 0;
    ustr inf, sec, cab, fstr;
    bool hi = false, hs = false, hc = false, hf = false;
    next_param(cmd, pos, u',', true, inf, hi);
    next_param(cmd, pos, u',', true, sec, hs);
    next_param(cmd, pos, u',', true, cab, hc);
    next_param(cmd, pos, u',', true, fstr, hf);

    if (!is_full_path(cab) && !is_full_path(inf)) return HR_E_INVALIDARG;

    CABINFOW_ ci = {};
    ci.pszInf = hi ? (WCHAR *)wc(inf) : nullptr;
    ci.pszSection = hs ? (WCHAR *)wc(sec) : nullptr;
    ci.pszCab = hc ? (WCHAR *)wc(cab) : nullptr;
    ci.dwFlags = hf ? (DWORD)parse_int_u16(fstr) : 0;
    if (hc) {
        const ustr &base = is_full_path(cab) ? cab : inf;
        size_t sl = base.find_last_of(u"\\/");
        if (sl != ustr::npos) {
            ustr spath = base.substr(0, sl + 1);
            size_t cp = std::min(spath.size(), (size_t)(MAX_PATH_ - 1));
            memcpy(ci.szSrcPath, spath.c_str(), cp * sizeof(WCHAR));
            ci.szSrcPath[cp] = 0;
        }
    }
    LONG hr = tt_ExecuteCabW(hwnd, &ci, nullptr);
    return hr >= 0 ? ADV_SUCCESS : ADV_FAILURE;
}

WINAPI LONG tt_LaunchINFSectionExA(HANDLE hwnd, HANDLE hinst, char *cmdline, INT show)
{
    ustr cmd;
    if (!cmdline || !probe_astr(cmdline, cmd) || cmd.empty()) return ADV_FAILURE;
    return tt_LaunchINFSectionExW(hwnd, hinst, (WCHAR *)wc(cmd), show);
}

WINAPI LONG tt_RunSetupCommandW(HANDLE hwnd, const WCHAR *cmd_name, const WCHAR *inf_sec, const WCHAR *dir,
                                const WCHAR *title, HANDLE *ph_exe, DWORD flags, void *reserved)
{
    (void)hwnd; (void)title; (void)reserved;
    ustr cmd, sec, wdir;
    if (!cmd_name || !dir) return HR_E_INVALIDARG;
    if (!probe_wstr(cmd_name, cmd) || !probe_wstr(dir, wdir)) return HR_E_INVALIDARG;
    if (inf_sec && !probe_wstr(inf_sec, sec)) return HR_E_INVALIDARG;

    if (!(flags & RSC_FLAG_INF)) return launch_exe_w(cmd, &wdir, ph_exe);

    return adv_install_exec(cmd, inf_sec ? &sec : nullptr, &wdir, flags, false);
}

WINAPI LONG tt_RunSetupCommandA(HANDLE hwnd, const char *cmd_name, const char *inf_sec, const char *dir,
                                const char *title, HANDLE *ph_exe, DWORD flags, void *reserved)
{
    ustr cmd, sec, wdir, ttl;
    if (!cmd_name || !dir) return HR_E_INVALIDARG;
    if (!probe_astr(cmd_name, cmd) || !probe_astr(dir, wdir)) return HR_E_INVALIDARG;
    if (inf_sec && !probe_astr(inf_sec, sec)) return HR_E_INVALIDARG;
    if (title && !probe_astr(title, ttl)) return HR_E_INVALIDARG;
    return tt_RunSetupCommandW(hwnd, wc(cmd), inf_sec ? wc(sec) : nullptr, wc(wdir),
                               title ? wc(ttl) : nullptr, ph_exe, flags, reserved);
}

WINAPI LONG tt_RebootCheckOnInstallW(HANDLE hwnd, const WCHAR *inf_file, const WCHAR *sec_in, DWORD reserved)
{
    (void)hwnd; (void)reserved;
    ustr inf, sec;
    if (!inf_file || !probe_wstr(inf_file, inf) || inf.empty()) return HR_E_INVALIDARG;
    if (sec_in && !probe_wstr(sec_in, sec)) return HR_E_INVALIDARG;

    void *hinf = sp<void *(WINAPI *)(const WCHAR *, const WCHAR *, UINT, UINT *)>("SetupOpenInfFileW")(
        wc(inf), nullptr, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
    if (hinf == (void *)-1) return hr_from_w32(ERR_FILE_NOT_FOUND);

    auto find_first = sp<BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, INFCONTEXT_ *)>("SetupFindFirstLineW");
    auto find_next = sp<BOOL (WINAPI *)(INFCONTEXT_ *, INFCONTEXT_ *)>("SetupFindNextLine");
    auto get_int = sp<BOOL (WINAPI *)(INFCONTEXT_ *, DWORD, INT *)>("SetupGetIntField");
    auto get_target = sp<BOOL (WINAPI *)(void *, INFCONTEXT_ *, const WCHAR *, WCHAR *, DWORD, DWORD *)>("SetupGetTargetPathW");

    if (sec.empty()) {
        INFCONTEXT_ tc = {};
        if (find_first(hinf, (const WCHAR *)u"DefaultInstall.NT", nullptr, &tc)) sec = u"DefaultInstall.NT";
        else sec = u"DefaultInstall";
    }

    bool need = false;
    INFCONTEXT_ c = {};
    if (find_first(hinf, wc(sec), (const WCHAR *)u"Reboot", &c)) {
        INT v = 0;
        if (get_int(&c, 1, &v) && v != 0) need = true;
    }
    if (!need && find_first(hinf, wc(sec), (const WCHAR *)u"SmartReboot", &c)) {
        ustr sr;
        if (get_inf_field(&c, 1, sr) && ieq(sr, u"A")) need = true;
    }
    if (!need) {
        iterate_sec_fields(hinf, sec, u"CopyFiles", [&](const ustr &fsec) -> LONG {
            WCHAR tdir[MAX_PATH_] = {};
            get_target(hinf, nullptr, wc(fsec), tdir, MAX_PATH_, nullptr);
            INFCONTEXT_ fc = {};
            if (find_first(hinf, wc(fsec), nullptr, &fc)) {
                do {
                    INT cflg = 0;
                    if (get_int(&fc, 4, &cflg) && (cflg & (0x0008 /* FORCE_FILE_IN_USE */ | 0x1000 /* REPLACE_BOOT_FILE */))) {
                        need = true;
                        break;
                    }
                } while (find_next(&fc, &fc));
            }
            return HR_S_OK;
        });
    }
    sp<void (WINAPI *)(void *)>("SetupCloseInfFile")(hinf);
    return need ? HR_S_OK : HR_S_FALSE;
}

WINAPI LONG tt_RebootCheckOnInstallA(HANDLE hwnd, const char *inf_file, const char *sec_in, DWORD reserved)
{
    ustr inf, sec;
    if (!inf_file || !probe_astr(inf_file, inf) || inf.empty()) return HR_E_INVALIDARG;
    if (sec_in && !probe_astr(sec_in, sec)) return HR_E_INVALIDARG;
    return tt_RebootCheckOnInstallW(hwnd, wc(inf), sec_in ? wc(sec) : nullptr, reserved);
}

/* ------------------------------------------------------------------ Registry APIs: RegInstall, RegSaveRestore, RegRestoreAll, RegSaveRestoreOnINF */

WINAPI LONG tt_RegInstallW(HANDLE hmod, const WCHAR *section, const STRTABLEW_ *table)
{
    ustr sec;
    if (section && !probe_wstr(section, sec)) return HR_E_INVALIDARG;
    STRTABLEW_ tbl{};
    if (table) {
        if (!tt_mem_readable(table, sizeof(tbl))) return HR_E_INVALIDARG;
        memcpy(&tbl, table, sizeof(tbl));
    }

    auto find_res = k32<HANDLE (WINAPI *)(HANDLE, const WCHAR *, const WCHAR *)>("FindResourceW");
    auto load_res = k32<HANDLE (WINAPI *)(HANDLE, HANDLE)>("LoadResource");
    auto lock_res = k32<void *(WINAPI *)(HANDLE)>("LockResource");
    auto sz_res = k32<DWORD (WINAPI *)(HANDLE, HANDLE)>("SizeofResource");

    HANDLE hrsrc = find_res(hmod, (const WCHAR *)u"REGINST", (const WCHAR *)u"REGINST");
    if (!hrsrc) return HR_E_FAIL;
    DWORD rsz = sz_res(hmod, hrsrc);
    HANDLE hmem = load_res(hmod, hrsrc);
    void *rdata = hmem ? lock_res(hmem) : nullptr;
    if (!rdata || !rsz) return HR_E_FAIL;

    WCHAR tmp_dir[MAX_PATH_] = {}, tmp_ini[MAX_PATH_] = {};
    if (!k32<DWORD (WINAPI *)(DWORD, WCHAR *)>("GetTempPathW")(MAX_PATH_, tmp_dir)) return HR_E_FAIL;
    if (!k32<UINT (WINAPI *)(const WCHAR *, const WCHAR *, UINT, WCHAR *)>("GetTempFileNameW")(tmp_dir, (const WCHAR *)u"avp", 0, tmp_ini))
        return HR_E_FAIL;
    auto *undo_ini = new (std::nothrow) ustr(wz(tmp_ini));
    if (!undo_ini) { k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(tmp_ini); return HR_E_OUTOFMEMORY; }
    tt::UnwindUndo ini_undo(undo_ini, [](void *p) {
        auto *s = static_cast<ustr *>(p);
        k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(wc(*s));
        delete s;
    });
    auto drop_ini = [&]() {
        ini_undo.end();
        k32<BOOL (WINAPI *)(const WCHAR *)>("DeleteFileW")(wc(*undo_ini));
        delete undo_ini;
    };

    HANDLE hf = k32<HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)>("CreateFileW")(
        tmp_ini, 0x40000000U /* GENERIC_WRITE */, 0, nullptr, 2 /* CREATE_ALWAYS */, 0x80, nullptr);
    if (hf == (HANDLE)-1) { drop_ini(); return HR_E_FAIL; }
    DWORD wr = 0;
    BOOL wrote = k32<BOOL (WINAPI *)(HANDLE, const void *, DWORD, DWORD *, void *)>("WriteFile")(hf, rdata, rsz, &wr, nullptr);
    k32<BOOL (WINAPI *)(HANDLE)>("CloseHandle")(hf);
    if (!wrote || wr != rsz) { drop_ini(); return HR_E_FAIL; }

    auto write_ini = k32<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *)>("WritePrivateProfileStringW");
    WCHAR mod_path[MAX_PATH_] = {};
    if (k32<DWORD (WINAPI *)(HANDLE, WCHAR *, DWORD)>("GetModuleFileNameW")(hmod, mod_path, MAX_PATH_)) {
        ustr mp = wz(mod_path);
        ustr qmp = u"\"" + mp + u"\"";
        write_ini((const WCHAR *)u"Strings", (const WCHAR *)u"_MOD_PATH", wc(qmp), tmp_ini);
        ustr wd = win_dir();
        ustr smp = qmp;
        if (fold(mp).rfind(fold(wd), 0) == 0) smp = u"\"%SystemRoot%" + mp.substr(wd.size()) + u"\"";
        write_ini((const WCHAR *)u"Strings", (const WCHAR *)u"_SYS_MOD_PATH", wc(smp), tmp_ini);
    }

    if (table && tbl.cEntries > 0) {
        if (!tbl.pse) { drop_ini(); return HR_E_INVALIDARG; }
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)tbl.cEntries, sizeof(STRENTRYW_), &bytes) || !tt_mem_readable(tbl.pse, bytes)) {
            drop_ini();
            return HR_E_INVALIDARG;
        }
        for (DWORD i = 0; i < tbl.cEntries; i++) {
            STRENTRYW_ ent = tbl.pse[i];
            ustr k, v;
            if (!ent.pszName || !ent.pszValue) continue;
            if (!probe_wstr(ent.pszName, k) || !probe_wstr(ent.pszValue, v)) {
                drop_ini();
                return HR_E_INVALIDARG;
            }
            if (k.empty()) continue;
            ustr qv = u"\"" + v + u"\"";
            write_ini((const WCHAR *)u"Strings", wc(k), wc(qv), tmp_ini);
        }
    }
    write_ini(nullptr, nullptr, nullptr, tmp_ini);

    CABINFOW_ ci = {};
    ci.pszInf = tmp_ini;
    ci.pszSection = section ? (WCHAR *)wc(sec) : nullptr;
    LONG hr = tt_ExecuteCabW(nullptr, &ci, nullptr);
    drop_ini();
    return hr;
}

WINAPI LONG tt_RegInstallA(HANDLE hmod, const char *section, const STRTABLEA_ *table)
{
    ustr sec;
    if (section && !probe_astr(section, sec)) return HR_E_INVALIDARG;
    if (!table) return tt_RegInstallW(hmod, section ? wc(sec) : nullptr, nullptr);
    if (!tt_mem_readable(table, sizeof(*table))) return HR_E_INVALIDARG;
    STRTABLEA_ tbl{};
    memcpy(&tbl, table, sizeof(tbl));
    std::unique_ptr<ustr[]> names, vals;
    std::unique_ptr<STRENTRYW_[]> entries;
    if (tbl.cEntries > 0) {
        size_t bytes = 0, ubytes = 0, ebytes = 0;
        if (!tbl.pse || !tt::checked_mul((size_t)tbl.cEntries, sizeof(STRENTRYA_), &bytes) || !tt_mem_readable(tbl.pse, bytes))
            return HR_E_INVALIDARG;
        if (!tt::checked_mul((size_t)tbl.cEntries, sizeof(ustr), &ubytes) || !tt::can_alloc_hw(ubytes) ||
            !tt::checked_mul((size_t)tbl.cEntries, sizeof(STRENTRYW_), &ebytes) || !tt::can_alloc_hw(ebytes))
            return HR_E_OUTOFMEMORY;
        names.reset(new (std::nothrow) ustr[tbl.cEntries]);
        vals.reset(new (std::nothrow) ustr[tbl.cEntries]);
        entries.reset(new (std::nothrow) STRENTRYW_[tbl.cEntries]);
        if (!names || !vals || !entries) return HR_E_OUTOFMEMORY;
        for (DWORD i = 0; i < tbl.cEntries; i++) {
            STRENTRYA_ ent = tbl.pse[i];
            if (!probe_astr(ent.pszName, names[i]) || !probe_astr(ent.pszValue, vals[i]))
                return HR_E_INVALIDARG;
            entries[i].pszName = ent.pszName ? (WCHAR *)wc(names[i]) : nullptr;
            entries[i].pszValue = ent.pszValue ? (WCHAR *)wc(vals[i]) : nullptr;
        }
    }
    STRTABLEW_ wt = { tbl.cEntries, entries ? entries.get() : nullptr };
    return tt_RegInstallW(hmod, section ? wc(sec) : nullptr, &wt);
}

/* Registry backup format under hkBackupKey:
 *   Subkeys "00000001", "00000002", ... with values:
 *     "Root"      (REG_SZ: "HKLM"/"HKCU"/"HKCR"/"HKU"/"HKCC")
 *     "SubKey"    (REG_SZ)
 *     "ValueName" (REG_SZ)
 *     "HasValue"  (REG_DWORD: 1 if value name was specific, 0 if key-level)
 *     "Existed"   (REG_DWORD: 1 if value existed prior to change, 0 otherwise)
 *     "Type"      (REG_DWORD: original REG_* type)
 *     "Data"      (REG_BINARY: original raw bytes)
 */
ustr reg_backup_slot_name(uint32_t id)
{
    char b[16];
    snprintf(b, sizeof(b), "%08u", id);
    return ansi_to_u16(b);
}

uint32_t next_reg_backup_slot(HKEY hbak)
{
    auto enum_key = adv<LONG (WINAPI *)(HKEY, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *)>("RegEnumKeyExW");
    uint32_t mx = 0;
    for (DWORD i = 0; ; i++) {
        WCHAR nm[64] = {};
        DWORD nlen = 64;
        if (enum_key(hbak, i, nm, &nlen, nullptr, nullptr, nullptr, nullptr) != 0) break;
        uint32_t v = (uint32_t)strtoul(u8(wz(nm)).c_str(), nullptr, 10);
        if (v > mx) mx = v;
    }
    return mx + 1;
}

bool reg_read_sz(HKEY hk, const char16_t *vname, ustr &out)
{
    auto reg_query = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("RegQueryValueExW");
    DWORD type = 0, sz = 0;
    if (reg_query(hk, (const WCHAR *)vname, nullptr, &type, nullptr, &sz) != 0) return false;
    size_t nch = (size_t)sz / sizeof(WCHAR) + 2;
    std::unique_ptr<WCHAR[]> buf(new (std::nothrow) WCHAR[nch]());
    if (!buf) return false;
    if (reg_query(hk, (const WCHAR *)vname, nullptr, &type, (BYTE *)buf.get(), &sz) != 0) return false;
    out = wz(buf.get());
    return true;
}

bool reg_read_dw(HKEY hk, const char16_t *vname, DWORD &out)
{
    auto reg_query = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *)>("RegQueryValueExW");
    DWORD type = 0, sz = sizeof(DWORD), v = 0;
    if (reg_query(hk, (const WCHAR *)vname, nullptr, &type, (BYTE *)&v, &sz) != 0) return false;
    out = v;
    return true;
}

/* S_OK: the entry's value is back, and only then may the entry go: it can be the only copy */
LONG reg_restore_entry(HKEY entry_key)
{
    ustr root_s, subkey, vname;
    DWORD existed = 0, vtype = 0;
    if (!reg_read_sz(entry_key, u"Root", root_s) || !reg_read_sz(entry_key, u"SubKey", subkey) || !reg_read_sz(entry_key, u"ValueName", vname) ||
        !reg_read_dw(entry_key, u"Existed", existed) || !reg_read_dw(entry_key, u"Type", vtype)) return HR_E_FAIL;
    HKEY root = parse_root_key(root_s);
    if (!root) return HR_E_FAIL;

    auto reg_create = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *)>("RegCreateKeyExW");
    auto reg_open = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *)>("RegOpenKeyExW");
    auto reg_set = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)>("RegSetValueExW");
    auto reg_delv = adv<LONG (WINAPI *)(HKEY, const WCHAR *)>("RegDeleteValueW");
    auto reg_close = adv<LONG (WINAPI *)(HKEY)>("RegCloseKey");

    LONG e;
    HKEY dst = nullptr;
    if (existed) {
        std::vector<uint8_t> data;
        if (tt_reg_nt_query_value(entry_key, u"Data", nullptr, &data, nullptr) != 0) return HR_E_FAIL;
        if (reg_create(root, wc(subkey), 0, nullptr, 0, 0x20006, nullptr, &dst, nullptr) != 0) return HR_E_FAIL;
        e = reg_set(dst, vname.empty() ? nullptr : wc(vname), 0, vtype, data.empty() ? nullptr : data.data(), (DWORD)data.size());
    } else {
        if ((e = reg_open(root, wc(subkey), 0, 0x20006, &dst)) != 0 || !dst) return e == 5 /* ERROR_ACCESS_DENIED */ ? HR_E_FAIL : HR_S_OK;
        e = reg_delv(dst, vname.empty() ? nullptr : wc(vname));
        if (tt_reg_gone(e)) e = 0;
    }
    reg_close(dst);
    return e ? HR_E_FAIL : HR_S_OK;
}

WINAPI LONG tt_RegSaveRestoreW(HANDLE hwnd, const WCHAR *title, HKEY hk_backup, const WCHAR *root_str,
                               const WCHAR *subkey_str, const WCHAR *val_str, DWORD flags)
{
    (void)hwnd; (void)title;
    ustr root_s, subkey, vname;
    if (!hk_backup || !root_str || !subkey_str) return HR_E_INVALIDARG;
    if (!probe_wstr(root_str, root_s) || !probe_wstr(subkey_str, subkey)) return HR_E_INVALIDARG;
    if (val_str && !probe_wstr(val_str, vname)) return HR_E_INVALIDARG;
    HKEY root = parse_root_key(root_s);
    if (!root) return HR_E_INVALIDARG;

    auto reg_create = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *)>("RegCreateKeyExW");
    auto reg_open = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *)>("RegOpenKeyExW");
    auto reg_set = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD)>("RegSetValueExW");
    auto reg_enum = adv<LONG (WINAPI *)(HKEY, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *)>("RegEnumKeyExW");
    auto reg_deltree = adv<LONG (WINAPI *)(HKEY, const WCHAR *)>("RegDeleteTreeW");
    auto reg_close = adv<LONG (WINAPI *)(HKEY)>("RegCloseKey");

    if (!(flags & IE4_RESTORE)) {
        /* what is there and cannot be read is not "was not there": the restore would delete it */
        DWORD existed = 0, vtype = 0, disp = 0;
        std::vector<uint8_t> data;
        HKEY src = nullptr;
        LONG e = reg_open(root, wc(subkey), 0, 0x20019, &src);
        if (e == 5 /* ERROR_ACCESS_DENIED */) return HR_E_FAIL;
        if (e == 0 && src) {
            e = tt_reg_nt_query_value(src, vname, &vtype, &data, nullptr);
            reg_close(src);
            if (e && !tt_reg_gone(e)) return HR_E_FAIL;
            existed = !e;
        }
        ustr slot;
        HKEY ek = nullptr;
        for (uint32_t id = next_reg_backup_slot(hk_backup);; id++) {
            slot = reg_backup_slot_name(id);
            if (reg_create(hk_backup, wc(slot), 0, nullptr, 0, 0x20006, nullptr, &ek, &disp) != 0) return HR_E_FAIL;
            if (disp == 1 /* REG_CREATED_NEW_KEY */) break;
            reg_close(ek);   /* another program took the number meanwhile */
        }
        auto put = [&](const char16_t *n, DWORD type, const void *d, size_t len) { if (!e) e = reg_set(ek, (const WCHAR *)n, 0, type, (const BYTE *)d, (DWORD)len); };
        e = 0;
        put(u"Root", 1, root_s.c_str(), (root_s.size() + 1) * sizeof(WCHAR));
        put(u"SubKey", 1, subkey.c_str(), (subkey.size() + 1) * sizeof(WCHAR));
        put(u"ValueName", 1, vname.c_str(), (vname.size() + 1) * sizeof(WCHAR));
        put(u"Existed", 4, &existed, sizeof(DWORD));
        put(u"Type", 4, &vtype, sizeof(DWORD));
        if (existed) put(u"Data", 3 /* REG_BINARY */, data.empty() ? nullptr : data.data(), data.size());
        reg_close(ek);
        if (e) reg_deltree(hk_backup, wc(slot));
        return e ? HR_E_FAIL : HR_S_OK;
    }

    /* Restore matching entries (LIFO) */
    std::vector<ustr> slots;
    for (DWORD i = 0; ; i++) {
        WCHAR nm[64] = {};
        DWORD nlen = 64;
        if (reg_enum(hk_backup, i, nm, &nlen, nullptr, nullptr, nullptr, nullptr) != 0) break;
        slots.push_back(wz(nm));
    }
    std::sort(slots.begin(), slots.end());
    LONG hr = HR_S_OK;
    for (size_t i = slots.size(); i-- > 0; ) {
        HKEY ek = nullptr;
        if (reg_open(hk_backup, wc(slots[i]), 0, 0x20019, &ek) != 0) continue;
        ustr er, es, ev;
        bool match = reg_read_sz(ek, u"Root", er) && reg_read_sz(ek, u"SubKey", es) &&
                     ieq(er, root_s) && ieq(es, subkey);
        if (match && val_str) {
            reg_read_sz(ek, u"ValueName", ev);
            match = ieq(ev, vname);
        }
        LONG r = match ? reg_restore_entry(ek) : HR_S_OK;
        reg_close(ek);
        if (r != HR_S_OK) hr = r;
        else if (match && (flags & IE4_REMOVREGBKDATA)) reg_deltree(hk_backup, wc(slots[i]));
    }
    return hr;
}

WINAPI LONG tt_RegSaveRestoreA(HANDLE hwnd, const char *title, HKEY hk_backup, const char *root_str,
                               const char *subkey_str, const char *val_str, DWORD flags)
{
    ustr t, r, s, v;
    if (!hk_backup || !root_str || !subkey_str) return HR_E_INVALIDARG;
    if (title && !probe_astr(title, t)) return HR_E_INVALIDARG;
    if (!probe_astr(root_str, r) || !probe_astr(subkey_str, s)) return HR_E_INVALIDARG;
    if (val_str && !probe_astr(val_str, v)) return HR_E_INVALIDARG;
    return tt_RegSaveRestoreW(hwnd, title ? wc(t) : nullptr, hk_backup, wc(r), wc(s), val_str ? wc(v) : nullptr, flags);
}

WINAPI LONG tt_RegRestoreAllW(HANDLE hwnd, WCHAR *title, HKEY hk_backup)
{
    (void)hwnd; (void)title;
    if (!hk_backup) return HR_E_INVALIDARG;
    auto reg_open = adv<LONG (WINAPI *)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *)>("RegOpenKeyExW");
    auto reg_enum = adv<LONG (WINAPI *)(HKEY, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *)>("RegEnumKeyExW");
    auto reg_deltree = adv<LONG (WINAPI *)(HKEY, const WCHAR *)>("RegDeleteTreeW");
    auto reg_close = adv<LONG (WINAPI *)(HKEY)>("RegCloseKey");

    std::vector<ustr> slots;
    for (DWORD i = 0; ; i++) {
        WCHAR nm[64] = {};
        DWORD nlen = 64;
        if (reg_enum(hk_backup, i, nm, &nlen, nullptr, nullptr, nullptr, nullptr) != 0) break;
        slots.push_back(wz(nm));
    }
    std::sort(slots.begin(), slots.end());
    LONG hr = HR_S_OK;
    for (size_t i = slots.size(); i-- > 0; ) {
        HKEY ek = nullptr;
        if (reg_open(hk_backup, wc(slots[i]), 0, 0x20019, &ek) == 0 && ek) {
            LONG r = reg_restore_entry(ek);
            reg_close(ek);
            if (r != HR_S_OK) hr = r;
            else reg_deltree(hk_backup, wc(slots[i]));
        }
    }
    return hr;
}

WINAPI LONG tt_RegRestoreAllA(HANDLE hwnd, char *title, HKEY hk_backup)
{
    ustr t;
    if (title && !probe_astr(title, t)) return HR_E_INVALIDARG;
    return tt_RegRestoreAllW(hwnd, title ? (WCHAR *)wc(t) : nullptr, hk_backup);
}

WINAPI LONG tt_RegSaveRestoreOnINFW(HANDLE hwnd, const WCHAR *title, const WCHAR *inf_file, const WCHAR *section,
                                    HKEY h_hklm_bak, HKEY h_hkcu_bak, DWORD flags)
{
    ustr inf, sec;
    if (!inf_file || !probe_wstr(inf_file, inf) || inf.empty()) return HR_E_INVALIDARG;
    if (section && !probe_wstr(section, sec)) return HR_E_INVALIDARG;
    if (sec.empty()) sec = u"DefaultInstall";

    void *hinf = sp<void *(WINAPI *)(const WCHAR *, const WCHAR *, UINT, UINT *)>("SetupOpenInfFileW")(
        wc(inf), nullptr, INF_STYLE_WIN4 | INF_STYLE_OLDNT, nullptr);
    if (hinf == (void *)-1) return hr_from_w32(ERR_FILE_NOT_FOUND);

    auto find_first = sp<BOOL (WINAPI *)(void *, const WCHAR *, const WCHAR *, INFCONTEXT_ *)>("SetupFindFirstLineW");
    auto find_next = sp<BOOL (WINAPI *)(INFCONTEXT_ *, INFCONTEXT_ *)>("SetupFindNextLine");

    LONG hr = HR_S_OK;   /* one line that fails does not keep the others from being saved or restored */
    auto process_reg_sec = [&](const ustr &rsec) -> LONG {
        INFCONTEXT_ c = {};
        if (!find_first(hinf, wc(rsec), nullptr, &c)) return HR_S_OK;
        do {
            ustr rroot, rsub, rval;
            if (!get_inf_field(&c, 1, rroot) || !get_inf_field(&c, 2, rsub)) continue;
            bool has_v = get_inf_field(&c, 3, rval);
            HKEY parsed = parse_root_key(rroot);
            HKEY bak = (parsed == HKCU_) ? h_hkcu_bak : h_hklm_bak;
            if (!bak) continue;
            LONG r = tt_RegSaveRestoreW(hwnd, title, bak, wc(rroot), wc(rsub), has_v ? wc(rval) : nullptr, flags);
            if (hr == HR_S_OK) hr = r;
        } while (find_next(&c, &c));
        return HR_S_OK;
    };

    if (flags & IE4_REGSECTION) {
        process_reg_sec(sec);
    } else {
        iterate_sec_fields(hinf, sec, u"AddReg", process_reg_sec);
        iterate_sec_fields(hinf, sec, u"DelReg", process_reg_sec);
    }
    sp<void (WINAPI *)(void *)>("SetupCloseInfFile")(hinf);
    return hr;
}

WINAPI LONG tt_RegSaveRestoreOnINFA(HANDLE hwnd, const char *title, const char *inf_file, const char *section,
                                    HKEY h_hklm_bak, HKEY h_hkcu_bak, DWORD flags)
{
    ustr t, inf, sec;
    if (!inf_file || !probe_astr(inf_file, inf)) return HR_E_INVALIDARG;
    if (title && !probe_astr(title, t)) return HR_E_INVALIDARG;
    if (section && !probe_astr(section, sec)) return HR_E_INVALIDARG;
    return tt_RegSaveRestoreOnINFW(hwnd, title ? wc(t) : nullptr, wc(inf), section ? wc(sec) : nullptr,
                                   h_hklm_bak, h_hkcu_bak, flags);
}

/* ------------------------------------------------------------------ sfc.dll & sfc_os.dll */

bool is_predefined_root(HKEY hk, uint32_t *id_out)
{
    uint64_t v = (uint64_t)(uintptr_t)hk;
    uint32_t hi = (uint32_t)(v >> 32);
    uint32_t lo = (uint32_t)v;
    if (hi != 0 && hi != 0xFFFFFFFFU) return false;
    if (lo >= 0x80000000U && lo <= 0x80000006U) {
        if (id_out) *id_out = lo;
        return true;
    }
    return false;
}

ustr normalize_reg_subkey(const ustr &in)
{
    ustr s = fold(in);
    ustr out;
    out.reserve(s.size());
    bool prev_bs = true;
    for (char16_t c : s) {
        if (c == u'/') c = u'\\';
        if (c == u'\\') {
            if (!prev_bs) { out += u'\\'; prev_bs = true; }
        } else {
            out += c;
            prev_bs = false;
        }
    }
    while (!out.empty() && out.back() == u'\\') out.pop_back();
    /* Strip WOW6432Node under software\ so 32-bit and 64-bit views match WRP table */
    const ustr wow = u"software\\wow6432node\\";
    if (out.rfind(wow, 0) == 0) out = u"software\\" + out.substr(wow.size());
    return out;
}

bool match_key_prefix(const ustr &norm, const char16_t *prefix)
{
    ustr p(prefix);
    if (norm.size() < p.size()) return false;
    if (norm.compare(0, p.size(), p) != 0) return false;
    return norm.size() == p.size() || norm[p.size()] == u'\\';
}

/* Windows Resource Protection guards the files Windows itself installs under %SystemRoot%: in Titania those are the
 * builtins' files there (system32 / SysWOW64 stubs and images, which the loader recognises by content) */
bool wrp_protected(const ustr &path)
{
    WCHAR full[MAX_PATH_];
    DWORD n = k32<DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **)>("GetFullPathNameW")(wc(path), MAX_PATH_, full, nullptr);
    if (!n || n >= MAX_PATH_) return false;
    /* an extended-length name (\\?\C:\...) is the same file: compare and resolve it without the prefix */
    const WCHAR *w = n >= 4 && !memcmp(full, u"\\\\?\\", 4 * sizeof(WCHAR)) ? full + 4 : full;
    ustr f((const char16_t *)w, n - (DWORD)(w - full)), root = fold(win_dir()) + u"\\";
    if (fold(f).compare(0, root.size(), root) != 0) return false;
    tt::U8 u8(w);
    char *u = u8.c_str() ? tt_win_to_unix(u8.c_str()) : nullptr;
    bool r = u && tt_builtin_stub_file(u);
    free(u);
    return r;
}

WINAPI BOOL tt_SfcIsFileProtected(HANDLE rpc, const WCHAR *path)
{
    (void)rpc;
    if (!path) {
        tt_set_last_error(160 /* ERROR_BAD_ARGUMENTS */);
        return FALSE;
    }
    ustr p;
    if (!probe_wstr(path, p)) {
        tt_set_last_error(0xC0000005u /* STATUS_ACCESS_VIOLATION */);
        return FALSE;
    }
    if (!p.empty() && wrp_protected(p)) return TRUE;
    tt_set_last_error(ERR_FILE_NOT_FOUND);
    return FALSE;
}

WINAPI BOOL tt_SfcIsKeyProtected(HKEY key, const WCHAR *sub, DWORD sam)
{
    if (!key) { tt_set_last_error(ERR_INVALID_HANDLE); return FALSE; }
    ustr sub_s;
    if (sub && !probe_wstr(sub, sub_s)) { tt_set_last_error(0xC0000005u /* STATUS_ACCESS_VIOLATION */); return FALSE; }

    uint32_t root_id = 0;
    if (!is_predefined_root(key, &root_id)) {
        /* Validate opened handle via RegQueryInfoKeyW */
        if (adv<LONG (WINAPI *)(HKEY, WCHAR *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, DWORD *, void *)>("RegQueryInfoKeyW")(
                key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr) != 0) {
            tt_set_last_error(ERR_INVALID_HANDLE);
            return FALSE;
        }
        if (sam & ~0x300U) { tt_set_last_error(ERR_INVALID_PARAMETER); return FALSE; }
        tt_set_last_error(ERR_FILE_NOT_FOUND);
        return FALSE;
    }
    /* Valid samDesired values: 0, KEY_WOW64_64KEY (0x100), KEY_WOW64_32KEY (0x200) */
    if (sam & ~0x300U) { tt_set_last_error(ERR_INVALID_PARAMETER); return FALSE; }

    if (root_id == 0x80000002U /* HKEY_LOCAL_MACHINE */ && !sub_s.empty()) {
        ustr norm = normalize_reg_subkey(sub_s);
        static const char16_t *const kProtectedHklm[] = {
            u"software\\microsoft\\windows nt\\currentversion\\winlogon",
            u"software\\microsoft\\windows nt\\currentversion\\image file execution options",
            u"software\\microsoft\\windows\\currentversion\\explorer\\shell folders",
            u"system\\currentcontrolset\\control\\session manager",
            u"system\\currentcontrolset\\control\\lsa",
            u"system\\currentcontrolset\\services\\trustedinstaller",
            u"system\\currentcontrolset\\services\\eventlog",
            u"system\\currentcontrolset\\services\\wdf01000",
        };
        for (const char16_t *pfx : kProtectedHklm) {
            if (match_key_prefix(norm, pfx)) {
                tt_set_last_error(ERR_SUCCESS);
                return TRUE;
            }
        }
    }
    tt_set_last_error(ERR_FILE_NOT_FOUND);
    return FALSE;
}

/* Deprecated on Vista+/Win11 (WRP): always fails with ERROR_NO_MORE_FILES without touching data */
WINAPI BOOL tt_SfcGetNextProtectedFile(HANDLE rpc, PROTECTED_FILE_DATA_ *data)
{
    (void)rpc; (void)data;
    tt_set_last_error(ERR_NO_MORE_FILES);
    return FALSE;
}

WINAPI HANDLE tt_SfcConnectToServer(const WCHAR *server)
{
    ustr s;
    if (server) {
        if (!probe_wstr(server, s)) { tt_set_last_error(ERR_INVALID_PARAMETER); return nullptr; }
        if (!s.empty()) {
            /* Only local machine is reachable */
            WCHAR comp[64] = {};
            DWORD cn = 64;
            ustr loc;
            if (k32<BOOL (WINAPI *)(WCHAR *, DWORD *)>("GetComputerNameW")(comp, &cn)) loc = wz(comp);
            size_t off = s.find_first_not_of(u'\\');
            ustr stripped = (off == ustr::npos) ? ustr() : s.substr(off);
            if (!ieq(stripped, loc) && !ieq(stripped, u"localhost") && stripped != u".") {
                tt_set_last_error(1722 /* RPC_S_SERVER_UNAVAILABLE */);
                return nullptr;
            }
        }
    }
    tt_set_last_error(ERR_SUCCESS);
    return (HANDLE)(uintptr_t)0x53464331U; /* "SFC1" local session handle */
}

WINAPI BOOL tt_SfpVerifyFile(const char *filename, char *err_buf, DWORD err_size)
{
    (void)filename; (void)err_buf; (void)err_size;
    /* SfpVerifyFile is deprecated on Vista+/Win11 (unconditionally returns FALSE / ERROR_CALL_NOT_IMPLEMENTED) */
    tt_set_last_error(120 /* ERROR_CALL_NOT_IMPLEMENTED */);
    return FALSE;
}

pthread_mutex_t g_sr_lock = PTHREAD_MUTEX_INITIALIZER;
int64_t g_sr_next_seq = 1;
std::set<int64_t> g_sr_active;

BOOL sr_set_restore_point_impl(DWORD ev_type, DWORD rp_type, int64_t seq_in, STATEMGRSTATUS_ *status)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) {
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ev_type < 100 || ev_type > 103 || rp_type > 18) {
        status->nStatus = ERR_INVALID_DATA;
        status->llSequenceNumber = 0;
        tt_set_last_error(ERR_INVALID_DATA);
        return FALSE;
    }
    tt::ScopedLock l(g_sr_lock);
    if (ev_type == 100 /* BEGIN_SYSTEM_CHANGE */ || ev_type == 102 /* BEGIN_NESTED_SYSTEM_CHANGE */) {
        if (!tt::try_alloc_probe(sizeof(int64_t) + 64u)) {
            l.unlock();
            STATEMGRSTATUS_ st{ 8u /* ERROR_NOT_ENOUGH_MEMORY */, 0 };
            (void)tt_probe_poke_copy(status, &st, sizeof(st));
            tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */);
            return FALSE;
        }
        int64_t seq = g_sr_next_seq++;
        g_sr_active.insert(seq);
        l.unlock();
        STATEMGRSTATUS_ st{ ERR_SUCCESS, seq };
        if (!tt_probe_poke_copy(status, &st, sizeof(st))) {
            tt::ScopedLock l2(g_sr_lock);
            g_sr_active.erase(seq);
            tt_set_last_error(ERR_INVALID_PARAMETER);
            return FALSE;
        }
        tt_set_last_error(ERR_SUCCESS);
        return TRUE;
    }
    /* END_SYSTEM_CHANGE (101) / END_NESTED_SYSTEM_CHANGE (103) */
    if (seq_in != 0 && !g_sr_active.erase(seq_in)) {
        status->nStatus = ERR_INVALID_DATA;
        status->llSequenceNumber = 0;
        tt_set_last_error(ERR_INVALID_DATA);
        return FALSE;
    }
    status->nStatus = ERR_SUCCESS;
    status->llSequenceNumber = seq_in;
    tt_set_last_error(ERR_SUCCESS);
    return TRUE;
}

WINAPI BOOL tt_SRSetRestorePointA(RESTOREPOINTINFOA_ *spec, STATEMGRSTATUS_ *status)
{
    if (!spec || !tt_mem_readable(spec, sizeof(*spec))) {
        if (status && tt_mem_writable(status, sizeof(*status))) status->nStatus = ERR_INVALID_PARAMETER;
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return sr_set_restore_point_impl(spec->dwEventType, spec->dwRestorePtType, spec->llSequenceNumber, status);
}

WINAPI BOOL tt_SRSetRestorePointW(RESTOREPOINTINFOW_ *spec, STATEMGRSTATUS_ *status)
{
    if (!spec || !tt_mem_readable(spec, sizeof(*spec))) {
        if (status && tt_mem_writable(status, sizeof(*status))) status->nStatus = ERR_INVALID_PARAMETER;
        tt_set_last_error(ERR_INVALID_PARAMETER);
        return FALSE;
    }
    return sr_set_restore_point_impl(spec->dwEventType, spec->dwRestorePtType, spec->llSequenceNumber, status);
}

} // namespace

TT_EXPORTS("advpack", advpack,
    { "AddDelBackupEntry", (void *)tt_AddDelBackupEntryA }, TT_X(AddDelBackupEntryA), TT_X(AddDelBackupEntryW),
    { "AdvInstallFile", (void *)tt_AdvInstallFileA }, TT_X(AdvInstallFileA), TT_X(AdvInstallFileW),
    TT_X(CloseINFEngine),
    { "DelNode", (void *)tt_DelNodeA }, TT_X(DelNodeA), TT_X(DelNodeW),
    { "DelNodeRunDLL32", (void *)tt_DelNodeRunDLL32A }, TT_X(DelNodeRunDLL32A), TT_X(DelNodeRunDLL32W),
    TT_X(DoInfInstall),
    { "ExecuteCab", (void *)tt_ExecuteCabA }, TT_X(ExecuteCabA), TT_X(ExecuteCabW),
    { "ExtractFiles", (void *)tt_ExtractFilesA }, TT_X(ExtractFilesA), TT_X(ExtractFilesW),
    { "FileSaveMarkNotExist", (void *)tt_FileSaveMarkNotExistA }, TT_X(FileSaveMarkNotExistA), TT_X(FileSaveMarkNotExistW),
    { "FileSaveRestore", (void *)tt_FileSaveRestoreA }, TT_X(FileSaveRestoreA), TT_X(FileSaveRestoreW),
    { "FileSaveRestoreOnINF", (void *)tt_FileSaveRestoreOnINFA }, TT_X(FileSaveRestoreOnINFA), TT_X(FileSaveRestoreOnINFW),
    { "GetVersionFromFile", (void *)tt_GetVersionFromFileA }, TT_X(GetVersionFromFileA), TT_X(GetVersionFromFileW),
    { "GetVersionFromFileEx", (void *)tt_GetVersionFromFileExA }, TT_X(GetVersionFromFileExA), TT_X(GetVersionFromFileExW),
    TT_X(IsNTAdmin),
    { "LaunchINFSection", (void *)tt_LaunchINFSectionA }, TT_X(LaunchINFSectionA), TT_X(LaunchINFSectionW),
    { "LaunchINFSectionEx", (void *)tt_LaunchINFSectionExA }, TT_X(LaunchINFSectionExA), TT_X(LaunchINFSectionExW),
    TT_X(NeedReboot), TT_X(NeedRebootInit),
    { "OpenINFEngine", (void *)tt_OpenINFEngineA }, TT_X(OpenINFEngineA), TT_X(OpenINFEngineW),
    { "RebootCheckOnInstall", (void *)tt_RebootCheckOnInstallA }, TT_X(RebootCheckOnInstallA), TT_X(RebootCheckOnInstallW),
    { "RegInstall", (void *)tt_RegInstallA }, TT_X(RegInstallA), TT_X(RegInstallW),
    { "RegRestoreAll", (void *)tt_RegRestoreAllA }, TT_X(RegRestoreAllA), TT_X(RegRestoreAllW),
    { "RegSaveRestore", (void *)tt_RegSaveRestoreA }, TT_X(RegSaveRestoreA), TT_X(RegSaveRestoreW),
    { "RegSaveRestoreOnINF", (void *)tt_RegSaveRestoreOnINFA }, TT_X(RegSaveRestoreOnINFA), TT_X(RegSaveRestoreOnINFW),
    TT_X(RegisterOCX),
    { "RunSetupCommand", (void *)tt_RunSetupCommandA }, TT_X(RunSetupCommandA), TT_X(RunSetupCommandW),
    { "SetPerUserSecValues", (void *)tt_SetPerUserSecValuesA }, TT_X(SetPerUserSecValuesA), TT_X(SetPerUserSecValuesW),
    { "TranslateInfString", (void *)tt_TranslateInfStringA }, TT_X(TranslateInfStringA), TT_X(TranslateInfStringW),
    { "TranslateInfStringEx", (void *)tt_TranslateInfStringExA }, TT_X(TranslateInfStringExA), TT_X(TranslateInfStringExW),
    { "UserInstStubWrapper", (void *)tt_advpack_user_inst_wrapper_a },
    { "UserInstStubWrapperA", (void *)tt_advpack_user_inst_wrapper_a },
    { "UserInstStubWrapperW", (void *)tt_advpack_user_inst_wrapper_w },
    { "UserUnInstStubWrapper", (void *)tt_advpack_user_uninst_wrapper_a },
    { "UserUnInstStubWrapperA", (void *)tt_advpack_user_uninst_wrapper_a },
    { "UserUnInstStubWrapperW", (void *)tt_advpack_user_uninst_wrapper_w })

TT_EXPORTS("sfc", sfc,
    TT_X(SfcIsFileProtected), TT_X(SfcIsKeyProtected), TT_X(SfcGetNextProtectedFile),
    { "SRSetRestorePoint", (void *)tt_SRSetRestorePointA }, TT_X(SRSetRestorePointA), TT_X(SRSetRestorePointW),
    TT_X(SfpVerifyFile))

TT_EXPORTS("sfc_os", sfc_os, TT_X(SfcConnectToServer))
