/*
 * shdocvw.dll: Shell Doc Object and Control Library.
 *
 * Implements:
 *   - SetQueryNetSessionCount (atomic net session counter: query / increment / decrement)
 *   - ImportPrivacySettings (XML privacy settings parser & per-process preference store)
 *   - OpenURL (loads .url Internet Shortcut files or opens direct URLs via ShellExecuteW)
 *   - DoFileDownload (URL validation and file/download dispatch)
 *   - DoOrganizeFavDlg / DoOrganizeFavDlgW (favorites directory validation and dialog entry)
 *   - InstallReg_RunDLL (RunDLL32 registration/unregistration entry point)
 *   - COM class server for CLSID_InternetShortcut (IPersistFile, IUniformResourceLocatorW/A)
 *     plus forwarding for WebBrowser / InternetExplorer / TaskbarList / urlmon classes.
 */
#include "titania.h"

#define SHDOC_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "util/ascii.h"
#include "util/str_conv.h"
#include "user.h"
#include "com.h"
#include "com_moniker.h"
#include "util/file_url.h"
#include "util/com_alloc.h"
#include "util/guid.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/poke_rollback.h"
#include "util/peek_len.h"
#include "util/com_slots.h"
#include "util/com_box.h"
#include "util/code_ptr.h"
#include "util/call_refs.h"
#include "util/unwind_undo.h"
#include "util/locked_copy.h"
#include "util/oleaut_decl.h"
#include "util/file_save.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/sysv_lock.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include <algorithm>
#include <cctype>
#include <cstring>
#include <memory>
#include <new>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef SUCCEEDED
#define SUCCEEDED(hr) ((HRESULT)(hr) >= 0)
#endif
#ifndef CLASS_E_CLASSNOTAVAILABLE
#define CLASS_E_CLASSNOTAVAILABLE ((HRESULT)0x80040111)
#endif
#ifndef STG_E_FILENOTFOUND
#define STG_E_FILENOTFOUND ((HRESULT)0x80030002)
#endif
#ifndef STG_E_ACCESSDENIED
#define STG_E_ACCESSDENIED ((HRESULT)0x80030005)
#endif
#ifndef STG_E_INVALIDPARAMETER
#define STG_E_INVALIDPARAMETER ((HRESULT)0x80030057)
#endif
#ifndef ERROR_FILE_NOT_FOUND
#define ERROR_FILE_NOT_FOUND 2
#endif
#ifndef ERROR_PATH_NOT_FOUND
#define ERROR_PATH_NOT_FOUND 3
#endif
#ifndef ERROR_INVALID_PARAMETER
#define ERROR_INVALID_PARAMETER 87
#endif
#ifndef ERROR_INVALID_NAME
#define ERROR_INVALID_NAME 123
#endif
#ifndef ERROR_CANCELLED
#define ERROR_CANCELLED 1223
#endif
#ifndef ERROR_INVALID_WINDOW_HANDLE
#define ERROR_INVALID_WINDOW_HANDLE 1400
#endif

namespace tt_shdocvw_com {
struct IShellFolder_sd : tt::IUnknown {
    virtual HRESULT WINAPI ParseDisplayName(HWND, void *, LPWSTR, ULONG *, void **, ULONG *) = 0;
    virtual HRESULT WINAPI EnumObjects(HWND, DWORD, void **) = 0;
    virtual HRESULT WINAPI BindToObject(const void *, void *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI BindToStorage(const void *, void *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI CompareIDs(LPARAM, const void *, const void *) = 0;
    virtual HRESULT WINAPI CreateViewObject(HWND, const GUID &, void **) = 0;
    virtual HRESULT WINAPI GetAttributesOf(UINT, const void *const *, ULONG *) = 0;
    virtual HRESULT WINAPI GetUIObjectOf(HWND, UINT, const void *const *, const GUID &, UINT *, void **) = 0;
    virtual HRESULT WINAPI GetDisplayNameOf(const void *, DWORD, void *) = 0;
    virtual HRESULT WINAPI SetNameOf(HWND, const void *, LPCWSTR, DWORD, void **) = 0;
};
struct IPersistFolder3_sd : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI Initialize(const void *pidl) = 0;
    virtual HRESULT WINAPI GetCurFolder(void **ppidl) = 0;
    virtual HRESULT WINAPI InitializeEx(void *pbc, const void *pidlRoot, const void *ppfti) = 0;
    virtual HRESULT WINAPI GetFolderTargetInfo(void *ppfti) = 0;
};
struct INewShortcutHookA : tt::IUnknown {
    virtual HRESULT WINAPI SetReferent(LPCSTR pcszReferent, HWND hwnd) = 0;
    virtual HRESULT WINAPI GetReferent(LPSTR pcszReferent, int cchReferent) = 0;
    virtual HRESULT WINAPI SetFolder(LPCSTR pcszFolder) = 0;
    virtual HRESULT WINAPI GetFolder(LPSTR pcszFolder, int cchFolder) = 0;
    virtual HRESULT WINAPI GetName(LPSTR pszName, int cchName) = 0;
    virtual HRESULT WINAPI GetExtension(LPSTR pszExtension, int cchExtension) = 0;
};
struct INewShortcutHookW : tt::IUnknown {
    virtual HRESULT WINAPI SetReferent(LPCWSTR pcszReferent, HWND hwnd) = 0;
    virtual HRESULT WINAPI GetReferent(LPWSTR pcszReferent, int cchReferent) = 0;
    virtual HRESULT WINAPI SetFolder(LPCWSTR pcszFolder) = 0;
    virtual HRESULT WINAPI GetFolder(LPWSTR pcszFolder, int cchFolder) = 0;
    virtual HRESULT WINAPI GetName(LPWSTR pszName, int cchName) = 0;
    virtual HRESULT WINAPI GetExtension(LPWSTR pszExtension, int cchExtension) = 0;
};
struct ISearchContext_sd : tt::IUnknown {
    virtual HRESULT WINAPI GetSearchUrl(WCHAR **pbstrSearchUrl) = 0;
    virtual HRESULT WINAPI GetSearchText(WCHAR **pbstrSearchText) = 0;
    virtual HRESULT WINAPI GetSearchStyle(DWORD *pdwSearchStyle) = 0;
};
struct IURLSearchHook : tt::IUnknown {
    virtual HRESULT WINAPI Translate(LPWSTR lpwszSearchURL, DWORD cchBufferSize) = 0;
};
struct IURLSearchHook2 : IURLSearchHook {
    virtual HRESULT WINAPI TranslateWithSearchContext(LPWSTR lpwszSearchURL, DWORD cchBufferSize, ISearchContext_sd *pSearchContext) = 0;
};
struct PROPSPEC_sd {
    ULONG ulKind;
    union {
        ULONG propid;
        WCHAR *lpwstr;
    };
};
static_assert(sizeof(PROPSPEC_sd) == (TT_64 ? 16 : 8));

struct FILETIME_sd { DWORD dwLowDateTime, dwHighDateTime; };
struct STATPROPSTG_sd {
    WCHAR *lpwstrName;
    ULONG propid;
    WORD vt;
};
struct STATPROPSETSTG_sd {
    GUID fmtid;
    GUID clsid;
    DWORD grfFlags;
    FILETIME_sd mtime;
    FILETIME_sd ctime;
    FILETIME_sd atime;
    DWORD dwOSVersion;
};
static_assert(sizeof(STATPROPSETSTG_sd) == 64);
struct IEnumSTATPROPSTG_sd : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, STATPROPSTG_sd *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATPROPSTG_sd **ppenum) = 0;
};
struct IEnumSTATPROPSETSTG_sd : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, STATPROPSETSTG_sd *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATPROPSETSTG_sd **ppenum) = 0;
};
struct PERSIST_FOLDER_TARGET_INFO_sd {
    void *pidlTargetFolder;
    WCHAR szTargetParsingName[260];
    WCHAR szNetworkProvider[260];
    DWORD dwAttributes;
    int csidl;
};
struct IPropertyStorage_sd : tt::IUnknown {
    virtual HRESULT WINAPI ReadMultiple(ULONG cpspec, const PROPSPEC_sd *rgpspec, PROPVARIANT *rgpropvar) = 0;
    virtual HRESULT WINAPI WriteMultiple(ULONG cpspec, const PROPSPEC_sd *rgpspec, const PROPVARIANT *rgpropvar, ULONG propidNameFirst) = 0;
    virtual HRESULT WINAPI DeleteMultiple(ULONG cpspec, const PROPSPEC_sd *rgpspec) = 0;
    virtual HRESULT WINAPI ReadPropertyNames(ULONG cpropid, const ULONG *rgpropid, WCHAR **rglpwstrName) = 0;
    virtual HRESULT WINAPI WritePropertyNames(ULONG cpropid, const ULONG *rgpropid, const WCHAR *const *rglpwstrName) = 0;
    virtual HRESULT WINAPI DeletePropertyNames(ULONG cpropid, const ULONG *rgpropid) = 0;
    virtual HRESULT WINAPI Commit(DWORD grfCommitFlags) = 0;
    virtual HRESULT WINAPI Revert() = 0;
    virtual HRESULT WINAPI Enum(void **ppenum) = 0;
    virtual HRESULT WINAPI SetTimes(const void *pctime, const void *patime, const void *pmtime) = 0;
    virtual HRESULT WINAPI SetClass(const GUID &clsid) = 0;
    virtual HRESULT WINAPI Stat(void *statpsstg) = 0;
};
struct IPropertySetStorage_sd : tt::IUnknown {
    virtual HRESULT WINAPI Create(const GUID &rfmtid, const GUID *pclsid, DWORD grfFlags, DWORD grfMode, IPropertyStorage_sd **ppprstg) = 0;
    virtual HRESULT WINAPI Open(const GUID &rfmtid, DWORD grfMode, IPropertyStorage_sd **ppprstg) = 0;
    virtual HRESULT WINAPI Delete(const GUID &rfmtid) = 0;
    virtual HRESULT WINAPI Enum(void **ppenum) = 0;
};
struct IQueryInfo_sd : tt::IUnknown {
    virtual HRESULT WINAPI GetInfoTip(DWORD dwFlags, WCHAR **ppwszTip) = 0;
    virtual HRESULT WINAPI GetInfoFlags(DWORD *pdwFlags) = 0;
};
struct IShellLinkW_sd : tt::IUnknown {
    virtual HRESULT WINAPI GetPath(LPWSTR pszFile, int cch, void *pfd, DWORD fFlags) = 0;
    virtual HRESULT WINAPI GetIDList(void **ppidl) = 0;
    virtual HRESULT WINAPI SetIDList(const void *pidl) = 0;
    virtual HRESULT WINAPI GetDescription(LPWSTR pszName, int cch) = 0;
    virtual HRESULT WINAPI SetDescription(LPCWSTR pszName) = 0;
    virtual HRESULT WINAPI GetWorkingDirectory(LPWSTR pszDir, int cch) = 0;
    virtual HRESULT WINAPI SetWorkingDirectory(LPCWSTR pszDir) = 0;
    virtual HRESULT WINAPI GetArguments(LPWSTR pszArgs, int cch) = 0;
    virtual HRESULT WINAPI SetArguments(LPCWSTR pszArgs) = 0;
    virtual HRESULT WINAPI GetHotkey(WORD *pwHotkey) = 0;
    virtual HRESULT WINAPI SetHotkey(WORD wHotkey) = 0;
    virtual HRESULT WINAPI GetShowCmd(int *piShowCmd) = 0;
    virtual HRESULT WINAPI SetShowCmd(int iShowCmd) = 0;
    virtual HRESULT WINAPI GetIconLocation(LPWSTR pszIconPath, int cch, int *piIcon) = 0;
    virtual HRESULT WINAPI SetIconLocation(LPCWSTR pszIconPath, int iIcon) = 0;
    virtual HRESULT WINAPI SetRelativePath(LPCWSTR pszPathRel, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI Resolve(HWND hwnd, DWORD fFlags) = 0;
    virtual HRESULT WINAPI SetPath(LPCWSTR pszFile) = 0;
};
struct IShellLinkA_sd : tt::IUnknown {
    virtual HRESULT WINAPI GetPath(LPSTR pszFile, int cch, void *pfd, DWORD fFlags) = 0;
    virtual HRESULT WINAPI GetIDList(void **ppidl) = 0;
    virtual HRESULT WINAPI SetIDList(const void *pidl) = 0;
    virtual HRESULT WINAPI GetDescription(LPSTR pszName, int cch) = 0;
    virtual HRESULT WINAPI SetDescription(LPCSTR pszName) = 0;
    virtual HRESULT WINAPI GetWorkingDirectory(LPSTR pszDir, int cch) = 0;
    virtual HRESULT WINAPI SetWorkingDirectory(LPCSTR pszDir) = 0;
    virtual HRESULT WINAPI GetArguments(LPSTR pszArgs, int cch) = 0;
    virtual HRESULT WINAPI SetArguments(LPCSTR pszArgs) = 0;
    virtual HRESULT WINAPI GetHotkey(WORD *pwHotkey) = 0;
    virtual HRESULT WINAPI SetHotkey(WORD wHotkey) = 0;
    virtual HRESULT WINAPI GetShowCmd(int *piShowCmd) = 0;
    virtual HRESULT WINAPI SetShowCmd(int iShowCmd) = 0;
    virtual HRESULT WINAPI GetIconLocation(LPSTR pszIconPath, int cch, int *piIcon) = 0;
    virtual HRESULT WINAPI SetIconLocation(LPCSTR pszIconPath, int iIcon) = 0;
    virtual HRESULT WINAPI SetRelativePath(LPCSTR pszPathRel, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI Resolve(HWND hwnd, DWORD fFlags) = 0;
    virtual HRESULT WINAPI SetPath(LPCSTR pszFile) = 0;
};
} /* namespace tt_shdocvw_com */

namespace {

TT_GUID(CLSID_WebBrowser_,        0x8856f961, 0x340a, 0x11d0, 0xa9, 0x6b, 0x00, 0xc0, 0x4f, 0xd7, 0x05, 0xa2);
TT_GUID(CLSID_WebBrowser_V1_,     0xeab22ac3, 0x30c1, 0x11cf, 0xa7, 0xeb, 0x00, 0x00, 0xc0, 0x5b, 0xae, 0x0b);
TT_GUID(CLSID_InternetExplorer_,  0x0002df01, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(CLSID_InternetShortcut_,  0xfbf23b40, 0xe3f0, 0x101b, 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8);
TT_GUID(CLSID_CUrlHistory_,       0x3c374a40, 0xbae4, 0x11cf, 0xbf, 0x7d, 0x00, 0xaa, 0x00, 0x69, 0x46, 0xee);
TT_GUID(CLSID_TaskbarList_,       0x56fdf344, 0xfd6d, 0x11d0, 0x95, 0x8a, 0x00, 0x60, 0x97, 0xc9, 0xa0, 0x90);
TT_GUID(CLSID_FolderShortcut_,    0x0afaced1, 0xe828, 0x11d1, 0x91, 0x87, 0xb5, 0x32, 0xf1, 0xe9, 0x57, 0x5d);
TT_GUID(IID_IShellFolder_sd_,     0x000214e6, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFolder_sd_,   0x000214ea, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFolder2_sd_,  0x1ac3d9f0, 0x175c, 0x11d1, 0x95, 0xbe, 0x00, 0x60, 0x97, 0x97, 0xea, 0x4f);
TT_GUID(IID_IPersistFolder3_sd_,  0xcef04fdf, 0xfe72, 0x11d2, 0x87, 0xa5, 0x00, 0xc0, 0x4f, 0x68, 0x37, 0xcf);

TT_GUID(IID_IPersist_,                    0x0000010c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistFile_,                0x0000010b, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IUniformResourceLocatorA_,    0xfbf23b80, 0xe3f0, 0x101b, 0x84, 0x88, 0x00, 0xaa, 0x00, 0x3e, 0x56, 0xf8);
TT_GUID(IID_IUniformResourceLocatorW_,    0xcabb0da0, 0xda57, 0x11cf, 0x99, 0x74, 0x00, 0x20, 0xaf, 0xd7, 0x97, 0x62);
TT_GUID(IID_INewShortcutHookA,            0x000214e1, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_INewShortcutHookW,            0x000214f7, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IURLSearchHook,               0xac60f6a0, 0x0fd9, 0x11d0, 0x99, 0xcb, 0x00, 0xc0, 0x4f, 0xd6, 0x44, 0x97);
TT_GUID(IID_IURLSearchHook2,              0x5ee44da4, 0x6d32, 0x46e3, 0x86, 0xbc, 0x07, 0x54, 0x0d, 0xed, 0xd0, 0xe0);
TT_GUID(CLSID_URLSearchHook_,             0xcfbfae00, 0x17a6, 0x11d0, 0x99, 0xcb, 0x00, 0xc0, 0x4f, 0xd6, 0x44, 0x97);
TT_GUID(IID_IPropertySetStorage_sd_,      0x0000013a, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPropertyStorage_sd_,         0x00000138, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellLinkA_sd_,              0x000214ee, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellLinkW_sd_,              0x000214f9, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IQueryInfo_sd_,               0x00021500, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(FMTID_Intshcut_sd_,               0x000214a0, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(FMTID_InternetSite_sd_,           0x000214a1, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

constexpr DWORD IURL_SETURL_FL_GUESS_PROTOCOL_ = 0x0001;
constexpr DWORD IURL_INVOKECOMMAND_FL_ALLOW_UI_ = 0x0001;
constexpr DWORD IURL_INVOKECOMMAND_FL_USE_DEFAULT_VERB_ = 0x0002;

struct URLINVOKECOMMANDINFOA_ {
    DWORD dwcbSize;
    DWORD dwFlags;
    HWND hwndParent;
    LPCSTR pcszVerb;
};
struct URLINVOKECOMMANDINFOW_ {
    DWORD dwcbSize;
    DWORD dwFlags;
    HWND hwndParent;
    LPCWSTR pcszVerb;
};
static_assert(sizeof(URLINVOKECOMMANDINFOA_) == (TT_64 ? 24 : 16));
static_assert(sizeof(URLINVOKECOMMANDINFOW_) == (TT_64 ? 24 : 16));

struct DLLVERSIONINFO_ {
    DWORD cbSize;
    DWORD dwMajorVersion;
    DWORD dwMinorVersion;
    DWORD dwBuildNumber;
    DWORD dwPlatformID;
};
static_assert(sizeof(DLLVERSIONINFO_) == 20);

long g_shdocvw_objs = 0;
long g_shdocvw_locks = 0;
uint32_t g_net_session_count = 0;
int32_t g_reg_state = 0;

pthread_mutex_t g_privacy_lock = PTHREAD_MUTEX_INITIALIZER;
struct PrivacyStore {
    bool has_global = false;
    bool allow_session_cookies = true;
    std::string global_xml;
    std::unordered_map<std::string, std::string> site_rules;
} g_privacy;

typedef HANDLE (WINAPI *createfilew_fn)(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *readfile_fn)(HANDLE, void *, DWORD, DWORD *, void *);
typedef BOOL (WINAPI *writefile_fn)(HANDLE, const void *, DWORD, DWORD *, void *);
typedef BOOL (WINAPI *closehandle_fn)(HANDLE);
typedef DWORD (WINAPI *getfileattrw_fn)(LPCWSTR);
typedef HINSTANCE (WINAPI *shellexecw_fn)(HWND, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, int);
typedef HRESULT (WINAPI *isvalidurl_fn)(void *, LPCWSTR, DWORD);
typedef HRESULT (WINAPI *shgetfolderpathw_fn)(HWND, int, HANDLE, DWORD, WCHAR *);
typedef HMODULE (WINAPI *getmodw_fn)(LPCWSTR);
typedef void *(WINAPI *getproc_fn)(HMODULE, LPCSTR);
typedef HRESULT (WINAPI *cgco_fn)(const GUID *, DWORD, void *, const GUID *, void **);
typedef HRESULT (WINAPI *dllgco_fn)(const GUID *, const GUID *, void **);

template <class Fn> Fn shdoc_fn(void **slot, const char *dll, const char *name)
{
    return (Fn)tt_cached_builtin(slot, dll, name);
}

static bool read_win_file(LPCWSTR path, std::string &out)
{
    static void *cf_s, *rf_s, *ch_s;
    auto cf = shdoc_fn<createfilew_fn>(&cf_s, "kernel32", "CreateFileW");
    auto rf = shdoc_fn<readfile_fn>(&rf_s, "kernel32", "ReadFile");
    auto ch = shdoc_fn<closehandle_fn>(&ch_s, "kernel32", "CloseHandle");
    if (!cf || !rf || !ch) return false;
    HANDLE h = cf(path, 0x80000000u /* GENERIC_READ */, 1 | 2 /* SHARE_READ|WRITE */, nullptr, 3 /* OPEN_EXISTING */, 0x80, nullptr);
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    out.clear();
    char buf[4096];
    for (;;) {
        DWORD got = 0;
        if (!rf(h, buf, sizeof(buf), &got, nullptr) || got == 0) break;
        if (got > SIZE_MAX - out.size() || !tt::try_str_reserve(out, out.size() + got)) {
            out.clear();
            ch(h);
            return false;
        }
        out.append(buf, got);
    }
    ch(h);
    return true;
}

static bool write_win_file(LPCWSTR path, const void *data, size_t len)
{
    return !tt_save_file(path, data, len, 0);
}

static std::string to_lower_ascii(const std::string &s) { return tt_ascii_lower_str(s); }

static std::string decode_text_file(const std::string &raw)
{
    if (raw.size() >= 2 && (unsigned char)raw[0] == 0xFF && (unsigned char)raw[1] == 0xFE) {
        /* UTF-16LE BOM -> UTF-8 */
        size_t nchars = (raw.size() - 2) / 2;
        std::vector<WCHAR> w(nchars + 1, 0);
        if (nchars) memcpy(w.data(), raw.data() + 2, nchars * 2);
        char *u = tt_w2u(w.data(), (int)nchars);
        std::string r = u ? u : "";
        free(u);
        return r;
    }
    if (raw.size() >= 3 && (unsigned char)raw[0] == 0xEF && (unsigned char)raw[1] == 0xBB && (unsigned char)raw[2] == 0xBF)
        return raw.substr(3);
    return raw;
}

struct UrlShortcutData {
    std::u16string url;
    std::u16string icon_file;
    int32_t icon_index = 0;
    std::u16string working_dir;
    uint16_t hotkey = 0;
    int32_t show_cmd = 1;
    std::u16string description;
    std::u16string comment;
    bool has_icon_file = false;
    bool has_icon_index = false;
    bool has_working_dir = false;
    bool has_hotkey = false;
    bool has_show_cmd = false;
    bool has_description = false;
    bool has_comment = false;
};

static bool parse_url_shortcut_content(const std::string &content, UrlShortcutData &out)
{
    out = UrlShortcutData{};
    bool in_section = false;
    size_t pos = 0;
    while (pos < content.size()) {
        size_t eol = content.find_first_of("\r\n", pos);
        std::string line = (eol == std::string::npos) ? content.substr(pos) : content.substr(pos, eol - pos);
        pos = (eol == std::string::npos) ? content.size() : content.find_first_not_of("\r\n", eol);
        if (pos == std::string::npos) pos = content.size();

        /* trim leading/trailing ASCII whitespace */
        size_t a = line.find_first_not_of(" \t");
        if (a == std::string::npos) continue;
        size_t b = line.find_last_not_of(" \t");
        line = line.substr(a, b - a + 1);
        if (line.empty() || line[0] == ';') continue;

        if (line.front() == '[' && line.back() == ']') {
            std::string sec = to_lower_ascii(line.substr(1, line.size() - 2));
            in_section = (sec == "internetshortcut");
            continue;
        }
        if (in_section) {
            size_t eq = line.find('=');
            if (eq != std::string::npos) {
                std::string key = to_lower_ascii(line.substr(0, eq));
                while (!key.empty() && (key.back() == ' ' || key.back() == '\t')) key.pop_back();
                std::string val = line.substr(eq + 1);
                size_t va = val.find_first_not_of(" \t");
                if (va != std::string::npos) val = val.substr(va);
                else val.clear();
                if (key == "url") {
                    out.url = tt_utf8_to_u16(val);
                } else if (key == "iconfile" && !val.empty()) {
                    out.icon_file = tt_utf8_to_u16(val);
                    out.has_icon_file = true;
                } else if (key == "iconindex" && !val.empty()) {
                    char *ep = nullptr;
                    long v = strtol(val.c_str(), &ep, 10);
                    if (ep && ep != val.c_str()) {
                        out.icon_index = (int32_t)v;
                        out.has_icon_index = true;
                    }
                } else if (key == "workingdirectory" && !val.empty()) {
                    out.working_dir = tt_utf8_to_u16(val);
                    out.has_working_dir = true;
                } else if (key == "hotkey" && !val.empty()) {
                    char *ep = nullptr;
                    long v = strtol(val.c_str(), &ep, 10);
                    if (ep && ep != val.c_str()) {
                        out.hotkey = (uint16_t)v;
                        out.has_hotkey = true;
                    }
                } else if (key == "showcommand" && !val.empty()) {
                    char *ep = nullptr;
                    long v = strtol(val.c_str(), &ep, 10);
                    if (ep && ep != val.c_str()) {
                        out.show_cmd = (int32_t)v;
                        out.has_show_cmd = true;
                    }
                } else if (key == "comment" && !val.empty()) {
                    out.comment = tt_utf8_to_u16(val);
                    out.has_comment = true;
                } else if (key == "description" && !val.empty()) {
                    out.description = tt_utf8_to_u16(val);
                    out.has_description = true;
                }
            }
        }
    }
    return !out.url.empty();
}

static size_t url_scheme_len(const std::u16string &s)
{
    if (s.empty()) return 0;
    char16_t c0 = s[0];
    if (!((c0 >= 'a' && c0 <= 'z') || (c0 >= 'A' && c0 <= 'Z'))) return 0;
    for (size_t i = 1; i < s.size(); i++) {
        char16_t c = s[i];
        if (c == ':') return i;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'))
            return 0;
    }
    return 0;
}

static std::u16string canonicalize_shortcut_url(std::u16string nu, DWORD dwInFlags)
{
    if (nu.empty()) return {};
    if (dwInFlags & IURL_SETURL_FL_GUESS_PROTOCOL_) {
        typedef HRESULT (WINAPI *uas_fn)(LPCWSTR, LPWSTR, DWORD *, DWORD);
        static void *uas_s;
        auto uas = shdoc_fn<uas_fn>(&uas_s, "shlwapi", "UrlApplySchemeW");
        if (uas) {
            DWORD cap = 4096;
            for (int tries = 0; tries < 2; tries++) {
                auto buf = tt::try_make_unique<WCHAR[]>(cap);
                if (!buf) break;
                DWORD cch = cap;
                /* URL_APPLY_DEFAULT (1) | URL_APPLY_GUESSSCHEME (2) */
                HRESULT hr = uas((LPCWSTR)nu.c_str(), buf.get(), &cch, 3);
                if (hr == S_OK && cch > 0 && cch < cap) {
                    nu.assign((const char16_t *)buf.get(), cch);
                    break;
                }
                if (hr == E_POINTER && cch > cap && cch < 0xFFFFFFFFu) {
                    cap = cch + 1;
                    continue;
                }
                break;
            }
        } else if (!url_scheme_len(nu)) {
            std::string lo = to_lower_ascii(tt_u16_to_utf8(nu));
            if (lo.rfind("ftp.", 0) == 0) nu = u"ftp://" + nu;
            else nu = u"http://" + nu;
        }
    }
    size_t slen = url_scheme_len(nu);
    if (!slen) return {};
    /* Append trailing '/' to bare authority URLs for http/https/ftp (Win11 canonicalization) */
    std::string scheme = to_lower_ascii(tt_u16_to_utf8(nu.substr(0, slen)));
    if ((scheme == "http" || scheme == "https" || scheme == "ftp") &&
        nu.size() > slen + 3 && nu[slen] == ':' && nu[slen + 1] == '/' && nu[slen + 2] == '/') {
        size_t host_start = slen + 3;
        if (nu.find_first_of(u"/?#", host_start) == std::u16string::npos)
            nu.push_back(u'/');
    }
    return nu;
}

static bool looks_like_url(const std::string &s)
{
    if (s.find("://") != std::string::npos) return true;
    std::string lo = to_lower_ascii(s);
    return lo.rfind("mailto:", 0) == 0 || lo.rfind("file:", 0) == 0;
}

static HRESULT invoke_url_command(HWND hwnd, LPCWSTR verb, const std::u16string &url, DWORD flags, int show_cmd)
{
    if (url.empty()) return E_FAIL;
    static void *se_s;
    auto se = shdoc_fn<shellexecw_fn>(&se_s, "shell32", "ShellExecuteW");
    if (!se) return E_FAIL;
    LPCWSTR v = (flags & IURL_INVOKECOMMAND_FL_USE_DEFAULT_VERB_) ? nullptr : verb;
    HINSTANCE r = se(hwnd, v, (LPCWSTR)url.c_str(), nullptr, nullptr, show_cmd ? show_cmd : 1);
    return ((uintptr_t)r > 32) ? S_OK : E_FAIL;
}

} // namespace

/* ===================================================================== COM interfaces (external linkage) */

struct IPersistFile_shdoc : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(LPCWSTR pszFileName, DWORD dwMode) = 0;
    virtual HRESULT WINAPI Save(LPCWSTR pszFileName, BOOL fRemember) = 0;
    virtual HRESULT WINAPI SaveCompleted(LPCWSTR pszFileName) = 0;
    virtual HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) = 0;
};

struct IUniformResourceLocatorA_shdoc : tt::IUnknown {
    virtual HRESULT WINAPI SetURL(LPCSTR pcszURL, DWORD dwInFlags) = 0;
    virtual HRESULT WINAPI GetURL(LPSTR *ppszURL) = 0;
    virtual HRESULT WINAPI InvokeCommand(URLINVOKECOMMANDINFOA_ *purlici) = 0;
};

struct IUniformResourceLocatorW_shdoc : tt::IUnknown {
    virtual HRESULT WINAPI SetURL(LPCWSTR pcszURL, DWORD dwInFlags) = 0;
    virtual HRESULT WINAPI GetURL(LPWSTR *ppszURL) = 0;
    virtual HRESULT WINAPI InvokeCommand(URLINVOKECOMMANDINFOW_ *purlici) = 0;
};

struct IClassFactory_shdoc : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};

namespace {

static inline bool guid_eq_fast(const GUID &a, const GUID &b)
{
    uint64_t a0, a1, b0, b1;
    memcpy(&a0, &a, 8); memcpy(&a1, (const char *)&a + 8, 8);
    memcpy(&b0, &b, 8); memcpy(&b1, (const char *)&b + 8, 8);
    return a0 == b0 && a1 == b1;
}

class InternetShortcut final : public IUniformResourceLocatorW_shdoc {
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    UrlShortcutData data_;
    std::u16string cur_file_;
    std::u16string hook_folder_;
    std::u16string arguments_;
    std::u16string rel_path_;
    std::unordered_map<ULONG, std::u16string> prop_names_;
    tt_shdocvw_com::FILETIME_sd ctime_{}, atime_{}, mtime_{};
    bool dirty_ = false;

    static constexpr ULONG PID_IS_URL_        = 2;
    static constexpr ULONG PID_IS_NAME_       = 4;
    static constexpr ULONG PID_IS_WORKINGDIR_ = 5;
    static constexpr ULONG PID_IS_HOTKEY_     = 6;
    static constexpr ULONG PID_IS_SHOWCMD_    = 7;
    static constexpr ULONG PID_IS_ICONINDEX_  = 8;
    static constexpr ULONG PID_IS_ICONFILE_   = 9;
    static constexpr ULONG PID_IS_DESCRIPTION_= 12;
    static constexpr ULONG PID_IS_COMMENT_    = 13;

    static bool append_u16_utf8(tt::TryBuf &out, const std::u16string &s)
    {
        char tmp[256];
        size_t pos = 0;
        auto flush = [&]() -> bool {
            if (!pos) return true;
            bool ok = out.append(tmp, pos);
            pos = 0;
            return ok;
        };
        for (size_t i = 0; i < s.size(); i++) {
            uint32_t cp = s[i];
            if (cp >= 0xD800 && cp <= 0xDBFF && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] <= 0xDFFF)
                cp = 0x10000u + (((cp - 0xD800u) << 10) | (s[++i] - 0xDC00u));
            if (pos + 4 > sizeof(tmp) && !flush()) return false;
            if (cp < 0x80) tmp[pos++] = (char)cp;
            else if (cp < 0x800) { tmp[pos++] = (char)(0xC0 | (cp >> 6)); tmp[pos++] = (char)(0x80 | (cp & 0x3F)); }
            else if (cp < 0x10000) { tmp[pos++] = (char)(0xE0 | (cp >> 12)); tmp[pos++] = (char)(0x80 | ((cp >> 6) & 0x3F)); tmp[pos++] = (char)(0x80 | (cp & 0x3F)); }
            else { tmp[pos++] = (char)(0xF0 | (cp >> 18)); tmp[pos++] = (char)(0x80 | ((cp >> 12) & 0x3F)); tmp[pos++] = (char)(0x80 | ((cp >> 6) & 0x3F)); tmp[pos++] = (char)(0x80 | (cp & 0x3F)); }
        }
        return flush();
    }

    bool serialize_locked(tt::TryBuf &body) const
    {
        body.clear();
        auto add_lit = [&](const char *s) -> bool { return body.append(s, strlen(s)); };
        auto add_kv_w = [&](const char *k, const std::u16string &v) -> bool {
            return add_lit(k) && append_u16_utf8(body, v) && body.append("\r\n", 2);
        };
        auto add_kv_i = [&](const char *k, long long v) -> bool {
            char num[32];
            int n = snprintf(num, sizeof(num), "%lld\r\n", v);
            return n > 0 && add_lit(k) && body.append(num, (size_t)n);
        };
        if (!add_kv_w("[InternetShortcut]\r\nURL=", data_.url)) return false;
        if (data_.has_icon_file && !add_kv_w("IconFile=", data_.icon_file)) return false;
        if (data_.has_icon_index && !add_kv_i("IconIndex=", data_.icon_index)) return false;
        if (data_.has_working_dir && !add_kv_w("WorkingDirectory=", data_.working_dir)) return false;
        if (data_.has_hotkey && !add_kv_i("HotKey=", (unsigned)data_.hotkey)) return false;
        if (data_.has_show_cmd && !add_kv_i("ShowCommand=", data_.show_cmd)) return false;
        if (data_.has_description && !add_kv_w("Description=", data_.description)) return false;
        if (data_.has_comment && !add_kv_w("Comment=", data_.comment)) return false;
        return true;
    }

    struct PersistTearoff final : IPersistFile_shdoc {
        InternetShortcut *owner;
        explicit PersistTearoff(InternetShortcut *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI TT_NOSP GetClassID(GUID *pClassID) override
        {
            return (pClassID && tt_probe_poke_copy(pClassID, &CLSID_InternetShortcut_, sizeof(GUID))) ? S_OK : E_INVALIDARG;
        }
        HRESULT WINAPI IsDirty() override
        {
            tt::SysvScopedLock lk(owner->lock_);
            return owner->dirty_ ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Load(LPCWSTR pszFileName, DWORD dwMode) override
        {
            (void)dwMode;
            std::u16string path;
            bool oom = false;
            if (!pszFileName || !tt_peek_guest_wstr(pszFileName, path, false, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (path.empty()) return E_INVALIDARG;
            {
                tt::SysvScopedLock lk(owner->lock_);
                if (!owner->cur_file_.empty()) return E_FAIL;
            }
            std::string raw;
            if (!read_win_file((LPCWSTR)path.c_str(), raw)) return STG_E_FILENOTFOUND;
            UrlShortcutData parsed;
            if (!parse_url_shortcut_content(decode_text_file(raw), parsed)) return E_FAIL;
            tt::SysvScopedLock lk(owner->lock_);
            if (!owner->cur_file_.empty()) return E_FAIL;
            owner->data_ = std::move(parsed);
            owner->cur_file_ = std::move(path);
            owner->dirty_ = false;
            return S_OK;
        }
        HRESULT WINAPI Save(LPCWSTR pszFileName, BOOL fRemember) override
        {
            std::u16string target;
            if (pszFileName) {
                bool oom = false;
                if (!tt_peek_guest_wstr(pszFileName, target, false, &oom))
                    return oom ? E_OUTOFMEMORY : E_INVALIDARG;
                if (target.empty()) return E_INVALIDARG;
            }
            tt::TryBuf body;
            bool empty_url = false;
            bool oom = false;
            {
                tt::SysvScopedLock lk(owner->lock_);
                if (target.empty()) {
                    if (!tt::try_str_reserve(target, owner->cur_file_.size())) oom = true;
                    else target = owner->cur_file_;
                }
                empty_url = owner->data_.url.empty();
                if (!oom && !empty_url && !owner->serialize_locked(body)) oom = true;
            }
            if (oom) return E_OUTOFMEMORY;
            if (target.empty() || empty_url) return E_FAIL;
            if (!write_win_file((LPCWSTR)target.c_str(), body.data(), body.size())) return E_FAIL;
            if (fRemember || !pszFileName) {
                tt::SysvScopedLock lk(owner->lock_);
                owner->cur_file_ = target;
                owner->dirty_ = false;
            }
            return S_OK;
        }
        HRESULT WINAPI SaveCompleted(LPCWSTR pszFileName) override
        {
            if (pszFileName) {
                std::u16string f;
                bool oom = false;
                if (!tt_peek_guest_wstr(pszFileName, f, false, &oom))
                    return oom ? E_OUTOFMEMORY : E_INVALIDARG;
                tt::SysvScopedLock lk(owner->lock_);
                owner->cur_file_ = std::move(f);
            }
            return S_OK;
        }
        HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) override
        {
            if (!tt::com_clear(ppszFileName)) return E_INVALIDARG;
            std::u16string f;
            {
                tt::SysvScopedLock lk(owner->lock_);
                f = owner->cur_file_;
            }
            if (f.empty()) return S_FALSE;
            WCHAR *res = tt_co_wcsdup_alloc((const WCHAR *)f.c_str());
            if (!res) return E_OUTOFMEMORY;
            if (!tt::com_poke_ptr_ms((void **)ppszFileName, res)) { tt_CoTaskMemFree(res); return E_POINTER; }
            return S_OK;
        }
    } persist_;

    struct PropStorageObj final : tt::Com<PropStorageObj, tt_shdocvw_com::IPropertyStorage_sd> {
        InternetShortcut *owner_;
        GUID fmtid_;
        DWORD mode_;
        PropStorageObj(InternetShortcut *o, const GUID &f, DWORD m) : owner_(o), fmtid_(f), mode_(m) { owner_->AddRef(); }
        ~PropStorageObj() { owner_->Release(); }
        HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
        {
            if (!tt::com_clear(out)) return E_POINTER;
            GUID g{};
            if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
            return qi(g, out, { &IID_IPropertyStorage_sd_ });
        }
        HRESULT WINAPI ReadMultiple(ULONG cpspec, const tt_shdocvw_com::PROPSPEC_sd *rgpspec, PROPVARIANT *rgpropvar) override
        {
            if (cpspec == 0) return S_FALSE;
            size_t sz_ps = 0, sz_pv = 0;
            if (!rgpspec || !rgpropvar ||
                !tt::checked_mul((size_t)cpspec, sizeof(tt_shdocvw_com::PROPSPEC_sd), &sz_ps) ||
                !tt::checked_mul((size_t)cpspec, sizeof(PROPVARIANT), &sz_pv) ||
                !tt_mem_readable(rgpspec, sz_ps) || !tt_mem_writable(rgpropvar, sz_pv))
                return E_INVALIDARG;
            std::vector<PROPVARIANT> out_pvs;
            if (!tt::try_vec_grow(out_pvs, cpspec)) return E_OUTOFMEMORY;
            out_pvs.resize(cpspec);
            memset(out_pvs.data(), 0, sz_pv);
            bool any_found = false;
            UrlShortcutData d;
            {
                tt::SysvScopedLock lk(owner_->lock_);
                d = owner_->data_;
            }
            auto cleanup_staged = [&](ULONG count) {
                for (ULONG j = 0; j < count; j++) {
                    if (out_pvs[j].vt == VT_LPWSTR && out_pvs[j].pwszVal)
                        tt_CoTaskMemFree(out_pvs[j].pwszVal);
                }
            };
            for (ULONG i = 0; i < cpspec; i++) {
                tt_shdocvw_com::PROPSPEC_sd spec{};
                if (!tt_probe_peek_copy(&spec, rgpspec + i, sizeof(spec))) {
                    cleanup_staged(i);
                    return E_INVALIDARG;
                }
                if (spec.ulKind != 1 /* PRSPEC_PROPID */) continue;
                PROPVARIANT pv{};
                bool found = false;
                switch (spec.propid) {
                case PID_IS_URL_:
                    if (!d.url.empty()) {
                        pv.vt = VT_LPWSTR;
                        pv.pwszVal = tt_co_wcsdup_alloc((const WCHAR *)d.url.c_str());
                        if (!pv.pwszVal) { cleanup_staged(i); return E_OUTOFMEMORY; }
                        found = true;
                    }
                    break;
                case PID_IS_ICONFILE_:
                    if (d.has_icon_file) {
                        pv.vt = VT_LPWSTR;
                        pv.pwszVal = tt_co_wcsdup_alloc((const WCHAR *)d.icon_file.c_str());
                        if (!pv.pwszVal) { cleanup_staged(i); return E_OUTOFMEMORY; }
                        found = true;
                    }
                    break;
                case PID_IS_ICONINDEX_:
                    if (d.has_icon_index) {
                        pv.vt = VT_I4;
                        pv.lVal = d.icon_index;
                        found = true;
                    }
                    break;
                case PID_IS_WORKINGDIR_:
                    if (d.has_working_dir) {
                        pv.vt = VT_LPWSTR;
                        pv.pwszVal = tt_co_wcsdup_alloc((const WCHAR *)d.working_dir.c_str());
                        if (!pv.pwszVal) { cleanup_staged(i); return E_OUTOFMEMORY; }
                        found = true;
                    }
                    break;
                case PID_IS_HOTKEY_:
                    if (d.has_hotkey) {
                        pv.vt = VT_UI2;
                        pv.ulVal = d.hotkey;
                        found = true;
                    }
                    break;
                case PID_IS_SHOWCMD_:
                    if (d.has_show_cmd) {
                        pv.vt = VT_I4;
                        pv.lVal = d.show_cmd;
                        found = true;
                    }
                    break;
                case PID_IS_DESCRIPTION_:
                    if (d.has_description) {
                        pv.vt = VT_LPWSTR;
                        pv.pwszVal = tt_co_wcsdup_alloc((const WCHAR *)d.description.c_str());
                        if (!pv.pwszVal) { cleanup_staged(i); return E_OUTOFMEMORY; }
                        found = true;
                    }
                    break;
                case PID_IS_COMMENT_:
                    if (d.has_comment) {
                        pv.vt = VT_LPWSTR;
                        pv.pwszVal = tt_co_wcsdup_alloc((const WCHAR *)d.comment.c_str());
                        if (!pv.pwszVal) { cleanup_staged(i); return E_OUTOFMEMORY; }
                        found = true;
                    }
                    break;
                default:
                    break;
                }
                if (found) {
                    out_pvs[i] = pv;
                    any_found = true;
                }
            }
            if (!tt_probe_poke_copy(rgpropvar, out_pvs.data(), sz_pv)) {
                cleanup_staged(cpspec);
                return E_INVALIDARG;
            }
            return any_found ? S_OK : S_FALSE;
        }
        HRESULT WINAPI WriteMultiple(ULONG cpspec, const tt_shdocvw_com::PROPSPEC_sd *rgpspec,
                                     const PROPVARIANT *rgpropvar, ULONG propidNameFirst) override
        {
            (void)propidNameFirst;
            if ((mode_ & 3u) == 0 /* STGM_READ */) return STG_E_ACCESSDENIED;
            if (cpspec == 0) return S_OK;
            size_t sz_ps = 0, sz_pv = 0;
            if (!rgpspec || !rgpropvar ||
                !tt::checked_mul((size_t)cpspec, sizeof(tt_shdocvw_com::PROPSPEC_sd), &sz_ps) ||
                !tt::checked_mul((size_t)cpspec, sizeof(PROPVARIANT), &sz_pv) ||
                !tt_mem_readable(rgpspec, sz_ps) || !tt_mem_readable(rgpropvar, sz_pv))
                return E_INVALIDARG;

            /* Snapshot and validate all guest strings before locking. */
            struct Item { ULONG pid; USHORT vt; std::u16string s; int32_t i4; bool clear; };
            std::vector<Item> items;
            if (!tt::try_vec_grow(items, cpspec < 64 ? cpspec : 64)) return E_OUTOFMEMORY;
            for (ULONG i = 0; i < cpspec; i++) {
                tt_shdocvw_com::PROPSPEC_sd spec{};
                PROPVARIANT pv{};
                if (!tt_probe_peek_copy(&spec, rgpspec + i, sizeof(spec)) ||
                    !tt_probe_peek_copy(&pv, rgpropvar + i, sizeof(pv)))
                    return E_INVALIDARG;
                if (spec.ulKind != 1 /* PRSPEC_PROPID */) continue;
                Item it{ spec.propid, pv.vt, {}, 0, false };
                if (pv.vt == VT_EMPTY) {
                    it.clear = true;
                } else if (pv.vt == VT_LPWSTR || pv.vt == VT_BSTR) {
                    if (pv.pwszVal) {
                        bool oom = false;
                        if (!tt_peek_guest_wstr(pv.pwszVal, it.s, false, &oom))
                            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
                    }
                } else if (pv.vt == VT_LPSTR) {
                    const char *as = (const char *)pv.pwszVal;
                    if (as) {
                        std::string tmp;
                        bool oom = false;
                        if (!tt_peek_guest_astr(as, tmp, false, &oom))
                            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
                        if (!tt_acp_to_u16(tmp, it.s)) return E_OUTOFMEMORY;
                    }
                } else if (pv.vt == VT_I4 || pv.vt == VT_INT) {
                    it.i4 = pv.lVal;
                } else if (pv.vt == VT_UI4 || pv.vt == VT_UINT) {
                    it.i4 = (int32_t)pv.ulVal;
                } else if (pv.vt == VT_I2) {
                    it.i4 = (int16_t)(pv.ulVal & 0xffffu);
                } else if (pv.vt == VT_UI2) {
                    it.i4 = (int32_t)(pv.ulVal & 0xffffu);
                } else {
                    return STG_E_INVALIDPARAMETER;
                }
                if (!tt::try_vec_grow(items, items.size() + 1)) return E_OUTOFMEMORY;
                items.push_back(std::move(it));
            }
            {
                tt::SysvScopedLock lk(owner_->lock_);
                for (const auto &it : items) {
                    switch (it.pid) {
                    case PID_IS_URL_:
                        owner_->data_.url = it.clear ? std::u16string() : it.s;
                        break;
                    case PID_IS_ICONFILE_:
                        owner_->data_.icon_file = it.clear ? std::u16string() : it.s;
                        owner_->data_.has_icon_file = !it.clear && !it.s.empty();
                        break;
                    case PID_IS_ICONINDEX_:
                        owner_->data_.icon_index = it.clear ? 0 : it.i4;
                        owner_->data_.has_icon_index = !it.clear;
                        break;
                    case PID_IS_WORKINGDIR_:
                        owner_->data_.working_dir = it.clear ? std::u16string() : it.s;
                        owner_->data_.has_working_dir = !it.clear && !it.s.empty();
                        break;
                    case PID_IS_HOTKEY_:
                        owner_->data_.hotkey = it.clear ? 0 : (uint16_t)it.i4;
                        owner_->data_.has_hotkey = !it.clear;
                        break;
                    case PID_IS_SHOWCMD_:
                        owner_->data_.show_cmd = it.clear ? 1 : it.i4;
                        owner_->data_.has_show_cmd = !it.clear;
                        break;
                    case PID_IS_DESCRIPTION_:
                        owner_->data_.description = it.clear ? std::u16string() : it.s;
                        owner_->data_.has_description = !it.clear && !it.s.empty();
                        break;
                    case PID_IS_COMMENT_:
                        owner_->data_.comment = it.clear ? std::u16string() : it.s;
                        owner_->data_.has_comment = !it.clear && !it.s.empty();
                        break;
                    default:
                        break;
                    }
                }
                owner_->dirty_ = true;
            }
            return S_OK;
        }
        HRESULT WINAPI DeleteMultiple(ULONG cpspec, const tt_shdocvw_com::PROPSPEC_sd *rgpspec) override
        {
            if ((mode_ & 3u) == 0) return STG_E_ACCESSDENIED;
            if (cpspec == 0) return S_OK;
            size_t sz = 0;
            if (!rgpspec || !tt::checked_mul((size_t)cpspec, sizeof(tt_shdocvw_com::PROPSPEC_sd), &sz) ||
                !tt_mem_readable(rgpspec, sz))
                return E_INVALIDARG;
            std::vector<ULONG> pids;
            if (!tt::try_vec_grow(pids, cpspec < 64 ? cpspec : 64)) return E_OUTOFMEMORY;
            for (ULONG i = 0; i < cpspec; i++) {
                tt_shdocvw_com::PROPSPEC_sd spec{};
                if (!tt_probe_peek_copy(&spec, rgpspec + i, sizeof(spec))) return E_INVALIDARG;
                if (spec.ulKind == 1) {
                    if (!tt::try_vec_grow(pids, pids.size() + 1)) return E_OUTOFMEMORY;
                    pids.push_back(spec.propid);
                }
            }
            tt::SysvScopedLock lk(owner_->lock_);
            for (ULONG pid : pids) {
                switch (pid) {
                case PID_IS_URL_: owner_->data_.url.clear(); break;
                case PID_IS_ICONFILE_: owner_->data_.icon_file.clear(); owner_->data_.has_icon_file = false; break;
                case PID_IS_ICONINDEX_: owner_->data_.icon_index = 0; owner_->data_.has_icon_index = false; break;
                case PID_IS_WORKINGDIR_: owner_->data_.working_dir.clear(); owner_->data_.has_working_dir = false; break;
                case PID_IS_HOTKEY_: owner_->data_.hotkey = 0; owner_->data_.has_hotkey = false; break;
                case PID_IS_SHOWCMD_: owner_->data_.show_cmd = 1; owner_->data_.has_show_cmd = false; break;
                case PID_IS_DESCRIPTION_: owner_->data_.description.clear(); owner_->data_.has_description = false; break;
                case PID_IS_COMMENT_: owner_->data_.comment.clear(); owner_->data_.has_comment = false; break;
                default: break;
                }
            }
            owner_->dirty_ = true;
            return S_OK;
        }
        struct PropStgEnum final : tt::Com<PropStgEnum, tt_shdocvw_com::IEnumSTATPROPSTG_sd> {
            struct Item { std::u16string name; ULONG propid; WORD vt; };
            std::vector<Item> items_;
            size_t pos_ = 0;
            explicit PropStgEnum(std::vector<Item> items, size_t start = 0) : items_(std::move(items)), pos_(start) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
            {
                static const GUID kIID = { 0x00000139, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
                return qi(iid, out, { &kIID });
            }
            HRESULT WINAPI Next(ULONG celt, tt_shdocvw_com::STATPROPSTG_sd *rgelt, ULONG *fetched) override
            {
                if (fetched && !tt_mem_writable(fetched, sizeof(*fetched))) return E_POINTER;
                if (celt > 1 && !fetched) return E_INVALIDARG;
                if (celt == 0) {
                    if (fetched && !tt::com_poke_u32_ms((uint32_t *)fetched, 0u)) return E_POINTER;
                    return S_OK;
                }
                size_t sz = 0;
                if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(*rgelt), &sz) || !tt_mem_writable(rgelt, sz)) return E_POINTER;
                size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
                ULONG take = (ULONG)(avail < celt ? avail : celt);
                std::vector<tt_shdocvw_com::STATPROPSTG_sd> staged;
                if (take) {
                    if (!tt::try_vec_grow(staged, take)) return E_OUTOFMEMORY;
                    staged.resize(take);
                    memset(staged.data(), 0, (size_t)take * sizeof(*rgelt));
                }
                auto free_staged = [&](ULONG n) {
                    for (ULONG j = 0; j < n; ++j)
                        if (staged[j].lpwstrName) tt_CoTaskMemFree(staged[j].lpwstrName);
                };
                for (ULONG got = 0; got < take; ++got) {
                    const auto &it = items_[pos_ + got];
                    if (!it.name.empty()) {
                        staged[got].lpwstrName = tt_co_wcsdup_alloc((const WCHAR *)it.name.c_str());
                        if (!staged[got].lpwstrName) { free_staged(got); return E_OUTOFMEMORY; }
                    }
                    staged[got].propid = it.propid;
                    staged[got].vt = it.vt;
                }
                if (fetched && !tt::com_poke_u32_ms((uint32_t *)fetched, take)) {
                    free_staged(take);
                    return E_POINTER;
                }
                size_t copy_bytes = (size_t)take * sizeof(*rgelt);
                if (take && !tt_poke_copy(rgelt, staged.data(), copy_bytes)) {
                    if (fetched) (void)tt::com_poke_u32_ms((uint32_t *)fetched, 0u);
                    tt_poke_zero_rollback(rgelt, copy_bytes);
                    free_staged(take);
                    return E_POINTER;
                }
                pos_ += take;
                return take == celt ? S_OK : S_FALSE;
            }
            HRESULT WINAPI Skip(ULONG celt) override
            {
                size_t rem = items_.size() - pos_;
                if (celt <= rem) { pos_ += celt; return S_OK; }
                pos_ = items_.size();
                return S_FALSE;
            }
            HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
            HRESULT WINAPI Clone(tt_shdocvw_com::IEnumSTATPROPSTG_sd **pp) override
            {
                if (!tt::com_clear(pp)) return E_POINTER;
                auto *obj = new (std::nothrow) PropStgEnum(items_, pos_);
                return tt::com_publish_owned(pp, obj);
            }
        };
        HRESULT WINAPI ReadPropertyNames(ULONG cpropid, const ULONG *rgpropid, WCHAR **rglpwstrName) override
        {
            if (cpropid == 0) return S_OK;
            size_t sz_id = 0, sz_out = 0;
            if (!rgpropid || !rglpwstrName || !tt::checked_mul((size_t)cpropid, sizeof(ULONG), &sz_id) ||
                !tt::checked_mul((size_t)cpropid, sizeof(WCHAR *), &sz_out) ||
                !tt_mem_readable(rgpropid, sz_id) || !tt_mem_writable(rglpwstrName, sz_out))
                return E_INVALIDARG;
            std::vector<ULONG> ids;
            if (!tt::try_vec_grow(ids, cpropid)) return E_OUTOFMEMORY;
            ids.resize(cpropid);
            if (!tt_probe_peek_copy(ids.data(), rgpropid, sz_id)) return E_INVALIDARG;
            std::unordered_map<ULONG, std::u16string> names_snap;
            {
                tt::SysvScopedLock lk(owner_->lock_);
                names_snap = owner_->prop_names_;
            }
            std::vector<WCHAR *> out_names;
            if (!tt::try_vec_grow(out_names, cpropid)) return E_OUTOFMEMORY;
            out_names.assign(cpropid, nullptr);
            bool any = false;
            for (ULONG i = 0; i < cpropid; ++i) {
                auto it = names_snap.find(ids[i]);
                if (it != names_snap.end()) {
                    WCHAR *dup = tt_co_wcsdup_alloc((const WCHAR *)it->second.c_str());
                    if (!dup) {
                        for (ULONG j = 0; j < i; ++j) if (out_names[j]) tt_CoTaskMemFree(out_names[j]);
                        return E_OUTOFMEMORY;
                    }
                    out_names[i] = dup;
                    any = true;
                }
            }
            if (!tt_probe_poke_copy(rglpwstrName, out_names.data(), sz_out)) {
                for (WCHAR *p : out_names) if (p) tt_CoTaskMemFree(p);
                return E_INVALIDARG;
            }
            return any ? S_OK : S_FALSE;
        }
        HRESULT WINAPI WritePropertyNames(ULONG cpropid, const ULONG *rgpropid, const WCHAR *const *rglpwstrName) override
        {
            if ((mode_ & 3u) == 0) return STG_E_ACCESSDENIED;
            if (cpropid == 0) return S_OK;
            size_t sz_id = 0, sz_nm = 0;
            if (!rgpropid || !rglpwstrName || !tt::checked_mul((size_t)cpropid, sizeof(ULONG), &sz_id) ||
                !tt::checked_mul((size_t)cpropid, sizeof(const WCHAR *), &sz_nm) ||
                !tt_mem_readable(rgpropid, sz_id) || !tt_mem_readable(rglpwstrName, sz_nm))
                return E_INVALIDARG;
            std::vector<std::pair<ULONG, std::u16string>> pairs;
            if (!tt::try_vec_grow(pairs, cpropid)) return E_OUTOFMEMORY;
            for (ULONG i = 0; i < cpropid; ++i) {
                ULONG id = 0;
                const WCHAR *nm = nullptr;
                if (!tt_probe_peek_copy(&id, rgpropid + i, sizeof(id)) ||
                    !tt_probe_peek_copy(&nm, rglpwstrName + i, sizeof(nm)) || !nm)
                    return E_INVALIDARG;
                std::u16string name;
                bool oom = false;
                if (!tt_peek_guest_wstr(nm, name, false, &oom))
                    return oom ? E_OUTOFMEMORY : E_INVALIDARG;
                pairs.emplace_back(id, std::move(name));
            }
            std::vector<ULONG> inserted_keys;
            if (!tt::try_vec_grow(inserted_keys, pairs.size())) return E_OUTOFMEMORY;
            tt::SysvScopedLock lk(owner_->lock_);
            for (const auto &pr : pairs) {
                if (owner_->prop_names_.find(pr.first) == owner_->prop_names_.end()) {
                    if (!tt::try_hash_insert_probe(owner_->prop_names_)) {
                        for (ULONG k : inserted_keys) owner_->prop_names_.erase(k);
                        return E_OUTOFMEMORY;
                    }
                    owner_->prop_names_.emplace(pr.first, std::u16string{});
                    inserted_keys.push_back(pr.first);
                }
            }
            for (auto &pr : pairs) owner_->prop_names_.find(pr.first)->second = std::move(pr.second);
            owner_->dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI DeletePropertyNames(ULONG cpropid, const ULONG *rgpropid) override
        {
            if ((mode_ & 3u) == 0) return STG_E_ACCESSDENIED;
            if (cpropid == 0) return S_OK;
            size_t sz_id = 0;
            if (!rgpropid || !tt::checked_mul((size_t)cpropid, sizeof(ULONG), &sz_id) || !tt_mem_readable(rgpropid, sz_id))
                return E_INVALIDARG;
            std::vector<ULONG> ids;
            if (!tt::try_vec_grow(ids, cpropid)) return E_OUTOFMEMORY;
            ids.resize(cpropid);
            if (!tt_probe_peek_copy(ids.data(), rgpropid, sz_id)) return E_INVALIDARG;
            tt::SysvScopedLock lk(owner_->lock_);
            for (ULONG id : ids) owner_->prop_names_.erase(id);
            owner_->dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI Commit(DWORD grfCommitFlags) override
        {
            (void)grfCommitFlags;
            if ((mode_ & 3u) == 0) return STG_E_ACCESSDENIED;
            std::u16string target;
            tt::TryBuf body;
            bool empty_url = false;
            bool oom = false;
            {
                tt::SysvScopedLock lk(owner_->lock_);
                if (!tt::try_str_reserve(target, owner_->cur_file_.size())) oom = true;
                else target = owner_->cur_file_;
                empty_url = owner_->data_.url.empty();
                if (!oom && !target.empty() && !empty_url && !owner_->serialize_locked(body)) oom = true;
            }
            if (oom) return E_OUTOFMEMORY;
            if (!target.empty() && !empty_url) {
                if (!write_win_file((LPCWSTR)target.c_str(), body.data(), body.size())) return E_FAIL;
                tt::SysvScopedLock lk(owner_->lock_);
                owner_->dirty_ = false;
            }
            return S_OK;
        }
        HRESULT WINAPI Revert() override { return S_OK; }
        HRESULT WINAPI Enum(void **ppenum) override
        {
            if (!tt::com_clear(ppenum)) return E_POINTER;
            std::vector<PropStgEnum::Item> items;
            if (!tt::try_vec_grow(items, 8)) return E_OUTOFMEMORY;
            bool oom = false;
            {
                tt::SysvScopedLock lk(owner_->lock_);
                auto add_item = [&](ULONG pid, USHORT vt) {
                    if (oom) return;
                    std::u16string nm;
                    auto it = owner_->prop_names_.find(pid);
                    if (it != owner_->prop_names_.end()) {
                        if (!tt::try_str_reserve(nm, it->second.size())) { oom = true; return; }
                        nm = it->second;
                    }
                    items.push_back({ std::move(nm), pid, vt });
                };
                if (!owner_->data_.url.empty()) add_item(PID_IS_URL_, VT_LPWSTR);
                if (owner_->data_.has_icon_file) add_item(PID_IS_ICONFILE_, VT_LPWSTR);
                if (owner_->data_.has_icon_index) add_item(PID_IS_ICONINDEX_, VT_I4);
                if (owner_->data_.has_working_dir) add_item(PID_IS_WORKINGDIR_, VT_LPWSTR);
                if (owner_->data_.has_hotkey) add_item(PID_IS_HOTKEY_, VT_UI2);
                if (owner_->data_.has_show_cmd) add_item(PID_IS_SHOWCMD_, VT_I4);
                if (owner_->data_.has_description) add_item(PID_IS_DESCRIPTION_, VT_LPWSTR);
                if (owner_->data_.has_comment) add_item(PID_IS_COMMENT_, VT_LPWSTR);
            }
            if (oom) return E_OUTOFMEMORY;
            auto *obj = new (std::nothrow) PropStgEnum(std::move(items));
            return tt::com_publish_owned(ppenum, static_cast<tt_shdocvw_com::IEnumSTATPROPSTG_sd *>(obj), obj);
        }
        HRESULT WINAPI TT_NOSP SetTimes(const void *pctime, const void *patime, const void *pmtime) override
        {
            if ((mode_ & 3u) == 0) return STG_E_ACCESSDENIED;
            tt_shdocvw_com::FILETIME_sd ct{}, at{}, mt{};
            if (pctime && !tt_probe_peek_copy(&ct, pctime, sizeof(ct))) return E_INVALIDARG;
            if (patime && !tt_probe_peek_copy(&at, patime, sizeof(at))) return E_INVALIDARG;
            if (pmtime && !tt_probe_peek_copy(&mt, pmtime, sizeof(mt))) return E_INVALIDARG;
            tt::SysvScopedLock lk(owner_->lock_);
            if (pctime) owner_->ctime_ = ct;
            if (patime) owner_->atime_ = at;
            if (pmtime) owner_->mtime_ = mt;
            return S_OK;
        }
        HRESULT WINAPI SetClass(const GUID &) override { return S_OK; }
        HRESULT WINAPI Stat(void *statpsstg) override
        {
            if (!statpsstg) return E_INVALIDARG;
            tt_shdocvw_com::STATPROPSETSTG_sd st{};
            st.fmtid = fmtid_;
            {
                tt::SysvScopedLock lk(owner_->lock_);
                st.mtime = owner_->mtime_;
                st.ctime = owner_->ctime_;
                st.atime = owner_->atime_;
            }
            return tt_probe_poke_copy(statpsstg, &st, sizeof(st)) ? S_OK : E_INVALIDARG;
        }
    };

    struct PropSetStorageTearoff final : tt_shdocvw_com::IPropertySetStorage_sd {
        InternetShortcut *owner;
        explicit PropSetStorageTearoff(InternetShortcut *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI Create(const GUID &rfmtid, const GUID *pclsid, DWORD grfFlags, DWORD grfMode,
                              tt_shdocvw_com::IPropertyStorage_sd **ppprstg) override
        {
            (void)pclsid; (void)grfFlags;
            return Open(rfmtid, grfMode, ppprstg);
        }
        HRESULT WINAPI Open(const GUID &rfmtid, DWORD grfMode, tt_shdocvw_com::IPropertyStorage_sd **ppprstg) override
        {
            if (!tt::com_clear(ppprstg)) return E_POINTER;
            GUID g{};
            if (!tt_probe_guid_ref(rfmtid, &g)) return E_INVALIDARG;
            if (!(g == FMTID_Intshcut_sd_) && !(g == FMTID_InternetSite_sd_)) return STG_E_FILENOTFOUND;
            auto *ps = new (std::nothrow) PropStorageObj(owner, g, grfMode);
            return tt::com_publish_owned(ppprstg, ps);
        }
        struct PropSetStgEnum final : tt::Com<PropSetStgEnum, tt_shdocvw_com::IEnumSTATPROPSETSTG_sd> {
            std::vector<tt_shdocvw_com::STATPROPSETSTG_sd> items_;
            size_t pos_ = 0;
            PropSetStgEnum(std::vector<tt_shdocvw_com::STATPROPSETSTG_sd> items, size_t start = 0) : items_(std::move(items)), pos_(start) {}
            HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
            {
                static const GUID kIID = { 0x0000013b, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
                return qi(iid, out, { &kIID });
            }
            HRESULT WINAPI Next(ULONG celt, tt_shdocvw_com::STATPROPSETSTG_sd *rgelt, ULONG *fetched) override
            {
                if (fetched && !tt_mem_writable(fetched, sizeof(*fetched))) return E_POINTER;
                if (celt > 1 && !fetched) return E_INVALIDARG;
                if (celt == 0) {
                    if (fetched && !tt::com_poke_u32_ms((uint32_t *)fetched, 0u)) return E_POINTER;
                    return S_OK;
                }
                size_t sz = 0;
                if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(*rgelt), &sz) || !tt_mem_writable(rgelt, sz)) return E_POINTER;
                size_t avail = pos_ < items_.size() ? items_.size() - pos_ : 0;
                ULONG got = (ULONG)(avail < celt ? avail : celt);
                if (fetched && !tt::com_poke_u32_ms((uint32_t *)fetched, got))
                    return E_POINTER;
                if (got && !tt_probe_poke_copy(rgelt, items_.data() + pos_, (size_t)got * sizeof(*rgelt))) {
                    if (fetched) (void)tt::com_poke_u32_ms((uint32_t *)fetched, 0u);
                    return E_POINTER;
                }
                pos_ += got;
                return got == celt ? S_OK : S_FALSE;
            }
            HRESULT WINAPI Skip(ULONG celt) override
            {
                size_t rem = items_.size() - pos_;
                if (celt <= rem) { pos_ += celt; return S_OK; }
                pos_ = items_.size();
                return S_FALSE;
            }
            HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
            HRESULT WINAPI Clone(tt_shdocvw_com::IEnumSTATPROPSETSTG_sd **pp) override
            {
                if (!tt::com_clear(pp)) return E_POINTER;
                auto *obj = new (std::nothrow) PropSetStgEnum(items_, pos_);
                return tt::com_publish_owned(pp, obj);
            }
        };
        HRESULT WINAPI Delete(const GUID &rfmtid) override
        {
            GUID g{};
            if (!tt_probe_guid_ref(rfmtid, &g)) return E_INVALIDARG;
            if (!(g == FMTID_Intshcut_sd_) && !(g == FMTID_InternetSite_sd_)) return STG_E_FILENOTFOUND;
            tt::SysvScopedLock lk(owner->lock_);
            owner->data_ = UrlShortcutData{};
            owner->prop_names_.clear();
            owner->dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI Enum(void **ppenum) override
        {
            if (!tt::com_clear(ppenum)) return E_POINTER;
            tt_shdocvw_com::STATPROPSETSTG_sd st{};
            st.fmtid = FMTID_Intshcut_sd_;
            {
                tt::SysvScopedLock lk(owner->lock_);
                st.mtime = owner->mtime_;
                st.ctime = owner->ctime_;
                st.atime = owner->atime_;
            }
            std::vector<tt_shdocvw_com::STATPROPSETSTG_sd> items;
            if (!tt::try_vec_grow(items, 1)) return E_OUTOFMEMORY;
            items.push_back(st);
            auto *obj = new (std::nothrow) PropSetStgEnum(std::move(items));
            return tt::com_publish_owned(ppenum, static_cast<tt_shdocvw_com::IEnumSTATPROPSETSTG_sd *>(obj), obj);
        }
    } propset_;

    struct QueryInfoTearoff final : tt_shdocvw_com::IQueryInfo_sd {
        InternetShortcut *owner;
        explicit QueryInfoTearoff(InternetShortcut *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI GetInfoTip(DWORD, WCHAR **ppwszTip) override
        {
            if (!tt::com_clear(ppwszTip)) return E_POINTER;
            std::u16string tip;
            {
                tt::SysvScopedLock lk(owner->lock_);
                tip = owner->data_.has_comment ? owner->data_.comment : owner->data_.url;
            }
            if (tip.empty()) return S_FALSE;
            WCHAR *res = tt_co_wcsdup_alloc((const WCHAR *)tip.c_str());
            if (!res) return E_OUTOFMEMORY;
            if (!tt::com_poke_ptr_ms((void **)ppwszTip, res)) { tt_CoTaskMemFree(res); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI GetInfoFlags(DWORD *pdwFlags) override
        {
            return tt::com_poke_u32_ms((uint32_t *)pdwFlags, 0u) ? S_OK : E_POINTER;
        }
    } qinfo_;

    struct ShellLinkWTearoff final : tt_shdocvw_com::IShellLinkW_sd {
        InternetShortcut *owner;
        explicit ShellLinkWTearoff(InternetShortcut *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI GetPath(LPWSTR pszFile, int cch, void *, DWORD) override
        {
            std::u16string u;
            {
                tt::SysvScopedLock lk(owner->lock_);
                u = owner->data_.url;
            }
            return copy_w_out(pszFile, cch, u);
        }
        HRESULT WINAPI GetIDList(void **ppidl) override { if (ppidl) (void)tt::com_clear(ppidl); return S_FALSE; }
        HRESULT WINAPI SetIDList(const void *pidl) override
        {
            if (!pidl) return owner->SetURL(nullptr, 0);
            if (!tt_mem_readable(pidl, 2)) return E_INVALIDARG;
            typedef BOOL (WINAPI *sgp_t)(const void *, WCHAR *);
            auto fn = (sgp_t)SHDOC_BUILTIN("shell32", "SHGetPathFromIDListW");
            if (!fn) return E_FAIL;
            WCHAR path[260];
            path[0] = 0;
            if (!fn(pidl, path) || !path[0]) return E_INVALIDARG;
            return owner->SetURL(path, 0);
        }
        HRESULT WINAPI GetDescription(LPWSTR pszName, int cch) override
        {
            std::u16string s;
            {
                tt::SysvScopedLock lk(owner->lock_);
                s = owner->data_.description;
            }
            return copy_w_out(pszName, cch, s);
        }
        HRESULT WINAPI SetDescription(LPCWSTR pszName) override
        {
            std::u16string s;
            if (pszName) {
                bool oom = false;
                if (!tt_peek_guest_wstr(pszName, s, false, &oom))
                    return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            }
            tt::SysvScopedLock lk(owner->lock_);
            owner->data_.description = std::move(s);
            owner->data_.has_description = !owner->data_.description.empty();
            owner->dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI GetWorkingDirectory(LPWSTR pszDir, int cch) override
        {
            std::u16string s;
            {
                tt::SysvScopedLock lk(owner->lock_);
                s = owner->data_.working_dir;
            }
            return copy_w_out(pszDir, cch, s);
        }
        HRESULT WINAPI SetWorkingDirectory(LPCWSTR pszDir) override
        {
            std::u16string s;
            if (pszDir) {
                bool oom = false;
                if (!tt_peek_guest_wstr(pszDir, s, false, &oom))
                    return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            }
            tt::SysvScopedLock lk(owner->lock_);
            owner->data_.working_dir = std::move(s);
            owner->data_.has_working_dir = !owner->data_.working_dir.empty();
            owner->dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI GetArguments(LPWSTR pszArgs, int cch) override
        {
            std::u16string s;
            {
                tt::SysvScopedLock lk(owner->lock_);
                s = owner->arguments_;
            }
            return copy_w_out(pszArgs, cch, s);
        }
        HRESULT WINAPI SetArguments(LPCWSTR pszArgs) override
        {
            std::u16string s;
            if (pszArgs) {
                bool oom = false;
                if (!tt_peek_guest_wstr(pszArgs, s, false, &oom))
                    return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            }
            tt::SysvScopedLock lk(owner->lock_);
            owner->arguments_ = std::move(s);
            return S_OK;
        }
        HRESULT WINAPI TT_NOSP GetHotkey(WORD *pwHotkey) override
        {
            if (!pwHotkey) return E_POINTER;
            WORD v = tt::locked_copy(owner->lock_, owner->data_.hotkey);
            return tt_probe_poke_copy(pwHotkey, &v, sizeof(v)) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI SetHotkey(WORD wHotkey) override
        {
            tt::SysvScopedLock lk(owner->lock_);
            owner->data_.hotkey = wHotkey;
            owner->data_.has_hotkey = true;
            owner->dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI TT_NOSP GetShowCmd(int *piShowCmd) override
        {
            if (!piShowCmd) return E_POINTER;
            int v = tt::locked_copy(owner->lock_, owner->data_.show_cmd);
            return tt::com_poke_u32_ms((uint32_t *)piShowCmd, (uint32_t)v) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI SetShowCmd(int iShowCmd) override
        {
            tt::SysvScopedLock lk(owner->lock_);
            owner->data_.show_cmd = iShowCmd;
            owner->data_.has_show_cmd = true;
            owner->dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI GetIconLocation(LPWSTR pszIconPath, int cch, int *piIcon) override
        {
            if (!piIcon || !tt_mem_writable(piIcon, sizeof(*piIcon))) return E_POINTER;
            std::u16string f;
            int idx = 0;
            bool has = false;
            {
                tt::SysvScopedLock lk(owner->lock_);
                f = owner->data_.icon_file;
                idx = owner->data_.icon_index;
                has = owner->data_.has_icon_file;
            }
            if (!has) {
                if (pszIconPath && cch > 0) {
                    WCHAR nul = 0;
                    (void)tt_probe_poke_copy(pszIconPath, &nul, sizeof(nul));
                }
                return tt::com_poke_u32_ms((uint32_t *)piIcon, (uint32_t)idx) ? S_FALSE : E_POINTER;
            }
            HRESULT hr = copy_w_out(pszIconPath, cch, f);
            if (hr < 0) return hr;
            return tt::com_poke_u32_ms((uint32_t *)piIcon, (uint32_t)idx) ? hr : E_POINTER;
        }
        HRESULT WINAPI SetIconLocation(LPCWSTR pszIconPath, int iIcon) override
        {
            std::u16string s;
            if (pszIconPath) {
                bool oom = false;
                if (!tt_peek_guest_wstr(pszIconPath, s, false, &oom))
                    return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            }
            tt::SysvScopedLock lk(owner->lock_);
            owner->data_.icon_file = std::move(s);
            owner->data_.has_icon_file = !owner->data_.icon_file.empty();
            owner->data_.icon_index = iIcon;
            owner->data_.has_icon_index = true;
            owner->dirty_ = true;
            return S_OK;
        }
        HRESULT WINAPI SetRelativePath(LPCWSTR pszPathRel, DWORD dwReserved) override
        {
            if (dwReserved != 0 || !pszPathRel) return E_INVALIDARG;
            std::u16string s;
            bool oom = false;
            if (!tt_peek_guest_wstr(pszPathRel, s, false, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            tt::SysvScopedLock lk(owner->lock_);
            owner->rel_path_ = std::move(s);
            return S_OK;
        }
        HRESULT WINAPI Resolve(HWND, DWORD) override
        {
            std::u16string u, rel, cur;
            {
                tt::SysvScopedLock lk(owner->lock_);
                u = owner->data_.url;
                rel = owner->rel_path_;
                cur = owner->cur_file_;
            }
            if (u.empty()) return (HRESULT)0x80070002; /* ERROR_FILE_NOT_FOUND */

            std::u16string win_path;
            bool is_file_url = false;
            if (!tt_file_url_to_win_path(u, &win_path, nullptr, &is_file_url))
                return url_scheme_len(u) > 0 ? S_OK : (HRESULT)0x80070002;

            typedef DWORD (WINAPI *gfa_fn)(LPCWSTR);
            typedef DWORD (WINAPI *gfp_fn)(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
            static void *gfa_s, *gfp_s;
            auto gfa = shdoc_fn<gfa_fn>(&gfa_s, "kernel32", "GetFileAttributesW");
            if (!gfa) return E_FAIL;
            if (gfa((LPCWSTR)win_path.c_str()) != 0xFFFFFFFFu) return S_OK;
            DWORD err = tt_get_last_error();

            /* If the local target moved with the .url file, try the stored relative path */
            if (!rel.empty() && !cur.empty()) {
                size_t sl = cur.find_last_of(u"\\/");
                if (sl != std::u16string::npos) {
                    std::u16string cand = cur.substr(0, sl + 1) + rel;
                    if (auto gfp = shdoc_fn<gfp_fn>(&gfp_s, "kernel32", "GetFullPathNameW")) {
                        DWORD cap = 4096;
                        for (int tries = 0; tries < 2; tries++) {
                            auto full = tt::try_make_unique<WCHAR[]>(cap);
                            if (!full) break;
                            DWORD n = gfp((LPCWSTR)cand.c_str(), cap, full.get(), nullptr);
                            if (n > 0 && n < cap) {
                                cand.assign((const char16_t *)full.get(), n);
                                break;
                            }
                            if (n >= cap && n < 0xFFFFFFFFu) { cap = n + 1; continue; }
                            break;
                        }
                    }
                    if (gfa((LPCWSTR)cand.c_str()) != 0xFFFFFFFFu) {
                        std::u16string updated = cand;
                        if (is_file_url) {
                            for (auto &ch : updated) if (ch == u'\\') ch = u'/';
                            updated = (updated.size() >= 2 && updated[0] == u'/' && updated[1] == u'/')
                                ? (u"file:" + updated) : (u"file:///" + updated);
                        }
                        tt::SysvScopedLock lk(owner->lock_);
                        owner->data_.url = std::move(updated);
                        owner->dirty_ = true;
                        return S_OK;
                    }
                }
            }
            return err == 3 /* ERROR_PATH_NOT_FOUND */ ? (HRESULT)0x80070003 : (HRESULT)0x80070002;
        }
        HRESULT WINAPI SetPath(LPCWSTR pszFile) override { return owner->SetURL(pszFile, 0); }
    } slw_;

    struct ShellLinkATearoff final : tt_shdocvw_com::IShellLinkA_sd {
        InternetShortcut *owner;
        explicit ShellLinkATearoff(InternetShortcut *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI GetPath(LPSTR pszFile, int cch, void *, DWORD) override
        {
            std::u16string u;
            {
                tt::SysvScopedLock lk(owner->lock_);
                u = owner->data_.url;
            }
            return copy_a_out(pszFile, cch, u);
        }
        HRESULT WINAPI GetIDList(void **ppidl) override { return owner->slw_.GetIDList(ppidl); }
        HRESULT WINAPI SetIDList(const void *p) override { return owner->slw_.SetIDList(p); }
        HRESULT WINAPI GetDescription(LPSTR pszName, int cch) override
        {
            std::u16string s;
            {
                tt::SysvScopedLock lk(owner->lock_);
                s = owner->data_.description;
            }
            return copy_a_out(pszName, cch, s);
        }
        static HRESULT read_acp(LPCSTR s, std::u16string &w)
        {
            std::string tmp;
            bool oom = false;
            if (!tt_peek_guest_astr(s, tmp, false, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            return tt_acp_to_u16(tmp, w) ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI SetDescription(LPCSTR pszName) override
        {
            if (!pszName) return owner->slw_.SetDescription(nullptr);
            std::u16string w;
            HRESULT hr = read_acp(pszName, w);
            if (hr < 0) return hr;
            return owner->slw_.SetDescription((LPCWSTR)w.c_str());
        }
        HRESULT WINAPI GetWorkingDirectory(LPSTR pszDir, int cch) override
        {
            std::u16string s;
            {
                tt::SysvScopedLock lk(owner->lock_);
                s = owner->data_.working_dir;
            }
            return copy_a_out(pszDir, cch, s);
        }
        HRESULT WINAPI SetWorkingDirectory(LPCSTR pszDir) override
        {
            if (!pszDir) return owner->slw_.SetWorkingDirectory(nullptr);
            std::u16string w;
            HRESULT hr = read_acp(pszDir, w);
            if (hr < 0) return hr;
            return owner->slw_.SetWorkingDirectory((LPCWSTR)w.c_str());
        }
        HRESULT WINAPI GetArguments(LPSTR pszArgs, int cch) override
        {
            std::u16string s;
            {
                tt::SysvScopedLock lk(owner->lock_);
                s = owner->arguments_;
            }
            return copy_a_out(pszArgs, cch, s);
        }
        HRESULT WINAPI SetArguments(LPCSTR pszArgs) override
        {
            if (!pszArgs) return owner->slw_.SetArguments(nullptr);
            std::u16string w;
            HRESULT hr = read_acp(pszArgs, w);
            if (hr < 0) return hr;
            return owner->slw_.SetArguments((LPCWSTR)w.c_str());
        }
        HRESULT WINAPI TT_NOSP GetHotkey(WORD *pw) override { return owner->slw_.GetHotkey(pw); }
        HRESULT WINAPI SetHotkey(WORD w) override { return owner->slw_.SetHotkey(w); }
        HRESULT WINAPI TT_NOSP GetShowCmd(int *pi) override { return owner->slw_.GetShowCmd(pi); }
        HRESULT WINAPI SetShowCmd(int i) override { return owner->slw_.SetShowCmd(i); }
        HRESULT WINAPI GetIconLocation(LPSTR pszIconPath, int cch, int *piIcon) override
        {
            if (!piIcon || !tt_mem_writable(piIcon, sizeof(*piIcon))) return E_POINTER;
            std::u16string f;
            int idx = 0;
            bool has = false;
            {
                tt::SysvScopedLock lk(owner->lock_);
                f = owner->data_.icon_file;
                idx = owner->data_.icon_index;
                has = owner->data_.has_icon_file;
            }
            if (!has) {
                if (pszIconPath && cch > 0) {
                    char nul = 0;
                    (void)tt_probe_poke_copy(pszIconPath, &nul, 1);
                }
                return tt::com_poke_u32_ms((uint32_t *)piIcon, (uint32_t)idx) ? S_FALSE : E_POINTER;
            }
            HRESULT hr = copy_a_out(pszIconPath, cch, f);
            if (hr < 0) return hr;
            return tt::com_poke_u32_ms((uint32_t *)piIcon, (uint32_t)idx) ? hr : E_POINTER;
        }
        HRESULT WINAPI SetIconLocation(LPCSTR pszIconPath, int iIcon) override
        {
            if (!pszIconPath) return owner->slw_.SetIconLocation(nullptr, iIcon);
            std::u16string w;
            HRESULT hr = read_acp(pszIconPath, w);
            if (hr < 0) return hr;
            return owner->slw_.SetIconLocation((LPCWSTR)w.c_str(), iIcon);
        }
        HRESULT WINAPI SetRelativePath(LPCSTR pszPathRel, DWORD dwReserved) override
        {
            if (!pszPathRel) return E_INVALIDARG;
            std::u16string w;
            HRESULT hr = read_acp(pszPathRel, w);
            if (hr < 0) return hr;
            return owner->slw_.SetRelativePath((LPCWSTR)w.c_str(), dwReserved);
        }
        HRESULT WINAPI Resolve(HWND h, DWORD f) override { return owner->slw_.Resolve(h, f); }
        HRESULT WINAPI SetPath(LPCSTR pszFile) override { return owner->urla_.SetURL(pszFile, 0); }
    } sla_;

    struct UrlATearoff final : IUniformResourceLocatorA_shdoc {
        InternetShortcut *owner;
        explicit UrlATearoff(InternetShortcut *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI SetURL(LPCSTR pcszURL, DWORD dwInFlags) override
        {
            if (!pcszURL) return owner->SetURL(nullptr, dwInFlags);
            std::u16string w;
            HRESULT hr = ShellLinkATearoff::read_acp(pcszURL, w);
            if (hr < 0) return hr;
            return owner->SetURL((LPCWSTR)w.c_str(), dwInFlags);
        }
        HRESULT WINAPI GetURL(LPSTR *ppszURL) override
        {
            if (!tt::com_clear(ppszURL)) return E_INVALIDARG;
            std::u16string u;
            {
                tt::SysvScopedLock lk(owner->lock_);
                u = owner->data_.url;
            }
            if (u.empty()) return S_FALSE;
            std::string s = tt_u16_to_acp(u);
            char *r = (char *)tt_CoTaskMemAlloc(s.size() + 1);
            if (!r) return E_OUTOFMEMORY;
            memcpy(r, s.c_str(), s.size() + 1);
            if (!tt::com_poke_ptr_ms((void **)ppszURL, r)) { tt_CoTaskMemFree(r); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI InvokeCommand(URLINVOKECOMMANDINFOA_ *purlici) override
        {
            URLINVOKECOMMANDINFOA_ in{};
            if (!purlici || !tt_probe_peek_copy(&in, purlici, sizeof(in)) ||
                in.dwcbSize < sizeof(in))
                return E_INVALIDARG;
            std::u16string verb;
            if (!(in.dwFlags & IURL_INVOKECOMMAND_FL_USE_DEFAULT_VERB_) && in.pcszVerb) {
                HRESULT hr = ShellLinkATearoff::read_acp(in.pcszVerb, verb);
                if (hr < 0) return hr;
            }
            URLINVOKECOMMANDINFOW_ w {};
            w.dwcbSize = sizeof(w);
            w.dwFlags = in.dwFlags;
            w.hwndParent = in.hwndParent;
            w.pcszVerb = verb.empty() ? nullptr : (LPCWSTR)verb.c_str();
            return owner->InvokeCommand(&w);
        }
    } urla_;

    static HRESULT copy_w_out(LPWSTR dst, int cch, const std::u16string &src)
    {
        if (!dst || cch <= 0 || !tt_mem_writable(dst, (size_t)cch * sizeof(WCHAR))) return E_INVALIDARG;
        size_t n = src.size() < (size_t)(cch - 1) ? src.size() : (size_t)(cch - 1);
        WCHAR nul = 0;
        if ((n && !tt_probe_poke_copy(dst, src.data(), n * sizeof(WCHAR))) ||
            !tt_probe_poke_copy(dst + n, &nul, sizeof(nul)))
            return E_INVALIDARG;
        return S_OK;
    }

    static HRESULT copy_a_out(LPSTR dst, int cch, const std::u16string &src)
    {
        if (!dst || cch <= 0 || !tt_mem_writable(dst, (size_t)cch)) return E_INVALIDARG;
        std::string a = tt_u16_to_acp(src);
        size_t n = a.size() < (size_t)(cch - 1) ? a.size() : (size_t)(cch - 1);
        char nul = 0;
        if ((n && !tt_probe_poke_copy(dst, a.data(), n)) ||
            !tt_probe_poke_copy(dst + n, &nul, 1))
            return E_INVALIDARG;
        return S_OK;
    }

    std::u16string derive_shortcut_name()
    {
        std::u16string u;
        {
            tt::SysvScopedLock lk(lock_);
            u = data_.url;
        }
        size_t pos = u.find(u"://");
        if (pos != std::u16string::npos) u = u.substr(pos + 3);
        while (!u.empty() && (u.back() == u'/' || u.back() == u'\\')) u.pop_back();
        for (auto &ch : u) {
            if (ch == u'/' || ch == u'\\' || ch == u':' || ch == u'*' || ch == u'?' || ch == u'"' || ch == u'<' || ch == u'>' || ch == u'|')
                ch = u'_';
        }
        return u.empty() ? std::u16string(u"Internet Shortcut") : u;
    }

    struct NewShortcutHookWTearoff final : tt_shdocvw_com::INewShortcutHookW {
        InternetShortcut *owner;
        explicit NewShortcutHookWTearoff(InternetShortcut *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI SetReferent(LPCWSTR pcszReferent, HWND) override
        {
            std::u16string u;
            bool oom = false;
            if (!pcszReferent || !tt_peek_guest_wstr(pcszReferent, u, false, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (u.empty()) return E_INVALIDARG;
            if (u.find(u"://") == std::u16string::npos && u.find(u"mailto:") != 0) return S_FALSE;
            return owner->SetURL((LPCWSTR)u.c_str(), 0);
        }
        HRESULT WINAPI GetReferent(LPWSTR pcszReferent, int cchReferent) override
        {
            std::u16string u;
            {
                tt::SysvScopedLock lk(owner->lock_);
                u = owner->data_.url;
            }
            if (u.empty()) return S_FALSE;
            return copy_w_out(pcszReferent, cchReferent, u);
        }
        HRESULT WINAPI SetFolder(LPCWSTR pcszFolder) override
        {
            std::u16string f;
            bool oom = false;
            if (!pcszFolder || !tt_peek_guest_wstr(pcszFolder, f, false, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            tt::SysvScopedLock lk(owner->lock_);
            owner->hook_folder_ = std::move(f);
            return S_OK;
        }
        HRESULT WINAPI GetFolder(LPWSTR pcszFolder, int cchFolder) override
        {
            std::u16string f;
            {
                tt::SysvScopedLock lk(owner->lock_);
                f = owner->hook_folder_;
            }
            if (f.empty()) return S_FALSE;
            return copy_w_out(pcszFolder, cchFolder, f);
        }
        HRESULT WINAPI GetName(LPWSTR pszName, int cchName) override
        {
            return copy_w_out(pszName, cchName, owner->derive_shortcut_name());
        }
        HRESULT WINAPI GetExtension(LPWSTR pszExtension, int cchExtension) override
        {
            return copy_w_out(pszExtension, cchExtension, u".url");
        }
    } nshw_;

    struct NewShortcutHookATearoff final : tt_shdocvw_com::INewShortcutHookA {
        InternetShortcut *owner;
        explicit NewShortcutHookATearoff(InternetShortcut *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI SetReferent(LPCSTR pcszReferent, HWND hwnd) override
        {
            if (!pcszReferent) return E_INVALIDARG;
            std::u16string w;
            HRESULT hr = ShellLinkATearoff::read_acp(pcszReferent, w);
            if (hr < 0) return hr;
            if (w.empty()) return E_INVALIDARG;
            return owner->nshw_.SetReferent((LPCWSTR)w.c_str(), hwnd);
        }
        HRESULT WINAPI GetReferent(LPSTR pcszReferent, int cchReferent) override
        {
            std::u16string u;
            {
                tt::SysvScopedLock lk(owner->lock_);
                u = owner->data_.url;
            }
            if (u.empty()) return S_FALSE;
            return copy_a_out(pcszReferent, cchReferent, u);
        }
        HRESULT WINAPI SetFolder(LPCSTR pcszFolder) override
        {
            if (!pcszFolder) return E_INVALIDARG;
            std::u16string w;
            HRESULT hr = ShellLinkATearoff::read_acp(pcszFolder, w);
            if (hr < 0) return hr;
            return owner->nshw_.SetFolder((LPCWSTR)w.c_str());
        }
        HRESULT WINAPI GetFolder(LPSTR pcszFolder, int cchFolder) override
        {
            std::u16string f;
            {
                tt::SysvScopedLock lk(owner->lock_);
                f = owner->hook_folder_;
            }
            if (f.empty()) return S_FALSE;
            return copy_a_out(pcszFolder, cchFolder, f);
        }
        HRESULT WINAPI GetName(LPSTR pszName, int cchName) override
        {
            return copy_a_out(pszName, cchName, owner->derive_shortcut_name());
        }
        HRESULT WINAPI GetExtension(LPSTR pszExtension, int cchExtension) override
        {
            return copy_a_out(pszExtension, cchExtension, u".url");
        }
    } nsha_;

public:
    InternetShortcut() : persist_(this), propset_(this), qinfo_(this), slw_(this), sla_(this), urla_(this), nshw_(this), nsha_(this)
    {
        __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL);
    }
    ~InternetShortcut()
    {
        pthread_mutex_destroy(&lock_);
        __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL);
    }

    IPersistFile_shdoc *persist_iface() { return &persist_; }

    __attribute__((noinline)) HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        void *iface = nullptr;
        if (guid_eq_fast(g, IID_IUnknown) || guid_eq_fast(g, IID_IUniformResourceLocatorW_)) {
            iface = static_cast<IUniformResourceLocatorW_shdoc *>(this);
        } else if (guid_eq_fast(g, IID_IUniformResourceLocatorA_)) {
            iface = static_cast<IUniformResourceLocatorA_shdoc *>(&urla_);
        } else if (guid_eq_fast(g, IID_IPersist_) || guid_eq_fast(g, IID_IPersistFile_)) {
            iface = static_cast<IPersistFile_shdoc *>(&persist_);
        } else if (guid_eq_fast(g, IID_IPropertySetStorage_sd_)) {
            iface = static_cast<tt_shdocvw_com::IPropertySetStorage_sd *>(&propset_);
        } else if (guid_eq_fast(g, IID_IShellLinkW_sd_)) {
            iface = static_cast<tt_shdocvw_com::IShellLinkW_sd *>(&slw_);
        } else if (guid_eq_fast(g, IID_IShellLinkA_sd_)) {
            iface = static_cast<tt_shdocvw_com::IShellLinkA_sd *>(&sla_);
        } else if (guid_eq_fast(g, IID_IQueryInfo_sd_)) {
            iface = static_cast<tt_shdocvw_com::IQueryInfo_sd *>(&qinfo_);
        } else if (guid_eq_fast(g, IID_INewShortcutHookW)) {
            iface = static_cast<tt_shdocvw_com::INewShortcutHookW *>(&nshw_);
        } else if (guid_eq_fast(g, IID_INewShortcutHookA)) {
            iface = static_cast<tt_shdocvw_com::INewShortcutHookA *>(&nsha_);
        } else {
            return E_NOINTERFACE;
        }
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<IUniformResourceLocatorW_shdoc *>(this));
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT WINAPI SetURL(LPCWSTR pcszURL, DWORD dwInFlags) override
    {
        std::u16string nu;
        if (pcszURL) {
            bool oom = false;
            if (!tt_peek_guest_wstr(pcszURL, nu, false, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (!nu.empty())
                nu = canonicalize_shortcut_url(std::move(nu), dwInFlags);
        }
        tt::SysvScopedLock lk(lock_);
        data_.url = std::move(nu);
        dirty_ = true;
        return S_OK;
    }
    HRESULT WINAPI GetURL(LPWSTR *ppszURL) override
    {
        if (!tt::com_clear(ppszURL)) return E_INVALIDARG;
        std::u16string u;
        {
            tt::SysvScopedLock lk(lock_);
            u = data_.url;
        }
        if (u.empty()) return S_FALSE;
        LPWSTR res = tt_co_wcsdup_alloc((const WCHAR *)u.c_str());
        if (!res) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms((void **)ppszURL, res)) { tt_CoTaskMemFree(res); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI InvokeCommand(URLINVOKECOMMANDINFOW_ *purlici) override
    {
        URLINVOKECOMMANDINFOW_ in{};
        if (!purlici || !tt_probe_peek_copy(&in, purlici, sizeof(in)) ||
            in.dwcbSize < sizeof(in))
            return E_INVALIDARG;
        std::u16string verb;
        if (!(in.dwFlags & IURL_INVOKECOMMAND_FL_USE_DEFAULT_VERB_) && in.pcszVerb) {
            bool oom = false;
            if (!tt_peek_guest_wstr(in.pcszVerb, verb, false, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        }
        std::u16string u;
        int sc = 0;
        {
            tt::SysvScopedLock lk(lock_);
            u = data_.url;
            sc = data_.show_cmd;
        }
        return invoke_url_command(in.hwndParent, verb.empty() ? nullptr : (LPCWSTR)verb.c_str(), u, in.dwFlags, sc ? sc : 1);
    }
};

HRESULT create_internet_shortcut(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    InternetShortcut *obj = new (std::nothrow) InternetShortcut();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

static HRESULT shdocvw_lock_server(BOOL lock)
{
    if (lock) {
        __atomic_add_fetch(&g_shdocvw_locks, 1, __ATOMIC_ACQ_REL);
    } else {
        long cur = __atomic_load_n(&g_shdocvw_locks, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&g_shdocvw_locks, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                break;
        }
    }
    return S_OK;
}

class ShortcutClassFactory final : public tt::Com<ShortcutClassFactory, IClassFactory_shdoc> {
public:
    ShortcutClassFactory() { __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    ~ShortcutClassFactory() { __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IClassFactory });
    }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (outer) return CLASS_E_NOAGGREGATION;
        return create_internet_shortcut(iid, out);
    }
    HRESULT WINAPI LockServer(BOOL lock) override { return shdocvw_lock_server(lock); }
};

class UrlSearchHookImpl final : public tt::Com<UrlSearchHookImpl, tt_shdocvw_com::IURLSearchHook2> {
public:
    UrlSearchHookImpl() { __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    ~UrlSearchHookImpl() { __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        return qi(iid, out, { &IID_IURLSearchHook, &IID_IURLSearchHook2 });
    }
    HRESULT WINAPI Translate(LPWSTR lpwszSearchURL, DWORD cchBufferSize) override
    {
        size_t bytes = 0;
        if (!lpwszSearchURL || cchBufferSize == 0 ||
            !tt::checked_mul((size_t)cchBufferSize, sizeof(WCHAR), &bytes) ||
            !tt_mem_writable(lpwszSearchURL, bytes))
            return E_INVALIDARG;
        std::u16string cur;
        if (!tt_read_guest_wstr(lpwszSearchURL, cur, cchBufferSize) || cur.empty()) return S_FALSE;
        if (cur.find(u"://") != std::u16string::npos) return S_OK;
        std::u16string full = u"http://" + cur;
        if (full.size() + 1 > cchBufferSize) return E_FAIL;
        if (!tt_poke_copy(lpwszSearchURL, full.data(), (full.size() + 1) * sizeof(WCHAR)))
            return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI TranslateWithSearchContext(LPWSTR lpwszSearchURL, DWORD cchBufferSize, tt_shdocvw_com::ISearchContext_sd *pSearchContext) override
    {
        size_t bytes = 0;
        if (!lpwszSearchURL || cchBufferSize == 0 ||
            !tt::checked_mul((size_t)cchBufferSize, sizeof(WCHAR), &bytes) ||
            !tt_mem_writable(lpwszSearchURL, bytes))
            return E_INVALIDARG;
        if (pSearchContext) {
            if (!tt_probe_com_iface(pSearchContext, 4, true)) return E_INVALIDARG;
            tt::CallRefs refs;
            AddRef();
            refs.hold(this);
            WCHAR **gbstr = (WCHAR **)tt_heap_alloc(sizeof(WCHAR *), true);
            if (!gbstr) return E_OUTOFMEMORY;
            refs.hold(gbstr, tt_heap_free);
            HRESULT shr;
            { tt::AppCall app; shr = pSearchContext->GetSearchUrl(gbstr); }
            WCHAR *bstr = *gbstr;
            if (shr == S_OK && bstr) {
                refs.hold(bstr, [](void *p) { tt_SysFreeString((WCHAR *)p); });
                std::u16string tmp;
                if (tt_read_guest_wstr(bstr, tmp, cchBufferSize) && !tmp.empty() && tmp.size() + 1 <= cchBufferSize) {
                    if (!tt_poke_copy(lpwszSearchURL, tmp.c_str(), (tmp.size() + 1) * sizeof(WCHAR)))
                        return E_INVALIDARG;
                    return S_OK;
                }
                refs.undo(bstr);
            }
            return Translate(lpwszSearchURL, cchBufferSize);
        }
        return Translate(lpwszSearchURL, cchBufferSize);
    }
};

[[gnu::noinline]] static WINAPI HRESULT create_url_search_hook_ms(const GUID *iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *obj = new (std::nothrow) UrlSearchHookImpl();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(*iid, out);
    obj->Release();
    return hr;
}

static HRESULT create_url_search_hook(const GUID &iid, void **out)
{
    return create_url_search_hook_ms(tt_refiid_ptr(iid), out);
}

class UrlSearchHookFactory final : public tt::Com<UrlSearchHookFactory, IClassFactory_shdoc> {
public:
    UrlSearchHookFactory() { __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    ~UrlSearchHookFactory() { __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (outer) return CLASS_E_NOAGGREGATION;
        return create_url_search_hook_ms(tt_refiid_ptr(iid), out);
    }
    HRESULT WINAPI LockServer(BOOL lock) override { return shdocvw_lock_server(lock); }
};

} // namespace

namespace tt_shdocvw_hist {
TT_GUID(IID_IUrlHistoryStg_,  0x3c374a41, 0xbae4, 0x11cf, 0xbf, 0x7d, 0x00, 0xaa, 0x00, 0x69, 0x46, 0xee);
TT_GUID(IID_IUrlHistoryStg2_, 0xafa0dc11, 0xc313, 0x11d0, 0x83, 0x1a, 0x00, 0xc0, 0x4f, 0xd5, 0xae, 0x38);

struct STATURL_shdoc {
    DWORD cbSize;
    LPWSTR pwcsUrl;
    LPWSTR pwcsTitle;
    tt_shdocvw_com::FILETIME_sd ftLastVisited;
    tt_shdocvw_com::FILETIME_sd ftLastUpdated;
    tt_shdocvw_com::FILETIME_sd ftExpires;
    DWORD dwFlags;
};
struct IEnumSTATURL_shdoc : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, STATURL_shdoc *rgelt, ULONG *pceltFetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumSTATURL_shdoc **ppenum) = 0;
    virtual HRESULT WINAPI SetFilter(LPCWSTR poszFilter, DWORD dwFlags) = 0;
};
struct IUrlHistoryStg2_shdoc : tt::IUnknown {
    virtual HRESULT WINAPI AddUrl(LPCWSTR pocsUrl, LPCWSTR pocsTitle, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI DeleteUrl(LPCWSTR pocsUrl, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI QueryUrl(LPCWSTR pocsUrl, DWORD dwFlags, void *lpSTATURL) = 0;
    virtual HRESULT WINAPI BindToObject(LPCWSTR pocsUrl, const GUID &riid, void **ppvOut) = 0;
    virtual HRESULT WINAPI EnumUrls(void **ppEnum) = 0;
    virtual HRESULT WINAPI AddUrlAndNotify(LPCWSTR pocsUrl, LPCWSTR pocsTitle, DWORD dwFlags, BOOL fWriteHistory, void *poctNotify, tt::IUnknown *punkISFolder) = 0;
    virtual HRESULT WINAPI ClearHistory() = 0;
};

struct UrlHistEntry {
    std::u16string url;
    std::u16string title;
    tt_shdocvw_com::FILETIME_sd visited{};
    tt_shdocvw_com::FILETIME_sd updated{};
    tt_shdocvw_com::FILETIME_sd expires{};
    DWORD flags = 0;
};

static bool u16_ieq_hist(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

class UrlHistEnum final : public tt::Com<UrlHistEnum, IEnumSTATURL_shdoc> {
    std::vector<UrlHistEntry> entries_;
    std::u16string filter_;
    size_t pos_ = 0;
public:
    UrlHistEnum(std::vector<UrlHistEntry> entries, size_t start = 0, std::u16string flt = {})
        : entries_(std::move(entries)), filter_(std::move(flt)), pos_(start) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        static const GUID kIID = { 0x3c374a42, 0xbae4, 0x11cf, { 0xbf, 0x7d, 0x00, 0xaa, 0x00, 0x69, 0x46, 0xee } };
        return qi(iid, out, { &kIID });
    }
    bool matches(const UrlHistEntry &e) const
    {
        if (filter_.empty()) return true;
        if (e.url.size() < filter_.size()) return false;
        for (size_t i = 0; i < filter_.size(); ++i) {
            char16_t ca = e.url[i], cb = filter_[i];
            if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
            if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
            if (ca != cb) return false;
        }
        return true;
    }
    HRESULT WINAPI Next(ULONG celt, STATURL_shdoc *rgelt, ULONG *fetched) override
    {
        if (fetched && !tt_mem_writable(fetched, sizeof(*fetched))) return E_POINTER;
        if (celt > 1 && !fetched) return E_INVALIDARG;
        if (celt == 0) {
            if (fetched && !tt::com_poke_u32_ms((uint32_t *)fetched, 0u)) return E_POINTER;
            return S_OK;
        }
        size_t sz = 0;
        if (!rgelt || !tt::checked_mul((size_t)celt, sizeof(*rgelt), &sz) || !tt_mem_writable(rgelt, sz)) return E_POINTER;
        std::vector<STATURL_shdoc> staged;
        size_t scan = pos_;
        auto free_staged = [&]() {
            for (const auto &s : staged) {
                if (s.pwcsUrl) tt_CoTaskMemFree(s.pwcsUrl);
                if (s.pwcsTitle) tt_CoTaskMemFree(s.pwcsTitle);
            }
        };
        while (staged.size() < celt && scan < entries_.size()) {
            const auto &e = entries_[scan++];
            if (!matches(e)) continue;
            if (!tt::try_vec_grow(staged, staged.size() + 1)) { free_staged(); return E_OUTOFMEMORY; }
            staged.emplace_back();
            STATURL_shdoc &st = staged.back();
            memset(&st, 0, sizeof(st));
            st.cbSize = sizeof(st);
            st.pwcsUrl = tt_co_wcsdup_alloc((const WCHAR *)e.url.c_str());
            if (!st.pwcsUrl) { staged.pop_back(); free_staged(); return E_OUTOFMEMORY; }
            if (!e.title.empty()) {
                st.pwcsTitle = tt_co_wcsdup_alloc((const WCHAR *)e.title.c_str());
                if (!st.pwcsTitle) {
                    free_staged();
                    return E_OUTOFMEMORY;
                }
            }
            st.ftLastVisited = e.visited;
            st.ftLastUpdated = e.updated;
            st.ftExpires = e.expires;
            st.dwFlags = e.flags;
        }
        ULONG got = (ULONG)staged.size();
        if (fetched && !tt::com_poke_u32_ms((uint32_t *)fetched, got)) {
            free_staged();
            return E_POINTER;
        }
        if (got && !tt_probe_poke_copy(rgelt, staged.data(), (size_t)got * sizeof(*rgelt))) {
            if (fetched) (void)tt::com_poke_u32_ms((uint32_t *)fetched, 0u);
            free_staged();
            return E_POINTER;
        }
        pos_ = scan;
        return got == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG celt) override
    {
        ULONG skipped = 0;
        while (skipped < celt && pos_ < entries_.size()) {
            if (matches(entries_[pos_++])) ++skipped;
        }
        return skipped == celt ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
    HRESULT WINAPI Clone(IEnumSTATURL_shdoc **pp) override
    {
        if (!tt::com_clear(pp)) return E_POINTER;
        auto *obj = new (std::nothrow) UrlHistEnum(entries_, pos_, filter_);
        return tt::com_publish_owned(pp, obj);
    }
    HRESULT WINAPI SetFilter(LPCWSTR poszFilter, DWORD) override
    {
        if (!poszFilter) { filter_.clear(); return S_OK; }
        std::u16string f;
        bool oom = false;
        if (!tt_peek_guest_wstr(poszFilter, f, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        filter_ = std::move(f);
        return S_OK;
    }
};

class UrlHistoryObj final : public tt::Com<UrlHistoryObj, IUrlHistoryStg2_shdoc> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<UrlHistEntry> entries_;
    static tt_shdocvw_com::FILETIME_sd now_ft()
    {
        typedef void (WINAPI *gst_t)(tt_shdocvw_com::FILETIME_sd *);
        tt_shdocvw_com::FILETIME_sd ft{};
        if (auto fn = (gst_t)SHDOC_BUILTIN("kernel32", "GetSystemTimeAsFileTime")) fn(&ft);
        return ft;
    }
public:
    UrlHistoryObj() { __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    ~UrlHistoryObj()
    {
        pthread_mutex_destroy(&mu_);
        __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        return qi(g, out, { &IID_IUrlHistoryStg_, &IID_IUrlHistoryStg2_ });
    }
    HRESULT WINAPI AddUrl(LPCWSTR pocsUrl, LPCWSTR pocsTitle, DWORD dwFlags) override
    {
        std::u16string url, title;
        bool oom = false;
        if (!pocsUrl || !tt_peek_guest_wstr(pocsUrl, url, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (url.empty()) return E_INVALIDARG;
        if (pocsTitle && !tt_peek_guest_wstr(pocsTitle, title, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        tt_shdocvw_com::FILETIME_sd ft = now_ft();
        tt::SysvScopedLock lk(mu_);
        for (auto &e : entries_) {
            if (u16_ieq_hist(e.url, url)) {
                if (!title.empty()) e.title = std::move(title);
                e.visited = e.updated = ft;
                e.flags = dwFlags;
                return S_OK;
            }
        }
        if (!tt::try_vec_grow(entries_, entries_.size() + 1)) return E_OUTOFMEMORY;
        entries_.push_back({ std::move(url), std::move(title), ft, ft, tt_shdocvw_com::FILETIME_sd{}, dwFlags });
        return S_OK;
    }
    HRESULT WINAPI DeleteUrl(LPCWSTR pocsUrl, DWORD) override
    {
        std::u16string url;
        bool oom = false;
        if (!pocsUrl || !tt_peek_guest_wstr(pocsUrl, url, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (url.empty()) return E_INVALIDARG;
        tt::SysvScopedLock lk(mu_);
        for (auto it = entries_.begin(); it != entries_.end(); ++it) {
            if (u16_ieq_hist(it->url, url)) { entries_.erase(it); return S_OK; }
        }
        return (HRESULT)0x80070002;
    }
    HRESULT WINAPI QueryUrl(LPCWSTR pocsUrl, DWORD dwFlags, void *st_void) override
    {
        std::u16string url;
        bool oom = false;
        if (!pocsUrl || !tt_peek_guest_wstr(pocsUrl, url, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (url.empty()) return E_INVALIDARG;
        if (st_void && !tt_mem_writable(st_void, sizeof(STATURL_shdoc))) return E_INVALIDARG;
        UrlHistEntry found{};
        bool ok = false;
        {
            tt::SysvScopedLock lk(mu_);
            for (const auto &e : entries_) {
                if (u16_ieq_hist(e.url, url)) { found = e; ok = true; break; }
            }
        }
        if (!ok) return (HRESULT)0x80070002;
        if (st_void) {
            STATURL_shdoc st;
            memset(&st, 0, sizeof(st));
            st.cbSize = sizeof(st);
            if (!(dwFlags & 0x00020000u /* STATURL_QUERYFLAG_NOURL */)) {
                st.pwcsUrl = tt_co_wcsdup_alloc((const WCHAR *)found.url.c_str());
                if (!st.pwcsUrl) return E_OUTOFMEMORY;
            }
            if (!(dwFlags & 0x00040000u /* STATURL_QUERYFLAG_NOTITLE */) && !found.title.empty()) {
                st.pwcsTitle = tt_co_wcsdup_alloc((const WCHAR *)found.title.c_str());
                if (!st.pwcsTitle) {
                    if (st.pwcsUrl) tt_CoTaskMemFree(st.pwcsUrl);
                    return E_OUTOFMEMORY;
                }
            }
            st.ftLastVisited = found.visited;
            st.ftLastUpdated = found.updated;
            st.ftExpires = found.expires;
            st.dwFlags = found.flags;
            if (!tt_probe_poke_copy(st_void, &st, sizeof(st))) {
                if (st.pwcsUrl) tt_CoTaskMemFree(st.pwcsUrl);
                if (st.pwcsTitle) tt_CoTaskMemFree(st.pwcsTitle);
                return E_INVALIDARG;
            }
        }
        return S_OK;
    }
    HRESULT WINAPI BindToObject(LPCWSTR pocsUrl, const GUID &riid, void **ppvOut) override
    {
        if (!tt::com_clear(ppvOut)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(riid, &g)) return E_INVALIDARG;
        std::u16string url_copy;
        bool oom = false;
        if (!pocsUrl || !tt_peek_guest_wstr(pocsUrl, url_copy, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        if (url_copy.empty()) return E_INVALIDARG;
        typedef HRESULT (WINAPI *cum_t)(ttcom::IMoniker *, LPCWSTR, ttcom::IMoniker **);
        typedef HRESULT (WINAPI *cbc_t)(DWORD, ttcom::IBindCtx **);
        auto fn_cum = (cum_t)SHDOC_BUILTIN("urlmon", "CreateURLMoniker");
        if (!fn_cum) return E_FAIL;
        ttcom::IMoniker *mk = nullptr;
        HRESULT hr = fn_cum(nullptr, (LPCWSTR)url_copy.c_str(), &mk);
        if (hr < 0 || !mk) return hr < 0 ? hr : E_FAIL;
        tt::CallRefs refs;
        refs.hold(mk, [](void *p) { tt::AppCall app; static_cast<ttcom::IMoniker *>(p)->Release(); });
        static const GUID kIID_IMoniker = { 0x0000000f, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (g == IID_IUnknown || g == kIID_IMoniker) {
            if (!tt::com_poke_ptr_ms(ppvOut, mk)) return E_POINTER;
            refs.give(mk);
            return S_OK;
        }
        ttcom::IBindCtx *bc = nullptr;
        if (auto fn_cbc = (cbc_t)SHDOC_BUILTIN("ole32", "CreateBindCtx")) fn_cbc(0, &bc);
        if (bc) {
            refs.hold(bc, [](void *p) { tt::AppCall app; static_cast<ttcom::IBindCtx *>(p)->Release(); });
            tt::StackGuid sg(g);
            tt::GuestScratch<void *> out_slot;
            if (!sg || !out_slot) return E_OUTOFMEMORY;
            *out_slot.get() = nullptr;
            tt::UnwindUndo slot_u(out_slot.heap ? (void *)out_slot.get() : nullptr,
                                  [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
            { tt::AppCall app; hr = mk->BindToObject(bc, nullptr, sg, out_slot.get()); }
            void *bound = *out_slot.get();
            slot_u.end();
            if (hr < 0) {
                if (bound) tt_com_release_safe_ms(bound);
                return hr;
            }
            return tt::com_publish_guest_owned(ppvOut, bound);
        }
        return E_FAIL;
    }
    HRESULT WINAPI EnumUrls(void **ppEnum) override
    {
        if (!tt::com_clear(ppEnum)) return E_POINTER;
        std::vector<UrlHistEntry> snap;
        {
            tt::SysvScopedLock lk(mu_);
            if (!tt::try_vec_grow(snap, entries_.size())) return E_OUTOFMEMORY;
            for (const auto &e : entries_) {
                UrlHistEntry c{};
                if (!tt::try_str_reserve(c.url, e.url.size()) ||
                    !tt::try_str_reserve(c.title, e.title.size()))
                    return E_OUTOFMEMORY;
                c.url = e.url;
                c.title = e.title;
                c.visited = e.visited;
                c.updated = e.updated;
                c.expires = e.expires;
                snap.push_back(std::move(c));
            }
        }
        auto *obj = new (std::nothrow) UrlHistEnum(std::move(snap));
        return tt::com_publish_owned(ppEnum, static_cast<IEnumSTATURL_shdoc *>(obj), obj);
    }
    [[gnu::noinline]] static WINAPI HRESULT probe_nonempty_url_ms(LPCWSTR s)
    {
        std::u16string url;
        bool oom = false;
        if (!s || !tt_peek_guest_wstr(s, url, false, &oom) || url.empty())
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI AddUrlAndNotify(LPCWSTR pocsUrl, LPCWSTR pocsTitle, DWORD dwFlags, BOOL fWriteHistory, void *, tt::IUnknown *) override
    {
        if (!pocsUrl) return E_INVALIDARG;
        return fWriteHistory ? AddUrl(pocsUrl, pocsTitle, dwFlags) : probe_nonempty_url_ms(pocsUrl);
    }
    HRESULT WINAPI ClearHistory() override
    {
        tt::SysvScopedLock lk(mu_);
        entries_.clear();
        return S_OK;
    }
};

static HRESULT create_url_history(const GUID &iid, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *o = new (std::nothrow) UrlHistoryObj();
    if (!o) return E_OUTOFMEMORY;
    HRESULT hr = o->QueryInterface(iid, out);
    o->Release();
    return hr;
}
} // namespace tt_shdocvw_hist

TT_COM_CLASS(shdocvw_internet_shortcut, CLSID_InternetShortcut_, create_internet_shortcut)
TT_COM_CLASS(shdocvw_url_search_hook, CLSID_URLSearchHook_, create_url_search_hook)
TT_COM_CLASS(shdocvw_url_history, CLSID_CUrlHistory_, tt_shdocvw_hist::create_url_history)

/* ===================================================================== exports */

static WINAPI HRESULT tt_shdocvw_DllCanUnloadNow(void)
{
    bool busy = __atomic_load_n(&g_shdocvw_objs, __ATOMIC_ACQUIRE) > 0 ||
                __atomic_load_n(&g_shdocvw_locks, __ATOMIC_ACQUIRE) > 0;
    return busy ? S_FALSE : S_OK;
}

/* FolderShortcut / Shell Instance Object (CLSID_FolderShortcut) */
static HRESULT copy_guest_pidl(const void *pidl, std::vector<BYTE> &out)
{
    out.clear();
    if (!pidl) return E_INVALIDARG;
    const BYTE *p = static_cast<const BYTE *>(pidl);
    size_t off = 0;
    for (;;) {
        WORD cb = 0;
        if (off > (size_t)UINT32_MAX - 2u || !tt_peek_copy(&cb, p + off, 2u)) {
            out.clear();
            return E_INVALIDARG;
        }
        if (cb == 0) {
            if (!tt::try_vec_grow(out, off + 2u)) { out.clear(); return E_OUTOFMEMORY; }
            out.push_back(0);
            out.push_back(0);
            return S_OK;
        }
        if (cb < 2u || (size_t)cb > (size_t)UINT32_MAX - 2u - off) {
            out.clear();
            return E_INVALIDARG;
        }
        if (!tt::try_vec_grow(out, off + (size_t)cb)) {
            out.clear();
            return E_OUTOFMEMORY;
        }
        out.resize(off + (size_t)cb);
        memcpy(out.data() + off, &cb, 2u);
        if (cb > 2u && !tt_peek_copy(out.data() + off + 2u, p + off + 2u, (size_t)(cb - 2u))) {
            out.clear();
            return E_INVALIDARG;
        }
        off += (size_t)cb;
    }
}

class FolderShortcutObj final : public tt::Com<FolderShortcutObj, tt_shdocvw_com::IShellFolder_sd> {
    struct PersistFolderTearOff final : tt_shdocvw_com::IPersistFolder3_sd {
        FolderShortcutObj *o_;
        explicit PersistFolderTearOff(FolderShortcutObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI TT_NOSP GetClassID(GUID *c) override
        {
            return (c && tt_probe_poke_copy(c, &CLSID_FolderShortcut_, sizeof(GUID))) ? S_OK : E_POINTER;
        }
        HRESULT WINAPI Initialize(const void *pidl) override
        {
            std::vector<BYTE> copy;
            if (pidl) {
                HRESULT hr = copy_guest_pidl(pidl, copy);
                if (hr < 0) return hr;
            }
            tt::SysvScopedLock lk(o_->mu_);
            o_->pidl_ = std::move(copy);
            return S_OK;
        }
        HRESULT WINAPI GetCurFolder(void **ppidl) override
        {
            if (!tt::com_clear(ppidl)) return E_POINTER;
            std::vector<BYTE> copy;
            {
                tt::SysvScopedLock lk(o_->mu_);
                if (!o_->pidl_.empty()) {
                    if (!tt::try_vec_grow(copy, o_->pidl_.size())) return E_OUTOFMEMORY;
                    copy = o_->pidl_;
                }
            }
            if (copy.empty()) return S_FALSE;
            void *buf = tt_CoTaskMemAlloc(copy.size());
            if (!buf) return E_OUTOFMEMORY;
            memcpy(buf, copy.data(), copy.size());
            if (!tt::com_poke_ptr_ms(ppidl, buf)) { tt_CoTaskMemFree(buf); return E_POINTER; }
            return S_OK;
        }
        HRESULT WINAPI InitializeEx(void *, const void *pidlRoot, const void *ppfti) override
        {
            std::vector<BYTE> root_copy;
            if (pidlRoot) {
                HRESULT hr = copy_guest_pidl(pidlRoot, root_copy);
                if (hr < 0) return hr;
            }
            bool has_ti = false;
            std::vector<BYTE> tpidl;
            std::u16string tpn, tnp;
            DWORD tattrs = 0;
            int tcsidl = -1;
            if (ppfti) {
                tt_shdocvw_com::PERSIST_FOLDER_TARGET_INFO_sd ti{};
                if (!tt_probe_peek_copy(&ti, ppfti, sizeof(ti))) return E_INVALIDARG;
                if (ti.pidlTargetFolder) {
                    HRESULT hr = copy_guest_pidl(ti.pidlTargetFolder, tpidl);
                    if (hr < 0) return hr;
                }
                size_t pn_len = 0, np_len = 0;
                while (pn_len < 260 && ti.szTargetParsingName[pn_len]) ++pn_len;
                while (np_len < 260 && ti.szNetworkProvider[np_len]) ++np_len;
                tpn.assign((const char16_t *)ti.szTargetParsingName, pn_len);
                tnp.assign((const char16_t *)ti.szNetworkProvider, np_len);
                tattrs = ti.dwAttributes;
                tcsidl = ti.csidl;
                has_ti = true;
            }
            tt::SysvScopedLock lk(o_->mu_);
            o_->pidl_ = std::move(root_copy);
            if (has_ti) {
                o_->target_pidl_ = std::move(tpidl);
                o_->target_parsing_name_ = std::move(tpn);
                o_->network_provider_ = std::move(tnp);
                o_->target_attrs_ = tattrs;
                o_->target_csidl_ = tcsidl;
            }
            return S_OK;
        }
        HRESULT WINAPI GetFolderTargetInfo(void *ppfti) override
        {
            if (!ppfti || !tt_mem_writable(ppfti, sizeof(tt_shdocvw_com::PERSIST_FOLDER_TARGET_INFO_sd))) return E_POINTER;
            tt_shdocvw_com::PERSIST_FOLDER_TARGET_INFO_sd out{};
            std::vector<BYTE> tpidl;
            std::u16string pn, np;
            {
                tt::SysvScopedLock lk(o_->mu_);
                if (!o_->target_pidl_.empty()) {
                    if (!tt::try_vec_grow(tpidl, o_->target_pidl_.size())) return E_OUTOFMEMORY;
                    tpidl = o_->target_pidl_;
                }
                if (!o_->target_parsing_name_.empty()) {
                    if (!tt::try_str_reserve(pn, o_->target_parsing_name_.size())) return E_OUTOFMEMORY;
                    pn = o_->target_parsing_name_;
                }
                if (!o_->network_provider_.empty()) {
                    if (!tt::try_str_reserve(np, o_->network_provider_.size())) return E_OUTOFMEMORY;
                    np = o_->network_provider_;
                }
                out.dwAttributes = o_->target_attrs_;
                out.csidl = o_->target_csidl_;
            }
            if (!tpidl.empty()) {
                void *buf = tt_CoTaskMemAlloc(tpidl.size());
                if (!buf) return E_OUTOFMEMORY;
                memcpy(buf, tpidl.data(), tpidl.size());
                out.pidlTargetFolder = buf;
            }
            size_t pn_copy = pn.size() < 259 ? pn.size() : 259;
            if (pn_copy) memcpy(out.szTargetParsingName, pn.data(), pn_copy * sizeof(WCHAR));
            size_t np_copy = np.size() < 259 ? np.size() : 259;
            if (np_copy) memcpy(out.szNetworkProvider, np.data(), np_copy * sizeof(WCHAR));
            if (!tt_probe_poke_copy(ppfti, &out, sizeof(out))) {
                if (out.pidlTargetFolder) tt_CoTaskMemFree(out.pidlTargetFolder);
                return E_POINTER;
            }
            return S_OK;
        }
    };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<BYTE> pidl_;
    std::vector<BYTE> target_pidl_;
    std::u16string target_parsing_name_;
    std::u16string network_provider_;
    DWORD target_attrs_ = 0;
    int target_csidl_ = -1;
    PersistFolderTearOff pf_{ this };

    static void release_sf(void *p)
    {
        tt::com_release_safe(static_cast<tt_shdocvw_com::IShellFolder_sd *>(p));
    }

    tt_shdocvw_com::IShellFolder_sd *bind_target_folder()
    {
        void *g_pidl = nullptr;
        WCHAR *g_pn = nullptr;
        bool have_empty_pidl = false;
        {
            std::vector<BYTE> tpidl, rpidl;
            std::u16string pn;
            {
                tt::SysvScopedLock lk(mu_);
                tpidl = target_pidl_;
                rpidl = pidl_;
                pn = target_parsing_name_;
            }
            const std::vector<BYTE> &use_pidl = !tpidl.empty() ? tpidl : rpidl;
            if (use_pidl.size() > 2) {
                g_pidl = tt_heap_alloc(use_pidl.size(), false);
                if (!g_pidl) return nullptr;
                memcpy(g_pidl, use_pidl.data(), use_pidl.size());
            } else {
                have_empty_pidl = !use_pidl.empty();
                if (!pn.empty()) {
                    size_t bytes = 0;
                    if (!tt::checked_mul(pn.size() + 1u, sizeof(WCHAR), &bytes)) return nullptr;
                    g_pn = (WCHAR *)tt_heap_alloc(bytes, false);
                    if (!g_pn) return nullptr;
                    memcpy(g_pn, pn.data(), pn.size() * sizeof(WCHAR));
                    g_pn[pn.size()] = 0;
                }
            }
        }
        tt::CallRefs refs;
        if (g_pidl) refs.hold(g_pidl, tt_heap_free);
        if (g_pn) refs.hold(g_pn, tt_heap_free);
        if (!g_pidl && !g_pn && !have_empty_pidl) return nullptr;
        typedef HRESULT (WINAPI *sgdf_t)(tt_shdocvw_com::IShellFolder_sd **);
        auto fn_df = (sgdf_t)SHDOC_BUILTIN("shell32", "SHGetDesktopFolder");
        if (!fn_df) return nullptr;
        tt_shdocvw_com::IShellFolder_sd *desk = nullptr;
        if (fn_df(&desk) < 0 || !desk) return nullptr;
        refs.hold(desk, release_sf);
        GUID *g_iid = nullptr;
        if (g_pidl || g_pn) {
            g_iid = (GUID *)tt_heap_alloc(sizeof(GUID), false);
            if (!g_iid) return nullptr;
            *g_iid = IID_IShellFolder_sd_;
            refs.hold(g_iid, tt_heap_free);
        }
        if (g_pidl) {
            if (!tt_probe_com_slots(desk, { 5 }, false)) return nullptr;
            tt_shdocvw_com::IShellFolder_sd *sub = nullptr;
            HRESULT hr;
            { tt::AppCall app; hr = desk->BindToObject(g_pidl, nullptr, *g_iid, (void **)&sub); }
            if (hr >= 0 && sub) {
                refs.hold(sub, release_sf);
                refs.undo(desk);
                refs.give(sub);
                return sub;
            }
            return nullptr;
        }
        if (g_pn) {
            if (tt_probe_com_slots(desk, { 3 }, false)) {
                void *parsed = nullptr;
                HRESULT hr;
                { tt::AppCall app; hr = desk->ParseDisplayName(nullptr, nullptr, g_pn, nullptr, &parsed, nullptr); }
                if (hr >= 0 && parsed) {
                    refs.hold(parsed, [](void *p) { tt_CoTaskMemFree(p); });
                    tt_shdocvw_com::IShellFolder_sd *sub = nullptr;
                    if (tt_probe_com_slots(desk, { 5 }, false)) {
                        tt::AppCall app;
                        hr = desk->BindToObject(parsed, nullptr, *g_iid, (void **)&sub);
                    } else {
                        hr = E_FAIL;
                    }
                    if (hr >= 0 && sub) {
                        refs.hold(sub, release_sf);
                        refs.undo(parsed);
                        refs.undo(desk);
                        refs.give(sub);
                        return sub;
                    }
                    return nullptr;
                }
            }
        }
        if (have_empty_pidl) {
            refs.give(desk);
            return desk; /* empty desktop PIDL (2-byte terminator) */
        }
        return nullptr;
    }
public:
    FolderShortcutObj() { __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    ~FolderShortcutObj()
    {
        pthread_mutex_destroy(&mu_);
        __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL);
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        void *iface = nullptr;
        if (g == IID_IUnknown || g == IID_IShellFolder_sd_)
            iface = static_cast<tt_shdocvw_com::IShellFolder_sd *>(this);
        else if (g == IID_IPersist_ || g == IID_IPersistFolder_sd_ ||
                 g == IID_IPersistFolder2_sd_ || g == IID_IPersistFolder3_sd_)
            iface = static_cast<tt_shdocvw_com::IPersistFolder3_sd *>(&pf_);
        else
            return E_NOINTERFACE;
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<tt_shdocvw_com::IShellFolder_sd *>(this));
    }
    HRESULT WINAPI ParseDisplayName(HWND hwnd, void *pbc, LPWSTR name, ULONG *eaten, void **pp, ULONG *attrs) override
    {
        if (pp) (void)tt::com_clear(pp);
        auto *tf = bind_target_folder();
        if (!tf) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(tf, release_sf);
        if (!tt_probe_com_slots(tf, { 3 }, false)) return E_FAIL;
        tt::AppCall app;
        return tf->ParseDisplayName(hwnd, pbc, name, eaten, pp, attrs);
    }
    HRESULT WINAPI EnumObjects(HWND hwnd, DWORD flags, void **pp) override
    {
        if (pp) (void)tt::com_clear(pp);
        auto *tf = bind_target_folder();
        if (!tf) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(tf, release_sf);
        if (!tt_probe_com_slots(tf, { 4 }, false)) return E_FAIL;
        tt::AppCall app;
        return tf->EnumObjects(hwnd, flags, pp);
    }
    HRESULT WINAPI BindToObject(const void *pidl, void *pbc, const GUID &riid, void **pp) override
    {
        if (pp) (void)tt::com_clear(pp);
        GUID g{};
        if (!tt_probe_guid_ref(riid, &g)) return E_INVALIDARG;
        auto *tf = bind_target_folder();
        if (!tf) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(tf, release_sf);
        if (!tt_probe_com_slots(tf, { 5 }, false)) return E_FAIL;
        tt::StackGuid sg(g);
        if (!sg) return E_OUTOFMEMORY;
        tt::AppCall app;
        return tf->BindToObject(pidl, pbc, sg, pp);
    }
    HRESULT WINAPI BindToStorage(const void *pidl, void *pbc, const GUID &riid, void **pp) override
    {
        if (pp) (void)tt::com_clear(pp);
        GUID g{};
        if (!tt_probe_guid_ref(riid, &g)) return E_INVALIDARG;
        auto *tf = bind_target_folder();
        if (!tf) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(tf, release_sf);
        if (!tt_probe_com_slots(tf, { 6 }, false)) return E_FAIL;
        tt::StackGuid sg(g);
        if (!sg) return E_OUTOFMEMORY;
        tt::AppCall app;
        return tf->BindToStorage(pidl, pbc, sg, pp);
    }
    HRESULT WINAPI CompareIDs(LPARAM lParam, const void *p1, const void *p2) override
    {
        auto *tf = bind_target_folder();
        if (!tf) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(tf, release_sf);
        if (!tt_probe_com_slots(tf, { 7 }, false)) return E_FAIL;
        tt::AppCall app;
        return tf->CompareIDs(lParam, p1, p2);
    }
    HRESULT WINAPI CreateViewObject(HWND hwnd, const GUID &riid, void **pp) override
    {
        if (pp) (void)tt::com_clear(pp);
        GUID g{};
        if (!tt_probe_guid_ref(riid, &g)) return E_INVALIDARG;
        auto *tf = bind_target_folder();
        if (!tf) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(tf, release_sf);
        if (!tt_probe_com_slots(tf, { 8 }, false)) return E_FAIL;
        tt::StackGuid sg(g);
        if (!sg) return E_OUTOFMEMORY;
        tt::AppCall app;
        return tf->CreateViewObject(hwnd, sg, pp);
    }
    HRESULT WINAPI GetAttributesOf(UINT cidl, const void *const *apidl, ULONG *rgfInOut) override
    {
        auto *tf = bind_target_folder();
        if (!tf) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(tf, release_sf);
        if (!tt_probe_com_slots(tf, { 9 }, false)) return E_FAIL;
        tt::AppCall app;
        return tf->GetAttributesOf(cidl, apidl, rgfInOut);
    }
    HRESULT WINAPI GetUIObjectOf(HWND hwnd, UINT cidl, const void *const *apidl, const GUID &riid, UINT *rgfRes, void **pp) override
    {
        if (pp) (void)tt::com_clear(pp);
        GUID g{};
        if (!tt_probe_guid_ref(riid, &g)) return E_INVALIDARG;
        auto *tf = bind_target_folder();
        if (!tf) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(tf, release_sf);
        if (!tt_probe_com_slots(tf, { 10 }, false)) return E_FAIL;
        tt::StackGuid sg(g);
        if (!sg) return E_OUTOFMEMORY;
        tt::AppCall app;
        return tf->GetUIObjectOf(hwnd, cidl, apidl, sg, rgfRes, pp);
    }
    HRESULT WINAPI GetDisplayNameOf(const void *pidl, DWORD uFlags, void *pName) override
    {
        auto *tf = bind_target_folder();
        if (!tf) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(tf, release_sf);
        if (!tt_probe_com_slots(tf, { 11 }, false)) return E_FAIL;
        tt::AppCall app;
        return tf->GetDisplayNameOf(pidl, uFlags, pName);
    }
    HRESULT WINAPI SetNameOf(HWND hwnd, const void *pidl, LPCWSTR pszName, DWORD uFlags, void **pp) override
    {
        if (pp) (void)tt::com_clear(pp);
        auto *tf = bind_target_folder();
        if (!tf) return E_FAIL;
        tt::CallRefs refs;
        refs.hold(tf, release_sf);
        if (!tt_probe_com_slots(tf, { 12 }, false)) return E_FAIL;
        tt::AppCall app;
        return tf->SetNameOf(hwnd, pidl, pszName, uFlags, pp);
    }
};

class FolderShortcutFactory final : public tt::Com<FolderShortcutFactory, IClassFactory_shdoc> {
public:
    FolderShortcutFactory() { __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    ~FolderShortcutFactory() { __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        if (outer) return (HRESULT)0x80040110 /* CLASS_E_NOAGGREGATION */;
        auto *obj = new (std::nothrow) FolderShortcutObj();
        if (!obj) return E_OUTOFMEMORY;
        HRESULT hr = obj->QueryInterface(iid, out);
        obj->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL lock) override { return shdocvw_lock_server(lock); }
};

static bool is_folder_shortcut_clsid(const GUID &g)
{
    if (g == CLSID_FolderShortcut_) return true;
    char gbuf[40], kbuf[96];
    tt_guid_format_a(g, gbuf, sizeof gbuf, true, true);
    snprintf(kbuf, sizeof(kbuf), "CLSID\\%s\\Instance", gbuf);
    WCHAR wk[96];
    size_t i = 0;
    for (; kbuf[i] && i + 1 < 96; i++) wk[i] = (WCHAR)(unsigned char)kbuf[i];
    wk[i] = 0;
    typedef LONG (WINAPI *rok_t)(HANDLE, LPCWSTR, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rqv_t)(HANDLE, LPCWSTR, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rcl_t)(HANDLE);
    static void *rok_s, *rqv_s, *rcl_s;
    auto rok = shdoc_fn<rok_t>(&rok_s, "advapi32", "RegOpenKeyExW");
    auto rqv = shdoc_fn<rqv_t>(&rqv_s, "advapi32", "RegQueryValueExW");
    auto rcl = shdoc_fn<rcl_t>(&rcl_s, "advapi32", "RegCloseKey");
    if (!rok || !rqv || !rcl) return false;
    HANDLE hk = nullptr;
    if (rok((HANDLE)(uintptr_t)0x80000000u /* HKEY_CLASSES_ROOT */, wk, 0, 0x20019u /* KEY_READ */, &hk) != 0 || !hk)
        return false;
    static const WCHAR kClsid[] = { 'C','L','S','I','D', 0 };
    WCHAR val[64] = {};
    DWORD type = 0, cb = sizeof(val) - sizeof(WCHAR);
    LONG rc = rqv(hk, kClsid, nullptr, &type, (BYTE *)val, &cb);
    rcl(hk);
    if (rc != 0 || (type != 1 /* REG_SZ */ && type != 2 /* REG_EXPAND_SZ */)) return false;
    char aval[64] = {};
    for (size_t k = 0; k + 1 < sizeof(aval) && val[k]; k++) aval[k] = (char)(val[k] < 128 ? val[k] : '?');
    return strcasecmp(aval, "{0AFACED1-E828-11D1-9187-B532F1E9575D}") == 0;
}

static WINAPI HRESULT tt_shdocvw_DllGetClassObject(const GUID *rclsid, const GUID *riid, void **ppv)
{
    GUID clsid{}, iid{};
    if (!tt_probe_read_guid(rclsid, &clsid) ||
        !tt_probe_read_guid(riid, &iid) ||
        !tt::com_clear(ppv))
        return E_INVALIDARG;

    /* On Win11 26100, CLSID_InternetShortcut is hosted in ieframe.dll and shdocvw!DllGetClassObject
     * returns HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) (0x80070002). CoCreateInstance still succeeds
     * via TT_COM_CLASS(shdocvw_internet_shortcut). */
    if (clsid == CLSID_InternetShortcut_) return (HRESULT)0x80070002;

    if (clsid == CLSID_URLSearchHook_) {
        UrlSearchHookFactory *cf = new (std::nothrow) UrlSearchHookFactory();
        if (!cf) return E_OUTOFMEMORY;
        HRESULT hr = cf->QueryInterface(iid, ppv);
        cf->Release();
        return hr;
    }

    if (is_folder_shortcut_clsid(clsid)) {
        FolderShortcutFactory *cf = new (std::nothrow) FolderShortcutFactory();
        if (!cf) return E_OUTOFMEMORY;
        HRESULT hr = cf->QueryInterface(iid, ppv);
        cf->Release();
        return hr;
    }

    if (clsid == CLSID_WebBrowser_ || clsid == CLSID_WebBrowser_V1_ ||
        clsid == CLSID_InternetExplorer_ || clsid == CLSID_CUrlHistory_ ||
        clsid == CLSID_TaskbarList_) {
        typedef BOOL (WINAPI *gmhew_fn)(DWORD, LPCWSTR, HMODULE *);
        typedef BOOL (WINAPI *fl_fn)(HMODULE);
        static void *gmhe_s, *gp_s, *fl_s;
        auto gmhe = shdoc_fn<gmhew_fn>(&gmhe_s, "kernel32", "GetModuleHandleExW");
        auto gp = shdoc_fn<getproc_fn>(&gp_s, "kernel32", "GetProcAddress");
        auto fl = shdoc_fn<fl_fn>(&fl_s, "kernel32", "FreeLibrary");
        static const WCHAR ieframe_w[] = { 'i','e','f','r','a','m','e','.','d','l','l', 0 };
        HMODULE h = nullptr;
        if (gmhe && gp && fl && gmhe(0, ieframe_w, &h) && h) {
            auto fn = (dllgco_fn)gp(h, "DllGetClassObject");
            HRESULT hr = CLASS_E_CLASSNOTAVAILABLE;
            if (fn && tt_code_callable((const void *)fn)) {
                tt::UnwindUndo h_undo(h, [](void *p) {
                    if (auto f = (fl_fn)SHDOC_BUILTIN("kernel32", "FreeLibrary"))
                        f((HMODULE)p);
                });
                { tt::AppCall app; hr = fn(rclsid, riid, ppv); }
                h_undo.end();
            }
            fl(h);
            if (SUCCEEDED(hr)) return hr;
        }
        if (clsid == CLSID_WebBrowser_ || clsid == CLSID_WebBrowser_V1_) {
            WINAPI HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
            void *obj = nullptr;
            HRESULT hr = tt_com_builtin_class_object(clsid, iid, &obj);
            if (hr < 0) return hr;
            if (!tt::com_poke_ptr_ms(ppv, obj)) {
                tt::com_release_safe(static_cast<tt::IUnknown *>(obj));
                return E_INVALIDARG;
            }
            return hr;
        }
    }

    return CLASS_E_CLASSNOTAVAILABLE;
}

static WINAPI TT_NOSP HRESULT tt_shdocvw_DllGetVersion(DLLVERSIONINFO_ *dvi)
{
    DLLVERSIONINFO_ cur{};
    if (!dvi || !tt_probe_peek_copy(&cur, dvi, sizeof(cur)) || cur.cbSize < sizeof(DLLVERSIONINFO_))
        return E_INVALIDARG;
    cur.dwMajorVersion = 6;
    cur.dwMinorVersion = 0;
    cur.dwBuildNumber = 2900;
    cur.dwPlatformID = 2; /* DLLVER_PLATFORM_NT */
    return tt_probe_poke_copy(dvi, &cur, sizeof(cur)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_shdocvw_DllRegisterServer(void)
{
    __atomic_store_n(&g_reg_state, 1, __ATOMIC_RELEASE);
    return S_OK;
}

static WINAPI HRESULT tt_shdocvw_DllUnregisterServer(void)
{
    __atomic_store_n(&g_reg_state, 0, __ATOMIC_RELEASE);
    return S_OK;
}

static WINAPI HRESULT tt_shdocvw_DllInstall(BOOL bInstall, LPCWSTR cmdline)
{
    if (cmdline) {
        size_t len = 0;
        if (!tt_safe_cwcsnlen(cmdline, SIZE_MAX / sizeof(WCHAR), &len)) return E_INVALIDARG;
    }
    return bInstall ? tt_shdocvw_DllRegisterServer() : tt_shdocvw_DllUnregisterServer();
}

static WINAPI DWORD tt_SetQueryNetSessionCount(DWORD op)
{
    if (op == 1 /* SESSION_INCREMENT */)
        return __atomic_add_fetch(&g_net_session_count, 1, __ATOMIC_ACQ_REL);
    if (op == 2 /* SESSION_DECREMENT */) {
        uint32_t cur = __atomic_load_n(&g_net_session_count, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&g_net_session_count, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return cur - 1;
        }
        return 0;
    }
    return __atomic_load_n(&g_net_session_count, __ATOMIC_ACQUIRE);
}

[[gnu::noinline]] static WINAPI BOOL import_privacy_settings_body(LPCWSTR filename, BOOL *pGlobalPrefs, BOOL *pPerSitePrefs,
                                                                 BOOL in_global, BOOL in_site)
{
    auto clear_outs = [&]() {
        if (pGlobalPrefs) (void)tt::com_poke_u32_ms((uint32_t *)pGlobalPrefs, 0u);
        if (pPerSitePrefs) (void)tt::com_poke_u32_ms((uint32_t *)pPerSitePrefs, 0u);
    };
    std::u16string fname;
    if (!filename || !tt_peek_guest_wstr(filename, fname) || fname.empty()) {
        clear_outs();
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::string raw;
    if (!read_win_file((LPCWSTR)fname.c_str(), raw)) {
        clear_outs();
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    std::string text = decode_text_file(raw);
    std::string lo = to_lower_ascii(text);
    /* Must look like an XML document */
    if (lo.find('<') == std::string::npos || lo.find('>') == std::string::npos) {
        clear_outs();
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    bool want_global = pGlobalPrefs && in_global;
    bool want_site = pPerSitePrefs && in_site;
    bool imported_global = false;
    bool imported_site = false;

    if (want_global) {
        bool has_global_tag =
            lo.find("<p3pcompactpolicy") != std::string::npos ||
            lo.find("<firstparty") != std::string::npos ||
            lo.find("<thirdparty") != std::string::npos ||
            lo.find("<alwaysallowsessioncookies") != std::string::npos ||
            lo.find("<privacysettings") != std::string::npos ||
            lo.find("<msieprivacysettings") != std::string::npos;
        if (has_global_tag) {
            bool allow_sess = lo.find("<alwaysallowsessioncookies>no") == std::string::npos &&
                              lo.find("<alwaysallowsessioncookies>0") == std::string::npos;
            tt::SysvScopedLock lk(g_privacy_lock);
            g_privacy.has_global = true;
            g_privacy.allow_session_cookies = allow_sess;
            g_privacy.global_xml = text;
            imported_global = true;
        }
    }

    if (want_site) {
        /* Parse <site domain="..." ...> or <domain ...> elements */
        std::unordered_map<std::string, std::string> parsed_sites;
        size_t pos = 0;
        while ((pos = lo.find("<site", pos)) != std::string::npos) {
            size_t end = lo.find('>', pos);
            if (end == std::string::npos) break;
            std::string tag = text.substr(pos, end - pos + 1);
            std::string tag_lo = lo.substr(pos, end - pos + 1);
            size_t dpos = tag_lo.find("domain=");
            if (dpos != std::string::npos && dpos + 8 < tag.size()) {
                char q = tag[dpos + 7];
                if (q == '"' || q == '\'') {
                    size_t dend = tag.find(q, dpos + 8);
                    if (dend != std::string::npos && dend > dpos + 8)
                        parsed_sites[tag.substr(dpos + 8, dend - (dpos + 8))] = tag;
                }
            } else {
                parsed_sites["default"] = tag;
            }
            pos = end + 1;
        }
        if (!parsed_sites.empty() || lo.find("<persite") != std::string::npos) {
            tt::SysvScopedLock lk(g_privacy_lock);
            while (!parsed_sites.empty()) {
                auto nh = parsed_sites.extract(parsed_sites.begin());
                auto it = g_privacy.site_rules.find(nh.key());
                if (it != g_privacy.site_rules.end()) {
                    it->second = std::move(nh.mapped());
                } else if (tt::try_hash_insert_probe(g_privacy.site_rules)) {
                    g_privacy.site_rules.emplace(std::move(nh.key()), std::move(nh.mapped()));
                } else {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
            }
            imported_site = true;
        }
    }

    if (pGlobalPrefs && !tt::com_poke_u32_ms((uint32_t *)pGlobalPrefs, imported_global ? (uint32_t)TRUE : 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pPerSitePrefs && !tt::com_poke_u32_ms((uint32_t *)pPerSitePrefs, imported_site ? (uint32_t)TRUE : 0u)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI TT_NOSP BOOL tt_ImportPrivacySettings(LPCWSTR filename, BOOL *pGlobalPrefs, BOOL *pPerSitePrefs)
{
    BOOL in_global = FALSE, in_site = FALSE;
    if (pGlobalPrefs && (!tt_mem_writable(pGlobalPrefs, sizeof(BOOL)) ||
                         !tt_probe_peek_copy(&in_global, pGlobalPrefs, sizeof(BOOL)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pPerSitePrefs && (!tt_mem_writable(pPerSitePrefs, sizeof(BOOL)) ||
                          !tt_probe_peek_copy(&in_site, pPerSitePrefs, sizeof(BOOL)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return import_privacy_settings_body(filename, pGlobalPrefs, pPerSitePrefs, in_global, in_site);
}

static WINAPI void tt_OpenURL(HWND hWnd, HINSTANCE hInst, LPCSTR lpcstrUrl, int nShowCmd)
{
    (void)hInst;
    std::string raw;
    if (!lpcstrUrl || !tt_peek_guest_astr(lpcstrUrl, raw) || raw.empty()) return;

    std::u16string target_w;
    if (!tt_acp_to_u16(raw, target_w) || target_w.empty()) return;

    InternetShortcut *sc = new (std::nothrow) InternetShortcut();
    if (sc) {
        if (SUCCEEDED(sc->persist_iface()->Load((LPCWSTR)target_w.c_str(), 0))) {
            URLINVOKECOMMANDINFOW_ ici {};
            ici.dwcbSize = sizeof(ici);
            ici.dwFlags = IURL_INVOKECOMMAND_FL_USE_DEFAULT_VERB_;
            ici.hwndParent = hWnd;
            sc->InvokeCommand(&ici);
            sc->Release();
            return;
        }
        sc->Release();
    }

    if (looks_like_url(raw))
        invoke_url_command(hWnd, nullptr, target_w, IURL_INVOKECOMMAND_FL_USE_DEFAULT_VERB_, nShowCmd);
}

static WINAPI BOOL tt_DoFileDownload(LPWSTR filename)
{
    std::u16string w;
    if (!filename || !tt_peek_guest_wstr(filename, w) || w.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::string u8;
    if (!tt_u16_to_utf8(w, u8)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!looks_like_url(u8)) {
        static void *vu_s;
        auto vu = shdoc_fn<isvalidurl_fn>(&vu_s, "urlmon", "IsValidURL");
        if (!vu || vu(nullptr, (LPCWSTR)w.c_str(), 0) != S_OK) {
            tt_set_last_error(ERROR_INVALID_NAME);
            return FALSE;
        }
    }

    std::u16string pw, pw_raw;
    bool is_file = false;
    if (tt_file_url_to_win_path(w, &pw, &pw_raw, &is_file) && is_file) {
        static void *gfa_s;
        auto gfa = shdoc_fn<getfileattrw_fn>(&gfa_s, "kernel32", "GetFileAttributesW");
        bool ok = gfa && ((!pw.empty() && gfa((LPCWSTR)pw.c_str()) != 0xFFFFFFFFu) ||
                          (!pw_raw.empty() && pw_raw != pw && gfa((LPCWSTR)pw_raw.c_str()) != 0xFFFFFFFFu));
        if (!ok) {
            tt_set_last_error(ERROR_FILE_NOT_FOUND);
            return FALSE;
        }
    }

    /* No interactive IE file-download dialog UI; report cancellation cleanly. */
    tt_set_last_error(ERROR_CANCELLED);
    return FALSE;
}

static WINAPI BOOL tt_DoOrganizeFavDlgW(HWND hwnd, LPCWSTR initDir)
{
    if (hwnd && !tt_window_get(hwnd)) {
        tt_set_last_error(ERROR_INVALID_WINDOW_HANDLE);
        return FALSE;
    }

    std::u16string dir;
    if (initDir) {
        if (!tt_peek_guest_wstr(initDir, dir)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    } else {
        static void *shg_s;
        auto shg = shdoc_fn<shgetfolderpathw_fn>(&shg_s, "shell32", "SHGetFolderPathW");
        WCHAR buf[512] {};
        if (shg && SUCCEEDED(shg(hwnd, 0x0006 /* CSIDL_FAVORITES */, nullptr, 0, buf)))
            dir.assign((const char16_t *)buf);
    }

    if (!dir.empty()) {
        static void *gfa_s;
        auto gfa = shdoc_fn<getfileattrw_fn>(&gfa_s, "kernel32", "GetFileAttributesW");
        DWORD attr = gfa ? gfa((LPCWSTR)dir.c_str()) : 0xFFFFFFFFu;
        if (attr == 0xFFFFFFFFu || !(attr & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */)) {
            tt_set_last_error(ERROR_PATH_NOT_FOUND);
            return FALSE;
        }
    }

    /* Modal Organize Favorites dialog dismissed without changes */
    return FALSE;
}

static WINAPI BOOL tt_DoOrganizeFavDlg(HWND hwnd, LPCSTR initDir)
{
    if (!initDir) return tt_DoOrganizeFavDlgW(hwnd, nullptr);
    std::string raw;
    if (!tt_peek_guest_astr(initDir, raw)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string w;
    if (!tt_acp_to_u16(raw, w)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    return tt_DoOrganizeFavDlgW(hwnd, (LPCWSTR)w.c_str());
}

static WINAPI void tt_InstallReg_RunDLL(HWND hwnd, HINSTANCE handle, LPCSTR cmdline, INT show)
{
    (void)hwnd;
    (void)handle;
    (void)show;
    bool unregister = false;
    if (cmdline) {
        std::string raw;
        if (!tt_peek_guest_astr(cmdline, raw)) return;
        std::string lo = to_lower_ascii(raw);
        if (lo.find("/u") != std::string::npos || lo.find("-u") != std::string::npos)
            unregister = true;
    }
    if (unregister) tt_shdocvw_DllUnregisterServer();
    else tt_shdocvw_DllRegisterServer();
}

/* WebBrowser / WebBrowser_V1 COM classes and Shell.Explorer* ProgIDs live in src/ieframe_webbrowser.cpp */

TT_EXPORTS("shdocvw", shdocvw,
    { "DllCanUnloadNow", (void *)tt_shdocvw_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_shdocvw_DllGetClassObject },
    { "DllGetVersion", (void *)tt_shdocvw_DllGetVersion },
    { "DllInstall", (void *)tt_shdocvw_DllInstall },
    { "DllRegisterServer", (void *)tt_shdocvw_DllRegisterServer },
    { "DllUnregisterServer", (void *)tt_shdocvw_DllUnregisterServer },
    TT_X(DoFileDownload),
    TT_X(DoOrganizeFavDlg),
    TT_X(DoOrganizeFavDlgW),
    TT_X(ImportPrivacySettings),
    TT_X(InstallReg_RunDLL),
    TT_X(OpenURL),
    TT_X(SetQueryNetSessionCount))
