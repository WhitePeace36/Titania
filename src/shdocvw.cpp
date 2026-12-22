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
#include "util/ascii.h"
#include "util/str_conv.h"
#include "user.h"
#include "com.h"
#include "util/file_url.h"
#include "util/com_alloc.h"
#include "util/oleaut_decl.h"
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
struct IOleClientSite_wb : tt::IUnknown {
    virtual HRESULT WINAPI SaveObject() = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD, DWORD, void **) = 0;
    virtual HRESULT WINAPI GetContainer(void **) = 0;
    virtual HRESULT WINAPI ShowObject() = 0;
    virtual HRESULT WINAPI OnShowWindow(BOOL) = 0;
    virtual HRESULT WINAPI RequestNewObjectLayout() = 0;
};
struct IOleObject_wb : tt::IUnknown {
    virtual HRESULT WINAPI SetClientSite(IOleClientSite_wb *pClientSite) = 0;
    virtual HRESULT WINAPI GetClientSite(IOleClientSite_wb **ppClientSite) = 0;
    virtual HRESULT WINAPI SetHostNames(LPCWSTR szContainerApp, LPCWSTR szContainerObj) = 0;
    virtual HRESULT WINAPI Close(DWORD dwSaveOption) = 0;
    virtual HRESULT WINAPI SetMoniker(DWORD dwWhichMoniker, void *pmk) = 0;
    virtual HRESULT WINAPI GetMoniker(DWORD dwAssign, DWORD dwWhichMoniker, void **ppmk) = 0;
    virtual HRESULT WINAPI InitFromData(void *pDataObject, BOOL fCreation, DWORD dwReserved) = 0;
    virtual HRESULT WINAPI GetClipboardData(DWORD dwReserved, void **ppDataObject) = 0;
    virtual HRESULT WINAPI DoVerb(LONG iVerb, void *lpmsg, IOleClientSite_wb *pActiveSite, LONG lindex, HWND hwndParent, const void *lprcPosRect) = 0;
    virtual HRESULT WINAPI EnumVerbs(void **ppEnumOleVerb) = 0;
    virtual HRESULT WINAPI Update() = 0;
    virtual HRESULT WINAPI IsUpToDate() = 0;
    virtual HRESULT WINAPI GetUserClassID(GUID *pClsid) = 0;
    virtual HRESULT WINAPI GetUserType(DWORD dwFormOfType, WCHAR **pszUserType) = 0;
    virtual HRESULT WINAPI SetExtent(DWORD dwDrawAspect, const void *psizel) = 0;
    virtual HRESULT WINAPI GetExtent(DWORD dwDrawAspect, void *psizel) = 0;
    virtual HRESULT WINAPI Advise(void *pAdvSink, DWORD *pdwConnection) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD dwConnection) = 0;
    virtual HRESULT WINAPI EnumAdvise(void **ppenumAdvise) = 0;
    virtual HRESULT WINAPI GetMiscStatus(DWORD dwAspect, DWORD *pdwStatus) = 0;
    virtual HRESULT WINAPI SetColorScheme(void *pLogpal) = 0;
};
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
TT_GUID(IID_IOleObject_wb_,       0x00000112, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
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

static bool read_win_file(LPCWSTR path, std::string &out, size_t max_bytes)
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
        if (out.size() + got > max_bytes) {
            out.append(buf, max_bytes - out.size());
            break;
        }
        out.append(buf, got);
    }
    ch(h);
    return true;
}

static bool write_win_file(LPCWSTR path, const void *data, size_t len)
{
    static void *cf_s, *wf_s, *ch_s;
    auto cf = shdoc_fn<createfilew_fn>(&cf_s, "kernel32", "CreateFileW");
    auto wf = shdoc_fn<writefile_fn>(&wf_s, "kernel32", "WriteFile");
    auto ch = shdoc_fn<closehandle_fn>(&ch_s, "kernel32", "CloseHandle");
    if (!cf || !wf || !ch) return false;
    HANDLE h = cf(path, 0x40000000u /* GENERIC_WRITE */, 0, nullptr, 2 /* CREATE_ALWAYS */, 0x80, nullptr);
    if (!h || h == INVALID_HANDLE_VALUE) return false;
    bool ok = true;
    const BYTE *p = (const BYTE *)data;
    size_t rem = len;
    while (rem > 0) {
        DWORD chunk = rem > 65536 ? 65536 : (DWORD)rem;
        DWORD wrote = 0;
        if (!wf(h, p, chunk, &wrote, nullptr) || wrote == 0) { ok = false; break; }
        p += wrote;
        rem -= wrote;
    }
    ch(h);
    return ok;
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
            WCHAR buf[4096] {};
            DWORD cch = 4096;
            /* URL_APPLY_DEFAULT (1) | URL_APPLY_GUESSSCHEME (2) */
            if (uas((LPCWSTR)nu.c_str(), buf, &cch, 3) == S_OK && cch > 0 && cch < 4096)
                nu.assign((const char16_t *)buf, cch);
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

class InternetShortcut final : public IUniformResourceLocatorW_shdoc {
    LONG refs_ = 1;
    pthread_mutex_t lock_ = PTHREAD_MUTEX_INITIALIZER;
    UrlShortcutData data_;
    std::u16string cur_file_;
    std::u16string hook_folder_;
    std::u16string arguments_;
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

    std::string serialize_locked() const
    {
        std::string body = "[InternetShortcut]\r\nURL=" + tt_u16_to_utf8(data_.url) + "\r\n";
        if (data_.has_icon_file)
            body += "IconFile=" + tt_u16_to_utf8(data_.icon_file) + "\r\n";
        if (data_.has_icon_index)
            body += "IconIndex=" + std::to_string(data_.icon_index) + "\r\n";
        if (data_.has_working_dir)
            body += "WorkingDirectory=" + tt_u16_to_utf8(data_.working_dir) + "\r\n";
        if (data_.has_hotkey)
            body += "HotKey=" + std::to_string((unsigned)data_.hotkey) + "\r\n";
        if (data_.has_show_cmd)
            body += "ShowCommand=" + std::to_string(data_.show_cmd) + "\r\n";
        if (data_.has_description)
            body += "Description=" + tt_u16_to_utf8(data_.description) + "\r\n";
        if (data_.has_comment)
            body += "Comment=" + tt_u16_to_utf8(data_.comment) + "\r\n";
        return body;
    }

    struct PersistTearoff final : IPersistFile_shdoc {
        InternetShortcut *owner;
        explicit PersistTearoff(InternetShortcut *o) : owner(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI GetClassID(GUID *pClassID) override
        {
            if (!pClassID || !tt_mem_writable(pClassID, sizeof(GUID))) return E_INVALIDARG;
            *pClassID = CLSID_InternetShortcut_;
            return S_OK;
        }
        HRESULT WINAPI IsDirty() override
        {
            pthread_mutex_lock(&owner->lock_);
            bool d = owner->dirty_;
            pthread_mutex_unlock(&owner->lock_);
            return d ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Load(LPCWSTR pszFileName, DWORD dwMode) override
        {
            (void)dwMode;
            size_t len = 0;
            if (!pszFileName || !tt_safe_cwcsnlen(pszFileName, 32768, &len) || len == 0) return E_INVALIDARG;
            std::string raw;
            if (!read_win_file(pszFileName, raw, 1024 * 1024)) return STG_E_FILENOTFOUND;
            UrlShortcutData parsed;
            if (!parse_url_shortcut_content(decode_text_file(raw), parsed)) return E_FAIL;
            pthread_mutex_lock(&owner->lock_);
            owner->data_ = std::move(parsed);
            owner->cur_file_.assign((const char16_t *)pszFileName, len);
            owner->dirty_ = false;
            pthread_mutex_unlock(&owner->lock_);
            return S_OK;
        }
        HRESULT WINAPI Save(LPCWSTR pszFileName, BOOL fRemember) override
        {
            std::u16string target;
            if (pszFileName) {
                size_t len = 0;
                if (!tt_safe_wcsnlen(pszFileName, 32768, &len) || len == 0) return E_INVALIDARG;
                target.assign((const char16_t *)pszFileName, len);
            }
            std::string body;
            bool empty_url = false;
            pthread_mutex_lock(&owner->lock_);
            if (target.empty()) target = owner->cur_file_;
            empty_url = owner->data_.url.empty();
            if (!empty_url) body = owner->serialize_locked();
            pthread_mutex_unlock(&owner->lock_);
            if (target.empty() || empty_url) return E_FAIL;
            if (!write_win_file((LPCWSTR)target.c_str(), body.data(), body.size())) return E_FAIL;
            if (fRemember || !pszFileName) {
                pthread_mutex_lock(&owner->lock_);
                owner->cur_file_ = target;
                owner->dirty_ = false;
                pthread_mutex_unlock(&owner->lock_);
            }
            return S_OK;
        }
        HRESULT WINAPI SaveCompleted(LPCWSTR pszFileName) override
        {
            if (pszFileName) {
                size_t len = 0;
                if (!tt_safe_wcsnlen(pszFileName, 32768, &len)) return E_INVALIDARG;
                pthread_mutex_lock(&owner->lock_);
                owner->cur_file_.assign((const char16_t *)pszFileName, len);
                pthread_mutex_unlock(&owner->lock_);
            }
            return S_OK;
        }
        HRESULT WINAPI GetCurFile(WCHAR **ppszFileName) override
        {
            if (!ppszFileName || !tt_mem_writable(ppszFileName, sizeof(WCHAR *))) return E_INVALIDARG;
            *ppszFileName = nullptr;
            pthread_mutex_lock(&owner->lock_);
            std::u16string f = owner->cur_file_;
            pthread_mutex_unlock(&owner->lock_);
            if (f.empty()) return S_FALSE;
            *ppszFileName = tt_co_wcsdup_alloc((const WCHAR *)f.c_str());
            return *ppszFileName ? S_OK : E_OUTOFMEMORY;
        }
    } persist_;

    struct PropStorageObj final : tt::Com<PropStorageObj, tt_shdocvw_com::IPropertyStorage_sd> {
        InternetShortcut *owner_;
        GUID fmtid_;
        DWORD mode_;
        PropStorageObj(InternetShortcut *o, const GUID &f, DWORD m) : owner_(o), fmtid_(f), mode_(m) { owner_->AddRef(); }
        ~PropStorageObj() { owner_->Release(); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
            *out = nullptr;
            const GUID *p = tt_refiid_ptr(iid);
            if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
            return qi(*p, out, { &IID_IPropertyStorage_sd_ });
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
            memset(rgpropvar, 0, sz_pv);
            bool any_found = false;
            pthread_mutex_lock(&owner_->lock_);
            const UrlShortcutData d = owner_->data_;
            pthread_mutex_unlock(&owner_->lock_);
            for (ULONG i = 0; i < cpspec; i++) {
                tt_shdocvw_com::PROPSPEC_sd spec{};
                memcpy(&spec, rgpspec + i, sizeof(spec));
                if (spec.ulKind != 1 /* PRSPEC_PROPID */) continue;
                PROPVARIANT pv{};
                bool found = false;
                switch (spec.propid) {
                case PID_IS_URL_:
                    if (!d.url.empty()) {
                        pv.vt = VT_LPWSTR;
                        pv.pwszVal = tt_co_wcsdup_alloc((const WCHAR *)d.url.c_str());
                        if (!pv.pwszVal) return E_OUTOFMEMORY;
                        found = true;
                    }
                    break;
                case PID_IS_ICONFILE_:
                    if (d.has_icon_file) {
                        pv.vt = VT_LPWSTR;
                        pv.pwszVal = tt_co_wcsdup_alloc((const WCHAR *)d.icon_file.c_str());
                        if (!pv.pwszVal) return E_OUTOFMEMORY;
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
                        if (!pv.pwszVal) return E_OUTOFMEMORY;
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
                        if (!pv.pwszVal) return E_OUTOFMEMORY;
                        found = true;
                    }
                    break;
                case PID_IS_COMMENT_:
                    if (d.has_comment) {
                        pv.vt = VT_LPWSTR;
                        pv.pwszVal = tt_co_wcsdup_alloc((const WCHAR *)d.comment.c_str());
                        if (!pv.pwszVal) return E_OUTOFMEMORY;
                        found = true;
                    }
                    break;
                default:
                    break;
                }
                if (found) {
                    memcpy(rgpropvar + i, &pv, sizeof(pv));
                    any_found = true;
                }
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
            items.reserve(cpspec);
            for (ULONG i = 0; i < cpspec; i++) {
                tt_shdocvw_com::PROPSPEC_sd spec{};
                PROPVARIANT pv{};
                memcpy(&spec, rgpspec + i, sizeof(spec));
                memcpy(&pv, rgpropvar + i, sizeof(pv));
                if (spec.ulKind != 1 /* PRSPEC_PROPID */) continue;
                Item it{ spec.propid, pv.vt, {}, 0, false };
                if (pv.vt == VT_EMPTY) {
                    it.clear = true;
                } else if (pv.vt == VT_LPWSTR || pv.vt == VT_BSTR) {
                    if (pv.pwszVal) {
                        size_t len = 0;
                        if (!tt_safe_wcsnlen(pv.pwszVal, 32768, &len)) return E_INVALIDARG;
                        it.s.assign((const char16_t *)pv.pwszVal, len);
                    }
                } else if (pv.vt == VT_LPSTR) {
                    const char *as = (const char *)pv.pwszVal;
                    if (as) {
                        size_t len = 0;
                        if (!tt_safe_strnlen(as, 1, 32768, &len)) return E_INVALIDARG;
                        it.s = tt_acp_to_u16(std::string(as, len));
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
                items.push_back(std::move(it));
            }
            pthread_mutex_lock(&owner_->lock_);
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
            pthread_mutex_unlock(&owner_->lock_);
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
            pthread_mutex_lock(&owner_->lock_);
            for (ULONG i = 0; i < cpspec; i++) {
                tt_shdocvw_com::PROPSPEC_sd spec{};
                memcpy(&spec, rgpspec + i, sizeof(spec));
                if (spec.ulKind != 1) continue;
                switch (spec.propid) {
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
            pthread_mutex_unlock(&owner_->lock_);
            return S_OK;
        }
        HRESULT WINAPI ReadPropertyNames(ULONG, const ULONG *, WCHAR **) override { return E_NOTIMPL; }
        HRESULT WINAPI WritePropertyNames(ULONG, const ULONG *, const WCHAR *const *) override { return E_NOTIMPL; }
        HRESULT WINAPI DeletePropertyNames(ULONG, const ULONG *) override { return E_NOTIMPL; }
        HRESULT WINAPI Commit(DWORD grfCommitFlags) override
        {
            (void)grfCommitFlags;
            if ((mode_ & 3u) == 0) return STG_E_ACCESSDENIED;
            std::u16string target;
            std::string body;
            bool empty_url = false;
            pthread_mutex_lock(&owner_->lock_);
            target = owner_->cur_file_;
            empty_url = owner_->data_.url.empty();
            if (!target.empty() && !empty_url) body = owner_->serialize_locked();
            pthread_mutex_unlock(&owner_->lock_);
            if (!target.empty() && !empty_url) {
                if (!write_win_file((LPCWSTR)target.c_str(), body.data(), body.size())) return E_FAIL;
                pthread_mutex_lock(&owner_->lock_);
                owner_->dirty_ = false;
                pthread_mutex_unlock(&owner_->lock_);
            }
            return S_OK;
        }
        HRESULT WINAPI Revert() override { return S_OK; }
        HRESULT WINAPI Enum(void **ppenum) override
        {
            if (ppenum && tt_mem_writable(ppenum, sizeof(*ppenum))) *ppenum = nullptr;
            return E_NOTIMPL;
        }
        HRESULT WINAPI SetTimes(const void *, const void *, const void *) override { return E_NOTIMPL; }
        HRESULT WINAPI SetClass(const GUID &) override { return S_OK; }
        HRESULT WINAPI Stat(void *statpsstg) override
        {
            if (!statpsstg || !tt_mem_writable(statpsstg, 64)) return E_INVALIDARG;
            memset(statpsstg, 0, 64);
            memcpy(statpsstg, &fmtid_, sizeof(GUID));
            return S_OK;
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
            if (!ppprstg || !tt_mem_writable(ppprstg, sizeof(*ppprstg))) return E_POINTER;
            *ppprstg = nullptr;
            const GUID *pf = tt_refiid_ptr(rfmtid);
            if (!pf || !tt_mem_readable(pf, sizeof(GUID))) return E_INVALIDARG;
            GUID g{};
            memcpy(&g, pf, sizeof(GUID));
            if (!(g == FMTID_Intshcut_sd_) && !(g == FMTID_InternetSite_sd_)) return STG_E_FILENOTFOUND;
            auto *ps = new (std::nothrow) PropStorageObj(owner, g, grfMode);
            if (!ps) return E_OUTOFMEMORY;
            *ppprstg = ps;
            return S_OK;
        }
        HRESULT WINAPI Delete(const GUID &rfmtid) override { (void)rfmtid; return E_NOTIMPL; }
        HRESULT WINAPI Enum(void **ppenum) override
        {
            if (ppenum && tt_mem_writable(ppenum, sizeof(*ppenum))) *ppenum = nullptr;
            return E_NOTIMPL;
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
            if (!ppwszTip || !tt_mem_writable(ppwszTip, sizeof(*ppwszTip))) return E_POINTER;
            *ppwszTip = nullptr;
            pthread_mutex_lock(&owner->lock_);
            std::u16string tip = owner->data_.has_comment ? owner->data_.comment : owner->data_.url;
            pthread_mutex_unlock(&owner->lock_);
            if (tip.empty()) return S_FALSE;
            *ppwszTip = tt_co_wcsdup_alloc((const WCHAR *)tip.c_str());
            return *ppwszTip ? S_OK : E_OUTOFMEMORY;
        }
        HRESULT WINAPI GetInfoFlags(DWORD *pdwFlags) override
        {
            if (!pdwFlags || !tt_mem_writable(pdwFlags, sizeof(*pdwFlags))) return E_POINTER;
            *pdwFlags = 0;
            return S_OK;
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
            pthread_mutex_lock(&owner->lock_);
            std::u16string u = owner->data_.url;
            pthread_mutex_unlock(&owner->lock_);
            return copy_w_out(pszFile, cch, u);
        }
        HRESULT WINAPI GetIDList(void **ppidl) override { if (ppidl && tt_mem_writable(ppidl, sizeof(*ppidl))) *ppidl = nullptr; return S_FALSE; }
        HRESULT WINAPI SetIDList(const void *) override { return E_NOTIMPL; }
        HRESULT WINAPI GetDescription(LPWSTR pszName, int cch) override
        {
            pthread_mutex_lock(&owner->lock_);
            std::u16string s = owner->data_.description;
            pthread_mutex_unlock(&owner->lock_);
            return copy_w_out(pszName, cch, s);
        }
        HRESULT WINAPI SetDescription(LPCWSTR pszName) override
        {
            std::u16string s;
            if (pszName) {
                size_t len = 0;
                if (!tt_safe_wcsnlen(pszName, 32768, &len)) return E_INVALIDARG;
                s.assign((const char16_t *)pszName, len);
            }
            pthread_mutex_lock(&owner->lock_);
            owner->data_.description = std::move(s);
            owner->data_.has_description = !owner->data_.description.empty();
            owner->dirty_ = true;
            pthread_mutex_unlock(&owner->lock_);
            return S_OK;
        }
        HRESULT WINAPI GetWorkingDirectory(LPWSTR pszDir, int cch) override
        {
            pthread_mutex_lock(&owner->lock_);
            std::u16string s = owner->data_.working_dir;
            pthread_mutex_unlock(&owner->lock_);
            return copy_w_out(pszDir, cch, s);
        }
        HRESULT WINAPI SetWorkingDirectory(LPCWSTR pszDir) override
        {
            std::u16string s;
            if (pszDir) {
                size_t len = 0;
                if (!tt_safe_wcsnlen(pszDir, 32768, &len)) return E_INVALIDARG;
                s.assign((const char16_t *)pszDir, len);
            }
            pthread_mutex_lock(&owner->lock_);
            owner->data_.working_dir = std::move(s);
            owner->data_.has_working_dir = !owner->data_.working_dir.empty();
            owner->dirty_ = true;
            pthread_mutex_unlock(&owner->lock_);
            return S_OK;
        }
        HRESULT WINAPI GetArguments(LPWSTR pszArgs, int cch) override
        {
            pthread_mutex_lock(&owner->lock_);
            std::u16string s = owner->arguments_;
            pthread_mutex_unlock(&owner->lock_);
            return copy_w_out(pszArgs, cch, s);
        }
        HRESULT WINAPI SetArguments(LPCWSTR pszArgs) override
        {
            std::u16string s;
            if (pszArgs) {
                size_t len = 0;
                if (!tt_safe_wcsnlen(pszArgs, 32768, &len)) return E_INVALIDARG;
                s.assign((const char16_t *)pszArgs, len);
            }
            pthread_mutex_lock(&owner->lock_);
            owner->arguments_ = std::move(s);
            pthread_mutex_unlock(&owner->lock_);
            return S_OK;
        }
        HRESULT WINAPI GetHotkey(WORD *pwHotkey) override
        {
            if (!pwHotkey || !tt_mem_writable(pwHotkey, sizeof(*pwHotkey))) return E_POINTER;
            pthread_mutex_lock(&owner->lock_);
            *pwHotkey = owner->data_.hotkey;
            pthread_mutex_unlock(&owner->lock_);
            return S_OK;
        }
        HRESULT WINAPI SetHotkey(WORD wHotkey) override
        {
            pthread_mutex_lock(&owner->lock_);
            owner->data_.hotkey = wHotkey;
            owner->data_.has_hotkey = true;
            owner->dirty_ = true;
            pthread_mutex_unlock(&owner->lock_);
            return S_OK;
        }
        HRESULT WINAPI GetShowCmd(int *piShowCmd) override
        {
            if (!piShowCmd || !tt_mem_writable(piShowCmd, sizeof(*piShowCmd))) return E_POINTER;
            pthread_mutex_lock(&owner->lock_);
            *piShowCmd = owner->data_.show_cmd;
            pthread_mutex_unlock(&owner->lock_);
            return S_OK;
        }
        HRESULT WINAPI SetShowCmd(int iShowCmd) override
        {
            pthread_mutex_lock(&owner->lock_);
            owner->data_.show_cmd = iShowCmd;
            owner->data_.has_show_cmd = true;
            owner->dirty_ = true;
            pthread_mutex_unlock(&owner->lock_);
            return S_OK;
        }
        HRESULT WINAPI GetIconLocation(LPWSTR pszIconPath, int cch, int *piIcon) override
        {
            if (!piIcon || !tt_mem_writable(piIcon, sizeof(*piIcon))) return E_POINTER;
            pthread_mutex_lock(&owner->lock_);
            std::u16string f = owner->data_.icon_file;
            int idx = owner->data_.icon_index;
            bool has = owner->data_.has_icon_file;
            pthread_mutex_unlock(&owner->lock_);
            *piIcon = idx;
            if (!has) {
                if (pszIconPath && cch > 0 && tt_mem_writable(pszIconPath, sizeof(WCHAR))) pszIconPath[0] = 0;
                return S_FALSE;
            }
            return copy_w_out(pszIconPath, cch, f);
        }
        HRESULT WINAPI SetIconLocation(LPCWSTR pszIconPath, int iIcon) override
        {
            std::u16string s;
            if (pszIconPath) {
                size_t len = 0;
                if (!tt_safe_wcsnlen(pszIconPath, 32768, &len)) return E_INVALIDARG;
                s.assign((const char16_t *)pszIconPath, len);
            }
            pthread_mutex_lock(&owner->lock_);
            owner->data_.icon_file = std::move(s);
            owner->data_.has_icon_file = !owner->data_.icon_file.empty();
            owner->data_.icon_index = iIcon;
            owner->data_.has_icon_index = true;
            owner->dirty_ = true;
            pthread_mutex_unlock(&owner->lock_);
            return S_OK;
        }
        HRESULT WINAPI SetRelativePath(LPCWSTR, DWORD) override { return E_NOTIMPL; }
        HRESULT WINAPI Resolve(HWND, DWORD) override { return S_OK; }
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
            pthread_mutex_lock(&owner->lock_);
            std::u16string u = owner->data_.url;
            pthread_mutex_unlock(&owner->lock_);
            return copy_a_out(pszFile, cch, u);
        }
        HRESULT WINAPI GetIDList(void **ppidl) override { return owner->slw_.GetIDList(ppidl); }
        HRESULT WINAPI SetIDList(const void *p) override { return owner->slw_.SetIDList(p); }
        HRESULT WINAPI GetDescription(LPSTR pszName, int cch) override
        {
            pthread_mutex_lock(&owner->lock_);
            std::u16string s = owner->data_.description;
            pthread_mutex_unlock(&owner->lock_);
            return copy_a_out(pszName, cch, s);
        }
        HRESULT WINAPI SetDescription(LPCSTR pszName) override
        {
            if (!pszName) return owner->slw_.SetDescription(nullptr);
            size_t len = 0;
            if (!tt_safe_strnlen(pszName, 1, 32768, &len)) return E_INVALIDARG;
            std::u16string w = tt_acp_to_u16(std::string(pszName, len));
            return owner->slw_.SetDescription((LPCWSTR)w.c_str());
        }
        HRESULT WINAPI GetWorkingDirectory(LPSTR pszDir, int cch) override
        {
            pthread_mutex_lock(&owner->lock_);
            std::u16string s = owner->data_.working_dir;
            pthread_mutex_unlock(&owner->lock_);
            return copy_a_out(pszDir, cch, s);
        }
        HRESULT WINAPI SetWorkingDirectory(LPCSTR pszDir) override
        {
            if (!pszDir) return owner->slw_.SetWorkingDirectory(nullptr);
            size_t len = 0;
            if (!tt_safe_strnlen(pszDir, 1, 32768, &len)) return E_INVALIDARG;
            std::u16string w = tt_acp_to_u16(std::string(pszDir, len));
            return owner->slw_.SetWorkingDirectory((LPCWSTR)w.c_str());
        }
        HRESULT WINAPI GetArguments(LPSTR pszArgs, int cch) override
        {
            pthread_mutex_lock(&owner->lock_);
            std::u16string s = owner->arguments_;
            pthread_mutex_unlock(&owner->lock_);
            return copy_a_out(pszArgs, cch, s);
        }
        HRESULT WINAPI SetArguments(LPCSTR pszArgs) override
        {
            if (!pszArgs) return owner->slw_.SetArguments(nullptr);
            size_t len = 0;
            if (!tt_safe_strnlen(pszArgs, 1, 32768, &len)) return E_INVALIDARG;
            std::u16string w = tt_acp_to_u16(std::string(pszArgs, len));
            return owner->slw_.SetArguments((LPCWSTR)w.c_str());
        }
        HRESULT WINAPI GetHotkey(WORD *pw) override { return owner->slw_.GetHotkey(pw); }
        HRESULT WINAPI SetHotkey(WORD w) override { return owner->slw_.SetHotkey(w); }
        HRESULT WINAPI GetShowCmd(int *pi) override { return owner->slw_.GetShowCmd(pi); }
        HRESULT WINAPI SetShowCmd(int i) override { return owner->slw_.SetShowCmd(i); }
        HRESULT WINAPI GetIconLocation(LPSTR pszIconPath, int cch, int *piIcon) override
        {
            if (!piIcon || !tt_mem_writable(piIcon, sizeof(*piIcon))) return E_POINTER;
            pthread_mutex_lock(&owner->lock_);
            std::u16string f = owner->data_.icon_file;
            int idx = owner->data_.icon_index;
            bool has = owner->data_.has_icon_file;
            pthread_mutex_unlock(&owner->lock_);
            *piIcon = idx;
            if (!has) {
                if (pszIconPath && cch > 0 && tt_mem_writable(pszIconPath, 1)) pszIconPath[0] = 0;
                return S_FALSE;
            }
            return copy_a_out(pszIconPath, cch, f);
        }
        HRESULT WINAPI SetIconLocation(LPCSTR pszIconPath, int iIcon) override
        {
            if (!pszIconPath) return owner->slw_.SetIconLocation(nullptr, iIcon);
            size_t len = 0;
            if (!tt_safe_strnlen(pszIconPath, 1, 32768, &len)) return E_INVALIDARG;
            std::u16string w = tt_acp_to_u16(std::string(pszIconPath, len));
            return owner->slw_.SetIconLocation((LPCWSTR)w.c_str(), iIcon);
        }
        HRESULT WINAPI SetRelativePath(LPCSTR, DWORD) override { return E_NOTIMPL; }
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
            size_t len = 0;
            if (!tt_safe_strnlen(pcszURL, 1, 32768, &len)) return E_INVALIDARG;
            std::u16string w = tt_acp_to_u16(std::string(pcszURL, len));
            return owner->SetURL((LPCWSTR)w.c_str(), dwInFlags);
        }
        HRESULT WINAPI GetURL(LPSTR *ppszURL) override
        {
            if (!ppszURL || !tt_mem_writable(ppszURL, sizeof(LPSTR))) return E_INVALIDARG;
            *ppszURL = nullptr;
            pthread_mutex_lock(&owner->lock_);
            std::u16string u = owner->data_.url;
            pthread_mutex_unlock(&owner->lock_);
            if (u.empty()) return S_FALSE;
            std::string s = tt_u16_to_acp(u);
            char *r = (char *)tt_CoTaskMemAlloc(s.size() + 1);
            if (!r) return E_OUTOFMEMORY;
            memcpy(r, s.c_str(), s.size() + 1);
            *ppszURL = r;
            return S_OK;
        }
        HRESULT WINAPI InvokeCommand(URLINVOKECOMMANDINFOA_ *purlici) override
        {
            if (!purlici || !tt_mem_readable(purlici, sizeof(URLINVOKECOMMANDINFOA_)) ||
                purlici->dwcbSize < sizeof(URLINVOKECOMMANDINFOA_))
                return E_INVALIDARG;
            std::u16string verb;
            if (!(purlici->dwFlags & IURL_INVOKECOMMAND_FL_USE_DEFAULT_VERB_) && purlici->pcszVerb) {
                size_t len = 0;
                if (!tt_safe_strnlen(purlici->pcszVerb, 1, 1024, &len)) return E_INVALIDARG;
                verb = tt_acp_to_u16(std::string(purlici->pcszVerb, len));
            }
            URLINVOKECOMMANDINFOW_ w {};
            w.dwcbSize = sizeof(w);
            w.dwFlags = purlici->dwFlags;
            w.hwndParent = purlici->hwndParent;
            w.pcszVerb = verb.empty() ? nullptr : (LPCWSTR)verb.c_str();
            return owner->InvokeCommand(&w);
        }
    } urla_;

    static HRESULT copy_w_out(LPWSTR dst, int cch, const std::u16string &src)
    {
        if (!dst || cch <= 0 || !tt_mem_writable(dst, (size_t)cch * sizeof(WCHAR))) return E_INVALIDARG;
        size_t n = src.size() < (size_t)(cch - 1) ? src.size() : (size_t)(cch - 1);
        if (n) memcpy(dst, src.data(), n * sizeof(WCHAR));
        dst[n] = 0;
        return S_OK;
    }

    static HRESULT copy_a_out(LPSTR dst, int cch, const std::u16string &src)
    {
        if (!dst || cch <= 0 || !tt_mem_writable(dst, (size_t)cch)) return E_INVALIDARG;
        std::string a = tt_u16_to_acp(src);
        size_t n = a.size() < (size_t)(cch - 1) ? a.size() : (size_t)(cch - 1);
        if (n) memcpy(dst, a.data(), n);
        dst[n] = 0;
        return S_OK;
    }

    std::u16string derive_shortcut_name()
    {
        pthread_mutex_lock(&lock_);
        std::u16string u = data_.url;
        pthread_mutex_unlock(&lock_);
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
            if (!pcszReferent) return E_INVALIDARG;
            size_t len = 0;
            if (!tt_safe_cwcsnlen(pcszReferent, 32768, &len) || len == 0) return E_INVALIDARG;
            std::u16string u((const char16_t *)pcszReferent, len);
            if (u.find(u"://") == std::u16string::npos && u.find(u"mailto:") != 0) return S_FALSE;
            return owner->SetURL(pcszReferent, 0);
        }
        HRESULT WINAPI GetReferent(LPWSTR pcszReferent, int cchReferent) override
        {
            pthread_mutex_lock(&owner->lock_);
            std::u16string u = owner->data_.url;
            pthread_mutex_unlock(&owner->lock_);
            if (u.empty()) return S_FALSE;
            return copy_w_out(pcszReferent, cchReferent, u);
        }
        HRESULT WINAPI SetFolder(LPCWSTR pcszFolder) override
        {
            if (!pcszFolder) return E_INVALIDARG;
            size_t len = 0;
            if (!tt_safe_cwcsnlen(pcszFolder, 32768, &len)) return E_INVALIDARG;
            pthread_mutex_lock(&owner->lock_);
            owner->hook_folder_.assign((const char16_t *)pcszFolder, len);
            pthread_mutex_unlock(&owner->lock_);
            return S_OK;
        }
        HRESULT WINAPI GetFolder(LPWSTR pcszFolder, int cchFolder) override
        {
            pthread_mutex_lock(&owner->lock_);
            std::u16string f = owner->hook_folder_;
            pthread_mutex_unlock(&owner->lock_);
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
            size_t len = 0;
            if (!tt_safe_strnlen(pcszReferent, 1, 32768, &len) || len == 0) return E_INVALIDARG;
            std::u16string w = tt_acp_to_u16(std::string(pcszReferent, len));
            return owner->nshw_.SetReferent((LPCWSTR)w.c_str(), hwnd);
        }
        HRESULT WINAPI GetReferent(LPSTR pcszReferent, int cchReferent) override
        {
            pthread_mutex_lock(&owner->lock_);
            std::u16string u = owner->data_.url;
            pthread_mutex_unlock(&owner->lock_);
            if (u.empty()) return S_FALSE;
            return copy_a_out(pcszReferent, cchReferent, u);
        }
        HRESULT WINAPI SetFolder(LPCSTR pcszFolder) override
        {
            if (!pcszFolder) return E_INVALIDARG;
            size_t len = 0;
            if (!tt_safe_strnlen(pcszFolder, 1, 32768, &len)) return E_INVALIDARG;
            std::u16string w = tt_acp_to_u16(std::string(pcszFolder, len));
            return owner->nshw_.SetFolder((LPCWSTR)w.c_str());
        }
        HRESULT WINAPI GetFolder(LPSTR pcszFolder, int cchFolder) override
        {
            pthread_mutex_lock(&owner->lock_);
            std::u16string f = owner->hook_folder_;
            pthread_mutex_unlock(&owner->lock_);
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

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IUniformResourceLocatorW_) {
            *out = static_cast<IUniformResourceLocatorW_shdoc *>(this);
        } else if (*piid == IID_IUniformResourceLocatorA_) {
            *out = static_cast<IUniformResourceLocatorA_shdoc *>(&urla_);
        } else if (*piid == IID_IPersist_ || *piid == IID_IPersistFile_) {
            *out = static_cast<IPersistFile_shdoc *>(&persist_);
        } else if (*piid == IID_IPropertySetStorage_sd_) {
            *out = static_cast<tt_shdocvw_com::IPropertySetStorage_sd *>(&propset_);
        } else if (*piid == IID_IShellLinkW_sd_) {
            *out = static_cast<tt_shdocvw_com::IShellLinkW_sd *>(&slw_);
        } else if (*piid == IID_IShellLinkA_sd_) {
            *out = static_cast<tt_shdocvw_com::IShellLinkA_sd *>(&sla_);
        } else if (*piid == IID_IQueryInfo_sd_) {
            *out = static_cast<tt_shdocvw_com::IQueryInfo_sd *>(&qinfo_);
        } else if (*piid == IID_INewShortcutHookW) {
            *out = static_cast<tt_shdocvw_com::INewShortcutHookW *>(&nshw_);
        } else if (*piid == IID_INewShortcutHookA) {
            *out = static_cast<tt_shdocvw_com::INewShortcutHookA *>(&nsha_);
        } else {
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }

    HRESULT WINAPI SetURL(LPCWSTR pcszURL, DWORD dwInFlags) override
    {
        std::u16string nu;
        if (pcszURL) {
            size_t len = 0;
            if (!tt_safe_wcsnlen(pcszURL, 32768, &len)) return E_INVALIDARG;
            if (len > 0) {
                nu.assign((const char16_t *)pcszURL, len);
                nu = canonicalize_shortcut_url(std::move(nu), dwInFlags);
            }
        }
        pthread_mutex_lock(&lock_);
        data_.url = std::move(nu);
        dirty_ = true;
        pthread_mutex_unlock(&lock_);
        return S_OK;
    }
    HRESULT WINAPI GetURL(LPWSTR *ppszURL) override
    {
        if (!ppszURL || !tt_mem_writable(ppszURL, sizeof(LPWSTR))) return E_INVALIDARG;
        *ppszURL = nullptr;
        pthread_mutex_lock(&lock_);
        std::u16string u = data_.url;
        pthread_mutex_unlock(&lock_);
        if (u.empty()) return S_FALSE;
        *ppszURL = tt_co_wcsdup_alloc((const WCHAR *)u.c_str());
        return *ppszURL ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI InvokeCommand(URLINVOKECOMMANDINFOW_ *purlici) override
    {
        if (!purlici || !tt_mem_readable(purlici, sizeof(URLINVOKECOMMANDINFOW_)) ||
            purlici->dwcbSize < sizeof(URLINVOKECOMMANDINFOW_))
            return E_INVALIDARG;
        if (!(purlici->dwFlags & IURL_INVOKECOMMAND_FL_USE_DEFAULT_VERB_) && purlici->pcszVerb) {
            size_t len = 0;
            if (!tt_safe_cwcsnlen(purlici->pcszVerb, 1024, &len)) return E_INVALIDARG;
        }
        pthread_mutex_lock(&lock_);
        std::u16string u = data_.url;
        int sc = data_.show_cmd;
        pthread_mutex_unlock(&lock_);
        return invoke_url_command(purlici->hwndParent, purlici->pcszVerb, u, purlici->dwFlags, sc ? sc : 1);
    }
};

HRESULT create_internet_shortcut(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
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
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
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
        size_t len = 0;
        if (!tt_safe_wcsnlen(lpwszSearchURL, cchBufferSize, &len) || len == 0) return S_FALSE;
        std::u16string cur((const char16_t *)lpwszSearchURL, len);
        if (cur.find(u"://") != std::u16string::npos) return S_OK;
        std::u16string full = u"http://" + cur;
        if (full.size() + 1 > cchBufferSize) return E_FAIL;
        memcpy(lpwszSearchURL, full.data(), (full.size() + 1) * sizeof(WCHAR));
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
            WCHAR *bstr = nullptr;
            HRESULT shr;
            { tt::AppCall app; shr = pSearchContext->GetSearchUrl(&bstr); }
            if (shr == S_OK && bstr) {
                size_t len = 0;
                HRESULT hr = E_FAIL;
                if (tt_safe_wcsnlen(bstr, cchBufferSize, &len) && len > 0 && len + 1 <= cchBufferSize) {
                    memcpy(lpwszSearchURL, bstr, (len + 1) * sizeof(WCHAR));
                    hr = S_OK;
                }
                tt_SysFreeString(bstr);
                if (hr == S_OK) return S_OK;
            }
        }
        return Translate(lpwszSearchURL, cchBufferSize);
    }
};

static HRESULT create_url_search_hook(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
    *out = nullptr;
    auto *obj = new (std::nothrow) UrlSearchHookImpl();
    if (!obj) return E_OUTOFMEMORY;
    HRESULT hr = obj->QueryInterface(iid, out);
    obj->Release();
    return hr;
}

class UrlSearchHookFactory final : public tt::Com<UrlSearchHookFactory, IClassFactory_shdoc> {
public:
    UrlSearchHookFactory() { __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    ~UrlSearchHookFactory() { __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        return create_url_search_hook(iid, out);
    }
    HRESULT WINAPI LockServer(BOOL lock) override { return shdocvw_lock_server(lock); }
};

} // namespace

namespace tt_shdocvw_hist {
TT_GUID(IID_IUrlHistoryStg_,  0x3c374a41, 0xbae4, 0x11cf, 0xbf, 0x7d, 0x00, 0xaa, 0x00, 0x69, 0x46, 0xee);
TT_GUID(IID_IUrlHistoryStg2_, 0xafa0dc11, 0xc313, 0x11d0, 0x83, 0x1a, 0x00, 0xc0, 0x4f, 0xd5, 0xae, 0x38);

struct IUrlHistoryStg2_shdoc : tt::IUnknown {
    virtual HRESULT WINAPI AddUrl(LPCWSTR pocsUrl, LPCWSTR pocsTitle, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI DeleteUrl(LPCWSTR pocsUrl, DWORD dwFlags) = 0;
    virtual HRESULT WINAPI QueryUrl(LPCWSTR pocsUrl, DWORD dwFlags, void *lpSTATURL) = 0;
    virtual HRESULT WINAPI BindToObject(LPCWSTR pocsUrl, const GUID &riid, void **ppvOut) = 0;
    virtual HRESULT WINAPI EnumUrls(void **ppEnum) = 0;
    virtual HRESULT WINAPI AddUrlAndNotify(LPCWSTR pocsUrl, LPCWSTR pocsTitle, DWORD dwFlags, BOOL fWriteHistory, void *poctNotify, tt::IUnknown *punkISFolder) = 0;
    virtual HRESULT WINAPI ClearHistory() = 0;
};

class UrlHistoryObj final : public tt::Com<UrlHistoryObj, IUrlHistoryStg2_shdoc> {
public:
    UrlHistoryObj() { __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    ~UrlHistoryObj() { __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) { *out = nullptr; return E_INVALIDARG; }
        return qi(*p, out, { &IID_IUrlHistoryStg_, &IID_IUrlHistoryStg2_ });
    }
    HRESULT WINAPI AddUrl(LPCWSTR pocsUrl, LPCWSTR, DWORD) override { return pocsUrl ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI DeleteUrl(LPCWSTR pocsUrl, DWORD) override { return pocsUrl ? (HRESULT)0x80070002 : E_INVALIDARG; }
    HRESULT WINAPI QueryUrl(LPCWSTR pocsUrl, DWORD, void *st) override { return (pocsUrl && st) ? (HRESULT)0x80070002 : E_INVALIDARG; }
    HRESULT WINAPI BindToObject(LPCWSTR, const GUID &, void **ppvOut) override { if (ppvOut && tt_mem_writable(ppvOut, sizeof(*ppvOut))) *ppvOut = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI EnumUrls(void **ppEnum) override { if (ppEnum && tt_mem_writable(ppEnum, sizeof(*ppEnum))) *ppEnum = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI AddUrlAndNotify(LPCWSTR pocsUrl, LPCWSTR, DWORD, BOOL, void *, tt::IUnknown *) override { return pocsUrl ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI ClearHistory() override { return S_OK; }
};

static HRESULT create_url_history(const GUID &iid, void **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    *out = nullptr;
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
static size_t pidl_byte_len(const void *pidl)
{
    if (!pidl) return 0;
    const BYTE *p = (const BYTE *)pidl;
    size_t off = 0;
    for (int guard = 0; guard < 256 && off + 2 <= 65536; guard++) {
        if (!tt_mem_readable(p + off, 2)) return 0;
        WORD cb = 0;
        memcpy(&cb, p + off, 2);
        off += 2;
        if (cb == 0) return off;
        if (cb < 2 || off + (size_t)(cb - 2) > 65536 || !tt_mem_readable(p + off, cb - 2)) return 0;
        off += (size_t)(cb - 2);
    }
    return 0;
}

class FolderShortcutObj final : public tt::Com<FolderShortcutObj, tt_shdocvw_com::IShellFolder_sd> {
    struct PersistFolderTearOff final : tt_shdocvw_com::IPersistFolder3_sd {
        FolderShortcutObj *o_;
        explicit PersistFolderTearOff(FolderShortcutObj *o) : o_(o) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return o_->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o_->AddRef(); }
        ULONG WINAPI Release() override { return o_->Release(); }
        HRESULT WINAPI GetClassID(GUID *c) override
        {
            if (!c || !tt_mem_writable(c, sizeof(GUID))) return E_POINTER;
            *c = CLSID_FolderShortcut_;
            return S_OK;
        }
        HRESULT WINAPI Initialize(const void *pidl) override
        {
            std::vector<BYTE> copy;
            if (pidl) {
                size_t len = pidl_byte_len(pidl);
                if (!len) return E_INVALIDARG;
                copy.assign((const BYTE *)pidl, (const BYTE *)pidl + len);
            }
            tt::ScopedLock lk(o_->mu_);
            o_->pidl_ = std::move(copy);
            return S_OK;
        }
        HRESULT WINAPI GetCurFolder(void **ppidl) override
        {
            if (!ppidl || !tt_mem_writable(ppidl, sizeof(void *))) return E_POINTER;
            *ppidl = nullptr;
            std::vector<BYTE> copy;
            {
                tt::ScopedLock lk(o_->mu_);
                copy = o_->pidl_;
            }
            if (copy.empty()) return S_FALSE;
            void *buf = tt_CoTaskMemAlloc(copy.size());
            if (!buf) return E_OUTOFMEMORY;
            memcpy(buf, copy.data(), copy.size());
            *ppidl = buf;
            return S_OK;
        }
        HRESULT WINAPI InitializeEx(void *, const void *pidlRoot, const void *) override { return Initialize(pidlRoot); }
        HRESULT WINAPI GetFolderTargetInfo(void *ppfti) override
        {
            if (!ppfti || !tt_mem_writable(ppfti, sizeof(void *))) return E_POINTER;
            return E_NOTIMPL;
        }
    };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    std::vector<BYTE> pidl_;
    PersistFolderTearOff pf_{ this };
public:
    FolderShortcutObj() { __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    ~FolderShortcutObj()
    {
        pthread_mutex_destroy(&mu_);
        __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL);
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *riid = tt_refiid_ptr(iid);
        if (!riid || !tt_mem_readable(riid, sizeof(GUID))) return E_INVALIDARG;
        GUID g{};
        memcpy(&g, riid, sizeof(GUID));
        if (g == IID_IUnknown || g == IID_IShellFolder_sd_) {
            AddRef();
            *out = static_cast<tt_shdocvw_com::IShellFolder_sd *>(this);
            return S_OK;
        }
        if (g == IID_IPersist_ || g == IID_IPersistFolder_sd_ ||
            g == IID_IPersistFolder2_sd_ || g == IID_IPersistFolder3_sd_) {
            AddRef();
            *out = static_cast<tt_shdocvw_com::IPersistFolder3_sd *>(&pf_);
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    HRESULT WINAPI ParseDisplayName(HWND, void *, LPWSTR, ULONG *, void **pp, ULONG *) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI EnumObjects(HWND, DWORD, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI BindToObject(const void *, void *, const GUID &, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI BindToStorage(const void *, void *, const GUID &, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI CompareIDs(LPARAM, const void *, const void *) override { return E_NOTIMPL; }
    HRESULT WINAPI CreateViewObject(HWND, const GUID &, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetAttributesOf(UINT, const void *const *, ULONG *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetUIObjectOf(HWND, UINT, const void *const *, const GUID &, UINT *, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetDisplayNameOf(const void *, DWORD, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetNameOf(HWND, const void *, LPCWSTR, DWORD, void **pp) override { if (pp && tt_mem_writable(pp, sizeof(void *))) *pp = nullptr; return E_NOTIMPL; }
};

class FolderShortcutFactory final : public tt::Com<FolderShortcutFactory, IClassFactory_shdoc> {
public:
    FolderShortcutFactory() { __atomic_add_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    ~FolderShortcutFactory() { __atomic_sub_fetch(&g_shdocvw_objs, 1, __ATOMIC_ACQ_REL); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IClassFactory }); }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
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
    char kbuf[96];
    snprintf(kbuf, sizeof(kbuf), "CLSID\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}\\Instance",
             (unsigned)g.d1, (unsigned)g.d2, (unsigned)g.d3,
             g.d4[0], g.d4[1], g.d4[2], g.d4[3], g.d4[4], g.d4[5], g.d4[6], g.d4[7]);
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
    if (!rclsid || !riid || !ppv ||
        !tt_mem_readable(rclsid, sizeof(GUID)) ||
        !tt_mem_readable(riid, sizeof(GUID)) ||
        !tt_mem_writable(ppv, sizeof(void *)))
        return E_INVALIDARG;
    *ppv = nullptr;

    /* On Win11 26100, CLSID_InternetShortcut is hosted in ieframe.dll and shdocvw!DllGetClassObject
     * returns HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) (0x80070002). CoCreateInstance still succeeds
     * via TT_COM_CLASS(shdocvw_internet_shortcut). */
    if (*rclsid == CLSID_InternetShortcut_) return (HRESULT)0x80070002;

    if (*rclsid == CLSID_URLSearchHook_) {
        UrlSearchHookFactory *cf = new (std::nothrow) UrlSearchHookFactory();
        if (!cf) return E_OUTOFMEMORY;
        HRESULT hr = cf->QueryInterface(*riid, ppv);
        cf->Release();
        return hr;
    }

    if (is_folder_shortcut_clsid(*rclsid)) {
        FolderShortcutFactory *cf = new (std::nothrow) FolderShortcutFactory();
        if (!cf) return E_OUTOFMEMORY;
        HRESULT hr = cf->QueryInterface(*riid, ppv);
        cf->Release();
        return hr;
    }

    if (*rclsid == CLSID_WebBrowser_ || *rclsid == CLSID_WebBrowser_V1_ ||
        *rclsid == CLSID_InternetExplorer_ || *rclsid == CLSID_CUrlHistory_ ||
        *rclsid == CLSID_TaskbarList_) {
        static void *gm_s, *gp_s;
        auto gm = shdoc_fn<getmodw_fn>(&gm_s, "kernel32", "GetModuleHandleW");
        auto gp = shdoc_fn<getproc_fn>(&gp_s, "kernel32", "GetProcAddress");
        static const WCHAR ieframe_w[] = { 'i','e','f','r','a','m','e','.','d','l','l', 0 };
        HMODULE h = gm ? gm(ieframe_w) : nullptr;
        if (h && gp) {
            auto fn = (dllgco_fn)gp(h, "DllGetClassObject");
            if (fn) {
                HRESULT hr = fn(rclsid, riid, ppv);
                if (SUCCEEDED(hr)) return hr;
            }
        }
        if (*rclsid == CLSID_WebBrowser_ || *rclsid == CLSID_WebBrowser_V1_) {
            HRESULT tt_com_builtin_class_object(const GUID &clsid, const GUID &iid, void **out);
            return tt_com_builtin_class_object(*rclsid, *riid, ppv);
        }
    }

    return CLASS_E_CLASSNOTAVAILABLE;
}

static WINAPI HRESULT tt_shdocvw_DllGetVersion(DLLVERSIONINFO_ *dvi)
{
    if (!dvi || !tt_mem_writable(dvi, sizeof(DLLVERSIONINFO_))) return E_INVALIDARG;
    if (dvi->cbSize < sizeof(DLLVERSIONINFO_)) return E_INVALIDARG;
    dvi->dwMajorVersion = 6;
    dvi->dwMinorVersion = 0;
    dvi->dwBuildNumber = 2900;
    dvi->dwPlatformID = 2; /* DLLVER_PLATFORM_NT */
    return S_OK;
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
        if (!tt_safe_wcsnlen(cmdline, 4096, &len)) return E_INVALIDARG;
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

static WINAPI BOOL tt_ImportPrivacySettings(LPCWSTR filename, BOOL *pGlobalPrefs, BOOL *pPerSitePrefs)
{
    if (pGlobalPrefs && !tt_mem_writable(pGlobalPrefs, sizeof(BOOL))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pPerSitePrefs && !tt_mem_writable(pPerSitePrefs, sizeof(BOOL))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    size_t len = 0;
    if (!filename || !tt_safe_cwcsnlen(filename, 32768, &len) || len == 0) {
        if (pGlobalPrefs) *pGlobalPrefs = FALSE;
        if (pPerSitePrefs) *pPerSitePrefs = FALSE;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::string raw;
    if (!read_win_file(filename, raw, 1024 * 1024)) {
        if (pGlobalPrefs) *pGlobalPrefs = FALSE;
        if (pPerSitePrefs) *pPerSitePrefs = FALSE;
        tt_set_last_error(ERROR_FILE_NOT_FOUND);
        return FALSE;
    }

    std::string text = decode_text_file(raw);
    std::string lo = to_lower_ascii(text);
    /* Must look like an XML document */
    if (lo.find('<') == std::string::npos || lo.find('>') == std::string::npos) {
        if (pGlobalPrefs) *pGlobalPrefs = FALSE;
        if (pPerSitePrefs) *pPerSitePrefs = FALSE;
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    bool want_global = pGlobalPrefs && *pGlobalPrefs;
    bool want_site = pPerSitePrefs && *pPerSitePrefs;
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
            pthread_mutex_lock(&g_privacy_lock);
            g_privacy.has_global = true;
            g_privacy.allow_session_cookies = allow_sess;
            g_privacy.global_xml = text;
            pthread_mutex_unlock(&g_privacy_lock);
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
            pthread_mutex_lock(&g_privacy_lock);
            for (auto &kv : parsed_sites) g_privacy.site_rules[kv.first] = kv.second;
            pthread_mutex_unlock(&g_privacy_lock);
            imported_site = true;
        }
    }

    if (pGlobalPrefs) *pGlobalPrefs = imported_global ? TRUE : FALSE;
    if (pPerSitePrefs) *pPerSitePrefs = imported_site ? TRUE : FALSE;
    return TRUE;
}

static WINAPI void tt_OpenURL(HWND hWnd, HINSTANCE hInst, LPCSTR lpcstrUrl, int nShowCmd)
{
    (void)hInst;
    size_t len = 0;
    if (!lpcstrUrl || !tt_safe_strnlen(lpcstrUrl, 1, 32768, &len) || len == 0) return;

    std::string raw(lpcstrUrl, len);
    std::u16string target_w = tt_acp_to_u16(raw);
    if (target_w.empty()) return;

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
    size_t len = 0;
    if (!filename || !tt_safe_cwcsnlen(filename, 32768, &len) || len == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::u16string w((const char16_t *)filename, len);
    std::string u8 = tt_u16_to_utf8(w);
    if (!looks_like_url(u8)) {
        static void *vu_s;
        auto vu = shdoc_fn<isvalidurl_fn>(&vu_s, "urlmon", "IsValidURL");
        if (!vu || vu(nullptr, filename, 0) != S_OK) {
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
        size_t len = 0;
        if (!tt_safe_wcsnlen(initDir, 32768, &len)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        dir.assign((const char16_t *)initDir, len);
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
    size_t len = 0;
    if (!tt_safe_strnlen(initDir, 1, 32768, &len)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string w = tt_acp_to_u16(std::string(initDir, len));
    return tt_DoOrganizeFavDlgW(hwnd, (LPCWSTR)w.c_str());
}

static WINAPI void tt_InstallReg_RunDLL(HWND hwnd, HINSTANCE handle, LPCSTR cmdline, INT show)
{
    (void)hwnd;
    (void)handle;
    (void)show;
    bool unregister = false;
    if (cmdline) {
        size_t len = 0;
        if (!tt_safe_strnlen(cmdline, 1, 4096, &len)) return;
        std::string lo = to_lower_ascii(std::string(cmdline, len));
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
