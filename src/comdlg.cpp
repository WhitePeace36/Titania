/*
 * File dialogs on the desktop portal (src/portal.cpp): comdlg32 GetOpenFileName/GetSaveFileName,
 * CommDlgExtendedError and GetFileTitle; shell32 SHBrowseForFolder; the COM dialogs
 * (CLSID_FileOpenDialog / CLSID_FileSaveDialog: IFileOpenDialog, IFileSaveDialog) with the shell items
 * they hand out (IShellItem, IShellItemArray, SHCreateItemFromParsingName/IDList); and item ID lists
 * for file system paths (ILCreateFromPath, SHGetPathFromIDList, SHParseDisplayName, ...).
 *
 * Item ID lists hold one item with the absolute Windows path (the shell namespace beyond the file
 * system is not modelled); the empty list is the desktop. Hooks and dialog templates of
 * OPENFILENAME cannot apply to the portal's dialog and are ignored.
 */
#include "portal.h"
#include "com.h"
#include <string>
#include <vector>
#include <wctype.h>

typedef std::basic_string<WCHAR> wstr;

static wstr to_w(const std::string &s) { WCHAR *w = tt_u2w(s.c_str(), -1); wstr r = w ? w : (const WCHAR *)u""; free(w); return r; }
static std::string to_u(const WCHAR *w) { if (!w) return ""; char *s = tt_w2u(w, -1); std::string r = s ? s : ""; free(s); return r; }
/* the A functions' strings: the ANSI code page */
static wstr to_wa(const std::string &s) { WCHAR *w = tt_acp2w(s.c_str(), -1); wstr r = w ? w : (const WCHAR *)u""; free(w); return r; }
static std::string to_a(const WCHAR *w) { if (!w) return ""; char *s = tt_w2acp(w, -1); std::string r = s ? s : ""; free(s); return r; }
static std::string unix_of(const wstr &win) { std::string u = to_u(win.c_str()); char *p = tt_win_to_unix(u.c_str()); std::string r = p ? p : ""; free(p); return r; }
static wstr win_of(const std::string &unix_path) { char *p = tt_unix_to_win(unix_path.c_str()); wstr r = to_w(p ? p : ""); free(p); return r; }
static size_t last_sep(const wstr &p) { size_t i = p.find_last_of((const WCHAR *)u"\\/"); return i; }
static wstr dir_part(const wstr &p) { size_t i = last_sep(p); return i == wstr::npos ? wstr() : p.substr(0, i == 2 && p[1] == ':' ? 3 : i); }
static wstr name_part(const wstr &p) { size_t i = last_sep(p); return i == wstr::npos ? p : p.substr(i + 1); }
static bool exists(const wstr &p)
{
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    return ((gfa_t)tt_builtin_lookup("kernel32", "GetFileAttributesW"))(p.c_str()) != 0xFFFFFFFF;
}
static bool is_dir(const wstr &p)
{
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    DWORD a = ((gfa_t)tt_builtin_lookup("kernel32", "GetFileAttributesW"))(p.c_str());
    return a != 0xFFFFFFFF && (a & 0x10);
}
static wstr full_path(const WCHAR *p)
{
    typedef DWORD (WINAPI *gfpn_t)(const WCHAR *, DWORD, WCHAR *, WCHAR **);
    WCHAR buf[1024];
    DWORD n = ((gfpn_t)tt_builtin_lookup("kernel32", "GetFullPathNameW"))(p, 1024, buf, nullptr);
    return n && n < 1024 ? wstr(buf) : wstr(p);
}
static void *co_alloc(size_t n) { return ((void *(WINAPI *)(SIZE_T))tt_builtin_lookup("ole32", "CoTaskMemAlloc"))(n); }
static WCHAR *co_str(const wstr &s) { WCHAR *r = (WCHAR *)co_alloc((s.size() + 1) * 2); memcpy(r, s.c_str(), (s.size() + 1) * 2); return r; }

/* ================================================================== item ID lists */

static const BYTE PIDL_MAGIC[4] = { 'T', 'T', 'P', '1' };
/* one item with the path, then the terminator */
static void *pidl_for(const wstr &path)
{
    if (path.size() > 32760) return nullptr;
    size_t cb = 2 + 4 + (path.size() + 1) * 2;
    BYTE *p = (BYTE *)co_alloc(cb + 2);
    if (!p) return nullptr;
    *(USHORT *)p = (USHORT)cb;
    memcpy(p + 2, PIDL_MAGIC, 4);
    memcpy(p + 6, path.c_str(), (path.size() + 1) * 2);
    *(USHORT *)(p + cb) = 0;
    return p;
}
/* shelllink.cpp / shell_ext.cpp: the list of a path that need not exist */
void *tt_pidl_from_path(const WCHAR *path) { return path && *path ? pidl_for(wstr(path)) : nullptr; }
static void *pidl_desktop() { BYTE *p = (BYTE *)co_alloc(2); *(USHORT *)p = 0; return p; }
static bool pidl_is_desktop(const void *pidl)
{
    if (!pidl || !tt_mem_readable(pidl, 2)) return false;
    USHORT cb = 0;
    memcpy(&cb, pidl, 2);
    return cb == 0;
}
/* the path of a list built here (single or multi-segment TTP1); "" otherwise */
static wstr pidl_path(const void *pidl)
{
    if (!pidl) return wstr();
    const BYTE *p = (const BYTE *)pidl;
    size_t off = 0;
    wstr acc;
    while (off + 2 <= 65536) {
        if (!tt_mem_readable(p + off, 2)) return wstr();
        USHORT cb = 0;
        memcpy(&cb, p + off, 2);
        if (!cb) break;
        if (cb < 8 || off + cb > 65536 - 2 || !tt_mem_readable(p + off, cb) || memcmp(p + off + 2, PIDL_MAGIC, 4))
            return wstr();
        size_t max_chars = (cb - 6) / sizeof(WCHAR);
        if (!max_chars) return wstr();
        std::vector<WCHAR> tmp(max_chars + 1, 0);
        memcpy(tmp.data(), p + off + 6, max_chars * sizeof(WCHAR));
        wstr seg(tmp.data());
        if (seg.empty()) return wstr();
        if (acc.empty() || (seg.size() >= 2 && seg[1] == u':') || (seg.size() >= 2 && seg[0] == u'\\' && seg[1] == u'\\'))
            acc = seg;
        else {
            if (acc.back() != u'\\' && acc.back() != u'/') acc.push_back(u'\\');
            size_t st = 0;
            while (st < seg.size() && (seg[st] == u'\\' || seg[st] == u'/')) st++;
            acc.append(seg.c_str() + st);
        }
        off += cb;
    }
    return acc;
}
static UINT pidl_size(const void *pidl)
{
    if (!pidl) return 0;
    const BYTE *p = (const BYTE *)pidl;
    size_t n = 0;
    while (n + 2 <= 65536) {
        if (!tt_mem_readable(p + n, 2)) return 0;
        USHORT cb = 0;
        memcpy(&cb, p + n, 2);
        if (!cb) return (UINT)(n + 2);
        if (cb < 2 || n + cb > 65536 - 2 || !tt_mem_readable(p + n, cb)) return 0;
        n += cb;
    }
    return 0;
}
static wstr desktop_path()
{
    typedef HRESULT (WINAPI *sgfp_t)(HWND, int, HANDLE, DWORD, WCHAR *);
    WCHAR b[1024] = { 0 };
    ((sgfp_t)tt_builtin_lookup("shell32", "SHGetFolderPathW"))(nullptr, 0x10 /* CSIDL_DESKTOPDIRECTORY */, nullptr, 0, b);
    return b;
}

static WINAPI void *tt_ILCreateFromPathW(const WCHAR *path)
{
    if (!path || !*path) return nullptr;
    wstr f = full_path(path);
    if (!exists(f)) return nullptr;
    return pidl_for(f);
}
static WINAPI void *tt_ILCreateFromPathA(const char *path) { if (!path) return nullptr; wstr w = to_wa(path); return tt_ILCreateFromPathW(w.c_str()); }
static WINAPI BOOL tt_SHGetPathFromIDListEx(const void *pidl, WCHAR *out, DWORD n, int flags)
{
    (void)flags;
    if (!out || !n) return FALSE;
    out[0] = 0;
    wstr p = pidl_is_desktop(pidl) ? desktop_path() : pidl_path(pidl);
    if (p.empty() || p.size() >= n) return FALSE;
    memcpy(out, p.c_str(), (p.size() + 1) * 2);
    return TRUE;
}
static WINAPI BOOL tt_SHGetPathFromIDListW(const void *pidl, WCHAR *out) { return tt_SHGetPathFromIDListEx(pidl, out, 260, 0); }
static WINAPI BOOL tt_SHGetPathFromIDListA(const void *pidl, char *out)
{
    WCHAR w[260];
    if (!out) return FALSE;
    out[0] = 0;
    if (!tt_SHGetPathFromIDListEx(pidl, w, 260, 0)) return FALSE;
    std::string s = to_u(w);
    if (s.size() >= 260) return FALSE;
    memcpy(out, s.c_str(), s.size() + 1);
    return TRUE;
}
static WINAPI UINT tt_ILGetSize(const void *pidl) { return pidl_size(pidl); }
static WINAPI void *tt_ILClone(const void *pidl)
{
    if (!pidl) return nullptr;
    UINT n = pidl_size(pidl);
    if (!n) return nullptr;
    void *p = co_alloc(n);
    if (p) memcpy(p, pidl, n);
    return p;
}
static WINAPI void *tt_ILFindLastID(const void *pidl)
{
    if (!pidl) return nullptr;
    UINT total = pidl_size(pidl);
    if (!total) return nullptr;
    const BYTE *p = (const BYTE *)pidl, *last = p;
    size_t off = 0;
    while (off + 2 < total) {
        USHORT cb = 0;
        memcpy(&cb, p + off, 2);
        if (!cb) break;
        last = p + off;
        off += cb;
    }
    return (void *)last;
}
static WINAPI BOOL tt_ILIsEqual(const void *a, const void *b)
{
    if (!a || !b) return FALSE;
    if (pidl_is_desktop(a) || pidl_is_desktop(b)) return pidl_is_desktop(a) && pidl_is_desktop(b);
    wstr x = pidl_path(a), y = pidl_path(b);
    if (x.size() != y.size()) return FALSE;
    for (size_t i = 0; i < x.size(); i++) if (towupper(x[i]) != towupper(y[i])) return FALSE;
    return !x.empty();
}
static WINAPI HRESULT tt_SHParseDisplayName(const WCHAR *name, void *bc, void **pidl, ULONG in, ULONG *out)
{
    (void)bc;
    if (out) *out = 0;
    if (!pidl) return E_INVALIDARG;
    *pidl = nullptr;
    if (!name) return E_INVALIDARG;
    *pidl = tt_ILCreateFromPathW(name);
    if (!*pidl) return (HRESULT)0x80070002;   /* HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND) */
    if (out) *out = in & (0x40000000 /* SFGAO_FILESYSTEM */ | (is_dir(pidl_path(*pidl)) ? 0x20000000 /* SFGAO_FOLDER */ : 0));
    return S_OK;
}
static WINAPI HRESULT tt_SHGetSpecialFolderLocation(HWND h, int csidl, void **pidl)
{
    (void)h;
    if (!pidl) return E_INVALIDARG;
    *pidl = nullptr;
    if (csidl == 0 /* CSIDL_DESKTOP */) { *pidl = pidl_desktop(); return S_OK; }
    typedef HRESULT (WINAPI *sgfp_t)(HWND, int, HANDLE, DWORD, WCHAR *);
    WCHAR b[1024] = { 0 };
    HRESULT hr = ((sgfp_t)tt_builtin_lookup("shell32", "SHGetFolderPathW"))(nullptr, csidl | 0x8000 /* CSIDL_FLAG_CREATE */, nullptr, 0, b);
    if (hr < 0 || !b[0]) return E_INVALIDARG;
    *pidl = pidl_for(b);
    return S_OK;
}

/* ================================================================== shell items */

TT_GUID(IID_IShellItem, 0x43826d1e, 0xe718, 0x42ee, 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe);
TT_GUID(IID_IShellItemArray, 0xb63ea76d, 0x1f85, 0x456f, 0xa1, 0x9c, 0x48, 0x15, 0x9e, 0xfa, 0x85, 0x8b);
TT_GUID(IID_IModalWindow, 0xb4db1657, 0x70d7, 0x485e, 0x8e, 0x3e, 0x6f, 0xcb, 0x5a, 0x5c, 0x18, 0x02);
TT_GUID(IID_IFileDialog, 0x42f85136, 0xdb7e, 0x439c, 0x85, 0xf1, 0xe4, 0x07, 0x5d, 0x13, 0x5f, 0xc8);
TT_GUID(IID_IFileOpenDialog, 0xd57c7288, 0xd4ad, 0x4768, 0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60);
TT_GUID(IID_IFileSaveDialog, 0x84bccd23, 0x5fde, 0x4cdb, 0xae, 0xa4, 0xaf, 0x64, 0xb8, 0x3d, 0x78, 0xab);
TT_GUID(CLSID_FileOpenDialog, 0xdc1c5a9c, 0xe88a, 0x4dde, 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7);
TT_GUID(CLSID_FileSaveDialog, 0xc0b4e2f3, 0xba21, 0x4773, 0x8d, 0xba, 0x33, 0x5e, 0xc9, 0x46, 0xeb, 0x8b);

constexpr HRESULT MK_E_NOOBJECT = (HRESULT)0x800401E5, E_UNEXPECTED = (HRESULT)0x8000FFFF,
                  HR_CANCELLED = (HRESULT)0x800704C7 /* HRESULT_FROM_WIN32(ERROR_CANCELLED) */, HR_NOT_FOUND = (HRESULT)0x80070002;

/* interfaces Titania calls on application objects: not in an anonymous namespace (see CLAUDE.md) */
struct IShellItem_ : tt::IUnknown {
    virtual HRESULT WINAPI BindToHandler(void *bc, const GUID &bhid, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetParent(IShellItem_ **out) = 0;
    virtual HRESULT WINAPI GetDisplayName(DWORD sigdn, WCHAR **out) = 0;
    virtual HRESULT WINAPI GetAttributes(DWORD mask, DWORD *out) = 0;
    virtual HRESULT WINAPI Compare(IShellItem_ *other, DWORD hint, int *order) = 0;
};
struct IShellItemArray_ : tt::IUnknown {
    virtual HRESULT WINAPI BindToHandler(void *bc, const GUID &bhid, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetPropertyStore(int flags, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetPropertyDescriptionList(const void *key, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI GetAttributes(int flags, DWORD mask, DWORD *out) = 0;
    virtual HRESULT WINAPI GetCount(DWORD *n) = 0;
    virtual HRESULT WINAPI GetItemAt(DWORD i, IShellItem_ **out) = 0;
    virtual HRESULT WINAPI EnumItems(void **out) = 0;
};
struct IFileDialog_;
struct IFileDialogEvents_ : tt::IUnknown {
    virtual HRESULT WINAPI OnFileOk(IFileDialog_ *fd) = 0;
    virtual HRESULT WINAPI OnFolderChanging(IFileDialog_ *fd, IShellItem_ *folder) = 0;
    virtual HRESULT WINAPI OnFolderChange(IFileDialog_ *fd) = 0;
    virtual HRESULT WINAPI OnSelectionChange(IFileDialog_ *fd) = 0;
    virtual HRESULT WINAPI OnShareViolation(IFileDialog_ *fd, IShellItem_ *item, int *resp) = 0;
    virtual HRESULT WINAPI OnTypeChange(IFileDialog_ *fd) = 0;
    virtual HRESULT WINAPI OnOverwrite(IFileDialog_ *fd, IShellItem_ *item, int *resp) = 0;
};
struct COMDLG_FILTERSPEC_ { const WCHAR *pszName, *pszSpec; };
struct IModalWindow_ : tt::IUnknown { virtual HRESULT WINAPI Show(HWND owner) = 0; };
struct IFileDialog_ : IModalWindow_ {
    virtual HRESULT WINAPI SetFileTypes(UINT n, const COMDLG_FILTERSPEC_ *specs) = 0;
    virtual HRESULT WINAPI SetFileTypeIndex(UINT i) = 0;
    virtual HRESULT WINAPI GetFileTypeIndex(UINT *i) = 0;
    virtual HRESULT WINAPI Advise(IFileDialogEvents_ *ev, DWORD *cookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD cookie) = 0;
    virtual HRESULT WINAPI SetOptions(DWORD fos) = 0;
    virtual HRESULT WINAPI GetOptions(DWORD *fos) = 0;
    virtual HRESULT WINAPI SetDefaultFolder(IShellItem_ *si) = 0;
    virtual HRESULT WINAPI SetFolder(IShellItem_ *si) = 0;
    virtual HRESULT WINAPI GetFolder(IShellItem_ **si) = 0;
    virtual HRESULT WINAPI GetCurrentSelection(IShellItem_ **si) = 0;
    virtual HRESULT WINAPI SetFileName(const WCHAR *name) = 0;
    virtual HRESULT WINAPI GetFileName(WCHAR **name) = 0;
    virtual HRESULT WINAPI SetTitle(const WCHAR *title) = 0;
    virtual HRESULT WINAPI SetOkButtonLabel(const WCHAR *text) = 0;
    virtual HRESULT WINAPI SetFileNameLabel(const WCHAR *label) = 0;
    virtual HRESULT WINAPI GetResult(IShellItem_ **si) = 0;
    virtual HRESULT WINAPI AddPlace(IShellItem_ *si, int fdap) = 0;
    virtual HRESULT WINAPI SetDefaultExtension(const WCHAR *ext) = 0;
    virtual HRESULT WINAPI Close(HRESULT hr) = 0;
    virtual HRESULT WINAPI SetClientGuid(const GUID &guid) = 0;
    virtual HRESULT WINAPI ClearClientData() = 0;
    virtual HRESULT WINAPI SetFilter(void *filter) = 0;
};
struct IFileOpenDialog_ : IFileDialog_ {
    virtual HRESULT WINAPI GetResults(IShellItemArray_ **out) = 0;
    virtual HRESULT WINAPI GetSelectedItems(IShellItemArray_ **out) = 0;
};
struct IFileSaveDialog_ : IFileDialog_ {
    virtual HRESULT WINAPI SetSaveAsItem(IShellItem_ *si) = 0;
    virtual HRESULT WINAPI SetProperties(void *store) = 0;
    virtual HRESULT WINAPI SetCollectedProperties(void *list, BOOL append_default) = 0;
    virtual HRESULT WINAPI GetProperties(void **store) = 0;
    virtual HRESULT WINAPI ApplyProperties(IShellItem_ *si, void *store, HWND h, void *sink) = 0;
};

extern HRESULT tt_shell32_create_item_for_path(const WCHAR *path, const GUID &iid, void **out);   /* shell32_pidl.cpp */

namespace {

/* the path of a shell item, ours or anyone's (through its file system path) */
wstr item_path(IShellItem_ *si)
{
    if (!si) return wstr();
    WCHAR *p = nullptr;
    if (si->GetDisplayName(0x80058000 /* SIGDN_FILESYSPATH */, &p) < 0 || !p) return wstr();
    wstr r = p;
    ((void (WINAPI *)(void *))tt_builtin_lookup("ole32", "CoTaskMemFree"))(p);
    return r;
}

class ShellItem final : public tt::Com<ShellItem, IShellItem_> {
public:
    wstr path;   /* "" = the desktop */
    explicit ShellItem(const wstr &p) : path(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IShellItem }); }
    HRESULT WINAPI BindToHandler(void *, const GUID &, const GUID &, void **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetParent(IShellItem_ **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (path.empty()) return MK_E_NOOBJECT;
        wstr d = dir_part(path);
        *out = new ShellItem(d == path ? wstr() : d);
        return S_OK;
    }
    HRESULT WINAPI GetDisplayName(DWORD sigdn, WCHAR **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        wstr p = path.empty() ? desktop_path() : path;
        switch (sigdn) {
        case 0x80058000: case 0x80028000: case 0x8004c000: *out = co_str(p); return S_OK;   /* FILESYSPATH, DESKTOPABSOLUTEPARSING/EDITING */
        case 0x80068000: {   /* SIGDN_URL */
            std::string u = "file:///" + to_u(p.c_str());
            for (char &c : u) if (c == '\\') c = '/';
            *out = co_str(to_w(u));
            return S_OK;
        }
        case 0: case 0x80018001: case 0x80031001: case 0x8007c001: case 0x80080001: case 0x80094001:   /* names */
            *out = co_str(path.empty() ? wstr((const WCHAR *)u"Desktop") : name_part(path).empty() ? path : name_part(path));
            return S_OK;
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI GetAttributes(DWORD mask, DWORD *out) override
    {
        if (!out) return E_POINTER;
        wstr p = path.empty() ? desktop_path() : path;
        DWORD a = 0x40000000 /* SFGAO_FILESYSTEM */ | 0x10000000 /* SFGAO_FILESYSANCESTOR */;
        if (is_dir(p)) a |= 0x20000000 /* SFGAO_FOLDER */; else a |= 0x00400000 /* SFGAO_STREAM */;
        *out = a & mask;
        return (a & mask) == mask ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Compare(IShellItem_ *other, DWORD hint, int *order) override
    {
        (void)hint;
        if (!other || !order) return E_INVALIDARG;
        wstr a = path.empty() ? desktop_path() : path, b = item_path(other);
        int r = 0;
        for (size_t i = 0; !r && (i < a.size() || i < b.size()); i++) {
            WCHAR x = i < a.size() ? (WCHAR)towupper(a[i]) : 0, y = i < b.size() ? (WCHAR)towupper(b[i]) : 0;
            r = x < y ? -1 : x > y ? 1 : 0;
        }
        *order = r;
        return r ? S_FALSE : S_OK;
    }
};

class ShellItemArray final : public tt::Com<ShellItemArray, IShellItemArray_> {
public:
    std::vector<wstr> paths;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IShellItemArray }); }
    HRESULT WINAPI BindToHandler(void *, const GUID &, const GUID &, void **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetPropertyStore(int, const GUID &, void **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetPropertyDescriptionList(const void *, const GUID &, void **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetAttributes(int flags, DWORD mask, DWORD *out) override
    {
        if (!out) return E_POINTER;
        DWORD all = 0xFFFFFFFF, any = 0;
        for (auto &p : paths) { DWORD a; ShellItem it(p); it.GetAttributes(mask, &a); all &= a; any |= a; }
        *out = (flags & 2 /* SIATTRIBFLAGS_OR */) ? any : (paths.empty() ? 0 : all);
        return *out == mask ? S_OK : S_FALSE;
    }
    HRESULT WINAPI GetCount(DWORD *n) override { if (!n) return E_POINTER; *n = (DWORD)paths.size(); return S_OK; }
    HRESULT WINAPI GetItemAt(DWORD i, IShellItem_ **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (i >= paths.size()) return E_INVALIDARG;
        *out = new ShellItem(paths[i]);
        return S_OK;
    }
    HRESULT WINAPI EnumItems(void **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
};

HRESULT item_out(const wstr &path, const GUID &iid, void **out)
{
    return ::tt_shell32_create_item_for_path(path.c_str(), iid, out);
}

}   /* namespace */

static WINAPI HRESULT tt_SHCreateItemFromParsingName(const WCHAR *path, void *bc, const GUID *iid, void **out)
{
    (void)bc;
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!path || !iid) return E_INVALIDARG;
    wstr f = full_path(path);
    if (!exists(f)) return HR_NOT_FOUND;
    return item_out(f, *iid, out);
}
static WINAPI HRESULT tt_SHCreateItemFromIDList(const void *pidl, const GUID *iid, void **out)
{
    if (!out) return E_INVALIDARG;
    *out = nullptr;
    if (!pidl || !iid) return E_INVALIDARG;
    if (pidl_is_desktop(pidl)) return item_out(wstr(), *iid, out);
    wstr p = pidl_path(pidl);
    if (p.empty()) return E_INVALIDARG;
    return item_out(p, *iid, out);
}
static WINAPI HRESULT tt_SHGetIDListFromObject(tt::IUnknown *obj, void **pidl)
{
    if (!pidl) return E_INVALIDARG;
    *pidl = nullptr;
    if (!obj) return E_INVALIDARG;
    IShellItem_ *si = nullptr;
    if (obj->QueryInterface(IID_IShellItem, (void **)&si) < 0 || !si) return E_NOINTERFACE;
    wstr p = item_path(si);
    si->Release();
    if (p.empty()) return E_FAIL;
    *pidl = pidl_for(p);
    return S_OK;
}

/* ================================================================== filters */

/* "*.txt;*.doc" -> globs; the first concrete extension ("txt") */
static void parse_spec(const wstr &spec, std::vector<std::string> *pats, wstr *first_ext)
{
    size_t s = 0;
    while (s <= spec.size()) {
        size_t e = spec.find(u';', s);
        if (e == wstr::npos) e = spec.size();
        wstr p = spec.substr(s, e - s);
        while (!p.empty() && p[0] == ' ') p.erase(0, 1);
        while (!p.empty() && p.back() == ' ') p.pop_back();
        if (!p.empty()) {
            pats->push_back(to_u(p.c_str()));
            if (first_ext && first_ext->empty() && p.size() > 2 && p[0] == '*' && p[1] == '.' && p.find_first_of((const WCHAR *)u"*?", 2) == wstr::npos) *first_ext = p.substr(2);
        }
        s = e + 1;
    }
}
static bool has_extension(const wstr &name) { size_t d = name.rfind(u'.'); return d != wstr::npos && d > 0 && d + 1 < name.size(); }

/* ================================================================== GetOpenFileName / GetSaveFileName */

namespace {
struct OFN {   /* OPENFILENAMEW / OPENFILENAMEA, natural alignment */
    DWORD lStructSize; HWND hwndOwner; HINSTANCE hInstance;
    const void *lpstrFilter; void *lpstrCustomFilter; DWORD nMaxCustFilter, nFilterIndex;
    void *lpstrFile; DWORD nMaxFile; void *lpstrFileTitle; DWORD nMaxFileTitle;
    const void *lpstrInitialDir, *lpstrTitle; DWORD Flags; WORD nFileOffset, nFileExtension;
    const void *lpstrDefExt; LPARAM lCustData; void *lpfnHook; const void *lpTemplateName;
    void *pvReserved; DWORD dwReserved, FlagsEx;
};
constexpr DWORD OFN_SIZE_400 = offsetof(OFN, pvReserved);
enum : DWORD { OFN_NOCHANGEDIR = 0x8, OFN_ALLOWMULTISELECT = 0x200, OFN_ENABLEHOOK = 0x20, OFN_ENABLETEMPLATE = 0x40, OFN_EXPLORER = 0x80000 };
enum : DWORD { CDERR_DIALOGFAILURE = 0xFFFF, CDERR_STRUCTSIZE = 1, CDERR_INITIALIZATION = 2, FNERR_BUFFERTOOSMALL = 0x3003, FNERR_INVALIDFILENAME = 0x3002 };
__thread DWORD dlg_error;

wstr str_in(const void *p, bool wide) { if (!p) return wstr(); if (wide) return wstr((const WCHAR *)p); return to_wa((const char *)p); }
/* "Name\0spec\0Name\0spec\0\0" */
std::vector<std::pair<wstr, wstr>> filter_pairs(const void *p, bool wide)
{
    std::vector<std::pair<wstr, wstr>> out;
    if (!p) return out;
    if (wide) {
        const WCHAR *s = (const WCHAR *)p;
        while (*s) { wstr n = s; s += n.size() + 1; if (!*s) break; wstr sp = s; s += sp.size() + 1; out.push_back({ n, sp }); }
    } else {
        const char *s = (const char *)p;
        while (*s) { std::string n = s; s += n.size() + 1; if (!*s) break; std::string sp = s; s += sp.size() + 1; out.push_back({ to_wa(n), to_wa(sp) }); }
    }
    return out;
}
/* writes a wide or ANSI string with its terminator; false if it does not fit in n characters */
bool str_out(void *buf, DWORD n, const wstr &s, bool wide, size_t *written)
{
    if (wide) {
        if (s.size() + 1 > n) return false;
        memcpy(buf, s.c_str(), (s.size() + 1) * 2);
        if (written) *written = s.size();
        return true;
    }
    std::string a = to_a(s.c_str());
    if (a.size() + 1 > n) return false;
    memcpy(buf, a.c_str(), a.size() + 1);
    if (written) *written = a.size();
    return true;
}

BOOL file_dialog(OFN *o, bool save, bool wide)
{
    dlg_error = 0;
    if (!o || (o->lStructSize != sizeof(OFN) && o->lStructSize != OFN_SIZE_400)) { dlg_error = CDERR_STRUCTSIZE; return FALSE; }
    if (!o->lpstrFile || !o->nMaxFile) { dlg_error = CDERR_INITIALIZATION; return FALSE; }
    if (o->Flags & (OFN_ENABLEHOOK | OFN_ENABLETEMPLATE)) TT_FIXME("file dialog hooks/templates are not supported by the portal dialog\n");
    tt_portal_request req;
    req.kind = save ? tt_portal_request::SAVE : tt_portal_request::OPEN;
    req.owner = o->hwndOwner;
    req.title = to_u(str_in(o->lpstrTitle, wide).c_str());
    req.multiple = !save && (o->Flags & OFN_ALLOWMULTISELECT);
    auto pairs = filter_pairs(o->lpstrFilter, wide);
    std::vector<wstr> exts;
    for (auto &pr : pairs) {
        tt_portal_filter f; f.name = to_u(pr.first.c_str());
        wstr ext;
        parse_spec(pr.second, &f.patterns, &ext);
        exts.push_back(ext);
        req.filters.push_back(f);
    }
    if (o->nFilterIndex >= 1 && o->nFilterIndex <= req.filters.size()) req.current_filter = (int)o->nFilterIndex - 1;
    else if (!req.filters.empty()) req.current_filter = 0;
    /* the starting folder and name: lpstrFile may hold a path */
    wstr initial = str_in(o->lpstrFile, wide), dir = str_in(o->lpstrInitialDir, wide);
    if (!initial.empty() && last_sep(initial) != wstr::npos) { if (dir.empty()) dir = dir_part(initial); initial = name_part(initial); }
    if (dir.empty()) { WCHAR cwd[1024]; if (((DWORD (WINAPI *)(DWORD, WCHAR *))tt_builtin_lookup("kernel32", "GetCurrentDirectoryW"))(1024, cwd)) dir = cwd; }
    if (!dir.empty()) req.current_folder = unix_of(full_path(dir.c_str()));
    if (save) req.current_name = to_u(initial.c_str());

    std::vector<std::string> paths;
    int chosen = -1;
    int r = tt_portal_choose(req, &paths, &chosen);
    if (r == TT_PORTAL_CANCELLED) return FALSE;
    if (r != TT_PORTAL_OK) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
    if (chosen >= 0) o->nFilterIndex = (DWORD)chosen + 1;

    std::vector<wstr> files;
    for (auto &p : paths) files.push_back(win_of(p));
    if (save && o->lpstrDefExt && !has_extension(name_part(files[0]))) {   /* the default extension, or the chosen filter's */
        int fi = chosen >= 0 ? chosen : req.current_filter;
        wstr ext = fi >= 0 && fi < (int)exts.size() && !exts[fi].empty() ? exts[fi] : str_in(o->lpstrDefExt, wide);
        if (!ext.empty()) files[0] += (const WCHAR *)u"." + ext;
    }
    /* several files: "dir\0name\0name\0\0" (Explorer style) */
    wstr out;
    wstr d0 = dir_part(files[0]);
    if (files.size() > 1) {
        out = d0; out.push_back(0);
        for (auto &f : files) { out += name_part(f); out.push_back(0); }
    } else out = files[0];
    size_t need = wide ? out.size() + 1 : 0;
    if (!wide) { for (size_t s = 0; s < out.size(); ) { wstr part = out.c_str() + s; need += to_a(part.c_str()).size() + 1; s += part.size() + 1; } if (files.size() > 1) need += 1; }
    if (need > o->nMaxFile) {
        dlg_error = FNERR_BUFFERTOOSMALL;
        if (o->nMaxFile >= 2 / (wide ? 2 : 1)) *(WORD *)o->lpstrFile = (WORD)need;   /* the size needed, in the first two bytes */
        return FALSE;
    }
    if (wide) { memcpy(o->lpstrFile, out.c_str(), out.size() * 2); ((WCHAR *)o->lpstrFile)[out.size()] = 0; }
    else {
        char *dst = (char *)o->lpstrFile;
        for (size_t s = 0; s < out.size(); ) { wstr part = out.c_str() + s; std::string a = to_a(part.c_str()); memcpy(dst, a.c_str(), a.size() + 1); dst += a.size() + 1; s += part.size() + 1; }
        if (files.size() > 1) *dst = 0;
    }
    wstr first_name = name_part(files[0]);
    if (files.size() > 1) { o->nFileOffset = (WORD)(wide ? d0.size() + 1 : to_a(d0.c_str()).size() + 1); o->nFileExtension = 0; }
    else {
        size_t off = last_sep(files[0]) + 1;
        o->nFileOffset = (WORD)(wide ? off : to_a(files[0].substr(0, off).c_str()).size());
        size_t dot = first_name.rfind(u'.');
        o->nFileExtension = (WORD)(dot == wstr::npos ? 0 : (wide ? off + dot + 1 : to_a(files[0].substr(0, off + dot + 1).c_str()).size()));
    }
    if (o->lpstrFileTitle && o->nMaxFileTitle) str_out(o->lpstrFileTitle, o->nMaxFileTitle, first_name, wide, nullptr);
    if (!(o->Flags & OFN_NOCHANGEDIR)) ((BOOL (WINAPI *)(const WCHAR *))tt_builtin_lookup("kernel32", "SetCurrentDirectoryW"))(d0.c_str());
    return TRUE;
}
}   /* namespace */

static WINAPI BOOL tt_GetOpenFileNameW(void *o) { return file_dialog((OFN *)o, false, true); }
static WINAPI BOOL tt_GetOpenFileNameA(void *o) { return file_dialog((OFN *)o, false, false); }
static WINAPI BOOL tt_GetSaveFileNameW(void *o) { return file_dialog((OFN *)o, true, true); }
static WINAPI BOOL tt_GetSaveFileNameA(void *o) { return file_dialog((OFN *)o, true, false); }
static WINAPI DWORD tt_CommDlgExtendedError(void) { return dlg_error; }
/* the file name part; 0, the buffer size needed, or -1 for an invalid name */
static short file_title(const wstr &file, void *buf, WORD n, bool wide)
{
    if (file.empty() || file.back() == '\\' || file.back() == '/' || file.back() == ':' || file.find_first_of((const WCHAR *)u"*?<>|\"") != wstr::npos) return -1;
    size_t i = file.find_last_of((const WCHAR *)u"\\/:");
    wstr name = i == wstr::npos ? file : file.substr(i + 1);
    size_t need = wide ? name.size() + 1 : to_a(name.c_str()).size() + 1;
    if (!buf || need > n) return (short)need;
    str_out(buf, n, name, wide, nullptr);
    return 0;
}
static WINAPI short tt_GetFileTitleW(const WCHAR *file, WCHAR *buf, WORD n) { return file ? file_title(file, buf, n, true) : -1; }
static WINAPI short tt_GetFileTitleA(const char *file, char *buf, WORD n) { return file ? file_title(to_wa(file), buf, n, false) : -1; }   /* the ANSI code page (bug: UTF-8) */

/* ================================================================== SHBrowseForFolder */

namespace {
struct BROWSEINFO_ { HWND hwndOwner; const void *pidlRoot; void *pszDisplayName; const void *lpszTitle; UINT ulFlags; void *lpfn; LPARAM lParam; int iImage; };
void *browse(BROWSEINFO_ *bi, bool wide)
{
    if (!bi) return nullptr;
    tt_portal_request req;
    req.kind = tt_portal_request::FOLDER;
    req.owner = bi->hwndOwner;
    req.title = to_u(str_in(bi->lpszTitle, wide).c_str());
    wstr root = pidl_is_desktop(bi->pidlRoot) ? wstr() : pidl_path(bi->pidlRoot);
    if (!root.empty()) req.current_folder = unix_of(root);
    std::vector<std::string> paths;
    if (tt_portal_choose(req, &paths, nullptr) != TT_PORTAL_OK) return nullptr;
    wstr p = win_of(paths[0]);
    if (bi->pszDisplayName) {
        wstr n = name_part(p);
        if (n.empty()) n = p;
        if (n.size() >= 260) n.resize(259);
        str_out(bi->pszDisplayName, 260, n, wide, nullptr);
    }
    bi->iImage = 0;
    return pidl_for(p);
}
}
static WINAPI void *tt_SHBrowseForFolderW(void *bi) { return browse((BROWSEINFO_ *)bi, true); }
static WINAPI void *tt_SHBrowseForFolderA(void *bi) { return browse((BROWSEINFO_ *)bi, false); }

/* ================================================================== IFileOpenDialog / IFileSaveDialog */

namespace {
enum : DWORD { FOS_PICKFOLDERS = 0x20, FOS_ALLOWMULTISELECT = 0x200, FOS_FORCEFILESYSTEM = 0x40, FOS_PATHMUSTEXIST = 0x800, FOS_NOCHANGEDIR = 0x8,
               FOS_OVERWRITEPROMPT = 0x2, FOS_FILEMUSTEXIST = 0x1000, FOS_NOREADONLYRETURN = 0x8000 };

template <class Derived, class I> class DialogBase : public tt::Com<Derived, I> {
protected:
    bool save_;
    DWORD options_;
    std::vector<std::pair<wstr, wstr>> types_;
    UINT type_index_ = 0;
    wstr folder_, default_folder_, name_, title_, ok_label_, default_ext_;
    std::vector<wstr> results_;
    bool shown_ok_ = false;
    std::vector<std::pair<DWORD, IFileDialogEvents_ *>> events_;
    DWORD next_cookie_ = 1;
public:
    explicit DialogBase(bool save) : save_(save), options_(save ? FOS_OVERWRITEPROMPT | FOS_NOREADONLYRETURN | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR | FOS_FORCEFILESYSTEM
                                                                 : FOS_PATHMUSTEXIST | FOS_FILEMUSTEXIST | FOS_NOCHANGEDIR | FOS_FORCEFILESYSTEM) {}
    ~DialogBase() { for (auto &e : events_) e.second->Release(); }

    HRESULT WINAPI Show(HWND owner) override
    {
        for (;;) {
            tt_portal_request req;
            req.kind = (options_ & FOS_PICKFOLDERS) ? tt_portal_request::FOLDER : save_ ? tt_portal_request::SAVE : tt_portal_request::OPEN;
            req.owner = owner;
            req.title = to_u(title_.c_str());
            req.accept_label = to_u(ok_label_.c_str());
            for (auto &c : req.accept_label) if (c == '&') c = '_';   /* mnemonic marker */
            req.multiple = (options_ & FOS_ALLOWMULTISELECT) && !save_;
            std::vector<wstr> exts;
            for (auto &t : types_) {
                tt_portal_filter f; f.name = to_u(t.first.c_str());
                wstr ext; parse_spec(t.second, &f.patterns, &ext);
                exts.push_back(ext);
                req.filters.push_back(f);
            }
            req.current_filter = type_index_ >= 1 && type_index_ <= types_.size() ? (int)type_index_ - 1 : types_.empty() ? -1 : 0;
            wstr start = !folder_.empty() ? folder_ : default_folder_;
            if (!start.empty()) req.current_folder = unix_of(start);
            req.current_name = to_u(name_.c_str());
            std::vector<std::string> paths;
            int chosen = -1;
            int r = tt_portal_choose(req, &paths, &chosen);
            if (r == TT_PORTAL_CANCELLED) return HR_CANCELLED;
            if (r != TT_PORTAL_OK) return E_FAIL;
            if (chosen >= 0) type_index_ = (UINT)chosen + 1;
            results_.clear();
            for (auto &p : paths) results_.push_back(win_of(p));
            if (save_ && !(options_ & FOS_PICKFOLDERS) && !has_extension(name_part(results_[0]))) {
                int fi = (int)type_index_ - 1;
                wstr ext = fi >= 0 && fi < (int)exts.size() && !exts[fi].empty() ? exts[fi] : default_ext_;
                if (!ext.empty() && !default_ext_.empty()) results_[0] += (const WCHAR *)u"." + ext;
            }
            name_ = name_part(results_[0]);
            folder_ = dir_part(results_[0]);
            shown_ok_ = true;
            /* OnFileOk may refuse the choice (S_FALSE): ask again */
            bool refused = false;
            for (auto &e : events_) if (e.second->OnFileOk(static_cast<IFileDialog_ *>(this)) == S_FALSE) refused = true;
            if (!refused) return S_OK;
            shown_ok_ = false;
        }
    }
    HRESULT WINAPI SetFileTypes(UINT n, const COMDLG_FILTERSPEC_ *specs) override
    {
        if (!specs || !n) return E_INVALIDARG;
        if (!types_.empty()) return E_UNEXPECTED;
        for (UINT i = 0; i < n; i++) types_.push_back({ specs[i].pszName ? specs[i].pszName : (const WCHAR *)u"", specs[i].pszSpec ? specs[i].pszSpec : (const WCHAR *)u"" });
        if (!type_index_) type_index_ = 1;
        return S_OK;
    }
    HRESULT WINAPI SetFileTypeIndex(UINT i) override { type_index_ = i ? i : 1; return S_OK; }
    HRESULT WINAPI GetFileTypeIndex(UINT *i) override { if (!i) return E_INVALIDARG; *i = type_index_; return S_OK; }
    HRESULT WINAPI Advise(IFileDialogEvents_ *ev, DWORD *cookie) override
    {
        if (!ev || !cookie) return E_INVALIDARG;
        ev->AddRef();
        events_.push_back({ next_cookie_, ev });
        *cookie = next_cookie_++;
        return S_OK;
    }
    HRESULT WINAPI Unadvise(DWORD cookie) override
    {
        for (size_t i = 0; i < events_.size(); i++)
            if (events_[i].first == cookie) { events_[i].second->Release(); events_.erase(events_.begin() + (long)i); return S_OK; }
        return E_INVALIDARG;
    }
    HRESULT WINAPI SetOptions(DWORD fos) override { options_ = fos; return S_OK; }
    HRESULT WINAPI GetOptions(DWORD *fos) override { if (!fos) return E_INVALIDARG; *fos = options_; return S_OK; }
    HRESULT WINAPI SetDefaultFolder(IShellItem_ *si) override { if (!si) return E_INVALIDARG; default_folder_ = item_path(si); return S_OK; }
    HRESULT WINAPI SetFolder(IShellItem_ *si) override { if (!si) return E_INVALIDARG; folder_ = item_path(si); return S_OK; }
    HRESULT WINAPI GetFolder(IShellItem_ **si) override
    {
        if (!si) return E_INVALIDARG;
        *si = nullptr;
        wstr f = !folder_.empty() ? folder_ : default_folder_;
        if (f.empty()) return E_FAIL;
        *si = new ShellItem(f);
        return S_OK;
    }
    HRESULT WINAPI GetCurrentSelection(IShellItem_ **si) override
    {
        if (!si) return E_INVALIDARG;
        *si = nullptr;
        if (results_.empty()) return E_FAIL;
        *si = new ShellItem(results_[0]);
        return S_OK;
    }
    HRESULT WINAPI SetFileName(const WCHAR *name) override { name_ = name ? name : (const WCHAR *)u""; return S_OK; }
    HRESULT WINAPI GetFileName(WCHAR **name) override { if (!name) return E_INVALIDARG; *name = co_str(name_); return S_OK; }
    HRESULT WINAPI SetTitle(const WCHAR *title) override { title_ = title ? title : (const WCHAR *)u""; return S_OK; }
    HRESULT WINAPI SetOkButtonLabel(const WCHAR *text) override { ok_label_ = text ? text : (const WCHAR *)u""; return S_OK; }
    HRESULT WINAPI SetFileNameLabel(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI GetResult(IShellItem_ **si) override
    {
        if (!si) return E_INVALIDARG;
        *si = nullptr;
        if (!shown_ok_ || results_.empty()) return E_UNEXPECTED;
        *si = new ShellItem(results_[0]);
        return S_OK;
    }
    HRESULT WINAPI AddPlace(IShellItem_ *si, int) override { return si ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetDefaultExtension(const WCHAR *ext) override { default_ext_ = ext ? ext : (const WCHAR *)u""; if (!default_ext_.empty() && default_ext_[0] == '.') default_ext_.erase(0, 1); return S_OK; }
    HRESULT WINAPI Close(HRESULT) override { return S_OK; }
    HRESULT WINAPI SetClientGuid(const GUID &) override { return S_OK; }
    HRESULT WINAPI ClearClientData() override { return S_OK; }
    HRESULT WINAPI SetFilter(void *) override { return S_OK; }
};

class OpenDialog final : public DialogBase<OpenDialog, IFileOpenDialog_> {
public:
    OpenDialog() : DialogBase(false) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IModalWindow, &IID_IFileDialog, &IID_IFileOpenDialog }); }
    HRESULT WINAPI GetResults(IShellItemArray_ **out) override
    {
        if (!out) return E_INVALIDARG;
        *out = nullptr;
        if (!shown_ok_) return E_UNEXPECTED;
        ShellItemArray *a = new ShellItemArray;
        a->paths = results_;
        *out = a;
        return S_OK;
    }
    HRESULT WINAPI GetSelectedItems(IShellItemArray_ **out) override { return GetResults(out); }
};
class SaveDialog final : public DialogBase<SaveDialog, IFileSaveDialog_> {
public:
    SaveDialog() : DialogBase(true) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IModalWindow, &IID_IFileDialog, &IID_IFileSaveDialog }); }
    HRESULT WINAPI SetSaveAsItem(IShellItem_ *si) override
    {
        if (!si) return E_INVALIDARG;
        wstr p = item_path(si);
        if (p.empty()) return E_INVALIDARG;
        folder_ = dir_part(p); name_ = name_part(p);
        return S_OK;
    }
    HRESULT WINAPI SetProperties(void *) override { return S_OK; }
    HRESULT WINAPI SetCollectedProperties(void *, BOOL) override { return S_OK; }
    HRESULT WINAPI GetProperties(void **store) override { if (store) *store = nullptr; return E_UNEXPECTED; }
    HRESULT WINAPI ApplyProperties(IShellItem_ *, void *, HWND, void *) override { return E_NOTIMPL; }
};

HRESULT create_open(const GUID &iid, void **out) { OpenDialog *d = new OpenDialog; HRESULT hr = d->QueryInterface(iid, out); d->Release(); return hr; }
HRESULT create_save(const GUID &iid, void **out) { SaveDialog *d = new SaveDialog; HRESULT hr = d->QueryInterface(iid, out); d->Release(); return hr; }
}   /* namespace */

TT_COM_CLASS(FileOpenDialog, CLSID_FileOpenDialog, create_open)
TT_COM_CLASS(FileSaveDialog, CLSID_FileSaveDialog, create_save)

/* comdlg_print.cpp: the print dialogs report errors through the same CommDlgExtendedError */
void tt_comdlg_set_error(DWORD e) { dlg_error = e; }

TT_EXPORTS("comdlg32", comdlg32,
    TT_X(GetOpenFileNameW), TT_X(GetOpenFileNameA), TT_X(GetSaveFileNameW), TT_X(GetSaveFileNameA), TT_X(CommDlgExtendedError),
    TT_X(GetFileTitleW), TT_X(GetFileTitleA))
TT_EXPORTS("shell32", shell_dialogs,
    TT_X(SHBrowseForFolderW), TT_X(SHBrowseForFolderA), TT_X(ILCreateFromPathW), TT_X(ILCreateFromPathA), TT_X(SHGetPathFromIDListW),
    TT_X(SHGetPathFromIDListA), TT_X(SHGetPathFromIDListEx), TT_X(ILGetSize), TT_X(ILClone), TT_X(ILFindLastID), TT_X(ILIsEqual),
    TT_X(SHParseDisplayName), TT_X(SHGetSpecialFolderLocation), TT_X(SHCreateItemFromParsingName), TT_X(SHCreateItemFromIDList),
    TT_X(SHGetIDListFromObject))
