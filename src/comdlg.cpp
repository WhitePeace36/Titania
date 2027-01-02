/*
 * File dialogs on the desktop portal (src/portal.cpp): comdlg32 GetOpenFileName/GetSaveFileName,
 * CommDlgExtendedError and GetFileTitle; shell32 SHBrowseForFolder; the COM dialogs
 * (CLSID_FileOpenDialog / CLSID_FileSaveDialog: IFileOpenDialog, IFileSaveDialog), whose shell items come from
 * shell32_pidl.cpp; and the simple functions for item ID lists (ILCreateFromPath, SHGetPathFromIDList, ILClone, ...).
 *
 * Hooks and dialog templates of OPENFILENAME route to the in-process dialog instead of the portal.
 */
#include "portal.h"
#include "nls.h"
#include "com.h"
#include "util/call_refs.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_slots.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/code_ptr.h"
#include "util/host_name.h"
#include "util/win_path.h"
#include "util/locked_copy.h"
#include "util/box_vec.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "shell32_ns.h"
#include "util/com_cold.h"
#include "util/com_publish.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <limits.h>
#include <map>
#include <string>
#include <vector>
#include <wctype.h>

#define CDLG_API(dll, name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })

static wstr to_w(const std::string &s) { WCHAR *w = tt_u2w(s.c_str(), -1); wstr r = w ? w : (const WCHAR *)u""; free(w); return r; }
static std::string to_u(const WCHAR *w) { if (!w) return ""; char *s = tt_w2u(w, -1); std::string r = s ? s : ""; free(s); return r; }
/* the A functions' strings: the ANSI code page */
static bool try_to_wa(const std::string &s, wstr &out)
{
    out.clear();
    if (s.empty()) return true;
    if (s.size() > (size_t)INT_MAX) return false;
    int n = tt_acp_to_utf16(s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return n == 0;
    if (!tt::try_str_reserve(out, (size_t)n)) return false;
    out.resize((size_t)n);
    int got = tt_acp_to_utf16(s.data(), (int)s.size(), &out[0], n);
    if (got < 0 || got > n) { out.clear(); return false; }
    out.resize((size_t)got);
    return true;
}
static bool try_to_a(const WCHAR *w, size_t len, std::string &out)
{
    out.clear();
    if (!w || !len) return true;
    if (len > (size_t)INT_MAX) return false;
    int n = tt_utf16_to_acp(w, (int)len, nullptr, 0);
    if (n <= 0) return n == 0;
    if (!tt::try_str_reserve(out, (size_t)n)) return false;
    out.resize((size_t)n);
    int got = tt_utf16_to_acp(w, (int)len, &out[0], n);
    if (got < 0 || got > n) { out.clear(); return false; }
    out.resize((size_t)got);
    return true;
}
static wstr to_wa(const std::string &s) { wstr r; try_to_wa(s, r); return r; }
static std::string to_a(const WCHAR *w) { std::string r; if (w) try_to_a(w, tt_wcslen(w), r); return r; }
static std::string unix_of(const wstr &win) { std::string u = to_u(win.c_str()); char *p = tt_win_to_unix(u.c_str()); std::string r = p ? p : ""; free(p); return r; }
static size_t last_sep(const wstr &p) { size_t i = p.find_last_of((const WCHAR *)u"\\/"); return i; }
static wstr dir_part(const wstr &p) { size_t i = last_sep(p); return i == wstr::npos ? wstr() : p.substr(0, i && p[i - 1] == ':' ? i + 1 : i); }
static wstr name_part(const wstr &p) { size_t i = last_sep(p); return i == wstr::npos ? p : p.substr(i + 1); }
static bool exists(const wstr &p)
{
    typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
    return ((gfa_t)CDLG_API("kernel32", "GetFileAttributesW"))(p.c_str()) != 0xFFFFFFFF;
}
static wstr full_path(const WCHAR *p)
{
    auto gfpn = (DWORD (WINAPI *)(const WCHAR *, DWORD, WCHAR *, WCHAR **))CDLG_API("kernel32", "GetFullPathNameW");
    if (!gfpn) return wstr(p);
    wstr buf;
    DWORD cap = 260;
    for (int tries = 0; tries < 4; tries++) {
        if (!tt::try_str_reset_resize(buf, cap)) break;
        DWORD n = gfpn(p, cap, &buf[0], nullptr);
        if (!n) break;
        if (n < cap) { buf.resize(n); return buf; }
        if (n >= 0xFFFFFFFFu) break;
        cap = n + 1;
    }
    return wstr(p);
}
static wstr current_dir()
{
    auto gcd = (DWORD (WINAPI *)(DWORD, WCHAR *))CDLG_API("kernel32", "GetCurrentDirectoryW");
    if (!gcd) return wstr();
    wstr buf;
    DWORD cap = 260;
    for (int tries = 0; tries < 4; tries++) {
        if (!tt::try_str_reset_resize(buf, cap)) break;
        DWORD n = gcd(cap, &buf[0]);
        if (!n) break;
        if (n < cap) { buf.resize(n); return buf; }
        if (n >= 0xFFFFFFFFu) break;
        cap = n + 1;
    }
    return wstr();
}
static void *co_alloc(size_t n) { return tt_CoTaskMemAlloc(n); }
static WCHAR *co_str(const wstr &s) { WCHAR *r = (WCHAR *)co_alloc((s.size() + 1) * 2); if (r) memcpy(r, s.c_str(), (s.size() + 1) * 2); return r; }

/* ================================================================== item ID lists */

/* shell32_pidl.cpp: the list of a path that need not exist, and the file system path of a list ("" = none) */
extern void *tt_pidl_from_path(const WCHAR *path);
extern wstr tt_pidl_to_path(const void *pidl);
static void *pidl_for(const wstr &path) { return tt_pidl_from_path(path.c_str()); }
static wstr pidl_path(const void *pidl) { return tt_pidl_to_path(pidl); }
static bool pidl_is_desktop(const void *pidl)
{
    return tt_shell::pidl_size(pidl, 2) == 2;
}
static UINT pidl_size(const void *pidl) { return (UINT)tt_shell::pidl_size(pidl); }

static WINAPI void *tt_ILCreateFromPathW(const WCHAR *path)
{
    std::u16string snap;
    if (!path || !tt_peek_guest_wstr(path, snap)) return nullptr;
    size_t len = snap.size();
    wstr local((const WCHAR *)snap.data(), len);
    if (!len || (len >= 2 && local[0] == ':' && local[1] == ':')) {   /* "" = Desktop, "::{CLSID}" = a shell folder */
        void *pidl = nullptr;
        auto fn = (HRESULT (WINAPI *)(const WCHAR *, void *, void **, ULONG, ULONG *))CDLG_API("shell32", "SHParseDisplayName");
        if (fn && fn(local.c_str(), nullptr, &pidl, 0, nullptr) >= 0 && pidl) { tt_set_last_error(0); return pidl; }
        return nullptr;
    }
    /* the shell parses item by item and there is no item named ".." (Win11: a "x\..\y" path gives NULL) */
    for (size_t i = 0; i + 1 < len; i++)
        if (local[i] == '.' && local[i + 1] == '.' && (!i || local[i - 1] == '\\' || local[i - 1] == '/') &&
            (i + 2 == len || local[i + 2] == '\\' || local[i + 2] == '/')) return nullptr;
    wstr f = full_path(local.c_str());
    if (!exists(f)) return nullptr;
    return pidl_for(f);
}
static WINAPI void *tt_ILCreateFromPathA(const char *path)
{
    std::string local;
    if (!path || !tt_peek_guest_astr(path, local)) return nullptr;
    wstr w;
    if (!try_to_wa(local, w)) return nullptr;
    return tt_ILCreateFromPathW(w.c_str());
}
[[gnu::noinline]] static WINAPI BOOL tt_SHGetPathFromIDListEx(const void *pidl, WCHAR *out, DWORD n, int flags)
{
    (void)flags;
    WCHAR z = 0;
    if (!out || !n || !tt_mem_writable(out, sizeof(WCHAR)) || !tt_probe_poke_copy(out, &z, sizeof z)) return FALSE;
    wstr p = pidl_path(pidl);
    if (p.empty()) return FALSE;
    /* Win11: a path that does not fit is cut to n - 1 characters and FALSE returned */
    size_t k = p.size() < n ? p.size() : n - 1;
    if (!tt_mem_writable(out, (k + 1) * sizeof(WCHAR))) return FALSE;
    if ((k && !tt_probe_poke_copy(out, p.c_str(), k * sizeof(WCHAR))) ||
        !tt_probe_poke_copy(out + k, &z, sizeof z))
        return FALSE;
    return k == p.size();
}
static WINAPI BOOL tt_SHGetPathFromIDListW(const void *pidl, WCHAR *out) { return tt_SHGetPathFromIDListEx(pidl, out, 260, 0); }
static WINAPI BOOL tt_SHGetPathFromIDListA(const void *pidl, char *out)
{
    WCHAR w[260];
    char z = 0;
    if (!out || !tt_mem_writable(out, 1) || !tt_probe_poke_copy(out, &z, 1)) return FALSE;
    if (!tt_SHGetPathFromIDListEx(pidl, w, 260, 0)) return FALSE;
    std::string s = to_a(w);
    if (s.size() >= 260 || !tt_mem_writable(out, s.size() + 1)) return FALSE;
    return tt_probe_poke_copy(out, s.c_str(), s.size() + 1) ? TRUE : FALSE;
}
static WINAPI UINT tt_ILGetSize(const void *pidl) { return pidl_size(pidl); }
static WINAPI void *tt_ILClone(const void *pidl)
{
    if (!pidl) return nullptr;
    UINT n = pidl_size(pidl);
    if (!n) return nullptr;
    void *p = co_alloc(n);
    if (!p) return nullptr;
    if (!tt_peek_copy(p, pidl, n)) { tt_CoTaskMemFree(p); return nullptr; }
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
        if (!tt_probe_peek_copy(&cb, p + off, 2) || !cb || cb > total - off) break;
        last = p + off;
        off += cb;
    }
    return (void *)last;
}
/* ================================================================== shell items */

TT_GUID(IID_IUnknown_cd, 0x00000000, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellItem, 0x43826d1e, 0xe718, 0x42ee, 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe);
TT_GUID(IID_IModalWindow, 0xb4db1657, 0x70d7, 0x485e, 0x8e, 0x3e, 0x6f, 0xcb, 0x5a, 0x5c, 0x18, 0x02);
TT_GUID(IID_IFileDialog, 0x42f85136, 0xdb7e, 0x439c, 0x85, 0xf1, 0xe4, 0x07, 0x5d, 0x13, 0x5f, 0xc8);
TT_GUID(IID_IFileDialog2, 0x61744fc7, 0x85b5, 0x4791, 0xa9, 0xb0, 0x27, 0x22, 0x76, 0x30, 0x9b, 0x13);
TT_GUID(IID_IFileOpenDialog, 0xd57c7288, 0xd4ad, 0x4768, 0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60);
TT_GUID(IID_IFileSaveDialog, 0x84bccd23, 0x5fde, 0x4cdb, 0xae, 0xa4, 0xaf, 0x64, 0xb8, 0x3d, 0x78, 0xab);
TT_GUID(IID_IFileDialogCustomize, 0xe6fdd21a, 0x163f, 0x4975, 0x9c, 0x8c, 0xa6, 0x9f, 0x1b, 0xa3, 0x70, 0x34);
TT_GUID(IID_IFileDialogCustomizeAlt, 0x8016b7b3, 0x3d49, 0x4504, 0xa0, 0xaa, 0x2a, 0x37, 0x49, 0x4e, 0x60, 0x6f);
TT_GUID(IID_IOleWindow_cd, 0x00000114, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IServiceProvider_cd, 0x6d5140c1, 0x7436, 0x11ce, 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa);
TT_GUID(IID_IExplorerBrowserEvents_cd, 0x361bbdc7, 0xe6ee, 0x4e13, 0xbe, 0x58, 0x58, 0xe2, 0x24, 0x0c, 0x81, 0x0f);
TT_GUID(IID_ICommDlgBrowser_cd, 0x000214f1, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICommDlgBrowser2_cd, 0x10339516, 0x2894, 0x11d2, 0x90, 0x39, 0x00, 0xc0, 0x4f, 0x8e, 0xeb, 0x3e);
TT_GUID(IID_ICommDlgBrowser3_cd, 0xc8ad25a1, 0x3294, 0x41ee, 0x81, 0x65, 0x71, 0x17, 0x4b, 0xd0, 0x1c, 0x57);
TT_GUID(IID_IFolderView_cd, 0xcde725b0, 0xccc9, 0x4519, 0x91, 0x7e, 0x32, 0x5d, 0x72, 0xfa, 0xb4, 0xce);
TT_GUID(IID_IFolderView2_cd, 0x1af3a467, 0x214f, 0x4298, 0x90, 0x8e, 0x06, 0xb0, 0x3e, 0x0b, 0x39, 0xf9);
TT_GUID(CLSID_FileOpenDialog, 0xdc1c5a9c, 0xe88a, 0x4dde, 0xa5, 0xa1, 0x60, 0xf8, 0x2a, 0x20, 0xae, 0xf7);
TT_GUID(CLSID_FileSaveDialog, 0xc0b4e2f3, 0xba21, 0x4773, 0x8d, 0xba, 0x33, 0x5e, 0xc9, 0x46, 0xeb, 0x8b);

constexpr HRESULT E_UNEXPECTED = (HRESULT)0x8000FFFF,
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
struct IFileDialogCustomize_;
struct IFileDialogEvents : tt::IUnknown {
    virtual HRESULT WINAPI OnFileOk(IFileDialog_ *fd) = 0;
    virtual HRESULT WINAPI OnFolderChanging(IFileDialog_ *fd, IShellItem_ *folder) = 0;
    virtual HRESULT WINAPI OnFolderChange(IFileDialog_ *fd) = 0;
    virtual HRESULT WINAPI OnSelectionChange(IFileDialog_ *fd) = 0;
    virtual HRESULT WINAPI OnShareViolation(IFileDialog_ *fd, IShellItem_ *item, int *resp) = 0;
    virtual HRESULT WINAPI OnTypeChange(IFileDialog_ *fd) = 0;
    virtual HRESULT WINAPI OnOverwrite(IFileDialog_ *fd, IShellItem_ *item, int *resp) = 0;
};
using IFileDialogEvents_ = IFileDialogEvents;
struct IFileDialogControlEvents : tt::IUnknown {
    virtual HRESULT WINAPI OnItemSelected(IFileDialogCustomize_ *pfdc, DWORD dwIDCtl, DWORD dwIDItem) = 0;
    virtual HRESULT WINAPI OnButtonClicked(IFileDialogCustomize_ *pfdc, DWORD dwIDCtl) = 0;
    virtual HRESULT WINAPI OnCheckButtonToggled(IFileDialogCustomize_ *pfdc, DWORD dwIDCtl, BOOL bChecked) = 0;
    virtual HRESULT WINAPI OnControlActivating(IFileDialogCustomize_ *pfdc, DWORD dwIDCtl) = 0;
};
struct IShellItemFilter : tt::IUnknown {
    virtual HRESULT WINAPI IncludeItem(IShellItem_ *psi) = 0;
    virtual HRESULT WINAPI GetEnumFlagsForItem(IShellItem_ *psi, DWORD *pgrfFlags) = 0;
};
TT_GUID(IID_IFileDialogEvents,        0x973510db, 0x7d7f, 0x452b, 0x89, 0x75, 0x74, 0xa8, 0x58, 0x28, 0xd3, 0x54);
TT_GUID(IID_IFileDialogControlEvents, 0x36116642, 0xd713, 0x4b97, 0x9b, 0x83, 0x74, 0x84, 0xa9, 0xd0, 0x04, 0x33);
TT_GUID(IID_IShellItemFilter,         0x2659b475, 0xeeb8, 0x48b7, 0x8f, 0x07, 0xb3, 0x78, 0x81, 0x0f, 0x48, 0xcf);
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
struct IFileDialog2_ : IFileDialog_ {
    virtual HRESULT WINAPI SetCancelButtonLabel(const WCHAR *label) = 0;
    virtual HRESULT WINAPI SetNavigationRoot(IShellItem_ *psi) = 0;
};
struct IFileDialogCustomize_ : tt::IUnknown {
    virtual HRESULT WINAPI EnableOpenDropDown(DWORD id) = 0;
    virtual HRESULT WINAPI AddMenu(DWORD id, const WCHAR *label) = 0;
    virtual HRESULT WINAPI AddPushButton(DWORD id, const WCHAR *label) = 0;
    virtual HRESULT WINAPI AddComboBox(DWORD id) = 0;
    virtual HRESULT WINAPI AddRadioButtonList(DWORD id) = 0;
    virtual HRESULT WINAPI AddCheckButton(DWORD id, const WCHAR *label, BOOL checked) = 0;
    virtual HRESULT WINAPI AddEditBox(DWORD id, const WCHAR *text) = 0;
    virtual HRESULT WINAPI AddSeparator(DWORD id) = 0;
    virtual HRESULT WINAPI AddText(DWORD id, const WCHAR *text) = 0;
    virtual HRESULT WINAPI SetControlLabel(DWORD id, const WCHAR *label) = 0;
    virtual HRESULT WINAPI GetControlState(DWORD id, DWORD *state) = 0;
    virtual HRESULT WINAPI SetControlState(DWORD id, DWORD state) = 0;
    virtual HRESULT WINAPI GetEditBoxText(DWORD id, WCHAR **text) = 0;
    virtual HRESULT WINAPI SetEditBoxText(DWORD id, const WCHAR *text) = 0;
    virtual HRESULT WINAPI GetCheckButtonState(DWORD id, BOOL *checked) = 0;
    virtual HRESULT WINAPI SetCheckButtonState(DWORD id, BOOL checked) = 0;
    virtual HRESULT WINAPI AddControlItem(DWORD id, DWORD item_id, const WCHAR *label) = 0;
    virtual HRESULT WINAPI RemoveControlItem(DWORD id, DWORD item_id) = 0;
    virtual HRESULT WINAPI RemoveAllControlItems(DWORD id) = 0;
    virtual HRESULT WINAPI GetControlItemState(DWORD id, DWORD item_id, DWORD *state) = 0;
    virtual HRESULT WINAPI SetControlItemState(DWORD id, DWORD item_id, DWORD state) = 0;
    virtual HRESULT WINAPI GetSelectedControlItem(DWORD id, DWORD *item_id) = 0;
    virtual HRESULT WINAPI SetSelectedControlItem(DWORD id, DWORD item_id) = 0;
    virtual HRESULT WINAPI StartVisualGroup(DWORD id, const WCHAR *label) = 0;
    virtual HRESULT WINAPI EndVisualGroup() = 0;
    virtual HRESULT WINAPI MakeProminent(DWORD id) = 0;
    virtual HRESULT WINAPI SetControlItemText(DWORD id, DWORD item_id, const WCHAR *label) = 0;
};
struct IOleWindow_cd : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *phwnd) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL fEnterMode) = 0;
};
struct IServiceProvider_cd : tt::IUnknown {
    virtual HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppv) = 0;
};
struct IExplorerBrowserEvents_cd : tt::IUnknown {
    virtual HRESULT WINAPI OnNavigationPending(const void *pidl) = 0;
    virtual HRESULT WINAPI OnViewCreated(tt::IUnknown *psv) = 0;
    virtual HRESULT WINAPI OnNavigationComplete(const void *pidl) = 0;
    virtual HRESULT WINAPI OnNavigationFailed(const void *pidl) = 0;
};
struct ICommDlgBrowser3_cd : tt::IUnknown {
    virtual HRESULT WINAPI OnDefaultCommand(tt::IUnknown *shv) = 0;
    virtual HRESULT WINAPI OnStateChange(tt::IUnknown *shv, ULONG uChange) = 0;
    virtual HRESULT WINAPI IncludeObject(tt::IUnknown *shv, const void *pidl) = 0;
    virtual HRESULT WINAPI Notify(tt::IUnknown *ppshv, DWORD dwNotifyType) = 0;
    virtual HRESULT WINAPI GetDefaultMenuText(tt::IUnknown *ppshv, WCHAR *pszText, int cchMax) = 0;
    virtual HRESULT WINAPI GetViewFlags(DWORD *pdwFlags) = 0;
    virtual HRESULT WINAPI OnColumnClicked(tt::IUnknown *ppshv, int iColumn) = 0;
    virtual HRESULT WINAPI GetCurrentFilter(WCHAR *pszFileSpec, int cchFileSpec) = 0;
    virtual HRESULT WINAPI OnPreViewCreated(tt::IUnknown *ppshv) = 0;
};

extern void *tt_shell32_array_for_paths(const std::vector<wstr> &paths);   /* IShellItemArray; shell32_pidl.cpp */
extern HRESULT tt_shell32_create_item_for_path(const WCHAR *path, const GUID &iid, void **out);   /* shell32_pidl.cpp */

namespace {

/* the path of a shell item, ours or anyone's (through its file system path) */
wstr item_path(IShellItem_ *si)
{
    if (!si || !tt_probe_com_iface(si, 6, true)) return wstr();
    tt::GuestScratch<WCHAR *> p_sc;
    if (!p_sc) return wstr();
    tt::UnwindUndo gs_undo(p_sc.heap ? (void *)p_sc.get() : nullptr, [](void *x) { if (x) tt_heap_free(x); });
    *p_sc.get() = nullptr;
    HRESULT hr;
    { tt::AppCall app; hr = si->GetDisplayName(0x80058000 /* SIGDN_FILESYSPATH */, p_sc.get()); }
    WCHAR *p = *p_sc.get();
    if (hr < 0 || !p) return wstr();
    std::u16string tmp;
    bool ok = tt_peek_guest_wstr(p, tmp);
    tt_CoTaskMemFree(p);
    return ok ? wstr((const WCHAR *)tmp.data(), tmp.size()) : wstr();
}

[[gnu::noinline]] WINAPI HRESULT item_out(const wstr &path, const GUID &iid, void **out, HRESULT bad_out = E_POINTER)
{
    void *it = nullptr;
    HRESULT hr = ::tt_shell32_create_item_for_path(path.c_str(), iid, &it);
    if (hr < 0) return hr;
    if (!tt::com_poke_ptr_ms(out, it)) {
        if (it) tt_com_release_safe_ms(it);
        return bad_out;
    }
    return hr;
}

}   /* namespace */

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

/* First concrete extension from a filter spec ("*.abc;*.def" -> "abc", "*." -> empty with suppress_defext=true). */
static wstr ofn_filter_ext(const wstr &spec, bool *suppress_defext = nullptr)
{
    if (suppress_defext) *suppress_defext = false;
    size_t e = spec.find(u';');
    wstr p = spec.substr(0, e == wstr::npos ? spec.size() : e);
    while (!p.empty() && p[0] == ' ') p.erase(0, 1);
    while (!p.empty() && p.back() == ' ') p.pop_back();
    size_t dot = p.find(u'.');
    if (dot == wstr::npos) return wstr();
    wstr ext = p.substr(dot + 1);
    if (ext.find_first_of((const WCHAR *)u"*?") != wstr::npos) return wstr();
    if (ext.empty() && suppress_defext) *suppress_defext = true;
    return ext;
}
static bool ends_with_ext_ci(const wstr &name, const wstr &ext)
{
    if (ext.empty() || name.size() <= ext.size()) return false;
    size_t pos = name.size() - ext.size() - 1;
    if (name[pos] != '.') return false;
    for (size_t i = 0; i < ext.size(); i++) {
        WCHAR a = name[pos + 1 + i], b = ext[i];
        if (a >= 'A' && a <= 'Z') a += 32;
        if (b >= 'A' && b <= 'Z') b += 32;
        if (a != b) return false;
    }
    return true;
}

/* ================================================================== GetOpenFileName / GetSaveFileName */

/* Named external-linkage namespace (avoids GCC -O2 IPA devirtualization on COM vtables). */
namespace comdlg_shell {
struct PROPERTYKEY_cd { GUID fmtid; DWORD pid; };
struct IPropertyStore_cd : tt::IUnknown {
    virtual HRESULT WINAPI GetCount(DWORD *cProps) = 0;
    virtual HRESULT WINAPI GetAt(DWORD iProp, PROPERTYKEY_cd *pkey) = 0;
    virtual HRESULT WINAPI GetValue(const PROPERTYKEY_cd *key, PROPVARIANT *pv) = 0;
    virtual HRESULT WINAPI SetValue(const PROPERTYKEY_cd *key, const PROPVARIANT *propvar) = 0;
    virtual HRESULT WINAPI Commit() = 0;
};
struct IShellItem2_cd : IShellItem_ {
    virtual HRESULT WINAPI GetPropertyStore(DWORD flags, const GUID &riid, void **ppv) = 0;
};
static constexpr GUID IID_IPropertyStore_cd = { 0x886D8EEB, 0x8CF2, 0x4446, { 0x8D, 0x02, 0xCD, 0xBA, 0x1D, 0xBD, 0xCF, 0x99 } };
static constexpr GUID IID_IShellItem2_cd    = { 0x7E9FB0D3, 0x919F, 0x4307, { 0xAB, 0x2E, 0x9B, 0x18, 0x60, 0x31, 0x0C, 0x93 } };

struct MinFolderView2_cd;
struct MinShellView_cd final : public tt::IUnknown {
    LONG refs = 1;
    HWND hwnd = nullptr;
    UINT view_mode = 1;
    UINT folder_flags = 0;
    wstr folder;
    explicit MinShellView_cd(wstr f = wstr()) : folder(std::move(f)) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        static constexpr GUID kIID_IShellView = { 0x000214e3, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (g == IID_IUnknown_cd || g == IID_IOleWindow_cd || g == kIID_IShellView) { AddRef(); return tt_com_qi_publish_ref(out, this, this); }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    virtual HRESULT WINAPI GetWindow(HWND *p) { if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), hwnd)) return E_POINTER; return hwnd ? S_OK : E_FAIL; }
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL) { return S_OK; }
    virtual HRESULT WINAPI TranslateAcceleratorSV(void *) { return S_FALSE; }
    virtual HRESULT WINAPI EnableModeless(BOOL) { return S_OK; }
    virtual HRESULT WINAPI UIActivate(UINT) { return S_OK; }
    virtual HRESULT WINAPI Refresh() { return S_OK; }
    virtual HRESULT WINAPI __attribute__((no_stack_protector)) CreateViewWindow(void *, const void *pfs, void *, void *, HWND *p) {
        if (p && !tt_mem_writable(p, sizeof *p)) return E_POINTER;
        UINT u[2] = {};
        bool have_pfs = pfs && tt_probe_peek_copy(u, pfs, sizeof u);
        if (p && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), hwnd)) return E_POINTER;
        if (have_pfs) {
            view_mode = u[0]; folder_flags = u[1];
        }
        return S_OK;
    }
    virtual HRESULT WINAPI DestroyViewWindow() { hwnd = nullptr; return S_OK; }
    virtual HRESULT WINAPI __attribute__((no_stack_protector)) GetCurrentInfo(void *pfs) {
        if (!pfs) return E_POINTER;
        UINT out[2] = { view_mode, folder_flags };
        return tt_poke_copy(pfs, out, sizeof out) ? S_OK : E_POINTER;
    }
    virtual HRESULT WINAPI AddPropertySheetPages(DWORD, void *, LPARAM) { return S_OK; }
    virtual HRESULT WINAPI SaveViewState() { return S_OK; }
    virtual HRESULT WINAPI SelectItem(const void *, UINT) { return S_OK; }
    virtual HRESULT WINAPI GetItemObject(UINT uItem, const GUID &iid, void **ppv);
};
struct MinShellBrowser_cd final : public tt::IUnknown {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    HWND hwnd = nullptr;
    wstr status;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        static constexpr GUID kIID_IShellBrowser = { 0x000214e2, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        if (g == IID_IUnknown_cd || g == IID_IOleWindow_cd || g == kIID_IShellBrowser) { return tt_com_qi_publish(out, this) ? S_OK : E_POINTER; }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return 2; }
    ULONG WINAPI Release() override { return 1; }
    virtual HRESULT WINAPI GetWindow(HWND *p) { if (!p) return E_POINTER; HWND h = tt::locked_copy(mu, hwnd); if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(p), h)) return E_POINTER; return h ? S_OK : E_FAIL; }
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL) { return S_OK; }
    virtual HRESULT WINAPI InsertMenusSB(HANDLE, void *) { return E_NOTIMPL; }
    virtual HRESULT WINAPI SetMenuSB(HANDLE, HANDLE, HWND) { return E_NOTIMPL; }
    virtual HRESULT WINAPI RemoveMenusSB(HANDLE) { return E_NOTIMPL; }
    virtual HRESULT WINAPI SetStatusTextSB(const WCHAR *s) {
        wstr tmp;
        if (s) {
            std::u16string snap;
            bool oom = false;
            if (tt_peek_guest_wstr(s, snap, false, &oom)) {
                if (!snap.empty()) {
                    if (!tt::try_str_reset_resize(tmp, snap.size())) return E_OUTOFMEMORY;
                    memcpy(&tmp[0], snap.data(), snap.size() * sizeof(WCHAR));
                }
            } else if (oom) {
                return E_OUTOFMEMORY;
            }
        }
        tt::SysvScopedLock l(mu);
        status = std::move(tmp);
        return S_OK;
    }
    virtual HRESULT WINAPI EnableModelessSB(BOOL) { return S_OK; }
    virtual HRESULT WINAPI TranslateAcceleratorSB(void *, WORD) { return S_FALSE; }
    virtual HRESULT WINAPI BrowseObject(const void *, UINT) { return S_OK; }
    virtual HRESULT WINAPI __attribute__((no_stack_protector)) GetViewStateStream(DWORD, void **ppStrm) {
        if (!tt::com_clear(ppStrm)) return E_POINTER;
        auto fn = (HRESULT (WINAPI *)(HANDLE, BOOL, void **))tt_builtin_lookup("ole32", "CreateStreamOnHGlobal");
        if (!fn) return E_FAIL;
        void *strm = nullptr;
        HRESULT hr = fn(nullptr, TRUE, &strm);
        if (hr < 0) return hr;
        return tt::com_publish_guest_owned(ppStrm, static_cast<tt::IUnknown *>(strm));
    }
    virtual HRESULT WINAPI GetControlWindow(UINT, HWND *p) { if (!tt::com_clear(p)) return E_POINTER; return E_FAIL; }
    virtual HRESULT WINAPI SendControlMsg(UINT, UINT, WPARAM, LPARAM, LRESULT *r) {
        static_assert(sizeof(LRESULT) == sizeof(void *));
        if (r) (void)tt::com_poke_ptr_ms(reinterpret_cast<void **>(r), nullptr);
        return S_OK;
    }
    virtual HRESULT WINAPI QueryActiveShellView(void **ppshv) {
        if (!tt::com_clear(ppshv)) return E_POINTER;
        MinShellView_cd *v = new (std::nothrow) MinShellView_cd();
        return tt::com_publish_owned(ppshv, v);
    }
    virtual HRESULT WINAPI OnViewWindowActive(void *) { return S_OK; }
    virtual HRESULT WINAPI SetToolbarItems(void *, UINT, UINT) { return S_OK; }
};
struct MinFolderView2_cd final : public tt::IUnknown {
    struct SortCol { GUID fmtid; DWORD pid; int direction; };
    static_assert(sizeof(SortCol) == sizeof(GUID) + sizeof(DWORD) + sizeof(int), "SortCol padding");
    LONG refs = 1;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    wstr folder;
    UINT view_mode = 1;
    int icon_size = 32;
    DWORD folder_flags = 0;
    GUID group_fmtid = {};
    DWORD group_pid = 0;
    BOOL group_asc = TRUE;
    UINT group_subset = 0;
    int focused = -1;
    int marked = -1;
    std::vector<int> selected;
    std::vector<SortCol> sort_cols;
    std::map<int, wstr> texts;
    bool scanned = false;
    std::vector<wstr> entries;
    explicit MinFolderView2_cd(wstr f) : folder(std::move(f)) {}
    ~MinFolderView2_cd() { pthread_mutex_destroy(&mu); }
    void ensure_entries() {
        wstr dir;
        {
            tt::SysvScopedLock l(mu);
            if (scanned) return;
            dir = folder;
        }
        std::vector<wstr> found;
        if (!dir.empty()) {
            wstr pat = dir;
            if (pat.back() != '\\' && pat.back() != '/') pat.push_back('\\');
            pat.push_back('*');
            struct Wfd { DWORD attr; DWORD ct[2], at[2], wt[2]; DWORD szh, szl, r0, r1; WCHAR name[260]; WCHAR alt[14]; } fd{};
            static_assert(sizeof(Wfd) == 592 && offsetof(Wfd, name) == 44);
            auto fff = (HANDLE (WINAPI *)(const WCHAR *, void *))tt_builtin_lookup("kernel32", "FindFirstFileW");
            auto fnf = (BOOL (WINAPI *)(HANDLE, void *))tt_builtin_lookup("kernel32", "FindNextFileW");
            auto fc = (BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "FindClose");
            if (fff && fnf && fc) {
                HANDLE h = fff(pat.c_str(), &fd);
                if (h != (HANDLE)(intptr_t)-1 && h) {
                    do {
                        if (fd.name[0] == '.' && (fd.name[1] == 0 || (fd.name[1] == '.' && fd.name[2] == 0))) continue;
                        wstr full = dir;
                        if (full.back() != '\\' && full.back() != '/') full.push_back('\\');
                        full += fd.name;
                        found.push_back(std::move(full));
                    } while (fnf(h, &fd));
                    fc(h);
                }
            }
        }
        tt::SysvScopedLock l(mu);
        if (!scanned) {
            entries = std::move(found);
            scanned = true;
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown_cd || g == IID_IFolderView_cd || g == IID_IFolderView2_cd) {
            AddRef(); return tt_com_qi_publish_ref(out, this, this);
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    /* IFolderView */
    virtual HRESULT WINAPI GetCurrentViewMode(UINT *m) { if (!m) return E_POINTER; UINT v = tt::locked_copy(mu, view_mode); return tt::com_poke_u32_ms(m, v) ? S_OK : E_POINTER; }
    virtual HRESULT WINAPI SetCurrentViewMode(UINT m) { tt::ScopedLock l(mu); view_mode = m; return S_OK; }
    virtual HRESULT WINAPI GetFolder(const GUID &riid, void **ppv) {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(riid), &g)) return E_INVALIDARG;
        wstr f;
        { tt::SysvScopedLock l(mu); f = folder; }
        if (f.empty()) return E_FAIL;
        return item_out(f, g, ppv);
    }
    virtual HRESULT WINAPI Item(int idx, void **ppidl) {
        if (!tt::com_clear(ppidl)) return E_POINTER;
        ensure_entries();
        wstr path;
        {
            tt::SysvScopedLock l(mu);
            if (idx < 0 || (size_t)idx >= entries.size()) return E_INVALIDARG;
            if (!tt::try_str_reserve(path, entries[(size_t)idx].size())) return E_OUTOFMEMORY;
            path = entries[(size_t)idx];
        }
        auto ilc = (void *(WINAPI *)(const WCHAR *))CDLG_API("shell32", "ILCreateFromPathW");
        if (!ilc) return E_FAIL;
        void *pidl = ilc(path.c_str());
        if (!pidl) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(ppidl, pidl)) { tt_CoTaskMemFree(pidl); return E_POINTER; }
        return S_OK;
    }
    virtual HRESULT WINAPI ItemCount(UINT flags, int *n) {
        if (!n || !tt_mem_writable(n, sizeof *n)) return E_POINTER;
        ensure_entries();
        int cnt = 0;
        {
            tt::SysvScopedLock l(mu);
            cnt = ((flags & 0xF) == 1 /* SVGIO_SELECTION */) ? (int)selected.size() : (int)entries.size();
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), (uint32_t)cnt) ? S_OK : E_POINTER;
    }
    virtual HRESULT WINAPI Items(UINT flags, const GUID &riid, void **ppv) {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(riid), &g)) return E_INVALIDARG;
        ensure_entries();
        std::vector<wstr> paths;
        {
            tt::SysvScopedLock l(mu);
            if ((flags & 0xF) == 1 /* SVGIO_SELECTION */) {
                for (int idx : selected) {
                    if (idx >= 0 && (size_t)idx < entries.size()) {
                        const wstr &src = entries[(size_t)idx];
                        wstr copy;
                        if (!tt::try_str_reserve(copy, src.size()) || !tt::try_vec_grow(paths, paths.size() + 1u))
                            return E_OUTOFMEMORY;
                        copy.assign(src);
                        paths.push_back(std::move(copy));
                    }
                }
            } else {
                if (!tt::try_vec_grow(paths, entries.size())) return E_OUTOFMEMORY;
                for (const wstr &src : entries) {
                    wstr copy;
                    if (!tt::try_str_reserve(copy, src.size())) return E_OUTOFMEMORY;
                    copy.assign(src);
                    paths.push_back(std::move(copy));
                }
            }
        }
        auto *arr = (tt::IUnknown *)::tt_shell32_array_for_paths(paths);
        if (!arr) return E_OUTOFMEMORY;
        HRESULT hr = arr->QueryInterface(g, ppv);
        arr->Release();
        return hr;
    }
    virtual HRESULT WINAPI GetSelectionMarkedItem(int *i) { if (!i) return E_POINTER; int v = tt::locked_copy(mu, marked); if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(i), (uint32_t)v)) return E_POINTER; return v >= 0 ? S_OK : E_FAIL; }
    virtual HRESULT WINAPI GetFocusedItem(int *i) { if (!i) return E_POINTER; int v = tt::locked_copy(mu, focused); if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(i), (uint32_t)v)) return E_POINTER; return v >= 0 ? S_OK : E_FAIL; }
    virtual HRESULT WINAPI GetItemPosition(const void *pidl, void *ppt) {
        if (!pidl || !ppt || !tt_poke_zero(ppt, sizeof(LONG) * 2)) return E_INVALIDARG;
        return S_OK;
    }
    virtual HRESULT WINAPI __attribute__((no_stack_protector)) GetSpacing(void *ppt) {
        if (!ppt) return E_POINTER;
        int isz;
        { tt::ScopedLock l(mu); isz = icon_size; }
        LONG pt[2] = { isz + 43, isz + 43 };
        return tt_poke_copy(ppt, pt, sizeof pt) ? S_OK : E_POINTER;
    }
    virtual HRESULT WINAPI GetDefaultSpacing(void *ppt) {
        static constexpr LONG pt[2] = { 75, 75 };
        return (ppt && tt_poke_copy(ppt, pt, sizeof pt)) ? S_OK : E_POINTER;
    }
    virtual HRESULT WINAPI GetAutoArrange() { return S_FALSE; }
    virtual HRESULT WINAPI SelectItem(int idx, DWORD flags) {
        ensure_entries();
        tt::SysvScopedLock l(mu);
        if (flags & 0x00000004 /* SVSI_DESELECTOTHERS */) selected.clear();
        if (idx >= 0 && (size_t)idx < entries.size()) {
            if (flags & 0x00000001 /* SVSI_SELECT */) {
                bool dup = false;
                for (int s : selected) if (s == idx) { dup = true; break; }
                if (!dup) {
                    if (!tt::try_vec_grow(selected, selected.size() + 1u)) return E_OUTOFMEMORY;
                    selected.push_back(idx);
                }
                marked = idx;
            }
            if (flags & 0x00000010 /* SVSI_FOCUSED */) focused = idx;
        }
        return S_OK;
    }
    virtual HRESULT WINAPI SelectAndPositionItems(UINT cidl, const void **apidl, void *, DWORD flags) {
        size_t bytes = 0;
        if (cidl && (!apidl || !tt::checked_mul((size_t)cidl, sizeof(void *), &bytes) || !tt_mem_readable(apidl, bytes))) return E_INVALIDARG;
        if (flags & 0x00000004 /* SVSI_DESELECTOTHERS */) { tt::ScopedLock l(mu); selected.clear(); }
        return S_OK;
    }
    /* IFolderView2 */
    virtual HRESULT WINAPI __attribute__((no_stack_protector)) SetGroupBy(const void *key, BOOL asc) {
        struct GroupKey { GUID fmtid; DWORD pid; } k{};
        static_assert(sizeof(GroupKey) == sizeof(GUID) + sizeof(DWORD), "GroupKey padding");
        if (!key || !tt_peek_copy(&k, key, sizeof k)) return E_INVALIDARG;
        tt::ScopedLock l(mu);
        group_fmtid = k.fmtid;
        group_pid = k.pid;
        group_asc = asc ? TRUE : FALSE;
        return S_OK;
    }
    virtual HRESULT WINAPI __attribute__((no_stack_protector)) GetGroupBy(void *key, BOOL *asc) {
        struct GroupKey { GUID fmtid; DWORD pid; } k{};
        static_assert(sizeof(GroupKey) == sizeof(GUID) + sizeof(DWORD), "GroupKey padding");
        if (key && !tt_mem_writable(key, sizeof k)) return E_POINTER;
        if (asc && !tt_mem_writable(asc, sizeof *asc)) return E_POINTER;
        BOOL ga = TRUE;
        { tt::ScopedLock l(mu); k.fmtid = group_fmtid; k.pid = group_pid; ga = group_asc; }
        if (key && !tt_poke_copy(key, &k, sizeof k)) return E_POINTER;
        if (asc && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(asc), (uint32_t)ga)) return E_POINTER;
        return S_OK;
    }
    virtual HRESULT WINAPI SetViewProperty(const void *pidl, const void *propkey, const void *pv) {
        if (!pidl || !propkey || !pv) return E_INVALIDARG;
        return S_OK;
    }
    virtual HRESULT WINAPI GetViewProperty(const void *pidl, const void *propkey, void *pv) {
        if (!pidl || !propkey || !pv || !tt_poke_zero(pv, TT_64 ? 24 : 16)) return E_INVALIDARG;
        return S_OK;
    }
    virtual HRESULT WINAPI SetTileViewProperties(const void *pidl, const WCHAR *) { return pidl ? S_OK : E_INVALIDARG; }
    virtual HRESULT WINAPI SetExtendedTileViewProperties(const void *pidl, const WCHAR *) { return pidl ? S_OK : E_INVALIDARG; }
    virtual HRESULT WINAPI SetText(int type, const WCHAR *text) {
        bool has = false;
        wstr tmp;
        if (text) {
            std::u16string snap;
            bool oom = false;
            if (tt_peek_guest_wstr(text, snap, false, &oom)) {
                if (!snap.empty()) {
                    if (!tt::try_str_reset_resize(tmp, snap.size())) return E_OUTOFMEMORY;
                    memcpy(&tmp[0], snap.data(), snap.size() * sizeof(WCHAR));
                }
                has = true;
            } else if (oom) {
                return E_OUTOFMEMORY;
            }
        }
        tt::SysvScopedLock l(mu);
        if (has) {
            auto it = texts.find(type);
            if (it != texts.end()) {
                it->second = std::move(tmp);
            } else {
                if (!tt::try_alloc_probe(sizeof(std::pair<const int, wstr>) + 64u)) return E_OUTOFMEMORY;
                texts.emplace(type, std::move(tmp));
            }
        }
        else texts.erase(type);
        return S_OK;
    }
    virtual HRESULT WINAPI SetCurrentFolderFlags(DWORD mask, DWORD flags) { tt::ScopedLock l(mu); folder_flags = (folder_flags & ~mask) | (flags & mask); return S_OK; }
    virtual HRESULT WINAPI GetCurrentFolderFlags(DWORD *f) { if (!f) return E_POINTER; DWORD v = tt::locked_copy(mu, folder_flags); return tt::com_poke_u32_ms(f, v) ? S_OK : E_POINTER; }
    virtual HRESULT WINAPI GetSortColumnCount(int *c) { if (!c) return E_POINTER; int cnt; { tt::ScopedLock l(mu); cnt = (int)sort_cols.size(); } return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), (uint32_t)cnt) ? S_OK : E_POINTER; }
    virtual HRESULT WINAPI SetSortColumns(const void *cols, int count) {
        if (count < 0) return E_INVALIDARG;
        size_t bytes = 0;
        if (count > 0 && (!cols || !tt::checked_mul((size_t)count, sizeof(SortCol), &bytes) || !tt_mem_readable(cols, bytes))) return E_INVALIDARG;
        std::vector<SortCol> tmp;
        if (count > 0) {
            if (!tt::try_vec_grow(tmp, (size_t)count)) return E_OUTOFMEMORY;
            tmp.resize((size_t)count);
            if (!tt_peek_copy(tmp.data(), cols, bytes)) return E_INVALIDARG;
        }
        tt::SysvScopedLock l(mu);
        sort_cols = std::move(tmp);
        return S_OK;
    }
    virtual HRESULT WINAPI GetSortColumns(void *cols, int count) {
        if (count < 0) return E_INVALIDARG;
        size_t bytes = 0;
        if (count > 0 && (!cols || !tt::checked_mul((size_t)count, sizeof(SortCol), &bytes) || !tt_mem_writable(cols, bytes))) return E_INVALIDARG;
        std::vector<SortCol> snap;
        {
            tt::SysvScopedLock l(mu);
            int n = std::min<int>(count, (int)sort_cols.size());
            if (n > 0) {
                if (!tt::try_vec_grow(snap, (size_t)n)) return E_OUTOFMEMORY;
                snap.assign(sort_cols.begin(), sort_cols.begin() + n);
            }
        }
        if (!snap.empty() && !tt_poke_copy(cols, snap.data(), sizeof(SortCol) * snap.size())) return E_INVALIDARG;
        return S_OK;
    }
    virtual HRESULT WINAPI GetItem(int idx, const GUID &riid, void **ppv) {
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(riid), &g)) return E_INVALIDARG;
        ensure_entries();
        wstr path;
        {
            tt::SysvScopedLock l(mu);
            if (idx < 0 || (size_t)idx >= entries.size()) return E_INVALIDARG;
            if (!tt::try_str_reserve(path, entries[(size_t)idx].size())) return E_OUTOFMEMORY;
            path = entries[(size_t)idx];
        }
        return item_out(path, g, ppv);
    }
    virtual HRESULT WINAPI GetVisibleItem(int start, BOOL prev, int *i) {
        if (!i || !tt_mem_writable(i, sizeof *i)) return E_POINTER;
        ensure_entries();
        int n = 0;
        { tt::ScopedLock l(mu); n = (int)entries.size(); }
        int next = prev ? (start - 1) : (start + 1);
        int out = (next >= 0 && next < n) ? next : -1;
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(i), (uint32_t)out)) return E_POINTER;
        return out >= 0 ? S_OK : E_FAIL;
    }
    virtual HRESULT WINAPI GetSelectedItem(int start, int *i) {
        if (!i) return E_POINTER;
        int found = -1;
        {
            tt::ScopedLock l(mu);
            for (int idx : selected) if (idx > start) { found = idx; break; }
        }
        if (!tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(i), (uint32_t)found)) return E_POINTER;
        return found >= 0 ? S_OK : E_FAIL;
    }
    virtual HRESULT WINAPI GetSelection(BOOL none_implies_folder, void **array) {
        if (!tt::com_clear(array)) return E_POINTER;
        ensure_entries();
        std::vector<wstr> paths;
        {
            tt::SysvScopedLock l(mu);
            if (!selected.empty()) {
                for (int idx : selected) {
                    if (idx >= 0 && (size_t)idx < entries.size()) {
                        const wstr &src = entries[(size_t)idx];
                        wstr copy;
                        if (!tt::try_str_reserve(copy, src.size()) || !tt::try_vec_grow(paths, paths.size() + 1u))
                            return E_OUTOFMEMORY;
                        copy.assign(src);
                        paths.push_back(std::move(copy));
                    }
                }
            } else if (none_implies_folder && !folder.empty()) {
                wstr copy;
                if (!tt::try_str_reserve(copy, folder.size()) || !tt::try_vec_grow(paths, paths.size() + 1u))
                    return E_OUTOFMEMORY;
                copy.assign(folder);
                paths.push_back(std::move(copy));
            } else {
                return E_FAIL;
            }
        }
        void *arr = ::tt_shell32_array_for_paths(paths);
        return tt::com_publish_owned(array, static_cast<tt::IUnknown *>(arr));
    }
    virtual HRESULT WINAPI GetSelectionState(const void *, DWORD *f) { return tt::com_poke_u32_ms(f, 0) ? S_OK : E_POINTER; }
    virtual HRESULT WINAPI InvokeVerbOnSelection(const char *) { tt::ScopedLock l(mu); return selected.empty() ? S_FALSE : S_OK; }
    virtual HRESULT WINAPI SetViewModeAndIconSize(int mode, int size) {
        tt::ScopedLock l(mu);
        if (mode >= 0) view_mode = (UINT)mode;
        if (size > 0) icon_size = size;
        return S_OK;
    }
    virtual HRESULT WINAPI GetViewModeAndIconSize(int *mode, int *size) {
        if (mode && !tt_mem_writable(mode, sizeof *mode)) return E_POINTER;
        if (size && !tt_mem_writable(size, sizeof *size)) return E_POINTER;
        int m = 0, s = 0;
        { tt::ScopedLock l(mu); m = (int)view_mode; s = icon_size; }
        if (mode && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(mode), (uint32_t)m)) return E_POINTER;
        if (size && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(size), (uint32_t)s)) return E_POINTER;
        return S_OK;
    }
    virtual HRESULT WINAPI SetGroupSubsetCount(UINT rows) { tt::ScopedLock l(mu); group_subset = rows; return S_OK; }
    virtual HRESULT WINAPI GetGroupSubsetCount(UINT *rows) { if (!rows) return E_POINTER; UINT v = tt::locked_copy(mu, group_subset); return tt::com_poke_u32_ms(rows, v) ? S_OK : E_POINTER; }
    virtual HRESULT WINAPI SetRedraw(BOOL) { return S_OK; }
    virtual HRESULT WINAPI IsMoveInSameFolder() { return S_FALSE; }
    virtual HRESULT WINAPI DoRename() { return S_FALSE; }
};
inline HRESULT WINAPI MinShellView_cd::GetItemObject(UINT uItem, const GUID &iid, void **ppv) {
    if (!tt::com_clear(ppv)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
    if ((uItem & 0xF) != 0 /* SVGIO_BACKGROUND */) return E_FAIL;
    auto *fv = new (std::nothrow) MinFolderView2_cd(folder);
    if (!fv) return E_OUTOFMEMORY;
    HRESULT hr = fv->QueryInterface(g, ppv);
    fv->Release();
    return hr;
}
}   /* namespace comdlg_shell */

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
enum : DWORD { OFN_NOCHANGEDIR = 0x8, OFN_ALLOWMULTISELECT = 0x200, OFN_ENABLEHOOK = 0x20, OFN_OVERWRITEPROMPT = 0x2, OFN_ENABLETEMPLATE = 0x40, OFN_ENABLETEMPLATEHANDLE = 0x80, OFN_EXPLORER = 0x80000, OFN_ENABLESIZING = 0x800000 };
enum : DWORD { CDERR_DIALOGFAILURE = 0xFFFF, CDERR_STRUCTSIZE = 1, CDERR_INITIALIZATION = 2, CDERR_NOHINSTANCE = 4, CDERR_FINDRESFAILURE = 6, CDERR_NOHOOK = 0xB, FNERR_BUFFERTOOSMALL = 0x3003, FNERR_INVALIDFILENAME = 0x3002 };
__thread DWORD dlg_error;

struct OfnHeadlessState {
    LONG refs = 1;
    OFN *ofn = nullptr;
    DWORD flags = 0;
    bool wide = true;
    bool done = false;
    bool ok = false;
    bool destroyed = false;
    bool ole_inited = false;
    HWND host = nullptr;
    HWND child = nullptr;
    HWND edit = nullptr;
    HWND cmb1 = nullptr;
    UINT msg_fileok = 0;
    int min_w = 400, min_h = 300;
    int last_cw = 0, last_ch = 0;
    wstr folder;
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_DELETE_THIS(); }
};
static uint64_t g_ofn_saved_delta = 0;

static void ofn_headless_unwind(void *p)
{
    auto *st = static_cast<OfnHeadlessState *>(p);
    st->ofn = nullptr;
    HWND w = st->host;
    st->host = nullptr;
    if (w) {
        if (auto swl = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))CDLG_API("user32", "SetWindowLongPtrW")) {
            if (auto *owned = (OfnHeadlessState *)swl(w, -21 /* GWLP_USERDATA */, 0))
                owned->release();
        }
        if (!st->destroyed) {
            if (auto dw = (BOOL (WINAPI *)(HWND))CDLG_API("user32", "DestroyWindow"))
                dw(w);
        }
    }
    if (st->ole_inited) {
        st->ole_inited = false;
        if (auto ou = (void (WINAPI *)(void))CDLG_API("ole32", "OleUninitialize"))
            ou();
    }
    st->release();
}

template <class T> struct StatePin {
    T *s;
    tt::UnwindUndo guard;
    __attribute__((always_inline)) explicit StatePin(T *p)
        : s(p), guard(nullptr, [](void *x) { if (x) static_cast<T *>(x)->release(); })
    { s->addref(); guard.held(s); }
    __attribute__((always_inline)) ~StatePin() { guard.end(); s->release(); }
    StatePin(const StatePin &) = delete;
    StatePin &operator=(const StatePin &) = delete;
};

static comdlg_shell::MinShellBrowser_cd *g_min_shell_browser = nullptr;
static pthread_mutex_t g_min_shell_browser_mu = PTHREAD_MUTEX_INITIALIZER;
static comdlg_shell::MinShellBrowser_cd *min_shell_browser_get()
{
    auto *p = __atomic_load_n(&g_min_shell_browser, __ATOMIC_ACQUIRE);
    if (__builtin_expect(p != nullptr, 1)) return p;
    tt::SysvScopedLock l(g_min_shell_browser_mu);
    p = g_min_shell_browser;
    if (!p) {
        void *mem = tt_heap_alloc(sizeof(comdlg_shell::MinShellBrowser_cd), false);
        if (mem) {
            p = new (mem) comdlg_shell::MinShellBrowser_cd();
            __atomic_store_n(&g_min_shell_browser, p, __ATOMIC_RELEASE);
        }
    }
    return p;
}
struct OfnNotifyCd { HWND from; UINT_PTR id; UINT code; OFN *lpOFN; void *pszFiles; };

static LRESULT WINAPI ofn_headless_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    auto gwl = (LONG_PTR (WINAPI *)(HWND, int))CDLG_API("user32", "GetWindowLongPtrW");
    auto swl = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))CDLG_API("user32", "SetWindowLongPtrW");
    auto def = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))CDLG_API("user32", "DefWindowProcW");
    auto gdi = (HWND (WINAPI *)(HWND, int))CDLG_API("user32", "GetDlgItem");
    auto swta = (BOOL (WINAPI *)(HWND, const char *))CDLG_API("user32", "SetWindowTextA");
    auto swtw = (BOOL (WINAPI *)(HWND, const WCHAR *))CDLG_API("user32", "SetWindowTextW");
    if (msg == 0x0082 /* WM_NCDESTROY */ && swl) {
        if (auto *owned = (OfnHeadlessState *)swl(hwnd, -21 /* GWLP_USERDATA */, 0)) {
            owned->destroyed = true;
            if (!owned->done) { owned->done = true; owned->ok = false; }
            owned->release();
        }
        return def ? def(hwnd, msg, wp, lp) : 0;
    }
    tt_undo_left();
    OfnHeadlessState *st = gwl ? (OfnHeadlessState *)gwl(hwnd, -21 /* GWLP_USERDATA */) : nullptr;
    if (st) {
        StatePin<OfnHeadlessState> pin(st);
        if (msg == 0x0024 /* WM_GETMINMAXINFO */ && lp && (st->flags & OFN_ENABLESIZING)) {
            if (!tt_mem_writable((void *)lp, 10 * sizeof(LONG))) return 0;
            LONG pt[2] = { st->min_w, st->min_h };
            tt_poke_copy((LONG *)lp + 6, pt, sizeof pt);
            return 0;
        }
        if (msg == 0x0005 /* WM_SIZE */ && (st->flags & OFN_ENABLESIZING) && st->last_cw > 0) {
            int cw = (int)(short)(lp & 0xFFFFu), ch = (int)(short)((lp >> 16) & 0xFFFFu);
            int dx = cw - st->last_cw, dy = ch - st->last_ch;
            st->last_cw = cw; st->last_ch = ch;
            if (dx || dy) {
                struct RectCd { LONG left, top, right, bottom; };
                auto gwr = (BOOL (WINAPI *)(HWND, RectCd *))CDLG_API("user32", "GetWindowRect");
                auto mwp = (int (WINAPI *)(HWND, HWND, void *, UINT))CDLG_API("user32", "MapWindowPoints");
                auto swp = (BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT))CDLG_API("user32", "SetWindowPos");
                HWND ctrls[2] = { st->edit, st->cmb1 };
                for (HWND c : ctrls) {
                    if (!c || !gwr || !mwp || !swp) continue;
                    RectCd rc = {};
                    gwr(c, &rc);
                    mwp(nullptr, hwnd, &rc, 2);
                    swp(c, nullptr, rc.left, rc.top + dy, (rc.right - rc.left) + dx, rc.bottom - rc.top, 0x0014 /* SWP_NOZORDER|SWP_NOACTIVATE */);
                }
            }
            return 0;
        }
        if (msg == 0x0400 + 7 /* WM_GETISHELLBROWSER */) return (LRESULT)min_shell_browser_get();
        if (msg == 0x0400 + 102 /* CDM_GETFOLDERPATH */) {
            if (st->wide) {
                size_t need = st->folder.size() + 1;
                if (lp && wp >= need) {
                    size_t bytes = 0;
                    if (!tt::checked_mul(need, sizeof(WCHAR), &bytes) || !tt_poke_copy((void *)lp, st->folder.c_str(), bytes)) return -1;
                }
                return (LRESULT)need;
            }
            std::string a = to_a(st->folder.c_str());
            size_t need = a.size() + 1;
            if (lp && wp >= need) {
                if (!tt_poke_copy((void *)lp, a.c_str(), need)) return -1;
            }
            return (LRESULT)need;
        }
        if (msg == 0x0400 + 103 /* CDM_GETFOLDERIDLIST */) {
            void *pidl = !st->folder.empty() ? pidl_for(st->folder) : nullptr;
            if (!pidl) return -1;
            UINT cb = pidl_size(pidl);
            if (lp && wp >= cb) {
                if (!tt_poke_copy((void *)lp, pidl, cb)) { tt_CoTaskMemFree(pidl); return -1; }
            }
            tt_CoTaskMemFree(pidl);
            return (LRESULT)cb;
        }
        if (msg == 0x0400 + 104 /* CDM_SETCONTROLTEXT */) {
            int cid = (int)wp;
            HWND c = gdi ? gdi(hwnd, cid) : nullptr;
            if (!c && cid == 0x0480 /* edt1 */ && gdi) c = gdi(hwnd, 0x047c /* cmb13 */);
            if (c && lp) {
                if (st->wide) { if (swtw) swtw(c, (const WCHAR *)lp); }
                else { if (swta) swta(c, (const char *)lp); }
            }
            return 0;
        }
        if (msg == 0x0111 /* WM_COMMAND */) {
            WORD id = (WORD)(wp & 0xFFFFu);
            if (id == 1 /* IDOK */) {
                bool refused = false;
                if (st->child && st->ofn) {
                    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
                    auto sm = st->wide ? (sm_t)CDLG_API("user32", "SendMessageW") : (sm_t)CDLG_API("user32", "SendMessageA");
                    if (sm) {
                        tt::GuestScratch<OfnNotifyCd> ofn_nm;
                        if (ofn_nm) {
                            tt::UnwindUndo ofn_nm_u(ofn_nm.heap ? (void *)ofn_nm.get() : nullptr, tt_heap_free);
                            *ofn_nm.get() = { hwnd, 0, (UINT)-606 /* CDN_FILEOK */, st->ofn, nullptr };
                            if (sm(st->child, 0x004E /* WM_NOTIFY */, 0, (LPARAM)ofn_nm.get())) refused = true;
                        }
                        if (!refused && st->msg_fileok && sm(st->child, st->msg_fileok, 0, (LPARAM)st->ofn)) refused = true;
                    }
                }
                if (!refused) { st->done = true; st->ok = true; }
                return 0;
            }
            if (id == 2 /* IDCANCEL */) { st->done = true; st->ok = false; return 0; }
        } else if (msg == 0x0010 /* WM_CLOSE */) {
            st->done = true; st->ok = false; return 0;
        } else if (msg == 0x0002 /* WM_DESTROY */) {
            st->destroyed = true;
            if (!st->done) { st->done = true; st->ok = false; }
        }
    }
    return def ? def(hwnd, msg, wp, lp) : 0;
}
TT_IMAGE_PROCS("user32", wndproc_ofn_headless_u32, (void *)ofn_headless_wndproc)
TT_IMAGE_PROCS("comdlg32", wndproc_ofn_headless, (void *)ofn_headless_wndproc)

wstr str_in(const void *p, bool wide)
{
    if (!p) return wstr();
    if (wide) {
        std::u16string tmp;
        return tt_peek_guest_wstr((const WCHAR *)p, tmp) ? wstr((const WCHAR *)tmp.data(), tmp.size()) : wstr();
    }
    std::string tmp;
    return tt_peek_guest_astr((const char *)p, tmp) ? to_wa(tmp) : wstr();
}
/* Fallible guest string copy (returns 1 ok, 0 invalid/unreadable, -1 OOM) */
static int try_peek_wstr_c(const WCHAR *p, wstr &dst, bool allow_null, size_t *out_len = nullptr)
{
    dst.clear();
    if (out_len) *out_len = 0;
    std::u16string tmp;
    bool oom = false;
    if (!tt_peek_guest_wstr(p, tmp, allow_null, &oom)) return oom ? -1 : 0;
    if (!tmp.empty()) {
        if (!tt::try_str_reset_resize(dst, tmp.size())) return -1;
        memcpy(&dst[0], tmp.data(), tmp.size() * sizeof(WCHAR));
    }
    if (out_len) *out_len = tmp.size();
    return 1;
}
static int try_peek_astr_c(const char *p, std::string &dst, size_t *out_len = nullptr)
{
    if (out_len) *out_len = 0;
    bool oom = false;
    if (!tt_peek_guest_astr(p, dst, false, &oom)) return oom ? -1 : 0;
    if (out_len) *out_len = dst.size();
    return 1;
}
/* "Name\0spec\0Name\0spec\0\0" */
std::vector<std::pair<wstr, wstr>> filter_pairs(const void *p, bool wide)
{
    std::vector<std::pair<wstr, wstr>> out;
    if (!p) return out;
    if (wide) {
        const WCHAR *s = (const WCHAR *)p;
        for (;;) {
            WCHAR ch = 0;
            if (!tt_peek_copy(&ch, s, sizeof(ch)) || !ch) break;
            wstr n, sp;
            size_t n1 = 0, n2 = 0;
            if (try_peek_wstr_c(s, n, false, &n1) <= 0) break;
            s += n1 + 1;
            if (!tt_peek_copy(&ch, s, sizeof(ch)) || !ch) break;
            if (try_peek_wstr_c(s, sp, false, &n2) <= 0) break;
            s += n2 + 1;
            if (!tt::try_vec_grow(out, out.size() + 1)) break;
            out.push_back({ std::move(n), std::move(sp) });
        }
    } else {
        const char *s = (const char *)p;
        for (;;) {
            char ch = 0;
            if (!tt_peek_copy(&ch, s, 1) || !ch) break;
            std::string n, sp;
            size_t n1 = 0, n2 = 0;
            if (try_peek_astr_c(s, n, &n1) <= 0) break;
            s += n1 + 1;
            if (!tt_peek_copy(&ch, s, 1) || !ch) break;
            if (try_peek_astr_c(s, sp, &n2) <= 0) break;
            s += n2 + 1;
            if (!tt::try_vec_grow(out, out.size() + 1)) break;
            out.push_back({ to_wa(n), to_wa(sp) });
        }
    }
    return out;
}
/* writes a wide or ANSI string with its terminator; false if it does not fit in n characters */
bool str_out(void *buf, DWORD n, const wstr &s, bool wide, size_t *written)
{
    if (!buf || !n) return false;
    if (wide) {
        size_t bytes = 0;
        if (s.size() + 1 > n || !tt::checked_mul(s.size() + 1, sizeof(WCHAR), &bytes) || !tt_poke_copy(buf, s.c_str(), bytes)) return false;
        if (written) *written = s.size();
        return true;
    }
    std::string a = to_a(s.c_str());
    if (a.size() + 1 > n || !tt_poke_copy(buf, a.c_str(), a.size() + 1)) return false;
    if (written) *written = a.size();
    return true;
}

BOOL file_dialog_headless(OFN *o, const OFN &snap, DWORD struct_sz, bool save, bool wide, const std::vector<std::pair<wstr, wstr>> &pairs, const wstr &start_dir, const wstr &initial)
{
    typedef WORD (WINAPI *reg_t)(const void *);
    typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, void *);
    typedef BOOL (WINAPI *dw_t)(HWND);
    typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
    typedef BOOL (WINAPI *pm_t)(void *, HWND, UINT, UINT, UINT);
    typedef BOOL (WINAPI *tm_t)(const void *);
    typedef LRESULT (WINAPI *dm_t)(const void *);
    typedef DWORD (WINAPI *mwmo_t)(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
    typedef DWORD (WINAPI *gtc_t)(void);
    typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
    typedef UINT (WINAPI *rwma_t)(const char *);
    typedef UINT (WINAPI *rwmw_t)(const WCHAR *);
    typedef HWND (WINAPI *cdip_t)(HANDLE, const void *, HWND, void *, LPARAM);
    typedef HWND (WINAPI *cdp_t)(HANDLE, const void *, HWND, void *, LPARAM);
    typedef int (WINAPI *gwtw_t)(HWND, WCHAR *, int);
    typedef HRESULT (WINAPI *oi_t)(void *);
    typedef void (WINAPI *ou_t)(void);
    const WCHAR *cls = (const WCHAR *)u"TitaniaOfnHost";
    static uint8_t regged = 0;
    if (!__atomic_load_n(&regged, __ATOMIC_ACQUIRE)) {
        struct Init {
            static WINAPI __attribute__((noinline, cold)) void run(const WCHAR *c)
            {
                static bool done = [&]() {
                    tt_load_library("comdlg32.dll", nullptr);
                    struct { UINT style; void *proc; int c, w; HANDLE inst, ico, cur, br; const WCHAR *menu, *name; } wc = {};
                    wc.proc = (void *)ofn_headless_wndproc;
                    wc.name = c;
                    if (auto rfn = (reg_t)CDLG_API("user32", "RegisterClassW")) rfn(&wc);
                    return true;
                }();
                (void)done;
                __atomic_store_n(&regged, 1, __ATOMIC_RELEASE);
            }
        };
        Init::run(cls);
    }
    auto cw = (cw_t)CDLG_API("user32", "CreateWindowExW");
    auto dw = (dw_t)CDLG_API("user32", "DestroyWindow");
    auto swl = (swl_t)CDLG_API("user32", "SetWindowLongPtrW");
    auto pm = (pm_t)CDLG_API("user32", "PeekMessageW");
    auto tm = (tm_t)CDLG_API("user32", "TranslateMessage");
    auto dm = (dm_t)CDLG_API("user32", "DispatchMessageW");
    auto mwmo = (mwmo_t)CDLG_API("user32", "MsgWaitForMultipleObjects");
    auto gtc = (gtc_t)CDLG_API("kernel32", "GetTickCount");
    auto sm = wide ? (sm_t)CDLG_API("user32", "SendMessageW") : (sm_t)CDLG_API("user32", "SendMessageA");
    auto smw = (sm_t)CDLG_API("user32", "SendMessageW");
    auto gwtw = (gwtw_t)CDLG_API("user32", "GetWindowTextW");
    if (!cw || !dw || !pm || !dm || !sm) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }

    auto ole_init = (oi_t)CDLG_API("ole32", "OleInitialize");
    auto ole_uninit = (ou_t)CDLG_API("ole32", "OleUninitialize");
    HRESULT ole_hr = ole_init ? ole_init(nullptr) : E_FAIL;

    auto *st = new (std::nothrow) OfnHeadlessState();
    if (!st) { if (ole_hr >= 0 && ole_uninit) ole_uninit(); dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
    st->ofn = o;
    st->flags = snap.Flags;
    st->wide = wide;
    st->ole_inited = (ole_hr >= 0);
    st->folder = start_dir;
    while (st->folder.size() > 3 && (st->folder.back() == '\\' || st->folder.back() == '/')) st->folder.pop_back();
    if (wide) {
        if (auto rwm = (rwmw_t)CDLG_API("user32", "RegisterWindowMessageW")) st->msg_fileok = rwm((const WCHAR *)u"commdlg_FileNameOK");
    } else {
        if (auto rwm = (rwma_t)CDLG_API("user32", "RegisterWindowMessageA")) st->msg_fileok = rwm("commdlg_FileNameOK");
    }
    tt::UnwindUndo unwind_guard(static_cast<void *>(st), ofn_headless_unwind);

    DWORD wstyle = 0x80000000u /* WS_POPUP */ | ((snap.Flags & OFN_ENABLESIZING) ? 0x00040000u /* WS_THICKFRAME */ : 0u);
    int init_w = (snap.Flags & OFN_ENABLESIZING) ? 420 : 400;
    int init_h = (snap.Flags & OFN_ENABLESIZING) ? 320 : 300;
    HWND w = cw(0, cls, str_in(snap.lpstrTitle, wide).c_str(), wstyle, 0, 0, init_w, init_h, snap.hwndOwner, nullptr, nullptr, nullptr);
    if (!w) {
        bool do_ole = st->ole_inited;
        st->ole_inited = false;
        unwind_guard.end();
        st->release();
        if (do_ole && ole_uninit) ole_uninit();
        dlg_error = CDERR_DIALOGFAILURE;
        return FALSE;
    }
    st->host = w;
    if (swl) {
        st->addref();
        swl(w, -21 /* GWLP_USERDATA */, (LONG_PTR)st);
    }

    /* Standard file-name control (cmb13 for Win2000+ struct size, edt1 for OFN_SIZE_400), filter combobox cmb1 (0x470), and ToolbarWindow32. */
    HWND tb = cw(0, (const WCHAR *)u"ToolbarWindow32", (const WCHAR *)u"", 0x50000000u /* WS_CHILD|WS_VISIBLE */, 0, 0, 200, 24, w, (HANDLE)(uintptr_t)0x04A0, nullptr, nullptr);
    if (tb && smw) smw(tb, 0x0400 + 60 /* TB_SETMAXTEXTROWS */, 0, 0);
    HWND edit = nullptr;
    if (struct_sz > OFN_SIZE_400) {
        edit = cw(0, (const WCHAR *)u"ComboBox", initial.c_str(), 0x50000002u /* WS_CHILD|WS_VISIBLE|CBS_DROPDOWN */, 10, 10, 200, 24, w, (HANDLE)(uintptr_t)0x047c, nullptr, nullptr);
    } else {
        edit = cw(0, (const WCHAR *)u"Edit", initial.c_str(), 0x50000000u /* WS_CHILD|WS_VISIBLE */, 10, 10, 200, 24, w, (HANDLE)(uintptr_t)0x0480, nullptr, nullptr);
    }
    st->edit = edit;
    HWND cmb1 = cw(0, (const WCHAR *)u"ComboBox", (const WCHAR *)u"", 0x50000003u /* WS_CHILD|WS_VISIBLE|CBS_DROPDOWNLIST */, 10, 40, 200, 100, w, (HANDLE)(uintptr_t)0x0470, nullptr, nullptr);
    st->cmb1 = cmb1;
    if (cmb1 && smw) {
        for (auto &pr : pairs) smw(cmb1, 0x0143 /* CB_ADDSTRING */, 0, (LPARAM)pr.first.c_str());
        int fi = snap.nFilterIndex >= 1 && snap.nFilterIndex <= pairs.size() ? (int)snap.nFilterIndex - 1 : (!pairs.empty() ? 0 : -1);
        if (fi >= 0) smw(cmb1, 0x014E /* CB_SETCURSEL */, (WPARAM)fi, 0);
    }

    HWND child = nullptr;
    bool custom_tmpl = false;
    void *hook_fn = (snap.Flags & OFN_ENABLEHOOK) ? snap.lpfnHook : nullptr;
    if ((snap.Flags & OFN_ENABLETEMPLATEHANDLE) && snap.hInstance) {
        if (auto fn = wide ? (cdip_t)CDLG_API("user32", "CreateDialogIndirectParamW") : (cdip_t)CDLG_API("user32", "CreateDialogIndirectParamA"))
            child = fn(nullptr, (const void *)snap.hInstance, w, hook_fn, (LPARAM)o);
        custom_tmpl = (child != nullptr);
    } else if ((snap.Flags & OFN_ENABLETEMPLATE) && snap.hInstance && snap.lpTemplateName) {
        if (auto fn = wide ? (cdp_t)CDLG_API("user32", "CreateDialogParamW") : (cdp_t)CDLG_API("user32", "CreateDialogParamA"))
            child = fn(snap.hInstance, snap.lpTemplateName, w, hook_fn, (LPARAM)o);
        custom_tmpl = (child != nullptr);
    }
    if (!child) {
        struct alignas(4) MinDlgTmpl { DWORD style, ex; WORD cdit; short x, y, cx, cy; WORD menu, cls, title; };
        MinDlgTmpl tmpl = { 0x40000400u /* WS_CHILD|DS_CONTROL */, 0, 0, 0, 0, 100, 40, 0, 0, 0 };
        if (auto fn = wide ? (cdip_t)CDLG_API("user32", "CreateDialogIndirectParamW") : (cdip_t)CDLG_API("user32", "CreateDialogIndirectParamA"))
            child = fn(nullptr, &tmpl, w, hook_fn, (LPARAM)o);
    }
    if (custom_tmpl && child) {
        struct RectCd { LONG left, top, right, bottom; };
        typedef BOOL (WINAPI *gr_t)(HWND, RectCd *);
        typedef HWND (WINAPI *gdi_t)(HWND, int);
        typedef BOOL (WINAPI *swp_t)(HWND, HWND, int, int, int, int, UINT);
        auto gwr = (gr_t)CDLG_API("user32", "GetWindowRect");
        auto gcr = (gr_t)CDLG_API("user32", "GetClientRect");
        auto gdi = (gdi_t)CDLG_API("user32", "GetDlgItem");
        auto swp = (swp_t)CDLG_API("user32", "SetWindowPos");
        if (gwr && gcr && gdi && swp) {
            RectCd wrcP = {}, clP = {}, clC = {};
            gwr(w, &wrcP); gcr(w, &clP); gcr(child, &clC);
            int cur_w = wrcP.right - wrcP.left, cur_h = wrcP.bottom - wrcP.top;
            HWND stc32 = gdi(child, 0x045f);
            int dx = 0, dy = clC.bottom;
            if (stc32) {
                RectCd rcS = {};
                gwr(stc32, &rcS);
                int sw = rcS.right - rcS.left, sh = rcS.bottom - rcS.top;
                dy = (sh > clP.bottom) ? (clC.bottom - clP.bottom) : (clC.bottom - sh);
                dx = (sw > clP.right)  ? (clC.right  - clP.right)  : (clC.right  - sw);
            }
            if (dx || dy) swp(w, nullptr, 0, 0, cur_w + dx, cur_h + dy, 0x0016 /* SWP_NOMOVE|SWP_NOZORDER|SWP_NOACTIVATE */);
        }
    }
    {
        struct RectCd { LONG left, top, right, bottom; };
        auto gwr = (BOOL (WINAPI *)(HWND, RectCd *))CDLG_API("user32", "GetWindowRect");
        auto gcr = (BOOL (WINAPI *)(HWND, RectCd *))CDLG_API("user32", "GetClientRect");
        RectCd wrc = {}, crc = {};
        if (gwr && gwr(w, &wrc)) { st->min_w = wrc.right - wrc.left; st->min_h = wrc.bottom - wrc.top; }
        if (gcr && gcr(w, &crc)) { st->last_cw = crc.right - crc.left; st->last_ch = crc.bottom - crc.top; }
    }
    st->child = child;
    if (child) {
        tt::GuestScratch<OfnNotifyCd> nm;
        if (nm) {
            tt::UnwindUndo nm_u(nm.heap ? (void *)nm.get() : nullptr, tt_heap_free);
            *nm.get() = { w, 0, (UINT)-601 /* CDN_INITDONE */, o, nullptr };
            sm(child, 0x004E /* WM_NOTIFY */, 0, (LPARAM)nm.get());
            nm->code = (UINT)-603 /* CDN_FOLDERCHANGE */;
            if (!st->done) sm(child, 0x004E /* WM_NOTIFY */, 0, (LPARAM)nm.get());
        }
    }
    if (!st->done && (snap.Flags & OFN_ENABLESIZING)) {
        uint64_t packed = __atomic_load_n(&g_ofn_saved_delta, __ATOMIC_RELAXED);
        int sdw = (int)(uint32_t)(packed >> 32);
        int sdh = (int)(uint32_t)(packed & 0xffffffffu);
        if (sdw > 0 || sdh > 0) {
            if (auto swp = (BOOL (WINAPI *)(HWND, HWND, int, int, int, int, UINT))CDLG_API("user32", "SetWindowPos"))
                swp(w, nullptr, 0, 0, st->min_w + sdw, st->min_h + sdh, 0x0016 /* SWP_NOMOVE|SWP_NOZORDER|SWP_NOACTIVATE */);
        }
    }

    auto pqm = (void (WINAPI *)(int))CDLG_API("user32", "PostQuitMessage");
    DWORD start_ms = gtc ? gtc() : 0;
    struct MsgCd { HWND h; UINT m; WPARAM wp; LPARAM lp; DWORD t; LONG x, y; };
    tt::GuestScratch<MsgCd> msg;
    if (!msg) {
        st->ok = false;
    } else {
        tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        for (;;) {
            *msg.get() = {};
            while (pm(msg.get(), nullptr, 0, 0, 1 /* PM_REMOVE */)) {
                if (msg->m == 0x0012 /* WM_QUIT */) {
                    if (pqm) pqm((int)msg->wp);
                    st->done = true; st->ok = false; break;
                }
                if (tm) tm(msg.get());
                dm(msg.get());
                if (st->done) break;
            }
            if (st->done) break;
            DWORD now_ms = gtc ? gtc() : start_ms + 2000;
            if (now_ms - start_ms >= 2000) { st->ok = false; break; }
            if (mwmo) mwmo(0, nullptr, FALSE, 25, 0x04FF /* QS_ALLINPUT */);
        }
    }

    wstr chosen_name = initial;
    if (st->ok && edit && gwtw) {
        WCHAR buf[1024] = {};
        if (gwtw(edit, buf, 1023) > 0) { buf[1023] = 0; chosen_name = buf; }
    }
    HWND hw = st->host;
    st->host = nullptr;
    st->ofn = nullptr;
    if (hw && !st->destroyed) {
        if (snap.Flags & OFN_ENABLESIZING) {
            struct RectCd { LONG left, top, right, bottom; };
            RectCd wrc = {};
            if (auto gwr = (BOOL (WINAPI *)(HWND, RectCd *))CDLG_API("user32", "GetWindowRect"); gwr && gwr(hw, &wrc)) {
                int dw0 = (wrc.right - wrc.left) - st->min_w;
                int dh0 = (wrc.bottom - wrc.top) - st->min_h;
                uint64_t packed = ((uint64_t)(uint32_t)(dw0 > 0 ? dw0 : 0) << 32) | (uint32_t)(dh0 > 0 ? dh0 : 0);
                __atomic_store_n(&g_ofn_saved_delta, packed, __ATOMIC_RELAXED);
            }
        }
        if (swl) {
            if (auto *owned = (OfnHeadlessState *)swl(hw, -21 /* GWLP_USERDATA */, 0))
                owned->release();
        }
        dw(hw);
    }
    bool ok = st->ok;
    wstr st_folder = std::move(st->folder);
    bool do_ole = st->ole_inited;
    st->ole_inited = false;
    unwind_guard.end();
    st->release();
    if (do_ole && ole_uninit) ole_uninit();
    if (!ok) return FALSE;

    if (chosen_name.empty()) return FALSE;
    wstr full;
    if (last_sep(chosen_name) != wstr::npos) full = chosen_name;
    else if (!st_folder.empty()) {
        full = st_folder;
        if (full.back() != '\\' && full.back() != '/') full.push_back('\\');
        full += chosen_name;
    } else full = chosen_name;

    if (save && snap.lpstrDefExt && !has_extension(name_part(full))) {
        int fi = snap.nFilterIndex >= 1 && snap.nFilterIndex <= pairs.size() ? (int)snap.nFilterIndex - 1 : (!pairs.empty() ? 0 : -1);
        bool suppress = false;
        wstr ext = fi >= 0 ? ofn_filter_ext(pairs[fi].second, &suppress) : wstr();
        if (ext.empty() && !suppress) ext = str_in(snap.lpstrDefExt, wide);
        if (!ext.empty() && ext[0] == '.') ext.erase(0, 1);
        if (!ext.empty()) full += (const WCHAR *)u"." + ext;
    }

    wstr fname = name_part(full);
    size_t off = last_sep(full) == wstr::npos ? 0 : last_sep(full) + 1;
    if (!tt_mem_writable(o, struct_sz)) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
    WORD fo = (WORD)(wide ? off : to_a(full.substr(0, off).c_str()).size());
    size_t dot = fname.rfind(u'.');
    WORD fe = (WORD)(dot == wstr::npos ? 0 : (wide ? off + dot + 1 : to_a(full.substr(0, off + dot + 1).c_str()).size()));
    if (!tt_poke_copy(&o->nFileOffset, &fo, sizeof fo) || !tt_poke_copy(&o->nFileExtension, &fe, sizeof fe)) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }

    if (snap.lpstrFile && snap.nMaxFile) {
        size_t need = wide ? full.size() + 1 : to_a(full.c_str()).size() + 1;
        if (need > snap.nMaxFile) {
            dlg_error = FNERR_BUFFERTOOSMALL;
            WORD need_w = (WORD)need;
            if (snap.nMaxFile >= 2 / (wide ? 2 : 1)) tt_poke_copy(snap.lpstrFile, &need_w, sizeof need_w);
            return FALSE;
        }
        str_out(snap.lpstrFile, snap.nMaxFile, full, wide, nullptr);
    }
    if (snap.lpstrFileTitle && snap.nMaxFileTitle) str_out(snap.lpstrFileTitle, snap.nMaxFileTitle, fname, wide, nullptr);
    if (!(snap.Flags & OFN_NOCHANGEDIR)) {
        wstr d0 = dir_part(full);
        if (!d0.empty()) ((BOOL (WINAPI *)(const WCHAR *))CDLG_API("kernel32", "SetCurrentDirectoryW"))(d0.c_str());
    }
    return TRUE;
}

/* the host's dialog has asked about the path it returned; the name the program gets can still lead to another existing file
 * (one in other case, or with the default extension) */
bool replaces_unasked(const std::string &returned, const std::string &path, const wstr &name)
{
    struct stat st;
    return !(returned == path && stat(path.c_str(), &st) == 0) && exists(name);
}
bool confirm_replace(HWND owner, const wstr &name)
{
    auto mb = TT_BUILTIN_FN("user32", MessageBoxW, int, HWND, const WCHAR *, const WCHAR *, UINT);
    return !mb || mb(owner, (name_part(name) + (const WCHAR *)u" already exists.\nDo you want to replace it?").c_str(), (const WCHAR *)u"Confirm Save As",
                     0x134 /* MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 */) != 7 /* IDNO */;
}

BOOL file_dialog(OFN *o, bool save, bool wide)
{
    dlg_error = 0;
    DWORD struct_sz = 0;
    if (!o || !tt_peek_copy(&struct_sz, o, sizeof(struct_sz))) { dlg_error = CDERR_INITIALIZATION; tt_set_last_error(0); return FALSE; }
    if (struct_sz != sizeof(OFN) && struct_sz != OFN_SIZE_400) { dlg_error = CDERR_STRUCTSIZE; return FALSE; }
    if (!tt_mem_writable(o, struct_sz)) { dlg_error = CDERR_INITIALIZATION; return FALSE; }
    OFN snap = {};
    if (!tt_peek_copy(&snap, o, struct_sz)) { dlg_error = CDERR_INITIALIZATION; return FALSE; }
    bool use_legacy_dlg = !(snap.Flags & OFN_EXPLORER) || (snap.Flags & (OFN_ENABLETEMPLATE | OFN_ENABLETEMPLATEHANDLE));
    if ((snap.Flags & OFN_ENABLEHOOK) && !snap.lpfnHook && use_legacy_dlg) {
        dlg_error = CDERR_NOHOOK;
        return FALSE;
    }
    bool has_hook = (snap.Flags & OFN_ENABLEHOOK) && snap.lpfnHook;
    bool has_tmpl = false;
    if (snap.Flags & OFN_ENABLETEMPLATEHANDLE) {
        if (!snap.hInstance) { dlg_error = CDERR_NOHINSTANCE; return FALSE; }
        has_tmpl = true;
    } else if (snap.Flags & OFN_ENABLETEMPLATE) {
        if (!snap.hInstance) { dlg_error = CDERR_NOHINSTANCE; return FALSE; }
        if (!snap.lpTemplateName) { dlg_error = CDERR_FINDRESFAILURE; return FALSE; }
        has_tmpl = true;
    }
    if ((!snap.lpstrFile || !snap.nMaxFile) && !has_hook && !has_tmpl) { dlg_error = CDERR_INITIALIZATION; return FALSE; }
    auto pairs = filter_pairs(snap.lpstrFilter, wide);
    /* the starting folder and name: lpstrFile may hold a path */
    wstr initial = (snap.lpstrFile && snap.nMaxFile) ? str_in(snap.lpstrFile, wide) : wstr();
    if (!initial.empty() && (initial.back() == '\\' || initial.back() == '/')) {
        dlg_error = FNERR_INVALIDFILENAME;
        return FALSE;
    }
    wstr dir = str_in(snap.lpstrInitialDir, wide);
    if (!initial.empty() && last_sep(initial) != wstr::npos) { if (dir.empty()) dir = dir_part(initial); initial = name_part(initial); }
    if (dir.empty()) dir = current_dir();
    if (has_hook || has_tmpl) return file_dialog_headless(o, snap, struct_sz, save, wide, pairs, dir, initial);

    tt_portal_request req;
    req.kind = save ? tt_portal_request::SAVE : tt_portal_request::OPEN;
    req.owner = snap.hwndOwner;
    req.title = to_u(str_in(snap.lpstrTitle, wide).c_str());
    req.multiple = !save && (snap.Flags & OFN_ALLOWMULTISELECT);
    std::vector<wstr> exts;
    for (auto &pr : pairs) {
        tt_portal_filter f; f.name = to_u(pr.first.c_str());
        wstr ext;
        parse_spec(pr.second, &f.patterns, &ext);
        exts.push_back(ext);
        req.filters.push_back(f);
    }
    if (snap.nFilterIndex >= 1 && snap.nFilterIndex <= req.filters.size()) req.current_filter = (int)snap.nFilterIndex - 1;
    else if (!req.filters.empty()) req.current_filter = 0;
    /* GetFullPathName drops the dots of a "\\?\" name too */
    if (!dir.empty()) req.current_folder = unix_of(tt_win_path_is_prefixed(dir.c_str()) ? dir : full_path(dir.c_str()));
    if (save) req.current_name = to_u(initial.c_str());

    std::vector<wstr> files;
    bool verbatim = false;
    int chosen;
    for (;;) {
        std::vector<std::string> paths;
        chosen = -1;
        int r = tt_portal_choose(req, &paths, &chosen);
        if (r == TT_PORTAL_CANCELLED) return FALSE;
        if (r != TT_PORTAL_OK) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
        const std::string returned = paths[0];
        if (save && snap.lpstrDefExt && !has_extension(name_part(to_w(paths[0])))) {   /* the default extension, or the chosen filter's */
            int fi = chosen >= 0 ? chosen : req.current_filter;
            wstr ext = fi >= 0 && fi < (int)exts.size() && !exts[fi].empty() ? exts[fi] : str_in(snap.lpstrDefExt, wide);
            if (!ext.empty()) paths[0] += "." + to_u(ext.c_str());
        }
        files.clear();
        verbatim = false;
        for (auto &p : paths) {
            files.push_back(tt_win_name_of_host(p));
            if (files.back().empty()) { dlg_error = FNERR_INVALIDFILENAME; return FALSE; }
            verbatim |= tt_win_path_is_prefixed(files.back().c_str());
        }
        if (!save || !(snap.Flags & OFN_OVERWRITEPROMPT) || !replaces_unasked(returned, paths[0], files[0]) || confirm_replace(snap.hwndOwner, files[0])) break;
        /* No: the dialog again, as the user left it */
        size_t slash = returned.rfind('/');
        req.current_folder = returned.substr(0, slash ? slash : 1);
        req.current_name = returned.substr(slash + 1);
        if (chosen >= 0) req.current_filter = chosen;
    }
    if (!tt_mem_writable(o, struct_sz)) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
    if (chosen >= 0 && !tt::com_poke_u32_ms(&o->nFilterIndex, (DWORD)chosen + 1)) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
    if (verbatim)   /* several files share the folder's name */
        for (auto &f : files) if (!tt_win_path_is_prefixed(f.c_str())) f.insert(0, (const WCHAR *)u"\\\\?\\");
    /* several files: "dir\0name\0name\0\0" (Explorer style) */
    wstr out;
    wstr d0 = dir_part(files[0]);
    if (files.size() > 1) {
        out = d0; out.push_back(0);
        for (auto &f : files) { out += name_part(f); out.push_back(0); }
    } else out = files[0];
    size_t need = wide ? out.size() + 1 : 0;
    if (!wide) { for (size_t s = 0; s < out.size(); ) { wstr part = out.c_str() + s; need += to_a(part.c_str()).size() + 1; s += part.size() + 1; } if (files.size() > 1) need += 1; }
    if (need > snap.nMaxFile) {
        dlg_error = FNERR_BUFFERTOOSMALL;
        WORD need_w = (WORD)need;
        if (snap.nMaxFile >= 2 / (wide ? 2 : 1)) tt_poke_copy(snap.lpstrFile, &need_w, sizeof need_w);   /* the size needed, in the first two bytes */
        return FALSE;
    }
    if (wide) {
        size_t bytes = 0;
        if (!tt::checked_mul(out.size() + 1, sizeof(WCHAR), &bytes) || !tt_poke_copy(snap.lpstrFile, out.c_str(), bytes)) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
    } else {
        if (!tt_mem_writable(snap.lpstrFile, need)) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
        char *dst = (char *)snap.lpstrFile;
        for (size_t s = 0; s < out.size(); ) {
            wstr part = out.c_str() + s;
            std::string a = to_a(part.c_str());
            if (!tt_poke_copy(dst, a.c_str(), a.size() + 1)) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
            dst += a.size() + 1; s += part.size() + 1;
        }
        if (files.size() > 1 && !tt_poke_zero(dst, 1)) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
    }
    wstr first_name = name_part(files[0]);
    WORD fo = 0, fe = 0;
    if (files.size() > 1) { fo = (WORD)(wide ? d0.size() + 1 : to_a(d0.c_str()).size() + 1); fe = 0; }
    else {
        size_t off = last_sep(files[0]) + 1;
        fo = (WORD)(wide ? off : to_a(files[0].substr(0, off).c_str()).size());
        size_t dot = first_name.rfind(u'.');
        fe = (WORD)(dot == wstr::npos ? 0 : (wide ? off + dot + 1 : to_a(files[0].substr(0, off + dot + 1).c_str()).size()));
    }
    if (!tt_poke_copy(&o->nFileOffset, &fo, sizeof fo) || !tt_poke_copy(&o->nFileExtension, &fe, sizeof fe)) { dlg_error = CDERR_DIALOGFAILURE; return FALSE; }
    if (snap.lpstrFileTitle && snap.nMaxFileTitle) str_out(snap.lpstrFileTitle, snap.nMaxFileTitle, first_name, wide, nullptr);
    if (!(snap.Flags & OFN_NOCHANGEDIR)) ((BOOL (WINAPI *)(const WCHAR *))CDLG_API("kernel32", "SetCurrentDirectoryW"))(d0.c_str());
    return TRUE;
}
}   /* namespace */

static WINAPI BOOL tt_GetOpenFileNameW(void *o) { return file_dialog((OFN *)o, false, true); }
static WINAPI BOOL tt_GetOpenFileNameA(void *o) { return file_dialog((OFN *)o, false, false); }
static WINAPI BOOL tt_GetSaveFileNameW(void *o) { return file_dialog((OFN *)o, true, true); }
static WINAPI BOOL tt_GetSaveFileNameA(void *o) { return file_dialog((OFN *)o, true, false); }
static WINAPI DWORD tt_CommDlgExtendedError(void) { return dlg_error; }
/* display title via Explorer rules (SHGetFileInfoW SHGFI_DISPLAYNAME | SHGFI_USEFILEATTRIBUTES) */
static bool try_file_title_name(const WCHAR *data, size_t len, wstr &out)
{
    out.clear();
    if (!data || !len) return true;
    size_t end = len;
    while (end > 1 && (data[end - 1] == u'\\' || data[end - 1] == u'/') &&
           !(end == 3 && data[1] == u':'))
        end--;
    size_t sep = wstr::npos, col = wstr::npos;
    for (size_t i = end; i-- > 0;) {
        if (sep == wstr::npos && (data[i] == u'\\' || data[i] == u'/')) sep = i;
        if (col == wstr::npos && data[i] == u':') col = i;
        if (sep != wstr::npos && col != wstr::npos) break;
    }
    size_t qoff = (col != wstr::npos && (sep == wstr::npos || col > sep) && col + 1 < end) ? col + 1 : 0;
    size_t qlen = end - qoff;
    const WCHAR *qptr = data + qoff;
    wstr qbuf;
    if (end != len) {
        if (!tt::try_str_reserve(qbuf, qlen)) return false;
        qbuf.assign(data + qoff, qlen);
        qptr = qbuf.c_str();
    }
    struct SHFILEINFOW_gft { HANDLE hIcon; int iIcon; DWORD dwAttributes; WCHAR szDisplayName[260]; WCHAR szTypeName[80]; };
    auto shgfi = (DWORD_PTR (WINAPI *)(const WCHAR *, DWORD, SHFILEINFOW_gft *, UINT, UINT))CDLG_API("shell32", "SHGetFileInfoW");
    SHFILEINFOW_gft sfi = {};
    if (shgfi && shgfi(qptr, 0x80 /* FILE_ATTRIBUTE_NORMAL */, &sfi, sizeof sfi,
                       0x200 /* SHGFI_DISPLAYNAME */ | 0x10 /* SHGFI_USEFILEATTRIBUTES */)) {
        size_t dlen = tt_wcslen(sfi.szDisplayName);
        if (!tt::try_str_reserve(out, dlen)) return false;
        out.assign(sfi.szDisplayName, dlen);
        return true;
    }
    size_t last = wstr::npos;
    for (size_t i = end; i-- > 0;) {
        if (data[i] == u'\\' || data[i] == u'/' || data[i] == u':') { last = i; break; }
    }
    size_t tail_off = (last == wstr::npos) ? 0 : (last + 1);
    size_t tail_len = end - tail_off;
    if (!tt::try_str_reserve(out, tail_len)) return false;
    out.assign(data + tail_off, tail_len);
    return true;
}
static WINAPI short tt_GetFileTitleW(const WCHAR *file, WCHAR *buf, WORD n)
{
    std::u16string fsnap;
    if (!file || !tt_peek_guest_wstr(file, fsnap) || fsnap.empty()) return -10;
    wstr name;
    if (!try_file_title_name((const WCHAR *)fsnap.c_str(), fsnap.size(), name)) return -1;
    size_t need = name.size() + 1;
    if (need > 32767) return -1;
    if (!buf || need > n) return (short)need;
    if (!str_out(buf, n, name, true, nullptr)) return -10;
    return 0;
}
static WINAPI short tt_GetFileTitleA(const char *file, char *buf, WORD n)
{
    std::string local;
    if (!file || !tt_peek_guest_astr(file, local) || local.empty()) return -10;
    wstr wf;
    if (!try_to_wa(local, wf)) return -1;
    wstr name;
    if (!try_file_title_name(wf.c_str(), wf.size(), name)) return -1;
    std::string a;
    if (!try_to_a(name.data(), name.size(), a)) return -1;
    size_t need = a.size() + 1;
    if (buf && need <= n) {
        if (!tt_poke_copy(buf, a.c_str(), need)) return -10;
        return 0;
    }
    size_t i = wf.find_last_of((const WCHAR *)u"\\/:");
    const WCHAR *rp = (i == wstr::npos || i + 1 == wf.size()) ? wf.data() : (wf.data() + i + 1);
    size_t rlen = (i == wstr::npos || i + 1 == wf.size()) ? wf.size() : (wf.size() - (i + 1));
    std::string raw_a;
    if (!try_to_a(rp, rlen, raw_a)) return -1;
    size_t raw_need = raw_a.size() + 1;
    size_t ret = raw_need > need ? raw_need : need;
    if (ret > 32767) return -1;
    return (short)ret;
}

/* ================================================================== SHBrowseForFolder */

namespace {
struct BROWSEINFO_ { HWND hwndOwner; const void *pidlRoot; void *pszDisplayName; const void *lpszTitle; UINT ulFlags; void *lpfn; LPARAM lParam; int iImage; };
enum : UINT { BIF_NEWDIALOGSTYLE_ = 0x40, BFFM_INITIALIZED_ = 1, BFFM_SETSELECTIONA_ = 0x466, BFFM_SETSELECTIONW_ = 0x467, IDD_MAKENEWFOLDER_ = 0x3746 };
static void browse_free_pidl(void *p)
{
    if (!p) return;
    tt_CoTaskMemFree(p);
}

struct BrowseDlgState {
    LONG refs = 1;
    HWND host = nullptr;
    wstr root_path;
    wstr sel_path;
    void *sel_pidl = nullptr;
    HWND edit_hwnd = nullptr;
    wstr pending_folder;
    wstr title;
    bool renaming = false;
    bool done = false;
    bool ok = false;
    bool destroyed = false;
    ~BrowseDlgState() { browse_free_pidl(sel_pidl); }
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_DELETE_THIS(); }
};

static void browse_headless_unwind(void *p)
{
    auto *st = static_cast<BrowseDlgState *>(p);
    HWND w = st->host;
    st->host = nullptr;
    if (w) {
        if (auto swl = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))CDLG_API("user32", "SetWindowLongPtrW")) {
            if (auto *owned = (BrowseDlgState *)swl(w, -21 /* GWLP_USERDATA */, 0))
                owned->release();
        }
        if (!st->destroyed) {
            if (auto dw = (BOOL (WINAPI *)(HWND))CDLG_API("user32", "DestroyWindow"))
                dw(w);
        }
    }
    st->release();
}

static void browse_commit_rename(BrowseDlgState *st)
{
    if (!st || !st->renaming) return;
    st->renaming = false;
    if (!st->edit_hwnd || st->pending_folder.empty()) return;
    auto gwt = (int (WINAPI *)(HWND, WCHAR *, int))CDLG_API("user32", "GetWindowTextW");
    auto mfw = (BOOL (WINAPI *)(const WCHAR *, const WCHAR *))CDLG_API("kernel32", "MoveFileW");
    WCHAR buf[260] = {};
    int n = gwt ? gwt(st->edit_hwnd, buf, 260) : 0;
    wstr new_name(buf, n > 0 ? (size_t)(n < 259 ? n : 259) : 0);   /* (an ANSI window gives its whole length) */
    if (!new_name.empty() && new_name != name_part(st->pending_folder)) {
        wstr parent = dir_part(st->pending_folder);
        wstr dst = parent;
        if (!dst.empty() && dst.back() != '\\' && dst.back() != '/') dst.push_back('\\');
        dst += new_name;
        if (mfw && mfw(st->pending_folder.c_str(), dst.c_str())) {
            st->pending_folder = dst;
            st->sel_path = dst;
            browse_free_pidl(st->sel_pidl);
            st->sel_pidl = pidl_for(dst);
        }
    }
}

static LRESULT WINAPI browse_dlg_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    auto gwl = (LONG_PTR (WINAPI *)(HWND, int))CDLG_API("user32", "GetWindowLongPtrW");
    auto swl = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))CDLG_API("user32", "SetWindowLongPtrW");
    auto def = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))CDLG_API("user32", "DefWindowProcW");
    if (msg == 0x0082 /* WM_NCDESTROY */ && swl) {
        if (auto *owned = (BrowseDlgState *)swl(hwnd, -21 /* GWLP_USERDATA */, 0)) {
            owned->destroyed = true;
            if (!owned->done) { owned->done = true; owned->ok = false; }
            owned->release();
        }
        return def ? def(hwnd, msg, wp, lp) : 0;
    }
    tt_undo_left();
    BrowseDlgState *st = gwl ? (BrowseDlgState *)gwl(hwnd, -21 /* GWLP_USERDATA */) : nullptr;
    if (st) {
        StatePin<BrowseDlgState> pin(st);
        if (msg == BFFM_SETSELECTIONA_ || msg == BFFM_SETSELECTIONW_) {
            if (!lp) return 0;
            if (wp) {
                wstr p = str_in((const void *)lp, msg == BFFM_SETSELECTIONW_);
                if (!p.empty()) {
                    wstr cand = p;
                    if (!exists(cand) && !st->root_path.empty()) {
                        wstr joined = st->root_path;
                        if (joined.back() != '\\' && joined.back() != '/') joined.push_back('\\');
                        joined += p;
                        if (exists(joined)) cand = joined;
                    }
                    if (exists(cand)) {
                        st->sel_path = full_path(cand.c_str());
                        browse_free_pidl(st->sel_pidl);
                        st->sel_pidl = pidl_for(st->sel_path);
                    }
                }
            } else {
                void *cl = tt_ILClone((const void *)lp);
                if (cl) {
                    browse_free_pidl(st->sel_pidl);
                    st->sel_pidl = cl;
                    st->sel_path = pidl_path(cl);
                }
            }
            return 0;
        } else if (msg == 0x0007 /* WM_SETFOCUS */) {
            browse_commit_rename(st);
            return 0;
        } else if (msg == 0x0111 /* WM_COMMAND */) {
            WORD id = (WORD)(wp & 0xFFFFu);
            WORD code = (WORD)((wp >> 16) & 0xFFFFu);
            if (id == IDD_MAKENEWFOLDER_) {
                browse_commit_rename(st);
                WCHAR name_buf[32] = {};
                bool created = false;
                {
                    wstr parent = !st->sel_path.empty() ? st->sel_path : st->root_path;
                    if (!parent.empty()) {
                        if (parent.back() == '\\' || parent.back() == '/') {
                            if (!(parent.size() == 3 && parent[1] == ':')) parent.pop_back();
                        }
                        auto cdw = (BOOL (WINAPI *)(const WCHAR *, void *))CDLG_API("kernel32", "CreateDirectoryW");
                        wstr name = (const WCHAR *)u"New Folder";
                        wstr full;
                        for (int idx = 1; idx < 1000; idx++) {
                            wstr n = idx == 1 ? name : (name + (const WCHAR *)u" (" + to_w(std::to_string(idx)) + (const WCHAR *)u")");
                            wstr cand = parent;
                            if (cand.back() != '\\' && cand.back() != '/') cand.push_back('\\');
                            cand += n;
                            if (cdw && cdw(cand.c_str(), nullptr)) { name = n; full = cand; break; }
                        }
                        if (!full.empty()) {
                            st->pending_folder = full;
                            st->sel_path = full;
                            browse_free_pidl(st->sel_pidl);
                            st->sel_pidl = pidl_for(full);
                            size_t nlen = std::min<size_t>(name.size(), (sizeof name_buf / sizeof name_buf[0]) - 1);
                            memcpy(name_buf, name.data(), nlen * sizeof(WCHAR));
                            name_buf[nlen] = 0;
                            created = true;
                        }
                    }
                }
                if (created) {
                    auto cw = (HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *))CDLG_API("user32", "CreateWindowExW");
                    auto swt = (BOOL (WINAPI *)(HWND, const WCHAR *))CDLG_API("user32", "SetWindowTextW");
                    auto smw = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))CDLG_API("user32", "SendMessageW");
                    auto sf = (HWND (WINAPI *)(HWND))CDLG_API("user32", "SetFocus");
                    if (!st->edit_hwnd && cw) {
                        st->edit_hwnd = cw(0, (const WCHAR *)u"Edit", name_buf, 0x50000000u /* WS_CHILD|WS_VISIBLE */, 0, 0, 200, 24, hwnd, (HMENU)(intptr_t)0x3747, nullptr, nullptr);
                    } else if (st->edit_hwnd && swt) {
                        swt(st->edit_hwnd, name_buf);
                    }
                    if (st->edit_hwnd) {
                        if (smw) smw(st->edit_hwnd, 0x00B1 /* EM_SETSEL */, 0, (LPARAM)-1);
                        if (sf) sf(st->edit_hwnd);
                        if (!st->destroyed) st->renaming = true;
                    }
                }
                return 0;
            } else if (id == 0x3747 && code == 0x0200 /* EN_KILLFOCUS */) {
                browse_commit_rename(st);
                return 0;
            } else if (id == 1 /* IDOK */) {
                browse_commit_rename(st);
                st->done = true; st->ok = true; return 0;
            } else if (id == 2 /* IDCANCEL */) {
                st->done = true; st->ok = false; return 0;
            }
        } else if (msg == 0x0010 /* WM_CLOSE */) {
            st->done = true; st->ok = false; return 0;
        } else if (msg == 0x0002 /* WM_DESTROY */) {
            st->destroyed = true;
            if (!st->done) { st->done = true; st->ok = false; }
        }
    }
    return def ? def(hwnd, msg, wp, lp) : 0;
}
TT_IMAGE_PROCS("comdlg32", wndproc_browse_headless, (void *)browse_dlg_wndproc)
TT_IMAGE_PROCS("shell32", wndproc_browse_shell32, (void *)browse_dlg_wndproc)

void *browse_headless(BROWSEINFO_ *bi, const BROWSEINFO_ &snap, const void *root_pidl, const wstr &root, bool wide)
{
    if (!bi || !snap.lpfn || !tt_code_callable(snap.lpfn)) return nullptr;
    static bool sh32_loaded;
    if (!__atomic_load_n(&sh32_loaded, __ATOMIC_ACQUIRE) && tt_load_library("shell32.dll", nullptr))
        __atomic_store_n(&sh32_loaded, true, __ATOMIC_RELEASE);
    auto cw   = (HWND (WINAPI *)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *))CDLG_API("user32", "CreateWindowExW");
    auto dw   = (BOOL (WINAPI *)(HWND))CDLG_API("user32", "DestroyWindow");
    auto swl  = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))CDLG_API("user32", "SetWindowLongPtrW");
    auto pm   = (BOOL (WINAPI *)(void *, HWND, UINT, UINT, UINT))CDLG_API("user32", "PeekMessageW");
    auto tm   = (BOOL (WINAPI *)(const void *))CDLG_API("user32", "TranslateMessage");
    auto dm   = (LRESULT (WINAPI *)(const void *))CDLG_API("user32", "DispatchMessageW");
    auto mwmo = (DWORD (WINAPI *)(DWORD, const HANDLE *, BOOL, DWORD, DWORD))CDLG_API("user32", "MsgWaitForMultipleObjects");
    auto gtc  = (DWORD (WINAPI *)(void))CDLG_API("kernel32", "GetTickCount");
    auto pqm  = (void (WINAPI *)(int))CDLG_API("user32", "PostQuitMessage");
    if (!cw || !dw || !pm || !dm) return nullptr;

    auto *st = new (std::nothrow) BrowseDlgState();
    if (!st) return nullptr;
    st->root_path = root;
    st->sel_path = root;
    if (root_pidl) st->sel_pidl = tt_ILClone(root_pidl);
    else if (!root.empty()) st->sel_pidl = pidl_for(root);
    else {
        BYTE desk[2] = { 0, 0 };
        st->sel_pidl = tt_ILClone(desk);
    }
    tt::UnwindUndo unwind_guard(static_cast<void *>(st), browse_headless_unwind);

    st->title = str_in(snap.lpszTitle, wide);
    HWND w = cw(0, (const WCHAR *)u"Static", st->title.c_str(), 0x80000000u /* WS_POPUP */, 0, 0, 320, 240, snap.hwndOwner, nullptr, nullptr, nullptr);
    st->title.clear();
    if (!w) {
        unwind_guard.end();
        st->release();
        return nullptr;
    }
    st->host = w;
    if (swl) {
        st->addref();
        swl(w, -21 /* GWLP_USERDATA */, (LONG_PTR)st);
        swl(w, -4 /* GWLP_WNDPROC */, (LONG_PTR)browse_dlg_wndproc);
    }
    typedef int (WINAPI *bff_cb_t)(HWND, UINT, LPARAM, LPARAM);
    {
        tt::AppCall app;
        ((bff_cb_t)snap.lpfn)(w, BFFM_INITIALIZED_, 0, snap.lParam);
    }

    DWORD start_ms = gtc ? gtc() : 0;
    struct MsgCd { HWND h; UINT m; WPARAM wp; LPARAM lp; DWORD t; LONG x, y; };
    tt::GuestScratch<MsgCd> msg;
    if (!msg) {
        st->ok = false;
    } else {
        tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        for (;;) {
            *msg.get() = {};
            while (pm(msg.get(), nullptr, 0, 0, 1 /* PM_REMOVE */)) {
                if (msg->m == 0x0012 /* WM_QUIT */) {
                    if (pqm) pqm((int)msg->wp);
                    st->done = true; st->ok = false;
                    break;
                }
                if (tm) tm(msg.get());
                dm(msg.get());
                if (st->done) break;
            }
            if (st->done) break;
            DWORD now_ms = gtc ? gtc() : start_ms + 2000;
            if (now_ms - start_ms >= 2000) { st->ok = false; break; }
            if (mwmo) mwmo(0, nullptr, FALSE, 25, 0x04FF /* QS_ALLINPUT */);
        }
    }
    HWND hw = st->host;
    st->host = nullptr;
    if (hw && !st->destroyed) {
        if (swl) {
            if (auto *owned = (BrowseDlgState *)swl(hw, -21 /* GWLP_USERDATA */, 0))
                owned->release();
        }
        dw(hw);
    }
    bool ok = st->ok;
    void *res = nullptr;
    wstr sel_path;
    if (ok) {
        res = st->sel_pidl;
        st->sel_pidl = nullptr;
        sel_path = std::move(st->sel_path);
    }
    unwind_guard.end();
    st->release();
    if (!ok) return nullptr;
    if (!res && !sel_path.empty()) res = pidl_for(sel_path);
    if (snap.pszDisplayName) {
        wstr n = !sel_path.empty() ? name_part(sel_path) : wstr();
        if (n.empty()) n = sel_path;
        if (n.size() >= 260) n.resize(259);
        str_out(snap.pszDisplayName, 260, n, wide, nullptr);
    }
    tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bi->iImage), 0);
    return res;
}

void *browse(BROWSEINFO_ *bi, bool wide)
{
    if (!bi || !tt_mem_writable(bi, sizeof(*bi))) return nullptr;
    BROWSEINFO_ snap = {};
    if (!tt_peek_copy(&snap, bi, sizeof(snap))) return nullptr;
    const void *effective_root = snap.pidlRoot;
    void *resolved_csidl = nullptr;
    if (snap.pidlRoot && ((uintptr_t)snap.pidlRoot >> 16) == 0) {
        if (snap.ulFlags & BIF_NEWDIALOGSTYLE_) return nullptr;
        auto shgsfl = (HRESULT (WINAPI *)(HWND, int, void **))CDLG_API("shell32", "SHGetSpecialFolderLocation");
        if (!shgsfl || shgsfl(snap.hwndOwner, (int)((uintptr_t)snap.pidlRoot & 0xff), &resolved_csidl) < 0 || !resolved_csidl)
            return nullptr;
        effective_root = resolved_csidl;
    }
    tt::UnwindUndo csidl_undo(resolved_csidl, [](void *p) { browse_free_pidl(p); });
    tt_portal_request req;
    req.kind = tt_portal_request::FOLDER;
    req.owner = snap.hwndOwner;
    req.title = to_u(str_in(snap.lpszTitle, wide).c_str());
    wstr root = pidl_is_desktop(effective_root) ? wstr() : pidl_path(effective_root);
    if (!root.empty()) req.current_folder = unix_of(root);
    std::vector<std::string> paths;
    int pr = tt_portal_choose(req, &paths, nullptr);
    if (pr != TT_PORTAL_OK) {
        void *ret = (pr != TT_PORTAL_CANCELLED && snap.lpfn) ? browse_headless(bi, snap, effective_root, root, wide) : nullptr;
        csidl_undo.end();
        browse_free_pidl(resolved_csidl);
        return ret;
    }
    csidl_undo.end();
    browse_free_pidl(resolved_csidl);
    wstr p = tt_win_name_of_host(paths[0]);
    if (p.empty() || tt_win_path_is_prefixed(p.c_str())) return nullptr;   /* an item list has no "\\?\" form */
    if (snap.pszDisplayName) {
        wstr n = name_part(p);
        if (n.empty()) n = p;
        if (n.size() >= 260) n.resize(259);
        str_out(snap.pszDisplayName, 260, n, wide, nullptr);
    }
    tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(&bi->iImage), 0);
    return pidl_for(p);
}
}
static WINAPI void *tt_SHBrowseForFolderW(void *bi) { return browse((BROWSEINFO_ *)bi, true); }
static WINAPI void *tt_SHBrowseForFolderA(void *bi) { return browse((BROWSEINFO_ *)bi, false); }

/* ================================================================== IFileOpenDialog / IFileSaveDialog */

namespace {
enum : DWORD { FOS_PICKFOLDERS = 0x20, FOS_ALLOWMULTISELECT = 0x200, FOS_FORCEFILESYSTEM = 0x40, FOS_PATHMUSTEXIST = 0x800, FOS_NOCHANGEDIR = 0x8,
               FOS_OVERWRITEPROMPT = 0x2, FOS_FILEMUSTEXIST = 0x1000, FOS_NOREADONLYRETURN = 0x8000 };
enum : DWORD { CDCS_INACTIVE = 0, CDCS_ENABLED = 1, CDCS_VISIBLE = 2, CDCS_ENABLEDVISIBLE = 3 };

enum class CtrlKind { OpenDropDown, Menu, PushButton, ComboBox, RadioButtonList, CheckButton, EditBox, Separator, Text, VisualGroup };
struct CustomItem { wstr label; DWORD state = CDCS_ENABLEDVISIBLE; };
struct CustomCtrl {
    CtrlKind kind;
    wstr label;
    wstr text;
    DWORD state = CDCS_ENABLEDVISIBLE;
    BOOL checked = FALSE;
    HWND hwnd = nullptr;
    std::map<DWORD, CustomItem> items;
    bool has_sel = false;
    DWORD sel_item = 0;
};

struct HeadlessDlgState {
    LONG refs = 1;
    bool done = false;
    bool ok = false;
    bool destroyed = false;
    HRESULT hr = HR_CANCELLED;
    HWND host = nullptr;
    HWND filetype_cb = nullptr;
    void *cmd_ctx = nullptr;
    void (*on_command)(void *, WPARAM, LPARAM) = nullptr;
    void (*on_unwind_detach)(void *, HeadlessDlgState *) = nullptr;
    std::vector<IFileDialogEvents_ *> pending_evs;
    IShellItem_ *pending_item = nullptr;
    IShellItemFilter *pending_flt = nullptr;
    std::vector<wstr> exts;
    wstr pending_full;
    void addref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void release() { if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) TT_COM_DELETE_THIS(); }
};

static void headless_dlg_unwind(void *p)
{
    auto *st = static_cast<HeadlessDlgState *>(p);
    if (!st || tt_unwind_ending) return;
    if (st->on_unwind_detach && st->cmd_ctx)
        st->on_unwind_detach(st->cmd_ctx, st);
    st->cmd_ctx = nullptr;
    st->on_command = nullptr;
    st->on_unwind_detach = nullptr;
    tt::UnwindUndo cont(st, headless_dlg_unwind);
    while (!st->pending_evs.empty()) {
        IFileDialogEvents_ *ev = st->pending_evs.back();
        st->pending_evs.pop_back();
        tt::com_release_safe(ev);
    }
    if (IShellItem_ *it = st->pending_item) {
        st->pending_item = nullptr;
        tt::com_release_safe(it);
    }
    if (IShellItemFilter *flt = st->pending_flt) {
        st->pending_flt = nullptr;
        tt::com_release_safe(flt);
    }
    HWND w = st->host;
    st->host = nullptr;
    if (w) {
        if (auto swl = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))CDLG_API("user32", "SetWindowLongPtrW")) {
            if (auto *owned = (HeadlessDlgState *)swl(w, -21 /* GWLP_USERDATA */, 0))
                owned->release();
        }
        if (!st->destroyed) {
            if (auto dw = (BOOL (WINAPI *)(HWND))CDLG_API("user32", "DestroyWindow"))
                dw(w);
        }
    }
    cont.end();
    st->release();
}

static LRESULT WINAPI float_sink_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    auto def = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))CDLG_API("user32", "DefWindowProcW");
    if (msg == 0x0111 /* WM_COMMAND */) {
        auto gp = (HWND (WINAPI *)(HWND))CDLG_API("user32", "GetParent");
        auto sm = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))CDLG_API("user32", "SendMessageW");
        HWND parent = gp ? gp(hwnd) : nullptr;
        if (parent && sm) return sm(parent, msg, wp, lp);
    }
    return def ? def(hwnd, msg, wp, lp) : 0;
}
TT_IMAGE_PROCS("comdlg32", wndproc_float_sink, (void *)float_sink_wndproc)

static LRESULT WINAPI headless_dlg_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    auto gwl = (LONG_PTR (WINAPI *)(HWND, int))CDLG_API("user32", "GetWindowLongPtrW");
    auto swl = (LONG_PTR (WINAPI *)(HWND, int, LONG_PTR))CDLG_API("user32", "SetWindowLongPtrW");
    auto def = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))CDLG_API("user32", "DefWindowProcW");
    if (msg == 0x0082 /* WM_NCDESTROY */ && swl) {
        if (auto *owned = (HeadlessDlgState *)swl(hwnd, -21 /* GWLP_USERDATA */, 0)) {
            owned->destroyed = true;
            if (!owned->done) { owned->done = true; owned->ok = false; owned->hr = HR_CANCELLED; }
            owned->release();
        }
        return def ? def(hwnd, msg, wp, lp) : 0;
    }
    tt_undo_left();
    HeadlessDlgState *st = gwl ? (HeadlessDlgState *)gwl(hwnd, -21 /* GWLP_USERDATA */) : nullptr;
    if (st) {
        StatePin<HeadlessDlgState> pin(st);
        if (msg == 0x0111 /* WM_COMMAND */) {
            WORD id = (WORD)(wp & 0xFFFFu);
            if (!lp && id == 1 /* IDOK */) { st->done = true; st->ok = true; st->hr = S_OK; return 0; }
            if (!lp && id == 2 /* IDCANCEL */) { st->done = true; st->ok = false; st->hr = HR_CANCELLED; return 0; }
            if (st->on_command && st->cmd_ctx) { st->on_command(st->cmd_ctx, wp, lp); return 0; }
        } else if (msg == 0x0010 /* WM_CLOSE */) {
            st->done = true; st->ok = false; st->hr = HR_CANCELLED; return 0;
        } else if (msg == 0x0002 /* WM_DESTROY */) {
            st->destroyed = true;
            if (!st->done) { st->done = true; st->ok = false; st->hr = HR_CANCELLED; }
        }
    }
    return def ? def(hwnd, msg, wp, lp) : 0;
}
TT_IMAGE_PROCS("comdlg32", wndproc_filedlg_headless, (void *)headless_dlg_wndproc)

template <class Derived, class I>
class DialogBase : public I, public IFileDialogCustomize_, public IOleWindow_cd,
                   public IServiceProvider_cd, public IExplorerBrowserEvents_cd, public ICommDlgBrowser3_cd {
protected:
    LONG refs_ = 1;
    bool save_;
    DWORD options_;
    std::vector<std::pair<wstr, wstr>> types_;
    UINT type_index_ = 0;
    wstr folder_, default_folder_, name_, filename_filter_, title_, ok_label_, cancel_label_, default_ext_;
    std::vector<wstr> results_;
    bool shown_ok_ = false;
    bool showing_ = false;
    HWND hwnd_ = nullptr;
    HeadlessDlgState *active_state_ = nullptr;
    std::vector<std::pair<DWORD, IFileDialogEvents_ *>> events_;
    IShellItemFilter *item_filter_ = nullptr;
    DWORD next_cookie_ = 1;
    std::map<DWORD, CustomCtrl> ctrls_;
    bool has_open_dropdown_ = false;
    bool in_visual_group_ = false;
    bool has_name_ = false;
    bool has_client_guid_ = false;

    /* Embedded IFileDialog2 tear-off forwarding all IFileDialog methods to DialogBase */
    struct FileDialog2View final : public IFileDialog2_ {
        DialogBase *o;
        explicit FileDialog2View(DialogBase *owner) : o(owner) {}
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return static_cast<Derived *>(o)->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return o->AddRef(); }
        ULONG WINAPI Release() override { return o->Release(); }
        HRESULT WINAPI Show(HWND owner) override { return o->Show(owner); }
        HRESULT WINAPI SetFileTypes(UINT n, const COMDLG_FILTERSPEC_ *s) override { return o->SetFileTypes(n, s); }
        HRESULT WINAPI SetFileTypeIndex(UINT i) override { return o->SetFileTypeIndex(i); }
        HRESULT WINAPI GetFileTypeIndex(UINT *i) override { return o->GetFileTypeIndex(i); }
        HRESULT WINAPI Advise(IFileDialogEvents_ *ev, DWORD *c) override { return o->Advise(ev, c); }
        HRESULT WINAPI Unadvise(DWORD c) override { return o->Unadvise(c); }
        HRESULT WINAPI SetOptions(DWORD fos) override { return o->SetOptions(fos); }
        HRESULT WINAPI GetOptions(DWORD *fos) override { return o->GetOptions(fos); }
        HRESULT WINAPI SetDefaultFolder(IShellItem_ *si) override { return o->SetDefaultFolder(si); }
        HRESULT WINAPI SetFolder(IShellItem_ *si) override { return o->SetFolder(si); }
        HRESULT WINAPI GetFolder(IShellItem_ **si) override { return o->GetFolder(si); }
        HRESULT WINAPI GetCurrentSelection(IShellItem_ **si) override { return o->GetCurrentSelection(si); }
        HRESULT WINAPI SetFileName(const WCHAR *n) override { return o->SetFileName(n); }
        HRESULT WINAPI GetFileName(WCHAR **n) override { return o->GetFileName(n); }
        HRESULT WINAPI SetTitle(const WCHAR *t) override { return o->SetTitle(t); }
        HRESULT WINAPI SetOkButtonLabel(const WCHAR *t) override { return o->SetOkButtonLabel(t); }
        HRESULT WINAPI SetFileNameLabel(const WCHAR *l) override { return o->SetFileNameLabel(l); }
        HRESULT WINAPI GetResult(IShellItem_ **si) override { return o->GetResult(si); }
        HRESULT WINAPI AddPlace(IShellItem_ *si, int f) override { return o->AddPlace(si, f); }
        HRESULT WINAPI SetDefaultExtension(const WCHAR *e) override { return o->SetDefaultExtension(e); }
        HRESULT WINAPI Close(HRESULT hr) override { return o->Close(hr); }
        HRESULT WINAPI SetClientGuid(const GUID &g) override { return o->SetClientGuid(g); }
        HRESULT WINAPI ClearClientData() override { return o->ClearClientData(); }
        HRESULT WINAPI SetFilter(void *f) override { return o->SetFilter(f); }
        HRESULT WINAPI SetCancelButtonLabel(const WCHAR *label) override
        {
            wstr s;
            if (!read_opt_wstr(label, s)) return E_INVALIDARG;
            o->cancel_label_ = std::move(s);
            return S_OK;
        }
        HRESULT WINAPI SetNavigationRoot(IShellItem_ *psi) override { return psi ? S_OK : E_INVALIDARG; }
    } fd2_{ this };

    static bool read_opt_wstr(const WCHAR *p, wstr &out)
    {
        if (!p) { out.clear(); return true; }
        std::u16string tmp;
        if (!tt_peek_guest_wstr(p, tmp)) return false;
        out.assign((const WCHAR *)tmp.data(), tmp.size());
        return true;
    }

    static bool is_container(CtrlKind k)
    {
        return k == CtrlKind::OpenDropDown || k == CtrlKind::Menu || k == CtrlKind::ComboBox || k == CtrlKind::RadioButtonList;
    }

    [[gnu::noinline]] WINAPI HRESULT add_ctrl(DWORD id, CtrlKind kind, const WCHAR *label, const WCHAR *text = nullptr, BOOL checked = FALSE)
    {
        if (ctrls_.count(id)) return E_UNEXPECTED;
        CustomCtrl c;
        c.kind = kind;
        if (!read_opt_wstr(label, c.label) || !read_opt_wstr(text, c.text)) return E_INVALIDARG;
        c.checked = checked ? TRUE : FALSE;
        ctrls_.emplace(id, std::move(c));
        return S_OK;
    }

    WINAPI HRESULT qi_common(const GUID &iid, void **out, const GUID &primary_iid)
    {
        if (!tt_com_qi_publish(out, nullptr)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        void *iface = nullptr;
        if (g == IID_IUnknown_cd || g == IID_IModalWindow || g == IID_IFileDialog || g == primary_iid) {
            iface = static_cast<I *>(this);
        } else if (g == IID_IFileDialog2) {
            iface = static_cast<IFileDialog2_ *>(&fd2_);
        } else if (g == IID_IFileDialogCustomize || g == IID_IFileDialogCustomizeAlt) {
            iface = static_cast<IFileDialogCustomize_ *>(this);
        } else if (g == IID_IOleWindow_cd) {
            iface = static_cast<IOleWindow_cd *>(this);
        } else if (g == IID_IServiceProvider_cd) {
            iface = static_cast<IServiceProvider_cd *>(this);
        } else if (g == IID_IExplorerBrowserEvents_cd) {
            iface = static_cast<IExplorerBrowserEvents_cd *>(this);
        } else if (g == IID_ICommDlgBrowser_cd || g == IID_ICommDlgBrowser2_cd || g == IID_ICommDlgBrowser3_cd) {
            iface = static_cast<ICommDlgBrowser3_cd *>(this);
        } else {
            return E_NOINTERFACE;
        }
        AddRef();
        return tt_com_qi_publish_ref(out, iface, static_cast<I *>(this));
    }

    struct EventSnap {
        std::vector<IFileDialogEvents_ *> evs;
        static void unwind(void *p)
        {
            auto *snap = static_cast<EventSnap *>(p);
            if (!snap || tt_unwind_ending) return;
            tt::UnwindUndo cont(snap, unwind);
            while (!snap->evs.empty()) {
                IFileDialogEvents_ *ev = snap->evs.back();
                snap->evs.pop_back();
                if (ev && tt_probe_com_iface(ev, 3, true)) { tt::AppCall app; ev->Release(); }
            }
            cont.end();
            delete snap;
        }
    };
    static void com_unwind_release(void *p)
    {
        if (p && !tt_unwind_ending && tt_probe_com_iface(p, 3, true)) { tt::AppCall app; static_cast<tt::IUnknown *>(p)->Release(); }
    }
    void fill_events(std::vector<IFileDialogEvents_ *> &snap)
    {
        if (events_.empty()) return;
        tt::BoxVec<std::pair<DWORD, IFileDialogEvents_ *>> raw;
        if (!raw.v) return;
        if (!tt::try_vec_grow(*raw.v, events_.size()) ||
            !tt::try_vec_grow(snap, snap.size() + events_.size()))
            return;
        raw.v->assign(events_.begin(), events_.end());
        for (size_t i = 0; i < raw.v->size(); i++) {
            const auto [cookie, ev] = (*raw.v)[i];
            if (i > 0) {
                bool still_advised = false;
                for (const auto &cur : events_) {
                    if (cur.first == cookie && cur.second == ev) { still_advised = true; break; }
                }
                if (!still_advised) continue;
            }
            if (!tt_probe_com_iface(ev, 3, true)) continue;
            { tt::AppCall app; ev->AddRef(); }
            snap.push_back(ev);
        }
    }

    static void detach_headless_state(void *ctx, HeadlessDlgState *st)
    {
        auto *self = static_cast<DialogBase *>(ctx);
        for (auto &[cid, c] : self->ctrls_) c.hwnd = nullptr;
        if (self->active_state_ == st) self->active_state_ = nullptr;
        if (self->hwnd_ == st->host) self->hwnd_ = nullptr;
    }

    static void show_unwind(void *p)
    {
        auto *self = static_cast<DialogBase *>(p);
        if (!self) return;
        self->showing_ = false;
        if (!tt_unwind_ending) self->Release();
    }

    /* the program's answer: 0 = the dialog asks, 1 = replace, 2 = do not */
    int ask_overwrite(const wstr &full)
    {
        tt::SelfPin<I> self_pin(static_cast<I *>(this));
        IShellItem_ *item = nullptr;
        int answer = 0;
        if (item_out(full, IID_IShellItem, (void **)&item) != S_OK || !item) return 0;
        {
            tt::UnwindUndo item_guard(item, com_unwind_release);
            if (auto *snap = events_.empty() ? nullptr : new (std::nothrow) EventSnap()) {
                tt::UnwindUndo ev_guard(snap, EventSnap::unwind);
                fill_events(snap->evs);
                for (size_t i = 0; i < snap->evs.size(); i++) {
                    IFileDialogEvents_ *ev = snap->evs[i];
                    int resp = 0;
                    { tt::AppCall app; ev->OnOverwrite(static_cast<IFileDialog_ *>(this), item, &resp); }
                    if (answer != 2 && (resp == 1 || resp == 2)) answer = resp;   /* one refusal is enough */
                    snap->evs[i] = nullptr;
                    { tt::AppCall app; ev->Release(); }
                }
                ev_guard.end();
                delete snap;
            }
            item_guard.end();
        }
        { tt::AppCall app; item->Release(); }
        return answer;
    }

    static void handle_headless_command(void *ctx, WPARAM wp, LPARAM lp)
    {
        auto *self = static_cast<DialogBase *>(ctx);
        if (!self) return;
        tt::SelfPin<I> self_pin(static_cast<I *>(self));
        HeadlessDlgState *st = self->active_state_;
        DWORD cid = (DWORD)(wp & 0xFFFFu);
        DWORD notify = (DWORD)((wp >> 16) & 0xFFFFu);
        if (st && st->filetype_cb && (HWND)lp == st->filetype_cb) {
            if (notify == 1 /* CBN_SELCHANGE */ || notify == 9 /* CBN_SELENDOK */) {
                auto smw = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))CDLG_API("user32", "SendMessageW");
                LRESULT sel = smw ? smw(st->filetype_cb, 0x0147 /* CB_GETCURSEL */, 0, 0) : -1;
                if (sel >= 0 && (size_t)sel < self->types_.size() && (UINT)sel + 1 != self->type_index_) {
                    self->type_index_ = (UINT)sel + 1;
                    if (auto *snap = self->events_.empty() ? nullptr : new (std::nothrow) EventSnap()) {
                        tt::UnwindUndo ev_guard(snap, EventSnap::unwind);
                        self->fill_events(snap->evs);
                        for (size_t i = 0; i < snap->evs.size(); i++) {
                            IFileDialogEvents_ *ev = snap->evs[i];
                            if (tt_probe_com_iface(ev, 9, true)) { tt::AppCall app; ev->OnTypeChange(static_cast<IFileDialog_ *>(self)); }
                            snap->evs[i] = nullptr;
                            if (tt_probe_com_iface(ev, 3, true)) { tt::AppCall app; ev->Release(); }
                        }
                        ev_guard.end();
                        delete snap;
                    }
                }
            }
            return;
        }
        auto cit = self->ctrls_.find(cid);
        if (cit == self->ctrls_.end()) return;
        CtrlKind kind = cit->second.kind;
        if (kind == CtrlKind::PushButton || kind == CtrlKind::CheckButton ||
            kind == CtrlKind::RadioButtonList || kind == CtrlKind::OpenDropDown || kind == CtrlKind::Menu) {
            if (notify != 0 /* BN_CLICKED */) return;
        } else if (kind == CtrlKind::ComboBox) {
            if (notify != 1 /* CBN_SELCHANGE */ && notify != 7 /* CBN_DROPDOWN */ && notify != 9 /* CBN_SELENDOK */)
                return;
        } else {
            return; /* EditBox, Text, Separator, VisualGroup have no IFileDialogControlEvents */
        }
        if (kind == CtrlKind::CheckButton)
            cit->second.checked = !cit->second.checked;
        BOOL checked = cit->second.checked;
        bool has_sel = cit->second.has_sel;
        DWORD sel_item = cit->second.sel_item;
        /* Windows lazily QIs IFileDialogControlEvents only when firing a control event (not in Advise). */
        if (auto *snap = self->events_.empty() ? nullptr : new (std::nothrow) EventSnap()) {
            tt::UnwindUndo ev_guard(snap, EventSnap::unwind);
            self->fill_events(snap->evs);
            for (size_t i = 0; i < snap->evs.size(); i++) {
                IFileDialogEvents_ *ev = snap->evs[i];
                IFileDialogControlEvents *ce = nullptr;
                HRESULT qhr = E_NOINTERFACE;
                GUID iid_ce = IID_IFileDialogControlEvents;
                asm volatile("" : "+m"(iid_ce));
                if (tt_probe_com_iface(ev, 3, true)) { tt::AppCall app; qhr = ev->QueryInterface(iid_ce, (void **)&ce); }
                if (qhr == S_OK && ce) {
                    {
                        tt::UnwindUndo ce_guard(ce, com_unwind_release);
                        if (tt_probe_com_iface(ce, 7, true)) {
                            if (kind == CtrlKind::PushButton) {
                                tt::AppCall app; ce->OnButtonClicked(static_cast<IFileDialogCustomize_ *>(self), cid);
                            } else if (kind == CtrlKind::CheckButton) {
                                tt::AppCall app; ce->OnCheckButtonToggled(static_cast<IFileDialogCustomize_ *>(self), cid, checked);
                            } else if (is_container(kind)) {
                                { tt::AppCall app; ce->OnControlActivating(static_cast<IFileDialogCustomize_ *>(self), cid); }
                                if (has_sel) { tt::AppCall app; ce->OnItemSelected(static_cast<IFileDialogCustomize_ *>(self), cid, sel_item); }
                            }
                        }
                        ce_guard.end();
                    }
                    if (tt_probe_com_iface(ce, 3, true)) { tt::AppCall app; ce->Release(); }
                }
                snap->evs[i] = nullptr;
                if (tt_probe_com_iface(ev, 3, true)) { tt::AppCall app; ev->Release(); }
            }
            ev_guard.end();
            delete snap;
        }
    }

    [[gnu::noinline]] HRESULT show_headless(HWND owner, std::vector<wstr> &&exts_in)
    {
        typedef WORD (WINAPI *reg_t)(const void *);
        typedef HWND (WINAPI *cw_t)(DWORD, const WCHAR *, const WCHAR *, DWORD, int, int, int, int, HWND, HANDLE, HANDLE, void *);
        typedef BOOL (WINAPI *dw_t)(HWND);
        typedef LONG_PTR (WINAPI *swl_t)(HWND, int, LONG_PTR);
        typedef BOOL (WINAPI *pm_t)(void *, HWND, UINT, UINT, UINT);
        typedef BOOL (WINAPI *tm_t)(const void *);
        typedef LRESULT (WINAPI *dm_t)(const void *);
        typedef DWORD (WINAPI *mwmo_t)(DWORD, const HANDLE *, BOOL, DWORD, DWORD);
        typedef DWORD (WINAPI *gtc_t)(void);
        typedef LRESULT (WINAPI *sm_t)(HWND, UINT, WPARAM, LPARAM);
        const WCHAR *cls = (const WCHAR *)u"TitaniaFileDialogHost";
        const WCHAR *cls_sink = (const WCHAR *)u"FloatNotifySink";
        const WCHAR *cls_radio = (const WCHAR *)u"RadioButtonList";
        static bool comdlg32_loaded;
        if (!__atomic_load_n(&comdlg32_loaded, __ATOMIC_ACQUIRE)) {
            if (tt_load_library("comdlg32.dll", nullptr))
                __atomic_store_n(&comdlg32_loaded, true, __ATOMIC_RELEASE);
        }
        static uint8_t regged = 0;
        if (!__atomic_load_n(&regged, __ATOMIC_ACQUIRE)) {
            struct Init {
                static WINAPI __attribute__((noinline, cold)) void run(const WCHAR *c1, const WCHAR *c2, const WCHAR *c3)
                {
                    static const bool done = [&]() {
                        if (auto rfn = (reg_t)CDLG_API("user32", "RegisterClassW")) {
                            struct { UINT style; void *proc; int c, w; HANDLE inst, ico, cur, br; const WCHAR *menu, *name; } wc = {};
                            wc.proc = (void *)headless_dlg_wndproc; wc.name = c1; rfn(&wc);
                            wc.proc = (void *)float_sink_wndproc; wc.name = c2; rfn(&wc);
                            wc.proc = (void *)float_sink_wndproc; wc.name = c3; rfn(&wc);
                        }
                        return true;
                    }();
                    (void)done;
                    __atomic_store_n(&regged, 1, __ATOMIC_RELEASE);
                }
            };
            Init::run(cls, cls_sink, cls_radio);
        }
        auto cw = (cw_t)CDLG_API("user32", "CreateWindowExW");
        auto dw = (dw_t)CDLG_API("user32", "DestroyWindow");
        auto swl = (swl_t)CDLG_API("user32", "SetWindowLongPtrW");
        auto pm = (pm_t)CDLG_API("user32", "PeekMessageW");
        auto tm = (tm_t)CDLG_API("user32", "TranslateMessage");
        auto dm = (dm_t)CDLG_API("user32", "DispatchMessageW");
        auto mwmo = (mwmo_t)CDLG_API("user32", "MsgWaitForMultipleObjects");
        auto gtc = (gtc_t)CDLG_API("kernel32", "GetTickCount");
        auto smw = (sm_t)CDLG_API("user32", "SendMessageW");
        if (!cw || !dw || !pm || !dm) return E_FAIL;

        auto *st = new (std::nothrow) HeadlessDlgState();
        if (!st) return E_OUTOFMEMORY;
        st->exts = std::move(exts_in);
        st->cmd_ctx = this;
        st->on_command = handle_headless_command;
        st->on_unwind_detach = detach_headless_state;
        tt::UnwindUndo hl_guard(static_cast<void *>(st), headless_dlg_unwind);

        HWND w = cw(0, cls, title_.c_str(), 0x80000000u /* WS_POPUP */, 0, 0, 480, 320, owner, nullptr, nullptr, nullptr);
        if (!w) {
            st->cmd_ctx = nullptr;
            st->on_command = nullptr;
            st->on_unwind_detach = nullptr;
            hl_guard.end();
            st->release();
            return E_FAIL;
        }
        st->host = w;
        if (swl) {
            st->addref();
            swl(w, -21 /* GWLP_USERDATA */, (LONG_PTR)st);
        }
        hwnd_ = w;
        active_state_ = st;

        if (!types_.empty()) {
            if (!type_index_) type_index_ = 1;
            HWND cb = cw(0, (const WCHAR *)u"ComboBox", (const WCHAR *)u"", 0x50000003u /* WS_CHILD|WS_VISIBLE|CBS_DROPDOWNLIST */,
                         10, 10, 200, 100, w, (HANDLE)(uintptr_t)0x0470, nullptr, nullptr);
            if (cb && smw) {
                for (auto &t : types_) smw(cb, 0x0143 /* CB_ADDSTRING */, 0, (LPARAM)t.first.c_str());
                int fi = type_index_ >= 1 && type_index_ <= types_.size() ? (int)type_index_ - 1 : 0;
                smw(cb, 0x014E /* CB_SETCURSEL */, (WPARAM)fi, 0);
            }
            st->filetype_cb = cb;
        }

        if (!ctrls_.empty()) {
            HWND sink = cw(0, cls_sink, (const WCHAR *)u"", 0x50000000u /* WS_CHILD|WS_VISIBLE */, 10, 40, 440, 240, w, nullptr, nullptr, nullptr);
            if (sink) {
                int cy = 4;
                struct RectCd { LONG left, top, right, bottom; };
                typedef HDC (WINAPI *gdc_t)(HWND);
                typedef int (WINAPI *rdc_t)(HWND, HDC);
                typedef int (WINAPI *dtw_t)(HDC, const WCHAR *, int, RectCd *, UINT);
                auto gdc = (gdc_t)CDLG_API("user32", "GetDC");
                auto rdc = (rdc_t)CDLG_API("user32", "ReleaseDC");
                auto dtw = (dtw_t)CDLG_API("user32", "DrawTextW");
                auto ew = (BOOL (WINAPI *)(HWND, BOOL))CDLG_API("user32", "EnableWindow");
                for (auto &[cid, c] : ctrls_) {
                    c.hwnd = nullptr;
                    const DWORD vis = (c.state & CDCS_VISIBLE) ? 0x10000000u /* WS_VISIBLE */ : 0u;
                    HANDLE hid = (HANDLE)(uintptr_t)cid;
                    if (c.kind == CtrlKind::PushButton) {
                        c.hwnd = cw(0, (const WCHAR *)u"Button", c.label.c_str(), 0x40000000u | vis /* WS_CHILD|BS_PUSHBUTTON */,
                                    4, cy, 160, 24, sink, hid, nullptr, nullptr);
                        cy += 28;
                    } else if (c.kind == CtrlKind::CheckButton) {
                        int h = 20;
                        if (gdc && rdc && dtw && !c.label.empty()) {
                            if (HDC hdc = gdc(sink)) {
                                RectCd rc = { 0, 0, 160, 0 };
                                dtw(hdc, c.label.c_str(), -1, &rc, 0x0410 /* DT_CALCRECT|DT_WORDBREAK */);
                                if (rc.bottom > h) h = rc.bottom + 4;
                                rdc(sink, hdc);
                            }
                        } else if (c.label.size() > 28) {
                            h = 20 * (int)((c.label.size() + 27) / 28);
                        }
                        c.hwnd = cw(0, (const WCHAR *)u"Button", c.label.c_str(), 0x40002003u | vis /* WS_CHILD|BS_AUTOCHECKBOX|BS_MULTILINE */,
                                    4, cy, 180, h, sink, hid, nullptr, nullptr);
                        if (c.hwnd && c.checked && smw) smw(c.hwnd, 0x00F1 /* BM_SETCHECK */, 1, 0);
                        cy += h + 4;
                    } else if (c.kind == CtrlKind::Text) {
                        const wstr &txt = !c.label.empty() ? c.label : c.text;
                        c.hwnd = cw(0, (const WCHAR *)u"Static", txt.c_str(), 0x40000000u | vis /* WS_CHILD */,
                                    4, cy, 200, 20, sink, hid, nullptr, nullptr);
                        cy += 24;
                    } else if (c.kind == CtrlKind::EditBox) {
                        c.hwnd = cw(0, (const WCHAR *)u"Edit", c.text.c_str(), 0x40000000u | vis /* WS_CHILD */,
                                    4, cy, 200, 22, sink, hid, nullptr, nullptr);
                        cy += 26;
                    } else if (c.kind == CtrlKind::RadioButtonList) {
                        int rh = (int)c.items.size() * 22;
                        if (rh < 22) rh = 22;
                        HWND rl = cw(0, cls_radio, (const WCHAR *)u"", 0x40000000u | vis /* WS_CHILD */,
                                     4, cy, 200, rh, sink, hid, nullptr, nullptr);
                        c.hwnd = rl;
                        if (rl) {
                            int ry = 0;
                            for (auto &[iid, item] : c.items) {
                                if (!(item.state & CDCS_VISIBLE)) continue;
                                cw(0, (const WCHAR *)u"Button", item.label.c_str(), 0x50000009u /* WS_CHILD|WS_VISIBLE|BS_AUTORADIOBUTTON */,
                                   0, ry, 200, 20, rl, hid, nullptr, nullptr);
                                ry += 22;
                            }
                        }
                        cy += rh + 4;
                    }
                    if (c.hwnd && !(c.state & CDCS_ENABLED) && ew) ew(c.hwnd, FALSE);
                }
            }
        }

        if (folder_.empty()) {
            if (!default_folder_.empty()) folder_ = default_folder_;
            else folder_ = current_dir();
        }

        if (!folder_.empty()) item_out(folder_, IID_IShellItem, (void **)&st->pending_item);
        st->pending_evs.clear();
        fill_events(st->pending_evs);
        for (size_t i = 0; i < st->pending_evs.size(); i++) {
            IFileDialogEvents_ *ev = st->pending_evs[i];
            if (st->pending_item) { tt::AppCall app; ev->OnFolderChanging(static_cast<IFileDialog_ *>(this), st->pending_item); }
            { tt::AppCall app; ev->OnFolderChange(static_cast<IFileDialog_ *>(this)); }
            if (!types_.empty()) { tt::AppCall app; ev->OnTypeChange(static_cast<IFileDialog_ *>(this)); }
            st->pending_evs[i] = nullptr;
            { tt::AppCall app; ev->Release(); }
        }
        st->pending_evs.clear();
        if (IShellItem_ *fi = st->pending_item) { st->pending_item = nullptr; tt::AppCall app; fi->Release(); }

        auto pqm = (void (WINAPI *)(int))CDLG_API("user32", "PostQuitMessage");
        DWORD start_ms = gtc ? gtc() : 0;
        HRESULT out_hr = HR_CANCELLED;
        struct MsgCd { HWND h; UINT m; WPARAM wp; LPARAM lp; DWORD t; LONG x, y; };
        tt::GuestScratch<MsgCd> msg;
        if (!msg) {
            out_hr = E_OUTOFMEMORY;
        } else {
        tt::UnwindUndo msg_undo(msg.heap ? (void *)msg.get() : nullptr, [](void *p) { if (p) tt_heap_free(p); });
        for (;;) {
            *msg.get() = {};
            while (pm(msg.get(), nullptr, 0, 0, 1 /* PM_REMOVE */)) {
                if (msg->m == 0x0012 /* WM_QUIT */) {
                    if (pqm) pqm((int)msg->wp);
                    st->done = true; st->ok = false; st->hr = HR_CANCELLED;
                    break;
                }
                if (tm) tm(msg.get());
                dm(msg.get());
                if (st->done) break;
            }
            if (st->done) {
                if (st->ok) {
                    auto gfa = (DWORD (WINAPI *)(const WCHAR *))CDLG_API("kernel32", "GetFileAttributesW");
                    {
                        if (!type_index_ && !types_.empty()) type_index_ = 1;
                        wstr base_dir = !folder_.empty() ? folder_ : default_folder_;
                        wstr fname = name_;
                        auto pick_ext = [&]() -> wstr {
                            if (!filename_filter_.empty()) {
                                wstr fe = ofn_filter_ext(filename_filter_);
                                if (!fe.empty()) return fe;
                            }
                            int fi = (int)type_index_ - 1;
                            if (fi >= 0 && fi < (int)st->exts.size() && !st->exts[fi].empty()) return st->exts[fi];
                            return default_ext_;
                        };
                        if (save_ && !(options_ & FOS_PICKFOLDERS) && !fname.empty() && !default_ext_.empty()) {
                            wstr ext = pick_ext();
                            if (!ext.empty() && !ends_with_ext_ci(fname, ext)) fname += (const WCHAR *)u"." + ext;
                        }
                        wstr full;
                        if (!fname.empty() && last_sep(fname) != wstr::npos) full = fname;
                        else if (!base_dir.empty()) {
                            full = base_dir;
                            if (full.back() != '\\' && full.back() != '/') full.push_back('\\');
                            full += fname;
                        } else full = fname;
                        if (!save_ && !(options_ & FOS_PICKFOLDERS) && !fname.empty() && !default_ext_.empty() && gfa && gfa(full.c_str()) == 0xFFFFFFFFu) {
                            wstr ext = pick_ext();
                            if (!ext.empty() && !ends_with_ext_ci(full, ext)) full += (const WCHAR *)u"." + ext;
                        }
                        results_.clear();
                        if (!full.empty()) results_.push_back(full);
                        st->pending_full = std::move(full);
                    }
                    shown_ok_ = !results_.empty();
                    /* Clear st->done/st->ok before events so Close() called inside callbacks is preserved. */
                    st->done = false;
                    st->ok = false;
                    bool refused = false;
                    if (save_ && (options_ & FOS_OVERWRITEPROMPT) && !st->pending_full.empty() && gfa && gfa(st->pending_full.c_str()) != 0xFFFFFFFFu) {
                        refused = ask_overwrite(st->pending_full) == 2;
                    }
                    if (!refused && item_filter_ && !st->pending_full.empty()) {
                        IShellItemFilter *flt = item_filter_;
                        { tt::AppCall app; flt->AddRef(); }
                        st->pending_flt = flt;
                        if (item_out(st->pending_full, IID_IShellItem, (void **)&st->pending_item) == S_OK && st->pending_item) {
                            st->pending_full.clear();
                            HRESULT ihr;
                            { tt::AppCall app; ihr = flt->IncludeItem(st->pending_item); }
                            if (ihr == S_FALSE) refused = true;
                            IShellItem_ *fi_item = st->pending_item;
                            st->pending_item = nullptr;
                            { tt::AppCall app; fi_item->Release(); }
                        }
                        st->pending_flt = nullptr;
                        { tt::AppCall app; flt->Release(); }
                    }
                    st->pending_full.clear();
                    if (!refused) {
                        st->pending_evs.clear();
                        fill_events(st->pending_evs);
                        for (size_t i = 0; i < st->pending_evs.size(); i++) {
                            IFileDialogEvents_ *ev = st->pending_evs[i];
                            HRESULT ohr;
                            { tt::AppCall app; ohr = ev->OnFileOk(static_cast<IFileDialog_ *>(this)); }
                            if (ohr == S_FALSE) refused = true;
                            st->pending_evs[i] = nullptr;
                            { tt::AppCall app; ev->Release(); }
                        }
                        st->pending_evs.clear();
                    }
                    if (!refused) { out_hr = S_OK; break; }
                    shown_ok_ = false;
                    if (st->done && !st->ok) { out_hr = st->hr; break; }
                } else {
                    out_hr = st->hr;
                    break;
                }
            }
            DWORD now_ms = gtc ? gtc() : start_ms + 2000;
            if (now_ms - start_ms >= 2000) { out_hr = HR_CANCELLED; break; }
            if (mwmo) mwmo(0, nullptr, FALSE, 25, 0x04FF /* QS_ALLINPUT */);
        }
        }
        detach_headless_state(this, st);
        st->cmd_ctx = nullptr;
        st->on_command = nullptr;
        st->on_unwind_detach = nullptr;
        HWND hw = st->host;
        st->host = nullptr;
        if (hw && !st->destroyed) {
            if (swl) {
                if (auto *owned = (HeadlessDlgState *)swl(hw, -21 /* GWLP_USERDATA */, 0))
                    owned->release();
            }
            dw(hw);
        }
        hl_guard.end();
        st->release();
        return out_hr;
    }

public:
    explicit DialogBase(bool save) : save_(save), options_(save ? FOS_OVERWRITEPROMPT | FOS_NOREADONLYRETURN | FOS_PATHMUSTEXIST | FOS_NOCHANGEDIR
                                                                 : FOS_PATHMUSTEXIST | FOS_FILEMUSTEXIST | FOS_NOCHANGEDIR) {}
    virtual ~DialogBase() = default;
    bool has_extra_com() const { return false; }
    void drain_extra_com() {}

    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<Derived *>(p);
        if (!self || tt_unwind_ending) return;
        if (!self->events_.empty() || self->item_filter_ || self->has_extra_com()) {
            tt::UnwindUndo retry(self, destroy);
            self->drain_extra_com();
            while (!self->events_.empty()) {
                IFileDialogEvents_ *ev = self->events_.front().second;
                self->events_.erase(self->events_.begin());
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(ev);
            }
            if (IShellItemFilter *f = self->item_filter_) {
                self->item_filter_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                tt::com_release_safe(f);
            }
            retry.end();
        }
        delete self;
    }

    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(static_cast<Derived *>(this)));
        return (ULONG)r;
    }

    HRESULT WINAPI Show(HWND owner) override
    {
        tt_undo_left();
        if (showing_) return E_UNEXPECTED;
        AddRef(); /* stay alive across re-entrant IFileDialogEvents / message callbacks */
        showing_ = true;
        tt::UnwindUndo show_guard(static_cast<void *>(this), show_unwind);
        HRESULT ret = E_FAIL;
        for (;;) {
            bool need_overwrite = false;
            bool invalid_name = false;
            bool do_headless = false;
            std::vector<wstr> headless_exts;
            {
                std::vector<wstr> exts;
                std::vector<std::string> paths;
                int chosen = -1;
                int r;
                {
                    tt_portal_request req;
                    req.kind = (options_ & FOS_PICKFOLDERS) ? tt_portal_request::FOLDER : save_ ? tt_portal_request::SAVE : tt_portal_request::OPEN;
                    req.owner = owner;
                    req.title = to_u(title_.c_str());
                    req.accept_label = to_u(ok_label_.c_str());
                    for (auto &c : req.accept_label) if (c == '&') c = '_';   /* mnemonic marker */
                    req.multiple = (options_ & FOS_ALLOWMULTISELECT) && !save_;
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
                    r = tt_portal_choose(req, &paths, &chosen);
                }
                if (r == TT_PORTAL_CANCELLED) { ret = HR_CANCELLED; break; }
                if (r != TT_PORTAL_OK) {
                    if (!events_.empty()) {
                        do_headless = true;
                        headless_exts = std::move(exts);
                    } else {
                        ret = E_FAIL;
                        break;
                    }
                } else {
                    if (chosen >= 0) type_index_ = (UINT)chosen + 1;
                    else if (!type_index_ && !types_.empty()) type_index_ = 1;
                    const std::string returned = paths[0];
                    if (save_ && !(options_ & FOS_PICKFOLDERS) && !has_extension(name_part(to_w(paths[0])))) {
                        int fi = (int)type_index_ - 1;
                        wstr ext = fi >= 0 && fi < (int)exts.size() && !exts[fi].empty() ? exts[fi] : default_ext_;
                        if (!ext.empty() && !default_ext_.empty()) paths[0] += "." + to_u(ext.c_str());
                    }
                    results_.clear();
                    shown_ok_ = false;
                    for (auto &p : paths) {
                        wstr w = tt_win_name_of_host(p);
                        if (w.empty() || tt_win_path_is_prefixed(w.c_str())) break;   /* a shell item has no "\\?\" form */
                        results_.push_back(w);
                    }
                    if (results_.size() != paths.size()) {
                        results_.clear();
                        invalid_name = true;
                    } else {
                        name_ = name_part(results_[0]);
                        has_name_ = true;
                        folder_ = dir_part(results_[0]);
                        need_overwrite = save_ && (options_ & (FOS_OVERWRITEPROMPT | FOS_PICKFOLDERS)) == FOS_OVERWRITEPROMPT &&
                                         replaces_unasked(returned, paths[0], results_[0]);
                    }
                }
            }
            if (do_headless) {
                ret = show_headless(owner, std::move(headless_exts));
                break;
            }
            if (invalid_name) { ret = (HRESULT)0x8007007B /* ERROR_INVALID_NAME */; break; }
            if (need_overwrite) {
                auto *full = new (std::nothrow) wstr(results_[0]);
                if (!full) { ret = E_OUTOFMEMORY; break; }
                int answer = 0;
                bool rep_ok = false;
                {
                    tt::UnwindUndo full_guard(full, [](void *p) { delete static_cast<wstr *>(p); });
                    answer = ask_overwrite(*full);
                    if (answer != 2 && !answer) rep_ok = confirm_replace(owner, *full);
                    full_guard.end();
                }
                delete full;
                if (answer == 2 || (!answer && !rep_ok)) continue;
            }
            shown_ok_ = true;
            /* OnFileOk may refuse the choice (S_FALSE): ask again */
            bool refused = false;
            if (auto *snap = events_.empty() ? nullptr : new (std::nothrow) EventSnap()) {
                tt::UnwindUndo ev_guard(snap, EventSnap::unwind);
                fill_events(snap->evs);
                for (size_t i = 0; i < snap->evs.size(); i++) {
                    IFileDialogEvents_ *ev = snap->evs[i];
                    HRESULT ohr = S_OK;
                    if (tt_probe_com_iface(ev, 4, true)) {
                        tt::AppCall app;
                        ohr = ev->OnFileOk(static_cast<IFileDialog_ *>(this));
                    }
                    if (ohr == S_FALSE) refused = true;
                    snap->evs[i] = nullptr;
                    { tt::AppCall app; ev->Release(); }
                }
                ev_guard.end();
                delete snap;
            }
            if (!refused) { ret = S_OK; break; }
            shown_ok_ = false;
        }
        show_guard.end();
        showing_ = false;
        Release();
        return ret;
    }
    HRESULT WINAPI SetFileTypes(UINT n, const COMDLG_FILTERSPEC_ *specs) override
    {
        if (!specs) return E_INVALIDARG;
        if (!types_.empty()) return E_UNEXPECTED;
        if (!n) return S_OK;
        if (!tt_probe_read_array(specs, n, sizeof(COMDLG_FILTERSPEC_)))
            return E_INVALIDARG;
        std::vector<std::pair<wstr, wstr>> tmp;
        if (!tt::try_vec_grow(tmp, (size_t)n))
            return E_OUTOFMEMORY;
        for (UINT i = 0; i < n; i++) {
            COMDLG_FILTERSPEC_ sp{};
            if (!tt_peek_copy(&sp, &specs[i], sizeof(sp))) return E_INVALIDARG;
            wstr name, spec;
            int r1 = try_peek_wstr_c(sp.pszName, name, true);
            if (r1 <= 0) return r1 < 0 ? E_OUTOFMEMORY : E_INVALIDARG;
            int r2 = try_peek_wstr_c(sp.pszSpec, spec, true);
            if (r2 <= 0) return r2 < 0 ? E_OUTOFMEMORY : E_INVALIDARG;
            tmp.emplace_back(std::move(name), std::move(spec));
        }
        types_ = std::move(tmp);
        return S_OK;
    }
    HRESULT WINAPI SetFileTypeIndex(UINT i) override
    {
        if (types_.empty()) return E_FAIL;
        if (i == 0) i = 1;
        else if (i > types_.size()) i = (UINT)types_.size();
        type_index_ = i;
        return S_OK;
    }
    HRESULT WINAPI GetFileTypeIndex(UINT *i) override { return tt::com_poke_u32_ms(i, type_index_) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI Advise(IFileDialogEvents_ *ev, DWORD *cookie) override
    {
        if (!ev || !cookie) return E_INVALIDARG;
        if (!tt_probe_write_obj(cookie)) return E_POINTER;
        if (!tt_probe_com_iface(ev, 10, true)) return E_INVALIDARG;
        if (!tt::try_vec_grow(events_, events_.size() + 1u)) return E_OUTOFMEMORY;
        tt::SelfPin<I> self_pin(static_cast<I *>(this));
        DWORD c = next_cookie_++;
        { tt::AppCall app; ev->AddRef(); }
        events_.push_back({ c, ev });
        HRESULT hr = S_OK;
        if (!tt::com_poke_u32_ms(cookie, c)) {
            IFileDialogEvents_ *drop = nullptr;
            for (size_t i = 0; i < events_.size(); i++) {
                if (events_[i].first == c) {
                    drop = events_[i].second;
                    events_.erase(events_.begin() + (long)i);
                    break;
                }
            }
            if (drop) { tt::AppCall app; drop->Release(); }
            hr = E_POINTER;
        }
        return hr;
    }
    HRESULT WINAPI Unadvise(DWORD cookie) override
    {
        for (size_t i = 0; i < events_.size(); i++)
            if (events_[i].first == cookie) {
                IFileDialogEvents_ *ev = events_[i].second;   /* out of the list first: its Release may come back here */
                events_.erase(events_.begin() + (long)i);
                { tt::AppCall app; ev->Release(); }
                return S_OK;
            }
        return E_INVALIDARG;
    }
    HRESULT WINAPI SetOptions(DWORD fos) override
    {
        /* Undefined/reserved FILEOPENDIALOGOPTIONS bits rejected by Windows */
        if (fos & 0x0DC80411u) return E_INVALIDARG;
        options_ = fos;
        return S_OK;
    }
    HRESULT WINAPI GetOptions(DWORD *fos) override { return tt::com_poke_u32_ms(fos, options_) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetDefaultFolder(IShellItem_ *si) override
    {
        if (!si) { default_folder_.clear(); return S_OK; }
        tt::SelfPin<I> self_pin(static_cast<I *>(this));
        wstr path = item_path(si);
        default_folder_ = std::move(path);
        return S_OK;
    }
    HRESULT WINAPI SetFolder(IShellItem_ *si) override
    {
        if (!si) { folder_.clear(); return S_OK; }
        tt::SelfPin<I> self_pin(static_cast<I *>(this));
        wstr path = item_path(si);
        folder_ = std::move(path);
        return S_OK;
    }
    HRESULT WINAPI GetFolder(IShellItem_ **si) override
    {
        if (!tt::com_clear(si)) return E_INVALIDARG;
        wstr f = !folder_.empty() ? folder_ : default_folder_;
        if (f.empty()) return E_FAIL;
        return item_out(f, IID_IShellItem, (void **)si, E_INVALIDARG);
    }
    HRESULT WINAPI GetCurrentSelection(IShellItem_ **si) override
    {
        if (!tt::com_clear(si)) return E_INVALIDARG;
        if (results_.empty()) return E_FAIL;
        return item_out(results_[0], IID_IShellItem, (void **)si, E_INVALIDARG);
    }
    HRESULT WINAPI SetFileName(const WCHAR *name) override
    {
        if (!name) { name_.clear(); has_name_ = false; return S_OK; }
        wstr s;
        if (!read_opt_wstr(name, s)) return E_INVALIDARG;
        if (s.find_first_of((const WCHAR *)u"*?") != wstr::npos) filename_filter_ = s;
        name_ = s;
        has_name_ = true;
        return S_OK;
    }
    HRESULT WINAPI GetFileName(WCHAR **name) override
    {
        if (!tt::com_clear(name)) return E_INVALIDARG;
        if (!has_name_) return E_FAIL;
        WCHAR *out = co_str(name_);
        if (!out) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(name), out)) { tt_CoTaskMemFree(out); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI SetTitle(const WCHAR *title) override
    {
        tt_undo_left();
        wstr s;
        if (!read_opt_wstr(title, s)) return E_INVALIDARG;
        title_ = std::move(s);
        if (active_state_ && !active_state_->destroyed && hwnd_) {
            if (auto swt = (BOOL (WINAPI *)(HWND, const WCHAR *))CDLG_API("user32", "SetWindowTextW"))
                swt(hwnd_, title_.c_str());
        }
        return S_OK;
    }
    HRESULT WINAPI SetOkButtonLabel(const WCHAR *text) override
    {
        wstr s;
        if (!read_opt_wstr(text, s)) return E_INVALIDARG;
        ok_label_ = std::move(s);
        return S_OK;
    }
    HRESULT WINAPI SetFileNameLabel(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI GetResult(IShellItem_ **si) override
    {
        if (!si || !tt_mem_writable(si, sizeof(*si))) return E_INVALIDARG;
        if (!shown_ok_ || results_.empty()) return E_UNEXPECTED;
        if (!tt::com_clear(si)) return E_INVALIDARG;
        return item_out(results_[0], IID_IShellItem, (void **)si, E_INVALIDARG);
    }
    HRESULT WINAPI AddPlace(IShellItem_ *si, int fdap) override
    {
        if (!si || (fdap != 0 && fdap != 1)) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI SetDefaultExtension(const WCHAR *ext) override
    {
        wstr s;
        if (!read_opt_wstr(ext, s)) return E_INVALIDARG;
        default_ext_ = std::move(s);
        if (!default_ext_.empty() && default_ext_[0] == '.') default_ext_.erase(0, 1);
        return S_OK;
    }
    HRESULT WINAPI Close(HRESULT hr) override
    {
        tt_undo_left();
        if (active_state_) { active_state_->done = true; active_state_->ok = (hr == S_OK); active_state_->hr = hr; }
        return S_OK;
    }
    HRESULT WINAPI SetClientGuid(const GUID &) override { has_client_guid_ = true; return S_OK; }
    HRESULT WINAPI ClearClientData() override { return has_client_guid_ ? S_OK : E_FAIL; }
    HRESULT WINAPI SetFilter(void *pFilter) override
    {
        if (pFilter && !tt_probe_com_iface(pFilter, 3, true)) return E_INVALIDARG;
        tt::SelfPin<I> self_pin(static_cast<I *>(this));
        IShellItemFilter *nf = nullptr;
        HRESULT hr = S_OK;
        if (pFilter) {
            auto *unk = static_cast<tt::IUnknown *>(pFilter);
            HRESULT qhr = E_FAIL;
            {
                tt::GuestScratch<IShellItemFilter *> nf_out;
                if (!nf_out) {
                    hr = E_OUTOFMEMORY;
                } else {
                    tt::UnwindUndo gs_undo(nf_out.heap ? (void *)nf_out.get() : nullptr, [](void *p) { if (p && !tt_unwind_ending) tt_heap_free(p); });
                    *nf_out.get() = nullptr;
                    GUID iid_flt = IID_IShellItemFilter;
                    asm volatile("" : "+m"(iid_flt));
                    { tt::AppCall app; qhr = unk->QueryInterface(iid_flt, (void **)nf_out.get()); }
                    nf = *nf_out.get();
                }
            }
            if (hr >= 0) {
                if (qhr < 0 || !nf) {
                    hr = E_NOINTERFACE;
                } else {
                    tt::UnwindUndo nf_undo(nf, com_unwind_release);
                    if (!tt_probe_com_iface(nf, 5, true)) {
                        nf_undo.end();
                        if (tt_probe_com_iface(nf, 3, true)) { tt::AppCall app; nf->Release(); }
                        hr = E_NOINTERFACE;
                    } else {
                        IShellItemFilter *old = item_filter_;
                        item_filter_ = nf;
                        nf_undo.end();
                        if (old) { tt::AppCall app; old->Release(); }
                    }
                }
            }
        } else {
            IShellItemFilter *old = item_filter_;
            item_filter_ = nullptr;
            if (old) { tt::AppCall app; old->Release(); }
        }
        return hr;
    }

    /* IFileDialogCustomize */
    HRESULT WINAPI EnableOpenDropDown(DWORD id) override
    {
        if (has_open_dropdown_) return E_UNEXPECTED;
        HRESULT hr = add_ctrl(id, CtrlKind::OpenDropDown, nullptr);
        if (hr == S_OK) has_open_dropdown_ = true;
        return hr;
    }
    HRESULT WINAPI AddMenu(DWORD id, const WCHAR *label) override { return add_ctrl(id, CtrlKind::Menu, label); }
    HRESULT WINAPI AddPushButton(DWORD id, const WCHAR *label) override { return add_ctrl(id, CtrlKind::PushButton, label); }
    HRESULT WINAPI AddComboBox(DWORD id) override { return add_ctrl(id, CtrlKind::ComboBox, nullptr); }
    HRESULT WINAPI AddRadioButtonList(DWORD id) override { return add_ctrl(id, CtrlKind::RadioButtonList, nullptr); }
    HRESULT WINAPI AddCheckButton(DWORD id, const WCHAR *label, BOOL checked) override { return add_ctrl(id, CtrlKind::CheckButton, label, nullptr, checked); }
    HRESULT WINAPI AddEditBox(DWORD id, const WCHAR *text) override { return add_ctrl(id, CtrlKind::EditBox, nullptr, text); }
    HRESULT WINAPI AddSeparator(DWORD id) override { return add_ctrl(id, CtrlKind::Separator, nullptr); }
    HRESULT WINAPI AddText(DWORD id, const WCHAR *text) override { return add_ctrl(id, CtrlKind::Text, nullptr, text); }
    HRESULT WINAPI SetControlLabel(DWORD id, const WCHAR *label) override
    {
        tt_undo_left();
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (it->second.kind == CtrlKind::OpenDropDown) return E_NOTIMPL;
        wstr s;
        if (!read_opt_wstr(label, s)) return E_INVALIDARG;
        it->second.label = std::move(s);
        if (it->second.kind == CtrlKind::Text) it->second.text = it->second.label;
        if (active_state_ && !active_state_->destroyed && it->second.hwnd &&
            (it->second.kind == CtrlKind::PushButton || it->second.kind == CtrlKind::CheckButton || it->second.kind == CtrlKind::Text)) {
            if (auto swt = (BOOL (WINAPI *)(HWND, const WCHAR *))CDLG_API("user32", "SetWindowTextW"))
                swt(it->second.hwnd, it->second.label.c_str());
        }
        return S_OK;
    }
    HRESULT WINAPI GetControlState(DWORD id, DWORD *state) override
    {
        if (!state || !tt_mem_writable(state, sizeof(*state))) return E_POINTER;
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (it->second.kind == CtrlKind::OpenDropDown) return E_NOTIMPL;
        return tt::com_poke_u32_ms(state, it->second.state) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetControlState(DWORD id, DWORD state) override
    {
        tt_undo_left();
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (it->second.kind == CtrlKind::OpenDropDown) return E_NOTIMPL;
        it->second.state = state;
        if (active_state_ && !active_state_->destroyed && it->second.hwnd) {
            if (auto ew = (BOOL (WINAPI *)(HWND, BOOL))CDLG_API("user32", "EnableWindow"))
                ew(it->second.hwnd, (state & CDCS_ENABLED) ? TRUE : FALSE);
            if (auto sw = (BOOL (WINAPI *)(HWND, int))CDLG_API("user32", "ShowWindow"))
                sw(it->second.hwnd, (state & CDCS_VISIBLE) ? 5 /* SW_SHOW */ : 0 /* SW_HIDE */);
        }
        return S_OK;
    }
    [[gnu::noinline]] HRESULT WINAPI GetEditBoxText(DWORD id, WCHAR **text) override
    {
        tt_undo_left();
        if (!tt::com_clear(text)) return E_POINTER;
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (it->second.kind != CtrlKind::EditBox) return E_NOINTERFACE;
        if (active_state_ && !active_state_->destroyed && it->second.hwnd) {
            auto gwtl = (int (WINAPI *)(HWND))CDLG_API("user32", "GetWindowTextLengthW");
            auto gwt  = (int (WINAPI *)(HWND, WCHAR *, int))CDLG_API("user32", "GetWindowTextW");
            if (gwtl && gwt) {
                int len = gwtl(it->second.hwnd);
                if (len >= 0 && len < INT_MAX) {
                    wstr live;
                    if (!tt::try_str_reset_resize(live, (size_t)len + 1)) return E_OUTOFMEMORY;
                    int got = gwt(it->second.hwnd, live.data(), len + 1);
                    live.resize(got >= 0 ? (size_t)got : 0);
                    it->second.text = std::move(live);
                }
            }
        }
        WCHAR *out = co_str(it->second.text);
        if (!out) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(text), out)) { tt_CoTaskMemFree(out); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI SetEditBoxText(DWORD id, const WCHAR *text) override
    {
        tt_undo_left();
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (it->second.kind != CtrlKind::EditBox) return E_NOINTERFACE;
        wstr s;
        if (!read_opt_wstr(text, s)) return E_INVALIDARG;
        it->second.text = std::move(s);
        if (active_state_ && !active_state_->destroyed && it->second.hwnd) {
            if (auto swt = (BOOL (WINAPI *)(HWND, const WCHAR *))CDLG_API("user32", "SetWindowTextW"))
                swt(it->second.hwnd, it->second.text.c_str());
        }
        return S_OK;
    }
    HRESULT WINAPI GetCheckButtonState(DWORD id, BOOL *checked) override
    {
        if (!checked || !tt_mem_writable(checked, sizeof(*checked))) return E_POINTER;
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (it->second.kind != CtrlKind::CheckButton) return E_NOINTERFACE;
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(checked), (uint32_t)it->second.checked) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetCheckButtonState(DWORD id, BOOL checked) override
    {
        tt_undo_left();
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (it->second.kind != CtrlKind::CheckButton) return E_NOINTERFACE;
        it->second.checked = checked ? TRUE : FALSE;
        if (active_state_ && !active_state_->destroyed && it->second.hwnd) {
            if (auto smw = (LRESULT (WINAPI *)(HWND, UINT, WPARAM, LPARAM))CDLG_API("user32", "SendMessageW"))
                smw(it->second.hwnd, 0x00F1 /* BM_SETCHECK */, it->second.checked ? 1 : 0, 0);
        }
        return S_OK;
    }
    HRESULT WINAPI AddControlItem(DWORD id, DWORD item_id, const WCHAR *label) override
    {
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (!is_container(it->second.kind)) return E_NOINTERFACE;
        if (it->second.items.count(item_id)) return E_INVALIDARG;
        CustomItem item;
        if (!read_opt_wstr(label, item.label)) return E_INVALIDARG;
        it->second.items.emplace(item_id, std::move(item));
        if (it->second.kind == CtrlKind::OpenDropDown && !it->second.has_sel) {
            it->second.has_sel = true;
            it->second.sel_item = item_id;
        }
        return S_OK;
    }
    HRESULT WINAPI RemoveControlItem(DWORD id, DWORD item_id) override
    {
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (!is_container(it->second.kind)) return E_NOINTERFACE;
        auto iit = it->second.items.find(item_id);
        if (iit == it->second.items.end()) return E_INVALIDARG;
        it->second.items.erase(iit);
        if (it->second.has_sel && it->second.sel_item == item_id) it->second.has_sel = false;
        return S_OK;
    }
    HRESULT WINAPI RemoveAllControlItems(DWORD) override
    {
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetControlItemState(DWORD id, DWORD item_id, DWORD *state) override
    {
        if (!state || !tt_mem_writable(state, sizeof(*state))) return E_POINTER;
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (!is_container(it->second.kind)) return E_NOINTERFACE;
        auto iit = it->second.items.find(item_id);
        if (iit == it->second.items.end()) return E_INVALIDARG;
        return tt::com_poke_u32_ms(state, iit->second.state) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetControlItemState(DWORD id, DWORD item_id, DWORD state) override
    {
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (!is_container(it->second.kind)) return E_NOINTERFACE;
        auto iit = it->second.items.find(item_id);
        if (iit == it->second.items.end()) return E_INVALIDARG;
        iit->second.state = state;
        return S_OK;
    }
    HRESULT WINAPI GetSelectedControlItem(DWORD id, DWORD *item_id) override
    {
        if (!item_id || !tt_mem_writable(item_id, sizeof(*item_id))) return E_POINTER;
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (it->second.kind == CtrlKind::Menu) return E_NOTIMPL;
        if (!is_container(it->second.kind)) return E_NOINTERFACE;
        if (!it->second.has_sel) return E_FAIL;
        return tt::com_poke_u32_ms(item_id, it->second.sel_item) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI SetSelectedControlItem(DWORD id, DWORD item_id) override
    {
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_INVALIDARG;
        if (it->second.kind == CtrlKind::OpenDropDown) return E_NOTIMPL;
        if (!is_container(it->second.kind) || it->second.kind == CtrlKind::Menu) return E_NOINTERFACE;
        if (!it->second.items.count(item_id)) return E_INVALIDARG;
        it->second.has_sel = true;
        it->second.sel_item = item_id;
        return S_OK;
    }
    HRESULT WINAPI StartVisualGroup(DWORD id, const WCHAR *label) override
    {
        if (in_visual_group_) return E_UNEXPECTED;
        HRESULT hr = add_ctrl(id, CtrlKind::VisualGroup, label);
        if (hr == S_OK) in_visual_group_ = true;
        return hr;
    }
    HRESULT WINAPI EndVisualGroup() override
    {
        if (!in_visual_group_) return E_UNEXPECTED;
        in_visual_group_ = false;
        return S_OK;
    }
    HRESULT WINAPI MakeProminent(DWORD id) override { return ctrls_.count(id) ? S_OK : E_FAIL; }
    HRESULT WINAPI SetControlItemText(DWORD id, DWORD item_id, const WCHAR *label) override
    {
        auto it = ctrls_.find(id);
        if (it == ctrls_.end()) return E_FAIL;
        if (!is_container(it->second.kind)) return E_NOINTERFACE;
        auto iit = it->second.items.find(item_id);
        if (iit == it->second.items.end()) return E_INVALIDARG;
        wstr s;
        if (!read_opt_wstr(label, s)) return E_INVALIDARG;
        iit->second.label = std::move(s);
        return S_OK;
    }

    /* IOleWindow */
    HRESULT WINAPI GetWindow(HWND *phwnd) override { tt_undo_left(); return tt::com_poke_ptr_ms(reinterpret_cast<void **>(phwnd), hwnd_) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return S_OK; }

    /* IServiceProvider */
    HRESULT WINAPI QueryService(const GUID &guidService, const GUID &riid, void **ppv) override
    {
        tt_undo_left();
        if (!tt::com_clear(ppv)) return E_POINTER;
        GUID sg{}, rg{};
        if (!tt_probe_read_guid(tt_refiid_ptr(guidService), &sg) ||
            !tt_probe_read_guid(tt_refiid_ptr(riid), &rg))
            return E_INVALIDARG;
        if (sg == IID_ICommDlgBrowser_cd /* SID_SExplorerBrowserFrame */) return static_cast<Derived *>(this)->QueryInterface(rg, ppv);
        if (showing_ && sg == IID_IFolderView_cd &&
            (rg == IID_IFolderView_cd || rg == IID_IFolderView2_cd || rg == IID_IUnknown_cd)) {
            wstr f = !folder_.empty() ? folder_ : default_folder_;
            auto *fv = new (std::nothrow) comdlg_shell::MinFolderView2_cd(std::move(f));
            return tt::com_publish_owned(ppv, fv);
        }
        /* Windows 8+ IFileDialog::QueryService returns E_NOTIMPL for all other services when not showing (itemdlg.c:401-420). */
        return E_NOTIMPL;
    }

    /* IExplorerBrowserEvents */
    HRESULT WINAPI OnNavigationPending(const void *) override { return S_OK; }
    HRESULT WINAPI OnViewCreated(tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI OnNavigationComplete(const void *) override { return S_OK; }
    HRESULT WINAPI OnNavigationFailed(const void *) override { return S_OK; }

    /* ICommDlgBrowser / 2 / 3 */
    HRESULT WINAPI OnDefaultCommand(tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI OnStateChange(tt::IUnknown *, ULONG) override { return S_OK; }
    HRESULT WINAPI IncludeObject(tt::IUnknown *, const void *) override { return S_OK; }
    HRESULT WINAPI Notify(tt::IUnknown *, DWORD) override { return S_OK; }
    HRESULT WINAPI GetDefaultMenuText(tt::IUnknown *, WCHAR *, int) override { return S_FALSE; }
    HRESULT WINAPI GetViewFlags(DWORD *pdwFlags) override { return tt::com_poke_u32_ms(pdwFlags, 0) ? S_OK : E_POINTER; }
    HRESULT WINAPI OnColumnClicked(tt::IUnknown *, int) override { return S_OK; }
    HRESULT WINAPI GetCurrentFilter(WCHAR *psz, int cch) override { if (psz && cch > 0) tt_poke_zero(psz, sizeof(WCHAR)); return S_OK; }
    HRESULT WINAPI OnPreViewCreated(tt::IUnknown *) override { return S_OK; }
};

class OpenDialog final : public DialogBase<OpenDialog, IFileOpenDialog_> {
public:
    OpenDialog() : DialogBase(false) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi_common(iid, out, IID_IFileOpenDialog); }
    HRESULT WINAPI GetResults(IShellItemArray_ **out) override
    {
        if (!tt::com_clear(out)) return E_INVALIDARG;
        if (!shown_ok_) return E_FAIL;
        auto *arr = (IShellItemArray_ *)::tt_shell32_array_for_paths(results_);
        if (!arr) return E_OUTOFMEMORY;
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), arr)) { arr->Release(); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetSelectedItems(IShellItemArray_ **out) override { return GetResults(out); }
};
class SaveDialog final : public DialogBase<SaveDialog, IFileSaveDialog_> {
    tt::ComBox<comdlg_shell::IPropertyStore_cd> props_;
    bool collected_ = false;
public:
    SaveDialog() : DialogBase(true) {}
    ~SaveDialog() override { (void)props_.detach(); }
    bool has_extra_com() const { return (bool)props_; }
    void drain_extra_com()
    {
        if (auto *n = props_.detach()) {
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            n->release();
        }
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi_common(iid, out, IID_IFileSaveDialog); }
    static void pv_unwind_cleanup(void *p)
    {
        if (!p || tt_unwind_ending) return;
        auto *v = static_cast<PROPVARIANT *>(p);
        /* Re-arm free-only guard so chained SEH inside guest Release() still frees v. */
        tt::UnwindUndo free_guard(v, [](void *q) { if (q && !tt_unwind_ending) tt_heap_free(q); });
        PROPVARIANT tmp = *v;
        memset(v, 0, sizeof(*v));
        if (tmp.vt != 0 /* VT_EMPTY */) tt_PropVariantClear(&tmp);
        free_guard.end();
        tt_heap_free(v);
    }
    HRESULT WINAPI SetSaveAsItem(IShellItem_ *si) override
    {
        if (!si) { name_.clear(); has_name_ = false; return S_OK; }
        tt::SelfPin<IFileSaveDialog_> self_pin(this);
        HRESULT hr = S_OK;
        {
            wstr p = item_path(si);
            if (p.empty()) {
                hr = (HRESULT)0x800401E5 /* MK_E_NOOBJECT */;
            } else {
                typedef DWORD (WINAPI *gfa_t)(const WCHAR *);
                auto gfa = (gfa_t)CDLG_API("kernel32", "GetFileAttributesW");
                DWORD attr = gfa ? gfa(p.c_str()) : 0xFFFFFFFFu;
                if (attr == 0xFFFFFFFFu || (attr & 0x10 /* FILE_ATTRIBUTE_DIRECTORY */)) {
                    hr = (HRESULT)0x800401E5 /* MK_E_NOOBJECT */;
                } else {
                    folder_ = dir_part(p); name_ = name_part(p); has_name_ = true;
                }
            }
        }
        return hr;
    }
    HRESULT WINAPI SetProperties(void *pStore) override
    {
        tt_undo_left();
        if (!pStore) { props_.reset(); return S_OK; }
        if (!tt_probe_com_slots(pStore, { 0, 1, 2 }, false)) return E_INVALIDARG;
        tt::SelfPin<IFileSaveDialog_> self_pin(this);
        GUID g = comdlg_shell::IID_IPropertyStore_cd;
        asm volatile("" : "+m"(g));
        comdlg_shell::IPropertyStore_cd *ps = nullptr;
        HRESULT hr = E_NOINTERFACE;
        {
            tt::AppCall app;
            hr = static_cast<tt::IUnknown *>(pStore)->QueryInterface(g, (void **)&ps);
        }
        HRESULT ret = S_OK;
        if (hr < 0 || !ps) {
            ret = hr < 0 ? hr : E_NOINTERFACE;
        } else {
            /* ComBox::adopt already releases ps on allocation failure. */
            auto box = tt::ComBox<comdlg_shell::IPropertyStore_cd>::adopt(ps);
            if (!box) ret = E_OUTOFMEMORY;
            else props_ = std::move(box);
        }
        return ret;
    }
    HRESULT WINAPI SetCollectedProperties(void *pList, BOOL append_default) override
    {
        tt_undo_left();
        if (pList && !tt_probe_com_slots(pList, { 0, 1, 2 }, false)) return E_INVALIDARG;
        collected_ = (pList != nullptr) || (append_default != FALSE);
        return S_OK;
    }
    HRESULT WINAPI GetProperties(void **ppStore) override
    {
        tt_undo_left();
        /* Win11 26100: requires property collection enabled AND dialog showing/shown; leaves *ppStore untouched on failure. */
        if (!collected_ || (!showing_ && !shown_ok_)) return E_UNEXPECTED;
        if (!tt::com_clear(ppStore)) return E_POINTER;
        if (!props_) {
            typedef HRESULT (WINAPI *pscmps_t)(const GUID *, void **);
            auto fn = (pscmps_t)CDLG_API("propsys", "PSCreateMemoryPropertyStore");
            if (!fn) return E_OUTOFMEMORY;
            GUID g = comdlg_shell::IID_IPropertyStore_cd;
            asm volatile("" : "+m"(g));
            comdlg_shell::IPropertyStore_cd *nps = nullptr;
            HRESULT hr = fn(&g, (void **)&nps);
            if (hr < 0 || !nps) return hr < 0 ? hr : E_OUTOFMEMORY;
            auto box = tt::ComBox<comdlg_shell::IPropertyStore_cd>::adopt(nps);
            if (!box) return E_OUTOFMEMORY;
            props_ = std::move(box);
        }
        tt::CallRefs refs;
        AddRef();
        refs.hold(static_cast<IFileSaveDialog_ *>(this));
        auto *ps_node = props_.node();
        if (!ps_node) return E_UNEXPECTED;
        ps_node->pin();
        refs.hold(ps_node, [](void *p) { static_cast<tt::ComBoxNode<comdlg_shell::IPropertyStore_cd> *>(p)->release(); });
        comdlg_shell::IPropertyStore_cd *ps = ps_node->ptr;
        if (!tt::com_addref_safe(ps)) return E_FAIL;
        refs.hold(ps, [](void *p) { tt::com_release_safe(static_cast<comdlg_shell::IPropertyStore_cd *>(p)); });
        refs.undo(ps_node);
        refs.undo(static_cast<IFileSaveDialog_ *>(this));
        if (!tt::com_poke_ptr_ms(ppStore, static_cast<void *>(ps))) return E_POINTER;
        refs.give(ps);
        return S_OK;
    }
    HRESULT WINAPI ApplyProperties(IShellItem_ *psi, void *pStore, HWND, void *) override
    {
        tt_undo_left();
        if (!tt_probe_com_slots(psi, { 0, 1, 2 }, false) || !tt_probe_com_slots(pStore, { 0, 1, 2 }, false))
            return E_INVALIDARG;
        tt::SelfPin<IFileSaveDialog_> self_pin(this);
        HRESULT ret = S_OK;
        {
            tt::CallRefs refs;
            GUID g_ps = comdlg_shell::IID_IPropertyStore_cd;
            GUID g_si2 = comdlg_shell::IID_IShellItem2_cd;
            asm volatile("" : "+m"(g_ps), "+m"(g_si2));
            comdlg_shell::IPropertyStore_cd *src_ps = nullptr;
            comdlg_shell::IShellItem2_cd *si2 = nullptr;
            HRESULT q1 = E_NOINTERFACE, q2 = E_NOINTERFACE;
            { tt::AppCall app; q1 = static_cast<tt::IUnknown *>(pStore)->QueryInterface(g_ps, (void **)&src_ps); }
            if (q1 >= 0 && src_ps) refs.hold(src_ps, com_unwind_release);
            { tt::AppCall app; q2 = psi->QueryInterface(g_si2, (void **)&si2); }
            if (q2 >= 0 && si2) refs.hold(si2, com_unwind_release);
            if (q1 < 0 && q1 != E_NOINTERFACE) {
                ret = q1;
            } else if (q2 < 0 && q2 != E_NOINTERFACE) {
                ret = q2;
            } else if (q1 >= 0 && src_ps && q2 >= 0 && si2) {
                if (!tt_probe_com_slots(src_ps, { 3, 4, 5 }, false) || !tt_probe_com_slots(si2, { 8 }, false)) {
                    ret = E_INVALIDARG;
                } else {
                    comdlg_shell::IPropertyStore_cd *dst_ps = nullptr;
                    HRESULT ghr = E_FAIL;
                    { tt::AppCall app; ghr = si2->GetPropertyStore(2 /* GPS_READWRITE */, g_ps, (void **)&dst_ps); }
                    if (ghr < 0 || !dst_ps) {
                        ret = ghr < 0 ? ghr : E_FAIL;
                    } else {
                        refs.hold(dst_ps, com_unwind_release);
                        if (!tt_probe_com_slots(dst_ps, { 6, 7 }, false)) {
                            ret = E_INVALIDARG;
                        } else {
                            DWORD cnt = 0;
                            HRESULT chr = E_FAIL;
                            { tt::AppCall app; chr = src_ps->GetCount(&cnt); }
                            if (chr < 0) {
                                ret = chr;
                            } else {
                                for (DWORD i = 0; i < cnt && ret >= 0; ++i) {
                                    comdlg_shell::PROPERTYKEY_cd pk = {};
                                    HRESULT ahr = E_FAIL, vhr = E_FAIL;
                                    { tt::AppCall app; ahr = src_ps->GetAt(i, &pk); }
                                    if (ahr < 0) { ret = ahr; break; }
                                    /* Stage in <2 GiB guest heap for non-LAA i386 guest GetValue/SetValue. */
                                    auto *pv = static_cast<PROPVARIANT *>(tt_heap_alloc(sizeof(PROPVARIANT), true));
                                    if (!pv) { ret = E_OUTOFMEMORY; break; }
                                    tt::UnwindUndo pv_undo(pv, pv_unwind_cleanup);
                                    { tt::AppCall app; vhr = src_ps->GetValue(&pk, pv); }
                                    HRESULT shr = S_OK;
                                    if (vhr >= 0) {
                                        { tt::AppCall app; shr = dst_ps->SetValue(&pk, pv); }
                                    }
                                    /* Detach & clear while pv_undo stays armed so SEH in PropVariantClear still frees pv. */
                                    {
                                        PROPVARIANT tmp = *pv;
                                        memset(pv, 0, sizeof(*pv));
                                        if (tmp.vt != 0 /* VT_EMPTY */) tt_PropVariantClear(&tmp);
                                    }
                                    pv_undo.end();
                                    tt_heap_free(pv);
                                    if (vhr < 0) { ret = vhr; break; }
                                    if (shr < 0) { ret = shr; break; }
                                }
                                if (ret >= 0) {
                                    HRESULT cmhr = S_OK;
                                    { tt::AppCall app; cmhr = dst_ps->Commit(); }
                                    if (cmhr < 0) ret = cmhr;
                                }
                            }
                        }
                    }
                }
            }
        }
        return ret;
    }
};

HRESULT create_open(const GUID &iid, void **out) { if (!tt::com_clear(out)) return E_POINTER; OpenDialog *d = new (std::nothrow) OpenDialog; if (!d) return E_OUTOFMEMORY; HRESULT hr = d->QueryInterface(iid, out); d->Release(); return hr; }
HRESULT create_save(const GUID &iid, void **out) { if (!tt::com_clear(out)) return E_POINTER; SaveDialog *d = new (std::nothrow) SaveDialog; if (!d) return E_OUTOFMEMORY; HRESULT hr = d->QueryInterface(iid, out); d->Release(); return hr; }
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
    TT_X(SHGetPathFromIDListA), TT_X(SHGetPathFromIDListEx), TT_X(ILGetSize), TT_X(ILClone), TT_X(ILFindLastID))
