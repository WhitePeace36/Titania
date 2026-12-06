/*
 * explorer.exe (builtin program): the part of Explorer that programs use through COM. Started with
 * -Embedding by out-of-process activation of CLSID_ShellWindows (src/orpc.cpp starts it with the user's
 * filtered token, as the real Explorer runs), it serves the path Chromium, Edge WebView2 and installers
 * take to start a process "as the user" from an elevated one:
 *
 *   IShellWindows::FindWindowSW(CSIDL_DESKTOP, SWC_DESKTOP, SWFO_NEEDDISPATCH) -> the desktop's
 *   IDispatch -> IServiceProvider::QueryService(SID_STopLevelBrowser, IShellBrowser)
 *   -> QueryActiveShellView -> IShellView::GetItemObject(SVGIO_BACKGROUND, IDispatch)
 *   -> IShellFolderViewDual::get_Application -> IShellDispatch2::ShellExecute
 *
 * ShellExecute runs in this process, so the program starts with Explorer's (non-elevated) token. No
 * shell windows exist (Titania has no Explorer windows): FindWindowSW finds only the desktop and the
 * collection is empty. Without -Embedding the program opens its argument (a folder or file) with the
 * Linux desktop's handler, as "explorer.exe <path>" does on Windows. The server exits 10 s after its
 * last object went away.
 */
#include "titania.h"
#include "com.h"

namespace {
template <class F> F fn(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
TT_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IServiceProvider_, 0x6D5140C1, 0x7436, 0x11CE, 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA);
TT_GUID(IID_IOleWindow_, 0x00000114, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellWindows_, 0x85CB6900, 0x4D95, 0x11CF, 0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85);
TT_GUID(IID_IShellBrowser_, 0x000214E2, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellView_, 0x000214E3, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellFolderViewDual_, 0xE7A1AF80, 0x4D96, 0x11CF, 0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85);
TT_GUID(IID_IShellFolderViewDual2_, 0x31C147B6, 0x0ADE, 0x4A3C, 0xB5, 0x14, 0xDD, 0xF9, 0x32, 0xEF, 0x6D, 0x17);
TT_GUID(IID_IShellDispatch_, 0xD8F015C0, 0xC278, 0x11CE, 0xA4, 0x9E, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00);
TT_GUID(IID_IShellDispatch2_, 0xA4C6892C, 0x3BA9, 0x11D2, 0x9D, 0xEA, 0x00, 0xC0, 0x4F, 0xB1, 0x61, 0x62);
TT_GUID(SID_STopLevelBrowser_, 0x4C96BE40, 0x915C, 0x11CF, 0x99, 0xD3, 0x00, 0xAA, 0x00, 0x4A, 0xE8, 0x37);
TT_GUID(CLSID_ShellWindows_, 0x9BA05972, 0xF6A8, 0x11CF, 0xA4, 0x42, 0x00, 0xA0, 0xC9, 0x0A, 0x8F, 0x39);
constexpr HRESULT DISP_E_UNKNOWNNAME_ = (HRESULT)0x80020006, DISP_E_MEMBERNOTFOUND_ = (HRESULT)0x80020003;

LONG live;   /* objects alive: the server ends when none were for 10 s */
LONG factory_refs;   /* references to the class object */
struct VAR { USHORT vt, r1, r2, r3; union { int8_t i1; int16_t i2; int32_t i4; int64_t i8; WCHAR *bstr; void *p; struct { void *a, *b; } rec; }; };
static_assert(sizeof(VAR) == (TT_64 ? 24 : 16));
}

/* the interfaces, in their vtable order (the out-of-process stubs call them by slot) */
namespace ttexp {
struct IDispatch_ : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeInfoCount(UINT *n) = 0;
    virtual HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT, DWORD, LONG *) = 0;
    virtual HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, void *, VAR *, void *, UINT *) = 0;
};
struct IShellWindows_ : IDispatch_ {
    virtual HRESULT WINAPI get_Count(LONG *) = 0;
    virtual HRESULT WINAPI Item(VAR, IDispatch_ **) = 0;
    virtual HRESULT WINAPI _NewEnum(tt::IUnknown **) = 0;
    virtual HRESULT WINAPI Register(IDispatch_ *, LONG, int, LONG *) = 0;
    virtual HRESULT WINAPI RegisterPending(LONG, VAR *, VAR *, int, LONG *) = 0;
    virtual HRESULT WINAPI Revoke(LONG) = 0;
    virtual HRESULT WINAPI OnNavigate(LONG, VAR *) = 0;
    virtual HRESULT WINAPI OnActivated(LONG, short) = 0;
    virtual HRESULT WINAPI FindWindowSW(VAR *, VAR *, int, LONG *, int, IDispatch_ **) = 0;
    virtual HRESULT WINAPI OnCreated(LONG, tt::IUnknown *) = 0;
    virtual HRESULT WINAPI ProcessAttachDetach(short) = 0;
};
struct IServiceProvider_ : tt::IUnknown { virtual HRESULT WINAPI QueryService(const GUID &, const GUID &, void **) = 0; };
struct IShellView_;
struct IShellBrowser_ : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL) = 0;
    virtual HRESULT WINAPI InsertMenusSB(HMENU, void *) = 0;
    virtual HRESULT WINAPI SetMenuSB(HMENU, HANDLE, HWND) = 0;
    virtual HRESULT WINAPI RemoveMenusSB(HMENU) = 0;
    virtual HRESULT WINAPI SetStatusTextSB(const WCHAR *) = 0;
    virtual HRESULT WINAPI EnableModelessSB(BOOL) = 0;
    virtual HRESULT WINAPI TranslateAcceleratorSB(void *, WORD) = 0;
    virtual HRESULT WINAPI BrowseObject(const void *, UINT) = 0;
    virtual HRESULT WINAPI GetViewStateStream(DWORD, void **) = 0;
    virtual HRESULT WINAPI GetControlWindow(UINT, HWND *) = 0;
    virtual HRESULT WINAPI SendControlMsg(UINT, UINT, WPARAM, LPARAM, LRESULT *) = 0;
    virtual HRESULT WINAPI QueryActiveShellView(IShellView_ **) = 0;
    virtual HRESULT WINAPI OnViewWindowActive(IShellView_ *) = 0;
    virtual HRESULT WINAPI SetToolbarItems(void *, UINT, UINT) = 0;
};
struct IShellView_ : tt::IUnknown {
    virtual HRESULT WINAPI GetWindow(HWND *) = 0;
    virtual HRESULT WINAPI ContextSensitiveHelp(BOOL) = 0;
    virtual HRESULT WINAPI TranslateAccelerator(void *) = 0;
    virtual HRESULT WINAPI EnableModeless(BOOL) = 0;
    virtual HRESULT WINAPI UIActivate(UINT) = 0;
    virtual HRESULT WINAPI Refresh() = 0;
    virtual HRESULT WINAPI CreateViewWindow(void *, const void *, void *, const void *, HWND *) = 0;
    virtual HRESULT WINAPI DestroyViewWindow() = 0;
    virtual HRESULT WINAPI GetCurrentInfo(void *) = 0;
    virtual HRESULT WINAPI AddPropertySheetPages(DWORD, void *, LPARAM) = 0;
    virtual HRESULT WINAPI SaveViewState() = 0;
    virtual HRESULT WINAPI SelectItem(const void *, UINT) = 0;
    virtual HRESULT WINAPI GetItemObject(UINT, const GUID &, void **) = 0;
};
struct IShellFolderViewDual2_ : IDispatch_ {
    virtual HRESULT WINAPI get_Application(IDispatch_ **) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch_ **) = 0;
    virtual HRESULT WINAPI get_Folder(void **) = 0;
    virtual HRESULT WINAPI SelectedItems(void **) = 0;
    virtual HRESULT WINAPI get_FocusedItem(void **) = 0;
    virtual HRESULT WINAPI SelectItem(VAR *, int) = 0;
    virtual HRESULT WINAPI PopupItemMenu(void *, VAR, VAR, WCHAR **) = 0;
    virtual HRESULT WINAPI get_Script(IDispatch_ **) = 0;
    virtual HRESULT WINAPI get_ViewOptions(LONG *) = 0;
    virtual HRESULT WINAPI get_CurrentViewMode(UINT *) = 0;
    virtual HRESULT WINAPI put_CurrentViewMode(UINT) = 0;
    virtual HRESULT WINAPI SelectItemRelative(int) = 0;
};
struct IShellDispatch2_ : IDispatch_ {
    virtual HRESULT WINAPI get_Application(IDispatch_ **) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch_ **) = 0;
    virtual HRESULT WINAPI NameSpace(VAR, void **) = 0;
    virtual HRESULT WINAPI BrowseForFolder(LONG, WCHAR *, LONG, VAR, void **) = 0;
    virtual HRESULT WINAPI Windows(IDispatch_ **) = 0;
    virtual HRESULT WINAPI Open(VAR) = 0;
    virtual HRESULT WINAPI Explore(VAR) = 0;
    virtual HRESULT WINAPI MinimizeAll() = 0;
    virtual HRESULT WINAPI UndoMinimizeALL() = 0;
    virtual HRESULT WINAPI FileRun() = 0;
    virtual HRESULT WINAPI CascadeWindows() = 0;
    virtual HRESULT WINAPI TileVertically() = 0;
    virtual HRESULT WINAPI TileHorizontally() = 0;
    virtual HRESULT WINAPI ShutdownWindows() = 0;
    virtual HRESULT WINAPI Suspend() = 0;
    virtual HRESULT WINAPI EjectPC() = 0;
    virtual HRESULT WINAPI SetTime() = 0;
    virtual HRESULT WINAPI TrayProperties() = 0;
    virtual HRESULT WINAPI Help() = 0;
    virtual HRESULT WINAPI FindFiles() = 0;
    virtual HRESULT WINAPI FindComputer() = 0;
    virtual HRESULT WINAPI RefreshMenu() = 0;
    virtual HRESULT WINAPI ControlPanelItem(WCHAR *) = 0;
    virtual HRESULT WINAPI IsRestricted(WCHAR *, WCHAR *, LONG *) = 0;
    virtual HRESULT WINAPI ShellExecute(WCHAR *, VAR, VAR, VAR, VAR) = 0;
};
}
using namespace ttexp;

namespace {
/* reference counting shared by the shell objects; IDispatch answers nothing by name (callers use the vtable) */
template <class D, class I> class Obj : public tt::Com<D, I> {
public:
    Obj() { __atomic_add_fetch(&live, 1, __ATOMIC_ACQ_REL); }
    ~Obj() { __atomic_sub_fetch(&live, 1, __ATOMIC_ACQ_REL); }
};
#define TT_DISPATCH_NONE \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n) return E_POINTER; *n = 0; return S_OK; } \
    HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **t) override { if (t) *t = nullptr; return E_NOTIMPL; } \
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT n, DWORD, LONG *ids) override { for (UINT i = 0; ids && i < n; i++) ids[i] = -1; return DISP_E_UNKNOWNNAME_; } \
    HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, void *, VAR *, void *, UINT *) override { return DISP_E_MEMBERNOTFOUND_; }

HWND desktop(void) { return fn<HWND (WINAPI *)(void)>("user32", "GetDesktopWindow")(); }
WCHAR *bstr_of(const VAR &v) { return v.vt == VT_BSTR ? v.bstr : nullptr; }

class ShellDispatch final : public Obj<ShellDispatch, IShellDispatch2_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IShellDispatch_, &IID_IShellDispatch2_ }); }
    TT_DISPATCH_NONE
    HRESULT WINAPI get_Application(IDispatch_ **out) override { if (!out) return E_POINTER; AddRef(); *out = this; return S_OK; }
    HRESULT WINAPI get_Parent(IDispatch_ **out) override { return get_Application(out); }
    HRESULT WINAPI NameSpace(VAR, void **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI BrowseForFolder(LONG, WCHAR *, LONG, VAR, void **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI Windows(IDispatch_ **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI Open(VAR v) override { return run(bstr_of(v), nullptr, nullptr, nullptr, 1); }
    HRESULT WINAPI Explore(VAR v) override { return run(bstr_of(v), nullptr, nullptr, nullptr, 1); }
    HRESULT WINAPI MinimizeAll() override { return S_OK; }
    HRESULT WINAPI UndoMinimizeALL() override { return S_OK; }
    HRESULT WINAPI FileRun() override { return E_NOTIMPL; }
    HRESULT WINAPI CascadeWindows() override { return S_OK; }
    HRESULT WINAPI TileVertically() override { return S_OK; }
    HRESULT WINAPI TileHorizontally() override { return S_OK; }
    HRESULT WINAPI ShutdownWindows() override { return E_NOTIMPL; }
    HRESULT WINAPI Suspend() override { return E_NOTIMPL; }
    HRESULT WINAPI EjectPC() override { return E_NOTIMPL; }
    HRESULT WINAPI SetTime() override { return E_NOTIMPL; }
    HRESULT WINAPI TrayProperties() override { return E_NOTIMPL; }
    HRESULT WINAPI Help() override { return E_NOTIMPL; }
    HRESULT WINAPI FindFiles() override { return E_NOTIMPL; }
    HRESULT WINAPI FindComputer() override { return E_NOTIMPL; }
    HRESULT WINAPI RefreshMenu() override { return S_OK; }
    HRESULT WINAPI ControlPanelItem(WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI IsRestricted(WCHAR *, WCHAR *, LONG *r) override { if (!r) return E_POINTER; *r = 0; return S_OK; }
    /* IShellDispatch2::ShellExecute(file, args, dir, verb, show): optional arguments come as VT_EMPTY or VT_ERROR */
    HRESULT WINAPI ShellExecute(WCHAR *file, VAR args, VAR dir, VAR verb, VAR show) override
    {
        if (!file || !*file) return E_INVALIDARG;
        int sw = 1;   /* SW_SHOWNORMAL */
        if (show.vt == VT_I4 || show.vt == VT_INT || show.vt == VT_UI4) sw = show.i4;
        else if (show.vt == VT_I2 || show.vt == VT_UI2) sw = show.i2;
        return run(file, bstr_of(args), bstr_of(dir), bstr_of(verb), sw);
    }
private:
    static HRESULT run(const WCHAR *file, const WCHAR *args, const WCHAR *dir, const WCHAR *verb, int show)
    {
        if (!file) return E_INVALIDARG;
        typedef HINSTANCE (WINAPI *se_t)(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, int);
        HINSTANCE r = fn<se_t>("shell32", "ShellExecuteW")(nullptr, verb && *verb ? verb : nullptr, file, args && *args ? args : nullptr, dir && *dir ? dir : nullptr, show);
        if ((uintptr_t)r > 32) return S_OK;
        DWORD e = fn<DWORD (WINAPI *)(void)>("kernel32", "GetLastError")();
        return e ? (HRESULT)(0x80070000u | (e & 0xFFFF)) : E_FAIL;
    }
};

class FolderView final : public Obj<FolderView, IShellFolderViewDual2_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IShellFolderViewDual_, &IID_IShellFolderViewDual2_ }); }
    TT_DISPATCH_NONE
    HRESULT WINAPI get_Application(IDispatch_ **out) override { if (!out) return E_POINTER; *out = new ShellDispatch(); return S_OK; }
    HRESULT WINAPI get_Parent(IDispatch_ **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_Folder(void **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI SelectedItems(void **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_FocusedItem(void **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI SelectItem(VAR *, int) override { return E_NOTIMPL; }
    HRESULT WINAPI PopupItemMenu(void *, VAR, VAR, WCHAR **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_Script(IDispatch_ **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_ViewOptions(LONG *o) override { if (!o) return E_POINTER; *o = 0; return S_OK; }
    HRESULT WINAPI get_CurrentViewMode(UINT *o) override { if (!o) return E_POINTER; *o = 1; return S_OK; }
    HRESULT WINAPI put_CurrentViewMode(UINT) override { return S_OK; }
    HRESULT WINAPI SelectItemRelative(int) override { return E_NOTIMPL; }
};

class ShellView final : public Obj<ShellView, IShellView_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOleWindow_, &IID_IShellView_ }); }
    HRESULT WINAPI GetWindow(HWND *h) override { if (!h) return E_INVALIDARG; *h = desktop(); return S_OK; }
    HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI TranslateAccelerator(void *) override { return S_FALSE; }
    HRESULT WINAPI EnableModeless(BOOL) override { return S_OK; }
    HRESULT WINAPI UIActivate(UINT) override { return S_OK; }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI CreateViewWindow(void *, const void *, void *, const void *, HWND *h) override { if (h) *h = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI DestroyViewWindow() override { return S_OK; }
    HRESULT WINAPI GetCurrentInfo(void *) override { return E_NOTIMPL; }
    HRESULT WINAPI AddPropertySheetPages(DWORD, void *, LPARAM) override { return E_NOTIMPL; }
    HRESULT WINAPI SaveViewState() override { return S_OK; }
    HRESULT WINAPI SelectItem(const void *, UINT) override { return E_NOTIMPL; }
    /* SVGIO_BACKGROUND: the view's automation object */
    HRESULT WINAPI GetItemObject(UINT what, const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if ((what & 0xF) != 0 /* SVGIO_BACKGROUND */) return E_NOTIMPL;
        FolderView *v = new FolderView();
        HRESULT hr = v->QueryInterface(iid, out);
        v->Release();
        return hr;
    }
};

class ShellBrowser final : public Obj<ShellBrowser, IShellBrowser_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOleWindow_, &IID_IShellBrowser_ }); }
    HRESULT WINAPI GetWindow(HWND *h) override { if (!h) return E_INVALIDARG; *h = desktop(); return S_OK; }
    HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return E_NOTIMPL; }
    HRESULT WINAPI InsertMenusSB(HMENU, void *) override { return E_NOTIMPL; }
    HRESULT WINAPI SetMenuSB(HMENU, HANDLE, HWND) override { return E_NOTIMPL; }
    HRESULT WINAPI RemoveMenusSB(HMENU) override { return E_NOTIMPL; }
    HRESULT WINAPI SetStatusTextSB(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI EnableModelessSB(BOOL) override { return S_OK; }
    HRESULT WINAPI TranslateAcceleratorSB(void *, WORD) override { return S_FALSE; }
    HRESULT WINAPI BrowseObject(const void *, UINT) override { return E_NOTIMPL; }
    HRESULT WINAPI GetViewStateStream(DWORD, void **s) override { if (s) *s = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetControlWindow(UINT, HWND *h) override { if (h) *h = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI SendControlMsg(UINT, UINT, WPARAM, LPARAM, LRESULT *r) override { if (r) *r = 0; return E_NOTIMPL; }
    HRESULT WINAPI QueryActiveShellView(IShellView_ **out) override { if (!out) return E_POINTER; *out = new ShellView(); return S_OK; }
    HRESULT WINAPI OnViewWindowActive(IShellView_ *) override { return S_OK; }
    HRESULT WINAPI SetToolbarItems(void *, UINT, UINT) override { return E_NOTIMPL; }
};

/* the desktop as FindWindowSW hands it out: IDispatch with the top-level browser as a service */
class DesktopDispatch final : public Obj<DesktopDispatch, IDispatch_> {
    class Services final : public IServiceProvider_ {
    public:
        DesktopDispatch *owner;
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return owner->QueryInterface(iid, out); }
        ULONG WINAPI AddRef() override { return owner->AddRef(); }
        ULONG WINAPI Release() override { return owner->Release(); }
        HRESULT WINAPI QueryService(const GUID &sid, const GUID &iid, void **out) override
        {
            if (!out) return E_POINTER;
            *out = nullptr;
            if (!(sid == SID_STopLevelBrowser_) && !(sid == IID_IShellBrowser_)) return E_NOINTERFACE;   /* SVC_E_UNKNOWNSERVICE as Windows' shell answers */
            ShellBrowser *b = new ShellBrowser();
            HRESULT hr = b->QueryInterface(iid, out);
            b->Release();
            return hr;
        }
    } services_;
public:
    DesktopDispatch() { services_.owner = this; }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (out && iid == IID_IServiceProvider_) { AddRef(); *out = &services_; return S_OK; }
        return qi(iid, out, { &IID_IDispatch_ });
    }
    TT_DISPATCH_NONE
};

class ShellWindows final : public Obj<ShellWindows, IShellWindows_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IShellWindows_ }); }
    TT_DISPATCH_NONE
    HRESULT WINAPI get_Count(LONG *n) override { if (!n) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI Item(VAR, IDispatch_ **o) override { if (!o) return E_POINTER; *o = nullptr; return S_FALSE; }
    HRESULT WINAPI _NewEnum(tt::IUnknown **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI Register(IDispatch_ *, LONG, int, LONG *c) override { if (c) *c = 0; return E_NOTIMPL; }
    HRESULT WINAPI RegisterPending(LONG, VAR *, VAR *, int, LONG *c) override { if (c) *c = 0; return E_NOTIMPL; }
    HRESULT WINAPI Revoke(LONG) override { return E_NOTIMPL; }
    HRESULT WINAPI OnNavigate(LONG, VAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI OnActivated(LONG, short) override { return E_NOTIMPL; }
    /* only the desktop (SWC_DESKTOP) exists */
    HRESULT WINAPI FindWindowSW(VAR *, VAR *, int cls, LONG *hwnd, int opts, IDispatch_ **out) override
    {
        if (out) *out = nullptr;
        if (hwnd) *hwnd = 0;
        if (cls != 8 /* SWC_DESKTOP */) return S_FALSE;
        if (hwnd) *hwnd = (LONG)(LONG_PTR)desktop();
        if (opts & 1 /* SWFO_NEEDDISPATCH */) {
            if (!out) return E_POINTER;
            *out = new DesktopDispatch();
        }
        return S_OK;
    }
    HRESULT WINAPI OnCreated(LONG, tt::IUnknown *) override { return E_NOTIMPL; }
    HRESULT WINAPI ProcessAttachDetach(short) override { return S_OK; }
};

} // namespace

namespace tt_explorer_com {
struct IClassFactory_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) = 0;
    virtual HRESULT WINAPI LockServer(BOOL lock) = 0;
};
} // namespace tt_explorer_com

namespace {
using tt_explorer_com::IClassFactory_;
class Factory final : public IClassFactory_ {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IClassFactory) { *out = this; AddRef(); return S_OK; }
        *out = nullptr; return E_NOINTERFACE;
    }
    /* references to the class object: COM's registration holds some, a client that keeps the factory
     * (CoGetClassObject) others; the server must not end under the latter (review 103 F12) */
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&factory_refs, 1, __ATOMIC_ACQ_REL) + 1; }
    ULONG WINAPI Release() override { return (ULONG)__atomic_sub_fetch(&factory_refs, 1, __ATOMIC_ACQ_REL) + 1; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        ShellWindows *w = new ShellWindows();
        HRESULT hr = w->QueryInterface(iid, out);
        w->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL lock) override { __atomic_add_fetch(&live, lock ? 1 : -1, __ATOMIC_ACQ_REL); return S_OK; }
} factory;
}

int tt_explorer_main(void)
{
    const WCHAR *cl = fn<const WCHAR *(WINAPI *)(void)>("kernel32", "GetCommandLineW")();
    int argc = 0;
    WCHAR **argv = fn<WCHAR **(WINAPI *)(const WCHAR *, int *)>("shell32", "CommandLineToArgvW")(cl, &argc);
    bool embedding = false;
    const WCHAR *open = nullptr;
    for (int i = 1; argv && i < argc; i++) {
        tt::U8 a(argv[i]);
        if (a.c_str() && (!strcasecmp(a.c_str(), "-Embedding") || !strcasecmp(a.c_str(), "/Embedding") || !strcasecmp(a.c_str(), "/Automation"))) embedding = true;
        else if (!open && argv[i][0] && argv[i][0] != '/') open = argv[i];
    }
    if (!embedding) {   /* "explorer.exe <path>": open it with the desktop's handler */
        if (open) {
            typedef HINSTANCE (WINAPI *se_t)(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, int);
            fn<se_t>("shell32", "ShellExecuteW")(nullptr, nullptr, open, nullptr, nullptr, 1);
        }
        return 1;   /* Explorer's exit code for a path it opened */
    }
    fn<HRESULT (WINAPI *)(void *, DWORD)>("ole32", "CoInitializeEx")(nullptr, 2 /* COINIT_APARTMENTTHREADED */);
    typedef HRESULT (WINAPI *reg_t)(const GUID *, tt::IUnknown *, DWORD, DWORD, DWORD *);
    typedef HRESULT (WINAPI *revoke_t)(DWORD);
    reg_t reg = fn<reg_t>("ole32", "CoRegisterClassObject");
    revoke_t revoke = fn<revoke_t>("ole32", "CoRevokeClassObject");
    DWORD cookie = 0;
    LONG before = __atomic_load_n(&factory_refs, __ATOMIC_ACQUIRE);
    HRESULT hr = reg(&CLSID_ShellWindows_, &factory, 4 /* CLSCTX_LOCAL_SERVER */, 1 /* REGCLS_MULTIPLEUSE */, &cookie);
    if (hr < 0) return 2;
    LONG own = __atomic_load_n(&factory_refs, __ATOMIC_ACQUIRE) - before;   /* the registration's references */
    typedef UINT_PTR (WINAPI *settimer_t)(HWND, UINT_PTR, UINT, void *);
    fn<settimer_t>("user32", "SetTimer")(nullptr, 0, 1000, nullptr);
    struct MSG_ { HWND h; UINT m; WPARAM w; LPARAM l; DWORD t; LONG x, y; DWORD priv; } msg;
    typedef BOOL (WINAPI *gm_t)(MSG_ *, HWND, UINT, UINT);
    typedef BOOL (WINAPI *pm_t)(MSG_ *, HWND, UINT, UINT, UINT);
    auto busy = [&](LONG reg_refs) { return __atomic_load_n(&live, __ATOMIC_ACQUIRE) > 0 || __atomic_load_n(&factory_refs, __ATOMIC_ACQUIRE) > reg_refs; };
    int idle = 0;
    while (fn<gm_t>("user32", "GetMessageW")(&msg, nullptr, 0, 0) > 0) {
        if (msg.m == 0x0113 /* WM_TIMER */ && !msg.h) {
            idle = busy(own) ? 0 : idle + 1;
            if (idle < 10) continue;
            /* bug (review 103 F12): the loop ended first and revoked after; an activation in between got a
             * class object of a server on its way out. Revoke, run what arrived meanwhile, look again. */
            revoke(cookie); cookie = 0;
            while (fn<pm_t>("user32", "PeekMessageW")(&msg, nullptr, 0, 0, 1 /* PM_REMOVE */)) {
                fn<BOOL (WINAPI *)(const MSG_ *)>("user32", "TranslateMessage")(&msg);
                fn<LRESULT (WINAPI *)(const MSG_ *)>("user32", "DispatchMessageW")(&msg);
            }
            if (!busy(0)) break;
            before = __atomic_load_n(&factory_refs, __ATOMIC_ACQUIRE);
            if (reg(&CLSID_ShellWindows_, &factory, 4, 1, &cookie) < 0) break;
            own = __atomic_load_n(&factory_refs, __ATOMIC_ACQUIRE) - before;
            idle = 0;
            continue;
        }
        fn<BOOL (WINAPI *)(const MSG_ *)>("user32", "TranslateMessage")(&msg);
        fn<LRESULT (WINAPI *)(const MSG_ *)>("user32", "DispatchMessageW")(&msg);
    }
    if (cookie) revoke(cookie);
    fn<void (WINAPI *)(void)>("ole32", "CoUninitialize")();
    return 0;
}
