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
#include "proclist.h"
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#include <vector>
#include <new>

namespace {
template <class F> F fn(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }
TT_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeInfo_, 0x00020401, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IServiceProvider_, 0x6D5140C1, 0x7436, 0x11CE, 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA);
TT_GUID(IID_IOleWindow_, 0x00000114, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellWindows_, 0x85CB6900, 0x4D95, 0x11CF, 0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85);
TT_GUID(IID_IShellBrowser_, 0x000214E2, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellView_, 0x000214E3, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellFolderViewDual_, 0xE7A1AF80, 0x4D96, 0x11CF, 0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85);
TT_GUID(IID_IShellFolderViewDual2_, 0x31C147B6, 0x0ADE, 0x4A3C, 0xB5, 0x14, 0xDD, 0xF9, 0x32, 0xEF, 0x6D, 0x17);
TT_GUID(IID_IShellFolderViewDual3_, 0x29EC8E6C, 0x46D3, 0x411F, 0xBA, 0xAA, 0x61, 0x1A, 0x6C, 0x9C, 0xAC, 0x66);
TT_GUID(IID_IWebBrowser_, 0xEAB22AC1, 0x30C1, 0x11CF, 0xA7, 0xEB, 0x00, 0x00, 0xC0, 0x5B, 0xAE, 0x0B);
TT_GUID(IID_IWebBrowserApp_, 0x0002DF05, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IWebBrowser2_, 0xD30C1661, 0xCDAF, 0x11D0, 0x8A, 0x3E, 0x00, 0xC0, 0x4F, 0xC9, 0xE2, 0x6E);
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
    virtual HRESULT WINAPI FindPrinter(WCHAR *, WCHAR *, WCHAR *) = 0;
    virtual HRESULT WINAPI GetSystemInformation(WCHAR *, VAR *) = 0;
    virtual HRESULT WINAPI ServiceStart(WCHAR *, VAR, VAR *) = 0;
    virtual HRESULT WINAPI ServiceStop(WCHAR *, VAR, VAR *) = 0;
    virtual HRESULT WINAPI IsServiceRunning(WCHAR *, VAR *) = 0;
    virtual HRESULT WINAPI CanStartStopService(WCHAR *, VAR *) = 0;
    virtual HRESULT WINAPI ShowBrowserBar(WCHAR *, VAR, VAR *) = 0;
};
struct TYPEATTR_exp {
    GUID guid; DWORD lcid, dwReserved; LONG memidConstructor, memidDestructor; WCHAR *lpstrSchema;
    DWORD cbSizeInstance; int32_t typekind; WORD cFuncs, cVars, cImplTypes, cbSizeVft, cbAlignment, wTypeFlags;
    WORD wMajorVerNum, wMinorVerNum; uintptr_t td0; WORD td1, td2; uintptr_t idl0; WORD idl1, idl2;
};
static_assert(sizeof(TYPEATTR_exp) == (TT_64 ? 96 : 76), "TYPEATTR ABI size");
struct ITypeInfo_exp : tt::IUnknown {
    virtual HRESULT WINAPI GetTypeAttr(TYPEATTR_exp **) = 0;
    virtual HRESULT WINAPI GetTypeComp(void **) = 0;
    virtual HRESULT WINAPI GetFuncDesc(UINT, void **) = 0;
    virtual HRESULT WINAPI GetVarDesc(UINT, void **) = 0;
    virtual HRESULT WINAPI GetNames(LONG, WCHAR **, UINT, UINT *) = 0;
    virtual HRESULT WINAPI GetRefTypeOfImplType(UINT, DWORD *) = 0;
    virtual HRESULT WINAPI GetImplTypeFlags(UINT, int *) = 0;
    virtual HRESULT WINAPI GetIDsOfNames(WCHAR **, UINT, LONG *) = 0;
    virtual HRESULT WINAPI Invoke(void *, LONG, WORD, void *, VAR *, void *, UINT *) = 0;
    virtual HRESULT WINAPI GetDocumentation(LONG, WCHAR **, WCHAR **, DWORD *, WCHAR **) = 0;
    virtual HRESULT WINAPI GetDllEntry(LONG, int, WCHAR **, WCHAR **, WORD *) = 0;
    virtual HRESULT WINAPI GetRefTypeInfo(DWORD, ITypeInfo_exp **) = 0;
    virtual HRESULT WINAPI AddressOfMember(LONG, int, void **) = 0;
    virtual HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **) = 0;
    virtual HRESULT WINAPI GetMops(LONG, WCHAR **) = 0;
    virtual HRESULT WINAPI GetContainingTypeLib(void **, UINT *) = 0;
    virtual void WINAPI ReleaseTypeAttr(TYPEATTR_exp *) = 0;
    virtual void WINAPI ReleaseFuncDesc(void *) = 0;
    virtual void WINAPI ReleaseVarDesc(void *) = 0;
};
struct IShellFolderViewDual3_ : IShellFolderViewDual2_ {
    virtual HRESULT WINAPI get_GroupBy(WCHAR **) = 0;
    virtual HRESULT WINAPI put_GroupBy(WCHAR *) = 0;
    virtual HRESULT WINAPI get_FolderFlags(DWORD *) = 0;
    virtual HRESULT WINAPI put_FolderFlags(DWORD) = 0;
    virtual HRESULT WINAPI get_SortColumns(WCHAR **) = 0;
    virtual HRESULT WINAPI put_SortColumns(WCHAR *) = 0;
    virtual HRESULT WINAPI put_IconSize(int) = 0;
    virtual HRESULT WINAPI get_IconSize(int *) = 0;
    virtual HRESULT WINAPI FilterView(WCHAR *) = 0;
};
struct IWebBrowser2_ : IDispatch_ {
    virtual HRESULT WINAPI GoBack() = 0;
    virtual HRESULT WINAPI GoForward() = 0;
    virtual HRESULT WINAPI GoHome() = 0;
    virtual HRESULT WINAPI GoSearch() = 0;
    virtual HRESULT WINAPI Navigate(WCHAR *, VAR *, VAR *, VAR *, VAR *) = 0;
    virtual HRESULT WINAPI Refresh() = 0;
    virtual HRESULT WINAPI Refresh2(VAR *) = 0;
    virtual HRESULT WINAPI Stop() = 0;
    virtual HRESULT WINAPI get_Application(IDispatch_ **) = 0;
    virtual HRESULT WINAPI get_Parent(IDispatch_ **) = 0;
    virtual HRESULT WINAPI get_Container(IDispatch_ **) = 0;
    virtual HRESULT WINAPI get_Document(IDispatch_ **) = 0;
    virtual HRESULT WINAPI get_TopLevelContainer(short *) = 0;
    virtual HRESULT WINAPI get_Type(WCHAR **) = 0;
    virtual HRESULT WINAPI get_Left(LONG *) = 0;
    virtual HRESULT WINAPI put_Left(LONG) = 0;
    virtual HRESULT WINAPI get_Top(LONG *) = 0;
    virtual HRESULT WINAPI put_Top(LONG) = 0;
    virtual HRESULT WINAPI get_Width(LONG *) = 0;
    virtual HRESULT WINAPI put_Width(LONG) = 0;
    virtual HRESULT WINAPI get_Height(LONG *) = 0;
    virtual HRESULT WINAPI put_Height(LONG) = 0;
    virtual HRESULT WINAPI get_LocationName(WCHAR **) = 0;
    virtual HRESULT WINAPI get_LocationURL(WCHAR **) = 0;
    virtual HRESULT WINAPI get_Busy(short *) = 0;
    virtual HRESULT WINAPI Quit() = 0;
    virtual HRESULT WINAPI ClientToWindow(int *, int *) = 0;
    virtual HRESULT WINAPI PutProperty(WCHAR *, VAR) = 0;
    virtual HRESULT WINAPI GetProperty(WCHAR *, VAR *) = 0;
    virtual HRESULT WINAPI get_Name(WCHAR **) = 0;
    virtual HRESULT WINAPI get_HWND(intptr_t *) = 0;
    virtual HRESULT WINAPI get_FullName(WCHAR **) = 0;
    virtual HRESULT WINAPI get_Path(WCHAR **) = 0;
    virtual HRESULT WINAPI get_Visible(short *) = 0;
    virtual HRESULT WINAPI put_Visible(short) = 0;
    virtual HRESULT WINAPI get_StatusBar(short *) = 0;
    virtual HRESULT WINAPI put_StatusBar(short) = 0;
    virtual HRESULT WINAPI get_StatusText(WCHAR **) = 0;
    virtual HRESULT WINAPI put_StatusText(WCHAR *) = 0;
    virtual HRESULT WINAPI get_ToolBar(int *) = 0;
    virtual HRESULT WINAPI put_ToolBar(int) = 0;
    virtual HRESULT WINAPI get_MenuBar(short *) = 0;
    virtual HRESULT WINAPI put_MenuBar(short) = 0;
    virtual HRESULT WINAPI get_FullScreen(short *) = 0;
    virtual HRESULT WINAPI put_FullScreen(short) = 0;
    virtual HRESULT WINAPI Navigate2(VAR *, VAR *, VAR *, VAR *, VAR *) = 0;
    virtual HRESULT WINAPI QueryStatusWB(int, int *) = 0;
    virtual HRESULT WINAPI ExecWB(int, int, VAR *, VAR *) = 0;
    virtual HRESULT WINAPI ShowBrowserBar(VAR *, VAR *, VAR *) = 0;
    virtual HRESULT WINAPI get_ReadyState(int *) = 0;
    virtual HRESULT WINAPI get_Offline(short *) = 0;
    virtual HRESULT WINAPI put_Offline(short) = 0;
    virtual HRESULT WINAPI get_Silent(short *) = 0;
    virtual HRESULT WINAPI put_Silent(short) = 0;
    virtual HRESULT WINAPI get_RegisterAsBrowser(short *) = 0;
    virtual HRESULT WINAPI put_RegisterAsBrowser(short) = 0;
    virtual HRESULT WINAPI get_RegisterAsDropTarget(short *) = 0;
    virtual HRESULT WINAPI put_RegisterAsDropTarget(short) = 0;
    virtual HRESULT WINAPI get_TheaterMode(short *) = 0;
    virtual HRESULT WINAPI put_TheaterMode(short) = 0;
    virtual HRESULT WINAPI get_AddressBar(short *) = 0;
    virtual HRESULT WINAPI put_AddressBar(short) = 0;
    virtual HRESULT WINAPI get_Resizable(short *) = 0;
    virtual HRESULT WINAPI put_Resizable(short) = 0;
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

class MinimalTypeInfo final : public Obj<MinimalTypeInfo, ITypeInfo_exp> {
    TYPEATTR_exp attr_{};
public:
    explicit MinimalTypeInfo(const GUID &g)
    {
        attr_.guid = g;
        attr_.memidConstructor = -1;
        attr_.memidDestructor = -1;
        attr_.typekind = 4 /* TKIND_DISPATCH */;
        attr_.cbAlignment = 4;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ITypeInfo_ }); }
    HRESULT WINAPI GetTypeAttr(TYPEATTR_exp **pp) override
    {
        if (!pp || !tt_mem_writable(pp, sizeof(*pp))) return E_INVALIDARG;
        *pp = nullptr;
        auto *copy = (TYPEATTR_exp *)tt_heap_alloc(sizeof(TYPEATTR_exp), true);
        if (!copy) return E_OUTOFMEMORY;
        *copy = attr_;
        *pp = copy;
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(void **p) override { if (p) *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetFuncDesc(UINT, void **p) override { if (p) *p = nullptr; return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetVarDesc(UINT, void **p) override { if (p) *p = nullptr; return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetNames(LONG, WCHAR **, UINT, UINT *n) override { if (n) *n = 0; return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, DWORD *) override { return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetImplTypeFlags(UINT, int *) override { return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetIDsOfNames(WCHAR **, UINT n, LONG *ids) override { for (UINT i = 0; ids && i < n; i++) ids[i] = -1; return DISP_E_UNKNOWNNAME_; }
    HRESULT WINAPI Invoke(void *, LONG, WORD, void *, VAR *, void *, UINT *) override { return DISP_E_MEMBERNOTFOUND_; }
    HRESULT WINAPI GetDocumentation(LONG, WCHAR **a, WCHAR **b, DWORD *c, WCHAR **d) override { if (a) *a = nullptr; if (b) *b = nullptr; if (c) *c = 0; if (d) *d = nullptr; return S_OK; }
    HRESULT WINAPI GetDllEntry(LONG, int, WCHAR **, WCHAR **, WORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetRefTypeInfo(DWORD, ITypeInfo_exp **p) override { if (p) *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI AddressOfMember(LONG, int, void **p) override { if (p) *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **p) override { if (p) *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetMops(LONG, WCHAR **p) override { if (p) *p = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetContainingTypeLib(void **p, UINT *i) override { if (p) *p = nullptr; if (i) *i = 0; return E_NOTIMPL; }
    void WINAPI ReleaseTypeAttr(TYPEATTR_exp *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(void *) override {}
    void WINAPI ReleaseVarDesc(void *) override {}
};

#define TT_DISPATCH_TYPEINFO(ti_iid) \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n) return E_POINTER; *n = 1; return S_OK; } \
    HRESULT WINAPI GetTypeInfo(UINT i, DWORD, void **t) override { \
        if (!t) return E_POINTER; *t = nullptr; \
        if (i != 0) return (HRESULT)0x8002000B /* DISP_E_BADINDEX */; \
        *t = new (std::nothrow) MinimalTypeInfo(ti_iid); \
        return *t ? S_OK : E_OUTOFMEMORY; \
    } \
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT n, DWORD, LONG *ids) override { for (UINT i = 0; ids && i < n; i++) ids[i] = -1; return DISP_E_UNKNOWNNAME_; } \
    HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, void *, VAR *, void *, UINT *) override { return DISP_E_MEMBERNOTFOUND_; }

HWND desktop(void) { return fn<HWND (WINAPI *)(void)>("user32", "GetDesktopWindow")(); }
WCHAR *bstr_of(const VAR &v) { return v.vt == VT_BSTR ? v.bstr : nullptr; }

class ShellDispatch final : public Obj<ShellDispatch, IShellDispatch2_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IShellDispatch_, &IID_IShellDispatch2_ }); }
    TT_DISPATCH_TYPEINFO(IID_IShellDispatch2_)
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
    HRESULT WINAPI FindPrinter(WCHAR *, WCHAR *, WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetSystemInformation(WCHAR *, VAR *r) override { if (r && tt_mem_writable(r, sizeof(*r))) memset(r, 0, sizeof(*r)); return E_NOTIMPL; }
    HRESULT WINAPI ServiceStart(WCHAR *, VAR, VAR *r) override { if (r && tt_mem_writable(r, sizeof(*r))) memset(r, 0, sizeof(*r)); return E_NOTIMPL; }
    HRESULT WINAPI ServiceStop(WCHAR *, VAR, VAR *r) override { if (r && tt_mem_writable(r, sizeof(*r))) memset(r, 0, sizeof(*r)); return E_NOTIMPL; }
    HRESULT WINAPI IsServiceRunning(WCHAR *, VAR *r) override { if (r && tt_mem_writable(r, sizeof(*r))) memset(r, 0, sizeof(*r)); return E_NOTIMPL; }
    HRESULT WINAPI CanStartStopService(WCHAR *, VAR *r) override { if (r && tt_mem_writable(r, sizeof(*r))) memset(r, 0, sizeof(*r)); return E_NOTIMPL; }
    HRESULT WINAPI ShowBrowserBar(WCHAR *, VAR, VAR *r) override { if (r && tt_mem_writable(r, sizeof(*r))) memset(r, 0, sizeof(*r)); return E_NOTIMPL; }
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

class FolderView final : public Obj<FolderView, IShellFolderViewDual3_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IShellFolderViewDual_, &IID_IShellFolderViewDual2_, &IID_IShellFolderViewDual3_ }); }
    TT_DISPATCH_TYPEINFO(IID_IShellFolderViewDual3_)
    HRESULT WINAPI get_Application(IDispatch_ **out) override { if (!out) return E_POINTER; *out = new (std::nothrow) ShellDispatch(); return *out ? S_OK : E_OUTOFMEMORY; }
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
    HRESULT WINAPI get_GroupBy(WCHAR **o) override { if (o) *o = nullptr; return S_FALSE; }
    HRESULT WINAPI put_GroupBy(WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_FolderFlags(DWORD *o) override { if (!o) return E_POINTER; *o = 0; return S_OK; }
    HRESULT WINAPI put_FolderFlags(DWORD) override { return S_OK; }
    HRESULT WINAPI get_SortColumns(WCHAR **o) override { if (o) *o = nullptr; return S_FALSE; }
    HRESULT WINAPI put_SortColumns(WCHAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI put_IconSize(int) override { return S_OK; }
    HRESULT WINAPI get_IconSize(int *o) override { if (!o) return E_POINTER; *o = 32; return S_OK; }
    HRESULT WINAPI FilterView(WCHAR *) override { return E_NOTIMPL; }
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
        FolderView *v = new (std::nothrow) FolderView();
        if (!v) return E_OUTOFMEMORY;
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
    HRESULT WINAPI QueryActiveShellView(IShellView_ **out) override { if (!out) return E_POINTER; *out = new (std::nothrow) ShellView(); return *out ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI OnViewWindowActive(IShellView_ *) override { return S_OK; }
    HRESULT WINAPI SetToolbarItems(void *, UINT, UINT) override { return E_NOTIMPL; }
};

/* the desktop as FindWindowSW hands it out: IDispatch/IWebBrowser2 with the top-level browser as a service */
class DesktopDispatch final : public Obj<DesktopDispatch, IWebBrowser2_> {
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
            if (!owner->browser_) return E_OUTOFMEMORY;
            return owner->browser_->QueryInterface(iid, out);
        }
    } services_;
    ShellBrowser *browser_ = nullptr;
public:
    DesktopDispatch() { services_.owner = this; browser_ = new (std::nothrow) ShellBrowser(); }
    ~DesktopDispatch() { if (browser_) browser_->Release(); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(void *))) return E_POINTER;
        *out = nullptr;
        const GUID *p = tt_refiid_ptr(iid);
        if (!p || !tt_mem_readable(p, sizeof(GUID))) return E_INVALIDARG;
        if (*p == IID_IServiceProvider_) { AddRef(); *out = &services_; return S_OK; }
        return qi(*p, out, { &IID_IDispatch_, &IID_IWebBrowser_, &IID_IWebBrowserApp_, &IID_IWebBrowser2_ });
    }
    TT_DISPATCH_TYPEINFO(IID_IWebBrowser2_)
    HRESULT WINAPI GoBack() override { return E_NOTIMPL; }
    HRESULT WINAPI GoForward() override { return E_NOTIMPL; }
    HRESULT WINAPI GoHome() override { return E_NOTIMPL; }
    HRESULT WINAPI GoSearch() override { return E_NOTIMPL; }
    HRESULT WINAPI Navigate(WCHAR *, VAR *, VAR *, VAR *, VAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI Refresh2(VAR *) override { return S_OK; }
    HRESULT WINAPI Stop() override { return S_OK; }
    HRESULT WINAPI get_Application(IDispatch_ **out) override { if (!out) return E_POINTER; AddRef(); *out = this; return S_OK; }
    HRESULT WINAPI get_Parent(IDispatch_ **out) override { return get_Application(out); }
    HRESULT WINAPI get_Container(IDispatch_ **out) override { if (out) *out = nullptr; return E_NOINTERFACE; }
    HRESULT WINAPI get_Document(IDispatch_ **out) override { if (!out) return E_POINTER; *out = new (std::nothrow) FolderView(); return *out ? S_OK : E_OUTOFMEMORY; }
    HRESULT WINAPI get_TopLevelContainer(short *v) override { if (!v) return E_POINTER; *v = -1; return S_OK; }
    HRESULT WINAPI get_Type(WCHAR **v) override { if (v) *v = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_Left(LONG *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_Left(LONG) override { return S_OK; }
    HRESULT WINAPI get_Top(LONG *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_Top(LONG) override { return S_OK; }
    HRESULT WINAPI get_Width(LONG *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_Width(LONG) override { return S_OK; }
    HRESULT WINAPI get_Height(LONG *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_Height(LONG) override { return S_OK; }
    HRESULT WINAPI get_LocationName(WCHAR **v) override { if (v) *v = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_LocationURL(WCHAR **v) override { if (v) *v = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_Busy(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI Quit() override { return E_FAIL; }
    HRESULT WINAPI ClientToWindow(int *, int *) override { return E_NOTIMPL; }
    HRESULT WINAPI PutProperty(WCHAR *, VAR) override { return E_NOTIMPL; }
    HRESULT WINAPI GetProperty(WCHAR *, VAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_Name(WCHAR **v) override { if (v) *v = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_HWND(intptr_t *v) override { if (!v) return E_POINTER; *v = (intptr_t)desktop(); return S_OK; }
    HRESULT WINAPI get_FullName(WCHAR **v) override { if (v) *v = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_Path(WCHAR **v) override { if (v) *v = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI get_Visible(short *v) override { if (!v) return E_POINTER; *v = -1; return S_OK; }
    HRESULT WINAPI put_Visible(short) override { return S_OK; }
    HRESULT WINAPI get_StatusBar(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_StatusBar(short) override { return S_OK; }
    HRESULT WINAPI get_StatusText(WCHAR **v) override { if (v) *v = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI put_StatusText(WCHAR *) override { return S_OK; }
    HRESULT WINAPI get_ToolBar(int *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_ToolBar(int) override { return S_OK; }
    HRESULT WINAPI get_MenuBar(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_MenuBar(short) override { return S_OK; }
    HRESULT WINAPI get_FullScreen(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_FullScreen(short) override { return S_OK; }
    HRESULT WINAPI Navigate2(VAR *, VAR *, VAR *, VAR *, VAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI QueryStatusWB(int, int *) override { return E_NOTIMPL; }
    HRESULT WINAPI ExecWB(int, int, VAR *, VAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI ShowBrowserBar(VAR *, VAR *, VAR *) override { return E_NOTIMPL; }
    HRESULT WINAPI get_ReadyState(int *v) override { if (!v) return E_POINTER; *v = 4; return S_OK; }
    HRESULT WINAPI get_Offline(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_Offline(short) override { return S_OK; }
    HRESULT WINAPI get_Silent(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_Silent(short) override { return S_OK; }
    HRESULT WINAPI get_RegisterAsBrowser(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_RegisterAsBrowser(short) override { return S_OK; }
    HRESULT WINAPI get_RegisterAsDropTarget(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_RegisterAsDropTarget(short) override { return S_OK; }
    HRESULT WINAPI get_TheaterMode(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_TheaterMode(short) override { return S_OK; }
    HRESULT WINAPI get_AddressBar(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_AddressBar(short) override { return S_OK; }
    HRESULT WINAPI get_Resizable(short *v) override { if (!v) return E_POINTER; *v = 0; return S_OK; }
    HRESULT WINAPI put_Resizable(short) override { return S_OK; }
};

struct ExpDispRef {
    LONG refs = 1;
    IDispatch_ *ptr = nullptr;
    explicit ExpDispRef(IDispatch_ *p) : ptr(p) {} /* adopts caller's AddRef */
    void grab() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    void drop()
    {
        if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
            IDispatch_ *p = ptr;
            delete this;
            if (p) { tt::AppCall app; p->Release(); }
        }
    }
};
struct SwEntry {
    LONG cookie;
    LONG hwnd;
    int cls;
    ExpDispRef *disp;
    std::vector<uint8_t> loc;
};
pthread_mutex_t g_sw_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<SwEntry> g_sw_entries;
LONG g_sw_next_cookie = 1;

static bool extract_pidl_bytes(const VAR *v, std::vector<uint8_t> *out)
{
    out->clear();
    if (!v || v->vt != (0x2000 /* VT_ARRAY */ | 17 /* VT_UI1 */) || !v->p) return false;
    auto dim = fn<UINT (WINAPI *)(void *)>("oleaut32", "SafeArrayGetDim");
    auto esz = fn<UINT (WINAPI *)(void *)>("oleaut32", "SafeArrayGetElemsize");
    auto lb = fn<HRESULT (WINAPI *)(void *, UINT, LONG *)>("oleaut32", "SafeArrayGetLBound");
    auto ub = fn<HRESULT (WINAPI *)(void *, UINT, LONG *)>("oleaut32", "SafeArrayGetUBound");
    auto acc = fn<HRESULT (WINAPI *)(void *, void **)>("oleaut32", "SafeArrayAccessData");
    auto unacc = fn<HRESULT (WINAPI *)(void *)>("oleaut32", "SafeArrayUnaccessData");
    if (!dim || !esz || !lb || !ub || !acc || !unacc) return false;
    if (dim(v->p) != 1 || esz(v->p) != 1) return false;
    LONG lo = 0, hi = -1;
    if (lb(v->p, 1, &lo) < 0 || ub(v->p, 1, &hi) < 0) return false;
    int64_t diff = (int64_t)hi - (int64_t)lo + 1;
    if (diff <= 0 || diff > 65536) return false;
    size_t n = (size_t)diff;
    void *data = nullptr;
    if (acc(v->p, &data) < 0) return false;
    if (data && n) out->assign((const uint8_t *)data, (const uint8_t *)data + n);
    unacc(v->p);
    return !out->empty();
}

class ShellWindows final : public Obj<ShellWindows, IShellWindows_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IShellWindows_ }); }
    TT_DISPATCH_NONE
    HRESULT WINAPI get_Count(LONG *n) override
    {
        if (!n) return E_POINTER;
        LONG cnt = 0;
        {
            tt::ScopedLock l(g_sw_lock);
            cnt = (LONG)g_sw_entries.size();
        }
        *n = cnt;
        return S_OK;
    }
    HRESULT WINAPI Item(VAR idx, IDispatch_ **o) override
    {
        if (!o) return E_POINTER;
        *o = nullptr;
        LONG i = (idx.vt == VT_I4 || idx.vt == VT_INT) ? idx.i4 : (idx.vt == VT_I2 ? idx.i2 : -1);
        ExpDispRef *snap = nullptr;
        {
            tt::ScopedLock l(g_sw_lock);
            if (i >= 0 && (size_t)i < g_sw_entries.size()) {
                snap = g_sw_entries[(size_t)i].disp;
                if (snap) snap->grab();
            }
        }
        if (snap) {
            IDispatch_ *d = snap->ptr;
            if (d) { tt::AppCall app; d->AddRef(); }
            snap->drop();
            if (d) { *o = d; return S_OK; }
        }
        return S_FALSE;
    }
    HRESULT WINAPI _NewEnum(tt::IUnknown **o) override { if (o) *o = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI Register(IDispatch_ *disp, LONG hwnd, int cls, LONG *c) override
    {
        if (!c) return E_POINTER;
        *c = 0;
        if (!hwnd) return E_POINTER;
        ExpDispRef *ref = nullptr;
        if (disp) {
            ref = new (std::nothrow) ExpDispRef(disp);
            if (!ref) return E_OUTOFMEMORY;
            { tt::AppCall app; disp->AddRef(); }
        }
        tt::ScopedLock l(g_sw_lock);
        LONG cookie = g_sw_next_cookie++;
        if (g_sw_next_cookie <= 0) g_sw_next_cookie = 1;
        g_sw_entries.push_back({ cookie, hwnd, cls, ref, {} });
        *c = cookie;
        return S_OK;
    }
    HRESULT WINAPI RegisterPending(LONG, VAR *, VAR *, int, LONG *c) override { if (c) *c = 0; return E_NOTIMPL; }
    HRESULT WINAPI Revoke(LONG cookie) override
    {
        if (cookie == 0) return S_FALSE;
        ExpDispRef *to_rel = nullptr;
        bool found = false;
        {
            tt::ScopedLock l(g_sw_lock);
            for (auto it = g_sw_entries.begin(); it != g_sw_entries.end(); ++it) {
                if (it->cookie == cookie) {
                    to_rel = it->disp;
                    g_sw_entries.erase(it);
                    found = true;
                    break;
                }
            }
        }
        if (to_rel) to_rel->drop();
        return found ? S_OK : S_FALSE;
    }
    HRESULT WINAPI OnNavigate(LONG cookie, VAR *loc) override
    {
        if (cookie == 0) return E_INVALIDARG;
        std::vector<uint8_t> pidl;
        if (!extract_pidl_bytes(loc, &pidl)) return E_INVALIDARG;
        tt::ScopedLock l(g_sw_lock);
        for (auto &e : g_sw_entries) {
            if (e.cookie == cookie) { e.loc = std::move(pidl); return S_OK; }
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI OnActivated(LONG, short) override { return S_OK; }
    HRESULT WINAPI FindWindowSW(VAR *loc, VAR *, int cls, LONG *hwnd, int opts, IDispatch_ **out) override
    {
        if (out) *out = nullptr;
        if (hwnd) *hwnd = 0;
        if (cls == 8 /* SWC_DESKTOP */) {
            if (hwnd) *hwnd = (LONG)(LONG_PTR)desktop();
            if (opts & 1 /* SWFO_NEEDDISPATCH */) {
                if (!out) return E_POINTER;
                *out = new (std::nothrow) DesktopDispatch();
                if (!*out) return E_OUTOFMEMORY;
            }
            return S_OK;
        }
        bool by_cookie = (opts & 4 /* SWFO_COOKIEPASSED */) != 0;
        LONG want_cookie = 0;
        std::vector<uint8_t> want;
        bool has_loc = false;
        if (by_cookie) {
            if (!loc) return S_FALSE;
            if (loc->vt == VT_I4 || loc->vt == VT_INT) want_cookie = loc->i4;
            else if (loc->vt == VT_I2) want_cookie = loc->i2;
            else return S_FALSE;
        } else {
            has_loc = extract_pidl_bytes(loc, &want);
        }
        LONG found_hwnd = 0;
        ExpDispRef *snap = nullptr;
        bool found = false;
        {
            tt::ScopedLock l(g_sw_lock);
            for (const auto &e : g_sw_entries) {
                if (e.cls != cls) continue;
                if (by_cookie) {
                    if (e.cookie != want_cookie) continue;
                } else if (has_loc && e.loc != want) {
                    continue;
                }
                found_hwnd = e.hwnd;
                snap = e.disp;
                if (snap) snap->grab();
                found = true;
                break;
            }
        }
        if (!found) return S_FALSE;
        if (hwnd) *hwnd = found_hwnd;
        if ((opts & 1 /* SWFO_NEEDDISPATCH */) && snap) {
            if (!out) { snap->drop(); return E_POINTER; }
            IDispatch_ *d = snap->ptr;
            if (d) { tt::AppCall app; d->AddRef(); }
            *out = d;
        }
        if (snap) snap->drop();
        return S_OK;
    }
    HRESULT WINAPI OnCreated(LONG, tt::IUnknown *) override { return S_OK; }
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
        if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
        *out = nullptr;
        const GUID *piid = tt_refiid_ptr(iid);
        if (!piid || !tt_mem_readable(piid, sizeof(GUID))) return E_POINTER;
        if (*piid == IID_IUnknown || *piid == IID_IClassFactory) { *out = this; AddRef(); return S_OK; }
        return E_NOINTERFACE;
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
        ShellWindows *w = new (std::nothrow) ShellWindows();
        if (!w) return E_OUTOFMEMORY;
        HRESULT hr = w->QueryInterface(iid, out);
        w->Release();
        return hr;
    }
    HRESULT WINAPI LockServer(BOOL lock) override { __atomic_add_fetch(&live, lock ? 1 : -1, __ATOMIC_ACQ_REL); return S_OK; }
} factory;
}

int tt_explorer_main(void)
{
    const char *lfd = getenv("TITANIA_SERVICE_LOCKFD");
    if (lfd && atoi(lfd) == 3 && tt_prefix && *tt_prefix) {
        struct stat a, l;
        std::string lk = std::string(tt_prefix) + "/services/explorer.lock";
        if (!fstat(3, &a) && !stat(lk.c_str(), &l) && a.st_dev == l.st_dev && a.st_ino == l.st_ino) {
            unsetenv("TITANIA_SERVICE_LOCKFD"); tt_env_set("TITANIA_SERVICE_LOCKFD", nullptr);
            fcntl(3, F_SETFD, FD_CLOEXEC); fcntl(4, F_SETFD, FD_CLOEXEC);
            DWORD me = (DWORD)getpid();
            auto session_alive = [me]() -> bool {
                for (const tt_procinfo &p : tt_proclist()) if (p.pid != me && p.session) return true;
                return false;
            };
            for (int idle = 0; idle < 3; idle = session_alive() ? 0 : idle + 1) sleep(1);
            return 0;
        }
    }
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
