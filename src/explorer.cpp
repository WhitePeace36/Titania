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
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/sysv_lock.h"
#include "com.h"
#include "proclist.h"
#include "util/call_refs.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include <fcntl.h>
#include <pthread.h>
#include <sys/stat.h>
#include <unistd.h>
#include <algorithm>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <new>

namespace {
#define EXPL_FN(dll, name, ...) \
    ({ static void *tt_cached_slot_; (__VA_ARGS__)tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); })
TT_GUID(IID_IDispatch_, 0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeInfo_, 0x00020401, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IServiceProvider_, 0x6D5140C1, 0x7436, 0x11CE, 0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA);
TT_GUID(IID_IOleWindow_, 0x00000114, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellWindows_, 0x85CB6900, 0x4D95, 0x11CF, 0x96, 0x0C, 0x00, 0x80, 0xC7, 0xF4, 0xEE, 0x85);
TT_GUID(IID_IShellBrowser_, 0x000214E2, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IShellView_, 0x000214E3, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IDataObject_, 0x0000010E, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IContextMenu_, 0x000214E4, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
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
struct IEnumVARIANT_exp : tt::IUnknown {
    virtual HRESULT WINAPI Next(ULONG celt, VAR *rgvar, ULONG *fetched) = 0;
    virtual HRESULT WINAPI Skip(ULONG celt) = 0;
    virtual HRESULT WINAPI Reset() = 0;
    virtual HRESULT WINAPI Clone(IEnumVARIANT_exp **pp) = 0;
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
template <class T> static bool exp_poke_val(T *dst, const T &v) { return dst && tt_probe_poke_copy(dst, &v, sizeof v); }
static bool exp_fill_unknown_ids(UINT n, LONG *ids)
{
    if (!ids || !n) return true;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)n, sizeof(LONG), &bytes) || !tt_mem_writable(ids, bytes)) return false;
    LONG neg = -1;
    for (UINT i = 0; i < n; i++) if (!tt_probe_poke_copy(&ids[i], &neg, sizeof neg)) return false;
    return true;
}
#define TT_DISPATCH_NONE \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return exp_poke_val(n, (UINT)0) ? S_OK : E_POINTER; } \
    HRESULT WINAPI GetTypeInfo(UINT, DWORD, void **t) override { if (t) (void)tt_poke_zero(t, sizeof *t); return E_NOTIMPL; } \
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT n, DWORD, LONG *ids) override { if (!exp_fill_unknown_ids(n, ids)) return E_POINTER; return DISP_E_UNKNOWNNAME_; } \
    HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, void *, VAR *, void *, UINT *) override { return DISP_E_MEMBERNOTFOUND_; }

class MinimalTypeInfo final : public Obj<MinimalTypeInfo, ITypeInfo_exp> {
    TYPEATTR_exp attr_{};
public:
    explicit MinimalTypeInfo(const GUID &g)
    {
        memset(&attr_, 0, sizeof(attr_));
        attr_.guid = g;
        attr_.memidConstructor = -1;
        attr_.memidDestructor = -1;
        attr_.typekind = 4 /* TKIND_DISPATCH */;
        attr_.cbAlignment = 4;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_ITypeInfo_ }); }
    HRESULT WINAPI GetTypeAttr(TYPEATTR_exp **pp) override
    {
        if (!tt::com_clear(pp)) return E_INVALIDARG;
        auto *copy = (TYPEATTR_exp *)tt_heap_alloc(sizeof(TYPEATTR_exp), true);
        if (!copy) return E_OUTOFMEMORY;
        memcpy(copy, &attr_, sizeof(attr_));
        if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(pp), copy)) { tt_heap_free(copy); return E_INVALIDARG; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(void **p) override { if (p) (void)tt_poke_zero(p, sizeof *p); return E_NOTIMPL; }
    HRESULT WINAPI GetFuncDesc(UINT, void **p) override { if (p) (void)tt_poke_zero(p, sizeof *p); return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetVarDesc(UINT, void **p) override { if (p) (void)tt_poke_zero(p, sizeof *p); return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetNames(LONG, WCHAR **, UINT, UINT *n) override { if (n) (void)tt_poke_zero(n, sizeof *n); return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, DWORD *) override { return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetImplTypeFlags(UINT, int *) override { return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetIDsOfNames(WCHAR **, UINT n, LONG *ids) override { if (!exp_fill_unknown_ids(n, ids)) return E_POINTER; return DISP_E_UNKNOWNNAME_; }
    HRESULT WINAPI Invoke(void *, LONG, WORD, void *, VAR *, void *, UINT *) override { return DISP_E_MEMBERNOTFOUND_; }
    HRESULT WINAPI GetDocumentation(LONG, WCHAR **a, WCHAR **b, DWORD *c, WCHAR **d) override
    {
        if ((a && !tt_mem_writable(a, sizeof *a)) || (b && !tt_mem_writable(b, sizeof *b)) ||
            (c && !tt_mem_writable(c, sizeof *c)) || (d && !tt_mem_writable(d, sizeof *d)))
            return E_POINTER;
        if ((a && !tt::com_clear(a)) || (b && !tt::com_clear(b)) ||
            (c && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), 0)) || (d && !tt::com_clear(d)))
            return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetDllEntry(LONG, int, WCHAR **, WCHAR **, WORD *) override { return E_NOTIMPL; }
    HRESULT WINAPI GetRefTypeInfo(DWORD, ITypeInfo_exp **p) override { if (p) (void)tt_poke_zero(p, sizeof *p); return E_NOTIMPL; }
    HRESULT WINAPI AddressOfMember(LONG, int, void **p) override { if (p) (void)tt_poke_zero(p, sizeof *p); return E_NOTIMPL; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **p) override { if (p) (void)tt_poke_zero(p, sizeof *p); return E_NOTIMPL; }
    HRESULT WINAPI GetMops(LONG, WCHAR **p) override { if (p) (void)tt_poke_zero(p, sizeof *p); return E_NOTIMPL; }
    HRESULT WINAPI GetContainingTypeLib(void **p, UINT *i) override { if (p) (void)tt_poke_zero(p, sizeof *p); if (i) (void)tt_poke_zero(i, sizeof *i); return E_NOTIMPL; }
    void WINAPI ReleaseTypeAttr(TYPEATTR_exp *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(void *) override {}
    void WINAPI ReleaseVarDesc(void *) override {}
};

#define TT_DISPATCH_TYPEINFO(ti_iid) \
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return exp_poke_val(n, (UINT)1) ? S_OK : E_POINTER; } \
    HRESULT WINAPI GetTypeInfo(UINT i, DWORD, void **t) override { \
        if (!tt::com_clear(t)) return E_POINTER; \
        if (i != 0) return (HRESULT)0x8002000B /* DISP_E_BADINDEX */; \
        auto *ti = new (std::nothrow) MinimalTypeInfo(ti_iid); \
        return tt::com_publish_owned(t, static_cast<void *>(ti), ti); \
    } \
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **, UINT n, DWORD, LONG *ids) override { if (!exp_fill_unknown_ids(n, ids)) return E_POINTER; return DISP_E_UNKNOWNNAME_; } \
    HRESULT WINAPI Invoke(LONG, const GUID &, DWORD, WORD, void *, VAR *, void *, UINT *) override { return DISP_E_MEMBERNOTFOUND_; }

HWND desktop(void) { return EXPL_FN("user32", "GetDesktopWindow", HWND (WINAPI *)(void))(); }
WCHAR *bstr_of(const VAR &v) { return v.vt == VT_BSTR ? v.bstr : nullptr; }

static WCHAR *exp_alloc_bstr(const std::u16string &s)
{
    auto fn_a = EXPL_FN("oleaut32", "SysAllocStringLen", WCHAR *(WINAPI *)(const WCHAR *, UINT));
    return fn_a ? fn_a(reinterpret_cast<const WCHAR *>(s.data()), (UINT)s.size()) : nullptr;
}
static HRESULT exp_poke_bstr(WCHAR **dst, const std::u16string &s)
{
    if (!dst || !tt_mem_writable(dst, sizeof *dst)) return E_POINTER;
    WCHAR *b = exp_alloc_bstr(s);
    if (!b) return E_OUTOFMEMORY;
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), b)) {
        auto fn_f = EXPL_FN("oleaut32", "SysFreeString", void (WINAPI *)(WCHAR *));
        if (fn_f) fn_f(b);
        return E_POINTER;
    }
    return S_OK;
}
static HRESULT exp_poke_bstr_opt(WCHAR **dst, const std::u16string &s)
{
    if (!dst || !tt_mem_writable(dst, sizeof *dst)) return E_POINTER;
    WCHAR *b = exp_alloc_bstr(s);
    if (!b) {
        if (!tt::com_clear(dst)) return E_POINTER;
        return s.empty() ? S_FALSE : E_OUTOFMEMORY;
    }
    if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(dst), b)) {
        auto fn_f = EXPL_FN("oleaut32", "SysFreeString", void (WINAPI *)(WCHAR *));
        if (fn_f) fn_f(b);
        return E_POINTER;
    }
    return S_OK;
}
static bool exp_read_wstr(const WCHAR *s, std::u16string &out)
{
    out.clear();
    if (!s) return true;
    size_t len = 0, bytes = 0;
    if (!tt_peek_len(s, &len)) return false;
    if (!len) return true;
    if (!tt::checked_mul(len, sizeof(WCHAR), &bytes) || !tt::try_str_reset_resize(out, len))
        return false;
    if (!tt_peek_copy(&out[0], s, bytes)) { out.clear(); return false; }
    size_t nul = out.find(u'\0');
    if (nul != std::u16string::npos) out.resize(nul);
    return true;
}
static bool exp_ieq_ascii(const std::u16string &a, const char *b)
{
    size_t n = strlen(b);
    if (a.size() != n) return false;
    for (size_t i = 0; i < n; i++) {
        char16_t c = a[i];
        if (c >= u'A' && c <= u'Z') c = (char16_t)(c + 32);
        char d = b[i];
        if (d >= 'A' && d <= 'Z') d = (char)(d + 32);
        if (c != (char16_t)(unsigned char)d) return false;
    }
    return true;
}
class ShellWindows;
static IDispatch_ *make_shell_windows_exp();

class ShellDispatch final : public Obj<ShellDispatch, IShellDispatch2_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IShellDispatch_, &IID_IShellDispatch2_ }); }
    TT_DISPATCH_TYPEINFO(IID_IShellDispatch2_)
    HRESULT WINAPI get_Application(IDispatch_ **out) override { return tt::com_publish(out, static_cast<IDispatch_ *>(this), this); }
    HRESULT WINAPI get_Parent(IDispatch_ **out) override { return get_Application(out); }
    HRESULT WINAPI NameSpace(VAR vDir, void **o) override
    {
        if (!tt::com_clear(o)) return E_POINTER;
        static constexpr GUID kCLSID_Shell = { 0x13709620, 0xC279, 0x11CE, { 0xA4, 0x9E, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
        auto cci = EXPL_FN("ole32", "CoCreateInstance", HRESULT (WINAPI *)(const GUID *, tt::IUnknown *, DWORD, const GUID *, void **));
        if (!cci) return E_FAIL;
        IShellDispatch2_ *sh = nullptr;
        HRESULT hr = cci(&kCLSID_Shell, nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IShellDispatch_, (void **)&sh);
        if (hr < 0 || !sh) return hr < 0 ? hr : E_FAIL;
        void *res = nullptr;
        hr = sh->NameSpace(vDir, &res);
        sh->Release();
        if (hr >= 0 && res) {
            HRESULT phr = tt::com_publish_guest_owned(o, static_cast<tt::IUnknown *>(res));
            return phr < 0 ? phr : hr;
        }
        return hr;
    }
    HRESULT WINAPI BrowseForFolder(LONG, WCHAR *, LONG, VAR, void **o) override { if (o) (void)tt::com_clear(o); return S_FALSE; }
    HRESULT WINAPI Windows(IDispatch_ **o) override
    {
        if (!tt::com_clear(o)) return E_POINTER;
        return tt::com_publish_owned(o, make_shell_windows_exp());
    }
    HRESULT WINAPI Open(VAR v) override { return run(bstr_of(v), nullptr, nullptr, nullptr, 1); }
    HRESULT WINAPI Explore(VAR v) override { return run(bstr_of(v), nullptr, nullptr, nullptr, 1); }
    HRESULT WINAPI MinimizeAll() override { return S_OK; }
    HRESULT WINAPI UndoMinimizeALL() override { return S_OK; }
    HRESULT WINAPI FileRun() override { return S_OK; }
    HRESULT WINAPI CascadeWindows() override { return S_OK; }
    HRESULT WINAPI TileVertically() override { return S_OK; }
    HRESULT WINAPI TileHorizontally() override { return S_OK; }
    HRESULT WINAPI ShutdownWindows() override { return E_NOTIMPL; }
    HRESULT WINAPI Suspend() override { return E_NOTIMPL; }
    HRESULT WINAPI EjectPC() override { return E_NOTIMPL; }
    HRESULT WINAPI SetTime() override { return E_NOTIMPL; }
    HRESULT WINAPI TrayProperties() override { return S_OK; }
    HRESULT WINAPI Help() override { return S_OK; }
    HRESULT WINAPI FindFiles() override { return S_OK; }
    HRESULT WINAPI FindComputer() override { return S_OK; }
    HRESULT WINAPI RefreshMenu() override { return S_OK; }
    HRESULT WINAPI TT_NOSP ControlPanelItem(WCHAR *szDir) override
    {
        WCHAR ch = 0;
        if (!szDir || !tt_probe_peek_copy(&ch, szDir, sizeof ch) || !ch) return E_INVALIDARG;
        return S_OK;
    }
    HRESULT WINAPI IsRestricted(WCHAR *, WCHAR *, LONG *r) override
    {
        return (r && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(r), 0)) ? S_OK : E_POINTER;
    }
    /* IShellDispatch2::ShellExecute(file, args, dir, verb, show): optional arguments come as VT_EMPTY or VT_ERROR */
    HRESULT WINAPI ShellExecute(WCHAR *file, VAR args, VAR dir, VAR verb, VAR show) override
    {
        if (!file) return E_INVALIDARG;
        int sw = 1;   /* SW_SHOWNORMAL */
        if (show.vt == VT_I4 || show.vt == VT_INT || show.vt == VT_UI4) sw = show.i4;
        else if (show.vt == VT_I2 || show.vt == VT_UI2) sw = show.i2;
        return run(file, bstr_of(args), bstr_of(dir), bstr_of(verb), sw);
    }
    HRESULT WINAPI FindPrinter(WCHAR *, WCHAR *, WCHAR *) override { return S_OK; }
    HRESULT WINAPI GetSystemInformation(WCHAR *name, VAR *r) override
    {
        if (!r || !tt_poke_zero(r, sizeof *r)) return E_POINTER;
        std::u16string nm;
        if (!name || !exp_read_wstr(name, nm) || nm.empty()) return E_INVALIDARG;
        VAR v;
        memset(&v, 0, sizeof v);
        if (exp_ieq_ascii(nm, "DirectoryServiceAvailable") || exp_ieq_ascii(nm, "IsOS_DomainMember") ||
            exp_ieq_ascii(nm, "IsOS_Personal")) {
            v.vt = 11 /* VT_BOOL */; v.i2 = 0;
            return tt_probe_poke_copy(r, &v, sizeof v) ? S_OK : E_POINTER;
        }
        if (exp_ieq_ascii(nm, "IsOS_Professional")) {
            v.vt = 11 /* VT_BOOL */; v.i2 = -1;
            return tt_probe_poke_copy(r, &v, sizeof v) ? S_OK : E_POINTER;
        }
        if (exp_ieq_ascii(nm, "DoubleClickTime")) {
            auto gdct = EXPL_FN("user32", "GetDoubleClickTime", UINT (WINAPI *)());
            v.vt = VT_I4; v.i4 = gdct ? (int32_t)gdct() : 500;
            return tt_probe_poke_copy(r, &v, sizeof v) ? S_OK : E_POINTER;
        }
        if (exp_ieq_ascii(nm, "ProcessorArchitecture") || exp_ieq_ascii(nm, "ProcessorLevel")) {
            struct SysInfo { WORD arch, res; DWORD pagesz; void *min_a, *max_a; uintptr_t mask; DWORD nproc, type, gran; WORD level, rev; } si{};
            auto gsi = EXPL_FN("kernel32", "GetSystemInfo", void (WINAPI *)(void *));
            if (gsi) gsi(&si);
            v.vt = VT_I4;
            v.i4 = exp_ieq_ascii(nm, "ProcessorArchitecture") ? (int32_t)si.arch : (int32_t)si.level;
            return tt_probe_poke_copy(r, &v, sizeof v) ? S_OK : E_POINTER;
        }
        if (exp_ieq_ascii(nm, "PhysicalMemoryInstalled")) {
            struct MemStatEx { DWORD len, load; uint64_t tot_phys, av_phys, tot_pf, av_pf, tot_v, av_v, av_ext; } ms{};
            ms.len = sizeof ms;
            auto gms = EXPL_FN("kernel32", "GlobalMemoryStatusEx", BOOL (WINAPI *)(void *));
            if (gms) gms(&ms);
            double d = (double)ms.tot_phys;
            v.vt = 5 /* VT_R8 */; memcpy(&v.i8, &d, sizeof d);
            return tt_probe_poke_copy(r, &v, sizeof v) ? S_OK : E_POINTER;
        }
        return S_FALSE;
    }
    HRESULT WINAPI ServiceStart(WCHAR *svcName, VAR, VAR *r) override
    {
        VAR v;
        memset(&v, 0, sizeof v);
        v.vt = 11 /* VT_BOOL */; v.i2 = 0;
        if (r && !tt_probe_poke_copy(r, &v, sizeof v)) return E_POINTER;
        std::u16string nm;
        if (!svcName || !exp_read_wstr(svcName, nm) || nm.empty()) return E_INVALIDARG;
        auto oscm = EXPL_FN("advapi32", "OpenSCManagerW", HANDLE (WINAPI *)(const WCHAR *, const WCHAR *, DWORD));
        auto osvc = EXPL_FN("advapi32", "OpenServiceW", HANDLE (WINAPI *)(HANDLE, const WCHAR *, DWORD));
        auto start = EXPL_FN("advapi32", "StartServiceW", BOOL (WINAPI *)(HANDLE, DWORD, const WCHAR **));
        auto close = EXPL_FN("advapi32", "CloseServiceHandle", BOOL (WINAPI *)(HANDLE));
        if (oscm && osvc && start && close) {
            HANDLE mgr = oscm(nullptr, nullptr, 1 /* SC_MANAGER_CONNECT */);
            if (mgr) {
                HANDLE s = osvc(mgr, reinterpret_cast<const WCHAR *>(nm.c_str()), 0x0010 /* SERVICE_START */);
                if (s) {
                    if (start(s, 0, nullptr)) v.i2 = -1;
                    close(s);
                }
                close(mgr);
            }
        }
        if (r && v.i2 && !tt_probe_poke_copy(r, &v, sizeof v)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI ServiceStop(WCHAR *svcName, VAR, VAR *r) override
    {
        VAR v;
        memset(&v, 0, sizeof v);
        v.vt = 11 /* VT_BOOL */; v.i2 = 0;
        if (r && !tt_probe_poke_copy(r, &v, sizeof v)) return E_POINTER;
        std::u16string nm;
        if (!svcName || !exp_read_wstr(svcName, nm) || nm.empty()) return E_INVALIDARG;
        auto oscm = EXPL_FN("advapi32", "OpenSCManagerW", HANDLE (WINAPI *)(const WCHAR *, const WCHAR *, DWORD));
        auto osvc = EXPL_FN("advapi32", "OpenServiceW", HANDLE (WINAPI *)(HANDLE, const WCHAR *, DWORD));
        auto ctrl = EXPL_FN("advapi32", "ControlService", BOOL (WINAPI *)(HANDLE, DWORD, void *));
        auto close = EXPL_FN("advapi32", "CloseServiceHandle", BOOL (WINAPI *)(HANDLE));
        if (oscm && osvc && ctrl && close) {
            HANDLE mgr = oscm(nullptr, nullptr, 1);
            if (mgr) {
                HANDLE s = osvc(mgr, reinterpret_cast<const WCHAR *>(nm.c_str()), 0x0020 /* SERVICE_STOP */);
                if (s) {
                    DWORD st[7] = {};
                    if (ctrl(s, 1 /* SERVICE_CONTROL_STOP */, st)) v.i2 = -1;
                    close(s);
                }
                close(mgr);
            }
        }
        if (r && v.i2 && !tt_probe_poke_copy(r, &v, sizeof v)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI IsServiceRunning(WCHAR *svcName, VAR *r) override
    {
        VAR v;
        memset(&v, 0, sizeof v);
        v.vt = 11 /* VT_BOOL */; v.i2 = 0;
        if (!r || !tt_probe_poke_copy(r, &v, sizeof v)) return E_POINTER;
        std::u16string nm;
        if (!svcName || !exp_read_wstr(svcName, nm) || nm.empty()) return E_INVALIDARG;
        auto oscm = EXPL_FN("advapi32", "OpenSCManagerW", HANDLE (WINAPI *)(const WCHAR *, const WCHAR *, DWORD));
        auto osvc = EXPL_FN("advapi32", "OpenServiceW", HANDLE (WINAPI *)(HANDLE, const WCHAR *, DWORD));
        auto qst = EXPL_FN("advapi32", "QueryServiceStatus", BOOL (WINAPI *)(HANDLE, void *));
        auto close = EXPL_FN("advapi32", "CloseServiceHandle", BOOL (WINAPI *)(HANDLE));
        if (oscm && osvc && qst && close) {
            HANDLE mgr = oscm(nullptr, nullptr, 1);
            if (mgr) {
                HANDLE s = osvc(mgr, reinterpret_cast<const WCHAR *>(nm.c_str()), 0x0004 /* SERVICE_QUERY_STATUS */);
                if (s) {
                    DWORD st[7] = {};
                    if (qst(s, st) && st[1] == 4 /* SERVICE_RUNNING */) v.i2 = -1;
                    close(s);
                }
                close(mgr);
            }
        }
        if (v.i2 && !tt_probe_poke_copy(r, &v, sizeof v)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI CanStartStopService(WCHAR *svcName, VAR *r) override
    {
        VAR v;
        memset(&v, 0, sizeof v);
        v.vt = 11 /* VT_BOOL */; v.i2 = 0;
        if (!r || !tt_probe_poke_copy(r, &v, sizeof v)) return E_POINTER;
        std::u16string nm;
        if (!svcName || !exp_read_wstr(svcName, nm) || nm.empty()) return E_INVALIDARG;
        auto oscm = EXPL_FN("advapi32", "OpenSCManagerW", HANDLE (WINAPI *)(const WCHAR *, const WCHAR *, DWORD));
        auto osvc = EXPL_FN("advapi32", "OpenServiceW", HANDLE (WINAPI *)(HANDLE, const WCHAR *, DWORD));
        auto close = EXPL_FN("advapi32", "CloseServiceHandle", BOOL (WINAPI *)(HANDLE));
        if (oscm && osvc && close) {
            HANDLE mgr = oscm(nullptr, nullptr, 1);
            if (mgr) {
                HANDLE s = osvc(mgr, reinterpret_cast<const WCHAR *>(nm.c_str()), 0x0030 /* SERVICE_START | SERVICE_STOP */);
                if (s) { v.i2 = -1; close(s); }
                close(mgr);
            }
        }
        if (v.i2 && !tt_probe_poke_copy(r, &v, sizeof v)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP ShowBrowserBar(WCHAR *, VAR, VAR *r) override
    {
        if (r) {
            VAR v;
            memset(&v, 0, sizeof v);
            v.vt = 11 /* VT_BOOL */; v.i2 = 0;
            if (!tt_probe_poke_copy(r, &v, sizeof v)) return E_POINTER;
        }
        return S_OK;
    }
private:
    static HRESULT run(const WCHAR *file, const WCHAR *args, const WCHAR *dir, const WCHAR *verb, int show)
    {
        std::u16string sf, sa, sd, sv;
        if (!file || !exp_read_wstr(file, sf) || sf.empty()) return E_INVALIDARG;
        if (!exp_read_wstr(args, sa) || !exp_read_wstr(dir, sd) || !exp_read_wstr(verb, sv)) return E_INVALIDARG;
        typedef HINSTANCE (WINAPI *se_t)(HWND, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, int);
        HINSTANCE r = EXPL_FN("shell32", "ShellExecuteW", se_t)(nullptr,
            sv.empty() ? nullptr : (const WCHAR *)sv.c_str(),
            (const WCHAR *)sf.c_str(),
            sa.empty() ? nullptr : (const WCHAR *)sa.c_str(),
            sd.empty() ? nullptr : (const WCHAR *)sd.c_str(), show);
        if ((uintptr_t)r > 32) return S_OK;
        DWORD e = EXPL_FN("kernel32", "GetLastError", DWORD (WINAPI *)(void))();
        return e ? (HRESULT)(0x80070000u | (e & 0xFFFF)) : E_FAIL;
    }
};

class FolderView final : public Obj<FolderView, IShellFolderViewDual3_> {
    UINT view_mode_ = 1;
    DWORD folder_flags_ = 0;
    int icon_size_ = 32;
    int sel_idx_ = 0;
    std::u16string group_by_;
    std::u16string sort_cols_;
    std::u16string filter_;
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IShellFolderViewDual_, &IID_IShellFolderViewDual2_, &IID_IShellFolderViewDual3_ }); }
    TT_DISPATCH_TYPEINFO(IID_IShellFolderViewDual3_)
    HRESULT WINAPI get_Application(IDispatch_ **out) override { if (!tt::com_clear(out)) return E_POINTER; return tt::com_publish_owned(out, static_cast<IDispatch_ *>(new (std::nothrow) ShellDispatch())); }
    HRESULT WINAPI get_Parent(IDispatch_ **out) override { return tt::com_publish(out, static_cast<IDispatch_ *>(this), this); }
    HRESULT WINAPI get_Folder(void **o) override
    {
        if (!tt::com_clear(o)) return E_POINTER;
        ShellDispatch sd;
        VAR v{}; v.vt = VT_I4; v.i4 = 0 /* ssfDESKTOP */;
        return sd.NameSpace(v, o);
    }
    HRESULT WINAPI SelectedItems(void **o) override { return tt::com_clear(o) ? S_FALSE : E_POINTER; }
    HRESULT WINAPI get_FocusedItem(void **o) override { return tt::com_clear(o) ? S_FALSE : E_POINTER; }
    HRESULT WINAPI SelectItem(VAR *, int) override { return S_OK; }
    HRESULT WINAPI PopupItemMenu(void *, VAR, VAR, WCHAR **o) override { if (o) (void)tt::com_clear(o); return S_FALSE; }
    HRESULT WINAPI get_Script(IDispatch_ **o) override { return tt::com_clear(o) ? S_FALSE : E_POINTER; }
    HRESULT WINAPI get_ViewOptions(LONG *o) override { return (o && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(o), 0)) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_CurrentViewMode(UINT *o) override { return (o && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(o), view_mode_)) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_CurrentViewMode(UINT m) override { view_mode_ = m; return S_OK; }
    HRESULT WINAPI SelectItemRelative(int iRelative) override { sel_idx_ += iRelative; if (sel_idx_ < 0) sel_idx_ = 0; return S_OK; }
    HRESULT WINAPI get_GroupBy(WCHAR **o) override { return exp_poke_bstr_opt(o, group_by_); }
    HRESULT WINAPI put_GroupBy(WCHAR *s) override { return exp_read_wstr(s, group_by_) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI get_FolderFlags(DWORD *o) override { return (o && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(o), folder_flags_)) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_FolderFlags(DWORD f) override { folder_flags_ = f; return S_OK; }
    HRESULT WINAPI get_SortColumns(WCHAR **o) override { return exp_poke_bstr_opt(o, sort_cols_); }
    HRESULT WINAPI put_SortColumns(WCHAR *s) override { return exp_read_wstr(s, sort_cols_) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI put_IconSize(int s) override { if (s > 0) icon_size_ = s; return S_OK; }
    HRESULT WINAPI get_IconSize(int *o) override { return (o && tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(o), (uint32_t)icon_size_)) ? S_OK : E_POINTER; }
    HRESULT WINAPI FilterView(WCHAR *s) override { return exp_read_wstr(s, filter_) ? S_OK : E_INVALIDARG; }
};

class ShellView final : public Obj<ShellView, IShellView_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    UINT view_mode_ = 1;
    UINT folder_flags_ = 0;
    std::vector<std::vector<BYTE>> selected_;
public:
    ~ShellView() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOleWindow_, &IID_IShellView_ }); }
    HRESULT WINAPI GetWindow(HWND *h) override { return (h && tt::com_poke_ptr_ms(reinterpret_cast<void **>(h), desktop())) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return S_OK; }
    HRESULT WINAPI TranslateAccelerator(void *) override { return S_FALSE; }
    HRESULT WINAPI EnableModeless(BOOL) override { return S_OK; }
    HRESULT WINAPI UIActivate(UINT) override { return S_OK; }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI TT_NOSP CreateViewWindow(void *, const void *pfs, void *, const void *, HWND *h) override
    {
        if (!h || !tt_mem_writable(h, sizeof *h)) return E_POINTER;
        UINT u[2] = {};
        if (pfs && tt_probe_peek_copy(u, pfs, sizeof u)) {
            tt::ScopedLock lk(mu_);
            view_mode_ = u[0]; folder_flags_ = u[1];
        }
        return tt::com_poke_ptr_ms(reinterpret_cast<void **>(h), desktop()) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI DestroyViewWindow() override { return S_OK; }
    HRESULT WINAPI TT_NOSP GetCurrentInfo(void *pfs) override
    {
        if (!pfs || !tt_mem_writable(pfs, sizeof(UINT) * 2)) return E_POINTER;
        UINT u[2];
        {
            tt::ScopedLock lk(mu_);
            u[0] = view_mode_; u[1] = folder_flags_;
        }
        return tt_probe_poke_copy(pfs, u, sizeof u) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI AddPropertySheetPages(DWORD, void *, LPARAM) override { return S_OK; }
    HRESULT WINAPI SaveViewState() override { return S_OK; }
    HRESULT WINAPI SelectItem(const void *pidl, UINT uFlags) override
    {
        std::vector<BYTE> copy;
        if (pidl) {
            auto ilsz = EXPL_FN("shell32", "ILGetSize", UINT (WINAPI *)(const void *));
            UINT sz = ilsz ? ilsz(pidl) : 0;
            if (sz >= 2) {
                if (!tt::try_vec_grow(copy, sz)) return E_OUTOFMEMORY;
                copy.resize(sz);
                if (!tt_probe_peek_copy(copy.data(), pidl, sz)) copy.clear();
            }
        }
        tt::SysvScopedLock lk(mu_);
        bool desel = (uFlags & 0x00000004u /* SVSI_DESELECTOTHERS */) != 0;
        if (copy.empty()) {
            if (desel) selected_.clear();
            return S_OK;
        }
        auto it = std::find(selected_.begin(), selected_.end(), copy);
        if (uFlags & 0x00000001u /* SVSI_SELECT */) {
            if (desel) {
                if (!tt::try_vec_grow(selected_, 1)) return E_OUTOFMEMORY;
                selected_.clear();
                selected_.push_back(std::move(copy));
            } else if (it == selected_.end()) {
                if (!tt::try_vec_grow(selected_, selected_.size() + 1)) return E_OUTOFMEMORY;
                selected_.push_back(std::move(copy));
            }
        } else {
            if (desel) selected_.clear();
            else if (it != selected_.end()) selected_.erase(it);
        }
        return S_OK;
    }
    /* SVGIO_BACKGROUND: automation FolderView; SVGIO_SELECTION/SVGIO_ALLVIEW: IDataObject / IContextMenu */
    HRESULT WINAPI GetItemObject(UINT what, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID req = {};
        if (!tt_probe_guid_ref(iid, &req)) return E_INVALIDARG;
        UINT kind = what & 0xFu;
        if (kind == 0 /* SVGIO_BACKGROUND */) {
            FolderView *v = new (std::nothrow) FolderView();
            if (!v) return E_OUTOFMEMORY;
            HRESULT hr = v->QueryInterface(req, out);
            v->Release();
            return hr;
        }
        if (kind != 1 /* SVGIO_SELECTION */ && kind != 2 /* SVGIO_ALLVIEW */)
            return E_INVALIDARG;
        std::vector<std::vector<BYTE>> items;
        {
            tt::SysvScopedLock lk(mu_);
            if (!selected_.empty()) {
                if (!tt::try_vec_grow(items, selected_.size())) return E_OUTOFMEMORY;
                for (const auto &b : selected_) {
                    std::vector<BYTE> c;
                    if (!b.empty()) {
                        if (!tt::try_vec_grow(c, b.size())) return E_OUTOFMEMORY;
                        c.assign(b.begin(), b.end());
                    }
                    items.push_back(std::move(c));
                }
            }
        }
        if (kind == 1 /* SVGIO_SELECTION */ && items.empty())
            return E_FAIL;
        std::vector<const void *> ptrs;
        if (!items.empty() && !tt::try_vec_grow(ptrs, items.size())) return E_OUTOFMEMORY;
        for (const auto &b : items) ptrs.push_back(b.data());
        WORD empty_pidl = 0;
        if (req == IID_IDataObject_ || req == IID_IUnknown) {
            auto scdo = EXPL_FN("shell32", "SHCreateDataObject", HRESULT (WINAPI *)(const void *, UINT, const void *const *, void *, const GUID *, void **));
            if (scdo) {
                return scdo(&empty_pidl, (UINT)ptrs.size(), ptrs.empty() ? nullptr : ptrs.data(), nullptr, &req, out);
            }
        }
        if (req == IID_IContextMenu_) {
            auto dfm = EXPL_FN("shell32", "CDefFolderMenu_Create2", HRESULT (WINAPI *)(const void *, HWND, UINT, const void *const *, void *, void *, UINT, const void *, void **));
            auto shgdf = EXPL_FN("shell32", "SHGetDesktopFolder", HRESULT (WINAPI *)(void **));
            if (dfm && shgdf) {
                void *psf = nullptr;
                HRESULT hr = shgdf(&psf);
                if (hr >= 0 && psf) {
                    hr = dfm(&empty_pidl, desktop(), (UINT)ptrs.size(), ptrs.empty() ? nullptr : ptrs.data(), psf, nullptr, 0, nullptr, out);
                    static_cast<tt::IUnknown *>(psf)->Release();
                    return hr;
                }
            }
        }
        return E_NOINTERFACE;
    }
};

class ShellBrowser final : public Obj<ShellBrowser, IShellBrowser_> {
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    HMENU active_menu_ = nullptr;
    HANDLE active_holemenu_ = nullptr;
    HWND active_menu_hwnd_ = nullptr;
    std::unordered_set<HMENU> merged_menus_;
public:
    ~ShellBrowser() { pthread_mutex_destroy(&mu_); }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IOleWindow_, &IID_IShellBrowser_ }); }
    HRESULT WINAPI GetWindow(HWND *h) override { return (h && tt::com_poke_ptr_ms(reinterpret_cast<void **>(h), desktop())) ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI ContextSensitiveHelp(BOOL) override { return S_OK; }
    HRESULT WINAPI InsertMenusSB(HMENU hmenuShared, void *lpMenuWidths) override
    {
        if (!hmenuShared) return E_INVALIDARG;
        LONG w[6] = {};
        if (!lpMenuWidths || !tt_mem_writable(lpMenuWidths, sizeof w) || !tt_probe_peek_copy(w, lpMenuWidths, sizeof w)) return E_POINTER;
        w[0] = 0; w[2] = 0; w[4] = 0; /* browser owns File(0), View(2), Window(4) groups */
        bool inserted = false;
        {
            tt::SysvScopedLock lk(mu_);
            if (merged_menus_.find(hmenuShared) == merged_menus_.end()) {
                if (!tt::try_hash_insert_probe(merged_menus_)) return E_OUTOFMEMORY;
                merged_menus_.insert(hmenuShared);
                inserted = true;
            }
        }
        if (!tt_probe_poke_copy(lpMenuWidths, w, sizeof w)) {
            if (inserted) {
                tt::SysvScopedLock lk(mu_);
                merged_menus_.erase(hmenuShared);
            }
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetMenuSB(HMENU hmenuShared, HANDLE holemenuRes, HWND hwndActiveObject) override
    {
        tt::ScopedLock lk(mu_);
        active_menu_ = hmenuShared;
        active_holemenu_ = holemenuRes;
        active_menu_hwnd_ = hwndActiveObject;
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP RemoveMenusSB(HMENU hmenuShared) override
    {
        if (!hmenuShared) return E_INVALIDARG;
        HMENU key = hmenuShared;
        tt::SysvScopedLock lk(mu_);
        merged_menus_.erase(key);
        if (active_menu_ == key) {
            active_menu_ = nullptr;
            active_holemenu_ = nullptr;
            active_menu_hwnd_ = nullptr;
        }
        return S_OK;
    }
    HRESULT WINAPI SetStatusTextSB(const WCHAR *) override { return S_OK; }
    HRESULT WINAPI EnableModelessSB(BOOL) override { return S_OK; }
    HRESULT WINAPI TranslateAcceleratorSB(void *, WORD) override { return S_FALSE; }
    HRESULT WINAPI BrowseObject(const void *, UINT) override { return S_OK; }
    HRESULT WINAPI GetViewStateStream(DWORD, void **s) override
    {
        if (!tt::com_clear(s)) return E_POINTER;
        auto csoh = EXPL_FN("ole32", "CreateStreamOnHGlobal", HRESULT (WINAPI *)(HANDLE, BOOL, void **));
        return csoh ? csoh(nullptr, TRUE, s) : E_FAIL;
    }
    HRESULT WINAPI GetControlWindow(UINT, HWND *h) override { return tt::com_clear(h) ? E_FAIL : E_POINTER; }
    HRESULT WINAPI SendControlMsg(UINT, UINT, WPARAM, LPARAM, LRESULT *r) override { if (r) (void)tt_poke_zero(r, sizeof *r); return S_OK; }
    HRESULT WINAPI QueryActiveShellView(IShellView_ **out) override { if (!tt::com_clear(out)) return E_POINTER; return tt::com_publish_owned(out, static_cast<IShellView_ *>(new (std::nothrow) ShellView())); }
    HRESULT WINAPI OnViewWindowActive(IShellView_ *) override { return S_OK; }
    HRESULT WINAPI SetToolbarItems(void *, UINT, UINT) override { return S_OK; }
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
            if (!tt::com_clear(out)) return E_POINTER;
            GUID s{};
            if (!tt_probe_guid_ref(sid, &s)) return E_INVALIDARG;
            if (!(s == SID_STopLevelBrowser_) && !(s == IID_IShellBrowser_)) return E_NOINTERFACE;   /* SVC_E_UNKNOWNSERVICE as Windows' shell answers */
            if (!owner->browser_) return E_OUTOFMEMORY;
            return owner->browser_->QueryInterface(iid, out);
        }
    } services_;
    struct ExpVarBox {
        LONG refs = 1;
        VAR v{};
        void grab() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
        void drop()
        {
            if (__atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL) == 0) {
                VAR tmp = v;
                delete this;
                auto vc = EXPL_FN("oleaut32", "VariantClear", HRESULT (WINAPI *)(VAR *));
                if (vc) { tt::AppCall app; vc(&tmp); }
            }
        }
    };
    pthread_mutex_t mu_ = PTHREAD_MUTEX_INITIALIZER;
    ShellBrowser *browser_ = nullptr;
    LONG left_ = 0, top_ = 0, width_ = 0, height_ = 0;
    short visible_ = -1, statusbar_ = 0, menubar_ = 0, fullscreen_ = 0, offline_ = 0, silent_ = 0, reg_browser_ = 0, reg_drop_ = 0, theater_ = 0, addrbar_ = 0, resizable_ = 0;
    int toolbar_ = 0;
    std::u16string loc_name_ = u"Desktop";
    std::u16string loc_url_ = u"";
    std::u16string status_text_;
    std::vector<std::u16string> history_;
    size_t hist_pos_ = 0;
    std::unordered_map<std::u16string, ExpVarBox *> props_;
    HRESULT push_nav(const std::u16string &url)
    {
        std::u16string u_hist, u_loc, u_name;
        size_t sl = url.find_last_of(u"/\\");
        const char16_t *nm_p = (sl != std::u16string::npos && sl + 1 < url.size()) ? (url.data() + sl + 1) : url.data();
        size_t nm_n = (sl != std::u16string::npos && sl + 1 < url.size()) ? (url.size() - sl - 1) : url.size();
        if (!tt::try_str_reserve(u_hist, url.size()) ||
            !tt::try_str_reserve(u_loc, url.size()) ||
            !tt::try_str_reserve(u_name, nm_n))
            return E_OUTOFMEMORY;
        u_hist = url;
        u_loc = url;
        u_name.assign(nm_p, nm_n);
        tt::SysvScopedLock l(mu_);
        size_t next_sz = (hist_pos_ + 1 < history_.size()) ? (hist_pos_ + 2) : (history_.size() + 1);
        if (!tt::try_vec_grow(history_, next_sz)) return E_OUTOFMEMORY;
        if (hist_pos_ + 1 < history_.size()) history_.resize(hist_pos_ + 1);
        history_.push_back(std::move(u_hist));
        hist_pos_ = history_.size() - 1;
        loc_url_ = std::move(u_loc);
        loc_name_ = std::move(u_name);
        return S_OK;
    }
    LONG own_refs_ = 1;
    static void destroy(void *p)
    {
        auto *self = static_cast<DesktopDispatch *>(p);
        if (!self) return;
        if (!tt_unwind_ending && (!self->props_.empty() || self->browser_)) {
            tt::UnwindUndo retry(self, destroy, false, true);
            while (!self->props_.empty()) {
                auto it = self->props_.begin();
                ExpVarBox *b = it->second;
                self->props_.erase(it);
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                if (b) b->drop();
            }
            if (ShellBrowser *br = self->browser_) {
                self->browser_ = nullptr;
                __atomic_signal_fence(__ATOMIC_SEQ_CST);
                br->Release();
            }
            retry.end();
        }
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_cold(DesktopDispatch *p) { destroy(p); }
public:
    DesktopDispatch() { services_.owner = this; browser_ = new (std::nothrow) ShellBrowser(); }
    ~DesktopDispatch() { pthread_mutex_destroy(&mu_); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&own_refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) destroy_cold(this);
        return (ULONG)r;
    }
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_guid_ref(iid, &g)) return E_INVALIDARG;
        if (g == IID_IServiceProvider_)
            return tt::com_publish(out, static_cast<IServiceProvider_ *>(&services_), this);
        return qi(g, out, { &IID_IDispatch_, &IID_IWebBrowser_, &IID_IWebBrowserApp_, &IID_IWebBrowser2_ });
    }
    TT_DISPATCH_TYPEINFO(IID_IWebBrowser2_)
    HRESULT WINAPI GoBack() override
    {
        tt::SysvScopedLock l(mu_);
        if (hist_pos_ == 0 || history_.empty()) return E_FAIL;
        hist_pos_--;
        loc_url_ = history_[hist_pos_];
        return S_OK;
    }
    HRESULT WINAPI GoForward() override
    {
        tt::SysvScopedLock l(mu_);
        if (history_.empty() || hist_pos_ + 1 >= history_.size()) return E_FAIL;
        hist_pos_++;
        loc_url_ = history_[hist_pos_];
        return S_OK;
    }
    HRESULT WINAPI GoHome() override { return push_nav(u"about:blank"); }
    HRESULT WINAPI GoSearch() override { return push_nav(u"about:blank"); }
    HRESULT WINAPI Navigate(WCHAR *url, VAR *, VAR *, VAR *, VAR *) override
    {
        std::u16string u;
        if (!url || !exp_read_wstr(url, u)) return E_INVALIDARG;
        return push_nav(u);
    }
    HRESULT WINAPI Refresh() override { return S_OK; }
    HRESULT WINAPI Refresh2(VAR *) override { return S_OK; }
    HRESULT WINAPI Stop() override { return S_OK; }
    HRESULT WINAPI get_Application(IDispatch_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return tt::com_publish(out, static_cast<IDispatch_ *>(this), this);
    }
    HRESULT WINAPI get_Parent(IDispatch_ **out) override { return get_Application(out); }
    HRESULT WINAPI get_Container(IDispatch_ **out) override { if (out) (void)tt::com_clear(out); return E_NOINTERFACE; }
    HRESULT WINAPI get_Document(IDispatch_ **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        return tt::com_publish_owned(out, static_cast<IDispatch_ *>(new (std::nothrow) FolderView()));
    }
    HRESULT WINAPI get_TopLevelContainer(short *v) override { return exp_poke_val(v, (short)-1) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_Type(WCHAR **v) override { return exp_poke_bstr(v, u"Shell Folder View"); }
    HRESULT WINAPI get_Left(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; LONG val; { tt::SysvScopedLock l(mu_); val = left_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Left(LONG v) override { tt::ScopedLock l(mu_); left_ = v; return S_OK; }
    HRESULT WINAPI get_Top(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; LONG val; { tt::SysvScopedLock l(mu_); val = top_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Top(LONG v) override { tt::ScopedLock l(mu_); top_ = v; return S_OK; }
    HRESULT WINAPI get_Width(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; LONG val; { tt::SysvScopedLock l(mu_); val = width_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Width(LONG v) override { tt::ScopedLock l(mu_); width_ = v; return S_OK; }
    HRESULT WINAPI get_Height(LONG *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; LONG val; { tt::SysvScopedLock l(mu_); val = height_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Height(LONG v) override { tt::ScopedLock l(mu_); height_ = v; return S_OK; }
    HRESULT WINAPI get_LocationName(WCHAR **v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; std::u16string s; { tt::SysvScopedLock l(mu_); if (!tt::try_str_reserve(s, loc_name_.size())) return E_OUTOFMEMORY; s = loc_name_; } return exp_poke_bstr(v, s); }
    HRESULT WINAPI get_LocationURL(WCHAR **v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; std::u16string s; { tt::SysvScopedLock l(mu_); if (!tt::try_str_reserve(s, loc_url_.size())) return E_OUTOFMEMORY; s = loc_url_; } return exp_poke_bstr(v, s); }
    HRESULT WINAPI get_Busy(short *v) override { return exp_poke_val(v, (short)0) ? S_OK : E_POINTER; }
    HRESULT WINAPI Quit() override { return E_FAIL; }
    HRESULT WINAPI ClientToWindow(int *pcx, int *pcy) override
    {
        if (!pcx || !pcy || !tt_mem_writable(pcx, sizeof *pcx) || !tt_mem_writable(pcy, sizeof *pcy)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI PutProperty(WCHAR *prop, VAR val) override
    {
        if (!prop) return E_INVALIDARG;
        tt::SelfPin<DesktopDispatch> pin(this);
        auto *kp = new (std::nothrow) std::u16string();
        if (!kp) return E_OUTOFMEMORY;
        if (!exp_read_wstr(prop, *kp) || kp->empty()) { delete kp; return E_INVALIDARG; }
        auto *box = new (std::nothrow) ExpVarBox();
        if (!box) { delete kp; return E_OUTOFMEMORY; }
        auto vcopy = EXPL_FN("oleaut32", "VariantCopy", HRESULT (WINAPI *)(VAR *, const VAR *));
        if (vcopy) {
            HRESULT hr;
            {
                tt::UnwindUndo undo_kp(kp, [](void *p) { if (p && !tt_unwind_ending) delete static_cast<std::u16string *>(p); });
                tt::UnwindUndo undo_box(box, [](void *p) { if (p && !tt_unwind_ending) static_cast<ExpVarBox *>(p)->drop(); });
                { tt::AppCall app; hr = vcopy(&box->v, &val); }
                undo_box.end();
                undo_kp.end();
            }
            if (hr < 0) { box->drop(); delete kp; return hr; }
        } else {
            box->v = val;
        }
        ExpVarBox *old = nullptr;
        {
            tt::SysvScopedLock l(mu_);
            auto it = props_.find(*kp);
            if (it != props_.end()) { old = it->second; it->second = box; }
            else {
                if (!tt::try_hash_insert_probe(props_)) {
                    l.unlock();
                    delete kp;
                    box->drop();
                    return E_OUTOFMEMORY;
                }
                props_.emplace(std::move(*kp), box);
            }
        }
        delete kp;
        if (old) old->drop();
        return S_OK;
    }
    HRESULT WINAPI GetProperty(WCHAR *prop, VAR *out) override
    {
        if (!out || !tt_poke_zero(out, sizeof *out)) return E_POINTER;
        ExpVarBox *box = nullptr;
        {
            std::u16string k;
            if (!prop || !exp_read_wstr(prop, k) || k.empty()) return E_INVALIDARG;
            tt::SysvScopedLock l(mu_);
            auto it = props_.find(k);
            if (it != props_.end() && it->second) { box = it->second; box->grab(); }
        }
        if (!box) return S_OK; /* VT_EMPTY per Win11 IWebBrowserApp::GetProperty */
        auto vcopy = EXPL_FN("oleaut32", "VariantCopy", HRESULT (WINAPI *)(VAR *, const VAR *));
        HRESULT hr = S_OK;
        if (vcopy) {
            tt::UnwindUndo undo_box(box, [](void *p) { static_cast<ExpVarBox *>(p)->drop(); });
            { tt::AppCall app; hr = vcopy(out, &box->v); }
            undo_box.end();
        } else {
            if (!tt_probe_poke_copy(out, &box->v, sizeof(VAR))) hr = E_POINTER;
        }
        box->drop();
        return hr;
    }
    HRESULT WINAPI get_Name(WCHAR **v) override { return exp_poke_bstr(v, u"Windows Explorer"); }
    HRESULT WINAPI get_HWND(intptr_t *v) override { return exp_poke_val(v, (intptr_t)desktop()) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_FullName(WCHAR **v) override { return exp_poke_bstr(v, u"C:\\Windows\\explorer.exe"); }
    HRESULT WINAPI get_Path(WCHAR **v) override { return exp_poke_bstr(v, u"C:\\Windows\\"); }
    HRESULT WINAPI get_Visible(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = visible_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Visible(short v) override { tt::ScopedLock l(mu_); visible_ = v ? -1 : 0; return S_OK; }
    HRESULT WINAPI get_StatusBar(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = statusbar_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_StatusBar(short v) override { tt::ScopedLock l(mu_); statusbar_ = v ? -1 : 0; return S_OK; }
    HRESULT WINAPI get_StatusText(WCHAR **v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; std::u16string s; { tt::SysvScopedLock l(mu_); if (!tt::try_str_reserve(s, status_text_.size())) return E_OUTOFMEMORY; s = status_text_; } return exp_poke_bstr(v, s); }
    HRESULT WINAPI put_StatusText(WCHAR *s) override { std::u16string tmp; if (!exp_read_wstr(s, tmp)) return E_INVALIDARG; tt::SysvScopedLock l(mu_); status_text_ = std::move(tmp); return S_OK; }
    HRESULT WINAPI get_ToolBar(int *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; int val; { tt::SysvScopedLock l(mu_); val = toolbar_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_ToolBar(int v) override { tt::ScopedLock l(mu_); toolbar_ = v; return S_OK; }
    HRESULT WINAPI get_MenuBar(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = menubar_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_MenuBar(short v) override { tt::ScopedLock l(mu_); menubar_ = v ? -1 : 0; return S_OK; }
    HRESULT WINAPI get_FullScreen(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = fullscreen_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_FullScreen(short v) override { tt::ScopedLock l(mu_); fullscreen_ = v ? -1 : 0; return S_OK; }
    HRESULT WINAPI Navigate2(VAR *url, VAR *, VAR *, VAR *, VAR *) override
    {
        VAR v{};
        if (!url || !tt_probe_peek_copy(&v, url, sizeof v)) return E_INVALIDARG;
        std::u16string u;
        if (v.vt == VT_BSTR && v.bstr) {
            if (!exp_read_wstr(v.bstr, u)) return E_INVALIDARG;
        }
        return push_nav(u);
    }
    HRESULT WINAPI QueryStatusWB(int, int *pcmdf) override { return exp_poke_val(pcmdf, 0) ? S_OK : E_POINTER; }
    HRESULT WINAPI ExecWB(int, int, VAR *, VAR *pvaOut) override
    {
        if (pvaOut) (void)tt_poke_zero(pvaOut, sizeof *pvaOut);
        return (HRESULT)0x80040100 /* OLECMDERR_E_NOTSUPPORTED */;
    }
    HRESULT WINAPI ShowBrowserBar(VAR *, VAR *, VAR *) override { return S_OK; }
    HRESULT WINAPI get_ReadyState(int *v) override { return exp_poke_val(v, 4) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_Offline(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = offline_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Offline(short v) override { tt::ScopedLock l(mu_); offline_ = v ? -1 : 0; return S_OK; }
    HRESULT WINAPI get_Silent(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = silent_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Silent(short v) override { tt::ScopedLock l(mu_); silent_ = v ? -1 : 0; return S_OK; }
    HRESULT WINAPI get_RegisterAsBrowser(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = reg_browser_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_RegisterAsBrowser(short v) override { tt::ScopedLock l(mu_); reg_browser_ = v ? -1 : 0; return S_OK; }
    HRESULT WINAPI get_RegisterAsDropTarget(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = reg_drop_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_RegisterAsDropTarget(short v) override { tt::ScopedLock l(mu_); reg_drop_ = v ? -1 : 0; return S_OK; }
    HRESULT WINAPI get_TheaterMode(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = theater_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_TheaterMode(short v) override { tt::ScopedLock l(mu_); theater_ = v ? -1 : 0; return S_OK; }
    HRESULT WINAPI get_AddressBar(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = addrbar_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_AddressBar(short v) override { tt::ScopedLock l(mu_); addrbar_ = v ? -1 : 0; return S_OK; }
    HRESULT WINAPI get_Resizable(short *v) override { if (!v || !tt_mem_writable(v, sizeof *v)) return E_POINTER; short val; { tt::SysvScopedLock l(mu_); val = resizable_; } return exp_poke_val(v, val) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Resizable(short v) override { tt::ScopedLock l(mu_); resizable_ = v ? -1 : 0; return S_OK; }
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
            tt::com_release_safe(p);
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
    VAR sv{};
    if (!v || !tt_peek_copy(&sv, v, sizeof sv)) return false;
    if (sv.vt != (0x2000 /* VT_ARRAY */ | 17 /* VT_UI1 */) || !sv.p) return false;
    auto dim = EXPL_FN("oleaut32", "SafeArrayGetDim", UINT (WINAPI *)(void *));
    auto esz = EXPL_FN("oleaut32", "SafeArrayGetElemsize", UINT (WINAPI *)(void *));
    auto lb = EXPL_FN("oleaut32", "SafeArrayGetLBound", HRESULT (WINAPI *)(void *, UINT, LONG *));
    auto ub = EXPL_FN("oleaut32", "SafeArrayGetUBound", HRESULT (WINAPI *)(void *, UINT, LONG *));
    auto acc = EXPL_FN("oleaut32", "SafeArrayAccessData", HRESULT (WINAPI *)(void *, void **));
    auto unacc = EXPL_FN("oleaut32", "SafeArrayUnaccessData", HRESULT (WINAPI *)(void *));
    if (!dim || !esz || !lb || !ub || !acc || !unacc) return false;
    if (dim(sv.p) != 1 || esz(sv.p) != 1) return false;
    LONG lo = 0, hi = -1;
    if (lb(sv.p, 1, &lo) < 0 || ub(sv.p, 1, &hi) < 0) return false;
    int64_t diff = (int64_t)hi - (int64_t)lo + 1;
    if (diff <= 0 || (uint64_t)diff > (uint64_t)SIZE_MAX) return false;
    size_t n = (size_t)diff;
    void *data = nullptr;
    if (acc(sv.p, &data) < 0) return false;
    bool ok = false;
    if (data && n && tt::try_vec_grow(*out, n)) {
        out->resize(n);
        if (tt_peek_copy(out->data(), data, n)) ok = true;
        else out->clear();
    }
    unacc(sv.p);
    return ok && !out->empty();
}

class ShellWindows final : public Obj<ShellWindows, IShellWindows_> {
public:
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override { return qi(iid, out, { &IID_IDispatch_, &IID_IShellWindows_ }); }
    TT_DISPATCH_NONE
    HRESULT WINAPI get_Count(LONG *n) override
    {
        if (!n || !tt_mem_writable(n, sizeof *n)) return E_POINTER;
        LONG cnt = 0;
        {
            tt::ScopedLock l(g_sw_lock);
            cnt = (LONG)g_sw_entries.size();
        }
        return tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(n), (uint32_t)cnt) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI Item(VAR idx, IDispatch_ **o) override
    {
        if (!tt::com_clear(o)) return E_POINTER;
        LONG i = (idx.vt == VT_I4 || idx.vt == VT_INT) ? idx.i4 : (idx.vt == VT_I2 ? idx.i2 : -1);
        ExpDispRef *snap = nullptr;
        {
            tt::SysvScopedLock l(g_sw_lock);
            if (i >= 0 && (size_t)i < g_sw_entries.size()) {
                snap = g_sw_entries[(size_t)i].disp;
                if (snap) snap->grab();
            }
        }
        if (snap) {
            IDispatch_ *d = snap->ptr;
            if (d) {
                if (!tt_probe_com_iface(d, 3, true)) {
                    snap->drop();
                    return E_INVALIDARG;
                }
                tt::UnwindUndo undo_snap(snap, [](void *p) { static_cast<ExpDispRef *>(p)->drop(); });
                { tt::AppCall app; d->AddRef(); }
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(o), d)) {
                    tt::com_release_safe(d);
                    undo_snap.end();
                    snap->drop();
                    return E_POINTER;
                }
                undo_snap.end();
            }
            snap->drop();
            if (d) return S_OK;
        }
        return S_FALSE;
    }
    struct SwEnumVar final : Obj<SwEnumVar, IEnumVARIANT_exp> {
        std::vector<ExpDispRef *> items_;
        size_t pos_ = 0;
        explicit SwEnumVar(std::vector<ExpDispRef *> it, size_t p = 0) : items_(std::move(it)), pos_(p) {}
        ~SwEnumVar() { for (auto *r : items_) if (r) r->drop(); }
        HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
        {
            static constexpr GUID kIID_IEnumVARIANT = { 0x00020404, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            return qi(iid, out, { &kIID_IEnumVARIANT });
        }
        HRESULT WINAPI Next(ULONG celt, VAR *rgvar, ULONG *fetched) override
        {
            if (celt > 1 && !fetched) return E_INVALIDARG;
            if (fetched && !tt_mem_writable(fetched, sizeof *fetched)) return E_POINTER;
            if (celt) {
                size_t bytes = 0;
                if (!rgvar || !tt::checked_mul((size_t)celt, sizeof(VAR), &bytes) || !tt_mem_writable(rgvar, bytes))
                    return E_POINTER;
            }
            if (fetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0)) return E_POINTER;
            tt::SelfPin<SwEnumVar> pin(this);
            size_t start_pos = pos_;
            size_t cur = start_pos;
            ULONG n = 0;
            size_t avail = items_.size() > start_pos ? items_.size() - start_pos : 0;
            size_t want = (size_t)celt < avail ? (size_t)celt : avail;
            tt::CallRefs refs;
            VAR sbo[8];
            VAR *staged = sbo;
            if (want > 8) {
                size_t sbytes = 0;
                if (!tt::checked_mul(want, sizeof(VAR), &sbytes)) return E_OUTOFMEMORY;
                staged = static_cast<VAR *>(malloc(sbytes));
                if (!staged) return E_OUTOFMEMORY;
                refs.hold(staged, [](void *p) { if (!tt_unwind_ending) free(p); });
            }
            while (n < celt && cur < items_.size()) {
                VAR v;
                memset(&v, 0, sizeof v);
                ExpDispRef *r = items_[cur];
                if (r && r->ptr) {
                    IDispatch_ *d = r->ptr;
                    if (!tt_probe_com_iface(d, 3, true)) return E_INVALIDARG;
                    { tt::AppCall app; d->AddRef(); }
                    refs.hold(d, [](void *p) { tt::com_release_safe(static_cast<IDispatch_ *>(p)); });
                    v.vt = 9 /* VT_DISPATCH */;
                    v.p = d;
                }
                staged[n] = v;
                cur++;
                n++;
            }
            if (fetched && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), n))
                return E_POINTER;
            if (n && !tt_poke_copy(rgvar, staged, (size_t)n * sizeof(VAR))) {
                if (fetched) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(fetched), 0);
                size_t wiped = 0;
                (void)tt_poke_zero(rgvar, (size_t)n * sizeof(VAR), &wiped);
                return E_POINTER;
            }
            for (size_t i = start_pos; i < cur; i++) {
                if (items_[i] && items_[i]->ptr) refs.give(items_[i]->ptr);
            }
            pos_ = cur;
            return n == celt ? S_OK : S_FALSE;
        }
        HRESULT WINAPI Skip(ULONG celt) override
        {
            if (celt > items_.size() - pos_) { pos_ = items_.size(); return S_FALSE; }
            pos_ += celt;
            return S_OK;
        }
        HRESULT WINAPI Reset() override { pos_ = 0; return S_OK; }
        HRESULT WINAPI Clone(IEnumVARIANT_exp **pp) override
        {
            if (!tt::com_clear(pp)) return E_POINTER;
            std::vector<ExpDispRef *> cp;
            if (!items_.empty()) {
                if (!tt::try_vec_grow(cp, items_.size())) return E_OUTOFMEMORY;
                cp.assign(items_.begin(), items_.end());
            }
            for (auto *r : cp) if (r) r->grab();
            IEnumVARIANT_exp *e = new (std::nothrow) SwEnumVar(std::move(cp), pos_);
            if (!e) { for (auto *r : cp) if (r) r->drop(); return E_OUTOFMEMORY; }
            return tt::com_publish_owned(pp, e);
        }
    };
    HRESULT WINAPI _NewEnum(tt::IUnknown **o) override
    {
        if (!tt::com_clear(o)) return E_POINTER;
        std::vector<ExpDispRef *> snap;
        {
            tt::SysvScopedLock l(g_sw_lock);
            if (!g_sw_entries.empty() && !tt::try_vec_grow(snap, g_sw_entries.size())) return E_OUTOFMEMORY;
            for (const auto &e : g_sw_entries) {
                if (e.disp) { e.disp->grab(); snap.push_back(e.disp); }
            }
        }
        tt::IUnknown *e = new (std::nothrow) SwEnumVar(std::move(snap));
        if (!e) {
            for (auto *r : snap) if (r) r->drop();
            return E_OUTOFMEMORY;
        }
        return tt::com_publish_owned(o, e);
    }
    HRESULT WINAPI Register(IDispatch_ *disp, LONG hwnd, int cls, LONG *c) override
    {
        if (!c || !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(c), 0)) return E_POINTER;
        if (!hwnd) return E_POINTER;
        ExpDispRef *ref = nullptr;
        if (disp) {
            if (!tt_probe_com_slots(disp, {}, true)) return E_INVALIDARG;
            ref = new (std::nothrow) ExpDispRef(disp);
            if (!ref) return E_OUTOFMEMORY;
            tt::UnwindUndo undo_ref(ref, [](void *p) { delete static_cast<ExpDispRef *>(p); });
            { tt::AppCall app; disp->AddRef(); }
            undo_ref.end();
        }
        LONG cookie = 0;
        bool pushed = false;
        {
            tt::SysvScopedLock l(g_sw_lock);
            if (tt::try_vec_grow(g_sw_entries, g_sw_entries.size() + 1u)) {
                cookie = g_sw_next_cookie++;
                if (g_sw_next_cookie <= 0) g_sw_next_cookie = 1;
                g_sw_entries.push_back({ cookie, hwnd, cls, ref, {} });
                pushed = true;
            }
        }
        if (!pushed) {
            if (ref) ref->drop();
            return E_OUTOFMEMORY;
        }
        if (!tt_poke_copy(c, &cookie, sizeof cookie)) {
            ExpDispRef *to_rel = nullptr;
            {
                tt::SysvScopedLock l(g_sw_lock);
                for (auto it = g_sw_entries.begin(); it != g_sw_entries.end(); ++it) {
                    if (it->cookie == cookie) {
                        to_rel = it->disp;
                        g_sw_entries.erase(it);
                        break;
                    }
                }
            }
            if (to_rel) to_rel->drop();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI RegisterPending(LONG lThreadId, VAR *pvarloc, VAR *, int swClass, LONG *c) override
    {
        LONG z = 0;
        if (!c || !tt_probe_poke_copy(c, &z, sizeof z)) return E_POINTER;
        std::vector<uint8_t> loc;
        if (pvarloc && tt_mem_readable(pvarloc, sizeof *pvarloc)) extract_pidl_bytes(pvarloc, &loc);
        LONG cookie;
        {
            tt::SysvScopedLock l(g_sw_lock);
            if (!tt::try_vec_grow(g_sw_entries, g_sw_entries.size() + 1u)) return E_OUTOFMEMORY;
            cookie = g_sw_next_cookie++;
            if (g_sw_next_cookie <= 0) g_sw_next_cookie = 1;
            g_sw_entries.push_back({ cookie, lThreadId, swClass, nullptr, std::move(loc) });
        }
        if (!tt_probe_poke_copy(c, &cookie, sizeof cookie)) {
            tt::SysvScopedLock l(g_sw_lock);
            for (auto it = g_sw_entries.begin(); it != g_sw_entries.end(); ++it) {
                if (it->cookie == cookie && it->disp == nullptr) {
                    g_sw_entries.erase(it);
                    break;
                }
            }
            return E_POINTER;
        }
        return S_OK;
    }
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
        tt::SysvScopedLock l(g_sw_lock);
        for (auto &e : g_sw_entries) {
            if (e.cookie == cookie) { e.loc = std::move(pidl); return S_OK; }
        }
        return E_INVALIDARG;
    }
    HRESULT WINAPI OnActivated(LONG, short) override { return S_OK; }
    HRESULT WINAPI FindWindowSW(VAR *loc, VAR *, int cls, LONG *hwnd, int opts, IDispatch_ **out) override
    {
        if (out && !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        if (hwnd && !tt_mem_writable(hwnd, sizeof *hwnd)) return E_POINTER;
        VAR loc_s{};
        if (loc && !tt_probe_peek_copy(&loc_s, loc, sizeof loc_s)) return E_INVALIDARG;
        if (out && !tt::com_clear(out)) return E_POINTER;
        if (hwnd && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(hwnd), 0)) return E_POINTER;
        if (cls == 8 /* SWC_DESKTOP */) {
            if ((opts & 1 /* SWFO_NEEDDISPATCH */) && !out) return E_POINTER;
            LONG dh = (LONG)(LONG_PTR)desktop();
            if (opts & 1 /* SWFO_NEEDDISPATCH */) {
                IDispatch_ *dd = new (std::nothrow) DesktopDispatch();
                if (!dd) return E_OUTOFMEMORY;
                if (hwnd && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(hwnd), (uint32_t)dh)) {
                    dd->Release();
                    return E_POINTER;
                }
                if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), dd)) {
                    if (hwnd) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(hwnd), 0);
                    dd->Release();
                    return E_POINTER;
                }
                return S_OK;
            }
            if (hwnd && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(hwnd), (uint32_t)dh)) return E_POINTER;
            return S_OK;
        }
        LONG found_hwnd = 0;
        ExpDispRef *snap = nullptr;
        bool found = false;
        {
            bool by_cookie = (opts & 4 /* SWFO_COOKIEPASSED */) != 0;
            LONG want_cookie = 0;
            std::vector<uint8_t> want;
            bool has_loc = false;
            if (by_cookie) {
                if (!loc) return S_FALSE;
                if (loc_s.vt == VT_I4 || loc_s.vt == VT_INT) want_cookie = loc_s.i4;
                else if (loc_s.vt == VT_I2) want_cookie = loc_s.i2;
                else return S_FALSE;
            } else {
                has_loc = extract_pidl_bytes(loc, &want);
            }
            tt::SysvScopedLock l(g_sw_lock);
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
        IDispatch_ *d = nullptr;
        if ((opts & 1 /* SWFO_NEEDDISPATCH */) && snap) {
            if (!out) { snap->drop(); return E_POINTER; }
            d = snap->ptr;
            if (d) {
                if (!tt_probe_com_iface(d, 3, true)) { snap->drop(); return E_INVALIDARG; }
                tt::UnwindUndo undo_snap(snap, [](void *p) { static_cast<ExpDispRef *>(p)->drop(); });
                { tt::AppCall app; d->AddRef(); }
                undo_snap.end();
            }
        }
        if (hwnd && !tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(hwnd), (uint32_t)found_hwnd)) {
            if (d) {
                tt::UnwindUndo undo_snap(snap, [](void *p) { static_cast<ExpDispRef *>(p)->drop(); });
                tt::com_release_safe(d);
                undo_snap.end();
            }
            if (snap) snap->drop();
            return E_POINTER;
        }
        if ((opts & 1 /* SWFO_NEEDDISPATCH */) && snap) {
            if (!tt::com_poke_ptr_ms(reinterpret_cast<void **>(out), d)) {
                if (hwnd) (void)tt::com_poke_u32_ms(reinterpret_cast<uint32_t *>(hwnd), 0);
                if (d) {
                    tt::UnwindUndo undo_snap(snap, [](void *p) { static_cast<ExpDispRef *>(p)->drop(); });
                    tt::com_release_safe(d);
                    undo_snap.end();
                }
                snap->drop();
                return E_POINTER;
            }
        }
        if (snap) snap->drop();
        return S_OK;
    }
    HRESULT WINAPI OnCreated(LONG, tt::IUnknown *) override { return S_OK; }
    HRESULT WINAPI ProcessAttachDetach(short) override { return S_OK; }
};
static IDispatch_ *make_shell_windows_exp() { return new (std::nothrow) ShellWindows(); }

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
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_IClassFactory) {
            AddRef();
            return tt_com_qi_publish_ref(out, static_cast<IClassFactory_ *>(this), static_cast<IClassFactory_ *>(this));
        }
        return E_NOINTERFACE;
    }
    /* references to the class object: COM's registration holds some, a client that keeps the factory
     * (CoGetClassObject) others; the server must not end under the latter (review 103 F12) */
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&factory_refs, 1, __ATOMIC_ACQ_REL) + 1; }
    ULONG WINAPI Release() override { return (ULONG)__atomic_sub_fetch(&factory_refs, 1, __ATOMIC_ACQ_REL) + 1; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *outer, const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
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
            { extern void tt_unix_env_unset(const char *name); tt_unix_env_unset("TITANIA_SERVICE_LOCKFD"); }
            tt_env_set("TITANIA_SERVICE_LOCKFD", nullptr);
            fcntl(3, F_SETFD, FD_CLOEXEC); fcntl(4, F_SETFD, FD_CLOEXEC);
            extern bool tt_services_session_alive(void);   /* services.cpp */
            extern void tt_kuser_stop(void); tt_kuser_stop();   /* kuser.cpp: no program here, no clock to keep */
            extern unsigned tt_session_look_ms(void);
            const unsigned look = tt_session_look_ms();
            for (int idle = 0; idle < 3; idle = tt_services_session_alive() ? 0 : idle + 1) usleep(look * 1000);
            return 0;
        }
    }
    const WCHAR *cl = EXPL_FN("kernel32", "GetCommandLineW", const WCHAR *(WINAPI *)(void))();
    int argc = 0;
    WCHAR **argv = EXPL_FN("shell32", "CommandLineToArgvW", WCHAR **(WINAPI *)(const WCHAR *, int *))(cl, &argc);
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
            EXPL_FN("shell32", "ShellExecuteW", se_t)(nullptr, nullptr, open, nullptr, nullptr, 1);
        }
        return 1;   /* Explorer's exit code for a path it opened */
    }
    EXPL_FN("ole32", "CoInitializeEx", HRESULT (WINAPI *)(void *, DWORD))(nullptr, 2 /* COINIT_APARTMENTTHREADED */);
    typedef HRESULT (WINAPI *reg_t)(const GUID *, tt::IUnknown *, DWORD, DWORD, DWORD *);
    typedef HRESULT (WINAPI *revoke_t)(DWORD);
    reg_t reg = EXPL_FN("ole32", "CoRegisterClassObject", reg_t);
    revoke_t revoke = EXPL_FN("ole32", "CoRevokeClassObject", revoke_t);
    DWORD cookie = 0;
    LONG before = __atomic_load_n(&factory_refs, __ATOMIC_ACQUIRE);
    HRESULT hr = reg(&CLSID_ShellWindows_, &factory, 4 /* CLSCTX_LOCAL_SERVER */, 1 /* REGCLS_MULTIPLEUSE */, &cookie);
    if (hr < 0) return 2;
    /* Passive COM host: downgrade prefix-live.lock so services.exe cannot deadlock with a service caching IShellWindows. */
    { extern void tt_prefix_live_passive(void); tt_prefix_live_passive(); }
    LONG own = __atomic_load_n(&factory_refs, __ATOMIC_ACQUIRE) - before;   /* the registration's references */
    typedef UINT_PTR (WINAPI *settimer_t)(HWND, UINT_PTR, UINT, void *);
    EXPL_FN("user32", "SetTimer", settimer_t)(nullptr, 0, 1000, nullptr);
    struct MSG_ { HWND h; UINT m; WPARAM w; LPARAM l; DWORD t; LONG x, y; DWORD priv; };
    tt::GuestScratch<MSG_> msg;
    if (!msg) {
        if (cookie) revoke(cookie);
        EXPL_FN("ole32", "CoUninitialize", void (WINAPI *)(void))();
        return 2;
    }
    tt::UnwindUndo free_msg(msg.heap ? (void *)msg.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); }, false);
    typedef BOOL (WINAPI *gm_t)(MSG_ *, HWND, UINT, UINT);
    typedef BOOL (WINAPI *pm_t)(MSG_ *, HWND, UINT, UINT, UINT);
    auto busy = [&](LONG reg_refs) { return __atomic_load_n(&live, __ATOMIC_ACQUIRE) > 0 || __atomic_load_n(&factory_refs, __ATOMIC_ACQUIRE) > reg_refs; };
    int idle = 0;
    while (EXPL_FN("user32", "GetMessageW", gm_t)(msg.get(), nullptr, 0, 0) > 0) {
        if (msg->m == 0x0113 /* WM_TIMER */ && !msg->h) {
            idle = busy(own) ? 0 : idle + 1;
            if (idle < 10) continue;
            /* bug (review 103 F12): the loop ended first and revoked after; an activation in between got a
             * class object of a server on its way out. Revoke, run what arrived meanwhile, look again. */
            revoke(cookie); cookie = 0;
            while (EXPL_FN("user32", "PeekMessageW", pm_t)(msg.get(), nullptr, 0, 0, 1 /* PM_REMOVE */)) {
                EXPL_FN("user32", "TranslateMessage", BOOL (WINAPI *)(const MSG_ *))(msg.get());
                EXPL_FN("user32", "DispatchMessageW", LRESULT (WINAPI *)(const MSG_ *))(msg.get());
            }
            if (!busy(0)) break;
            before = __atomic_load_n(&factory_refs, __ATOMIC_ACQUIRE);
            if (reg(&CLSID_ShellWindows_, &factory, 4, 1, &cookie) < 0) break;
            own = __atomic_load_n(&factory_refs, __ATOMIC_ACQUIRE) - before;
            idle = 0;
            continue;
        }
        EXPL_FN("user32", "TranslateMessage", BOOL (WINAPI *)(const MSG_ *))(msg.get());
        EXPL_FN("user32", "DispatchMessageW", LRESULT (WINAPI *)(const MSG_ *))(msg.get());
    }
    if (cookie) revoke(cookie);
    EXPL_FN("ole32", "CoUninitialize", void (WINAPI *)(void))();
    return 0;
}
