/*
 * Regression tests for Topic 611: shell32, comdlg32, explorerframe conformance crashes
 * (ItemDialog, TaskbarList, NamespaceTreeControl, AutoComplete, ExplorerBrowser,
 *  ShellDispatch, ShellView/CDefView/NewMenu, OpenFileName validation).
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <commdlg.h>
#include <cderr.h>
#include <commctrl.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shldisp.h>
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

DEFINE_GUID(TEST_IID_IFileDialogCustomizeAlt, 0x8016b7b3, 0x3d49, 0x4504, 0xa0, 0xaa, 0x2a, 0x37, 0x49, 0x4e, 0x60, 0x6f);
DEFINE_GUID(TEST_IID_CDefView, 0x4434ff80, 0xef4c, 0x11ce, 0xae, 0x65, 0x08, 0x00, 0x2b, 0x2e, 0x12, 0x62);
DEFINE_GUID(TEST_CLSID_NewMenu, 0xd969a300, 0xe7ff, 0x11d0, 0xa9, 0x3b, 0x00, 0xa0, 0xc9, 0x0f, 0x27, 0x19);
DEFINE_GUID(TEST_CLSID_AutoComplete, 0x00bb2763, 0x6a77, 0x11d0, 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62);

/* ---- Minimal IFileDialogEvents for headless Show() test ---- */
typedef struct {
    IFileDialogEvents iface;
    LONG refs;
    int folder_changes;
    int file_ok_calls;
    int mode; /* 0: normal OK, 1: OnFileOk calls Close()+S_FALSE, 2: release caller ref + IDCANCEL, 3: PostQuitMessage(42) */
} TestFdEvents;

static HRESULT WINAPI tfe_qi(IFileDialogEvents *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IFileDialogEvents)) {
        IFileDialogEvents_AddRef(self);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tfe_addref(IFileDialogEvents *self)
{
    return (ULONG)InterlockedIncrement(&((TestFdEvents *)self)->refs);
}
static ULONG WINAPI tfe_release(IFileDialogEvents *self)
{
    return (ULONG)InterlockedDecrement(&((TestFdEvents *)self)->refs);
}
static HRESULT WINAPI tfe_on_file_ok(IFileDialogEvents *self, IFileDialog *pfd)
{
    TestFdEvents *ev = (TestFdEvents *)self;
    ev->file_ok_calls++;
    if (ev->mode == 1) {
        IFileDialog_Close(pfd, HRESULT_FROM_WIN32(ERROR_CANCELLED));
        return S_FALSE;
    }
    return S_OK;
}
static HRESULT WINAPI tfe_on_folder_changing(IFileDialogEvents *self, IFileDialog *pfd, IShellItem *psi) { (void)self; (void)pfd; (void)psi; return S_OK; }
static HRESULT WINAPI tfe_on_folder_change(IFileDialogEvents *self, IFileDialog *pfd)
{
    TestFdEvents *ev = (TestFdEvents *)self;
    IOleWindow *ow = NULL;
    HWND hw = NULL;
    ev->folder_changes++;
    if (ev->mode == 3) {
        PostQuitMessage(42);
        return S_OK;
    }
    if (SUCCEEDED(IFileDialog_QueryInterface(pfd, &IID_IOleWindow, (void **)&ow))) {
        if (SUCCEEDED(IOleWindow_GetWindow(ow, &hw)) && hw) {
            if (ev->mode == 2) {
                /* Drop caller's last external ref while Show() is on the stack (H4). */
                IFileDialog_Release(pfd);
                PostMessageW(hw, WM_COMMAND, IDCANCEL, 0);
            } else {
                IFileDialog_SetFileName(pfd, L"test_out.txt");
                PostMessageW(hw, WM_COMMAND, IDOK, 0);
            }
        }
        IOleWindow_Release(ow);
    }
    return S_OK;
}
static HRESULT WINAPI tfe_on_sel(IFileDialogEvents *self, IFileDialog *pfd) { (void)self; (void)pfd; return S_OK; }
static HRESULT WINAPI tfe_on_share(IFileDialogEvents *self, IFileDialog *pfd, IShellItem *psi, FDE_SHAREVIOLATION_RESPONSE *r) { (void)self; (void)pfd; (void)psi; (void)r; return E_NOTIMPL; }
static HRESULT WINAPI tfe_on_type(IFileDialogEvents *self, IFileDialog *pfd) { (void)self; (void)pfd; return S_OK; }
static HRESULT WINAPI tfe_on_overwrite(IFileDialogEvents *self, IFileDialog *pfd, IShellItem *psi, FDE_OVERWRITE_RESPONSE *r) { (void)self; (void)pfd; (void)psi; (void)r; return E_NOTIMPL; }

static IFileDialogEventsVtbl g_tfe_vtbl = {
    tfe_qi, tfe_addref, tfe_release,
    tfe_on_file_ok, tfe_on_folder_changing, tfe_on_folder_change,
    tfe_on_sel, tfe_on_share, tfe_on_type, tfe_on_overwrite
};

static void test_itemdlg(void)
{
    IFileOpenDialog *pfod = NULL;
    IFileSaveDialog *pfsd = NULL;
    IUnknown *u1 = NULL, *u2 = NULL;
    IFileDialogCustomize *cust = NULL;
    IFileDialog2 *fd2 = NULL;
    IOleWindow *ow = NULL;
    IServiceProvider *sp = NULL;
    CDCONTROLSTATEF st = 0;
    DWORD sel = 0, cookie = 0;
    WCHAR *txt = NULL;
    HWND hw = (HWND)(uintptr_t)0xdead;
    HRESULT hr;

    hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOpenDialog, (void **)&pfod);
    CHECK(hr == S_OK && pfod, "FileOpenDialog CoCreateInstance hr=%#lx", hr);
    if (!pfod) return;

    hr = IFileOpenDialog_QueryInterface(pfod, &IID_IFileDialogCustomize, (void **)&u1);
    CHECK(hr == S_OK && u1, "QI IFileDialogCustomize hr=%#lx", hr);
    hr = IFileOpenDialog_QueryInterface(pfod, &TEST_IID_IFileDialogCustomizeAlt, (void **)&u2);
    CHECK(hr == S_OK && u2 && u1 == u2, "QI IFileDialogCustomizeAlt hr=%#lx u1=%p u2=%p", hr, u1, u2);
    if (u2) IUnknown_Release(u2);
    if (u1) {
        cust = (IFileDialogCustomize *)u1;
        CHECK(IFileDialogCustomize_AddPushButton(cust, 1, L"Btn") == S_OK, "AddPushButton");
        CHECK(IFileDialogCustomize_AddPushButton(cust, 1, L"Dup") == E_UNEXPECTED, "Dup AddPushButton");
        CHECK(IFileDialogCustomize_GetControlState(cust, 1, &st) == S_OK && st == CDCS_ENABLEDVISIBLE, "GetControlState");
        CHECK(IFileDialogCustomize_AddControlItem(cust, 1, 0, L"X") == E_NOINTERFACE, "AddControlItem on btn");
        CHECK(IFileDialogCustomize_EnableOpenDropDown(cust, 2) == S_OK, "EnableOpenDropDown");
        CHECK(IFileDialogCustomize_EnableOpenDropDown(cust, 3) == E_UNEXPECTED, "Second EnableOpenDropDown");
        CHECK(IFileDialogCustomize_GetControlState(cust, 2, &st) == E_NOTIMPL, "GetControlState on dropdown");
        CHECK(IFileDialogCustomize_AddEditBox(cust, 4, L"init") == S_OK, "AddEditBox");
        CHECK(IFileDialogCustomize_GetEditBoxText(cust, 4, &txt) == S_OK && txt && !wcscmp(txt, L"init"), "GetEditBoxText");
        if (txt) CoTaskMemFree(txt);
        CHECK(IFileDialogCustomize_AddComboBox(cust, 5) == S_OK, "AddComboBox");
        CHECK(IFileDialogCustomize_AddControlItem(cust, 5, 10, L"One") == S_OK, "AddControlItem");
        CHECK(IFileDialogCustomize_SetSelectedControlItem(cust, 5, 10) == S_OK, "SetSelectedControlItem");
        CHECK(IFileDialogCustomize_GetSelectedControlItem(cust, 5, &sel) == S_OK && sel == 10, "GetSelectedControlItem");
        CHECK(IFileDialogCustomize_StartVisualGroup(cust, 6, L"Grp") == S_OK, "StartVisualGroup");
        CHECK(IFileDialogCustomize_EndVisualGroup(cust) == S_OK, "EndVisualGroup");
        IUnknown_Release(u1);
    }

    CHECK(IFileOpenDialog_QueryInterface(pfod, &IID_IFileDialog2, (void **)&fd2) == S_OK && fd2, "QI IFileDialog2");
    if (fd2) {
        CHECK(IFileDialog2_SetCancelButtonLabel(fd2, L"Nope") == S_OK, "SetCancelButtonLabel");
        CHECK(IFileDialog2_SetNavigationRoot(fd2, NULL) == E_INVALIDARG, "SetNavigationRoot(NULL)");
        IFileDialog2_Release(fd2);
    }

    CHECK(IFileOpenDialog_QueryInterface(pfod, &IID_IOleWindow, (void **)&ow) == S_OK && ow, "QI IOleWindow");
    if (ow) {
        CHECK(IOleWindow_GetWindow(ow, &hw) == S_OK && hw == NULL, "GetWindow before Show");
        IOleWindow_Release(ow);
    }

    CHECK(IFileOpenDialog_QueryInterface(pfod, &IID_IServiceProvider, (void **)&sp) == S_OK && sp, "QI IServiceProvider");
    if (sp) {
        IUnknown *cdb = NULL;
        CHECK(IServiceProvider_QueryService(sp, &SID_SExplorerBrowserFrame, &IID_ICommDlgBrowser, (void **)&cdb) == S_OK && cdb, "QueryService ExplorerBrowserFrame");
        if (cdb) IUnknown_Release(cdb);
        CHECK(IServiceProvider_QueryService(sp, &IID_IUnknown, &IID_IUnknown, (void **)&cdb) == E_NOTIMPL, "QueryService unknown");
        IServiceProvider_Release(sp);
    }

    CHECK(IFileOpenDialog_Release(pfod) == 0, "FileOpenDialog release");

    hr = CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSaveDialog, (void **)&pfsd);
    CHECK(hr == S_OK && pfsd, "FileSaveDialog CoCreateInstance hr=%#lx", hr);
    if (pfsd) {
        TestFdEvents ev = { { &g_tfe_vtbl }, 1, 0, 0, 0 };
        CHECK(IFileSaveDialog_Advise(pfsd, &ev.iface, &cookie) == S_OK, "Save Advise");
        hr = IFileSaveDialog_Show(pfsd, NULL);
        CHECK(hr == S_OK && ev.folder_changes >= 1, "Headless Save Show hr=%#lx changes=%d", hr, ev.folder_changes);
        if (hr == S_OK) {
            IShellItem *res = NULL;
            CHECK(IFileSaveDialog_GetResult(pfsd, &res) == S_OK && res, "Save GetResult");
            if (res) IShellItem_Release(res);
        }
        /* Mode 1 (M1): OnFileOk calls Close(CANCELLED) and returns S_FALSE */
        ev.mode = 1;
        ev.file_ok_calls = 0;
        hr = IFileSaveDialog_Show(pfsd, NULL);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED) && ev.file_ok_calls == 1,
              "OnFileOk Close()+S_FALSE hr=%#lx calls=%d", hr, ev.file_ok_calls);

        /* Mode 3 (M1): WM_QUIT is re-posted to the caller's message queue */
        ev.mode = 3;
        hr = IFileSaveDialog_Show(pfsd, NULL);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED), "Show WM_QUIT hr=%#lx", hr);
        {
            MSG qm;
            memset(&qm, 0, sizeof(qm));
            BOOL got_quit = PeekMessageW(&qm, NULL, WM_QUIT, WM_QUIT, PM_REMOVE);
            CHECK(got_quit && qm.message == WM_QUIT && qm.wParam == 42,
                  "WM_QUIT reposted got=%d wp=%lu", (int)got_quit, (unsigned long)qm.wParam);
        }

        IFileSaveDialog_Unadvise(pfsd, cookie);
        CHECK(IFileSaveDialog_Release(pfsd) == 0, "FileSaveDialog release");
    }

    /* Mode 2 (H4): Self-ref keeps dialog alive if callback drops caller's last ref */
    pfsd = NULL;
    hr = CoCreateInstance(&CLSID_FileSaveDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileSaveDialog, (void **)&pfsd);
    if (hr == S_OK && pfsd) {
        TestFdEvents ev = { { &g_tfe_vtbl }, 1, 0, 0, 2 };
        CHECK(IFileSaveDialog_Advise(pfsd, &ev.iface, &cookie) == S_OK, "Save Advise mode 2");
        hr = IFileSaveDialog_Show(pfsd, NULL);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED), "Re-entrant Release inside Show hr=%#lx", hr);
        /* pfsd was destroyed on Show()'s final Release(), which released its ref on ev. */
        CHECK(ev.refs == 1, "Dialog destroyed cleanly after Show, ev.refs=%ld", ev.refs);
    }
}

static void test_taskbarlist(void)
{
    ITaskbarList *tb = NULL;
    ITaskbarList3 *tb3 = NULL;
    HWND hw = CreateWindowA("STATIC", "tb", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HRESULT hr = CoCreateInstance(&CLSID_TaskbarList, NULL, CLSCTX_INPROC_SERVER, &IID_ITaskbarList, (void **)&tb);
    CHECK(hr == S_OK && tb, "CLSID_TaskbarList CoCreateInstance hr=%#lx", hr);
    if (tb) {
        CHECK(ITaskbarList_AddTab(tb, hw) == S_OK, "AddTab before HrInit");
        CHECK(ITaskbarList_HrInit(tb) == S_OK, "HrInit");
        CHECK(ITaskbarList_AddTab(tb, NULL) == S_OK, "AddTab(NULL)");
        CHECK(ITaskbarList_ActivateTab(tb, hw) == S_OK, "ActivateTab");
        CHECK(ITaskbarList_SetActiveAlt(tb, hw) == S_OK, "SetActiveAlt");
        CHECK(ITaskbarList_DeleteTab(tb, hw) == S_OK, "DeleteTab");
        CHECK(ITaskbarList_QueryInterface(tb, &IID_ITaskbarList3, (void **)&tb3) == S_OK && tb3, "QI ITaskbarList3");
        if (tb3) {
            CHECK(ITaskbarList3_SetProgressValue(tb3, hw, 50, 100) == S_OK, "SetProgressValue");
            ITaskbarList3_Release(tb3);
        }
        CHECK(ITaskbarList_Release(tb) == 0, "TaskbarList release");
    }
    if (hw) DestroyWindow(hw);
}

static void test_nstc(void)
{
    INameSpaceTreeControl *nstc = NULL;
    IOleWindow *ow = NULL;
    IShellItem *dir_item = NULL, *hit = NULL;
    IShellItemArray *roots = NULL;
    HWND parent = CreateWindowA("STATIC", "nstc_p", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    HWND host = NULL;
    RECT rc = { 0, 0, 200, 200 }, irc = { 0 };
    POINT pt = { 0, 0 };
    WCHAR tmp[MAX_PATH];
    HRESULT hr;

    hr = CoCreateInstance(&CLSID_NamespaceTreeControl, NULL, CLSCTX_INPROC_SERVER, &IID_INameSpaceTreeControl, (void **)&nstc);
    CHECK(hr == S_OK && nstc, "NSTC CoCreateInstance hr=%#lx", hr);
    if (!nstc) { if (parent) DestroyWindow(parent); return; }

    CHECK(INameSpaceTreeControl_Initialize(nstc, NULL, &rc, 0) == HRESULT_FROM_WIN32(ERROR_TLW_WITH_WSCHILD), "NSTC Init(NULL)");
    CHECK(INameSpaceTreeControl_Initialize(nstc, (HWND)(uintptr_t)0xdeadbeef, &rc, 0) == HRESULT_FROM_WIN32(ERROR_INVALID_WINDOW_HANDLE), "NSTC Init(bad)");
    CHECK(INameSpaceTreeControl_Initialize(nstc, parent, &rc, 0) == S_OK, "NSTC Init(valid)");

    CHECK(INameSpaceTreeControl_QueryInterface(nstc, &IID_IOleWindow, (void **)&ow) == S_OK && ow, "NSTC QI IOleWindow");
    if (ow) {
        CHECK(IOleWindow_GetWindow(ow, &host) == S_OK && host != NULL, "NSTC GetWindow");
        CHECK(FindWindowExW(host, NULL, WC_TREEVIEWW, NULL) != NULL, "NSTC child SysTreeView32");
        IOleWindow_Release(ow);
    }

    CHECK(INameSpaceTreeControl_HitTest(nstc, NULL, &hit) == E_POINTER, "HitTest NULL pt");
    CHECK(INameSpaceTreeControl_HitTest(nstc, &pt, &hit) == S_FALSE && hit == NULL, "HitTest empty");

    GetTempPathW(MAX_PATH, tmp);
    hr = SHCreateItemFromParsingName(tmp, NULL, &IID_IShellItem, (void **)&dir_item);
    CHECK(hr == S_OK && dir_item, "SHCreateItemFromParsingName(tmp) hr=%#lx", hr);
    if (dir_item) {
        CHECK(INameSpaceTreeControl_GetItemRect(nstc, dir_item, &irc) == E_INVALIDARG, "GetItemRect absent");
        CHECK(INameSpaceTreeControl_AppendRoot(nstc, dir_item, SHCONTF_FOLDERS, NSTCRS_EXPANDED, NULL) == S_OK, "AppendRoot");
        CHECK(INameSpaceTreeControl_GetItemRect(nstc, dir_item, &irc) == S_OK && irc.bottom > irc.top, "GetItemRect present");
        CHECK(INameSpaceTreeControl_HitTest(nstc, &pt, &hit) == S_OK && hit != NULL, "HitTest(0,0) hit");
        if (hit) IShellItem_Release(hit);
        CHECK(INameSpaceTreeControl_GetRootItems(nstc, &roots) == S_OK && roots != NULL, "GetRootItems");
        if (roots) IShellItemArray_Release(roots);
        CHECK(INameSpaceTreeControl_RemoveAllRoots(nstc) == S_OK, "RemoveAllRoots");
        IShellItem_Release(dir_item);
    }

    /* H2: RemoveRoot removes root + children + grandchildren and remaps surviving root B's parent indices */
    {
        WCHAR p_a[MAX_PATH], p_ca[MAX_PATH], p_ga[MAX_PATH], p_b[MAX_PATH], p_cb[MAX_PATH];
        IShellItem *ia = NULL, *ica = NULL, *iga = NULL, *ib = NULL, *icb = NULL, *par = NULL;
        int ord = -1;
        _snwprintf(p_a, MAX_PATH, L"%lsnstc611_a_%lu", tmp, (unsigned long)GetCurrentProcessId());
        _snwprintf(p_ca, MAX_PATH, L"%ls\\child_a", p_a);
        _snwprintf(p_ga, MAX_PATH, L"%ls\\grand_a", p_ca);
        _snwprintf(p_b, MAX_PATH, L"%lsnstc611_b_%lu", tmp, (unsigned long)GetCurrentProcessId());
        _snwprintf(p_cb, MAX_PATH, L"%ls\\child_b", p_b);
        CreateDirectoryW(p_a, NULL);
        CreateDirectoryW(p_ca, NULL);
        CreateDirectoryW(p_ga, NULL);
        CreateDirectoryW(p_b, NULL);
        CreateDirectoryW(p_cb, NULL);
        if (SUCCEEDED(SHCreateItemFromParsingName(p_a, NULL, &IID_IShellItem, (void **)&ia)) &&
            SUCCEEDED(SHCreateItemFromParsingName(p_ca, NULL, &IID_IShellItem, (void **)&ica)) &&
            SUCCEEDED(SHCreateItemFromParsingName(p_ga, NULL, &IID_IShellItem, (void **)&iga)) &&
            SUCCEEDED(SHCreateItemFromParsingName(p_b, NULL, &IID_IShellItem, (void **)&ib)) &&
            SUCCEEDED(SHCreateItemFromParsingName(p_cb, NULL, &IID_IShellItem, (void **)&icb))) {
            CHECK(INameSpaceTreeControl_AppendRoot(nstc, ia, SHCONTF_FOLDERS, NSTCRS_EXPANDED, NULL) == S_OK, "AppendRoot A");
            CHECK(INameSpaceTreeControl_SetItemState(nstc, ica, NSTCIS_EXPANDED, NSTCIS_EXPANDED) == S_OK, "Expand child_a");
            CHECK(INameSpaceTreeControl_AppendRoot(nstc, ib, SHCONTF_FOLDERS, NSTCRS_EXPANDED, NULL) == S_OK, "AppendRoot B");
            CHECK(INameSpaceTreeControl_GetItemRect(nstc, iga, &irc) == S_OK, "grand_a present before RemoveRoot");
            CHECK(INameSpaceTreeControl_GetItemRect(nstc, icb, &irc) == S_OK, "child_b present before RemoveRoot");
            CHECK(INameSpaceTreeControl_RemoveRoot(nstc, ia) == S_OK, "RemoveRoot A");
            CHECK(INameSpaceTreeControl_GetItemRect(nstc, ia, &irc) == E_INVALIDARG, "root A gone");
            CHECK(INameSpaceTreeControl_GetItemRect(nstc, ica, &irc) == E_INVALIDARG, "child_a gone");
            CHECK(INameSpaceTreeControl_GetItemRect(nstc, iga, &irc) == E_INVALIDARG, "grand_a gone");
            CHECK(INameSpaceTreeControl_GetItemRect(nstc, icb, &irc) == S_OK, "child_b still present");
            CHECK(INameSpaceTreeControl_GetNextItem(nstc, icb, NSTCGNI_PARENT, &par) == S_OK && par != NULL,
                  "GetNextItem(child_b, PARENT)");
            if (par) {
                CHECK(IShellItem_Compare(par, ib, SICHINT_CANONICAL, &ord) == S_OK && ord == 0,
                      "child_b parent remapped to root B (ord=%d)", ord);
                IShellItem_Release(par);
            }
            CHECK(INameSpaceTreeControl_RemoveAllRoots(nstc) == S_OK, "RemoveAllRoots after H2");
        }
        if (icb) IShellItem_Release(icb);
        if (ib) IShellItem_Release(ib);
        if (iga) IShellItem_Release(iga);
        if (ica) IShellItem_Release(ica);
        if (ia) IShellItem_Release(ia);
        RemoveDirectoryW(p_ga);
        RemoveDirectoryW(p_ca);
        RemoveDirectoryW(p_a);
        RemoveDirectoryW(p_cb);
        RemoveDirectoryW(p_b);
    }

    CHECK(INameSpaceTreeControl_Release(nstc) == 0, "NSTC release");
    if (parent) DestroyWindow(parent);
}

static void test_autocomplete(void)
{
    IAutoComplete2 *ac = NULL;
    IAutoCompleteDropDown *dd = NULL;
    DWORD flags = 99;
    WCHAR *str = (WCHAR *)(uintptr_t)0xdead;
    HRESULT hr = CoCreateInstance(&TEST_CLSID_AutoComplete, NULL, CLSCTX_INPROC_SERVER, &IID_IAutoComplete2, (void **)&ac);
    CHECK(hr == S_OK && ac, "AutoComplete CoCreateInstance hr=%#lx", hr);
    if (!ac) return;
    hr = IAutoComplete2_QueryInterface(ac, &IID_IAutoCompleteDropDown, (void **)&dd);
    CHECK(hr == S_OK && dd, "QI IAutoCompleteDropDown hr=%#lx", hr);
    if (dd) {
        CHECK(IAutoCompleteDropDown_GetDropDownStatus(dd, &flags, &str) == S_OK && flags == 0 && str == NULL, "GetDropDownStatus");
        CHECK(IAutoCompleteDropDown_ResetEnumerator(dd) == S_OK, "ResetEnumerator");
        IAutoCompleteDropDown_Release(dd);
    }
    IAutoComplete2_Release(ac);
}

static void test_ebrowser(void)
{
    IExplorerBrowser *eb = NULL;
    IShellBrowser *sb = NULL;
    IShellView *sv = NULL;
    IShellFolder *desk = NULL;
    IObjectWithSite *ows = NULL;
    IInputObject *io = NULL;
    HWND parent = CreateWindowA("STATIC", "eb_p", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    HWND ebh = NULL;
    RECT rc = { 0, 0, 100, 100 };
    FOLDERSETTINGS fs = { 0 };
    HRESULT hr = CoCreateInstance(&CLSID_ExplorerBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IExplorerBrowser, (void **)&eb);
    CHECK(hr == S_OK && eb, "ExplorerBrowser CoCreateInstance hr=%#lx", hr);
    if (!eb) { if (parent) DestroyWindow(parent); return; }

    CHECK(IExplorerBrowser_SetOptions(eb, EBO_NOBORDER) == S_OK, "SetOptions");
    CHECK(IExplorerBrowser_Initialize(eb, parent, &rc, NULL) == S_OK, "EB Initialize");
    CHECK(IExplorerBrowser_QueryInterface(eb, &IID_IShellBrowser, (void **)&sb) == S_OK && sb, "EB QI IShellBrowser");
    if (sb) {
        CHECK(IShellBrowser_GetWindow(sb, &ebh) == S_OK && ebh != NULL, "SB GetWindow");
        CHECK(!(GetWindowLongPtrW(ebh, GWL_STYLE) & WS_BORDER), "EBO_NOBORDER style");
        IShellBrowser_Release(sb);
    }
    CHECK(IExplorerBrowser_QueryInterface(eb, &IID_IObjectWithSite, (void **)&ows) == S_OK && ows, "EB QI IObjectWithSite");
    if (ows) IObjectWithSite_Release(ows);
    CHECK(IExplorerBrowser_QueryInterface(eb, &IID_IInputObject, (void **)&io) == S_OK && io, "EB QI IInputObject");
    if (io) IInputObject_Release(io);

    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk, "SHGetDesktopFolder");
    if (desk) {
        CHECK(IExplorerBrowser_BrowseToObject(eb, (IUnknown *)desk, 0) == S_OK, "BrowseToObject(desktop)");
        CHECK(IExplorerBrowser_GetCurrentView(eb, &IID_IShellView, (void **)&sv) == S_OK && sv, "GetCurrentView");
        if (sv) {
            CHECK(IShellView_GetCurrentInfo(sv, &fs) == S_OK, "EB view GetCurrentInfo");
            IShellView_Release(sv);
        }
        IShellFolder_Release(desk);
    }
    CHECK(IExplorerBrowser_Destroy(eb) == S_OK, "EB Destroy");
    CHECK(IExplorerBrowser_Release(eb) == 0, "EB Release");
    if (parent) DestroyWindow(parent);
}

static void test_shelldispatch(void)
{
    IShellDispatch2 *sd = NULL;
    ITypeInfo *ti = NULL;
    TYPEATTR *ta = NULL;
    Folder *fld = NULL;
    Folder2 *fld2 = NULL;
    FolderItem *item = NULL;
    FolderItemVerbs *verbs = NULL;
    FolderItemVerb *verb = NULL;
    VARIANT v, outv;
    UINT tc = 0;
    LONG count = 0;
    BSTR path = NULL, vname = NULL;
    WCHAR tmp[MAX_PATH];
    HRESULT hr = CoCreateInstance(&CLSID_Shell, NULL, CLSCTX_INPROC_SERVER, &IID_IShellDispatch2, (void **)&sd);
    CHECK(hr == S_OK && sd, "CLSID_Shell IID_IShellDispatch2 hr=%#lx", hr);
    if (!sd) return;

    CHECK(IShellDispatch2_GetTypeInfoCount(sd, &tc) == S_OK && tc == 1, "GetTypeInfoCount");
    CHECK(IShellDispatch2_GetTypeInfo(sd, 0, LOCALE_SYSTEM_DEFAULT, &ti) == S_OK && ti, "GetTypeInfo");
    if (ti) {
        CHECK(ITypeInfo_GetTypeAttr(ti, &ta) == S_OK && ta &&
              IsEqualGUID(&ta->guid, &IID_IShellDispatch2) &&
              ta->typekind == TKIND_DISPATCH &&
              ta->memidConstructor == MEMBERID_NIL &&
              ta->memidDestructor == MEMBERID_NIL &&
              ta->cbAlignment == sizeof(void *), "TypeAttr fields");
        if (ta) ITypeInfo_ReleaseTypeAttr(ti, ta);
        ITypeInfo_Release(ti);
    }

    VariantInit(&v);
    V_VT(&v) = VT_I4;
    V_I4(&v) = ssfBITBUCKET;
    hr = IShellDispatch2_NameSpace(sd, v, &fld);
    CHECK(hr == S_OK && fld, "NameSpace(ssfBITBUCKET) hr=%#lx", hr);
    if (fld) {
        CHECK(Folder_QueryInterface(fld, &IID_Folder2, (void **)&fld2) == S_OK && fld2, "QI Folder2");
        if (fld2) {
            CHECK(Folder2_get_Self(fld2, &item) == S_OK && item, "get_Self");
            if (item) {
                CHECK(FolderItem_get_Path(item, &path) == S_OK && path && !wcsicmp(path, L"::{645FF040-5081-101B-9F08-00AA002F954E}"), "BitBucket path");
                if (path) SysFreeString(path);
                FolderItem_Release(item);
            }
            Folder2_Release(fld2);
        }
        Folder_Release(fld);
    }

    V_VT(&v) = VT_BSTR;
    V_BSTR(&v) = SysAllocString(L"relative_dir_only");
    fld = (Folder *)(uintptr_t)0xdead;
    CHECK(IShellDispatch2_NameSpace(sd, v, &fld) == S_FALSE && fld == NULL, "NameSpace(relative) S_FALSE");
    SysFreeString(V_BSTR(&v));

    GetTempPathW(MAX_PATH, tmp);
    V_VT(&v) = VT_BSTR;
    V_BSTR(&v) = SysAllocString(tmp);
    hr = IShellDispatch2_NameSpace(sd, v, &fld);
    SysFreeString(V_BSTR(&v));
    CHECK(hr == S_OK && fld, "NameSpace(temp) hr=%#lx", hr);
    if (fld) {
        /* H6: IEnumVARIANT Next/Skip overflow checks */
        FolderItems *items = NULL;
        if (SUCCEEDED(Folder_Items(fld, &items)) && items) {
            IUnknown *eunk = NULL;
            if (SUCCEEDED(FolderItems__NewEnum(items, &eunk)) && eunk) {
                IEnumVARIANT *ev = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface(eunk, &IID_IEnumVARIANT, (void **)&ev)) && ev) {
                    VARIANT ev_out;
                    ULONG fetched = 0;
                    VariantInit(&ev_out);
                    CHECK(IEnumVARIANT_Next(ev, 0x10000001u, &ev_out, &fetched) == E_POINTER, "EnumVARIANT Next overflow");
                    CHECK(IEnumVARIANT_Skip(ev, 0xFFFFFFFFu) == S_FALSE, "EnumVARIANT Skip max");
                    IEnumVARIANT_Release(ev);
                }
                IUnknown_Release(eunk);
            }
            FolderItems_Release(items);
        }
        if (SUCCEEDED(Folder_QueryInterface(fld, &IID_Folder2, (void **)&fld2)) && fld2) {
            if (SUCCEEDED(Folder2_get_Self(fld2, &item)) && item) {
                CHECK(FolderItem_Verbs(item, &verbs) == S_OK && verbs, "FolderItem::Verbs");
                if (verbs) {
                    CHECK(FolderItemVerbs_get_Count(verbs, &count) == S_OK && count > 0, "Verbs count=%ld", count);
                    V_VT(&v) = VT_I4; V_I4(&v) = count;
                    CHECK(FolderItemVerbs_Item(verbs, v, &verb) == S_OK && verb, "Verbs terminator");
                    if (verb) {
                        CHECK(FolderItemVerb_get_Name(verb, &vname) == S_OK && vname && vname[0] == 0, "Terminator empty name");
                        if (vname) SysFreeString(vname);
                        FolderItemVerb_Release(verb);
                    }
                    V_I4(&v) = count + 1;
                    verb = (FolderItemVerb *)(uintptr_t)0xdead;
                    CHECK(FolderItemVerbs_Item(verbs, v, &verb) == S_OK && verb == NULL, "Verbs OOB NULL");
                    FolderItemVerbs_Release(verbs);
                }
                FolderItem_Release(item);
            }
            Folder2_Release(fld2);
        }
        Folder_Release(fld);
    }

    /* H5: cyclic VT_BYREF | VT_VARIANT must terminate cleanly */
    {
        VARIANT cyc;
        VariantInit(&cyc);
        V_VT(&cyc) = VT_BYREF | VT_VARIANT;
        V_VARIANTREF(&cyc) = &cyc;
        fld = (Folder *)(uintptr_t)0xdead;
        CHECK(IShellDispatch2_NameSpace(sd, cyc, &fld) == S_FALSE && fld == NULL, "NameSpace(cyclic VT_BYREF)");
    }

    /* H7: invalid DISPID* and invalid BSTR pointers must return error codes cleanly */
    {
        static const GUID zero_guid = { 0 };
        CHECK(IShellDispatch2_GetIDsOfNames(sd, &zero_guid, NULL, 1, 0, (DISPID *)(uintptr_t)0x10) == E_POINTER,
              "GetIDsOfNames bad rgDispId");
    }
    VariantInit(&outv);
    CHECK(IShellDispatch2_IsServiceRunning(sd, (BSTR)(uintptr_t)0x10, &outv) == E_INVALIDARG,
          "IsServiceRunning bad BSTR");
    VariantInit(&outv);
    CHECK(IShellDispatch2_IsServiceRunning(sd, NULL, &outv) == S_OK && V_VT(&outv) == VT_BOOL && V_BOOL(&outv) == VARIANT_FALSE, "IsServiceRunning(NULL)");
    IShellDispatch2_Release(sd);
}

static void test_shlview_and_newmenu(void)
{
    IShellFolder *desk = NULL;
    IShellView *sv = NULL, *sv2 = NULL;
    IUnknown *unk = NULL, *cm = NULL;
    IDispatch *d1 = NULL, *d2 = NULL;
    IDropTarget *dt = NULL;
    IFolderView2 *fv2 = NULL;
    IOleCommandTarget *oct = NULL;
    DWORD flags = 0;
    CSFV csfv;
    HRESULT hr;

    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk, "SHGetDesktopFolder");
    if (!desk) return;
    CHECK(IShellFolder_CreateViewObject(desk, NULL, &IID_IShellView, (void **)&sv) == S_OK && sv, "CreateViewObject");
    if (sv) {
        CHECK(IShellView_QueryInterface(sv, &TEST_IID_CDefView, (void **)&unk) == S_OK && unk == (IUnknown *)sv, "QI IID_CDefView");
        if (unk) IUnknown_Release(unk);
        CHECK(IShellView_QueryInterface(sv, &IID_IOleWindow, (void **)&unk) == E_NOINTERFACE, "QI IID_IOleWindow E_NOINTERFACE");
        CHECK(IShellView_QueryInterface(sv, &IID_IDropTarget, (void **)&dt) == S_OK && dt, "QI IDropTarget");
        if (dt) { CHECK(IDropTarget_DragLeave(dt) == S_OK, "DragLeave"); IDropTarget_Release(dt); }
        CHECK(IShellView_QueryInterface(sv, &IID_IOleCommandTarget, (void **)&oct) == S_OK && oct, "QI IOleCommandTarget");
        if (oct) IOleCommandTarget_Release(oct);
        CHECK(IShellView_QueryInterface(sv, &IID_IFolderView2, (void **)&fv2) == S_OK && fv2, "QI IFolderView2");
        if (fv2) {
            CHECK(IFolderView2_GetCurrentFolderFlags(fv2, &flags) == S_OK && flags == FWF_USESEARCHFOLDER, "Initial folder flags");
            CHECK(IFolderView2_SetCurrentFolderFlags(fv2, ~0u, FWF_AUTOARRANGE) == S_OK, "SetCurrentFolderFlags");
            CHECK(IFolderView2_GetCurrentFolderFlags(fv2, &flags) == S_OK && flags == FWF_AUTOARRANGE, "Updated folder flags");
            IFolderView2_Release(fv2);
        }
        CHECK(IShellView_GetItemObject(sv, SVGIO_BACKGROUND, &IID_IContextMenu, (void **)&cm) == S_OK && cm, "GetItemObject IContextMenu");
        if (cm) IUnknown_Release(cm);
        CHECK(IShellView_GetItemObject(sv, SVGIO_BACKGROUND, &IID_IDispatch, (void **)&d1) == S_OK && d1, "GetItemObject IDispatch 1");
        CHECK(IShellView_GetItemObject(sv, SVGIO_BACKGROUND, &IID_IDispatch, (void **)&d2) == S_OK && d2 == d1, "GetItemObject IDispatch cached");
        CHECK(IShellView_GetItemObject(sv, SVGIO_BACKGROUND, &IID_IShellFolderViewDual, (void **)&unk) == E_NOINTERFACE,
              "GetItemObject IID_IShellFolderViewDual E_NOINTERFACE");
        if (d2) IDispatch_Release(d2);
        if (d1) IDispatch_Release(d1);
        IShellView_Release(sv);
    }

    memset(&csfv, 0, sizeof(csfv));
    csfv.pshf = desk;
    hr = SHCreateShellFolderViewEx(&csfv, &sv2);
    CHECK(hr == S_OK && sv2 != NULL, "SHCreateShellFolderViewEx(cbSize=0) hr=%#lx", hr);
    if (sv2) IShellView_Release(sv2);
    IShellFolder_Release(desk);

    /* CLSID_NewMenu */
    hr = CoCreateInstance(&TEST_CLSID_NewMenu, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&unk);
    CHECK(hr == S_OK && unk, "NewMenu CoCreateInstance hr=%#lx", hr);
    if (unk) {
        IShellExtInit *init = NULL;
        IContextMenu3 *menu = NULL;
        IObjectWithSite *ows = NULL;
        HMENU hm = CreatePopupMenu();
        WCHAR tmp[MAX_PATH];
        ITEMIDLIST *pidl = NULL;
        CHECK(IUnknown_QueryInterface(unk, &IID_IShellExtInit, (void **)&init) == S_OK && init, "NewMenu QI IShellExtInit");
        CHECK(IUnknown_QueryInterface(unk, &IID_IContextMenu3, (void **)&menu) == S_OK && menu, "NewMenu QI IContextMenu3");
        CHECK(IUnknown_QueryInterface(unk, &IID_IObjectWithSite, (void **)&ows) == S_OK && ows, "NewMenu QI IObjectWithSite");
        GetTempPathW(MAX_PATH, tmp);
        if (init && menu && SUCCEEDED(SHParseDisplayName(tmp, NULL, &pidl, 0, NULL))) {
            CHECK(IShellExtInit_Initialize(init, NULL, NULL, NULL) == E_INVALIDARG, "NewMenu Init(NULL)");
            CHECK(IShellExtInit_Initialize(init, pidl, NULL, NULL) == S_OK, "NewMenu Init(tmp)");
            CHECK(IContextMenu3_QueryContextMenu(menu, hm, 0, 1, 1, CMF_EXPLORE) == 0, "NewMenu QueryContextMenu tight range");
            CHECK(IContextMenu3_QueryContextMenu(menu, hm, 0, 1, 1000, CMF_EXPLORE) == MAKE_HRESULT(SEVERITY_SUCCESS, 0, 0x40), "NewMenu QueryContextMenu");
            CHECK(GetMenuItemCount(hm) == 1, "NewMenu count=1");
            ILFree(pidl);
        }
        if (hm) DestroyMenu(hm);
        if (ows) IObjectWithSite_Release(ows);
        if (menu) IContextMenu3_Release(menu);
        if (init) IShellExtInit_Release(init);
        CHECK(IUnknown_Release(unk) == 0, "NewMenu release");
    }
}

static void test_filedlg_validation(void)
{
    OPENFILENAMEA ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    CHECK(!GetOpenFileNameA(&ofn) && CommDlgExtendedError() == CDERR_INITIALIZATION, "GetOpenFileNameA(NULL file)");
}

static void test_rsrc_write_filter(void)
{
    static const WCHAR *const mods[] = { L"kernel32.dll", L"ntdll.dll", L"kernelbase.dll" };
    EXCEPTION_RECORD rec;
    CONTEXT ctx;
    EXCEPTION_POINTERS ep;
    MEMORY_BASIC_INFORMATION mbi;
    void *noacc;
    uintptr_t best_base = 0;
    DWORD best_sz = 0;
    size_t i;

    memset(&rec, 0, sizeof(rec));
    memset(&ctx, 0, sizeof(ctx));
    ep.ExceptionRecord = &rec;
    ep.ContextRecord = &ctx;

    /* H1: PAGE_NOACCESS write must NEVER be promoted to writable */
    noacc = VirtualAlloc(NULL, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
    if (noacc) {
        rec.ExceptionCode = STATUS_ACCESS_VIOLATION;
        rec.NumberParameters = 2;
        rec.ExceptionInformation[0] = 1; /* write */
        rec.ExceptionInformation[1] = (ULONG_PTR)noacc;
        CHECK(UnhandledExceptionFilter(&ep) != EXCEPTION_CONTINUE_EXECUTION, "PAGE_NOACCESS not promoted");
        CHECK(VirtualQuery(noacc, &mbi, sizeof(mbi)) == sizeof(mbi) && mbi.Protect == PAGE_NOACCESS,
              "PAGE_NOACCESS unchanged prot=%#lx", mbi.Protect);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    /* Find a loaded system DLL with a .rsrc directory (prefer multi-page > 4KB) */
    for (i = 0; i < sizeof(mods) / sizeof(mods[0]); i++) {
        HMODULE hm = GetModuleHandleW(mods[i]);
        const IMAGE_DOS_HEADER *dos;
        const IMAGE_NT_HEADERS *nt;
        if (!hm) continue;
        dos = (const IMAGE_DOS_HEADER *)hm;
        if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
        nt = (const IMAGE_NT_HEADERS *)((const BYTE *)hm + dos->e_lfanew);
        if (nt->Signature != IMAGE_NT_SIGNATURE) continue;
        if (nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_RESOURCE) continue;
        {
            DWORD rva = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].VirtualAddress;
            DWORD sz = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_RESOURCE].Size;
            if (rva && sz && sz > best_sz) {
                best_base = (uintptr_t)hm + rva;
                best_sz = sz;
            }
        }
    }

    CHECK(best_base != 0 && best_sz > 0, "Located loaded .rsrc section sz=%lu", (unsigned long)best_sz);
    if (best_base && VirtualQuery((void *)best_base, &mbi, sizeof(mbi)) == sizeof(mbi) &&
        (mbi.Protect & 0xFF) == PAGE_READONLY) {
        DWORD orig0 = mbi.Protect, oldp = 0;
        uintptr_t p0 = best_base & ~(uintptr_t)0xFFF;

        /* Read fault on .rsrc must NOT be handled */
        rec.ExceptionCode = STATUS_ACCESS_VIOLATION;
        rec.NumberParameters = 2;
        rec.ExceptionInformation[0] = 0; /* read */
        rec.ExceptionInformation[1] = best_base;
        CHECK(UnhandledExceptionFilter(&ep) != EXCEPTION_CONTINUE_EXECUTION, ".rsrc read fault ignored");

        /* Write fault on page 0: succeeds, preserves LastError, changes ONLY page 0. An image page made writable reads
         * back as PAGE_WRITECOPY until written (PAGE_EXECUTE_WRITECOPY for RWX): Windows, Wine's kernel32 loader.c
         * test_VirtualProtect on SEC_IMAGE */
        rec.ExceptionInformation[0] = 1; /* write */
        SetLastError(0x12345u);
        CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_CONTINUE_EXECUTION, ".rsrc page 0 write handled");
        CHECK(GetLastError() == 0x12345u, ".rsrc filter preserves LastError=%#lx", GetLastError());
        CHECK(VirtualQuery((void *)p0, &mbi, sizeof(mbi)) == sizeof(mbi) && (mbi.Protect & 0xFF) == PAGE_WRITECOPY,
              ".rsrc page 0 now PAGE_WRITECOPY prot=%#lx", mbi.Protect);

        /* Second write fault on already-writable page 0 must NOT continue */
        CHECK(UnhandledExceptionFilter(&ep) != EXCEPTION_CONTINUE_EXECUTION, ".rsrc page 0 already writable");

        /* Multi-page .rsrc: page 1 must STILL be PAGE_READONLY, then handled on its own fault */
        if (best_sz > 0x1000 && ((best_base + best_sz - 1) & ~(uintptr_t)0xFFF) > p0) {
            uintptr_t p1 = p0 + 0x1000;
            if (VirtualQuery((void *)p1, &mbi, sizeof(mbi)) == sizeof(mbi)) {
                DWORD orig1 = mbi.Protect;
                CHECK((orig1 & 0xFF) == PAGE_READONLY, ".rsrc page 1 stayed PAGE_READONLY prot=%#lx", orig1);
                rec.ExceptionInformation[1] = p1;
                CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_CONTINUE_EXECUTION, ".rsrc page 1 write handled");
                CHECK(VirtualQuery((void *)p1, &mbi, sizeof(mbi)) == sizeof(mbi) && (mbi.Protect & 0xFF) == PAGE_WRITECOPY,
                      ".rsrc page 1 now PAGE_WRITECOPY prot=%#lx", mbi.Protect);
                VirtualProtect((void *)p1, 0x1000, orig1, &oldp);
            }
        }

        /* Execute bit preservation: PAGE_EXECUTE_READ -> PAGE_EXECUTE_READWRITE */
        if (VirtualProtect((void *)p0, 0x1000, PAGE_EXECUTE_READ, &oldp)) {
            rec.ExceptionInformation[1] = best_base;
            CHECK(UnhandledExceptionFilter(&ep) == EXCEPTION_CONTINUE_EXECUTION, ".rsrc RX write handled");
            CHECK(VirtualQuery((void *)p0, &mbi, sizeof(mbi)) == sizeof(mbi) && (mbi.Protect & 0xFF) == PAGE_EXECUTE_WRITECOPY,
                  ".rsrc RX preserved -> RWX (EXECUTE_WRITECOPY) prot=%#lx", mbi.Protect);
        }
        VirtualProtect((void *)p0, 0x1000, orig0, &oldp);
    }
}

int main(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize hr=%#lx", hr);
    test_itemdlg();
    test_taskbarlist();
    test_nstc();
    test_autocomplete();
    test_ebrowser();
    test_shelldispatch();
    test_shlview_and_newmenu();
    test_filedlg_validation();
    test_rsrc_write_filter();
    OleUninitialize();
    if (g_failures) {
        fprintf(stderr, "SHELL_UI_611 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("SHELL_UI_611 OK\n");
    return 0;
}
