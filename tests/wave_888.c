/*
 * Wave 888 regression tests: shell32 Wine conformance (Win11 10.0.26100 verified).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <ole2.h>
#include <ddeml.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [wave_888:%d]: " fmt " (gle=0x%lx)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. PathResolve, SHPathPrepareForWrite, SHGetNewLinkInfo, Shell_MergeMenus ---- */
static void test_path_and_misc(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH], buf[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    wsprintfW(dir, L"%lsw888_misc_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(dir, NULL), "CreateDirectoryW");

    wsprintfW(fpath, L"%ls\\hello.txt", dir);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    /* PathResolve(0): qualified path returns TRUE without touching disk; unqualified returns FALSE */
    wsprintfW(buf, L"%ls\\does_not_exist.txt", dir);
    CHECK(PathResolve(buf, NULL, 0) == TRUE, "PathResolve(0) qualified");
    lstrcpyW(buf, L"not_qualified_name");
    CHECK(PathResolve(buf, NULL, 0) == FALSE, "PathResolve(0) unqualified");
    wsprintfW(buf, L"%ls\\hello.txt.", dir);
    CHECK(PathResolve(buf, NULL, PRF_VERIFYEXISTS) == TRUE, "PathResolve trailing dot");

    /* SHPathPrepareForWriteW: non-existent relative path fails even with SHPPFW_DIRCREATE */
    HRESULT hr = SHPathPrepareForWriteW(NULL, NULL, L"w888_rel_nonexistent_dir\\sub", SHPPFW_DIRCREATE);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_PATH_NOT_FOUND), "SHPathPrepareForWriteW rel hr=0x%08lx", (unsigned long)hr);

    /* SHGetNewLinkInfoW: missing source fails */
    WCHAR lnk_out[MAX_PATH] = {0};
    BOOL must_copy = FALSE;
    wsprintfW(buf, L"%ls\\no_such_src.txt", dir);
    CHECK(!SHGetNewLinkInfoW(buf, dir, lnk_out, &must_copy, 0), "SHGetNewLinkInfoW missing source");

    /* Shell_MergeMenus: boundary uIDAdjustMax inclusive & unsigned wrap */
    HMENU m1 = CreatePopupMenu();
    HMENU m2 = CreatePopupMenu();
    AppendMenuW(m2, MF_STRING, 5, L"Item5");
    UINT max_id = Shell_MergeMenus(m1, m2, 0, 100, 105, 0);
    CHECK(max_id == 106 && GetMenuItemID(m1, 0) == 105, "Shell_MergeMenus boundary max_id=%u id=%u", max_id, GetMenuItemID(m1, 0));
    DestroyMenu(m1);
    DestroyMenu(m2);

    /* SHGetFileInfoA/W: empty path preserves iIcon, clears hIcon/szDisplayName */
    SHFILEINFOA sfia;
    memset(&sfia, 0, sizeof(sfia));
    sfia.hIcon = (HICON)(ULONG_PTR)0x1234;
    sfia.iIcon = 0x5555;
    lstrcpyA(sfia.szDisplayName, "keep");
    DWORD_PTR r = SHGetFileInfoA("", 0, &sfia, sizeof(sfia), 0);
    CHECK(r != 0 && sfia.hIcon == NULL && sfia.iIcon == 0x5555 && sfia.szDisplayName[0] == 0,
          "SHGetFileInfoA empty r=%Iu iIcon=0x%x", r, sfia.iIcon);

    SHFILEINFOW sfiw;
    memset(&sfiw, 0, sizeof(sfiw));
    r = SHGetFileInfoW(fpath, FILE_ATTRIBUTE_NORMAL, &sfiw, sizeof(sfiw), SHGFI_EXETYPE | SHGFI_USEFILEATTRIBUTES);
    CHECK(r != 0, "SHGetFileInfoW EXETYPE|USEFILEATTRIBUTES");

    /* SHBrowseForFolderA: invalid CSIDL 0x000c and BIF_NEWDIALOGSTYLE with CSIDL */
    BROWSEINFOA bi;
    memset(&bi, 0, sizeof(bi));
    bi.pidlRoot = (LPCITEMIDLIST)(ULONG_PTR)0x000c;
    CHECK(SHBrowseForFolderA(&bi) == NULL, "SHBrowseForFolderA invalid CSIDL");
    bi.pidlRoot = (LPCITEMIDLIST)(ULONG_PTR)CSIDL_DESKTOP;
    bi.ulFlags = BIF_NEWDIALOGSTYLE;
    CHECK(SHBrowseForFolderA(&bi) == NULL, "SHBrowseForFolderA CSIDL + BIF_NEWDIALOGSTYLE");

    DeleteFileW(fpath);
    RemoveDirectoryW(dir);
}

/* ---- 2. IKnownFolderManager / IKnownFolder ---- */
static void test_known_folders(void)
{
    IKnownFolderManager *mgr = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_KnownFolderManager, NULL, CLSCTX_INPROC_SERVER, &IID_IKnownFolderManager, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance KnownFolderManager hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    KNOWNFOLDERID kfid;
    hr = IKnownFolderManager_FolderIdFromCsidl(mgr, CSIDL_DESKTOP, &kfid);
    CHECK(hr == S_OK && IsEqualGUID(&kfid, &FOLDERID_Desktop), "CSIDL_DESKTOP -> FOLDERID_Desktop");
    hr = IKnownFolderManager_FolderIdFromCsidl(mgr, CSIDL_SYSTEMX86, &kfid);
    CHECK(hr == S_OK && IsEqualGUID(&kfid, &FOLDERID_SystemX86), "CSIDL_SYSTEMX86 -> FOLDERID_SystemX86");

    /* Register custom known folder, verify SHGetKnownFolderPath & SHSetKnownFolderPath & UnregisterFolder */
    static const KNOWNFOLDERID custom_id = { 0x88812345, 0x1111, 0x4222, { 0x88, 0x88, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66 } };
    WCHAR tmp[MAX_PATH], cdir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    wsprintfW(cdir, L"%lsw888_kf_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(cdir, NULL);

    KNOWNFOLDER_DEFINITION def;
    memset(&def, 0, sizeof(def));
    def.category = KF_CATEGORY_PERUSER;
    def.pszName = (LPWSTR)L"Wave888Custom";
    def.pszDescription = (LPWSTR)L"Wave888 Test";
    def.fidParent = FOLDERID_LocalAppData;
    def.pszRelativePath = (LPWSTR)L"Wave888Rel";

    hr = IKnownFolderManager_RegisterFolder(mgr, &custom_id, &def);
    CHECK(hr == S_OK, "RegisterFolder hr=0x%08lx", (unsigned long)hr);
    hr = SHSetKnownFolderPath(&custom_id, 0, NULL, cdir);
    CHECK(hr == S_OK, "SHSetKnownFolderPath custom hr=0x%08lx", (unsigned long)hr);
    PWSTR got = NULL;
    hr = SHGetKnownFolderPath(&custom_id, 0, NULL, &got);
    CHECK(hr == S_OK && got && lstrcmpiW(got, cdir) == 0, "SHGetKnownFolderPath custom hr=0x%08lx", (unsigned long)hr);
    CoTaskMemFree(got);

    hr = IKnownFolderManager_UnregisterFolder(mgr, &custom_id);
    CHECK(hr == S_OK, "UnregisterFolder hr=0x%08lx", (unsigned long)hr);
    RemoveDirectoryW(cdir);
    IKnownFolderManager_Release(mgr);
}

/* ---- 3. IFileOperation ---- */
static void test_file_operation(void)
{
    IFileOperation *fop = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOperation, NULL, CLSCTX_INPROC_SERVER, &IID_IFileOperation, (void **)&fop);
    CHECK(hr == S_OK && fop != NULL, "CoCreateInstance FileOperation hr=0x%08lx", (unsigned long)hr);
    if (!fop) return;

    hr = IFileOperation_PerformOperations(fop);
    CHECK(hr == E_UNEXPECTED, "PerformOperations empty queue hr=0x%08lx", (unsigned long)hr);
    hr = IFileOperation_Unadvise(fop, 9999);
    CHECK(hr == S_OK, "Unadvise unknown cookie hr=0x%08lx", (unsigned long)hr);

    IFileOperation_Release(fop);
}

/* ---- 4. IExplorerBrowser ---- */
static int g_eb_qi_called = 0;
static int g_eb_pending = 0, g_eb_created = 0, g_eb_complete = 0;

static HRESULT WINAPI eb_ev_qi(IExplorerBrowserEvents *iface, REFIID riid, void **ppv)
{
    g_eb_qi_called++;
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI eb_ev_addref(IExplorerBrowserEvents *iface) { return 2; }
static ULONG WINAPI eb_ev_release(IExplorerBrowserEvents *iface) { return 1; }
static HRESULT WINAPI eb_ev_pending(IExplorerBrowserEvents *iface, PCIDLIST_ABSOLUTE pidl) { g_eb_pending++; return S_OK; }
static HRESULT WINAPI eb_ev_created(IExplorerBrowserEvents *iface, IShellView *psv) { g_eb_created++; return S_OK; }
static HRESULT WINAPI eb_ev_complete(IExplorerBrowserEvents *iface, PCIDLIST_ABSOLUTE pidl) { g_eb_complete++; return S_OK; }
static HRESULT WINAPI eb_ev_failed(IExplorerBrowserEvents *iface, PCIDLIST_ABSOLUTE pidl) { return S_OK; }

static const IExplorerBrowserEventsVtbl g_eb_ev_vtbl = {
    eb_ev_qi, eb_ev_addref, eb_ev_release, eb_ev_pending, eb_ev_created, eb_ev_complete, eb_ev_failed
};
static IExplorerBrowserEvents g_eb_ev = { (IExplorerBrowserEventsVtbl *)&g_eb_ev_vtbl };

static void test_explorer_browser(void)
{
    IExplorerBrowser *eb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ExplorerBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IExplorerBrowser, (void **)&eb);
    CHECK(hr == S_OK && eb != NULL, "CoCreateInstance ExplorerBrowser hr=0x%08lx", (unsigned long)hr);
    if (!eb) return;

    IUnknown *u = NULL;
    CHECK(IExplorerBrowser_QueryInterface(eb, &IID_ICommDlgBrowser, (void **)&u) == S_OK && u, "QI ICommDlgBrowser");
    if (u) { IUnknown_Release(u); u = NULL; }
    CHECK(IExplorerBrowser_QueryInterface(eb, &IID_ICommDlgBrowser3, (void **)&u) == S_OK && u, "QI ICommDlgBrowser3");
    if (u) { IUnknown_Release(u); u = NULL; }
    CHECK(IExplorerBrowser_QueryInterface(eb, &IID_IServiceProvider, (void **)&u) == S_OK && u, "QI IServiceProvider");
    if (u) { IUnknown_Release(u); u = NULL; }

    HWND host = CreateWindowA("STATIC", "", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(host != NULL, "CreateWindowA host");
    RECT rc = { 0, 0, 100, 100 };
    hr = IExplorerBrowser_Initialize(eb, host, &rc, NULL);
    CHECK(hr == S_OK, "Initialize hr=0x%08lx", (unsigned long)hr);
    hr = IExplorerBrowser_Initialize(eb, host, &rc, NULL);
    CHECK(hr == E_UNEXPECTED, "Double Initialize hr=0x%08lx", (unsigned long)hr);

    DWORD cookie = 0;
    hr = IExplorerBrowser_Advise(eb, &g_eb_ev, &cookie);
    CHECK(hr == S_OK && cookie != 0, "Advise hr=0x%08lx", (unsigned long)hr);

    LPITEMIDLIST desk = NULL;
    SHGetSpecialFolderLocation(NULL, CSIDL_DESKTOP, &desk);
    hr = IExplorerBrowser_BrowseToIDList(eb, desk, 0);
    CHECK(hr == S_OK, "BrowseToIDList desktop hr=0x%08lx", (unsigned long)hr);
    CHECK(g_eb_qi_called == 0 && g_eb_pending == 1 && g_eb_created == 1 && g_eb_complete == 1,
          "EB events qi=%d p=%d cr=%d co=%d", g_eb_qi_called, g_eb_pending, g_eb_created, g_eb_complete);

    /* Browse to same location: OnViewCreated must not fire again */
    hr = IExplorerBrowser_BrowseToIDList(eb, desk, 0);
    CHECK(hr == S_OK && g_eb_created == 1 && g_eb_complete == 2, "EB same-loc cr=%d co=%d", g_eb_created, g_eb_complete);
    ILFree(desk);

    IExplorerBrowser_Unadvise(eb, cookie);
    IExplorerBrowser_Destroy(eb);
    DestroyWindow(host);
    IExplorerBrowser_Release(eb);
}

/* ---- 5. IAutoComplete2 / IAutoCompleteDropDown + EN_KILLFOCUS ---- */
typedef struct {
    IEnumString iface;
    LONG ref;
    int idx;
} AcEnum;

static const WCHAR *const g_ac_items[] = { L"http://a0", L"http://abc.com", L"auto complete" };
static HRESULT WINAPI ac_qi(IEnumString *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IEnumString)) { *p = i; IEnumString_AddRef(i); return S_OK; }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ac_addref(IEnumString *i) { return InterlockedIncrement(&((AcEnum *)i)->ref); }
static ULONG WINAPI ac_release(IEnumString *i) { ULONG r = InterlockedDecrement(&((AcEnum *)i)->ref); if (!r) free(i); return r; }
static HRESULT WINAPI ac_next(IEnumString *i, ULONG celt, LPOLESTR *rgelt, ULONG *fetched)
{
    AcEnum *e = (AcEnum *)i;
    if (fetched) *fetched = 0xdeadbeef; /* verify bogus pceltFetched is ignored */
    if (e->idx >= 3) return S_FALSE;
    const WCHAR *s = g_ac_items[e->idx++];
    size_t sz = (lstrlenW(s) + 1) * sizeof(WCHAR);
    rgelt[0] = (LPOLESTR)CoTaskMemAlloc(sz);
    memcpy(rgelt[0], s, sz);
    return S_OK;
}
static HRESULT WINAPI ac_skip(IEnumString *i, ULONG c) { ((AcEnum *)i)->idx += (int)c; return S_OK; }
static HRESULT WINAPI ac_reset(IEnumString *i) { ((AcEnum *)i)->idx = 0; return S_OK; }
static HRESULT WINAPI ac_clone(IEnumString *i, IEnumString **pp) { *pp = NULL; return E_NOTIMPL; }
static const IEnumStringVtbl g_ac_vtbl = { ac_qi, ac_addref, ac_release, ac_next, ac_skip, ac_reset, ac_clone };

static void test_autocomplete(void)
{
    HWND parent = CreateWindowA("STATIC", "", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND edit = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE | WS_BORDER, 5, 5, 180, 24, parent, NULL, NULL, NULL);
    CHECK(parent && edit, "CreateWindowA edit");

    IAutoComplete2 *ac = NULL;
    IAutoCompleteDropDown *dd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AutoComplete, NULL, CLSCTX_INPROC_SERVER, &IID_IAutoComplete2, (void **)&ac);
    CHECK(hr == S_OK && ac != NULL, "CoCreateInstance AutoComplete");
    if (!ac) { DestroyWindow(parent); return; }
    hr = IAutoComplete2_QueryInterface(ac, &IID_IAutoCompleteDropDown, (void **)&dd);
    CHECK(hr == S_OK && dd != NULL, "QI IAutoCompleteDropDown");

    AcEnum *en = (AcEnum *)calloc(1, sizeof(*en));
    en->iface.lpVtbl = (IEnumStringVtbl *)&g_ac_vtbl;
    en->ref = 1;
    IAutoComplete2_SetOptions(ac, ACO_FILTERPREFIXES | ACO_AUTOSUGGEST | ACO_AUTOAPPEND);
    hr = IAutoComplete2_Init(ac, edit, (IUnknown *)&en->iface, NULL, NULL);
    CHECK(hr == S_OK, "AutoComplete Init hr=0x%08lx", (unsigned long)hr);

    SendMessageW(edit, WM_CHAR, 'a', 1);
    WCHAR buf[64] = {0};
    SendMessageW(edit, WM_GETTEXT, 64, (LPARAM)buf);
    CHECK(lstrcmpW(buf, L"a0") == 0, "ACO_FILTERPREFIXES auto-append got %ls", buf);

    DWORD flags = 0;
    LPWSTR sel = NULL;
    SendMessageW(edit, WM_KEYDOWN, VK_DOWN, 0);
    IAutoCompleteDropDown_GetDropDownStatus(dd, &flags, &sel);
    CHECK((flags & ACDD_VISIBLE) && sel && lstrcmpW(sel, L"http://a0") == 0, "DD item 0");
    CoTaskMemFree(sel);
    SendMessageW(edit, WM_KEYDOWN, VK_DOWN, 0); /* http://abc.com */
    SendMessageW(edit, WM_KEYDOWN, VK_DOWN, 0); /* auto complete */
    SendMessageW(edit, WM_KEYDOWN, VK_DOWN, 0); /* wrap -> restores 'a' */
    SendMessageW(edit, WM_GETTEXT, 64, (LPARAM)buf);
    CHECK(lstrcmpW(buf, L"a") == 0, "DD wrap restores typed text got %ls", buf);

    IAutoCompleteDropDown_Release(dd);
    IAutoComplete2_Release(ac);
    IEnumString_Release(&en->iface);
    DestroyWindow(parent);
}

/* ---- 6. shlfolder fixes ---- */
static void test_shlfolder(void)
{
    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk != NULL, "SHGetDesktopFolder");
    if (!desk) return;

    /* IShellFolder2::GetDefaultColumn -> E_NOTIMPL without overwriting outputs */
    IShellFolder2 *sf2 = NULL;
    CHECK(IShellFolder_QueryInterface(desk, &IID_IShellFolder2, (void **)&sf2) == S_OK, "QI IShellFolder2");
    if (sf2) {
        ULONG sort = 77, disp = 88;
        HRESULT hr = IShellFolder2_GetDefaultColumn(sf2, 0, &sort, &disp);
        CHECK(hr == E_NOTIMPL && sort == 77 && disp == 88, "GetDefaultColumn hr=0x%08lx %lu %lu", (unsigned long)hr, sort, disp);
        IShellFolder2_Release(sf2);
    }

    /* SHGetIDListFromObject(IShellView) via IFolderView */
    IShellView *sv = NULL;
    CHECK(IShellFolder_CreateViewObject(desk, NULL, &IID_IShellView, (void **)&sv) == S_OK && sv, "CreateViewObject IShellView");
    if (sv) {
        LPITEMIDLIST pidl = NULL;
        HRESULT hr = SHGetIDListFromObject((IUnknown *)sv, &pidl);
        CHECK(hr == S_OK && pidl != NULL, "SHGetIDListFromObject(IShellView) hr=0x%08lx", (unsigned long)hr);
        ILFree(pidl);
        IShellView_Release(sv);
    }

    /* IShellItem::BindToHandler & IShellItemImageFactory */
    LPITEMIDLIST dpidl = NULL;
    SHGetSpecialFolderLocation(NULL, CSIDL_DESKTOP, &dpidl);
    IShellItem *si = NULL;
    CHECK(SHCreateItemFromIDList(dpidl, &IID_IShellItem, (void **)&si) == S_OK && si, "SHCreateItemFromIDList desktop");
    ILFree(dpidl);
    if (si) {
        IUnknown *u = NULL;
        CHECK(IShellItem_BindToHandler(si, NULL, &IID_IUnknown, &IID_IUnknown, (void **)&u) == MK_E_NOOBJECT, "BindToHandler unknown -> MK_E_NOOBJECT");
        CHECK(IShellItem_BindToHandler(si, NULL, &BHID_SFViewObject, &IID_IShellView, (void **)&u) == S_OK && u, "BindToHandler BHID_SFViewObject");
        if (u) { IUnknown_Release(u); u = NULL; }
        CHECK(IShellItem_BindToHandler(si, NULL, &BHID_Storage, &IID_IUnknown, (void **)&u) == S_OK && u, "BindToHandler BHID_Storage IUnknown");
        if (u) { IUnknown_Release(u); u = NULL; }
        CHECK(IShellItem_BindToHandler(si, NULL, &BHID_Transfer, &IID_ITransferSource, (void **)&u) == S_OK && u, "BindToHandler BHID_Transfer");
        if (u) { IUnknown_Release(u); u = NULL; }
        CHECK(IShellItem_BindToHandler(si, NULL, &BHID_Filter, &IID_IUnknown, (void **)&u) == S_OK && u, "BindToHandler BHID_Filter");
        if (u) { IUnknown_Release(u); u = NULL; }

        IShellItemImageFactory *imgf = NULL;
        CHECK(IShellItem_QueryInterface(si, &IID_IShellItemImageFactory, (void **)&imgf) == S_OK && imgf, "QI IShellItemImageFactory");
        if (imgf) {
            HBITMAP hbm = NULL;
            SIZE sz = { 16, 16 };
            HRESULT hr = IShellItemImageFactory_GetImage(imgf, sz, SIIGBF_BIGGERSIZEOK, &hbm);
            CHECK(hr == S_OK && hbm != NULL, "GetImage hr=0x%08lx", (unsigned long)hr);
            if (hbm) {
                DIBSECTION ds;
                CHECK(GetObjectW(hbm, sizeof(ds), &ds) == sizeof(ds) && ds.dsBmih.biBitCount == 32 && ds.dsBmih.biCompression == BI_RGB, "32bpp DIB");
                DeleteObject(hbm);
            }
            IShellItemImageFactory_Release(imgf);
        }
        IShellItem_Release(si);
    }

    /* Special folders CreateViewObject(IContextMenu) */
    IShellFolder *sf = NULL;
    IContextMenu *cm = NULL;
    if (CoCreateInstance(&CLSID_MyDocuments, NULL, CLSCTX_INPROC_SERVER, &IID_IShellFolder, (void **)&sf) == S_OK && sf) {
        HRESULT hr = IShellFolder_CreateViewObject(sf, NULL, &IID_IContextMenu, (void **)&cm);
        CHECK(hr == S_OK && cm != NULL, "MyDocuments CreateViewObject(IContextMenu) hr=0x%08lx", (unsigned long)hr);
        if (cm) { IContextMenu_Release(cm); cm = NULL; }
        IShellFolder_Release(sf);
    }
    if (CoCreateInstance(&CLSID_ControlPanel, NULL, CLSCTX_INPROC_SERVER, &IID_IShellFolder, (void **)&sf) == S_OK && sf) {
        HRESULT hr = IShellFolder_CreateViewObject(sf, NULL, &IID_IContextMenu, (void **)&cm);
        CHECK(hr == E_NOINTERFACE, "ControlPanel CreateViewObject(IContextMenu) hr=0x%08lx", (unsigned long)hr);
        IShellFolder_Release(sf);
    }

    /* SHLimitInputEdit(NULL) -> E_FAIL */
    CHECK(SHLimitInputEdit(NULL, desk) == E_FAIL, "SHLimitInputEdit(NULL) -> E_FAIL");

    /* SHOpenFolderAndSelectItems(NULL) -> E_INVALIDARG; valid folder creates CabinetWClass */
    CHECK(SHOpenFolderAndSelectItems(NULL, 0, NULL, 0) == E_INVALIDARG, "SHOpenFolderAndSelectItems(NULL)");
    LPITEMIDLIST sys32 = ILCreateFromPathW(L"C:\\Windows\\System32");
    if (sys32) {
        HRESULT hr = SHOpenFolderAndSelectItems(sys32, 0, NULL, 0);
        CHECK(hr == S_OK, "SHOpenFolderAndSelectItems(System32) hr=0x%08lx", (unsigned long)hr);
        HWND cw = FindWindowA("CabinetWClass", "Windows");
        CHECK(cw != NULL, "CabinetWClass Windows created");
        if (cw) SendMessageA(cw, WM_SYSCOMMAND, SC_CLOSE, 0);
        ILFree(sys32);
    }

    IShellFolder_Release(desk);
}

/* ---- 7. ShellExecuteEx URL Protocol check + cross-process DDEML ---- */
static DWORD g_dde_exec_ok = 0;
static HDDEDATA CALLBACK child_dde_cb(UINT type, UINT fmt, HCONV hconv, HSZ hsz1, HSZ hsz2, HDDEDATA hdata, ULONG_PTR d1, ULONG_PTR d2)
{
    if (type == XTYP_CONNECT) return (HDDEDATA)TRUE;
    if (type == XTYP_EXECUTE) {
        char buf[128] = {0};
        DdeGetData(hdata, (BYTE *)buf, sizeof(buf) - 1, 0);
        if (strcmp(buf, "[w888_ping]") == 0) {
            g_dde_exec_ok = 1;
            PostQuitMessage(0);
            return (HDDEDATA)DDE_FACK;
        }
        return (HDDEDATA)DDE_FNOTPROCESSED;
    }
    return NULL;
}

static int run_dde_child(const char *ev_name)
{
    DWORD inst = 0;
    if (DdeInitializeA(&inst, child_dde_cb, CBF_SKIP_ALLNOTIFICATIONS, 0) != DMLERR_NO_ERROR) return 11;
    HSZ svc = DdeCreateStringHandleA(inst, "W888DdeSvc", CP_WINANSI);
    if (!DdeNameService(inst, svc, 0, DNS_REGISTER | DNS_FILTEROFF)) return 12;
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    UINT_PTR tid = SetTimer(NULL, 0, 5000, NULL);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0) {
        if (msg.message == WM_TIMER && msg.wParam == tid) break;
        DispatchMessageA(&msg);
    }
    KillTimer(NULL, tid);
    DdeNameService(inst, svc, 0, DNS_UNREGISTER);
    DdeFreeStringHandle(inst, svc);
    DdeUninitialize(inst);
    return g_dde_exec_ok ? 0 : 13;
}

static void test_xproc_dde_and_shlexec(const char *exe_path)
{
    /* URL scheme without "URL Protocol" value must fail */
    HKEY hk = NULL;
    if (RegCreateKeyExW(HKEY_CLASSES_ROOT, L"w888fakeproto\\shell\\open\\command", 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL) == ERROR_SUCCESS) {
        const WCHAR *cmd = L"notepad.exe \"%1\"";
        RegSetValueExW(hk, NULL, 0, REG_SZ, (const BYTE *)cmd, (DWORD)((lstrlenW(cmd) + 1) * sizeof(WCHAR)));
        RegCloseKey(hk);
        SHELLEXECUTEINFOW sei;
        memset(&sei, 0, sizeof(sei));
        sei.cbSize = sizeof(sei);
        sei.fMask = SEE_MASK_FLAG_NO_UI;
        sei.lpFile = L"w888fakeproto://test";
        CHECK(!ShellExecuteExW(&sei), "ShellExecuteExW scheme without URL Protocol must fail");
        RegDeleteKeyW(HKEY_CLASSES_ROOT, L"w888fakeproto\\shell\\open\\command");
        RegDeleteKeyW(HKEY_CLASSES_ROOT, L"w888fakeproto\\shell\\open");
        RegDeleteKeyW(HKEY_CLASSES_ROOT, L"w888fakeproto\\shell");
        RegDeleteKeyW(HKEY_CLASSES_ROOT, L"w888fakeproto");
    }

    /* Cross-process DDEML server + client XTYP_EXECUTE */
    char ev_name[64], cmdline[MAX_PATH + 128];
    sprintf(ev_name, "w888_dde_ready_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    sprintf(cmdline, "\"%s\" --dde-child %s", exe_path, ev_name);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcessA dde child");
    if (ok) {
        CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0, "dde child ready");
        DWORD inst = 0;
        CHECK(DdeInitializeA(&inst, NULL, APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR, "DdeInitializeA client");
        HSZ svc = DdeCreateStringHandleA(inst, "W888DdeSvc", CP_WINANSI);
        HSZ top = DdeCreateStringHandleA(inst, "System", CP_WINANSI);
        HCONV conv = DdeConnect(inst, svc, top, NULL);
        CHECK(conv != NULL, "xproc DdeConnect");
        if (conv) {
            const char *exec_str = "[w888_ping]";
            DWORD res = 0;
            HDDEDATA ret = DdeClientTransaction((BYTE *)exec_str, (DWORD)strlen(exec_str) + 1, conv, 0, 0, XTYP_EXECUTE, 5000, &res);
            CHECK(ret != NULL, "xproc XTYP_EXECUTE res=0x%lx", (unsigned long)res);
            DdeDisconnect(conv);
        }
        DdeFreeStringHandle(inst, svc);
        DdeFreeStringHandle(inst, top);
        DdeUninitialize(inst);
        WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "dde child exit code=%lu", (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    if (ev) CloseHandle(ev);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--dde-child") == 0)
        return run_dde_child(argv[2]);

    CoInitialize(NULL);
    test_path_and_misc();
    test_known_folders();
    test_file_operation();
    test_explorer_browser();
    test_autocomplete();
    test_shlfolder();
    test_xproc_dde_and_shlexec(argv[0]);
    CoUninitialize();

    if (g_fails) {
        printf("WAVE_888 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_888 OK\n");
    return 0;
}
