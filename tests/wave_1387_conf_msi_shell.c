/*
 * Wave 1387: Win11 10.0.26100 msi / shell32 / shlwapi conformance regression tests.
 * Pins:
 *  1. shlwapi!StrRetToBufW / StrRetToBSTR / shell32!#96 StrRetToStrN STRRET_OFFSET
 *     against synthetic PIDL flush against a guard page (i386 stack-boundary fix)
 *     and non-NUL cb-bounded / past-cb edge cases.
 *  2. shlwapi!AssocQueryStringW ASSOCF_INIT_IGNOREUNKNOWN (0x400) and
 *     shell32!FindExecutableA/W returning SE_ERR_NOASSOC (31) on unassociated
 *     extensions and on extensionless files under dotted directories.
 *  3. shell32!ShellExecuteExW rejecting 5-slash file://///C|/... URLs (SE_ERR_FNF).
 *  4. shell32!SHAppBarMessage(ABM_SETPOS) broadcasting ABN_POSCHANGED to all other
 *     positioned appbars (including earlier-registered ones) without looping.
 *  5. shell32!IShellView::QueryInterface(IID_IShellFolderView) and Win11 method parity.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <oleauto.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static const GUID MY_IID_IShellFolderView = {
    0x37a378c0, 0xf82d, 0x11ce, { 0xae, 0x65, 0x08, 0x00, 0x2b, 0x2e, 0x12, 0x62 }
};

/* mingw-w64 shlobj.h omits IUnknown slots in CINTERFACE IShellFolderViewVtbl; define exact Win11 vtable */
typedef struct MyIShellFolderView MyIShellFolderView;
typedef struct MyIShellFolderViewVtbl {
    HRESULT (WINAPI *QueryInterface)(MyIShellFolderView *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MyIShellFolderView *);
    ULONG   (WINAPI *Release)(MyIShellFolderView *);
    HRESULT (WINAPI *Rearrange)(MyIShellFolderView *, LPARAM);
    HRESULT (WINAPI *GetArrangeParam)(MyIShellFolderView *, LPARAM *);
    HRESULT (WINAPI *ArrangeGrid)(MyIShellFolderView *);
    HRESULT (WINAPI *AutoArrange)(MyIShellFolderView *);
    HRESULT (WINAPI *GetAutoArrange)(MyIShellFolderView *);
    HRESULT (WINAPI *AddObject)(MyIShellFolderView *, PITEMID_CHILD, UINT *);
    HRESULT (WINAPI *GetObject)(MyIShellFolderView *, PITEMID_CHILD *, UINT);
    HRESULT (WINAPI *RemoveObject)(MyIShellFolderView *, PITEMID_CHILD, UINT *);
    HRESULT (WINAPI *GetObjectCount)(MyIShellFolderView *, UINT *);
    HRESULT (WINAPI *SetObjectCount)(MyIShellFolderView *, UINT, UINT);
    HRESULT (WINAPI *UpdateObject)(MyIShellFolderView *, PITEMID_CHILD, PITEMID_CHILD, UINT *);
    HRESULT (WINAPI *RefreshObject)(MyIShellFolderView *, PITEMID_CHILD, UINT *);
    HRESULT (WINAPI *SetRedraw)(MyIShellFolderView *, BOOL);
    HRESULT (WINAPI *GetSelectedCount)(MyIShellFolderView *, UINT *);
    HRESULT (WINAPI *GetSelectedObjects)(MyIShellFolderView *, PCITEMID_CHILD **, UINT *);
    HRESULT (WINAPI *IsDropOnSource)(MyIShellFolderView *, IDropTarget *);
    HRESULT (WINAPI *GetDragPoint)(MyIShellFolderView *, POINT *);
    HRESULT (WINAPI *GetDropPoint)(MyIShellFolderView *, POINT *);
    HRESULT (WINAPI *MoveIcons)(MyIShellFolderView *, IDataObject *);
    HRESULT (WINAPI *SetItemPos)(MyIShellFolderView *, PCUITEMID_CHILD, POINT *);
    HRESULT (WINAPI *IsBkDropTarget)(MyIShellFolderView *, IDropTarget *);
    HRESULT (WINAPI *SetClipboard)(MyIShellFolderView *, BOOL);
    HRESULT (WINAPI *SetPoints)(MyIShellFolderView *, IDataObject *);
    HRESULT (WINAPI *GetItemSpacing)(MyIShellFolderView *, ITEMSPACING *);
    HRESULT (WINAPI *SetCallback)(MyIShellFolderView *, IShellFolderViewCB *, IShellFolderViewCB **);
    HRESULT (WINAPI *Select)(MyIShellFolderView *, UINT);
    HRESULT (WINAPI *QuerySupport)(MyIShellFolderView *, UINT *);
    HRESULT (WINAPI *SetAutomationObject)(MyIShellFolderView *, IDispatch *);
} MyIShellFolderViewVtbl;
struct MyIShellFolderView { const MyIShellFolderViewVtbl *lpVtbl; };

#ifndef ASSOCF_INIT_IGNOREUNKNOWN
#define ASSOCF_INIT_IGNOREUNKNOWN 0x00000400
#endif

static char *alloc_guarded(size_t *pg_out)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t pg = si.dwPageSize ? si.dwPageSize : 4096;
    char *mem = (char *)VirtualAlloc(NULL, pg * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!mem) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(mem + pg, pg, PAGE_NOACCESS, &oldp)) {
        VirtualFree(mem, 0, MEM_RELEASE);
        return NULL;
    }
    *pg_out = pg;
    return mem;
}

/* 1. STRRET_OFFSET with synthetic PIDL flush against guard page */
static void test_strret_offset_guard(void)
{
    size_t pg = 0;
    char *mem = alloc_guarded(&pg);
    CHECK(mem != NULL, "alloc_guarded");
    if (!mem) return;

    /* " Test\0" placed 6 bytes before PAGE_NOACCESS: cb = 0x5420 = 21536 >> 6 */
    BYTE *pidl = (BYTE *)(mem + pg - 6);
    memcpy(pidl, " Test", 6);

    STRRET sr;
    WCHAR buf[64];
    memset(&sr, 0, sizeof(sr));
    sr.uType = STRRET_OFFSET;
    sr.uOffset = 1;
    memset(buf, 0x55, sizeof(buf));
    HRESULT hr = StrRetToBufW(&sr, (LPCITEMIDLIST)pidl, buf, 64);
    CHECK(hr == S_OK && wcscmp(buf, L"Test") == 0,
          "StrRetToBufW synthetic STRRET_OFFSET hr=0x%08lx", (unsigned long)hr);

    BSTR bstr = NULL;
    memset(&sr, 0, sizeof(sr));
    sr.uType = STRRET_OFFSET;
    sr.uOffset = 1;
    hr = StrRetToBSTR(&sr, (LPCITEMIDLIST)pidl, &bstr);
    CHECK(hr == S_OK && bstr && wcscmp(bstr, L"Test") == 0,
          "StrRetToBSTR synthetic STRRET_OFFSET hr=0x%08lx", (unsigned long)hr);
    if (bstr) SysFreeString(bstr);

    HMODULE hShell32 = LoadLibraryA("shell32.dll");
    typedef BOOL (WINAPI *pStrRetToStrNW_t)(LPWSTR, DWORD, LPSTRRET, LPCITEMIDLIST);
    pStrRetToStrNW_t pStrRetToStrNW = hShell32 ? (pStrRetToStrNW_t)GetProcAddress(hShell32, (LPCSTR)96) : NULL;
    CHECK(pStrRetToStrNW != NULL, "shell32!#96 StrRetToStrN lookup");
    if (pStrRetToStrNW) {
        memset(&sr, 0, sizeof(sr));
        sr.uType = STRRET_OFFSET;
        sr.uOffset = 1;
        memset(buf, 0x55, sizeof(buf));
        BOOL ok = pStrRetToStrNW(buf, 64, &sr, (LPCITEMIDLIST)pidl);
        CHECK(ok == TRUE && wcscmp(buf, L"Test") == 0,
              "shell32!#96 synthetic STRRET_OFFSET ok=%d", (int)ok);
    }

    /* Non-NUL-terminated string inside exact cb flush against guard page */
    BYTE *pidl2 = (BYTE *)(mem + pg - 16);
    *(USHORT *)pidl2 = 16;
    memcpy(pidl2 + 2, "0123456789abcd", 14);
    memset(&sr, 0, sizeof(sr));
    sr.uType = STRRET_OFFSET;
    sr.uOffset = 2;
    hr = StrRetToBufW(&sr, (LPCITEMIDLIST)pidl2, buf, 64);
    CHECK(hr == S_OK && wcscmp(buf, L"0123456789abcd") == 0,
          "StrRetToBufW non-NUL cb-bounded hr=0x%08lx", (unsigned long)hr);

    /* Offset past cb fails cleanly */
    memset(&sr, 0, sizeof(sr));
    sr.uType = STRRET_OFFSET;
    sr.uOffset = 16;
    buf[0] = L'X';
    hr = StrRetToBufW(&sr, (LPCITEMIDLIST)pidl2, buf, 64);
    CHECK(hr == E_FAIL && buf[0] == 0,
          "StrRetToBufW offset>=cb hr=0x%08lx", (unsigned long)hr);

    VirtualFree(mem, 0, MEM_RELEASE);
}

/* 2. ASSOCF_INIT_IGNOREUNKNOWN and FindExecutableW/A */
static void test_assoc_ignoreunknown_and_findexec(void)
{
    WCHAR out[MAX_PATH];
    DWORD len = MAX_PATH;
    HRESULT hr = AssocQueryStringW(ASSOCF_INIT_IGNOREUNKNOWN, ASSOCSTR_EXECUTABLE,
                                   L".w1387_unassoc_ext", L"open", out, &len);
    CHECK(FAILED(hr), "AssocQueryStringW IGNOREUNKNOWN open should fail, got 0x%08lx", (unsigned long)hr);

    len = MAX_PATH;
    hr = AssocQueryStringW(ASSOCF_INIT_IGNOREUNKNOWN, ASSOCSTR_EXECUTABLE,
                           L".w1387_unassoc_ext", NULL, out, &len);
    CHECK(FAILED(hr), "AssocQueryStringW IGNOREUNKNOWN NULL verb should fail, got 0x%08lx", (unsigned long)hr);

    WCHAR tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH - 64, "GetTempPathW");
    if (!tn) return;

    WCHAR fpath[MAX_PATH];
    _snwprintf(fpath, MAX_PATH, L"%sw1387_test.w1387_unassoc_ext", tmp);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create unassoc file");
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        out[0] = 0;
        HINSTANCE hi = FindExecutableW(fpath, NULL, out);
        CHECK((UINT_PTR)hi == SE_ERR_NOASSOC,
              "FindExecutableW unassoc expected SE_ERR_NOASSOC (31), got %lu (out=%ls)",
              (unsigned long)(UINT_PTR)hi, out);
        DeleteFileW(fpath);
    }

    /* Extensionless file inside a directory with a dot in its name */
    WCHAR dpath[MAX_PATH], noext[MAX_PATH];
    _snwprintf(dpath, MAX_PATH, L"%sw1387_dir.exe", tmp);
    CreateDirectoryW(dpath, NULL);
    _snwprintf(noext, MAX_PATH, L"%s\\plainfile", dpath);
    hf = CreateFileW(noext, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create plainfile in dotted dir");
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        out[0] = 0;
        HINSTANCE hi = FindExecutableW(noext, NULL, out);
        CHECK((UINT_PTR)hi == SE_ERR_NOASSOC,
              "FindExecutableW plainfile in .exe dir expected 31, got %lu",
              (unsigned long)(UINT_PTR)hi);
        DeleteFileW(noext);
    }
    RemoveDirectoryW(dpath);
}

/* 3. ShellExecuteExW 5-slash file:///// URL must fail with SE_ERR_FNF */
static void test_shellexec_five_slash_url(void)
{
    WCHAR tmp[MAX_PATH], fpath[MAX_PATH], url[MAX_PATH + 32];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    CHECK(tn > 0 && tn < MAX_PATH - 64, "GetTempPathW for file url");
    if (!tn) return;

    _snwprintf(fpath, MAX_PATH, L"%sw1387_url_test.txt", tmp);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create url test file");
    if (hf == INVALID_HANDLE_VALUE) return;
    CloseHandle(hf);

    /* Convert C:\... to file://///C|/... */
    wcscpy(url, L"file://///");
    wcscat(url, fpath);
    for (WCHAR *p = url + 10; *p; p++) {
        if (*p == L':') *p = L'|';
        else if (*p == L'\\') *p = L'/';
    }

    WCHAR pbuf[MAX_PATH];
    DWORD plen = MAX_PATH;
    HRESULT hr = PathCreateFromUrlW(url, pbuf, &plen, 0);
    CHECK(hr == S_OK && pbuf[0] == L'\\' && pbuf[1] == L'\\' && pbuf[3] == L'|',
          "PathCreateFromUrlW 5-slash hr=0x%08lx p=%ls", (unsigned long)hr, pbuf);

    SHELLEXECUTEINFOW sei;
    memset(&sei, 0, sizeof(sei));
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_FLAG_NO_UI;
    sei.lpFile = url;
    sei.nShow = SW_SHOWNORMAL;
    BOOL ok = ShellExecuteExW(&sei);
    CHECK(!ok && (UINT_PTR)sei.hInstApp <= 32,
          "ShellExecuteExW 5-slash should fail (ok=%d hInstApp=%lu)",
          (int)ok, (unsigned long)(UINT_PTR)sei.hInstApp);

    DeleteFileW(fpath);
}

/* 4. SHAppBarMessage ABM_SETPOS broadcasts ABN_POSCHANGED to all other positioned appbars */
#define W1387_APPBAR_MSG (WM_APP + 17)
static int g_ab_notify_w0 = 0;
static int g_ab_notify_w1 = 0;
static HWND g_ab_w0 = NULL, g_ab_w1 = NULL;

static LRESULT CALLBACK ab_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == W1387_APPBAR_MSG && wp == ABN_POSCHANGED) {
        if (hwnd == g_ab_w0) g_ab_notify_w0++;
        else if (hwnd == g_ab_w1) g_ab_notify_w1++;
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void pump_msgs(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageW(&m);
    }
}

static void test_appbar_broadcast(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = ab_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1387AppBarCls";
    RegisterClassW(&wc);

    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    if (sw <= 0) sw = 1024;
    if (sh <= 0) sh = 768;

    g_ab_w0 = CreateWindowExW(WS_EX_TOOLWINDOW, L"W1387AppBarCls", L"w0", WS_POPUP,
                              0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    g_ab_w1 = CreateWindowExW(WS_EX_TOOLWINDOW, L"W1387AppBarCls", L"w1", WS_POPUP,
                              0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CHECK(g_ab_w0 && g_ab_w1, "create appbar windows");
    if (!g_ab_w0 || !g_ab_w1) return;

    APPBARDATA abd;
    memset(&abd, 0, sizeof(abd));
    abd.cbSize = sizeof(abd);
    abd.uCallbackMessage = W1387_APPBAR_MSG;

    abd.hWnd = g_ab_w0;
    CHECK(SHAppBarMessage(ABM_NEW, &abd) == TRUE, "ABM_NEW w0");
    abd.uEdge = ABE_BOTTOM;
    SetRect(&abd.rc, 0, sh - 20, sw, sh);
    CHECK(SHAppBarMessage(ABM_SETPOS, &abd) == TRUE, "ABM_SETPOS w0");

    abd.hWnd = g_ab_w1;
    CHECK(SHAppBarMessage(ABM_NEW, &abd) == TRUE, "ABM_NEW w1");
    abd.uEdge = ABE_BOTTOM;
    SetRect(&abd.rc, 0, sh - 10, sw, sh);
    CHECK(SHAppBarMessage(ABM_SETPOS, &abd) == TRUE, "ABM_SETPOS w1");
    CHECK(abd.rc.bottom <= sh - 20, "w1 adjusted above w0 (bottom=%ld sh=%d)", abd.rc.bottom, sh);

    pump_msgs();
    CHECK(g_ab_notify_w0 >= 1, "w0 (earlier) notified when w1 positioned (got %d)", g_ab_notify_w0);

    /* Remove w0 -> w1 must be notified */
    g_ab_notify_w1 = 0;
    abd.hWnd = g_ab_w0;
    CHECK(SHAppBarMessage(ABM_REMOVE, &abd) == TRUE, "ABM_REMOVE w0");
    pump_msgs();
    CHECK(g_ab_notify_w1 >= 1, "w1 notified on w0 remove (got %d)", g_ab_notify_w1);

    abd.hWnd = g_ab_w1;
    CHECK(SHAppBarMessage(ABM_REMOVE, &abd) == TRUE, "ABM_REMOVE w1");
    DestroyWindow(g_ab_w0);
    DestroyWindow(g_ab_w1);
}

/* 5. IShellFolderView QI and Win11 method parity */
static void test_ishellfolderview(void)
{
    IShellFolder *desktop = NULL;
    IShellView *view = NULL;
    MyIShellFolderView *sfv = NULL;

    HRESULT hr = SHGetDesktopFolder(&desktop);
    CHECK(hr == S_OK && desktop != NULL, "SHGetDesktopFolder hr=0x%08lx", (unsigned long)hr);
    if (!desktop) return;

    hr = IShellFolder_CreateViewObject(desktop, NULL, &IID_IShellView, (void **)&view);
    CHECK(hr == S_OK && view != NULL, "CreateViewObject IID_IShellView hr=0x%08lx", (unsigned long)hr);
    if (view) {
        hr = IShellView_QueryInterface(view, &MY_IID_IShellFolderView, (void **)&sfv);
        CHECK(hr == S_OK && sfv != NULL, "QI IID_IShellFolderView hr=0x%08lx", (unsigned long)hr);
        if (sfv) {
            hr = sfv->lpVtbl->MoveIcons(sfv, NULL);
            CHECK(hr == E_NOTIMPL, "MoveIcons hr=0x%08lx", (unsigned long)hr);

            hr = sfv->lpVtbl->SetRedraw(sfv, TRUE);
            CHECK(hr == S_OK, "SetRedraw hr=0x%08lx", (unsigned long)hr);

            hr = sfv->lpVtbl->QuerySupport(sfv, NULL);
            CHECK(hr == S_OK, "QuerySupport(NULL) hr=0x%08lx", (unsigned long)hr);

            UINT sup = 0xdeadbeef;
            hr = sfv->lpVtbl->QuerySupport(sfv, &sup);
            CHECK(hr == S_OK && sup == 0xdeadbeef,
                  "QuerySupport(&sup) hr=0x%08lx sup=0x%x", (unsigned long)hr, sup);

            UINT item = 0xdeadbeef;
            hr = sfv->lpVtbl->RemoveObject(sfv, NULL, &item);
            CHECK(hr == S_OK && item == 0,
                  "RemoveObject(NULL,&item) hr=0x%08lx item=%u", (unsigned long)hr, item);

            hr = sfv->lpVtbl->Rearrange(sfv, 42);
            CHECK(hr == S_OK, "Rearrange hr=0x%08lx", (unsigned long)hr);
            LPARAM lp = 0;
            hr = sfv->lpVtbl->GetArrangeParam(sfv, &lp);
            CHECK(hr == S_OK && lp == 42, "GetArrangeParam hr=0x%08lx lp=%ld", (unsigned long)hr, (long)lp);
            CHECK(sfv->lpVtbl->GetArrangeParam(sfv, NULL) == E_POINTER, "GetArrangeParam(NULL) E_POINTER");

            hr = sfv->lpVtbl->AutoArrange(sfv);
            CHECK(hr == S_OK, "AutoArrange hr=0x%08lx", (unsigned long)hr);
            CHECK(sfv->lpVtbl->GetAutoArrange(sfv) == S_OK, "GetAutoArrange S_OK");

            UINT cnt = 99;
            CHECK(sfv->lpVtbl->GetObjectCount(sfv, &cnt) == S_OK && cnt == 0, "GetObjectCount");
            cnt = 99;
            CHECK(sfv->lpVtbl->GetSelectedCount(sfv, &cnt) == S_OK && cnt == 0, "GetSelectedCount");
            CHECK(sfv->lpVtbl->GetObjectCount(sfv, NULL) == E_POINTER, "GetObjectCount(NULL) E_POINTER");

            ITEMSPACING sp;
            memset(&sp, 0, sizeof(sp));
            CHECK(sfv->lpVtbl->GetItemSpacing(sfv, &sp) == S_OK && sp.cxLarge > 0, "GetItemSpacing");

            sfv->lpVtbl->Release(sfv);
        }
        IShellView_Release(view);
    }
    IShellFolder_Release(desktop);
}

int main(void)
{
    CoInitialize(NULL);
    test_strret_offset_guard();
    test_assoc_ignoreunknown_and_findexec();
    test_shellexec_five_slash_url();
    test_appbar_broadcast();
    test_ishellfolderview();
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "WAVE_1387_CONF_MSI_SHELL FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1387_CONF_MSI_SHELL OK\n");
    return 0;
}
