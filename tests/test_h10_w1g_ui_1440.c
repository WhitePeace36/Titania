/*
 * Hunt-10 Wave 1G regression test (6 P1s):
 *   1. H10U-1  (p2_launcher_ui_classes.cpp): ExplorerBrowserImpl GWLP_USERDATA
 *              refcount / cross-thread release UAF; NameSpaceTreeControlImpl::Initialize
 *              ref-leak and stale HWND when host is destroyed during TV creation.
 *   2. H10U-2  (comdlg.cpp): UnwindUndo & heap-owned refcounted state for
 *              ofn_headless, browse_headless (plus bi->lpfn probe + AppCall),
 *              and FileDialogImpl::Show/show_headless.
 *   3. H10U-6  (comdlg.cpp): FileDialogImpl::SetFilter re-entrant double-Release
 *              + unprobed COM, Advise probe, SetFileTypes probe + cap.
 *   4. H10U-9  (ieframe_webbrowser.cpp, shdocvw.cpp): off-lock guest output writes
 *              (no tt_host_fault_fatal under VirtualProtect TOCTOU).
 *   5. H10U-10 (p2_launcher_ui_classes.cpp): AutoCompleteImpl::Init off-lock
 *              SetWindowLongPtrW/A (no AB-BA deadlock under g_ac_map_mu).
 *   6. H10U-11 (p2_launcher_ui_classes.cpp): UIAnimationVariableImpl::set_bound_vec
 *              validates cDimension == values_.size() before allocating.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shldisp.h>
#include <intshcut.h>
#include <exdisp.h>
#include <olectl.h>
#include <setjmp.h>
#include <math.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

DEFINE_GUID(T_CLSID_AutoComplete,        0x00bb2763, 0x6a77, 0x11d0, 0xa5, 0x35, 0x00, 0xc0, 0x4f, 0xd7, 0xd0, 0x62);
DEFINE_GUID(T_CLSID_UIAnimationManager,  0x4c1fc63a, 0x695c, 0x47e8, 0xa3, 0x39, 0x1a, 0x19, 0x4b, 0xe3, 0xd0, 0xb8);
DEFINE_GUID(T_IID_IUIAnimationManager2,  0xd8b6f7d4, 0x4109, 0x4d3f, 0xac, 0xee, 0x87, 0x99, 0x26, 0x96, 0x8c, 0xb1);
DEFINE_GUID(T_IID_IUIAnimationVariable2, 0x4914b304, 0x96ab, 0x44d9, 0x9e, 0x77, 0xd5, 0x10, 0x9b, 0x7e, 0x74, 0x66);
DEFINE_GUID(T_IID_ITargetFrame,          0xd5f78c80, 0x5252, 0x11cf, 0x90, 0xfa, 0x00, 0xaa, 0x00, 0x42, 0x10, 0x6e);

/* =========================================================================
 * 1. H10U-1: ExplorerBrowserImpl cross-thread release + NSTC CBT destroy
 * ========================================================================= */
typedef struct {
    IExplorerBrowser *eb;
    ULONG rel_ret;
} EbRelArgs;

static DWORD WINAPI eb_release_thread(void *arg)
{
    EbRelArgs *a = (EbRelArgs *)arg;
    a->rel_ret = IExplorerBrowser_Release(a->eb);
    return 0;
}

static HHOOK g_nstc_hook = NULL;
static HWND  g_nstc_host = NULL;
static int   g_nstc_killed = 0;

static LRESULT CALLBACK nstc_cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && wp) {
        WCHAR cls[64] = { 0 };
        HWND h = (HWND)wp;
        if (GetClassNameW(h, cls, 64) > 0) {
            if (wcscmp(cls, L"NamespaceTreeControl") == 0) {
                g_nstc_host = h;
            } else if (wcscmp(cls, L"SysTreeView32") == 0 && g_nstc_host && !g_nstc_killed) {
                g_nstc_killed = 1;
                DestroyWindow(g_nstc_host);
            }
        }
    }
    return CallNextHookEx(g_nstc_hook, code, wp, lp);
}

static void test_h10u1(void)
{
    /* 1a. ExplorerBrowser cross-thread release must not UAF GWLP_USERDATA */
    HWND parent = CreateWindowW(L"STATIC", L"eb_p", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "EB parent");
    IExplorerBrowser *eb = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ExplorerBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IExplorerBrowser, (void **)&eb);
    CHECK(hr == S_OK && eb, "EB CoCreate hr=%#lx", (unsigned long)hr);
    if (eb && parent) {
        RECT rc = { 0, 0, 100, 100 };
        CHECK(IExplorerBrowser_Initialize(eb, parent, &rc, NULL) == S_OK, "EB Initialize");
        IShellBrowser *sb = NULL;
        HWND ebh = NULL;
        if (IExplorerBrowser_QueryInterface(eb, &IID_IShellBrowser, (void **)&sb) == S_OK && sb) {
            IShellBrowser_GetWindow(sb, &ebh);
            IShellBrowser_Release(sb);
        }
        CHECK(ebh != NULL && IsWindow(ebh), "EB host HWND alive");

        /* Release caller ref on a non-UI thread without Destroy(): host HWND must still hold +1 ref */
        EbRelArgs args = { eb, 999 };
        HANDLE th = CreateThread(NULL, 0, eb_release_thread, &args, 0, NULL);
        CHECK(th != NULL, "EB release thread");
        if (th) {
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        CHECK(args.rel_ret >= 1, "H10U-1a: EB host HWND must keep ref >= 1 on cross-thread Release (got %lu)",
              (unsigned long)args.rel_ret);

        /* Destroying parent on UI thread delivers WM_NCDESTROY to ebh; must not UAF */
        DestroyWindow(parent);
        parent = NULL;
        CHECK(!IsWindow(ebh), "EB host HWND destroyed with parent");

        /* Normal same-thread Initialize + Destroy + Release == 0 (no ref leak) */
        HWND p2 = CreateWindowW(L"STATIC", L"eb_p2", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
        IExplorerBrowser *eb2 = NULL;
        if (CoCreateInstance(&CLSID_ExplorerBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IExplorerBrowser, (void **)&eb2) == S_OK && eb2) {
            CHECK(IExplorerBrowser_Initialize(eb2, p2, &rc, NULL) == S_OK, "EB2 Initialize");
            CHECK(IExplorerBrowser_Destroy(eb2) == S_OK, "EB2 Destroy");
            ULONG r2 = IExplorerBrowser_Release(eb2);
            CHECK(r2 == 0, "H10U-1a: EB2 Release after Destroy must be 0 (got %lu)", (unsigned long)r2);
        }
        if (p2) DestroyWindow(p2);
    }
    if (parent) DestroyWindow(parent);

    /* 1b. NameSpaceTreeControl::Initialize when WH_CBT destroys host during SysTreeView32 creation */
    HWND np = CreateWindowW(L"STATIC", L"nstc_p", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    INameSpaceTreeControl *nstc = NULL;
    hr = CoCreateInstance(&CLSID_NamespaceTreeControl, NULL, CLSCTX_INPROC_SERVER, &IID_INameSpaceTreeControl, (void **)&nstc);
    CHECK(hr == S_OK && nstc, "NSTC CoCreate hr=%#lx", (unsigned long)hr);
    if (nstc && np) {
        g_nstc_host = NULL;
        g_nstc_killed = 0;
        g_nstc_hook = SetWindowsHookExW(WH_CBT, nstc_cbt_proc, NULL, GetCurrentThreadId());
        CHECK(g_nstc_hook != NULL, "NSTC SetWindowsHookExW");
        RECT rc = { 0, 0, 120, 120 };
        hr = INameSpaceTreeControl_Initialize(nstc, np, &rc, 0);
        if (g_nstc_hook) { UnhookWindowsHookEx(g_nstc_hook); g_nstc_hook = NULL; }
        CHECK(g_nstc_killed == 1, "H10U-1b: CBT hook destroyed host during TV creation");

        IOleWindow *ow = NULL;
        if (INameSpaceTreeControl_QueryInterface(nstc, &IID_IOleWindow, (void **)&ow) == S_OK && ow) {
            HWND hw = (HWND)(uintptr_t)0xdead;
            IOleWindow_GetWindow(ow, &hw);
            CHECK(hw == NULL, "H10U-1b: NSTC must not store dead host HWND (got %p)", (void *)hw);
            IOleWindow_Release(ow);
        }
        ULONG r = INameSpaceTreeControl_Release(nstc);
        CHECK(r == 0, "H10U-1b: NSTC must not leak host ref (Release=%lu)", (unsigned long)r);
    }
    if (np) DestroyWindow(np);
}

/* =========================================================================
 * 2. H10U-2 & H10U-6: comdlg UnwindUndo, lpfn probe, SetFilter/SetFileTypes/Advise
 * ========================================================================= */
static jmp_buf g_jmp_browse;
static HWND    g_browse_hwnd = NULL;

static int CALLBACK browse_jmp_cb(HWND hwnd, UINT msg, LPARAM lp, LPARAM data)
{
    (void)lp; (void)data;
    if (msg == BFFM_INITIALIZED) {
        g_browse_hwnd = hwnd;
        longjmp(g_jmp_browse, 1);
    }
    return 0;
}

static jmp_buf g_jmp_ofn;
static HWND    g_ofn_host = NULL;

static UINT_PTR CALLBACK ofn_jmp_hook(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        g_ofn_host = GetParent(hdlg);
        longjmp(g_jmp_ofn, 1);
    }
    return 0;
}

typedef struct {
    IFileDialogEvents iface;
    LONG refs;
    int do_longjmp;
    HWND dlg_hwnd;
    jmp_buf *env;
} UnwindFdEvents;

static HRESULT WINAPI ufe_qi(IFileDialogEvents *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IFileDialogEvents)) {
        InterlockedIncrement(&((UnwindFdEvents *)t)->refs);
        *out = t;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ufe_addref(IFileDialogEvents *t) { return (ULONG)InterlockedIncrement(&((UnwindFdEvents *)t)->refs); }
static ULONG WINAPI ufe_release(IFileDialogEvents *t) { return (ULONG)InterlockedDecrement(&((UnwindFdEvents *)t)->refs); }
static HRESULT WINAPI ufe_simple(IFileDialogEvents *t, IFileDialog *fd) { (void)t; (void)fd; return S_OK; }
static HRESULT WINAPI ufe_changing(IFileDialogEvents *t, IFileDialog *fd, IShellItem *si) { (void)t; (void)fd; (void)si; return S_OK; }
static HRESULT WINAPI ufe_folder_change(IFileDialogEvents *t, IFileDialog *fd)
{
    UnwindFdEvents *e = (UnwindFdEvents *)t;
    IOleWindow *ow = NULL;
    if (IFileDialog_QueryInterface(fd, &IID_IOleWindow, (void **)&ow) == S_OK && ow) {
        IOleWindow_GetWindow(ow, &e->dlg_hwnd);
        IOleWindow_Release(ow);
    }
    if (e->do_longjmp) {
        e->do_longjmp = 0;
        longjmp(*e->env, 1);
    }
    if (e->dlg_hwnd) PostMessageW(e->dlg_hwnd, WM_COMMAND, IDCANCEL, 0);
    return S_OK;
}
static HRESULT WINAPI ufe_share(IFileDialogEvents *t, IFileDialog *fd, IShellItem *si, FDE_SHAREVIOLATION_RESPONSE *r)
{ (void)t; (void)fd; (void)si; if (r) *r = FDESVR_DEFAULT; return S_OK; }
static HRESULT WINAPI ufe_over(IFileDialogEvents *t, IFileDialog *fd, IShellItem *si, FDE_OVERWRITE_RESPONSE *r)
{ (void)t; (void)fd; (void)si; if (r) *r = FDEOR_DEFAULT; return S_OK; }

static IFileDialogEventsVtbl g_ufe_vtbl = {
    ufe_qi, ufe_addref, ufe_release,
    ufe_simple, ufe_changing, ufe_folder_change, ufe_simple,
    ufe_share, ufe_simple, ufe_over
};

/* Re-entrant IShellItemFilter mock for H10U-6 */
typedef struct {
    IShellItemFilter iface;
    LONG refs;
    int release_calls;
    IFileDialog *reenter_fd;
} ReentFilter;

static HRESULT WINAPI rf_qi(IShellItemFilter *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IShellItemFilter)) {
        InterlockedIncrement(&((ReentFilter *)t)->refs);
        *out = t;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rf_addref(IShellItemFilter *t) { return (ULONG)InterlockedIncrement(&((ReentFilter *)t)->refs); }
static ULONG WINAPI rf_release(IShellItemFilter *t)
{
    ReentFilter *f = (ReentFilter *)t;
    f->release_calls++;
    ULONG r = (ULONG)InterlockedDecrement(&f->refs);
    if (f->reenter_fd) {
        IFileDialog *fd = f->reenter_fd;
        f->reenter_fd = NULL;
        /* Re-enter SetFilter(NULL) during Release(): must NOT double-release f! */
        IFileDialog_SetFilter(fd, NULL);
    }
    return r;
}
static HRESULT WINAPI rf_include(IShellItemFilter *t, IShellItem *si) { (void)t; (void)si; return S_OK; }
static HRESULT WINAPI rf_flags(IShellItemFilter *t, IShellItem *si, SHCONTF *pf) { (void)t; (void)si; if (pf) *pf = 0; return S_OK; }

static IShellItemFilterVtbl g_rf_vtbl = { rf_qi, rf_addref, rf_release, rf_include, rf_flags };

static void test_h10u2_and_h10u6(void)
{
    /* H10U-2a: browse_headless longjmp unwind destroys window and cleans GWLP_USERDATA */
    BROWSEINFOW bi;
    memset(&bi, 0, sizeof(bi));
    bi.lpszTitle = L"browse_unwind";
    bi.lpfn = browse_jmp_cb;
    g_browse_hwnd = NULL;
    if (setjmp(g_jmp_browse) == 0) {
        LPITEMIDLIST pidl = SHBrowseForFolderW(&bi);
        if (pidl) CoTaskMemFree(pidl);
        CHECK(0, "H10U-2a: browse_jmp_cb did not run");
    }
    CHECK(g_browse_hwnd != NULL, "H10U-2a: browse_jmp_cb saw HWND");
    CHECK(!IsWindow(g_browse_hwnd), "H10U-2a: browse_headless leaked HWND on longjmp unwind");

    /* H10U-2b: file_dialog_headless (GetOpenFileNameW) longjmp unwind destroys host HWND */
    HMODULE hcdlg = LoadLibraryA("comdlg32.dll");
    typedef BOOL (WINAPI *gofnw_t)(LPOPENFILENAMEW);
    gofnw_t pGetOpenFileNameW = hcdlg ? (gofnw_t)(void *)GetProcAddress(hcdlg, "GetOpenFileNameW") : NULL;
    CHECK(pGetOpenFileNameW != NULL, "GetProcAddress(GetOpenFileNameW)");
    if (pGetOpenFileNameW) {
        WCHAR fbuf[260] = { 0 };
        OPENFILENAMEW ofn;
        memset(&ofn, 0, sizeof(ofn));
        ofn.lStructSize = sizeof(ofn);
        ofn.lpstrFile = fbuf;
        ofn.nMaxFile = 260;
        ofn.Flags = OFN_ENABLEHOOK | OFN_EXPLORER | OFN_NOCHANGEDIR;
        ofn.lpfnHook = ofn_jmp_hook;
        g_ofn_host = NULL;
        if (setjmp(g_jmp_ofn) == 0) {
            pGetOpenFileNameW(&ofn);
            CHECK(0, "H10U-2b: ofn_jmp_hook did not run");
        }
        CHECK(g_ofn_host != NULL, "H10U-2b: ofn_jmp_hook saw host HWND");
        CHECK(!IsWindow(g_ofn_host), "H10U-2b: ofn_headless leaked host HWND on longjmp unwind");
    }

    /* H10U-2c: FileDialogImpl::Show / show_headless longjmp unwind clears showing_, active_state_, hwnd_, self-ref */
    IFileDialog *fd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileDialog, (void **)&fd);
    CHECK(hr == S_OK && fd, "FileOpenDialog CoCreate hr=%#lx", (unsigned long)hr);
    if (fd) {
        jmp_buf env;
        UnwindFdEvents ev = { { &g_ufe_vtbl }, 1, 1, NULL, &env };
        DWORD cookie = 0;
        CHECK(IFileDialog_Advise(fd, &ev.iface, &cookie) == S_OK, "FD Advise");
        if (setjmp(env) == 0) {
            IFileDialog_Show(fd, NULL);
            CHECK(0, "H10U-2c: OnFolderChange did not longjmp");
        }
        CHECK(ev.dlg_hwnd != NULL, "H10U-2c: OnFolderChange saw dialog HWND");
        CHECK(!IsWindow(ev.dlg_hwnd), "H10U-2c: show_headless leaked HWND on longjmp unwind");
        /* Close() after unwind must not touch dangling active_state_ */
        CHECK(IFileDialog_Close(fd, S_OK) == S_OK, "H10U-2c: Close after unwind");
        /* Second Show() must not fail with E_UNEXPECTED (showing_ must be cleared!) */
        ev.do_longjmp = 0;
        ev.dlg_hwnd = NULL;
        hr = IFileDialog_Show(fd, NULL);
        CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED),
              "H10U-2c: second Show() after unwind hr=%#lx (want ERROR_CANCELLED)", (unsigned long)hr);
        CHECK(IFileDialog_Unadvise(fd, cookie) == S_OK, "FD Unadvise");
        CHECK(ev.refs == 1, "H10U-2c: FileDialogEvents ref leaked on longjmp unwind (refs=%ld)", (long)ev.refs);

        /* H10U-6a: SetFilter re-entrant Release must not double-Release */
        ReentFilter f1 = { { &g_rf_vtbl }, 1, 0, NULL };
        CHECK(IFileDialog_SetFilter(fd, &f1.iface) == S_OK && f1.refs == 2, "SetFilter(f1)");
        f1.reenter_fd = fd;
        CHECK(IFileDialog_SetFilter(fd, NULL) == S_OK, "SetFilter(NULL) re-entrant");
        CHECK(f1.release_calls == 1 && f1.refs == 1,
              "H10U-6a: SetFilter double-Release (calls=%d refs=%ld)", f1.release_calls, (long)f1.refs);

        /* H10U-6b: SetFileTypes cap + string probing without partial mutation */
        COMDLG_FILTERSPEC bad_spec[1] = { { L"OK", (LPCWSTR)(uintptr_t)0x1234 } };
        CHECK(IFileDialog_SetFileTypes(fd, 0x10000000u, bad_spec) == E_INVALIDARG,
              "H10U-6b: SetFileTypes uncapped n");
        CHECK(IFileDialog_SetFileTypes(fd, 1, bad_spec) == E_INVALIDARG,
              "H10U-6b: SetFileTypes unreadable pszSpec");
        COMDLG_FILTERSPEC good_spec[1] = { { L"Text", L"*.txt" } };
        CHECK(IFileDialog_SetFileTypes(fd, 1, good_spec) == S_OK,
              "H10U-6b: SetFileTypes valid after failed probe");

        /* H10U-6c: Advise & SetFilter unprobed COM / unwritable cookie */
        DWORD *ro_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro_page != NULL, "VirtualAlloc RO");
        if (ro_page) {
            CHECK(FAILED(IFileDialog_Advise(fd, &ev.iface, ro_page)), "H10U-6c: Advise RO cookie");
            VirtualFree(ro_page, 0, MEM_RELEASE);
        }
        CHECK(FAILED(IFileDialog_Advise(fd, (IFileDialogEvents *)(uintptr_t)0x1234, &cookie)),
              "H10U-6c: Advise bad ev");
        CHECK(FAILED(IFileDialog_SetFilter(fd, (IShellItemFilter *)(uintptr_t)0x1234)),
              "H10U-6c: SetFilter bad ptr");

        /* H10U-2c refcount check: Release() must return 0 (no leaked Show() self-ref!) */
        ULONG r = IFileDialog_Release(fd);
        CHECK(r == 0, "H10U-2c: FileDialog leaked Show() self-ref (Release=%lu)", (unsigned long)r);
    }

    /* H10U-2d: browse_headless unprobed bi->lpfn must not crash */
    memset(&bi, 0, sizeof(bi));
    bi.lpszTitle = L"bad_lpfn";
    bi.lpfn = (BFFCALLBACK)(uintptr_t)0x1234;
    CHECK(SHBrowseForFolderW(&bi) == NULL, "H10U-2d: bad bi->lpfn returns NULL");
}

/* =========================================================================
 * 3. H10U-9: ieframe_webbrowser & shdocvw off-lock guest output writes
 * ========================================================================= */
static void *g_race_page = NULL;
static volatile LONG g_race_stop = 0;
static volatile LONG g_veh_hits = 0;

static LONG CALLBACK race_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        g_race_page && ep->ExceptionRecord->NumberParameters >= 2) {
        uintptr_t addr = (uintptr_t)ep->ExceptionRecord->ExceptionInformation[1];
        uintptr_t base = (uintptr_t)g_race_page;
        if (addr >= base && addr < base + 4096) {
            DWORD old = 0;
            VirtualProtect(g_race_page, 4096, PAGE_READWRITE, &old);
            InterlockedIncrement(&g_veh_hits);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI protect_flip_thread(void *arg)
{
    (void)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&g_race_stop, 0, 0)) {
        VirtualProtect(g_race_page, 4096, PAGE_READONLY, &old);
        VirtualProtect(g_race_page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(g_race_page, 4096, PAGE_READWRITE, &old);
    return 0;
}

typedef struct { IAdviseSink iface; LONG refs; } MinAdvSink;
static HRESULT WINAPI mas_qi(IAdviseSink *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IAdviseSink)) {
        InterlockedIncrement(&((MinAdvSink *)t)->refs); *out = t; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mas_addref(IAdviseSink *t) { return (ULONG)InterlockedIncrement(&((MinAdvSink *)t)->refs); }
static ULONG WINAPI mas_release(IAdviseSink *t) { return (ULONG)InterlockedDecrement(&((MinAdvSink *)t)->refs); }
static void WINAPI mas_dc(IAdviseSink *t, FORMATETC *f, STGMEDIUM *m) { (void)t; (void)f; (void)m; }
static void WINAPI mas_vc(IAdviseSink *t, DWORD a, LONG i) { (void)t; (void)a; (void)i; }
static void WINAPI mas_rn(IAdviseSink *t, IMoniker *m) { (void)t; (void)m; }
static void WINAPI mas_sv(IAdviseSink *t) { (void)t; }
static void WINAPI mas_cl(IAdviseSink *t) { (void)t; }
static IAdviseSinkVtbl g_mas_vtbl = { mas_qi, mas_addref, mas_release, mas_dc, mas_vc, mas_rn, mas_sv, mas_cl };

static void test_h10u9(void)
{
    g_race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_race_page != NULL, "H10U-9 VirtualAlloc");
    if (!g_race_page) return;

    IWebBrowser2 *wb = NULL;
    IShellLinkW *sl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb);
    CHECK(hr == S_OK && wb, "WebBrowser CoCreate hr=%#lx", (unsigned long)hr);
    hr = CoCreateInstance(&CLSID_InternetShortcut, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    CHECK(hr == S_OK && sl, "InternetShortcut CoCreate hr=%#lx", (unsigned long)hr);

    if (wb && sl) {
        /* Functional sanity check on getters before race */
        IWebBrowser2_put_Left(wb, 42);
        IWebBrowser2_put_Top(wb, 84);
        IWebBrowser2_put_Width(wb, 640);
        IWebBrowser2_put_Height(wb, 480);
        IWebBrowser2_put_Visible(wb, VARIANT_TRUE);
        IShellLinkW_SetHotkey(sl, 0x0241);
        IShellLinkW_SetShowCmd(sl, SW_SHOWMAXIMIZED);

        LONG lv = 0; WORD hk = 0; int sc = 0; VARIANT_BOOL vb = 0;
        CHECK(IWebBrowser2_get_Left(wb, &lv) == S_OK && lv == 42, "get_Left");
        CHECK(IWebBrowser2_get_Visible(wb, &vb) == S_OK && vb == VARIANT_TRUE, "get_Visible");
        CHECK(IShellLinkW_GetHotkey(sl, &hk) == S_OK && hk == 0x0241, "GetHotkey");
        CHECK(IShellLinkW_GetShowCmd(sl, &sc) == S_OK && sc == SW_SHOWMAXIMIZED, "GetShowCmd");

        IOleObject *ole = NULL;
        IWebBrowser2_QueryInterface(wb, &IID_IOleObject, (void **)&ole);
        MinAdvSink sink = { { &g_mas_vtbl }, 1 };

        /* VirtualProtect TOCTOU stress with VEH: any write under lock triggers tt_host_fault_fatal */
        PVOID veh = AddVectoredExceptionHandler(1, race_veh);
        g_race_stop = 0;
        g_veh_hits = 0;
        HANDLE th = CreateThread(NULL, 0, protect_flip_thread, NULL, 0, NULL);
        for (int i = 0; i < 4000; i++) {
            IWebBrowser2_get_Left(wb, (LONG *)g_race_page);
            IWebBrowser2_get_Top(wb, (LONG *)g_race_page);
            IWebBrowser2_get_Width(wb, (LONG *)g_race_page);
            IWebBrowser2_get_Height(wb, (LONG *)g_race_page);
            IWebBrowser2_get_Visible(wb, (VARIANT_BOOL *)g_race_page);
            IWebBrowser2_get_StatusBar(wb, (VARIANT_BOOL *)g_race_page);
            IWebBrowser2_get_ToolBar(wb, (int *)g_race_page);
            IWebBrowser2_get_MenuBar(wb, (VARIANT_BOOL *)g_race_page);
            IWebBrowser2_get_FullScreen(wb, (VARIANT_BOOL *)g_race_page);
            IWebBrowser2_get_ReadyState(wb, (READYSTATE *)g_race_page);
            IWebBrowser2_get_Offline(wb, (VARIANT_BOOL *)g_race_page);
            IWebBrowser2_get_Silent(wb, (VARIANT_BOOL *)g_race_page);
            IWebBrowser2_get_RegisterAsBrowser(wb, (VARIANT_BOOL *)g_race_page);
            IWebBrowser2_get_RegisterAsDropTarget(wb, (VARIANT_BOOL *)g_race_page);
            IWebBrowser2_get_TheaterMode(wb, (VARIANT_BOOL *)g_race_page);
            IWebBrowser2_get_AddressBar(wb, (VARIANT_BOOL *)g_race_page);
            IShellLinkW_GetHotkey(sl, (WORD *)g_race_page);
            IShellLinkW_GetShowCmd(sl, (int *)g_race_page);
            if (ole && (i & 31) == 0) {
                DWORD conn = 0;
                if (IOleObject_Advise(ole, &sink.iface, (DWORD *)g_race_page) == S_OK) {
                    DWORD old = 0;
                    VirtualProtect(g_race_page, 4096, PAGE_READWRITE, &old);
                    conn = *(DWORD *)g_race_page;
                    if (conn) IOleObject_Unadvise(ole, conn);
                }
            }
        }
        InterlockedExchange(&g_race_stop, 1);
        if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
        if (veh) RemoveVectoredExceptionHandler(veh);
        if (ole) IOleObject_Release(ole);

        /* Confirm locks are still clean and uncorrupted */
        CHECK(IWebBrowser2_get_Left(wb, &lv) == S_OK && lv == 42, "post-race get_Left");
        CHECK(IShellLinkW_GetHotkey(sl, &hk) == S_OK && hk == 0x0241, "post-race GetHotkey");
    }
    if (sl) IShellLinkW_Release(sl);
    if (wb) IWebBrowser2_Release(wb);
    VirtualFree(g_race_page, 0, MEM_RELEASE);
    g_race_page = NULL;
}

/* =========================================================================
 * 4. H10U-10: AutoCompleteImpl::Init off-lock SetWindowLongPtr
 * ========================================================================= */
typedef struct { IEnumString iface; LONG refs; } MinEnumStr;
static HRESULT WINAPI mes_qi(IEnumString *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IEnumString)) {
        InterlockedIncrement(&((MinEnumStr *)t)->refs); *out = t; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mes_addref(IEnumString *t) { return (ULONG)InterlockedIncrement(&((MinEnumStr *)t)->refs); }
static ULONG WINAPI mes_release(IEnumString *t) { return (ULONG)InterlockedDecrement(&((MinEnumStr *)t)->refs); }
static HRESULT WINAPI mes_next(IEnumString *t, ULONG c, LPOLESTR *rg, ULONG *f) { (void)t; (void)c; (void)rg; if (f) *f = 0; return S_FALSE; }
static HRESULT WINAPI mes_skip(IEnumString *t, ULONG c) { (void)t; (void)c; return S_FALSE; }
static HRESULT WINAPI mes_reset(IEnumString *t) { (void)t; return S_OK; }
static HRESULT WINAPI mes_clone(IEnumString *t, IEnumString **pp) { (void)t; if (pp) *pp = NULL; return E_NOTIMPL; }
static IEnumStringVtbl g_mes_vtbl = { mes_qi, mes_addref, mes_release, mes_next, mes_skip, mes_reset, mes_clone };

static void test_h10u10(void)
{
    HWND edit = CreateWindowW(L"EDIT", L"", WS_POPUP, 0, 0, 120, 24, NULL, NULL, NULL, NULL);
    CHECK(edit != NULL, "H10U-10 CreateWindowW EDIT");
    IAutoComplete2 *ac1 = NULL, *ac2 = NULL;
    HRESULT hr1 = CoCreateInstance(&T_CLSID_AutoComplete, NULL, CLSCTX_INPROC_SERVER, &IID_IAutoComplete2, (void **)&ac1);
    HRESULT hr2 = CoCreateInstance(&T_CLSID_AutoComplete, NULL, CLSCTX_INPROC_SERVER, &IID_IAutoComplete2, (void **)&ac2);
    CHECK(hr1 == S_OK && ac1 && hr2 == S_OK && ac2, "AutoComplete CoCreate");
    if (edit && ac1 && ac2) {
        MinEnumStr es = { { &g_mes_vtbl }, 1 };
        CHECK(IAutoComplete2_Init(ac1, edit, (IUnknown *)&es.iface, NULL, NULL) == S_OK, "AC1 Init");
        /* Re-init with a second AutoComplete on same edit must replace map entry cleanly */
        CHECK(IAutoComplete2_Init(ac2, edit, (IUnknown *)&es.iface, NULL, NULL) == S_OK, "AC2 Init");
        SendMessageW(edit, WM_SETTEXT, 0, (LPARAM)L"hello");
        WCHAR buf[32] = { 0 };
        GetWindowTextW(edit, buf, 32);
        CHECK(wcscmp(buf, L"hello") == 0, "H10U-10 EDIT text intact after double AC Init");
        DestroyWindow(edit);
        edit = NULL;
    }
    if (ac2) IAutoComplete2_Release(ac2);
    if (ac1) IAutoComplete2_Release(ac1);
    if (edit) DestroyWindow(edit);
}

/* =========================================================================
 * 5. H10U-11: UIAnimationVariableImpl::set_bound_vec checks cDimension first
 * ========================================================================= */
typedef struct T_IUIAnimationVariable2 T_IUIAnimationVariable2;
typedef struct T_IUIAnimationManager2  T_IUIAnimationManager2;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IUIAnimationVariable2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IUIAnimationVariable2 *);
    ULONG   (WINAPI *Release)(T_IUIAnimationVariable2 *);
    HRESULT (WINAPI *GetDimension)(T_IUIAnimationVariable2 *, UINT *);
    HRESULT (WINAPI *GetValue)(T_IUIAnimationVariable2 *, double *);
    HRESULT (WINAPI *GetVectorValue)(T_IUIAnimationVariable2 *, double *, UINT);
    void *GetCurve;
    void *GetVectorCurve;
    void *GetFinalValue;
    void *GetFinalVectorValue;
    void *GetPreviousValue;
    void *GetPreviousVectorValue;
    void *GetIntegerValue;
    void *GetIntegerVectorValue;
    void *GetFinalIntegerValue;
    void *GetFinalIntegerVectorValue;
    void *GetPreviousIntegerValue;
    void *GetPreviousIntegerVectorValue;
    void *GetCurrentStoryboard;
    HRESULT (WINAPI *SetLowerBound)(T_IUIAnimationVariable2 *, double);
    HRESULT (WINAPI *SetLowerBoundVector)(T_IUIAnimationVariable2 *, double *, UINT);
    HRESULT (WINAPI *SetUpperBound)(T_IUIAnimationVariable2 *, double);
    HRESULT (WINAPI *SetUpperBoundVector)(T_IUIAnimationVariable2 *, double *, UINT);
} T_IUIAnimationVariable2Vtbl;
struct T_IUIAnimationVariable2 { T_IUIAnimationVariable2Vtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(T_IUIAnimationManager2 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(T_IUIAnimationManager2 *);
    ULONG   (WINAPI *Release)(T_IUIAnimationManager2 *);
    HRESULT (WINAPI *CreateAnimationVectorVariable)(T_IUIAnimationManager2 *, double *, UINT, T_IUIAnimationVariable2 **);
    HRESULT (WINAPI *CreateAnimationVariable)(T_IUIAnimationManager2 *, double, T_IUIAnimationVariable2 **);
} T_IUIAnimationManager2Vtbl;
struct T_IUIAnimationManager2 { T_IUIAnimationManager2Vtbl *lpVtbl; };

static void test_h10u11(void)
{
    T_IUIAnimationManager2 *mgr = NULL;
    HRESULT hr = CoCreateInstance(&T_CLSID_UIAnimationManager, NULL, CLSCTX_INPROC_SERVER,
                                  &T_IID_IUIAnimationManager2, (void **)&mgr);
    CHECK(hr == S_OK && mgr, "UIAnimationManager2 CoCreate hr=%#lx", (unsigned long)hr);
    if (!mgr) return;

    double init2[2] = { 1.0, 2.0 };
    T_IUIAnimationVariable2 *var = NULL;
    hr = mgr->lpVtbl->CreateAnimationVectorVariable(mgr, init2, 2, &var);
    CHECK(hr == S_OK && var, "CreateAnimationVectorVariable(2) hr=%#lx", (unsigned long)hr);
    if (var) {
        double lo[2] = { 0.0, 0.0 };
        double hi[2] = { 10.0, 10.0 };
        double bad[3] = { 0.0, 0.0, 0.0 };
        double nanv[2] = { NAN, 1.0 };
        CHECK(var->lpVtbl->SetLowerBoundVector(var, lo, 2) == S_OK, "SetLowerBoundVector(2) valid");
        CHECK(var->lpVtbl->SetUpperBoundVector(var, hi, 2) == S_OK, "SetUpperBoundVector(2) valid");
        CHECK(var->lpVtbl->SetLowerBoundVector(var, bad, 3) == E_INVALIDARG, "SetLowerBoundVector wrong dim=3");
        CHECK(var->lpVtbl->SetLowerBoundVector(var, lo, 1) == E_INVALIDARG, "SetLowerBoundVector wrong dim=1");
        CHECK(var->lpVtbl->SetLowerBoundVector(var, lo, 0x10000000u) == E_INVALIDARG, "SetLowerBoundVector huge dim");
        CHECK(var->lpVtbl->SetUpperBoundVector(var, hi, 0x10000000u) == E_INVALIDARG, "SetUpperBoundVector huge dim");
        CHECK(var->lpVtbl->SetLowerBoundVector(var, nanv, 2) == E_INVALIDARG, "SetLowerBoundVector NaN");
        var->lpVtbl->Release(var);
    }
    mgr->lpVtbl->Release(mgr);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    test_h10u1();
    test_h10u2_and_h10u6();
    test_h10u9();
    test_h10u10();
    test_h10u11();

    CoUninitialize();
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H10_W1G_UI_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H10_W1G_UI_1440 OK\n");
    return 0;
}
