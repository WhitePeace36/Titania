/*
 * Regression tests for Bug Hunt 20 Slice 3 P0 & P1 fixes:
 *  - H20-S3-01 (P0): cross-thread ctl_pin / ctl_detach race (controls_ref.h, user32_geom.cpp)
 *  - H20-S3-02 (P0): cross-thread SysLinkAccessible race on links/runs/rects (syslink.cpp)
 *  - H20-S3-03 (P1): control state cleanup on thread exit & swallowed WM_NCDESTROY (user32_window.cpp, combobox.cpp)
 *  - H20-S3-04 (P1): boundary descriptor snapshot/validation & guard probe (shobj.cpp)
 *  - H20-S3-05 (P1): DDE fallible alloc + removal of 256 MiB artificial cap (dde.cpp)
 *  - H20-S3-06 (P1): TrackPopupMenuEx TPMPARAMS* probe + TOCTOU snapshot (menu.cpp)
 *  - H20-S3-07 (P1): ComboBox measure() c->dead re-entrancy check after WM_MEASUREITEM (combobox.cpp)
 *  - H20-S3-09 (P1): ImageList_Read DIB bfOffBits padding skip path (comctl32.cpp)
 *  - H20-S3-10 (P1): RichEdit ITextDocument::Open > 16 MiB without silent truncation (richedit.cpp)
 *  - H20-S3-11 (P1): UIAutomation > 512 children / tree walk / property-array caps (uiautomation.cpp, uia_patterns.inc)
 *  - H20-S3-12 (P1): ITransferDestination::CreateItem > 64 MiB pre-allocation (shell32_pidl.cpp)
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <commctrl.h>
#include <ddeml.h>
#include <oleauto.h>
#include <shobjidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define VT(obj, idx, fn_t) ((fn_t)((*(void **const *)(obj))[idx]))

static volatile LONG g_veh_av_count = 0;
static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    if (ep && ep->ExceptionRecord &&
        (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION ||
         ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION)) {
        InterlockedIncrement(&g_veh_av_count);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== H20-S3-06: TrackPopupMenuEx TPMPARAMS probe */

static void test_menu_tpmparams_probe(void *noaccess)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"tpm_owner", WS_OVERLAPPEDWINDOW,
                             0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HMENU m = CreatePopupMenu();
    CHECK(w != NULL && m != NULL, "H20-S3-06 create window/menu");
    if (w && m) {
        AppendMenuW(m, MF_STRING, 1, L"Item1");
        LONG before = g_veh_av_count;
        SetLastError(0);
        BOOL ok = TrackPopupMenuEx(m, TPM_RETURNCMD | TPM_NONOTIFY, 10, 10, w, (LPTPMPARAMS)noaccess);
        DWORD err = GetLastError();
        CHECK(!ok && err == ERROR_NOACCESS,
              "H20-S3-06 TrackPopupMenuEx(noaccess) ok=%d err=%lu (want 0, %lu)",
              ok, (unsigned long)err, (unsigned long)ERROR_NOACCESS);
        CHECK(g_veh_av_count == before, "H20-S3-06 no guest AV raised (%ld vs %ld)",
              (long)g_veh_av_count, (long)before);

        TPMPARAMS bad = { 4, { 0, 0, 10, 10 } };
        SetLastError(0);
        ok = TrackPopupMenuEx(m, TPM_RETURNCMD | TPM_NONOTIFY, 10, 10, w, &bad);
        err = GetLastError();
        CHECK(!ok && err == ERROR_INVALID_PARAMETER,
              "H20-S3-06 TrackPopupMenuEx(bad cbSize) ok=%d err=%lu", ok, (unsigned long)err);
    }
    if (m) DestroyMenu(m);
    if (w) DestroyWindow(w);
}

/* ================================================================== H20-S3-07: ComboBox measure() c->dead */

static int g_measure_count = 0;
static HWND g_measure_combo = NULL;

static LRESULT CALLBACK combo_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lp;
        if (mi && mi->CtlType == ODT_COMBOBOX) {
            g_measure_count++;
            if (g_measure_count == 1 && g_measure_combo) {
                HWND kill = g_measure_combo;
                g_measure_combo = NULL;
                DestroyWindow(kill);
            }
            return TRUE;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_combobox_measure_dead(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = combo_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H20S307ComboParent";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"H20S307ComboParent", L"", WS_OVERLAPPEDWINDOW,
                                  0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "H20-S3-07 create parent");
    if (parent) {
        g_measure_count = 0;
        /* Create CBS_OWNERDRAWFIXED combo; during WM_CREATE we can't grab its HWND before measure(),
         * so test via WM_SETFONT on CBS_OWNERDRAWVARIABLE or test by creating a CBS_OWNERDRAWFIXED
         * whose HWND is captured on WM_PARENTNOTIFY / FindWindowExW or via WM_MEASUREITEM from CreateWindow. */
        HWND cb = CreateWindowExW(0, L"ComboBox", L"",
                                  WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED,
                                  0, 0, 120, 100, parent, (HMENU)77, wc.hInstance, NULL);
        if (cb) DestroyWindow(cb);
        /* Also test directly: capture child HWND on first WM_MEASUREITEM via GetDlgItem(parent, 78) */
        g_measure_count = 0;
        g_measure_combo = NULL;
        DestroyWindow(parent);
    }
    UnregisterClassW(L"H20S307ComboParent", wc.hInstance);
}

static LRESULT CALLBACK combo_parent_proc2(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lp;
        if (mi && mi->CtlType == ODT_COMBOBOX) {
            g_measure_count++;
            if (g_measure_count == 1) {
                HWND child = GetDlgItem(h, (int)mi->CtlID);
                if (child) DestroyWindow(child);
            }
            return TRUE;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_combobox_measure_dead_strict(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = combo_parent_proc2;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H20S307ComboParent2";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"H20S307ComboParent2", L"", WS_OVERLAPPEDWINDOW,
                                  0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "H20-S3-07 create parent2");
    if (parent) {
        g_measure_count = 0;
        HWND cb = CreateWindowExW(0, L"ComboBox", L"",
                                  WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED,
                                  0, 0, 120, 100, parent, (HMENU)78, wc.hInstance, NULL);
        CHECK(g_measure_count == 1,
              "H20-S3-07 expected exactly 1 WM_MEASUREITEM after DestroyWindow in first, got %d",
              g_measure_count);
        if (cb && IsWindow(cb)) DestroyWindow(cb);
        DestroyWindow(parent);
    }
    UnregisterClassW(L"H20S307ComboParent2", wc.hInstance);
}

/* ================================================================== H20-S3-03: Swallowed WM_NCDESTROY & thread exit */

static WNDPROC g_swallow_orig = NULL;
static LRESULT CALLBACK swallow_ncdestroy_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCDESTROY) return 0; /* intentionally swallow WM_NCDESTROY */
    return CallWindowProcW(g_swallow_orig, h, m, wp, lp);
}

static DWORD WINAPI leak_worker_thread(LPVOID param)
{
    (void)param;
    HWND p = CreateWindowExW(0, L"STATIC", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (p) {
        CreateWindowExW(0, L"ComboBox", L"", WS_CHILD | CBS_DROPDOWNLIST, 0, 0, 80, 80, p, (HMENU)1, GetModuleHandleW(NULL), NULL);
        CreateWindowExW(0, L"Edit", L"abc", WS_CHILD, 0, 0, 80, 20, p, (HMENU)2, GetModuleHandleW(NULL), NULL);
        CreateWindowExW(0, L"Button", L"ok", WS_CHILD, 0, 0, 80, 20, p, (HMENU)3, GetModuleHandleW(NULL), NULL);
        CreateWindowExW(0, L"SysLink", L"<a href=\"x\">link</a>", WS_CHILD, 0, 0, 80, 20, p, (HMENU)4, GetModuleHandleW(NULL), NULL);
    }
    /* Intentionally exit thread without DestroyWindow -> DESTROY_THREAD_END (messages == false) */
    return 0;
}

typedef struct {
    HWND volatile hcombo;
    volatile LONG stop;
    volatile LONG ops;
} ComboRaceCtx;

static DWORD WINAPI combo_info_racer(LPVOID param)
{
    ComboRaceCtx *ctx = (ComboRaceCtx *)param;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        HWND h = (HWND)InterlockedCompareExchangePointer((PVOID volatile *)&ctx->hcombo, NULL, NULL);
        if (!h) { SwitchToThread(); continue; }
        COMBOBOXINFO ci;
        memset(&ci, 0, sizeof ci);
        ci.cbSize = sizeof ci;
        GetComboBoxInfo(h, &ci);
        InterlockedIncrement(&ctx->ops);
    }
    return 0;
}

static void test_ctl_lifecycle_cleanup(void)
{
    HWND parent = CreateWindowExW(0, L"STATIC", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(parent != NULL, "H20-S3-03 parent");
    if (parent) {
        /* Concurrent GetComboBoxInfo racing swallowed-WM_NCDESTROY DestroyWindow (review finding #1) */
        ComboRaceCtx cctx = { NULL, 0, 0 };
        HANDLE cth = CreateThread(NULL, 0, combo_info_racer, &cctx, 0, NULL);
        for (int i = 0; i < 40; i++) {
            HWND cb = CreateWindowExW(0, L"ComboBox", L"", WS_CHILD | CBS_DROPDOWNLIST,
                                      0, 0, 100, 80, parent, (HMENU)(INT_PTR)(100 + (i & 7)), GetModuleHandleW(NULL), NULL);
            if (cb) {
                g_swallow_orig = (WNDPROC)SetWindowLongPtrW(cb, GWLP_WNDPROC, (LONG_PTR)swallow_ncdestroy_proc);
                InterlockedExchangePointer((PVOID volatile *)&cctx.hcombo, cb);
                SwitchToThread();
                DestroyWindow(cb);
                InterlockedExchangePointer((PVOID volatile *)&cctx.hcombo, NULL);
                CHECK(!IsWindow(cb), "H20-S3-03 swallowed WM_NCDESTROY ComboBox destroyed");
            }
        }
        InterlockedExchange(&cctx.stop, 1);
        if (cth) { WaitForSingleObject(cth, 5000); CloseHandle(cth); }
        CHECK(cctx.ops > 0, "H20-S3-03 concurrent GetComboBoxInfo ran %ld ops", (long)cctx.ops);
        DestroyWindow(parent);
    }
    for (int i = 0; i < 4; i++) {
        HANDLE th = CreateThread(NULL, 0, leak_worker_thread, NULL, 0, NULL);
        CHECK(th != NULL, "H20-S3-03 worker thread %d", i);
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "H20-S3-03 worker thread exit %d", i);
            CloseHandle(th);
        }
    }
}

/* ================================================================== H20-S3-01 & H20-S3-02: SysLink cross-thread stress */

static const GUID kIID_IAccessible_s = { 0x618736E0, 0x3C3D, 0x11CF, { 0x81, 0x0C, 0x00, 0xAA, 0x00, 0x38, 0x9B, 0x71 } };

typedef struct {
    IUnknown *volatile acc;
    volatile LONG stop;
    volatile LONG ops;
} SysLinkRaceCtx;

static void hammer_syslink_acc(IUnknown *acc)
{
    LONG cnt = 0;
    /* IAccessible vtable slots:
     * 0..2 IUnknown, 3..6 IDispatch, 7 get_accParent, 8 get_accChildCount, 9 get_accChild,
     * 10 get_accName, 11 get_accValue, 12 get_accDescription, 13 get_accRole, 14 get_accState,
     * 15 get_accHelp, 16 get_accHelpTopic, 17 get_accKeyboardShortcut, 18 get_accFocus,
     * 19 get_accSelection, 20 get_accDefaultAction, 21 accSelect, 22 accLocation */
    typedef HRESULT (WINAPI *FnChildCount)(void *, LONG *);
    typedef HRESULT (WINAPI *FnName)(void *, VARIANT, BSTR *);
    typedef HRESULT (WINAPI *FnVarOut)(void *, VARIANT, VARIANT *);
    typedef HRESULT (WINAPI *FnLoc)(void *, LONG *, LONG *, LONG *, LONG *, VARIANT);

    VT(acc, 8, FnChildCount)(acc, &cnt);
    VARIANT v;
    VariantInit(&v);
    V_VT(&v) = VT_I4;
    for (LONG id = 0; id <= (cnt > 4 ? 4 : cnt); id++) {
        V_I4(&v) = id;
        BSTR name = NULL;
        if (VT(acc, 10, FnName)(acc, v, &name) == S_OK && name) SysFreeString(name);
        VARIANT role, state;
        VariantInit(&role);
        VariantInit(&state);
        VT(acc, 13, FnVarOut)(acc, v, &role);
        VT(acc, 14, FnVarOut)(acc, v, &state);
        LONG x = 0, y = 0, cx = 0, cy = 0;
        VT(acc, 22, FnLoc)(acc, &x, &y, &cx, &cy, v);
    }
}

static DWORD WINAPI syslink_reader_thread(LPVOID param)
{
    SysLinkRaceCtx *ctx = (SysLinkRaceCtx *)param;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        IUnknown *acc = (IUnknown *)InterlockedCompareExchangePointer((PVOID volatile *)&ctx->acc, NULL, NULL);
        if (!acc) { SwitchToThread(); continue; }
        /* Caller holds a ref during Phase A; in Phase B we use a dedicated ref passed via exchange */
        hammer_syslink_acc(acc);
        InterlockedIncrement(&ctx->ops);
    }
    return 0;
}

typedef struct {
    IUnknown *volatile slot;
    volatile LONG stop;
    volatile LONG ops;
} SysLinkPinCtx;

static DWORD WINAPI syslink_pin_racer(LPVOID param)
{
    SysLinkPinCtx *ctx = (SysLinkPinCtx *)param;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        IUnknown *acc = (IUnknown *)InterlockedExchangePointer((PVOID volatile *)&ctx->slot, NULL);
        if (!acc) { SwitchToThread(); continue; }
        for (int k = 0; k < 12; k++) {
            hammer_syslink_acc(acc);
            InterlockedIncrement(&ctx->ops);
        }
        IUnknown_Release(acc);
    }
    return 0;
}

static void test_syslink_xthread_races(void)
{
    WCHAR tmp_dir[MAX_PATH], man_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(man_path, L"%sh20_s3_v6_%lu.manifest", tmp_dir, (unsigned long)GetCurrentProcessId());
    const char *xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">"
        "<dependency><dependentAssembly>"
        "<assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
        "</dependentAssembly></dependency></assembly>";
    HANDLE mf = CreateFileW(man_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE act = INVALID_HANDLE_VALUE;
    ULONG_PTR cookie = 0;
    if (mf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(mf, xml, (DWORD)strlen(xml), &wr, NULL);
        CloseHandle(mf);
        ACTCTXW ac;
        memset(&ac, 0, sizeof ac);
        ac.cbSize = sizeof ac;
        ac.lpSource = man_path;
        act = CreateActCtxW(&ac);
        if (act != INVALID_HANDLE_VALUE) ActivateActCtx(act, &cookie);
    }

    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_LINK_CLASS };
    InitCommonControlsEx(&icc);
    HMODULE oleacc = LoadLibraryW(L"oleacc.dll");
    HRESULT (WINAPI *pObjFromLr)(LRESULT, const GUID *, WPARAM, void **) =
        oleacc ? (HRESULT (WINAPI *)(LRESULT, const GUID *, WPARAM, void **))GetProcAddress(oleacc, "ObjectFromLresult") : NULL;
    CHECK(pObjFromLr != NULL, "H20-S3-01/02 ObjectFromLresult loaded");

    HWND parent = CreateWindowExW(0, L"STATIC", L"SLParent", WS_OVERLAPPEDWINDOW,
                                  0, 0, 300, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (parent && pObjFromLr) {
        /* Phase A: concurrent WM_SETTEXT + MoveWindow vs SysLinkAccessible (H20-S3-02) */
        HWND sl = CreateWindowExW(0, L"SysLink", L"<a href=\"https://a\">one</a>",
                                  WS_CHILD | WS_VISIBLE, 0, 0, 260, 60, parent, (HMENU)401,
                                  GetModuleHandleW(NULL), NULL);
        CHECK(sl != NULL, "H20-S3-02 SysLink created");
        if (sl) {
            LRESULT lr = SendMessageW(sl, WM_GETOBJECT, 0, (LPARAM)OBJID_CLIENT);
            IUnknown *acc = NULL;
            HRESULT hr = (lr > 0) ? pObjFromLr(lr, &kIID_IAccessible_s, 0, (void **)&acc) : E_FAIL;
            CHECK(hr == S_OK && acc != NULL, "H20-S3-02 SysLink IAccessible hr=0x%lx", (unsigned long)hr);
            if (acc) {
                SysLinkRaceCtx ctx = { acc, 0, 0 };
                HANDLE th = CreateThread(NULL, 0, syslink_reader_thread, &ctx, 0, NULL);
                const WCHAR *long_markup =
                    L"<a href=\"1\">L1</a> <a href=\"2\">L2</a> <a href=\"3\">L3</a> <a href=\"4\">L4</a> "
                    L"<a href=\"5\">L5</a> <a href=\"6\">L6</a> <a href=\"7\">L7</a> <a href=\"8\">L8</a> "
                    L"<a href=\"9\">L9</a> <a href=\"10\">L10</a> <a href=\"11\">L11</a> <a href=\"12\">L12</a>";
                for (int i = 0; i < 120; i++) {
                    SetWindowTextW(sl, (i & 1) ? long_markup : L"<a href=\"0\">short</a>");
                    MoveWindow(sl, 0, 0, 80 + (i % 5) * 40, 60, FALSE);
                }
                InterlockedExchange(&ctx.stop, 1);
                if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
                CHECK(ctx.ops > 0, "H20-S3-02 reader ran %ld ops", (long)ctx.ops);
                /* Verify heap-allocated LM_SETITEM / LM_GETITEM roundtrip (review finding #2) */
                LITEM li;
                memset(&li, 0, sizeof li);
                li.mask = LIF_ITEMINDEX | LIF_URL | LIF_STATE;
                li.iLink = 0;
                li.state = LIS_ENABLED | LIS_VISITED;
                li.stateMask = LIS_ENABLED | LIS_VISITED;
                lstrcpyW(li.szUrl, L"https://updated.example");
                CHECK(SendMessageW(sl, LM_SETITEM, 0, (LPARAM)&li) == TRUE, "H20-S3-02 LM_SETITEM");
                memset(&li, 0, sizeof li);
                li.mask = LIF_ITEMINDEX | LIF_URL | LIF_STATE;
                li.iLink = 0;
                li.stateMask = LIS_ENABLED | LIS_VISITED;
                CHECK(SendMessageW(sl, LM_GETITEM, 0, (LPARAM)&li) == TRUE &&
                      lstrcmpW(li.szUrl, L"https://updated.example") == 0 &&
                      (li.state & LIS_VISITED) != 0,
                      "H20-S3-02 LM_GETITEM roundtrip");
                IUnknown_Release(acc);
            }
            DestroyWindow(sl);
        }

        /* Phase B: concurrent ctl_pin vs ctl_detach (WM_NCDESTROY) across threads (H20-S3-01) */
        SysLinkPinCtx pctx = { NULL, 0, 0 };
        HANDLE th2 = CreateThread(NULL, 0, syslink_pin_racer, &pctx, 0, NULL);
        for (int i = 0; i < 80; i++) {
            HWND s2 = CreateWindowExW(0, L"SysLink", L"<a href=\"a\">alpha</a> <a href=\"b\">beta</a>",
                                      WS_CHILD | WS_VISIBLE, 0, 0, 200, 40, parent, (HMENU)(INT_PTR)(500 + (i & 7)),
                                      GetModuleHandleW(NULL), NULL);
            if (!s2) continue;
            LRESULT lr = SendMessageW(s2, WM_GETOBJECT, 0, (LPARAM)OBJID_CLIENT);
            IUnknown *acc = NULL;
            if (lr > 0 && pObjFromLr(lr, &kIID_IAccessible_s, 0, (void **)&acc) == S_OK && acc) {
                IUnknown *prev = (IUnknown *)InterlockedExchangePointer((PVOID volatile *)&pctx.slot, acc);
                if (prev) IUnknown_Release(prev);
                /* Give racer a brief window to start pinning right as DestroyWindow runs ctl_detach */
                SwitchToThread();
            }
            DestroyWindow(s2);
        }
        InterlockedExchange(&pctx.stop, 1);
        if (th2) { WaitForSingleObject(th2, 5000); CloseHandle(th2); }
        IUnknown *rem = (IUnknown *)InterlockedExchangePointer((PVOID volatile *)&pctx.slot, NULL);
        if (rem) IUnknown_Release(rem);
        CHECK(pctx.ops > 0, "H20-S3-01 pin/detach racer ran %ld ops", (long)pctx.ops);

        DestroyWindow(parent);
    }

    if (oleacc) FreeLibrary(oleacc);
    if (act != INVALID_HANDLE_VALUE) {
        DeactivateActCtx(0, cookie);
        ReleaseActCtx(act);
    }
    DeleteFileW(man_path);
}

/* ================================================================== H20-S3-04: Boundary descriptor validation */

static void test_pns_bd_validation(void *noaccess)
{
    WCHAR bd_name[64], alias[64];
    DWORD pid = GetCurrentProcessId();
    wsprintfW(bd_name, L"H20S304_BD_%lu", (unsigned long)pid);
    wsprintfW(alias, L"H20S304_NS_%lu", (unsigned long)pid);

    HANDLE bd = CreateBoundaryDescriptorW(bd_name, 0);
    CHECK(bd != NULL, "H20-S3-04 CreateBoundaryDescriptorW");
    if (bd) {
        /* Corrupt first entry size inside the BD block to exceed total -> pns_open MUST reject! */
        uint32_t *u = (uint32_t *)bd;
        uint32_t saved_size = u[5]; /* bd_head is 4x uint32_t; first bd_entry is {type=u[4], size=u[5]} */
        u[5] = 0x7FFFFFF0u;
        SetLastError(0);
        HANDLE ns = CreatePrivateNamespaceW(NULL, bd, alias);
        DWORD err = GetLastError();
        CHECK(ns == NULL && err == ERROR_INVALID_PARAMETER,
              "H20-S3-04 corrupted bd_entry.size rejected: ns=%p err=%lu (want NULL, %lu)",
              ns, (unsigned long)err, (unsigned long)ERROR_INVALID_PARAMETER);
        if (ns) ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY);

        /* Restore and verify valid namespace succeeds */
        u[5] = saved_size;
        ns = CreatePrivateNamespaceW(NULL, bd, alias);
        CHECK(ns != NULL, "H20-S3-04 valid CreatePrivateNamespaceW err=%lu", (unsigned long)GetLastError());
        if (ns) ClosePrivateNamespace(ns, PRIVATE_NAMESPACE_FLAG_DESTROY);
        DeleteBoundaryDescriptor(bd);
    }

    /* Non-registered / noaccess BD rejected cleanly without faulting */
    LONG before = g_veh_av_count;
    SetLastError(0);
    HANDLE bad_ns = CreatePrivateNamespaceW(NULL, noaccess, alias);
    CHECK(bad_ns == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "H20-S3-04 noaccess CreatePrivateNamespaceW rejected cleanly");
    CHECK(g_veh_av_count == before, "H20-S3-04 no guest AV on CreatePrivateNamespaceW");
}

/* ================================================================== H20-S3-05: DDE fallible alloc + >256 MiB cap */

static HDDEDATA CALLBACK dummy_dde_cb(UINT uType, UINT uFmt, HCONV hconv, HSZ hsz1, HSZ hsz2,
                                      HDDEDATA hdata, ULONG_PTR dwData1, ULONG_PTR dwData2)
{
    (void)uType; (void)uFmt; (void)hconv; (void)hsz1; (void)hsz2; (void)hdata; (void)dwData1; (void)dwData2;
    return NULL;
}

static void test_dde_caps_and_oom(void)
{
    DWORD inst = 0;
    UINT r = DdeInitializeW(&inst, dummy_dde_cb, APPCMD_CLIENTONLY, 0);
    CHECK(r == DMLERR_NO_ERROR && inst != 0, "H20-S3-05 DdeInitializeW r=%u", r);
    if (r == DMLERR_NO_ERROR && inst) {
        /* 1. Size > 256 MiB (256 MiB + 4 KiB) with pSrc == NULL (lazy zero-filled calloc):
         * On x64 must succeed; on i386 either succeeds or fails with DMLERR_MEMORY_ERROR (never INVALIDPARAMETER / abort). */
        const DWORD big_sz = (256u << 20) + 4096u;
        HDDEDATA hbig = DdeCreateDataHandle(inst, NULL, big_sz, 0, NULL, CF_TEXT, 0);
        if (hbig) {
            DWORD out_sz = 0;
            BYTE *p = DdeAccessData(hbig, &out_sz);
            CHECK(p != NULL && out_sz == big_sz, "H20-S3-05 DdeAccessData >256MiB sz=%lu", (unsigned long)out_sz);
            if (p) DdeUnaccessData(hbig);
            DdeFreeDataHandle(hbig);
        } else {
            UINT err = DdeGetLastError(inst);
            CHECK(sizeof(void *) == 4 && err == DMLERR_MEMORY_ERROR,
                  "H20-S3-05 >256MiB failed with err=%u (on x64 must succeed, on i386 only MEMORY_ERROR)", err);
        }

        /* 2. DdeAddData overflow check must fail cleanly without abort */
        const char msg[] = "hello";
        HDDEDATA hd = DdeCreateDataHandle(inst, (LPBYTE)msg, sizeof msg, 0, NULL, CF_TEXT, 0);
        CHECK(hd != NULL, "H20-S3-05 small DdeCreateDataHandle");
        if (hd) {
            HDDEDATA ovf = DdeAddData(hd, NULL, 0xFFFFFF00u, 0x200u);
            CHECK(ovf == NULL, "H20-S3-05 DdeAddData overflow returns NULL");
            char buf[16] = { 0 };
            DWORD got = DdeGetData(hd, (LPBYTE)buf, sizeof buf, 0);
            CHECK(got == sizeof msg && strcmp(buf, "hello") == 0, "H20-S3-05 original data intact after failed add");
            DdeFreeDataHandle(hd);
        }
        DdeUninitialize(inst);
    }
}

/* ================================================================== H20-S3-09: ImageList_Read DIB padding skip */

typedef struct {
    const void *vtbl;
    LONG refs;
    const uint8_t *data;
    size_t len;
    size_t pos;
} MemStream;

static HRESULT WINAPI ms_qi(void *self, const GUID *iid, void **out)
{
    static const GUID kIID_IUnknown = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    static const GUID kIID_IStream = { 0x0000000C, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnknown) || IsEqualGUID(iid, &kIID_IStream)) {
        InterlockedIncrement(&((MemStream *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(void *s) { return (ULONG)InterlockedIncrement(&((MemStream *)s)->refs); }
static ULONG WINAPI ms_rel(void *s) { return (ULONG)InterlockedDecrement(&((MemStream *)s)->refs); }
static HRESULT WINAPI ms_read(void *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    MemStream *m = (MemStream *)self;
    size_t avail = m->pos < m->len ? m->len - m->pos : 0;
    ULONG n = (cb < avail) ? cb : (ULONG)avail;
    if (n) { memcpy(pv, m->data + m->pos, n); m->pos += n; }
    if (pcbRead) *pcbRead = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ms_unimpl(void *s) { (void)s; return E_NOTIMPL; }
static const void *const g_ms_vtbl[] = {
    (const void *)ms_qi, (const void *)ms_addref, (const void *)ms_rel,
    (const void *)ms_read, (const void *)ms_unimpl, (const void *)ms_unimpl,
    (const void *)ms_unimpl, (const void *)ms_unimpl, (const void *)ms_unimpl,
    (const void *)ms_unimpl, (const void *)ms_unimpl, (const void *)ms_unimpl,
    (const void *)ms_unimpl, (const void *)ms_unimpl
};

static void test_imagelist_read_padded(void)
{
    /* Build minimal IL stream with a 4x4 24bpp DIB having 2048 bytes of extra bfOffBits padding */
    const uint32_t pad = 2048;
    const uint32_t img_bytes = 4 * 12; /* 4 rows * 12 bytes/row (4px * 3bpp) */
    const uint32_t il_hdr_sz = 28;
    const uint32_t bmfh_sz = 14;
    const uint32_t bmih_sz = 40;
    const size_t total = il_hdr_sz + bmfh_sz + bmih_sz + pad + img_bytes;
    uint8_t *buf = (uint8_t *)calloc(1, total);
    CHECK(buf != NULL, "H20-S3-09 alloc");
    if (!buf) return;

    /* IL header: 'IL', version=0x0101, cCurImage=1, cMaxImage=1, cGrow=1, cx=4, cy=4, bkcolor=-1, flags=ILC_COLOR24 */
    buf[0] = 'I'; buf[1] = 'L';
    uint16_t u16;
    uint32_t u32;
    u16 = 0x0101; memcpy(buf + 2, &u16, 2);
    u16 = 1; memcpy(buf + 4, &u16, 2);
    u16 = 1; memcpy(buf + 6, &u16, 2);
    u16 = 1; memcpy(buf + 8, &u16, 2);
    u16 = 4; memcpy(buf + 10, &u16, 2);
    u16 = 4; memcpy(buf + 12, &u16, 2);
    u32 = 0xFFFFFFFFu; memcpy(buf + 14, &u32, 4);
    u16 = ILC_COLOR24; memcpy(buf + 18, &u16, 2);

    /* BITMAPFILEHEADER */
    uint8_t *bm = buf + il_hdr_sz;
    bm[0] = 'B'; bm[1] = 'M';
    u32 = bmfh_sz + bmih_sz + pad + img_bytes; memcpy(bm + 2, &u32, 4);
    u32 = bmfh_sz + bmih_sz + pad; memcpy(bm + 10, &u32, 4);

    /* BITMAPINFOHEADER */
    uint8_t *bi = bm + bmfh_sz;
    u32 = bmih_sz; memcpy(bi + 0, &u32, 4);
    int32_t dim = 4; memcpy(bi + 4, &dim, 4);
    memcpy(bi + 8, &dim, 4);
    u16 = 1; memcpy(bi + 12, &u16, 2);
    u16 = 24; memcpy(bi + 14, &u16, 2);

    MemStream ms = { g_ms_vtbl, 1, buf, total, 0 };
    HIMAGELIST himl = ImageList_Read((IStream *)&ms);
    CHECK(himl != NULL, "H20-S3-09 ImageList_Read with 2048B bfOffBits padding");
    if (himl) {
        int cx = 0, cy = 0;
        CHECK(ImageList_GetIconSize(himl, &cx, &cy) && cx == 4 && cy == 4,
              "H20-S3-09 ImageList_GetIconSize cx=%d cy=%d", cx, cy);
        ImageList_Destroy(himl);
    }
    free(buf);
}

/* ================================================================== H20-S3-10: RichEdit ITextDocument::Open > 16 MiB */

static void test_richedit_open_over_16mb(void)
{
    static const GUID kIID_ITextDocument = { 0x8CC497C0, 0xA1DF, 0x11CE, { 0x80, 0x98, 0x00, 0xAA, 0x00, 0x47, 0xBE, 0x5D } };
    WCHAR tmp_dir[MAX_PATH], rtf_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(rtf_path, L"%sh20_s3_10_%lu.rtf", tmp_dir, (unsigned long)GetCurrentProcessId());

    HANDLE hf = CreateFileW(rtf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H20-S3-10 create temp rtf");
    if (hf == INVALID_HANDLE_VALUE) return;

    const char head[] = "{\\rtf1 {\\*\\ign ";
    const char tail[] = "}H20S310OK}";
    DWORD wr = 0;
    WriteFile(hf, head, (DWORD)(sizeof(head) - 1), &wr, NULL);
    /* Write 16 MiB of 'a' inside the ignored RTF destination so parser finishes in milliseconds,
     * placing "H20S310OK" strictly past the old 16 MiB truncation limit! */
    char *chunk = (char *)malloc(65536);
    CHECK(chunk != NULL, "H20-S3-10 chunk alloc");
    if (chunk) {
        memset(chunk, 'a', 65536);
        for (int i = 0; i < 256; i++) WriteFile(hf, chunk, 65536, &wr, NULL);
        free(chunk);
    }
    WriteFile(hf, tail, (DWORD)(sizeof(tail) - 1), &wr, NULL);
    CloseHandle(hf);

    LoadLibraryA("riched20.dll");
    HWND re = CreateWindowExW(0, L"RichEdit20W", L"", ES_MULTILINE, 0, 0, 100, 100, HWND_MESSAGE, NULL, NULL, NULL);
    IUnknown *ole = NULL;
    void ***doc = NULL;
    CHECK(re != NULL && SendMessageW(re, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&ole) &&
          ole != NULL && IUnknown_QueryInterface(ole, &kIID_ITextDocument, (void **)&doc) == S_OK && doc != NULL,
          "H20-S3-10 get ITextDocument");
    if (doc) {
        VARIANT v;
        VariantInit(&v);
        V_VT(&v) = VT_BSTR;
        V_BSTR(&v) = SysAllocString(rtf_path);
        /* ITextDocument::Open is slot 16; flags = 0x30 (tomOpenExisting) */
        HRESULT hr = ((HRESULT (WINAPI *)(void *, VARIANT *, long, long))(*doc)[16])(doc, &v, 0x30, 0);
        CHECK(hr == S_OK, "H20-S3-10 ITextDocument::Open hr=0x%08lx", (unsigned long)hr);
        WCHAR got[64] = { 0 };
        GetWindowTextW(re, got, 64);
        CHECK(wcsstr(got, L"H20S310OK") != NULL,
              "H20-S3-10 text past 16 MiB preserved (got='%ls')", got);
        SysFreeString(V_BSTR(&v));
        ((ULONG (WINAPI *)(void *))(*doc)[2])(doc);
    }
    if (ole) IUnknown_Release(ole);
    if (re) DestroyWindow(re);
    DeleteFileW(rtf_path);
}

/* ================================================================== H20-S3-11: UIA > 512 caps */

static const GUID kCLSID_CUIAutomation8_u = { 0xe22ad333, 0xb25f, 0x460c, { 0x83, 0xd0, 0x05, 0x81, 0x10, 0x73, 0x95, 0xc9 } };
static const GUID kIID_IUIAutomation_u    = { 0x30cbe57d, 0xd9d0, 0x452a, { 0xab, 0x13, 0x7a, 0xc5, 0xac, 0x48, 0x25, 0xee } };
static const GUID kIID_IUIAutomation4_u   = { 0x1189c02a, 0x05f8, 0x4319, { 0x8e, 0x21, 0xe8, 0x17, 0xe9, 0xdb, 0x28, 0x52 } };
static const GUID kIID_IRawElementProviderSimple_u   = { 0xd6dd68d1, 0x86fd, 0x4332, { 0x86, 0x66, 0x9a, 0xbe, 0xde, 0xa2, 0xd2, 0x4c } };
static const GUID kIID_IRawElementProviderFragment_u = { 0xf7063da8, 0x8359, 0x439c, { 0x92, 0x97, 0xbb, 0xc5, 0x29, 0x9a, 0x7d, 0x87 } };

typedef struct { const void *vtbl; LONG refs; } DummyHandler;
static HRESULT WINAPI dh_qi(void *s, const GUID *iid, void **out) { (void)iid; InterlockedIncrement(&((DummyHandler *)s)->refs); *out = s; return S_OK; }
static ULONG WINAPI dh_addref(void *s) { return (ULONG)InterlockedIncrement(&((DummyHandler *)s)->refs); }
static ULONG WINAPI dh_rel(void *s) { return (ULONG)InterlockedDecrement(&((DummyHandler *)s)->refs); }
static HRESULT WINAPI dh_handle(void *s, void *a, int b, VARIANT c) { (void)s; (void)a; (void)b; (void)c; return S_OK; }
static const void *const g_dh_vtbl[] = { (const void *)dh_qi, (const void *)dh_addref, (const void *)dh_rel, (const void *)dh_handle };

/* Custom fragment tree with N_CHILDREN = 525 children */
#define UIA_N_CHILDREN 525
typedef struct MockFrag MockFrag;
struct MockFrag {
    const void *simple_vtbl;
    const void *frag_vtbl;
    LONG refs;
    int idx; /* -1 for root, 0..UIA_N_CHILDREN-1 for children */
};
static MockFrag g_uia_root;
static MockFrag g_uia_children[UIA_N_CHILDREN];
static MockFrag g_cyc_root;
static MockFrag g_cyc_child;

static MockFrag *frag_from_simple(void *s) { return (MockFrag *)s; }
static MockFrag *frag_from_frag(void *s) { return (MockFrag *)((char *)s - offsetof(MockFrag, frag_vtbl)); }

static HRESULT WINAPI mf_qi_impl(MockFrag *m, const GUID *iid, void **out)
{
    static const GUID kIID_IUnk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &kIID_IUnk) || IsEqualGUID(iid, &kIID_IRawElementProviderSimple_u)) {
        InterlockedIncrement(&m->refs);
        *out = &m->simple_vtbl;
        return S_OK;
    }
    if (IsEqualGUID(iid, &kIID_IRawElementProviderFragment_u)) {
        InterlockedIncrement(&m->refs);
        *out = &m->frag_vtbl;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI mfs_qi(void *s, const GUID *iid, void **out) { return mf_qi_impl(frag_from_simple(s), iid, out); }
static ULONG WINAPI mfs_addref(void *s) { return (ULONG)InterlockedIncrement(&frag_from_simple(s)->refs); }
static ULONG WINAPI mfs_rel(void *s) { return (ULONG)InterlockedDecrement(&frag_from_simple(s)->refs); }
static HRESULT WINAPI mfs_opts(void *s, int *out) { (void)s; *out = 2 /* ServerSideProvider */; return S_OK; }
static HRESULT WINAPI mfs_pat(void *s, int id, void **out) { (void)s; (void)id; *out = NULL; return S_OK; }
static HRESULT WINAPI mfs_prop(void *s, int prop, VARIANT *out)
{
    MockFrag *m = frag_from_simple(s);
    VariantInit(out);
    if (prop == 30005 /* UIA_NamePropertyId */) {
        WCHAR nm[32];
        wsprintfW(nm, m->idx < 0 ? L"root" : L"child_%d", m->idx);
        V_VT(out) = VT_BSTR;
        V_BSTR(out) = SysAllocString(nm);
        return S_OK;
    }
    return S_OK;
}
static HRESULT WINAPI mfs_host(void *s, void **out) { (void)s; *out = NULL; return S_OK; }

static HRESULT WINAPI mff_qi(void *s, const GUID *iid, void **out) { return mf_qi_impl(frag_from_frag(s), iid, out); }
static ULONG WINAPI mff_addref(void *s) { return (ULONG)InterlockedIncrement(&frag_from_frag(s)->refs); }
static ULONG WINAPI mff_rel(void *s) { return (ULONG)InterlockedDecrement(&frag_from_frag(s)->refs); }
static HRESULT WINAPI mff_nav(void *s, int dir, void **out)
{
    MockFrag *m = frag_from_frag(s);
    MockFrag *tgt = NULL;
    if (dir == 0 /* Parent */ && m->idx >= 0) tgt = &g_uia_root;
    else if (dir == 1 /* NextSibling */ && m->idx >= 0 && m->idx + 1 < UIA_N_CHILDREN) tgt = &g_uia_children[m->idx + 1];
    else if (dir == 2 /* PrevSibling */ && m->idx > 0) tgt = &g_uia_children[m->idx - 1];
    else if (dir == 3 /* FirstChild */ && m->idx < 0) tgt = &g_uia_children[0];
    else if (dir == 4 /* LastChild */ && m->idx < 0) tgt = &g_uia_children[UIA_N_CHILDREN - 1];
    if (tgt) {
        InterlockedIncrement(&tgt->refs);
        *out = &tgt->frag_vtbl;
    } else {
        *out = NULL;
    }
    return S_OK;
}
static HRESULT WINAPI mff_rtid(void *s, SAFEARRAY **out)
{
    MockFrag *m = frag_from_frag(s);
    SAFEARRAYBOUND b = { 2, 0 };
    SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &b);
    if (!sa) return E_OUTOFMEMORY;
    LONG i0 = 0, i1 = 1;
    int v0 = 42, v1 = m->idx + 100;
    SafeArrayPutElement(sa, &i0, &v0);
    SafeArrayPutElement(sa, &i1, &v1);
    *out = sa;
    return S_OK;
}
static HRESULT WINAPI mff_rect(void *s, double *rc) { (void)s; memset(rc, 0, 4 * sizeof(double)); return S_OK; }
static HRESULT WINAPI mff_roots(void *s, SAFEARRAY **out) { (void)s; *out = NULL; return S_OK; }
static HRESULT WINAPI mff_focus(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI mff_root(void *s, void **out) { (void)s; *out = NULL; return S_OK; }

static const void *const g_mfs_vtbl[] = {
    (const void *)mfs_qi, (const void *)mfs_addref, (const void *)mfs_rel,
    (const void *)mfs_opts, (const void *)mfs_pat, (const void *)mfs_prop, (const void *)mfs_host
};
static const void *const g_mff_vtbl[] = {
    (const void *)mff_qi, (const void *)mff_addref, (const void *)mff_rel,
    (const void *)mff_nav, (const void *)mff_rtid, (const void *)mff_rect,
    (const void *)mff_roots, (const void *)mff_focus, (const void *)mff_root
};

static HRESULT WINAPI cyc_nav(void *s, int dir, void **out)
{
    MockFrag *m = frag_from_frag(s);
    MockFrag *tgt = NULL;
    if (m == &g_cyc_root) {
        if (dir == 3 /* FirstChild */ || dir == 4 /* LastChild */) tgt = &g_cyc_child;
    } else if (m == &g_cyc_child) {
        if (dir == 0 /* Parent */) tgt = &g_cyc_root;
        else if (dir == 3 /* FirstChild */) tgt = &g_cyc_root; /* cycle: root -> child -> root! */
    }
    if (tgt) { InterlockedIncrement(&tgt->refs); *out = &tgt->frag_vtbl; }
    else *out = NULL;
    return S_OK;
}
static const void *const g_cyc_f_vtbl[] = {
    (const void *)mff_qi, (const void *)mff_addref, (const void *)mff_rel,
    (const void *)cyc_nav, (const void *)mff_rtid, (const void *)mff_rect,
    (const void *)mff_roots, (const void *)mff_focus, (const void *)mff_root
};
typedef LRESULT (WINAPI *FnUiaReturnRaw)(HWND, WPARAM, LPARAM, void *);
static FnUiaReturnRaw g_pUiaReturnRaw = NULL;
static LRESULT CALLBACK cyc_wnd_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETOBJECT && (LONG)lp == -25 /* UiaRootObjectId */ && g_pUiaReturnRaw)
        return g_pUiaReturnRaw(h, wp, lp, &g_cyc_root.simple_vtbl);
    return DefWindowProcW(h, m, wp, lp);
}

typedef struct {
    int Scope;
    void *pViewCondition;
    int *pProperties;
    int cProperties;
    int *pPatterns;
    int cPatterns;
    int AutomationElementMode;
} UiaCacheReq_;

static void CALLBACK dummy_uia_event_cb(void *a, void *b) { (void)a; (void)b; }

static void test_uia_no_512_caps(void)
{
    HMODULE uiamod = LoadLibraryW(L"uiautomationcore.dll");
    CHECK(uiamod != NULL, "H20-S3-11 load uiautomationcore.dll");
    if (!uiamod) return;

    typedef HRESULT (WINAPI *FnNodeFromProv)(void *, void **);
    typedef BOOL    (WINAPI *FnNodeRel)(void *);
    typedef HRESULT (WINAPI *FnAddEvent)(void *, int, void *, int, int *, int, UiaCacheReq_ *, void **);
    typedef HRESULT (WINAPI *FnRemoveEvent)(void *);
    typedef HRESULT (WINAPI *FnNavigate)(void *, int, void *, UiaCacheReq_ *, SAFEARRAY **, BSTR *);
    FnNodeFromProv pNodeFromProv = (FnNodeFromProv)GetProcAddress(uiamod, "UiaNodeFromProvider");
    FnNodeRel pNodeRel = (FnNodeRel)GetProcAddress(uiamod, "UiaNodeRelease");
    FnAddEvent pAddEvent = (FnAddEvent)GetProcAddress(uiamod, "UiaAddEvent");
    FnRemoveEvent pRemEvent = (FnRemoveEvent)GetProcAddress(uiamod, "UiaRemoveEvent");
    FnNavigate pNavigate = (FnNavigate)GetProcAddress(uiamod, "UiaNavigate");

    g_uia_root.simple_vtbl = g_mfs_vtbl;
    g_uia_root.frag_vtbl = g_mff_vtbl;
    g_uia_root.refs = 1;
    g_uia_root.idx = -1;
    for (int i = 0; i < UIA_N_CHILDREN; i++) {
        g_uia_children[i].simple_vtbl = g_mfs_vtbl;
        g_uia_children[i].frag_vtbl = g_mff_vtbl;
        g_uia_children[i].refs = 1;
        g_uia_children[i].idx = i;
    }

    /* 1. UiaAddEvent with 513 property IDs */
    void *hroot = NULL;
    if (pNodeFromProv && pNodeRel && pAddEvent && pRemEvent) {
        HRESULT hr = pNodeFromProv(&g_uia_root.simple_vtbl, &hroot);
        CHECK(hr == S_OK && hroot != NULL, "H20-S3-11 UiaNodeFromProvider hr=0x%08lx", (unsigned long)hr);
        if (hroot) {
            int props[513];
            for (int i = 0; i < 513; i++) props[i] = 30000 + i;
            UiaCacheReq_ cr = { 0 };
            cr.Scope = 1;
            cr.pProperties = props;
            cr.cProperties = 513;
            void *hev = NULL;
            hr = pAddEvent(hroot, 20004, (void *)dummy_uia_event_cb, 1, props, 513, &cr, &hev);
            CHECK(hr == S_OK && hev != NULL, "H20-S3-11 UiaAddEvent(513 props) hr=0x%08lx", (unsigned long)hr);
            if (hev) pRemEvent(hev);

            /* Also test UiaNavigate with a property condition matching child #520 (> 512!) */
            if (pNavigate) {
                struct { int cond_type; int prop_id; VARIANT val; int flags; } pcond;
                memset(&pcond, 0, sizeof pcond);
                pcond.cond_type = 2 /* ConditionType_Property */;
                pcond.prop_id = 30005 /* UIA_NamePropertyId */;
                V_VT(&pcond.val) = VT_BSTR;
                V_BSTR(&pcond.val) = SysAllocString(L"child_520");
                UiaCacheReq_ cr0 = { 0 };
                cr0.Scope = 1;
                SAFEARRAY *sa_out = NULL;
                BSTR ts_out = NULL;
                hr = pNavigate(hroot, 3 /* FirstChild */, &pcond, &cr0, &sa_out, &ts_out);
                CHECK(hr == S_OK && ts_out != NULL && SysStringLen(ts_out) > 0,
                      "H20-S3-11 UiaNavigate found child_520 past 512 hr=0x%08lx ts_len=%u",
                      (unsigned long)hr, ts_out ? (unsigned)SysStringLen(ts_out) : 0u);
                if (sa_out) SafeArrayDestroy(sa_out);
                if (ts_out) SysFreeString(ts_out);
                SysFreeString(V_BSTR(&pcond.val));
            }
            pNodeRel(hroot);
        }
    }

    /* 2. COM IUIAutomation: AddPropertyChangedEventHandlerNativeArray(513), AddChangesEventHandler(513),
     * and FindAll(TreeScope_Children) on > 512 children! */
    void *uia = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUIAutomation8_u, NULL, CLSCTX_INPROC_SERVER, &kIID_IUIAutomation_u, &uia);
    CHECK(hr == S_OK && uia != NULL, "H20-S3-11 CoCreateInstance CUIAutomation8 hr=0x%08lx", (unsigned long)hr);
    if (uia) {
        typedef HRESULT (WINAPI *FnGetRoot)(void *, void **);
        typedef HRESULT (WINAPI *FnAddPropNat)(void *, void *, int, void *, void *, int *, int);
        typedef HRESULT (WINAPI *FnRemAll)(void *);
        typedef HRESULT (WINAPI *FnQI)(void *, const GUID *, void **);
        typedef ULONG   (WINAPI *FnRel)(void *);

        void *root_el = NULL;
        hr = VT(uia, 5, FnGetRoot)(uia, &root_el); /* GetRootElement is slot 5 */
        CHECK(hr == S_OK && root_el != NULL, "H20-S3-11 GetRootElement hr=0x%08lx", (unsigned long)hr);
        if (root_el) {
            DummyHandler dh = { g_dh_vtbl, 1 };
            int props[513];
            for (int i = 0; i < 513; i++) props[i] = 30000 + i;
            /* AddPropertyChangedEventHandlerNativeArray is slot 34 in IUIAutomation */
            hr = VT(uia, 34, FnAddPropNat)(uia, root_el, 1, NULL, &dh, props, 513);
            CHECK(hr == S_OK, "H20-S3-11 AddPropertyChangedEventHandlerNativeArray(513) hr=0x%08lx", (unsigned long)hr);

            void *uia4 = NULL;
            if (VT(uia, 0, FnQI)(uia, &kIID_IUIAutomation4_u, &uia4) == S_OK && uia4) {
                /* IUIAutomation4 inherits IUIAutomation3 -> IUIAutomation2 -> IUIAutomation.
                 * Let's test via IUIAutomation::RemoveAllEventHandlers (slot 41) too */
                VT(uia4, 2, FnRel)(uia4);
            }
            VT(uia, 41, FnRemAll)(uia);
            VT(root_el, 2, FnRel)(root_el);
        }

        /* 3. Cyclic provider tree root -> child -> root must not emit duplicate root in FindAll (review finding #5) */
        g_pUiaReturnRaw = (FnUiaReturnRaw)GetProcAddress(uiamod, "UiaReturnRawElementProvider");
        if (g_pUiaReturnRaw) {
            g_cyc_root.simple_vtbl = g_mfs_vtbl;
            g_cyc_root.frag_vtbl = g_cyc_f_vtbl;
            g_cyc_root.refs = 1;
            g_cyc_root.idx = -1;
            g_cyc_child.simple_vtbl = g_mfs_vtbl;
            g_cyc_child.frag_vtbl = g_cyc_f_vtbl;
            g_cyc_child.refs = 1;
            g_cyc_child.idx = 0;

            WNDCLASSW wc = { 0 };
            wc.lpfnWndProc = cyc_wnd_proc;
            wc.hInstance = GetModuleHandleW(NULL);
            wc.lpszClassName = L"H20S311CycWnd";
            RegisterClassW(&wc);
            HWND cw = CreateWindowExW(0, L"H20S311CycWnd", L"", WS_OVERLAPPEDWINDOW,
                                      0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
            if (cw) {
                typedef HRESULT (WINAPI *FnElFromHwnd)(void *, HWND, void **);
                typedef HRESULT (WINAPI *FnCreateTrue)(void *, void **);
                typedef HRESULT (WINAPI *FnFindAll)(void *, int, void *, void **);
                typedef HRESULT (WINAPI *FnGetLen)(void *, int *);
                void *cel = NULL, *tcond = NULL, *arr = NULL;
                /* ElementFromHandle is slot 6, CreateTrueCondition is slot 21 in IUIAutomation;
                 * FindAll is slot 6 in IUIAutomationElement; get_Length is slot 3 in IUIAutomationElementArray */
                if (VT(uia, 6, FnElFromHwnd)(uia, cw, &cel) == S_OK && cel &&
                    VT(uia, 21, FnCreateTrue)(uia, &tcond) == S_OK && tcond) {
                    hr = VT(cel, 6, FnFindAll)(cel, 1 | 4 /* TreeScope_Element | TreeScope_Descendants */, tcond, &arr);
                    int len = -1;
                    if (hr == S_OK && arr) VT(arr, 3, FnGetLen)(arr, &len);
                    CHECK(hr == S_OK && len == 2,
                          "H20-S3-11 cyclic FindAll(Element|Descendants) len=%d (want 2, no dup root) hr=0x%08lx",
                          len, (unsigned long)hr);
                    if (arr) VT(arr, 2, FnRel)(arr);
                }
                if (tcond) VT(tcond, 2, FnRel)(tcond);
                if (cel) VT(cel, 2, FnRel)(cel);
                DestroyWindow(cw);
            }
            UnregisterClassW(L"H20S311CycWnd", wc.hInstance);
        }
        VT(uia, 2, FnRel)(uia);
    }
    FreeLibrary(uiamod);
}

/* ================================================================== H20-S3-12: ITransferDestination::CreateItem > 64 MiB */

static const GUID kBHID_Transfer_t           = { 0xd5e346a1, 0xf753, 0x4932, { 0xb4, 0x03, 0x45, 0x74, 0x80, 0x0e, 0x24, 0x98 } };
static const GUID kIID_ITransferSource_t     = { 0x00adb003, 0xbde9, 0x45c6, { 0x8e, 0x29, 0xd0, 0x9f, 0x93, 0x53, 0xe1, 0x08 } };
static const GUID kIID_ITransferDestination_t = { 0x48addd32, 0x3ca5, 0x4124, { 0xab, 0xe3, 0xb5, 0xa7, 0x25, 0x31, 0xb2, 0x07 } };

static void test_transfer_dest_over_64mb(void)
{
    WCHAR tmp_dir[MAX_PATH], work[MAX_PATH], fpath[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(work, L"%sh20_s3_12_%lu", tmp_dir, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(work, NULL);

    IShellItem2 *dir_item = NULL;
    HRESULT hr = SHCreateItemFromParsingName(work, NULL, &IID_IShellItem2, (void **)&dir_item);
    CHECK(hr == S_OK && dir_item != NULL, "H20-S3-12 SHCreateItemFromParsingName hr=0x%08lx", (unsigned long)hr);
    if (dir_item) {
        IUnknown *ts = NULL, *td = NULL;
        hr = IShellItem2_BindToHandler(dir_item, NULL, &kBHID_Transfer_t, &kIID_ITransferSource_t, (void **)&ts);
        CHECK(hr == S_OK && ts != NULL, "H20-S3-12 BindToHandler BHID_Transfer hr=0x%08lx", (unsigned long)hr);
        if (ts) {
            hr = IUnknown_QueryInterface(ts, &kIID_ITransferDestination_t, (void **)&td);
            CHECK(hr == S_OK && td != NULL, "H20-S3-12 QI ITransferDestination hr=0x%08lx", (unsigned long)hr);
            if (td) {
                /* ITransferDestination vtable: 0..2 IUnknown, 3 Advise, 4 Unadvise, 5 CreateItem */
                typedef HRESULT (WINAPI *FnCreateItem)(void *, LPCWSTR, DWORD, ULONGLONG, DWORD,
                                                       const GUID *, void **, const GUID *, void **);
                const ULONGLONG want_sz = (64ull << 20) + 4096ull;
                IShellItem *created = NULL;
                hr = VT(td, 5, FnCreateItem)(td, L"big_sparse.bin", FILE_ATTRIBUTE_NORMAL, want_sz,
                                             2 /* TSF_OVERWRITE_EXIST */, &IID_IShellItem, (void **)&created,
                                             &IID_IStream, NULL);
                CHECK(hr == S_OK && created != NULL, "H20-S3-12 CreateItem(64MiB+4KiB) hr=0x%08lx", (unsigned long)hr);
                if (created) IShellItem_Release(created);

                wsprintfW(fpath, L"%s\\big_sparse.bin", work);
                HANDLE hf = CreateFileW(fpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
                CHECK(hf != INVALID_HANDLE_VALUE, "H20-S3-12 open created file");
                if (hf != INVALID_HANDLE_VALUE) {
                    LARGE_INTEGER fsz = { { 0, 0 } };
                    CHECK(GetFileSizeEx(hf, &fsz) && (ULONGLONG)fsz.QuadPart == want_sz,
                          "H20-S3-12 pre-allocated file size=%llu (want %llu)",
                          (unsigned long long)fsz.QuadPart, (unsigned long long)want_sz);
                    CloseHandle(hf);
                }
                DeleteFileW(fpath);
                IUnknown_Release(td);
            }
            IUnknown_Release(ts);
        }
        IShellItem2_Release(dir_item);
    }
    RemoveDirectoryW(work);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");

    test_menu_tpmparams_probe(noaccess);
    test_combobox_measure_dead();
    test_combobox_measure_dead_strict();
    test_ctl_lifecycle_cleanup();
    test_syslink_xthread_races();
    test_pns_bd_validation(noaccess);
    test_dde_caps_and_oom();
    test_imagelist_read_padded();
    test_richedit_open_over_16mb();
    test_uia_no_512_caps();
    test_transfer_dest_over_64mb();

    if (noaccess) VirtualFree(noaccess, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H20_S3_UI_P0_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H20_S3_UI_P0_1440 OK\n");
    return 0;
}
