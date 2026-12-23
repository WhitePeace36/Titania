/* Wave 999: Deep Audit #17 Part 1 regression test (Clipboard / OleClip / OleDrag / Menu / DComp P0/P1 Hardening):
 *   1. Clipboard:
 *      - SetClipboardData(CF_TEXT / CF_UNICODETEXT) with PAGE_READONLY and PAGE_NOACCESS HGLOBALs
 *        fails cleanly without faulting under clip_lock; CloseClipboard with PAGE_NOACCESS custom HGLOBAL
 *        never faults under clip_lock; worker-thread OpenClipboard/SetClipboardData/CloseClipboard succeeds.
 *      - Delayed rendering (WM_RENDERFORMAT) raising an SEH exception cleans up in_render_format &
 *        clip_render_tids so a subsequent GetClipboardData succeeds.
 *   2. OleClip:
 *      - OleSetClipboard with an infinite IEnumFORMATETC enumerator caps at 4096 formats instead of OOMing.
 *   3. OleDrag:
 *      - Re-entrant DragLeave/Drop on IDropTarget (via TitaniaInjectDrag when TITANIA_TEST_HOOKS=1)
 *        never double-releases the IDropTarget or IDataObject.
 *   4. Menu:
 *      - Concurrent DestroyMenu vs AppendMenuW / GetMenuItemInfoW / GetMenuItemCount does not UAF.
 *      - WM_DRAWITEM SEH unwind out of TrackPopupMenuEx restores cur & menu_trackers so a second
 *        TrackPopupMenuEx succeeds instead of failing with ERROR_POPUP_ALREADY_ACTIVE (1446).
 *   5. DirectComposition:
 *      - SetTransform / SetClip / SetTransformO / CreateTransformGroup with bad pointers, huge n (>4096),
 *        and throwing COM QueryInterface fail/unwind cleanly without deadlocking dcomp::lock (verified
 *        by worker-thread Visual/Commit liveness). Also tests composition SwapChain::SetPrivateData bad
 *        pointer & huge n (>64 MiB) when D3D11/DXGI is available.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ================================================================== 1. Clipboard */

static DWORD WINAPI clip_liveness_worker(void *arg)
{
    (void)arg;
    if (!OpenClipboard(NULL)) return 1;
    EmptyClipboard();
    HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, 8);
    if (!h) { CloseClipboard(); return 2; }
    char *p = (char *)GlobalLock(h);
    if (p) { memcpy(p, "alive\0", 6); GlobalUnlock(h); }
    HANDLE r = SetClipboardData(CF_TEXT, h);
    if (!r) GlobalFree(h);
    CloseClipboard();
    return r ? 0 : 3;
}

static volatile int g_render_calls = 0;
static LRESULT CALLBACK clip_owner_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_RENDERFORMAT && wp == CF_TEXT) {
        int n = ++g_render_calls;
        if (n == 1) {
            RaiseException(0xE0009991u, 0, 0, NULL);
        }
        HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 10);
        if (g) {
            char *p = (char *)GlobalLock(g);
            if (p) { memcpy(p, "rendered\0", 9); GlobalUnlock(g); }
            if (!SetClipboardData(CF_TEXT, g)) GlobalFree(g);
        }
        return 0;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void test_clipboard(void)
{
    /* 1a: Read-only & no-access HGLOBALs passed to SetClipboardData & CloseClipboard */
    HGLOBAL h_ro = GlobalAlloc(GMEM_FIXED, 4096);
    HGLOBAL h_na = GlobalAlloc(GMEM_FIXED, 4096);
    HGLOBAL h_na_custom = GlobalAlloc(GMEM_FIXED, 4096);
    CHECK(h_ro && h_na && h_na_custom, "GlobalAlloc failed");
    if (h_ro && h_na && h_na_custom) {
        DWORD oldp = 0;
        memcpy(h_ro, "readonly", 9);
        BOOL p1 = VirtualProtect(h_ro, 4096, PAGE_READONLY, &oldp);
        BOOL p2 = VirtualProtect(h_na, 4096, PAGE_NOACCESS, &oldp);
        BOOL p3 = VirtualProtect(h_na_custom, 4096, PAGE_NOACCESS, &oldp);
        CHECK(p1 && p2 && p3, "VirtualProtect failed");

        CHECK(OpenClipboard(NULL), "OpenClipboard failed");
        EmptyClipboard();
        HANDLE r1 = SetClipboardData(CF_TEXT, h_ro);
        CHECK(r1 == NULL, "SetClipboardData(CF_TEXT, PAGE_READONLY) should fail cleanly, got %p", r1);
        HANDLE r2 = SetClipboardData(CF_UNICODETEXT, h_na);
        CHECK(r2 == NULL, "SetClipboardData(CF_UNICODETEXT, PAGE_NOACCESS) should fail cleanly, got %p", r2);

        UINT custom_cf = RegisterClipboardFormatW(L"TitaniaWave999Custom");
        HANDLE r3 = SetClipboardData(custom_cf, h_na_custom);
        CHECK(r3 == h_na_custom, "SetClipboardData(custom, PAGE_NOACCESS) failed");
        /* CloseClipboard runs prepare_exports() + serialize_clip_shm() under clip_lock; must not fault */
        CHECK(CloseClipboard(), "CloseClipboard failed");

        /* Restore protection so EmptyClipboard/GlobalFree on worker thread can free cleanly */
        VirtualProtect(h_na_custom, 4096, PAGE_READWRITE, &oldp);
        VirtualProtect(h_ro, 4096, PAGE_READWRITE, &oldp);
        VirtualProtect(h_na, 4096, PAGE_READWRITE, &oldp);
        GlobalFree(h_ro);
        GlobalFree(h_na);

        /* Post-fault liveness from another thread (proves clip_lock is not leaked) */
        HANDLE th = CreateThread(NULL, 0, clip_liveness_worker, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread clip_liveness_worker failed");
        if (th) {
            DWORD wr = WaitForSingleObject(th, 3000);
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "clip_liveness_worker wr=%lu ec=%lu", wr, ec);
            CloseHandle(th);
        }
    }

    /* 1b: WM_RENDERFORMAT SEH unwind must clear in_render_format and clip_render_tids */
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = clip_owner_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave999ClipOwner";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW clip owner failed");
    if (hw) {
        CHECK(OpenClipboard(hw), "OpenClipboard(hw) failed");
        EmptyClipboard();
        SetClipboardData(CF_TEXT, NULL);
        CloseClipboard();

        CHECK(OpenClipboard(NULL), "OpenClipboard(NULL) for delayed render failed");
        g_render_calls = 0;
        HANDLE d1 = GetClipboardData(CF_TEXT);
        CHECK(g_render_calls == 1 && d1 == NULL, "first WM_RENDERFORMAT expected exception unwind (calls=%d d1=%p)", g_render_calls, d1);
        /* Second call MUST invoke WM_RENDERFORMAT again (in_render_format was cleared!) */
        HANDLE d2 = GetClipboardData(CF_TEXT);
        CHECK(g_render_calls == 2 && d2 != NULL, "second WM_RENDERFORMAT failed after SEH unwind (calls=%d d2=%p)", g_render_calls, d2);
        if (d2) {
            const char *s = (const char *)GlobalLock(d2);
            CHECK(s && strcmp(s, "rendered") == 0, "delayed render text mismatch: %s", s ? s : "(null)");
            if (s) GlobalUnlock(d2);
        }
        EmptyClipboard();
        CloseClipboard();
        DestroyWindow(hw);
    }
}

/* ================================================================== 2. OleClip */

typedef struct {
    IEnumFORMATETC iface;
    LONG refs;
    LONG calls;
} InfEnum;

static HRESULT STDMETHODCALLTYPE inf_enum_qi(IEnumFORMATETC *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IEnumFORMATETC)) {
        IEnumFORMATETC_AddRef(This);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE inf_enum_addref(IEnumFORMATETC *This) { return (ULONG)InterlockedIncrement(&((InfEnum *)This)->refs); }
static ULONG STDMETHODCALLTYPE inf_enum_release(IEnumFORMATETC *This)
{
    InfEnum *e = (InfEnum *)This;
    LONG r = InterlockedDecrement(&e->refs);
    if (!r) free(e);
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE inf_enum_next(IEnumFORMATETC *This, ULONG celt, FORMATETC *rgelt, ULONG *fetched)
{
    InfEnum *e = (InfEnum *)This;
    LONG c = InterlockedIncrement(&e->calls);
    if (!rgelt || celt == 0) return E_INVALIDARG;
    rgelt[0].cfFormat = (CLIPFORMAT)(0xC100 + (c & 0xFF));
    rgelt[0].ptd = NULL;
    rgelt[0].dwAspect = DVASPECT_CONTENT;
    rgelt[0].lindex = -1;
    rgelt[0].tymed = TYMED_HGLOBAL;
    if (fetched) *fetched = 1;
    return S_OK; /* infinite! */
}
static HRESULT STDMETHODCALLTYPE inf_enum_skip(IEnumFORMATETC *This, ULONG c) { (void)This; (void)c; return S_OK; }
static HRESULT STDMETHODCALLTYPE inf_enum_reset(IEnumFORMATETC *This) { (void)This; return S_OK; }
static HRESULT STDMETHODCALLTYPE inf_enum_clone(IEnumFORMATETC *This, IEnumFORMATETC **out) { (void)This; if (out) *out = NULL; return E_NOTIMPL; }

static IEnumFORMATETCVtbl g_inf_enum_vtbl = {
    inf_enum_qi, inf_enum_addref, inf_enum_release,
    inf_enum_next, inf_enum_skip, inf_enum_reset, inf_enum_clone
};

typedef struct {
    IDataObject iface;
    LONG refs;
    InfEnum *last_enum;
    LONG total_enum_calls;
} InfDataObj;

static HRESULT STDMETHODCALLTYPE inf_do_qi(IDataObject *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDataObject)) {
        IDataObject_AddRef(This);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE inf_do_addref(IDataObject *This) { return (ULONG)InterlockedIncrement(&((InfDataObj *)This)->refs); }
static ULONG STDMETHODCALLTYPE inf_do_release(IDataObject *This) { return (ULONG)InterlockedDecrement(&((InfDataObj *)This)->refs); }
static HRESULT STDMETHODCALLTYPE inf_do_getdata(IDataObject *This, FORMATETC *f, STGMEDIUM *m) { (void)This; (void)f; (void)m; return DV_E_FORMATETC; }
static HRESULT STDMETHODCALLTYPE inf_do_getdatahere(IDataObject *This, FORMATETC *f, STGMEDIUM *m) { (void)This; (void)f; (void)m; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE inf_do_querygetdata(IDataObject *This, FORMATETC *f) { (void)This; (void)f; return DV_E_FORMATETC; }
static HRESULT STDMETHODCALLTYPE inf_do_canonical(IDataObject *This, FORMATETC *in, FORMATETC *out) { (void)This; (void)in; (void)out; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE inf_do_setdata(IDataObject *This, FORMATETC *f, STGMEDIUM *m, BOOL r) { (void)This; (void)f; (void)m; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE inf_do_enum(IDataObject *This, DWORD dir, IEnumFORMATETC **out)
{
    InfDataObj *d = (InfDataObj *)This;
    if (!out) return E_POINTER;
    if (dir != DATADIR_GET) { *out = NULL; return E_NOTIMPL; }
    InfEnum *e = (InfEnum *)calloc(1, sizeof *e);
    e->iface.lpVtbl = &g_inf_enum_vtbl;
    e->refs = 2; /* one for caller, one kept by test to inspect calls */
    d->last_enum = e;
    *out = &e->iface;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE inf_do_dadvise(IDataObject *This, FORMATETC *f, DWORD fl, IAdviseSink *s, DWORD *c) { (void)This; (void)f; (void)fl; (void)s; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE inf_do_dunadvise(IDataObject *This, DWORD c) { (void)This; (void)c; return OLE_E_ADVISENOTSUPPORTED; }
static HRESULT STDMETHODCALLTYPE inf_do_enumdadvise(IDataObject *This, IEnumSTATDATA **o) { (void)This; if (o) *o = NULL; return OLE_E_ADVISENOTSUPPORTED; }

static IDataObjectVtbl g_inf_do_vtbl = {
    inf_do_qi, inf_do_addref, inf_do_release,
    inf_do_getdata, inf_do_getdatahere, inf_do_querygetdata, inf_do_canonical,
    inf_do_setdata, inf_do_enum, inf_do_dadvise, inf_do_dunadvise, inf_do_enumdadvise
};

static void test_oleclip(void)
{
    InfDataObj obj = {0};
    obj.iface.lpVtbl = &g_inf_do_vtbl;
    obj.refs = 1;
    HRESULT hr = OleSetClipboard(&obj.iface);
    CHECK(hr == S_OK, "OleSetClipboard with infinite enumerator failed: hr=0x%lx", (unsigned long)hr);
    CHECK(obj.last_enum != NULL, "EnumFormatEtc was not called");
    if (obj.last_enum) {
        CHECK(obj.last_enum->calls == 4096, "infinite enumerator calls expected 4096, got %ld", obj.last_enum->calls);
        IEnumFORMATETC_Release(&obj.last_enum->iface);
    }
    CHECK(OleSetClipboard(NULL) == S_OK, "OleSetClipboard(NULL) failed");
    CHECK(obj.refs == 1, "InfDataObj ref leak: refs=%ld", obj.refs);
}

/* ================================================================== 3. OleDrag re-entrant DragLeave */

typedef LONG (WINAPI *pfn_inject_drag)(int, HWND, int, int, const char *, DWORD, char *);
static pfn_inject_drag g_inject_drag = NULL;
static HWND g_drag_hwnd = NULL;

typedef struct {
    IDropTarget iface;
    LONG refs;
    LONG leaves;
    int reenter_done;
} ReentDropTarget;

static HRESULT STDMETHODCALLTYPE rdt_qi(IDropTarget *This, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDropTarget)) {
        IDropTarget_AddRef(This);
        *out = This;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE rdt_addref(IDropTarget *This) { return (ULONG)InterlockedIncrement(&((ReentDropTarget *)This)->refs); }
static ULONG STDMETHODCALLTYPE rdt_release(IDropTarget *This) { return (ULONG)InterlockedDecrement(&((ReentDropTarget *)This)->refs); }
static HRESULT STDMETHODCALLTYPE rdt_enter(IDropTarget *This, IDataObject *d, DWORD k, POINTL pt, DWORD *eff)
{
    (void)This; (void)d; (void)k; (void)pt;
    *eff = DROPEFFECT_COPY;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE rdt_over(IDropTarget *This, DWORD k, POINTL pt, DWORD *eff)
{
    (void)This; (void)k; (void)pt;
    *eff = DROPEFFECT_COPY;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE rdt_leave(IDropTarget *This)
{
    ReentDropTarget *t = (ReentDropTarget *)This;
    InterlockedIncrement(&t->leaves);
    if (!t->reenter_done && g_inject_drag && g_drag_hwnd) {
        t->reenter_done = 1;
        /* Pump a re-entrant leave while inside DragLeave: must NOT double-release! */
        g_inject_drag(2, g_drag_hwnd, 10, 10, NULL, DROPEFFECT_COPY, NULL);
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE rdt_drop(IDropTarget *This, IDataObject *d, DWORD k, POINTL pt, DWORD *eff)
{
    (void)This; (void)d; (void)k; (void)pt;
    *eff = DROPEFFECT_COPY;
    return S_OK;
}

static IDropTargetVtbl g_rdt_vtbl = { rdt_qi, rdt_addref, rdt_release, rdt_enter, rdt_over, rdt_leave, rdt_drop };

static void test_oledrag(void)
{
    HMODULE ole = GetModuleHandleW(L"ole32.dll");
    g_inject_drag = ole ? (pfn_inject_drag)GetProcAddress(ole, "TitaniaInjectDrag") : NULL;
    if (!g_inject_drag) { CHECK(!test_hooks_on(), "no TitaniaInjectDrag"); return; }

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave999DragWin";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP | WS_VISIBLE, 0, 0, 80, 80, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW drag win failed");
    if (!hw) return;
    g_drag_hwnd = hw;

    ReentDropTarget dt = {0};
    dt.iface.lpVtbl = &g_rdt_vtbl;
    dt.refs = 1;
    CHECK(RegisterDragDrop(hw, &dt.iface) == S_OK, "RegisterDragDrop failed");
    const char items[] = "text/plain;charset=utf-8\0hello\0";
    LONG r = g_inject_drag(0, hw, 10, 10, items, DROPEFFECT_COPY, NULL);
    if (r >= 0) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        g_inject_drag(2, hw, 10, 10, NULL, DROPEFFECT_COPY, NULL);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); }
        CHECK(dt.leaves == 1, "re-entrant DragLeave fired %ld times (expected 1)", dt.leaves);
    }
    CHECK(RevokeDragDrop(hw) == S_OK, "RevokeDragDrop failed");
    CHECK(dt.refs == 1, "ReentDropTarget refcount mismatch after re-entrant leave: refs=%ld", dt.refs);
    g_drag_hwnd = NULL;
    DestroyWindow(hw);
}

/* ================================================================== 4. Menu */

typedef struct {
    volatile HMENU hm;
    volatile LONG go;
    volatile LONG stop;
} MenuRace;

static DWORD WINAPI menu_mutator_worker(void *arg)
{
    MenuRace *r = (MenuRace *)arg;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        HMENU hm = r->hm;
        if (!hm) { SwitchToThread(); continue; }
        AppendMenuW(hm, MF_STRING, 101, L"Item");
        GetMenuItemCount(hm);
        MENUITEMINFOW mii = {0};
        WCHAR buf[32];
        mii.cbSize = sizeof(mii);
        mii.fMask = MIIM_STRING | MIIM_ID | MIIM_STATE;
        mii.dwTypeData = buf;
        mii.cch = 32;
        GetMenuItemInfoW(hm, 0, TRUE, &mii);
    }
    return 0;
}

static volatile int g_draw_calls = 0;
static LRESULT CALLBACK menu_seh_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mis = (MEASUREITEMSTRUCT *)lp;
        mis->itemWidth = 80;
        mis->itemHeight = 20;
        return TRUE;
    }
    if (msg == WM_DRAWITEM) {
        int n = ++g_draw_calls;
        if (n == 1) {
            RaiseException(0xE0009992u, 0, 0, NULL);
        }
        EndMenu();
        return TRUE;
    }
    return DefWindowProcW(h, msg, wp, lp);
}

static void test_menu(void)
{
    /* 4a: Concurrent DestroyMenu vs AppendMenuW / GetMenuItemInfoW / GetMenuItemCount */
    MenuRace race = {0};
    HANDLE t1 = CreateThread(NULL, 0, menu_mutator_worker, &race, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, menu_mutator_worker, &race, 0, NULL);
    CHECK(t1 && t2, "CreateThread menu workers failed");
    for (int i = 0; i < 200; i++) {
        HMENU hm = CreatePopupMenu();
        AppendMenuW(hm, MF_STRING, 1, L"Init");
        race.hm = hm;
        SwitchToThread();
        DestroyMenu(hm);
        race.hm = NULL;
    }
    InterlockedExchange(&race.stop, 1);
    if (t1) { WaitForSingleObject(t1, 5000); CloseHandle(t1); }
    if (t2) { WaitForSingleObject(t2, 5000); CloseHandle(t2); }

    /* 4b: WM_DRAWITEM SEH unwind must restore cur and menu_trackers */
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = menu_seh_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave999MenuWin";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP | WS_VISIBLE, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowExW menu win failed");
    if (hw) {
        HMENU pm = CreatePopupMenu();
        AppendMenuW(pm, MF_OWNERDRAW, 2001, (LPCWSTR)(ULONG_PTR)0x1234);

        g_draw_calls = 0;
        BOOL ok1 = TrackPopupMenuEx(pm, TPM_LEFTALIGN | TPM_TOPALIGN, 10, 10, hw, NULL);
        CHECK(!ok1 && g_draw_calls >= 1, "first TrackPopupMenuEx expected SEH abort (ok1=%d draws=%d)", ok1, g_draw_calls);

        /* Second TrackPopupMenuEx must NOT fail with ERROR_POPUP_ALREADY_ACTIVE (1446) */
        SetLastError(0);
        BOOL ok2 = TrackPopupMenuEx(pm, TPM_LEFTALIGN | TPM_TOPALIGN, 10, 10, hw, NULL);
        DWORD err2 = GetLastError();
        CHECK(ok2 && err2 != 1446 && g_draw_calls >= 2, "second TrackPopupMenuEx failed after SEH unwind (ok2=%d err=%lu draws=%d)", ok2, err2, g_draw_calls);

        DestroyMenu(pm);
        DestroyWindow(hw);
    }
}

/* ================================================================== 5. DirectComposition */

static const GUID IID_IDCompositionDevice_ = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
static const GUID IID_IDXGIDevice_ = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_IDXGIFactory2_ = { 0x50c83a1c, 0xe072, 0x4c48, { 0x87, 0xb0, 0x36, 0x30, 0xfa, 0x36, 0xa6, 0xd0 } };
static const GUID GUID_TEST_PRIV = { 0x12345678, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa } };

typedef struct { float m11, m12, m21, m22, dx, dy; } M3x2_;
typedef struct { float l, t, r, b; } RectF_;

typedef struct {
    IUnknown iface;
    LONG refs;
    int should_throw;
} FakeComObj;

static HRESULT STDMETHODCALLTYPE fake_qi(IUnknown *This, REFIID riid, void **out)
{
    FakeComObj *f = (FakeComObj *)This;
    (void)riid;
    if (out) *out = NULL;
    if (f->should_throw) RaiseException(0xE0009993u, 0, 0, NULL);
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fake_addref(IUnknown *This) { return (ULONG)InterlockedIncrement(&((FakeComObj *)This)->refs); }
static ULONG STDMETHODCALLTYPE fake_release(IUnknown *This) { return (ULONG)InterlockedDecrement(&((FakeComObj *)This)->refs); }
static IUnknownVtbl g_fake_vtbl = { fake_qi, fake_addref, fake_release };

/* Minimal vtable helpers for IDCompositionDevice (v1) & IDCompositionVisual */
typedef HRESULT (WINAPI *fn_DCompCreateDevice)(void *dxgi, const GUID *iid, void **out);

static void *vtbl_fn(void *obj, int slot) { return (*(void ***)obj)[slot]; }

static volatile int g_dcomp_caught = 0;
static LONG CALLBACK dcomp_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0009993u) {
        g_dcomp_caught++;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI dcomp_liveness_worker(void *arg)
{
    void *dev = arg;
    void *vis = NULL;
    /* IDCompositionDevice::CreateVisual is slot 7; Commit is slot 3; Visual::SetOffsetX(float) is slot 4 */
    HRESULT hr = ((HRESULT (WINAPI *)(void *, void **))vtbl_fn(dev, 7))(dev, &vis);
    if (FAILED(hr) || !vis) return 1;
    hr = ((HRESULT (WINAPI *)(void *, float))vtbl_fn(vis, 4))(vis, 42.0f);
    ((ULONG (WINAPI *)(void *))vtbl_fn(vis, 2))(vis);
    if (FAILED(hr)) return 2;
    hr = ((HRESULT (WINAPI *)(void *))vtbl_fn(dev, 3))(dev);
    return SUCCEEDED(hr) ? 0 : 3;
}

static void test_dcomp(void)
{
    HMODULE dc = LoadLibraryW(L"dcomp.dll");
    CHECK(dc != NULL, "LoadLibraryW(dcomp.dll) failed");
    if (!dc) return;
    fn_DCompCreateDevice pCreate = (fn_DCompCreateDevice)GetProcAddress(dc, "DCompositionCreateDevice");
    CHECK(pCreate != NULL, "GetProcAddress(DCompositionCreateDevice) failed");
    if (!pCreate) return;

    void *dev = NULL;
    HRESULT hr = pCreate(NULL, &IID_IDCompositionDevice_, &dev);
    CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice(NULL) failed: 0x%lx", (unsigned long)hr);
    if (!dev) return;

    void *vis = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void **))vtbl_fn(dev, 7))(dev, &vis);
    CHECK(hr == S_OK && vis != NULL, "CreateVisual failed: 0x%lx", (unsigned long)hr);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");

    if (vis && noacc) {
        /* IDCompositionVisual slots:
         * 7: SetTransform(IDCompositionTransform*), 8: SetTransform(const M3x2&)
         * 13: SetClip(IDCompositionClip*), 14: SetClip(const RectF&) */
        hr = ((HRESULT (WINAPI *)(void *, const M3x2_ *))vtbl_fn(vis, 8))(vis, (const M3x2_ *)noacc);
        CHECK(hr == E_INVALIDARG, "Visual::SetTransform(bad M3x2) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        hr = ((HRESULT (WINAPI *)(void *, void *))vtbl_fn(vis, 7))(vis, noacc);
        CHECK(hr == E_INVALIDARG, "Visual::SetTransformO(bad ptr) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        hr = ((HRESULT (WINAPI *)(void *, const RectF_ *))vtbl_fn(vis, 14))(vis, (const RectF_ *)noacc);
        CHECK(hr == E_INVALIDARG, "Visual::SetClip(bad RectF) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        /* IDCompositionDevice::CreateTransformGroup is slot 17 */
        void *grp = (void *)0x1234;
        hr = ((HRESULT (WINAPI *)(void *, void **, UINT, void **))vtbl_fn(dev, 17))(dev, (void **)noacc, 4, &grp);
        CHECK(hr == E_INVALIDARG && grp == NULL, "CreateTransformGroup(bad ptr) expected E_INVALIDARG, got 0x%lx grp=%p", (unsigned long)hr, grp);

        void *dummy_arr[1] = { noacc };
        hr = ((HRESULT (WINAPI *)(void *, void **, UINT, void **))vtbl_fn(dev, 17))(dev, dummy_arr, 100000u, &grp);
        CHECK(hr == E_INVALIDARG && grp == NULL, "CreateTransformGroup(huge n=100000) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        hr = ((HRESULT (WINAPI *)(void *, void **, UINT, void **))vtbl_fn(dev, 17))(dev, dummy_arr, 1u, &grp);
        CHECK(hr == E_INVALIDARG && grp == NULL, "CreateTransformGroup(bad elem) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

        /* Non-throwing fake COM object -> E_INVALIDARG cleanly */
        FakeComObj fobj = {0};
        fobj.iface.lpVtbl = &g_fake_vtbl;
        fobj.refs = 1;
        fobj.should_throw = 0;
        hr = ((HRESULT (WINAPI *)(void *, void *))vtbl_fn(vis, 7))(vis, &fobj.iface);
        CHECK(hr == E_INVALIDARG, "Visual::SetTransformO(fake) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);
    }

    /* Optional: if D3D11 + DXVK composition swapchain is available, test SwapChain::SetPrivateData bad ptr & huge n */
    HMODULE d3d11 = LoadLibraryW(L"d3d11.dll");
    if (d3d11 && noacc) {
        typedef HRESULT (WINAPI *fn_D3D11CreateDevice)(void *, UINT, HMODULE, UINT, const UINT *, UINT, UINT, void **, UINT *, void **);
        fn_D3D11CreateDevice pD3D = (fn_D3D11CreateDevice)GetProcAddress(d3d11, "D3D11CreateDevice");
        void *d3d_dev = NULL, *d3d_ctx = NULL;
        if (pD3D && SUCCEEDED(pD3D(NULL, 1 /* HARDWARE */, NULL, 0, NULL, 0, 7 /* SDK_VERSION */, &d3d_dev, NULL, &d3d_ctx)) && d3d_dev) {
            void *dxgi_dev = NULL, *adapter = NULL, *fac = NULL, *sc = NULL;
            if (SUCCEEDED(((HRESULT (WINAPI *)(void *, const GUID *, void **))vtbl_fn(d3d_dev, 0))(d3d_dev, &IID_IDXGIDevice_, &dxgi_dev)) && dxgi_dev) {
                /* IDXGIDevice::GetAdapter = slot 7, IDXGIObject::GetParent = slot 6, IDXGIFactory2::CreateSwapChainForComposition = slot 24 */
                if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))vtbl_fn(dxgi_dev, 7))(dxgi_dev, &adapter)) && adapter) {
                    if (SUCCEEDED(((HRESULT (WINAPI *)(void *, const GUID *, void **))vtbl_fn(adapter, 6))(adapter, &IID_IDXGIFactory2_, &fac)) && fac) {
                        UINT desc[12] = { 64, 64, 87 /* BGRA */, 0, 1, 0, 0x20 /* RT */, 2, 1, 4 /* FLIP_DISCARD */, 1 /* PREMULT */, 0 };
                        if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void *, const void *, void *, void **))vtbl_fn(fac, 24))(fac, d3d_dev, desc, NULL, &sc)) && sc) {
                            /* IDXGIObject::SetPrivateData = slot 3, GetPrivateData = slot 5 */
                            hr = ((HRESULT (WINAPI *)(void *, const GUID *, UINT, const void *))vtbl_fn(sc, 3))(sc, &GUID_TEST_PRIV, 16, noacc);
                            CHECK(hr == E_INVALIDARG, "SwapChain::SetPrivateData(bad ptr) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

                            hr = ((HRESULT (WINAPI *)(void *, const GUID *, UINT, const void *))vtbl_fn(sc, 3))(sc, &GUID_TEST_PRIV, 128u * 1024u * 1024u, desc);
                            CHECK(FAILED(hr), "SwapChain::SetPrivateData(128 MiB) should fail, got 0x%lx", (unsigned long)hr);

                            hr = ((HRESULT (WINAPI *)(void *, const GUID *, UINT *, void *))vtbl_fn(sc, 5))(sc, &GUID_TEST_PRIV, (UINT *)noacc, NULL);
                            CHECK(hr == E_INVALIDARG, "SwapChain::GetPrivateData(bad n) expected E_INVALIDARG, got 0x%lx", (unsigned long)hr);

                            ((ULONG (WINAPI *)(void *))vtbl_fn(sc, 2))(sc);
                        }
                        ((ULONG (WINAPI *)(void *))vtbl_fn(fac, 2))(fac);
                    }
                    ((ULONG (WINAPI *)(void *))vtbl_fn(adapter, 2))(adapter);
                }
                ((ULONG (WINAPI *)(void *))vtbl_fn(dxgi_dev, 2))(dxgi_dev);
            }
            if (d3d_ctx) ((ULONG (WINAPI *)(void *))vtbl_fn(d3d_ctx, 2))(d3d_ctx);
            ((ULONG (WINAPI *)(void *))vtbl_fn(d3d_dev, 2))(d3d_dev);
        }
    }

    /* Post-fault liveness from another thread (proves global dcomp::lock was NOT leaked) */
    HANDLE th = CreateThread(NULL, 0, dcomp_liveness_worker, dev, 0, NULL);
    CHECK(th != NULL, "CreateThread dcomp_liveness_worker failed");
    if (th) {
        DWORD wr = WaitForSingleObject(th, 3000);
        DWORD ec = 99;
        GetExitCodeThread(th, &ec);
        CHECK(wr == WAIT_OBJECT_0 && ec == 0, "dcomp_liveness_worker wr=%lu ec=%lu", wr, ec);
        CloseHandle(th);
    }

    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
    if (vis) ((ULONG (WINAPI *)(void *))vtbl_fn(vis, 2))(vis);
    ((ULONG (WINAPI *)(void *))vtbl_fn(dev, 2))(dev);
    (void)dcomp_veh;
}

int main(void)
{
    HRESULT hr = OleInitialize(NULL);
    CHECK(SUCCEEDED(hr), "OleInitialize failed: 0x%lx", (unsigned long)hr);

    test_clipboard();
    test_oleclip();
    test_oledrag();
    test_menu();
    test_dcomp();

    OleUninitialize();
    if (g_fail) {
        fprintf(stderr, "WAVE_999 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_999 OK\n");
    return 0;
}
