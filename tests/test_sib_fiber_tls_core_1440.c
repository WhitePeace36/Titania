/* Regression test for sib-fiber-tls-undo Wave 1:
 * P0-D (tt_unwind_locks fiber swap + util/fiber_tls.h),
 * P0-A (direct &tls_var / TLS-ref sites: user32 wev_depth, uxtheme dtpb/dtpb_ex,
 *       winhttp_cb_depth, gdiplus play_depth, oleaut32 layout_depth/bind_depth),
 * and DeleteFiber / thread-exit cleanup of per-fiber TLS slots.
 *
 * Pattern: Thread A enters a subsystem callback on work_fiber -> callback yields
 * to Thread A's main fiber -> Thread A exits completely (unmapping its OS TLS) ->
 * Thread B resumes work_fiber and either returns normally or longjmps out. */
#define COBJMACROS
#include <windows.h>
#include <winhttp.h>
#include <oleauto.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); g_fails++; } } while (0)

/* ------------------------------------------------------------------ cross-thread fiber migration harness */

typedef void (*work_fn_t)(void);

struct mig_ctx {
    work_fn_t fn;
    void *volatile work_fiber;
    void *volatile main_a;
    void *volatile main_b;
    volatile LONG parked_once;
    volatile LONG resumed_on_b;
    DWORD tid_a;
    DWORD tid_b;
    int do_longjmp;
    jmp_buf jbuf;
};

static struct mig_ctx g_mig;

static void mig_park_to_b(void)
{
    if (InterlockedCompareExchange(&g_mig.parked_once, 1, 0) == 0) {
        CHECK(GetCurrentThreadId() == g_mig.tid_a);
        SwitchToFiber(g_mig.main_a);
        /* Resumed on Thread B after Thread A has exited! */
        CHECK(GetCurrentThreadId() == g_mig.tid_b);
        CHECK(g_mig.tid_b != g_mig.tid_a);
        InterlockedExchange(&g_mig.resumed_on_b, 1);
    }
}

static void WINAPI mig_work_proc(void *p)
{
    (void)p;
    g_mig.fn();
    SwitchToFiber(g_mig.main_b ? g_mig.main_b : g_mig.main_a);
}

static DWORD WINAPI mig_thread_a(void *p)
{
    (void)p;
    g_mig.tid_a = GetCurrentThreadId();
    g_mig.main_a = ConvertThreadToFiber(NULL);
    CHECK(g_mig.main_a != NULL);
    g_mig.work_fiber = CreateFiber(0, mig_work_proc, NULL);
    CHECK(g_mig.work_fiber != NULL);
    if (g_mig.main_a && g_mig.work_fiber)
        SwitchToFiber(g_mig.work_fiber);
    /* work_fiber is now suspended mid-callback; convert back and EXIT Thread A completely! */
    CHECK(ConvertFiberToThread());
    return 0;
}

static DWORD WINAPI mig_thread_b(void *p)
{
    (void)p;
    g_mig.tid_b = GetCurrentThreadId();
    g_mig.main_b = ConvertThreadToFiber(NULL);
    CHECK(g_mig.main_b != NULL);
    if (g_mig.main_b && g_mig.work_fiber)
        SwitchToFiber(g_mig.work_fiber);
    if (g_mig.work_fiber) {
        DeleteFiber(g_mig.work_fiber);
        g_mig.work_fiber = NULL;
    }
    CHECK(ConvertFiberToThread());
    return 0;
}

static void run_migrated(work_fn_t fn, int do_longjmp)
{
    memset(&g_mig, 0, sizeof g_mig);
    g_mig.fn = fn;
    g_mig.do_longjmp = do_longjmp;

    HANDLE ta = CreateThread(NULL, 0, mig_thread_a, NULL, 0, NULL);
    CHECK(ta != NULL);
    CHECK(WaitForSingleObject(ta, 15000) == WAIT_OBJECT_0);
    CloseHandle(ta);
    /* Thread A is now completely gone and its pthread TLS is dead. */
    CHECK(g_mig.parked_once == 1);

    HANDLE tb = CreateThread(NULL, 0, mig_thread_b, NULL, 0, NULL);
    CHECK(tb != NULL);
    CHECK(WaitForSingleObject(tb, 15000) == WAIT_OBJECT_0);
    CloseHandle(tb);
    CHECK(g_mig.resumed_on_b == 1);
}

/* ------------------------------------------------------------------ 1. WinEventHook (wev_depth) */

static volatile int g_wev_calls;
static volatile int g_wev_recurse_target;
static int g_wev_do_migrate;
static HWND g_wev_hwnd;

static void CALLBACK wev_proc(HWINEVENTHOOK h, DWORD ev, HWND hwnd, LONG obj, LONG child, DWORD tid, DWORD tm)
{
    (void)h; (void)ev; (void)hwnd; (void)obj; (void)child; (void)tid; (void)tm;
    g_wev_calls++;
    if (g_wev_recurse_target > 0) {
        g_wev_recurse_target--;
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, g_wev_hwnd, OBJID_CLIENT, CHILDID_SELF);
        return;
    }
    if (g_wev_do_migrate) {
        g_wev_do_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
}

static void work_wev(void)
{
    g_wev_calls = 0;
    g_wev_recurse_target = 0;
    g_wev_do_migrate = 1;
    HWINEVENTHOOK hk = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                       GetModuleHandleW(NULL), wev_proc, GetCurrentProcessId(), 0, WINEVENT_INCONTEXT);
    CHECK(hk != NULL);
    if (!hk) return;

    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, g_wev_hwnd, OBJID_CLIENT, CHILDID_SELF);
    } else {
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, g_wev_hwnd, OBJID_CLIENT, CHILDID_SELF);
    }
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(g_wev_calls == 1);
    UnhookWinEvent(hk);

    /* Thread A's exit unhooked hk (owned by Thread A); install a fresh hook on Thread B
     * and verify wev_depth returned cleanly to 0 on work_fiber (can recurse 10 levels). */
    HWINEVENTHOOK hk2 = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                        GetModuleHandleW(NULL), wev_proc, GetCurrentProcessId(), 0, WINEVENT_INCONTEXT);
    CHECK(hk2 != NULL);
    if (hk2) {
        g_wev_calls = 0;
        g_wev_recurse_target = 10;
        g_wev_do_migrate = 0;
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, g_wev_hwnd, OBJID_CLIENT, CHILDID_SELF);
        CHECK(g_wev_calls == 11);
        UnhookWinEvent(hk2);
    }
}

/* ------------------------------------------------------------------ 2. DrawThemeParentBackground & Ex (dtpb / dtpb_ex) */

typedef HRESULT (WINAPI *dtpb_fn_t)(HWND, HDC, const RECT *);
typedef HRESULT (WINAPI *dtpb_ex_fn_t)(HWND, HDC, DWORD, const RECT *);
static dtpb_fn_t pDrawThemeParentBackground;
static dtpb_ex_fn_t pDrawThemeParentBackgroundEx;
static volatile int g_dtpb_erased;
static int g_dtpb_use_ex;
static int g_dtpb_do_migrate;

static LRESULT CALLBACK dtpb_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_ERASEBKGND) {
        g_dtpb_erased++;
        if (g_dtpb_do_migrate) {
            g_dtpb_do_migrate = 0;
            mig_park_to_b();
            if (g_mig.do_longjmp)
                longjmp(g_mig.jbuf, 1);
        }
        return 1;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void work_dtpb(void)
{
    static ATOM cls_atom;
    if (!cls_atom) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = dtpb_parent_proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SibFiberDtpbParent";
        cls_atom = RegisterClassW(&wc);
    }
    HWND parent = CreateWindowExW(0, L"SibFiberDtpbParent", L"p", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND child = CreateWindowExW(0, L"STATIC", L"c", WS_CHILD | WS_VISIBLE, 8, 8, 32, 32, parent, NULL, GetModuleHandleW(NULL), NULL);
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 64, 64);
    HGDIOBJ old = SelectObject(hdc, bmp);
    CHECK(parent && child && hdc && bmp);

    RECT rc = { 2, 2, 20, 20 };
    g_dtpb_erased = 0;
    g_dtpb_do_migrate = 1;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0) {
            if (g_dtpb_use_ex) pDrawThemeParentBackgroundEx(child, hdc, 4 /* DTPB_USEERASEBKGND */, &rc);
            else pDrawThemeParentBackground(child, hdc, &rc);
        }
    } else {
        HRESULT hr = g_dtpb_use_ex
            ? pDrawThemeParentBackgroundEx(child, hdc, 4 /* DTPB_USEERASEBKGND */, &rc)
            : pDrawThemeParentBackground(child, hdc, &rc);
        CHECK(hr == S_OK || hr == S_FALSE);
    }
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(g_dtpb_erased >= 1);

    SelectObject(hdc, old);
    DeleteObject(bmp);
    DeleteDC(hdc);
    DestroyWindow(child);
    DestroyWindow(parent);

    /* Immediately call again on Thread B with fresh windows (Thread A's exit destroyed parent/child):
     * previously depth was -1 causing OOB write to active[-1]! */
    HWND parent2 = CreateWindowExW(0, L"SibFiberDtpbParent", L"p2", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND child2 = CreateWindowExW(0, L"STATIC", L"c2", WS_CHILD | WS_VISIBLE, 8, 8, 32, 32, parent2, NULL, GetModuleHandleW(NULL), NULL);
    HDC hdc2 = CreateCompatibleDC(NULL);
    HBITMAP bmp2 = CreateCompatibleBitmap(hdc2, 64, 64);
    HGDIOBJ old2 = SelectObject(hdc2, bmp2);
    CHECK(parent2 && child2 && hdc2 && bmp2);

    g_dtpb_erased = 0;
    g_dtpb_do_migrate = 0;
    POINT org_before = { 0, 0 }, org_after = { 0, 0 };
    SetViewportOrgEx(hdc2, 13, 17, NULL);
    GetViewportOrgEx(hdc2, &org_before);
    HRESULT hr2 = g_dtpb_use_ex
        ? pDrawThemeParentBackgroundEx(child2, hdc2, 4 /* DTPB_USEERASEBKGND */, &rc)
        : pDrawThemeParentBackground(child2, hdc2, &rc);
    CHECK(hr2 == S_OK || hr2 == S_FALSE);
    CHECK(g_dtpb_erased >= 1);
    GetViewportOrgEx(hdc2, &org_after);
    CHECK(org_after.x == org_before.x && org_after.y == org_before.y);

    SelectObject(hdc2, old2);
    DeleteObject(bmp2);
    DeleteDC(hdc2);
    DestroyWindow(child2);
    DestroyWindow(parent2);
}

/* ------------------------------------------------------------------ 3. WinHttp (winhttp_cb_depth) */

static volatile int g_wh_cb_calls;
static int g_wh_do_migrate;
static void CALLBACK wh_status_cb(HINTERNET h, DWORD_PTR ctx, DWORD status, LPVOID info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    if (status == WINHTTP_CALLBACK_STATUS_HANDLE_CREATED) {
        g_wh_cb_calls++;
        if (g_wh_do_migrate) {
            g_wh_do_migrate = 0;
            mig_park_to_b();
            if (g_mig.do_longjmp)
                longjmp(g_mig.jbuf, 1);
        }
    }
}

static void work_winhttp(void)
{
    g_wh_cb_calls = 0;
    g_wh_do_migrate = 1;
    HINTERNET ses = WinHttpOpen(L"SibFiber/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    CHECK(ses != NULL);
    if (!ses) return;
    WinHttpSetStatusCallback(ses, wh_status_cb, WINHTTP_CALLBACK_FLAG_HANDLES, 0);
    HINTERNET conn = NULL;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            conn = WinHttpConnect(ses, L"127.0.0.1", 80, 0);
    } else {
        conn = WinHttpConnect(ses, L"127.0.0.1", 80, 0);
        CHECK(conn != NULL);
    }
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(g_wh_cb_calls >= 1);
    if (conn) WinHttpCloseHandle(conn);
    /* Second connect on Thread B after migration must succeed with clean depth. */
    g_wh_do_migrate = 0;
    HINTERNET conn2 = WinHttpConnect(ses, L"127.0.0.1", 80, 0);
    CHECK(conn2 != NULL);
    if (conn2) WinHttpCloseHandle(conn2);
    WinHttpSetStatusCallback(ses, NULL, 0, 0);
    WinHttpCloseHandle(ses);
}

/* ------------------------------------------------------------------ 4. GDI+ Metafile (play_depth) */

typedef int GpStatus_;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput_;
typedef struct { float X, Y; } GpPointF_;
typedef struct { float X, Y, Width, Height; } GpRectF_;
typedef BOOL (CALLBACK *gp_enum_cb_t)(int, UINT, UINT, const BYTE *, void *);

static GpStatus_ (WINAPI *pGdiplusStartup)(ULONG_PTR *, const GdiplusStartupInput_ *, void *);
static void (WINAPI *pGdiplusShutdown)(ULONG_PTR);
static GpStatus_ (WINAPI *pGdipCreateFromHDC)(HDC, void **);
static GpStatus_ (WINAPI *pGdipDeleteGraphics)(void *);
static GpStatus_ (WINAPI *pGdipCreateMetafileFromEmf)(HENHMETAFILE, BOOL, void **);
static GpStatus_ (WINAPI *pGdipDisposeImage)(void *);
static GpStatus_ (WINAPI *pGdipEnumerateMetafileDestPoints)(void *, void *, const GpPointF_ *, INT, gp_enum_cb_t, void *, void *);

static volatile int g_gp_cb_calls;
static int g_gp_do_migrate;
static BOOL CALLBACK gp_meta_cb(int type, UINT flags, UINT size, const BYTE *data, void *ud)
{
    (void)type; (void)flags; (void)size; (void)data; (void)ud;
    g_gp_cb_calls++;
    if (g_gp_do_migrate) {
        g_gp_do_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    return TRUE;
}

static void work_gdiplus_metafile(void)
{
    HDC mdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(mdc != NULL);
    Rectangle(mdc, 0, 0, 20, 20);
    HENHMETAFILE hemf = CloseEnhMetaFile(mdc);
    CHECK(hemf != NULL);

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 32, 32);
    HGDIOBJ old = SelectObject(hdc, bmp);
    void *gfx = NULL, *meta = NULL;
    CHECK(pGdipCreateFromHDC(hdc, &gfx) == 0 && gfx != NULL);
    CHECK(pGdipCreateMetafileFromEmf(hemf, TRUE, &meta) == 0 && meta != NULL);

    GpPointF_ pts[3] = { { 0.f, 0.f }, { 20.f, 0.f }, { 0.f, 20.f } };
    g_gp_cb_calls = 0;
    g_gp_do_migrate = 1;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            pGdipEnumerateMetafileDestPoints(gfx, meta, pts, 3, gp_meta_cb, NULL, NULL);
    } else {
        GpStatus_ st = pGdipEnumerateMetafileDestPoints(gfx, meta, pts, 3, gp_meta_cb, NULL, NULL);
        CHECK(st == 0);
    }
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(g_gp_cb_calls >= 1);

    /* Re-enumerate on Thread B to confirm play_depth & busy flags were cleanly restored. */
    g_gp_cb_calls = 0;
    g_gp_do_migrate = 0;
    CHECK(pGdipEnumerateMetafileDestPoints(gfx, meta, pts, 3, gp_meta_cb, NULL, NULL) == 0);
    CHECK(g_gp_cb_calls >= 1);

    pGdipDisposeImage(meta);
    pGdipDeleteGraphics(gfx);
    SelectObject(hdc, old);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

/* ------------------------------------------------------------------ 5. P0-D tt_unwind_locks (WM_DRAWCLIPBOARD) */

static volatile int g_clip_cb_calls;
static int g_clip_do_migrate;

static LRESULT CALLBACK clip_viewer_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DRAWCLIPBOARD) {
        g_clip_cb_calls++;
        if (g_clip_do_migrate) {
            g_clip_do_migrate = 0;
            mig_park_to_b();
            if (g_mig.do_longjmp)
                longjmp(g_mig.jbuf, 1);
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void work_clipboard_unwind_lock(void)
{
    static ATOM cls_atom;
    if (!cls_atom) {
        WNDCLASSW wc;
        memset(&wc, 0, sizeof wc);
        wc.lpfnWndProc = clip_viewer_proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"SibFiberClipViewer";
        cls_atom = RegisterClassW(&wc);
    }
    HWND w = CreateWindowExW(0, L"SibFiberClipViewer", L"cv", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w != NULL);
    g_clip_cb_calls = 0;
    g_clip_do_migrate = 1;
    HWND next = NULL;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            next = SetClipboardViewer(w);
    } else {
        next = SetClipboardViewer(w);
    }
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(g_clip_cb_calls >= 1);

    ChangeClipboardChain(w, next);
    DestroyWindow(w);

    /* Fresh viewer window on Thread B (Thread A's exit destroyed w): confirm tt_unwind_locks & in_draw_clipboard are intact. */
    HWND w2 = CreateWindowExW(0, L"SibFiberClipViewer", L"cv2", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(w2 != NULL);
    g_clip_cb_calls = 0;
    g_clip_do_migrate = 0;
    HWND next2 = SetClipboardViewer(w2);
    CHECK(g_clip_cb_calls >= 1);
    ChangeClipboardChain(w2, next2);
    DestroyWindow(w2);
}

/* ------------------------------------------------------------------ 6. oleaut32 CreateTypeInfo2 layout_depth / bind_depth */

typedef struct {
    ITypeInfoVtbl *lpVtbl;
    LONG refs;
} FakeTypeInfo;

static volatile int g_ti_qi_calls;
static int g_ti_do_migrate;

static HRESULT STDMETHODCALLTYPE fti_qi(ITypeInfo *self, REFIID riid, void **ppv)
{
    (void)self; (void)riid;
    *ppv = NULL;
    g_ti_qi_calls++;
    if (g_ti_do_migrate) {
        g_ti_do_migrate = 0;
        mig_park_to_b();
        if (g_mig.do_longjmp)
            longjmp(g_mig.jbuf, 1);
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE fti_addref(ITypeInfo *self) { return InterlockedIncrement(&((FakeTypeInfo *)self)->refs); }
static ULONG STDMETHODCALLTYPE fti_release(ITypeInfo *self) { return InterlockedDecrement(&((FakeTypeInfo *)self)->refs); }
static HRESULT STDMETHODCALLTYPE fti_get_type_attr(ITypeInfo *self, TYPEATTR **pp) { (void)self; *pp = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE fti_get_type_comp(ITypeInfo *self, ITypeComp **pp)
{
    (void)self;
    *pp = NULL;
    return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE fti_stub_ret(void) { return E_NOTIMPL; }

static ITypeInfoVtbl g_fti_vtbl = {
    fti_qi, fti_addref, fti_release,
    fti_get_type_attr, fti_get_type_comp,
    (void *)fti_stub_ret, (void *)fti_stub_ret, (void *)fti_stub_ret,
    (void *)fti_stub_ret, (void *)fti_stub_ret, (void *)fti_stub_ret,
    (void *)fti_stub_ret, (void *)fti_stub_ret, (void *)fti_stub_ret,
    (void *)fti_stub_ret, (void *)fti_stub_ret, (void *)fti_stub_ret,
    (void *)fti_stub_ret, (void *)fti_stub_ret, (void *)fti_stub_ret,
    (void *)fti_stub_ret, (void *)fti_stub_ret
};

static void work_oleaut32_layout(void)
{
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, L"sib_fiber_test.tlb", &ctl);
    CHECK(hr == S_OK && ctl != NULL);
    if (!ctl) return;
    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"IFiberTest", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti != NULL);
    if (!cti) { ICreateTypeLib2_Release(ctl); return; }

    FakeTypeInfo fake = { &g_fti_vtbl, 1 };
    HREFTYPE href = 0;
    hr = ICreateTypeInfo_AddRefTypeInfo(cti, (ITypeInfo *)&fake, &href);
    CHECK(hr == S_OK);
    hr = ICreateTypeInfo_AddImplType(cti, 0, href);
    CHECK(hr == S_OK);

    g_ti_qi_calls = 0;
    g_ti_do_migrate = 1;
    if (g_mig.do_longjmp) {
        if (setjmp(g_mig.jbuf) == 0)
            ICreateTypeInfo_LayOut(cti);
    } else {
        hr = ICreateTypeInfo_LayOut(cti);
        CHECK(SUCCEEDED(hr) || hr == E_NOINTERFACE || hr == E_NOTIMPL);
    }
    CHECK(g_mig.resumed_on_b == 1);
    CHECK(g_ti_qi_calls >= 1);

    ICreateTypeInfo_Release(cti);
    ICreateTypeLib2_Release(ctl);
}

/* ------------------------------------------------------------------ 7. DeleteFiber with live fiber_tls slots */

static void *g_del_main_f;
static volatile int g_del_ran;

static void CALLBACK del_wev_proc(HWINEVENTHOOK h, DWORD ev, HWND hwnd, LONG obj, LONG child, DWORD tid, DWORD tm)
{
    (void)h; (void)ev; (void)hwnd; (void)obj; (void)child; (void)tid; (void)tm;
    g_del_ran++;
    /* Park while inside wev_depth + dtpb fiber_tls; main fiber will DeleteFiber us! */
    SwitchToFiber(g_del_main_f);
}

static void WINAPI del_fiber_proc(void *p)
{
    (void)p;
    HWINEVENTHOOK hk = SetWinEventHook(EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_LOCATIONCHANGE,
                                       GetModuleHandleW(NULL), del_wev_proc, GetCurrentProcessId(), 0, WINEVENT_INCONTEXT);
    if (hk) {
        NotifyWinEvent(EVENT_OBJECT_LOCATIONCHANGE, g_wev_hwnd, OBJID_CLIENT, CHILDID_SELF);
        UnhookWinEvent(hk);
    }
    SwitchToFiber(g_del_main_f);
}

static void test_delete_fiber_with_live_tls(void)
{
    g_del_main_f = ConvertThreadToFiber(NULL);
    CHECK(g_del_main_f != NULL);
    g_del_ran = 0;
    void *f = CreateFiber(0, del_fiber_proc, NULL);
    CHECK(f != NULL);
    SwitchToFiber(f);
    CHECK(g_del_ran == 1);
    /* Delete suspended fiber while its fiber_tls holds active slots (and tt_undos is non-empty). */
    DeleteFiber(f);
    /* Ensure main fiber's own wev_depth was completely unaffected. */
    g_wev_calls = 0;
    g_wev_recurse_target = 5;
    g_wev_do_migrate = 0;
    HWINEVENTHOOK hk = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                       GetModuleHandleW(NULL), wev_proc, GetCurrentProcessId(), 0, WINEVENT_INCONTEXT);
    CHECK(hk != NULL);
    if (hk) {
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, g_wev_hwnd, OBJID_CLIENT, CHILDID_SELF);
        CHECK(g_wev_calls == 6);
        UnhookWinEvent(hk);
    }
    CHECK(ConvertFiberToThread());
}

int main(void)
{
    g_wev_hwnd = CreateWindowExW(0, L"STATIC", L"wev", WS_POPUP, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(g_wev_hwnd != NULL);

    /* 1. WinEventHook wev_depth: normal return + longjmp after Thread A exits */
    run_migrated(work_wev, 0);
    run_migrated(work_wev, 1);

    /* 2. DrawThemeParentBackground & Ex: normal return + longjmp after Thread A exits */
    HMODULE ux = LoadLibraryA("uxtheme.dll");
    CHECK(ux != NULL);
    if (ux) {
        pDrawThemeParentBackground = (dtpb_fn_t)GetProcAddress(ux, "DrawThemeParentBackground");
        pDrawThemeParentBackgroundEx = (dtpb_ex_fn_t)GetProcAddress(ux, "DrawThemeParentBackgroundEx");
        CHECK(pDrawThemeParentBackground != NULL && pDrawThemeParentBackgroundEx != NULL);
        if (pDrawThemeParentBackground) {
            g_dtpb_use_ex = 0;
            run_migrated(work_dtpb, 0);
            run_migrated(work_dtpb, 1);
        }
        if (pDrawThemeParentBackgroundEx) {
            g_dtpb_use_ex = 1;
            run_migrated(work_dtpb, 0);
            run_migrated(work_dtpb, 1);
        }
    }

    /* 3. WinHttp winhttp_cb_depth: normal return + longjmp after Thread A exits */
    run_migrated(work_winhttp, 0);
    run_migrated(work_winhttp, 1);

    /* 4. GDI+ metafile play_depth: normal return + longjmp after Thread A exits */
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL);
    if (gp) {
        pGdiplusStartup = (void *)GetProcAddress(gp, "GdiplusStartup");
        pGdiplusShutdown = (void *)GetProcAddress(gp, "GdiplusShutdown");
        pGdipCreateFromHDC = (void *)GetProcAddress(gp, "GdipCreateFromHDC");
        pGdipDeleteGraphics = (void *)GetProcAddress(gp, "GdipDeleteGraphics");
        pGdipCreateMetafileFromEmf = (void *)GetProcAddress(gp, "GdipCreateMetafileFromEmf");
        pGdipDisposeImage = (void *)GetProcAddress(gp, "GdipDisposeImage");
        pGdipEnumerateMetafileDestPoints = (void *)GetProcAddress(gp, "GdipEnumerateMetafileDestPoints");
        if (pGdiplusStartup && pGdipEnumerateMetafileDestPoints) {
            ULONG_PTR tok = 0;
            GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
            CHECK(pGdiplusStartup(&tok, &in, NULL) == 0);
            run_migrated(work_gdiplus_metafile, 0);
            run_migrated(work_gdiplus_metafile, 1);
            pGdiplusShutdown(tok);
        }
    }

    /* 5. P0-D tt_unwind_locks via WM_DRAWCLIPBOARD: normal return + longjmp after Thread A exits */
    run_migrated(work_clipboard_unwind_lock, 0);
    run_migrated(work_clipboard_unwind_lock, 1);

    /* 6. oleaut32 layout_depth: normal return + longjmp after Thread A exits */
    run_migrated(work_oleaut32_layout, 0);
    run_migrated(work_oleaut32_layout, 1);

    /* 7. DeleteFiber with live fiber_tls + sibling isolation */
    test_delete_fiber_with_live_tls();

    DestroyWindow(g_wev_hwnd);

    if (g_fails) {
        printf("TEST_SIB_FIBER_TLS_CORE_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_FIBER_TLS_CORE_1440 OK\n");
    return 0;
}
