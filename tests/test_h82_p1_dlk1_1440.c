/*
 * Regression tests for Bug Hunt 82 Domain 1 (w1440-h82-p1-dlk1):
 *   - H82-DLK-01: wintab32.cpp wt_open_impl captures HCTX inside g_wt_mu lock (no lock-drop UAF)
 *   - H82-DLK-02 #1/#2: clipboard.cpp get() and console_input.cpp read_wait() construct UnwindUndo off-lock
 *   - H82-DLK-03: ntdll_ldr.cpp LdrEnumerateLoadedModules & loader.cpp attach_all construct UnwindUndo off LoaderUnwindLock
 *   - H82-DLK-04: d2d1_target.cpp MT factory CallRefs/BoxVec/UnwindUndo constructed off FLock
 *   - H82-DLK-05 #4/#5: quartz.cpp Render/RenderEx/RenderFile & gdiplus_metafile.cpp EnumerateMetafile off-lock BoxVec/UnwindUndo
 *   - H82-DLK-06: un-locked /proc/self/fd mmap for OFD/flock-locked shm/ns fds (dead-owner recovery after exit)
 *   - H82-DLK-07: file_lock.cpp F_UNLCK EINTR retry (sync wait + cancel)
 *   - H82-AV-13: pipe.cpp WaitNamedPipeW/A NULL / invalid / missing / live pipe handling
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <objbase.h>
#include <d2d1_1.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static void *g_jb[5];
static volatile int g_jump_armed = 0;

static __attribute__((noinline)) int run_with_bare_jump(void (*fn)(void *), void *arg)
{
    if (!__builtin_setjmp(g_jb)) {
        fn(arg);
        g_jump_armed = 0;
        return 0;
    }
    g_jump_armed = 0;
    return 1;
}

static BOOL CALLBACK enum_jump_cb(HWND hwnd, LPARAM lp)
{
    (void)hwnd; (void)lp;
    if (g_jump_armed) {
        g_jump_armed = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return FALSE;
}

static void call_enum_windows(void *arg)
{
    (void)arg;
    EnumWindows(enum_jump_cb, 0);
}

static void leave_stale_undo(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 4, 4, NULL, NULL, NULL, NULL);
    g_jump_armed = 1;
    (void)run_with_bare_jump(call_enum_windows, NULL);
    if (hw) DestroyWindow(hw);
}

/* =========================================================================
 * 1. H82-DLK-01: wintab32 WTOpenW / WTClose concurrent stress
 * ========================================================================= */
typedef struct {
    WCHAR lcName[40];
    UINT  lcOptions;
    UINT  lcStatus;
    UINT  lcLocks;
    UINT  lcMsgBase;
    UINT  lcDevice;
    UINT  lcPktRate;
    DWORD lcPktData;
    DWORD lcPktMode;
    DWORD lcMoveMask;
    DWORD lcBtnDnMask;
    DWORD lcBtnUpMask;
    LONG  lcInOrgX, lcInOrgY, lcInOrgZ;
    LONG  lcInExtX, lcInExtY, lcInExtZ;
    LONG  lcOutOrgX, lcOutOrgY, lcOutOrgZ;
    LONG  lcOutExtX, lcOutExtY, lcOutExtZ;
    DWORD lcSensX, lcSensY, lcSensZ;
    BOOL  lcSysMode;
    int   lcSysOrgX, lcSysOrgY;
    int   lcSysExtX, lcSysExtY;
    DWORD lcSysSensX, lcSysSensY;
} LOGCONTEXTW_T;

typedef UINT  (WINAPI *PFN_WTInfoW)(UINT, UINT, LPVOID);
typedef HANDLE (WINAPI *PFN_WTOpenW)(HWND, LOGCONTEXTW_T *, BOOL);
typedef BOOL  (WINAPI *PFN_WTClose)(HANDLE);

static PFN_WTOpenW g_wt_open = NULL;
static PFN_WTClose g_wt_close = NULL;
static LOGCONTEXTW_T g_wt_lc;
static volatile LONG g_wt_stop = 0;
static volatile HANDLE g_wt_last = NULL;

static DWORD WINAPI wt_closer_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_wt_stop, 0, 0)) {
        HANDLE h = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_wt_last, NULL);
        if (h) {
            g_wt_close(h);
            /* Also probe adjacent handle value to race wt_open_impl lock drop */
            g_wt_close((HANDLE)((uintptr_t)h + 1));
        } else {
            Sleep(0);
        }
    }
    return 0;
}

static void test_h82_dlk_01_wintab32(void)
{
    HMODULE hm = LoadLibraryW(L"wintab32.dll");
    CHECK(hm != NULL, "H82-DLK-01 LoadLibrary(wintab32.dll) failed");
    if (!hm) return;
    PFN_WTInfoW pInfo = (PFN_WTInfoW)(void *)GetProcAddress(hm, "WTInfoW");
    g_wt_open = (PFN_WTOpenW)(void *)GetProcAddress(hm, "WTOpenW");
    g_wt_close = (PFN_WTClose)(void *)GetProcAddress(hm, "WTClose");
    CHECK(pInfo && g_wt_open && g_wt_close, "H82-DLK-01 missing wintab32 exports");
    if (!pInfo || !g_wt_open || !g_wt_close) return;

    memset(&g_wt_lc, 0, sizeof(g_wt_lc));
    UINT sz = pInfo(4 /* WTI_DEFSYSCTX */, 0, &g_wt_lc);
    CHECK(sz > 0, "H82-DLK-01 WTInfoW(WTI_DEFSYSCTX) returned 0");

    HWND hw = CreateWindowExW(0, L"STATIC", L"wt", WS_POPUP, 0, 0, 8, 8, NULL, NULL, NULL, NULL);
    g_wt_stop = 0;
    g_wt_last = NULL;
    HANDLE th = CreateThread(NULL, 0, wt_closer_thread, NULL, 0, NULL);
    CHECK(th != NULL, "H82-DLK-01 CreateThread failed");
    for (int i = 0; i < 400; i++) {
        HANDLE h = g_wt_open(hw, &g_wt_lc, TRUE);
        CHECK(h != NULL, "H82-DLK-01 WTOpenW iter=%d returned NULL", i);
        HANDLE prev = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_wt_last, h);
        if (prev) g_wt_close(prev);
    }
    InterlockedExchange(&g_wt_stop, 1);
    if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
    HANDLE rem = (HANDLE)InterlockedExchangePointer((PVOID volatile *)&g_wt_last, NULL);
    if (rem) g_wt_close(rem);
    if (hw) DestroyWindow(hw);
}

/* =========================================================================
 * 2. H82-DLK-02 #1: clipboard delayed rendering with stale undo + longjmp
 * ========================================================================= */
static volatile int g_clip_render_calls = 0;
static volatile int g_clip_jump_in_render = 0;

static LRESULT CALLBACK clip_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_RENDERFORMAT) {
        g_clip_render_calls++;
        if (g_clip_jump_in_render && g_jump_armed) {
            g_jump_armed = 0;
            __builtin_longjmp(g_jb, 1);
        }
        if (wp == CF_UNICODETEXT) {
            const WCHAR *txt = L"H82ClipOK";
            size_t bytes = (wcslen(txt) + 1) * sizeof(WCHAR);
            HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, bytes);
            if (hg) {
                void *p = GlobalLock(hg);
                if (p) { memcpy(p, txt, bytes); GlobalUnlock(hg); }
                SetClipboardData(CF_UNICODETEXT, hg);
            }
        }
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void call_get_clip_unicode(void *arg)
{
    (void)arg;
    (void)GetClipboardData(CF_UNICODETEXT);
}

static void test_h82_dlk_02_clipboard(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = clip_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaH82ClipWnd";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 4, 4, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "H82-DLK-02 clip CreateWindowExW failed");
    if (!hw) return;

    /* 2a: stale undo before GetClipboardData delayed rendering + CF_TEXT synthesis */
    CHECK(OpenClipboard(hw), "H82-DLK-02 OpenClipboard(1) failed");
    EmptyClipboard();
    SetClipboardData(CF_UNICODETEXT, NULL);
    CloseClipboard();
    leave_stale_undo();
    CHECK(OpenClipboard(hw), "H82-DLK-02 OpenClipboard(1b) failed");
    g_clip_render_calls = 0;
    g_clip_jump_in_render = 0;
    HANDLE htxt = GetClipboardData(CF_TEXT);
    CHECK(htxt != NULL && g_clip_render_calls >= 1, "H82-DLK-02 delayed CF_TEXT synthesis failed calls=%d", g_clip_render_calls);
    if (htxt) {
        const char *s = (const char *)GlobalLock(htxt);
        CHECK(s != NULL && strcmp(s, "H82ClipOK") == 0, "H82-DLK-02 CF_TEXT mismatch: %s", s ? s : "(null)");
        if (s) GlobalUnlock(htxt);
    }
    CloseClipboard();

    /* 2b: longjmp out of WM_RENDERFORMAT, then re-enter GetClipboardData cleanly */
    CHECK(OpenClipboard(hw), "H82-DLK-02 OpenClipboard(2) failed");
    EmptyClipboard();
    SetClipboardData(CF_UNICODETEXT, NULL);
    g_clip_render_calls = 0;
    g_clip_jump_in_render = 1;
    g_jump_armed = 1;
    int jumped = run_with_bare_jump(call_get_clip_unicode, NULL);
    g_clip_jump_in_render = 0;
    CHECK(jumped == 1, "H82-DLK-02 WM_RENDERFORMAT longjmp did not trigger");
    /* Re-open / re-render must NOT deadlock or stay stuck with in_render_format=true */
    HANDLE hu = GetClipboardData(CF_UNICODETEXT);
    CHECK(hu != NULL, "H82-DLK-02 post-longjmp GetClipboardData(CF_UNICODETEXT) failed");
    if (hu) {
        const WCHAR *ws = (const WCHAR *)GlobalLock(hu);
        CHECK(ws != NULL && wcscmp(ws, L"H82ClipOK") == 0, "H82-DLK-02 post-longjmp unicode mismatch");
        if (ws) GlobalUnlock(hu);
    }
    CloseClipboard();
    DestroyWindow(hw);
}

/* =========================================================================
 * 3. H82-DLK-03: LdrEnumerateLoadedModules + thread attach off LoaderUnwindLock
 * ========================================================================= */
typedef void (WINAPI *LDR_ENUM_CB)(void *entry, void *ctx, BOOLEAN *stop);
typedef LONG (WINAPI *PFN_LdrEnumerateLoadedModules)(ULONG, LDR_ENUM_CB, void *);

static volatile int g_ldr_count = 0;
static volatile int g_ldr_do_jump = 0;
static jmp_buf g_ldr_jb;

static void WINAPI ldr_enum_cb(void *entry, void *ctx, BOOLEAN *stop)
{
    (void)entry; (void)ctx;
    g_ldr_count++;
    if (g_ldr_do_jump) {
        g_ldr_do_jump = 0;
        longjmp(g_ldr_jb, 1);
    }
    if (g_ldr_count >= 4) *stop = TRUE;
}

static __attribute__((noinline)) int run_ldr_with_unwind_longjmp(PFN_LdrEnumerateLoadedModules pEnum)
{
    if (!setjmp(g_ldr_jb)) {
        pEnum(0, ldr_enum_cb, NULL);
        return 0;
    }
    return 1;
}

static DWORD WINAPI ldr_worker_thread(LPVOID arg)
{
    PFN_LdrEnumerateLoadedModules pEnum = (PFN_LdrEnumerateLoadedModules)arg;
    /* Exercises tt_thread_attach_all (sf_undo off LoaderUnwindLock) + loader lock availability */
    g_ldr_do_jump = 0;
    LONG st = pEnum(0, ldr_enum_cb, NULL);
    return (st == 0) ? 0 : 1;
}

static void test_h82_dlk_03_loader(void)
{
    HMODULE hnt = GetModuleHandleW(L"ntdll.dll");
    PFN_LdrEnumerateLoadedModules pEnum = hnt ? (PFN_LdrEnumerateLoadedModules)(void *)GetProcAddress(hnt, "LdrEnumerateLoadedModules") : NULL;
    CHECK(pEnum != NULL, "H82-DLK-03 LdrEnumerateLoadedModules missing");
    if (!pEnum) return;

    /* Leave stale undo before LdrEnumerateLoadedModules */
    leave_stale_undo();
    g_ldr_count = 0;
    g_ldr_do_jump = 0;
    LONG st = pEnum(0, ldr_enum_cb, NULL);
    CHECK(st == 0 && g_ldr_count >= 1, "H82-DLK-03 normal enum st=0x%lx count=%d", (unsigned long)st, g_ldr_count);

    /* Unwinding longjmp (RtlUnwind/RtlUnwindEx) out of callback: must release LoaderUnwindLock and retire/drain walk cleanly */
    g_ldr_count = 0;
    g_ldr_do_jump = 1;
    int jumped = run_ldr_with_unwind_longjmp(pEnum);
    g_ldr_do_jump = 0;
    CHECK(jumped == 1, "H82-DLK-03 callback longjmp did not trigger");

    /* Spawn worker threads to verify loader lock is free & tt_thread_attach_all works cleanly */
    for (int i = 0; i < 4; i++) {
        HANDLE th = CreateThread(NULL, 0, ldr_worker_thread, (LPVOID)(void *)pEnum, 0, NULL);
        CHECK(th != NULL, "H82-DLK-03 worker %d CreateThread failed", i);
        if (th) {
            DWORD wr = WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            GetExitCodeThread(th, &ec);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "H82-DLK-03 worker %d wr=%lu ec=%lu", i, (unsigned long)wr, (unsigned long)ec);
            CloseHandle(th);
        }
    }
}

/* =========================================================================
 * 4. H82-DLK-04: D2D1 MT factory operations with stale undo
 * ========================================================================= */
static void test_h82_dlk_04_d2d1(void)
{
    HMODULE hd2d = LoadLibraryW(L"d2d1.dll");
    if (!hd2d) { CHECK(0, "H82-DLK-04 LoadLibrary(d2d1.dll) failed"); return; }
    typedef HRESULT (WINAPI *PFN_CreateFac)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    PFN_CreateFac pCreate = (PFN_CreateFac)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    if (!pCreate) { CHECK(0, "H82-DLK-04 D2D1CreateFactory missing"); return; }

    static const GUID kIID_ID2D1Factory1 = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa,0x1d,0x14,0xba,0x40,0x1c,0xfa,0x1f } };
    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "H82-DLK-04 D2D1CreateFactory(MT) hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    ID2D1PathGeometry *pg = NULL;
    hr = ID2D1Factory_CreatePathGeometry((ID2D1Factory *)fac, &pg);
    CHECK(hr == S_OK && pg != NULL, "H82-DLK-04 CreatePathGeometry hr=0x%lx", (unsigned long)hr);
    if (pg) {
        ID2D1GeometrySink *sink = NULL;
        if (SUCCEEDED(ID2D1PathGeometry_Open(pg, &sink)) && sink) {
            D2D1_POINT_2F p0 = { 0.f, 0.f }, p1 = { 32.f, 0.f }, p2 = { 32.f, 32.f };
            ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
            ID2D1GeometrySink_AddLine(sink, p1);
            ID2D1GeometrySink_AddLine(sink, p2);
            ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
            ID2D1GeometrySink_Close(sink);
            IUnknown_Release((IUnknown *)sink);
        }
    }

    D2D1_RENDER_TARGET_PROPERTIES props;
    memset(&props, 0, sizeof(props));
    props.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    props.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    props.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    ID2D1DCRenderTarget *dcrt = NULL;
    hr = ID2D1Factory_CreateDCRenderTarget((ID2D1Factory *)fac, &props, &dcrt);
    if (SUCCEEDED(hr) && dcrt) {
        HDC hdc = CreateCompatibleDC(NULL);
        HBITMAP hbm = CreateCompatibleBitmap(hdc, 64, 64);
        HGDIOBJ old = SelectObject(hdc, hbm);
        RECT rc = { 0, 0, 64, 64 };
        if (SUCCEEDED(ID2D1DCRenderTarget_BindDC(dcrt, hdc, &rc))) {
            ID2D1SolidColorBrush *br = NULL;
            D2D1_COLOR_F col = { 1.f, 0.f, 0.f, 1.f };
            if (SUCCEEDED(ID2D1DCRenderTarget_CreateSolidColorBrush(dcrt, &col, NULL, &br)) && br) {
                leave_stale_undo();
                ID2D1DCRenderTarget_BeginDraw(dcrt);
                if (pg) {
                    ID2D1DCRenderTarget_FillGeometry(dcrt, (ID2D1Geometry *)pg, (ID2D1Brush *)br, NULL);
                    ID2D1DCRenderTarget_DrawGeometry(dcrt, (ID2D1Geometry *)pg, (ID2D1Brush *)br, 2.0f, NULL);
                }
                HRESULT ehr = ID2D1DCRenderTarget_EndDraw(dcrt, NULL, NULL);
                CHECK(SUCCEEDED(ehr), "H82-DLK-04 DCRenderTarget EndDraw hr=0x%lx", (unsigned long)ehr);
                IUnknown_Release((IUnknown *)br);
            }
        }
        SelectObject(hdc, old);
        DeleteObject(hbm);
        DeleteDC(hdc);
        IUnknown_Release((IUnknown *)dcrt);
    }

    if (pg) IUnknown_Release((IUnknown *)pg);
    IUnknown_Release((IUnknown *)fac);
}

/* =========================================================================
 * 5. H82-DLK-05 #4/#5: quartz IGraphBuilder + gdiplus GdipEnumerateMetafile
 * ========================================================================= */
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddFilter)(void *, void *, LPCWSTR);
    HRESULT (WINAPI *RemoveFilter)(void *, void *);
    HRESULT (WINAPI *EnumFilters)(void *, void **);
    HRESULT (WINAPI *FindFilterByName)(void *, LPCWSTR, void **);
    HRESULT (WINAPI *ConnectDirect)(void *, void *, void *, const void *);
    HRESULT (WINAPI *Reconnect)(void *, void *);
    HRESULT (WINAPI *Disconnect)(void *, void *);
    HRESULT (WINAPI *SetDefaultSyncSource)(void *);
    HRESULT (WINAPI *Connect)(void *, void *, void *);
    HRESULT (WINAPI *Render)(void *, void *);
    HRESULT (WINAPI *RenderFile)(void *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *AddSourceFilter)(void *, LPCWSTR, LPCWSTR, void **);
    HRESULT (WINAPI *SetLogFile)(void *, DWORD_PTR);
    HRESULT (WINAPI *Abort)(void *);
    HRESULT (WINAPI *ShouldOperationContinue)(void *);
    HRESULT (WINAPI *AddSourceFilterForMoniker)(void *, void *, void *, LPCWSTR, void **);
    HRESULT (WINAPI *ReconnectEx)(void *, void *, const void *);
    HRESULT (WINAPI *RenderEx)(void *, void *, DWORD, DWORD *);
} IGB2_Vtbl;
typedef struct { const IGB2_Vtbl *lpVtbl; } IGB2_Obj;

static void test_h82_dlk_05_quartz(void)
{
    static const GUID kCLSID_FilterGraph = { 0xe436ebb3, 0x524f, 0x11ce, { 0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
    static const GUID kIID_IFilterGraph2 = { 0x36b73882, 0xc2c8, 0x11cf, { 0x8b,0x46,0x00,0x80,0x5f,0x6c,0xef,0x60 } };
    IGB2_Obj *gb = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_FilterGraph, NULL, CLSCTX_INPROC_SERVER, &kIID_IFilterGraph2, (void **)&gb);
    CHECK(hr == S_OK && gb != NULL, "H82-DLK-05 CoCreateInstance(FilterGraph) hr=0x%lx", (unsigned long)hr);
    if (!gb) return;

    leave_stale_undo();
    hr = gb->lpVtbl->RenderFile(gb, L"Z:\\nonexistent_h82_dlk_05_file.avi", NULL);
    CHECK(FAILED(hr), "H82-DLK-05 RenderFile(missing) unexpectedly succeeded");

    leave_stale_undo();
    hr = gb->lpVtbl->Render(gb, NULL);
    CHECK(hr == E_POINTER, "H82-DLK-05 Render(NULL) hr=0x%lx", (unsigned long)hr);

    leave_stale_undo();
    hr = gb->lpVtbl->RenderEx(gb, NULL, 1 /* AM_RENDEREX_RENDERTOEXISTINGRENDERERS */, NULL);
    CHECK(hr == E_POINTER, "H82-DLK-05 RenderEx(NULL,1) hr=0x%lx", (unsigned long)hr);

    gb->lpVtbl->Release(gb);
}

typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_IN;
typedef struct { float x, y; } GP_PTF;
typedef struct { float x, y, w, h; } GP_RECTF;
typedef BOOL (CALLBACK *GP_ENUM_CB)(int, UINT, UINT, const BYTE *, void *);

static volatile int g_gp_enum_calls = 0;
static volatile int g_gp_do_jump = 0;

static BOOL CALLBACK gp_enum_cb(int recType, UINT flags, UINT dataSize, const BYTE *data, void *ctx)
{
    (void)recType; (void)flags; (void)dataSize; (void)data; (void)ctx;
    g_gp_enum_calls++;
    if (g_gp_do_jump && g_jump_armed) {
        g_jump_armed = 0;
        __builtin_longjmp(g_jb, 1);
    }
    return TRUE;
}

typedef struct {
    int (WINAPI *pEnum)(void *, void *, const GP_PTF *, INT, const GP_RECTF *, int, GP_ENUM_CB, void *, void *);
    void *g, *mf;
    GP_PTF dst[3];
    GP_RECTF src;
} GpEnumArgs;

static void call_gp_enum(void *arg)
{
    GpEnumArgs *a = (GpEnumArgs *)arg;
    a->pEnum(a->g, a->mf, a->dst, 3, &a->src, 2 /* UnitPixel */, gp_enum_cb, NULL, NULL);
}

static void test_h82_dlk_05_gdiplus(void)
{
    HMODULE hg = LoadLibraryW(L"gdiplus.dll");
    CHECK(hg != NULL, "H82-DLK-05 LoadLibrary(gdiplus.dll) failed");
    if (!hg) return;
    typedef int (WINAPI *PFN_Start)(ULONG_PTR *, const GP_IN *, void *);
    typedef void (WINAPI *PFN_Stop)(ULONG_PTR);
    typedef int (WINAPI *PFN_FromHDC)(HDC, void **);
    typedef int (WINAPI *PFN_DelG)(void *);
    typedef int (WINAPI *PFN_CreateMf)(HENHMETAFILE, BOOL, void **);
    typedef int (WINAPI *PFN_DispImg)(void *);
    typedef int (WINAPI *PFN_EnumMf)(void *, void *, const GP_PTF *, INT, const GP_RECTF *, int, GP_ENUM_CB, void *, void *);

    PFN_Start pStart = (PFN_Start)(void *)GetProcAddress(hg, "GdiplusStartup");
    PFN_Stop pStop = (PFN_Stop)(void *)GetProcAddress(hg, "GdiplusShutdown");
    PFN_FromHDC pFromHDC = (PFN_FromHDC)(void *)GetProcAddress(hg, "GdipCreateFromHDC");
    PFN_DelG pDelG = (PFN_DelG)(void *)GetProcAddress(hg, "GdipDeleteGraphics");
    PFN_CreateMf pCreateMf = (PFN_CreateMf)(void *)GetProcAddress(hg, "GdipCreateMetafileFromEmf");
    PFN_DispImg pDispImg = (PFN_DispImg)(void *)GetProcAddress(hg, "GdipDisposeImage");
    PFN_EnumMf pEnumMf = (PFN_EnumMf)(void *)GetProcAddress(hg, "GdipEnumerateMetafileSrcRectDestPoints");
    if (!pStart || !pStop || !pFromHDC || !pDelG || !pCreateMf || !pDispImg || !pEnumMf) {
        CHECK(0, "H82-DLK-05 missing gdiplus exports");
        return;
    }

    ULONG_PTR tok = 0;
    GP_IN in = { 1, NULL, FALSE, FALSE };
    if (pStart(&tok, &in, NULL) != 0) { CHECK(0, "H82-DLK-05 GdiplusStartup failed"); return; }

    HDC emfdc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    Rectangle(emfdc, 0, 0, 32, 32);
    HENHMETAFILE hemf = CloseEnhMetaFile(emfdc);
    HDC memdc = CreateCompatibleDC(NULL);
    HBITMAP hbm = CreateCompatibleBitmap(memdc, 64, 64);
    HGDIOBJ old = SelectObject(memdc, hbm);

    void *gfx = NULL, *mf = NULL;
    CHECK(pFromHDC(memdc, &gfx) == 0 && gfx != NULL, "H82-DLK-05 GdipCreateFromHDC failed");
    CHECK(hemf && pCreateMf(hemf, TRUE, &mf) == 0 && mf != NULL, "H82-DLK-05 GdipCreateMetafileFromEmf failed");
    if (gfx && mf) {
        GpEnumArgs a;
        a.pEnum = pEnumMf;
        a.g = gfx;
        a.mf = mf;
        a.dst[0] = (GP_PTF){ 0.f, 0.f };
        a.dst[1] = (GP_PTF){ 32.f, 0.f };
        a.dst[2] = (GP_PTF){ 0.f, 32.f };
        a.src = (GP_RECTF){ 0.f, 0.f, 32.f, 32.f };

        /* 5a: stale undo before GdipEnumerateMetafileSrcRectDestPoints */
        leave_stale_undo();
        g_gp_enum_calls = 0;
        g_gp_do_jump = 0;
        int st = pEnumMf(gfx, mf, a.dst, 3, &a.src, 2, gp_enum_cb, NULL, NULL);
        CHECK(st == 0 && g_gp_enum_calls >= 1, "H82-DLK-05 normal enum st=%d calls=%d", st, g_gp_enum_calls);

        /* 5b: longjmp out of callback, then re-enumerate same metafile (must NOT return ObjectBusy!) */
        g_gp_enum_calls = 0;
        g_gp_do_jump = 1;
        g_jump_armed = 1;
        int jumped = run_with_bare_jump(call_gp_enum, &a);
        g_gp_do_jump = 0;
        CHECK(jumped == 1, "H82-DLK-05 enum callback longjmp did not trigger");

        g_gp_enum_calls = 0;
        st = pEnumMf(gfx, mf, a.dst, 3, &a.src, 2, gp_enum_cb, NULL, NULL);
        CHECK(st == 0 && g_gp_enum_calls >= 1, "H82-DLK-05 post-longjmp enum st=%d calls=%d", st, g_gp_enum_calls);
    }
    if (mf) pDispImg(mf);
    if (gfx) pDelG(gfx);
    SelectObject(memdc, old);
    DeleteObject(hbm);
    DeleteDC(memdc);
    pStop(tok);
}

/* =========================================================================
 * 6. H82-DLK-06: un-locked /proc/self/fd mmap across atom/pipe/share/user32/clip/cursor/wnf/xwin
 * ========================================================================= */
static volatile LONG g_proc_stop = 0;
static volatile DWORD g_proc_pid = 0;

static DWORD WINAPI proc_poll_thread(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_proc_stop, 0, 0)) {
        DWORD pid = (DWORD)InterlockedCompareExchange((volatile LONG *)&g_proc_pid, 0, 0);
        if (pid) {
            HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if (h) {
                FILETIME c, e, k, u;
                GetProcessTimes(h, &c, &e, &k, &u);
                CloseHandle(h);
            }
        } else {
            Sleep(0);
        }
    }
    return 0;
}

static int run_shm_child(const char *mode, const char *ready_a, const char *quit_a, const char *pipe_a, const char *file_a)
{
    WCHAR ready_w[128], quit_w[128], pipe_w[160], file_w[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, ready_a, -1, ready_w, 128);
    MultiByteToWideChar(CP_UTF8, 0, quit_a, -1, quit_w, 128);
    MultiByteToWideChar(CP_UTF8, 0, pipe_a, -1, pipe_w, 160);
    MultiByteToWideChar(CP_UTF8, 0, file_a, -1, file_w, MAX_PATH);

    HANDLE ready = OpenEventW(EVENT_MODIFY_STATE, FALSE, ready_w);
    HANDLE quit = OpenEventW(SYNCHRONIZE, FALSE, quit_w);
    if (!ready || !quit) return 10;

    /* Touch all 10 H82-DLK-06 subsystems in the child:
     * atom, pipe, share, user32_input, user32_display, clipboard, cursoricon, user32_misc, xwindow */
    ATOM a = GlobalAddAtomW(L"TitaniaH82Dlk06Atom");
    if (!a) return 11;
    HANDLE hp = CreateNamedPipeW(pipe_w, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 50, NULL);
    if (hp == INVALID_HANDLE_VALUE) return 12;
    HANDLE hf = CreateFileW(file_w, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return 13;
    (void)GetAsyncKeyState(VK_SHIFT);
    (void)GetSystemMetrics(SM_CMONITORS);
    (void)LoadCursorW(NULL, MAKEINTRESOURCEW(32512));
    HWND hw = CreateWindowExW(0, L"STATIC", L"c", WS_POPUP, 0, 0, 4, 4, NULL, NULL, NULL, NULL);
    if (hw && OpenClipboard(hw)) CloseClipboard();
    (void)GetForegroundWindow();

    SetEvent(ready);
    if (!strcmp(mode, "clean")) {
        WaitForSingleObject(quit, 10000);
        /* Exit WITHOUT closing hp/hf so kernel exit_files() drops OFD locks immediately! */
        ExitProcess(0);
    } else {
        WaitForSingleObject(quit, 15000);
        ExitProcess(14);
    }
    return 0;
}

static void test_h82_dlk_06_unflocked_mmap(void)
{
    WCHAR exe[MAX_PATH], tmpdir[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(elen > 0 && elen < MAX_PATH, "H82-DLK-06 GetModuleFileNameW failed");
    GetTempPathW(MAX_PATH, tmpdir);
    if (!elen) return;

    g_proc_stop = 0;
    g_proc_pid = 0;
    HANDLE ht = CreateThread(NULL, 0, proc_poll_thread, NULL, 0, NULL);

    DWORD pid = GetCurrentProcessId();
    for (int iter = 0; iter < 10; iter++) {
        int kill_mode = (iter & 1);
        WCHAR ready_w[128], quit_w[128], pipe_w[160], file_w[MAX_PATH], cmd[1024];
        swprintf(ready_w, 128, L"TitaniaH82ShmReady_%lu_%d", (unsigned long)pid, iter);
        swprintf(quit_w,  128, L"TitaniaH82ShmQuit_%lu_%d",  (unsigned long)pid, iter);
        swprintf(pipe_w,  160, L"\\\\.\\pipe\\titania_h82_dlk06_%lu_%d", (unsigned long)pid, iter);
        swprintf(file_w,  MAX_PATH, L"%stitania_h82_dlk06_%lu_%d.tmp", tmpdir, (unsigned long)pid, iter);

        HANDLE ready = CreateEventW(NULL, TRUE, FALSE, ready_w);
        HANDLE quit  = CreateEventW(NULL, TRUE, FALSE, quit_w);
        CHECK(ready && quit, "H82-DLK-06 iter=%d CreateEvent failed", iter);
        if (!ready || !quit) break;

        swprintf(cmd, 1024, L"\"%ls\" --shm-child %hs %ls %ls %ls %ls",
                 exe, kill_mode ? "kill" : "clean", ready_w, quit_w, pipe_w, file_w);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "H82-DLK-06 iter=%d CreateProcessW failed err=%lu", iter, (unsigned long)GetLastError());
        if (ok) {
            InterlockedExchange((volatile LONG *)&g_proc_pid, (LONG)pi.dwProcessId);
            DWORD wr = WaitForSingleObject(ready, 10000);
            CHECK(wr == WAIT_OBJECT_0, "H82-DLK-06 iter=%d child ready wr=%lu", iter, (unsigned long)wr);

            /* While child is alive, WaitNamedPipeW must see live listening server */
            CHECK(WaitNamedPipeW(pipe_w, 500) == TRUE, "H82-DLK-06 iter=%d live WaitNamedPipeW failed err=%lu", iter, (unsigned long)GetLastError());

            if (kill_mode) TerminateProcess(pi.hProcess, 77);
            else SetEvent(quit);

            DWORD ew = WaitForSingleObject(pi.hProcess, 10000);
            CHECK(ew == WAIT_OBJECT_0, "H82-DLK-06 iter=%d child exit wait=%lu", iter, (unsigned long)ew);
            InterlockedExchange((volatile LONG *)&g_proc_pid, 0);

            /* Immediately after child exits, OFD locks on pipe ns & share file MUST be gone! */
            DWORD t0 = GetTickCount();
            BOOL wnp = WaitNamedPipeW(pipe_w, 2000);
            DWORD wnp_err = GetLastError();
            DWORD dt = GetTickCount() - t0;
            CHECK(!wnp && wnp_err == ERROR_FILE_NOT_FOUND && dt < 1500,
                  "H82-DLK-06 iter=%d post-exit WaitNamedPipeW ok=%d err=%lu dt=%lu", iter, (int)wnp, (unsigned long)wnp_err, (unsigned long)dt);

            HANDLE hf = CreateFileW(file_w, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
            CHECK(hf != INVALID_HANDLE_VALUE, "H82-DLK-06 iter=%d post-exit exclusive CreateFileW failed err=%lu", iter, (unsigned long)GetLastError());
            if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        DeleteFileW(file_w);
        CloseHandle(quit);
        CloseHandle(ready);
    }

    InterlockedExchange(&g_proc_stop, 1);
    if (ht) { WaitForSingleObject(ht, 5000); CloseHandle(ht); }
}

/* =========================================================================
 * 7. H82-DLK-07: file_lock.cpp sync LockFileEx wait + CancelSynchronousIo
 * ========================================================================= */
typedef struct {
    HANDLE hf;
    HANDLE started;
    BOOL locked;
    DWORD err;
} FlCancelCtx;

static DWORD WINAPI fl_wait_thread(LPVOID arg)
{
    FlCancelCtx *c = (FlCancelCtx *)arg;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    SetEvent(c->started);
    c->locked = LockFileEx(c->hf, 0 /* shared blocking */, 0, 16, 0, &ov);
    c->err = c->locked ? 0 : GetLastError();
    return 0;
}

static void test_h82_dlk_07_file_lock(void)
{
    WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(path, MAX_PATH, L"%stitania_h82_dlk07_%lu.tmp", tmpdir, (unsigned long)GetCurrentProcessId());
    HANDLE h1 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "H82-DLK-07 CreateFileW failed");
    if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        WriteFile(h1, "0123456789abcdef", 16, &nw, NULL);
        OVERLAPPED ov1;
        memset(&ov1, 0, sizeof(ov1));
        CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov1), "H82-DLK-07 initial exclusive lock failed");

        FlCancelCtx ctx = { h2, CreateEventW(NULL, TRUE, FALSE, NULL), FALSE, 0 };
        HANDLE th = CreateThread(NULL, 0, fl_wait_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "H82-DLK-07 CreateThread failed");
        if (th) {
            WaitForSingleObject(ctx.started, 5000);
            Sleep(30);
            CancelSynchronousIo(th);
            DWORD wr = WaitForSingleObject(th, 5000);
            CHECK(wr == WAIT_OBJECT_0 && !ctx.locked, "H82-DLK-07 cancel wait wr=%lu locked=%d err=%lu",
                  (unsigned long)wr, (int)ctx.locked, (unsigned long)ctx.err);
            CloseHandle(th);
        }
        CloseHandle(ctx.started);
        UnlockFileEx(h1, 0, 16, 0, &ov1);

        /* Verify no leaked shared lock blocks exclusive re-lock on h2 */
        OVERLAPPED ov2;
        memset(&ov2, 0, sizeof(ov2));
        CHECK(LockFileEx(h2, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov2),
              "H82-DLK-07 post-cancel exclusive lock failed err=%lu", (unsigned long)GetLastError());
        UnlockFileEx(h2, 0, 16, 0, &ov2);
    }
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    DeleteFileW(path);
}

/* =========================================================================
 * 8. H82-AV-13: pipe.cpp WaitNamedPipeW / WaitNamedPipeA edge cases
 * ========================================================================= */
static void test_h82_av_13_wait_named_pipe(void)
{
    SetLastError(0);
    BOOL r = WaitNamedPipeW(NULL, 0);
    CHECK(!r && GetLastError() == ERROR_BAD_PATHNAME, "H82-AV-13 WaitNamedPipeW(NULL) r=%d err=%lu", (int)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = WaitNamedPipeA(NULL, 0);
    CHECK(!r && GetLastError() == ERROR_BAD_PATHNAME, "H82-AV-13 WaitNamedPipeA(NULL) r=%d err=%lu", (int)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = WaitNamedPipeW(L"not_a_pipe", 0);
    CHECK(!r && GetLastError() == ERROR_BAD_PATHNAME, "H82-AV-13 WaitNamedPipeW(bad) r=%d err=%lu", (int)r, (unsigned long)GetLastError());

    SetLastError(0);
    r = WaitNamedPipeW(L"\\\\.\\pipe\\titania_h82_av13_nonexistent", 0);
    CHECK(!r && GetLastError() == ERROR_FILE_NOT_FOUND, "H82-AV-13 WaitNamedPipeW(missing) r=%d err=%lu", (int)r, (unsigned long)GetLastError());
}

int main(int argc, char **argv)
{
    if (argc == 7 && !strcmp(argv[1], "--shm-child"))
        return run_shm_child(argv[2], argv[3], argv[4], argv[5], argv[6]);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h82_dlk_01_wintab32();
    test_h82_dlk_02_clipboard();
    test_h82_dlk_03_loader();
    test_h82_dlk_04_d2d1();
    test_h82_dlk_05_quartz();
    test_h82_dlk_05_gdiplus();
    test_h82_dlk_06_unflocked_mmap();
    test_h82_dlk_07_file_lock();
    test_h82_av_13_wait_named_pipe();

    CoUninitialize();

    if (g_fails) {
        fprintf(stderr, "TEST_H82_P1_DLK1_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H82_P1_DLK1_1440 OK\n");
    return 0;
}
