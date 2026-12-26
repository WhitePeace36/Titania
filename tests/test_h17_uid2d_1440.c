/*
 * Hunt-17 UI / DWrite / D2D1 regression tests:
 *   - H17B-11 (src/user32_display.cpp): check_window_dpi_changed UnwindUndo on w->in_dpi_change
 *             across WM_DPICHANGED / WM_DPICHANGED_BEFOREPARENT SEH unwinds.
 *   - SIB-ALIM-21 (src/user32_events.cpp): DefWindowProcW / DefWindowProcA WM_SETTEXT
 *             unbounded length (> 65536 WCHARs/chars) + bad pointer handling.
 *   - H17B-9 (src/dwrite_tables.cpp): dwrite_translate_color_run* unprobed out in v0 wrapper,
 *             post-AppCall raw glyphOffsets read & *out write, and SEH unwind of ColorRuns / face.
 *   - H17B-5 (src/d2d1_target.cpp): Bitmap::CopyFromRenderTarget ComPin on this & src_bmp across
 *             D3D11 AppCalls (r->leave / copy_region).
 *   - H17B-10 (src/d2d1_target.cpp): DCFront::GetGlyphRunWorldBounds post-AppCall raw *out write.
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <d3d11.h>
#include <dxgi.h>
#include <wincodec.h>
#include <dwrite_3.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define BAD_PTR ((void *)(uintptr_t)0x10)
#define TEST_SEH_CODE 0xE0001740u

DEFINE_GUID(IID_ID2D1Factory1_L, 0xbb12d362, 0xdaee, 0x4b9a, 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f);

static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid && code == TEST_SEH_CODE) {
        g_veh_code = code;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static ULONG get_refcount(void *unk)
{
    IUnknown_AddRef((IUnknown *)unk);
    return IUnknown_Release((IUnknown *)unk);
}

static size_t page_size(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwPageSize ? si.dwPageSize : 4096;
}

/* =====================================================================
 * 1. H17B-11 (src/user32_display.cpp): check_window_dpi_changed SEH unwind
 * ===================================================================== */
typedef struct {
    UINT32 type;
    UINT32 size;
    LUID adapterId;
    UINT32 id;
    INT32 relativeScale;
} SET_DPI_SCALE_INFO;

static int g_dpi_calls = 0;
static int g_dpi_throw_on_parent = 0;
static int g_dpi_throw_on_child = 0;
static UINT g_dpi_last = 0;
static int g_child_before_calls = 0;
static HANDLE g_dpi_kill_thread = NULL;
static int g_dpi_killed = 0;

static LRESULT CALLBACK dpi_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x02E0 /* WM_DPICHANGED */) {
        g_dpi_calls++;
        g_dpi_last = LOWORD(wp);
        if (g_dpi_kill_thread) {
            HANDLE kt = g_dpi_kill_thread;
            g_dpi_kill_thread = NULL;
            TerminateThread(kt, 1);
            WaitForSingleObject(kt, 5000);
            g_dpi_killed = 1;
            return 0;
        }
        if (g_dpi_throw_on_parent) {
            g_dpi_throw_on_parent = 0;
            RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static DWORD WINAPI dpi_xthread_mover(void *arg)
{
    HWND parent = (HWND)arg;
    SetWindowPos(parent, NULL, 70, 70, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    return 0;
}

static LRESULT CALLBACK dpi_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == 0x02E2 /* WM_DPICHANGED_BEFOREPARENT */) {
        g_child_before_calls++;
        if (g_dpi_throw_on_child) {
            g_dpi_throw_on_child = 0;
            RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        }
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static BOOL set_mon0_dpi_step(LUID adapter, UINT32 src_id, INT32 step)
{
    SET_DPI_SCALE_INFO info;
    memset(&info, 0, sizeof info);
    info.type = (UINT32)-4; /* DISPLAYCONFIG_DEVICE_INFO_SET_SOURCE_DPI_SCALE */
    info.size = sizeof info;
    info.adapterId = adapter;
    info.id = src_id;
    info.relativeScale = step;
    return DisplayConfigSetDeviceInfo((DISPLAYCONFIG_DEVICE_INFO_HEADER *)&info) == ERROR_SUCCESS;
}

static void test_h17b11_dpi_unwind(void)
{
    typedef BOOL (WINAPI *pSetProcDpiCtx)(HANDLE);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    pSetProcDpiCtx set_ctx = u32 ? (pSetProcDpiCtx)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext") : NULL;
    CHECK(set_ctx != NULL, "H17B-11 SetProcessDpiAwarenessContext present");
    if (set_ctx) set_ctx((HANDLE)(intptr_t)-4 /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */);

    UINT32 npaths = 0, nmodes = 0;
    LONG qrc = GetDisplayConfigBufferSizes(QDC_ONLY_ACTIVE_PATHS, &npaths, &nmodes);
    CHECK(qrc == ERROR_SUCCESS && npaths >= 1, "H17B-11 GetDisplayConfigBufferSizes rc=%ld npaths=%u", (long)qrc, npaths);
    if (qrc != ERROR_SUCCESS || !npaths) return;

    DISPLAYCONFIG_PATH_INFO *paths = (DISPLAYCONFIG_PATH_INFO *)calloc(npaths, sizeof *paths);
    DISPLAYCONFIG_MODE_INFO *modes = (DISPLAYCONFIG_MODE_INFO *)calloc(nmodes ? nmodes : 1, sizeof *modes);
    qrc = QueryDisplayConfig(QDC_ONLY_ACTIVE_PATHS, &npaths, paths, &nmodes, modes, NULL);
    CHECK(qrc == ERROR_SUCCESS && npaths >= 1, "H17B-11 QueryDisplayConfig rc=%ld", (long)qrc);
    LUID adapter = paths[0].sourceInfo.adapterId;
    UINT32 src_id = paths[0].sourceInfo.id;
    free(paths);
    free(modes);
    if (qrc != ERROR_SUCCESS) return;

    WNDCLASSW wc = {};
    wc.lpfnWndProc = dpi_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H17B11Parent";
    RegisterClassW(&wc);
    wc.lpfnWndProc = dpi_child_proc;
    wc.lpszClassName = L"H17B11Child";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"H17B11Parent", L"p", WS_OVERLAPPEDWINDOW, 10, 10, 200, 150, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, L"H17B11Child", L"c", WS_CHILD | WS_VISIBLE, 5, 5, 50, 50, parent, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL && child != NULL, "H17B-11 create parent/child");
    if (!parent || !child) {
        if (child) DestroyWindow(child);
        if (parent) DestroyWindow(parent);
        return;
    }

    /* Prime w->last_dpi at step 0 (96 DPI) via an initial move */
    CHECK(set_mon0_dpi_step(adapter, src_id, 0), "H17B-11 set step 0");
    SetWindowPos(parent, NULL, 20, 20, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);

    /* 1a. Raise SEH inside parent WM_DPICHANGED (96 -> 120) */
    g_dpi_calls = 0;
    g_dpi_last = 0;
    g_dpi_throw_on_parent = 1;
    CHECK(set_mon0_dpi_step(adapter, src_id, 1), "H17B-11 set step 1 (120)");
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        SetWindowPos(parent, NULL, 30, 30, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == TEST_SEH_CODE && g_dpi_calls == 1,
          "H17B-11a SEH unwind in WM_DPICHANGED caught (code=%#lx calls=%d)", (unsigned long)g_veh_code, g_dpi_calls);

    /* Next DPI change (120 -> 96) must NOT be suppressed by stuck in_dpi_change */
    CHECK(set_mon0_dpi_step(adapter, src_id, 0), "H17B-11 restore step 0 (96)");
    SetWindowPos(parent, NULL, 40, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    CHECK(g_dpi_calls == 2 && g_dpi_last == 96,
          "H17B-11a subsequent WM_DPICHANGED delivered after SEH unwind (calls=%d dpi=%u)", g_dpi_calls, g_dpi_last);

    /* 1b. Raise SEH inside child WM_DPICHANGED_BEFOREPARENT (96 -> 120) */
    g_child_before_calls = 0;
    g_dpi_throw_on_child = 1;
    CHECK(set_mon0_dpi_step(adapter, src_id, 1), "H17B-11 set step 1 for child unwind");
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        SetWindowPos(parent, NULL, 50, 50, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        g_veh_armed = 0;
    }
    CHECK(g_veh_code == TEST_SEH_CODE && g_child_before_calls == 1,
          "H17B-11b SEH unwind in WM_DPICHANGED_BEFOREPARENT caught (code=%#lx child_calls=%d)",
          (unsigned long)g_veh_code, g_child_before_calls);

    /* Subsequent DPI change (120 -> 96) must still deliver WM_DPICHANGED */
    CHECK(set_mon0_dpi_step(adapter, src_id, 0), "H17B-11 restore step 0 after child unwind");
    SetWindowPos(parent, NULL, 60, 60, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    CHECK(g_dpi_calls == 3 && g_dpi_last == 96,
          "H17B-11b subsequent WM_DPICHANGED delivered after child SEH unwind (calls=%d dpi=%u)", g_dpi_calls, g_dpi_last);

    /* 1c (R1 #3): Cross-thread TerminateThread during WM_DPICHANGED must clear in_dpi_change (at_end=true) */
    g_dpi_killed = 0;
    CHECK(set_mon0_dpi_step(adapter, src_id, 1), "H17B-11c set step 1 for cross-thread terminate");
    HANDLE th = CreateThread(NULL, 0, dpi_xthread_mover, parent, CREATE_SUSPENDED, NULL);
    CHECK(th != NULL, "H17B-11c CreateThread");
    if (th) {
        g_dpi_kill_thread = th;
        ResumeThread(th);
        DWORD deadline = GetTickCount() + 4000;
        while (!g_dpi_killed && GetTickCount() < deadline) {
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if (!g_dpi_killed) MsgWaitForMultipleObjects(1, &th, FALSE, 50, QS_ALLINPUT);
        }
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        CHECK(g_dpi_killed == 1 && g_dpi_calls == 4,
              "H17B-11c cross-thread mover terminated inside WM_DPICHANGED (killed=%d calls=%d)", g_dpi_killed, g_dpi_calls);
        CHECK(set_mon0_dpi_step(adapter, src_id, 0), "H17B-11c restore step 0");
        SetWindowPos(parent, NULL, 80, 80, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        CHECK(g_dpi_calls == 5 && g_dpi_last == 96,
              "H17B-11c subsequent WM_DPICHANGED delivered after cross-thread TerminateThread (calls=%d dpi=%u)", g_dpi_calls, g_dpi_last);
    }

    DestroyWindow(child);
    DestroyWindow(parent);
}

/* =====================================================================
 * 2. SIB-ALIM-21 (src/user32_events.cpp): DefWindowProcW/A WM_SETTEXT > 65536
 * ===================================================================== */
static int g_namechange_throw = 0;
static int g_namechange_hits = 0;
static HWND g_namechange_hwnd = NULL;

static void CALLBACK namechange_hook(HWINEVENTHOOK hk, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD t)
{
    (void)hk; (void)obj; (void)child; (void)tid; (void)t;
    if (ev == EVENT_OBJECT_NAMECHANGE && h == g_namechange_hwnd) {
        g_namechange_hits++;
        if (g_namechange_throw) {
            g_namechange_throw = 0;
            RaiseException(TEST_SEH_CODE, 0, 0, NULL);
        }
    }
}

static void test_sib_alim21_wm_settext(void)
{
    HWND h = CreateWindowExW(0, L"STATIC", L"init", 0, 0, 0, 10, 10, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "SIB-ALIM-21 CreateWindowExW");
    if (!h) return;

    enum { BIG_LEN = 70000 };
    WCHAR *big_w = (WCHAR *)malloc((BIG_LEN + 1) * sizeof(WCHAR));
    WCHAR *got_w = (WCHAR *)malloc((BIG_LEN + 2) * sizeof(WCHAR));
    char *big_a = (char *)malloc(BIG_LEN + 1);
    char *got_a = (char *)malloc(BIG_LEN + 2);
    CHECK(big_w && got_w && big_a && got_a, "SIB-ALIM-21 alloc buffers");
    if (big_w && got_w && big_a && got_a) {
        for (int i = 0; i < BIG_LEN; i++) big_w[i] = (WCHAR)(L'A' + (i % 26));
        big_w[0] = L'W';
        big_w[BIG_LEN - 1] = L'Z';
        big_w[BIG_LEN] = 0;

        LRESULT lr = DefWindowProcW(h, WM_SETTEXT, 0, (LPARAM)big_w);
        CHECK(lr == TRUE, "SIB-ALIM-21 DefWindowProcW WM_SETTEXT 70000 WCHARs returned %ld (want 1)", (long)lr);
        LRESULT len = DefWindowProcW(h, WM_GETTEXTLENGTH, 0, 0);
        CHECK(len == BIG_LEN, "SIB-ALIM-21 WM_GETTEXTLENGTH W = %ld (want %d)", (long)len, BIG_LEN);
        memset(got_w, 0xCC, (BIG_LEN + 2) * sizeof(WCHAR));
        LRESULT got = DefWindowProcW(h, WM_GETTEXT, BIG_LEN + 1, (LPARAM)got_w);
        CHECK(got == BIG_LEN && got_w[0] == L'W' && got_w[BIG_LEN - 1] == L'Z' && got_w[BIG_LEN] == 0 &&
              memcmp(got_w, big_w, (BIG_LEN + 1) * sizeof(WCHAR)) == 0,
              "SIB-ALIM-21 WM_GETTEXT W roundtrip (got=%ld)", (long)got);

        for (int i = 0; i < BIG_LEN; i++) big_a[i] = (char)('a' + (i % 26));
        big_a[0] = 'X';
        big_a[BIG_LEN - 1] = 'Y';
        big_a[BIG_LEN] = 0;

        lr = DefWindowProcA(h, WM_SETTEXT, 0, (LPARAM)big_a);
        CHECK(lr == TRUE, "SIB-ALIM-21 DefWindowProcA WM_SETTEXT 70000 chars returned %ld (want 1)", (long)lr);
        len = DefWindowProcA(h, WM_GETTEXTLENGTH, 0, 0);
        CHECK(len == BIG_LEN, "SIB-ALIM-21 WM_GETTEXTLENGTH A = %ld (want %d)", (long)len, BIG_LEN);
        memset(got_a, 0xCC, BIG_LEN + 2);
        got = DefWindowProcA(h, WM_GETTEXT, BIG_LEN + 1, (LPARAM)got_a);
        CHECK(got == BIG_LEN && got_a[0] == 'X' && got_a[BIG_LEN - 1] == 'Y' && got_a[BIG_LEN] == 0 &&
              memcmp(got_a, big_a, BIG_LEN + 1) == 0,
              "SIB-ALIM-21 WM_GETTEXT A roundtrip (got=%ld)", (long)got);

        /* Bad pointers must return FALSE without faulting; NULL clears title */
        size_t ps = page_size();
        void *noacc = VirtualAlloc(NULL, ps, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(DefWindowProcW(h, WM_SETTEXT, 0, (LPARAM)BAD_PTR) == FALSE, "SIB-ALIM-21 W BAD_PTR -> FALSE");
        CHECK(DefWindowProcA(h, WM_SETTEXT, 0, (LPARAM)BAD_PTR) == FALSE, "SIB-ALIM-21 A BAD_PTR -> FALSE");
        if (noacc) {
            CHECK(DefWindowProcW(h, WM_SETTEXT, 0, (LPARAM)noacc) == FALSE, "SIB-ALIM-21 W PAGE_NOACCESS -> FALSE");
            CHECK(DefWindowProcA(h, WM_SETTEXT, 0, (LPARAM)noacc) == FALSE, "SIB-ALIM-21 A PAGE_NOACCESS -> FALSE");
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
        CHECK(DefWindowProcW(h, WM_SETTEXT, 0, 0) == TRUE && DefWindowProcW(h, WM_GETTEXTLENGTH, 0, 0) == 0,
              "SIB-ALIM-21 W NULL clears title");
        CHECK(DefWindowProcA(h, WM_SETTEXT, 0, 0) == TRUE && DefWindowProcA(h, WM_GETTEXTLENGTH, 0, 0) == 0,
              "SIB-ALIM-21 A NULL clears title");

        /* R1 #2: SEH unwind from in-context EVENT_OBJECT_NAMECHANGE hook during WM_SETTEXT W & A */
        g_namechange_hwnd = h;
        g_namechange_hits = 0;
        HWINEVENTHOOK whk = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE, GetModuleHandleW(NULL),
                                            namechange_hook, GetCurrentProcessId(), GetCurrentThreadId(),
                                            WINEVENT_INCONTEXT);
        CHECK(whk != NULL, "SIB-ALIM-21 R1-2 SetWinEventHook(INCONTEXT)");
        if (whk) {
            g_namechange_throw = 1;
            g_veh_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                DefWindowProcW(h, WM_SETTEXT, 0, (LPARAM)big_w);
                g_veh_armed = 0;
            }
            CHECK(g_veh_code == TEST_SEH_CODE && DefWindowProcW(h, WM_GETTEXTLENGTH, 0, 0) == BIG_LEN,
                  "SIB-ALIM-21 R1-2 W NAMECHANGE SEH unwind clean (code=%#lx len=%ld)",
                  (unsigned long)g_veh_code, (long)DefWindowProcW(h, WM_GETTEXTLENGTH, 0, 0));

            g_namechange_throw = 1;
            g_veh_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                DefWindowProcA(h, WM_SETTEXT, 0, (LPARAM)big_a);
                g_veh_armed = 0;
            }
            CHECK(g_veh_code == TEST_SEH_CODE && DefWindowProcA(h, WM_GETTEXTLENGTH, 0, 0) == BIG_LEN,
                  "SIB-ALIM-21 R1-2 A NAMECHANGE SEH unwind clean (code=%#lx len=%ld)",
                  (unsigned long)g_veh_code, (long)DefWindowProcA(h, WM_GETTEXTLENGTH, 0, 0));
            UnhookWinEvent(whk);
        }
        g_namechange_hwnd = NULL;
    }
    free(big_w);
    free(got_w);
    free(big_a);
    free(got_a);
    DestroyWindow(h);
}

/* =====================================================================
 * 3. H17B-9 (src/dwrite_tables.cpp): dwrite_translate_color_run* safety
 * ===================================================================== */
typedef struct { IDWriteFontFileStream s; BYTE *p; UINT64 n; } DWMem;
static HRESULT STDMETHODCALLTYPE dw_st_qi(IDWriteFontFileStream *s, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileStream)) { *o = s; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE dw_st_ref(IDWriteFontFileStream *s) { (void)s; return 1; }
static HRESULT STDMETHODCALLTYPE dw_st_read(IDWriteFontFileStream *s, const void **p, UINT64 off, UINT64 n, void **ctx)
{ DWMem *m = (DWMem *)s; if (off > m->n || n > m->n - off) return E_FAIL; *p = m->p + off; *ctx = NULL; return S_OK; }
static void STDMETHODCALLTYPE dw_st_rel(IDWriteFontFileStream *s, void *c) { (void)s; (void)c; }
static HRESULT STDMETHODCALLTYPE dw_st_size(IDWriteFontFileStream *s, UINT64 *n) { *n = ((DWMem *)s)->n; return S_OK; }
static HRESULT STDMETHODCALLTYPE dw_st_time(IDWriteFontFileStream *s, UINT64 *t) { *t = 0; return S_OK; }
static IDWriteFontFileStreamVtbl g_dw_st_vtbl = { dw_st_qi, dw_st_ref, dw_st_ref, dw_st_read, dw_st_rel, dw_st_size, dw_st_time };

static HRESULT STDMETHODCALLTYPE dw_ld_qi(IDWriteFontFileLoader *l, REFIID r, void **o)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDWriteFontFileLoader)) { *o = l; return S_OK; } *o = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE dw_ld_ref(IDWriteFontFileLoader *l) { (void)l; return 1; }
static HRESULT STDMETHODCALLTYPE dw_ld_create(IDWriteFontFileLoader *l, const void *k, UINT32 n, IDWriteFontFileStream **s)
{ (void)l; if (n != sizeof(DWMem *)) return E_INVALIDARG; *s = &(*(DWMem *const *)k)->s; return S_OK; }
static IDWriteFontFileLoaderVtbl g_dw_ld_vtbl = { dw_ld_qi, dw_ld_ref, dw_ld_ref, dw_ld_create };
static IDWriteFontFileLoader g_dw_loader = { &g_dw_ld_vtbl };

static void w16be(BYTE *p, UINT v) { p[0] = (BYTE)(v >> 8); p[1] = (BYTE)v; }
static void w32be(BYTE *p, UINT v) { w16be(p, v >> 16); w16be(p + 2, v); }
static UINT r16be(const BYTE *p) { return ((UINT)p[0] << 8) | p[1]; }
static UINT r32be(const BYTE *p) { return (r16be(p) << 16) | r16be(p + 2); }
typedef struct { char tag[5]; const BYTE *p; UINT n; } SfntTbl;
static int tbl_cmp(const void *a, const void *b) { return memcmp(((const SfntTbl *)a)->tag, ((const SfntTbl *)b)->tag, 4); }

static BYTE *build_colr_font(const BYTE *src, UINT64 size, const BYTE *colr, UINT colr_n, const BYTE *cpal, UINT cpal_n, UINT *out_n)
{
    SfntTbl t[64];
    int n = 0;
    for (UINT i = 0; i < r16be(src + 4) && n < 60; i++) {
        const BYTE *rec = src + 12 + 16 * i;
        if (!memcmp(rec, "COLR", 4) || !memcmp(rec, "CPAL", 4)) continue;
        if ((UINT64)r32be(rec + 8) + r32be(rec + 12) > size) continue;
        memcpy(t[n].tag, rec, 4); t[n].tag[4] = 0;
        t[n].p = src + r32be(rec + 8); t[n].n = r32be(rec + 12);
        n++;
    }
    memcpy(t[n].tag, "COLR", 5); t[n].p = colr; t[n].n = colr_n; n++;
    memcpy(t[n].tag, "CPAL", 5); t[n].p = cpal; t[n].n = cpal_n; n++;
    qsort(t, (size_t)n, sizeof *t, tbl_cmp);
    UINT off = 12 + 16 * (UINT)n, total = off;
    for (int i = 0; i < n; i++) total += (t[i].n + 3) & ~3u;
    BYTE *out = (BYTE *)calloc(1, total);
    w32be(out, 0x10000); w16be(out + 4, (UINT)n);
    for (int i = 0; i < n; i++) {
        BYTE *rec = out + 12 + 16 * i;
        memcpy(rec, t[i].tag, 4); w32be(rec + 8, off); w32be(rec + 12, t[i].n);
        memcpy(out + off, t[i].p, t[i].n);
        off += (t[i].n + 3) & ~3u;
    }
    *out_n = total;
    return out;
}

static BYTE *read_arial_bytes(IDWriteFontCollection *coll, UINT64 *out_size)
{
    UINT32 idx = 0, one = 1, ks = 0;
    BOOL ex = FALSE;
    IDWriteFontFamily *fam = NULL; IDWriteFont *font = NULL; IDWriteFontFace *face = NULL;
    IDWriteFontFile *file = NULL; IDWriteFontFileLoader *ld = NULL; IDWriteFontFileStream *s = NULL;
    const void *key = NULL, *p = NULL; void *ctx = NULL; BYTE *buf = NULL;
    IDWriteFontCollection_FindFamilyName(coll, L"Arial", &idx, &ex);
    if (!ex) return NULL;
    if (FAILED(IDWriteFontCollection_GetFontFamily(coll, idx, &fam)) || !fam) return NULL;
    if (SUCCEEDED(IDWriteFontFamily_GetFirstMatchingFont(fam, 400, 5, 0, &font)) && font &&
        SUCCEEDED(IDWriteFont_CreateFontFace(font, &face)) && face &&
        SUCCEEDED(IDWriteFontFace_GetFiles(face, &one, &file)) && file &&
        SUCCEEDED(IDWriteFontFile_GetReferenceKey(file, &key, &ks)) &&
        SUCCEEDED(IDWriteFontFile_GetLoader(file, &ld)) && ld &&
        SUCCEEDED(IDWriteFontFileLoader_CreateStreamFromKey(ld, key, ks, &s)) && s) {
        IDWriteFontFileStream_GetFileSize(s, out_size);
        if (SUCCEEDED(IDWriteFontFileStream_ReadFileFragment(s, &p, 0, *out_size, &ctx))) {
            buf = (BYTE *)malloc((size_t)*out_size);
            if (buf) memcpy(buf, p, (size_t)*out_size);
            IDWriteFontFileStream_ReleaseFileFragment(s, ctx);
        }
    }
    REL(s); REL(ld); REL(file); REL(face); REL(font); REL(fam);
    return buf;
}

/* Hook state for IDWriteFontFace2 in H17B-9 */
static HRESULT (STDMETHODCALLTYPE *g_orig_adv)(IDWriteFontFace2 *, UINT32, const UINT16 *, INT32 *, BOOL);
static ULONG (STDMETHODCALLTYPE *g_orig_addref)(IDWriteFontFace2 *);
static HRESULT (STDMETHODCALLTYPE *g_orig_qi)(IDWriteFontFace2 *, REFIID, void **);
static void *g_protect_on_adv = NULL;
static DWORD g_protect_prot = PAGE_NOACCESS;
static void *g_protect_on_qi = NULL;
static int g_throw_on_adv = 0;
static int g_throw_on_addref = 0;

static HRESULT STDMETHODCALLTYPE hk_face_qi(IDWriteFontFace2 *f, REFIID iid, void **out)
{
    if (g_protect_on_qi) {
        DWORD old = 0;
        VirtualProtect(g_protect_on_qi, page_size(), PAGE_NOACCESS, &old);
        g_protect_on_qi = NULL;
    }
    return g_orig_qi(f, iid, out);
}

static HRESULT STDMETHODCALLTYPE hk_face_adv(IDWriteFontFace2 *f, UINT32 n, const UINT16 *g, INT32 *a, BOOL side)
{
    HRESULT hr = g_orig_adv(f, n, g, a, side);
    if (g_protect_on_adv) {
        DWORD old = 0;
        VirtualProtect(g_protect_on_adv, page_size(), g_protect_prot, &old);
        g_protect_on_adv = NULL;
    }
    if (g_throw_on_adv) {
        g_throw_on_adv = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return hr;
}

static volatile LONG g_cr_steal_stop = 0;
static void *volatile g_cr_shared_out = NULL;
static volatile LONG g_cr_stolen = 0;

static DWORD WINAPI cr_stealer_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_cr_steal_stop, 0, 0)) {
        void *p = InterlockedExchangePointer(&g_cr_shared_out, NULL);
        if (p) {
            IUnknown_Release((IUnknown *)p);
            InterlockedIncrement(&g_cr_stolen);
        }
    }
    return 0;
}

static ULONG STDMETHODCALLTYPE hk_face_addref(IDWriteFontFace2 *f)
{
    if (g_throw_on_addref) {
        g_throw_on_addref = 0;
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
    return g_orig_addref(f);
}

static void test_h17b9_dwrite_color_run(void)
{
    IDWriteFactory2 *f2 = NULL;
    IDWriteFactory4 *f4 = NULL;
    IDWriteFontCollection *coll = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory2, (IUnknown **)&f2);
    CHECK(hr == S_OK && f2, "H17B-9 DWriteCreateFactory hr=%#lx", (unsigned long)hr);
    if (!f2) return;
    hr = IDWriteFactory2_QueryInterface(f2, &IID_IDWriteFactory4, (void **)&f4);
    CHECK(hr == S_OK && f4, "H17B-9 QI IDWriteFactory4 hr=%#lx", (unsigned long)hr);
    IDWriteFactory2_GetSystemFontCollection(f2, &coll, FALSE);
    UINT64 arial_sz = 0;
    BYTE *arial = coll ? read_arial_bytes(coll, &arial_sz) : NULL;
    CHECK(arial && arial_sz > 12 && r32be(arial) == 0x10000, "H17B-9 read Arial TrueType bytes");
    if (!arial || !f4) { free(arial); REL(coll); REL(f4); REL(f2); return; }

    IDWriteFactory2_RegisterFontFileLoader(f2, &g_dw_loader);
    DWMem mem_plain = { { &g_dw_st_vtbl }, arial, arial_sz };
    DWMem *mp = &mem_plain;
    IDWriteFontFile *ff_plain = NULL; IDWriteFontFace *face_plain = NULL;
    UINT16 gA = 0, gB = 0, gC = 0;
    if (SUCCEEDED(IDWriteFactory2_CreateCustomFontFileReference(f2, &mp, sizeof mp, &g_dw_loader, &ff_plain)) &&
        SUCCEEDED(IDWriteFactory2_CreateFontFace(f2, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &ff_plain, 0, 0, &face_plain))) {
        UINT32 cps[3] = { 'A', 'B', 'C' }; UINT16 gs[3] = { 0, 0, 0 };
        IDWriteFontFace_GetGlyphIndices(face_plain, cps, 3, gs);
        gA = gs[0]; gB = gs[1]; gC = gs[2];
    }
    REL(face_plain); REL(ff_plain);
    CHECK(gA && gB && gC, "H17B-9 glyph indices gA=%u gB=%u gC=%u", gA, gB, gC);

    BYTE colr[14 + 6 + 8];
    memset(colr, 0, sizeof colr);
    w16be(colr + 2, 1); w32be(colr + 4, 14); w32be(colr + 8, 20); w16be(colr + 12, 2);
    w16be(colr + 14, gA); w16be(colr + 16, 0); w16be(colr + 18, 2);
    w16be(colr + 20, gB); w16be(colr + 22, 0); w16be(colr + 24, gC); w16be(colr + 26, 0xFFFF);
    static const BYTE cpal[] = { 0, 0, 0, 1, 0, 1, 0, 1, 0, 0, 0, 14, 0, 0, 0, 0, 255, 255 };
    UINT made_n = 0;
    BYTE *made = build_colr_font(arial, arial_sz, colr, sizeof colr, cpal, sizeof cpal, &made_n);
    DWMem mem_colr = { { &g_dw_st_vtbl }, made, made_n };
    DWMem *mc = &mem_colr;
    IDWriteFontFile *ff_colr = NULL; IDWriteFontFace *face0 = NULL; IDWriteFontFace2 *face2 = NULL;
    if (SUCCEEDED(IDWriteFactory2_CreateCustomFontFileReference(f2, &mc, sizeof mc, &g_dw_loader, &ff_colr)) &&
        SUCCEEDED(IDWriteFactory2_CreateFontFace(f2, DWRITE_FONT_FACE_TYPE_TRUETYPE, 1, &ff_colr, 0, 0, &face0))) {
        IDWriteFontFace_QueryInterface(face0, &IID_IDWriteFontFace2, (void **)&face2);
    }
    REL(face0); REL(ff_colr);
    CHECK(face2 != NULL && IDWriteFontFace2_IsColorFont(face2), "H17B-9 COLR face created");
    if (!face2) {
        IDWriteFactory2_UnregisterFontFileLoader(f2, &g_dw_loader);
        free(made); free(arial); REL(coll); REL(f4); REL(f2);
        return;
    }

    size_t ps = page_size();
    UINT16 glyphs[1] = { gA };
    DWRITE_GLYPH_RUN run = { (IDWriteFontFace *)face2, 20.f, 1, glyphs, NULL, NULL, FALSE, 0 };

    /* 3a: v0 TranslateColorGlyphRun unprobed out (BAD_PTR & PAGE_NOACCESS) must return E_INVALIDARG */
    hr = IDWriteFactory2_TranslateColorGlyphRun(f2, 0, 0, &run, NULL, DWRITE_MEASURING_MODE_NATURAL, NULL, 0,
                                                (IDWriteColorGlyphRunEnumerator **)BAD_PTR);
    CHECK(hr == E_INVALIDARG, "H17B-9a v0 BAD_PTR out -> E_INVALIDARG (got %#lx)", (unsigned long)hr);
    void *noacc_out = VirtualAlloc(NULL, ps, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (noacc_out) {
        hr = IDWriteFactory2_TranslateColorGlyphRun(f2, 0, 0, &run, NULL, DWRITE_MEASURING_MODE_NATURAL, NULL, 0,
                                                    (IDWriteColorGlyphRunEnumerator **)noacc_out);
        CHECK(hr == E_INVALIDARG, "H17B-9a v0 PAGE_NOACCESS out -> E_INVALIDARG (got %#lx)", (unsigned long)hr);
        VirtualFree(noacc_out, 0, MEM_RELEASE);
    }

    IDWriteFontFace2Vtbl *orig_vt = face2->lpVtbl;
    IDWriteFontFace2Vtbl hook_vt = *orig_vt;
    g_orig_qi = orig_vt->QueryInterface;
    g_orig_addref = orig_vt->AddRef;
    g_orig_adv = orig_vt->GetDesignGlyphAdvances;
    hook_vt.QueryInterface = hk_face_qi;
    hook_vt.AddRef = hk_face_addref;
    hook_vt.GetDesignGlyphAdvances = hk_face_adv;

    /* 3b: glyphOffsets page unmapped during GetDesignGlyphAdvances AppCall */
    DWRITE_GLYPH_OFFSET *off_page = (DWRITE_GLYPH_OFFSET *)VirtualAlloc(NULL, ps, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(off_page != NULL, "H17B-9b alloc off_page");
    if (off_page) {
        off_page[0].advanceOffset = 3.5f;
        off_page[0].ascenderOffset = -1.25f;
        run.glyphOffsets = off_page;
        g_protect_on_adv = off_page;
        g_protect_prot = PAGE_NOACCESS;
        D2D1_POINT_2F pt = { 10.f, 20.f };
        IDWriteColorGlyphRunEnumerator1 *e1 = NULL;
        face2->lpVtbl = &hook_vt;
        hr = IDWriteFactory4_TranslateColorGlyphRun(f4, pt, &run, NULL,
                                                    DWRITE_GLYPH_IMAGE_FORMATS_COLR, DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &e1);
        face2->lpVtbl = orig_vt;
        CHECK(hr == S_OK && e1 != NULL, "H17B-9b post-AppCall unmapped glyphOffsets -> S_OK (hr=%#lx)", (unsigned long)hr);
        if (e1) {
            BOOL has = FALSE;
            const DWRITE_COLOR_GLYPH_RUN1 *cr = NULL;
            CHECK(IDWriteColorGlyphRunEnumerator1_MoveNext(e1, &has) == S_OK && has &&
                  IDWriteColorGlyphRunEnumerator1_GetCurrentRun(e1, &cr) == S_OK && cr &&
                  cr->glyphRun.glyphOffsets &&
                  cr->glyphRun.glyphOffsets[0].advanceOffset == 3.5f &&
                  cr->glyphRun.glyphOffsets[0].ascenderOffset == -1.25f,
                  "H17B-9b snapshotted glyphOffsets preserved");
            IDWriteColorGlyphRunEnumerator1_Release(e1);
        }
        run.glyphOffsets = NULL;
        VirtualFree(off_page, 0, MEM_RELEASE);
    }

    /* 3c: out page write-protected during GetDesignGlyphAdvances AppCall (v1 & v0) */
    void *out_page = VirtualAlloc(NULL, ps, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (out_page) {
        D2D1_POINT_2F pt0 = { 0.f, 0.f };
        ULONG rc0 = get_refcount(face2);
        g_protect_on_adv = out_page;
        g_protect_prot = PAGE_READONLY;
        face2->lpVtbl = &hook_vt;
        hr = IDWriteFactory4_TranslateColorGlyphRun(f4, pt0, &run, NULL,
                                                    DWRITE_GLYPH_IMAGE_FORMATS_COLR, DWRITE_MEASURING_MODE_NATURAL, NULL, 0,
                                                    (IDWriteColorGlyphRunEnumerator1 **)out_page);
        face2->lpVtbl = orig_vt;
        ULONG rc1 = get_refcount(face2);
        CHECK(hr == E_INVALIDARG && rc1 == rc0,
              "H17B-9c v1 post-AppCall readonly out -> E_INVALIDARG & no face leak (hr=%#lx rc %lu->%lu)",
              (unsigned long)hr, (unsigned long)rc0, (unsigned long)rc1);

        DWORD old = 0;
        VirtualProtect(out_page, ps, PAGE_READWRITE, &old);
        g_protect_on_adv = out_page;
        g_protect_prot = PAGE_READONLY;
        face2->lpVtbl = &hook_vt;
        hr = IDWriteFactory2_TranslateColorGlyphRun(f2, 0.f, 0.f, &run, NULL, DWRITE_MEASURING_MODE_NATURAL, NULL, 0,
                                                    (IDWriteColorGlyphRunEnumerator **)out_page);
        face2->lpVtbl = orig_vt;
        ULONG rc2 = get_refcount(face2);
        CHECK(hr == E_INVALIDARG && rc2 == rc0,
              "H17B-9c v0 post-AppCall readonly out -> E_INVALIDARG & no face leak (hr=%#lx rc %lu->%lu)",
              (unsigned long)hr, (unsigned long)rc0, (unsigned long)rc2);
        VirtualFree(out_page, 0, MEM_RELEASE);
    }

    /* 3d: glyphIndices page unmapped during QueryInterface inside dwrite_run_advances */
    UINT16 *gi_page = (UINT16 *)VirtualAlloc(NULL, ps, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (gi_page) {
        gi_page[0] = gA;
        run.glyphIndices = gi_page;
        g_protect_on_qi = gi_page;
        D2D1_POINT_2F pt0 = { 0.f, 0.f };
        IDWriteColorGlyphRunEnumerator1 *e1 = NULL;
        face2->lpVtbl = &hook_vt;
        hr = IDWriteFactory4_TranslateColorGlyphRun(f4, pt0, &run, NULL,
                                                    DWRITE_GLYPH_IMAGE_FORMATS_COLR, DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &e1);
        face2->lpVtbl = orig_vt;
        CHECK(hr == S_OK && e1 != NULL, "H17B-9d glyphIndices unmapped in QI -> S_OK (hr=%#lx)", (unsigned long)hr);
        REL(e1);
        run.glyphIndices = glyphs;
        VirtualFree(gi_page, 0, MEM_RELEASE);
    }

    /* 3e: SEH unwind in GetDesignGlyphAdvances and in fontFace->AddRef */
    D2D1_POINT_2F pt0 = { 0.f, 0.f };
    ULONG rc_pre = get_refcount(face2);
    g_throw_on_adv = 1;
    g_veh_code = 0;
    IDWriteColorGlyphRunEnumerator1 *e_seh = NULL;
    face2->lpVtbl = &hook_vt;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        IDWriteFactory4_TranslateColorGlyphRun(f4, pt0, &run, NULL,
                                               DWRITE_GLYPH_IMAGE_FORMATS_COLR, DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &e_seh);
        g_veh_armed = 0;
    }
    face2->lpVtbl = orig_vt;
    CHECK(g_veh_code == TEST_SEH_CODE && !e_seh && get_refcount(face2) == rc_pre,
          "H17B-9e SEH unwind in GetDesignGlyphAdvances clean (code=%#lx rc=%lu/%lu)",
          (unsigned long)g_veh_code, (unsigned long)get_refcount(face2), (unsigned long)rc_pre);

    g_throw_on_addref = 1;
    g_veh_code = 0;
    face2->lpVtbl = &hook_vt;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        IDWriteFactory4_TranslateColorGlyphRun(f4, pt0, &run, NULL,
                                               DWRITE_GLYPH_IMAGE_FORMATS_COLR, DWRITE_MEASURING_MODE_NATURAL, NULL, 0, &e_seh);
        g_veh_armed = 0;
    }
    face2->lpVtbl = orig_vt;
    CHECK(g_veh_code == TEST_SEH_CODE && !e_seh && get_refcount(face2) == rc_pre,
          "H17B-9e SEH unwind in fontFace->AddRef clean (code=%#lx rc=%lu/%lu)",
          (unsigned long)g_veh_code, (unsigned long)get_refcount(face2), (unsigned long)rc_pre);

    /* 3f (R1 #1): Concurrent reader releasing *out immediately upon publish must not UAF or leak face */
    g_cr_steal_stop = 0;
    g_cr_shared_out = NULL;
    g_cr_stolen = 0;
    HANDLE sth = CreateThread(NULL, 0, cr_stealer_thread, NULL, 0, NULL);
    if (sth) {
        for (int iter = 0; iter < 64; iter++) {
            hr = IDWriteFactory4_TranslateColorGlyphRun(f4, pt0, &run, NULL,
                                                        DWRITE_GLYPH_IMAGE_FORMATS_COLR, DWRITE_MEASURING_MODE_NATURAL, NULL, 0,
                                                        (IDWriteColorGlyphRunEnumerator1 **)(void *)&g_cr_shared_out);
            void *left = InterlockedExchangePointer(&g_cr_shared_out, NULL);
            if (left) IUnknown_Release((IUnknown *)left);
        }
        InterlockedExchange(&g_cr_steal_stop, 1);
        WaitForSingleObject(sth, 5000);
        CloseHandle(sth);
        CHECK(get_refcount(face2) == rc_pre,
              "H17B-9f R1-1 concurrent *out release no UAF / no face leak (stolen=%ld rc=%lu/%lu)",
              (long)g_cr_stolen, (unsigned long)get_refcount(face2), (unsigned long)rc_pre);
    }

    IDWriteFontFace2_Release(face2);
    IDWriteFactory2_UnregisterFontFileLoader(f2, &g_dw_loader);
    free(made);
    free(arial);
    REL(coll);
    REL(f4);
    REL(f2);
}

/* =====================================================================
 * 4. H17B-5 & H17B-10 (src/d2d1_target.cpp):
 *    - Bitmap::CopyFromRenderTarget self-pin & src target pin across D3D11 AppCalls
 *    - DCFront::GetGlyphRunWorldBounds post-AppCall raw *out write
 * ===================================================================== */
static void (STDMETHODCALLTYPE *g_orig_copy_sub)(ID3D11DeviceContext *, ID3D11Resource *, UINT, UINT, UINT, UINT,
                                                 ID3D11Resource *, UINT, const D3D11_BOX *);
static void (STDMETHODCALLTYPE *g_orig_draw)(ID3D11DeviceContext *, UINT, UINT);
static ID2D1Bitmap1 *g_drop_dst_on_copy = NULL;
static ULONG g_dst_rem_on_copy = 0;
static ID2D1DeviceContext *g_clear_dc_on_draw = NULL;
static ID2D1Bitmap1 *g_drop_src_on_draw = NULL;
static ULONG g_src_rem_on_draw = 0;
static int g_draw_hook_fired = 0;

static void STDMETHODCALLTYPE hk_copy_sub(ID3D11DeviceContext *c, ID3D11Resource *dst, UINT ds, UINT dx, UINT dy, UINT dz,
                                          ID3D11Resource *src, UINT ss, const D3D11_BOX *box)
{
    if (g_drop_dst_on_copy) {
        ID2D1Bitmap1 *b = g_drop_dst_on_copy;
        g_drop_dst_on_copy = NULL;
        g_dst_rem_on_copy = IUnknown_Release((IUnknown *)b);
    }
    g_orig_copy_sub(c, dst, ds, dx, dy, dz, src, ss, box);
}

static void STDMETHODCALLTYPE hk_draw(ID3D11DeviceContext *c, UINT vc, UINT sv)
{
    if (g_clear_dc_on_draw && g_drop_src_on_draw) {
        ID2D1DeviceContext *dc = g_clear_dc_on_draw;
        ID2D1Bitmap1 *sb = g_drop_src_on_draw;
        g_clear_dc_on_draw = NULL;
        g_drop_src_on_draw = NULL;
        g_draw_hook_fired = 1;
        ID2D1DeviceContext_SetTarget(dc, NULL);
        g_src_rem_on_draw = IUnknown_Release((IUnknown *)sb);
    }
    g_orig_draw(c, vc, sv);
}

typedef struct {
    void **vtbl;
    LONG refs;
    void *protect_out;
} ProtectFontFace;

static HRESULT STDMETHODCALLTYPE pff_qi(void *p, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&((ProtectFontFace *)p)->refs); *out = p; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE pff_ar(void *p) { return (ULONG)InterlockedIncrement(&((ProtectFontFace *)p)->refs); }
static ULONG STDMETHODCALLTYPE pff_rel(void *p) { return (ULONG)InterlockedDecrement(&((ProtectFontFace *)p)->refs); }
static HRESULT STDMETHODCALLTYPE pff_stub(void *p) { (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE pff_outline(void *p, FLOAT em, const UINT16 *g, const FLOAT *a,
                                             const DWRITE_GLYPH_OFFSET *o, UINT32 n, BOOL sw, BOOL rtl,
                                             ID2D1SimplifiedGeometrySink *sink)
{
    ProtectFontFace *ff = (ProtectFontFace *)p;
    (void)em; (void)g; (void)a; (void)o; (void)n; (void)sw; (void)rtl; (void)sink;
    if (ff->protect_out) {
        DWORD old = 0;
        VirtualProtect(ff->protect_out, page_size(), PAGE_READONLY, &old);
        ff->protect_out = NULL;
    }
    return S_OK;
}

static HRESULT make_d3d_dxgi(ID3D11Device **out_dev, ID3D11DeviceContext **out_ctx, IDXGIDevice **out_dxgi)
{
    *out_dev = NULL; *out_ctx = NULL; *out_dxgi = NULL;
    HMODULE m = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                 const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                 ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pD3D11CreateDevice fn = m ? (pD3D11CreateDevice)(void *)GetProcAddress(m, "D3D11CreateDevice") : NULL;
    if (!fn) return E_FAIL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    HRESULT hr = fn(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    &fl, 1, D3D11_SDK_VERSION, out_dev, NULL, out_ctx);
    if (FAILED(hr) || !*out_dev) return hr;
    return IUnknown_QueryInterface((IUnknown *)*out_dev, &IID_IDXGIDevice, (void **)out_dxgi);
}

static void test_h17b5_h17b10_d2d(void)
{
    ID2D1Factory1 *f1 = NULL;
    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    IDXGIDevice *dxgi = NULL;
    ID2D1Device *d2dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1_L, NULL, (void **)&f1);
    CHECK(hr == S_OK && f1, "H17B-5/10 D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!f1) return;
    hr = make_d3d_dxgi(&d3d, &d3dctx, &dxgi);
    CHECK(hr == S_OK && d3d && d3dctx && dxgi, "H17B-5/10 D3D11CreateDevice hr=%#lx", (unsigned long)hr);
    if (FAILED(hr) || !dxgi) { REL(f1); return; }
    hr = ID2D1Factory1_CreateDevice(f1, dxgi, &d2dev);
    CHECK(hr == S_OK && d2dev, "H17B-5/10 CreateDevice hr=%#lx", (unsigned long)hr);
    if (d2dev) hr = ID2D1Device_CreateDeviceContext(d2dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(hr == S_OK && dc, "H17B-5/10 CreateDeviceContext hr=%#lx", (unsigned long)hr);
    if (!dc) { REL(d2dev); REL(dxgi); REL(d3dctx); REL(d3d); REL(f1); return; }

    D2D1_BITMAP_PROPERTIES1 bp = {};
    bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    bp.dpiX = 96.f; bp.dpiY = 96.f;
    bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
    D2D1_SIZE_U sz = { 16, 16 };
    ID2D1Bitmap1 *src_bmp = NULL, *dst_bmp = NULL;
    hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &src_bmp);
    CHECK(hr == S_OK && src_bmp, "H17B-5 CreateBitmap src hr=%#lx", (unsigned long)hr);
    bp.bitmapOptions = D2D1_BITMAP_OPTIONS_NONE;
    hr = dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &dst_bmp);
    CHECK(hr == S_OK && dst_bmp, "H17B-5 CreateBitmap dst hr=%#lx", (unsigned long)hr);

    if (src_bmp && dst_bmp) {
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)src_bmp);
        void **orig_ctx_vt = *(void ***)d3dctx;
        void *hook_ctx_vt[160];
        memcpy(hook_ctx_vt, orig_ctx_vt, sizeof hook_ctx_vt);
        g_orig_copy_sub = (void (STDMETHODCALLTYPE *)(ID3D11DeviceContext *, ID3D11Resource *, UINT, UINT, UINT, UINT,
                                                      ID3D11Resource *, UINT, const D3D11_BOX *))orig_ctx_vt[46];
        g_orig_draw = (void (STDMETHODCALLTYPE *)(ID3D11DeviceContext *, UINT, UINT))orig_ctx_vt[13];
        hook_ctx_vt[46] = (void *)hk_copy_sub;
        hook_ctx_vt[13] = (void *)hk_draw;

        /* 4a-i: Drop caller's last ref on dst_bmp inside CopySubresourceRegion; ComPin must keep it alive */
        CHECK(get_refcount(dst_bmp) == 1, "H17B-5a dst_bmp initial refcount == 1");
        g_drop_dst_on_copy = dst_bmp;
        g_dst_rem_on_copy = 0;
        *(void ***)d3dctx = hook_ctx_vt;
        hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)dst_bmp, NULL, (ID2D1RenderTarget *)dc, NULL);
        *(void ***)d3dctx = orig_ctx_vt;
        dst_bmp = NULL; /* released inside hook */
        CHECK(hr == S_OK && g_dst_rem_on_copy >= 1,
              "H17B-5a CopyFromRenderTarget ComPin held dst_bmp alive (hr=%#lx rem=%lu)",
              (unsigned long)hr, (unsigned long)g_dst_rem_on_copy);

        /* 4a-ii: Draw a rect so r->leave() triggers d3dctx->Draw, then drop dc's target & last ref on src_bmp */
        ID2D1Bitmap1 *dst2 = NULL;
        ID2D1SolidColorBrush *brush = NULL;
        D2D1_COLOR_F col = { 1.f, 0.f, 0.f, 1.f };
        ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &col, NULL, &brush);
        dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &dst2);
        if (dst2 && brush) {
            D2D1_RECT_F rc = { 0.f, 0.f, 8.f, 8.f };
            ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
            ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &rc, (ID2D1Brush *)brush);
            g_clear_dc_on_draw = dc;
            g_drop_src_on_draw = src_bmp;
            g_src_rem_on_draw = 0;
            g_draw_hook_fired = 0;
            *(void ***)d3dctx = hook_ctx_vt;
            hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)dst2, NULL, (ID2D1RenderTarget *)dc, NULL);
            *(void ***)d3dctx = orig_ctx_vt;
            ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
            if (g_draw_hook_fired) src_bmp = NULL;
            CHECK(hr == S_OK && g_draw_hook_fired == 1 && g_src_rem_on_draw >= 1,
                  "H17B-5b CopyFromRenderTarget pinned src_bmp across r->leave() (hr=%#lx fired=%d rem=%lu)",
                  (unsigned long)hr, g_draw_hook_fired, (unsigned long)g_src_rem_on_draw);
        }
        REL(brush);
        REL(dst2);
    }
    REL(dst_bmp);
    REL(src_bmp);

    /* 4b: H17B-10 GetGlyphRunWorldBounds post-AppCall write-protected *out */
    size_t ps = page_size();
    D2D1_RECT_F *out_rc = (D2D1_RECT_F *)VirtualAlloc(NULL, ps, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(out_rc != NULL, "H17B-10 alloc out_rc");
    if (out_rc) {
        void *ff_vtbl[18];
        for (int i = 0; i < 18; i++) ff_vtbl[i] = (void *)pff_stub;
        ff_vtbl[0] = (void *)pff_qi;
        ff_vtbl[1] = (void *)pff_ar;
        ff_vtbl[2] = (void *)pff_rel;
        ff_vtbl[14] = (void *)pff_outline;
        ProtectFontFace pff = { ff_vtbl, 1, out_rc };
        UINT16 gi = 1;
        DWRITE_GLYPH_RUN gr = {};
        gr.fontFace = (IDWriteFontFace *)&pff;
        gr.fontEmSize = 12.f;
        gr.glyphCount = 1;
        gr.glyphIndices = &gi;
        D2D1_POINT_2F org = { 5.f, 6.f };
        ULONG dc_rc0 = get_refcount(dc);
        hr = ID2D1DeviceContext_GetGlyphRunWorldBounds(dc, org, &gr,
                                                       DWRITE_MEASURING_MODE_NATURAL, out_rc);
        ULONG dc_rc1 = get_refcount(dc);
        CHECK(hr == E_INVALIDARG && dc_rc1 == dc_rc0,
              "H17B-10 GetGlyphRunWorldBounds post-AppCall readonly out -> E_INVALIDARG (hr=%#lx rc %lu->%lu)",
              (unsigned long)hr, (unsigned long)dc_rc0, (unsigned long)dc_rc1);
        VirtualFree(out_rc, 0, MEM_RELEASE);
    }

    REL(dc); REL(d2dev); REL(dxgi); REL(d3dctx); REL(d3d); REL(f1);
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_h17b11_dpi_unwind();
    test_sib_alim21_wm_settext();
    test_h17b9_dwrite_color_run();
    test_h17b5_h17b10_d2d();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail == 0 && g_pass > 0) {
        printf("TEST_H17_UID2D_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H17_UID2D_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
