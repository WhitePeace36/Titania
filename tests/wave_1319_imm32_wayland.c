/* wave_1319_imm32_wayland: Wave 1319 W1311-WL Wayland geometry + imm32 Win11 conformance regression tests
 * Pins:
 *  1. W1311-WL: windowed <-> fullscreen <-> maximized <-> resize GDI/toplevel geometry transitions (0 protocol errors)
 *  2. Default IME window lifecycle: lazy creation, WS_DISABLED|WS_POPUP|WS_CLIPSIBLINGS, HWND_BOTTOM Z-order,
 *     skipped for HWND_MESSAGE and ImmDisableIME threads, auto-destroyed when last real thread window closes
 *  3. Per-thread default HIMC & cross-thread rejection for mutations while allowing cross-thread Disassociate(NULL)
 *  4. NtUserAssociateInputContext return codes (0/1/2) without WM_IME_SETCONTEXT vs ImmAssociateContextEx
 *  5. ImmLockIMC / ImmUnlockIMC / ImmGetIMCLockCount: 8-bit 0xFF saturation, unlocked/destroyed ERROR_INVALID_HANDLE,
 *     invalid HIMC (0xdeadcafe) non-crash
 *  6. ImmIsUIMessage (WM_IME_CONTROL == FALSE), ImmNotifyIME(NULL) LastError==0, empty CPS_CANCEL == TRUE
 *  7. ImmGetCompositionStringA short-buffer returns 0 while filling, ImmSetCompositionStringW index validation,
 *     ImmGetCandidateWindow (dwIndex == -1 / dwStyle == 0)
 *  8. ImmGenerateMessage drains hMsgBuf/dwNumMsgBuf to ctx->hWnd
 *  9. ImmRequestMessage validation & ImmGetProperty(IGP_PROPERTY) IME_PROP_UNICODE (0x80000) | IME_PROP_AT_CARET (0x10000)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <imm.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } \
} while (0)

typedef struct {
    HWND hWnd;
    BOOL fOpen;
    POINT ptStatusWndPos;
    POINT ptSoftKbdPos;
    DWORD fdwConversion;
    DWORD fdwSentence;
    union { LOGFONTA A; LOGFONTW W; } lfFont;
    COMPOSITIONFORM cfCompForm;
    CANDIDATEFORM cfCandForm[4];
    HIMCC hCompStr;
    HIMCC hCandInfo;
    HIMCC hGuideLine;
    HIMCC hPrivate;
    DWORD dwNumMsgBuf;
    HIMCC hMsgBuf;
    DWORD fdwInit;
    DWORD dwReserve[3];
} TEST_INPUTCONTEXT;

typedef struct {
    UINT message;
    WPARAM wParam;
    LPARAM lParam;
} TEST_TRANSMSG;

typedef TEST_INPUTCONTEXT *(WINAPI *pImmLockIMC)(HIMC);
typedef BOOL (WINAPI *pImmUnlockIMC)(HIMC);
typedef DWORD (WINAPI *pImmGetIMCLockCount)(HIMC);
typedef LPVOID (WINAPI *pImmLockIMCC)(HIMCC);
typedef BOOL (WINAPI *pImmUnlockIMCC)(HIMCC);
typedef HIMCC (WINAPI *pImmReSizeIMCC)(HIMCC, DWORD);
typedef BOOL (WINAPI *pImmGenerateMessage)(HIMC);
typedef LRESULT (WINAPI *pImmRequestMessageW)(HIMC, WPARAM, LPARAM);
typedef DWORD (WINAPI *pNtUserAssociateInputContext)(HWND, HIMC, DWORD);

static pImmLockIMC fn_ImmLockIMC;
static pImmUnlockIMC fn_ImmUnlockIMC;
static pImmGetIMCLockCount fn_ImmGetIMCLockCount;
static pImmLockIMCC fn_ImmLockIMCC;
static pImmUnlockIMCC fn_ImmUnlockIMCC;
static pImmReSizeIMCC fn_ImmReSizeIMCC;
static pImmGenerateMessage fn_ImmGenerateMessage;
static pImmRequestMessageW fn_ImmRequestMessageW;
static pNtUserAssociateInputContext fn_NtUserAssociateInputContext;

static int g_setctx_count = 0;
static int g_gen_start_count = 0;
static int g_gen_end_count = 0;

static LRESULT CALLBACK test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_IME_SETCONTEXT) g_setctx_count++;
    else if (msg == WM_IME_STARTCOMPOSITION && wp == 0x1234) g_gen_start_count++;
    else if (msg == WM_IME_ENDCOMPOSITION && wp == 0x5678) g_gen_end_count++;
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void pump_msgs(void)
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

/* ---- 1. Wayland W1311-WL fullscreen / geometry transitions ---- */
static void test_wayland_fullscreen_geometry(void)
{
    HWND hwnd = CreateWindowExW(0, L"W1319TestCls", L"w1319_wl",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, 640, 480, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (!hwnd) return;

    HDC dc = GetDC(hwnd);
    if (dc) {
        RECT r = { 0, 0, 640, 480 };
        FillRect(dc, &r, (HBRUSH)GetStockObject(DKGRAY_BRUSH));
        ReleaseDC(hwnd, dc);
    }
    pump_msgs();

    /* Transition windowed -> borderless fullscreen (monitor rect) -> resized -> maximized -> windowed */
    int sw = GetSystemMetrics(SM_CXSCREEN);
    int sh = GetSystemMetrics(SM_CYSCREEN);
    if (sw <= 0) sw = 1280;
    if (sh <= 0) sh = 720;

    SetWindowLongW(hwnd, GWL_STYLE, WS_POPUP | WS_VISIBLE);
    SetWindowPos(hwnd, HWND_TOP, 0, 0, sw, sh, SWP_FRAMECHANGED | SWP_SHOWWINDOW);
    pump_msgs();

    dc = GetDC(hwnd);
    if (dc) {
        RECT r = { 0, 0, sw, sh };
        FillRect(dc, &r, (HBRUSH)GetStockObject(BLACK_BRUSH));
        ReleaseDC(hwnd, dc);
    }
    pump_msgs();

    ShowWindow(hwnd, SW_HIDE);
    pump_msgs();
    ShowWindow(hwnd, SW_SHOW);
    pump_msgs();

    SetWindowLongW(hwnd, GWL_STYLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE);
    SetWindowPos(hwnd, HWND_NOTOPMOST, 60, 60, 400, 300, SWP_FRAMECHANGED | SWP_SHOWWINDOW);
    pump_msgs();
    ShowWindow(hwnd, SW_MAXIMIZE);
    pump_msgs();
    ShowWindow(hwnd, SW_RESTORE);
    pump_msgs();

    CHECK(IsWindow(hwnd), "window lost during fullscreen/maximized transitions");
    DestroyWindow(hwnd);
    pump_msgs();
}

/* ---- 2. Default IME window lifecycle, Z-order, message-only & ImmDisableIME ---- */
typedef struct {
    HWND app_wnd;
    HWND ime_wnd;
    int app_idx;
    int ime_idx;
    int idx;
} enum_z_state;

static BOOL CALLBACK enum_z_cb(HWND h, LPARAM lp)
{
    enum_z_state *s = (enum_z_state *)lp;
    if (h == s->app_wnd && s->app_idx < 0) s->app_idx = s->idx;
    if (h == s->ime_wnd && s->ime_idx < 0) s->ime_idx = s->idx;
    s->idx++;
    return TRUE;
}

static DWORD WINAPI msg_only_thread(LPVOID param)
{
    (void)param;
    HWND mw = CreateWindowExW(0, L"Static", L"mo", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(mw != NULL, "HWND_MESSAGE create failed");
    CHECK(ImmGetDefaultIMEWnd(mw) == NULL, "HWND_MESSAGE should not create default IME window");
    DestroyWindow(mw);
    return 0;
}

static DWORD WINAPI disable_ime_worker(LPVOID param)
{
    (void)param;
    BOOL ok = ImmDisableIME(0);
    CHECK(ok, "ImmDisableIME(0) failed");
    HWND w = CreateWindowExW(0, L"Static", L"dis", WS_POPUP, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "worker window create failed");
    CHECK(ImmGetDefaultIMEWnd(w) == NULL, "disabled thread should have NULL default IME window");
    DestroyWindow(w);
    return 0;
}

static DWORD WINAPI lifecycle_worker(LPVOID param)
{
    (void)param;
    HWND w = CreateWindowExW(0, L"W1319TestCls", L"lc", WS_OVERLAPPEDWINDOW, 10, 10, 120, 90, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "lifecycle window create failed");
    HWND def_ime = ImmGetDefaultIMEWnd(w);
    CHECK(def_ime != NULL, "ImmGetDefaultIMEWnd returned NULL");
    if (def_ime) {
        DWORD st = (DWORD)GetWindowLongW(def_ime, GWL_STYLE);
        CHECK((st & (WS_DISABLED | WS_POPUP | WS_CLIPSIBLINGS)) == (WS_DISABLED | WS_POPUP | WS_CLIPSIBLINGS),
              "unexpected IME wnd style 0x%08lx", (unsigned long)st);
        enum_z_state zs = { w, def_ime, -1, -1, 0 };
        EnumWindows(enum_z_cb, (LPARAM)&zs);
        CHECK(zs.app_idx >= 0 && (zs.ime_idx < 0 || zs.app_idx < zs.ime_idx),
              "IME wnd Z-order should be below app wnd (app=%d ime=%d)", zs.app_idx, zs.ime_idx);
    }
    DestroyWindow(w);
    pump_msgs();
    CHECK(!def_ime || !IsWindow(def_ime), "default IME window should auto-destroy after last thread window closes");
    return 0;
}

/* ---- 3. Cross-thread HIMC protection ---- */
typedef struct {
    HWND main_hwnd;
    HIMC main_himc;
} xthread_ctx;

static DWORD WINAPI xthread_worker(LPVOID param)
{
    xthread_ctx *x = (xthread_ctx *)param;
    COMPOSITIONFORM cf;
    CANDIDATEFORM cand;
    POINT pt = { 10, 20 };
    LOGFONTW lf;
    memset(&cf, 0, sizeof(cf));
    memset(&cand, 0, sizeof(cand));
    memset(&lf, 0, sizeof(lf));

    CHECK(!ImmSetOpenStatus(x->main_himc, FALSE), "cross-thread ImmSetOpenStatus should fail");
    CHECK(!ImmSetConversionStatus(x->main_himc, 1, 2), "cross-thread ImmSetConversionStatus should fail");
    CHECK(!ImmSetCompositionWindow(x->main_himc, &cf), "cross-thread ImmSetCompositionWindow should fail");
    CHECK(!ImmSetCandidateWindow(x->main_himc, &cand), "cross-thread ImmSetCandidateWindow should fail");
    CHECK(!ImmSetStatusWindowPos(x->main_himc, &pt), "cross-thread ImmSetStatusWindowPos should fail");
    CHECK(!ImmSetCompositionFontW(x->main_himc, &lf), "cross-thread ImmSetCompositionFontW should fail");
    CHECK(!ImmSetCompositionStringW(x->main_himc, SCS_SETSTR, L"hi", 4, NULL, 0), "cross-thread ImmSetCompositionStringW should fail");
    if (fn_ImmGenerateMessage)
        CHECK(!fn_ImmGenerateMessage(x->main_himc), "cross-thread ImmGenerateMessage should fail");
    CHECK(!ImmDestroyContext(x->main_himc), "cross-thread ImmDestroyContext should fail");

    HIMC own = ImmCreateContext();
    CHECK(own != NULL, "worker ImmCreateContext failed");
    CHECK(ImmAssociateContext(x->main_hwnd, own) == NULL, "cross-thread ImmAssociateContext(non-NULL) should fail");
    /* Cross-thread disassociate (NULL) IS allowed on Win11 */
    HIMC prev = ImmAssociateContext(x->main_hwnd, NULL);
    CHECK(prev == x->main_himc, "cross-thread ImmAssociateContext(NULL) should succeed and return old HIMC");
    ImmDestroyContext(own);
    return 0;
}

static void test_imm_core(void)
{
    HANDLE th;
    th = CreateThread(NULL, 0, msg_only_thread, NULL, 0, NULL);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);

    th = CreateThread(NULL, 0, disable_ime_worker, NULL, 0, NULL);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);

    th = CreateThread(NULL, 0, lifecycle_worker, NULL, 0, NULL);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);

    HWND hwnd = CreateWindowExW(0, L"W1319TestCls", L"imm_main", WS_OVERLAPPEDWINDOW,
        20, 20, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(hwnd != NULL, "main imm window create failed");
    CHECK(ImmGetContext(NULL) == NULL, "ImmGetContext(NULL) should be NULL");

    HIMC def = ImmGetContext(hwnd);
    CHECK(def != NULL, "ImmGetContext(hwnd) failed");
    ImmReleaseContext(hwnd, def);

    /* Cross-thread protection */
    xthread_ctx xc = { hwnd, def };
    th = CreateThread(NULL, 0, xthread_worker, &xc, 0, NULL);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);

    /* Re-associate default context */
    HIMC old = ImmAssociateContext(hwnd, def);
    CHECK(old == NULL, "re-associate after cross-thread NULL should return NULL");

    /* NtUserAssociateInputContext vs ImmAssociateContextEx */
    HIMC custom = ImmCreateContext();
    CHECK(custom != NULL, "ImmCreateContext failed");
    SetFocus(hwnd);
    pump_msgs();
    if (fn_NtUserAssociateInputContext) {
        g_setctx_count = 0;
        CHECK(fn_NtUserAssociateInputContext(hwnd, def, 0) == 0, "NtUserAssociateInputContext same HIMC should return 0");
        CHECK(fn_NtUserAssociateInputContext(hwnd, custom, 0) == 1, "NtUserAssociateInputContext focused changed HIMC should return 1");
        CHECK(g_setctx_count == 0, "NtUserAssociateInputContext must not send WM_IME_SETCONTEXT");
        CHECK(fn_NtUserAssociateInputContext((HWND)(uintptr_t)0xdeadbeef, custom, 0) == 2,
              "NtUserAssociateInputContext invalid hwnd should return 2");
        CHECK(fn_NtUserAssociateInputContext(hwnd, def, 0) == 1, "restore def via NtUserAssociateInputContext failed");
        SetFocus(NULL);
        CHECK(fn_NtUserAssociateInputContext(hwnd, custom, 0) == 0, "NtUserAssociateInputContext unfocused changed HIMC should return 0");
        CHECK(fn_NtUserAssociateInputContext(hwnd, def, 0) == 0, "NtUserAssociateInputContext unfocused restore should return 0");
    }

    /* ImmAssociateContextEx with focus sends DEACTIVATE + ACTIVATE */
    SetFocus(hwnd);
    pump_msgs();
    g_setctx_count = 0;
    CHECK(ImmAssociateContextEx(hwnd, custom, 0), "ImmAssociateContextEx(custom) failed");
    CHECK(g_setctx_count >= 2, "ImmAssociateContextEx on focused hwnd should send WM_IME_SETCONTEXT (got %d)", g_setctx_count);
    CHECK(ImmAssociateContextEx(hwnd, NULL, IACE_DEFAULT), "ImmAssociateContextEx(IACE_DEFAULT) failed");
    CHECK(ImmGetContext(hwnd) == def, "IACE_DEFAULT should restore default HIMC");

    /* ImmLockIMC / ImmUnlockIMC / ImmGetIMCLockCount + invalid HIMC non-crash */
    if (fn_ImmLockIMC && fn_ImmUnlockIMC && fn_ImmGetIMCLockCount) {
        HIMC bad = (HIMC)(uintptr_t)0xdeadcafe;
        SetLastError(0);
        CHECK(fn_ImmLockIMC(bad) == NULL, "ImmLockIMC(0xdeadcafe) must return NULL");
        CHECK(GetLastError() == ERROR_INVALID_HANDLE, "ImmLockIMC(0xdeadcafe) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!fn_ImmUnlockIMC(bad), "ImmUnlockIMC(0xdeadcafe) must return FALSE");
        CHECK(GetLastError() == ERROR_INVALID_HANDLE, "ImmUnlockIMC(0xdeadcafe) gle=%lu", (unsigned long)GetLastError());
        CHECK(fn_ImmGetIMCLockCount(bad) == 0, "ImmGetIMCLockCount(0xdeadcafe) must be 0");

        /* Saturation at 0xFF */
        for (int i = 0; i < 260; i++) CHECK(fn_ImmLockIMC(custom) != NULL, "lock %d failed", i);
        CHECK(fn_ImmGetIMCLockCount(custom) == 0xFF, "lock count should saturate at 0xFF, got %lu",
              (unsigned long)fn_ImmGetIMCLockCount(custom));
        for (int i = 0; i < 255; i++) fn_ImmUnlockIMC(custom);
        CHECK(fn_ImmGetIMCLockCount(custom) == 0, "lock count after 255 unlocks should be 0");
        CHECK(fn_ImmUnlockIMC(custom), "ImmUnlockIMC on valid unlocked IMC should return TRUE");
    }

    /* ImmIsUIMessage */
    CHECK(!ImmIsUIMessageW(NULL, WM_IME_CONTROL, 0, 0), "WM_IME_CONTROL must NOT be a UI message");
    CHECK(!ImmIsUIMessageA(NULL, WM_IME_CONTROL, 0, 0), "WM_IME_CONTROL (A) must NOT be a UI message");
    CHECK(ImmIsUIMessageW(NULL, WM_IME_STARTCOMPOSITION, 0, 0), "WM_IME_STARTCOMPOSITION must be a UI message");
    CHECK(ImmIsUIMessageW(NULL, WM_IME_NOTIFY, 0, 0), "WM_IME_NOTIFY must be a UI message");

    /* ImmNotifyIME */
    SetLastError(0x1234);
    CHECK(!ImmNotifyIME(NULL, NI_COMPOSITIONSTR, CPS_CANCEL, 0), "ImmNotifyIME(NULL) should fail");
    CHECK(GetLastError() == 0, "ImmNotifyIME(NULL) should clear LastError, got %lu", (unsigned long)GetLastError());
    CHECK(ImmNotifyIME(custom, NI_COMPOSITIONSTR, CPS_CANCEL, 0), "empty CPS_CANCEL should succeed");

    /* ImmSetCompositionStringW index validation + ImmGetCompositionStringA short buffer */
    CHECK(!ImmSetCompositionStringW(custom, 0x123456, L"abc", 6, NULL, 0), "invalid SCS index should fail");
    CHECK(ImmSetCompositionStringW(custom, SCS_SETSTR, L"Hello", 10, NULL, 0), "SCS_SETSTR failed");
    char shortbuf[3] = { 'X', 'X', 'X' };
    LONG got = ImmGetCompositionStringA(custom, GCS_COMPSTR, shortbuf, 2);
    CHECK(got == 0, "ImmGetCompositionStringA short buffer should return 0, got %ld", (long)got);
    CHECK(shortbuf[0] == 'H' && shortbuf[1] == 'e', "short buffer should still be filled ('%.2s')", shortbuf);

    /* ImmGetCandidateWindow validation */
    CANDIDATEFORM cand;
    memset(&cand, 0, sizeof(cand));
    CHECK(!ImmGetCandidateWindow(custom, (DWORD)-1, &cand), "dwIndex=-1 should fail");
    CHECK(!ImmGetCandidateWindow(custom, 0, &cand), "unset dwStyle==0 should fail");
    cand.dwIndex = 0;
    cand.dwStyle = CFS_CANDIDATEPOS;
    cand.ptCurrentPos.x = 12;
    cand.ptCurrentPos.y = 34;
    CHECK(ImmSetCandidateWindow(custom, &cand), "ImmSetCandidateWindow failed");
    memset(&cand, 0, sizeof(cand));
    CHECK(ImmGetCandidateWindow(custom, 0, &cand) && cand.ptCurrentPos.x == 12 && cand.ptCurrentPos.y == 34,
          "ImmGetCandidateWindow round-trip failed");

    /* ImmGenerateMessage drains hMsgBuf / dwNumMsgBuf */
    if (fn_ImmLockIMC && fn_ImmUnlockIMC && fn_ImmLockIMCC && fn_ImmUnlockIMCC && fn_ImmReSizeIMCC && fn_ImmGenerateMessage) {
        TEST_INPUTCONTEXT *ic = fn_ImmLockIMC(custom);
        CHECK(ic != NULL, "ImmLockIMC(custom) failed");
        if (ic) {
            ic->hWnd = hwnd;
            ic->hMsgBuf = fn_ImmReSizeIMCC(ic->hMsgBuf, 2 * sizeof(TEST_TRANSMSG));
            TEST_TRANSMSG *tm = (TEST_TRANSMSG *)fn_ImmLockIMCC(ic->hMsgBuf);
            CHECK(tm != NULL, "ImmLockIMCC(hMsgBuf) failed");
            if (tm) {
                tm[0].message = WM_IME_STARTCOMPOSITION; tm[0].wParam = 0x1234; tm[0].lParam = 0;
                tm[1].message = WM_IME_ENDCOMPOSITION;   tm[1].wParam = 0x5678; tm[1].lParam = 0;
                fn_ImmUnlockIMCC(ic->hMsgBuf);
                ic->dwNumMsgBuf = 2;
            }
            fn_ImmUnlockIMC(custom);
            g_gen_start_count = g_gen_end_count = 0;
            CHECK(fn_ImmGenerateMessage(custom), "ImmGenerateMessage failed");
            CHECK(g_gen_start_count == 1 && g_gen_end_count == 1,
                  "ImmGenerateMessage delivery failed (start=%d end=%d)", g_gen_start_count, g_gen_end_count);
            ic = fn_ImmLockIMC(custom);
            CHECK(ic && ic->dwNumMsgBuf == 0, "dwNumMsgBuf not drained (%lu)", ic ? (unsigned long)ic->dwNumMsgBuf : 99UL);
            if (ic) fn_ImmUnlockIMC(custom);
        }
    }

    /* ImmRequestMessage validation & ImmGetProperty(IGP_PROPERTY) */
    if (fn_ImmRequestMessageW)
        CHECK(fn_ImmRequestMessageW(custom, 0xFFFF, 0) == 0, "ImmRequestMessageW unknown cmd should return 0");
    DWORD prop = ImmGetProperty(GetKeyboardLayout(0), IGP_PROPERTY);
    CHECK((prop & 0x00080000u) != 0 && (prop & 0x00010000u) != 0,
          "IGP_PROPERTY missing IME_PROP_UNICODE|IME_PROP_AT_CARET: 0x%08lx", (unsigned long)prop);

    CHECK(ImmDestroyContext(custom), "ImmDestroyContext(custom) failed");
    if (fn_ImmUnlockIMC) {
        SetLastError(0);
        CHECK(!fn_ImmUnlockIMC(custom), "ImmUnlockIMC on destroyed IMC should return FALSE");
        CHECK(GetLastError() == ERROR_INVALID_HANDLE, "ImmUnlockIMC destroyed gle=%lu", (unsigned long)GetLastError());
    }

    /* Bad guest pointers in ImmInstallIMEW / ImmEnumRegisterWordW/A must fail cleanly (no crash) */
    {
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS failed");
        if (noacc) {
            CHECK(ImmInstallIMEW(L"nonexistent_w1319.ime", (LPCWSTR)noacc) == NULL,
                  "ImmInstallIMEW bad lpszLayoutText should return NULL");
            CHECK(ImmEnumRegisterWordW(GetKeyboardLayout(0), (REGISTERWORDENUMPROCW)noacc, NULL, 0, NULL, NULL) == 0,
                  "ImmEnumRegisterWordW bad callback should return 0");
            CHECK(ImmEnumRegisterWordA(GetKeyboardLayout(0), (REGISTERWORDENUMPROCA)noacc, NULL, 0, NULL, NULL) == 0,
                  "ImmEnumRegisterWordA bad callback should return 0");
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }

    /* DestroyWindow active-window handoff must skip WS_EX_NOACTIVATE windows */
    {
        HWND noact = CreateWindowExW(WS_EX_NOACTIVATE, L"W1319TestCls", L"noact",
            WS_POPUP | WS_VISIBLE, 10, 10, 80, 60, NULL, NULL, NULL, NULL);
        HWND act = CreateWindowExW(0, L"W1319TestCls", L"act",
            WS_OVERLAPPEDWINDOW | WS_VISIBLE, 100, 100, 120, 90, NULL, NULL, NULL, NULL);
        CHECK(noact != NULL && act != NULL, "noact/act create failed");
        if (noact && act) {
            SetActiveWindow(act);
            CHECK(GetActiveWindow() == act, "SetActiveWindow(act) failed");
            DestroyWindow(act);
            CHECK(GetActiveWindow() != noact, "DestroyWindow handoff must skip WS_EX_NOACTIVATE window");
        }
        if (noact) DestroyWindow(noact);
    }

    DestroyWindow(hwnd);
    pump_msgs();
}

int main(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1319TestCls";
    RegisterClassW(&wc);

    HMODULE imm = LoadLibraryW(L"imm32.dll");
    HMODULE w32u = LoadLibraryW(L"win32u.dll");
    if (imm) {
        fn_ImmLockIMC = (pImmLockIMC)GetProcAddress(imm, "ImmLockIMC");
        fn_ImmUnlockIMC = (pImmUnlockIMC)GetProcAddress(imm, "ImmUnlockIMC");
        fn_ImmGetIMCLockCount = (pImmGetIMCLockCount)GetProcAddress(imm, "ImmGetIMCLockCount");
        fn_ImmLockIMCC = (pImmLockIMCC)GetProcAddress(imm, "ImmLockIMCC");
        fn_ImmUnlockIMCC = (pImmUnlockIMCC)GetProcAddress(imm, "ImmUnlockIMCC");
        fn_ImmReSizeIMCC = (pImmReSizeIMCC)GetProcAddress(imm, "ImmReSizeIMCC");
        fn_ImmGenerateMessage = (pImmGenerateMessage)GetProcAddress(imm, "ImmGenerateMessage");
        fn_ImmRequestMessageW = (pImmRequestMessageW)GetProcAddress(imm, "ImmRequestMessageW");
    }
    if (w32u) {
        fn_NtUserAssociateInputContext = (pNtUserAssociateInputContext)GetProcAddress(w32u, "NtUserAssociateInputContext");
    }

    test_wayland_fullscreen_geometry();
    test_imm_core();

    printf("WAVE_1319_IMM32_WAYLAND: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("WAVE_1319_IMM32_WAYLAND OK\n");
        return 0;
    }
    return 1;
}
