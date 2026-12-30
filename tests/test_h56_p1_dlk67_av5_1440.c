/* Regression test for Hunt 56 P1/P2 (DLK-06, DLK-07, AV-05, UNI-02):
 *   H56-DLK-06: user32_msg/user32_xproc/user32_events/user32_hooks at_end=true & NoStop counter unwinds
 *   H56-DLK-07: pipe.cpp ds_vlock tt_blocked_futex/tt_stop_due + power_events.cpp suspendable condwait
 *   H56-AV-05:  guarded locked STL growth across menu, dplay, msls31, setupapi_inf, winmm_midi
 *   H56-UNI-02: winmm_midi >4-stage acyclic midiConnect chain + cycle safety; process_env >16-deep WOW64 migrate
 */
#define COBJMACROS
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================== H56-DLK-06: user32 */

typedef struct {
    HANDLE ready;
    HWND hwnd;
    HHOOK hook;
} MsgThreadCtx;

static LRESULT CALLBACK ll_kb_proc(int code, WPARAM wp, LPARAM lp)
{
    return CallNextHookEx(NULL, code, wp, lp);
}

static LRESULT CALLBACK dlk06_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 7) return (LRESULT)(w ^ 0x5A5A);
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI dlk06_msg_worker(LPVOID arg)
{
    MsgThreadCtx *ctx = (MsgThreadCtx *)arg;
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = dlk06_wndproc;
    wc.lpszClassName = L"H56Dlk06Cls";
    RegisterClassW(&wc);
    ctx->hwnd = CreateWindowExW(0, L"H56Dlk06Cls", L"h56", 0, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    ctx->hook = SetWindowsHookExW(WH_KEYBOARD_LL, ll_kb_proc, NULL, 0);
    SetEvent(ctx->ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    if (ctx->hook) UnhookWindowsHookEx(ctx->hook);
    if (ctx->hwnd) DestroyWindow(ctx->hwnd);
    return 0;
}

static void test_dlk06_user32(void)
{
    MsgThreadCtx ctx = { 0 };
    ctx.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ctx.ready != NULL, "CreateEvent for dlk06");
    if (!ctx.ready) return;

    HANDLE th = CreateThread(NULL, 0, dlk06_msg_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread dlk06_msg_worker");
    if (!th) { CloseHandle(ctx.ready); return; }

    CHECK(WaitForSingleObject(ctx.ready, 3000) == WAIT_OBJECT_0 && ctx.hwnd != NULL, "worker window ready");
    LRESULT r = SendMessageW(ctx.hwnd, WM_USER + 7, 0x1234, 0);
    CHECK(r == (0x1234 ^ 0x5A5A), "SendMessageW roundtrip (got %ld)", (long)r);

    /* Exercise ll_wait_answering via SendInput while WH_KEYBOARD_LL is active */
    INPUT inp = { 0 };
    inp.type = INPUT_KEYBOARD;
    inp.ki.wVk = VK_SHIFT;
    CHECK(SendInput(1, &inp, sizeof(inp)) == 1, "SendInput keydown with LL hook");
    inp.ki.dwFlags = KEYEVENTF_KEYUP;
    CHECK(SendInput(1, &inp, sizeof(inp)) == 1, "SendInput keyup with LL hook");

    /* Suspend/resume worker blocked in GetMessageW, then verify SendMessage still works */
    DWORD sc = SuspendThread(th);
    CHECK(sc != (DWORD)-1, "SuspendThread on GetMessageW worker");
    Sleep(10);
    CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread on GetMessageW worker");
    r = SendMessageW(ctx.hwnd, WM_USER + 7, 0x2222, 0);
    CHECK(r == (0x2222 ^ 0x5A5A), "SendMessageW after suspend/resume");

    /* Exercise EndTask (wait_window_gone) on clean worker exit */
    typedef BOOL (WINAPI *PFN_EndTask)(HWND, BOOL, BOOL);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    PFN_EndTask pEndTask = u32 ? (PFN_EndTask)(void *)GetProcAddress(u32, "EndTask") : NULL;
    if (pEndTask) {
        CHECK(pEndTask(ctx.hwnd, FALSE, FALSE) == TRUE, "EndTask closes worker window cleanly");
    } else {
        PostMessageW(ctx.hwnd, WM_CLOSE, 0, 0);
    }
    DWORD tid = GetThreadId(th);
    PostThreadMessageW(tid, WM_QUIT, 0, 0);
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "worker exited cleanly");
    CloseHandle(th);
    CloseHandle(ctx.ready);

    /* TerminateThread while blocked in GetMessageW must run at_end=true undo without hanging */
    MsgThreadCtx ctx2 = { 0 };
    ctx2.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th2 = CreateThread(NULL, 0, dlk06_msg_worker, &ctx2, 0, NULL);
    if (th2 && WaitForSingleObject(ctx2.ready, 3000) == WAIT_OBJECT_0) {
        Sleep(15);
        CHECK(TerminateThread(th2, 77) != FALSE, "TerminateThread worker blocked in GetMessageW");
        CHECK(WaitForSingleObject(th2, 3000) == WAIT_OBJECT_0, "terminated GetMessageW worker joined");
    }
    if (th2) CloseHandle(th2);
    if (ctx2.ready) CloseHandle(ctx2.ready);
}

/* ================================================================== H56-DLK-07: pipe & power_events */

typedef struct {
    HANDLE srv;
    HANDLE stop;
    volatile LONG ops;
} PipeCancelCtx;

static DWORD WINAPI pipe_cancel_worker(LPVOID arg)
{
    PipeCancelCtx *c = (PipeCancelCtx *)arg;
    BYTE buf[64];
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    while (WaitForSingleObject(c->stop, 0) == WAIT_TIMEOUT) {
        ResetEvent(ov.hEvent);
        DWORD got = 0;
        if (!ReadFile(c->srv, buf, sizeof(buf), &got, &ov) && GetLastError() == ERROR_IO_PENDING) {
            CancelIoEx(c->srv, &ov);
            GetOverlappedResult(c->srv, &ov, &got, TRUE);
        }
        InterlockedIncrement(&c->ops);
    }
    CloseHandle(ov.hEvent);
    return 0;
}

static void test_dlk07_pipe(void)
{
    char pname[128];
    sprintf(pname, "\\\\.\\pipe\\titania_h56_dlk07_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA");
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe client");
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    PipeCancelCtx ctx = { srv, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE th = CreateThread(NULL, 0, pipe_cancel_worker, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread pipe_cancel_worker");
    if (th) {
        for (int i = 0; i < 8; i++) {
            Sleep(5);
            if (SuspendThread(th) != (DWORD)-1) {
                Sleep(2);
                ResumeThread(th);
            }
        }
        SetEvent(ctx.stop);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "pipe cancel worker stopped cleanly (ops=%ld)", (long)ctx.ops);
        CloseHandle(th);
    }
    CloseHandle(ctx.stop);
    CloseHandle(cli);
    CloseHandle(srv);
}

typedef struct {
    ULONG (CALLBACK *Callback)(PVOID Context, ULONG Type, PVOID Setting);
    PVOID Context;
} H56_DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS;

typedef DWORD (WINAPI *PFN_PowerSettingRegisterNotification)(const GUID *, DWORD, HANDLE, PVOID *);
typedef DWORD (WINAPI *PFN_PowerSettingUnregisterNotification)(PVOID);

typedef struct {
    HANDLE in_cb;
    HANDLE allow_exit;
    HANDLE unreg_started;
    PVOID reg;
    PFN_PowerSettingUnregisterNotification pUnreg;
    DWORD unreg_rc;
} PowerUnregCtx;

static ULONG CALLBACK h56_power_cb(PVOID context, ULONG type, PVOID setting)
{
    (void)type; (void)setting;
    PowerUnregCtx *c = (PowerUnregCtx *)context;
    SetEvent(c->in_cb);
    WaitForSingleObject(c->allow_exit, 3000);
    return 0;
}

static DWORD WINAPI h56_power_unreg_thread(LPVOID arg)
{
    PowerUnregCtx *c = (PowerUnregCtx *)arg;
    SetEvent(c->unreg_started);
    c->unreg_rc = c->pUnreg(c->reg);
    return 0;
}

static void test_dlk07_power_events(void)
{
    HMODULE pp = LoadLibraryA("powrprof.dll");
    CHECK(pp != NULL, "LoadLibraryA(powrprof.dll)");
    if (!pp) return;
    PFN_PowerSettingRegisterNotification pReg =
        (PFN_PowerSettingRegisterNotification)(void *)GetProcAddress(pp, "PowerSettingRegisterNotification");
    PFN_PowerSettingUnregisterNotification pUnreg =
        (PFN_PowerSettingUnregisterNotification)(void *)GetProcAddress(pp, "PowerSettingUnregisterNotification");
    CHECK(pReg && pUnreg, "powrprof PowerSetting*Notification exports");
    if (!pReg || !pUnreg) { FreeLibrary(pp); return; }

    /* GUID_ACDC_POWER_SOURCE = {5D3E9A59-E9D5-4B00-A6BD-FF34FF516548} */
    static const GUID kAcdc = { 0x5d3e9a59, 0xe9d5, 0x4b00, { 0xa6, 0xbd, 0xff, 0x34, 0xff, 0x51, 0x65, 0x48 } };
    PowerUnregCtx ctx = { 0 };
    ctx.in_cb = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.allow_exit = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.unreg_started = CreateEventA(NULL, TRUE, FALSE, NULL);
    ctx.pUnreg = pUnreg;
    ctx.unreg_rc = (DWORD)-1;

    H56_DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS sub = { h56_power_cb, &ctx };
    DWORD rc = pReg(&kAcdc, 2 /* DEVICE_NOTIFY_CALLBACK */, &sub, &ctx.reg);
    CHECK(rc == ERROR_SUCCESS && ctx.reg != NULL, "PowerSettingRegisterNotification rc=%lu", (unsigned long)rc);
    if (rc == ERROR_SUCCESS && ctx.reg) {
        CHECK(WaitForSingleObject(ctx.in_cb, 3000) == WAIT_OBJECT_0, "power callback entered");
        HANDLE uth = CreateThread(NULL, 0, h56_power_unreg_thread, &ctx, 0, NULL);
        CHECK(uth != NULL, "CreateThread h56_power_unreg_thread");
        if (uth) {
            WaitForSingleObject(ctx.unreg_started, 2000);
            Sleep(30); /* let uth park inside tt_power_unlisten's timed wait */
            DWORD t0 = GetTickCount();
            DWORD sc = SuspendThread(uth);
            DWORD dt = GetTickCount() - t0;
            CHECK(sc != (DWORD)-1 && dt < 500, "SuspendThread during tt_power_unlisten did not stall (dt=%lu ms)", (unsigned long)dt);
            if (sc != (DWORD)-1) ResumeThread(uth);
            SetEvent(ctx.allow_exit);
            CHECK(WaitForSingleObject(uth, 3000) == WAIT_OBJECT_0 && ctx.unreg_rc == ERROR_SUCCESS,
                  "PowerSettingUnregisterNotification completed cleanly (rc=%lu)", (unsigned long)ctx.unreg_rc);
            CloseHandle(uth);
        } else {
            SetEvent(ctx.allow_exit);
            pUnreg(ctx.reg);
        }
    }
    CloseHandle(ctx.in_cb);
    CloseHandle(ctx.allow_exit);
    CloseHandle(ctx.unreg_started);
    FreeLibrary(pp);
}

/* ================================================================== H56-UNI-02: winmm_midi >4-stage chain + cycle */

static volatile LONG g_midi_rx = 0;
static volatile DWORD g_midi_last = 0;

static void CALLBACK h56_midi_in_cb(HMIDIIN h, UINT msg, DWORD_PTR inst, DWORD_PTR p1, DWORD_PTR p2)
{
    (void)h; (void)inst; (void)p2;
    if (msg == MIM_DATA) {
        g_midi_last = (DWORD)p1;
        InterlockedIncrement(&g_midi_rx);
    }
}

static void test_uni02_midi_chain(void)
{
    HMODULE wm = LoadLibraryA("winmm.dll");
    CHECK(wm != NULL, "LoadLibraryA(winmm.dll)");
    if (!wm) return;

    typedef UINT (WINAPI *PFN_GetNum)(void);
    typedef MMRESULT (WINAPI *PFN_InOpen)(LPHMIDIIN, UINT, DWORD_PTR, DWORD_PTR, DWORD);
    typedef MMRESULT (WINAPI *PFN_InOp)(HMIDIIN);
    typedef MMRESULT (WINAPI *PFN_OutOpen)(LPHMIDIOUT, UINT, DWORD_PTR, DWORD_PTR, DWORD);
    typedef MMRESULT (WINAPI *PFN_OutClose)(HMIDIOUT);
    typedef MMRESULT (WINAPI *PFN_OutShort)(HMIDIOUT, DWORD);
    typedef MMRESULT (WINAPI *PFN_Conn)(HMIDI, HMIDIOUT, LPVOID);

    PFN_GetNum pInNum = (PFN_GetNum)(void *)GetProcAddress(wm, "midiInGetNumDevs");
    PFN_GetNum pOutNum = (PFN_GetNum)(void *)GetProcAddress(wm, "midiOutGetNumDevs");
    PFN_InOpen pInOpen = (PFN_InOpen)(void *)GetProcAddress(wm, "midiInOpen");
    PFN_InOp pInStart = (PFN_InOp)(void *)GetProcAddress(wm, "midiInStart");
    PFN_InOp pInStop = (PFN_InOp)(void *)GetProcAddress(wm, "midiInStop");
    PFN_InOp pInClose = (PFN_InOp)(void *)GetProcAddress(wm, "midiInClose");
    PFN_OutOpen pOutOpen = (PFN_OutOpen)(void *)GetProcAddress(wm, "midiOutOpen");
    PFN_OutClose pOutClose = (PFN_OutClose)(void *)GetProcAddress(wm, "midiOutClose");
    PFN_OutShort pOutShort = (PFN_OutShort)(void *)GetProcAddress(wm, "midiOutShortMsg");
    PFN_Conn pConn = (PFN_Conn)(void *)GetProcAddress(wm, "midiConnect");
    PFN_Conn pDisconn = (PFN_Conn)(void *)GetProcAddress(wm, "midiDisconnect");

    CHECK(pInNum && pOutNum && pInOpen && pOutOpen && pOutShort && pConn && pDisconn, "winmm midi exports");
    if (!pInNum || !pOutNum || pInNum() < 1 || pOutNum() < 2) { FreeLibrary(wm); return; }

    HMIDIIN hvin = NULL;
    HMIDIOUT outs[6] = { 0 };
    HMIDIOUT hsynth = NULL;
    CHECK(pInOpen(&hvin, 0, (DWORD_PTR)h56_midi_in_cb, 0, CALLBACK_FUNCTION) == MMSYSERR_NOERROR && hvin, "midiInOpen virtual");
    CHECK(pInStart(hvin) == MMSYSERR_NOERROR, "midiInStart");
    CHECK(pOutOpen(&hsynth, 0, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && hsynth, "midiOutOpen synth");
    for (int i = 0; i < 6; i++) {
        CHECK(pOutOpen(&outs[i], 1, 0, 0, CALLBACK_NULL) == MMSYSERR_NOERROR && outs[i], "midiOutOpen virtual #%d", i);
    }

    /* 6-stage acyclic chain (> old MAX_MIDI_CONN_DEPTH = 4) */
    for (int i = 0; i < 5; i++)
        CHECK(pConn((HMIDI)outs[i], outs[i + 1], NULL) == MMSYSERR_NOERROR, "midiConnect out[%d]->out[%d]", i, i + 1);
    CHECK(pConn((HMIDI)outs[5], hsynth, NULL) == MMSYSERR_NOERROR, "midiConnect out[5]->hsynth");

    /* Unresolved running-status (<0x80) on fresh outs[0] must NOT propagate downstream even if outs[1] has active running status */
    CHECK(pOutShort(outs[1], 0x00643C90) == MMSYSERR_NOERROR, "prime outs[1] running status");
    InterlockedExchange(&g_midi_rx, 0);
    CHECK(pOutShort(outs[0], 0x0000003C) == MMSYSERR_NOERROR, "unresolved running-status on outs[0]");
    CHECK(g_midi_rx == 0, "unresolved running-status did not inject phantom downstream MIDI event (rx=%ld)", (long)g_midi_rx);

    InterlockedExchange(&g_midi_rx, 0);
    g_midi_last = 0;
    CHECK(pOutShort(outs[0], 0x00643C90) == MMSYSERR_NOERROR, "midiOutShortMsg 6-stage chain");
    CHECK(g_midi_rx == 6 && g_midi_last == 0x00643C90, "6-stage midiConnect chain propagated all 6 stages (rx=%ld)", (long)g_midi_rx);

    /* Add cycle edges (out[5]->out[0] and hvin->out[0]): must terminate cleanly with exactly 6 deliveries */
    CHECK(pConn((HMIDI)outs[5], outs[0], NULL) == MMSYSERR_NOERROR, "midiConnect cycle out[5]->out[0]");
    CHECK(pConn((HMIDI)hvin, outs[0], NULL) == MMSYSERR_NOERROR, "midiConnect cycle hvin->out[0]");
    InterlockedExchange(&g_midi_rx, 0);
    g_midi_last = 0;
    CHECK(pOutShort(outs[0], 0x00643E90) == MMSYSERR_NOERROR, "midiOutShortMsg with cycles terminated");
    CHECK(g_midi_rx == 6 && g_midi_last == 0x00643E90, "cyclic midiConnect visited each handle once (rx=%ld)", (long)g_midi_rx);

    pDisconn((HMIDI)hvin, outs[0], NULL);
    pDisconn((HMIDI)outs[5], outs[0], NULL);
    pDisconn((HMIDI)outs[5], hsynth, NULL);
    for (int i = 0; i < 5; i++) pDisconn((HMIDI)outs[i], outs[i + 1], NULL);
    for (int i = 0; i < 6; i++) if (outs[i]) pOutClose(outs[i]);
    if (hsynth) pOutClose(hsynth);
    if (hvin) { pInStop(hvin); pInClose(hvin); }
    FreeLibrary(wm);
}

/* ================================================================== H56-UNI-02: >16-deep WOW64 migration */

static void test_uni02_deep_migrate(void)
{
    char env[16] = { 0 };
    if (!GetEnvironmentVariableA("TITANIA_H56_DEEP_MIGRATE", env, sizeof(env)) || strcmp(env, "1") != 0)
        return;
    char path[512] = "C:\\windows\\SysWOW64";
    for (int i = 1; i <= 20; i++) {
        char seg[16];
        sprintf(seg, "\\d%02d", i);
        strcat(path, seg);
    }
    strcat(path, "\\deep.txt");
    HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "20-deep SysWOW64 migrated file exists (%s, err=%lu)", path, (unsigned long)GetLastError());
    if (f != INVALID_HANDLE_VALUE) {
        char buf[32] = { 0 };
        DWORD got = 0;
        CHECK(ReadFile(f, buf, sizeof(buf) - 1, &got, NULL) && got == 11 && memcmp(buf, "H56_DEEP_OK", 11) == 0,
              "20-deep migrated file content matches (got=%lu '%s')", (unsigned long)got, buf);
        CloseHandle(f);
    }
}

/* ================================================================== H56-AV-05: menu, msls31, setupapi, dplay */

static void test_av05_menu(void)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"menu_h56", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "CreateWindowExW for menu test");
    HMENU menus[64] = { 0 };
    for (int i = 0; i < 64; i++) {
        menus[i] = CreateMenu();
        CHECK(menus[i] != NULL, "CreateMenu #%d", i);
        if (menus[i]) {
            CHECK(AppendMenuW(menus[i], MF_STRING, 100 + i, L"Item") != FALSE, "AppendMenuW #%d", i);
        }
    }
    if (w && menus[0] && menus[1]) {
        CHECK(AppendMenuW(menus[0], MF_POPUP, (UINT_PTR)menus[1], L"Sub") != FALSE, "AppendMenuW popup");
        CHECK(SetMenu(w, menus[0]) != FALSE, "SetMenu");
        MENUINFO mi = { sizeof(mi) };
        mi.fMask = MIM_STYLE | MIM_APPLYTOSUBMENUS;
        mi.dwStyle = MNS_NOCHECK;
        CHECK(SetMenuInfo(menus[0], &mi) != FALSE, "SetMenuInfo(MIM_APPLYTOSUBMENUS)");
        HMENU sysm = GetSystemMenu(w, FALSE);
        CHECK(sysm != NULL, "GetSystemMenu");
        CHECK(SetMenu(w, NULL) != FALSE, "SetMenu(NULL)");
    }
    for (int i = 0; i < 64; i++) {
        if (menus[i]) DestroyMenu(menus[i]);
    }
    if (w) DestroyWindow(w);
}

static void test_av05_msls31(void)
{
    HMODULE ms = LoadLibraryA("msls31.dll");
    CHECK(ms != NULL, "LoadLibraryA(msls31.dll)");
    if (!ms) return;
    typedef LONG (WINAPI *PFN_LsCreateContext)(const void *, void **);
    typedef LONG (WINAPI *PFN_LsDestroyContext)(void *);
    typedef LONG (WINAPI *PFN_LsCreateLine)(void *, LONG, LONG, const void *, DWORD, DWORD, void *, DWORD *, void *, void **);
    typedef LONG (WINAPI *PFN_LsDestroyLine)(void *, void *);
    typedef LONG (WINAPI *PFN_LsCreateSubline)(void *, LONG, LONG, DWORD, BOOL);
    typedef LONG (WINAPI *PFN_LsFinishSubline)(void *, void **);
    typedef LONG (WINAPI *PFN_LsDestroySubline)(void *);
    typedef LONG (WINAPI *PFN_LsAppendRun)(void *, void *, const void *, const WCHAR *, DWORD, DWORD, DWORD *);
    typedef LONG (WINAPI *PFN_LssbGetPlsruns)(void *, DWORD, void **);

    PFN_LsCreateContext pCreateCtx = (PFN_LsCreateContext)(void *)GetProcAddress(ms, "LsCreateContext");
    PFN_LsDestroyContext pDestroyCtx = (PFN_LsDestroyContext)(void *)GetProcAddress(ms, "LsDestroyContext");
    PFN_LsCreateLine pCreateLine = (PFN_LsCreateLine)(void *)GetProcAddress(ms, "LsCreateLine");
    PFN_LsDestroyLine pDestroyLine = (PFN_LsDestroyLine)(void *)GetProcAddress(ms, "LsDestroyLine");
    PFN_LsCreateSubline pCreateSub = (PFN_LsCreateSubline)(void *)GetProcAddress(ms, "LsCreateSubline");
    PFN_LsFinishSubline pFinishSub = (PFN_LsFinishSubline)(void *)GetProcAddress(ms, "LsFinishCurrentSubline");
    PFN_LsDestroySubline pDestroySub = (PFN_LsDestroySubline)(void *)GetProcAddress(ms, "LsDestroySubline");
    PFN_LsAppendRun pAppendRun = (PFN_LsAppendRun)(void *)GetProcAddress(ms, "LsAppendRunToCurrentSubline");
    PFN_LssbGetPlsruns pGetRuns = (PFN_LssbGetPlsruns)(void *)GetProcAddress(ms, "LssbGetPlsrunsFromSubline");

    CHECK(pCreateCtx && pDestroyCtx && pCreateLine && pDestroyLine && pCreateSub && pFinishSub && pDestroySub && pAppendRun && pGetRuns,
          "msls31 exports present");
    if (pCreateCtx && pDestroyCtx && pCreateLine && pDestroyLine && pCreateSub && pFinishSub && pDestroySub && pAppendRun && pGetRuns) {
        DWORD ci[16] = { 1 };
        void *ctx = NULL;
        CHECK(pCreateCtx(ci, &ctx) == 0 && ctx != NULL, "LsCreateContext");
        if (ctx) {
            BYTE linfo[256] = { 0 };
            void *line = NULL;
            CHECK(pCreateLine(ctx, 0, 1000, NULL, 0, 0, NULL, NULL, linfo, &line) == 0 && line != NULL, "LsCreateLine");
            CHECK(pCreateSub(ctx, 0, 1000, 0, FALSE) == 0, "LsCreateSubline");
            DWORD fmtr = 0;
            CHECK(pAppendRun(ctx, (void *)(ULONG_PTR)0x1111, NULL, L"abc", 3, 0, &fmtr) == 0, "LsAppendRunToCurrentSubline");
            void *sub = NULL;
            CHECK(pFinishSub(ctx, &sub) == 0 && sub != NULL, "LsFinishCurrentSubline");
            void *runs[4] = { 0 };
            if (sub) {
                CHECK(pGetRuns(sub, 4, runs) == 0 && runs[0] == (void *)(ULONG_PTR)0x1111, "LssbGetPlsrunsFromSubline");
                CHECK(pDestroySub(sub) == 0, "LsDestroySubline");
            }
            if (line) CHECK(pDestroyLine(ctx, line) == 0, "LsDestroyLine");
            CHECK(pDestroyCtx(ctx) == 0, "LsDestroyContext");
        }
    }
    FreeLibrary(ms);
}

static void test_av05_setupapi(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    CHECK(sa != NULL, "LoadLibraryA(setupapi.dll)");
    if (!sa) return;
    typedef HANDLE (WINAPI *PFN_OpenInfA)(LPCSTR, LPCSTR, DWORD, PUINT);
    typedef VOID (WINAPI *PFN_CloseInf)(HANDLE);
    typedef HANDLE (WINAPI *PFN_OpenQueue)(void);
    typedef BOOL (WINAPI *PFN_CloseQueue)(HANDLE);
    typedef BOOL (WINAPI *PFN_QueueCopyA)(HANDLE, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, DWORD);
    typedef BOOL (WINAPI *PFN_QueueDelA)(HANDLE, LPCSTR, LPCSTR);
    typedef BOOL (WINAPI *PFN_QueueRenA)(HANDLE, LPCSTR, LPCSTR, LPCSTR, LPCSTR);

    PFN_OpenInfA pOpenInf = (PFN_OpenInfA)(void *)GetProcAddress(sa, "SetupOpenInfFileA");
    PFN_CloseInf pCloseInf = (PFN_CloseInf)(void *)GetProcAddress(sa, "SetupCloseInfFile");
    PFN_OpenQueue pOpenQ = (PFN_OpenQueue)(void *)GetProcAddress(sa, "SetupOpenFileQueue");
    PFN_CloseQueue pCloseQ = (PFN_CloseQueue)(void *)GetProcAddress(sa, "SetupCloseFileQueue");
    PFN_QueueCopyA pQCopy = (PFN_QueueCopyA)(void *)GetProcAddress(sa, "SetupQueueCopyA");
    PFN_QueueDelA pQDel = (PFN_QueueDelA)(void *)GetProcAddress(sa, "SetupQueueDeleteA");
    PFN_QueueRenA pQRen = (PFN_QueueRenA)(void *)GetProcAddress(sa, "SetupQueueRenameA");

    CHECK(pOpenInf && pCloseInf && pOpenQ && pCloseQ && pQCopy && pQDel && pQRen, "setupapi exports");
    if (pOpenInf && pCloseInf && pOpenQ && pCloseQ && pQCopy && pQDel && pQRen) {
        char tmpdir[MAX_PATH], infpath[MAX_PATH];
        GetTempPathA(sizeof(tmpdir), tmpdir);
        sprintf(infpath, "%sh56_test_%lu.inf", tmpdir, (unsigned long)GetCurrentProcessId());
        HANDLE hf = CreateFileA(infpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const char *txt = "[Version]\r\nSignature=\"$Windows NT$\"\r\n";
            DWORD wr = 0;
            WriteFile(hf, txt, (DWORD)strlen(txt), &wr, NULL);
            CloseHandle(hf);
            UINT errline = 0;
            HANDLE hinf = pOpenInf(infpath, NULL, 2 /* INF_STYLE_WIN4 */, &errline);
            CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileA");
            if (hinf != INVALID_HANDLE_VALUE) pCloseInf(hinf);
            DeleteFileA(infpath);
        }
        HANDLE hq = pOpenQ();
        CHECK(hq != INVALID_HANDLE_VALUE, "SetupOpenFileQueue");
        if (hq != INVALID_HANDLE_VALUE) {
            CHECK(pQCopy(hq, "C:\\", "src", "a.bin", "desc", "tag", "C:\\dst", "b.bin", 0) != FALSE, "SetupQueueCopyA");
            CHECK(pQDel(hq, "C:\\dst", "old.bin") != FALSE, "SetupQueueDeleteA");
            CHECK(pQRen(hq, "C:\\dst", "b.bin", "C:\\dst", "c.bin") != FALSE, "SetupQueueRenameA");
            CHECK(pCloseQ(hq) != FALSE, "SetupCloseFileQueue");
        }
    }
    FreeLibrary(sa);
}

static void test_av05_dplay(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibraryA(ole32.dll)");
    if (!ole) return;
    typedef HRESULT (WINAPI *PFN_CoInitEx)(LPVOID, DWORD);
    typedef void (WINAPI *PFN_CoUninit)(void);
    typedef HRESULT (WINAPI *PFN_CoCreate)(REFCLSID, LPUNKNOWN, DWORD, REFIID, LPVOID *);
    PFN_CoInitEx pCoInit = (PFN_CoInitEx)(void *)GetProcAddress(ole, "CoInitializeEx");
    PFN_CoUninit pCoUninit = (PFN_CoUninit)(void *)GetProcAddress(ole, "CoUninitialize");
    PFN_CoCreate pCoCreate = (PFN_CoCreate)(void *)GetProcAddress(ole, "CoCreateInstance");
    CHECK(pCoInit && pCoUninit && pCoCreate, "ole32 exports");
    if (!pCoInit || !pCoUninit || !pCoCreate) { FreeLibrary(ole); return; }

    pCoInit(NULL, COINIT_MULTITHREADED);
    /* CLSID_DirectPlay8Address = {934A9523-A3CA-4BC5-ADA0-D6D95D979421} */
    static const GUID kClsidAddr = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad, 0xa0, 0xd6, 0xd9, 0x5d, 0x97, 0x94, 0x21 } };
    static const GUID kIidUnk    = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    IUnknown *addr = NULL;
    HRESULT hr = pCoCreate(&kClsidAddr, NULL, CLSCTX_INPROC_SERVER, &kIidUnk, (void **)&addr);
    CHECK(SUCCEEDED(hr) && addr != NULL, "CoCreateInstance(CLSID_DirectPlay8Address) hr=0x%08lx", (unsigned long)hr);
    if (addr) IUnknown_Release(addr);
    pCoUninit();
    FreeLibrary(ole);
}

int main(void)
{
    test_dlk06_user32();
    test_dlk07_pipe();
    test_dlk07_power_events();
    test_uni02_midi_chain();
    test_uni02_deep_migrate();
    test_av05_menu();
    test_av05_msls31();
    test_av05_setupapi();
    test_av05_dplay();

    printf("TEST_H56_P1_DLK67_AV5_1440: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H56_P1_DLK67_AV5_1440 OK\n");
    return g_fail == 0 ? 0 : 1;
}
