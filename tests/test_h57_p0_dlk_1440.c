/*
 * Dual-arch regression test for Hunt 57 P0/P1 Deadlock & Unwind UAF fixes (H57-DLK-01..06):
 *   1. H57-DLK-01 (src/winmm_timer.cpp):
 *      - timeSetEvent / timeKillEvent(TIME_KILL_SYNCHRONOUS) normal churn + zero period_ref leak.
 *      - Subprocess (--sub-timer): ExitThread inside TIME_KILL_SYNCHRONOUS callback wakes
 *        blocked timeKillEvent(id) via at_end=true UnwindUndo without deadlocking, drains
 *        retired timeEndPeriod(1) ref, and preserves Win11 26100 non-respawn parity.
 *   2. H57-DLK-02 (src/winmm_mci.cpp):
 *      - Waveaudio open/play(MCI_WAIT)/stop/close and record-attempt teardown with heap-owned
 *        MciIoState (WAVEHDR_[3] + buffer) and at_end=true run_undo/io_undo.
 *   3. H57-DLK-03 (src/dcomp.cpp, src/dcomp_xform.inc, src/dcomp_effects.inc):
 *      - Deeply nested IDCompositionTransform3DGroup (512 levels) iterative heap-drain teardown
 *        (verifying TLS drain state restores cleanly across repeated cycles), plus Visual tree,
 *        EffectGroup, and FilterEffect chained-SEH destroy paths.
 *   4. H57-DLK-04 (src/pipe.cpp):
 *      - Overlapped oversized named-pipe writes (> buffer size, exercising xpw sidecar & deferred
 *        write watcher spawn/cancel/close barriers) with concurrent CancelIoEx & CloseHandle.
 *   5. H57-DLK-05 (src/threadpool.cpp):
 *      - Custom 1-worker threadpool SetThreadpoolThreadMinimum/Maximum, CallbackMayRunLong,
 *        SetThreadpoolWait, and TerminateThread stress during worker spawn verifying p->workers
 *        never saturates p->max (subsequent callbacks still execute) and CloseThreadpool succeeds.
 *   6. H57-DLK-06 (src/audio.cpp):
 *      - WASAPI IMMDeviceEnumerator::RegisterEndpointNotificationCallback / Unregister churn
 *        (exercising notify_main at_end=true MTA + thread_exit_undo + CreateThread guards).
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <initguid.h>
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <mmdeviceapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* =========================================================================
 * 1. H57-DLK-01: winmm_timer TIME_KILL_SYNCHRONOUS unwind & period_ref
 * ========================================================================= */

static volatile LONG g_timer_ticks = 0;
static void CALLBACK normal_timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
    InterlockedIncrement(&g_timer_ticks);
}

static HANDLE g_sub_cb_entered = NULL;
static HANDLE g_sub_kill_ready = NULL;
static HANDLE g_sub_timer_thread = NULL;

static void CALLBACK exit_in_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)id; (void)msg; (void)user; (void)dw1; (void)dw2;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                    &g_sub_timer_thread, SYNCHRONIZE, FALSE, 0);
    SetEvent(g_sub_cb_entered);
    WaitForSingleObject(g_sub_kill_ready, 2000);
    Sleep(30);
    ExitThread(7);
}

static DWORD WINAPI kill_timer_thread(void *arg)
{
    UINT id = (UINT)(UINT_PTR)arg;
    SetEvent(g_sub_kill_ready);
    return timeKillEvent(id);
}

static int run_sub_timer(void)
{
    g_sub_cb_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_sub_kill_ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_sub_cb_entered && g_sub_kill_ready, "sub-timer events");
    if (!g_sub_cb_entered || !g_sub_kill_ready) return 1;

    UINT id = timeSetEvent(5, 1, exit_in_cb, 0, TIME_ONESHOT | TIME_KILL_SYNCHRONOUS);
    CHECK(id != 0, "sub-timer timeSetEvent");
    if (!id) return 1;

    CHECK(WaitForSingleObject(g_sub_cb_entered, 5000) == WAIT_OBJECT_0, "sub-timer cb entered");
    HANDLE kt = CreateThread(NULL, 0, kill_timer_thread, (void *)(UINT_PTR)id, 0, NULL);
    CHECK(kt != NULL, "sub-timer kill thread");
    if (kt) {
        DWORD wr = WaitForSingleObject(kt, 4000);
        CHECK(wr == WAIT_OBJECT_0, "sub-timer timeKillEvent(TIME_KILL_SYNCHRONOUS) did not deadlock (wr=%lu)", (unsigned long)wr);
        CloseHandle(kt);
    }
    if (g_sub_timer_thread) {
        CHECK(WaitForSingleObject(g_sub_timer_thread, 4000) == WAIT_OBJECT_0, "sub-timer thread exited");
        CloseHandle(g_sub_timer_thread);
    }
    /* Trigger retired period drop drain via a benign timeKillEvent(0) and verify no leaked period ref. */
    timeKillEvent(0);
    CHECK(timeEndPeriod(1) == TIMERR_NOCANDO, "sub-timer zero leaked timeBeginPeriod(1) refs");

    CloseHandle(g_sub_cb_entered);
    CloseHandle(g_sub_kill_ready);
    if (g_fails) return 1;
    printf("SUB_TIMER OK\n");
    fflush(stdout);
    return 0;
}

static void test_winmm_timer(void)
{
    g_timer_ticks = 0;
    UINT tid = timeSetEvent(5, 1, normal_timer_cb, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS);
    CHECK(tid != 0, "timeSetEvent periodic");
    if (tid) {
        for (int i = 0; i < 40 && g_timer_ticks == 0; i++) Sleep(5);
        CHECK(g_timer_ticks > 0, "periodic timer fired (%ld)", (long)g_timer_ticks);
        CHECK(timeKillEvent(tid) == TIMERR_NOERROR, "timeKillEvent periodic sync");
    }
    for (int i = 0; i < 8; i++) {
        UINT t2 = timeSetEvent(50, 1, normal_timer_cb, 0, TIME_ONESHOT | TIME_KILL_SYNCHRONOUS);
        CHECK(t2 != 0, "timeSetEvent churn %d", i);
        if (t2) CHECK(timeKillEvent(t2) == TIMERR_NOERROR, "timeKillEvent churn %d", i);
    }
    CHECK(timeEndPeriod(1) == TIMERR_NOCANDO, "zero leaked timeBeginPeriod(1) after normal churn");

    /* Spawn child subprocess for ExitThread-in-callback sync kill test (preserves Win11 non-respawn in parent). */
    WCHAR exe[MAX_PATH];
    DWORD len = GetModuleFileNameW(NULL, exe, MAX_PATH);
    CHECK(len > 0 && len < MAX_PATH, "GetModuleFileNameW");
    if (len > 0 && len < MAX_PATH) {
        WCHAR cmd[MAX_PATH + 32];
        wsprintfW(cmd, L"\"%ls\" --sub-timer", exe);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        ZeroMemory(&si, sizeof(si));
        ZeroMemory(&pi, sizeof(pi));
        si.cb = sizeof(si);
        BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "spawn --sub-timer child (err=%lu)", (unsigned long)GetLastError());
        if (ok) {
            DWORD wr = WaitForSingleObject(pi.hProcess, 8000);
            DWORD ec = 99;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(wr == WAIT_OBJECT_0 && ec == 0, "--sub-timer child exited cleanly (wr=%lu ec=%lu)",
                  (unsigned long)wr, (unsigned long)ec);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

/* =========================================================================
 * 2. H57-DLK-02: winmm_mci heap MciIoState & MCI_WAIT / record teardown
 * ========================================================================= */

static void wr32_le(BYTE *p, DWORD v)
{
    p[0] = (BYTE)(v & 0xFF); p[1] = (BYTE)((v >> 8) & 0xFF);
    p[2] = (BYTE)((v >> 16) & 0xFF); p[3] = (BYTE)((v >> 24) & 0xFF);
}
static void wr16_le(BYTE *p, WORD v)
{
    p[0] = (BYTE)(v & 0xFF); p[1] = (BYTE)((v >> 8) & 0xFF);
}

static void test_winmm_mci(void)
{
    /* Write a tiny 40ms PCM WAV file in temp dir and exercise MCI play/wait/stop/close. */
    WCHAR tmpdir[MAX_PATH], wavpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW");
    if (n > 0 && n < MAX_PATH - 32) {
        wsprintfW(wavpath, L"%lsh57_dlk_%lu.wav", tmpdir, (unsigned long)GetCurrentProcessId());
        DWORD samples = 320; /* 40ms at 8000 Hz mono 16-bit */
        DWORD data_bytes = samples * 2;
        BYTE *buf = (BYTE *)calloc(1, 44 + data_bytes);
        CHECK(buf != NULL, "wav buf alloc");
        if (buf) {
            memcpy(buf, "RIFF", 4); wr32_le(buf + 4, 36 + data_bytes);
            memcpy(buf + 8, "WAVEfmt ", 8); wr32_le(buf + 16, 16);
            wr16_le(buf + 20, 1); /* PCM */
            wr16_le(buf + 22, 1); /* mono */
            wr32_le(buf + 24, 8000);
            wr32_le(buf + 28, 16000);
            wr16_le(buf + 32, 2);
            wr16_le(buf + 34, 16);
            memcpy(buf + 36, "data", 4); wr32_le(buf + 40, data_bytes);
            HANDLE hf = CreateFileW(wavpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (hf != INVALID_HANDLE_VALUE) {
                DWORD written = 0;
                WriteFile(hf, buf, 44 + data_bytes, &written, NULL);
                CloseHandle(hf);
            }
            free(buf);

            WCHAR cmd[MAX_PATH + 96];
            wsprintfW(cmd, L"open \"%ls\" type waveaudio alias h57wav", wavpath);
            MCIERROR e = mciSendStringW(cmd, NULL, 0, NULL);
            CHECK(e == 0, "mci open wav (err=%lu)", (unsigned long)e);
            if (e == 0) {
                /* Play wait may succeed (null sink) or return output-unsuitable; either way must not deadlock. */
                MCIERROR ep = mciSendStringW(L"play h57wav wait", NULL, 0, NULL);
                CHECK(ep == 0 || ep == MCIERR_WAVE_OUTPUTSUNSUITABLE || ep == MCIERR_HARDWARE,
                      "mci play wait returned cleanly (%lu)", (unsigned long)ep);
                mciSendStringW(L"stop h57wav", NULL, 0, NULL);
                CHECK(mciSendStringW(L"close h57wav", NULL, 0, NULL) == 0, "mci close wav");
            }
            DeleteFileW(wavpath);
        }
    }

    /* Exercise waveaudio "open new" + record attempt + stop + close cleanly. */
    MCIERROR e2 = mciSendStringW(L"open new type waveaudio alias h57rec", NULL, 0, NULL);
    CHECK(e2 == 0, "mci open new waveaudio (err=%lu)", (unsigned long)e2);
    if (e2 == 0) {
        MCIERROR er = mciSendStringW(L"record h57rec to 50", NULL, 0, NULL);
        if (er == 0) {
            Sleep(30);
            mciSendStringW(L"stop h57rec", NULL, 0, NULL);
        } else {
            CHECK(er == MCIERR_WAVE_INPUTSUNSUITABLE || er == MCIERR_HARDWARE || er == MCIERR_DRIVER_INTERNAL,
                  "mci record without capture returned valid error (%lu)", (unsigned long)er);
        }
        CHECK(mciSendStringW(L"close h57rec", NULL, 0, NULL) == 0, "mci close rec");
    }
}

/* =========================================================================
 * 3. H57-DLK-03: dcomp nested transform groups, visuals, effects teardown
 * ========================================================================= */

static const GUID IID_IDCompDesktopDevice_t = { 0x5f4633fe, 0x1e08, 0x4cb8, { 0x8c,0x75,0xce,0x24,0x33,0x3f,0x56,0x02 } };
static const GUID IID_IDCompDevice3_t       = { 0x0987cb06, 0xf916, 0x48bf, { 0x8d,0x35,0xce,0x76,0x41,0x78,0x1b,0xd9 } };

typedef struct { const void **vtbl; } ComObj;
#define COM_VT(o, idx, ty) ((ty)(((ComObj *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *FnQI)(void *, const GUID *, void **);
typedef ULONG   (STDMETHODCALLTYPE *FnRel)(void *);
typedef HRESULT (STDMETHODCALLTYPE *FnOut)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnSetPtr)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *FnSetInput)(void *, UINT, void *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *FnCreateGroup3D)(void *, void **, UINT, void **);
typedef HRESULT (STDMETHODCALLTYPE *FnAddVisual)(void *, void *, BOOL, void *);

static void test_dcomp_teardown(void)
{
    HMODULE hd = LoadLibraryW(L"dcomp.dll");
    CHECK(hd != NULL, "LoadLibrary(dcomp.dll)");
    if (!hd) return;
    typedef HRESULT (WINAPI *FnCreateDev2)(void *, const GUID *, void **);
    FnCreateDev2 pCreate = (FnCreateDev2)(void *)GetProcAddress(hd, "DCompositionCreateDevice2");
    CHECK(pCreate != NULL, "DCompositionCreateDevice2 proc");
    if (!pCreate) { FreeLibrary(hd); return; }

    for (int round = 0; round < 3; round++) {
        void *dev = NULL, *dev3 = NULL;
        HRESULT hr = pCreate(NULL, &IID_IDCompDesktopDevice_t, &dev);
        CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice2 round %d (hr=0x%08lx)", round, (unsigned long)hr);
        if (hr != S_OK || !dev) continue;

        /* Deeply nested IDCompositionTransform3DGroup chain (512 levels) exercising XformDrain. */
        void *cur = NULL;
        /* IDCompositionDevice2: 6=CreateVisual, 16=CreateTranslateTransform3D, 20=CreateTransform3DGroup, 21=CreateEffectGroup */
        hr = COM_VT(dev, 16, FnOut)(dev, &cur);
        CHECK(hr == S_OK && cur != NULL, "CreateTranslateTransform3D");
        for (int i = 0; i < 512 && cur; i++) {
            void *grp = NULL;
            void *arr[1] = { cur };
            hr = COM_VT(dev, 20, FnCreateGroup3D)(dev, arr, 1, &grp);
            COM_VT(cur, 2, FnRel)(cur);
            cur = (hr == S_OK) ? grp : NULL;
        }
        CHECK(cur != NULL, "built 512-deep Transform3DGroup chain");

        /* EffectGroup wrapping the 512-deep chain. */
        void *eg = NULL;
        hr = COM_VT(dev, 21, FnOut)(dev, &eg);
        CHECK(hr == S_OK && eg != NULL, "CreateEffectGroup");
        if (eg && cur) {
            CHECK(COM_VT(eg, 5, FnSetPtr)(eg, cur) == S_OK, "EffectGroup::SetTransform3D");
        }
        if (cur) COM_VT(cur, 2, FnRel)(cur);

        /* Visual hierarchy + FilterEffect chain (IDCompositionDevice3 slot 24 = CreateGaussianBlurEffect). */
        void *root_v = NULL;
        CHECK(COM_VT(dev, 6, FnOut)(dev, &root_v) == S_OK && root_v != NULL, "CreateVisual root");
        if (root_v && eg) {
            /* IDCompositionVisual::SetEffect is slot 10 */
            CHECK(COM_VT(root_v, 10, FnSetPtr)(root_v, eg) == S_OK, "Visual::SetEffect(EffectGroup)");
        }
        if (eg) COM_VT(eg, 2, FnRel)(eg);

        if (root_v) {
            for (int c = 0; c < 16; c++) {
                void *child = NULL;
                if (COM_VT(dev, 6, FnOut)(dev, &child) == S_OK && child) {
                    /* IDCompositionVisual::AddVisual is slot 16 */
                    COM_VT(root_v, 16, FnAddVisual)(root_v, child, FALSE, NULL);
                    COM_VT(child, 2, FnRel)(child);
                }
            }
        }

        if (COM_VT(dev, 0, FnQI)(dev, &IID_IDCompDevice3_t, &dev3) == S_OK && dev3) {
            void *fx1 = NULL, *fx2 = NULL;
            if (COM_VT(dev3, 24, FnOut)(dev3, &fx1) == S_OK && fx1 &&
                COM_VT(dev3, 24, FnOut)(dev3, &fx2) == S_OK && fx2) {
                CHECK(COM_VT(fx2, 3, FnSetInput)(fx2, 0, fx1, 0) == S_OK, "FilterEffect::SetInput");
                if (root_v) {
                    /* Attach filter effect to a child visual */
                    void *fv = NULL;
                    if (COM_VT(dev, 6, FnOut)(dev, &fv) == S_OK && fv) {
                        CHECK(COM_VT(fv, 10, FnSetPtr)(fv, fx2) == S_OK, "Visual::SetEffect(FilterEffect)");
                        COM_VT(root_v, 16, FnAddVisual)(root_v, fv, FALSE, NULL);
                        COM_VT(fv, 2, FnRel)(fv);
                    }
                }
            }
            if (fx1) COM_VT(fx1, 2, FnRel)(fx1);
            if (fx2) COM_VT(fx2, 2, FnRel)(fx2);
            COM_VT(dev3, 2, FnRel)(dev3);
        }

        /* Release device before root_v so root_v's last Release drops Core::refs to 0 cleanly. */
        COM_VT(dev, 2, FnRel)(dev);
        if (root_v) COM_VT(root_v, 2, FnRel)(root_v);
    }
    FreeLibrary(hd);
}

/* =========================================================================
 * 4. H57-DLK-04: pipe xpw_watcher spawn / CancelIoEx / CloseHandle stress
 * ========================================================================= */

static void test_pipe_xpw_teardown(void)
{
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\titania_h57_dlk_%lu", (unsigned long)GetCurrentProcessId());
    BYTE *big = (BYTE *)malloc(65536);
    CHECK(big != NULL, "pipe big buf alloc");
    if (!big) return;
    memset(big, 0x5A, 65536);

    for (int i = 0; i < 16; i++) {
        HANDLE srv = CreateNamedPipeW(
            pname,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            1, 4096, 4096, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW round %d", i);
        if (srv == INVALID_HANDLE_VALUE) break;

        OVERLAPPED ovc = {0};
        ovc.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        BOOL cr = ConnectNamedPipe(srv, &ovc);
        CHECK(cr || GetLastError() == ERROR_IO_PENDING || GetLastError() == ERROR_PIPE_CONNECTED,
              "ConnectNamedPipe round %d", i);

        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe client round %d", i);
        if (cli != INVALID_HANDLE_VALUE) {
            if (!cr && GetLastError() == ERROR_IO_PENDING) {
                DWORD dummy = 0;
                GetOverlappedResult(srv, &ovc, &dummy, TRUE);
            }
            /* Trigger oversized overlapped writes (> 4096 buffer) + CancelIoEx + CloseHandle. */
            OVERLAPPED ov1 = {0}, ov2 = {0};
            ov1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            ov2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD wr1 = 0, wr2 = 0;
            BOOL w1 = WriteFile(srv, big, 65536, &wr1, &ov1);
            BOOL w2 = WriteFile(srv, big, 8192, &wr2, &ov2);
            (void)w1; (void)w2;
            CancelIoEx(srv, NULL);
            DWORD got1 = 0, got2 = 0;
            if (!w1) GetOverlappedResult(srv, &ov1, &got1, TRUE);
            if (!w2) GetOverlappedResult(srv, &ov2, &got2, TRUE);
            CloseHandle(ov1.hEvent);
            CloseHandle(ov2.hEvent);
            CloseHandle(cli);
        }
        CloseHandle(ovc.hEvent);
        CloseHandle(srv);
    }
    free(big);
}

/* =========================================================================
 * 5. H57-DLK-05: threadpool start_workers / tp_pin_pool / waiter_start
 * ========================================================================= */

static volatile LONG g_tp_ran = 0;
static HANDLE g_tp_done_ev = NULL;
static HANDLE g_tp_wait_ev = NULL;
static volatile LONG g_tp_wait_fired = 0;

static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)work;
    CallbackMayRunLong(inst);
    InterlockedIncrement(&g_tp_ran);
    if (ctx) SetEvent((HANDLE)ctx);
}

static void CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait; (void)res;
    InterlockedIncrement(&g_tp_wait_fired);
    if (ctx) SetEvent((HANDLE)ctx);
}

struct TpStressArg {
    PTP_POOL pool;
    volatile LONG stop;
    HANDLE started;
};

static DWORD WINAPI tp_spawn_churn_thread(void *arg)
{
    struct TpStressArg *a = (struct TpStressArg *)arg;
    SetEvent(a->started);
    while (!a->stop) {
        SetThreadpoolThreadMinimum(a->pool, 2);
        SetThreadpoolThreadMaximum(a->pool, 1);
    }
    return 0;
}

static void test_threadpool_workers(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    if (!pool) return;

    SetThreadpoolThreadMaximum(pool, 1);
    CHECK(SetThreadpoolThreadMinimum(pool, 1), "SetThreadpoolThreadMinimum(1)");

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);

    /* Terminate a thread actively churning SetThreadpoolThreadMin/Max -> start_workers(). */
    struct TpStressArg arg;
    arg.pool = pool;
    arg.stop = 0;
    arg.started = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int r = 0; r < 6; r++) {
        ResetEvent(arg.started);
        HANDLE t = CreateThread(NULL, 0, tp_spawn_churn_thread, &arg, 0, NULL);
        if (t) {
            WaitForSingleObject(arg.started, 2000);
            Sleep(5);
            TerminateThread(t, 1);
            WaitForSingleObject(t, 2000);
            CloseHandle(t);
        }
    }
    CloseHandle(arg.started);

    /* Reset pool max to 1 and verify new callbacks still execute (p->workers not wedged at p->max!). */
    SetThreadpoolThreadMaximum(pool, 1);
    g_tp_done_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_tp_ran = 0;
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, g_tp_done_ev, &env);
    CHECK(w != NULL, "CreateThreadpoolWork");
    if (w) {
        for (int i = 0; i < 4; i++) {
            SubmitThreadpoolWork(w);
            DWORD wr = WaitForSingleObject(g_tp_done_ev, 4000);
            CHECK(wr == WAIT_OBJECT_0, "1-worker pool callback %d ran after TerminateThread (wr=%lu)",
                  i, (unsigned long)wr);
        }
        WaitForThreadpoolWorkCallbacks(w, FALSE);
        CloseThreadpoolWork(w);
    }
    CHECK(g_tp_ran == 4, "all 4 callbacks executed (%ld)", (long)g_tp_ran);
    CloseHandle(g_tp_done_ev);

    /* Exercise SetThreadpoolWait / waiter_start. */
    g_tp_wait_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE wdone = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_tp_wait_fired = 0;
    PTP_WAIT pw = CreateThreadpoolWait(tp_wait_cb, wdone, &env);
    CHECK(pw != NULL, "CreateThreadpoolWait");
    if (pw) {
        SetThreadpoolWait(pw, g_tp_wait_ev, NULL);
        SetEvent(g_tp_wait_ev);
        CHECK(WaitForSingleObject(wdone, 4000) == WAIT_OBJECT_0, "SetThreadpoolWait fired");
        WaitForThreadpoolWaitCallbacks(pw, FALSE);
        CloseThreadpoolWait(pw);
    }
    CloseHandle(g_tp_wait_ev);
    CloseHandle(wdone);

    DestroyThreadpoolEnvironment(&env);
    CloseThreadpool(pool);
}

/* =========================================================================
 * 6. H57-DLK-06: WASAPI notify_main MTA + thread_exit_undo + start/post
 * ========================================================================= */

typedef struct {
    IMMNotificationClient iface;
    LONG refs;
} MinNotifCb;

static HRESULT STDMETHODCALLTYPE mn_qi(IMMNotificationClient *This, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IMMNotificationClient)) {
        *out = This;
        InterlockedIncrement(&((MinNotifCb *)This)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mn_addref(IMMNotificationClient *This) { return (ULONG)InterlockedIncrement(&((MinNotifCb *)This)->refs); }
static ULONG STDMETHODCALLTYPE mn_release(IMMNotificationClient *This) { return (ULONG)InterlockedDecrement(&((MinNotifCb *)This)->refs); }
static HRESULT STDMETHODCALLTYPE mn_state(IMMNotificationClient *This, LPCWSTR id, DWORD st) { (void)This; (void)id; (void)st; return S_OK; }
static HRESULT STDMETHODCALLTYPE mn_added(IMMNotificationClient *This, LPCWSTR id) { (void)This; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE mn_removed(IMMNotificationClient *This, LPCWSTR id) { (void)This; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE mn_default(IMMNotificationClient *This, EDataFlow f, ERole r, LPCWSTR id) { (void)This; (void)f; (void)r; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE mn_prop(IMMNotificationClient *This, LPCWSTR id, const PROPERTYKEY k) { (void)This; (void)id; (void)k; return S_OK; }
static IMMNotificationClientVtbl g_mn_vtbl = {
    mn_qi, mn_addref, mn_release, mn_state, mn_added, mn_removed, mn_default, mn_prop
};

static void test_wasapi_notify(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx(MTA) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IMMDeviceEnumerator *en = NULL;
    hr = CoCreateInstance(&CLSID_MMDeviceEnumerator, NULL, CLSCTX_ALL, &IID_IMMDeviceEnumerator, (void **)&en);
    CHECK(hr == S_OK && en != NULL, "CoCreateInstance(MMDeviceEnumerator) hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && en) {
        MinNotifCb cb;
        cb.iface.lpVtbl = &g_mn_vtbl;
        cb.refs = 1;
        for (int i = 0; i < 4; i++) {
            hr = IMMDeviceEnumerator_RegisterEndpointNotificationCallback(en, &cb.iface);
            CHECK(hr == S_OK, "RegisterEndpointNotificationCallback round %d (hr=0x%08lx)", i, (unsigned long)hr);
            Sleep(10);
            hr = IMMDeviceEnumerator_UnregisterEndpointNotificationCallback(en, &cb.iface);
            CHECK(hr == S_OK, "UnregisterEndpointNotificationCallback round %d (hr=0x%08lx)", i, (unsigned long)hr);
        }
        CHECK(cb.refs == 1, "notification client refcount balanced (%ld)", (long)cb.refs);
        IMMDeviceEnumerator_Release(en);
    }
    CoUninitialize();
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--sub-timer") == 0)
        return run_sub_timer();

    test_winmm_timer();
    test_winmm_mci();
    test_dcomp_teardown();
    test_pipe_xpw_teardown();
    test_threadpool_workers();
    test_wasapi_notify();

    if (g_fails) {
        fprintf(stderr, "TEST_H57_P0_DLK_1440 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H57_P0_DLK_1440 OK (%d checks)\n", g_checks);
    fflush(stdout);
    return 0;
}
