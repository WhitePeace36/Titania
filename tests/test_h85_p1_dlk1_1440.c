/*
 * Focused dual-arch regression test for Bug Hunt 85 Wave 1 (w-h85-p1-dlk1):
 *   - H85-WSI-01 (P1) & H85-PRF-02 (P1) & H85-WSI-08 (P3):
 *     opengl.cpp + gen_opengl.py: SwapBuffers / glFlush / glFinish / unbound SwapBuffers
 *     TerminateThread unwind cleanup, fast DestroyWindow recovery, pure-SysV RBO/sync paths.
 *   - H85-DLK-01 (P1): threadpool.cpp wait_set_sysv hoisted UnwindUndo across waiter spawns
 *     (>63 WAITER_MAX) + TerminateThread race without wq_lock / waiter_spawning deadlock.
 *   - H85-DLK-02 (P1): file_lock.cpp fl_wait_other hoisted fd_undo across cross-process
 *     exclusive & shared LockFileEx (sync + OVERLAPPED async + CancelSynchronousIo/CancelIoEx
 *     + TerminateThread).
 *   - H85-DLK-03 (P1): user32_xlate.cpp process_sent SENT_WINEVENT UnwindUndo strictly off
 *     tt::NoSuspend taken (normal delivery + longjmp unwind out of WinEvent hook).
 *   - H85-DLK-04 (P1) & H85-DLK-11 (P2): d2d1 / d2d1_target / d2d1_effect_render —
 *     MT factory FLock proven released around bitmap_create (incl. 0x0 rt_create_bitmap &
 *     failure Release()), bitmap_wrap, DrawBitmap1 (perspective + src + opacity), and BlendImage
 *     via 2-thread ID2D1Multithread::Enter/Leave inside mock D3D11 callbacks.
 *   - H85-DLK-08 (P1): user32_rim_inject_ext.cpp alloc_inj_device_handle tt_handle_close_if
 *     ABA-safe rollback on unwritable / racing phDevice across HID, InputDevice, and Pointer APIs.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1_3.h>
#include <d2d1effects.h>
#include <GL/gl.h>
typedef struct ID2D1Image ID2D1Image;
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

/* ============================================================================
 * Child helper for H85-DLK-02: hold exclusive file lock [0, 64) until signaled
 * ============================================================================ */
static int run_lock_child(const char *path, const char *ready_name, const char *rel_name)
{
    HANDLE h = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 11;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    if (!LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &ov)) {
        CloseHandle(h);
        return 12;
    }
    HANDLE hReady = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
    HANDLE hRel = OpenEventA(SYNCHRONIZE, FALSE, rel_name);
    if (!hReady || !hRel) {
        if (hReady) CloseHandle(hReady);
        if (hRel) CloseHandle(hRel);
        CloseHandle(h);
        return 13;
    }
    SetEvent(hReady);
    WaitForSingleObject(hRel, 15000);
    UnlockFileEx(h, 0, 64, 0, &ov);
    CloseHandle(hReady);
    CloseHandle(hRel);
    CloseHandle(h);
    return 0;
}

/* ============================================================================
 * 1. H85-WSI-01 / H85-PRF-02 / H85-WSI-08: OpenGL swap unwind & SysV locks
 * ============================================================================ */
typedef struct {
    HWND hwnd;
    HDC dc;
    HGLRC rc;
    volatile LONG started;
    volatile LONG stop;
    int unbound;
} GlSwapArg;

static DWORD WINAPI gl_swap_worker(void *arg)
{
    GlSwapArg *a = (GlSwapArg *)arg;
    if (!a->unbound) {
        wglMakeCurrent(a->dc, a->rc);
    } else {
        wglMakeCurrent(NULL, NULL);
    }
    InterlockedExchange(&a->started, 1);
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        if (!a->unbound) {
            glClear(GL_COLOR_BUFFER_BIT);
            glFlush();
        }
        SwapBuffers(a->dc);
    }
    wglMakeCurrent(NULL, NULL);
    return 0;
}

static void test_opengl(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H85P1GlWnd";
    RegisterClassA(&wc);

    HWND hw = CreateWindowA(wc.lpszClassName, "gl", WS_POPUP, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowA failed");
    if (!hw) return;

    HDC dc = GetDC(hw);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    int pf = ChoosePixelFormat(dc, &pfd);
    CHECK(pf > 0, "ChoosePixelFormat=%d", pf);
    if (pf > 0 && SetPixelFormat(dc, pf, &pfd)) {
        HGLRC rc = wglCreateContext(dc);
        CHECK(rc != NULL, "wglCreateContext failed");
        if (rc) {
            BOOL mc = wglMakeCurrent(dc, rc);
            CHECK(mc, "wglMakeCurrent failed");
            if (mc) {
                /* Exercise H85-PRF-02 pure-SysV lock helpers: RBOs + sync objects */
                typedef void (APIENTRY *pfn_gen_rbos_t)(GLsizei, GLuint *);
                typedef void (APIENTRY *pfn_bind_rbo_t)(GLenum, GLuint);
                typedef void (APIENTRY *pfn_del_rbos_t)(GLsizei, const GLuint *);
                typedef void *(APIENTRY *pfn_fence_sync_t)(GLenum, GLbitfield);
                typedef GLenum (APIENTRY *pfn_client_wait_sync_t)(void *, GLbitfield, uint64_t);
                typedef void (APIENTRY *pfn_del_sync_t)(void *);

                pfn_gen_rbos_t pGenRbo = (pfn_gen_rbos_t)(void *)wglGetProcAddress("glGenRenderbuffers");
                pfn_bind_rbo_t pBindRbo = (pfn_bind_rbo_t)(void *)wglGetProcAddress("glBindRenderbuffer");
                pfn_del_rbos_t pDelRbo = (pfn_del_rbos_t)(void *)wglGetProcAddress("glDeleteRenderbuffers");
                if (pGenRbo && pBindRbo && pDelRbo) {
                    GLuint rbo = 0;
                    pGenRbo(1, &rbo);
                    CHECK(rbo != 0, "glGenRenderbuffers returned 0");
                    pBindRbo(0x8D41 /* GL_RENDERBUFFER */, rbo);
                    pBindRbo(0x8D41, 0);
                    pDelRbo(1, &rbo);
                }

                pfn_fence_sync_t pFence = (pfn_fence_sync_t)(void *)wglGetProcAddress("glFenceSync");
                pfn_client_wait_sync_t pWait = (pfn_client_wait_sync_t)(void *)wglGetProcAddress("glClientWaitSync");
                pfn_del_sync_t pDelSync = (pfn_del_sync_t)(void *)wglGetProcAddress("glDeleteSync");
                if (pFence && pWait && pDelSync) {
                    void *sync = pFence(0x9117 /* GL_SYNC_GPU_COMMANDS_COMPLETE */, 0);
                    CHECK(sync != NULL, "glFenceSync returned NULL");
                    if (sync) {
                        GLenum st = pWait(sync, 1 /* GL_SYNC_FLUSH_COMMANDS_BIT */, 1000000000ULL);
                        CHECK(st == 0x911A || st == 0x911C /* ALREADY_SIGNALED / CONDITION_SATISFIED */,
                              "glClientWaitSync=0x%x", (unsigned)st);
                        pDelSync(sync);
                    }
                }

                /* Exercise bound + unbound SwapBuffers + glFinish/glFlush */
                glClear(GL_COLOR_BUFFER_BIT);
                glFlush();
                glFinish();
                CHECK(SwapBuffers(dc), "bound SwapBuffers failed");
                wglMakeCurrent(NULL, NULL);
                CHECK(SwapBuffers(dc), "unbound SwapBuffers failed");

                /* TerminateThread during unbound SwapBuffers loop -> same dc/rc still re-binds cleanly */
                {
                    GlSwapArg arg;
                    memset(&arg, 0, sizeof(arg));
                    arg.hwnd = hw;
                    arg.dc = dc;
                    arg.unbound = 1;
                    HANDLE th = CreateThread(NULL, 0, gl_swap_worker, &arg, 0, NULL);
                    CHECK(th != NULL, "CreateThread gl_swap_worker(unbound) failed");
                    if (th) {
                        for (int k = 0; k < 200 && !InterlockedCompareExchange(&arg.started, 0, 0); k++)
                            Sleep(1);
                        Sleep(5);
                        CHECK(TerminateThread(th, 0x42), "TerminateThread gl_swap_worker(unbound)");
                        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0,
                              "WaitForSingleObject gl_swap_worker(unbound)");
                        CloseHandle(th);
                    }
                    SetLastError(0);
                    CHECK(wglMakeCurrent(dc, rc), "re-bind wglMakeCurrent after unbound TerminateThread failed gle=%lu",
                          (unsigned long)GetLastError());
                    CHECK(SwapBuffers(dc), "SwapBuffers after unbound TerminateThread failed");
                    wglMakeCurrent(NULL, NULL);
                }

                /* TerminateThread during bound SwapBuffers loop on dedicated context -> DestroyWindow must not stall */
                {
                    HGLRC wrc = wglCreateContext(dc);
                    CHECK(wrc != NULL, "wglCreateContext(worker) failed");
                    if (wrc) {
                        GlSwapArg arg;
                        memset(&arg, 0, sizeof(arg));
                        arg.hwnd = hw;
                        arg.dc = dc;
                        arg.rc = wrc;
                        arg.unbound = 0;
                        HANDLE th = CreateThread(NULL, 0, gl_swap_worker, &arg, 0, NULL);
                        CHECK(th != NULL, "CreateThread gl_swap_worker(bound) failed");
                        if (th) {
                            for (int k = 0; k < 200 && !InterlockedCompareExchange(&arg.started, 0, 0); k++)
                                Sleep(1);
                            Sleep(5);
                            CHECK(TerminateThread(th, 0x43), "TerminateThread gl_swap_worker(bound)");
                            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0,
                                  "WaitForSingleObject gl_swap_worker(bound)");
                            CloseHandle(th);
                        }
                        wglDeleteContext(wrc);
                    }
                }
            }
            wglDeleteContext(rc);
        }
    }
    ReleaseDC(hw, dc);
    DWORD t0 = GetTickCount();
    CHECK(DestroyWindow(hw), "DestroyWindow failed");
    DWORD dt = GetTickCount() - t0;
    CHECK(dt < 180, "DestroyWindow stalled %lu ms (leaked in_swap?)", (unsigned long)dt);
}

/* ============================================================================
 * 2. H85-DLK-01: Threadpool wait_set_sysv hoisted UnwindUndo (>WAITER_MAX=63)
 * ============================================================================ */
static volatile LONG g_tp_fired = 0;
static HANDLE g_tp_all_done = NULL;
static LONG g_tp_expect = 0;
static VOID CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)ctx; (void)wait;
    if (res == WAIT_OBJECT_0) {
        if (InterlockedIncrement(&g_tp_fired) == g_tp_expect && g_tp_all_done)
            SetEvent(g_tp_all_done);
    }
}

typedef struct {
    volatile LONG started;
    HANDLE ev;
} TpChurnArg;

static DWORD WINAPI tp_churn_thread(void *arg)
{
    TpChurnArg *a = (TpChurnArg *)arg;
    PTP_WAIT ws[16];
    for (int i = 0; i < 16; i++) ws[i] = CreateThreadpoolWait(tp_wait_cb, NULL, NULL);
    InterlockedExchange(&a->started, 1);
    for (int iter = 0; iter < 5000; iter++) {
        for (int i = 0; i < 16; i++) {
            if (ws[i]) SetThreadpoolWait(ws[i], a->ev, NULL);
        }
        for (int i = 0; i < 16; i++) {
            if (ws[i]) SetThreadpoolWait(ws[i], NULL, NULL);
        }
    }
    for (int i = 0; i < 16; i++) if (ws[i]) CloseThreadpoolWait(ws[i]);
    return 0;
}

static void test_threadpool(void)
{
    enum { N = 72 };
    HANDLE evs[N];
    PTP_WAIT ws[N];
    g_tp_fired = 0;
    g_tp_expect = N;
    g_tp_all_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(g_tp_all_done != NULL, "CreateEventA(g_tp_all_done)");

    for (int i = 0; i < N; i++) {
        evs[i] = CreateEventA(NULL, TRUE, FALSE, NULL);
        ws[i] = CreateThreadpoolWait(tp_wait_cb, NULL, NULL);
        CHECK(evs[i] != NULL && ws[i] != NULL, "tp create %d", i);
    }

    /* Arm all 72 waits (>63 WAITER_MAX -> forces waiter spawn & hoisted UnwindUndo reuse) */
    for (int i = 0; i < N; i++) {
        if (ws[i] && evs[i]) SetThreadpoolWait(ws[i], evs[i], NULL);
    }

    /* Spawn a churning thread that exercises wait_set_sysv under contention, then terminate it */
    TpChurnArg churn;
    memset(&churn, 0, sizeof(churn));
    churn.ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE cth = CreateThread(NULL, 0, tp_churn_thread, &churn, 0, NULL);
    if (cth) {
        for (int k = 0; k < 200 && !InterlockedCompareExchange(&churn.started, 0, 0); k++) Sleep(1);
        Sleep(10);
        TerminateThread(cth, 1);
        CHECK(WaitForSingleObject(cth, 5000) == WAIT_OBJECT_0, "tp churn TerminateThread join");
        CloseHandle(cth);
    }
    if (churn.ev) CloseHandle(churn.ev);

    /* Signal all 72 events and wait for callbacks (proves wq_lock / waiter_spawning didn't deadlock) */
    for (int i = 0; i < N; i++) if (evs[i]) SetEvent(evs[i]);
    CHECK(WaitForSingleObject(g_tp_all_done, 10000) == WAIT_OBJECT_0,
          "tp all_done timeout fired=%ld/%d", (long)g_tp_fired, N);
    for (int i = 0; i < N; i++) {
        if (ws[i]) {
            WaitForThreadpoolWaitCallbacks(ws[i], FALSE);
            CloseThreadpoolWait(ws[i]);
        }
        if (evs[i]) CloseHandle(evs[i]);
    }
    if (g_tp_all_done) { CloseHandle(g_tp_all_done); g_tp_all_done = NULL; }
    CHECK(g_tp_fired == N, "tp_fired=%ld expected %d", (long)g_tp_fired, N);
}

/* ============================================================================
 * 3. H85-DLK-02: file_lock.cpp fl_wait_other hoisted fd_undo (xproc sync+async)
 * ============================================================================ */
typedef struct {
    HANDLE file;
    DWORD flags;
    volatile LONG started;
    volatile LONG done;
    DWORD err;
} FlWaitArg;

static DWORD WINAPI fl_sync_waiter(void *arg)
{
    FlWaitArg *a = (FlWaitArg *)arg;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    InterlockedExchange(&a->started, 1);
    BOOL ok = LockFileEx(a->file, a->flags, 0, 64, 0, &ov);
    a->err = ok ? 0 : GetLastError();
    if (ok) UnlockFileEx(a->file, 0, 64, 0, &ov);
    InterlockedExchange(&a->done, 1);
    return 0;
}

static void test_file_lock(const char *self_exe)
{
    char tmpdir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmpdir), tmpdir);
    CHECK(n > 0 && n < sizeof(tmpdir), "GetTempPathA failed");
    snprintf(path, sizeof(path), "%sh85_dlk02_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());

    HANDLE hf = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                            FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileA(%s) failed", path);
    if (hf == INVALID_HANDLE_VALUE) return;
    char z[128];
    memset(z, 0, sizeof(z));
    DWORD wr = 0;
    WriteFile(hf, z, sizeof(z), &wr, NULL);
    FlushFileBuffers(hf);

    char ready_name[64], rel_name[64];
    snprintf(ready_name, sizeof(ready_name), "Local\\H85Dlk02Ready_%lu", (unsigned long)GetCurrentProcessId());
    snprintf(rel_name, sizeof(rel_name), "Local\\H85Dlk02Rel_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE hReady = CreateEventA(NULL, TRUE, FALSE, ready_name);
    HANDLE hRel = CreateEventA(NULL, TRUE, FALSE, rel_name);
    CHECK(hReady && hRel, "CreateEventA failed");

    char cmd[MAX_PATH * 2 + 160];
    snprintf(cmd, sizeof(cmd), "\"%s\" --lock-child \"%s\" %s %s", self_exe, path, ready_name, rel_name);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "CreateProcessA lock child failed gle=%lu", (unsigned long)GetLastError());

    if (spawned) {
        CHECK(WaitForSingleObject(hReady, 10000) == WAIT_OBJECT_0, "lock child ready timeout");

        /* 3a. Sync exclusive LockFileEx + CancelSynchronousIo (exercises fl_wait_other excl=true) */
        FlWaitArg a1;
        memset(&a1, 0, sizeof(a1));
        a1.file = hf;
        a1.flags = LOCKFILE_EXCLUSIVE_LOCK;
        HANDLE t1 = CreateThread(NULL, 0, fl_sync_waiter, &a1, 0, NULL);
        if (t1) {
            for (int k = 0; k < 200 && !InterlockedCompareExchange(&a1.started, 0, 0); k++) Sleep(1);
            Sleep(25);
            CancelSynchronousIo(t1);
            CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "sync excl wait cancel timeout");
            CHECK(a1.err == ERROR_OPERATION_ABORTED, "sync excl cancel err=%lu", (unsigned long)a1.err);
            CloseHandle(t1);
        }

        /* 3b. Sync shared LockFileEx + TerminateThread (exercises fl_wait_other excl=false + at_end fd_undo) */
        FlWaitArg a2;
        memset(&a2, 0, sizeof(a2));
        a2.file = hf;
        a2.flags = 0; /* shared */
        HANDLE t2 = CreateThread(NULL, 0, fl_sync_waiter, &a2, 0, NULL);
        if (t2) {
            for (int k = 0; k < 200 && !InterlockedCompareExchange(&a2.started, 0, 0); k++) Sleep(1);
            Sleep(25);
            CHECK(TerminateThread(t2, 0x55), "TerminateThread shared fl_wait_other");
            CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "TerminateThread shared join");
            CloseHandle(t2);
        }

        /* 3c. Async OVERLAPPED LockFileEx (shared + exclusive) + CancelIoEx (exercises lock_waiter_run) */
        HANDLE hov = CreateFileA(path, GENERIC_READ | GENERIC_WRITE,
                                 FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                                 OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        CHECK(hov != INVALID_HANDLE_VALUE, "CreateFileA overlapped failed");
        if (hov != INVALID_HANDLE_VALUE) {
            for (int m = 0; m < 2; m++) {
                OVERLAPPED ov;
                memset(&ov, 0, sizeof(ov));
                ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
                BOOL ok = LockFileEx(hov, m ? LOCKFILE_EXCLUSIVE_LOCK : 0, 0, 64, 0, &ov);
                DWORD gle = GetLastError();
                CHECK(!ok && gle == ERROR_IO_PENDING, "async LockFileEx m=%d ok=%d gle=%lu", m, ok, (unsigned long)gle);
                Sleep(25);
                CHECK(CancelIoEx(hov, &ov), "CancelIoEx m=%d failed", m);
                DWORD tr = 0;
                BOOL gor = GetOverlappedResult(hov, &ov, &tr, TRUE);
                CHECK(!gor && GetLastError() == ERROR_OPERATION_ABORTED,
                      "async cancel m=%d gor=%d gle=%lu", m, gor, (unsigned long)GetLastError());
                CloseHandle(ov.hEvent);
            }
            CloseHandle(hov);
        }

        /* Release child lock and verify parent can lock cleanly (proves l->mu was never leaked) */
        SetEvent(hRel);
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "lock child exit timeout");
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);

        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        CHECK(LockFileEx(hf, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 64, 0, &ov),
              "post-child LockFileEx failed gle=%lu", (unsigned long)GetLastError());
        UnlockFileEx(hf, 0, 64, 0, &ov);
    }

    if (hReady) CloseHandle(hReady);
    if (hRel) CloseHandle(hRel);
    CloseHandle(hf);
    DeleteFileA(path);
}

/* ============================================================================
 * 4. H85-DLK-03: user32_xlate.cpp process_sent SENT_WINEVENT UnwindUndo
 * ============================================================================ */
static int g_wev_count = 0;
static int g_wev_do_jump = 0;
static jmp_buf g_wev_jmp;

static void CALLBACK wev_hook_proc(HWINEVENTHOOK h, DWORD ev, HWND hw, LONG idObj, LONG idChild, DWORD tid, DWORD time)
{
    (void)h; (void)hw; (void)idObj; (void)idChild; (void)tid; (void)time;
    if (ev == EVENT_OBJECT_VALUECHANGE) {
        g_wev_count++;
        if (g_wev_do_jump) {
            g_wev_do_jump = 0;
            longjmp(g_wev_jmp, 1);
        }
    }
}

static void test_user32_winevent(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H85P1WevWnd";
    RegisterClassA(&wc);

    HWND hw = CreateWindowA(wc.lpszClassName, "wev", WS_POPUP, 0, 0, 32, 32, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL, "CreateWindowA(wev) failed");
    if (!hw) return;

    g_wev_count = 0;
    g_wev_do_jump = 0;
    HWINEVENTHOOK hk = SetWinEventHook(EVENT_OBJECT_VALUECHANGE, EVENT_OBJECT_VALUECHANGE,
                                       NULL, wev_hook_proc, GetCurrentProcessId(), GetCurrentThreadId(),
                                       WINEVENT_OUTOFCONTEXT);
    CHECK(hk != NULL, "SetWinEventHook failed");
    if (hk) {
        /* Normal delivery through process_sent SENT_WINEVENT */
        NotifyWinEvent(EVENT_OBJECT_VALUECHANGE, hw, OBJID_CLIENT, CHILDID_SELF);
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        CHECK(g_wev_count == 1, "wev normal count=%d expected 1", g_wev_count);

        /* Unwind via longjmp out of SENT_WINEVENT callback -> exercises on_unref */
        g_wev_do_jump = 1;
        NotifyWinEvent(EVENT_OBJECT_VALUECHANGE, hw, OBJID_CLIENT, CHILDID_SELF);
        if (setjmp(g_wev_jmp) == 0) {
            while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        }
        CHECK(g_wev_count == 2 && g_wev_do_jump == 0, "wev longjmp count=%d", g_wev_count);

        /* Subsequent delivery & SendMessage must still work cleanly */
        NotifyWinEvent(EVENT_OBJECT_VALUECHANGE, hw, OBJID_CLIENT, CHILDID_SELF);
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        CHECK(g_wev_count == 3, "wev post-unwind count=%d expected 3", g_wev_count);
        CHECK(SendMessageA(hw, WM_NULL, 0, 0) == 0, "SendMessageA post-unwind");

        CHECK(UnhookWinEvent(hk), "UnhookWinEvent failed");
    }
    DestroyWindow(hw);
}

/* ============================================================================
 * 5. H85-DLK-04 & H85-DLK-11: D2D1 MT FLock off-lock proof via mock D3D11
 * ============================================================================ */
static ID2D1Multithread *g_d2d_mt = NULL;
static volatile LONG g_flock_probe_ok = 0;
static volatile LONG g_flock_probe_fail = 0;
static volatile LONG g_fail_srv = 0;

static DWORD WINAPI d2d_flock_probe_thread(void *arg)
{
    (void)arg;
    ID2D1Multithread_Enter(g_d2d_mt);
    ID2D1Multithread_Leave(g_d2d_mt);
    return 0;
}

static void assert_flock_not_held(void)
{
    if (!g_d2d_mt) return;
    HANDLE th = CreateThread(NULL, 0, d2d_flock_probe_thread, NULL, 0, NULL);
    if (!th) { InterlockedIncrement(&g_flock_probe_fail); return; }
    if (WaitForSingleObject(th, 3000) == WAIT_OBJECT_0) {
        InterlockedIncrement(&g_flock_probe_ok);
    } else {
        InterlockedIncrement(&g_flock_probe_fail);
        TerminateThread(th, 1);
        WaitForSingleObject(th, 1000);
    }
    CloseHandle(th);
}

/* Minimal mock D3D11 objects (enough for D2D1 Device/Bitmap/Context/Effects without GPU) */
typedef struct MockObj {
    void **vtbl;
    LONG refs;
    int kind; /* 1=dev, 2=ctx, 3=tex, 4=generic */
    struct MockObj *dev;
    D3D11_TEXTURE2D_DESC td;
    int check_flock_on_release;
} MockObj;

static void *g_mock_dev_vt[64];
static void *g_mock_ctx_vt[140];
static void *g_mock_tex_vt[20];
static void *g_mock_gen_vt[16];
static MockObj *g_mock_ctx_inst = NULL;

static MockObj *mock_new(void **vt, int kind, MockObj *dev)
{
    MockObj *o = (MockObj *)calloc(1, sizeof(*o));
    o->vtbl = vt;
    o->refs = 1;
    o->kind = kind;
    o->dev = dev;
    return o;
}

static ULONG STDMETHODCALLTYPE m_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockObj *)s)->refs); }
static ULONG STDMETHODCALLTYPE m_release(void *s)
{
    MockObj *o = (MockObj *)s;
    if (o->check_flock_on_release) assert_flock_not_held();
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return r;
}

static HRESULT STDMETHODCALLTYPE m_qi_dev(void *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID3D11Device) || IsEqualIID(iid, &IID_IDXGIDevice)) {
        *out = s;
        m_addref(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE m_qi_tex(void *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID3D11Texture2D) || IsEqualIID(iid, &IID_IDXGISurface)) {
        *out = s;
        m_addref(s);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE m_qi_gen(void *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; m_addref(s); return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}

static HRESULT STDMETHODCALLTYPE m_create_buf(void *s, const void *d, const void *init, void **out)
{
    (void)d; (void)init;
    *out = mock_new(g_mock_gen_vt, 4, (MockObj *)s);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE m_create_tex2d(void *s, const D3D11_TEXTURE2D_DESC *d, const void *init, void **out)
{
    (void)init;
    assert_flock_not_held();
    MockObj *t = mock_new(g_mock_tex_vt, 3, (MockObj *)s);
    if (!t) return E_OUTOFMEMORY;
    if (d) t->td = *d;
    t->check_flock_on_release = 1;
    *out = t;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE m_create_srv(void *s, void *res, const void *d, void **out)
{
    (void)res; (void)d;
    assert_flock_not_held();
    if (InterlockedCompareExchange(&g_fail_srv, 0, 0)) { *out = NULL; return E_OUTOFMEMORY; }
    *out = mock_new(g_mock_gen_vt, 4, (MockObj *)s);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE m_create_rtv(void *s, void *res, const void *d, void **out)
{
    (void)res; (void)d;
    *out = mock_new(g_mock_gen_vt, 4, (MockObj *)s);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE m_create_shader(void *s, const void *c, SIZE_T n, void *cl, void **out)
{
    (void)c; (void)n; (void)cl;
    *out = mock_new(g_mock_gen_vt, 4, (MockObj *)s);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE m_create_state1(void *s, const void *d, void **out)
{
    (void)d;
    *out = mock_new(g_mock_gen_vt, 4, (MockObj *)s);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static UINT STDMETHODCALLTYPE m_feature_level(void *s) { (void)s; return D3D_FEATURE_LEVEL_11_0; }
static HRESULT STDMETHODCALLTYPE m_removed_reason(void *s) { (void)s; return S_OK; }
static void STDMETHODCALLTYPE m_get_imm_ctx(void *s, void **out)
{
    (void)s;
    m_addref(g_mock_ctx_inst);
    *out = g_mock_ctx_inst;
}
static void STDMETHODCALLTYPE m_tex_get_dev(void *s, void **out)
{
    MockObj *t = (MockObj *)s;
    m_addref(t->dev);
    *out = t->dev;
}
static void STDMETHODCALLTYPE m_tex_get_desc(void *s, D3D11_TEXTURE2D_DESC *d)
{
    assert_flock_not_held();
    if (d) *d = ((MockObj *)s)->td;
}
static HRESULT STDMETHODCALLTYPE m_ctx_map(void *s, void *r, UINT sub, UINT mt, UINT fl, D3D11_MAPPED_SUBRESOURCE *m)
{
    static BYTE scratch[65536];
    (void)s; (void)r; (void)sub; (void)mt; (void)fl;
    if (m) { m->pData = scratch; m->RowPitch = 256; m->DepthPitch = sizeof(scratch); }
    return S_OK;
}
static void STDMETHODCALLTYPE m_ctx_noop0(void *s) { (void)s; }
static void STDMETHODCALLTYPE m_ctx_noop1(void *s, void *a) { (void)s; (void)a; }
static void STDMETHODCALLTYPE m_ctx_noop2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; }
static void STDMETHODCALLTYPE m_ctx_noop3(void *s, void *a, void *b, void *c) { (void)s; (void)a; (void)b; (void)c; }
static void STDMETHODCALLTYPE m_ctx_noop4(void *s, void *a, void *b, void *c, void *d) { (void)s; (void)a; (void)b; (void)c; (void)d; }
static void STDMETHODCALLTYPE m_ctx_noop5(void *s, void *a, void *b, void *c, void *d, void *e) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; }
static void STDMETHODCALLTYPE m_ctx_noop6(void *s, void *a, void *b, void *c, void *d, void *e, void *f) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; }
static void STDMETHODCALLTYPE m_ctx_noop8(void *s, void *a, void *b, void *c, void *d, void *e, void *f, void *g, void *h) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; }
static void STDMETHODCALLTYPE m_ctx_flush(void *s) { (void)s; assert_flock_not_held(); }

static void init_mock_vtables(void)
{
    g_mock_gen_vt[0] = (void *)m_qi_gen;
    g_mock_gen_vt[1] = (void *)m_addref;
    g_mock_gen_vt[2] = (void *)m_release;

    g_mock_tex_vt[0] = (void *)m_qi_tex;
    g_mock_tex_vt[1] = (void *)m_addref;
    g_mock_tex_vt[2] = (void *)m_release;
    g_mock_tex_vt[3] = (void *)m_tex_get_dev;
    for (int i = 4; i < 10; i++) g_mock_tex_vt[i] = (void *)m_ctx_noop0;
    g_mock_tex_vt[10] = (void *)m_tex_get_desc;

    g_mock_dev_vt[0] = (void *)m_qi_dev;
    g_mock_dev_vt[1] = (void *)m_addref;
    g_mock_dev_vt[2] = (void *)m_release;
    g_mock_dev_vt[3] = (void *)m_create_buf;
    g_mock_dev_vt[5] = (void *)m_create_tex2d;
    g_mock_dev_vt[7] = (void *)m_create_srv;
    g_mock_dev_vt[9] = (void *)m_create_rtv;
    g_mock_dev_vt[12] = (void *)m_create_shader;
    g_mock_dev_vt[15] = (void *)m_create_shader;
    g_mock_dev_vt[20] = (void *)m_create_state1;
    g_mock_dev_vt[22] = (void *)m_create_state1;
    g_mock_dev_vt[23] = (void *)m_create_state1;
    g_mock_dev_vt[37] = (void *)m_feature_level;
    g_mock_dev_vt[39] = (void *)m_removed_reason;
    g_mock_dev_vt[40] = (void *)m_get_imm_ctx;

    g_mock_ctx_vt[0] = (void *)m_qi_gen;
    g_mock_ctx_vt[1] = (void *)m_addref;
    g_mock_ctx_vt[2] = (void *)m_release;
    g_mock_ctx_vt[7] = (void *)m_ctx_noop3;   /* VSSetConstantBuffers */
    g_mock_ctx_vt[8] = (void *)m_ctx_noop3;   /* PSSetShaderResources */
    g_mock_ctx_vt[9] = (void *)m_ctx_noop3;   /* PSSetShader */
    g_mock_ctx_vt[10] = (void *)m_ctx_noop3;  /* PSSetSamplers */
    g_mock_ctx_vt[11] = (void *)m_ctx_noop3;  /* VSSetShader */
    g_mock_ctx_vt[13] = (void *)m_ctx_noop2;  /* Draw */
    g_mock_ctx_vt[14] = (void *)m_ctx_map;    /* Map */
    g_mock_ctx_vt[15] = (void *)m_ctx_noop2;  /* Unmap */
    g_mock_ctx_vt[16] = (void *)m_ctx_noop3;  /* PSSetConstantBuffers */
    g_mock_ctx_vt[17] = (void *)m_ctx_noop1;  /* IASetInputLayout */
    g_mock_ctx_vt[21] = (void *)m_ctx_noop4;  /* DrawInstanced */
    g_mock_ctx_vt[23] = (void *)m_ctx_noop3;  /* GSSetShader */
    g_mock_ctx_vt[24] = (void *)m_ctx_noop1;  /* IASetPrimitiveTopology */
    g_mock_ctx_vt[25] = (void *)m_ctx_noop3;  /* VSSetShaderResources */
    g_mock_ctx_vt[33] = (void *)m_ctx_noop3;  /* OMSetRenderTargets */
    g_mock_ctx_vt[35] = (void *)m_ctx_noop3;  /* OMSetBlendState */
    g_mock_ctx_vt[36] = (void *)m_ctx_noop2;  /* OMSetDepthStencilState */
    g_mock_ctx_vt[43] = (void *)m_ctx_noop1;  /* RSSetState */
    g_mock_ctx_vt[44] = (void *)m_ctx_noop2;  /* RSSetViewports */
    g_mock_ctx_vt[45] = (void *)m_ctx_noop2;  /* RSSetScissorRects */
    g_mock_ctx_vt[46] = (void *)m_ctx_noop8;  /* CopySubresourceRegion */
    g_mock_ctx_vt[47] = (void *)m_ctx_noop2;  /* CopyResource */
    g_mock_ctx_vt[48] = (void *)m_ctx_noop6;  /* UpdateSubresource */
    g_mock_ctx_vt[50] = (void *)m_ctx_noop2;  /* ClearRenderTargetView */
    g_mock_ctx_vt[60] = (void *)m_ctx_noop3;  /* HSSetShader */
    g_mock_ctx_vt[64] = (void *)m_ctx_noop3;  /* DSSetShader */
    g_mock_ctx_vt[111] = (void *)m_ctx_flush; /* Flush */
    g_mock_ctx_vt[131] = (void *)m_ctx_noop2;
}

static void test_d2d1(void)
{
    init_mock_vtables();
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll) failed");
    if (!hd2d) return;

    typedef HRESULT (WINAPI *d2d_create_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_create_t pCreate = (d2d_create_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory missing");
    if (!pCreate) { FreeLibrary(hd2d); return; }

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory(MT) hr=0x%08lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hd2d); return; }

    hr = ID2D1Factory1_QueryInterface(fac, &IID_ID2D1Multithread, (void **)&g_d2d_mt);
    CHECK(SUCCEEDED(hr) && g_d2d_mt != NULL && g_d2d_mt->lpVtbl->GetMultithreadProtected(g_d2d_mt),
          "ID2D1Multithread QI hr=0x%08lx", (unsigned long)hr);

    MockObj *mdev = mock_new(g_mock_dev_vt, 1, NULL);
    g_mock_ctx_inst = mock_new(g_mock_ctx_vt, 2, mdev);

    ID2D1Device *dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice hr=0x%08lx", (unsigned long)hr);
    if (dev) {
        ID2D1DeviceContext *dc = NULL;
        hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
        CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext hr=0x%08lx", (unsigned long)hr);
        if (dc) {
            D2D1_BITMAP_PROPERTIES1 bp;
            memset(&bp, 0, sizeof(bp));
            bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
            bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
            bp.dpiX = 96.0f;
            bp.dpiY = 96.0f;
            bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;

            /* 5a. Non-zero CreateBitmap (bitmap_create off FLock) */
            ID2D1Bitmap1 *tgt = NULL;
            D2D1_SIZE_U sz16 = { 16, 16 };
            hr = dc->lpVtbl->CreateBitmap(dc, sz16, NULL, 0, &bp, &tgt);
            CHECK(SUCCEEDED(hr) && tgt != NULL, "CreateBitmap(16x16) hr=0x%08lx", (unsigned long)hr);

            /* 5b. Zero-sized CreateBitmap (rt_create_bitmap 1x1 backing off FLock) */
            ID2D1Bitmap1 *zbm = NULL;
            D2D1_SIZE_U sz0 = { 0, 0 };
            hr = dc->lpVtbl->CreateBitmap(dc, sz0, NULL, 0, &bp, &zbm);
            CHECK(SUCCEEDED(hr) && zbm != NULL, "CreateBitmap(0x0) hr=0x%08lx", (unsigned long)hr);
            if (zbm) IUnknown_Release((IUnknown *)zbm);

            /* 5c. Failing CreateBitmap -> FAILED(hr) b->Release() runs strictly off FLock! */
            InterlockedExchange(&g_fail_srv, 1);
            ID2D1Bitmap1 *fail_bm = NULL;
            hr = dc->lpVtbl->CreateBitmap(dc, sz16, NULL, 0, &bp, &fail_bm);
            InterlockedExchange(&g_fail_srv, 0);
            CHECK(hr == E_OUTOFMEMORY && fail_bm == NULL, "CreateBitmap(fail SRV) hr=0x%08lx", (unsigned long)hr);

            /* 5d. CreateBitmapFromDxgiSurface (bitmap_wrap valid + invalid format off FLock) */
            MockObj *msurf = mock_new(g_mock_tex_vt, 3, mdev);
            msurf->td.Width = 16;
            msurf->td.Height = 16;
            msurf->td.MipLevels = 1;
            msurf->td.ArraySize = 1;
            msurf->td.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
            msurf->td.SampleDesc.Count = 1;
            msurf->td.BindFlags = D3D11_BIND_SHADER_RESOURCE | D3D11_BIND_RENDER_TARGET;
            msurf->check_flock_on_release = 1;
            ID2D1Bitmap1 *wbm = NULL;
            hr = ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, (IDXGISurface *)msurf, &bp, &wbm);
            CHECK(SUCCEEDED(hr) && wbm != NULL, "CreateBitmapFromDxgiSurface(valid) hr=0x%08lx", (unsigned long)hr);
            if (wbm) IUnknown_Release((IUnknown *)wbm);

            D2D1_BITMAP_PROPERTIES1 bad_bp = bp;
            bad_bp.pixelFormat.format = DXGI_FORMAT_R8G8B8A8_UNORM; /* mismatch -> D2DERR_UNSUPPORTED_PIXEL_FORMAT */
            ID2D1Bitmap1 *bad_wbm = NULL;
            hr = ID2D1DeviceContext_CreateBitmapFromDxgiSurface(dc, (IDXGISurface *)msurf, &bad_bp, &bad_wbm);
            CHECK(FAILED(hr) && bad_wbm == NULL, "CreateBitmapFromDxgiSurface(mismatch) hr=0x%08lx", (unsigned long)hr);
            m_release(msurf);

            /* 5e. H85-DLK-11: DrawBitmap1 (with perspective + src + opacity < 1) & BlendImage */
            ID2D1Bitmap1 *src_bm = NULL;
            D2D1_BITMAP_PROPERTIES1 sbp = bp;
            sbp.bitmapOptions = D2D1_BITMAP_OPTIONS_NONE;
            hr = dc->lpVtbl->CreateBitmap(dc, sz16, NULL, 0, &sbp, &src_bm);
            CHECK(SUCCEEDED(hr) && src_bm != NULL, "CreateBitmap(src) hr=0x%08lx", (unsigned long)hr);

            if (tgt && src_bm) {
                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                D2D1_RECT_F rc = { 0.0f, 0.0f, 16.0f, 16.0f };
                D2D1_MATRIX_4X4_F id4;
                memset(&id4, 0, sizeof(id4));
                id4._11 = id4._22 = id4._33 = id4._44 = 1.0f;
                /* Exercises DCFront::DrawBitmap1 with crop_pin + xf_pin + op_pin */
                dc->lpVtbl->DrawBitmap(dc, (ID2D1Bitmap *)src_bm, &rc, 0.5f,
                                       D2D1_INTERPOLATION_MODE_LINEAR, &rc, &id4);

                /* Exercises DCFront::BlendImage with dst_pin + src_pin + fx_pin */
                void *dc6 = NULL;
                if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext6, &dc6)) && dc6) {
                    typedef void (WINAPI *pfn_blend_t)(void *, ID2D1Image *, UINT32, const D2D1_POINT_2F *, const D2D1_RECT_F *, UINT32);
                    const int slot_blend = (int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)) + 27;
                    void **vt6 = *(void ***)dc6;
                    D2D1_POINT_2F pt0 = { 0.0f, 0.0f };
                    ((pfn_blend_t)vt6[slot_blend])(dc6, (ID2D1Image *)src_bm, D2D1_BLEND_MODE_MULTIPLY,
                                                   &pt0, &rc, D2D1_INTERPOLATION_MODE_LINEAR);
                    IUnknown_Release((IUnknown *)dc6);
                }
                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                CHECK(SUCCEEDED(hr), "EndDraw hr=0x%08lx", (unsigned long)hr);
                ID2D1DeviceContext_SetTarget(dc, NULL);
            }
            if (src_bm) IUnknown_Release((IUnknown *)src_bm);
            if (tgt) IUnknown_Release((IUnknown *)tgt);
            IUnknown_Release((IUnknown *)dc);
        }
        IUnknown_Release((IUnknown *)dev);
    }

    CHECK(g_flock_probe_ok >= 4 && g_flock_probe_fail == 0,
          "D2D1 FLock off-lock probes ok=%ld fail=%ld",
          (long)g_flock_probe_ok, (long)g_flock_probe_fail);

    if (g_d2d_mt) { IUnknown_Release((IUnknown *)g_d2d_mt); g_d2d_mt = NULL; }
    IUnknown_Release((IUnknown *)fac);
    m_release(g_mock_ctx_inst); g_mock_ctx_inst = NULL;
    m_release(mdev);
    FreeLibrary(hd2d);
}

/* ============================================================================
 * 6. H85-DLK-08: user32_rim_inject_ext tt_handle_close_if rollback
 * ============================================================================ */
typedef struct {
    USHORT usUsagePage;
    USHORT usUsage;
    USHORT wVendorId;
    USHORT wProductId;
    USHORT wVersionNumber;
    USHORT wFlags;
    DWORD cbReportDescriptor;
} INJ_GENERIC_HID_INFO_T;

typedef BOOL (WINAPI *pfn_init_hid_t)(const void *, HANDLE *);
typedef BOOL (WINAPI *pfn_init_dev_t)(USHORT, USHORT, const void *, DWORD, HMONITOR, DWORD, HANDLE *);
typedef BOOL (WINAPI *pfn_init_ptr_t)(DWORD, ULONG, HMONITOR, DWORD, HANDLE *);
typedef BOOL (WINAPI *pfn_init_ptrex_t)(DWORD, ULONG, HMONITOR, DWORD, DWORD, HANDLE *);
typedef BOOL (WINAPI *pfn_remove_inj_t)(HANDLE);

typedef struct {
    void *page;
    volatile LONG stop;
    volatile LONG ev_errors;
} RimRaceArg;

static DWORD WINAPI rim_vprot_flipper(void *arg)
{
    RimRaceArg *a = (RimRaceArg *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->page, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static DWORD WINAPI rim_unrelated_handle_checker(void *arg)
{
    RimRaceArg *a = (RimRaceArg *)arg;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ev) { InterlockedIncrement(&a->ev_errors); continue; }
        if (!SetEvent(ev) || WaitForSingleObject(ev, 0) != WAIT_OBJECT_0 || !CloseHandle(ev)) {
            InterlockedIncrement(&a->ev_errors);
        }
    }
    return 0;
}

static void test_rim_inject(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "GetModuleHandleA(user32.dll) failed");
    if (!u32) return;

    pfn_init_hid_t pInitHid = (pfn_init_hid_t)(void *)GetProcAddress(u32, "InitializeGenericHidInjection");
    pfn_init_dev_t pInitDev = (pfn_init_dev_t)(void *)GetProcAddress(u32, "InitializeInputDeviceInjection");
    pfn_init_ptr_t pInitPtr = (pfn_init_ptr_t)(void *)GetProcAddress(u32, "InitializePointerDeviceInjection");
    pfn_init_ptrex_t pInitPtrEx = (pfn_init_ptrex_t)(void *)GetProcAddress(u32, "InitializePointerDeviceInjectionEx");
    pfn_remove_inj_t pRemove = (pfn_remove_inj_t)(void *)GetProcAddress(u32, "RemoveInjectionDevice");
    CHECK(pInitHid && pInitDev && pInitPtr && pInitPtrEx && pRemove, "missing injection exports");
    if (!pInitHid || !pInitDev || !pInitPtr || !pInitPtrEx || !pRemove) return;

    INJ_GENERIC_HID_INFO_T hi;
    memset(&hi, 0, sizeof(hi));
    hi.usUsagePage = 0x01;
    hi.usUsage = 0x05;

    /* Valid create + destroy round-trip */
    HANDLE h1 = NULL, h2 = NULL, h3 = NULL, h4 = NULL;
    CHECK(pInitHid(&hi, &h1) && h1 != NULL, "InitializeGenericHidInjection failed");
    CHECK(pInitDev(0x01, 0x05, NULL, 0, NULL, 0, &h2) && h2 != NULL, "InitializeInputDeviceInjection failed");
    CHECK(pInitPtr(2 /* PT_TOUCH */, 4, NULL, 0, &h3) && h3 != NULL, "InitializePointerDeviceInjection failed");
    CHECK(pInitPtrEx(2 /* PT_TOUCH */, 4, NULL, 0, 0, &h4) && h4 != NULL, "InitializePointerDeviceInjectionEx failed");
    if (h1) CHECK(pRemove(h1), "RemoveInjectionDevice(h1)");
    if (h2) CHECK(pRemove(h2), "RemoveInjectionDevice(h2)");
    if (h3) CHECK(pRemove(h3), "RemoveInjectionDevice(h3)");
    if (h4) CHECK(pRemove(h4), "RemoveInjectionDevice(h4)");

    /* Unwritable RO / NA phDevice -> FALSE + ERROR_NOACCESS */
    SetLastError(0);
    CHECK(!pInitHid(&hi, (HANDLE *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "InitHid(RO)");
    SetLastError(0);
    CHECK(!pInitDev(0x01, 0x05, NULL, 0, NULL, 0, (HANDLE *)g_ro_page) && GetLastError() == ERROR_NOACCESS, "InitDev(RO)");
    SetLastError(0);
    CHECK(!pInitPtr(2, 4, NULL, 0, (HANDLE *)g_na_page) && GetLastError() == ERROR_NOACCESS, "InitPtr(NA)");

    /* Race VirtualProtect RW<->RO on phDevice against concurrent unrelated event handles */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "VirtualAlloc race_page");
    if (race_page) {
        RimRaceArg ra;
        memset(&ra, 0, sizeof(ra));
        ra.page = race_page;
        HANDLE t_vp = CreateThread(NULL, 0, rim_vprot_flipper, &ra, 0, NULL);
        HANDLE t_ev = CreateThread(NULL, 0, rim_unrelated_handle_checker, &ra, 0, NULL);
        for (int i = 0; i < 150; i++) {
            HANDLE *slot = (HANDLE *)race_page;
            BOOL ok = FALSE;
            if ((i % 3) == 0) ok = pInitHid(&hi, slot);
            else if ((i % 3) == 1) ok = pInitDev(0x01, 0x05, NULL, 0, NULL, 0, slot);
            else ok = pInitPtr(2, 2, NULL, 0, slot);
            if (ok) {
                HANDLE got = *slot;
                if (got) pRemove(got);
            } else {
                DWORD gle = GetLastError();
                CHECK(gle == ERROR_NOACCESS, "race init fail gle=%lu", (unsigned long)gle);
            }
        }
        InterlockedExchange(&ra.stop, 1);
        if (t_vp) { WaitForSingleObject(t_vp, 5000); CloseHandle(t_vp); }
        if (t_ev) { WaitForSingleObject(t_ev, 5000); CloseHandle(t_ev); }
        CHECK(ra.ev_errors == 0, "unrelated handle ABA errors=%ld", (long)ra.ev_errors);
        VirtualFree(race_page, 0, MEM_RELEASE);
    }
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "--lock-child") == 0) {
        return run_lock_child(argv[2], argv[3], argv[4]);
    }

    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_na_page != NULL, "VirtualAlloc guard pages failed");

    test_opengl();
    test_threadpool();
    test_file_lock(argv[0]);
    test_user32_winevent();
    test_d2d1();
    test_rim_inject();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P1_DLK1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H85_P1_DLK1_1440 OK\n");
    return 0;
}
