/* Regression test for Hunt-11 Wave 2A (user32 xproc / winevent / popup / polling):
 *   H11U-2:  xwatch_add EINTR-retried eventfd write on cross-process SendMessageCallback
 *   H11U-8:  tt_window_set_popup null-check o + atomic acquire load o->wl before mutating w
 *   H11U-9:  wev_local sync hooks & process_sent SENT_REPLY / SENT_WINEVENT unwind cleanup
 *   H11U-10: xm_wait_reply mq->xwaiting & xm_call tt_xm_release unwind guards (no peer FD leak)
 *   H11U-13: wait_window_gone futex wakeup on sent messages (EndTask), bounded backoff polling */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (err=%lu)\n", GetLastError()); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

enum {
    M_PING = WM_APP + 1,
    M_CB_UNWIND = WM_APP + 2,
    M_DO_UNWIND = WM_APP + 3,
    M_CB_NESTED = WM_APP + 4,
    M_DO_NESTED = WM_APP + 5,
    M_START_PINGS = WM_APP + 6,
    M_BOOM = WM_APP + 7,
    M_SEND_BOOM = WM_APP + 8,
    M_REPLY_READY = WM_APP + 9,
};

/* ================================================================== child process */
static LRESULT CALLBACK child_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == M_PING) return (LRESULT)(w + 1);
    if (m == M_CB_UNWIND) {
        DWORD_PTR r = 0;
        SendMessageTimeoutW((HWND)w, M_DO_UNWIND, 0, 0, SMTO_NORMAL, 1000, &r);
        return 77;
    }
    if (m == M_CB_NESTED) {
        DWORD_PTR r = 0;
        SendMessageTimeoutW((HWND)w, M_DO_NESTED, (WPARAM)h, 0, SMTO_NORMAL, 1000, &r);
        return 88;
    }
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}

static int run_child(const char *ev_name, const char *title)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = child_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H11W2AChildCls";
    RegisterClassW(&wc);

    WCHAR wtitle[128];
    MultiByteToWideChar(CP_ACP, 0, title, -1, wtitle, 128);
    HWND h = CreateWindowExW(0, wc.lpszClassName, wtitle, WS_OVERLAPPEDWINDOW,
                             0, 0, 120, 80, NULL, NULL, wc.hInstance, NULL);
    if (!h) return 2;

    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

static PROCESS_INFORMATION spawn_child(const char *ev_name, const char *title)
{
    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" --child %s %s", exe, ev_name, title);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    return pi;
}

static void finish_child(PROCESS_INFORMATION *pi, HWND hChild)
{
    if (hChild && IsWindow(hChild)) PostMessageW(hChild, WM_CLOSE, 0, 0);
    if (pi->hProcess) {
        if (WaitForSingleObject(pi->hProcess, 3000) != WAIT_OBJECT_0) {
            TerminateProcess(pi->hProcess, 1);
            WaitForSingleObject(pi->hProcess, 3000);
        }
        CloseHandle(pi->hProcess);
        CloseHandle(pi->hThread);
        pi->hProcess = pi->hThread = NULL;
    }
}

/* ================================================================== H11U-10: xm_call / xm_wait_reply unwind */
static jmp_buf g_xm_jb;
static volatile int g_xm_allow_jmp;

static LRESULT CALLBACK parent_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == M_PING) return (LRESULT)(w + 1);
    if (m == M_DO_UNWIND && g_xm_allow_jmp) {
        g_xm_allow_jmp = 0;
        longjmp(g_xm_jb, 1);
    }
    if (m == M_DO_NESTED && g_xm_allow_jmp) {
        HWND hChild = (HWND)w;
        DWORD_PTR r = 0;
        SendMessageTimeoutW(hChild, M_CB_UNWIND, (WPARAM)h, 0, SMTO_NORMAL, 500, &r);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_h11u10_xm_unwind(HWND hChild, HWND hParent)
{
    /* Exhaust > TT_XM_MAX_PEER_CONNS (64) if xm_call leaks fd on longjmp unwind. */
    int caught = 0;
    for (int i = 0; i < 72; i++) {
        if (setjmp(g_xm_jb) == 0) {
            DWORD_PTR res = 0;
            g_xm_allow_jmp = 1;
            SendMessageTimeoutW(hChild, M_CB_UNWIND, (WPARAM)hParent, 0, SMTO_NORMAL, 500, &res);
            g_xm_allow_jmp = 0;
        } else {
            caught++;
        }
    }
    CHECK(caught == 72, "H11U-10: expected 72 longjmp unwinds, got %d", caught);

    /* Nested 2-level cross-process send unwind (verifies mq->xwaiting refcount & nested fd release). */
    int nested = 0;
    for (int i = 0; i < 4; i++) {
        if (setjmp(g_xm_jb) == 0) {
            DWORD_PTR res = 0;
            g_xm_allow_jmp = 1;
            SendMessageTimeoutW(hChild, M_CB_NESTED, (WPARAM)hParent, 0, SMTO_NORMAL, 500, &res);
            g_xm_allow_jmp = 0;
        } else {
            nested++;
        }
    }
    CHECK(nested == 4, "H11U-10: expected 4 nested unwinds, got %d", nested);

    /* Subsequent cross-process ping MUST succeed without hitting peer connection quota (1816 -> timeout). */
    DWORD_PTR res = 0;
    SetLastError(0);
    LRESULT ok = SendMessageTimeoutW(hChild, M_PING, 41, 0, SMTO_NORMAL, 400, &res);
    CHECK(ok != 0 && res == 42, "H11U-10: post-unwind cross-process SendMessageTimeout failed (ok=%ld res=%lu)",
          (long)ok, (unsigned long)res);
}

/* ================================================================== H11U-2: xwatch_add EINTR stress */
static volatile LONG g_xcb_count;
static volatile LONG g_xcb_bad;
static volatile LONG g_stress_stop;

static void CALLBACK xcb_ok(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m;
    if (res != (LRESULT)(data + 1)) InterlockedIncrement(&g_xcb_bad);
    InterlockedIncrement(&g_xcb_count);
}

static DWORD WINAPI suspend_stress_thread(LPVOID arg)
{
    HANDLE hTarget = (HANDLE)arg;
    while (!InterlockedCompareExchange(&g_stress_stop, 0, 0)) {
        if (SuspendThread(hTarget) != (DWORD)-1)
            ResumeThread(hTarget);
        Sleep(1);
    }
    return 0;
}

static void test_h11u2_xwatch_eintr(HWND hChild)
{
    g_xcb_count = 0;
    g_xcb_bad = 0;
    g_stress_stop = 0;

    HANDLE hSelf = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                    GetCurrentProcess(), &hSelf,
                    THREAD_SUSPEND_RESUME, FALSE, 0);
    HANDLE hStress = hSelf ? CreateThread(NULL, 0, suspend_stress_thread, hSelf, 0, NULL) : NULL;

    const int N = 32;
    for (int i = 0; i < N; i++) {
        BOOL ok = SendMessageCallbackW(hChild, M_PING, (WPARAM)(100 + i), 0, xcb_ok, (ULONG_PTR)(100 + i));
        CHECK(ok, "H11U-2: SendMessageCallbackW(%d) failed", i);
    }

    ULONGLONG t0 = GetTickCount64();
    while (InterlockedCompareExchange(&g_xcb_count, 0, 0) < N && GetTickCount64() - t0 < 3000) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        if (InterlockedCompareExchange(&g_xcb_count, 0, 0) < N)
            MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
    }

    InterlockedExchange(&g_stress_stop, 1);
    if (hStress) { WaitForSingleObject(hStress, 2000); CloseHandle(hStress); }
    if (hSelf) CloseHandle(hSelf);

    CHECK(g_xcb_count == N, "H11U-2: expected %d callbacks, got %ld", N, (long)g_xcb_count);
    CHECK(g_xcb_bad == 0, "H11U-2: %ld callbacks had wrong result", (long)g_xcb_bad);
}

/* ================================================================== H11U-13: EndTask wait_window_gone futex wake */
typedef BOOL (WINAPI *pEndTask_t)(HWND, BOOL, BOOL);

struct endtask_ctx {
    HWND hMain;
    HWND hWorker;
    HANDLE hReady;
    int bad_pings;
    ULONGLONG ping_ms;
};

static LRESULT CALLBACK endtask_worker_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    struct endtask_ctx *c = (struct endtask_ctx *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == WM_CLOSE) {
        /* Return 0 immediately without destroying h so EndTask enters wait_window_gone(). */
        PostMessageW(h, M_START_PINGS, 0, 0);
        return 0;
    }
    if (m == M_START_PINGS && c) {
        /* Let EndTask enter wait_window_gone's wait, then ping hMain 30 times with 1 ms gaps. */
        Sleep(15);
        ULONGLONG t0 = GetTickCount64();
        for (int i = 0; i < 30; i++) {
            Sleep(1);
            LRESULT r = SendMessageW(c->hMain, M_PING, (WPARAM)i, 0);
            if (r != (LRESULT)(i + 1)) c->bad_pings++;
        }
        c->ping_ms = GetTickCount64() - t0;
        DestroyWindow(h);
        return 0;
    }
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI endtask_worker_thread(LPVOID arg)
{
    struct endtask_ctx *c = (struct endtask_ctx *)arg;
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = endtask_worker_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H11W2AEndTaskCls";
    RegisterClassW(&wc);

    c->hWorker = CreateWindowExW(0, wc.lpszClassName, L"ET", WS_OVERLAPPEDWINDOW,
                                 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    SetWindowLongPtrW(c->hWorker, GWLP_USERDATA, (LONG_PTR)c);
    SetEvent(c->hReady);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

static void test_h11u13_endtask_wake(HWND hMain)
{
    pEndTask_t pEndTask = (pEndTask_t)GetProcAddress(GetModuleHandleA("user32.dll"), "EndTask");
    CHECK(pEndTask != NULL, "H11U-13: EndTask export missing");
    if (!pEndTask) return;

    struct endtask_ctx c = { 0 };
    c.hMain = hMain;
    c.hReady = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ht = CreateThread(NULL, 0, endtask_worker_thread, &c, 0, NULL);
    WaitForSingleObject(c.hReady, 2000);
    CHECK(c.hWorker != NULL, "H11U-13: worker window creation failed");

    BOOL ok = pEndTask(c.hWorker, FALSE, FALSE);
    WaitForSingleObject(ht, 3000);
    CloseHandle(ht);
    CloseHandle(c.hReady);

    CHECK(ok, "H11U-13: EndTask returned FALSE");
    CHECK(c.bad_pings == 0, "H11U-13: %d pings returned wrong value", c.bad_pings);
    /* Fixed usleep(10000) takes ~300+ ms for 30 pings; tt_futex_wait takes ~35-55 ms. */
    CHECK(c.ping_ms < 180, "H11U-13: 30 sent-message pings during EndTask took %llu ms (expected <180 ms; usleep poll ~300+ ms)",
          (unsigned long long)c.ping_ms);
}

/* ================================================================== H11U-9: WinEvent & SENT_REPLY unwind */
static jmp_buf g_wev_jb;
static volatile int g_wev_mode;   /* 0=count, 1=longjmp out, 2=inner setjmp/longjmp */
static volatile int g_wev_hits;

static void CALLBACK wev_proc(HWINEVENTHOOK h, DWORD ev, HWND hw, LONG obj, LONG child, DWORD tid, DWORD time)
{
    (void)h; (void)ev; (void)hw; (void)obj; (void)child; (void)tid; (void)time;
    g_wev_hits++;
    if (g_wev_mode == 1) {
        g_wev_mode = 0;
        longjmp(g_wev_jb, 1);
    }
    if (g_wev_mode == 2) {
        jmp_buf inner;
        if (setjmp(inner) == 0) longjmp(inner, 1);
    }
}

static jmp_buf g_rep_jb;
static volatile int g_rep_jmp_mode;
static volatile int g_rep_ok_hits;
static volatile ULONG_PTR g_rep_last_data;
static volatile LRESULT g_rep_last_res;

static void CALLBACK reply_proc(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m;
    if (g_rep_jmp_mode) {
        g_rep_jmp_mode = 0;
        longjmp(g_rep_jb, 1);
    }
    g_rep_last_data = data;
    g_rep_last_res = res;
    g_rep_ok_hits++;
}

struct reply_worker_ctx {
    HWND hwnd;
    HANDLE hReady;
};

static LRESULT CALLBACK reply_worker_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == M_PING) return (LRESULT)(w + 1);
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI reply_worker_thread(LPVOID arg)
{
    struct reply_worker_ctx *c = (struct reply_worker_ctx *)arg;
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = reply_worker_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H11W2AReplyCls";
    RegisterClassW(&wc);
    c->hwnd = CreateWindowExW(0, wc.lpszClassName, L"R", WS_OVERLAPPEDWINDOW,
                              0, 0, 60, 60, NULL, NULL, wc.hInstance, NULL);
    SetEvent(c->hReady);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

static void test_h11u9_winevent_unwind(HWND hMain)
{
    DWORD pid = GetCurrentProcessId(), tid = GetCurrentThreadId();
    HMODULE mod = GetModuleHandleA(NULL);

    /* Case A: wev_local sync WINEVENT_INCONTEXT with 2 hooks (first unwinds, leaving second in batch). */
    int caught = 0;
    for (int i = 0; i < 200; i++) {
        HWINEVENTHOOK h1 = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                           mod, wev_proc, pid, tid, WINEVENT_INCONTEXT);
        HWINEVENTHOOK h2 = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                           mod, wev_proc, pid, tid, WINEVENT_INCONTEXT);
        if (setjmp(g_wev_jb) == 0) {
            g_wev_mode = 1;
            NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hMain, OBJID_WINDOW, CHILDID_SELF);
            g_wev_mode = 0;
        } else {
            caught++;
        }
        UnhookWinEvent(h1);
        UnhookWinEvent(h2);
    }
    CHECK(caught == 200, "H11U-9A: expected 200 sync WINEVENT_INCONTEXT unwinds, got %d", caught);

    /* Verify inner setjmp/longjmp inside callback still allows both hooks in batch to run. */
    g_wev_hits = 0;
    g_wev_mode = 2;
    HWINEVENTHOOK hi1 = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                        mod, wev_proc, pid, tid, WINEVENT_INCONTEXT);
    HWINEVENTHOOK hi2 = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                        mod, wev_proc, pid, tid, WINEVENT_INCONTEXT);
    NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hMain, OBJID_WINDOW, CHILDID_SELF);
    UnhookWinEvent(hi1);
    UnhookWinEvent(hi2);
    g_wev_mode = 0;
    CHECK(g_wev_hits == 2, "H11U-9A: inner longjmp should deliver both hooks, got %d", g_wev_hits);

    /* Case B: process_sent SENT_WINEVENT (WINEVENT_OUTOFCONTEXT) unwind. */
    caught = 0;
    for (int i = 0; i < 200; i++) {
        HWINEVENTHOOK ho = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                           NULL, wev_proc, pid, tid, WINEVENT_OUTOFCONTEXT);
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hMain, OBJID_WINDOW, CHILDID_SELF);
        if (setjmp(g_wev_jb) == 0) {
            MSG msg;
            g_wev_mode = 1;
            PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
            g_wev_mode = 0;
        } else {
            caught++;
        }
        UnhookWinEvent(ho);
    }
    CHECK(caught == 200, "H11U-9B: expected 200 SENT_WINEVENT unwinds, got %d", caught);

    /* Verify normal out-of-context delivery still works afterwards. */
    g_wev_hits = 0;
    g_wev_mode = 0;
    HWINEVENTHOOK ho = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                       NULL, wev_proc, pid, tid, WINEVENT_OUTOFCONTEXT);
    NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hMain, OBJID_WINDOW, CHILDID_SELF);
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    UnhookWinEvent(ho);
    CHECK(g_wev_hits == 1, "H11U-9B: post-unwind out-of-context delivery got %d hits", g_wev_hits);

    /* Case C: process_sent SENT_REPLY (SendMessageCallbackW) unwind. */
    struct reply_worker_ctx rc = { 0 };
    rc.hReady = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE hrt = CreateThread(NULL, 0, reply_worker_thread, &rc, 0, NULL);
    WaitForSingleObject(rc.hReady, 2000);

    caught = 0;
    for (int i = 0; i < 100; i++) {
        SendMessageCallbackW(rc.hwnd, M_PING, (WPARAM)i, 0, reply_proc, (ULONG_PTR)i);
        ULONGLONG t0 = GetTickCount64();
        int got = 0;
        while (!got && GetTickCount64() - t0 < 1000) {
            if (setjmp(g_rep_jb) == 0) {
                g_rep_jmp_mode = 1;
                PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
                g_rep_jmp_mode = 0;
                MsgWaitForMultipleObjects(0, NULL, FALSE, 2, QS_SENDMESSAGE);
            } else {
                got = 1;
                caught++;
            }
        }
    }
    CHECK(caught == 100, "H11U-9C: expected 100 SENT_REPLY unwinds, got %d", caught);

    g_rep_jmp_mode = 0;
    g_rep_ok_hits = 0;
    SendMessageCallbackW(rc.hwnd, M_PING, 123, 0, reply_proc, 0xCAFE);
    ULONGLONG t0 = GetTickCount64();
    while (!g_rep_ok_hits && GetTickCount64() - t0 < 1000) {
        PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
        if (!g_rep_ok_hits) MsgWaitForMultipleObjects(0, NULL, FALSE, 2, QS_SENDMESSAGE);
    }
    CHECK(g_rep_ok_hits == 1 && g_rep_last_res == 124 && g_rep_last_data == 0xCAFE,
          "H11U-9C: post-unwind SENT_REPLY failed (hits=%d res=%ld data=%#lx)",
          g_rep_ok_hits, (long)g_rep_last_res, (unsigned long)g_rep_last_data);

    PostMessageW(rc.hwnd, WM_CLOSE, 0, 0);
    WaitForSingleObject(hrt, 2000);
    CloseHandle(hrt);
    CloseHandle(rc.hReady);
}

/* ================================================================== H11U-8: tt_window_set_popup race */
struct popup_race_ctx {
    HWND hCombo;
    HANDLE hGo;
};

static DWORD WINAPI popup_race_thread(LPVOID arg)
{
    struct popup_race_ctx *c = (struct popup_race_ctx *)arg;
    WaitForSingleObject(c->hGo, 1000);
    SendMessageW(c->hCombo, CB_SHOWDROPDOWN, TRUE, 0);
    return 0;
}

static void test_h11u8_popup_race(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    for (int i = 0; i < 20; i++) {
        HWND ho = CreateWindowExW(0, L"STATIC", L"PopOwn", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  10, 10, 200, 150, NULL, NULL, hi, NULL);
        HWND hc = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST,
                                  10, 10, 120, 100, ho, NULL, hi, NULL);
        if (!ho || !hc) { CHECK(0, "H11U-8: failed to create owner/combo"); break; }
        SendMessageW(hc, CB_ADDSTRING, 0, (LPARAM)L"One");
        SendMessageW(hc, CB_ADDSTRING, 0, (LPARAM)L"Two");

        /* Normal open/close cycle */
        SendMessageW(hc, CB_SHOWDROPDOWN, TRUE, 0);
        SendMessageW(hc, CB_SHOWDROPDOWN, FALSE, 0);

        /* Race CB_SHOWDROPDOWN against DestroyWindow(owner) */
        struct popup_race_ctx rc = { hc, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE ht = CreateThread(NULL, 0, popup_race_thread, &rc, 0, NULL);
        SetEvent(rc.hGo);
        DestroyWindow(ho);
        WaitForSingleObject(ht, 2000);
        CloseHandle(ht);
        CloseHandle(rc.hGo);
    }
}

/* ================================================================== R1: stale guest-calling UnwindUndo + SENT_WINEVENT */
struct my_reobject {
    DWORD cbStruct;
    LONG cp;
    GUID clsid;
    void *poleobj;
    void *pstg;
    void *polesite;
    SIZE sizel;
    DWORD dvaspect;
    DWORD dwFlags;
    DWORD dwUser;
};

static void *g_raw_jb[5];
static jmp_buf g_r1_jb;
static volatile int g_cb_release_arm;
static volatile int g_cb_release_hits;
static volatile LONG g_r1_probe_go;
static volatile LONG g_r1_susp_done;
static volatile LONG g_r1_susp_in_cb;
static HANDLE g_r1_main_handle;

static DWORD WINAPI r1_suspend_probe(LPVOID arg)
{
    HANDLE hTarget = (HANDLE)arg;
    while (!InterlockedCompareExchange(&g_r1_probe_go, 0, 0)) Sleep(1);
    if (SuspendThread(hTarget) != (DWORD)-1) {
        ResumeThread(hTarget);
        InterlockedExchange(&g_r1_susp_done, 1);
    }
    return 0;
}

static HRESULT WINAPI cb_qi(void *self, const GUID *iid, void **out) { (void)self; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cb_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI cb_release(void *self)
{
    (void)self;
    if (g_cb_release_arm) {
        g_cb_release_arm = 0;
        g_cb_release_hits++;
        /* Check tt_nosuspend == 0 WHILE inside the stale UnwindUndo callback (zero syscalls in spin):
         * if process_sent drained cb_undo under tt::NoSuspend (tt_nosuspend == 1), SuspendThread blocks! */
        InterlockedExchange(&g_r1_probe_go, 1);
        ULONGLONG t0 = GetTickCount64();
        while (!InterlockedCompareExchange(&g_r1_susp_done, 0, 0) && GetTickCount64() - t0 < 300) {
            /* Pure user-space spin (no Sleep/CreateThread/tt_ns_blocked). */
        }
        g_r1_susp_in_cb = InterlockedCompareExchange(&g_r1_susp_done, 0, 0);
        /* Also unwind out of the stale UnwindUndo: SENT_WINEVENT must still be queued (not yet popped). */
        longjmp(g_r1_jb, 1);
    }
    return 1;
}
static HRESULT WINAPI cb_dummy(void *self) { (void)self; return E_NOTIMPL; }
static HRESULT WINAPI cb_qio(void *self, const GUID *clsid, void *stg, LONG cp)
{
    (void)self; (void)clsid; (void)stg; (void)cp;
    /* Raw jump (no RtlUnwind) leaves richedit's cb_undo (which calls cb_release) stale on tt_undos. */
    g_cb_release_arm = 1;
    __builtin_longjmp(g_raw_jb, 1);
}

static void *g_cb_vtbl[7] = {
    (void *)cb_qi, (void *)cb_addref, (void *)cb_release,
    (void *)cb_dummy, (void *)cb_dummy, (void *)cb_dummy,
    (void *)cb_qio
};
struct mock_re_cb { void **vtbl; };

typedef HRESULT (WINAPI *pInsertObject_t)(void *, struct my_reobject *);
typedef ULONG (WINAPI *pRelease_t)(void *);

static __attribute__((noinline)) void call_insert_deep(void *pOle, struct my_reobject *reo)
{
    volatile char pad[4096];
    pad[0] = 1;
    void **vtbl = *(void ***)pOle;
    ((pInsertObject_t)vtbl[7])(pOle, reo);
    pad[sizeof(pad) - 1] = 2;
}

static void test_r1_stale_undo_sent_winevent(HWND hMain)
{
    HMODULE hRe = LoadLibraryA("msftedit.dll");
    CHECK(hRe != NULL, "R1: LoadLibraryA(msftedit.dll) failed");
    if (!hRe) return;

    HWND hEdit = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD, 0, 0, 100, 40,
                                 hMain, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hEdit != NULL, "R1: CreateWindowExW(RICHEDIT50W) failed");
    if (!hEdit) return;

    void *pOle = NULL;
    SendMessageW(hEdit, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&pOle);
    CHECK(pOle != NULL, "R1: EM_GETOLEINTERFACE failed");
    if (!pOle) { DestroyWindow(hEdit); return; }

    struct mock_re_cb cb = { g_cb_vtbl };
    SendMessageW(hEdit, WM_USER + 70 /* EM_SETOLECALLBACK */, 0, (LPARAM)&cb);

    g_cb_release_arm = 0;
    g_cb_release_hits = 0;
    g_r1_probe_go = 0;
    g_r1_susp_done = 0;
    g_r1_susp_in_cb = 0;
    g_r1_main_handle = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                    GetCurrentProcess(), &g_r1_main_handle,
                    THREAD_SUSPEND_RESUME, FALSE, 0);
    HANDLE hp = g_r1_main_handle ? CreateThread(NULL, 0, r1_suspend_probe, g_r1_main_handle, 0, NULL) : NULL;

    g_wev_hits = 0;
    g_wev_mode = 0;
    HWINEVENTHOOK ho = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                       NULL, wev_proc, GetCurrentProcessId(), GetCurrentThreadId(),
                                       WINEVENT_OUTOFCONTEXT);
    NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hMain, OBJID_WINDOW, CHILDID_SELF);

    /* Capture g_r1_jb BEFORE __builtin_longjmp so on i386 setjmp records the valid outer %fs:0 chain
     * rather than the stale cb_undo record that tt_undo_left() will unlink before cb_release runs! */
    volatile int jumped = 0;
    volatile int unwound = 0;
    if (setjmp(g_r1_jb) == 0) {
        /* Leave richedit's cb_undo stale on tt_undos at a deeper stack frame via __builtin_longjmp. */
        struct my_reobject reo;
        memset(&reo, 0, sizeof reo);
        reo.cbStruct = sizeof reo;
        reo.cp = -1;
        if (__builtin_setjmp(g_raw_jb) == 0) {
            call_insert_deep(pOle, &reo);
        } else {
            jumped = 1;
        }
        /* Pump PeekMessageW -> process_sent immediately after __builtin_longjmp.
         * Without tt_undo_left() before tt::NoSuspend taken, process_sent constructs on_unref under
         * tt_nosuspend == 1 and drains cb_undo -> cb_release with tt_nosuspend == 1 and drops/leaks
         * the already-popped SENT_WINEVENT! */
        MSG msg;
        PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    } else {
        unwound = 1;
    }
    CHECK(jumped == 1, "R1: __builtin_longjmp from QueryInsertObject did not fire");
    CHECK(unwound == 1 && g_cb_release_hits == 1,
          "R1: stale cb_undo did not drain & unwind via process_sent (unwound=%d hits=%d)",
          unwound, g_cb_release_hits);
    CHECK(g_r1_susp_in_cb == 1,
          "R1: SuspendThread blocked inside stale cb_undo (drained under tt::NoSuspend!)");

    InterlockedExchange(&g_r1_probe_go, 1);
    if (hp) {
        if (WaitForSingleObject(hp, 500) != WAIT_OBJECT_0) TerminateThread(hp, 1);
        CloseHandle(hp);
    }
    if (g_r1_main_handle) { CloseHandle(g_r1_main_handle); g_r1_main_handle = NULL; }

    /* The SENT_WINEVENT must still be delivered (since tt_undo_left ran before popping q->sent!). */
    MSG msg2;
    PeekMessageW(&msg2, NULL, 0, 0, PM_NOREMOVE);
    UnhookWinEvent(ho);
    CHECK(g_wev_hits == 1, "R1: SENT_WINEVENT lost or undelivered after stale undo unwind (wev=%d)", g_wev_hits);

    g_cb_release_arm = 0;
    SendMessageW(hEdit, WM_USER + 70 /* EM_SETOLECALLBACK */, 0, 0);
    void **vtbl = *(void ***)pOle;
    ((pRelease_t)vtbl[2])(pOle);
    DestroyWindow(hEdit);
}

/* ================================================================== R2: process_sent KernelCallback + SENT_REPLY tt_undo_left_below */
struct cbexc_worker_ctx {
    HWND hTarget;
    HWND hResp;
    HANDLE hReady;
    HANDLE hQueued;
    int mode; /* 0 = signal hQueued + SendMessageW(M_BOOM), 1 = signal hQueued only */
};

static LRESULT CALLBACK cbexc_resp_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    struct cbexc_worker_ctx *c = (struct cbexc_worker_ctx *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == M_PING) {
        PostMessageW(h, c && c->mode == 0 ? M_SEND_BOOM : M_REPLY_READY, 0, 0);
        return 7;
    }
    if (m == M_SEND_BOOM && c) {
        SetEvent(c->hQueued);
        SendMessageW(c->hTarget, M_BOOM, 0, 0);
        return 0;
    }
    if (m == M_REPLY_READY && c) {
        SetEvent(c->hQueued);
        return 0;
    }
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI cbexc_worker_thread(LPVOID arg)
{
    struct cbexc_worker_ctx *c = (struct cbexc_worker_ctx *)arg;
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = cbexc_resp_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H11W2ARespCls";
    RegisterClassW(&wc);
    c->hResp = CreateWindowExW(0, wc.lpszClassName, L"Resp", WS_OVERLAPPEDWINDOW,
                               0, 0, 60, 40, NULL, NULL, wc.hInstance, NULL);
    if (c->hResp) SetWindowLongPtrW(c->hResp, GWLP_USERDATA, (LONG_PTR)c);
    SetEvent(c->hReady);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return 0;
}

static LRESULT CALLBACK cbexc_boom_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == M_BOOM) RaiseException(0xE0001234u, 0, 0, NULL);
    return DefWindowProcW(h, m, w, l);
}

static void CALLBACK cbexc_nop_reply(HWND h, UINT m, ULONG_PTR d, LRESULT r)
{
    (void)h; (void)m; (void)d; (void)r;
}

static int run_child_cbexc(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = cbexc_boom_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H11W2ABoomCls";
    RegisterClassW(&wc);
    HWND hW = CreateWindowExW(0, wc.lpszClassName, L"Boom", WS_OVERLAPPEDWINDOW,
                              0, 0, 60, 40, NULL, NULL, wc.hInstance, NULL);
    if (!hW) return 2;

    struct cbexc_worker_ctx c = { hW, NULL, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE ht = CreateThread(NULL, 0, cbexc_worker_thread, &c, 0, NULL);
    WaitForSingleObject(c.hReady, 2000);
    if (!c.hResp) return 3;

    /* Queue SENT_REPLY followed by cross-thread SendMessageW(M_BOOM) into our q->sent, then pump.
     * KernelCallback must stay intact across process_sent entry and SENT_REPLY so the unhandled
     * exception exits with STATUS_FATAL_USER_CALLBACK_EXCEPTION (0xC000041D), not 0xE0001234. */
    SendMessageCallbackW(c.hResp, M_PING, 0, 0, cbexc_nop_reply, 0);
    WaitForSingleObject(c.hQueued, 2000);
    Sleep(15);
    ULONGLONG t0 = GetTickCount64();
    while (GetTickCount64() - t0 < 2000) {
        MSG msg;
        PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
        Sleep(1);
    }
    PostMessageW(c.hResp, WM_CLOSE, 0, 0);
    WaitForSingleObject(ht, 1000);
    CloseHandle(ht);
    CloseHandle(c.hReady);
    CloseHandle(c.hQueued);
    return 4;
}

static void *g_r2_pole;
static volatile int g_r2_reply_ran;
static volatile int g_r2_reply_jumped;

static void CALLBACK r2_reply_leave_stale_cb(HWND h, UINT m, ULONG_PTR d, LRESULT r)
{
    (void)h; (void)m; (void)d; (void)r;
    g_r2_reply_ran++;
    struct my_reobject reo;
    memset(&reo, 0, sizeof reo);
    reo.cbStruct = sizeof reo;
    reo.cp = -1;
    if (__builtin_setjmp(g_raw_jb) == 0) {
        call_insert_deep(g_r2_pole, &reo);
    } else {
        g_r2_reply_jumped = 1;
    }
}

static void test_r2_sent_reply_and_kernel_cb(HWND hMain)
{
    /* Part A: process_sent preserves KernelCallback (both on entry and after SENT_REPLY). */
    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" --child-cbexc", exe);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "R2-A: CreateProcessA(--child-cbexc) failed");
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 4000);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        if (w != WAIT_OBJECT_0) { TerminateProcess(pi.hProcess, 1); WaitForSingleObject(pi.hProcess, 1000); }
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
        CHECK(w == WAIT_OBJECT_0 && ec == 0xC000041Du,
              "R2-A: cross-thread SendMessageW exception exit=0x%08lx (expected 0xC000041D, wait=%lu)",
              (unsigned long)ec, (unsigned long)w);
    }

    /* Part B: SENT_REPLY leaving a stale UnwindUndo drains at tt_nosuspend==0 before next SENT_WINEVENT. */
    HMODULE hRe = LoadLibraryA("msftedit.dll");
    CHECK(hRe != NULL, "R2-B: LoadLibraryA(msftedit.dll) failed");
    if (!hRe) return;
    HWND hEdit = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD, 0, 0, 100, 40,
                                 hMain, NULL, GetModuleHandleW(NULL), NULL);
    if (!hEdit) { CHECK(0, "R2-B: CreateWindowExW(RICHEDIT50W) failed"); return; }
    void *pOle = NULL;
    SendMessageW(hEdit, WM_USER + 60, 0, (LPARAM)&pOle);
    if (!pOle) { CHECK(0, "R2-B: EM_GETOLEINTERFACE failed"); DestroyWindow(hEdit); return; }
    struct mock_re_cb cb = { g_cb_vtbl };
    SendMessageW(hEdit, WM_USER + 70, 0, (LPARAM)&cb);
    g_r2_pole = pOle;

    struct cbexc_worker_ctx c = { hMain, NULL, CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), 1 };
    HANDLE ht = CreateThread(NULL, 0, cbexc_worker_thread, &c, 0, NULL);
    WaitForSingleObject(c.hReady, 2000);
    CHECK(c.hResp != NULL, "R2-B: responder window failed");

    if (c.hResp) {
        g_cb_release_arm = 0;
        g_cb_release_hits = 0;
        g_r1_probe_go = 0;
        g_r1_susp_done = 0;
        g_r1_susp_in_cb = 0;
        g_r2_reply_ran = 0;
        g_r2_reply_jumped = 0;
        g_r1_main_handle = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                        GetCurrentProcess(), &g_r1_main_handle,
                        THREAD_SUSPEND_RESUME, FALSE, 0);
        HANDLE hp = g_r1_main_handle ? CreateThread(NULL, 0, r1_suspend_probe, g_r1_main_handle, 0, NULL) : NULL;

        g_wev_hits = 0;
        g_wev_mode = 0;
        HWINEVENTHOOK ho = SetWinEventHook(EVENT_OBJECT_NAMECHANGE, EVENT_OBJECT_NAMECHANGE,
                                           NULL, wev_proc, GetCurrentProcessId(), GetCurrentThreadId(),
                                           WINEVENT_OUTOFCONTEXT);
        /* Queue SENT_REPLY first, wait until worker has queued it onto our q->sent, then queue SENT_WINEVENT behind it. */
        SendMessageCallbackW(c.hResp, M_PING, 0, 0, r2_reply_leave_stale_cb, 0);
        CHECK(WaitForSingleObject(c.hQueued, 2000) == WAIT_OBJECT_0, "R2-B: SENT_REPLY not queued");
        NotifyWinEvent(EVENT_OBJECT_NAMECHANGE, hMain, OBJID_WINDOW, CHILDID_SELF);

        volatile int unwound = 0;
        if (setjmp(g_r1_jb) == 0) {
            MSG msg;
            PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
        } else {
            unwound = 1;
        }
        CHECK(g_r2_reply_ran == 1 && g_r2_reply_jumped == 1,
              "R2-B: SENT_REPLY callback did not run/jump (ran=%d jumped=%d)", g_r2_reply_ran, g_r2_reply_jumped);
        CHECK(unwound == 1 && g_cb_release_hits == 1,
              "R2-B: stale cb_undo after SENT_REPLY did not drain & unwind (unwound=%d hits=%d)", unwound, g_cb_release_hits);
        CHECK(g_r1_susp_in_cb == 1,
              "R2-B: SuspendThread blocked inside stale cb_undo after SENT_REPLY (drained under tt::NoSuspend!)");

        InterlockedExchange(&g_r1_probe_go, 1);
        if (hp) {
            if (WaitForSingleObject(hp, 500) != WAIT_OBJECT_0) TerminateThread(hp, 1);
            CloseHandle(hp);
        }
        if (g_r1_main_handle) { CloseHandle(g_r1_main_handle); g_r1_main_handle = NULL; }

        MSG msg2;
        PeekMessageW(&msg2, NULL, 0, 0, PM_NOREMOVE);
        UnhookWinEvent(ho);
        CHECK(g_wev_hits == 1, "R2-B: SENT_WINEVENT lost after SENT_REPLY stale undo unwind (wev=%d)", g_wev_hits);

        PostMessageW(c.hResp, WM_CLOSE, 0, 0);
    }
    if (ht) { WaitForSingleObject(ht, 2000); CloseHandle(ht); }
    CloseHandle(c.hReady);
    CloseHandle(c.hQueued);

    g_cb_release_arm = 0;
    SendMessageW(hEdit, WM_USER + 70, 0, 0);
    void **vtbl = *(void ***)pOle;
    ((pRelease_t)vtbl[2])(pOle);
    DestroyWindow(hEdit);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "--child-cbexc"))
        return run_child_cbexc();
    if (argc >= 4 && !strcmp(argv[1], "--child"))
        return run_child(argv[2], argv[3]);

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = parent_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H11W2AParentCls";
    RegisterClassW(&wc);
    HWND hParent = CreateWindowExW(0, wc.lpszClassName, L"H11W2AParent", WS_OVERLAPPEDWINDOW,
                                   0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hParent != NULL, "parent window creation failed");

    char ev_name[64], title[64];
    DWORD pid = GetCurrentProcessId();
    snprintf(ev_name, sizeof ev_name, "Local\\H11W2A_ChildReady_%lu", (unsigned long)pid);
    snprintf(title, sizeof title, "H11W2AChild_%lu", (unsigned long)pid);
    HANDLE hReady = CreateEventA(NULL, TRUE, FALSE, ev_name);
    PROCESS_INFORMATION pi = spawn_child(ev_name, title);
    CHECK(pi.hProcess != NULL, "spawn_child failed");
    CHECK(WaitForSingleObject(hReady, 4000) == WAIT_OBJECT_0, "child ready timeout");
    CloseHandle(hReady);

    WCHAR wtitle[64];
    MultiByteToWideChar(CP_ACP, 0, title, -1, wtitle, 64);
    HWND hChild = NULL;
    for (int i = 0; i < 40 && !hChild; i++) {
        hChild = FindWindowW(L"H11W2AChildCls", wtitle);
        if (!hChild) Sleep(10);
    }
    CHECK(hChild != NULL, "FindWindowW(child) failed");

    if (hParent) {
        test_h11u13_endtask_wake(hParent);
        test_h11u9_winevent_unwind(hParent);
        test_r1_stale_undo_sent_winevent(hParent);
        test_r2_sent_reply_and_kernel_cb(hParent);
    }
    if (hChild && hParent) {
        test_h11u2_xwatch_eintr(hChild);
        test_h11u10_xm_unwind(hChild, hParent);
    }
    finish_child(&pi, hChild);
    if (hParent) DestroyWindow(hParent);
    test_h11u8_popup_race();

    if (fails) {
        printf("TEST_H11_W2A_U32_XPROC_1440 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_H11_W2A_U32_XPROC_1440 OK\n");
    return 0;
}
