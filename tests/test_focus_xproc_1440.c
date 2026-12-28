/* Regression tests for B25A-WINDOW-FOCUS-XPROC:
 *   multi7  MULTI-7: 70 concurrent threads staying alive send/post to one peer window without hanging;
 *                    nested cross-process SendMessage does not deadlock on pooled connections
 *   multi9  MULTI-9: kept HB_WININFO connection cuts GetWindowRect/IsWindowVisible/GetWindowLong latency
 *                    (~220 us -> ~39 us) and avoids 5 s stall on a SIGSTOPped owner
 *   rb63    RB6-3:   incoming signals during FindWindow against a stopped peer do not restart the 200 ms timeout
 *   wnd8_11 WND-8 & WND-11: cross-process SetForegroundWindow, GetForegroundWindow, and GetGUIThreadInfo(0/tid)
 *   wgs21   WGS2-1:  embedded child focus claims while launcher is inactive: last claimant wins, hidden claimant
 *                    gets XE_KILLFOCUS on refocus drop so subsequent SetFocus reclaims keyboard focus */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "test_hooks.h"
#include "linux_id.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf(" (err=%lu)\n", GetLastError()); fflush(stdout); fails++; } } while (0)
#define N(h) ((unsigned long)(ULONG_PTR)(h))

typedef INT_PTR (WINAPI *xmtest_t)(int, HWND, const void *, UINT, void *, UINT, UINT_PTR, UINT_PTR);
typedef long long (WINAPI *xembed_t)(HWND, int, int, unsigned long long *);
typedef void (WINAPI *wlfocus_t)(HWND, BOOL);

static void pump(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
}
static void pump_for(DWORD ms)
{
    for (DWORD t = GetTickCount(); GetTickCount() - t < ms; ) {
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        pump();
    }
}
#define UNTIL(c) do { for (DWORD t_ = GetTickCount(); !(c) && GetTickCount() - t_ < 3000; ) pump_for(5); } while (0)

static PROCESS_INFORMATION spawn_self(const char *args)
{
    char cmd[1024];
    cmd[0] = '"';
    GetModuleFileNameA(NULL, cmd + 1, MAX_PATH);
    strcat(cmd, "\" ");
    strcat(cmd, args);
    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    return pi;
}

static void finish_child(PROCESS_INFORMATION *pi, HWND h)
{
    if (h && IsWindow(h)) PostMessageW(h, WM_CLOSE, 0, 0);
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

/* ================================================================== peer helper */
enum {
    M_ADD = WM_APP + 1,
    M_POST_INC = WM_APP + 2,
    M_GET_POSTS = WM_APP + 3,
    M_CALLBACK = WM_APP + 4,
    M_ECHO = WM_APP + 5,
    M_FOCUS_CHILD = WM_APP + 6,
    M_GET_CHILD = WM_APP + 7,
    M_MAKE_SECOND = WM_APP + 8,
    M_SETFG_OTHER = WM_APP + 9,
    M_ACTAPP_CNT = WM_APP + 10,
    M_SETFOCUS_SELF = WM_APP + 11,
};

static LONG peer_posts;
static LONG peer_actapp_on, peer_actapp_off;
static HWND peer_child, peer_win2;

static LRESULT CALLBACK peer_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DESTROY) { PostQuitMessage(0); return 0; }
    if (m == WM_ACTIVATEAPP) {
        if (wp) InterlockedIncrement(&peer_actapp_on);
        else InterlockedIncrement(&peer_actapp_off);
    }
    if (m == M_ADD) return (LRESULT)(wp + lp);
    if (m == M_POST_INC) { InterlockedIncrement(&peer_posts); return 0; }
    if (m == M_GET_POSTS) return (LRESULT)peer_posts;
    if (m == M_CALLBACK) return SendMessageW((HWND)wp, M_ECHO, lp, 0) + 1;
    if (m == M_FOCUS_CHILD) { SetFocus(peer_child); return (LRESULT)GetFocus(); }
    if (m == M_GET_CHILD) return (LRESULT)peer_child;
    if (m == M_MAKE_SECOND) {
        if (!peer_win2)
            peer_win2 = CreateWindowExW(0, L"FXP1440Peer", L"p2", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                        120, 120, 200, 150, NULL, NULL, NULL, NULL);
        SetForegroundWindow(peer_win2);
        return (LRESULT)peer_win2;
    }
    if (m == M_SETFG_OTHER) return (LRESULT)SetForegroundWindow((HWND)wp);
    if (m == M_ACTAPP_CNT) return (LRESULT)(wp ? peer_actapp_on : peer_actapp_off);
    if (m == M_SETFOCUS_SELF) return (LRESULT)SetFocus(h);
    return DefWindowProcW(h, m, wp, lp);
}

static int run_peer(const char *ev_name, const char *cls_a, int activate_self)
{
    WCHAR cls[64];
    MultiByteToWideChar(CP_UTF8, 0, cls_a, -1, cls, 64);
    WNDCLASSW wc = { 0, peer_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, cls };
    RegisterClassW(&wc);
    WNDCLASSW wc2 = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"FXP1440Peer" };
    RegisterClassW(&wc2);
    HWND h = CreateWindowExW(0, cls, L"peer", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, 40, 200, 150, NULL, NULL, NULL, NULL);
    if (!h) return 10;
    peer_child = CreateWindowExW(0, L"FXP1440Peer", L"c", WS_CHILD | WS_VISIBLE,
                                 10, 10, 80, 40, h, NULL, NULL, NULL);
    if (activate_self) {
        SetForegroundWindow(h);
        SetFocus(peer_child);
    }
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    if (peer_win2) DestroyWindow(peer_win2);
    return 0;
}

static HWND wait_peer_win(HANDLE ready, const WCHAR *cls)
{
    DWORD r;
    while ((r = MsgWaitForMultipleObjects(1, &ready, FALSE, 10000, QS_ALLINPUT)) == WAIT_OBJECT_0 + 1) pump();
    if (r != WAIT_OBJECT_0) return NULL;
    return FindWindowW(cls, NULL);
}

/* ================================================================== multi7 (MULTI-7) */
static HWND m7_target;
static HANDLE m7_go, m7_all_done, m7_release;
static volatile LONG m7_finished, m7_ok;

static DWORD WINAPI m7_worker(void *arg)
{
    int idx = (int)(INT_PTR)arg;
    WaitForSingleObject(m7_go, 5000);
    LRESULT r = SendMessageW(m7_target, M_ADD, (WPARAM)idx, 100);
    BOOL p = PostMessageW(m7_target, M_POST_INC, 0, 0);
    if (r == idx + 100 && p) InterlockedIncrement(&m7_ok);
    if (InterlockedIncrement(&m7_finished) == 70) SetEvent(m7_all_done);
    /* Stay alive until all 70 threads have completed (MULTI-7: thread-local idle conns starved thread 65+). */
    WaitForSingleObject(m7_release, 5000);
    return 0;
}

static LRESULT CALLBACK echo_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == M_ECHO) {
        /* Nested cross-process send back to peer while outer M_CALLBACK waits on its connection. */
        return SendMessageW(m7_target, M_ADD, wp, 7);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_multi7(void)
{
    char evn[64], args[160];
    sprintf(evn, "fxp1440-m7-%lu", GetCurrentProcessId());
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, evn);
    sprintf(args, "peer %s FXP1440M7 0", evn);
    PROCESS_INFORMATION pi = spawn_self(args);
    HWND h = wait_peer_win(ready, L"FXP1440M7");
    CloseHandle(ready);
    CHECK(h != NULL, "multi7: peer window not found");
    if (!h) { finish_child(&pi, NULL); return; }

    m7_target = h;
    m7_finished = 0; m7_ok = 0;
    m7_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    m7_all_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    m7_release = CreateEventA(NULL, TRUE, FALSE, NULL);

    HANDLE th[70];
    for (int i = 0; i < 70; i++)
        th[i] = CreateThread(NULL, 64 * 1024, m7_worker, (void *)(INT_PTR)i, 0, NULL);

    DWORD t0 = GetTickCount();
    SetEvent(m7_go);
    DWORD wr = WaitForSingleObject(m7_all_done, 3000);
    DWORD dt = GetTickCount() - t0;
    CHECK(wr == WAIT_OBJECT_0, "multi7: 70 threads did not complete in 3s (finished=%ld, ok=%ld)", m7_finished, m7_ok);
    CHECK(m7_ok == 70, "multi7: ok=%ld want 70 (dt=%lu ms)", m7_ok, dt);

    SetEvent(m7_release);
    for (int i = 0; i < 70; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 3000); CloseHandle(th[i]); }
    }
    CloseHandle(m7_go); CloseHandle(m7_all_done); CloseHandle(m7_release);

    UNTIL(SendMessageW(h, M_GET_POSTS, 0, 0) == 70);
    CHECK(SendMessageW(h, M_GET_POSTS, 0, 0) == 70, "multi7: peer received %ld posts, want 70", (long)SendMessageW(h, M_GET_POSTS, 0, 0));

    /* Nested re-entrant cross-process SendMessage must not reuse the outer busy connection. */
    WNDCLASSW wc = { 0, echo_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"FXP1440Echo" };
    RegisterClassW(&wc);
    HWND local = CreateWindowExW(0, wc.lpszClassName, L"e", WS_POPUP, 0, 0, 20, 20, NULL, NULL, NULL, NULL);
    LRESULT nest = SendMessageW(h, M_CALLBACK, (WPARAM)local, 34);
    CHECK(nest == 42, "multi7: nested send got %ld want 42", (long)nest);
    DestroyWindow(local);

    /* Owner-side idle eviction: saturate all 64 peer slots, wait > 1 s, then a new send must evict an idle slot. */
    xmtest_t xt = (xmtest_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXmTest");
    if (xt) {
        int sat = (int)xt(1, h, NULL, 0, NULL, 0, 64, 0);
        CHECK(sat == 64, "multi7: saturate got %d want 64", sat);
        Sleep(1050);
        DWORD_PTR ev_res = 0;
        BOOL ev_ok = SendMessageTimeoutW(h, M_ADD, 20, 22, SMTO_NORMAL, 1500, &ev_res);
        CHECK(ev_ok && ev_res == 42, "multi7: post-idle-evict send ok=%d res=%lu", ev_ok, (unsigned long)ev_res);
        xt(1, NULL, NULL, 0, NULL, 0, 0, 0);
    }

    finish_child(&pi, h);
    printf("multi7: 70 threads in %lu ms\n", dt);
}

/* ================================================================== multi9 (MULTI-9) */
static void test_multi9(void)
{
    xmtest_t xt = (xmtest_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXmTest");
    CHECK(xt != NULL, "multi9: TitaniaXmTest missing");
    char evn[64], args[160];
    sprintf(evn, "fxp1440-m9-%lu", GetCurrentProcessId());
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, evn);
    sprintf(args, "peer %s FXP1440M9 0", evn);
    PROCESS_INFORMATION pi = spawn_self(args);
    HWND h = wait_peer_win(ready, L"FXP1440M9");
    CloseHandle(ready);
    CHECK(h != NULL, "multi9: peer window not found");
    if (!h) { finish_child(&pi, NULL); return; }

    RECT rc;
    for (int i = 0; i < 10; i++) {
        GetWindowRect(h, &rc);
        IsWindowVisible(h);
        GetWindowLongW(h, GWL_STYLE);
    }

    LARGE_INTEGER f, a, b;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&a);
    const int iters = 300;
    int ok_cnt = 0;
    for (int i = 0; i < iters; i++) {
        if (GetWindowRect(h, &rc) && (rc.right - rc.left) == 200) ok_cnt++;
        if (IsWindowVisible(h)) ok_cnt++;
        if ((GetWindowLongW(h, GWL_STYLE) & WS_VISIBLE) != 0) ok_cnt++;
    }
    QueryPerformanceCounter(&b);
    double us_per_call = ((double)(b.QuadPart - a.QuadPart) * 1e6 / (double)f.QuadPart) / (iters * 3.0);
    printf("multi9: %.1f us/call (%d queries)\n", us_per_call, iters * 3);
    fflush(stdout);
    CHECK(ok_cnt == iters * 3, "multi9: ok_cnt=%d want %d", ok_cnt, iters * 3);
    CHECK(us_per_call < 110.0, "multi9: %.1f us/call (want < 110 us with kept HB_WININFO)", us_per_call);

    /* Stopped owner: GetWindowRect must not stall for 5 s. */
    DWORD spid = 0;
    GetWindowThreadProcessId(h, &spid);
    if (xt && spid) {
        CHECK(xt(12, NULL, NULL, 0, NULL, 0, linux_id(spid), 19 /* SIGSTOP */) != 0, "multi9: SIGSTOP failed");
        DWORD t0 = GetTickCount();
        BOOL gr = GetWindowRect(h, &rc);
        DWORD dt = GetTickCount() - t0;
        xt(12, NULL, NULL, 0, NULL, 0, linux_id(spid), 18 /* SIGCONT */);
        printf("multi9: stopped owner GetWindowRect=%d in %lu ms\n", gr, dt);
        CHECK(!gr && dt < 1500, "multi9: stopped owner GetWindowRect=%d dt=%lu ms (want FALSE in < 1500 ms)", gr, dt);
        CHECK(GetWindowRect(h, &rc) && (rc.right - rc.left) == 200, "multi9: GetWindowRect after SIGCONT failed");
    }

    finish_child(&pi, h);
}

/* ================================================================== rb63 (RB6-3) */
static volatile LONG rb63_stop;
static DWORD WINAPI rb63_signaler(void *arg)
{
    HANDLE waiter = (HANDLE)arg;
    /* Interrupt the waiting thread every 40 ms with SIGUSR1 via SuspendThread/ResumeThread. */
    for (int i = 0; i < 40 && !InterlockedCompareExchange(&rb63_stop, 0, 0); i++) {
        Sleep(40);
        if (InterlockedCompareExchange(&rb63_stop, 0, 0)) break;
        if (SuspendThread(waiter) != (DWORD)-1) {
            Sleep(5);
            ResumeThread(waiter);
        }
    }
    return 0;
}

static void test_rb63(void)
{
    xmtest_t xt = (xmtest_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXmTest");
    CHECK(xt != NULL, "rb63: TitaniaXmTest missing");
    char evn[64], args[160];
    sprintf(evn, "fxp1440-rb63-%lu", GetCurrentProcessId());
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, evn);
    sprintf(args, "peer %s FXP1440RB63 0", evn);
    PROCESS_INFORMATION pi = spawn_self(args);
    HWND h = wait_peer_win(ready, L"FXP1440RB63");
    CloseHandle(ready);
    CHECK(h != NULL, "rb63: peer window not found");
    if (!h) { finish_child(&pi, NULL); return; }

    DWORD spid = 0;
    GetWindowThreadProcessId(h, &spid);
    CHECK(xt && xt(12, NULL, NULL, 0, NULL, 0, linux_id(spid), 19 /* SIGSTOP */) != 0, "rb63: SIGSTOP failed");

    HANDLE self_t = NULL;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_t,
                    THREAD_SUSPEND_RESUME, FALSE, 0);
    rb63_stop = 0;
    HANDLE sig_t = CreateThread(NULL, 64 * 1024, rb63_signaler, self_t, 0, NULL);

    DWORD t0 = GetTickCount();
    HWND found = FindWindowW(L"FXP1440NoSuchClass_RB63", NULL);
    DWORD dt = GetTickCount() - t0;

    InterlockedExchange(&rb63_stop, 1);
    WaitForSingleObject(sig_t, 3000);
    CloseHandle(sig_t);
    CloseHandle(self_t);

    xt(12, NULL, NULL, 0, NULL, 0, linux_id(spid), 18 /* SIGCONT */);
    printf("rb63: FindWindow with signals took %lu ms\n", dt);
    CHECK(found == NULL, "rb63: unexpected FindWindow hit");
    CHECK(dt < 900, "rb63: FindWindow took %lu ms (signals restarted the 200 ms timeout!)", dt);

    finish_child(&pi, h);
}

/* ================================================================== wnd8_11 (WND-8 & WND-11) */
static LONG loc_actapp_on, loc_actapp_off;
static LRESULT CALLBACK loc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_ACTIVATEAPP) {
        if (wp) InterlockedIncrement(&loc_actapp_on);
        else InterlockedIncrement(&loc_actapp_off);
    }
    return DefWindowProcW(h, m, wp, lp);
}

static HWND xt_win;
static HANDLE xt_ready, xt_quit;
static volatile LONG xt_killfocus;
static HWND volatile xt_cur_focus;
static LRESULT CALLBACK xt_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KILLFOCUS) {
        InterlockedIncrement(&xt_killfocus);
        xt_cur_focus = GetFocus();
    }
    if (m == WM_APP + 20) {
        xt_cur_focus = GetFocus();
        return (LRESULT)xt_cur_focus;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static DWORD WINAPI xt_thread(void *arg)
{
    (void)arg;
    WNDCLASSW wc = { 0, xt_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"FXP1440Xt" };
    RegisterClassW(&wc);
    xt_win = CreateWindowExW(0, wc.lpszClassName, L"xt", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             60, 60, 160, 120, NULL, NULL, NULL, NULL);
    SetForegroundWindow(xt_win);
    SetFocus(xt_win);
    pump();
    SetEvent(xt_ready);
    while (MsgWaitForMultipleObjects(1, &xt_quit, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) pump();
    DestroyWindow(xt_win);
    xt_win = NULL;
    return 0;
}

static void plant_stale_wnf_shm(char *out_path, size_t cap)
{
    out_path[0] = 0;
    WIN32_FIND_DATAA fd;
    HANDLE ff = FindFirstFileA("Z:\\dev\\shm\\titania-*-hwnd2", &fd);
    if (ff == INVALID_HANDLE_VALUE) return;
    FindClose(ff);
    size_t n = strlen(fd.cFileName);
    if (n <= 6 || strcmp(fd.cFileName + n - 6, "-hwnd2") != 0) return;
    if (strlen("Z:\\dev\\shm\\") + n >= cap) return;
    strcpy(out_path, "Z:\\dev\\shm\\");
    strcat(out_path, fd.cFileName);
    strcpy(out_path + strlen(out_path) - 6, "-wnf");
    HANDLE f = CreateFileA(out_path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        unsigned char old_page[24] = { 'T', 'w', 'n', 'f' };
        DWORD wr = 0;
        WriteFile(f, old_page, sizeof old_page, &wr, NULL);
        CloseHandle(f);
    } else {
        out_path[0] = 0;   /* pre-existing file: don't delete */
    }
}

static void test_wnd8_11(void)
{
    WNDCLASSW wc = { 0, loc_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"FXP1440Loc" };
    RegisterClassW(&wc);
    HWND w1 = CreateWindowExW(0, wc.lpszClassName, L"w1", WS_OVERLAPPEDWINDOW,
                              20, 20, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(w1 != NULL, "wnd8_11: w1 create failed");
    /* Review #1: stale pre-upgrade 'Twnf' /dev/shm/...-wnf must not break 'wnf2' cross-process foreground. */
    char stale_wnf[260];
    plant_stale_wnf_shm(stale_wnf, sizeof stale_wnf);
    CHECK(stale_wnf[0] != 0, "wnd8_11: could not plant stale -wnf file");
    ShowWindow(w1, SW_SHOW);
    CHECK(SetForegroundWindow(w1), "wnd8_11: local SetForegroundWindow(w1) failed");
    pump();
    CHECK(GetForegroundWindow() == w1, "wnd8_11: local GetForegroundWindow=%lx want %lx", N(GetForegroundWindow()), N(w1));

    char evn[64], args[160];
    sprintf(evn, "fxp1440-w8-%lu", GetCurrentProcessId());
    HANDLE ready = CreateEventA(NULL, FALSE, FALSE, evn);
    sprintf(args, "peer %s FXP1440W8 0", evn);
    PROCESS_INFORMATION pi = spawn_self(args);
    HWND w2 = wait_peer_win(ready, L"FXP1440W8");
    CloseHandle(ready);
    CHECK(w2 != NULL, "wnd8_11: peer window w2 not found");
    if (!w2) { DestroyWindow(w1); finish_child(&pi, NULL); return; }

    /* WND-11: foreground process P1 brings P2's window w2 to the foreground. */
    loc_actapp_on = loc_actapp_off = 0;
    BOOL sfg = SetForegroundWindow(w2);
    pump();
    CHECK(sfg != FALSE, "wnd11: cross-process SetForegroundWindow(w2) returned FALSE");
    UNTIL(SendMessageW(w2, M_ACTAPP_CNT, 1, 0) >= 1);
    CHECK(SendMessageW(w2, M_ACTAPP_CNT, 1, 0) >= 1, "wnd11: peer did not receive WM_ACTIVATEAPP(TRUE)");
    CHECK(loc_actapp_off >= 1, "wnd11: caller did not receive WM_ACTIVATEAPP(FALSE)");

    /* WND-8: GetForegroundWindow() and GetGUIThreadInfo(0 / tid2) return P2's window w2 and focus. */
    HWND fg = GetForegroundWindow();
    CHECK(fg == w2, "wnd8: GetForegroundWindow=%lx want %lx", N(fg), N(w2));

    HWND c2 = (HWND)(ULONG_PTR)SendMessageW(w2, M_GET_CHILD, 0, 0);
    HWND f2 = (HWND)(ULONG_PTR)SendMessageW(w2, M_FOCUS_CHILD, 0, 0);
    CHECK(c2 != NULL && f2 == c2, "wnd8: peer SetFocus(c2) got %lx want %lx", N(f2), N(c2));

    GUITHREADINFO gi;
    memset(&gi, 0, sizeof gi);
    gi.cbSize = sizeof gi;
    CHECK(GetGUIThreadInfo(0, &gi), "wnd8: GetGUIThreadInfo(0) failed");
    CHECK(gi.hwndActive == w2, "wnd8: GetGUIThreadInfo(0).hwndActive=%lx want %lx", N(gi.hwndActive), N(w2));
    CHECK(gi.hwndFocus == c2, "wnd8: GetGUIThreadInfo(0).hwndFocus=%lx want %lx", N(gi.hwndFocus), N(c2));

    DWORD tid2 = GetWindowThreadProcessId(w2, NULL);
    memset(&gi, 0, sizeof gi);
    gi.cbSize = sizeof gi;
    CHECK(GetGUIThreadInfo(tid2, &gi), "wnd8: GetGUIThreadInfo(tid2) failed");
    CHECK(gi.hwndActive == w2 && gi.hwndFocus == c2, "wnd8: GetGUIThreadInfo(tid2) act=%lx foc=%lx", N(gi.hwndActive), N(gi.hwndFocus));

    /* Intra-process switch in P2 updates P1's GetForegroundWindow(). */
    HWND w2b = (HWND)(ULONG_PTR)SendMessageW(w2, M_MAKE_SECOND, 0, 0);
    CHECK(w2b != NULL, "wnd8: peer second window failed");
    CHECK(GetForegroundWindow() == w2b, "wnd8: after P2 intra-switch GetForegroundWindow=%lx want %lx", N(GetForegroundWindow()), N(w2b));

    /* Review #4: SetFocus(other_top) in P2 calls set_active() directly and must update remote GetForegroundWindow(). */
    SendMessageW(w2, M_SETFOCUS_SELF, 0, 0);
    CHECK(GetForegroundWindow() == w2, "wnd8: after P2 SetFocus(w2) GetForegroundWindow=%lx want %lx", N(GetForegroundWindow()), N(w2));

    /* WND-11 reverse: P2 brings P1's window w1 back to the foreground. */
    loc_actapp_on = 0;
    BOOL back = (BOOL)SendMessageW(w2, M_SETFG_OTHER, (WPARAM)w1, 0);
    CHECK(back != FALSE, "wnd11: reverse SetForegroundWindow(w1) from P2 returned FALSE");
    UNTIL(GetForegroundWindow() == w1 && loc_actapp_on >= 1);
    CHECK(GetForegroundWindow() == w1 && loc_actapp_on >= 1,
          "wnd11: P1 not reactivated (fg=%lx actapp_on=%ld)", N(GetForegroundWindow()), loc_actapp_on);

    /* Review #3: caller cross-thread headless deactivation hands focus_hwnd to bg_focus_map so xt_win gets WM_KILLFOCUS. */
    xt_ready = CreateEventA(NULL, FALSE, FALSE, NULL);
    xt_quit = CreateEventA(NULL, FALSE, FALSE, NULL);
    xt_killfocus = 0;
    HANDLE xtt = CreateThread(NULL, 64 * 1024, xt_thread, NULL, 0, NULL);
    WaitForSingleObject(xt_ready, 5000);
    CHECK(xt_win != NULL && GetForegroundWindow() == xt_win, "wnd11(xt): xt_win not foreground (%lx)", N(GetForegroundWindow()));
    CHECK(SetForegroundWindow(w2), "wnd11(xt): cross-thread caller SetForegroundWindow(w2) failed");
    UNTIL(xt_killfocus >= 1);
    HWND xtf = (HWND)(ULONG_PTR)SendMessageW(xt_win, WM_APP + 20, 0, 0);
    CHECK(xt_killfocus >= 1 && xtf == NULL, "wnd11(xt): xt_win killfocus=%ld focus=%lx want >=1, 0", xt_killfocus, N(xtf));
    SetEvent(xt_quit);
    WaitForSingleObject(xtt, 5000);
    CloseHandle(xtt); CloseHandle(xt_ready); CloseHandle(xt_quit);

    /* Kill P2 while P2 is foreground: P1 must NOT see a stale HWND. */
    CHECK(GetForegroundWindow() == w2, "wnd8: GetForegroundWindow before peer exit=%lx want %lx", N(GetForegroundWindow()), N(w2));
    finish_child(&pi, w2);
    CHECK(GetForegroundWindow() == NULL, "wnd8: stale GetForegroundWindow=%lx after peer exit", N(GetForegroundWindow()));
    memset(&gi, 0, sizeof gi);
    gi.cbSize = sizeof gi;
    CHECK(!GetGUIThreadInfo(0, &gi), "wnd8: GetGUIThreadInfo(0) succeeded after peer exit");

    if (stale_wnf[0]) DeleteFileA(stale_wnf);
    DestroyWindow(w1);
}

/* ================================================================== wgs21 (WGS2-1) */
enum { MK_FOCUS = WM_APP + 1, MK_KEYS = WM_APP + 2, MK_GETFOCUS = WM_APP + 3, MK_HIDE = WM_APP + 4 };
static int kid_keys;
static LRESULT CALLBACK kid_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DESTROY) PostQuitMessage(0);
    if (m == WM_KEYDOWN) kid_keys++;
    if (m == MK_FOCUS) { SetFocus(h); return (LRESULT)GetFocus(); }
    if (m == MK_KEYS) return kid_keys;
    if (m == MK_GETFOCUS) return (LRESULT)GetFocus();
    if (m == MK_HIDE) { ShowWindow(h, wp ? SW_SHOW : SW_HIDE); return 1; }
    return DefWindowProcW(h, m, wp, lp);
}

static int run_kid(HWND par, const char *cls_a, const char *ev_name, int x)
{
    WCHAR cls[64];
    MultiByteToWideChar(CP_UTF8, 0, cls_a, -1, cls, 64);
    WNDCLASSW wc = { 0, kid_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, cls };
    RegisterClassW(&wc);
    HWND e = CreateWindowExW(0, cls, L"e", WS_CHILD | WS_VISIBLE, x, 10, 90, 70, par, NULL, NULL, NULL);
    if (!e) return 10;
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    MSG m;
    while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m);
    return 0;
}

static xembed_t g_xembed;
static HWND embed_at(HWND top, HWND par, int x, int y)
{
    unsigned long long out[4] = { 0 };
    POINT p = { x, y };
    MapWindowPoints(par, top, &p, 1);
    g_xembed(top, p.x, p.y, out);
    return (HWND)(ULONG_PTR)out[3];
}

static void send_key_a(void)
{
    INPUT k[2] = { { INPUT_KEYBOARD }, { INPUT_KEYBOARD } };
    k[0].ki.wVk = k[1].ki.wVk = 'A';
    k[1].ki.dwFlags = KEYEVENTF_KEYUP;
    SendInput(2, k, sizeof k[0]);
}

static void test_wgs21(void)
{
    g_xembed = (xembed_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaXembedTest");
    wlfocus_t wlfocus = (wlfocus_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFocus");
    CHECK(g_xembed && wlfocus, "wgs21: test hooks missing");
    if (!g_xembed || !wlfocus) return;

    WNDCLASSW wc = { 0, DefWindowProcW, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"FXP1440Host" };
    RegisterClassW(&wc);
    HWND top = CreateWindowExW(0, wc.lpszClassName, L"top", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               40, 40, 400, 260, NULL, NULL, NULL, NULL);
    HWND par = CreateWindowExW(0, wc.lpszClassName, L"par", WS_CHILD | WS_VISIBLE,
                               10, 10, 340, 200, top, NULL, NULL, NULL);

    char ev1[64], ev2[64], args1[160], args2[160];
    sprintf(ev1, "fxp1440-k1-%lu", GetCurrentProcessId());
    sprintf(ev2, "fxp1440-k2-%lu", GetCurrentProcessId());
    HANDLE r1 = CreateEventA(NULL, FALSE, FALSE, ev1);
    HANDLE r2 = CreateEventA(NULL, FALSE, FALSE, ev2);
    sprintf(args1, "kid %lu FXP1440K1 %s 10", N(par), ev1);
    sprintf(args2, "kid %lu FXP1440K2 %s 120", N(par), ev2);
    PROCESS_INFORMATION p1 = spawn_self(args1);
    DWORD wr;
    while ((wr = MsgWaitForMultipleObjects(1, &r1, FALSE, 10000, QS_ALLINPUT)) == WAIT_OBJECT_0 + 1) pump();
    CHECK(wr == WAIT_OBJECT_0, "wgs21: kid1 timeout");
    HWND e1 = FindWindowExW(par, NULL, L"FXP1440K1", NULL);
    UNTIL(embed_at(top, par, 30, 30) == e1);

    /* Spawn e2 AFTER e1 is placed so e1 precedes e2 in embeds[] (WGS2-1(a) deterministic ordering). */
    PROCESS_INFORMATION p2 = spawn_self(args2);
    while ((wr = MsgWaitForMultipleObjects(1, &r2, FALSE, 10000, QS_ALLINPUT)) == WAIT_OBJECT_0 + 1) pump();
    CHECK(wr == WAIT_OBJECT_0, "wgs21: kid2 timeout");
    CloseHandle(r1); CloseHandle(r2);

    HWND e2 = FindWindowExW(par, NULL, L"FXP1440K2", NULL);
    UNTIL(embed_at(top, par, 140, 30) == e2);
    CHECK(e1 && e2 && embed_at(top, par, 30, 30) == e1 && embed_at(top, par, 140, 30) == e2,
          "wgs21: embeds not placed (e1=%lx e2=%lx)", N(e1), N(e2));

    /* Case (a): e1 has focus -> launcher goes inactive -> e2 claims focus while backgrounded ->
     * launcher comes back -> e2 (last claimant) MUST get focus, NOT e1! */
    wlfocus(top, TRUE); pump();
    SendMessageW(e1, MK_FOCUS, 0, 0);
    UNTIL(GetFocus() == e1);
    CHECK(GetFocus() == e1, "wgs21(a): e1 did not get initial focus (%lx)", N(GetFocus()));

    wlfocus(top, FALSE); pump();
    UNTIL(SendMessageW(e1, MK_GETFOCUS, 0, 0) == 0);

    SendMessageW(e2, MK_FOCUS, 0, 0);
    pump_for(80);
    wlfocus(top, TRUE); pump();
    UNTIL(GetFocus() == e2);
    CHECK(GetFocus() == e2, "wgs21(a): after return, focus=%lx want e2=%lx (e1=%lx)", N(GetFocus()), N(e2), N(e1));
    LRESULT k2_before = SendMessageW(e2, MK_KEYS, 0, 0);
    send_key_a();
    UNTIL(SendMessageW(e2, MK_KEYS, 0, 0) == k2_before + 1);
    CHECK(SendMessageW(e2, MK_KEYS, 0, 0) == k2_before + 1, "wgs21(a): e2 did not receive key after return");

    /* Case (b): launcher inactive -> e1 claims focus (refused with -1; e1 still thinks it has focus) ->
     * e1 hidden -> launcher returns (refocus dropped) -> e1 shown -> e1 calls SetFocus(e1):
     * MUST receive XE_KILLFOCUS on refocus drop so SetFocus(e1) reclaims focus! */
    SetFocus(par); pump();
    wlfocus(top, FALSE); pump();
    SendMessageW(e1, MK_FOCUS, 0, 0);
    pump_for(80);
    SendMessageW(e1, MK_HIDE, 0, 0);
    UNTIL(embed_at(top, par, 30, 30) != e1);
    wlfocus(top, TRUE); pump();
    UNTIL(SendMessageW(e1, MK_GETFOCUS, 0, 0) == 0);
    CHECK(SendMessageW(e1, MK_GETFOCUS, 0, 0) == 0,
          "wgs21(b): hidden e1 was not sent XE_KILLFOCUS on refocus drop (child GetFocus=%lx)",
          N((HWND)(ULONG_PTR)SendMessageW(e1, MK_GETFOCUS, 0, 0)));

    SendMessageW(e1, MK_HIDE, 1, 0);
    UNTIL(embed_at(top, par, 30, 30) == e1);
    SendMessageW(e1, MK_FOCUS, 0, 0);
    UNTIL(GetFocus() == e1);
    CHECK(GetFocus() == e1, "wgs21(b): e1 could not reclaim focus after reshow (focus=%lx want %lx)", N(GetFocus()), N(e1));
    LRESULT k1_before = SendMessageW(e1, MK_KEYS, 0, 0);
    send_key_a();
    UNTIL(SendMessageW(e1, MK_KEYS, 0, 0) == k1_before + 1);
    CHECK(SendMessageW(e1, MK_KEYS, 0, 0) == k1_before + 1, "wgs21(b): e1 did not receive key after reshow");

    finish_child(&p1, e1);
    finish_child(&p2, e2);
    DestroyWindow(top);
}

int main(int argc, char **argv)
{
    if (argc > 4 && !strcmp(argv[1], "peer"))
        return run_peer(argv[2], argv[3], atoi(argv[4]));
    if (argc > 5 && !strcmp(argv[1], "kid"))
        return run_kid((HWND)(ULONG_PTR)strtoul(argv[2], NULL, 10), argv[3], argv[4], atoi(argv[5]));

    const char *which = argc > 1 ? argv[1] : "all";
    if (!strcmp(which, "multi7") || !strcmp(which, "all")) test_multi7();
    if (!strcmp(which, "multi9") || !strcmp(which, "all")) test_multi9();
    if (!strcmp(which, "rb63") || !strcmp(which, "all")) test_rb63();
    if (!strcmp(which, "wnd8_11") || !strcmp(which, "all")) test_wnd8_11();
    if (!strcmp(which, "wgs21") || !strcmp(which, "all")) test_wgs21();

    if (fails) { printf("FAIL (%d failures)\n", fails); return 1; }
    printf("TEST_FOCUS_XPROC_1440 %s OK\n", which);
    return 0;
}
