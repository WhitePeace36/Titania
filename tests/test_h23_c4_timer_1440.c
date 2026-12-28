/* Bug Hunt 23 Class 4: TIMERPROC dispatch (NULL-HWND, destroyed-HWND, live-HWND) wraps guest
 * callback in tt::AppCall (suspend/terminate safe, SEH swallowed, TIB.ExceptionList intact). */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static HANDLE g_in_cb, g_go_cb;
static volatile LONG g_calls, g_raise, g_chain_ok;

static void check_chain(void)
{
#ifdef __i386__
    struct reg { struct reg *next; void *fn; } *f = (struct reg *)__readfsdword(0);
    int k;
    for (k = 0; k < 64 && f != (void *)-1; k++) f = f->next;
    if (f == (void *)-1) InterlockedIncrement(&g_chain_ok);
#else
    if (!((NT_TIB *)NtCurrentTeb())->ExceptionList) InterlockedIncrement(&g_chain_ok);
#endif
}

static void CALLBACK timer_cb(HWND h, UINT msg, UINT_PTR id, DWORD t)
{
    (void)h; (void)msg; (void)id; (void)t;
    InterlockedIncrement(&g_calls);
    check_chain();
    if (g_in_cb) {
        SetEvent(g_in_cb);
        WaitForSingleObject(g_go_cb, 3000);
    }
    if (InterlockedExchange(&g_raise, 0))
        RaiseException(0xE000C401u, 0, 0, NULL);
}

struct susp_ctx { HANDLE th; DWORD mode; }; /* mode 0: suspend/resume, 1: terminate */
static DWORD WINAPI peer_thread(void *p)
{
    struct susp_ctx *sc = (struct susp_ctx *)p;
    if (WaitForSingleObject(g_in_cb, 3000) != WAIT_OBJECT_0) return 1;
    if (sc->mode == 0) {
        DWORD prev = SuspendThread(sc->th);
        if (prev == (DWORD)-1) return 2;
        CONTEXT ctx;
        ctx.ContextFlags = CONTEXT_CONTROL;
        if (!GetThreadContext(sc->th, &ctx)) { ResumeThread(sc->th); return 3; }
        if (ResumeThread(sc->th) == (DWORD)-1) return 4;
        SetEvent(g_go_cb);
    } else {
        if (!TerminateThread(sc->th, 0x77)) return 5;
    }
    return 0;
}

static DWORD WINAPI null_hwnd_term_worker(void *p)
{
    (void)p;
    UINT_PTR tid = SetTimer(NULL, 0, 10, timer_cb);
    if (!tid) return 1;
    MSG m;
    while (GetMessageW(&m, NULL, WM_TIMER, WM_TIMER) > 0) {
        if (m.wParam == tid) { DispatchMessageW(&m); break; }
    }
    return 0;
}

static LRESULT CALLBACK simple_wnd(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

static void test_suspend_in_timer(HWND hwnd, BOOL destroy_before_dispatch)
{
    g_calls = 0; g_chain_ok = 0; g_raise = 0;
    ResetEvent(g_in_cb); ResetEvent(g_go_cb);
    UINT_PTR keep = destroy_before_dispatch ? SetTimer(NULL, 0, 5000, timer_cb) : 0;
    UINT_PTR tid = SetTimer(hwnd, hwnd ? 42 : 0, 10, timer_cb);
    CHECK(tid != 0, "SetTimer failed: %lu", GetLastError());
    MSG m;
    BOOL got = FALSE;
    while (GetMessageW(&m, NULL, WM_TIMER, WM_TIMER) > 0) {
        if (m.hwnd == hwnd && m.wParam == tid) { got = TRUE; break; }
    }
    CHECK(got, "GetMessageW WM_TIMER");
    if (destroy_before_dispatch) DestroyWindow(hwnd);

    HANDLE self_dup = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &self_dup, 0, FALSE, DUPLICATE_SAME_ACCESS), "DuplicateHandle");
    struct susp_ctx sc = { self_dup, 0 };
    HANDLE peer = CreateThread(NULL, 0, peer_thread, &sc, 0, NULL);
    CHECK(peer != NULL, "CreateThread");
    SetLastError(0xBEEFu);
    LRESULT r = DispatchMessageW(&m);
    DWORD err = GetLastError();
    DWORD pec = 99;
    CHECK(WaitForSingleObject(peer, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(peer, &pec) && pec == 0, "peer rc=%lu", pec);
    CloseHandle(peer);
    CloseHandle(self_dup);
    CHECK(r == 0 && g_calls == 1 && g_chain_ok == 1, "r=%ld calls=%ld chain=%ld", (long)r, g_calls, g_chain_ok);
    if (!hwnd) CHECK(err == ERROR_INVALID_WINDOW_HANDLE, "err=%lu", err);

    /* Raise inside TIMERPROC: swallowed cleanly, thread continues working. */
    g_in_cb = NULL;
    g_raise = 1;
    SetLastError(0xBEEFu);
    r = DispatchMessageW(&m);
    err = GetLastError();
    CHECK(r == 0 && g_calls == 2 && g_chain_ok == 2 && g_raise == 0, "after raise: r=%ld calls=%ld chain=%ld raise=%ld", (long)r, g_calls, g_chain_ok, g_raise);
    if (!hwnd) CHECK(err == ERROR_INVALID_WINDOW_HANDLE, "err after raise=%lu", err);

    if (!destroy_before_dispatch) KillTimer(hwnd, tid);
    if (keep) KillTimer(NULL, keep);
}

int main(void)
{
    HANDLE ev_in = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_go_cb = ev_go;

    /* 1. NULL-HWND thread timer (else branch in dispatch_timer_slow). */
    g_in_cb = ev_in;
    test_suspend_in_timer(NULL, FALSE);

    /* 2. Destroyed-HWND timer (c->hwnd != NULL, tt_window_get == NULL -> else branch). */
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = simple_wnd;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h23c4timer";
    RegisterClassW(&wc);
    HWND h1 = CreateWindowExW(0, L"h23c4timer", L"", WS_POPUP, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    CHECK(h1 != NULL, "CreateWindow h1");
    g_in_cb = ev_in;
    test_suspend_in_timer(h1, TRUE);

    /* 3. Live-HWND timer (call_timer_in_ctx branch). */
    HWND h2 = CreateWindowExW(0, L"h23c4timer", L"", WS_POPUP, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
    CHECK(h2 != NULL, "CreateWindow h2");
    g_in_cb = ev_in;
    test_suspend_in_timer(h2, FALSE);
    DestroyWindow(h2);

    /* 4. TerminateThread while blocked inside NULL-HWND TIMERPROC. */
    g_in_cb = ev_in;
    g_raise = 0;
    ResetEvent(ev_in); ResetEvent(ev_go);
    HANDLE w = CreateThread(NULL, 0, null_hwnd_term_worker, NULL, 0, NULL);
    CHECK(w != NULL, "CreateThread worker");
    struct susp_ctx sc = { w, 1 };
    HANDLE peer = CreateThread(NULL, 0, peer_thread, &sc, 0, NULL);
    CHECK(peer != NULL, "CreateThread peer");
    DWORD wec = 0, pec = 99;
    CHECK(WaitForSingleObject(peer, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(peer, &pec) && pec == 0, "term peer rc=%lu", pec);
    CHECK(WaitForSingleObject(w, 3000) == WAIT_OBJECT_0 && GetExitCodeThread(w, &wec) && wec == 0x77, "term worker rc=%#lx", wec);
    CloseHandle(peer);
    CloseHandle(w);
    CloseHandle(ev_in);
    CloseHandle(ev_go);

    if (!fails) printf("TEST_H23_C4_TIMER_1440 OK\n");
    return fails != 0;
}
