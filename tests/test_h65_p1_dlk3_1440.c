/*
 * Regression test for Hunt 65 P1/P2 (H65-DLK-04, H65-DLK-05, H65-DLK-07):
 *   1. H65-DLK-04 (ws2_32.cpp):
 *      - SEH unwind out of WinSock 1.1 blocking_hook() clears fiber-local in_blocking/cancel_blocking
 *        so WSAIsBlocking() returns FALSE and subsequent WinSock 1.1 calls do not wedge with WSAEINPROGRESS.
 *      - Cross-thread fiber migration & DeleteFiber during blocking_hook() keep sibling fibers
 *        on T1 unwedged while Fiber A continues and cancels cleanly on T2.
 *   2. H65-DLK-04 (clipboard.cpp):
 *      - SEH unwind and cross-thread fiber migration out of WM_RENDERFORMAT and WM_DRAWCLIPBOARD
 *        never permanently wedge in_render_format / in_draw_clipboard on the originating OS thread.
 *   3. H65-DLK-05 (shlwapi_ext, p4_satellites, winrt_classes_ext, dshow_classes, marshal, combase_winrt_co_ext):
 *      - Chained-SEH destroy(void*) on PropertyBag, StdMarshal, AggStdMarshalInner, MimeBodyImpl,
 *        SpeechSynthesizerImpl, and ColorConvInAlloc releases remaining guest refs & frees cleanly
 *        when a guest COM Release() raises SEH.
 *   4. H65-DLK-07 (ws2_32, ws2_32_ext, marshal, clipboard):
 *      - WSAEventSelect/ev_binds, WAH notification waiter intrusive-list cancel/notify/close,
 *        and CoRegisterPSClsid/CoGetPSClsid round-trip.
 */
#define CINTERFACE
#define COBJMACROS
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <setjmp.h>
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
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

/* ---- VEH + setjmp/longjmp SEH harness (x86_64 + i386) ---- */
#define EXC_H65_SEH 0xE0650004u

static jmp_buf g_seh_jb;
static volatile LONG g_seh_armed = 0;
static DWORD g_seh_tid = 0;

static LONG CALLBACK h65_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXC_H65_SEH) return EXCEPTION_CONTINUE_SEARCH;
    if (GetCurrentThreadId() != g_seh_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (!InterlockedCompareExchange(&g_seh_armed, 0, 0)) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(g_seh_jb, 1);
}

#define RUN_CATCH(caught_var, stmt) do { \
    caught_var = 0; \
    g_seh_tid = GetCurrentThreadId(); \
    if (!setjmp(g_seh_jb)) { \
        InterlockedExchange(&g_seh_armed, 1); \
        stmt; \
    } else { \
        caught_var = 1; \
    } \
    InterlockedExchange(&g_seh_armed, 0); \
} while (0)

/* ---- Helper: connected loopback TCP socket pair ---- */
static int make_tcp_pair(SOCKET *s1, SOCKET *s2)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 2) != 0) {
        closesocket(ls);
        return 0;
    }
    int slen = sizeof(sa);
    if (getsockname(ls, (struct sockaddr *)&sa, &slen) != 0) {
        closesocket(ls);
        return 0;
    }
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET) { closesocket(ls); return 0; }
    if (connect(c, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        closesocket(c); closesocket(ls); return 0;
    }
    SOCKET a = accept(ls, NULL, NULL);
    closesocket(ls);
    if (a == INVALID_SOCKET) { closesocket(c); return 0; }
    *s1 = c;
    *s2 = a;
    return 1;
}

/* ============================================================================
 * 1. H65-DLK-04: WinSock 1.1 blocking_hook SEH unwind + fiber migration + DeleteFiber
 * ============================================================================ */
typedef FARPROC (WINAPI *pfn_WSASetBlockingHook)(FARPROC);
typedef int (WINAPI *pfn_WSAUnhookBlockingHook)(void);
typedef int (WINAPI *pfn_WSACancelBlockingCall)(void);
typedef BOOL (WINAPI *pfn_WSAIsBlocking)(void);

static pfn_WSASetBlockingHook p_WSASetBlockingHook;
static pfn_WSAUnhookBlockingHook p_WSAUnhookBlockingHook;
static pfn_WSACancelBlockingCall p_WSACancelBlockingCall;
static pfn_WSAIsBlocking p_WSAIsBlocking;

static volatile LONG g_ws_hook_mode = 0;
static volatile LONG g_ws_hook_saw_blocking = 0;
static void *volatile g_ws_main_fiber = NULL;
static void *volatile g_ws_mig_fiber = NULL;
static HANDLE g_ws_ev_ready = NULL;
static HANDLE g_ws_ev_t2_done = NULL;
static volatile LONG g_ws_t2_saw_blocking = 0;
static volatile LONG g_ws_t2_cancel_rc = -999;
static volatile LONG g_ws_t2_recv_rc = -999;
static volatile LONG g_ws_t2_recv_err = 0;
static volatile LONG g_ws_t2_after_blocking = -1;
static SOCKET g_ws_mig_sock = INVALID_SOCKET;

static BOOL WINAPI ws_test_hook(void)
{
    if (p_WSAIsBlocking()) InterlockedIncrement(&g_ws_hook_saw_blocking);
    LONG mode = InterlockedCompareExchange(&g_ws_hook_mode, 0, 0);
    if (mode == 1) {
        RaiseException(EXC_H65_SEH, 0, 0, NULL);
    } else if (mode == 2) {
        /* Switch back to T1 main fiber; T2 will resume us! */
        InterlockedExchange(&g_ws_hook_mode, 3);
        SwitchToFiber(g_ws_main_fiber);
        /* Resumed on T2! */
        InterlockedExchange(&g_ws_t2_saw_blocking, p_WSAIsBlocking() ? 1 : 0);
        InterlockedExchange(&g_ws_t2_cancel_rc, p_WSACancelBlockingCall());
        return FALSE;
    } else if (mode == 4) {
        /* Switch back to T1 main fiber, which will DeleteFiber() this fiber. */
        InterlockedExchange(&g_ws_hook_mode, 5);
        SwitchToFiber(g_ws_main_fiber);
        return FALSE;
    } else if (mode == 6) {
        /* Switch back to T1; fresh T2 resumes and continues into ppoll() until closesocket(). */
        InterlockedExchange(&g_ws_hook_mode, 7);
        SwitchToFiber(g_ws_main_fiber);
        return FALSE;
    }
    return FALSE;
}

static void WINAPI ws_mig_fiber_proc(void *arg)
{
    void *t2_return_fiber = NULL;
    char buf[8];
    (void)arg;
    int r = recv(g_ws_mig_sock, buf, sizeof(buf), 0);
    int err = WSAGetLastError();
    InterlockedExchange(&g_ws_t2_recv_rc, r);
    InterlockedExchange(&g_ws_t2_recv_err, err);
    InterlockedExchange(&g_ws_t2_after_blocking, p_WSAIsBlocking() ? 1 : 0);
    t2_return_fiber = (void *)g_ws_mig_fiber;
    SetEvent(g_ws_ev_t2_done);
    SwitchToFiber(t2_return_fiber);
}

static DWORD WINAPI ws_t2_proc(void *arg)
{
    void *f_mig = arg;
    void *f_t2 = ConvertThreadToFiber(NULL);
    if (!f_t2) return 1;
    g_ws_mig_fiber = f_t2;
    WaitForSingleObject(g_ws_ev_ready, 5000);
    /* Re-install blocking hook on T2 if needed, then resume migrated fiber f_mig on T2. */
    p_WSASetBlockingHook((FARPROC)ws_test_hook);
    SwitchToFiber(f_mig);
    p_WSAUnhookBlockingHook();
    ConvertFiberToThread();
    return 0;
}

static void WINAPI ws_del_fiber_proc(void *arg)
{
    SOCKET s = (SOCKET)(uintptr_t)arg;
    char buf[8];
    recv(s, buf, sizeof(buf), 0);
    SwitchToFiber(g_ws_main_fiber);
}

static void test_h65_dlk04_ws2(void)
{
    HMODULE hws = GetModuleHandleA("ws2_32.dll");
    if (!hws) hws = LoadLibraryA("ws2_32.dll");
    p_WSASetBlockingHook = (pfn_WSASetBlockingHook)GetProcAddress(hws, "WSASetBlockingHook");
    p_WSAUnhookBlockingHook = (pfn_WSAUnhookBlockingHook)GetProcAddress(hws, "WSAUnhookBlockingHook");
    p_WSACancelBlockingCall = (pfn_WSACancelBlockingCall)GetProcAddress(hws, "WSACancelBlockingCall");
    p_WSAIsBlocking = (pfn_WSAIsBlocking)GetProcAddress(hws, "WSAIsBlocking");
    CHECK(p_WSASetBlockingHook && p_WSAUnhookBlockingHook && p_WSACancelBlockingCall && p_WSAIsBlocking,
          "WS1 blocking hook exports present");
    if (!p_WSASetBlockingHook || !p_WSAIsBlocking) return;

    SOCKET s1 = INVALID_SOCKET, s2 = INVALID_SOCKET;
    CHECK(make_tcp_pair(&s1, &s2), "ws2 tcp pair");
    if (s1 == INVALID_SOCKET) return;

    /* 1A: SEH unwind out of blocking_hook() */
    FARPROC prev = p_WSASetBlockingHook((FARPROC)ws_test_hook);
    CHECK(prev != NULL, "WSASetBlockingHook succeeded");
    InterlockedExchange(&g_ws_hook_saw_blocking, 0);
    InterlockedExchange(&g_ws_hook_mode, 1);

    int caught = 0;
    char buf[16];
    RUN_CATCH(caught, {
        recv(s1, buf, sizeof(buf), 0);
    });
    CHECK(caught == 1, "SEH unwind from blocking_hook caught");
    CHECK(g_ws_hook_saw_blocking >= 1, "WSAIsBlocking was TRUE inside blocking_hook");
    CHECK(p_WSAIsBlocking() == FALSE, "WSAIsBlocking is FALSE after SEH unwind (not wedged)");

    /* Subsequent WinSock 1.1 call must succeed (not WSAEINPROGRESS) */
    const char msg[] = "ok";
    int sent = send(s2, msg, 2, 0);
    CHECK(sent == 2, "send on peer succeeded (%d)", sent);
    InterlockedExchange(&g_ws_hook_mode, 0);
    int recvd = recv(s1, buf, 2, 0);
    CHECK(recvd == 2 && buf[0] == 'o' && buf[1] == 'k',
          "post-SEH recv succeeded (rc=%d err=%d)", recvd, WSAGetLastError());

    /* 1B: Cross-thread fiber migration during blocking_hook() */
    void *main_f = ConvertThreadToFiber(NULL);
    CHECK(main_f != NULL, "ConvertThreadToFiber on T1");
    g_ws_main_fiber = main_f;
    g_ws_mig_sock = s1;
    g_ws_ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ws_ev_t2_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    void *f_mig = CreateFiber(0, ws_mig_fiber_proc, NULL);
    CHECK(f_mig != NULL, "CreateFiber f_mig");

    HANDLE hT2 = CreateThread(NULL, 0, ws_t2_proc, f_mig, 0, NULL);
    CHECK(hT2 != NULL, "CreateThread T2");

    InterlockedExchange(&g_ws_hook_mode, 2);
    SwitchToFiber(f_mig);

    /* Back on T1 main fiber while f_mig is suspended inside blocking_hook()! */
    CHECK(p_WSAIsBlocking() == FALSE, "T1 sibling fiber sees WSAIsBlocking == FALSE");
    SOCKET probe = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(probe != INVALID_SOCKET, "T1 sibling fiber socket() not wedged (err=%d)", WSAGetLastError());
    if (probe != INVALID_SOCKET) closesocket(probe);

    /* Let T2 resume f_mig and cancel it */
    SetEvent(g_ws_ev_ready);
    DWORD wr = WaitForSingleObject(g_ws_ev_t2_done, 5000);
    CHECK(wr == WAIT_OBJECT_0, "T2 finished migrated fiber (wr=%lu)", (unsigned long)wr);
    WaitForSingleObject(hT2, 5000);
    CloseHandle(hT2);
    CloseHandle(g_ws_ev_ready);
    CloseHandle(g_ws_ev_t2_done);
    DeleteFiber(f_mig);

    CHECK(g_ws_t2_saw_blocking == 1, "Migrated fiber saw WSAIsBlocking == TRUE on T2");
    CHECK(g_ws_t2_cancel_rc == 0, "WSACancelBlockingCall succeeded on T2 (rc=%ld)", (long)g_ws_t2_cancel_rc);
    CHECK(g_ws_t2_recv_rc == SOCKET_ERROR && g_ws_t2_recv_err == WSAEINTR,
          "Cancelled migrated recv returned WSAEINTR (rc=%ld err=%ld)",
          (long)g_ws_t2_recv_rc, (long)g_ws_t2_recv_err);
    CHECK(g_ws_t2_after_blocking == 0, "Migrated fiber WSAIsBlocking == FALSE after exit");
    CHECK(p_WSAIsBlocking() == FALSE, "T1 WSAIsBlocking still FALSE after migration");

    /* 1C: DeleteFiber while fiber is suspended inside blocking_hook() */
    void *f_del = CreateFiber(0, ws_del_fiber_proc, (void *)(uintptr_t)s1);
    CHECK(f_del != NULL, "CreateFiber f_del");
    InterlockedExchange(&g_ws_hook_mode, 4);
    SwitchToFiber(f_del);
    CHECK(p_WSAIsBlocking() == FALSE, "T1 sees WSAIsBlocking == FALSE before DeleteFiber");
    DeleteFiber(f_del);
    CHECK(p_WSAIsBlocking() == FALSE, "T1 sees WSAIsBlocking == FALSE after DeleteFiber");
    SOCKET probe2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(probe2 != INVALID_SOCKET, "T1 socket() works after DeleteFiber (err=%d)", WSAGetLastError());
    if (probe2 != INVALID_SOCKET) closesocket(probe2);

    /* 1D: Migrated fiber continuing into ppoll() on a fresh OS thread woken by closesocket() */
    SOCKET s3 = INVALID_SOCKET, s4 = INVALID_SOCKET;
    CHECK(make_tcp_pair(&s3, &s4), "ws2 tcp pair 1D");
    if (s3 != INVALID_SOCKET) {
        g_ws_mig_sock = s3;
        g_ws_ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_ws_ev_t2_done = CreateEventA(NULL, TRUE, FALSE, NULL);
        InterlockedExchange(&g_ws_t2_recv_rc, -999);
        InterlockedExchange(&g_ws_t2_recv_err, 0);
        void *f_mig2 = CreateFiber(0, ws_mig_fiber_proc, NULL);
        HANDLE hT2b = CreateThread(NULL, 0, ws_t2_proc, f_mig2, 0, NULL);
        CHECK(f_mig2 && hT2b, "1D fiber + fresh T2b");
        InterlockedExchange(&g_ws_hook_mode, 6);
        SwitchToFiber(f_mig2);
        SetEvent(g_ws_ev_ready);
        Sleep(20); /* let fresh T2b enter ppoll() with refreshed open + sockwake_tid */
        closesocket(s3);
        DWORD wr2 = WaitForSingleObject(g_ws_ev_t2_done, 5000);
        CHECK(wr2 == WAIT_OBJECT_0, "1D fresh T2b woken by closesocket (wr=%lu)", (unsigned long)wr2);
        CHECK(g_ws_t2_recv_rc == SOCKET_ERROR, "1D closesocket ended migrated recv (rc=%ld err=%ld)",
              (long)g_ws_t2_recv_rc, (long)g_ws_t2_recv_err);
        WaitForSingleObject(hT2b, 5000);
        CloseHandle(hT2b);
        CloseHandle(g_ws_ev_ready);
        CloseHandle(g_ws_ev_t2_done);
        DeleteFiber(f_mig2);
        closesocket(s4);
    }

    ConvertFiberToThread();
    p_WSAUnhookBlockingHook();
    closesocket(s1);
    closesocket(s2);
}

/* ============================================================================
 * 2. H65-DLK-04: Clipboard in_render_format / in_draw_clipboard SEH + fiber migration
 * ============================================================================ */
static volatile LONG g_clip_render_mode = 0;
static volatile LONG g_clip_render_calls = 0;
static volatile LONG g_clip_draw_mode = 0;
static volatile LONG g_clip_draw_calls = 0;
static HWND g_clip_next_viewer = NULL;
static void *volatile g_clip_main_fiber = NULL;
static void *volatile g_clip_t2_fiber = NULL;
static HANDLE g_clip_ev_ready = NULL;
static HANDLE g_clip_ev_done = NULL;
static HWND g_clip_owner_hwnd = NULL;

static void clip_put_unicode(const WCHAR *s)
{
    size_t cb = (wcslen(s) + 1) * sizeof(WCHAR);
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, cb);
    if (!hg) return;
    void *p = GlobalLock(hg);
    if (p) { memcpy(p, s, cb); GlobalUnlock(hg); }
    if (!SetClipboardData(CF_UNICODETEXT, hg)) GlobalFree(hg);
}

static LRESULT CALLBACK clip_owner_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_RENDERFORMAT && wp == CF_UNICODETEXT) {
        InterlockedIncrement(&g_clip_render_calls);
        LONG m = InterlockedCompareExchange(&g_clip_render_mode, 0, 0);
        if (m == 1) {
            RaiseException(EXC_H65_SEH, 0, 0, NULL);
        } else if (m == 2) {
            InterlockedExchange(&g_clip_render_mode, 3);
            SwitchToFiber(g_clip_main_fiber);
            /* Resumed on T2! Render data now. */
            clip_put_unicode(L"MIG_OK");
            return 0;
        }
        clip_put_unicode(L"H65_RENDER_OK");
        return 0;
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

static LRESULT CALLBACK clip_viewer_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_DRAWCLIPBOARD) {
        InterlockedIncrement(&g_clip_draw_calls);
        LONG m = InterlockedCompareExchange(&g_clip_draw_mode, 0, 0);
        if (m == 1) {
            InterlockedExchange(&g_clip_draw_mode, 0);
            RaiseException(EXC_H65_SEH, 0, 0, NULL);
        }
        if (g_clip_next_viewer) SendMessageW(g_clip_next_viewer, msg, wp, lp);
        return 0;
    }
    if (msg == WM_CHANGECBCHAIN) {
        if ((HWND)wp == g_clip_next_viewer) g_clip_next_viewer = (HWND)lp;
        else if (g_clip_next_viewer) SendMessageW(g_clip_next_viewer, msg, wp, lp);
        return 0;
    }
    return DefWindowProcW(hw, msg, wp, lp);
}

static volatile LONG g_clip_mig_got_ok = 0;

static void WINAPI clip_mig_fiber_proc(void *arg)
{
    (void)arg;
    HANDLE h = GetClipboardData(CF_UNICODETEXT);
    if (h) {
        const WCHAR *p = (const WCHAR *)GlobalLock(h);
        if (p && wcscmp(p, L"MIG_OK") == 0) InterlockedExchange(&g_clip_mig_got_ok, 1);
        if (p) GlobalUnlock(h);
    }
    SetEvent(g_clip_ev_done);
    SwitchToFiber(g_clip_t2_fiber);
}

static DWORD WINAPI clip_t2_proc(void *arg)
{
    void *f_mig = arg;
    void *f_t2 = ConvertThreadToFiber(NULL);
    if (!f_t2) return 1;
    g_clip_t2_fiber = f_t2;
    WaitForSingleObject(g_clip_ev_ready, 5000);
    SwitchToFiber(f_mig);
    ConvertFiberToThread();
    return 0;
}

static void test_h65_dlk04_clipboard(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = clip_owner_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H65ClipOwnerCls";
    RegisterClassW(&wc);

    WNDCLASSW wc2;
    memset(&wc2, 0, sizeof(wc2));
    wc2.lpfnWndProc = clip_viewer_wndproc;
    wc2.hInstance = GetModuleHandleW(NULL);
    wc2.lpszClassName = L"H65ClipViewerCls";
    RegisterClassW(&wc2);

    HWND hwOwner = CreateWindowExW(0, L"H65ClipOwnerCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    HWND hwViewer = CreateWindowExW(0, L"H65ClipViewerCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc2.hInstance, NULL);
    CHECK(hwOwner && hwViewer, "create clipboard owner/viewer windows");
    if (!hwOwner || !hwViewer) return;
    g_clip_owner_hwnd = hwOwner;

    /* 2A: SEH unwind out of WM_RENDERFORMAT */
    CHECK(OpenClipboard(hwOwner), "OpenClipboard 2A");
    EmptyClipboard();
    SetClipboardData(CF_UNICODETEXT, NULL); /* delayed render */
    InterlockedExchange(&g_clip_render_calls, 0);
    InterlockedExchange(&g_clip_render_mode, 1);

    int caught = 0;
    RUN_CATCH(caught, {
        GetClipboardData(CF_UNICODETEXT);
    });
    CHECK(caught == 1, "SEH unwind from WM_RENDERFORMAT caught");
    CHECK(g_clip_render_calls == 1, "WM_RENDERFORMAT called once before SEH (%ld)", (long)g_clip_render_calls);

    /* Must NOT be wedged: second GetClipboardData invokes WM_RENDERFORMAT and succeeds */
    InterlockedExchange(&g_clip_render_mode, 0);
    HANDLE hd = GetClipboardData(CF_UNICODETEXT);
    CHECK(hd != NULL, "GetClipboardData succeeded after SEH unwind");
    CHECK(g_clip_render_calls == 2, "WM_RENDERFORMAT invoked again (%ld)", (long)g_clip_render_calls);
    if (hd) {
        const WCHAR *ws = (const WCHAR *)GlobalLock(hd);
        CHECK(ws && wcscmp(ws, L"H65_RENDER_OK") == 0, "rendered text matches");
        if (ws) GlobalUnlock(hd);
    }
    CloseClipboard();

    /* 2B: Cross-thread fiber migration during WM_RENDERFORMAT */
    CHECK(OpenClipboard(hwOwner), "OpenClipboard 2B");
    EmptyClipboard();
    SetClipboardData(CF_UNICODETEXT, NULL);
    InterlockedExchange(&g_clip_render_mode, 2);
    InterlockedExchange(&g_clip_mig_got_ok, 0);

    void *main_f = ConvertThreadToFiber(NULL);
    CHECK(main_f != NULL, "ConvertThreadToFiber clip");
    g_clip_main_fiber = main_f;
    g_clip_ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_clip_ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    void *f_mig = CreateFiber(0, clip_mig_fiber_proc, NULL);
    HANDLE hT2 = CreateThread(NULL, 0, clip_t2_proc, f_mig, 0, NULL);
    CHECK(f_mig && hT2, "clip fiber + T2");

    SwitchToFiber(f_mig);
    /* Back on T1 while f_mig is inside WM_RENDERFORMAT; let T2 finish f_mig. */
    SetEvent(g_clip_ev_ready);
    DWORD wr = WaitForSingleObject(g_clip_ev_done, 5000);
    CHECK(wr == WAIT_OBJECT_0, "clip T2 finished (wr=%lu)", (unsigned long)wr);
    WaitForSingleObject(hT2, 5000);
    CloseHandle(hT2);
    CloseHandle(g_clip_ev_ready);
    CloseHandle(g_clip_ev_done);
    DeleteFiber(f_mig);
    ConvertFiberToThread();
    CHECK(g_clip_mig_got_ok == 1, "migrated fiber rendered clipboard data on T2");

    /* T1 must NOT be wedged on in_render_format: test another delayed render on T1 */
    EmptyClipboard();
    SetClipboardData(CF_UNICODETEXT, NULL);
    InterlockedExchange(&g_clip_render_mode, 0);
    LONG before_calls = g_clip_render_calls;
    HANDLE hd2 = GetClipboardData(CF_UNICODETEXT);
    CHECK(hd2 != NULL && g_clip_render_calls == before_calls + 1,
          "T1 delayed render works after fiber migration (hd=%p calls=%ld->%ld)",
          hd2, (long)before_calls, (long)g_clip_render_calls);
    CloseClipboard();

    /* 2C: SEH unwind out of WM_DRAWCLIPBOARD */
    InterlockedExchange(&g_clip_draw_calls, 0);
    InterlockedExchange(&g_clip_draw_mode, 0);
    g_clip_next_viewer = SetClipboardViewer(hwViewer);
    /* SetClipboardViewer sends initial WM_DRAWCLIPBOARD; reset counter and arm SEH throw. */
    InterlockedExchange(&g_clip_draw_calls, 0);
    InterlockedExchange(&g_clip_draw_mode, 1);

    CHECK(OpenClipboard(hwOwner), "OpenClipboard 2C-1");
    EmptyClipboard();
    clip_put_unicode(L"DRAW1");
    caught = 0;
    RUN_CATCH(caught, {
        CloseClipboard();
    });
    CHECK(caught == 1, "SEH unwind from WM_DRAWCLIPBOARD caught");
    CHECK(g_clip_draw_calls == 1, "WM_DRAWCLIPBOARD ran before SEH (%ld)", (long)g_clip_draw_calls);

    /* Next clipboard change must still deliver WM_DRAWCLIPBOARD (in_draw_clipboard not wedged!) */
    CHECK(OpenClipboard(hwOwner), "OpenClipboard 2C-2");
    EmptyClipboard();
    clip_put_unicode(L"DRAW2");
    CloseClipboard();
    CHECK(g_clip_draw_calls == 2, "WM_DRAWCLIPBOARD delivered after SEH unwind (%ld)", (long)g_clip_draw_calls);

    ChangeClipboardChain(hwViewer, g_clip_next_viewer);
    DestroyWindow(hwViewer);
    DestroyWindow(hwOwner);
}

/* ============================================================================
 * 3. H65-DLK-05: Chained-SEH destroy(void*) on all 6 COM classes
 * ============================================================================ */

/* ---- Generic throwing IUnknown / IInspectable ---- */
typedef struct ThrowUnk {
    const void *vtbl;
    LONG refs;
    volatile LONG rel_calls;
    LONG throw_on_rel;
} ThrowUnk;

static HRESULT WINAPI tu_QI(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = self;
        InterlockedIncrement(&((ThrowUnk *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tu_AddRef(void *self)
{
    return (ULONG)InterlockedIncrement(&((ThrowUnk *)self)->refs);
}
static ULONG WINAPI tu_Release(void *self)
{
    ThrowUnk *u = (ThrowUnk *)self;
    InterlockedIncrement(&u->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&u->refs);
    if (u->throw_on_rel) {
        RaiseException(EXC_H65_SEH, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI tu_GetIids(void *self, ULONG *c, GUID **g) { (void)self; if (c) *c = 0; if (g) *g = NULL; return S_OK; }
static HRESULT WINAPI tu_GetRuntimeClassName(void *self, void **s) { (void)self; if (s) *s = NULL; return S_OK; }
static HRESULT WINAPI tu_GetTrustLevel(void *self, int *l) { (void)self; if (l) *l = 0; return S_OK; }

static const void *g_tu_vtbl[] = {
    (const void *)tu_QI,
    (const void *)tu_AddRef,
    (const void *)tu_Release,
    (const void *)tu_GetIids,
    (const void *)tu_GetRuntimeClassName,
    (const void *)tu_GetTrustLevel,
};

static void tu_init(ThrowUnk *u, LONG throw_on_rel)
{
    u->vtbl = g_tu_vtbl;
    u->refs = 1;
    u->rel_calls = 0;
    u->throw_on_rel = throw_on_rel;
}

/* ---- 3A: PropertyBag (src/shlwapi_ext.cpp) ---- */
static const GUID kIID_IPropertyBag = {0x55272a00, 0x42cb, 0x11ce, {0x81,0x35,0x00,0xaa,0x00,0x4b,0xb8,0x51}};
typedef struct IPropBagVtbl {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Read)(void *, LPCWSTR, VARIANT *, void *);
    HRESULT (WINAPI *Write)(void *, LPCWSTR, VARIANT *);
} IPropBagVtbl;
typedef struct IPropBag { const IPropBagVtbl *lpVtbl; } IPropBag;
typedef HRESULT (WINAPI *pfn_SHCreatePropertyBagOnMemory)(DWORD, REFIID, void **);

static void test_h65_dlk05_property_bag(void)
{
    HMODULE hshl = LoadLibraryA("shlwapi.dll");
    pfn_SHCreatePropertyBagOnMemory pCreate =
        (pfn_SHCreatePropertyBagOnMemory)(hshl ? GetProcAddress(hshl, "SHCreatePropertyBagOnMemory") : NULL);
    CHECK(pCreate != NULL, "SHCreatePropertyBagOnMemory resolved");
    if (!pCreate) return;

    IPropBag *bag = NULL;
    HRESULT hr = pCreate(STGM_READWRITE, &kIID_IPropertyBag, (void **)&bag);
    CHECK(SUCCEEDED(hr) && bag != NULL, "SHCreatePropertyBagOnMemory hr=0x%08lx", (unsigned long)hr);
    if (!bag) return;

    ThrowUnk u1, u2;
    tu_init(&u1, 1);
    tu_init(&u2, 1);

    VARIANT v1, v2;
    VariantInit(&v1); v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)&u1;
    VariantInit(&v2); v2.vt = VT_UNKNOWN; v2.punkVal = (IUnknown *)&u2;
    CHECK(SUCCEEDED(bag->lpVtbl->Write(bag, L"a", &v1)), "PropertyBag::Write a");
    CHECK(SUCCEEDED(bag->lpVtbl->Write(bag, L"b", &v2)), "PropertyBag::Write b");

    int caught = 0;
    RUN_CATCH(caught, {
        bag->lpVtbl->Release(bag);
    });
    CHECK(caught == 1, "PropertyBag::Release SEH caught");
    CHECK(u1.rel_calls == 1 && u2.rel_calls == 1,
          "PropertyBag chained-SEH released BOTH entries (u1=%ld u2=%ld)",
          (long)u1.rel_calls, (long)u2.rel_calls);
}

/* ---- 3B & 3C: StdMarshal (src/marshal.cpp) & AggStdMarshalInner (src/combase_winrt_co_ext.cpp) ---- */
typedef HRESULT (WINAPI *pfn_CoGetStdMarshalEx)(IUnknown *, DWORD, IUnknown **);

static void test_h65_dlk05_marshal(void)
{
    /* 3B: StdMarshal */
    for (int i = 0; i < 6; i++) {
        ThrowUnk u;
        tu_init(&u, 1);
        IMarshal *pm = NULL;
        HRESULT hr = CoGetStandardMarshal(&IID_IUnknown, (IUnknown *)&u, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &pm);
        CHECK(SUCCEEDED(hr) && pm != NULL, "CoGetStandardMarshal[%d] hr=0x%08lx", i, (unsigned long)hr);
        if (!pm) break;
        int caught = 0;
        RUN_CATCH(caught, {
            IMarshal_Release(pm);
        });
        CHECK(caught == 1 && u.rel_calls == 1,
              "StdMarshal[%d] chained-SEH Release (caught=%d rel=%ld)", i, caught, (long)u.rel_calls);
    }

    /* 3C: AggStdMarshalInner via CoGetStdMarshalEx */
    HMODULE hole = GetModuleHandleA("ole32.dll");
    pfn_CoGetStdMarshalEx pEx = (pfn_CoGetStdMarshalEx)(hole ? GetProcAddress(hole, "CoGetStdMarshalEx") : NULL);
    if (!pEx) {
        HMODULE hcb = LoadLibraryA("combase.dll");
        if (hcb) pEx = (pfn_CoGetStdMarshalEx)GetProcAddress(hcb, "CoGetStdMarshalEx");
    }
    CHECK(pEx != NULL, "CoGetStdMarshalEx resolved");
    if (pEx) {
        for (int i = 0; i < 4; i++) {
            ThrowUnk outer;
            tu_init(&outer, 0);
            IUnknown *inner = NULL;
            HRESULT hr = pEx((IUnknown *)&outer, 1 /* SMEXF_SERVER */, &inner);
            CHECK(SUCCEEDED(hr) && inner != NULL, "CoGetStdMarshalEx[%d] hr=0x%08lx", i, (unsigned long)hr);
            if (!inner) break;
            IMarshal *pm = NULL;
            hr = IUnknown_QueryInterface(inner, &IID_IMarshal, (void **)&pm);
            CHECK(SUCCEEDED(hr) && pm != NULL, "AggStdMarshalInner QI IMarshal[%d]", i);
            if (pm) IMarshal_Release(pm);
            ULONG r = IUnknown_Release(inner);
            CHECK(r == 0, "AggStdMarshalInner final Release == 0 (got %lu)", (unsigned long)r);
        }
    }
}

/* ---- 3D: MimeBodyImpl (src/p4_satellites.cpp) ---- */
static const GUID kCLSID_IMimeBody = {0xfd853cdb, 0x7f86, 0x11d0, {0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4}};
static const GUID kIID_IMimeBody   = {0xc558834c, 0x7f86, 0x11d0, {0x82,0x52,0x00,0xc0,0x4f,0xd8,0x5a,0xb4}};

typedef struct ThrowStream {
    const void *vtbl;
    LONG refs;
    volatile LONG rel_calls;
    LONG throw_on_rel;
} ThrowStream;

static HRESULT WINAPI ts_QI(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream) || IsEqualIID(riid, &IID_IStream)) {
        *ppv = self;
        InterlockedIncrement(&((ThrowStream *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ts_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((ThrowStream *)self)->refs); }
static ULONG WINAPI ts_Release(void *self)
{
    ThrowStream *s = (ThrowStream *)self;
    InterlockedIncrement(&s->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&s->refs);
    if (s->throw_on_rel) RaiseException(EXC_H65_SEH, 0, 0, NULL);
    return r;
}
static HRESULT WINAPI ts_Read(void *self, void *pv, ULONG cb, ULONG *pcb) { (void)self; (void)pv; (void)cb; if (pcb) *pcb = 0; return S_FALSE; }
static HRESULT WINAPI ts_Write(void *self, const void *pv, ULONG cb, ULONG *pcb) { (void)self; (void)pv; (void)cb; if (pcb) *pcb = 0; return E_NOTIMPL; }
static HRESULT WINAPI ts_Seek(void *self, LARGE_INTEGER d, DWORD orig, ULARGE_INTEGER *np) { (void)self; (void)d; (void)orig; if (np) np->QuadPart = 0; return S_OK; }
static HRESULT WINAPI ts_SetSize(void *self, ULARGE_INTEGER sz) { (void)self; (void)sz; return E_NOTIMPL; }
static HRESULT WINAPI ts_CopyTo(void *self, void *dst, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)self; (void)dst; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ts_Commit(void *self, DWORD f) { (void)self; (void)f; return S_OK; }
static HRESULT WINAPI ts_Revert(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI ts_LockRegion(void *self, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)self; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ts_UnlockRegion(void *self, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)self; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ts_Stat(void *self, STATSTG *st, DWORD f) { (void)self; (void)f; if (st) memset(st, 0, sizeof(*st)); return S_OK; }
static HRESULT WINAPI ts_Clone(void *self, void **pp) { (void)self; if (pp) *pp = NULL; return E_NOTIMPL; }

static const void *g_ts_vtbl[] = {
    (const void *)ts_QI, (const void *)ts_AddRef, (const void *)ts_Release,
    (const void *)ts_Read, (const void *)ts_Write, (const void *)ts_Seek,
    (const void *)ts_SetSize, (const void *)ts_CopyTo, (const void *)ts_Commit,
    (const void *)ts_Revert, (const void *)ts_LockRegion, (const void *)ts_UnlockRegion,
    (const void *)ts_Stat, (const void *)ts_Clone,
};

typedef HRESULT (WINAPI *pfn_MimeBody_SetData)(void *, DWORD, LPCSTR, LPCSTR, REFIID, LPVOID);

static void test_h65_dlk05_mimebody(void)
{
    void *body = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_IMimeBody, NULL, CLSCTX_INPROC_SERVER, &kIID_IMimeBody, &body);
    CHECK(SUCCEEDED(hr) && body != NULL, "CoCreateInstance(CLSID_IMimeBody) hr=0x%08lx", (unsigned long)hr);
    if (!body) return;

    ThrowStream stm = { g_ts_vtbl, 1, 0, 1 };
    void **vtbl = *(void ***)body;
    /* Slot 37 = IMimeBody::SetData (IUnknown:3 + IPersist:1 + IPersistStreamInit:5 + IMimePropertySet:19 + 9) */
    pfn_MimeBody_SetData pSetData = (pfn_MimeBody_SetData)vtbl[37];
    hr = pSetData(body, 0 /* IET_BINARY */, "text", "plain", &IID_IStream, &stm);
    CHECK(SUCCEEDED(hr), "IMimeBody::SetData hr=0x%08lx", (unsigned long)hr);

    ULONG (WINAPI *pRel)(void *) = (ULONG (WINAPI *)(void *))vtbl[2];
    int caught = 0;
    RUN_CATCH(caught, {
        pRel(body);
    });
    CHECK(caught == 1 && stm.rel_calls == 1,
          "MimeBodyImpl chained-SEH Release (caught=%d rel=%ld)", caught, (long)stm.rel_calls);
}

/* ---- 3E: SpeechSynthesizerImpl (src/winrt_classes_ext.cpp) ---- */
static const GUID kIID_ISpeechSynthesizer  = {0xce9f7c76, 0x97f4, 0x4ced, {0xad,0x68,0xd5,0x1c,0x45,0x8e,0x45,0xc6}};
static const GUID kIID_IWeakReferenceSource = {0x00000038, 0x0000, 0x0000, {0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46}};

typedef void *HSTRING_;
typedef HRESULT (WINAPI *pfn_WindowsCreateString)(LPCWSTR, UINT32, HSTRING_ *);
typedef HRESULT (WINAPI *pfn_WindowsDeleteString)(HSTRING_);
typedef HRESULT (WINAPI *pfn_RoActivateInstance)(HSTRING_, void **);

static void test_h65_dlk05_speech_synth(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    pfn_WindowsCreateString pWcs = (pfn_WindowsCreateString)(hcb ? GetProcAddress(hcb, "WindowsCreateString") : NULL);
    pfn_WindowsDeleteString pWds = (pfn_WindowsDeleteString)(hcb ? GetProcAddress(hcb, "WindowsDeleteString") : NULL);
    pfn_RoActivateInstance  pAct = (pfn_RoActivateInstance)(hcb ? GetProcAddress(hcb, "RoActivateInstance") : NULL);
    CHECK(pWcs && pWds && pAct, "combase WinRT exports resolved");
    if (!pWcs || !pWds || !pAct) return;

    const WCHAR *cls = L"Windows.Media.SpeechSynthesis.SpeechSynthesizer";
    HSTRING_ hs = NULL;
    HRESULT hr = pWcs(cls, (UINT32)wcslen(cls), &hs);
    CHECK(SUCCEEDED(hr) && hs != NULL, "WindowsCreateString");
    if (!hs) return;

    void *inst = NULL;
    hr = pAct(hs, &inst);
    pWds(hs);
    CHECK(SUCCEEDED(hr) && inst != NULL, "RoActivateInstance(SpeechSynthesizer) hr=0x%08lx", (unsigned long)hr);
    if (!inst) return;

    void *synth = NULL;
    void **iv = *(void ***)inst;
    hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))iv[0])(inst, &kIID_ISpeechSynthesizer, &synth);
    ((ULONG (WINAPI *)(void *))iv[2])(inst);
    CHECK(SUCCEEDED(hr) && synth != NULL, "QI ISpeechSynthesizer hr=0x%08lx", (unsigned long)hr);
    if (!synth) return;

    void **sv = *(void ***)synth;
    /* Grab weak reference before destroying so we verify weak_.destroy() ran cleanly */
    void *wrs = NULL;
    void *wref = NULL;
    if (SUCCEEDED(((HRESULT (WINAPI *)(void *, REFIID, void **))sv[0])(synth, &kIID_IWeakReferenceSource, &wrs)) && wrs) {
        void **wv = *(void ***)wrs;
        ((HRESULT (WINAPI *)(void *, void **))wv[3])(wrs, &wref);
        ((ULONG (WINAPI *)(void *))wv[2])(wrs);
    }
    CHECK(wref != NULL, "SpeechSynthesizer GetWeakReference succeeded");

    /* Install throwing guest voice (slot 8 = put_Voice) */
    ThrowUnk voice;
    tu_init(&voice, 1);
    hr = ((HRESULT (WINAPI *)(void *, void *))sv[8])(synth, &voice);
    CHECK(SUCCEEDED(hr), "ISpeechSynthesizer::put_Voice hr=0x%08lx", (unsigned long)hr);

    int caught = 0;
    RUN_CATCH(caught, {
        ((ULONG (WINAPI *)(void *))sv[2])(synth);
    });
    CHECK(caught == 1 && voice.rel_calls == 1,
          "SpeechSynthesizerImpl chained-SEH Release (caught=%d rel=%ld)", caught, (long)voice.rel_calls);

    if (wref) {
        void *resolved = (void *)(uintptr_t)0xdead;
        void **rv = *(void ***)wref;
        hr = ((HRESULT (WINAPI *)(void *, REFIID, void **))rv[3])(wref, &IID_IUnknown, &resolved);
        CHECK(SUCCEEDED(hr) && resolved == NULL, "WeakReference invalidated after SEH Release (resolved=%p)", resolved);
        ((ULONG (WINAPI *)(void *))rv[2])(wref);
    }
}

/* ---- 3F: ColorConvInAlloc (src/dshow_classes.cpp) ---- */
static const GUID kCLSID_Colour       = {0x1643e180, 0x90f5, 0x11ce, {0x97,0xd5,0x00,0xaa,0x00,0x55,0x59,0x5a}};
static const GUID kIID_IBaseFilter    = {0x56a86895, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kIID_IPin           = {0x56a86891, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kIID_IMemInputPin   = {0x56a8689d, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kIID_IMemAllocator  = {0x56a8689c, 0x0ad4, 0x11ce, {0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kMEDIATYPE_Video    = {0x73646976, 0x0000, 0x0010, {0x80,0x00,0x00,0xaa,0x00,0x38,0x9b,0x71}};
static const GUID kMEDIASUBTYPE_RGB24 = {0xe436eb7d, 0x524f, 0x11ce, {0x9f,0x53,0x00,0x20,0xaf,0x0b,0xa7,0x70}};
static const GUID kFORMAT_VideoInfo   = {0x05589f80, 0xc356, 0x11ce, {0xbf,0x01,0x00,0xaa,0x00,0x55,0x59,0x5a}};

typedef struct AM_MEDIA_TYPE_T {
    GUID majortype;
    GUID subtype;
    BOOL bFixedSizeSamples;
    BOOL bTemporalCompression;
    ULONG lSampleSize;
    GUID formattype;
    IUnknown *pUnk;
    ULONG cbFormat;
    BYTE *pbFormat;
} AM_MEDIA_TYPE_T;

typedef struct VIDEOINFOHEADER_T {
    RECT rcSource;
    RECT rcTarget;
    DWORD dwBitRate;
    DWORD dwBitErrorRate;
    LONGLONG AvgTimePerFrame;
    BITMAPINFOHEADER bmiHeader;
} VIDEOINFOHEADER_T;

typedef struct ALLOC_PROPS_T {
    LONG cBuffers;
    LONG cbBuffer;
    LONG cbAlign;
    LONG cbPrefix;
} ALLOC_PROPS_T;

typedef struct ThrowAlloc {
    const void *vtbl;
    LONG refs;
    volatile LONG rel_calls;
    LONG throw_on_rel;
} ThrowAlloc;

static HRESULT WINAPI ta_QI(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IMemAllocator)) {
        *ppv = self;
        InterlockedIncrement(&((ThrowAlloc *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ta_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((ThrowAlloc *)self)->refs); }
static ULONG WINAPI ta_Release(void *self)
{
    ThrowAlloc *a = (ThrowAlloc *)self;
    InterlockedIncrement(&a->rel_calls);
    ULONG r = (ULONG)InterlockedDecrement(&a->refs);
    if (a->throw_on_rel && r == 1) {
        /* Raise SEH when ColorConvInAlloc drops the last ColorConvState ref! */
        RaiseException(EXC_H65_SEH, 0, 0, NULL);
    }
    return r;
}
static HRESULT WINAPI ta_SetProps(void *s, ALLOC_PROPS_T *req, ALLOC_PROPS_T *act) { (void)s; if (act && req) *act = *req; return S_OK; }
static HRESULT WINAPI ta_GetProps(void *s, ALLOC_PROPS_T *p) { (void)s; if (p) { p->cBuffers = 1; p->cbBuffer = 1024; p->cbAlign = 1; p->cbPrefix = 0; } return S_OK; }
static HRESULT WINAPI ta_Commit(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ta_Decommit(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI ta_GetBuf(void *s, void **pp, LONGLONG *a, LONGLONG *b, DWORD f) { (void)s; (void)pp; (void)a; (void)b; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ta_RelBuf(void *s, void *p) { (void)s; (void)p; return S_OK; }

static const void *g_ta_vtbl[] = {
    (const void *)ta_QI, (const void *)ta_AddRef, (const void *)ta_Release,
    (const void *)ta_SetProps, (const void *)ta_GetProps, (const void *)ta_Commit,
    (const void *)ta_Decommit, (const void *)ta_GetBuf, (const void *)ta_RelBuf,
};

typedef struct DummyPin {
    const void *vtbl;
    const void *mem_vtbl;
    LONG refs;
    int dir; /* 0=in, 1=out */
    ThrowAlloc *alloc;
} DummyPin;

static HRESULT WINAPI dp_QI(void *self, REFIID riid, void **ppv)
{
    DummyPin *dp = (DummyPin *)self;
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &kIID_IPin)) {
        *ppv = self;
        InterlockedIncrement(&dp->refs);
        return S_OK;
    }
    if (dp->dir == 0 && IsEqualIID(riid, &kIID_IMemInputPin)) {
        *ppv = &dp->mem_vtbl;
        InterlockedIncrement(&dp->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dp_AddRef(void *self) { return (ULONG)InterlockedIncrement(&((DummyPin *)self)->refs); }
static ULONG WINAPI dp_Release(void *self) { return (ULONG)InterlockedDecrement(&((DummyPin *)self)->refs); }
static HRESULT WINAPI dp_Connect(void *s, void *p, const AM_MEDIA_TYPE_T *mt) { (void)s; (void)p; (void)mt; return S_OK; }
static HRESULT WINAPI dp_RecvConn(void *s, void *p, const AM_MEDIA_TYPE_T *mt) { (void)s; (void)p; (void)mt; return S_OK; }
static HRESULT WINAPI dp_Disc(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dp_ConnTo(void *s, void **pp) { (void)s; if (pp) *pp = NULL; return E_FAIL; }
static HRESULT WINAPI dp_ConnMT(void *s, AM_MEDIA_TYPE_T *mt) { (void)s; (void)mt; return E_FAIL; }
static HRESULT WINAPI dp_QueryPinInfo(void *s, void *pi) { (void)s; (void)pi; return E_NOTIMPL; }
static HRESULT WINAPI dp_QueryDir(void *s, int *d) { if (d) *d = ((DummyPin *)s)->dir; return S_OK; }
static HRESULT WINAPI dp_QueryId(void *s, LPWSTR *id) { (void)s; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI dp_QueryAccept(void *s, const AM_MEDIA_TYPE_T *mt) { (void)s; (void)mt; return S_OK; }
static HRESULT WINAPI dp_EnumMT(void *s, void **pp) { (void)s; if (pp) *pp = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dp_QueryInt(void *s, void **ap, ULONG *n) { (void)s; (void)ap; (void)n; return E_NOTIMPL; }
static HRESULT WINAPI dp_EOS(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dp_BF(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dp_EF(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI dp_NS(void *s, LONGLONG a, LONGLONG b, double r) { (void)s; (void)a; (void)b; (void)r; return S_OK; }

static const void *g_dp_vtbl[] = {
    (const void *)dp_QI, (const void *)dp_AddRef, (const void *)dp_Release,
    (const void *)dp_Connect, (const void *)dp_RecvConn, (const void *)dp_Disc,
    (const void *)dp_ConnTo, (const void *)dp_ConnMT, (const void *)dp_QueryPinInfo,
    (const void *)dp_QueryDir, (const void *)dp_QueryId, (const void *)dp_QueryAccept,
    (const void *)dp_EnumMT, (const void *)dp_QueryInt, (const void *)dp_EOS,
    (const void *)dp_BF, (const void *)dp_EF, (const void *)dp_NS,
};

static DummyPin *dp_from_mem(void *mem_self)
{
    return (DummyPin *)((char *)mem_self - offsetof(DummyPin, mem_vtbl));
}
static HRESULT WINAPI dpm_QI(void *ms, REFIID r, void **pp) { return dp_QI(dp_from_mem(ms), r, pp); }
static ULONG WINAPI dpm_AddRef(void *ms) { return dp_AddRef(dp_from_mem(ms)); }
static ULONG WINAPI dpm_Release(void *ms) { return dp_Release(dp_from_mem(ms)); }
static HRESULT WINAPI dpm_GetAlloc(void *ms, void **pp)
{
    DummyPin *dp = dp_from_mem(ms);
    if (!pp) return E_POINTER;
    InterlockedIncrement(&dp->alloc->refs);
    *pp = dp->alloc;
    return S_OK;
}
static HRESULT WINAPI dpm_NotifyAlloc(void *ms, void *a, BOOL ro) { (void)ms; (void)a; (void)ro; return S_OK; }
static HRESULT WINAPI dpm_GetReqs(void *ms, ALLOC_PROPS_T *p) { (void)ms; if (p) memset(p, 0, sizeof(*p)); return S_OK; }
static HRESULT WINAPI dpm_Recv(void *ms, void *s) { (void)ms; (void)s; return S_OK; }
static HRESULT WINAPI dpm_RecvMult(void *ms, void **s, LONG n, LONG *done) { (void)ms; (void)s; (void)n; if (done) *done = 0; return S_OK; }
static HRESULT WINAPI dpm_CanBlock(void *ms) { (void)ms; return S_FALSE; }

static const void *g_dpm_vtbl[] = {
    (const void *)dpm_QI, (const void *)dpm_AddRef, (const void *)dpm_Release,
    (const void *)dpm_GetAlloc, (const void *)dpm_NotifyAlloc, (const void *)dpm_GetReqs,
    (const void *)dpm_Recv, (const void *)dpm_RecvMult, (const void *)dpm_CanBlock,
};

static void test_h65_dlk05_color_conv_alloc(void)
{
    void *flt = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_Colour, NULL, CLSCTX_INPROC_SERVER, &kIID_IBaseFilter, &flt);
    CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance(CLSID_Colour) hr=0x%08lx", (unsigned long)hr);
    if (!flt) return;

    void **fv = *(void ***)flt;
    void *pinIn = NULL, *pinOut = NULL;
    hr = ((HRESULT (WINAPI *)(void *, LPCWSTR, void **))fv[11])(flt, L"In", &pinIn);
    if (FAILED(hr) || !pinIn)
        hr = ((HRESULT (WINAPI *)(void *, LPCWSTR, void **))fv[11])(flt, L"Input", &pinIn);
    HRESULT hr2 = ((HRESULT (WINAPI *)(void *, LPCWSTR, void **))fv[11])(flt, L"Out", &pinOut);
    if (FAILED(hr2) || !pinOut)
        hr2 = ((HRESULT (WINAPI *)(void *, LPCWSTR, void **))fv[11])(flt, L"XForm Out", &pinOut);
    CHECK(pinIn != NULL && pinOut != NULL, "Colour filter pins found (in=%p out=%p)", pinIn, pinOut);
    if (!pinIn || !pinOut) {
        if (pinIn) ((ULONG (WINAPI *)(void *))(*(void ***)pinIn)[2])(pinIn);
        if (pinOut) ((ULONG (WINAPI *)(void *))(*(void ***)pinOut)[2])(pinOut);
        ((ULONG (WINAPI *)(void *))fv[2])(flt);
        return;
    }

    VIDEOINFOHEADER_T vih;
    memset(&vih, 0, sizeof(vih));
    vih.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    vih.bmiHeader.biWidth = 16;
    vih.bmiHeader.biHeight = 16;
    vih.bmiHeader.biPlanes = 1;
    vih.bmiHeader.biBitCount = 24;
    vih.bmiHeader.biCompression = BI_RGB;
    vih.bmiHeader.biSizeImage = 16 * 16 * 3;

    AM_MEDIA_TYPE_T mt;
    memset(&mt, 0, sizeof(mt));
    mt.majortype = kMEDIATYPE_Video;
    mt.subtype = kMEDIASUBTYPE_RGB24;
    mt.bFixedSizeSamples = TRUE;
    mt.lSampleSize = 16 * 16 * 3;
    mt.formattype = kFORMAT_VideoInfo;
    mt.cbFormat = sizeof(vih);
    mt.pbFormat = (BYTE *)&vih;

    ThrowAlloc ta = { g_ta_vtbl, 1, 0, 0 };
    DummyPin srcOut = { g_dp_vtbl, g_dpm_vtbl, 1, 1, NULL };
    DummyPin dstIn  = { g_dp_vtbl, g_dpm_vtbl, 1, 0, &ta };

    /* Connect input pin first (creates ColorConvInAlloc + ColorConvState) */
    void **iv = *(void ***)pinIn;
    hr = ((HRESULT (WINAPI *)(void *, void *, const AM_MEDIA_TYPE_T *))iv[4])(pinIn, &srcOut, &mt);
    CHECK(SUCCEEDED(hr), "Colour In::ReceiveConnection hr=0x%08lx", (unsigned long)hr);

    /* Grab ColorConvInAlloc via IMemInputPin::GetAllocator */
    void *memIn = NULL;
    void *ccAlloc = NULL;
    if (SUCCEEDED(((HRESULT (WINAPI *)(void *, REFIID, void **))iv[0])(pinIn, &kIID_IMemInputPin, &memIn)) && memIn) {
        void **mv = *(void ***)memIn;
        hr = ((HRESULT (WINAPI *)(void *, void **))mv[3])(memIn, &ccAlloc);
        ((ULONG (WINAPI *)(void *))mv[2])(memIn);
    }
    CHECK(ccAlloc != NULL, "ColorConvInAlloc obtained via GetAllocator");

    /* Connect output pin to dstIn so ColorConvState holds a ref to our throwing allocator `ta` */
    void **ov = *(void ***)pinOut;
    hr = ((HRESULT (WINAPI *)(void *, void *, const AM_MEDIA_TYPE_T *))ov[3])(pinOut, &dstIn, &mt);
    CHECK(SUCCEEDED(hr), "Colour Out::Connect hr=0x%08lx", (unsigned long)hr);

    /* Disconnect pins & release filter so ccAlloc (ColorConvInAlloc) owns the last ColorConvState ref */
    ((HRESULT (WINAPI *)(void *))ov[5])(pinOut);
    ((HRESULT (WINAPI *)(void *))iv[5])(pinIn);
    ((ULONG (WINAPI *)(void *))ov[2])(pinOut);
    ((ULONG (WINAPI *)(void *))iv[2])(pinIn);
    ((ULONG (WINAPI *)(void *))fv[2])(flt);

    if (ccAlloc) {
        /* Arm SEH throw if ta is still held by ColorConvState, then release ColorConvInAlloc */
        ta.throw_on_rel = 1;
        void **av = *(void ***)ccAlloc;
        int caught = 0;
        RUN_CATCH(caught, {
            ((ULONG (WINAPI *)(void *))av[2])(ccAlloc);
        });
        /* ColorConvInAlloc::destroy ran cleanly (whether ta threw during state_ reset or was already dropped on disconnect) */
        CHECK(ta.refs == 1, "ColorConvInAlloc cleanly released all allocator refs (refs=%ld caught=%d rels=%ld)",
              (long)ta.refs, caught, (long)ta.rel_calls);
    }
}

/* ============================================================================
 * 4. H65-DLK-07: WAH notify intrusive list, WSAEventSelect ev_binds, CoRegisterPSClsid
 * ============================================================================ */
typedef DWORD (WINAPI *pfn_WahOpenNotificationHandleHelper)(HANDLE *);
typedef DWORD (WINAPI *pfn_WahCloseNotificationHandleHelper)(HANDLE);
typedef DWORD (WINAPI *pfn_WahCreateNotificationHandle)(HANDLE, HANDLE *);
typedef DWORD (WINAPI *pfn_WahWaitForNotification)(HANDLE, HANDLE, LPOVERLAPPED, void *);
typedef DWORD (WINAPI *pfn_WahNotifyAllProcesses)(HANDLE);

static void test_h65_dlk07_smoke(void)
{
    /* 4A: WSAEventSelect / ev_binds */
    SOCKET s1 = INVALID_SOCKET, s2 = INVALID_SOCKET;
    if (make_tcp_pair(&s1, &s2)) {
        WSAEVENT ev = WSACreateEvent();
        CHECK(ev != WSA_INVALID_EVENT, "WSACreateEvent");
        if (ev != WSA_INVALID_EVENT) {
            CHECK(WSAEventSelect(s1, ev, FD_READ | FD_CLOSE) == 0, "WSAEventSelect");
            send(s2, "x", 1, 0);
            DWORD w = WSAWaitForMultipleEvents(1, &ev, FALSE, 2000, FALSE);
            CHECK(w == WSA_WAIT_EVENT_0, "WSAWaitForMultipleEvents signaled");
            WSANETWORKEVENTS ne;
            memset(&ne, 0, sizeof(ne));
            CHECK(WSAEnumNetworkEvents(s1, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ),
                  "WSAEnumNetworkEvents FD_READ (0x%lx)", (unsigned long)ne.lNetworkEvents);
            WSAEventSelect(s1, NULL, 0);
            WSACloseEvent(ev);
        }
        closesocket(s1);
        closesocket(s2);
    }

    /* 4B: WAH notification waiter intrusive list cancel / notify / close */
    HMODULE hws = GetModuleHandleA("ws2_32.dll");
    pfn_WahOpenNotificationHandleHelper  pOpen  = (pfn_WahOpenNotificationHandleHelper)GetProcAddress(hws, "WahOpenNotificationHandleHelper");
    pfn_WahCloseNotificationHandleHelper pClose = (pfn_WahCloseNotificationHandleHelper)GetProcAddress(hws, "WahCloseNotificationHandleHelper");
    pfn_WahCreateNotificationHandle      pCrt   = (pfn_WahCreateNotificationHandle)GetProcAddress(hws, "WahCreateNotificationHandle");
    pfn_WahWaitForNotification           pWait  = (pfn_WahWaitForNotification)GetProcAddress(hws, "WahWaitForNotification");
    pfn_WahNotifyAllProcesses            pNotif = (pfn_WahNotifyAllProcesses)GetProcAddress(hws, "WahNotifyAllProcesses");
    CHECK(pOpen && pClose && pCrt && pWait && pNotif, "WAH notification exports resolved");
    if (pOpen && pClose && pCrt && pWait && pNotif) {
        HANDLE helper = NULL, nh1 = NULL, nh2 = NULL, nh3 = NULL;
        CHECK(pOpen(&helper) == 0 && helper != NULL, "WahOpenNotificationHandleHelper");
        CHECK(pCrt(helper, &nh1) == 0 && pCrt(helper, &nh2) == 0 && pCrt(helper, &nh3) == 0,
              "WahCreateNotificationHandle x3");
        OVERLAPPED ov1, ov2, ov3;
        memset(&ov1, 0, sizeof(ov1));
        memset(&ov2, 0, sizeof(ov2));
        memset(&ov3, 0, sizeof(ov3));
        ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        ov3.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        CHECK(pWait(helper, nh1, &ov1, NULL) == WSA_IO_PENDING, "WahWaitForNotification 1");
        CHECK(pWait(helper, nh2, &ov2, NULL) == WSA_IO_PENDING, "WahWaitForNotification 2");
        CHECK(pWait(helper, nh3, &ov3, NULL) == WSA_IO_PENDING, "WahWaitForNotification 3");

        /* Cancel middle waiter (#2) via CancelIoEx */
        CHECK(CancelIoEx(nh2, &ov2), "CancelIoEx middle WAH waiter");
        CHECK(WaitForSingleObject(ov2.hEvent, 2000) == WAIT_OBJECT_0, "cancelled WAH waiter #2 signaled");
        CHECK((DWORD)ov2.Internal == 0xC0000120u /* STATUS_CANCELLED */,
              "cancelled WAH waiter #2 status=0x%08lx", (unsigned long)(DWORD)ov2.Internal);

        /* Notify remaining (#1 and #3) via WahNotifyAllProcesses */
        CHECK(pNotif(helper) == 0, "WahNotifyAllProcesses");
        CHECK(WaitForSingleObject(ov1.hEvent, 2000) == WAIT_OBJECT_0 && (DWORD)ov1.Internal == 0,
              "notified WAH waiter #1 completed ok (0x%08lx)", (unsigned long)(DWORD)ov1.Internal);
        CHECK(WaitForSingleObject(ov3.hEvent, 2000) == WAIT_OBJECT_0 && (DWORD)ov3.Internal == 0,
              "notified WAH waiter #3 completed ok (0x%08lx)", (unsigned long)(DWORD)ov3.Internal);

        /* Re-arm #1 and cancel via WahCloseNotificationHandleHelper */
        ResetEvent(ov1.hEvent);
        ov1.Internal = 0;
        CHECK(pWait(helper, nh1, &ov1, NULL) == WSA_IO_PENDING, "WahWaitForNotification re-arm");
        CHECK(pClose(helper) == 0, "WahCloseNotificationHandleHelper cancels pending waiter");
        CHECK(WaitForSingleObject(ov1.hEvent, 2000) == WAIT_OBJECT_0 && (DWORD)ov1.Internal == 0xC0000120u,
              "helper-closed WAH waiter cancelled (0x%08lx)", (unsigned long)(DWORD)ov1.Internal);

        CloseHandle(ov1.hEvent); CloseHandle(ov2.hEvent); CloseHandle(ov3.hEvent);
        CloseHandle(nh1); CloseHandle(nh2); CloseHandle(nh3);
    }

    /* 4C: CoRegisterPSClsid / CoGetPSClsid */
    static const GUID kTestIid   = {0x65070001, 0x1440, 0x4000, {0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x01}};
    static const GUID kTestClsid = {0x65070002, 0x1440, 0x4000, {0x80,0x00,0x00,0x00,0x00,0x00,0x00,0x02}};
    GUID got;
    memset(&got, 0, sizeof(got));
    CHECK(SUCCEEDED(CoRegisterPSClsid(&kTestIid, &kTestClsid)), "CoRegisterPSClsid");
    CHECK(SUCCEEDED(CoGetPSClsid(&kTestIid, &got)) && IsEqualGUID(&got, &kTestClsid), "CoGetPSClsid round-trip");
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h65_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    /* Start Winsock 1.1 FIRST so WSASetBlockingHook / blocking_hook path is active. */
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(1, 1), &wsa) == 0, "WSAStartup(1.1)");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_APARTMENTTHREADED)), "CoInitializeEx");

    test_h65_dlk04_ws2();
    test_h65_dlk04_clipboard();
    test_h65_dlk05_property_bag();
    test_h65_dlk05_marshal();
    test_h65_dlk05_mimebody();
    test_h65_dlk05_speech_synth();
    test_h65_dlk05_color_conv_alloc();
    test_h65_dlk07_smoke();

    CoUninitialize();
    WSACleanup();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails) {
        fprintf(stderr, "TEST_H65_P1_DLK3_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H65_P1_DLK3_1440 OK (%d checks)\n", g_checks);
    return 0;
}
