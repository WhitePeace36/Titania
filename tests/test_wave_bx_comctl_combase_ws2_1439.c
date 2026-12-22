/*
 * Wave BX (1439) dual-arch regression test:
 *   1. comctl32 UpDown WM_LBUTTONUP Win11 message order: EM_SETSEL (WM_CTLCOLOREDIT)
 *      must precede WM_VSCROLL/WM_HSCROLL SB_ENDSCROLL for both vertical and horizontal
 *      controls; UDM_GETRANGE32 and UDM_GETPOS32 probe optional output pointers safely.
 *   2. ws2_32 SO_REUSEADDR / SO_EXCLUSIVEADDRUSE Win11 parity:
 *      - SO_EXCLUSIVEADDRUSE Specific + SO_REUSEADDR Wildcard -> WSAEACCES (UDP & TCP)
 *      - Default/SO_REUSEADDR Wildcard + SO_EXCLUSIVEADDRUSE Specific -> success (UDP & TCP)
 *      - SO_EXCLUSIVEADDRUSE Specific + Default Wildcard -> success (UDP & TCP) + packet routing
 *      - Cross-process UDP SO_EXCLUSIVEADDRUSE preserved after in-process wildcard+specific retry
 *      - UDP closesocket() + immediate SO_REUSEADDR bind() stress (teardown order)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <commctrl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef SO_EXCLUSIVEADDRUSE
#define SO_EXCLUSIVEADDRUSE ((int)(~SO_REUSEADDR))
#endif

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. comctl32 UpDown WM_LBUTTONUP ordering & pointer probing ---- */

typedef struct {
    UINT msg;
    WPARAM wp;
} RecMsg;

static RecMsg g_msgs[64];
static int g_msg_count = 0;
static BOOL g_recording = FALSE;

static LRESULT CALLBACK ud_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (g_recording && g_msg_count < 64) {
        if (msg == WM_CTLCOLOREDIT || msg == WM_VSCROLL || msg == WM_HSCROLL) {
            g_msgs[g_msg_count].msg = msg;
            g_msgs[g_msg_count].wp = wp;
            g_msg_count++;
        }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void check_updown_click_order(HWND parent, HWND edit, DWORD extra_style, UINT scroll_msg, const char *label)
{
    HWND ud = CreateWindowExW(0, UPDOWN_CLASSW, NULL,
                              WS_CHILD | WS_VISIBLE | UDS_ALIGNRIGHT | UDS_SETBUDDYINT | extra_style,
                              0, 0, 20, 40, parent, (HMENU)101, GetModuleHandleW(NULL), NULL);
    CHECK(ud != NULL, "%s: CreateWindowExW updown failed", label);
    if (!ud) return;

    SendMessageW(ud, UDM_SETBUDDY, (WPARAM)edit, 0);
    SendMessageW(ud, UDM_SETRANGE32, 0, 100);
    SendMessageW(ud, UDM_SETPOS32, 0, 50);
    SetFocus(ud);

    RECT rc;
    GetClientRect(ud, &rc);
    int x = (extra_style & UDS_HORZ) ? (rc.left + (rc.right - rc.left) * 3 / 4) : (rc.left + (rc.right - rc.left) / 2);
    int y = (extra_style & UDS_HORZ) ? (rc.top + (rc.bottom - rc.top) / 2) : (rc.top + (rc.bottom - rc.top) / 4);

    g_msg_count = 0;
    g_recording = TRUE;
    SendMessageW(ud, WM_LBUTTONDOWN, 0, MAKELPARAM(x, y));
    SendMessageW(ud, WM_LBUTTONUP, 0, MAKELPARAM(x, y));
    g_recording = FALSE;

    int idx_thumb = -1, idx_ctl = -1, idx_end = -1, ctl_after_end = 0;
    for (int i = 0; i < g_msg_count; i++) {
        if (g_msgs[i].msg == scroll_msg && LOWORD(g_msgs[i].wp) == SB_THUMBPOSITION && idx_thumb < 0)
            idx_thumb = i;
        else if (g_msgs[i].msg == scroll_msg && LOWORD(g_msgs[i].wp) == SB_ENDSCROLL && idx_end < 0)
            idx_end = i;
        else if (g_msgs[i].msg == WM_CTLCOLOREDIT) {
            if (idx_thumb >= 0 && idx_end < 0) idx_ctl = i;
            if (idx_end >= 0) ctl_after_end++;
        }
    }
    CHECK(idx_thumb >= 0 && idx_end > idx_thumb, "%s: missing scroll msgs (thumb=%d end=%d cnt=%d)",
          label, idx_thumb, idx_end, g_msg_count);
    CHECK(idx_ctl > idx_thumb && idx_ctl < idx_end, "%s: WM_CTLCOLOREDIT must arrive between SB_THUMBPOSITION and SB_ENDSCROLL (thumb=%d ctl=%d end=%d)",
          label, idx_thumb, idx_ctl, idx_end);
    CHECK(ctl_after_end == 0, "%s: unexpected %d WM_CTLCOLOREDIT after SB_ENDSCROLL", label, ctl_after_end);

    /* Probe UDM_GETRANGE32 & UDM_GETPOS32 with valid and PAGE_NOACCESS pointers */
    int lo = -1, hi = -1;
    SendMessageW(ud, UDM_GETRANGE32, (WPARAM)&lo, (LPARAM)&hi);
    CHECK(lo == 0 && hi == 100, "%s: UDM_GETRANGE32 got (%d,%d)", label, lo, hi);

    BOOL pos_err = TRUE;
    LRESULT pos = SendMessageW(ud, UDM_GETPOS32, 0, (LPARAM)&pos_err);
    CHECK(pos == 51 && !pos_err, "%s: UDM_GETPOS32 got pos=%ld err=%d", label, (long)pos, (int)pos_err);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "%s: VirtualAlloc PAGE_NOACCESS", label);
    if (noacc) {
        SendMessageW(ud, UDM_GETRANGE32, (WPARAM)noacc, (LPARAM)noacc);
        LRESULT p2 = SendMessageW(ud, UDM_GETPOS32, 0, (LPARAM)noacc);
        CHECK(p2 == 51, "%s: UDM_GETPOS32 with bad err ptr got %ld", label, (long)p2);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }

    DestroyWindow(ud);
}

static void test_updown(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_UPDOWN_CLASS };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = ud_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"WaveBxUdParent";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"WaveBxUdParent", L"p", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  10, 10, 300, 200, NULL, NULL, wc.hInstance, NULL);
    HWND edit = CreateWindowExW(0, L"Edit", L"50", WS_CHILD | WS_VISIBLE | WS_BORDER,
                                10, 10, 100, 30, parent, (HMENU)100, wc.hInstance, NULL);
    CHECK(parent != NULL && edit != NULL, "create updown parent/edit");
    if (parent && edit) {
        check_updown_click_order(parent, edit, 0, WM_VSCROLL, "updown-vert");
        check_updown_click_order(parent, edit, UDS_HORZ, WM_HSCROLL, "updown-horz");
    }
    if (parent) DestroyWindow(parent);
}

/* ---- 2. ws2_32 SO_REUSEADDR / SO_EXCLUSIVEADDRUSE UDP & TCP matrix ---- */

static int run_child_udp_excl(int port)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return 2;

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons((unsigned short)port);

    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s == INVALID_SOCKET) return 3;
    int one = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    int rc = bind(s, (struct sockaddr *)&a, sizeof(a));
    int err = WSAGetLastError();
    closesocket(s);
    WSACleanup();
    if (rc != SOCKET_ERROR) {
        fprintf(stderr, "child-udp: SO_REUSEADDR bind unexpectedly succeeded on port %d\n", port);
        return 4;
    }
    if (err != WSAEACCES) {
        fprintf(stderr, "child-udp: SO_REUSEADDR bind err=%d (want WSAEACCES)\n", err);
        return 5;
    }
    return 0;
}

static void check_reuse_excl_matrix(int sock_type, int proto, const char *self_exe, const char *tag)
{
    int one = 1;
    struct sockaddr_in any_a, lo_a;
    memset(&any_a, 0, sizeof(any_a));
    any_a.sin_family = AF_INET;
    any_a.sin_addr.s_addr = htonl(INADDR_ANY);
    memset(&lo_a, 0, sizeof(lo_a));
    lo_a.sin_family = AF_INET;
    lo_a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    /* A. SO_EXCLUSIVEADDRUSE Specific + SO_REUSEADDR Wildcard -> WSAEACCES */
    {
        SOCKET s1 = socket(AF_INET, sock_type, proto);
        CHECK(setsockopt(s1, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one)) == 0, "%s A setsockopt s1", tag);
        lo_a.sin_port = 0;
        CHECK(bind(s1, (struct sockaddr *)&lo_a, sizeof(lo_a)) == 0, "%s A bind s1", tag);
        int alen = sizeof(lo_a);
        getsockname(s1, (struct sockaddr *)&lo_a, &alen);
        any_a.sin_port = lo_a.sin_port;

        SOCKET s2 = socket(AF_INET, sock_type, proto);
        CHECK(setsockopt(s2, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one)) == 0, "%s A setsockopt s2", tag);
        int rc = bind(s2, (struct sockaddr *)&any_a, sizeof(any_a));
        int err = WSAGetLastError();
        CHECK(rc == SOCKET_ERROR && err == WSAEACCES, "%s A excl-spec + reuse-wild rc=%d err=%d (want WSAEACCES)", tag, rc, err);
        closesocket(s2);
        closesocket(s1);
    }

    /* B. SO_EXCLUSIVEADDRUSE Specific + Default Wildcard -> success */
    {
        SOCKET s1 = socket(AF_INET, sock_type, proto);
        setsockopt(s1, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one));
        lo_a.sin_port = 0;
        CHECK(bind(s1, (struct sockaddr *)&lo_a, sizeof(lo_a)) == 0, "%s B bind s1", tag);
        int alen = sizeof(lo_a);
        getsockname(s1, (struct sockaddr *)&lo_a, &alen);
        any_a.sin_port = lo_a.sin_port;

        SOCKET s2 = socket(AF_INET, sock_type, proto);
        int rc = bind(s2, (struct sockaddr *)&any_a, sizeof(any_a));
        CHECK(rc == 0, "%s B excl-spec + default-wild rc=%d err=%d", tag, rc, WSAGetLastError());

        if (sock_type == SOCK_DGRAM && rc == 0) {
            /* Packet sent to 127.0.0.1:P must route to specific socket s1 */
            SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            DWORD rto = 500;
            setsockopt(s1, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));
            CHECK(sendto(tx, "PING", 4, 0, (struct sockaddr *)&lo_a, sizeof(lo_a)) == 4, "%s B sendto", tag);
            char rx[16] = {0};
            int n = recv(s1, rx, sizeof(rx), 0);
            CHECK(n == 4 && memcmp(rx, "PING", 4) == 0, "%s B recv on specific sock got n=%d", tag, n);
            closesocket(tx);
        }
        closesocket(s2);
        closesocket(s1);
    }

    /* C. Default Wildcard + SO_EXCLUSIVEADDRUSE Specific -> success, and cross-proc exclusivity kept! */
    {
        SOCKET s1 = socket(AF_INET, sock_type, proto);
        any_a.sin_port = 0;
        CHECK(bind(s1, (struct sockaddr *)&any_a, sizeof(any_a)) == 0, "%s C bind s1", tag);
        int alen = sizeof(any_a);
        getsockname(s1, (struct sockaddr *)&any_a, &alen);
        lo_a.sin_port = any_a.sin_port;

        SOCKET s2 = socket(AF_INET, sock_type, proto);
        setsockopt(s2, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one));
        int rc = bind(s2, (struct sockaddr *)&lo_a, sizeof(lo_a));
        CHECK(rc == 0, "%s C default-wild + excl-spec rc=%d err=%d", tag, rc, WSAGetLastError());

        /* Same-process 3rd socket with SO_REUSEADDR on 127.0.0.1:P must fail with WSAEACCES */
        SOCKET s3 = socket(AF_INET, sock_type, proto);
        setsockopt(s3, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
        int rc3 = bind(s3, (struct sockaddr *)&lo_a, sizeof(lo_a));
        int e3 = WSAGetLastError();
        CHECK(rc3 == SOCKET_ERROR && e3 == WSAEACCES, "%s C in-proc reuse over excl-spec rc=%d err=%d", tag, rc3, e3);
        closesocket(s3);

        /* For UDP, verify child process cannot steal 127.0.0.1:P via SO_REUSEADDR (kernel SO_REUSEADDR restored to 0) */
        if (sock_type == SOCK_DGRAM && rc == 0 && self_exe) {
            char cmd[1024];
            snprintf(cmd, sizeof(cmd), "\"%s\" --child-udp %d", self_exe, (int)ntohs(lo_a.sin_port));
            STARTUPINFOA si;
            PROCESS_INFORMATION pi;
            memset(&si, 0, sizeof(si));
            memset(&pi, 0, sizeof(pi));
            si.cb = sizeof(si);
            BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
            CHECK(spawned, "%s C spawn child-udp", tag);
            if (spawned) {
                CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "%s C child-udp wait", tag);
                DWORD ec = 99;
                GetExitCodeProcess(pi.hProcess, &ec);
                CHECK(ec == 0, "%s C child-udp cross-process UDP exclusivity exit=%lu", tag, (unsigned long)ec);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
            }
        }
        closesocket(s2);
        closesocket(s1);
    }

    /* D. SO_REUSEADDR Wildcard + SO_EXCLUSIVEADDRUSE Specific -> success (UDP) */
    if (sock_type == SOCK_DGRAM) {
        SOCKET s1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        setsockopt(s1, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
        any_a.sin_port = 0;
        CHECK(bind(s1, (struct sockaddr *)&any_a, sizeof(any_a)) == 0, "%s D bind s1", tag);
        int alen = sizeof(any_a);
        getsockname(s1, (struct sockaddr *)&any_a, &alen);
        lo_a.sin_port = any_a.sin_port;

        SOCKET s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        setsockopt(s2, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one));
        int rc = bind(s2, (struct sockaddr *)&lo_a, sizeof(lo_a));
        CHECK(rc == 0, "%s D reuse-wild + excl-spec rc=%d err=%d", tag, rc, WSAGetLastError());
        closesocket(s2);
        closesocket(s1);
    }
}

static void test_udp_close_rebind_stress(void)
{
    int one = 1;
    struct sockaddr_in lo;
    memset(&lo, 0, sizeof(lo));
    lo.sin_family = AF_INET;
    lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    for (int i = 0; i < 100; i++) {
        SOCKET s1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        lo.sin_port = 0;
        CHECK(bind(s1, (struct sockaddr *)&lo, sizeof(lo)) == 0, "stress bind s1 iter=%d", i);
        int alen = sizeof(lo);
        getsockname(s1, (struct sockaddr *)&lo, &alen);
        closesocket(s1);

        SOCKET s2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        setsockopt(s2, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
        int rc = bind(s2, (struct sockaddr *)&lo, sizeof(lo));
        CHECK(rc == 0, "stress rebind s2 iter=%d err=%d", i, WSAGetLastError());
        closesocket(s2);
        if (rc != 0) break;
    }
}

/* Multithreaded stress test for review-bx #203: concurrent closesocket() on UDP wildcard peers
 * while another thread runs overlapping specific bind() retries and a 3rd thread churns fresh
 * sockets (reusing fd numbers), verifying no deadlock, fd option corruption, or unexpected error. */
typedef struct {
    unsigned short port;
    volatile LONG stop;
    volatile LONG fails;
} MtBindStressCtx;

static DWORD WINAPI mt_wild_churn_thread(void *arg)
{
    MtBindStressCtx *ctx = (MtBindStressCtx *)arg;
    struct sockaddr_in any_a;
    memset(&any_a, 0, sizeof(any_a));
    any_a.sin_family = AF_INET;
    any_a.sin_addr.s_addr = htonl(INADDR_ANY);
    any_a.sin_port = htons(ctx->port);

    for (int i = 0; i < 250 && !InterlockedCompareExchange(&ctx->stop, 0, 0); i++) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) { InterlockedIncrement(&ctx->fails); break; }
        int rc = bind(s, (struct sockaddr *)&any_a, sizeof(any_a));
        if (rc != 0 && WSAGetLastError() != WSAEADDRINUSE) {
            fprintf(stderr, "mt_wild: unexpected bind err=%d iter=%d\n", WSAGetLastError(), i);
            InterlockedIncrement(&ctx->fails);
        }
        closesocket(s);
    }
    return 0;
}

static DWORD WINAPI mt_spec_retry_thread(void *arg)
{
    MtBindStressCtx *ctx = (MtBindStressCtx *)arg;
    struct sockaddr_in lo_a;
    memset(&lo_a, 0, sizeof(lo_a));
    lo_a.sin_family = AF_INET;
    lo_a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lo_a.sin_port = htons(ctx->port);
    int one = 1;

    for (int i = 0; i < 250 && !InterlockedCompareExchange(&ctx->stop, 0, 0); i++) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) { InterlockedIncrement(&ctx->fails); break; }
        setsockopt(s, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof(one));
        int rc = bind(s, (struct sockaddr *)&lo_a, sizeof(lo_a));
        if (rc != 0 && WSAGetLastError() != WSAEADDRINUSE) {
            fprintf(stderr, "mt_spec: unexpected bind err=%d iter=%d\n", WSAGetLastError(), i);
            InterlockedIncrement(&ctx->fails);
        }
        int ru = -1, rl = sizeof(ru);
        if (getsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char *)&ru, &rl) != 0 || ru != 0) {
            fprintf(stderr, "mt_spec: SO_REUSEADDR corrupted (%d) iter=%d\n", ru, i);
            InterlockedIncrement(&ctx->fails);
        }
        closesocket(s);
    }
    return 0;
}

static DWORD WINAPI mt_fd_reuse_guard_thread(void *arg)
{
    MtBindStressCtx *ctx = (MtBindStressCtx *)arg;
    struct sockaddr_in ep;
    memset(&ep, 0, sizeof(ep));
    ep.sin_family = AF_INET;
    ep.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int one = 1;

    for (int i = 0; i < 200 && !InterlockedCompareExchange(&ctx->stop, 0, 0); i++) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (s == INVALID_SOCKET) { InterlockedIncrement(&ctx->fails); break; }
        ep.sin_port = 0;
        if (bind(s, (struct sockaddr *)&ep, sizeof(ep)) != 0) {
            fprintf(stderr, "mt_guard: bind ephemeral err=%d iter=%d\n", WSAGetLastError(), i);
            InterlockedIncrement(&ctx->fails);
            closesocket(s);
            break;
        }
        int alen = sizeof(ep);
        getsockname(s, (struct sockaddr *)&ep, &alen);
        /* Verify no unpinned peer-retry corrupted this freshly opened socket's SO_REUSEADDR */
        int ru = -1, rl = sizeof(ru);
        if (getsockopt(s, SOL_SOCKET, SO_REUSEADDR, (char *)&ru, &rl) != 0 || ru != 0) {
            fprintf(stderr, "mt_guard: fresh sock SO_REUSEADDR corrupted (%d) iter=%d\n", ru, i);
            InterlockedIncrement(&ctx->fails);
        }
        SOCKET probe = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        setsockopt(probe, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
        if (bind(probe, (struct sockaddr *)&ep, sizeof(ep)) != SOCKET_ERROR || WSAGetLastError() != WSAEACCES) {
            fprintf(stderr, "mt_guard: SO_REUSEADDR stole default sock err=%d iter=%d\n", WSAGetLastError(), i);
            InterlockedIncrement(&ctx->fails);
        }
        closesocket(probe);
        closesocket(s);

        /* Also churn an AF_UNIX socket (where getsockopt(SO_REUSEADDR) queries the live kernel fd
         * directly) to catch any unpinned setsockopt(pfd, SO_REUSEADDR, 1) on a recycled fd number. */
        SOCKET u = socket(AF_UNIX, SOCK_STREAM, 0);
        if (u != INVALID_SOCKET) {
            int uru = -1, url = sizeof(uru);
            SwitchToThread();
            if (getsockopt(u, SOL_SOCKET, SO_REUSEADDR, (char *)&uru, &url) != 0 || uru != 0) {
                fprintf(stderr, "mt_guard: recycled AF_UNIX kernel fd SO_REUSEADDR corrupted (%d) iter=%d\n", uru, i);
                InterlockedIncrement(&ctx->fails);
            }
            closesocket(u);
        }
    }
    return 0;
}

static void test_udp_mt_peer_pin_stress(void)
{
    SOCKET tmp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(tmp, (struct sockaddr *)&a, sizeof(a)) == 0, "mt stress reserve port");
    int alen = sizeof(a);
    getsockname(tmp, (struct sockaddr *)&a, &alen);
    unsigned short port = ntohs(a.sin_port);
    closesocket(tmp);

    MtBindStressCtx ctx;
    ctx.port = port;
    ctx.stop = 0;
    ctx.fails = 0;

    HANDLE th[3];
    th[0] = CreateThread(NULL, 0, mt_wild_churn_thread, &ctx, 0, NULL);
    th[1] = CreateThread(NULL, 0, mt_spec_retry_thread, &ctx, 0, NULL);
    th[2] = CreateThread(NULL, 0, mt_fd_reuse_guard_thread, &ctx, 0, NULL);
    CHECK(th[0] && th[1] && th[2], "mt stress create threads");
    DWORD wr = WaitForMultipleObjects(3, th, TRUE, 15000);
    InterlockedExchange(&ctx.stop, 1);
    if (wr != WAIT_OBJECT_0) WaitForMultipleObjects(3, th, TRUE, 5000);
    for (int i = 0; i < 3; i++) if (th[i]) CloseHandle(th[i]);
    CHECK(wr == WAIT_OBJECT_0, "mt stress threads completed without deadlock (wr=%lu)", (unsigned long)wr);
    CHECK(ctx.fails == 0, "mt stress failures=%ld", (long)ctx.fails);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--child-udp") == 0)
        return run_child_udp_excl(atoi(argv[2]));

    char self_exe[MAX_PATH];
    GetModuleFileNameA(NULL, self_exe, sizeof(self_exe));

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    test_updown();
    check_reuse_excl_matrix(SOCK_DGRAM, IPPROTO_UDP, self_exe, "udp");
    check_reuse_excl_matrix(SOCK_STREAM, IPPROTO_TCP, NULL, "tcp");
    test_udp_close_rebind_stress();
    test_udp_mt_peer_pin_stress();

    WSACleanup();

    if (g_fails) {
        fprintf(stderr, "TEST_WAVE_BX_COMCTL_COMBASE_WS2_1439 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_BX_COMCTL_COMBASE_WS2_1439 OK\n");
    return 0;
}
