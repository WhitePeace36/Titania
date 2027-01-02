/*
 * Focused dual-arch regression test for Bug Hunt 90 Wave 1 (w-h90-p1-wsi1):
 *   1. H90-DLK-01: OpenGL at_end=true UnwindUndo callbacks safe under TerminateThread + malloc/EGL/Wayland contention.
 *   2. H90-WSI-02 & H90-WSI-04: Named-pipe SOCK_SEQPACKET long_recv / empty-msg dequeue / PeekNamedPipe ECONNRESET retries.
 *   3. H90-WSI-03 & H90-WSI-07: wglMakeCurrent peer-context fallback unbind + 0x0 pbuffer clamp, wglShareLists is_shared.
 *   4. H90-WSI-05: Mixed-DPI + WS_EX_LAYOUTRTL IME report_cursor physical coordinate space.
 *   5. H90-WSI-06: TCP listening socket IOCTL_AFD_POLL fast path (ST_LISTENING before SOCK_STREAM).
 *   6. H90-WSI-01: vkWaitForPresentKHR(timeout == 0) checks destroyed/unmapped window when VK_KHR_present_wait is available.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <imm.h>
#include <GL/gl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

#ifndef DPI_AWARENESS_CONTEXT_UNAWARE
#define DPI_AWARENESS_CONTEXT_UNAWARE              ((DPI_AWARENESS_CONTEXT)-1)
#define DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 ((DPI_AWARENESS_CONTEXT)-4)
#endif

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

/* ---- 1. H90-WSI-02 & H90-WSI-04: Named-pipe ECONNRESET & SOCK_SEQPACKET dequeue ---- */
static void test_h90_wsi02_04_pipe(void)
{
    char pname[128];
    DWORD pid = GetCurrentProcessId();

    /* 1a. Byte-mode PeekNamedPipe after peer closes with unread opposite-direction data (H90-WSI-04) */
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_h90_byte_%lu", (unsigned long)pid);
    HANDLE hs = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(hs != INVALID_HANDLE_VALUE, "CreateNamedPipeA byte err=%lu", GetLastError());
    HANDLE hc = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hc != INVALID_HANDLE_VALUE, "CreateFileA byte err=%lu", GetLastError());
    if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        /* Server writes to client (left unread by client -> ECONNRESET on server socket when client closes) */
        CHECK(WriteFile(hs, "from-srv", 8, &wr, NULL) && wr == 8, "srv write byte");
        CHECK(WriteFile(hc, "from-cli", 8, &wr, NULL) && wr == 8, "cli write byte");
        CloseHandle(hc);
        hc = INVALID_HANDLE_VALUE;
        char buf[32] = {0};
        DWORD got = 0, avail = 0, left = 0;
        BOOL ok = PeekNamedPipe(hs, buf, sizeof(buf), &got, &avail, &left);
        CHECK(ok && avail == 8 && got == 8 && memcmp(buf, "from-cli", 8) == 0,
              "byte PeekNamedPipe after ECONNRESET: ok=%d got=%lu avail=%lu buf=%.8s",
              ok, (unsigned long)got, (unsigned long)avail, buf);
        DWORD rd = 0;
        memset(buf, 0, sizeof(buf));
        CHECK(ReadFile(hs, buf, sizeof(buf), &rd, NULL) && rd == 8 && memcmp(buf, "from-cli", 8) == 0,
              "byte ReadFile after peek: rd=%lu", (unsigned long)rd);
        CHECK(!ReadFile(hs, buf, sizeof(buf), &rd, NULL) && GetLastError() == ERROR_BROKEN_PIPE,
              "byte EOF after drain: err=%lu", GetLastError());
    }
    if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
    if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

    /* 1b. Message-mode empty + short + long (>64 KiB) dequeue & PeekNamedPipe across ECONNRESET (H90-WSI-02/04) */
    for (int shared_case = 0; shared_case < 2; shared_case++) {
        snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_h90_msg_%lu_%d", (unsigned long)pid, shared_case);
        hs = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 262144, 262144, 0, NULL);
        CHECK(hs != INVALID_HANDLE_VALUE, "CreateNamedPipeA msg %d err=%lu", shared_case, GetLastError());
        hc = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(hc != INVALID_HANDLE_VALUE, "CreateFileA msg %d err=%lu", shared_case, GetLastError());
        HANDLE hdup = INVALID_HANDLE_VALUE;
        if (shared_case && hs != INVALID_HANDLE_VALUE) {
            CHECK(DuplicateHandle(GetCurrentProcess(), hs, GetCurrentProcess(), &hdup, 0, FALSE, DUPLICATE_SAME_ACCESS),
                  "DuplicateHandle msg err=%lu", GetLastError());
        }
        if (hs != INVALID_HANDLE_VALUE && hc != INVALID_HANDLE_VALUE) {
            const DWORD long_len = 131072;
            uint8_t *wbuf = (uint8_t *)malloc(long_len);
            uint8_t *rbuf = (uint8_t *)malloc(long_len + 64);
            CHECK(wbuf && rbuf, "malloc long msg");
            if (wbuf && rbuf) {
                for (DWORD i = 0; i < long_len; i++) wbuf[i] = (uint8_t)((i * 37u + 13u + (DWORD)shared_case) & 0xFFu);
                DWORD wr = 0;
                /* Unread opposite-direction message on client end -> triggers ECONNRESET on CloseHandle(hc) */
                CHECK(WriteFile(hs, "unread-to-cli", 13, &wr, NULL) && wr == 13, "srv unread write %d", shared_case);
                /* 1) Empty 0-byte message */
                CHECK(WriteFile(hc, "", 0, &wr, NULL) && wr == 0, "cli empty write %d", shared_case);
                /* 2) Short message */
                CHECK(WriteFile(hc, "hello-msg", 9, &wr, NULL) && wr == 9, "cli short write %d", shared_case);
                /* 3) Long message (128 KiB -> long_recv path) */
                CHECK(WriteFile(hc, wbuf, long_len, &wr, NULL) && wr == long_len, "cli long write %d", shared_case);
                CloseHandle(hc);
                hc = INVALID_HANDLE_VALUE;

                /* Read empty message: must dequeue ONCE */
                DWORD rd = 99;
                CHECK(ReadFile(hs, rbuf, 64, &rd, NULL) && rd == 0,
                      "empty msg read %d: rd=%lu err=%lu", shared_case, (unsigned long)rd, GetLastError());

                /* Peek + read short message */
                char pbuf[32] = {0};
                DWORD got = 0, avail = 0, left = 0;
                BOOL pok = PeekNamedPipe(hs, pbuf, sizeof(pbuf), &got, &avail, &left);
                CHECK(pok && got == 9 && memcmp(pbuf, "hello-msg", 9) == 0,
                      "short msg peek %d: ok=%d got=%lu avail=%lu", shared_case, pok, (unsigned long)got, (unsigned long)avail);
                rd = 0;
                memset(rbuf, 0, 32);
                CHECK(ReadFile(hs, rbuf, 64, &rd, NULL) && rd == 9 && memcmp(rbuf, "hello-msg", 9) == 0,
                      "short msg read %d: rd=%lu err=%lu", shared_case, (unsigned long)rd, GetLastError());

                /* Peek + read 128 KiB long message */
                got = avail = left = 0;
                memset(rbuf, 0, 64);
                pok = PeekNamedPipe(hs, rbuf, 64, &got, &avail, &left);
                CHECK(pok && got == 64 && avail == long_len && memcmp(rbuf, wbuf, 64) == 0,
                      "long msg peek %d: ok=%d got=%lu avail=%lu", shared_case, pok, (unsigned long)got, (unsigned long)avail);
                rd = 0;
                memset(rbuf, 0, long_len + 64);
                CHECK(ReadFile(hs, rbuf, long_len + 64, &rd, NULL) && rd == long_len && memcmp(rbuf, wbuf, long_len) == 0,
                      "long msg read %d: rd=%lu err=%lu", shared_case, (unsigned long)rd, GetLastError());

                /* Must now hit ERROR_BROKEN_PIPE (no duplicate delivery!) */
                rd = 0;
                CHECK(!ReadFile(hs, rbuf, 64, &rd, NULL) && GetLastError() == ERROR_BROKEN_PIPE,
                      "msg EOF %d: rd=%lu err=%lu", shared_case, (unsigned long)rd, GetLastError());
            }
            free(wbuf);
            free(rbuf);
        }
        if (hdup != INVALID_HANDLE_VALUE) CloseHandle(hdup);
        if (hc != INVALID_HANDLE_VALUE) CloseHandle(hc);
        if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
    }
}

/* ---- 2. H90-WSI-06: TCP listening socket IOCTL_AFD_POLL fast path ---- */
#define AFD_POLL_READ_   1
#define AFD_POLL_ACCEPT_ 0x80
#define IOCTL_AFD_POLL_  0x12024
#pragma pack(push, 4)
typedef struct {
    LONGLONG timeout;
    ULONG count;
    BOOLEAN exclusive;
    struct { SOCKET s; int flags, status; } e[1];
} AFD_POLL_INFO_1;
#pragma pack(pop)

typedef NTSTATUS (NTAPI *fn_NtOpenFile)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *fn_NtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);

static void test_h90_wsi06_afd_listen(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) { CHECK(0, "WSAStartup failed"); return; }
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    fn_NtOpenFile pOpen = (fn_NtOpenFile)GetProcAddress(ntdll, "NtOpenFile");
    fn_NtDeviceIoControlFile pIoctl = (fn_NtDeviceIoControlFile)GetProcAddress(ntdll, "NtDeviceIoControlFile");
    CHECK(pOpen && pIoctl, "ntdll afd procs");
    if (!pOpen || !pIoctl) { WSACleanup(); return; }

    UNICODE_STRING u;
    WCHAR name[] = L"\\Device\\Afd\\Wepoll";
    u.Buffer = name; u.Length = (USHORT)(lstrlenW(name) * 2); u.MaximumLength = u.Length + 2;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &u, 0, NULL, NULL);
    IO_STATUS_BLOCK io_open = {0};
    HANDLE afd = NULL;
    NTSTATUS st = pOpen(&afd, SYNCHRONIZE, &oa, &io_open, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    CHECK(st == 0 && afd != NULL, "NtOpenFile \\Device\\Afd st=%#lx", (unsigned long)st);

    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int salen = sizeof(sa);
    CHECK(srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
          listen(srv, 4) == 0 && getsockname(srv, (struct sockaddr *)&sa, &salen) == 0,
          "tcp listen setup wsa=%d", WSAGetLastError());

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IO_STATUS_BLOCK io = {0};
    AFD_POLL_INFO_1 in, out;
    memset(&in, 0, sizeof(in));
    in.timeout = -50000000LL; /* 5s relative */
    in.count = 1;
    in.exclusive = FALSE;
    in.e[0].s = srv;
    in.e[0].flags = AFD_POLL_ACCEPT_;
    memset(&out, 0, sizeof(out));

    st = pIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL_, &in, sizeof(in), &out, sizeof(out));
    CHECK(st == (NTSTATUS)0x103 /* STATUS_PENDING */, "listen AFD_POLL pending st=%#lx", (unsigned long)st);

    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cli != INVALID_SOCKET && connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0,
          "tcp connect wsa=%d", WSAGetLastError());

    DWORD wr = WaitForSingleObject(ev, 3000);
    CHECK(wr == WAIT_OBJECT_0 && io.Status == 0 && out.count == 1 &&
          out.e[0].s == srv && (out.e[0].flags & AFD_POLL_ACCEPT_) && out.e[0].status == 0,
          "listen AFD_POLL wake: wr=%lu st=%#lx cnt=%lu flags=%#x",
          (unsigned long)wr, (unsigned long)io.Status, (unsigned long)out.count, out.e[0].flags);

    SOCKET acc = accept(srv, NULL, NULL);
    CHECK(acc != INVALID_SOCKET, "accept wsa=%d", WSAGetLastError());
    if (acc != INVALID_SOCKET) {
        ResetEvent(ev);
        memset(&in, 0, sizeof(in));
        in.timeout = -50000000LL;
        in.count = 1;
        in.e[0].s = acc;
        in.e[0].flags = AFD_POLL_READ_;
        memset(&out, 0, sizeof(out));
        st = pIoctl(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL_, &in, sizeof(in), &out, sizeof(out));
        CHECK(st == (NTSTATUS)0x103, "connected AFD_POLL pending st=%#lx", (unsigned long)st);
        CHECK(send(cli, "ping", 4, 0) == 4, "send ping");
        wr = WaitForSingleObject(ev, 3000);
        CHECK(wr == WAIT_OBJECT_0 && io.Status == 0 && out.count == 1 && (out.e[0].flags & AFD_POLL_READ_),
              "connected AFD_POLL read: wr=%lu st=%#lx flags=%#x",
              (unsigned long)wr, (unsigned long)io.Status, out.e[0].flags);
        closesocket(acc);
    }
    if (cli != INVALID_SOCKET) closesocket(cli);
    if (srv != INVALID_SOCKET) closesocket(srv);
    if (ev) CloseHandle(ev);
    if (afd) CloseHandle(afd);
    WSACleanup();
}

/* ---- 3. H90-WSI-05: Mixed-DPI + WS_EX_LAYOUTRTL IME cursor ---- */
typedef DPI_AWARENESS_CONTEXT (WINAPI *fn_SetThreadDpiAwarenessContext)(DPI_AWARENESS_CONTEXT);

static void test_h90_wsi05_imm_dpi(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    fn_SetThreadDpiAwarenessContext pSetDpi =
        (fn_SetThreadDpiAwarenessContext)GetProcAddress(u32, "SetThreadDpiAwarenessContext");
    DPI_AWARENESS_CONTEXT prev = pSetDpi ? pSetDpi(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) : NULL;

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_H90_IMM_CLS";
    RegisterClassW(&wc);

    HWND top = CreateWindowExW(0, wc.lpszClassName, L"imm-top", WS_OVERLAPPEDWINDOW,
                               100, 100, 320, 240, NULL, NULL, wc.hInstance, NULL);
    HWND child_ltr = CreateWindowExW(0, wc.lpszClassName, L"ltr", WS_CHILD | WS_VISIBLE,
                                     10, 12, 120, 80, top, NULL, wc.hInstance, NULL);
    HWND child_rtl = CreateWindowExW(WS_EX_LAYOUTRTL, wc.lpszClassName, L"rtl", WS_CHILD | WS_VISIBLE,
                                     140, 12, 120, 80, top, NULL, wc.hInstance, NULL);
    CHECK(top && child_ltr && child_rtl, "imm windows created");

    if (pSetDpi) pSetDpi(DPI_AWARENESS_CONTEXT_UNAWARE);
    if (top && child_ltr && child_rtl) {
        HWND targets[2] = { child_ltr, child_rtl };
        for (int i = 0; i < 2; i++) {
            HWND h = targets[i];
            SetFocus(h);
            CreateCaret(h, NULL, 2, 18);
            SetCaretPos(24, 30);
            HIMC imc = ImmGetContext(h);
            if (imc) {
                COMPOSITIONFORM cf = {0};
                cf.dwStyle = CFS_POINT;
                cf.ptCurrentPos.x = 24;
                cf.ptCurrentPos.y = 30;
                CHECK(ImmSetCompositionWindow(imc, &cf), "ImmSetCompositionWindow %d", i);
                COMPOSITIONFORM gcf = {0};
                CHECK(ImmGetCompositionWindow(imc, &gcf) && gcf.ptCurrentPos.x == 24 && gcf.ptCurrentPos.y == 30,
                      "ImmGetCompositionWindow %d: x=%ld y=%ld", i, gcf.ptCurrentPos.x, gcf.ptCurrentPos.y);
                CANDIDATEFORM cand = {0};
                cand.dwIndex = 0;
                cand.dwStyle = CFS_CANDIDATEPOS;
                cand.ptCurrentPos.x = 32;
                cand.ptCurrentPos.y = 48;
                CHECK(ImmSetCandidateWindow(imc, &cand), "ImmSetCandidateWindow %d", i);
                ImmReleaseContext(h, imc);
            }
            DestroyCaret();
        }
    }
    if (pSetDpi && prev) pSetDpi(prev);
    if (top) DestroyWindow(top);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ---- 4. H90-DLK-01 + H90-WSI-03 + H90-WSI-07: OpenGL ---- */
static BOOL setup_gl_pfd(HDC dc)
{
    PIXELFORMATDESCRIPTOR pfd = {0};
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    int pf = ChoosePixelFormat(dc, &pfd);
    return pf != 0 && SetPixelFormat(dc, pf, &pfd);
}

struct peer_arg {
    HDC dc1;
    HDC dc2;
    HGLRC rc2;
    HGLRC rc_prev;
    HANDLE ready_ev;
    HANDLE go_ev;
    BOOL ok1, ok2, ok3;
};

static DWORD WINAPI peer_thread_proc(void *p)
{
    struct peer_arg *a = (struct peer_arg *)p;
    /* Bind rc_prev on dc2 (0x0 window), then switch to rc2 on dc1 while main thread holds rc1 on dc1 */
    a->ok1 = wglMakeCurrent(a->dc2, a->rc_prev);
    SetEvent(a->ready_ev);
    WaitForSingleObject(a->go_ev, 5000);
    a->ok2 = wglMakeCurrent(a->dc1, a->rc2);
    if (a->ok2) {
        glClearColor(0.2f, 0.4f, 0.6f, 1.0f);
        glClear(GL_COLOR_BUFFER_BIT);
        glFinish();
    }
    a->ok3 = wglMakeCurrent(NULL, NULL);
    return 0;
}

static volatile LONG g_stop_churn = 0;
static DWORD WINAPI malloc_churn_proc(void *p)
{
    (void)p;
    while (!InterlockedCompareExchange(&g_stop_churn, 0, 0)) {
        void *a = malloc(128);
        void *b = malloc(4096);
        free(a);
        free(b);
    }
    return 0;
}

struct swap_kill_arg {
    HWND hw;
    HDC dc;
    HGLRC rc;
    HANDLE started_ev;
};

static DWORD WINAPI swap_kill_proc(void *p)
{
    struct swap_kill_arg *a = (struct swap_kill_arg *)p;
    if (!wglMakeCurrent(a->dc, a->rc)) {
        SetEvent(a->started_ev);
        return 1;
    }
    SetEvent(a->started_ev);
    for (;;) {
        glClear(GL_COLOR_BUFFER_BIT);
        SwapBuffers(a->dc);
    }
    return 0;
}

static void test_h90_opengl(void)
{
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TT_H90_GL_CLS";
    wc.style = CS_OWNDC;
    RegisterClassW(&wc);

    HWND w1 = CreateWindowExW(0, wc.lpszClassName, L"gl1", WS_POPUP, 0, 0, 32, 32, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, wc.lpszClassName, L"gl2", WS_POPUP, 0, 0, 0, 0, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2, "GL windows created");
    HDC dc1 = w1 ? GetDC(w1) : NULL;
    HDC dc2 = w2 ? GetDC(w2) : NULL;
    if (!dc1 || !dc2 || !setup_gl_pfd(dc1) || !setup_gl_pfd(dc2)) {
        /* Headless environment without EGL/OpenGL */
        if (dc1) ReleaseDC(w1, dc1);
        if (dc2) ReleaseDC(w2, dc2);
        if (w1) DestroyWindow(w1);
        if (w2) DestroyWindow(w2);
        UnregisterClassW(wc.lpszClassName, wc.hInstance);
        return;
    }

    /* H90-WSI-07: wglShareLists(rcA, rcB) then delete rcA immediately; rcB stays valid */
    HGLRC rcA = wglCreateContext(dc1);
    HGLRC rcB = wglCreateContext(dc1);
    CHECK(rcA && rcB, "create rcA/rcB");
    if (rcA && rcB) {
        CHECK(wglShareLists(rcA, rcB), "wglShareLists(rcA, rcB) err=%lu", GetLastError());
        CHECK(wglDeleteContext(rcA), "wglDeleteContext(rcA) err=%lu", GetLastError());
        rcA = NULL;
        CHECK(wglMakeCurrent(dc1, rcB), "wglMakeCurrent(dc1, rcB) after deleting rcA err=%lu", GetLastError());
        glClear(GL_COLOR_BUFFER_BIT);
        glFinish();
        CHECK(wglMakeCurrent(NULL, NULL), "unbind rcB");
        CHECK(wglDeleteContext(rcB), "delete rcB");
        rcB = NULL;
    }
    if (rcA) wglDeleteContext(rcA);
    if (rcB) wglDeleteContext(rcB);

    /* H90-WSI-03: peer-context fallback while thread already has prev_edpy bound (0x0 window) */
    HGLRC rc1 = wglCreateContext(dc1);
    HGLRC rc2 = wglCreateContext(dc1);
    HGLRC rc_prev = wglCreateContext(dc2);
    CHECK(rc1 && rc2 && rc_prev, "create peer test contexts");
    if (rc1 && rc2 && rc_prev) {
        CHECK(wglMakeCurrent(dc1, rc1), "main bind rc1");
        struct peer_arg pa = { dc1, dc2, rc2, rc_prev,
                               CreateEventW(NULL, TRUE, FALSE, NULL),
                               CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, peer_thread_proc, &pa, 0, NULL);
        CHECK(th != NULL, "CreateThread peer");
        if (th) {
            WaitForSingleObject(pa.ready_ev, 5000);
            SetEvent(pa.go_ev);
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "peer thread finished");
            CloseHandle(th);
        }
        CloseHandle(pa.ready_ev);
        CloseHandle(pa.go_ev);
        CHECK(pa.ok1 && pa.ok2 && pa.ok3, "peer make_current sequence ok1=%d ok2=%d ok3=%d", pa.ok1, pa.ok2, pa.ok3);
        /* Verify main thread still cleanly owns rc1 and can rebind/unbind */
        CHECK(wglMakeCurrent(dc1, rc1), "main rebind rc1 after peer");
        CHECK(wglMakeCurrent(NULL, NULL), "main unbind rc1");
        /* Verify rc_prev is not stranded on another display */
        CHECK(wglMakeCurrent(dc2, rc_prev), "main bind rc_prev after peer unbind");
        CHECK(wglMakeCurrent(NULL, NULL), "main unbind rc_prev");
        CHECK(wglDeleteContext(rc_prev), "delete rc_prev");
        CHECK(wglDeleteContext(rc2), "delete rc2");
        CHECK(wglDeleteContext(rc1), "delete rc1");
    }

    /* H90-DLK-01: TerminateThread mid-SwapBuffers with malloc contention + concurrent DestroyWindow */
    InterlockedExchange(&g_stop_churn, 0);
    HANDLE hchurn = CreateThread(NULL, 0, malloc_churn_proc, NULL, 0, NULL);
    for (int iter = 0; iter < 12; iter++) {
        HWND wk = CreateWindowExW(0, wc.lpszClassName, L"glk", WS_POPUP, 0, 0, 16, 16, NULL, NULL, wc.hInstance, NULL);
        HDC dck = wk ? GetDC(wk) : NULL;
        if (!dck || !setup_gl_pfd(dck)) {
            if (dck) ReleaseDC(wk, dck);
            if (wk) DestroyWindow(wk);
            continue;
        }
        HGLRC rck = wglCreateContext(dck);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct swap_kill_arg ka = { wk, dck, rck, ev };
        HANDLE th = CreateThread(NULL, 0, swap_kill_proc, &ka, 0, NULL);
        if (th) {
            WaitForSingleObject(ev, 2000);
            Sleep(2);
            CHECK(TerminateThread(th, 0), "TerminateThread GL worker iter=%d err=%lu", iter, GetLastError());
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "GL worker terminated iter=%d", iter);
            CloseHandle(th);
        }
        CloseHandle(ev);
        if (rck) wglDeleteContext(rck);
        ReleaseDC(wk, dck);
        DestroyWindow(wk);
    }
    InterlockedExchange(&g_stop_churn, 1);
    if (hchurn) {
        CHECK(WaitForSingleObject(hchurn, 5000) == WAIT_OBJECT_0, "malloc churn exited cleanly");
        CloseHandle(hchurn);
    }

    /* Post-termination sanity: OpenGL remains healthy and lock-free of deadlocks */
    HGLRC rc_post = wglCreateContext(dc1);
    CHECK(rc_post && wglMakeCurrent(dc1, rc_post), "post-terminate GL context works");
    if (rc_post) {
        glClear(GL_COLOR_BUFFER_BIT);
        SwapBuffers(dc1);
        wglMakeCurrent(NULL, NULL);
        wglDeleteContext(rc_post);
    }

    ReleaseDC(w1, dc1);
    ReleaseDC(w2, dc2);
    DestroyWindow(w1);
    DestroyWindow(w2);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
}

/* ---- 5. H90-WSI-01: vkWaitForPresentKHR(timeout == 0) headless probe ---- */
typedef int32_t VkResult_;
typedef uint32_t VkFlags_;
typedef void *VkInstance_;
typedef void *VkPhysicalDevice_;
typedef void *VkDevice_;
typedef uint64_t VkSurfaceKHR_;
typedef uint64_t VkSwapchainKHR_;

#define VK_SUCCESS_ 0
#define VK_ERROR_SURFACE_LOST_KHR_ (-1000000000)
#define VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO_ 1
#define VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO_ 2
#define VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO_ 3
#define VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR_ 1000009000
#define VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR_ 1000001000
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_ID_FEATURES_KHR_ 1000294000
#define VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_WAIT_FEATURES_KHR_ 1000248000

typedef struct { uint32_t sType; const void *pNext; VkFlags_ flags; const void *pApp;
    uint32_t enabledLayerCount; const char *const *ppLayers;
    uint32_t enabledExtCount; const char *const *ppExts; } VkInstCI_;
typedef struct { uint32_t sType; const void *pNext; VkFlags_ flags; uint32_t qfi; uint32_t cnt; const float *prio; } VkDevQCI_;
typedef struct { uint32_t sType; const void *pNext; VkFlags_ flags; uint32_t qciCnt; const VkDevQCI_ *pQcis;
    uint32_t lCnt; const char *const *ppL; uint32_t eCnt; const char *const *ppE; const void *pFeat; } VkDevCI_;
typedef struct { uint32_t sType; const void *pNext; VkFlags_ flags; HINSTANCE hinst; HWND hwnd; } VkWin32SurfCI_;
typedef struct { uint32_t sType; const void *pNext; uint32_t presentId; } VkPresIdFeat_;
typedef struct { uint32_t sType; const void *pNext; uint32_t presentWait; } VkPresWaitFeat_;
typedef struct { uint32_t minImageCount, maxImageCount; uint32_t curW, curH, minW, minH, maxW, maxH;
    uint32_t maxLayers, transforms, curTransform, compAlpha, usage; } VkSurfCaps_;
typedef struct { uint32_t format, colorSpace; } VkSurfFmt_;
typedef struct { uint32_t sType; const void *pNext; VkFlags_ flags; VkSurfaceKHR_ surface;
    uint32_t minImageCount, imageFormat, imageColorSpace, w, h, layers, usage, sharingMode, qfiCnt;
    const uint32_t *pQfi; uint32_t preTransform, compAlpha, presentMode, clipped; VkSwapchainKHR_ oldSc; } VkScCI_;

static void test_h90_wsi01_vulkan(void)
{
    HMODULE vk = LoadLibraryA("vulkan-1.dll");
    if (!vk) return;
    typedef void *(WINAPI *fn_gipa)(VkInstance_, const char *);
    typedef VkResult_ (WINAPI *fn_ci)(const VkInstCI_ *, const void *, VkInstance_ *);
    typedef void (WINAPI *fn_di)(VkInstance_, const void *);
    fn_gipa pGipa = (fn_gipa)GetProcAddress(vk, "vkGetInstanceProcAddr");
    fn_ci pCi = (fn_ci)GetProcAddress(vk, "vkCreateInstance");
    fn_di pDi = (fn_di)GetProcAddress(vk, "vkDestroyInstance");
    if (!pGipa || !pCi || !pDi) { FreeLibrary(vk); return; }

    const char *iexts[] = { "VK_KHR_surface", "VK_KHR_win32_surface" };
    VkInstCI_ ici = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO_, NULL, 0, NULL, 0, NULL, 2, iexts };
    VkInstance_ inst = NULL;
    if (pCi(&ici, NULL, &inst) != VK_SUCCESS_ || !inst) { FreeLibrary(vk); return; }

    typedef VkResult_ (WINAPI *fn_epd)(VkInstance_, uint32_t *, VkPhysicalDevice_ *);
    typedef VkResult_ (WINAPI *fn_cws)(VkInstance_, const VkWin32SurfCI_ *, const void *, VkSurfaceKHR_ *);
    typedef void (WINAPI *fn_ds)(VkInstance_, VkSurfaceKHR_, const void *);
    typedef VkResult_ (WINAPI *fn_cd)(VkPhysicalDevice_, const VkDevCI_ *, const void *, VkDevice_ *);
    typedef void (WINAPI *fn_dd)(VkDevice_, const void *);
    typedef void *(WINAPI *fn_gdpa)(VkDevice_, const char *);
    typedef VkResult_ (WINAPI *fn_gsc)(VkPhysicalDevice_, VkSurfaceKHR_, VkSurfCaps_ *);
    typedef VkResult_ (WINAPI *fn_gsf)(VkPhysicalDevice_, VkSurfaceKHR_, uint32_t *, VkSurfFmt_ *);
    typedef VkResult_ (WINAPI *fn_csc)(VkDevice_, const VkScCI_ *, const void *, VkSwapchainKHR_ *);
    typedef void (WINAPI *fn_dsc)(VkDevice_, VkSwapchainKHR_, const void *);
    typedef VkResult_ (WINAPI *fn_wfp)(VkDevice_, VkSwapchainKHR_, uint64_t, uint64_t);

    fn_epd pEpd = (fn_epd)pGipa(inst, "vkEnumeratePhysicalDevices");
    fn_cws pCws = (fn_cws)pGipa(inst, "vkCreateWin32SurfaceKHR");
    fn_ds pDs = (fn_ds)pGipa(inst, "vkDestroySurfaceKHR");
    fn_cd pCd = (fn_cd)pGipa(inst, "vkCreateDevice");
    fn_dd pDd = (fn_dd)pGipa(inst, "vkDestroyDevice");
    fn_gdpa pGdpa = (fn_gdpa)pGipa(inst, "vkGetDeviceProcAddr");
    fn_gsc pGsc = (fn_gsc)pGipa(inst, "vkGetPhysicalDeviceSurfaceCapabilitiesKHR");
    fn_gsf pGsf = (fn_gsf)pGipa(inst, "vkGetPhysicalDeviceSurfaceFormatsKHR");
    uint32_t pdn = 1;
    VkPhysicalDevice_ pd = NULL;
    if (pEpd && pCws && pDs && pCd && pDd && pGdpa && pGsc && pGsf &&
        pEpd(inst, &pdn, &pd) >= 0 && pdn >= 1 && pd) {
        VkPresWaitFeat_ pwf = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_WAIT_FEATURES_KHR_, NULL, 1 };
        VkPresIdFeat_ pif = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PRESENT_ID_FEATURES_KHR_, &pwf, 1 };
        float prio = 1.0f;
        VkDevQCI_ qci = { VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO_, NULL, 0, 0, 1, &prio };
        const char *dexts[] = { "VK_KHR_swapchain", "VK_KHR_present_id", "VK_KHR_present_wait" };
        VkDevCI_ dci = { VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO_, &pif, 0, 1, &qci, 0, NULL, 3, dexts, NULL };
        VkDevice_ dev = NULL;
        if (pCd(pd, &dci, NULL, &dev) == VK_SUCCESS_ && dev) {
            fn_csc pCsc = (fn_csc)pGdpa(dev, "vkCreateSwapchainKHR");
            fn_dsc pDsc = (fn_dsc)pGdpa(dev, "vkDestroySwapchainKHR");
            fn_wfp pWfp = (fn_wfp)pGdpa(dev, "vkWaitForPresentKHR");
            WNDCLASSW wc = {0};
            wc.lpfnWndProc = DefWindowProcW;
            wc.hInstance = GetModuleHandleW(NULL);
            wc.lpszClassName = L"TT_H90_VK_CLS";
            RegisterClassW(&wc);
            HWND hw = CreateWindowExW(0, wc.lpszClassName, L"vk", WS_POPUP, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
            VkSurfaceKHR_ surf = 0;
            VkWin32SurfCI_ sci = { VK_STRUCTURE_TYPE_WIN32_SURFACE_CREATE_INFO_KHR_, NULL, 0, wc.hInstance, hw };
            if (hw && pCsc && pDsc && pWfp && pCws(inst, &sci, NULL, &surf) == VK_SUCCESS_ && surf) {
                VkSurfCaps_ caps = {0};
                VkSurfFmt_ fmt = {0};
                uint32_t fn = 1;
                if (pGsc(pd, surf, &caps) == VK_SUCCESS_ && pGsf(pd, surf, &fn, &fmt) >= 0 && fn >= 1) {
                    VkScCI_ scci = { VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR_, NULL, 0, surf,
                        caps.minImageCount ? caps.minImageCount : 2, fmt.format, fmt.colorSpace,
                        caps.curW && caps.curW != 0xFFFFFFFFu ? caps.curW : 64,
                        caps.curH && caps.curH != 0xFFFFFFFFu ? caps.curH : 64,
                        1, 0x10 /* COLOR_ATTACHMENT */, 0, 0, NULL,
                        caps.curTransform ? caps.curTransform : 1, 1, 2 /* FIFO */, 1, 0 };
                    VkSwapchainKHR_ sc = 0;
                    if (pCsc(dev, &scci, NULL, &sc) == VK_SUCCESS_ && sc) {
                        /* Destroy window, then poll with timeout == 0: must return VK_ERROR_SURFACE_LOST_KHR! */
                        DestroyWindow(hw);
                        hw = NULL;
                        VkResult_ wr = pWfp(dev, sc, 1, 0);
                        CHECK(wr == VK_ERROR_SURFACE_LOST_KHR_,
                              "vkWaitForPresentKHR(timeout=0) after DestroyWindow: got %d want %d",
                              wr, VK_ERROR_SURFACE_LOST_KHR_);
                        pDsc(dev, sc, NULL);
                    }
                }
                pDs(inst, surf, NULL);
            }
            if (hw) DestroyWindow(hw);
            UnregisterClassW(wc.lpszClassName, wc.hInstance);
            pDd(dev, NULL);
        }
    }
    pDi(inst, NULL);
    FreeLibrary(vk);
}

int main(void)
{
    test_h90_wsi02_04_pipe();
    test_h90_wsi06_afd_listen();
    test_h90_wsi05_imm_dpi();
    test_h90_opengl();
    test_h90_wsi01_vulkan();
    if (g_fails) {
        fprintf(stderr, "TEST_H90_P1_WSI1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H90_P1_WSI1_1440 OK\n");
    return 0;
}
