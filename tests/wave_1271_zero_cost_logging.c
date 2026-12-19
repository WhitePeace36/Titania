/* Wave 1271: zero-cost debug-off logging, TITANIA_RELAY=0, and TITANIA_MILESTONES=1 regression test. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fail(const char *msg) {
    printf("FAIL: %s (gle=%lu)\n", msg, (unsigned long)GetLastError());
    return 1;
}

static LRESULT CALLBACK ms_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc = { 0, 0, 64, 64 };
        HBRUSH br = CreateSolidBrush(RGB(0x20, 0x60, 0xA0));
        FillRect(dc, &rc, br);
        DeleteObject(br);
        EndPaint(hwnd, &ps);
        return 0;
    }
    return DefWindowProcA(hwnd, msg, wp, lp);
}

static int run_milestone_mode(void) {
    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = ms_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "Wave1271MilestoneCls";
    if (!RegisterClassA(&wc)) return fail("RegisterClassA");
    HWND hw = CreateWindowExA(0, wc.lpszClassName, "w1271", WS_OVERLAPPEDWINDOW,
                              40, 40, 128, 128, NULL, NULL, wc.hInstance, NULL);
    if (!hw) return fail("CreateWindowExA");
    ShowWindow(hw, SW_SHOW);
    InvalidateRect(hw, NULL, TRUE);
    UpdateWindow(hw);
    HDC dc = GetDC(hw);
    if (dc) {
        RECT rc = { 0, 0, 64, 64 };
        HBRUSH br = CreateSolidBrush(RGB(0x40, 0x80, 0xC0));
        FillRect(dc, &rc, br);
        DeleteObject(br);
        ReleaseDC(hw, dc);
    }
    DWORD t0 = GetTickCount();
    MSG m;
    while (GetTickCount() - t0 < 400) {
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageA(&m);
        }
        InvalidateRect(hw, NULL, FALSE);
        UpdateWindow(hw);
        Sleep(20);
    }
    DestroyWindow(hw);
    printf("WAVE_1271_MILESTONE OK\n");
    return 0;
}

static int test_loopback_sockets(void) {
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return fail("WSAStartup");
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) return fail("listen socket");
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof sin);
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sin, sizeof sin) != 0) return fail("bind");
    int slen = sizeof sin;
    if (getsockname(ls, (struct sockaddr *)&sin, &slen) != 0) return fail("getsockname");
    if (listen(ls, 1) != 0) return fail("listen");

    SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (cs == INVALID_SOCKET) return fail("client socket");
    if (connect(cs, (struct sockaddr *)&sin, sizeof sin) != 0) return fail("connect");
    SOCKET as = accept(ls, NULL, NULL);
    if (as == INVALID_SOCKET) return fail("accept");

    const char msg1[] = "ping-send";
    char buf[32];
    if (send(cs, msg1, (int)sizeof msg1, 0) != (int)sizeof msg1) return fail("send");
    memset(buf, 0, sizeof buf);
    if (recv(as, buf, (int)sizeof msg1, 0) != (int)sizeof msg1 || memcmp(buf, msg1, sizeof msg1) != 0)
        return fail("recv");

    const char msg2[] = "ping-wsasend";
    WSABUF wb_s = { (ULONG)sizeof msg2, (CHAR *)msg2 };
    DWORD sent = 0, recvd = 0, flags = 0;
    if (WSASend(cs, &wb_s, 1, &sent, 0, NULL, NULL) != 0 || sent != sizeof msg2)
        return fail("WSASend");
    memset(buf, 0, sizeof buf);
    WSABUF wb_r = { (ULONG)sizeof msg2, buf };
    if (WSARecv(as, &wb_r, 1, &recvd, &flags, NULL, NULL) != 0 || recvd != sizeof msg2 || memcmp(buf, msg2, sizeof msg2) != 0)
        return fail("WSARecv");

    closesocket(as);
    closesocket(cs);
    closesocket(ls);
    WSACleanup();
    return 0;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "fastfail")) {
        (void)GetVersion();
#ifdef _WIN64
        __asm__ __volatile__("movl $7, %%ecx\n\tint $0x29\n\t" : : : "rcx");
#else
        __asm__ __volatile__("movl $7, %%ecx\n\tint $0x29\n\t" : : : "ecx");
#endif
        return 1;
    }
    if (argc > 1 && !strcmp(argv[1], "milestone"))
        return run_milestone_mode();

    /* 1. Sleep(0) / SleepEx(0, FALSE) fast path */
    for (int i = 0; i < 64; i++) {
        Sleep(0);
        if (SleepEx(0, FALSE) != 0) return fail("SleepEx(0, FALSE)");
    }

    /* 2. DwmEnableMMCSS state toggles */
    HMODULE hdwm = LoadLibraryA("dwmapi.dll");
    if (!hdwm) return fail("LoadLibrary dwmapi");
    typedef HRESULT (WINAPI *dwm_mmcss_t)(BOOL);
    dwm_mmcss_t pDwmEnableMMCSS = (dwm_mmcss_t)GetProcAddress(hdwm, "DwmEnableMMCSS");
    if (!pDwmEnableMMCSS) return fail("GetProcAddress DwmEnableMMCSS");
    if (pDwmEnableMMCSS(TRUE) != S_OK) return fail("DwmEnableMMCSS(TRUE)");
    if (pDwmEnableMMCSS(FALSE) != S_OK) return fail("DwmEnableMMCSS(FALSE)");
    FreeLibrary(hdwm);

    /* 3. send/recv and WSASend/WSARecv */
    if (test_loopback_sockets() != 0) return 1;

    /* 4. ntdll trace exports: RtlDebugPrintTimes, RtlAssert, RtlAssert2, RtlApplicationVerifierStop */
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    if (!hnt) return fail("GetModuleHandle ntdll");
    typedef BOOLEAN (WINAPI *rtl_dpt_t)(void);
    typedef void (WINAPI *rtl_assert_t)(void *, void *, ULONG, const char *);
    typedef void (WINAPI *rtl_assert2_t)(void *, void *, ULONG, const char *, ULONG);
    typedef void (WINAPI *rtl_avstop_t)(ULONG_PTR, const char *, ULONG_PTR, const char *, ULONG_PTR, const char *, ULONG_PTR, const char *, ULONG_PTR, const char *);

    rtl_dpt_t pDpt = (rtl_dpt_t)GetProcAddress(hnt, "RtlDebugPrintTimes");
    if (!pDpt || !pDpt()) return fail("RtlDebugPrintTimes");

    rtl_assert_t pAssert = (rtl_assert_t)GetProcAddress(hnt, "RtlAssert");
    if (!pAssert) return fail("GetProcAddress RtlAssert");
    pAssert((void *)"w1271_expr", (void *)"w1271.c", 10, "msg1");

    rtl_assert2_t pAssert2 = (rtl_assert2_t)GetProcAddress(hnt, "RtlAssert2");
    if (!pAssert2) return fail("GetProcAddress RtlAssert2");
    pAssert2((void *)"w1271_expr2", (void *)"w1271.c", 20, "msg2", 0);

    rtl_avstop_t pAvStop = (rtl_avstop_t)GetProcAddress(hnt, "RtlApplicationVerifierStop");
    if (!pAvStop) return fail("GetProcAddress RtlApplicationVerifierStop");
    pAvStop(0x1271, "w1271_stop", 1, "a", 2, "b", 3, "c", 4, "d");

    /* 5. CveEventWrite (advapi32) */
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    if (!hadv) return fail("LoadLibrary advapi32");
    typedef LONG (WINAPI *cve_t)(const WCHAR *, const WCHAR *);
    cve_t pCve = (cve_t)GetProcAddress(hadv, "CveEventWrite");
    if (!pCve) return fail("GetProcAddress CveEventWrite");
    if (pCve(L"CVE-2026-1271", L"wave1271 details") != ERROR_SUCCESS) return fail("CveEventWrite");
    if (pCve(L"", NULL) == ERROR_SUCCESS) return fail("CveEventWrite empty should fail");
    FreeLibrary(hadv);

    /* 6. DelayLoadFailureHook (kernel32): gated to TT_TRACE */
    HMODULE hk32 = GetModuleHandleA("kernel32.dll");
    typedef void *(WINAPI *dlfh_t)(LPCSTR, LPCSTR);
    dlfh_t pDlfh = (dlfh_t)GetProcAddress(hk32, "DelayLoadFailureHook");
    if (!pDlfh || !pDlfh("nonexistent_w1271.dll", "MissingProc")) return fail("DelayLoadFailureHook");

    printf("WAVE_1271_BODY OK\n");
    return 0;
}
