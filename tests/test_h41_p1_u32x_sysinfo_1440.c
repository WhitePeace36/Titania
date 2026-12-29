/* Regression test for Hunt 40/41 P1/P2 fixes across:
 * - H40-W11-01 (src/kuser.cpp): KUSER_SHARED_DATA+0x338 ConsoleSessionForegroundProcessId
 * - H40-W11-04 / H41-SYS-05 / H41-SYS-06 / H41-SYS-08 (src/kernel32_sysinfo.cpp):
 *   live KUSER_SHARED_DATA reads + SEH AV & zero RW->RO partial clobbers in
 *   RtlGetNtVersionNumbers, RtlGetDeviceFamilyInfoEnum, GetSystemInfo, GetNativeSystemInfo,
 *   GetSystemTimeAdjustment, GetSystemTimes, GetProcessTimes, GetThreadTimes,
 *   GetFirmwareType, GetVersionExA/W, RtlGetVersion, VerifyVersionInfoW, RtlVerifyVersionInfo,
 *   GetComputerNameA/W/ExW, GetUserNameA/W, GetLogicalProcessorInformation(Ex),
 *   QueryIdleProcessorCycleTime
 * - H41-UIC-09 / H41-UIC-10 (src/user32_xproc.cpp):
 *   cross-process SendMessageW/A TOCTOU & RW->RO partial clobber (incl. MK_NCCALC rgrc/lppos,
 *   MK_GETSEL, MK_TEXT_OUT, MK_WINDOWPOS, MK_FIXED, MK_ARRAY_OUT, MK_COPYDATA)
 * - H41-SCB-10 (src/eventlog.cpp):
 *   ReportEventW sid/data snapshot TOCTOU race + ReadEventLogW / GetEventLogInformation probes */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static volatile LONG g_expect_av = 0;
static volatile DWORD g_caught_code = 0;
static volatile ULONG_PTR g_caught_write = 0;
static volatile ULONG_PTR g_caught_addr = 0;
static jmp_buf g_av_jb;

static LONG CALLBACK veh_catch_av(EXCEPTION_POINTERS *ep)
{
    if (g_expect_av && ep && ep->ExceptionRecord) {
        g_caught_code = ep->ExceptionRecord->ExceptionCode;
        if (ep->ExceptionRecord->NumberParameters >= 2) {
            g_caught_write = ep->ExceptionRecord->ExceptionInformation[0];
            g_caught_addr = ep->ExceptionRecord->ExceptionInformation[1];
        }
        g_expect_av = 0;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(call_expr) do { \
    g_caught_code = 0; g_caught_write = 0; g_caught_addr = 0; \
    if (setjmp(g_av_jb) == 0) { \
        g_expect_av = 1; \
        call_expr; \
        g_expect_av = 0; \
    } \
    CHECK(g_caught_code == STATUS_ACCESS_VIOLATION, #call_expr " expected AV, got 0x%08lx", (unsigned long)g_caught_code); \
} while (0)

static int all_eq(const BYTE *p, size_t n, BYTE v)
{
    for (size_t i = 0; i < n; i++) if (p[i] != v) return 0;
    return 1;
}

/* ---------- Child window process for cross-process user32_xproc tests ---------- */
static LRESULT CALLBACK xproc_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_NCCALCSIZE:
        if (wp && lp) {
            NCCALCSIZE_PARAMS *ncp = (NCCALCSIZE_PARAMS *)lp;
            ncp->rgrc[0].left = 11; ncp->rgrc[0].top = 22; ncp->rgrc[0].right = 333; ncp->rgrc[0].bottom = 444;
            if (ncp->lppos) {
                ncp->lppos->x = 77;
                ncp->lppos->y = 88;
                ncp->lppos->cx = 500;
                ncp->lppos->cy = 600;
            }
            return 0x123;
        } else if (!wp && lp) {
            RECT *rc = (RECT *)lp;
            rc->left = 5; rc->top = 6; rc->right = 70; rc->bottom = 80;
            return 0x45;
        }
        break;
    case WM_GETTEXT:
        if (wp > 0 && lp) {
            const WCHAR *s = L"HelloXProc";
            size_t n = 10;
            if (n >= (size_t)wp) n = (size_t)wp - 1;
            memcpy((void *)lp, s, n * sizeof(WCHAR));
            ((WCHAR *)lp)[n] = 0;
            return (LRESULT)n;
        }
        return 0;
    case WM_WINDOWPOSCHANGING:
        if (lp) {
            WINDOWPOS *p = (WINDOWPOS *)lp;
            p->x = 123; p->y = 456;
            return 7;
        }
        return 0;
    case WM_SIZING:
        if (lp) {
            RECT *r = (RECT *)lp;
            r->left = 10; r->top = 20; r->right = 300; r->bottom = 400;
            return TRUE;
        }
        return FALSE;
    case EM_GETSEL:
        if (wp) *(DWORD *)wp = 3;
        if (lp) *(DWORD *)lp = 9;
        return MAKELRESULT(3, 9);
    case LB_GETSELITEMS:
        if (wp >= 2 && lp) {
            int *arr = (int *)lp;
            arr[0] = 42; arr[1] = 99;
            return 2;
        }
        return 0;
    case WM_COPYDATA:
        if (lp) {
            COPYDATASTRUCT *cds = (COPYDATASTRUCT *)lp;
            if (cds->dwData == 0x55AA && cds->cbData == 4 && cds->lpData && memcmp(cds->lpData, "ABCD", 4) == 0)
                return 0x777;
        }
        return 0;
    case WM_USER + 99:
        PostQuitMessage(0);
        return 1;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int run_child_window(const char *ev_name)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = xproc_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H41XProcTestWndCls";
    if (!RegisterClassW(&wc)) return 2;
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"H41XProcTestWnd", WS_OVERLAPPEDWINDOW,
                                0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    if (!hwnd) return 3;
    printf("HWND=%llu\n", (unsigned long long)(uintptr_t)hwnd);
    fflush(stdout);
    HANDLE ev = OpenEventA(EVENT_MODIFY_STATE, FALSE, ev_name);
    if (ev) { SetEvent(ev); CloseHandle(ev); }
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyWindow(hwnd);
    return 0;
}

/* ---------- Concurrent EventLog TOCTOU race ---------- */
typedef struct {
    volatile LONG stop;
    BYTE *page;
} race_ctx_t;

static DWORD WINAPI protect_racer(LPVOID arg)
{
    race_ctx_t *ctx = (race_ctx_t *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(ctx->page, 4096, PAGE_READONLY, &old);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_kuser_and_sysinfo(BYTE *rw, BYTE *ro, BYTE *na)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");

    /* 1. H40-W11-01: KUSER_SHARED_DATA+0x338 ConsoleSessionForegroundProcessId */
    LONGLONG kuser_fg = *(const volatile LONGLONG *)(uintptr_t)0x7FFE0338u;
    DWORD self_pid = GetCurrentProcessId();
    CHECK(kuser_fg == (LONGLONG)self_pid && kuser_fg != 0,
          "KUSER+0x338=%lld expected self_pid=%lu", (long long)kuser_fg, (unsigned long)self_pid);

    /* 2. H40-W11-04: RtlGetNtVersionNumbers & RtlGetDeviceFamilyInfoEnum */
    typedef void (WINAPI *pRtlGetNtVersionNumbers_t)(DWORD *, DWORD *, DWORD *);
    typedef void (WINAPI *pRtlGetDeviceFamilyInfoEnum_t)(ULONGLONG *, DWORD *, DWORD *);
    typedef LONG (WINAPI *pRtlGetVersion_t)(OSVERSIONINFOEXW *);
    typedef LONG (WINAPI *pRtlVerifyVersionInfo_t)(OSVERSIONINFOEXW *, DWORD, ULONGLONG);
    typedef BOOL (WINAPI *pGetFirmwareType_t)(DWORD *);

    pRtlGetNtVersionNumbers_t pVerNums = (pRtlGetNtVersionNumbers_t)GetProcAddress(ntdll, "RtlGetNtVersionNumbers");
    pRtlGetDeviceFamilyInfoEnum_t pDevFam = (pRtlGetDeviceFamilyInfoEnum_t)GetProcAddress(ntdll, "RtlGetDeviceFamilyInfoEnum");
    pRtlGetVersion_t pRtlGetVer = (pRtlGetVersion_t)GetProcAddress(ntdll, "RtlGetVersion");
    pRtlVerifyVersionInfo_t pRtlVerify = (pRtlVerifyVersionInfo_t)GetProcAddress(ntdll, "RtlVerifyVersionInfo");
    pGetFirmwareType_t pGetFw = (pGetFirmwareType_t)GetProcAddress(k32, "GetFirmwareType");

    CHECK(pVerNums != NULL && pDevFam != NULL && pRtlGetVer != NULL && pRtlVerify != NULL && pGetFw != NULL,
          "core sysinfo exports missing");

    DWORD kmaj = *(const volatile DWORD *)(uintptr_t)0x7FFE026Cu;
    DWORD kmin = *(const volatile DWORD *)(uintptr_t)0x7FFE0270u;
    DWORD kbld = *(const volatile DWORD *)(uintptr_t)0x7FFE0260u;

    DWORD vmaj = 0, vmin = 0, vbld = 0;
    pVerNums(&vmaj, &vmin, &vbld);
    CHECK(vmaj == kmaj && vmin == kmin && vbld == (0xF0000000u | kbld),
          "RtlGetNtVersionNumbers=%lu.%lu.%08lx vs KUSER=%lu.%lu.%08lx",
          (unsigned long)vmaj, (unsigned long)vmin, (unsigned long)vbld,
          (unsigned long)kmaj, (unsigned long)kmin, (unsigned long)(0xF0000000u | kbld));

    /* RW->RO no partial clobber on RtlGetNtVersionNumbers */
    DWORD *rw_dw = (DWORD *)rw;
    *rw_dw = 0xDEADBEEFu;
    EXPECT_AV(pVerNums(rw_dw, NULL, (DWORD *)ro));
    CHECK(*rw_dw == 0xDEADBEEFu, "RtlGetNtVersionNumbers clobbered rw maj before RO build fault: 0x%08lx", (unsigned long)*rw_dw);

    /* Straddling RW->RO DWORD on RtlGetNtVersionNumbers */
    memset(rw + 4094, 0xA5, 2);
    EXPECT_AV(pVerNums((DWORD *)(rw + 4094), NULL, NULL));
    CHECK(rw[4094] == 0xA5 && rw[4095] == 0xA5, "RtlGetNtVersionNumbers partially clobbered straddling DWORD");

    /* RtlGetDeviceFamilyInfoEnum normal + AV + zero partial clobber */
    ULONGLONG uap = 0; DWORD fam = 99, form = 99;
    pDevFam(&uap, &fam, &form);
    CHECK(fam == 3 && form == 0 && ((uap >> 48) & 0xFFFFu) == (kmaj & 0xFFFFu) &&
          ((uap >> 32) & 0xFFFFu) == (kmin & 0xFFFFu) && ((uap >> 16) & 0xFFFFu) == (kbld & 0xFFFFu),
          "RtlGetDeviceFamilyInfoEnum mismatch uap=0x%llx fam=%lu form=%lu",
          (unsigned long long)uap, (unsigned long)fam, (unsigned long)form);

    ULONGLONG *rw_u64 = (ULONGLONG *)rw;
    *rw_u64 = 0x1122334455667788ull;
    EXPECT_AV(pDevFam(rw_u64, NULL, (DWORD *)ro));
    CHECK(*rw_u64 == 0x1122334455667788ull, "RtlGetDeviceFamilyInfoEnum clobbered uap before RO form fault");

    memset(rw + 4092, 0x5A, 4);
    EXPECT_AV(pDevFam((ULONGLONG *)(rw + 4092), NULL, NULL));
    CHECK(all_eq(rw + 4092, 4, 0x5A), "RtlGetDeviceFamilyInfoEnum partially clobbered straddling uap");

    /* GetSystemInfo / GetNativeSystemInfo AV on RO/straddle */
    memset(rw + 4088, 0x3C, 8);
    EXPECT_AV(GetSystemInfo((SYSTEM_INFO *)(rw + 4088)));
    CHECK(all_eq(rw + 4088, 8, 0x3C), "GetSystemInfo partially clobbered straddling buffer");
    EXPECT_AV(GetNativeSystemInfo((SYSTEM_INFO *)ro));

    /* 3. H41-SYS-06: GetSystemTimeAdjustment */
    DWORD adj = 0, incr = 0; BOOL dis = FALSE;
    CHECK(GetSystemTimeAdjustment(&adj, &incr, &dis) && incr == 156250, "GetSystemTimeAdjustment normal");
    *rw_dw = 0xCAFEBABEu;
    SetLastError(0);
    CHECK(!GetSystemTimeAdjustment(rw_dw, NULL, (BOOL *)ro) && GetLastError() == ERROR_NOACCESS,
          "GetSystemTimeAdjustment RO disabled");
    CHECK(*rw_dw == 0xCAFEBABEu, "GetSystemTimeAdjustment clobbered adj before RO disabled");
    memset(rw + 4094, 0x7E, 2);
    SetLastError(0);
    CHECK(!GetSystemTimeAdjustment((DWORD *)(rw + 4094), NULL, NULL) && GetLastError() == ERROR_NOACCESS,
          "GetSystemTimeAdjustment straddle");
    CHECK(rw[4094] == 0x7E && rw[4095] == 0x7E, "GetSystemTimeAdjustment clobbered straddling adj");

    /* 4. H41-SYS-06: GetSystemTimes */
    FILETIME ft_i = {0}, ft_k = {0}, ft_u = {0};
    CHECK(GetSystemTimes(&ft_i, &ft_k, &ft_u), "GetSystemTimes normal");
    FILETIME *rw_ft = (FILETIME *)rw;
    rw_ft->dwLowDateTime = 0x11112222u; rw_ft->dwHighDateTime = 0x33334444u;
    SetLastError(0);
    CHECK(!GetSystemTimes(rw_ft, NULL, (FILETIME *)ro) && GetLastError() == ERROR_NOACCESS,
          "GetSystemTimes RO user");
    CHECK(rw_ft->dwLowDateTime == 0x11112222u && rw_ft->dwHighDateTime == 0x33334444u,
          "GetSystemTimes clobbered idle before RO user");
    memset(rw + 4092, 0x6B, 4);
    SetLastError(0);
    CHECK(!GetSystemTimes((FILETIME *)(rw + 4092), NULL, NULL) && GetLastError() == ERROR_NOACCESS,
          "GetSystemTimes straddling FILETIME");
    CHECK(all_eq(rw + 4092, 4, 0x6B), "GetSystemTimes clobbered straddling FILETIME low dword");

    /* 5. H41-SYS-08: GetProcessTimes & GetThreadTimes put_ft RW->RO straddle */
    memset(rw + 4092, 0x4D, 4);
    SetLastError(0);
    CHECK(!GetProcessTimes(GetCurrentProcess(), (FILETIME *)(rw + 4092), &ft_i, &ft_k, &ft_u) &&
          GetLastError() == ERROR_NOACCESS, "GetProcessTimes straddling FILETIME");
    CHECK(all_eq(rw + 4092, 4, 0x4D), "GetProcessTimes clobbered straddling FILETIME low dword");

    memset(rw + 4092, 0x9E, 4);
    SetLastError(0);
    CHECK(!GetThreadTimes(GetCurrentThread(), &ft_i, &ft_k, &ft_u, (FILETIME *)(rw + 4092)) &&
          GetLastError() == ERROR_NOACCESS, "GetThreadTimes straddling FILETIME");
    CHECK(all_eq(rw + 4092, 4, 0x9E), "GetThreadTimes clobbered straddling FILETIME low dword");

    rw_ft->dwLowDateTime = 0xAAAA1111u; rw_ft->dwHighDateTime = 0xBBBB2222u;
    SetLastError(0);
    CHECK(!GetProcessTimes(GetCurrentProcess(), rw_ft, &ft_i, &ft_k, (FILETIME *)ro) &&
          GetLastError() == ERROR_NOACCESS, "GetProcessTimes RO 4th arg");
    CHECK(rw_ft->dwLowDateTime == 0xAAAA1111u && rw_ft->dwHighDateTime == 0xBBBB2222u,
          "GetProcessTimes clobbered 1st FILETIME before RO 4th arg");

    /* 6. H41-SYS-06: GetFirmwareType */
    DWORD fw = 0;
    CHECK(pGetFw(&fw) && (fw == 1 || fw == 2), "GetFirmwareType normal");
    SetLastError(0);
    CHECK(!pGetFw(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetFirmwareType NULL");
    SetLastError(0);
    CHECK(!pGetFw((DWORD *)ro) && GetLastError() == ERROR_NOACCESS, "GetFirmwareType RO");
    memset(rw + 4094, 0xC3, 2);
    SetLastError(0);
    CHECK(!pGetFw((DWORD *)(rw + 4094)) && GetLastError() == ERROR_NOACCESS, "GetFirmwareType straddle");
    CHECK(rw[4094] == 0xC3 && rw[4095] == 0xC3, "GetFirmwareType clobbered straddling DWORD");

    /* 7. H41-SYS-05: GetVersionExA/W, RtlGetVersion, VerifyVersionInfoW, RtlVerifyVersionInfo */
    OSVERSIONINFOEXW viw;
    memset(&viw, 0, sizeof(viw));
    viw.dwOSVersionInfoSize = sizeof(viw);
    CHECK(GetVersionExW((OSVERSIONINFOW *)&viw) && (viw.dwMajorVersion == 6 || viw.dwMajorVersion == kmaj),
          "GetVersionExW normal maj=%lu", (unsigned long)viw.dwMajorVersion);
    CHECK(pRtlGetVer(&viw) == 0 && viw.dwMajorVersion == kmaj, "RtlGetVersion normal");

    /* Straddling OSVERSIONINFOEXW across RW->RO: dwOSVersionInfoSize in RW, tail in RO */
    OSVERSIONINFOEXW *straddle_w = (OSVERSIONINFOEXW *)(rw + 4096 - 16);
    memset(rw + 4096 - 16, 0x77, 16);
    straddle_w->dwOSVersionInfoSize = sizeof(OSVERSIONINFOEXW);
    SetLastError(0);
    CHECK(!GetVersionExW((OSVERSIONINFOW *)straddle_w) && GetLastError() == ERROR_NOACCESS,
          "GetVersionExW straddle");
    CHECK(all_eq(rw + 4096 - 12, 12, 0x77), "GetVersionExW clobbered straddling RW bytes");

    CHECK(pRtlGetVer(straddle_w) == (LONG)STATUS_ACCESS_VIOLATION, "RtlGetVersion straddle");
    CHECK(all_eq(rw + 4096 - 12, 12, 0x77), "RtlGetVersion clobbered straddling RW bytes");

    OSVERSIONINFOEXA *straddle_a = (OSVERSIONINFOEXA *)(rw + 4096 - 16);
    memset(rw + 4096 - 16, 0x66, 16);
    straddle_a->dwOSVersionInfoSize = sizeof(OSVERSIONINFOEXA);
    SetLastError(0);
    CHECK(!GetVersionExA((OSVERSIONINFOA *)straddle_a) && GetLastError() == ERROR_NOACCESS,
          "GetVersionExA straddle");
    CHECK(all_eq(rw + 4096 - 12, 12, 0x66), "GetVersionExA clobbered straddling RW bytes");

    /* VerifyVersionInfoW / RtlVerifyVersionInfo on NOACCESS & straddling RW->NOACCESS */
    ULONGLONG cond = VerSetConditionMask(0, VER_MAJORVERSION, VER_GREATER_EQUAL);
    SetLastError(0);
    CHECK(!VerifyVersionInfoW((OSVERSIONINFOEXW *)na, VER_MAJORVERSION, cond) && GetLastError() == ERROR_NOACCESS,
          "VerifyVersionInfoW NOACCESS");
    CHECK(pRtlVerify((OSVERSIONINFOEXW *)na, VER_MAJORVERSION, cond) == (LONG)STATUS_ACCESS_VIOLATION,
          "RtlVerifyVersionInfo NOACCESS");

    /* 8. GetComputerNameW / GetUserNameW / GetLogicalProcessorInformation probes */
    DWORD cn = 64;
    SetLastError(0);
    CHECK(!GetComputerNameW((LPWSTR)ro, &cn) && GetLastError() == ERROR_NOACCESS, "GetComputerNameW RO buf");
    SetLastError(0);
    CHECK(!GetComputerNameW((LPWSTR)rw, (DWORD *)ro) && GetLastError() == ERROR_NOACCESS, "GetComputerNameW RO len");
    DWORD un = 64;
    SetLastError(0);
    CHECK(!GetUserNameW((LPWSTR)ro, &un) && GetLastError() == ERROR_NOACCESS, "GetUserNameW RO buf");
    DWORD lplen = 4096;
    SetLastError(0);
    CHECK(!GetLogicalProcessorInformation((PSYSTEM_LOGICAL_PROCESSOR_INFORMATION)ro, &lplen) &&
          GetLastError() == ERROR_NOACCESS, "GetLogicalProcessorInformation RO buf");
}

static void test_user32_xproc(BYTE *rw, BYTE *ro, BYTE *na)
{
    char self_path[MAX_PATH];
    DWORD plen = GetModuleFileNameA(NULL, self_path, MAX_PATH);
    CHECK(plen > 0 && plen < MAX_PATH, "GetModuleFileNameA");

    char ev_name[64];
    snprintf(ev_name, sizeof(ev_name), "Local\\H41XProcReady_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(ev != NULL, "CreateEventA");

    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE rpipe = NULL, wpipe = NULL;
    CHECK(CreatePipe(&rpipe, &wpipe, &sa, 0), "CreatePipe");
    SetHandleInformation(rpipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = wpipe;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    char cmd[MAX_PATH + 128];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-win %s", self_path, ev_name);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(wpipe);
    CHECK(ok, "CreateProcessA child-win");
    if (!ok) { CloseHandle(rpipe); CloseHandle(ev); return; }

    DWORD wr = WaitForSingleObject(ev, 10000);
    CHECK(wr == WAIT_OBJECT_0, "child-win ready wait=%lu", (unsigned long)wr);

    char line[128] = {0};
    DWORD got = 0;
    ReadFile(rpipe, line, sizeof(line) - 1, &got, NULL);
    CloseHandle(rpipe);

    unsigned long long hval = 0;
    CHECK(sscanf(line, "HWND=%llu", &hval) == 1 && hval != 0, "parse child HWND from '%s'", line);
    HWND child = (HWND)(uintptr_t)hval;

    if (child) {
        /* 1. MK_NCCALC valid call */
        NCCALCSIZE_PARAMS ncp;
        WINDOWPOS wpos;
        memset(&ncp, 0, sizeof(ncp));
        memset(&wpos, 0, sizeof(wpos));
        ncp.lppos = &wpos;
        LRESULT r = SendMessageW(child, WM_NCCALCSIZE, TRUE, (LPARAM)&ncp);
        CHECK(r == 0x123 && ncp.rgrc[0].left == 11 && ncp.rgrc[0].bottom == 444 && wpos.x == 77 && wpos.cy == 600,
              "MK_NCCALC valid r=%ld left=%ld x=%d", (long)r, (long)ncp.rgrc[0].left, wpos.x);

        /* 2. MK_NCCALC RW->RO partial clobber: ncp in RW (sentinel rgrc), lppos points to RO page! */
        NCCALCSIZE_PARAMS *rw_ncp = (NCCALCSIZE_PARAMS *)rw;
        memset(rw_ncp, 0x55, sizeof(*rw_ncp));
        rw_ncp->lppos = (WINDOWPOS *)ro;
        SetLastError(0);
        r = SendMessageW(child, WM_NCCALCSIZE, TRUE, (LPARAM)rw_ncp);
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "MK_NCCALC RO lppos expected ERROR_NOACCESS, r=%ld", (long)r);
        CHECK(all_eq((const BYTE *)rw_ncp->rgrc, sizeof(rw_ncp->rgrc), 0x55),
              "MK_NCCALC clobbered rgrc before failing on RO lppos!");

        /* 3. MK_NCCALC straddling NCCALCSIZE_PARAMS across RW->RO */
        NCCALCSIZE_PARAMS *str_ncp = (NCCALCSIZE_PARAMS *)(rw + 4096 - 16);
        memset(rw + 4096 - 16, 0x33, 16);
        SetLastError(0);
        r = SendMessageW(child, WM_NCCALCSIZE, TRUE, (LPARAM)str_ncp);
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "MK_NCCALC straddle");
        CHECK(all_eq(rw + 4096 - 16, 16, 0x33), "MK_NCCALC straddle clobbered RW prefix");

        /* 4. MK_GETSEL: wp in RW (sentinel), lp in RO -> zero partial clobber */
        DWORD *rw_sel = (DWORD *)rw;
        *rw_sel = 0xFEEDFACEu;
        SetLastError(0);
        r = SendMessageW(child, EM_GETSEL, (WPARAM)rw_sel, (LPARAM)ro);
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "MK_GETSEL RO lp");
        CHECK(*rw_sel == 0xFEEDFACEu, "MK_GETSEL clobbered wp before RO lp");

        /* 5. MK_TEXT_OUT (W and A) straddling RW->RO */
        memset(rw + 4096 - 4, 0x22, 4);
        SetLastError(0);
        r = SendMessageW(child, WM_GETTEXT, 32, (LPARAM)(rw + 4096 - 4));
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "WM_GETTEXT W straddle");
        CHECK(all_eq(rw + 4096 - 4, 4, 0x22), "WM_GETTEXT W straddle clobbered RW prefix");

        memset(rw + 4096 - 4, 0x44, 4);
        SetLastError(0);
        r = SendMessageA(child, WM_GETTEXT, 32, (LPARAM)(rw + 4096 - 4));
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "WM_GETTEXT A straddle");
        CHECK(all_eq(rw + 4096 - 4, 4, 0x44), "WM_GETTEXT A straddle clobbered RW prefix");

        /* 6. MK_WINDOWPOS / MK_FIXED / MK_ARRAY_OUT on RO / straddle */
        memset(rw + 4096 - 8, 0x66, 8);
        SetLastError(0);
        r = SendMessageW(child, WM_WINDOWPOSCHANGING, 0, (LPARAM)(rw + 4096 - 8));
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "MK_WINDOWPOS straddle");
        CHECK(all_eq(rw + 4096 - 8, 8, 0x66), "MK_WINDOWPOS straddle clobbered RW prefix");

        memset(rw + 4096 - 4, 0x77, 4);
        SetLastError(0);
        r = SendMessageW(child, WM_SIZING, 1, (LPARAM)(rw + 4096 - 4));
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "MK_FIXED straddle");
        CHECK(all_eq(rw + 4096 - 4, 4, 0x77), "MK_FIXED straddle clobbered RW prefix");

        memset(rw + 4096 - 4, 0x88, 4);
        SetLastError(0);
        r = SendMessageW(child, LB_GETSELITEMS, 2, (LPARAM)(rw + 4096 - 4));
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "MK_ARRAY_OUT straddle");
        CHECK(all_eq(rw + 4096 - 4, 4, 0x88), "MK_ARRAY_OUT straddle clobbered RW prefix");

        /* 7. MK_COPYDATA valid + NOACCESS */
        COPYDATASTRUCT cds = { 0x55AA, 4, (void *)"ABCD" };
        r = SendMessageW(child, WM_COPYDATA, 0, (LPARAM)&cds);
        CHECK(r == 0x777, "MK_COPYDATA valid r=%ld", (long)r);
        SetLastError(0);
        r = SendMessageW(child, WM_COPYDATA, 0, (LPARAM)na);
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "MK_COPYDATA NOACCESS struct");

        SendMessageW(child, WM_USER + 99, 0, 0);
    }

    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev);
}

static void test_eventlog(BYTE *rw, BYTE *ro, BYTE *na)
{
    HANDLE h = RegisterEventSourceW(NULL, L"H41EventLogTestSrc");
    CHECK(h != NULL, "RegisterEventSourceW");
    if (!h) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL && NotifyChangeEventLog(h, ev), "NotifyChangeEventLog");

    BYTE sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; /* S-1-5-18 */
    BYTE payload[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const WCHAR *strs[1] = { L"H41EventMsg" };
    CHECK(ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 0x1440, sid, 1, sizeof(payload), strs, payload),
          "ReportEventW normal");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "NotifyChangeEventLog signaled");

    /* Invalid / NOACCESS sid and data */
    SetLastError(0);
    CHECK(!ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 0x1441, na, 0, 0, NULL, NULL) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "ReportEventW NOACCESS sid");
    SetLastError(0);
    CHECK(!ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 0x1442, NULL, 0, 16, NULL, na) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "ReportEventW NOACCESS data");

    /* Concurrent TOCTOU race on sid + data during ReportEventW */
    BYTE *race_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "VirtualAlloc race_page");
    if (race_page) {
        memcpy(race_page, sid, sizeof(sid));
        memcpy(race_page + 64, payload, sizeof(payload));
        race_ctx_t rctx = { 0, race_page };
        HANDLE th = CreateThread(NULL, 0, protect_racer, &rctx, 0, NULL);
        CHECK(th != NULL, "CreateThread protect_racer");
        if (th) {
            for (int i = 0; i < 120; i++) {
                (void)ReportEventW(h, EVENTLOG_INFORMATION_TYPE, 0, 0x1450 + (DWORD)i,
                                   race_page, 1, sizeof(payload), strs, race_page + 64);
            }
            InterlockedExchange(&rctx.stop, 1);
            WaitForSingleObject(th, 5000);
            CloseHandle(th);
        }
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    /* ReadEventLogW RO buf / straddle */
    HANDLE hr = OpenEventLogW(NULL, L"Application");
    CHECK(hr != NULL, "OpenEventLogW");
    if (hr) {
        DWORD rd = 0, need = 0;
        SetLastError(0);
        CHECK(!ReadEventLogW(hr, EVENTLOG_SEQUENTIAL_READ | EVENTLOG_FORWARDS_READ, 0, ro, 512, &rd, &need),
              "ReadEventLogW RO buf");

        /* GetEventLogInformation: RW needed sentinel + RO buf -> zero clobber of needed */
        DWORD *rw_need = (DWORD *)rw;
        *rw_need = 0xCAFE1234u;
        SetLastError(0);
        CHECK(!GetEventLogInformation(hr, 0, ro, sizeof(DWORD), rw_need), "GetEventLogInformation RO buf");
        CHECK(*rw_need == 0xCAFE1234u, "GetEventLogInformation clobbered needed before RO buf check");

        DWORD info_val = 0, info_need = 0;
        CHECK(GetEventLogInformation(hr, 0, &info_val, sizeof(info_val), &info_need) && info_need == sizeof(DWORD),
              "GetEventLogInformation normal");

        CloseEventLog(hr);
    }

    CloseHandle(ev);
    DeregisterEventSource(h);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--child-win") == 0)
        return run_child_window(argv[2]);

    PVOID veh = AddVectoredExceptionHandler(1, veh_catch_av);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    /* 3 contiguous pages: [0]=RW, [1]=RO, [2]=NOACCESS */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 3 pages");
    if (!pages) return 1;
    DWORD old = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &old), "VirtualProtect RO");
    CHECK(VirtualProtect(pages + 2 * 4096, 4096, PAGE_NOACCESS, &old), "VirtualProtect NOACCESS");

    BYTE *rw = pages;
    BYTE *ro = pages + 4096;
    BYTE *na = pages + 2 * 4096;

    test_kuser_and_sysinfo(rw, ro, na);
    test_user32_xproc(rw, ro, na);
    test_eventlog(rw, ro, na);

    VirtualFree(pages, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail) {
        fprintf(stderr, "TEST_H41_P1_U32X_SYSINFO_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H41_P1_U32X_SYSINFO_1440 OK\n");
    return 0;
}
