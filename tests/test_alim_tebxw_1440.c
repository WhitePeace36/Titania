/* Regression test for P0 artificial runtime limits:
 *  - SIB-ALIM-1:  TEB_MAX_ARENAS=32 (~3,943 threads on i386) & LIVE_TEB_MAX=4096 (src/process.cpp)
 *  - SIB-ALIM-3:  TT_XWIN_MAX=16384 -> 65536, WM_COPYDATA/TT_XM_MAX > 64 MiB,
 *                 WM_DDE_EXECUTE/WM_DDE_DATA > 16 MiB, cross-process PrintWindow > 48 MiB (5K)
 *  - SIB-ALIM-5:  AWE AllocateUserPhysicalPages single-call > 64K pages & total > 1 GiB (AWE_MAX_CAP)
 *  - SIB-ALIM-6:  httpapi.dll MAX_CONNECTIONS > 1024, MAX_FILE_CHUNK_LEN > 128 MiB streaming,
 *                 fragment cache > 1024 entries & > 16 MiB
 *  - SIB-ALIM-9:  PEB environment block > 1M WCHARs (GetEnvironmentVariableW / GetEnvironmentStringsW / SetEnvironmentVariableW)
 *  - SIB-ALIM-10: GetDriveTypeW(NULL/"\\") and GetVolumeInformationW(NULL/".\\") with CWD > 1040 chars
 */
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
#include <dde.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)

/* ================================================================== SIB-ALIM-1: > 4096 concurrent threads */
static DWORD WINAPI wait_event_thread(LPVOID p)
{
    WaitForSingleObject((HANDLE)p, 15000);
    return 0;
}

static void test_alim1_threads(void)
{
#ifdef _WIN64
    const int N = 4150;
#else
    /* On 32-bit LAA, 4 GiB VA caps total ~1.6 MiB thread stacks around ~2,350; place a sparse
     * 64 KiB picket fence every 1.56 MiB (1.5 MiB gap < 2 MiB) so teb_slot_alloc falls back to 1 MiB arenas (56 slots),
     * forcing >32 arenas (old TEB_MAX_ARENAS=32 caps at 223 + 31*56 = 1,959 slots -> 1,958 workers). */
    const int N = 2000;
    void *pins[2400];
    int npins = 0;
    for (uintptr_t addr = 0x10000000u; addr < 0xF0000000u && npins < 2400; addr += 0x190000u) {
        void *p = VirtualAlloc((void *)addr, 0x10000u, MEM_RESERVE, PAGE_NOACCESS);
        if (p) pins[npins++] = p;
    }
#endif
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL);
    HANDLE *hs = (HANDLE *)calloc((size_t)N, sizeof(HANDLE));
    CHECK(hs != NULL);
    if (!ev || !hs) {
        if (ev) CloseHandle(ev);
        free(hs);
#ifndef _WIN64
        for (int i = 0; i < npins; i++) VirtualFree(pins[i], 0, MEM_RELEASE);
#endif
        return;
    }

    int created = 0;
    for (int i = 0; i < N; i++) {
        HANDLE h = CreateThread(NULL, 4096, wait_event_thread, ev, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (!h) {
            printf("FAIL alim1: CreateThread failed at %d/%d (gle=%lu)\n", i, N, (unsigned long)GetLastError());
            break;
        }
        hs[created++] = h;
    }
    CHECK(created == N);
    SetEvent(ev);
    for (int i = 0; i < created; ) {
        int batch = created - i;
        if (batch > MAXIMUM_WAIT_OBJECTS) batch = MAXIMUM_WAIT_OBJECTS;
        DWORD wr = WaitForMultipleObjects((DWORD)batch, hs + i, TRUE, 15000);
        CHECK(wr < WAIT_OBJECT_0 + (DWORD)batch);
        for (int j = 0; j < batch; j++) CloseHandle(hs[i + j]);
        i += batch;
    }
    CloseHandle(ev);
    free(hs);
#ifndef _WIN64
    for (int i = 0; i < npins; i++) VirtualFree(pins[i], 0, MEM_RELEASE);
#endif
}

/* ================================================================== SIB-ALIM-3: HWND cap (65536) & xproc payloads */
static void test_alim3_hwnd_cap(void)
{
    const int N = 16500;
    CHECK(GetDesktopWindow() == (HWND)(uintptr_t)0x10010);
    HWND *ws = (HWND *)calloc((size_t)N, sizeof(HWND));
    CHECK(ws != NULL);
    if (!ws) return;
    int created = 0;
    for (int i = 0; i < N; i++) {
        HWND h = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
        if (!h) {
            printf("FAIL alim3_hwnd: CreateWindowExW failed at %d/%d (gle=%lu)\n", i, N, (unsigned long)GetLastError());
            break;
        }
        ws[created++] = h;
    }
    CHECK(created == N);
    if (created > 0) {
        CHECK(IsWindow(ws[0]));
        CHECK(IsWindow(ws[created - 1]));
    }
    for (int i = 0; i < created; i++) DestroyWindow(ws[i]);
    free(ws);
}

#define MSG_CHILD_READY  (WM_APP + 1)
#define MSG_DDE_EXEC_OK  (WM_APP + 2)
#define MSG_DDE_DATA_OK  (WM_APP + 3)
#define MSG_CHILD_EXTRA  (WM_APP + 4)
#define MSG_CHILD_QUIT   (WM_APP + 99)

static HWND g_parent_hwnd;
static HWND g_child_msg_hwnd, g_child_5k_hwnd, g_child_lb_hwnd, g_child_nolen_hwnd;
static int g_dde_exec_ok, g_dde_data_ok;

static LRESULT CALLBACK xproc_child_msg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COPYDATA) {
        const COPYDATASTRUCT *cds = (const COPYDATASTRUCT *)lp;
        const size_t want = 65u << 20;
        if (cds && cds->dwData == 0x1440u && cds->cbData == want && cds->lpData) {
            const uint8_t *p = (const uint8_t *)cds->lpData;
            if (p[0] == 0xA1 && p[want / 2] == 0xB2 && p[want - 1] == 0xC3)
                return 0x1440CD;
        }
        return 0;
    }
    if (m == WM_DDE_EXECUTE) {
        HGLOBAL hg = (HGLOBAL)lp;
        SIZE_T sz = hg ? GlobalSize(hg) : 0;
        const size_t want = 17u << 20;
        int ok = 0;
        if (sz == want) {
            const uint8_t *p = (const uint8_t *)GlobalLock(hg);
            if (p) {
                if (p[0] == 0xD1 && p[want / 2] == 0xE2 && p[want - 1] == 0xF3) ok = 1;
                GlobalUnlock(hg);
            }
        }
        if (hg) GlobalFree(hg);
        PostMessageW((HWND)wp, MSG_DDE_EXEC_OK, (WPARAM)ok, (LPARAM)sz);
        return 0;
    }
    if (m == WM_DDE_DATA) {
        UINT_PTR lo = 0, hi = 0;
        const size_t want = 17u << 20;
        int ok = 0;
        SIZE_T sz = 0;
        if (UnpackDDElParam(WM_DDE_DATA, lp, &lo, &hi)) {
            HGLOBAL hg = (HGLOBAL)lo;
            sz = hg ? GlobalSize(hg) : 0;
            if (hi == 0x1234u && sz == want) {
                const uint8_t *p = (const uint8_t *)GlobalLock(hg);
                if (p) {
                    if (p[0] == 0x31 && p[want / 2] == 0x42 && p[want - 1] == 0x53) ok = 1;
                    GlobalUnlock(hg);
                }
            }
            if (hg) GlobalFree(hg);
            FreeDDElParam(WM_DDE_DATA, lp);
        }
        PostMessageW((HWND)wp, MSG_DDE_DATA_OK, (WPARAM)ok, (LPARAM)sz);
        return 0;
    }
    if (m == WM_GETTEXTLENGTH) return 70000;
    if (m == WM_GETTEXT && wp > 0 && lp) {
        size_t n = 70000;
        if (n >= (size_t)wp) n = (size_t)wp - 1;
        WCHAR *out = (WCHAR *)lp;
        for (size_t i = 0; i < n; i++) out[i] = L'Z';
        out[n] = 0;
        return (LRESULT)n;
    }
    if (m == MSG_CHILD_QUIT) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK xproc_child_5k_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        SetPixel(dc, 0, 0, RGB(0x12, 0x34, 0x56));
        SetPixel(dc, 5119, 2879, RGB(0xAB, 0xCD, 0xEF));
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK xproc_child_lb_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == LB_GETSELCOUNT) return 2;
    if (m == LB_GETSELITEMS && wp > 0 && lp) {
        int *arr = (int *)lp;
        int n = wp >= 2 ? 2 : (int)wp;
        if (n >= 1) arr[0] = 0;
        if (n >= 2) arr[1] = 2;
        return n;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static LRESULT CALLBACK xproc_child_nolen_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETTEXT && wp > 0 && lp) {
        size_t n = 70000;
        if (n >= (size_t)wp) n = (size_t)wp - 1;
        WCHAR *out = (WCHAR *)lp;
        for (size_t i = 0; i < n; i++) out[i] = L'Q';
        out[n] = 0;
        return (LRESULT)n;
    }
    /* Deliberately do NOT override WM_GETTEXTLENGTH (returns 0 via DefWindowProc) */
    return DefWindowProcW(h, m, wp, lp);
}

static int run_xproc_child(HWND parent)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = xproc_child_msg_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Alim1440MsgCls";
    RegisterClassW(&wc);

    WNDCLASSW wc5 = { 0 };
    wc5.lpfnWndProc = xproc_child_5k_proc;
    wc5.hInstance = GetModuleHandleW(NULL);
    wc5.lpszClassName = L"Alim14405kCls";
    RegisterClassW(&wc5);

    WNDCLASSW wclb = { 0 };
    wclb.lpfnWndProc = xproc_child_lb_proc;
    wclb.hInstance = GetModuleHandleW(NULL);
    wclb.lpszClassName = L"Alim1440LbCls";
    RegisterClassW(&wclb);

    WNDCLASSW wcn = { 0 };
    wcn.lpfnWndProc = xproc_child_nolen_proc;
    wcn.hInstance = GetModuleHandleW(NULL);
    wcn.lpszClassName = L"Alim1440NoLenCls";
    RegisterClassW(&wcn);

    HWND hMsg = CreateWindowExW(0, L"Alim1440MsgCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    HWND h5k = CreateWindowExW(0, L"Alim14405kCls", L"", WS_POPUP | WS_VISIBLE, 0, 0, 5120, 2880, NULL, NULL, wc5.hInstance, NULL);
    HWND hLb = CreateWindowExW(0, L"Alim1440LbCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wclb.hInstance, NULL);
    HWND hNoLen = CreateWindowExW(0, L"Alim1440NoLenCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wcn.hInstance, NULL);
    if (!hMsg || !h5k || !hLb || !hNoLen) return 2;

    PostMessageW(parent, MSG_CHILD_EXTRA, (WPARAM)hLb, (LPARAM)hNoLen);
    PostMessageW(parent, MSG_CHILD_READY, (WPARAM)hMsg, (LPARAM)h5k);

    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyWindow(hNoLen);
    DestroyWindow(hLb);
    DestroyWindow(h5k);
    DestroyWindow(hMsg);
    return 0;
}

static LRESULT CALLBACK xproc_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == MSG_CHILD_EXTRA) {
        g_child_lb_hwnd = (HWND)wp;
        g_child_nolen_hwnd = (HWND)lp;
        return 0;
    }
    if (m == MSG_CHILD_READY) {
        g_child_msg_hwnd = (HWND)wp;
        g_child_5k_hwnd = (HWND)lp;
        return 0;
    }
    if (m == MSG_DDE_EXEC_OK) {
        g_dde_exec_ok = wp ? 1 : -1;
        return 0;
    }
    if (m == MSG_DDE_DATA_OK) {
        g_dde_data_ok = wp ? 1 : -1;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static int pump_until_flag(const volatile int *flag, DWORD timeout_ms)
{
    DWORD start = GetTickCount();
    while (!*flag) {
        DWORD el = GetTickCount() - start;
        if (el >= timeout_ms) return 0;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (*flag) return 1;
        MsgWaitForMultipleObjects(0, NULL, FALSE, timeout_ms - el < 50 ? timeout_ms - el : 50, QS_ALLINPUT);
    }
    return 1;
}

typedef struct {
    HWND hMsg, hLb, hNoLen;
    int ok;
} small_stack_xproc_arg;

static DWORD WINAPI small_stack_xproc_thread(LPVOID arg)
{
    small_stack_xproc_arg *a = (small_stack_xproc_arg *)arg;
    /* Exercises tt_xm_read memfd reply + LB_GETSELITEMS(0x7FFFFFFF) + WM_GETTEXT > 65536 on a 64 KiB guest stack */
    WCHAR *tbuf = (WCHAR *)malloc(70006 * sizeof(WCHAR));
    if (!tbuf) return 1;
    LRESULT r1 = SendMessageW(a->hMsg, WM_GETTEXT, 0x7FFFFFFFu, (LPARAM)tbuf);
    int ok1 = (r1 == 70000 && tbuf[0] == L'Z' && tbuf[69999] == L'Z');
    memset(tbuf, 0, 70006 * sizeof(WCHAR));
    LRESULT r2 = SendMessageW(a->hNoLen, WM_GETTEXT, 70005u, (LPARAM)tbuf);
    int ok2 = (r2 == 70000 && tbuf[0] == L'Q' && tbuf[69999] == L'Q');
    free(tbuf);
    int sel[8] = { -1, -1, -1 };
    LRESULT r3 = SendMessageW(a->hLb, LB_GETSELITEMS, 0x7FFFFFFFu, (LPARAM)sel);
    int ok3 = (r3 == 2 && sel[0] == 0 && sel[1] == 2 && sel[2] == -1);
    if (ok1 && ok2 && ok3) a->ok = 1;
    else printf("FAIL small_stack_xproc: ok1=%d(r=%ld) ok2=%d(r=%ld) ok3=%d(r=%ld)\n",
                ok1, (long)r1, ok2, (long)r2, ok3, (long)r3);
    return 0;
}

static void test_alim3_xproc_payloads(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = xproc_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Alim1440ParentCls";
    RegisterClassW(&wc);
    g_parent_hwnd = CreateWindowExW(0, L"Alim1440ParentCls", L"", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(g_parent_hwnd != NULL);
    if (!g_parent_hwnd) return;

    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    CHECK(GetModuleFileNameW(NULL, exe, MAX_PATH) > 0);
    swprintf(cmd, MAX_PATH + 64, L"\"%ls\" xproc_child %Ix", exe, (size_t)(uintptr_t)g_parent_hwnd);

    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    if (!pi.hProcess) { DestroyWindow(g_parent_hwnd); return; }

    /* Wait for child ready */
    DWORD start = GetTickCount();
    while (!g_child_msg_hwnd && GetTickCount() - start < 5000) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        if (!g_child_msg_hwnd) MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 50, QS_ALLINPUT);
    }
    CHECK(g_child_msg_hwnd != NULL && g_child_5k_hwnd != NULL);

    if (g_child_msg_hwnd && g_child_5k_hwnd) {
        /* 1. Cross-process WM_COPYDATA 65 MiB (> old 64 MiB TT_XM_MAX) */
        const size_t csz = 65u << 20;
        uint8_t *cbuf = (uint8_t *)VirtualAlloc(NULL, csz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(cbuf != NULL);
        if (cbuf) {
            cbuf[0] = 0xA1; cbuf[csz / 2] = 0xB2; cbuf[csz - 1] = 0xC3;
            COPYDATASTRUCT cds = { 0x1440u, (DWORD)csz, cbuf };
            LRESULT lr = SendMessageW(g_child_msg_hwnd, WM_COPYDATA, (WPARAM)g_parent_hwnd, (LPARAM)&cds);
            CHECK(lr == 0x1440CD);
            VirtualFree(cbuf, 0, MEM_RELEASE);
        }

        /* 2. Cross-process WM_DDE_EXECUTE 17 MiB (> old 16 MiB cap) */
        const size_t dsz = 17u << 20;
        HGLOBAL hge = GlobalAlloc(GMEM_MOVEABLE, dsz);
        CHECK(hge != NULL);
        if (hge) {
            uint8_t *p = (uint8_t *)GlobalLock(hge);
            if (p) { p[0] = 0xD1; p[dsz / 2] = 0xE2; p[dsz - 1] = 0xF3; GlobalUnlock(hge); }
            g_dde_exec_ok = 0;
            BOOL pok = PostMessageW(g_child_msg_hwnd, WM_DDE_EXECUTE, (WPARAM)g_parent_hwnd, (LPARAM)hge);
            CHECK(pok);
            if (pok) CHECK(pump_until_flag(&g_dde_exec_ok, 5000) && g_dde_exec_ok == 1);
            GlobalFree(hge);
        }

        /* 3. Cross-process WM_DDE_DATA 17 MiB (> old 16 MiB cap) */
        HGLOBAL hgd = GlobalAlloc(GMEM_MOVEABLE, dsz);
        CHECK(hgd != NULL);
        if (hgd) {
            uint8_t *p = (uint8_t *)GlobalLock(hgd);
            if (p) { p[0] = 0x31; p[dsz / 2] = 0x42; p[dsz - 1] = 0x53; GlobalUnlock(hgd); }
            g_dde_data_ok = 0;
            LPARAM dlp = PackDDElParam(WM_DDE_DATA, (UINT_PTR)hgd, 0x1234u);
            BOOL pok = PostMessageW(g_child_msg_hwnd, WM_DDE_DATA, (WPARAM)g_parent_hwnd, dlp);
            CHECK(pok);
            if (pok) CHECK(pump_until_flag(&g_dde_data_ok, 5000) && g_dde_data_ok == 1);
            else FreeDDElParam(WM_DDE_DATA, dlp);
            GlobalFree(hgd);
        }

        /* 4. Cross-process PrintWindow 5120x2880 (5K = 59 MiB > old 48 MiB XC_PRINTWINDOW cap) */
        HDC mdc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi;
        memset(&bmi, 0, sizeof bmi);
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 5120;
        bmi.bmiHeader.biHeight = -2880;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        bmi.bmiHeader.biCompression = BI_RGB;
        void *bits = NULL;
        HBITMAP hbmp = CreateDIBSection(mdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
        CHECK(mdc != NULL && hbmp != NULL && bits != NULL);
        if (mdc && hbmp && bits) {
            HGDIOBJ old = SelectObject(mdc, hbmp);
            BOOL pw = PrintWindow(g_child_5k_hwnd, mdc, 0);
            CHECK(pw == TRUE);
            if (pw) {
                uint32_t *px = (uint32_t *)bits;
                /* DIB 32bpp is 0x00RRGGBB */
                CHECK((px[0] & 0xFFFFFFu) == 0x123456u);
                CHECK((px[(size_t)2879 * 5120u + 5119u] & 0xFFFFFFu) == 0xABCDEFu);
            }
            SelectObject(mdc, old);
        }
        if (hbmp) DeleteObject(hbmp);
        if (mdc) DeleteDC(mdc);

        /* 5. Review R1 pins: small 64 KiB stack thread doing memfd-backed WM_GETTEXT > 65536 (both
         *    normal WM_GETTEXTLENGTH and custom no-WM_GETTEXTLENGTH) + LB_GETSELITEMS(0x7FFFFFFF) */
        CHECK(g_child_lb_hwnd != NULL && g_child_nolen_hwnd != NULL);
        if (g_child_lb_hwnd && g_child_nolen_hwnd) {
            small_stack_xproc_arg ssa = { g_child_msg_hwnd, g_child_lb_hwnd, g_child_nolen_hwnd, 0 };
            HANDLE sth = CreateThread(NULL, 65536, small_stack_xproc_thread, &ssa, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
            CHECK(sth != NULL);
            if (sth) {
                CHECK(WaitForSingleObject(sth, 5000) == WAIT_OBJECT_0);
                CloseHandle(sth);
            }
            CHECK(ssa.ok == 1);
        }

        PostMessageW(g_child_msg_hwnd, MSG_CHILD_QUIT, 0, 0);
    }

    if (WaitForSingleObject(pi.hProcess, 5000) != WAIT_OBJECT_0)
        TerminateProcess(pi.hProcess, 1);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    DestroyWindow(g_parent_hwnd);
}

/* ================================================================== SIB-ALIM-6: httpapi limits */
static unsigned short pick_free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    unsigned short port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        int slen = sizeof sa;
        if (getsockname(s, (struct sockaddr *)&sa, &slen) == 0)
            port = ntohs(sa.sin_port);
    }
    closesocket(s);
    return port;
}

static SOCKET connect_loopback(unsigned short port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

typedef struct {
    unsigned short port;
    uint64_t expected_len;
    uint64_t head_canary, tail_canary;
    int ok;
} stream_client_arg;

static DWORD WINAPI stream_client_thread(LPVOID arg)
{
    stream_client_arg *a = (stream_client_arg *)arg;
    SOCKET s = connect_loopback(a->port);
    if (s == INVALID_SOCKET) return 1;
    char req[256];
    int rl = snprintf(req, sizeof req,
        "GET /alim6/stream HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n", a->port);
    if (send(s, req, rl, 0) != rl) { closesocket(s); return 1; }

    char *buf = (char *)malloc(65536);
    if (!buf) { closesocket(s); return 1; }
    int hdr_done = 0;
    char hdr[4096];
    size_t hdr_len = 0;
    uint64_t body_got = 0;
    uint64_t got_head = 0, got_tail = 0;
    uint8_t tail_ring[8] = { 0 };
    size_t tail_fill = 0;

    for (;;) {
        int n = recv(s, buf, 65536, 0);
        if (n <= 0) break;
        const char *p = buf;
        size_t rem = (size_t)n;
        if (!hdr_done) {
            size_t take = rem < sizeof(hdr) - 1 - hdr_len ? rem : sizeof(hdr) - 1 - hdr_len;
            memcpy(hdr + hdr_len, p, take);
            hdr_len += take;
            hdr[hdr_len] = 0;
            char *eoh = strstr(hdr, "\r\n\r\n");
            if (eoh) {
                hdr_done = 1;
                size_t hdr_total = (size_t)((eoh + 4) - hdr);
                size_t extra_in_hdr = hdr_len - hdr_total;
                /* process extra_in_hdr bytes from hdr + hdr_total, then remaining p + take */
                const uint8_t *ep = (const uint8_t *)(hdr + hdr_total);
                for (size_t k = 0; k < extra_in_hdr; k++) {
                    if (body_got < 8) ((uint8_t *)&got_head)[body_got] = ep[k];
                    if (tail_fill < 8) tail_ring[tail_fill++] = ep[k];
                    else { memmove(tail_ring, tail_ring + 1, 7); tail_ring[7] = ep[k]; }
                    body_got++;
                }
                p += take;
                rem -= take;
            } else {
                continue;
            }
        }
        if (rem > 0) {
            if (body_got < 8) {
                size_t htake = (size_t)(8 - body_got);
                if (htake > rem) htake = rem;
                memcpy((uint8_t *)&got_head + body_got, p, htake);
            }
            if (rem >= 8) {
                memcpy(tail_ring, p + rem - 8, 8);
                tail_fill = 8;
            } else {
                for (size_t k = 0; k < rem; k++) {
                    if (tail_fill < 8) tail_ring[tail_fill++] = (uint8_t)p[k];
                    else { memmove(tail_ring, tail_ring + 1, 7); tail_ring[7] = (uint8_t)p[k]; }
                }
            }
            body_got += rem;
        }
    }
    memcpy(&got_tail, tail_ring, 8);
    if (hdr_done && strstr(hdr, "200 OK") && body_got == a->expected_len &&
        got_head == a->head_canary && got_tail == a->tail_canary)
        a->ok = 1;
    else
        printf("FAIL alim6_stream: hdr_done=%d got=%llu want=%llu head=%llx tail=%llx\n",
               hdr_done, (unsigned long long)body_got, (unsigned long long)a->expected_len,
               (unsigned long long)got_head, (unsigned long long)got_tail);
    free(buf);
    closesocket(s);
    return 0;
}

typedef struct {
    HANDLE queue;
    int done;
} ping_srv_arg;

static DWORD WINAPI ping_server_thread(LPVOID arg)
{
    ping_srv_arg *a = (ping_srv_arg *)arg;
    BYTE rbuf[8192];
    ULONG got = 0;
    ULONG err = HttpReceiveHttpRequest(a->queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, NULL);
    if (err == NO_ERROR) {
        PHTTP_REQUEST req = (PHTTP_REQUEST)rbuf;
        HTTP_RESPONSE resp;
        memset(&resp, 0, sizeof resp);
        resp.StatusCode = 200;
        resp.pReason = "OK";
        resp.ReasonLength = 2;
        HTTP_DATA_CHUNK ch;
        memset(&ch, 0, sizeof ch);
        ch.DataChunkType = HttpDataChunkFromMemory;
        ch.FromMemory.pBuffer = (PVOID)"PONG";
        ch.FromMemory.BufferLength = 4;
        resp.EntityChunkCount = 1;
        resp.pEntityChunks = &ch;
        ULONG sent = 0;
        if (HttpSendHttpResponse(a->queue, req->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR)
            a->done = 1;
    }
    return 0;
}

typedef struct {
    HANDLE queue;
    HANDLE hfile;
    unsigned short port;
    int ok;
} small_stack_frag_arg;

static DWORD WINAPI small_stack_frag_thread(LPVOID arg)
{
    small_stack_frag_arg *a = (small_stack_frag_arg *)arg;
    WCHAR url[160];
    swprintf(url, 160, L"http://127.0.0.1:%u/alim6/ssfile", a->port);
    HTTP_DATA_CHUNK ch;
    memset(&ch, 0, sizeof ch);
    ch.DataChunkType = HttpDataChunkFromFileHandle;
    ch.FromFileHandle.ByteRange.StartingOffset.QuadPart = 0;
    ch.FromFileHandle.ByteRange.Length.QuadPart = 8192;
    ch.FromFileHandle.FileHandle = a->hfile;
    HTTP_CACHE_POLICY cp = { HttpCachePolicyUserInvalidates, 0 };
    if (HttpAddFragmentToCache(a->queue, url, &ch, &cp, NULL) == NO_ERROR) a->ok = 1;
    return 0;
}

static void test_alim6_httpapi(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
    CHECK(HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR);

    HTTP_SERVER_SESSION_ID sid = 0;
    HTTP_URL_GROUP_ID gid = 0;
    HANDLE q = NULL;
    CHECK(HttpCreateServerSession(ver, &sid, 0) == NO_ERROR);
    CHECK(HttpCreateUrlGroup(sid, &gid, 0) == NO_ERROR);
    CHECK(HttpCreateRequestQueue(ver, NULL, NULL, 0, &q) == NO_ERROR);

    HTTP_BINDING_INFO bi;
    memset(&bi, 0, sizeof bi);
    bi.Flags.Present = 1;
    bi.RequestQueueHandle = q;
    CHECK(HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof bi) == NO_ERROR);

    unsigned short port = pick_free_port();
    CHECK(port != 0);
    WCHAR url_base[128];
    swprintf(url_base, 128, L"http://127.0.0.1:%u/alim6/", port);
    CHECK(HttpAddUrlToUrlGroup(gid, url_base, 0, 0) == NO_ERROR);

    /* 6a. Fragment cache: > 1024 entries AND > 16 MiB single entry */
    HTTP_CACHE_POLICY cp;
    cp.Policy = HttpCachePolicyUserInvalidates;
    cp.SecondsToLive = 0;
    int frag_ok = 0;
    for (int i = 0; i < 1030; i++) {
        WCHAR furl[160];
        swprintf(furl, 160, L"http://127.0.0.1:%u/alim6/f%d", port, i);
        char val[16];
        int vl = snprintf(val, sizeof val, "v%d", i);
        HTTP_DATA_CHUNK ch;
        memset(&ch, 0, sizeof ch);
        ch.DataChunkType = HttpDataChunkFromMemory;
        ch.FromMemory.pBuffer = val;
        ch.FromMemory.BufferLength = (ULONG)vl;
        if (HttpAddFragmentToCache(q, furl, &ch, &cp, NULL) == NO_ERROR) frag_ok++;
        else break;
    }
    CHECK(frag_ok == 1030);

    const size_t big_frag_sz = 17u << 20;
    uint8_t *fbuf = (uint8_t *)VirtualAlloc(NULL, big_frag_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(fbuf != NULL);
    if (fbuf) {
        fbuf[0] = 0x41;
        memcpy(fbuf + big_frag_sz - 8, "TAIL1440", 8);
        WCHAR big_url[160];
        swprintf(big_url, 160, L"http://127.0.0.1:%u/alim6/big", port);
        HTTP_DATA_CHUNK ch;
        memset(&ch, 0, sizeof ch);
        ch.DataChunkType = HttpDataChunkFromMemory;
        ch.FromMemory.pBuffer = fbuf;
        ch.FromMemory.BufferLength = (ULONG)big_frag_sz;
        ULONG ae = HttpAddFragmentToCache(q, big_url, &ch, &cp, NULL);
        CHECK(ae == NO_ERROR);
        if (ae == NO_ERROR) {
            HTTP_BYTE_RANGE br;
            br.StartingOffset.QuadPart = (LONGLONG)(big_frag_sz - 8);
            br.Length.QuadPart = 8;
            char out8[16] = { 0 };
            ULONG rd = 0;
            CHECK(HttpReadFragmentFromCache(q, big_url, &br, out8, 8, &rd, NULL) == NO_ERROR &&
                  rd == 8 && memcmp(out8, "TAIL1440", 8) == 0);
        }
        VirtualFree(fbuf, 0, MEM_RELEASE);
    }
    HttpFlushResponseCache(q, url_base, HTTP_FLUSH_RESPONSE_FLAG_RECURSIVE, NULL);

    /* 6b. > 128 MiB file chunk streaming (130 MiB sparse file) */
    WCHAR tmp_dir[MAX_PATH], fpath[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0);
    swprintf(fpath, MAX_PATH, L"%lsalim6_130m_%lu.bin", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        const uint64_t fsz = 130ull << 20;
        const uint64_t head_c = 0xCAFE1440BEEFDEADull;
        const uint64_t tail_c = 0xDEADBEEF1440CAFEull;
        DWORD wr = 0;
        CHECK(WriteFile(hf, &head_c, 8, &wr, NULL) && wr == 8);
        LARGE_INTEGER pos;
        pos.QuadPart = (LONGLONG)(fsz - 8);
        CHECK(SetFilePointerEx(hf, pos, NULL, FILE_BEGIN));
        CHECK(WriteFile(hf, &tail_c, 8, &wr, NULL) && wr == 8);
        CHECK(SetEndOfFile(hf));

        /* Review R1 pin: 64 KiB guest stack calling HttpAddFragmentToCache(FromFileHandle) */
        small_stack_frag_arg ssfa = { q, hf, port, 0 };
        HANDLE fth = CreateThread(NULL, 65536, small_stack_frag_thread, &ssfa, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        CHECK(fth != NULL);
        if (fth) {
            CHECK(WaitForSingleObject(fth, 5000) == WAIT_OBJECT_0);
            CloseHandle(fth);
        }
        CHECK(ssfa.ok == 1);
        HttpFlushResponseCache(q, url_base, HTTP_FLUSH_RESPONSE_FLAG_RECURSIVE, NULL);

        stream_client_arg sca = { port, fsz, head_c, tail_c, 0 };
        HANDLE cth = CreateThread(NULL, 0, stream_client_thread, &sca, 0, NULL);
        CHECK(cth != NULL);

        BYTE rbuf[8192];
        ULONG got = 0;
        ULONG re = HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, NULL);
        CHECK(re == NO_ERROR);
        if (re == NO_ERROR) {
            PHTTP_REQUEST req = (PHTTP_REQUEST)rbuf;
            HTTP_RESPONSE resp;
            memset(&resp, 0, sizeof resp);
            resp.StatusCode = 200;
            resp.pReason = "OK";
            resp.ReasonLength = 2;
            HTTP_DATA_CHUNK ch;
            memset(&ch, 0, sizeof ch);
            ch.DataChunkType = HttpDataChunkFromFileHandle;
            ch.FromFileHandle.ByteRange.StartingOffset.QuadPart = 0;
            ch.FromFileHandle.ByteRange.Length.QuadPart = (LONGLONG)HTTP_BYTE_RANGE_TO_EOF;
            ch.FromFileHandle.FileHandle = hf;
            resp.EntityChunkCount = 1;
            resp.pEntityChunks = &ch;
            ULONG sent = 0;
            ULONG se = HttpSendHttpResponse(q, req->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);
            CHECK(se == NO_ERROR);
        }
        if (cth) {
            CHECK(WaitForSingleObject(cth, 10000) == WAIT_OBJECT_0);
            CloseHandle(cth);
        }
        CHECK(sca.ok == 1);
        CloseHandle(hf);
        DeleteFileW(fpath);
    }

    /* 6c. > 1024 simultaneous TCP connections (MAX_CONNECTIONS) */
    const int NC = 1030;
    SOCKET *socks = (SOCKET *)malloc((size_t)NC * sizeof(SOCKET));
    CHECK(socks != NULL);
    if (socks) {
        int opened = 0;
        for (int i = 0; i < NC; i++) {
            socks[i] = connect_loopback(port);
            if (socks[i] == INVALID_SOCKET) break;
            opened++;
        }
        CHECK(opened == NC);
        if (opened == NC) {
            ping_srv_arg psa = { q, 0 };
            HANDLE sth = CreateThread(NULL, 0, ping_server_thread, &psa, 0, NULL);
            char preq[256];
            int pl = snprintf(preq, sizeof preq,
                "GET /alim6/ping HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n", port);
            CHECK(send(socks[NC - 1], preq, pl, 0) == pl);
            char resp_buf[512];
            int tot = 0;
            for (;;) {
                int r = recv(socks[NC - 1], resp_buf + tot, (int)sizeof(resp_buf) - 1 - tot, 0);
                if (r <= 0) break;
                tot += r;
            }
            resp_buf[tot] = 0;
            CHECK(strstr(resp_buf, "PONG") != NULL);
            if (sth) {
                if (WaitForSingleObject(sth, 3000) != WAIT_OBJECT_0)
                    HttpShutdownRequestQueue(q);
                CloseHandle(sth);
            }
            CHECK(psa.done == 1);
        }
        for (int i = 0; i < opened; i++) closesocket(socks[i]);
        free(socks);
    }

    HttpCloseRequestQueue(q);
    HttpCloseUrlGroup(gid);
    HttpCloseServerSession(sid);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
    WSACleanup();
}

/* ================================================================== SIB-ALIM-9: PEB env > 1M WCHARs */
typedef struct {
    PVOID Reserved1;
    PVOID PebBaseAddress;
    PVOID Reserved2[2];
    ULONG_PTR UniqueProcessId;
    PVOID Reserved3;
} PBI_;

typedef LONG (WINAPI *ntqip_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);

static void test_alim9_peb_env(void)
{
    ntqip_t pNtQIP = (ntqip_t)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtQueryInformationProcess");
    CHECK(pNtQIP != NULL);
    PBI_ pbi = { 0 };
    CHECK(pNtQIP && pNtQIP(GetCurrentProcess(), 0, &pbi, sizeof pbi, NULL) == 0 && pbi.PebBaseAddress != NULL);
    if (!pbi.PebBaseAddress) return;

    uint8_t *peb = (uint8_t *)pbi.PebBaseAddress;
#ifdef _WIN64
    uint8_t *pp = *(uint8_t **)(peb + 0x20);
    WCHAR **env_slot = (WCHAR **)(pp + 0x80);
    SIZE_T *env_sz_slot = (SIZE_T *)(pp + 0x3F0);
#else
    uint8_t *pp = *(uint8_t **)(peb + 0x10);
    WCHAR **env_slot = (WCHAR **)(pp + 0x48);
    SIZE_T *env_sz_slot = (SIZE_T *)(pp + 0x290);
#endif
    CHECK(pp != NULL);
    if (!pp) return;

    const size_t total_chars = (1u << 20) + 8192u; /* > 1M WCHARs */
    WCHAR *big = (WCHAR *)VirtualAlloc(NULL, total_chars * sizeof(WCHAR), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL);
    if (!big) return;

    size_t pos = 0;
    int idx = 0;
    while (pos + 2048 < (1u << 20) + 4096u) {
        WCHAR hdr[32];
        int hl = swprintf(hdr, 32, L"ALIM9_PAD_%04d=", idx++);
        memcpy(big + pos, hdr, (size_t)hl * sizeof(WCHAR));
        pos += (size_t)hl;
        for (int k = 0; k < 1000; k++) big[pos++] = L'X';
        big[pos++] = 0;
    }
    const WCHAR tail_entry[] = L"ALIM9_TAIL=PASS_1440";
    memcpy(big + pos, tail_entry, sizeof tail_entry);
    pos += sizeof(tail_entry) / sizeof(WCHAR);
    big[pos++] = 0; /* double-NUL */

    WCHAR *orig_env = *env_slot;
    SIZE_T orig_sz = *env_sz_slot;
    *env_slot = big;
    *env_sz_slot = pos * sizeof(WCHAR);

    /* 1. GetEnvironmentVariableW scans past 1M WCHARs */
    WCHAR val[64] = { 0 };
    DWORD r = GetEnvironmentVariableW(L"ALIM9_TAIL", val, 64);
    CHECK(r == 9 && wcscmp(val, L"PASS_1440") == 0);

    /* 2. GetEnvironmentStringsW snapshots full block past 1M WCHARs */
    LPWCH strs = GetEnvironmentStringsW();
    CHECK(strs != NULL);
    if (strs) {
        int found_tail = 0;
        for (const WCHAR *p = strs; *p; p += wcslen(p) + 1) {
            if (wcscmp(p, L"ALIM9_TAIL=PASS_1440") == 0) { found_tail = 1; break; }
        }
        CHECK(found_tail == 1);
        FreeEnvironmentStringsW(strs);
    }

    /* 3. SetEnvironmentVariableW imports full PEB block past 1M WCHARs without discarding ALIM9_TAIL */
    CHECK(SetEnvironmentVariableW(L"ALIM9_ADDED", L"YES_1440"));
    memset(val, 0, sizeof val);
    r = GetEnvironmentVariableW(L"ALIM9_TAIL", val, 64);
    CHECK(r == 9 && wcscmp(val, L"PASS_1440") == 0);
    memset(val, 0, sizeof val);
    r = GetEnvironmentVariableW(L"ALIM9_ADDED", val, 64);
    CHECK(r == 8 && wcscmp(val, L"YES_1440") == 0);

    /* Restore original PEB environment */
    *env_slot = orig_env;
    *env_sz_slot = orig_sz;
    SetEnvironmentVariableW(L"ALIM9_ADDED", NULL);
    VirtualFree(big, 0, MEM_RELEASE);
}

/* ================================================================== SIB-ALIM-10: long CWD > 1040 chars */
static void test_alim10_long_path(void)
{
    WCHAR orig_cwd[4096];
    DWORD orig_n = GetCurrentDirectoryW(4096, orig_cwd);
    CHECK(orig_n > 0 && orig_n < 4096);

    WCHAR tmp[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0);
    WCHAR base[MAX_PATH + 64];
    swprintf(base, MAX_PATH + 64, L"%lsalim10_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryW(base, NULL));

    WCHAR path[2048];
    wcscpy(path, base);
    int depth = 0;
    static WCHAR dirs[32][2048];
    wcscpy(dirs[depth++], path);
    while (wcslen(path) < 1150 && depth < 32) {
        WCHAR seg[64];
        swprintf(seg, 64, L"\\d%02d_0123456789abcdef0123456789abcdef0123456789abcdef", depth);
        wcscat(path, seg);
        CHECK(CreateDirectoryW(path, NULL));
        wcscpy(dirs[depth++], path);
    }
    CHECK(wcslen(path) >= 1150);

    CHECK(SetCurrentDirectoryW(path));
    CHECK(GetDriveTypeW(NULL) == DRIVE_FIXED);
    CHECK(GetDriveTypeW(L"\\") == DRIVE_FIXED);

    WCHAR vname[64] = { 0 }, fsname[64] = { 0 };
    DWORD serial = 0;
    CHECK(GetVolumeInformationW(NULL, vname, 64, &serial, NULL, NULL, fsname, 64) == TRUE);

    SetLastError(0);
    BOOL vi_dot = GetVolumeInformationW(L".\\", vname, 64, &serial, NULL, NULL, fsname, 64);
    CHECK(!vi_dot && GetLastError() == ERROR_DIR_NOT_ROOT);

    SetCurrentDirectoryW(orig_cwd);
    for (int i = depth - 1; i >= 0; i--) RemoveDirectoryW(dirs[i]);
}

/* ================================================================== SIB-ALIM-5: AWE > 64K single-call & > 1 GiB */
static void test_alim5_awe(void)
{
    /* 1. Single call > 64K pages (65552 = 256 MiB + 64 KiB) */
    const ULONG_PTR batch1 = 65536u + 16u;
    const ULONG_PTR batch_n = 65536u;
    ULONG_PTR *p1 = (ULONG_PTR *)calloc(batch1, sizeof(ULONG_PTR));
    ULONG_PTR *p2 = (ULONG_PTR *)calloc(batch_n, sizeof(ULONG_PTR));
    ULONG_PTR *p3 = (ULONG_PTR *)calloc(batch_n, sizeof(ULONG_PTR));
    ULONG_PTR *p4 = (ULONG_PTR *)calloc(batch_n, sizeof(ULONG_PTR));
    CHECK(p1 && p2 && p3 && p4);
    if (!p1 || !p2 || !p3 || !p4) { free(p1); free(p2); free(p3); free(p4); return; }

    ULONG_PTR got1 = batch1;
    BOOL ok1 = AllocateUserPhysicalPages(GetCurrentProcess(), &got1, p1);
    CHECK(ok1 && got1 == batch1);

    /* 2. Total > 256K pages (> 1 GiB old AWE_MAX_CAP): 65552 + 3*65536 = 262160 pages = 1024.06 MiB */
    ULONG_PTR got2 = batch_n, got3 = batch_n, got4 = batch_n;
    BOOL ok2 = ok1 && AllocateUserPhysicalPages(GetCurrentProcess(), &got2, p2);
    BOOL ok3 = ok2 && AllocateUserPhysicalPages(GetCurrentProcess(), &got3, p3);
    BOOL ok4 = ok3 && AllocateUserPhysicalPages(GetCurrentProcess(), &got4, p4);
    CHECK(ok2 && got2 == batch_n);
    CHECK(ok3 && got3 == batch_n);
    CHECK(ok4 && got4 == batch_n);

    if (ok4) {
        /* Map the last 16 pages (beyond 1 GiB mark), write & verify data, unmap, and free those 16 pages */
        void *win = VirtualAlloc(NULL, 16 * 4096, MEM_RESERVE | MEM_PHYSICAL, PAGE_READWRITE);
        CHECK(win != NULL);
        if (win) {
            CHECK(MapUserPhysicalPages(win, 16, p4 + (batch_n - 16)));
            uint32_t *u = (uint32_t *)win;
            for (int i = 0; i < 16; i++) u[i * 1024] = 0xA0E01440u + (uint32_t)i;
            for (int i = 0; i < 16; i++) CHECK(u[i * 1024] == 0xA0E01440u + (uint32_t)i);
            CHECK(MapUserPhysicalPages(win, 16, NULL));
            VirtualFree(win, 0, MEM_RELEASE);
        }
        ULONG_PTR fn = 16;
        CHECK(FreeUserPhysicalPages(GetCurrentProcess(), &fn, p4 + (batch_n - 16)) && fn == 16);
    }

    free(p1); free(p2); free(p3); free(p4);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "xproc_child") == 0) {
        HWND parent = (HWND)(uintptr_t)strtoull(argv[2], NULL, 16);
        return run_xproc_child(parent);
    }

    test_alim3_hwnd_cap();
    test_alim3_xproc_payloads();
    test_alim6_httpapi();
    test_alim9_peb_env();
    test_alim10_long_path();
    test_alim1_threads();
    test_alim5_awe();

    if (fails) {
        printf("TEST_ALIM_TEBXW_1440 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("TEST_ALIM_TEBXW_1440 OK\n");
    return 0;
}
