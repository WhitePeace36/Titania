/*
 * Regression tests for Hunt 24 remaining Wayland/User32/WSI bugs:
 *   1. P2 #9:  256-WCHAR window class names (WNDCLASS/CreateWindow/GetClassName/FindWindowEx/foreign_match)
 *   2. P1 #4:  Cross-process SendMessage (MK_TEXT_OUT >65536, MK_ARRAY_OUT >65536, lbtext_run) and
 *              PrintWindow (XC_PRINTWINDOW) SEH unwind resource leak prevention (GDI handles + heap bufs)
 *   3. P1-1/2: Wayland grabbing popup keyboard enter/return key reconciliation & destroyed-surface ptr_leave
 *              button release (via TitaniaWlTestHints 0x66, works headless and on Wayland)
 *   4. P2 #7:  tt_wl_present_buffer & tt_wl_embed_present opaque-state preservation on remote_frame OOM
 *              (via TitaniaWlTestHints 0x67 on Wayland)
 */
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stdout); } \
} while (0)

static void make_wname(WCHAR *out, int len, const WCHAR *prefix)
{
    int p = (int)wcslen(prefix);
    memcpy(out, prefix, (size_t)p * sizeof(WCHAR));
    for (int i = p; i < len; i++)
        out[i] = (WCHAR)(L'A' + (i % 26));
    out[len] = 0;
}

static void make_aname(char *out, int len, const char *prefix)
{
    int p = (int)strlen(prefix);
    memcpy(out, prefix, (size_t)p);
    for (int i = p; i < len; i++)
        out[i] = (char)('a' + (i % 26));
    out[len] = 0;
}

/* ================================================================== Child process (xproc tests) */
static jmp_buf g_jb;
static volatile int g_unwind_mode = 0;
static volatile int g_unwind_hits = 0;
static WNDPROC g_orig_lb_proc = NULL;

static __attribute__((noinline)) void clobber_stack(void)
{
    volatile unsigned char pad[4096];
    for (int i = 0; i < (int)sizeof pad; i++) pad[i] = 0xA5;
    (void)pad[0];
}

static LRESULT CALLBACK child_wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 1) {
        g_unwind_mode = (int)w;
        return (LRESULT)GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    }
    if (m == WM_USER + 2) {
        return (LRESULT)g_unwind_hits;
    }
    if (m == WM_GETTEXTLENGTH) {
        return 70000;
    }
    if (m == WM_GETTEXT) {
        if (g_unwind_mode && w > 65536) longjmp(g_jb, 1);
        if (w > 12 && l) {
            memcpy((void *)l, L"OK_BIG_TEXT", 12 * sizeof(WCHAR));
            return 11;
        }
        return 0;
    }
    if (m == LB_GETSELCOUNT) {
        return 70000;
    }
    if (m == LB_GETSELITEMS) {
        if (g_unwind_mode && w > 65536) longjmp(g_jb, 2);
        if (w >= 1 && l) {
            ((int *)l)[0] = 0x1440;
            return 1;
        }
        return 0;
    }
    if (m == WM_PRINT || m == WM_PRINTCLIENT || m == WM_PAINT) {
        if (g_unwind_mode) longjmp(g_jb, 4);
        if (m == WM_PAINT) {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(h, &ps);
            if (dc) {
                RECT rc = { 0, 0, 32, 32 };
                HBRUSH br = CreateSolidBrush(RGB(0x22, 0x88, 0xCC));
                FillRect(dc, &rc, br);
                DeleteObject(br);
            }
            EndPaint(h, &ps);
            return 0;
        }
        HDC dc = (HDC)w;
        if (dc) {
            RECT rc = { 0, 0, 32, 32 };
            HBRUSH br = CreateSolidBrush(RGB(0x22, 0x88, 0xCC));
            FillRect(dc, &rc, br);
            DeleteObject(br);
        }
        return 1;
    }
    return DefWindowProcW(h, m, w, l);
}

static LRESULT CALLBACK child_lb_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == LB_GETTEXT) {
        if (g_unwind_mode) longjmp(g_jb, 3);
        if (l) {
            LPARAM val = 0x12345678;
            memcpy((void *)l, &val, sizeof val);
            return sizeof(LPARAM);
        }
        return LB_ERR;
    }
    return CallWindowProcW(g_orig_lb_proc, h, m, w, l);
}

static int run_child(const char *ready_name, const char *done_name)
{
    HANDLE ev_ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready_name);
    HANDLE ev_done  = OpenEventA(SYNCHRONIZE, FALSE, done_name);
    if (!ev_ready || !ev_done) return 2;

    HINSTANCE inst = GetModuleHandleW(NULL);
    WCHAR cls200[260], cls256[260];
    char clsa256[260];
    make_wname(cls200, 200, L"H24X200_");
    make_wname(cls256, 256, L"H24X256_");
    make_aname(clsa256, 256, "H24XA256_");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = child_wnd_proc;
    wc.hInstance = inst;
    wc.lpszClassName = cls200;
    RegisterClassW(&wc);
    wc.lpszClassName = cls256;
    RegisterClassW(&wc);

    WNDCLASSA wca = { 0 };
    wca.lpfnWndProc = DefWindowProcA;
    wca.hInstance = inst;
    wca.lpszClassName = clsa256;
    RegisterClassA(&wca);

    HWND h200 = CreateWindowExW(0, cls200, L"H24Child200", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, inst, NULL);
    HWND h256 = CreateWindowExW(0, cls256, L"H24Child256", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, inst, NULL);
    HWND ha256 = CreateWindowExA(0, clsa256, "H24ChildA256", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, inst, NULL);
    HWND hlb = CreateWindowExW(0, L"LISTBOX", L"H24ChildLB", WS_POPUP | LBS_OWNERDRAWFIXED, 0, 0, 64, 64, NULL, NULL, inst, NULL);
    if (hlb) {
        SendMessageW(hlb, LB_ADDSTRING, 0, (LPARAM)0x12345678);
        g_orig_lb_proc = (WNDPROC)SetWindowLongPtrW(hlb, GWLP_WNDPROC, (LONG_PTR)child_lb_proc);
    }

    SetEvent(ev_ready);

    if (setjmp(g_jb) != 0) {
        g_unwind_hits++;
        clobber_stack();
    }
    for (;;) {
        DWORD wr = MsgWaitForMultipleObjects(1, &ev_done, FALSE, 5000, QS_ALLINPUT);
        if (wr == WAIT_OBJECT_0 || wr == WAIT_TIMEOUT || wr == WAIT_FAILED) break;
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    if (hlb) DestroyWindow(hlb);
    if (ha256) DestroyWindow(ha256);
    if (h256) DestroyWindow(h256);
    if (h200) DestroyWindow(h200);
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
    return 0;
}

/* ================================================================== 1. P2 #9: 256-WCHAR class names */
static void test_class_name_256(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    WCHAR cls200[260], cls256[260], cls257[264];
    char clsa200[260], clsa256[260];
    make_wname(cls200, 200, L"H24L200_");
    make_wname(cls256, 256, L"H24L256_");
    make_wname(cls257, 257, L"H24L257_");
    make_aname(clsa200, 200, "H24LA200_");
    make_aname(clsa256, 256, "H24LA256_");

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = inst;
    wc.lpszClassName = cls200;
    ATOM a200 = RegisterClassW(&wc);
    CHECK(a200 != 0, "RegisterClassW 200-WCHAR atom=%u err=%lu", a200, GetLastError());

    wc.lpszClassName = cls256;
    ATOM a256 = RegisterClassW(&wc);
    CHECK(a256 != 0, "RegisterClassW 256-WCHAR atom=%u err=%lu", a256, GetLastError());

    WNDCLASSA wca = { 0 };
    wca.lpfnWndProc = DefWindowProcA;
    wca.hInstance = inst;
    wca.lpszClassName = clsa200;
    ATOM aa200 = RegisterClassA(&wca);
    CHECK(aa200 != 0, "RegisterClassA 200-char atom=%u err=%lu", aa200, GetLastError());

    wca.lpszClassName = clsa256;
    ATOM aa256 = RegisterClassA(&wca);
    CHECK(aa256 != 0, "RegisterClassA 256-char atom=%u err=%lu", aa256, GetLastError());

    HWND h200 = CreateWindowExW(0, cls200, L"T200", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, inst, NULL);
    HWND h256 = CreateWindowExW(0, cls256, L"T256", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, inst, NULL);
    HWND ha200 = CreateWindowExA(0, clsa200, "TA200", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, inst, NULL);
    HWND ha256 = CreateWindowExA(0, clsa256, "TA256", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, inst, NULL);
    CHECK(h200 && h256 && ha200 && ha256, "CreateWindowEx 200/256 W/A h200=%p h256=%p ha200=%p ha256=%p",
          h200, h256, ha200, ha256);

    WCHAR gotw[264] = { 0 };
    int nw200 = GetClassNameW(h200, gotw, 264);
    CHECK(nw200 == 200 && wcscmp(gotw, cls200) == 0, "GetClassNameW 200 len=%d", nw200);
    int nw256 = GetClassNameW(h256, gotw, 264);
    CHECK(nw256 == 256 && wcscmp(gotw, cls256) == 0, "GetClassNameW 256 len=%d", nw256);

    char gota[264] = { 0 };
    int na256 = GetClassNameA(ha256, gota, 264);
    CHECK(na256 == 256 && strcmp(gota, clsa256) == 0, "GetClassNameA 256 len=%d", na256);

    /* RealGetWindowClassW/A and win32u!NtUserGetClassName must return all 256 WCHARs */
    memset(gotw, 0, sizeof gotw);
    UINT rw256 = RealGetWindowClassW(h256, gotw, 264);
    CHECK(rw256 == 256 && wcscmp(gotw, cls256) == 0, "RealGetWindowClassW 256 len=%u", rw256);
    memset(gota, 0, sizeof gota);
    UINT ra256 = RealGetWindowClassA(ha256, gota, 264);
    CHECK(ra256 == 256 && strcmp(gota, clsa256) == 0, "RealGetWindowClassA 256 len=%u", ra256);
    HMODULE w32u = LoadLibraryA("win32u.dll");
    if (w32u) {
        typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
        typedef INT (WINAPI *nt_gcn_t)(HWND, BOOL, USTR_ *);
        nt_gcn_t pNtGcn = (nt_gcn_t)GetProcAddress(w32u, "NtUserGetClassName");
        if (pNtGcn) {
            for (int real = 0; real <= 1; real++) {
                memset(gotw, 0, sizeof gotw);
                USTR_ us = { 0, (USHORT)(264 * sizeof(WCHAR)), gotw };
                INT nn = pNtGcn(h256, real, &us);
                CHECK(nn == 256 && wcscmp(gotw, cls256) == 0,
                      "NtUserGetClassName(real=%d) 256 len=%d", real, nn);
            }
        }
    }

    CHECK(FindWindowW(cls200, L"T200") == h200, "FindWindowW 200-WCHAR");
    CHECK(FindWindowExW(NULL, NULL, cls256, L"T256") == h256, "FindWindowExW 256-WCHAR");
    CHECK(FindWindowA(clsa200, "TA200") == ha200, "FindWindowA 200-char");
    CHECK(FindWindowExA(NULL, NULL, clsa256, "TA256") == ha256, "FindWindowExA 256-char");

    /* >256 WCHARs must fail cleanly across RegisterClass*, CreateWindowEx*, FindWindowEx*, GetClassInfo*, UnregisterClass* */
    WCHAR cls256_plus1[264];
    memcpy(cls256_plus1, cls256, 256 * sizeof(WCHAR));
    cls256_plus1[256] = L'Z';
    cls256_plus1[257] = 0;
    char clsa257[264];
    make_aname(clsa257, 257, "H24LA257_");

    wc.lpszClassName = cls257;
    SetLastError(0);
    CHECK(RegisterClassW(&wc) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "RegisterClassW 257-WCHAR rejected err=%lu", GetLastError());
    wca.lpszClassName = clsa257;
    SetLastError(0);
    CHECK(RegisterClassA(&wca) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "RegisterClassA 257-char rejected err=%lu", GetLastError());

    WNDCLASSW gci = { 0 };
    SetLastError(0);
    CHECK(!GetClassInfoW(inst, cls256_plus1, &gci) && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST,
          "GetClassInfoW 257-WCHAR must not match cls256 err=%lu", GetLastError());
    SetLastError(0);
    CHECK(!UnregisterClassW(cls256_plus1, inst) && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST,
          "UnregisterClassW 257-WCHAR must not unregister cls256 err=%lu", GetLastError());
    CHECK(GetClassInfoW(inst, cls256, &gci) != 0, "cls256 still registered after 257-WCHAR UnregisterClassW");

    SetLastError(0);
    HWND h257 = CreateWindowExW(0, cls257, L"T257", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, inst, NULL);
    CHECK(h257 == NULL && GetLastError() == ERROR_CANNOT_FIND_WND_CLASS,
          "CreateWindowExW 257-WCHAR rejected h=%p err=%lu", h257, GetLastError());
    CHECK(FindWindowExW(NULL, NULL, cls257, NULL) == NULL, "FindWindowExW 257-WCHAR returns NULL");

    if (ha256) DestroyWindow(ha256);
    if (ha200) DestroyWindow(ha200);
    if (h256) DestroyWindow(h256);
    if (h200) DestroyWindow(h200);
    UnregisterClassA(clsa256, inst);
    UnregisterClassA(clsa200, inst);
    UnregisterClassW(cls256, inst);
    UnregisterClassW(cls200, inst);
}

/* ================================================================== 2. Cross-process P1 #4 & P2 #9 */
static void test_xproc_unwind_and_long_class(void)
{
    DWORD pid = GetCurrentProcessId();
    char ev_ready_name[64], ev_done_name[64];
    snprintf(ev_ready_name, sizeof ev_ready_name, "Local\\H24WsiReady_%lu", (unsigned long)pid);
    snprintf(ev_done_name,  sizeof ev_done_name,  "Local\\H24WsiDone_%lu",  (unsigned long)pid);
    HANDLE ev_ready = CreateEventA(NULL, TRUE, FALSE, ev_ready_name);
    HANDLE ev_done  = CreateEventA(NULL, TRUE, FALSE, ev_done_name);
    CHECK(ev_ready && ev_done, "create sync events");
    if (!ev_ready || !ev_done) return;

    char exe[MAX_PATH] = { 0 };
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    char cmd[MAX_PATH + 160];
    snprintf(cmd, sizeof cmd, "\"%s\" child %s %s", exe, ev_ready_name, ev_done_name);

    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    BOOL spawned = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(spawned, "spawn child process err=%lu", GetLastError());
    if (!spawned) { CloseHandle(ev_ready); CloseHandle(ev_done); return; }

    DWORD wr = WaitForSingleObject(ev_ready, 10000);
    CHECK(wr == WAIT_OBJECT_0, "child ready wr=%lu", (unsigned long)wr);
    if (wr == WAIT_OBJECT_0) {
        WCHAR cls200[260], cls256[260];
        char clsa256[260];
        make_wname(cls200, 200, L"H24X200_");
        make_wname(cls256, 256, L"H24X256_");
        make_aname(clsa256, 256, "H24XA256_");

        /* P2 #9 cross-process foreign_match with 200-WCHAR & 256-WCHAR Unicode/ANSI class names */
        HWND fh200 = FindWindowW(cls200, L"H24Child200");
        HWND fh256 = FindWindowExW(NULL, NULL, cls256, L"H24Child256");
        HWND fha256 = FindWindowExA(NULL, NULL, clsa256, "H24ChildA256");
        HWND fhlb = FindWindowW(L"LISTBOX", L"H24ChildLB");
        CHECK(fh200 != NULL, "xproc FindWindowW 200-WCHAR");
        CHECK(fh256 != NULL, "xproc FindWindowExW 256-WCHAR");
        CHECK(fha256 != NULL, "xproc FindWindowExA 256-char");
        CHECK(fhlb != NULL, "xproc FindWindowW child listbox");

        if (fh256) {
            WCHAR got[264] = { 0 };
            int n = GetClassNameW(fh256, got, 264);
            CHECK(n == 256 && wcscmp(got, cls256) == 0, "xproc GetClassNameW 256 len=%d", n);

            /* P1 #4: enable SEH unwind mode in child and snapshot GDI handle count */
            LRESULT gdi_before = SendMessageW(fh256, WM_USER + 1, 1, 0);
            CHECK(gdi_before >= 0, "child GDI baseline=%ld", (long)gdi_before);

            /* 1) MK_TEXT_OUT cap > 65536 */
            WCHAR *big_txt = (WCHAR *)calloc(80000, sizeof(WCHAR));
            for (int i = 0; i < 16; i++)
                SendMessageW(fh256, WM_GETTEXT, 80000, (LPARAM)big_txt);

            /* 2) MK_ARRAY_OUT cap > 65536 */
            int *big_arr = (int *)calloc(80000, sizeof(int));
            for (int i = 0; i < 16; i++)
                SendMessageW(fh256, LB_GETSELITEMS, 80000, (LPARAM)big_arr);

            /* 3) lbtext_run item_data_box */
            if (fhlb) {
                LPARAM item_val = 0;
                for (int i = 0; i < 16; i++)
                    SendMessageW(fhlb, LB_GETTEXT, 0, (LPARAM)&item_val);
            }

            /* 4) XC_PRINTWINDOW (HDC + DIB HBITMAP) */
            HDC pdc = CreateCompatibleDC(NULL);
            HBITMAP pbmp = CreateCompatibleBitmap(pdc, 64, 64);
            HGDIOBJ pold = SelectObject(pdc, pbmp);
            for (int i = 0; i < 32; i++)
                PrintWindow(fh256, pdc, 0);

            LRESULT hits = SendMessageW(fh256, WM_USER + 2, 0, 0);
            LRESULT expected_hits = fhlb ? (16 + 16 + 16 + 32) : (16 + 16 + 32);
            CHECK(hits == expected_hits, "xproc SEH unwind hits=%ld expected=%ld", (long)hits, (long)expected_hits);

            /* Disable unwind mode and verify ZERO GDI handle leak in child */
            LRESULT gdi_after = SendMessageW(fh256, WM_USER + 1, 0, 0);
            CHECK(gdi_after == gdi_before, "XC_PRINTWINDOW SEH unwind GDI leak check: before=%ld after=%ld",
                  (long)gdi_before, (long)gdi_after);

            /* Verify all 4 paths still work normally after unwind recovery */
            memset(big_txt, 0, 32 * sizeof(WCHAR));
            LRESULT rtxt = SendMessageW(fh256, WM_GETTEXT, 80000, (LPARAM)big_txt);
            CHECK(rtxt == 11 && wcscmp(big_txt, L"OK_BIG_TEXT") == 0, "post-unwind WM_GETTEXT r=%ld", (long)rtxt);

            big_arr[0] = 0;
            LRESULT rarr = SendMessageW(fh256, LB_GETSELITEMS, 80000, (LPARAM)big_arr);
            CHECK(rarr == 1 && big_arr[0] == 0x1440, "post-unwind LB_GETSELITEMS r=%ld v=%#x", (long)rarr, big_arr[0]);

            if (fhlb) {
                LPARAM iv = 0;
                LRESULT rlb = SendMessageW(fhlb, LB_GETTEXT, 0, (LPARAM)&iv);
                CHECK(rlb == (LRESULT)sizeof(LPARAM) && iv == 0x12345678, "post-unwind LB_GETTEXT r=%ld iv=%#lx",
                      (long)rlb, (unsigned long)iv);
            }

            BOOL rpw = PrintWindow(fh256, pdc, 0);
            LRESULT gdi_final = SendMessageW(fh256, WM_USER + 1, 0, 0);
            CHECK(rpw && gdi_final == gdi_before, "post-unwind PrintWindow ok=%d gdi=%ld/%ld",
                  rpw, (long)gdi_final, (long)gdi_before);

            SelectObject(pdc, pold);
            DeleteObject(pbmp);
            DeleteDC(pdc);
            free(big_arr);
            free(big_txt);
        }
    }

    SetEvent(ev_done);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev_ready);
    CloseHandle(ev_done);
}

/* ================================================================== 3 & 4. Wayland input & foreign hooks */
static void test_wl_input_and_foreign(void)
{
    typedef int (WINAPI *hints_t)(HWND, int);
    hints_t hints = (hints_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestHints");
    if (!hints) return;
    if (hints(NULL, 0x20) < 0) return; /* TITANIA_TEST_HOOKS not enabled */

    HINSTANCE inst = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = inst;
    wc.lpszClassName = L"H24WlHookCls";
    RegisterClassW(&wc);
    HWND hw = CreateWindowExW(0, L"H24WlHookCls", L"H24WlHook", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              20, 20, 128, 128, NULL, NULL, inst, NULL);
    CHECK(hw != NULL, "create hook test window");
    if (!hw) return;
    MSG msg;
    for (int i = 0; i < 10; i++) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        Sleep(10);
    }

    /* 0x66: P1-1 (grabbing popup open/close key reconcile) + P1-2 (destroyed-surface ptr_leave button release) */
    int in_bits = hints(hw, 0x66);
    CHECK(in_bits == 0x07, "H24 input hook (P1-1 popup enter/return + P1-2 destroyed ptr_leave) bits=%#x", in_bits);

    /* 0x67: P2 #7 (tt_wl_present_buffer & tt_wl_embed_present opaque state on remote_frame OOM) */
    int for_bits = hints(hw, 0x67);
    if (for_bits >= 0) {
        CHECK(for_bits == 0x07, "H24 foreign opaque hook (P2 #7) bits=%#x", for_bits);
    }

    DestroyWindow(hw);
    UnregisterClassW(L"H24WlHookCls", inst);
}

int main(int argc, char **argv)
{
    if (argc >= 4 && strcmp(argv[1], "child") == 0)
        return run_child(argv[2], argv[3]);

    test_class_name_256();
    test_xproc_unwind_and_long_class();
    test_wl_input_and_foreign();

    if (g_fail) {
        printf("TEST_H24_WSI_REM_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H24_WSI_REM_1440 OK (%d checks)\n", g_pass);
    return 0;
}
