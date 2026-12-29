/*
 * Regression tests for Wave w1440-h32-long-reg-gdi (Bug Hunt 32 P1/P2 Lock-Contention & Parity):
 *   1. gdi_dc.cpp (LONG-7 / GDL-1):
 *      - Multi-doomed DIB section teardown via DeleteDC (dc_late_bits: saved stack + active surface)
 *      - Multi-doomed DIB section teardown via RestoreDC(dc, 1) (dc_late_bits: all popped + active)
 *      - Concurrent GDI activity during multi-bitmap DeleteDC/RestoreDC
 *      - Off-lock GetCurrentObject(screen_dc, OBJ_BITMAP) display bitmap allocation & concurrency
 *   2. gdi_region.cpp (H17H-11-GDI-BEGINPAINT + LONG-7 window-surface backing):
 *      - BeginPaint WM_ERASEBKGND SEH/longjmp unwind (normal ps, CS_OWNDC, unwritable ps): 0 DC leak
 *      - Window surface resize & destroy off-lock backing teardown under concurrent GDI work
 *   3. registry.cpp (LONG-2 + KR3-5):
 *      - Cross-process registry write + RegFlushKey + child exit visibility without stale state
 *   4. uring.cpp (LONG-3):
 *      - Large (>= 256 KiB) overlapped ReadFile alongside small overlapped ReadFile
 *   5. kernel32_more.cpp (KR3-5-SIB1):
 *      - ReOpenFile with FILE_FLAG_WRITE_THROUGH sets FILE_WRITE_THROUGH (FileModeInformation)
 *   6. proclist.cpp (BBIT-PRE-5-PROCLIST):
 *      - Child process Toolhelp snapshot & QueryFullProcessImageNameW excludes runtime/preloader paths
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        if (InterlockedIncrement(&g_fails) <= 60) \
            fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; PVOID Pointer; };
    ULONG_PTR Information;
} IO_STATUS_BLOCK_;
typedef struct {
    ULONG Mode;
} FILE_MODE_INFORMATION_;
typedef NTSTATUS_ (WINAPI *NtQueryInformationFile_fn)(HANDLE, IO_STATUS_BLOCK_ *, PVOID, ULONG, ULONG);

/* ---- helper: create a 32-bpp DIB section with touched pages ---- */
static HBITMAP make_dib(int w, int h, BYTE **out_px, BYTE fill)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP hb = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (hb && bits) {
        size_t sz = (size_t)w * (size_t)h * 4u;
        for (size_t off = 0; off < sz; off += 4096)
            ((BYTE *)bits)[off] = fill;
    }
    if (out_px) *out_px = (BYTE *)bits;
    return hb;
}

static int addr_is_free(void *p)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof mbi);
    if (!VirtualQuery(p, &mbi, sizeof mbi)) return 0;
    return mbi.State == MEM_FREE;
}

/* ---- Background GDI contention worker ---- */
static volatile LONG g_gdi_stop = 0;
static volatile LONG g_gdi_iters = 0;
static DWORD WINAPI gdi_bg_worker(LPVOID arg)
{
    (void)arg;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP b = CreateCompatibleBitmap(dc, 8, 8);
    HGDIOBJ old = SelectObject(dc, b);
    while (!InterlockedCompareExchange(&g_gdi_stop, 0, 0)) {
        SetPixel(dc, 1, 1, RGB(12, 34, 56));
        HBRUSH br = CreateSolidBrush(RGB(1, 2, 3));
        if (br) DeleteObject(br);
        InterlockedIncrement(&g_gdi_iters);
    }
    SelectObject(dc, old);
    DeleteObject(b);
    DeleteDC(dc);
    return 0;
}

/* =========================================================================
 * 1. gdi_dc.cpp (LONG-7 / GDL-1): multi-doomed DeleteDC, RestoreDC, display_bmp
 * ========================================================================= */
static DWORD WINAPI display_bmp_worker(LPVOID arg)
{
    HBITMAP *out = (HBITMAP *)arg;
    HDC sdc = GetDC(NULL);
    HBITMAP hb = (HBITMAP)GetCurrentObject(sdc, OBJ_BITMAP);
    ReleaseDC(NULL, sdc);
    *out = hb;
    return 0;
}

static void test_gdi_dc_offlock(void)
{
    /* 1a. Concurrent initial GetCurrentObject(screen_dc, OBJ_BITMAP) */
    HBITMAP b_res[4] = { NULL, NULL, NULL, NULL };
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        ths[i] = CreateThread(NULL, 0, display_bmp_worker, &b_res[i], 0, NULL);
        CHECK(ths[i] != NULL, "display_bmp thread %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (ths[i]) {
            CHECK(WaitForSingleObject(ths[i], 10000) == WAIT_OBJECT_0, "wait display_bmp %d", i);
            CloseHandle(ths[i]);
        }
    }
    CHECK(b_res[0] != NULL, "display_bmp non-null");
    for (int i = 1; i < 4; i++)
        CHECK(b_res[i] == b_res[0], "display_bmp consistent across threads (%p vs %p)", b_res[i], b_res[0]);
    BITMAP bm;
    memset(&bm, 0, sizeof bm);
    CHECK(GetObjectW(b_res[0], sizeof bm, &bm) == sizeof bm && bm.bmWidth > 0 && bm.bmHeight > 0 && bm.bmBitsPixel == 32,
          "display_bmp metadata w=%ld h=%ld bpp=%u", bm.bmWidth, bm.bmHeight, bm.bmBitsPixel);

    /* Start background GDI thread during multi-bitmap teardown */
    InterlockedExchange(&g_gdi_stop, 0);
    InterlockedExchange(&g_gdi_iters, 0);
    HANDLE bg = CreateThread(NULL, 0, gdi_bg_worker, NULL, 0, NULL);
    CHECK(bg != NULL, "gdi bg worker");

    /* 1b. DeleteDC with 3 doomed DIB sections (2 in dc->saved + 1 active surface) */
    {
        HDC dc = CreateCompatibleDC(NULL);
        CHECK(dc != NULL, "CreateCompatibleDC");
        BYTE *px1 = NULL, *px2 = NULL, *px3 = NULL;
        HBITMAP b1 = make_dib(64, 64, &px1, 0x11);
        HBITMAP b2 = make_dib(2048, 1024, &px2, 0x22);   /* 8 MiB */
        HBITMAP b3 = make_dib(2048, 1024, &px3, 0x33);   /* 8 MiB */
        CHECK(b1 && b2 && b3 && px1 && px2 && px3, "make_dib x3 for DeleteDC");

        CHECK(SelectObject(dc, b1) != NULL, "select b1");
        CHECK(SaveDC(dc) == 1, "SaveDC 1");
        CHECK(DeleteObject(b1), "doom b1 while saved+selected");

        CHECK(SelectObject(dc, b2) != NULL, "select b2");
        CHECK(SaveDC(dc) == 2, "SaveDC 2");
        CHECK(DeleteObject(b2), "doom b2 while saved+selected");

        CHECK(SelectObject(dc, b3) != NULL, "select b3");
        CHECK(DeleteObject(b3), "doom b3 while active");

        /* Win11 26100 (S120-GSA-12): selected / SaveDC-referenced HBITMAP survives DeleteObject */
        CHECK(!addr_is_free(px1) && !addr_is_free(px2) && !addr_is_free(px3),
              "all 3 DIBs live prior to DeleteDC");

        CHECK(DeleteDC(dc), "DeleteDC with 3 saved+active DIBs");

        /* After DeleteDC deselects all 3 DIBs, DeleteObject frees and unmaps each immediately */
        CHECK(DeleteObject(b1) && addr_is_free(px1), "b1 unmapped after DeleteDC+DeleteObject");
        CHECK(DeleteObject(b2) && addr_is_free(px2), "b2 unmapped after DeleteDC+DeleteObject");
        CHECK(DeleteObject(b3) && addr_is_free(px3), "b3 unmapped after DeleteDC+DeleteObject");
    }

    /* 1c. RestoreDC(dc, 1) popping 3 DIB sections across nested SaveDCs */
    {
        HDC dc = CreateCompatibleDC(NULL);
        CHECK(dc != NULL, "CreateCompatibleDC for RestoreDC");
        HGDIOBJ orig = GetCurrentObject(dc, OBJ_BITMAP);
        CHECK(SaveDC(dc) == 1, "SaveDC level 1 (stock)");

        BYTE *px1 = NULL, *px2 = NULL, *px3 = NULL;
        HBITMAP b1 = make_dib(64, 64, &px1, 0x44);
        HBITMAP b2 = make_dib(2048, 1024, &px2, 0x55);   /* 8 MiB */
        HBITMAP b3 = make_dib(2048, 1024, &px3, 0x66);   /* 8 MiB */
        CHECK(b1 && b2 && b3 && px1 && px2 && px3, "make_dib x3 for RestoreDC");

        CHECK(SelectObject(dc, b1) != NULL, "select b1");
        CHECK(SaveDC(dc) == 2, "SaveDC level 2");
        CHECK(DeleteObject(b1), "DeleteObject b1 while selected");

        CHECK(SelectObject(dc, b2) != NULL, "select b2");
        CHECK(SaveDC(dc) == 3, "SaveDC level 3");
        CHECK(DeleteObject(b2), "DeleteObject b2 while selected");

        CHECK(SelectObject(dc, b3) != NULL, "select b3");
        CHECK(DeleteObject(b3), "DeleteObject b3 while active");

        CHECK(!addr_is_free(px1) && !addr_is_free(px2) && !addr_is_free(px3),
              "all 3 DIBs live prior to RestoreDC");

        CHECK(RestoreDC(dc, 1), "RestoreDC(dc, 1) with 3 DIBs");
        CHECK(GetCurrentObject(dc, OBJ_BITMAP) == orig, "RestoreDC restored stock bitmap");
        CHECK(DeleteObject(b1) && addr_is_free(px1), "b1 unmapped after RestoreDC+DeleteObject");
        CHECK(DeleteObject(b2) && addr_is_free(px2), "b2 unmapped after RestoreDC+DeleteObject");
        CHECK(DeleteObject(b3) && addr_is_free(px3), "b3 unmapped after RestoreDC+DeleteObject");
        CHECK(DeleteDC(dc), "DeleteDC after RestoreDC");
    }

    InterlockedExchange(&g_gdi_stop, 1);
    if (bg) {
        CHECK(WaitForSingleObject(bg, 10000) == WAIT_OBJECT_0, "wait gdi bg worker");
        CloseHandle(bg);
    }
    CHECK(g_gdi_iters > 0, "bg GDI worker made progress (%ld)", (long)g_gdi_iters);
}

/* =========================================================================
 * 2. gdi_region.cpp (H17H-11-GDI-BEGINPAINT + off-lock window surface backing)
 * ========================================================================= */
static jmp_buf g_bp_jmp;
static volatile int g_bp_unwind = 0;
static volatile int g_bp_erases = 0;

static LRESULT CALLBACK bp_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_ERASEBKGND) {
        g_bp_erases++;
        if (g_bp_unwind) longjmp(g_bp_jmp, 1);
        return 1;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_gdi_region(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = bp_wndproc;
    wc.hInstance = hi;
    wc.lpszClassName = L"H32LongBpNormal1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClass normal");

    wc.style = CS_OWNDC;
    wc.lpszClassName = L"H32LongBpOwnDC1440";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClass CS_OWNDC");

    HWND hw_norm = CreateWindowExW(0, L"H32LongBpNormal1440", L"Norm", WS_POPUP | WS_VISIBLE,
                                   0, 0, 256, 256, NULL, NULL, hi, NULL);
    HWND hw_own = CreateWindowExW(0, L"H32LongBpOwnDC1440", L"Own", WS_POPUP | WS_VISIBLE,
                                  0, 0, 256, 256, NULL, NULL, hi, NULL);
    CHECK(hw_norm != NULL && hw_own != NULL, "CreateWindowExW norm/own");

    /* Warm up once */
    PAINTSTRUCT ps;
    InvalidateRect(hw_norm, NULL, TRUE);
    HDC hdc = BeginPaint(hw_norm, &ps);
    CHECK(hdc != NULL && ps.fErase == FALSE, "warm BeginPaint normal");
    CHECK(EndPaint(hw_norm, &ps), "warm EndPaint normal");

    DWORD gdi_before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);

    /* Unwind 100x on normal window, 50x on CS_OWNDC, 50x on unwritable PAINTSTRUCT */
    g_bp_unwind = 1;
    g_bp_erases = 0;
    for (volatile int i = 0; i < 100; i++) {
        InvalidateRect(hw_norm, NULL, TRUE);
        if (setjmp(g_bp_jmp) == 0) {
            BeginPaint(hw_norm, &ps);
            CHECK(0, "BeginPaint normal should have unwound");
        }
    }
    for (volatile int i = 0; i < 50; i++) {
        InvalidateRect(hw_own, NULL, TRUE);
        if (setjmp(g_bp_jmp) == 0) {
            BeginPaint(hw_own, &ps);
            CHECK(0, "BeginPaint CS_OWNDC should have unwound");
        }
    }
    for (volatile int i = 0; i < 50; i++) {
        InvalidateRect(hw_norm, NULL, TRUE);
        if (setjmp(g_bp_jmp) == 0) {
            BeginPaint(hw_norm, (PAINTSTRUCT *)(uintptr_t)0x100);
            CHECK(0, "BeginPaint bad ps should have unwound");
        }
    }
    g_bp_unwind = 0;
    CHECK(g_bp_erases == 200, "expected 200 WM_ERASEBKGND unwinds, got %d", (int)g_bp_erases);

    DWORD gdi_after = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    CHECK(gdi_after <= gdi_before + 4, "BeginPaint unwind leaked GDI objects: before=%lu after=%lu",
          (unsigned long)gdi_before, (unsigned long)gdi_after);

    /* Normal BeginPaint/EndPaint still works cleanly on both windows after unwinds */
    InvalidateRect(hw_norm, NULL, TRUE);
    hdc = BeginPaint(hw_norm, &ps);
    CHECK(hdc != NULL, "post-unwind BeginPaint normal");
    CHECK(EndPaint(hw_norm, &ps), "post-unwind EndPaint normal");

    InvalidateRect(hw_own, NULL, TRUE);
    hdc = BeginPaint(hw_own, &ps);
    CHECK(hdc != NULL, "post-unwind BeginPaint CS_OWNDC");
    CHECK(EndPaint(hw_own, &ps), "post-unwind EndPaint CS_OWNDC");

    /* Window surface resize + destroy off-lock backing teardown under concurrent GDI work */
    InterlockedExchange(&g_gdi_stop, 0);
    HANDLE bg = CreateThread(NULL, 0, gdi_bg_worker, NULL, 0, NULL);
    static const int sizes[][2] = { { 1024, 768 }, { 1280, 720 }, { 512, 512 }, { 1440, 900 }, { 256, 256 } };
    for (int i = 0; i < (int)(sizeof(sizes) / sizeof(sizes[0])); i++) {
        CHECK(SetWindowPos(hw_norm, NULL, 0, 0, sizes[i][0], sizes[i][1], SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE),
              "SetWindowPos resize %d", i);
        HDC wdc = GetDC(hw_norm);
        CHECK(wdc != NULL, "GetDC after resize %d", i);
        RECT rc = { 0, 0, 32, 32 };
        FillRect(wdc, &rc, (HBRUSH)GetStockObject(WHITE_BRUSH));
        CHECK(ReleaseDC(hw_norm, wdc), "ReleaseDC after resize %d", i);
    }
    CHECK(DestroyWindow(hw_norm), "DestroyWindow norm");
    CHECK(DestroyWindow(hw_own), "DestroyWindow own");
    InterlockedExchange(&g_gdi_stop, 1);
    if (bg) {
        CHECK(WaitForSingleObject(bg, 10000) == WAIT_OBJECT_0, "wait gdi bg worker 2");
        CloseHandle(bg);
    }
    UnregisterClassW(L"H32LongBpNormal1440", hi);
    UnregisterClassW(L"H32LongBpOwnDC1440", hi);
}

/* =========================================================================
 * 3 & 6. registry.cpp (LONG-2 + KR3-5) + proclist.cpp (BBIT-PRE-5-PROCLIST)
 * ========================================================================= */
static int run_reg_child(const WCHAR *subkey)
{
    HKEY hk = NULL;
    LONG rc = RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_WRITE, NULL, &hk, NULL);
    if (rc != ERROR_SUCCESS) return 2;
    DWORD val = 0x1440BEEFu;
    rc = RegSetValueExW(hk, L"ChildVal", 0, REG_DWORD, (const BYTE *)&val, sizeof val);
    if (rc != ERROR_SUCCESS) { RegCloseKey(hk); return 3; }
    rc = RegFlushKey(hk);
    RegCloseKey(hk);
    return rc == ERROR_SUCCESS ? 0 : 4;
}

static void test_registry_and_proclist(void)
{
    WCHAR subkey[128];
    _snwprintf(subkey, 128, L"Software\\TitaniaTest_h32_1440_%lu", (unsigned long)GetCurrentProcessId());

    /* Ensure parent has loaded HKCU before child writes & exits */
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS,
          "parent RegCreateKeyExW");
    DWORD init_v = 0x1234u;
    CHECK(RegSetValueExW(hk, L"ParentVal", 0, REG_DWORD, (const BYTE *)&init_v, sizeof init_v) == ERROR_SUCCESS,
          "parent RegSetValueExW");
    CHECK(RegFlushKey(hk) == ERROR_SUCCESS, "parent RegFlushKey");

    /* Spawn child process to write a value, flush, and exit */
    WCHAR self_path[MAX_PATH];
    DWORD n = GetModuleFileNameW(NULL, self_path, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");

    WCHAR cmdline[512];
    _snwprintf(cmdline, 512, L"\"%ls\" --reg-child %ls", self_path, subkey);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    CHECK(CreateProcessW(self_path, cmdline, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CreateProcessW reg child");
    if (pi.hProcess) {
        /* Check QueryFullProcessImageNameW does not return wine-preloader / wine64-preloader */
        WCHAR img[MAX_PATH];
        DWORD img_len = MAX_PATH;
        if (QueryFullProcessImageNameW(pi.hProcess, 0, img, &img_len)) {
            CHECK(wcsstr(img, L"preloader") == NULL, "child image must not be preloader: %ls", img);
            CHECK(wcsstr(img, L"test_h32_long_reg_gdi_1440") != NULL, "child image mismatch: %ls", img);
        }
        CHECK(WaitForSingleObject(pi.hProcess, 15000) == WAIT_OBJECT_0, "wait reg child");
        DWORD code = 99;
        CHECK(GetExitCodeProcess(pi.hProcess, &code) && code == 0, "reg child exit code=%lu", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }

    /* Verify parent sees child's value after child exit/compaction */
    DWORD got = 0, type = 0, cb = sizeof got;
    CHECK(RegQueryValueExW(hk, L"ChildVal", NULL, &type, (BYTE *)&got, &cb) == ERROR_SUCCESS &&
          type == REG_DWORD && got == 0x1440BEEFu,
          "parent saw ChildVal type=%lu val=0x%lx", (unsigned long)type, (unsigned long)got);
    CHECK(RegFlushKey(hk) == ERROR_SUCCESS, "post-child RegFlushKey");
    RegCloseKey(hk);
    RegDeleteKeyW(HKEY_CURRENT_USER, subkey);

    /* Verify self image in Toolhelp snapshot never reports wine*-preloader */
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot");
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof pe;
        int found_self = 0;
        DWORD my_pid = GetCurrentProcessId();
        if (Process32FirstW(snap, &pe)) {
            do {
                if (pe.th32ProcessID == my_pid) {
                    found_self = 1;
                    CHECK(wcsstr(pe.szExeFile, L"preloader") == NULL, "self exe is preloader: %ls", pe.szExeFile);
                }
            } while (Process32NextW(snap, &pe));
        }
        CHECK(found_self, "found self pid %lu in Toolhelp snapshot", (unsigned long)my_pid);
        CloseHandle(snap);
    }
}

/* =========================================================================
 * 4 & 5. uring.cpp (LONG-3) + kernel32_more.cpp (KR3-5-SIB1)
 * ========================================================================= */
static void test_uring_and_reopen(void)
{
    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"h32", 0, path) != 0, "GetTempFileNameW");

    /* Write 512 KiB deterministic pattern (>= LONG_READ = 256 KiB) */
    enum { BIG_SZ = 512 * 1024, SMALL_SZ = 4096 };
    BYTE *wbuf = (BYTE *)VirtualAlloc(NULL, BIG_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *rbuf_big = (BYTE *)VirtualAlloc(NULL, BIG_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *rbuf_small = (BYTE *)VirtualAlloc(NULL, SMALL_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(wbuf && rbuf_big && rbuf_small, "VirtualAlloc io buffers");
    for (int i = 0; i < BIG_SZ; i++) wbuf[i] = (BYTE)((i * 37 + (i >> 8)) & 0xFF);

    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
    DWORD written = 0;
    CHECK(WriteFile(hf, wbuf, BIG_SZ, &written, NULL) && written == BIG_SZ, "WriteFile 512 KiB");

    /* 5. ReOpenFile with FILE_FLAG_WRITE_THROUGH (KR3-5-SIB1) */
    NtQueryInformationFile_fn pNtQIF = (NtQueryInformationFile_fn)GetProcAddress(
        GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationFile");
    CHECK(pNtQIF != NULL, "GetProcAddress NtQueryInformationFile");

    HANDLE h_wt = ReOpenFile(hf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                             FILE_FLAG_WRITE_THROUGH);
    CHECK(h_wt != INVALID_HANDLE_VALUE, "ReOpenFile FILE_FLAG_WRITE_THROUGH");
    HANDLE h_plain = ReOpenFile(hf, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    CHECK(h_plain != INVALID_HANDLE_VALUE, "ReOpenFile plain");

    if (pNtQIF && h_wt != INVALID_HANDLE_VALUE && h_plain != INVALID_HANDLE_VALUE) {
        IO_STATUS_BLOCK_ iosb = { { 0 }, 0 };
        FILE_MODE_INFORMATION_ fmi = { 0 };
        NTSTATUS_ st = pNtQIF(h_wt, &iosb, &fmi, sizeof fmi, 16 /* FileModeInformation */);
        CHECK(st == 0 && (fmi.Mode & 0x02u /* FILE_WRITE_THROUGH */) != 0,
              "ReOpenFile WT mode=0x%lx st=0x%lx", (unsigned long)fmi.Mode, (unsigned long)st);

        fmi.Mode = 0;
        st = pNtQIF(h_plain, &iosb, &fmi, sizeof fmi, 16);
        CHECK(st == 0 && (fmi.Mode & 0x02u) == 0,
              "ReOpenFile plain mode=0x%lx st=0x%lx", (unsigned long)fmi.Mode, (unsigned long)st);
    }
    if (h_wt != INVALID_HANDLE_VALUE) CloseHandle(h_wt);
    if (h_plain != INVALID_HANDLE_VALUE) CloseHandle(h_plain);
    CloseHandle(hf);

    /* 4. Large (>= 256 KiB) + small overlapped ReadFile via io_uring */
    HANDLE hov = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                             FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hov != INVALID_HANDLE_VALUE, "CreateFileW overlapped");
    if (hov != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov_big, ov_small;
        memset(&ov_big, 0, sizeof ov_big);
        memset(&ov_small, 0, sizeof ov_small);
        ov_big.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ov_small.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        ov_small.Offset = BIG_SZ - SMALL_SZ;

        DWORD n_big = 0, n_small = 0;
        BOOL r1 = ReadFile(hov, rbuf_big, BIG_SZ, &n_big, &ov_big);
        CHECK(r1 || GetLastError() == ERROR_IO_PENDING, "ReadFile 512 KiB overlapped");
        BOOL r2 = ReadFile(hov, rbuf_small, SMALL_SZ, &n_small, &ov_small);
        CHECK(r2 || GetLastError() == ERROR_IO_PENDING, "ReadFile 4 KiB overlapped");

        CHECK(GetOverlappedResult(hov, &ov_big, &n_big, TRUE) && n_big == BIG_SZ,
              "GetOverlappedResult big n=%lu", (unsigned long)n_big);
        CHECK(GetOverlappedResult(hov, &ov_small, &n_small, TRUE) && n_small == SMALL_SZ,
              "GetOverlappedResult small n=%lu", (unsigned long)n_small);
        CHECK(memcmp(rbuf_big, wbuf, BIG_SZ) == 0, "512 KiB overlapped content mismatch");
        CHECK(memcmp(rbuf_small, wbuf + BIG_SZ - SMALL_SZ, SMALL_SZ) == 0, "4 KiB overlapped content mismatch");

        CloseHandle(ov_big.hEvent);
        CloseHandle(ov_small.hEvent);
        CloseHandle(hov);
    }

    VirtualFree(wbuf, 0, MEM_RELEASE);
    VirtualFree(rbuf_big, 0, MEM_RELEASE);
    VirtualFree(rbuf_small, 0, MEM_RELEASE);
    DeleteFileW(path);
}

int main(void)
{
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (argv && argc >= 3 && wcscmp(argv[1], L"--reg-child") == 0) {
        int rc = run_reg_child(argv[2]);
        LocalFree(argv);
        return rc;
    }
    if (argv) LocalFree(argv);

    test_gdi_dc_offlock();
    test_gdi_region();
    test_registry_and_proclist();
    test_uring_and_reopen();

    if (g_fails != 0) {
        printf("TEST_H32_LONG_REG_GDI_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H32_LONG_REG_GDI_1440 OK\n");
    return 0;
}
