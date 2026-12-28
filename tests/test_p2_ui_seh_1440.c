/*
 * Regression tests for P2/P3 UI & SEH backlog fixes:
 *   - SIB-DRAWICONEX-CAP:     DrawIconEx supports >1024px valid dims (horizontal/vertical, alpha/mono, brush)
 *                             while rejecting negative and GDI-overflowing dims cleanly
 *   - H20-S1-28-HEAPTAG-LOOP: HeapCreateTagsW creates >64 tags in a single multi-SZ call (and RtlCreateTagHeap)
 *   - SEH-SWAP-VEH-P4:        Unified veh_call_stack::swap_with across fiber switches inside active VEH handlers
 *   - H18A-9-DISPLAY:         PMv2 EnumDisplayMonitors / monitor_phys_rect path
 *   - NW-FT-SIB-SEH-LNAME:    SEH unhandled exception child exit parity on x64 & i386
 */
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ================================================================== 1. SIB-DRAWICONEX-CAP */
static void test_drawiconex_large(void)
{
    /* 4x4 32bpp alpha icon (solid red: 0xFFFF0000) */
    BITMAPV5HEADER bi;
    memset(&bi, 0, sizeof bi);
    bi.bV5Size = sizeof bi;
    bi.bV5Width = 4;
    bi.bV5Height = -4;
    bi.bV5Planes = 1;
    bi.bV5BitCount = 32;
    bi.bV5Compression = BI_BITFIELDS;
    bi.bV5RedMask   = 0x00FF0000u;
    bi.bV5GreenMask = 0x0000FF00u;
    bi.bV5BlueMask  = 0x000000FFu;
    bi.bV5AlphaMask = 0xFF000000u;

    HDC sdc = CreateCompatibleDC(NULL);
    void *cbits = NULL;
    HBITMAP hcol = CreateDIBSection(sdc, (const BITMAPINFO *)&bi, DIB_RGB_COLORS, &cbits, NULL, 0);
    HBITMAP hmsk = CreateBitmap(4, 4, 1, 1, NULL);
    CHECK(sdc && hcol && cbits && hmsk, "icon source bitmaps created");
    if (sdc && hcol && cbits && hmsk) {
        uint32_t *px = (uint32_t *)cbits;
        for (int i = 0; i < 16; i++) px[i] = 0xFFCC2211u; /* ARGB: R=0xCC, G=0x22, B=0x11 */
        ICONINFO ii;
        memset(&ii, 0, sizeof ii);
        ii.fIcon = TRUE;
        ii.hbmColor = hcol;
        ii.hbmMask = hmsk;
        HICON ic = CreateIconIndirect(&ii);
        CHECK(ic != NULL, "CreateIconIndirect 32bpp");
        if (ic) {
            /* Horizontal >1024px: 2048x16 */
            BITMAPINFO tbi;
            memset(&tbi, 0, sizeof tbi);
            tbi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            tbi.bmiHeader.biWidth = 2048;
            tbi.bmiHeader.biHeight = -16;
            tbi.bmiHeader.biPlanes = 1;
            tbi.bmiHeader.biBitCount = 32;
            void *tbits = NULL;
            HBITMAP tbm = CreateDIBSection(sdc, &tbi, DIB_RGB_COLORS, &tbits, NULL, 0);
            HGDIOBJ old = SelectObject(sdc, tbm);
            CHECK(tbm && tbits, "2048x16 target DIB");
            if (tbm && tbits) {
                memset(tbits, 0, 2048u * 16u * 4u);
                CHECK(DrawIconEx(sdc, 0, 0, ic, 2048, 16, 0, NULL, DI_NORMAL), "DrawIconEx 2048x16 alpha");
                uint32_t *tp = (uint32_t *)tbits;
                CHECK((tp[0] & 0xFFFFFFu) == 0xCC2211u &&
                      (tp[1500] & 0xFFFFFFu) == 0xCC2211u &&
                      (tp[2047] & 0xFFFFFFu) == 0xCC2211u,
                      "DrawIconEx 2048x16 pixels: [0]=%#x [1500]=%#x [2047]=%#x",
                      tp[0], tp[1500], tp[2047]);

                /* With brush composition >1024px */
                HBRUSH br = CreateSolidBrush(RGB(0x10, 0x20, 0x30));
                memset(tbits, 0, 2048u * 16u * 4u);
                CHECK(DrawIconEx(sdc, 0, 0, ic, 1536, 16, 0, br, DI_NORMAL), "DrawIconEx 1536x16 with brush");
                CHECK((tp[1535] & 0xFFFFFFu) == 0xCC2211u, "DrawIconEx 1536x16 brush pixel=%#x", tp[1535]);
                DeleteObject(br);
            }
            SelectObject(sdc, old);
            if (tbm) DeleteObject(tbm);

            /* Vertical >1024px: 16x1536 */
            tbi.bmiHeader.biWidth = 16;
            tbi.bmiHeader.biHeight = -1536;
            tbits = NULL;
            tbm = CreateDIBSection(sdc, &tbi, DIB_RGB_COLORS, &tbits, NULL, 0);
            old = SelectObject(sdc, tbm);
            if (tbm && tbits) {
                memset(tbits, 0, 16u * 1536u * 4u);
                CHECK(DrawIconEx(sdc, 0, 0, ic, 16, 1536, 0, NULL, DI_NORMAL), "DrawIconEx 16x1536 alpha");
                uint32_t *tp = (uint32_t *)tbits;
                CHECK((tp[1535u * 16u + 8u] & 0xFFFFFFu) == 0xCC2211u,
                      "DrawIconEx 16x1536 bottom pixel=%#x", tp[1535u * 16u + 8u]);
            }

            /* Negative and GDI-overflowing dims must still fail cleanly with ERROR_INVALID_PARAMETER */
            SetLastError(0);
            CHECK(!DrawIconEx(sdc, 0, 0, ic, -1, 16, 0, NULL, DI_NORMAL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "DrawIconEx neg cx");
            SetLastError(0);
            CHECK(!DrawIconEx(sdc, 0, 0, ic, 16, -1, 0, NULL, DI_NORMAL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "DrawIconEx neg cy");
            SetLastError(0);
            CHECK(!DrawIconEx(sdc, 0, 0, ic, 65536, 65536, 0, NULL, DI_NORMAL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "DrawIconEx 65536x65536 GDI overflow");
            SetLastError(0);
            CHECK(!DrawIconEx(sdc, 0, 0, ic, 0x7FFFFFFF, 0x7FFFFFFF, 0, NULL, DI_NORMAL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "DrawIconEx INT_MAX overflow");
            SetLastError(0);
            CHECK(!DrawIconEx(sdc, 0, 0, ic, 0x08000000, 1, 0, NULL, DI_NORMAL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "DrawIconEx >0x7FFFFFF width");

            SelectObject(sdc, old);
            if (tbm) DeleteObject(tbm);
            DestroyIcon(ic);
        }
    }
    if (hmsk) DeleteObject(hmsk);
    if (hcol) DeleteObject(hcol);

    /* Monochrome icon >1024px (mask/image BitBlt path) */
    BYTE and_b[32], xor_b[32];
    memset(and_b, 0, sizeof and_b);
    memset(xor_b, 0xFF, sizeof xor_b);
    HICON mic = CreateIcon(GetModuleHandleA(NULL), 4, 4, 1, 1, and_b, xor_b);
    CHECK(mic != NULL, "CreateIcon mono");
    if (mic && sdc) {
        HBITMAP bm = CreateCompatibleBitmap(sdc, 16, 16);
        HGDIOBJ old = SelectObject(sdc, bm);
        CHECK(DrawIconEx(sdc, 0, 0, mic, 1280, 16, 0, NULL, DI_NORMAL), "DrawIconEx 1280x16 mono");
        SelectObject(sdc, old);
        DeleteObject(bm);
        DestroyIcon(mic);
    }
    if (sdc) DeleteDC(sdc);
}

/* ================================================================== 2. H20-S1-28-HEAPTAG-LOOP */
static void test_heap_create_tags_multi(void)
{
    typedef DWORD (WINAPI *hct_t)(HANDLE, DWORD, LPCWSTR, LPCWSTR);
    typedef LPCWSTR (WINAPI *hqt_t)(HANDLE, DWORD, WORD, BOOL, void *);
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    hct_t pCreateTags = (hct_t)(void *)(kb ? GetProcAddress(kb, "HeapCreateTagsW") : NULL);
    if (!pCreateTags && k32) pCreateTags = (hct_t)(void *)GetProcAddress(k32, "HeapCreateTagsW");
    hqt_t pQueryTag = (hqt_t)(void *)(kb ? GetProcAddress(kb, "HeapQueryTagW") : NULL);
    if (!pQueryTag && k32) pQueryTag = (hqt_t)(void *)GetProcAddress(k32, "HeapQueryTagW");
    CHECK(pCreateTags && pQueryTag, "HeapCreateTagsW/HeapQueryTagW resolved");
    if (!pCreateTags || !pQueryTag) return;

    HANDLE h = HeapCreate(0, 0, 0);
    CHECK(h != NULL, "HeapCreate");
    if (!h) return;

    /* Single multi-SZ with inline "!PFX_" prefix and 100 tags (> old 64-tag cap) */
    WCHAR buf[2048];
    size_t pos = 0;
    const WCHAR pfx[] = L"!PFX_";
    memcpy(buf + pos, pfx, sizeof pfx);
    pos += (sizeof pfx / sizeof(WCHAR));
    for (int i = 0; i < 100; i++) {
        buf[pos++] = L'T';
        buf[pos++] = (WCHAR)(L'0' + (i / 100) % 10);
        buf[pos++] = (WCHAR)(L'0' + (i / 10) % 10);
        buf[pos++] = (WCHAR)(L'0' + (i % 10));
        buf[pos++] = 0;
    }
    buf[pos++] = 0;

    DWORD base_tag = pCreateTags(h, 0, NULL, buf);
    CHECK(base_tag == (1u << 18), "HeapCreateTagsW 100-tag multi-SZ base=%#lx", (unsigned long)base_tag);

    LPCWSTR n1   = pQueryTag(h, 0, 1,   FALSE, NULL);
    LPCWSTR n64  = pQueryTag(h, 0, 64,  FALSE, NULL);
    LPCWSTR n65  = pQueryTag(h, 0, 65,  FALSE, NULL);
    LPCWSTR n100 = pQueryTag(h, 0, 100, FALSE, NULL);
    LPCWSTR n101 = pQueryTag(h, 0, 101, FALSE, NULL);
    CHECK(n1   && wcscmp(n1,   L"PFX_T000") == 0, "tag 1 = PFX_T000");
    CHECK(n64  && wcscmp(n64,  L"PFX_T063") == 0, "tag 64 = PFX_T063");
    CHECK(n65  && wcscmp(n65,  L"PFX_T064") == 0, "tag 65 = PFX_T064 (past old 64 cap)");
    CHECK(n100 && wcscmp(n100, L"PFX_T099") == 0, "tag 100 = PFX_T099");
    CHECK(n101 == NULL, "tag 101 does not exist yet");

    /* Follow-up call must allocate index 101 (proving all 100 were stored) */
    DWORD next_tag = pCreateTags(h, 0, NULL, L"EXTRA\0");
    CHECK(next_tag == (101u << 18), "follow-up tag index=101 got=%#lx", (unsigned long)next_tag);
    LPCWSTR n_extra = pQueryTag(h, 0, 101, FALSE, NULL);
    CHECK(n_extra && wcscmp(n_extra, L"EXTRA") == 0, "tag 101 = EXTRA");

    HeapDestroy(h);

    /* Also sanity-check ntdll!RtlCreateTagHeap with >64 tags in one call */
    typedef ULONG (WINAPI *rcth_t)(HANDLE, ULONG, LPCWSTR, LPCWSTR);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    rcth_t pRtlCreateTag = (rcth_t)(void *)(nt ? GetProcAddress(nt, "RtlCreateTagHeap") : NULL);
    if (pRtlCreateTag) {
        HANDLE h2 = HeapCreate(0, 0, 0);
        if (h2) {
            ULONG r1 = pRtlCreateTag(h2, 0, NULL, buf);
            ULONG r2 = pRtlCreateTag(h2, 0, NULL, L"TAIL\0");
            CHECK(r1 == (1u << 18) && r2 == (101u << 18),
                  "RtlCreateTagHeap 100 tags: r1=%#lx r2=%#lx", (unsigned long)r1, (unsigned long)r2);
            HeapDestroy(h2);
        }
    }
}

/* ================================================================== 3. SEH-SWAP-VEH-P4 */
static LPVOID g_fib_a, g_fib_b;
static volatile int g_veh_a_hits, g_veh_b_hits, g_fib_b_done;

static LONG WINAPI fiber_swap_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0xE0001440u) {
        g_veh_a_hits++;
        /* Fiber A has 1 active VEH frame, Fiber B has 0 -> swap (a=1, b=0) */
        SwitchToFiber(g_fib_b);
        /* Returned from Fiber B while Fiber B ALSO has 1 active VEH frame (a=1, b=1) */
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (code == 0xE0001441u) {
        g_veh_b_hits++;
        /* Fiber B has 1 active VEH frame, Fiber A has 1 -> swap (a=1, b=1) */
        SwitchToFiber(g_fib_a);
        /* Returned from Fiber A after Fiber A finished its VEH (a=0, b=1) */
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static VOID WINAPI fiber_b_proc(LPVOID param)
{
    (void)param;
    RaiseException(0xE0001441u, 0, 0, NULL);
    g_fib_b_done = 1;
    SwitchToFiber(g_fib_a);
}

static void test_veh_fiber_swap(void)
{
    g_veh_a_hits = 0;
    g_veh_b_hits = 0;
    g_fib_b_done = 0;
    g_fib_a = ConvertThreadToFiber(NULL);
    CHECK(g_fib_a != NULL, "ConvertThreadToFiber");
    if (!g_fib_a) return;
    g_fib_b = CreateFiber(0, fiber_b_proc, NULL);
    CHECK(g_fib_b != NULL, "CreateFiber");
    if (!g_fib_b) { ConvertFiberToThread(); return; }

    PVOID vh = AddVectoredExceptionHandler(1, fiber_swap_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");
    if (vh) {
        RaiseException(0xE0001440u, 0, 0, NULL);
        /* Fiber A's VEH returned; switch back to Fiber B so its VEH completes */
        SwitchToFiber(g_fib_b);
        CHECK(g_veh_a_hits == 1 && g_veh_b_hits == 1 && g_fib_b_done == 1,
              "VEH fiber swap: a=%d b=%d done=%d", g_veh_a_hits, g_veh_b_hits, g_fib_b_done);
        CHECK(RemoveVectoredExceptionHandler(vh) != 0, "RemoveVectoredExceptionHandler");
    }
    DeleteFiber(g_fib_b);
    CHECK(ConvertFiberToThread() != 0, "ConvertFiberToThread");
}

/* ================================================================== 4. H18A-9-DISPLAY */
static BOOL CALLBACK mon_enum_cb(HMONITOR hm, HDC dc, LPRECT rc, LPARAM lp)
{
    (void)dc;
    int *cnt = (int *)lp;
    MONITORINFO mi;
    memset(&mi, 0, sizeof mi);
    mi.cbSize = sizeof mi;
    if (GetMonitorInfoW(hm, &mi) && rc && (rc->right > rc->left) && (rc->bottom > rc->top))
        (*cnt)++;
    return TRUE;
}

static void test_monitor_phys_rect(void)
{
    typedef BOOL (WINAPI *spd_t)(HANDLE);
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (u32) {
        spd_t pSetDpi = (spd_t)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
        if (pSetDpi) (void)pSetDpi((HANDLE)(intptr_t)-4 /* DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 */);
    }
    int cnt = 0;
    CHECK(EnumDisplayMonitors(NULL, NULL, mon_enum_cb, (LPARAM)&cnt) && cnt >= 1,
          "EnumDisplayMonitors PMv2 cnt=%d", cnt);
}

/* ================================================================== 5. SEH unhandled child */
static void test_seh_unhandled_child(void)
{
    char exe[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe, sizeof exe);
    CHECK(n > 0 && n < sizeof exe, "GetModuleFileNameA");
    if (!n || n >= sizeof exe) return;
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" child_unhandled", exe);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof si);
    memset(&pi, 0, sizeof pi);
    si.cb = sizeof si;
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess child_unhandled");
    if (ok) {
        DWORD w = WaitForSingleObject(pi.hProcess, 5000);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0xE0001449u,
              "child_unhandled exit: wait=%lu ec=%#lx", (unsigned long)w, (unsigned long)ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "child_unhandled") == 0) {
        RaiseException(0xE0001449u, EXCEPTION_NONCONTINUABLE, 0, NULL);
        return 0;
    }
    test_drawiconex_large();
    test_heap_create_tags_multi();
    test_veh_fiber_swap();
    test_monitor_phys_rect();
    test_seh_unhandled_child();
    if (g_fail) {
        printf("TEST_P2_UI_SEH_1440 FAILED (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_P2_UI_SEH_1440 OK (%d checks)\n", g_pass);
    return 0;
}
