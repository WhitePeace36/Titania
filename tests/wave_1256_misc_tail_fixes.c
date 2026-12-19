/*
 * Wave 1256: Misc tail fixes regression test (Win11 26100 parity).
 *
 * Pins:
 *  1. gdi32!GetDIBits DDB bit-depth validation (user32:monitor:2916,2917,2922,2926,2945,2960):
 *     - First header-query call (biBitCount==0, lpvBits==NULL) succeeds for every DDB depth (1/2/4/8/15/16/24/32).
 *     - Subsequent call with biBitCount!=0 (BI_BITFIELDS or BI_RGB, lines==0 or >0, bits==NULL or !=NULL,
 *       display DC or compatible memory DC) succeeds for 1-bpp (bmiColors==0) and 32-bpp (bmiColors==0xff0000),
 *       and returns 0 without writing bmiColors for incompatible 2/4/8/15/16/24-bpp DDBs on a 32-bpp display.
 *     - Resetting biBitCount=0 succeeds again; DIB sections of 4/8/16/24-bpp still succeed.
 *  2. ntdll!ApiSetQueryApiSetPresence vs ApiSetQueryApiSetPresenceEx NULL-pointer parity:
 *     - ApiSetQueryApiSetPresence(&us, NULL) returns STATUS_INVALID_PARAMETER (0xC000000D).
 *     - ApiSetQueryApiSetPresenceEx raises STATUS_ACCESS_VIOLATION on NULL in_schema / present / ns.
 *  3. comctl32 SysTabControl32 TCM_SETMINTABWIDTH:
 *     - Initial return matches SYSTEM_FONT (tmAveCharWidth*6 + 12), distinct from DEFAULT_GUI_FONT,
 *       and subsequent calls return the previous width.
 */
#define _WIN32_WINNT 0x0A00
#define WINVER 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <tlhelp32.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } W1256_USTR;

static volatile LONG g_av_armed;
static volatile DWORD g_av_code;
static jmp_buf g_av_jb;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_av_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_av_armed = 0;
    g_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_av_jb, 1);
}

#define EXPECT_AV(expr, msg) do { \
    g_av_code = 0; \
    if (setjmp(g_av_jb) == 0) { g_av_armed = 1; (void)(expr); g_av_armed = 0; } \
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, msg " (exc=0x%lx)", (unsigned long)g_av_code); \
} while (0)

static void test_getdibits_ddb_bitdepths(void)
{
    static const int ddb_bpps[] = { 1, 2, 4, 8, 15, 16, 24, 32 };
    HDC sdc = GetDC(NULL);
    CHECK(sdc != NULL, "GetDC(NULL)");
    if (!sdc) return;

    int dc_bpp = GetDeviceCaps(sdc, BITSPIXEL);
    CHECK(dc_bpp == 32, "display BITSPIXEL=%d expected 32", dc_bpp);

    BYTE buf[sizeof(BITMAPINFOHEADER) + 256 * sizeof(RGBQUAD)];
    BITMAPINFO *bmi = (BITMAPINFO *)buf;
    DWORD bits[4];

    for (size_t i = 0; i < sizeof(ddb_bpps) / sizeof(ddb_bpps[0]); i++) {
        int bpp = ddb_bpps[i];
        HBITMAP hb = CreateBitmap(1, 1, 1, (UINT)bpp, NULL);
        CHECK(hb != NULL, "CreateBitmap(1,1,1,%d)", bpp);
        if (!hb) continue;

        /* 1. Two-call SDL3 pattern: header query -> color table / bitfields query */
        memset(buf, 0, sizeof(buf));
        bmi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        int c1 = GetDIBits(sdc, hb, 0, 0, NULL, bmi, DIB_RGB_COLORS);
        CHECK(c1 == 1, "ddb %d: first GetDIBits(biBitCount=0) got %d", bpp, c1);

        int c2 = GetDIBits(sdc, hb, 0, 0, NULL, bmi, DIB_RGB_COLORS);
        DWORD col0 = *(DWORD *)bmi->bmiColors;
        if (bpp == 1) {
            CHECK(c2 == 1 && col0 == 0, "ddb 1: c2=%d col0=0x%lx", c2, (unsigned long)col0);
        } else if (bpp == 32) {
            CHECK(c2 == 1 && col0 == 0xff0000u, "ddb 32: c2=%d col0=0x%lx", c2, (unsigned long)col0);
        } else {
            CHECK(c2 == 0, "ddb %d: second GetDIBits succeeded (%d)", bpp, c2);
            CHECK(col0 == 0, "ddb %d: bmiColors[0] polluted (0x%lx)", bpp, (unsigned long)col0);

            int c3 = GetDIBits(sdc, hb, 0, 1, NULL, bmi, DIB_RGB_COLORS);
            CHECK(c3 == 0, "ddb %d: lines=1 NULL bits got %d", bpp, c3);

            int c4 = GetDIBits(sdc, hb, 0, 1, bits, bmi, DIB_RGB_COLORS);
            CHECK(c4 == 0, "ddb %d: lines=1 non-NULL bits got %d", bpp, c4);

            /* Resetting biBitCount to 0 makes header query succeed again */
            bmi->bmiHeader.biBitCount = 0;
            int c5 = GetDIBits(sdc, hb, 0, 0, NULL, bmi, DIB_RGB_COLORS);
            CHECK(c5 == 1, "ddb %d: reset biBitCount=0 got %d", bpp, c5);
        }

        /* 2. Fresh BI_RGB request with display DC and compatible memory DC */
        memset(buf, 0, sizeof(buf));
        bmi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi->bmiHeader.biWidth = 1;
        bmi->bmiHeader.biHeight = 1;
        bmi->bmiHeader.biPlanes = 1;
        bmi->bmiHeader.biBitCount = (WORD)bpp;
        int cr = GetDIBits(sdc, hb, 0, 1, bits, bmi, DIB_RGB_COLORS);
        if (bpp == 1 || bpp == 32)
            CHECK(cr == 1, "ddb %d display BI_RGB got %d", bpp, cr);
        else
            CHECK(cr == 0, "ddb %d display BI_RGB succeeded (%d)", bpp, cr);

        HDC mdc = CreateCompatibleDC(sdc);
        CHECK(mdc != NULL, "CreateCompatibleDC");
        if (mdc) {
            memset(buf, 0, sizeof(buf));
            bmi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bmi->bmiHeader.biWidth = 1;
            bmi->bmiHeader.biHeight = 1;
            bmi->bmiHeader.biPlanes = 1;
            bmi->bmiHeader.biBitCount = (WORD)bpp;
            int cm = GetDIBits(mdc, hb, 0, 1, bits, bmi, DIB_RGB_COLORS);
            if (bpp == 1 || bpp == 32)
                CHECK(cm == 1, "ddb %d memdc BI_RGB got %d", bpp, cm);
            else
                CHECK(cm == 0, "ddb %d memdc BI_RGB succeeded (%d)", bpp, cm);
            DeleteDC(mdc);
        }

        DeleteObject(hb);
    }

    /* 3. DIB sections at 4/8/16/24-bpp must still succeed with GetDIBits */
    static const WORD dib_bpps[] = { 4, 8, 16, 24 };
    for (size_t i = 0; i < sizeof(dib_bpps) / sizeof(dib_bpps[0]); i++) {
        memset(buf, 0, sizeof(buf));
        bmi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi->bmiHeader.biWidth = 2;
        bmi->bmiHeader.biHeight = 2;
        bmi->bmiHeader.biPlanes = 1;
        bmi->bmiHeader.biBitCount = dib_bpps[i];
        bmi->bmiHeader.biCompression = BI_RGB;
        void *pv = NULL;
        HBITMAP dib = CreateDIBSection(sdc, bmi, DIB_RGB_COLORS, &pv, NULL, 0);
        CHECK(dib != NULL && pv != NULL, "CreateDIBSection %u", dib_bpps[i]);
        if (dib) {
            BYTE out_bits[64];
            int r = GetDIBits(sdc, dib, 0, 2, out_bits, bmi, DIB_RGB_COLORS);
            CHECK(r == 2, "DIB section %u GetDIBits got %d", dib_bpps[i], r);
            DeleteObject(dib);
        }
    }

    ReleaseDC(NULL, sdc);
}

static void test_apiset_null_parity(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *pPres)(const W1256_USTR *, BOOLEAN *) = (void *)GetProcAddress(nt, "ApiSetQueryApiSetPresence");
    LONG (WINAPI *pPresEx)(const W1256_USTR *, BOOLEAN *, BOOLEAN *) = (void *)GetProcAddress(nt, "ApiSetQueryApiSetPresenceEx");
    CHECK(pPres && pPresEx, "ApiSetQueryApiSetPresence(Ex) exports");
    if (!pPres || !pPresEx) return;

    static WCHAR name[] = L"api-ms-win-core-synch-l1-2-0";
    W1256_USTR us = { (USHORT)((wcslen(name)) * sizeof(WCHAR)), (USHORT)((wcslen(name) + 1) * sizeof(WCHAR)), name };
    BOOLEAN ins = 0, pres = 0;

    CHECK(pPres(&us, &pres) == 0 && pres == TRUE, "ApiSetQueryApiSetPresence valid");
    CHECK(pPres(&us, NULL) == (LONG)0xC000000D, "ApiSetQueryApiSetPresence(NULL) -> STATUS_INVALID_PARAMETER");

    void *veh = AddVectoredExceptionHandler(1, av_veh);
    EXPECT_AV(pPresEx(&us, NULL, &pres), "ApiSetQueryApiSetPresenceEx(NULL in_schema)");
    EXPECT_AV(pPresEx(&us, &ins, NULL), "ApiSetQueryApiSetPresenceEx(NULL present)");
    EXPECT_AV(pPresEx(NULL, &ins, &pres), "ApiSetQueryApiSetPresenceEx(NULL ns)");
    if (veh) RemoveVectoredExceptionHandler(veh);
}

static void test_tab_mintabwidth(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TAB_CLASSES };
    InitCommonControlsEx(&icc);

    HWND parent = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 320, 160, NULL, NULL, GetModuleHandleW(NULL), NULL);
    HWND tc = CreateWindowExW(0, WC_TABCONTROLW, NULL, WS_CHILD | WS_VISIBLE, 0, 0, 300, 120,
                              parent, (HMENU)1, GetModuleHandleW(NULL), NULL);
    CHECK(parent && tc, "CreateWindowExW TabControl");
    if (tc) {
        HDC dc = GetDC(tc);
        TEXTMETRICW sys_tm = { 0 }, gui_tm = { 0 };
        HGDIOBJ oldf = SelectObject(dc, GetStockObject(SYSTEM_FONT));
        GetTextMetricsW(dc, &sys_tm);
        SelectObject(dc, GetStockObject(DEFAULT_GUI_FONT));
        GetTextMetricsW(dc, &gui_tm);
        SelectObject(dc, oldf);
        ReleaseDC(tc, dc);

        LRESULT exp_sys = sys_tm.tmAveCharWidth * 6 + 12;
        LRESULT exp_gui = gui_tm.tmAveCharWidth * 6 + 12;
        LRESULT old1 = SendMessageW(tc, TCM_SETMINTABWIDTH, 0, 22);
        CHECK(old1 == exp_sys && old1 != exp_gui,
              "initial TCM_SETMINTABWIDTH=%ld expected SYSTEM_FONT %ld (gui=%ld)",
              (long)old1, (long)exp_sys, (long)exp_gui);

        LRESULT old2 = SendMessageW(tc, TCM_SETMINTABWIDTH, 0, -1);
        CHECK(old2 == 22, "second TCM_SETMINTABWIDTH=%ld expected 22", (long)old2);

        LRESULT old3 = SendMessageW(tc, TCM_SETMINTABWIDTH, 0, 30);
        CHECK(old3 == exp_sys, "post-reset TCM_SETMINTABWIDTH=%ld expected %ld", (long)old3, (long)exp_sys);

        DestroyWindow(tc);
    }
    if (parent) DestroyWindow(parent);
}

static void test_heap32_uncommitted_walk(void)
{
    HANDLE hpriv = HeapCreate(0, 4096, 65536);
    CHECK(hpriv != NULL, "HeapCreate(0, 4096, 65536)");
    if (!hpriv) return;
    void *blk = HeapAlloc(hpriv, 0, 123);
    CHECK(blk != NULL, "HeapAlloc(123)");
    if (blk) {
        HEAPENTRY32 he;
        memset(&he, 0, sizeof(he));
        he.dwSize = sizeof(he);
        BOOL saw_blk = FALSE;
        for (BOOL ok = Heap32First(&he, GetCurrentProcessId(), (ULONG_PTR)hpriv); ok; ok = Heap32Next(&he)) {
            if (he.dwAddress == (ULONG_PTR)blk && he.dwBlockSize == 123 && (he.dwFlags & LF32_FIXED))
                saw_blk = TRUE;
        }
        CHECK(GetLastError() == ERROR_NO_MORE_FILES, "Heap32Next end gle=%lu expected ERROR_NO_MORE_FILES",
              (unsigned long)GetLastError());
        CHECK(saw_blk, "Heap32 walk found 123-byte block");
        HeapFree(hpriv, 0, blk);
    }
    HeapDestroy(hpriv);
}

int main(void)
{
    test_getdibits_ddb_bitdepths();
    test_apiset_null_parity();
    test_tab_mintabwidth();
    test_heap32_uncommitted_walk();
    if (g_fail) {
        fprintf(stderr, "WAVE_1256 FAILED (%d)\n", g_fail);
        return 1;
    }
    puts("WAVE_1256 OK");
    return 0;
}
