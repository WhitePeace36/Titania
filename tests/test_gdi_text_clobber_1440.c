/*
 * test_gdi_text_clobber_1440.c: Regression test for GDI text page-straddling partial-write clobbering.
 *
 * Verifies that GetTextMetricsW/A, GetCharWidth32W/A, GetCharABCWidthsW/A,
 * GetCharWidthFloatW/A, GetCharABCWidthsFloatW/A, TranslateCharsetInfo, and
 * GdiGetCharDimensions NEVER partially clobber writable bytes immediately before
 * an unmapped guard page (TAIL(void *, N)) when failing or raising AV, on both
 * default raster and cached TrueType fonts, while preserving Win11 invalid-DC
 * precedence and exact single-page boundary behavior.
 */
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        if (InterlockedIncrement(&g_fails) <= 60) \
            printf("FAIL line %d: " fmt " (err=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
    } \
} while (0)

#define KEPT 0xdeadbeefu

static jmp_buf g_jb;
static volatile DWORD g_armed;

static LONG CALLBACK veh(EXCEPTION_POINTERS *e)
{
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION ||
        g_armed != GetCurrentThreadId())
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define RAISES(e) do { \
    volatile int hit_ = 0; \
    if (!setjmp(g_jb)) { g_armed = GetCurrentThreadId(); (void)(e); g_armed = 0; } \
    else hit_ = 1; \
    CHECK(hit_ == 1, "%s did not raise AV", #e); \
} while (0)

#define NO_RAISE(e, out_val) do { \
    volatile int hit_ = 0; \
    if (!setjmp(g_jb)) { g_armed = GetCurrentThreadId(); (out_val) = (e); g_armed = 0; } \
    else { hit_ = 1; (out_val) = 0; } \
    CHECK(hit_ == 0, "%s unexpectedly raised AV", #e); \
} while (0)

static BYTE *g_pages, *g_bad;
#define TAIL(type, bytes) ((type)(void *)(g_bad - (bytes)))

static void fill_guard(size_t n, BYTE seed)
{
    BYTE *p = g_bad - n;
    for (size_t i = 0; i < n; i++) p[i] = (BYTE)(seed + i * 17u + 1u);
}

static void check_guard_intact(size_t n, BYTE seed, const char *label)
{
    const BYTE *p = g_bad - n;
    for (size_t i = 0; i < n; i++) {
        BYTE want = (BYTE)(seed + i * 17u + 1u);
        if (p[i] != want) {
            CHECK(0, "%s clobbered byte -%zu: got 0x%02x want 0x%02x", label, n - i, p[i], want);
            return;
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    g_pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(g_pages != NULL, "VirtualAlloc");
    if (!g_pages) return 1;
    g_bad = g_pages + 0x1000;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(g_bad, 0x1000, PAGE_NOACCESS, &old_prot), "VirtualProtect");
    AddVectoredExceptionHandler(1, veh);

    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 64, 32);
    HGDIOBJ old_bm = SelectObject(dc, bm);
    HFONT tt_font = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, 0, 0, ANTIALIASED_QUALITY, 0, L"Arial");
    CHECK(dc && bm && tt_font, "GDI setup");

    HDC bad_dc = (HDC)(uintptr_t)0x123456;

    /* Invalid-DC precedence: must return FALSE without raising AV or clobbering */
    {
        BOOL ok = TRUE;
        fill_guard(64, 0x31);
        NO_RAISE(GetTextMetricsW(bad_dc, TAIL(TEXTMETRICW *, 8)), ok);
        CHECK(!ok, "GetTextMetricsW(bad_dc, TAIL(8)) should fail");
        check_guard_intact(64, 0x31, "GetTextMetricsW(bad_dc)");

        NO_RAISE(GetTextMetricsA(bad_dc, TAIL(TEXTMETRICA *, 8)), ok);
        CHECK(!ok, "GetTextMetricsA(bad_dc, TAIL(8)) should fail");
        check_guard_intact(64, 0x31, "GetTextMetricsA(bad_dc, TAIL(8))");

        NO_RAISE(GetTextMetricsA(bad_dc, NULL), ok);
        CHECK(!ok, "GetTextMetricsA(bad_dc, NULL) should fail");
    }

    for (int tt = 0; tt < 2; tt++) {
        HGDIOBJ old_f = tt ? SelectObject(dc, tt_font) : NULL;

        /* Prime font metrics cache so tt == 1 exercises get_text_metrics_w fast path */
        TEXTMETRICW tm_ok;
        CHECK(GetTextMetricsW(dc, &tm_ok) && tm_ok.tmHeight > 0, "prime GetTextMetricsW tt=%d", tt);

        /* Exact single-page boundary (60 bytes for TEXTMETRICW, 53 bytes for TEXTMETRICA) succeeds */
        CHECK(GetTextMetricsW(dc, TAIL(TEXTMETRICW *, sizeof(TEXTMETRICW))),
              "GetTextMetricsW exact page end tt=%d", tt);
        CHECK(GetTextMetricsA(dc, TAIL(TEXTMETRICA *, 53)),
              "GetTextMetricsA exact 53-byte page end tt=%d", tt);

        /* 1. GetTextMetricsW on TAIL(8) and TAIL(59) */
        fill_guard(64, 0x11);
        RAISES(GetTextMetricsW(dc, TAIL(TEXTMETRICW *, 8)));
        check_guard_intact(64, 0x11, tt ? "GetTextMetricsW(TT, TAIL 8)" : "GetTextMetricsW(raster, TAIL 8)");

        fill_guard(64, 0x22);
        RAISES(GetTextMetricsW(dc, TAIL(TEXTMETRICW *, sizeof(TEXTMETRICW) - 1)));
        check_guard_intact(64, 0x22, tt ? "GetTextMetricsW(TT, TAIL 59)" : "GetTextMetricsW(raster, TAIL 59)");

        /* 2. GetTextMetricsA on TAIL(8) and TAIL(52) */
        fill_guard(64, 0x33);
        RAISES(GetTextMetricsA(dc, TAIL(TEXTMETRICA *, 8)));
        check_guard_intact(64, 0x33, tt ? "GetTextMetricsA(TT, TAIL 8)" : "GetTextMetricsA(raster, TAIL 8)");

        fill_guard(64, 0x44);
        RAISES(GetTextMetricsA(dc, TAIL(TEXTMETRICA *, 52)));
        check_guard_intact(64, 0x44, tt ? "GetTextMetricsA(TT, TAIL 52)" : "GetTextMetricsA(raster, TAIL 52)");

        /* 3. GetCharWidth32W & GetCharWidth32A on TAIL(8) */
        fill_guard(64, 0x55);
#ifdef _WIN64
        if (tt) {
            RAISES(GetCharWidth32W(dc, 'a', 'd', TAIL(int *, 8)));
        } else
#endif
        {
            BOOL ok = TRUE;
            SetLastError(KEPT);
            NO_RAISE(GetCharWidth32W(dc, 'a', 'd', TAIL(int *, 8)), ok);
            CHECK(!ok && GetLastError() == KEPT, "GetCharWidth32W(TAIL 8) ok=%d", (int)ok);
        }
        check_guard_intact(64, 0x55, tt ? "GetCharWidth32W(TT, TAIL 8)" : "GetCharWidth32W(raster, TAIL 8)");

        fill_guard(64, 0x5A);
#ifdef _WIN64
        if (tt) {
            RAISES(GetCharWidth32A(dc, 'a', 'd', TAIL(int *, 8)));
        } else
#endif
        {
            BOOL ok = TRUE;
            SetLastError(KEPT);
            NO_RAISE(GetCharWidth32A(dc, 'a', 'd', TAIL(int *, 8)), ok);
            CHECK(!ok && GetLastError() == KEPT, "GetCharWidth32A(TAIL 8) ok=%d", (int)ok);
        }
        check_guard_intact(64, 0x5A, tt ? "GetCharWidth32A(TT, TAIL 8)" : "GetCharWidth32A(raster, TAIL 8)");

        /* 4. GetCharABCWidthsW & GetCharABCWidthsA on TAIL(8) */
        {
            BOOL ok = TRUE;
            fill_guard(64, 0x66);
            SetLastError(KEPT);
            NO_RAISE(GetCharABCWidthsW(dc, 'a', 'd', TAIL(ABC *, 8)), ok);
            CHECK(!ok && GetLastError() == KEPT, "GetCharABCWidthsW(TAIL 8) ok=%d tt=%d", (int)ok, tt);
            check_guard_intact(64, 0x66, tt ? "GetCharABCWidthsW(TT, TAIL 8)" : "GetCharABCWidthsW(raster, TAIL 8)");

            fill_guard(64, 0x6A);
            SetLastError(KEPT);
            NO_RAISE(GetCharABCWidthsA(dc, 'a', 'd', TAIL(ABC *, 8)), ok);
            CHECK(!ok && GetLastError() == KEPT, "GetCharABCWidthsA(TAIL 8) ok=%d tt=%d", (int)ok, tt);
            check_guard_intact(64, 0x6A, tt ? "GetCharABCWidthsA(TT, TAIL 8)" : "GetCharABCWidthsA(raster, TAIL 8)");
        }

        /* 5. Float width siblings on TAIL(8) */
        {
            BOOL ok = TRUE;
            fill_guard(64, 0x77);
            NO_RAISE(GetCharWidthFloatW(dc, 'a', 'd', TAIL(float *, 8)), ok);
            CHECK(!ok, "GetCharWidthFloatW(TAIL 8) ok=%d tt=%d", (int)ok, tt);
            check_guard_intact(64, 0x77, "GetCharWidthFloatW(TAIL 8)");

            fill_guard(64, 0x7A);
            NO_RAISE(GetCharWidthFloatA(dc, 'a', 'd', TAIL(float *, 8)), ok);
            CHECK(!ok, "GetCharWidthFloatA(TAIL 8) ok=%d tt=%d", (int)ok, tt);
            check_guard_intact(64, 0x7A, "GetCharWidthFloatA(TAIL 8)");

            fill_guard(64, 0x88);
            NO_RAISE(GetCharABCWidthsFloatW(dc, 'a', 'd', TAIL(ABCFLOAT *, 8)), ok);
            CHECK(!ok, "GetCharABCWidthsFloatW(TAIL 8) ok=%d tt=%d", (int)ok, tt);
            check_guard_intact(64, 0x88, "GetCharABCWidthsFloatW(TAIL 8)");

            fill_guard(64, 0x8A);
            NO_RAISE(GetCharABCWidthsFloatA(dc, 'a', 'd', TAIL(ABCFLOAT *, 8)), ok);
            CHECK(!ok, "GetCharABCWidthsFloatA(TAIL 8) ok=%d tt=%d", (int)ok, tt);
            check_guard_intact(64, 0x8A, "GetCharABCWidthsFloatA(TAIL 8)");
        }

        /* 6. GdiGetCharDimensions on TAIL(8) tm and TAIL(2) height */
        {
            typedef LONG (WINAPI *pfn_GdiGetCharDimensions)(HDC, LPTEXTMETRICW, LONG *);
            HMODULE hgdi = GetModuleHandleW(L"gdi32.dll");
            pfn_GdiGetCharDimensions fn = hgdi ? (pfn_GdiGetCharDimensions)(void *)GetProcAddress(hgdi, "GdiGetCharDimensions") : NULL;
            if (fn) {
                fill_guard(64, 0x91);
                RAISES(fn(dc, TAIL(TEXTMETRICW *, 8), NULL));
                check_guard_intact(64, 0x91, "GdiGetCharDimensions(TAIL 8 tm)");

                fill_guard(64, 0x92);
                RAISES(fn(dc, NULL, TAIL(LONG *, 2)));
                check_guard_intact(64, 0x92, "GdiGetCharDimensions(TAIL 2 height)");
            }
        }

        /* 7. Exact test_gdi_guest_memory_1440:240 regression sequence:
         * L"abcd" at bad - 8 must NOT be NUL-clobbered across the calls so DrawTextW still faults. */
        {
            WCHAR *nt = TAIL(WCHAR *, 8);
            memcpy(nt, L"abcd", 8);
            RECT rc = { 0, 0, 64, 32 };
            RAISES(GetTextMetricsW(dc, (TEXTMETRICW *)nt));
            RAISES(GetTextMetricsA(dc, (TEXTMETRICA *)nt));
            (void)GetCharABCWidthsW(dc, 'a', 'd', (ABC *)nt);
#ifdef _WIN64
            if (tt) { RAISES(GetCharWidth32W(dc, 'a', 'd', (int *)nt)); } else
#endif
            (void)GetCharWidth32W(dc, 'a', 'd', (int *)nt);
            CHECK(memcmp(nt, L"abcd", 8) == 0, "L\"abcd\" at bad - 8 was clobbered (tt=%d)", tt);
            RAISES(DrawTextW(dc, nt, -1, &rc, 0));
        }

        if (old_f) SelectObject(dc, old_f);
    }

    /* 8. TranslateCharsetInfo on TAIL(8) */
    {
        BOOL ok = TRUE;
        fill_guard(64, 0xA5);
        NO_RAISE(TranslateCharsetInfo((DWORD *)(uintptr_t)ANSI_CHARSET, TAIL(CHARSETINFO *, 8), TCI_SRCCHARSET), ok);
        CHECK(!ok, "TranslateCharsetInfo(TAIL 8) should fail");
        check_guard_intact(64, 0xA5, "TranslateCharsetInfo(TAIL 8)");

        CHARSETINFO cs;
        NO_RAISE(TranslateCharsetInfo((DWORD *)g_bad, &cs, TCI_SRCFONTSIG), ok);
        CHECK(!ok, "TranslateCharsetInfo(bad src) should fail");
    }

    SelectObject(dc, old_bm);
    DeleteObject(tt_font);
    DeleteObject(bm);
    DeleteDC(dc);
    VirtualFree(g_pages, 0, MEM_RELEASE);

    if (g_fails) {
        printf("TEST_GDI_TEXT_CLOBBER_1440 FAIL (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_GDI_TEXT_CLOBBER_1440 OK\n");
    return 0;
}
