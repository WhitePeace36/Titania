/*
 * Wave 1155: Regression test for Tier-1 Win11 26100 wineism fixes:
 *   1. ApiSetQueryApiSetPresenceEx: zeroes *in_schema and *present (write-probed) before STATUS_INVALID_PARAMETER.
 *   2. usrmarshal: CLIPFORMAT_UserSize (+4 unused bytes on x64 remote), HGLOBAL_UserSize (+4 x86 / +8 x64 non-inproc),
 *      VARIANT_UserUnmarshal(VT_DECIMAL | VT_BYREF) zeroes DECIMAL::wReserved while preserving value fields.
 *   3. Statusbar WM_GETTEXT(wParam == 0): returns 0 (not text length) on Win11 26100.
 *   4. Win11 DPI_AWARENESS_CONTEXT validation: standard 25%-step system DPIs (96..480, multiples of 24) accepted;
 *      bogus DPIs (0, 97, 256, 352, 504, 511) rejected by IsValid/GetDpi/AreEqual/GetAwareness.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <ole2.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static volatile LONG g_w1155_armed;
static volatile DWORD g_w1155_exc;
static jmp_buf g_w1155_jb;
static LONG CALLBACK w1155_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_w1155_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_w1155_armed = 0;
    g_w1155_exc = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_w1155_jb, 1);
}
#define EXPECT_AV_1155(expr, msg) do { \
    g_w1155_exc = 0; \
    if (setjmp(g_w1155_jb) == 0) { g_w1155_armed = 1; (void)(expr); g_w1155_armed = 0; } \
    CHECK(g_w1155_exc == EXCEPTION_ACCESS_VIOLATION, msg " (exc=0x%lx)", (unsigned long)g_w1155_exc); \
} while (0)

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} W1155_USTR;

static void init_ustr(W1155_USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

/* 1. ApiSetQueryApiSetPresenceEx */
static void test_apiset_presence_ex(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *fn_qex)(const W1155_USTR *, BOOLEAN *, BOOLEAN *);
    fn_qex pQEx = (fn_qex)(void *)GetProcAddress(nt, "ApiSetQueryApiSetPresenceEx");
    CHECK(pQEx != NULL, "ApiSetQueryApiSetPresenceEx export missing");
    if (!pQEx) return;

    const LONG ST_SUCCESS = 0;
    const LONG ST_INVALID_PARAM = (LONG)0xC000000D;

    static const WCHAR *const bad_names[] = { L"kernel32", L"foo", L"foo.dll", L"" };
    for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
        W1155_USTR u;
        init_ustr(&u, bad_names[i]);
        BOOLEAN in_schema = 0xFF, present = 0xFF;
        LONG st = pQEx(&u, &in_schema, &present);
        CHECK(st == ST_INVALID_PARAM && in_schema == FALSE && present == FALSE,
              "bad[%u]: st=0x%lx in=%u pres=%u", (unsigned)i, (unsigned long)st, (unsigned)in_schema, (unsigned)present);
    }

    PVOID vh = AddVectoredExceptionHandler(1, w1155_veh);
    /* Odd length zeroes outputs before STATUS_INVALID_PARAMETER; NULL ns raises 0xC0000005 on Win11 26100 */
    {
        WCHAR w[] = L"api-ms-win-core-console-l1-1-0";
        W1155_USTR uodd = { 3, 4, w };
        BOOLEAN in_schema = 0xFF, present = 0xFF;
        CHECK(pQEx(&uodd, &in_schema, &present) == ST_INVALID_PARAM && in_schema == FALSE && present == FALSE,
              "odd length: in=%u pres=%u", (unsigned)in_schema, (unsigned)present);

        in_schema = 0xFF; present = 0xFF;
        EXPECT_AV_1155(pQEx(NULL, &in_schema, &present), "NULL ns raises AV");
    }

    /* Valid contracts still report exact schema/presence */
    {
        W1155_USTR u;
        BOOLEAN in_schema = 0xFF, present = 0xFF;
        init_ustr(&u, L"api-ms-win-core-console-l1-1-0");
        CHECK(pQEx(&u, &in_schema, &present) == ST_SUCCESS && in_schema == TRUE && present == TRUE,
              "present contract: in=%u pres=%u", (unsigned)in_schema, (unsigned)present);

        in_schema = 0xFF; present = 0xFF;
        init_ustr(&u, L"api-ms-win-foo-bar-l1-1-0");
        CHECK(pQEx(&u, &in_schema, &present) == ST_SUCCESS && in_schema == FALSE && present == FALSE,
              "unknown contract: in=%u pres=%u", (unsigned)in_schema, (unsigned)present);
    }

    /* User-mode ntdll!ApiSetQueryApiSetPresenceEx raises 0xC0000005 on NULL/bogus/RO pointers (Win11 26100) */
    {
        W1155_USTR u;
        init_ustr(&u, L"foo");
        BOOLEAN ok_b = 0xFF;
        EXPECT_AV_1155(pQEx(&u, NULL, &ok_b), "NULL in_schema");
        EXPECT_AV_1155(pQEx(&u, &ok_b, NULL), "NULL present");
        EXPECT_AV_1155(pQEx(&u, (BOOLEAN *)(uintptr_t)0x100, &ok_b), "bad in_schema");
        EXPECT_AV_1155(pQEx(&u, &ok_b, (BOOLEAN *)(uintptr_t)0x100), "bad present");
        EXPECT_AV_1155(pQEx((const W1155_USTR *)(uintptr_t)0x100, &ok_b, &ok_b), "bad ns");

        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro != NULL, "VirtualAlloc ro");
        if (ro) {
            ro[0] = 0xAA;
            DWORD oldp = 0;
            CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");
            ok_b = 0xFF;
            EXPECT_AV_1155(pQEx(&u, (BOOLEAN *)ro, &ok_b), "PAGE_READONLY in_schema");
            CHECK(ro[0] == 0xAA, "PAGE_READONLY in_schema untouched");
            EXPECT_AV_1155(pQEx(&u, &ok_b, (BOOLEAN *)ro), "PAGE_READONLY present");
            CHECK(ro[0] == 0xAA, "PAGE_READONLY present untouched");
            VirtualFree(ro, 0, MEM_RELEASE);
        }
    }
    if (vh) RemoveVectoredExceptionHandler(vh);
}

/* 2. usrmarshal: CLIPFORMAT_UserSize, HGLOBAL_UserSize, VARIANT_UserUnmarshal(VT_DECIMAL|VT_BYREF) */
static void test_usrmarshal(void)
{
    ULONG flags_inproc = MAKELONG(MSHCTX_INPROC, 0);
    ULONG flags_local  = MAKELONG(MSHCTX_LOCAL, 0);
    ULONG flags_remote = MAKELONG(MSHCTX_DIFFERENTMACHINE, 0);

    /* CLIPFORMAT: Win64 adds +4 unused bytes on remote registered format */
    {
        CLIPFORMAT cf = (CLIPFORMAT)RegisterClipboardFormatA("Wave1155Fmt");
        CHECK(cf >= 0xC000, "RegisterClipboardFormatA");
        /* "Wave1155Fmt": 11 chars + NUL = 12 WCHARs (24 bytes); marshaled payload = 12 + 24 = 36 bytes */
        ULONG cf_wire = 12 + 12 + 24;   /* start=1 -> align4(1)=4, +8=12, +36=48 */
        ULONG expected = cf_wire + (sizeof(void *) == 8 ? 4u : 0u);
        ULONG sz = CLIPFORMAT_UserSize(&flags_remote, 1, &cf);
        CHECK(sz == expected, "CLIPFORMAT_UserSize got %lu want %lu", (unsigned long)sz, (unsigned long)expected);

        unsigned char *buf = (unsigned char *)malloc(sz);
        CHECK(buf != NULL, "malloc cf");
        if (buf) {
            memset(buf, 0xCC, sz);
            unsigned char *end = CLIPFORMAT_UserMarshal(&flags_remote, buf + 1, &cf);
            CHECK(end == buf + cf_wire, "CLIPFORMAT_UserMarshal end=%p want %p", end, buf + cf_wire);
            for (ULONG i = cf_wire; i < sz; i++) {
                CHECK(buf[i] == 0xCC, "CLIPFORMAT extra byte[%lu]=0x%02x untouched", (unsigned long)i, buf[i]);
            }
            CLIPFORMAT cf2 = 0;
            end = CLIPFORMAT_UserUnmarshal(&flags_remote, buf + 1, &cf2);
            CHECK(end == buf + cf_wire && cf2 == cf, "CLIPFORMAT_UserUnmarshal cf2=0x%x want 0x%x", cf2, cf);
            CLIPFORMAT_UserFree(&flags_remote, &cf2);
            free(buf);
        }

        /* Predefined local format: 12 bytes on Win64 (+4 unused), 8 bytes on x86 (Win11 26100) */
        CLIPFORMAT std_cf = CF_TEXT;
        CHECK(CLIPFORMAT_UserSize(&flags_local, 0, &std_cf) == (sizeof(void *) == 8 ? 12u : 8u), "CLIPFORMAT_UserSize local CF_TEXT");
    }

    /* HGLOBAL: Win11 reserves +4 (x86) / +8 (x64) extra bytes for non-inproc */
    {
        HGLOBAL hg_null = NULL;
        ULONG null_want = 8u + (ULONG)sizeof(void *);
        ULONG sz = HGLOBAL_UserSize(&flags_local, 0, &hg_null);
        CHECK(sz == null_want, "HGLOBAL_UserSize(NULL) got %lu want %lu", (unsigned long)sz, (unsigned long)null_want);
        unsigned char wire[128];
        memset(wire, 0xCC, sizeof(wire));
        unsigned char *end = HGLOBAL_UserMarshal(&flags_local, wire, &hg_null);
        CHECK(end == wire + 8, "HGLOBAL_UserMarshal(NULL) end");
        HGLOBAL hg_out = (HGLOBAL)(uintptr_t)1;
        end = HGLOBAL_UserUnmarshal(&flags_local, wire, &hg_out);
        CHECK(end == wire + 8 && hg_out == NULL, "HGLOBAL_UserUnmarshal(NULL)");
        HGLOBAL_UserFree(&flags_local, &hg_out);

        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 7);
        CHECK(hg != NULL, "GlobalAlloc");
        if (hg) {
            void *p = GlobalLock(hg);
            memcpy(p, "abcdefg", 7);
            GlobalUnlock(hg);
            ULONG actual = (ULONG)GlobalSize(hg);
            ULONG want = actual + 20u + (ULONG)sizeof(void *);
            sz = HGLOBAL_UserSize(&flags_local, 0, &hg);
            CHECK(sz == want, "HGLOBAL_UserSize(non-null) got %lu want %lu", (unsigned long)sz, (unsigned long)want);
            ULONG inproc_want = sizeof(void *) == 8 ? 16u : 8u;
            CHECK(HGLOBAL_UserSize(&flags_inproc, 0, &hg) == inproc_want, "HGLOBAL_UserSize(INPROC)");

            memset(wire, 0xCC, sizeof(wire));
            end = HGLOBAL_UserMarshal(&flags_local, wire, &hg);
            CHECK(end == wire + 20 + actual, "HGLOBAL_UserMarshal(non-null) end");
            hg_out = NULL;
            end = HGLOBAL_UserUnmarshal(&flags_local, wire, &hg_out);
            CHECK(end == wire + 20 + actual && hg_out != NULL && hg_out != hg, "HGLOBAL_UserUnmarshal(non-null)");
            if (hg_out) {
                void *p2 = GlobalLock(hg_out);
                CHECK(p2 && memcmp(p2, "abcdefg", 7) == 0, "HGLOBAL payload round-trip");
                GlobalUnlock(hg_out);
                HGLOBAL_UserFree(&flags_local, &hg_out);
            }
            GlobalFree(hg);
        }
    }

    /* VARIANT_UserUnmarshal(VT_DECIMAL | VT_BYREF): Win11 zeroes DECIMAL::wReserved */
    {
        DECIMAL dec;
        memset(&dec, 0, sizeof(dec));
        dec.wReserved = 0xFEDC;
        dec.scale = 3;
        dec.sign = DECIMAL_NEG;
        dec.Hi32 = 0x11223344u;
        dec.Lo64 = 0x123456789ABCDEF0ULL;

        VARIANT v, v2;
        VariantInit(&v);
        V_VT(&v) = VT_DECIMAL | VT_BYREF;
        V_DECIMALREF(&v) = &dec;

        ULONG sz = VARIANT_UserSize(&flags_inproc, 0, &v);
        CHECK(sz == 40, "VARIANT_UserSize(VT_DECIMAL|VT_BYREF) got %lu", (unsigned long)sz);

        unsigned char raw[96];
        unsigned char *wire = (unsigned char *)(((uintptr_t)raw + 7u) & ~(uintptr_t)7u);
        memset(wire, 0xCC, 64);
        unsigned char *end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
        CHECK(end == wire + sz, "VARIANT_UserMarshal(VT_DECIMAL|VT_BYREF) end");
        /* Wire copy preserves source wReserved = 0xFEDC */
        CHECK(memcmp(wire + 24, &dec, sizeof(dec)) == 0, "wire DECIMAL preserves 0xFEDC");

        VariantInit(&v2);
        end = VARIANT_UserUnmarshal(&flags_inproc, wire, &v2);
        CHECK(end == wire + sz && V_VT(&v2) == (VT_DECIMAL | VT_BYREF) && V_DECIMALREF(&v2) != NULL,
              "VARIANT_UserUnmarshal(VT_DECIMAL|VT_BYREF)");
        if (V_DECIMALREF(&v2)) {
            DECIMAL *d2 = V_DECIMALREF(&v2);
            CHECK(d2->wReserved == 0, "VT_DECIMAL|VT_BYREF wReserved=0x%04x want 0", d2->wReserved);
            CHECK(d2->scale == 3 && d2->sign == DECIMAL_NEG && d2->Hi32 == 0x11223344u &&
                  d2->Lo64 == 0x123456789ABCDEF0ULL, "VT_DECIMAL|VT_BYREF fields preserved");
        }
        VARIANT_UserFree(&flags_inproc, &v2);

        /* Non-BYREF VT_DECIMAL still keeps vt == VT_DECIMAL (overlaying wReserved) */
        VariantInit(&v);
        V_DECIMAL(&v) = dec;
        V_VT(&v) = VT_DECIMAL;
        sz = VARIANT_UserSize(&flags_inproc, 0, &v);
        end = VARIANT_UserMarshal(&flags_inproc, wire, &v);
        VariantInit(&v2);
        CHECK(VARIANT_UserUnmarshal(&flags_inproc, wire, &v2) == end && V_VT(&v2) == VT_DECIMAL &&
              V_DECIMAL(&v2).wReserved == VT_DECIMAL && V_DECIMAL(&v2).scale == 3 &&
              V_DECIMAL(&v2).sign == DECIMAL_NEG && V_DECIMAL(&v2).Hi32 == 0x11223344u &&
              V_DECIMAL(&v2).Lo64 == 0x123456789ABCDEF0ULL, "VT_DECIMAL non-BYREF round-trip");
        VARIANT_UserFree(&flags_inproc, &v2);
    }
}

/* 3. Statusbar WM_GETTEXT(wParam == 0) returns 0 */
static WNDPROC g_sb_orig;
static LRESULT CALLBACK sb_ansi_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    return CallWindowProcA(g_sb_orig, h, m, wp, lp);
}

static void test_statusbar_wm_gettext_zero(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSA pwc;
    memset(&pwc, 0, sizeof(pwc));
    pwc.lpfnWndProc = DefWindowProcA;
    pwc.lpszClassName = "Wave1155Parent";
    RegisterClassA(&pwc);
    HWND parent = CreateWindowA("Wave1155Parent", "P", WS_OVERLAPPEDWINDOW, 0, 0, 320, 120, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "CreateWindowA parent");
    if (!parent) return;

    WNDCLASSEXA cls;
    memset(&cls, 0, sizeof(cls));
    cls.cbSize = sizeof(cls);
    CHECK(GetClassInfoExA(NULL, STATUSCLASSNAMEA, &cls), "GetClassInfoExA status");
    g_sb_orig = cls.lpfnWndProc;
    cls.lpfnWndProc = sb_ansi_proc;
    cls.lpszClassName = "Wave1155AnsiStatus";
    cls.hInstance = NULL;
    CHECK(RegisterClassExA(&cls) != 0, "RegisterClassExA ansi status");

    HWND sb = CreateWindowA("Wave1155AnsiStatus", NULL, WS_CHILD | WS_VISIBLE, 0, 0, 300, 20, parent, NULL, NULL, NULL);
    CHECK(sb != NULL, "CreateWindowA status");
    if (sb) {
        CHECK(SendMessageA(sb, SB_SETTEXTA, 0, (LPARAM)"Text") == TRUE, "SB_SETTEXTA");
        CHECK(SendMessageA(sb, WM_GETTEXTLENGTH, 0, 0) == 4, "WM_GETTEXTLENGTH A");
        CHECK(SendMessageA(sb, WM_GETTEXT, 0, 0) == 0, "WM_GETTEXT(0,0) A returns 0");
        char buf[16];
        buf[0] = 0x5A;
        CHECK(SendMessageA(sb, WM_GETTEXT, 0, (LPARAM)buf) == 0 && buf[0] == 0x5A, "WM_GETTEXT(0,buf) A");
        CHECK(SendMessageA(sb, WM_GETTEXT, 1, (LPARAM)buf) == 0 && buf[0] == 0, "WM_GETTEXT(1,buf) A");
        CHECK(SendMessageA(sb, WM_GETTEXT, 2, (LPARAM)buf) == 1 && strcmp(buf, "T") == 0, "WM_GETTEXT(2,buf) A");
        CHECK(SendMessageA(sb, WM_GETTEXT, sizeof(buf), (LPARAM)buf) == 4 && strcmp(buf, "Text") == 0, "WM_GETTEXT(16,buf) A");
        DestroyWindow(sb);
    }

    HWND sbw = CreateWindowExW(0, STATUSCLASSNAMEW, NULL, WS_CHILD | WS_VISIBLE, 0, 0, 300, 20, parent, NULL, NULL, NULL);
    CHECK(sbw != NULL, "CreateWindowExW status");
    if (sbw) {
        CHECK(SendMessageW(sbw, SB_SETTEXTW, 0, (LPARAM)L"Wide") == TRUE, "SB_SETTEXTW");
        CHECK(SendMessageW(sbw, WM_GETTEXTLENGTH, 0, 0) == 4, "WM_GETTEXTLENGTH W");
        CHECK(SendMessageW(sbw, WM_GETTEXT, 0, 0) == 0, "WM_GETTEXT(0,0) W returns 0");
        WCHAR wbuf[16];
        wbuf[0] = 0x5A5A;
        CHECK(SendMessageW(sbw, WM_GETTEXT, 0, (LPARAM)wbuf) == 0 && wbuf[0] == 0x5A5A, "WM_GETTEXT(0,wbuf) W");
        CHECK(SendMessageW(sbw, WM_GETTEXT, 5, (LPARAM)wbuf) == 4 && wcscmp(wbuf, L"Wide") == 0, "WM_GETTEXT(5,wbuf) W");
        DestroyWindow(sbw);
    }
    DestroyWindow(parent);
}

/* 4. Win11 DPI_AWARENESS_CONTEXT validation */
#define CTX(v) ((DPI_AWARENESS_CONTEXT)(ULONG_PTR)(v))
static void test_dpi_context_validation(void)
{
    static const UINT valid_dpis[] = { 96, 120, 144, 168, 192, 216, 240, 288, 336, 384, 432, 480 };
    for (size_t i = 0; i < sizeof(valid_dpis) / sizeof(valid_dpis[0]); i++) {
        UINT d = valid_dpis[i];
        DPI_AWARENESS_CONTEXT c = CTX((d << 8) | 0x11u);
        CHECK(IsValidDpiAwarenessContext(c), "valid DPI %u", d);
        CHECK(GetDpiFromDpiAwarenessContext(c) == d, "GetDpi valid %u got %u", d, GetDpiFromDpiAwarenessContext(c));
        CHECK(GetAwarenessFromDpiAwarenessContext(c) == DPI_AWARENESS_SYSTEM_AWARE, "GetAwareness valid %u", d);
        CHECK(AreDpiAwarenessContextsEqual(c, c), "AreEqual valid %u", d);
        CHECK(AreDpiAwarenessContextsEqual(c, CTX((d << 8) | 0x80000011u)), "AreEqual process-flag %u", d);
    }

    static const UINT bogus_dpis[] = { 0, 1, 72, 95, 97, 100, 119, 121, 255, 256, 352, 481, 504, 511 };
    for (size_t i = 0; i < sizeof(bogus_dpis) / sizeof(bogus_dpis[0]); i++) {
        UINT d = bogus_dpis[i];
        DPI_AWARENESS_CONTEXT c = CTX((d << 8) | 0x11u);
        CHECK(!IsValidDpiAwarenessContext(c), "bogus DPI %u rejected", d);
        CHECK(GetDpiFromDpiAwarenessContext(c) == 0, "GetDpi bogus %u returns 0 (got %u)", d, GetDpiFromDpiAwarenessContext(c));
        CHECK(GetAwarenessFromDpiAwarenessContext(c) == DPI_AWARENESS_INVALID, "GetAwareness bogus %u INVALID", d);
        CHECK(!AreDpiAwarenessContextsEqual(c, c), "AreEqual bogus %u FALSE", d);
    }

    /* Non-system valid contexts remain accepted */
    CHECK(IsValidDpiAwarenessContext(CTX(0x6010)) && GetDpiFromDpiAwarenessContext(CTX(0x6010)) == 96, "unaware 0x6010");
    CHECK(IsValidDpiAwarenessContext(CTX(0x40006010)) && GetDpiFromDpiAwarenessContext(CTX(0x40006010)) == 96, "gdiscaled 0x40006010");
    CHECK(IsValidDpiAwarenessContext(CTX(0x12)) && GetDpiFromDpiAwarenessContext(CTX(0x12)) == 0, "pmv1 0x12");
    CHECK(IsValidDpiAwarenessContext(CTX(0x22)) && GetDpiFromDpiAwarenessContext(CTX(0x22)) == 0, "pmv2 0x22");
    CHECK(AreDpiAwarenessContextsEqual(DPI_AWARENESS_CONTEXT_UNAWARE, CTX(0x6010)), "equal unaware");
    CHECK(AreDpiAwarenessContextsEqual(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2, CTX(0x22)), "equal pmv2");
    CHECK(!AreDpiAwarenessContextsEqual(CTX(0x10), CTX(0x10)), "invalid 0x10 not equal to itself");
}

int main(void)
{
    test_apiset_presence_ex();
    test_usrmarshal();
    test_statusbar_wm_gettext_zero();
    test_dpi_context_validation();
    if (g_fail) {
        fprintf(stderr, "WAVE_1155 FAILED (%d)\n", g_fail);
        return 1;
    }
    puts("WAVE_1155 OK");
    return 0;
}
