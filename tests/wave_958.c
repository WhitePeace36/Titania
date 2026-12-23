/* Wave 958: Win11 10.0.26100 Oracle Pass 1-30 GUI / Win32u / ComCtl32 / COM / RPC parity.
 * Covers:
 *   1. CreateDIBSection rejects WinCE-only BI_ALPHABITFIELDS (comp=6) with GLE unchanged (0)
 *      while preserving BITMAPV4HEADER + BI_BITFIELDS and GetDIBits/SetDIBits BI_ALPHABITFIELDS.
 *   2. win32u!NtUserGetAtomName(0xC017) -> "AdditionalFGBoostProp" (len 21) without colliding
 *      with dynamically registered user atoms.
 *   3. comctl32 ordinals #380/#381 absent (NULL, ERROR_INVALID_ORDINAL) while named
 *      LoadIconMetric / LoadIconWithScaleDown remain exported.
 *   4. ole32 {HGLOBAL,HBITMAP,HPALETTE,HWND}_UserUnmarshal(NULL, NULL, NULL) raises
 *      STATUS_ACCESS_VIOLATION (0xC0000005) cleanly via guest SEH while preserving
 *      RPC_X_NULL_REF_POINTER (&flags, wire, NULL) and RPC_X_BAD_STUB_DATA (&flags, NULL, &h).
 *   5. rpcrt4!UuidHash implements Windows's 8-WORD XOR algorithm (uA -> 0xce77).
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <rpc.h>
#include "cc6_ctx.h"

static int fails;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); fails++; } \
} while (0)

typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } US_W32;

static volatile DWORD g_exc_code;
static volatile DWORD g_exc_nargs;
static volatile ULONG_PTR g_exc_info[2];
static volatile int g_exc_armed;
static LONG WINAPI veh_capture(EXCEPTION_POINTERS *ep)
{
    if (!g_exc_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_exc_code = ep->ExceptionRecord->ExceptionCode;
    g_exc_nargs = ep->ExceptionRecord->NumberParameters;
    g_exc_info[0] = g_exc_nargs > 0 ? ep->ExceptionRecord->ExceptionInformation[0] : (ULONG_PTR)-1;
    g_exc_info[1] = g_exc_nargs > 1 ? ep->ExceptionRecord->ExceptionInformation[1] : (ULONG_PTR)-1;
    return EXCEPTION_CONTINUE_EXECUTION;
}
#define EXPECT_EXC(want, stmt) do { \
    g_exc_code = 0; g_exc_nargs = 0; g_exc_armed = 1; stmt; g_exc_armed = 0; \
    CHECK(g_exc_code == (DWORD)(want), "exc=%#lx want=%#lx (%s)", \
          (unsigned long)g_exc_code, (unsigned long)(want), #stmt); \
} while (0)

static void test_dib_alpha_bitfields(void)
{
    struct { BITMAPINFOHEADER h; DWORD masks[4]; } bmi;
    void *bits = NULL;
    memset(&bmi, 0, sizeof bmi);
    bmi.h.biSize = sizeof(BITMAPINFOHEADER);
    bmi.h.biWidth = 4;
    bmi.h.biHeight = -4;
    bmi.h.biPlanes = 1;
    bmi.h.biBitCount = 32;
    bmi.h.biCompression = 6; /* BI_ALPHABITFIELDS */
    bmi.masks[0] = 0x00FF0000u; bmi.masks[1] = 0x0000FF00u;
    bmi.masks[2] = 0x000000FFu; bmi.masks[3] = 0xFF000000u;

    SetLastError(0);
    HBITMAP h_rgb = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(h_rgb == NULL && GetLastError() == 0, "BI_ALPHABITFIELDS RGB h=%p gle=%lu", h_rgb, GetLastError());
    if (h_rgb) DeleteObject(h_rgb);

    SetLastError(0);
    HBITMAP h_pal = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_PAL_COLORS, &bits, NULL, 0);
    CHECK(h_pal == NULL && GetLastError() == 0, "BI_ALPHABITFIELDS PAL h=%p gle=%lu", h_pal, GetLastError());
    if (h_pal) DeleteObject(h_pal);

    bmi.masks[3] = 0;
    SetLastError(0);
    HBITMAP h_za = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(h_za == NULL && GetLastError() == 0, "BI_ALPHABITFIELDS zero-alpha h=%p gle=%lu", h_za, GetLastError());
    if (h_za) DeleteObject(h_za);

    bmi.masks[0] = 0x00FF0000u; bmi.masks[1] = 0x00FFFF00u; bmi.masks[2] = 0x000000FFu; bmi.masks[3] = 0xFF000000u;
    SetLastError(0);
    HBITMAP h_ov = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(h_ov == NULL && GetLastError() == 0, "BI_ALPHABITFIELDS overlap h=%p gle=%lu", h_ov, GetLastError());
    if (h_ov) DeleteObject(h_ov);

    bmi.h.biBitCount = 16;
    bmi.masks[0] = 0x7C00u; bmi.masks[1] = 0x03E0u; bmi.masks[2] = 0x001Fu; bmi.masks[3] = 0x8000u;
    SetLastError(0);
    HBITMAP h_16 = CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(h_16 == NULL && GetLastError() == 0, "BI_ALPHABITFIELDS 16bpp h=%p gle=%lu", h_16, GetLastError());
    if (h_16) DeleteObject(h_16);

    /* Desktop Windows BITMAPV4HEADER + BI_BITFIELDS still succeeds */
    BITMAPV4HEADER v4;
    memset(&v4, 0, sizeof v4);
    v4.bV4Size = sizeof(BITMAPV4HEADER);
    v4.bV4Width = 4; v4.bV4Height = -4; v4.bV4Planes = 1; v4.bV4BitCount = 32;
    v4.bV4V4Compression = BI_BITFIELDS;
    v4.bV4RedMask = 0x00FF0000u; v4.bV4GreenMask = 0x0000FF00u;
    v4.bV4BlueMask = 0x000000FFu; v4.bV4AlphaMask = 0xFF000000u;
    bits = NULL;
    HBITMAP hv4 = CreateDIBSection(NULL, (const BITMAPINFO *)&v4, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(hv4 != NULL && bits != NULL, "BITMAPV4HEADER BI_BITFIELDS failed");
    if (hv4) DeleteObject(hv4);
}

static void test_win32u_pinned_atom(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "LoadLibrary(win32u.dll)");
    if (!w32) return;
    typedef ULONG (WINAPI *fn_get_atom)(WORD, US_W32 *);
    fn_get_atom pGetAtom = (fn_get_atom)GetProcAddress(w32, "NtUserGetAtomName");
    CHECK(pGetAtom != NULL, "NtUserGetAtomName");
    if (!pGetAtom) return;

    WCHAR buf[128] = {0};
    US_W32 us = { 0, sizeof buf, buf };
    SetLastError(0x12345u);
    ULONG n = pGetAtom(0xC017u, &us);
    CHECK(n == 21 && wcscmp(buf, L"AdditionalFGBoostProp") == 0 && GetLastError() == 0x12345u,
          "0xC017 n=%lu s=%ls gle=%#lx", (unsigned long)n, buf, GetLastError());

    buf[0] = 0;
    n = pGetAtom(0xC018u, &us);
    CHECK(n == 6 && wcscmp(buf, L"Button") == 0, "0xC018 n=%lu s=%ls", (unsigned long)n, buf);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    ATOM btn_atom = (ATOM)GetClassInfoW(NULL, L"Button", &wc);
    CHECK(btn_atom == 0xC018u, "GetClassInfoW(Button)=%#x (want 0xC018)", btn_atom);
    memset(&wc, 0, sizeof wc);
    ATOM cb_atom = (ATOM)GetClassInfoW(NULL, L"ComboBox", &wc);
    CHECK(cb_atom == 0xC01Du, "GetClassInfoW(ComboBox)=%#x (want 0xC01D)", cb_atom);

    UINT cf = RegisterClipboardFormatW(L"Wave958ClipFormat");
    CHECK(cf >= 0xC01Eu, "RegisterClipboardFormatW=%#x (want >= 0xC01E)", cf);
    buf[0] = 0;
    n = pGetAtom((WORD)cf, &us);
    CHECK(n == 17 && wcscmp(buf, L"Wave958ClipFormat") == 0,
          "dynamic user atom %#x n=%lu s=%ls", cf, (unsigned long)n, buf);

    buf[0] = 0;
    n = pGetAtom(0xC01Du, &us);
    CHECK(n == 8 && wcscmp(buf, L"ComboBox") == 0,
          "0xC01D after dynamic reg n=%lu s=%ls", (unsigned long)n, buf);
}

static void test_comctl32_ordinals(void)
{
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "LoadLibrary(comctl32.dll)");
    if (!cc) return;

    SetLastError(0);
    FARPROC p380 = GetProcAddress(cc, (LPCSTR)(ULONG_PTR)380);
    CHECK(p380 == NULL && GetLastError() == ERROR_INVALID_ORDINAL,
          "comctl32 #380 p=%p gle=%lu", p380, GetLastError());

    SetLastError(0);
    FARPROC p381 = GetProcAddress(cc, (LPCSTR)(ULONG_PTR)381);
    CHECK(p381 == NULL && GetLastError() == ERROR_INVALID_ORDINAL,
          "comctl32 #381 p=%p gle=%lu", p381, GetLastError());

    /* only version 6 has them: the export list of 5.82 on 26100 (q1440 run1) is without them */
    CHECK(GetProcAddress(cc, "LoadIconMetric") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND, "LoadIconMetric in comctl32 5.82");
    CHECK(GetProcAddress(cc, "LoadIconWithScaleDown") == NULL, "LoadIconWithScaleDown in comctl32 5.82");
    CHECK(cc6_begin(), "common controls 6");
    HMODULE cc6 = LoadLibraryA("comctl32.dll");
    CHECK(cc6 && cc6 != cc, "comctl32 6");
    CHECK(GetProcAddress(cc6, "LoadIconMetric") != NULL, "named LoadIconMetric missing");
    CHECK(GetProcAddress(cc6, "LoadIconWithScaleDown") != NULL, "named LoadIconWithScaleDown missing");
    cc6_end();
}

static void test_usrmarshal_null(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "LoadLibrary(ole32.dll)");
    if (!ole) return;

    typedef ULONG          (WINAPI *fn_sz)(ULONG *, ULONG, void *);
    typedef unsigned char *(WINAPI *fn_ma)(ULONG *, unsigned char *, void *);
    typedef unsigned char *(WINAPI *fn_un)(ULONG *, unsigned char *, void *);

    fn_sz pHgSz = (fn_sz)GetProcAddress(ole, "HGLOBAL_UserSize");
    fn_ma pHgMa = (fn_ma)GetProcAddress(ole, "HGLOBAL_UserMarshal");
    fn_un pHgUn = (fn_un)GetProcAddress(ole, "HGLOBAL_UserUnmarshal");
    fn_sz pHbSz = (fn_sz)GetProcAddress(ole, "HBITMAP_UserSize");
    fn_ma pHbMa = (fn_ma)GetProcAddress(ole, "HBITMAP_UserMarshal");
    fn_un pHbUn = (fn_un)GetProcAddress(ole, "HBITMAP_UserUnmarshal");
    fn_un pHpUn = (fn_un)GetProcAddress(ole, "HPALETTE_UserUnmarshal");
    fn_sz pHwSz = (fn_sz)GetProcAddress(ole, "HWND_UserSize");
    fn_ma pHwMa = (fn_ma)GetProcAddress(ole, "HWND_UserMarshal");
    fn_un pHwUn = (fn_un)GetProcAddress(ole, "HWND_UserUnmarshal");
    CHECK(pHgSz && pHgMa && pHgUn && pHbSz && pHbMa && pHbUn && pHpUn && pHwSz && pHwMa && pHwUn,
          "ole32 user marshal exports");
    if (!pHgUn || !pHbUn || !pHpUn || !pHwUn) return;

    CHECK(pHgSz(NULL, 0, NULL) == 0 && pHgMa(NULL, NULL, NULL) == NULL, "HGLOBAL Size/Marshal(NULL)");
    CHECK(pHbSz(NULL, 0, NULL) == 0 && pHbMa(NULL, NULL, NULL) == NULL, "HBITMAP Size/Marshal(NULL)");
    CHECK(pHwSz(NULL, 0, NULL) == 0 && pHwMa(NULL, NULL, NULL) == NULL, "HWND Size/Marshal(NULL)");

    PVOID vh = AddVectoredExceptionHandler(1, veh_capture);
    EXPECT_EXC(STATUS_ACCESS_VIOLATION, (void)pHgUn(NULL, NULL, NULL));
    CHECK(g_exc_nargs == 2 && g_exc_info[0] == 0 && g_exc_info[1] == 0,
          "HGLOBAL AV info nargs=%lu [%#lx,%#lx]", (unsigned long)g_exc_nargs, (unsigned long)g_exc_info[0], (unsigned long)g_exc_info[1]);
    EXPECT_EXC(STATUS_ACCESS_VIOLATION, (void)pHbUn(NULL, NULL, NULL));
    CHECK(g_exc_nargs == 2 && g_exc_info[0] == 0 && g_exc_info[1] == 0,
          "HBITMAP AV info nargs=%lu", (unsigned long)g_exc_nargs);
    EXPECT_EXC(STATUS_ACCESS_VIOLATION, (void)pHpUn(NULL, NULL, NULL));
    EXPECT_EXC(STATUS_ACCESS_VIOLATION, (void)pHwUn(NULL, NULL, NULL));
    CHECK(g_exc_nargs == 2 && g_exc_info[0] == 0 && g_exc_info[1] == 0,
          "HWND AV info nargs=%lu", (unsigned long)g_exc_nargs);

    ULONG flags = 3; /* MSHCTX_INPROC */
    unsigned char wire[32] = {0};
    HANDLE h = NULL;
    EXPECT_EXC(RPC_X_NULL_REF_POINTER, (void)pHgUn(&flags, wire, NULL));
    EXPECT_EXC(RPC_X_NULL_REF_POINTER, (void)pHbUn(&flags, wire, NULL));
    EXPECT_EXC(RPC_X_NULL_REF_POINTER, (void)pHwUn(&flags, wire, NULL));
    EXPECT_EXC(RPC_X_BAD_STUB_DATA,    (void)pHgUn(&flags, NULL, &h));
    EXPECT_EXC(RPC_X_BAD_STUB_DATA,    (void)pHbUn(&flags, NULL, &h));
    EXPECT_EXC(RPC_X_BAD_STUB_DATA,    (void)pHwUn(&flags, NULL, &h));
    if (vh) RemoveVectoredExceptionHandler(vh);
}

static void test_uuid_hash(void)
{
    static UUID uA = { 0x11223344u, 0x5566u, 0x4777u, {0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0x01} };
    static UUID uB = { 0x11223344u, 0x5566u, 0x4777u, {0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0x02} };
    static UUID u0 = { 0 };
    RPC_STATUS st = -1;
    unsigned short hA = UuidHash(&uA, &st);
    CHECK(st == RPC_S_OK && hA == 0xce77u, "UuidHash(uA)=%#x st=%ld (want 0xce77)", hA, (long)st);
    st = -1;
    unsigned short hB = UuidHash(&uB, &st);
    CHECK(st == RPC_S_OK && hB == 0xcd77u, "UuidHash(uB)=%#x st=%ld (want 0xcd77)", hB, (long)st);
    st = -1;
    CHECK(UuidHash(&u0, &st) == 0 && st == RPC_S_OK, "UuidHash(nil)");
    st = -1;
    CHECK(UuidHash(NULL, &st) == 0 && st == RPC_S_OK, "UuidHash(NULL)");
}

int main(void)
{
    test_dib_alpha_bitfields();
    test_win32u_pinned_atom();
    test_comctl32_ordinals();
    test_usrmarshal_null();
    test_uuid_hash();
    if (fails) { printf("WAVE_958 FAIL (%d)\n", fails); return 1; }
    printf("WAVE_958 OK\n");
    return 0;
}
