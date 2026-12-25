/* Wave 1147: UBSan full-corpus bug-hunt regressions.
 * Pins live UBSan fixes across:
 *   1. src/kernel32_heap.cpp (small non-null pointer underflow in HeapFree/HeapSize/HeapReAlloc/HeapValidate/LocalFree/LocalHandle)
 *   2. src/gdi_blit.cpp (signed int overflow in AlphaBlend/TransparentBlt/BitBlt/StretchBlt/PlgBlt/FrameRgn)
 *   3. src/security_aclapi.cpp (INT64_MIN negation UB in SDDL conditional ACE literal parser)
 *   4. src/misc.cpp (int64 subtraction overflow in TitaniaVblankTest with extreme timestamps) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <objbase.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "test_hooks.h"

static int g_fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); g_fails++; } } while (0)

static void test_heap_small_ptrs(void)
{
    HANDLE h = GetProcessHeap();
    CHECK(h != NULL);
    const uintptr_t bad[] = { 1, 4, 7, 8, 12, 15, 16 };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        void *p = (void *)bad[i];
        SetLastError(0);
        CHECK(!HeapFree(h, 0, p) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(HeapSize(h, 0, p) == (SIZE_T)-1 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(HeapReAlloc(h, 0, p, 32) == NULL && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(!HeapValidate(h, 0, p) && GetLastError() == ERROR_NOACCESS);
        SetLastError(0);
        CHECK(LocalFree((HLOCAL)p) == (HLOCAL)p && (GetLastError() == ERROR_NOACCESS || GetLastError() == ERROR_INVALID_HANDLE));
        SetLastError(0);
        CHECK(LocalHandle((LPCVOID)p) == NULL && (GetLastError() == ERROR_NOACCESS || GetLastError() == ERROR_INVALID_HANDLE));
        CoTaskMemFree(p);
    }

    /* Normal heap operations remain intact */
    void *blk = HeapAlloc(h, HEAP_ZERO_MEMORY, 64);
    CHECK(blk != NULL);
    CHECK(HeapSize(h, 0, blk) == 64);
    CHECK(HeapValidate(h, 0, blk));
    void *blk2 = HeapReAlloc(h, 0, blk, 128);
    CHECK(blk2 != NULL && HeapSize(h, 0, blk2) == 128);
    CHECK(HeapFree(h, 0, blk2));
}

static HBITMAP make_dib32(int w, int h, uint32_t fill, uint32_t **out_bits)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bm && bits) {
        uint32_t *px = (uint32_t *)bits;
        for (int i = 0; i < w * h; i++) px[i] = fill;
        if (out_bits) *out_bits = px;
    }
    return bm;
}

static void test_gdi_blit_overflow(void)
{
    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    CHECK(sdc && ddc);
    uint32_t *spx = NULL, *dpx = NULL;
    HBITMAP sbm = make_dib32(16, 16, 0xFF112233u, &spx);
    HBITMAP dbm = make_dib32(16, 16, 0xFF445566u, &dpx);
    CHECK(sbm && dbm && spx && dpx);
    HGDIOBJ os = SelectObject(sdc, sbm);
    HGDIOBJ od = SelectObject(ddc, dbm);

    BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    /* Live UBSan repro from setupapi.exe: x + w and d.right - d.left signed int overflow */
    CHECK(AlphaBlend(ddc, 2147483640, 2147483640, 16, 16, sdc, 0, 0, 16, 16, bf));
    CHECK(AlphaBlend(ddc, INT_MAX - 4, 0, 16, 16, sdc, 0, 0, 16, 16, bf));
    CHECK(dpx[0] == 0xFF445566u);
    SetLastError(0);
    CHECK(!AlphaBlend(ddc, 0, 0, 16, 16, sdc, INT_MAX - 4, 0, 16, 16, bf) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* Sibling blits with extreme coordinates */
    CHECK(TransparentBlt(ddc, 2147483640, 2147483640, 16, 16, sdc, 0, 0, 16, 16, 0));
    CHECK(BitBlt(ddc, 2147483640, 2147483640, 16, 16, sdc, 0, 0, SRCCOPY));
    CHECK(StretchBlt(ddc, 0, 0, 16, 16, sdc, INT_MAX - 4, 0, 16, 16, SRCCOPY));
    POINT plg[3] = { { -2000000000, 0 }, { 2000000000, 0 }, { -2000000000, 16 } };
    /* recorded on Windows 11 26100 (own-tests wave_1147:96): huge parallelogram fails cleanly without UB */
    CHECK(!PlgBlt(ddc, plg, sdc, 0, 0, 16, 16, NULL, 0, 0));

    /* FrameRgn with huge border width (formerly dx += 2 * w signed overflow) */
    HRGN rgn = CreateRectRgn(0, 0, 16, 16);
    HBRUSH br = CreateSolidBrush(RGB(0x10, 0x20, 0x30));
    CHECK(rgn && br);
    CHECK(FrameRgn(ddc, rgn, br, INT_MAX, INT_MAX));
    DeleteObject(br);
    DeleteObject(rgn);

    /* Normal AlphaBlend & TransparentBlt still produce expected pixels */
    dpx[0] = 0xFF000000u;
    CHECK(AlphaBlend(ddc, 0, 0, 16, 16, sdc, 0, 0, 16, 16, bf));
    CHECK(dpx[0] == 0xFF112233u);
    dpx[0] = 0x00000000u;
    CHECK(TransparentBlt(ddc, 0, 0, 16, 16, sdc, 0, 0, 16, 16, 0));
    CHECK((dpx[0] & 0x00FFFFFFu) == 0x00112233u);

    SelectObject(sdc, os);
    SelectObject(ddc, od);
    DeleteObject(sbm);
    DeleteObject(dbm);
    DeleteDC(sdc);
    DeleteDC(ddc);
}

static void test_sddl_int64_min(void)
{
    PSECURITY_DESCRIPTOR sd = NULL;
    ULONG sd_len = 0;
    /* Live UBSan repro from security.exe: INT64_MIN literal negation UB */
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(
        "D:(XA;;FA;;;WD;(@User.x == -9223372036854775808))",
        SDDL_REVISION_1, &sd, &sd_len) && sd && sd_len > 0);
    if (sd) {
        LPSTR out = NULL;
        CHECK(ConvertSecurityDescriptorToStringSecurityDescriptorA(
            sd, SDDL_REVISION_1, DACL_SECURITY_INFORMATION, &out, NULL) && out);
        if (out) {
            CHECK(strstr(out, "-9223372036854775808") != NULL);
            LocalFree(out);
        }
        LocalFree(sd);
        sd = NULL;
    }

    /* Boundary checks: INT64_MAX accepted, INT64_MAX+1 and INT64_MIN-1 rejected */
    CHECK(ConvertStringSecurityDescriptorToSecurityDescriptorA(
        "D:(XA;;FA;;;WD;(@User.x == 9223372036854775807))",
        SDDL_REVISION_1, &sd, &sd_len) && sd);
    if (sd) { LocalFree(sd); sd = NULL; }

    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA(
        "D:(XA;;FA;;;WD;(@User.x == -9223372036854775809))",
        SDDL_REVISION_1, &sd, &sd_len));
    CHECK(!ConvertStringSecurityDescriptorToSecurityDescriptorA(
        "D:(XA;;FA;;;WD;(@User.x == 9223372036854775808))",
        SDDL_REVISION_1, &sd, &sd_len));
}

static void test_vblank_hook_overflow(void)
{
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(dwm != NULL);
    if (!dwm) return;
    typedef BOOL (WINAPI *hook_t)(int, const LONGLONG *, LONGLONG *);
    hook_t hook = (hook_t)(void *)GetProcAddress(dwm, "TitaniaVblankTest");
    LONGLONG out[6] = { 0 };
    if (!hook || !hook(0, NULL, out)) { CHECK(!test_hooks_on()); return; } /* only runs when TITANIA_TEST_HOOKS=1 */

    /* Live UBSan repro from dwm.c: in[0] - tt_suspend_bias_ns() overflow when in[0] ~ INT64_MAX */
    LONGLONG in_hi[4] = { 0x7fffffffffffff00LL, 16666667LL, 0, 1 };
    CHECK(hook(0, in_hi, out) && out[0] > 0);
    LONGLONG in_lo[4] = { (-0x7fffffffffffff00LL - 1LL), 16666667LL, 0, 1 };
    CHECK(hook(0, in_lo, out) && out[0] > 0);
}

int main(void)
{
    test_heap_small_ptrs();
    test_gdi_blit_overflow();
    test_sddl_int64_min();
    test_vblank_hook_overflow();
    if (g_fails) {
        printf("WAVE_1147 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_1147 OK\n");
    return 0;
}
