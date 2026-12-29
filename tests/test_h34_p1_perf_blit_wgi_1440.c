/*
 * Bug Hunt 34 P1/P2 regression test:
 *  - H34-PERF-04 (src/gdi_blit.cpp): BitBlt SRCCOPY 0-XMM-spill fast path across widths/orientations/clipping
 *  - H34-PERF-11 (src/gdi_blit.cpp): GdiAlphaBlend exact bit-for-bit division-free blend + GdiTransparentBlt 1:1 direct & stretched
 *  - H34-PERF-09 (src/wgi.cpp): Gamepad/RawGameController/RacingWheel/FlightStick GetCurrentReading 0-XMM-spill seqlock + live updates + fault/arg checks
 *  - H34-PERF-12 (src/file.cpp): CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT), GetFileInformationByHandleEx(FileNameInfo/Normalized/Storage/Alignment/CaseSensitive/Basic/Standard/Id), SetFileAttributesW
 *
 * Usage: test_h34_p1_perf_blit_wgi_1440.exe [input_ctrl_dir]
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#define WIDL_using_Windows_Gaming_Input
#include <windows.h>
#include <initguid.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.gaming.input.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: %s (gle=%lu) ", __LINE__, #c, (unsigned long)GetLastError()); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static HBITMAP make_dib32(int w, int h_signed, uint32_t **bits_out)
{
    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = w;
    bmi.bmiHeader.biHeight = h_signed;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hb = CreateDIBSection(hdc, &bmi, DIB_RGB_COLORS, &bits, NULL, 0);
    DeleteDC(hdc);
    if (bits_out) *bits_out = (uint32_t *)bits;
    return hb;
}

static uint32_t ref_alpha_pixel(uint32_t S, uint32_t D, uint32_t ca, int per_pixel)
{
    uint32_t o = 0;
    if (per_pixel) {
        uint32_t sa = ((S >> 24) * ca + 127u) / 255u;
        for (int c = 0; c < 32; c += 8) {
            uint32_t sc = (S >> c) & 0xFFu, dv = (D >> c) & 0xFFu;
            uint32_t r = (sc * ca + 127u) / 255u + (dv * (255u - sa) + 127u) / 255u;
            o |= (r > 255u ? 255u : r) << c;
        }
    } else {
        for (int c = 0; c < 32; c += 8) {
            uint32_t sc = (S >> c) & 0xFFu, dv = (D >> c) & 0xFFu;
            uint32_t r = (sc * ca + dv * (255u - ca) + 127u) / 255u;
            o |= (r > 255u ? 255u : r) << c;
        }
    }
    return o;
}

static void test_gdi_bitblt_and_alpha_transparent(void)
{
    /* 1. BitBlt SRCCOPY across all blt_copy_0xmm width thresholds (1..64 px) + top-down/bottom-up + clipping */
    const int W = 64, H = 32;
    uint32_t *sp = NULL, *dp = NULL, *bup = NULL;
    HBITMAP hs = make_dib32(W, -H, &sp);
    HBITMAP hd = make_dib32(W, -H, &dp);
    HBITMAP hb = make_dib32(W,  H, &bup);
    CHECK(hs && hd && hb, "make_dib32");
    if (!hs || !hd || !hb) return;

    for (int y = 0; y < H; y++)
        for (int x = 0; x < W; x++)
            sp[y * W + x] = 0xAA000000u | ((uint32_t)y << 16) | ((uint32_t)x << 8) | (uint32_t)((x ^ y) & 0xFF);

    HDC sdc = CreateCompatibleDC(NULL);
    HDC ddc = CreateCompatibleDC(NULL);
    HGDIOBJ os = SelectObject(sdc, hs);
    HGDIOBJ od = SelectObject(ddc, hd);

    const int widths[] = { 1, 2, 3, 4, 5, 7, 15, 16, 31, 32, 33, 48, 64 };
    for (size_t wi = 0; wi < sizeof(widths) / sizeof(widths[0]); wi++) {
        int tw = widths[wi];
        memset(dp, 0x55, (size_t)W * H * 4);
        CHECK(BitBlt(ddc, 0, 0, tw, 12, sdc, 0, 0, SRCCOPY), "BitBlt w=%d", tw);
        int ok = 1;
        for (int y = 0; y < 12 && ok; y++) {
            for (int x = 0; x < tw; x++)
                if (dp[y * W + x] != sp[y * W + x]) { ok = 0; break; }
            if (tw < W && dp[y * W + tw] != 0x55555555u) ok = 0;
        }
        CHECK(ok, "BitBlt SRCCOPY exact pixels w=%d", tw);
    }

    /* Full contiguous top-down -> top-down, then bottom-up -> bottom-up, then clipped */
    memset(dp, 0, (size_t)W * H * 4);
    CHECK(BitBlt(ddc, 0, 0, W, H, sdc, 0, 0, SRCCOPY), "BitBlt full td->td");
    CHECK(memcmp(dp, sp, (size_t)W * H * 4) == 0, "BitBlt full td->td pixels");

    SelectObject(ddc, hb);
    memset(bup, 0, (size_t)W * H * 4);
    CHECK(BitBlt(ddc, 0, 0, W, H, sdc, 0, 0, SRCCOPY), "BitBlt td->bu");
    int bu_ok = 1;
    for (int y = 0; y < H && bu_ok; y++)
        if (memcmp(bup + (H - 1 - y) * W, sp + y * W, (size_t)W * 4) != 0) bu_ok = 0;
    CHECK(bu_ok, "BitBlt td->bu pixels");

    SelectObject(ddc, hd);
    /* Self-overlap fallback */
    memcpy(dp, sp, (size_t)W * H * 4);
    CHECK(BitBlt(ddc, 3, 2, 20, 10, ddc, 0, 0, SRCCOPY), "BitBlt self-overlap");
    CHECK(dp[2 * W + 3] == sp[0] && dp[11 * W + 22] == sp[9 * W + 19], "BitBlt self-overlap pixels");

    /* 2. GdiAlphaBlend exact bit-for-bit verification */
    uint32_t *as = NULL, *ad = NULL;
    const int AW = 256, AH = 8;
    HBITMAP has = make_dib32(AW, -AH, &as);
    HBITMAP had = make_dib32(AW, -AH, &ad);
    CHECK(has && had, "make_dib32 alpha");
    if (has && had) {
        SelectObject(sdc, has);
        SelectObject(ddc, had);
        /* Row 0: all 256 channel values; Row 1: sa8=0 with nonzero RGB (additive edge case!) + S==0;
         * Row 2: sa8=255 opaque; Row 3: sa8=128 semi-transparent with saturation; Row 4-7: varied combos */
        for (int x = 0; x < AW; x++) {
            as[0 * AW + x] = ((uint32_t)x << 24) | ((uint32_t)((x * 7) & 0xFF) << 16) | ((uint32_t)((255 - x) & 0xFF) << 8) | (uint32_t)((x * 13) & 0xFF);
            as[1 * AW + x] = (x & 1) ? 0u : (0x00FF8040u ^ (uint32_t)(x * 3));
            as[2 * AW + x] = 0xFF000000u | ((uint32_t)x << 16) | ((uint32_t)(255 - x) << 8) | (uint32_t)((x * 5) & 0xFF);
            as[3 * AW + x] = 0x80000000u | ((uint32_t)((200 + (x & 55)) & 0xFF) << 16) | ((uint32_t)((180 + (x & 75)) & 0xFF) << 8) | (uint32_t)x;
            for (int y = 4; y < AH; y++)
                as[y * AW + x] = ((uint32_t)((y * 63 + x) & 0xFF) << 24) | ((uint32_t)((x + y * 17) & 0xFF) << 16) |
                                 ((uint32_t)((x * 3 + y) & 0xFF) << 8) | (uint32_t)((255 - x) & 0xFF);
        }
        const BYTE cas[] = { 0, 1, 127, 128, 254, 255 };
        for (int pp = 0; pp <= 1; pp++) {
            for (size_t ci = 0; ci < sizeof(cas); ci++) {
                /* Init dst with varied pattern */
                for (int i = 0; i < AW * AH; i++)
                    ad[i] = ((uint32_t)((i * 37 + 19) & 0xFF) << 24) | ((uint32_t)((i * 53 + 7) & 0xFF) << 16) |
                            ((uint32_t)((i * 97 + 11) & 0xFF) << 8) | (uint32_t)((i * 131 + 3) & 0xFF);
                uint32_t orig_d[AW * AH];
                memcpy(orig_d, ad, sizeof orig_d);

                BLENDFUNCTION bf = { AC_SRC_OVER, 0, cas[ci], (BYTE)(pp ? AC_SRC_ALPHA : 0) };
                CHECK(AlphaBlend(ddc, 0, 0, AW, AH, sdc, 0, 0, AW, AH, bf),
                      "AlphaBlend pp=%d ca=%u", pp, (unsigned)cas[ci]);
                int mism = 0;
                for (int i = 0; i < AW * AH; i++) {
                    uint32_t want = ref_alpha_pixel(as[i], orig_d[i], cas[ci], pp);
                    if (ad[i] != want) {
                        if (mism == 0)
                            printf("  AlphaBlend mismatch pp=%d ca=%u idx=%d S=%08x D=%08x got=%08x want=%08x\n",
                                   pp, (unsigned)cas[ci], i, as[i], orig_d[i], ad[i], want);
                        mism++;
                    }
                }
                CHECK(mism == 0, "AlphaBlend bit-exact pp=%d ca=%u (mismatches=%d)", pp, (unsigned)cas[ci], mism);
            }
        }
        /* Stretched AlphaBlend (non-direct fetch_scaled path) */
        for (int i = 0; i < AW * AH; i++) ad[i] = 0x40204060u;
        BLENDFUNCTION bfs = { AC_SRC_OVER, 0, 128, AC_SRC_ALPHA };
        CHECK(AlphaBlend(ddc, 0, 0, 16, 4, sdc, 0, 0, 8, 2, bfs), "AlphaBlend stretched");
        CHECK(ad[0] == ref_alpha_pixel(as[0], 0x40204060u, 128, 1), "AlphaBlend stretched pixel 0");
    }

    /* 3. GdiTransparentBlt: 1:1 direct path + stretched path + alpha-byte clear parity */
    SelectObject(sdc, hs);
    SelectObject(ddc, hd);
    for (int y = 0; y < H; y++)
        for (int x = 0; x < W; x++)
            sp[y * W + x] = ((x + y) & 1) ? 0xFF112233u : 0xCC445566u; /* key = RGB(0x11,0x22,0x33) -> BGR 0x00332211 -> wait: COLORREF is 0x00BBGGRR! */
    /* COLORREF 0x00332211 has R=0x11, G=0x22, B=0x33 -> internal ARGB pixel 0x00112233 */
    const COLORREF key = RGB(0x11, 0x22, 0x33);
    for (int i = 0; i < W * H; i++) dp[i] = 0x77AABBCCu;
    CHECK(TransparentBlt(ddc, 4, 3, 24, 10, sdc, 2, 1, 24, 10, key), "TransparentBlt 1:1 direct");
    int tb_ok = 1;
    for (int y = 0; y < 10 && tb_ok; y++) {
        for (int x = 0; x < 24; x++) {
            uint32_t s = sp[(1 + y) * W + (2 + x)];
            uint32_t want = ((s & 0xFFFFFFu) == 0x00112233u) ? 0x77AABBCCu : (s & 0xFFFFFFu);
            if (dp[(3 + y) * W + (4 + x)] != want) { tb_ok = 0; break; }
        }
    }
    CHECK(tb_ok, "TransparentBlt 1:1 direct pixels & top-byte clear");
    CHECK(dp[0] == 0x77AABBCCu, "TransparentBlt 1:1 untouched outside rect");

    /* Stretched TransparentBlt (2x) */
    for (int i = 0; i < W * H; i++) dp[i] = 0x77AABBCCu;
    CHECK(TransparentBlt(ddc, 0, 0, 16, 8, sdc, 0, 0, 8, 4, key), "TransparentBlt stretched");
    /* (0,0) has x+y=0 (even) -> sp[0]=0xCC445566 -> written as 0x00445566; (2,0) maps to src (1,0) -> key -> preserved */
    CHECK(dp[0] == 0x00445566u && dp[1] == 0x00445566u && dp[2] == 0x77AABBCCu && dp[3] == 0x77AABBCCu,
          "TransparentBlt stretched pixels: %08x %08x %08x %08x", dp[0], dp[1], dp[2], dp[3]);

    SelectObject(sdc, os);
    SelectObject(ddc, od);
    DeleteDC(sdc);
    DeleteDC(ddc);
    DeleteObject(hs);
    DeleteObject(hd);
    DeleteObject(hb);
    if (has) DeleteObject(has);
    if (had) DeleteObject(had);
}

/* 4. WGI GetCurrentReading (all 4 controller kinds: Gamepad, RawGameController, RacingWheel, FlightStick) */
static void trigger_ctrl(const char *dir, const char *name)
{
    char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s/%s", dir, name);
    for (char *q = p; *q; q++) if (*q == '/') *q = '\\';
    HANDLE f = CreateFileA(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(f, "1\n", 2, &w, NULL);
        CloseHandle(f);
    }
    for (int t = 0; t < 2000 && GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
}

static void test_wgi_get_current_reading(const char *ctrl_dir)
{
    if (!ctrl_dir || !ctrl_dir[0]) return;
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibraryA combase");
    if (!combase) return;
    HRESULT (WINAPI *pRoInit)(int) = (void *)GetProcAddress(combase, "RoInitialize");
    HRESULT (WINAPI *pRoGetAF)(HSTRING, REFIID, void **) = (void *)GetProcAddress(combase, "RoGetActivationFactory");
    HRESULT (WINAPI *pWinCreateStr)(LPCWSTR, UINT32, HSTRING *) = (void *)GetProcAddress(combase, "WindowsCreateString");
    HRESULT (WINAPI *pWinDelStr)(HSTRING) = (void *)GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pRoInit && pRoGetAF && pWinCreateStr && pWinDelStr, "WinRT exports");
    if (!pRoInit || !pRoGetAF || !pWinCreateStr || !pWinDelStr) return;

    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");

    /* Helper macro to fetch first element of a WGI static list */
    IGamepad *gp = NULL;
    IRawGameController *raw = NULL;
    IRacingWheel *wheel = NULL;
    IFlightStick *stick = NULL;

    for (int tries = 0; tries < 200 && (!gp || !raw || !wheel || !stick); tries++) {
        if (!gp) {
            HSTRING hs = NULL;
            pWinCreateStr(L"Windows.Gaming.Input.Gamepad", 28, &hs);
            IGamepadStatics *st = NULL;
            if (SUCCEEDED(pRoGetAF(hs, &IID_IGamepadStatics, (void **)&st)) && st) {
                IVectorView_Gamepad *vv = NULL;
                if (SUCCEEDED(IGamepadStatics_get_Gamepads(st, &vv)) && vv) {
                    UINT32 sz = 0;
                    if (SUCCEEDED(IVectorView_Gamepad_get_Size(vv, &sz)) && sz > 0)
                        IVectorView_Gamepad_GetAt(vv, 0, &gp);
                    IVectorView_Gamepad_Release(vv);
                }
                IGamepadStatics_Release(st);
            }
            pWinDelStr(hs);
        }
        if (!raw) {
            HSTRING hs = NULL;
            pWinCreateStr(L"Windows.Gaming.Input.RawGameController", 38, &hs);
            IRawGameControllerStatics *st = NULL;
            if (SUCCEEDED(pRoGetAF(hs, &IID_IRawGameControllerStatics, (void **)&st)) && st) {
                IVectorView_RawGameController *vv = NULL;
                if (SUCCEEDED(IRawGameControllerStatics_get_RawGameControllers(st, &vv)) && vv) {
                    UINT32 sz = 0;
                    if (SUCCEEDED(IVectorView_RawGameController_get_Size(vv, &sz)) && sz > 0)
                        IVectorView_RawGameController_GetAt(vv, 0, &raw);
                    IVectorView_RawGameController_Release(vv);
                }
                IRawGameControllerStatics_Release(st);
            }
            pWinDelStr(hs);
        }
        if (!wheel) {
            HSTRING hs = NULL;
            pWinCreateStr(L"Windows.Gaming.Input.RacingWheel", 32, &hs);
            IRacingWheelStatics *st = NULL;
            if (SUCCEEDED(pRoGetAF(hs, &IID_IRacingWheelStatics, (void **)&st)) && st) {
                IVectorView_RacingWheel *vv = NULL;
                if (SUCCEEDED(IRacingWheelStatics_get_RacingWheels(st, &vv)) && vv) {
                    UINT32 sz = 0;
                    if (SUCCEEDED(IVectorView_RacingWheel_get_Size(vv, &sz)) && sz > 0)
                        IVectorView_RacingWheel_GetAt(vv, 0, &wheel);
                    IVectorView_RacingWheel_Release(vv);
                }
                IRacingWheelStatics_Release(st);
            }
            pWinDelStr(hs);
        }
        if (!stick) {
            HSTRING hs = NULL;
            pWinCreateStr(L"Windows.Gaming.Input.FlightStick", 32, &hs);
            IFlightStickStatics *st = NULL;
            if (SUCCEEDED(pRoGetAF(hs, &IID_IFlightStickStatics, (void **)&st)) && st) {
                IVectorView_FlightStick *vv = NULL;
                if (SUCCEEDED(IFlightStickStatics_get_FlightSticks(st, &vv)) && vv) {
                    UINT32 sz = 0;
                    if (SUCCEEDED(IVectorView_FlightStick_get_Size(vv, &sz)) && sz > 0)
                        IVectorView_FlightStick_GetAt(vv, 0, &stick);
                    IVectorView_FlightStick_Release(vv);
                }
                IFlightStickStatics_Release(st);
            }
            pWinDelStr(hs);
        }
        if (!gp || !raw || !wheel || !stick) Sleep(10);
    }

    CHECK(gp != NULL, "WGI Gamepad discovered");
    CHECK(raw != NULL, "WGI RawGameController discovered");
    CHECK(wheel != NULL, "WGI RacingWheel discovered");
    CHECK(stick != NULL, "WGI FlightStick discovered");

    /* Test fault safety + initial read + fast-path cached reads */
    if (gp) {
        CHECK(IGamepad_GetCurrentReading(gp, NULL) == E_POINTER, "Gamepad NULL -> E_POINTER");
        CHECK(IGamepad_GetCurrentReading(gp, (GamepadReading *)noacc) == E_POINTER, "Gamepad noacc -> E_POINTER");
        GamepadReading r1 = {0}, r2 = {0};
        CHECK(IGamepad_GetCurrentReading(gp, &r1) == S_OK, "Gamepad read 1");
        CHECK(IGamepad_GetCurrentReading(gp, &r2) == S_OK, "Gamepad read 2 (fast path)");
        CHECK(r1.Buttons == 0 && r2.Buttons == 0 && r2.Timestamp >= r1.Timestamp && r1.Timestamp > 0,
              "Gamepad initial neutral & mono ts");
    }
    if (raw) {
        INT32 nbtn = 0, nsw = 0, nax = 0;
        CHECK(IRawGameController_get_ButtonCount(raw, &nbtn) == S_OK && nbtn > 0, "Raw ButtonCount=%d", (int)nbtn);
        CHECK(IRawGameController_get_SwitchCount(raw, &nsw) == S_OK, "Raw SwitchCount=%d", (int)nsw);
        CHECK(IRawGameController_get_AxisCount(raw, &nax) == S_OK && nax > 0, "Raw AxisCount=%d", (int)nax);

        BYTE b[64];
        GameControllerSwitchPosition sw[8];
        DOUBLE ax[16];
        UINT64 ts = 0;
        memset(b, 0xAA, sizeof b);
        /* E_POINTER takes precedence over E_INVALIDARG and does not clobber buttons */
        CHECK(IRawGameController_GetCurrentReading(raw, 0, NULL, 0, NULL, 0, NULL, NULL) == E_POINTER, "Raw NULL ts -> E_POINTER");
        CHECK(IRawGameController_GetCurrentReading(raw, (UINT32)nbtn, b, (UINT32)nsw, sw, (UINT32)nax, (DOUBLE *)noacc, &ts) == E_POINTER,
              "Raw noacc axes -> E_POINTER");
        CHECK(b[0] == 0xAA, "Raw E_POINTER did not clobber buttons");
        CHECK(IRawGameController_GetCurrentReading(raw, 0, NULL, (UINT32)nsw, sw, (UINT32)nax, ax, &ts) == E_INVALIDARG,
              "Raw short buttons -> E_INVALIDARG");

        /* Exact + oversized tail zero-fill (exercises wgi_poke_zero_ms too) */
        memset(b, 0x77, sizeof b);
        memset(ax, 0x77, sizeof ax);
        CHECK(IRawGameController_GetCurrentReading(raw, (UINT32)nbtn + 4, b, (UINT32)nsw, sw, (UINT32)nax + 2, ax, &ts) == S_OK,
              "Raw read 1");
        CHECK(b[nbtn] == 0 && b[nbtn + 3] == 0 && ax[nax] == 0.0 && ax[nax + 1] == 0.0,
              "Raw tail zero-filled on read 1");
        memset(b, 0x77, sizeof b);
        memset(ax, 0x77, sizeof ax);
        UINT64 ts2 = 0;
        CHECK(IRawGameController_GetCurrentReading(raw, (UINT32)nbtn + 4, b, (UINT32)nsw, sw, (UINT32)nax + 2, ax, &ts2) == S_OK,
              "Raw read 2 (fast path)");
        CHECK(ts2 >= ts && b[nbtn] == 0 && b[nbtn + 3] == 0 && ax[nax] == 0.0 && ax[nax + 1] == 0.0,
              "Raw fast path mono ts & tail zero-filled");
    }
    if (wheel) {
        CHECK(IRacingWheel_GetCurrentReading(wheel, NULL) == E_POINTER, "Wheel NULL -> E_POINTER");
        CHECK(IRacingWheel_GetCurrentReading(wheel, (RacingWheelReading *)noacc) == E_POINTER, "Wheel noacc -> E_POINTER");
        RacingWheelReading w1 = {0}, w2 = {0};
        CHECK(IRacingWheel_GetCurrentReading(wheel, &w1) == S_OK, "Wheel read 1");
        CHECK(IRacingWheel_GetCurrentReading(wheel, &w2) == S_OK, "Wheel read 2 (fast path)");
        CHECK(w1.Buttons == 0 && w2.Buttons == 0 && w2.Timestamp >= w1.Timestamp, "Wheel initial & fast path");
    }
    if (stick) {
        CHECK(IFlightStick_GetCurrentReading(stick, NULL) == E_POINTER, "Stick NULL -> E_POINTER");
        CHECK(IFlightStick_GetCurrentReading(stick, (FlightStickReading *)noacc) == E_POINTER, "Stick noacc -> E_POINTER");
        FlightStickReading s1 = {0}, s2 = {0};
        CHECK(IFlightStick_GetCurrentReading(stick, &s1) == S_OK, "Stick read 1");
        CHECK(IFlightStick_GetCurrentReading(stick, &s2) == S_OK, "Stick read 2 (fast path)");
        CHECK(s1.Buttons == 0 && s2.Buttons == 0 && s2.Timestamp >= s1.Timestamp, "Stick initial & fast path");
    }

    /* Trigger live evdev input on all 3 devices and verify seqlock snapshot invalidates immediately! */
    trigger_ctrl(ctrl_dir, "cmd_press");
    if (gp) {
        GamepadReading r = {0};
        for (int t = 0; t < 200; t++) {
            IGamepad_GetCurrentReading(gp, &r);
            if ((r.Buttons & 4u) && r.LeftThumbstickX > 0.9) break;
            Sleep(5);
        }
        CHECK((r.Buttons & 4u) != 0 && r.LeftThumbstickX > 0.9,
              "Gamepad live update after event: btn=%x lx=%.3f", (unsigned)r.Buttons, r.LeftThumbstickX);
        /* Verify fast path stays consistent with updated state */
        GamepadReading r2 = {0};
        CHECK(IGamepad_GetCurrentReading(gp, &r2) == S_OK && r2.Buttons == r.Buttons && r2.LeftThumbstickX == r.LeftThumbstickX,
              "Gamepad fast path matches updated state");
    }
    if (wheel) {
        RacingWheelReading w = {0};
        for (int t = 0; t < 200; t++) {
            IRacingWheel_GetCurrentReading(wheel, &w);
            if ((w.Buttons & 1u) && w.Wheel > 0.9) break;
            Sleep(5);
        }
        CHECK((w.Buttons & 1u) != 0 && w.Wheel > 0.9,
              "Wheel live update after event: btn=%x wheel=%.3f", (unsigned)w.Buttons, w.Wheel);
        RacingWheelReading w2 = {0};
        CHECK(IRacingWheel_GetCurrentReading(wheel, &w2) == S_OK && w2.Buttons == w.Buttons && w2.Wheel == w.Wheel,
              "Wheel fast path matches updated state");
    }
    if (stick) {
        FlightStickReading s = {0};
        for (int t = 0; t < 200; t++) {
            IFlightStick_GetCurrentReading(stick, &s);
            if ((s.Buttons & 1u) && s.Roll > 0.9) break;
            Sleep(5);
        }
        CHECK((s.Buttons & 1u) != 0 && s.Roll > 0.9,
              "Stick live update after event: btn=%x roll=%.3f", (unsigned)s.Buttons, s.Roll);
        FlightStickReading s2 = {0};
        CHECK(IFlightStick_GetCurrentReading(stick, &s2) == S_OK && s2.Buttons == s.Buttons && s2.Roll == s.Roll,
              "Stick fast path matches updated state");
    }

    if (gp) IGamepad_Release(gp);
    if (raw) IRawGameController_Release(raw);
    if (wheel) IRacingWheel_Release(wheel);
    if (stick) IFlightStick_Release(stick);
    if (noacc) VirtualFree(noacc, 0, MEM_RELEASE);
}

/* 5. File APIs: CreateFileW(FILE_FLAG_OPEN_REPARSE_POINT), GetFileInformationByHandleEx, SetFileAttributesW */
static void test_file_perf_parity(void)
{
    WCHAR tmpdir[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH, "GetTempPathW");
    if (!n) return;

    WCHAR path[MAX_PATH];
    wsprintfW(path, L"%ls\\h34_perf12_\x00E9_test.bin", tmpdir);

    /* CreateFileW with FILE_FLAG_OPEN_REPARSE_POINT (exercises single-fstat O_NOFOLLOW path) */
    HANDLE h = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "CreateFileW OPEN_REPARSE_POINT");
    if (h != INVALID_HANDLE_VALUE) {
        const char msg[] = "h34-perf-12-payload";
        DWORD nw = 0;
        CHECK(WriteFile(h, msg, (DWORD)(sizeof(msg) - 1), &nw, NULL) && nw == sizeof(msg) - 1, "WriteFile");

        /* Non-stat classes: FileNameInfo (2), FileNormalizedNameInfo (24), FileStorageInfo (16),
         * FileAlignmentInfo (17), FileCaseSensitiveInfo (23), FileRemoteProtocolInfo (13) */
        BYTE nb[1024];
        memset(nb, 0xCC, sizeof nb);
        CHECK(GetFileInformationByHandleEx(h, FileNameInfo, nb, sizeof nb), "GetFileInfoEx FileNameInfo");
        FILE_NAME_INFO *fni = (FILE_NAME_INFO *)nb;
        CHECK(fni->FileNameLength > 0 && (fni->FileNameLength & 1) == 0, "FileNameInfo len=%lu", (unsigned long)fni->FileNameLength);
        WCHAR name_copy[512];
        DWORD wchars = fni->FileNameLength / 2;
        CHECK(wchars < 512, "FileNameInfo wchars=%lu", (unsigned long)wchars);
        memcpy(name_copy, fni->FileName, fni->FileNameLength);
        name_copy[wchars] = 0;
        CHECK(wcsstr(name_copy, L"h34_perf12_\x00E9_test.bin") != NULL, "FileNameInfo non-ASCII match");

        /* FileNameInfo ERROR_MORE_DATA without clobbering past header */
        BYTE small_b[16];
        memset(small_b, 0xAB, sizeof small_b);
        SetLastError(0);
        CHECK(!GetFileInformationByHandleEx(h, FileNameInfo, small_b, sizeof small_b) && GetLastError() == ERROR_MORE_DATA,
              "FileNameInfo small -> ERROR_MORE_DATA");
        CHECK(((FILE_NAME_INFO *)small_b)->FileNameLength == fni->FileNameLength && small_b[4] == 0xAB,
              "FileNameInfo small sets FileNameLength without partial write");

        /* FileNormalizedNameInfo (24) */
        BYTE nb2[1024];
        CHECK(GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)24, nb2, sizeof nb2), "FileNormalizedNameInfo");
        CHECK(((FILE_NAME_INFO *)nb2)->FileNameLength == fni->FileNameLength &&
              memcmp(((FILE_NAME_INFO *)nb2)->FileName, fni->FileName, fni->FileNameLength) == 0,
              "FileNormalizedNameInfo matches FileNameInfo");

        /* FileStorageInfo (16), FileAlignmentInfo (17), FileCaseSensitiveInfo (23), FileRemoteProtocolInfo (13) */
        DWORD si[7] = {0};
        CHECK(GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)16, si, sizeof si) && si[0] == 512 && si[1] == 4096,
              "FileStorageInfo");
        DWORD align = 0xDEADBEEFu;
        CHECK(GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)17, &align, sizeof align) && align == 0,
              "FileAlignmentInfo");
        DWORD cs = 0xDEADBEEFu;
        CHECK(GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)23, &cs, sizeof cs) && cs == 0,
              "FileCaseSensitiveInfo");
        BYTE rp[116] = {0};
        SetLastError(0);
        CHECK(!GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)13, rp, sizeof rp) && GetLastError() == ERROR_INVALID_PARAMETER,
              "FileRemoteProtocolInfo -> ERROR_INVALID_PARAMETER");

        /* Stat classes still work identically: FileBasicInfo (0), FileStandardInfo (1), FileAttributeTagInfo (9), FileIdInfo (18) */
        FILE_BASIC_INFO fbi;
        memset(&fbi, 0, sizeof fbi);
        CHECK(GetFileInformationByHandleEx(h, FileBasicInfo, &fbi, sizeof fbi) && fbi.FileAttributes != 0, "FileBasicInfo");
        FILE_STANDARD_INFO fsi;
        memset(&fsi, 0, sizeof fsi);
        CHECK(GetFileInformationByHandleEx(h, FileStandardInfo, &fsi, sizeof fsi) && fsi.EndOfFile.QuadPart == (LONGLONG)(sizeof(msg) - 1),
              "FileStandardInfo size=%lld", (long long)fsi.EndOfFile.QuadPart);
        FILE_ATTRIBUTE_TAG_INFO fati;
        memset(&fati, 0, sizeof fati);
        CHECK(GetFileInformationByHandleEx(h, FileAttributeTagInfo, &fati, sizeof fati) && fati.ReparseTag == 0, "FileAttributeTagInfo");
        BYTE fii[24] = {0};
        CHECK(GetFileInformationByHandleEx(h, (FILE_INFO_BY_HANDLE_CLASS)18, fii, sizeof fii), "FileIdInfo");

        CloseHandle(h);
    }

    /* Long path >512 chars exercising FileNameInfo heap fallback (no artificial SBO cap) */
    WCHAR long_dir[1024];
    wsprintfW(long_dir, L"\\\\?\\%ls", tmpdir);
    size_t base_len = wcslen(long_dir);
    if (base_len > 0 && long_dir[base_len - 1] == L'\\') long_dir[--base_len] = 0;
    WCHAR dirs[8][1024];
    int ndirs = 0;
    WCHAR cur[1024];
    wcscpy(cur, long_dir);
    for (int i = 0; i < 6; i++) {
        wcscat(cur, L"\\h34_long_segment_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789");
        CreateDirectoryW(cur, NULL);
        wcscpy(dirs[ndirs++], cur);
    }
    WCHAR long_file[1024];
    wsprintfW(long_file, L"%ls\\deep_h34_file.txt", cur);
    HANDLE lh = CreateFileW(long_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(lh != INVALID_HANDLE_VALUE, "CreateFileW deep >512 char path");
    if (lh != INVALID_HANDLE_VALUE) {
        BYTE lbuf[4096];
        memset(lbuf, 0, sizeof lbuf);
        CHECK(GetFileInformationByHandleEx(lh, FileNameInfo, lbuf, sizeof lbuf), "FileNameInfo deep >512 path");
        FILE_NAME_INFO *lfni = (FILE_NAME_INFO *)lbuf;
        CHECK(lfni->FileNameLength > 512 * 2, "FileNameInfo deep len=%lu (>1024 bytes)", (unsigned long)lfni->FileNameLength);
        CloseHandle(lh);
        DeleteFileW(long_file);
    }
    for (int i = ndirs - 1; i >= 0; i--) RemoveDirectoryW(dirs[i]);

    /* SetFileAttributesW round-trip */
    CHECK(SetFileAttributesW(path, FILE_ATTRIBUTE_READONLY), "SetFileAttributesW READONLY");
    DWORD at = GetFileAttributesW(path);
    CHECK(at != INVALID_FILE_ATTRIBUTES && (at & FILE_ATTRIBUTE_READONLY), "GetFileAttributesW READONLY attr=%lx", (unsigned long)at);
    CHECK(SetFileAttributesW(path, FILE_ATTRIBUTE_NORMAL), "SetFileAttributesW NORMAL");
    at = GetFileAttributesW(path);
    CHECK(at != INVALID_FILE_ATTRIBUTES && !(at & FILE_ATTRIBUTE_READONLY), "GetFileAttributesW NORMAL attr=%lx", (unsigned long)at);
    DeleteFileW(path);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_gdi_bitblt_and_alpha_transparent();
    test_wgi_get_current_reading(argc > 1 ? argv[1] : NULL);
    test_file_perf_parity();
    if (!g_fails) printf("TEST_H34_P1_PERF_BLIT_WGI_1440 OK\n");
    return g_fails != 0;
}
