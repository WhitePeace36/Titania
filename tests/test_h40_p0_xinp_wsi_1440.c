/* Bug Hunt 40 P0/P1 regression test:
 *  - H40-GCA-01 (src/xinput.cpp): read_caps/cap_bit parse Linux 64-bit sysfs capabilities/{key,abs}
 *    using kernel word width (64-bit on x86_64/aarch64 even for i386 processes) and dynamic vector
 *    storage (no >12-word truncation), accepting real gamepads/joysticks while rejecting non-pads.
 *  - H40-WSI-03 (src/wayland_surface.cpp): compute_placement() maps native physical resolution on
 *    fractional-scaled outputs 1:1 to surf_w x surf_h (within +/-1 logical rounding) without 1-2px
 *    aspect-fit shrink/blur or false fullscreen black bars, while preserving aspect-fit letterbox/
 *    pillarbox for non-native resolutions and content_x/content_y non-client insets.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <mmsystem.h>
#include <xinput.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

typedef DWORD (WINAPI *pfn_XInputGetState)(DWORD, XINPUT_STATE *);
typedef UINT  (WINAPI *pfn_joyGetNumDevs)(void);
typedef MMRESULT (WINAPI *pfn_joyGetPosEx)(UINT, LPJOYINFOEX);
typedef BOOL  (WINAPI *pfn_FakePointer)(int, int, int);
typedef BOOL  (WINAPI *pfn_SetDpiCtx)(HANDLE);

static int count_raw_controllers(void)
{
    RAWINPUTDEVICELIST list[32];
    UINT n = 32;
    UINT got = GetRawInputDeviceList(list, &n, sizeof(list[0]));
    if (got == (UINT)-1) return -1;
    /* Built-in mouse + keyboard are 2 devices; remaining HID/controller entries are gamepads/joysticks. */
    return (int)got - 2;
}

static void test_h40_gca_01_sysfs_caps(const char *dir)
{
    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    HMODULE wm = LoadLibraryA("winmm.dll");
    CHECK(xi != NULL, "LoadLibrary(xinput1_4.dll) failed");
    CHECK(wm != NULL, "LoadLibrary(winmm.dll) failed");
    if (!xi || !wm) return;

    pfn_XInputGetState pGetState = (pfn_XInputGetState)(void *)GetProcAddress(xi, "XInputGetState");
    pfn_joyGetNumDevs pJoyNum = (pfn_joyGetNumDevs)(void *)GetProcAddress(wm, "joyGetNumDevs");
    pfn_joyGetPosEx pJoyPos = (pfn_joyGetPosEx)(void *)GetProcAddress(wm, "joyGetPosEx");
    CHECK(pGetState && pJoyNum && pJoyPos, "missing gamepad/winmm exports");
    if (!pGetState || !pJoyNum || !pJoyPos) return;

    /* Wait up to 3s for the 3 valid controllers (event0 Xbox pad, event1 flight stick, event2 20-word dance mat). */
    XINPUT_STATE st0 = {}, st1 = {};
    int raw_cnt = 0;
    BOOL got_pad0 = FALSE, got_pad1 = FALSE;
    for (int i = 0; i < 300; i++) {
        if (pGetState(0, &st0) == ERROR_SUCCESS && (st0.Gamepad.wButtons & XINPUT_GAMEPAD_A))
            got_pad0 = TRUE;
        if (pGetState(1, &st1) == ERROR_SUCCESS)
            got_pad1 = TRUE;
        raw_cnt = count_raw_controllers();
        if (got_pad0 && got_pad1 && raw_cnt == 3) break;
        Sleep(10);
    }

    CHECK(got_pad0, "event0 (64-bit sysfs Xbox pad) not opened or A button missing (raw_cnt=%d, buttons=0x%04x)",
          raw_cnt, (unsigned)st0.Gamepad.wButtons);
    CHECK(got_pad1, "event2 (20-word >12-word 64-bit sysfs Dance Mat) not opened (raw_cnt=%d)", raw_cnt);

    /* User 2 must be disconnected: event1 is a flight stick (BTN_JOYSTICK only), event3 is a rejected touchpad. */
    XINPUT_STATE st2 = {};
    CHECK(pGetState(2, &st2) == ERROR_DEVICE_NOT_CONNECTED, "unexpected user 2 connected");

    /* Raw input must see exactly 3 controllers (event0, event1, event2) and NOT event3 touchpad. */
    CHECK(raw_cnt == 3, "expected 3 controllers in RawInput, got %d", raw_cnt);

    /* WinMM joyGetPosEx must see all 3 controllers (including event1 flight stick with >32-bit abs word). */
    int joy_ok = 0;
    UINT ndevs = pJoyNum();
    for (UINT i = 0; i < ndevs; i++) {
        JOYINFOEX ji = {};
        ji.dwSize = sizeof(ji);
        ji.dwFlags = JOY_RETURNALL;
        if (pJoyPos(i, &ji) == JOYERR_NOERROR) joy_ok++;
    }
    CHECK(joy_ok == 3, "expected 3 joysticks from joyGetPosEx, got %d", joy_ok);

    /* Signal helper script to verify event3 was never opened and exit. */
    if (dir && dir[0]) {
        char done_path[MAX_PATH];
        snprintf(done_path, sizeof(done_path), "Z:%s/done", dir);
        HANDLE f = CreateFileA(done_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
}

static int pack_wh(int w, int h) { return ((w & 0x7FFF) << 16) | (h & 0xFFFF); }

static void test_h40_wsi_03_fractional_placement(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    CHECK(u32 != NULL, "GetModuleHandle(user32.dll) failed");
    if (!u32) return;

    pfn_FakePointer pPlace = (pfn_FakePointer)(void *)GetProcAddress(u32, "TitaniaWlTestFakePointer");
    CHECK(pPlace != NULL, "TitaniaWlTestFakePointer missing");
    if (!pPlace) return;

    /* Before DPI awareness: ds == 1.0, so 1366x768 onto 1093x614 uses standard aspect-fit (shrinks to 1092x614). */
    CHECK(!pPlace(40000 + 150, pack_wh(1366, 768), pack_wh(1093, 614)),
          "DPI-unaware process must not trigger native fractional-scale bypass");

    /* Enable Per-Monitor DPI awareness v2 (DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 = (HANDLE)-4). */
    pfn_SetDpiCtx pSetCtx = (pfn_SetDpiCtx)(void *)GetProcAddress(u32, "SetProcessDpiAwarenessContext");
    if (pSetCtx) {
        CHECK(pSetCtx((HANDLE)(INT_PTR)-4), "SetProcessDpiAwarenessContext(-4) failed");
    } else {
        CHECK(SetProcessDPIAware(), "SetProcessDPIAware failed");
    }

    /* Native physical resolutions on fractional-scaled outputs (round, ceil, and floor logical sizes):
     * all must map 1:1 to exact surf_w x surf_h with vk_x=0, vk_y=0, and no fullscreen black bars. */
    static const struct {
        const char *name;
        int app_w, app_h, surf_w, surf_h, scale120;
    } native_cases[] = {
        { "1366x768@125% round",   1366,  768, 1093,  614, 150 },
        { "1366x768@125% ceil",    1366,  768, 1093,  615, 150 },
        { "1366x768@125% floor",   1366,  768, 1092,  614, 150 },
        { "1920x1080@115% round",  1920, 1080, 1670,  939, 138 },
        { "1920x1080@135% round",  1920, 1080, 1422,  800, 162 },
        { "1920x1080@145% round",  1920, 1080, 1324,  745, 174 },
        { "2560x1440@120% round",  2560, 1440, 2133, 1200, 144 },
        { "2560x1440@135% round",  2560, 1440, 1896, 1067, 162 },
        { "2560x1440@135% ceil",   2560, 1440, 1897, 1067, 162 },
        { "2560x1440@145% round",  2560, 1440, 1766,  993, 174 },
        { "2560x1440@185% round",  2560, 1440, 1384,  778, 222 },
        { "2560x1440@185% ceil",   2560, 1440, 1384,  779, 222 },
        { "2560x1600@110% round",  2560, 1600, 2327, 1455, 132 },
        { "2560x1600@145% round",  2560, 1600, 1766, 1103, 174 },
        { "2560x1600@175% round",  2560, 1600, 1463,  914, 210 },
        { "3440x1440@110% round",  3440, 1440, 3127, 1309, 132 },
        { "3440x1440@115% round",  3440, 1440, 2991, 1252, 138 },
        { "3440x1440@145% round",  3440, 1440, 2372,  993, 174 },
        { "3440x1440@150% round",  3440, 1440, 2293,  960, 180 },
        { "3440x1440@150% ceil",   3440, 1440, 2294,  960, 180 },
        { "3840x2160@135% round",  3840, 2160, 2844, 1600, 162 },
        { "3840x2160@135% ceil",   3840, 2160, 2845, 1600, 162 },
        { "5120x1440@110% round",  5120, 1440, 4655, 1309, 132 },
        { "5120x1440@135% round",  5120, 1440, 3793, 1067, 162 },
        { "5120x1440@185% round",  5120, 1440, 2768,  778, 222 },
        { "5120x1440@185% ceil",   5120, 1440, 2768,  779, 222 },
    };
    for (size_t i = 0; i < sizeof(native_cases) / sizeof(native_cases[0]); i++) {
        CHECK(pPlace(40000 + native_cases[i].scale120,
                     pack_wh(native_cases[i].app_w, native_cases[i].app_h),
                     pack_wh(native_cases[i].surf_w, native_cases[i].surf_h)),
              "native fractional case failed: %s", native_cases[i].name);
    }

    /* Native windowed fractional-scaled surface with non-client menu inset (mode 2: content_y=24). */
    CHECK(pPlace(40000 + (2 << 10) + 150, pack_wh(1366, 768), pack_wh(1093, 614)),
          "native fractional with content_y inset failed: 1366x768@125%");
    CHECK(pPlace(40000 + (2 << 10) + 174, pack_wh(2560, 1440), pack_wh(1766, 993)),
          "native fractional with content_y inset failed: 2560x1440@145%");

    /* Non-native aspect ratios MUST keep aspect-fit letterboxing / pillarboxing (mode 1). */
    static const struct {
        const char *name;
        int app_w, app_h, surf_w, surf_h, scale120;
    } letterbox_cases[] = {
        { "4:3 1920x1440 on 2560x1440@150%", 1920, 1440, 1707,  960, 180 },
        { "21:9 2560x1080 on 2560x1440@150%", 2560, 1080, 1707, 960, 180 },
        { "5:4 1280x1024 on 1920x1080@125%", 1280, 1024, 1536,  864, 150 },
        { "4:3 1024x768 on 1366x768@125%",   1024,  768, 1093,  614, 150 },
        { "16:9 1920x1080 on 3440x1440@150%", 1920, 1080, 2293, 960, 180 },
    };
    for (size_t i = 0; i < sizeof(letterbox_cases) / sizeof(letterbox_cases[0]); i++) {
        CHECK(pPlace(40000 + (1 << 10) + letterbox_cases[i].scale120,
                     pack_wh(letterbox_cases[i].app_w, letterbox_cases[i].app_h),
                     pack_wh(letterbox_cases[i].surf_w, letterbox_cases[i].surf_h)),
              "non-native aspect-fit letterbox/pillarbox failed: %s", letterbox_cases[i].name);
    }

    /* Near-miss (>1 logical px off: 1091 vs lround(1366/1.25)=1093) must NOT take native bypass. */
    CHECK(!pPlace(40000 + 150, pack_wh(1366, 768), pack_wh(1091, 614)),
          "off-by-2 logical px must not take native bypass");
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_h40_wsi_03_fractional_placement();
    if (argc >= 2 && argv[1][0])
        test_h40_gca_01_sysfs_caps(argv[1]);
    if (fails) {
        printf("TEST_H40_P0_XINP_WSI_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H40_P0_XINP_WSI_1440 OK\n");
    return 0;
}
