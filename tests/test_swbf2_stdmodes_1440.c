/*
 * Regression test for SWBF2 first-run autodetect P2 bug:
 * EnumDisplaySettings must filter synthetic std_modes by monitor aspect ratio
 * (always keeping native mode + classic 4:3/5:4 modes + same-aspect modes +
 * 16:9 pillarboxed modes on ultrawide >16:9 panels) so 16:9 panels do not
 * advertise 16:10 (1920x1200, 1680x1050, 1440x900, 1280x800) or 21:9 (2560x1080).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

enum { REMOVE_ALL, ADD, MODE, DONE, XDG_DONE, EMPTY };
static DWORD (WINAPI *hotplug)(int op, int x, int y);

struct mode_list {
    DWORD w[64], h[64];
    DWORD n;
};

static void set_monitor(int w, int h)
{
    CHECK(hotplug(REMOVE_ALL, 0, 0) != 0, "REMOVE_ALL");
    CHECK(hotplug(ADD, 0, 0) != 0, "ADD");
    CHECK(hotplug(MODE, w, h) != 0, "MODE %dx%d", w, h);
    CHECK(hotplug(DONE, 0, 0) != 0, "DONE %dx%d", w, h);
}

static void collect_modes(struct mode_list *ml)
{
    DEVMODEW dmw;
    DEVMODEA dma;
    ml->n = 0;
    for (DWORD i = 0; i < 64; i++) {
        memset(&dmw, 0, sizeof dmw);
        dmw.dmSize = sizeof dmw;
        if (!EnumDisplaySettingsW(NULL, i, &dmw)) break;
        memset(&dma, 0, sizeof dma);
        dma.dmSize = sizeof dma;
        CHECK(EnumDisplaySettingsA(NULL, i, &dma) &&
              dma.dmPelsWidth == dmw.dmPelsWidth && dma.dmPelsHeight == dmw.dmPelsHeight,
              "A/W mismatch at %lu: W=%lux%lu A=%lux%lu",
              (unsigned long)i, (unsigned long)dmw.dmPelsWidth, (unsigned long)dmw.dmPelsHeight,
              (unsigned long)dma.dmPelsWidth, (unsigned long)dma.dmPelsHeight);
        for (DWORD j = 0; j < ml->n; j++) {
            CHECK(!(ml->w[j] == dmw.dmPelsWidth && ml->h[j] == dmw.dmPelsHeight),
                  "duplicate mode %lux%lu at %lu and %lu",
                  (unsigned long)dmw.dmPelsWidth, (unsigned long)dmw.dmPelsHeight,
                  (unsigned long)j, (unsigned long)i);
        }
        ml->w[ml->n] = dmw.dmPelsWidth;
        ml->h[ml->n] = dmw.dmPelsHeight;
        ml->n++;
    }
    memset(&dma, 0, sizeof dma);
    dma.dmSize = sizeof dma;
    CHECK(!EnumDisplaySettingsA(NULL, ml->n, &dma), "A did not stop at n=%lu", (unsigned long)ml->n);
}

static int has_mode(const struct mode_list *ml, DWORD w, DWORD h)
{
    for (DWORD i = 0; i < ml->n; i++)
        if (ml->w[i] == w && ml->h[i] == h) return 1;
    return 0;
}

static void test_16_9_2560x1440(void)
{
    struct mode_list ml;
    set_monitor(2560, 1440);
    collect_modes(&ml);
    CHECK(ml.n > 0 && ml.w[ml.n - 1] == 2560 && ml.h[ml.n - 1] == 1440,
          "last mode must be native 2560x1440 (got n=%lu)", (unsigned long)ml.n);

    /* Classic 4:3 / 5:4 + 16:9 + native must be present */
    static const DWORD want[][2] = {
        { 640, 480 }, { 800, 600 }, { 1024, 768 }, { 1152, 864 }, { 1280, 720 },
        { 1280, 960 }, { 1280, 1024 }, { 1366, 768 }, { 1600, 900 }, { 1600, 1200 },
        { 1920, 1080 }, { 2560, 1440 }
    };
    for (size_t i = 0; i < sizeof want / sizeof want[0]; i++)
        CHECK(has_mode(&ml, want[i][0], want[i][1]),
              "2560x1440 missing %lux%lu", (unsigned long)want[i][0], (unsigned long)want[i][1]);

    /* Non-native 16:10 & 21:9 synthetic modes must NOT be advertised */
    static const DWORD forbid[][2] = {
        { 1280, 800 }, { 1440, 900 }, { 1680, 1050 }, { 1920, 1200 }, { 2560, 1080 },
        { 2560, 1600 }, { 3440, 1440 }, { 3840, 2160 }
    };
    for (size_t i = 0; i < sizeof forbid / sizeof forbid[0]; i++)
        CHECK(!has_mode(&ml, forbid[i][0], forbid[i][1]),
              "2560x1440 must not expose %lux%lu", (unsigned long)forbid[i][0], (unsigned long)forbid[i][1]);

    /* SWBF2 autodetect invariant: highest-pixel mode with width <= 1920 is 1920x1080, not 1920x1200 */
    DWORD best_w = 0, best_h = 0;
    for (DWORD i = 0; i < ml.n; i++) {
        if (ml.w[i] <= 1920 && (unsigned long long)ml.w[i] * ml.h[i] >= (unsigned long long)best_w * best_h) {
            best_w = ml.w[i];
            best_h = ml.h[i];
        }
    }
    CHECK(best_w == 1920 && best_h == 1080, "best <=1920 mode on 2560x1440 was %lux%lu, want 1920x1080",
          (unsigned long)best_w, (unsigned long)best_h);

    /* EDS_ROTATEDMODE consistency: exactly 4 * n modes, none 1920x1200 / 1200x1920 / 2560x1080 */
    DWORD rcount = 0;
    int saw_rot_1440 = 0, saw_rot_1080 = 0;
    DEVMODEW dm;
    for (DWORD i = 0; i < 512; i++) {
        memset(&dm, 0, sizeof dm);
        dm.dmSize = sizeof dm;
        if (!EnumDisplaySettingsExW(NULL, i, &dm, EDS_ROTATEDMODE)) break;
        rcount++;
        CHECK(!((dm.dmPelsWidth == 1920 && dm.dmPelsHeight == 1200) ||
                (dm.dmPelsWidth == 1200 && dm.dmPelsHeight == 1920) ||
                (dm.dmPelsWidth == 2560 && dm.dmPelsHeight == 1080) ||
                (dm.dmPelsWidth == 1080 && dm.dmPelsHeight == 2560)),
              "EDS_ROTATEDMODE leaked wrong-aspect mode %lux%lu",
              (unsigned long)dm.dmPelsWidth, (unsigned long)dm.dmPelsHeight);
        if (dm.dmDisplayOrientation == DMDO_90 && dm.dmPelsWidth == 1440 && dm.dmPelsHeight == 2560)
            saw_rot_1440 = 1;
        if (dm.dmDisplayOrientation == DMDO_270 && dm.dmPelsWidth == 1080 && dm.dmPelsHeight == 1920)
            saw_rot_1080 = 1;
    }
    CHECK(rcount == ml.n * 4, "EDS_ROTATEDMODE count=%lu want %lu", (unsigned long)rcount, (unsigned long)(ml.n * 4));
    CHECK(saw_rot_1440 && saw_rot_1080, "EDS_ROTATEDMODE missing rotated 16:9 modes (%d, %d)", saw_rot_1440, saw_rot_1080);
}

static void test_16_9_1920x1080(void)
{
    struct mode_list ml;
    set_monitor(1920, 1080);
    collect_modes(&ml);
    CHECK(ml.n > 0 && ml.w[ml.n - 1] == 1920 && ml.h[ml.n - 1] == 1080, "1080p native last");
    CHECK(has_mode(&ml, 640, 480) && has_mode(&ml, 1024, 768) && has_mode(&ml, 1280, 720) &&
          has_mode(&ml, 1280, 1024) && has_mode(&ml, 1366, 768) && has_mode(&ml, 1600, 900),
          "1080p missing expected modes");
    CHECK(!has_mode(&ml, 1280, 800) && !has_mode(&ml, 1440, 900) && !has_mode(&ml, 1680, 1050),
          "1080p exposed 16:10 modes");
}

static void test_16_10_2560x1600(void)
{
    struct mode_list ml;
    set_monitor(2560, 1600);
    collect_modes(&ml);
    CHECK(ml.n > 0 && ml.w[ml.n - 1] == 2560 && ml.h[ml.n - 1] == 1600, "16:10 native last");
    CHECK(has_mode(&ml, 640, 480) && has_mode(&ml, 1280, 800) && has_mode(&ml, 1440, 900) &&
          has_mode(&ml, 1680, 1050) && has_mode(&ml, 1920, 1200) && has_mode(&ml, 1600, 1200),
          "2560x1600 missing 16:10/4:3 modes");
    CHECK(!has_mode(&ml, 1280, 720) && !has_mode(&ml, 1366, 768) && !has_mode(&ml, 1600, 900) &&
          !has_mode(&ml, 1920, 1080) && !has_mode(&ml, 2560, 1440) && !has_mode(&ml, 2560, 1080),
          "2560x1600 exposed 16:9 or 21:9 modes");
}

static void test_21_9_3440x1440(void)
{
    struct mode_list ml;
    set_monitor(3440, 1440);
    collect_modes(&ml);
    CHECK(ml.n > 0 && ml.w[ml.n - 1] == 3440 && ml.h[ml.n - 1] == 1440, "21:9 native last");
    CHECK(has_mode(&ml, 640, 480) && has_mode(&ml, 1024, 768) && has_mode(&ml, 1280, 1024) &&
          has_mode(&ml, 1280, 720) && has_mode(&ml, 1920, 1080) && has_mode(&ml, 2560, 1440) &&
          has_mode(&ml, 2560, 1080),
          "3440x1440 missing 4:3, 16:9 pillarboxed, or 21:9 modes");
    CHECK(!has_mode(&ml, 1280, 800) && !has_mode(&ml, 1440, 900) && !has_mode(&ml, 1680, 1050) &&
          !has_mode(&ml, 1920, 1200),
          "3440x1440 exposed 16:10 modes");
}

static void test_5_4_and_edge_cases(void)
{
    struct mode_list ml;
    /* 5:4 monitor: 4:3/5:4 only, no widescreen */
    set_monitor(1280, 1024);
    collect_modes(&ml);
    CHECK(ml.n > 0 && ml.w[ml.n - 1] == 1280 && ml.h[ml.n - 1] == 1024, "5:4 native last");
    CHECK(has_mode(&ml, 640, 480) && has_mode(&ml, 800, 600) && has_mode(&ml, 1024, 768) && has_mode(&ml, 1280, 960),
          "1280x1024 missing 4:3 modes");
    CHECK(!has_mode(&ml, 1280, 720) && !has_mode(&ml, 1280, 800), "1280x1024 exposed widescreen modes");

    /* Portrait 1080x1920: 4:3 <= native + native, no 1280x720 */
    set_monitor(1080, 1920);
    collect_modes(&ml);
    CHECK(ml.n > 0 && ml.w[ml.n - 1] == 1080 && ml.h[ml.n - 1] == 1920, "portrait native last");
    CHECK(has_mode(&ml, 640, 480) && has_mode(&ml, 800, 600) && has_mode(&ml, 1024, 768), "portrait missing 4:3");
    CHECK(!has_mode(&ml, 1280, 720) && !has_mode(&ml, 1920, 1080), "portrait exposed wider modes");

    /* Empty 0x0 monitor: safe (no div-by-zero), exposes only native 0x0 */
    CHECK(hotplug(REMOVE_ALL, 0, 0) && hotplug(ADD, 0, 0) && hotplug(EMPTY, 0, 0), "EMPTY");
    collect_modes(&ml);
    CHECK(ml.n == 1 && ml.w[0] == 0 && ml.h[0] == 0, "empty monitor n=%lu (%lux%lu)",
          (unsigned long)ml.n, (unsigned long)ml.w[0], (unsigned long)ml.h[0]);

    /* Restore default headless monitor */
    CHECK(hotplug(REMOVE_ALL, 0, 0) != 0, "final REMOVE_ALL");
}

int main(void)
{
    hotplug = (DWORD (WINAPI *)(int, int, int))GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaWlTestHotplug");
    CHECK(hotplug != NULL, "missing TitaniaWlTestHotplug (run with TITANIA_TEST_HOOKS=1)");
    if (!hotplug) return 1;

    test_16_9_2560x1440();
    test_16_9_1920x1080();
    test_16_10_2560x1600();
    test_21_9_3440x1440();
    test_5_4_and_edge_cases();

    if (!g_fail) printf("TEST_SWBF2_STDMODES_1440 OK\n");
    return g_fail ? 1 : 0;
}
