/*
 * Aion 2 switching VRR -> Normal: the compositor removes the wl_output and adds it again. Between the new output and
 * its mode event the monitor was 0x0, so SetCursorPos ran std::clamp(x, 0, -1) and the process aborted.
 * user32!TitaniaWlTestHotplug (TITANIA_TEST_HOOKS=1) drives the real add/remove code without a compositor.
 * Also: a Type 1 multiple master font whose axis runs downwards (900..100) gave DirectWrite the same inverted clamp.
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <dwrite_3.h>
#include <stdio.h>
#include <string.h>

static LONG fails;
#define CHECK(c, ...) do { if (!(c)) { InterlockedIncrement(&fails); printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)

enum { REMOVE_ALL, ADD, MODE, DONE, XDG_DONE, EMPTY, TRAY_CLICK };
static DWORD (WINAPI *hotplug)(int op, int x, int y);

static void set_expect(int x, int y, int ex, int ey, int line)
{
    POINT p = { -1, -1 };
    BOOL set = SetCursorPos(x, y), got = GetCursorPos(&p);
    CHECK(set && got && p.x == ex && p.y == ey, "(called at %d) SetCursorPos(%d, %d): cursor %ld,%ld, want %d,%d", line, x, y, p.x, p.y, ex, ey);
}
#define SET(x, y, ex, ey) set_expect(x, y, ex, ey, __LINE__)

/* the desktop is one w x h monitor in every API and the cursor stays on it */
static void desktop_is(int w, int h, int line)
{
    MONITORINFO mi = { sizeof mi };
    HMONITOR m = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    CHECK(GetMonitorInfoW(m, &mi), "(called at %d) gle %lu", line, GetLastError());
    CHECK(mi.rcMonitor.left == 0 && mi.rcMonitor.top == 0 && mi.rcMonitor.right == w && mi.rcMonitor.bottom == h,
          "(called at %d) %ld,%ld-%ld,%ld, want %dx%d", line, mi.rcMonitor.left, mi.rcMonitor.top, mi.rcMonitor.right, mi.rcMonitor.bottom, w, h);
    CHECK(GetSystemMetrics(SM_CXSCREEN) == w && GetSystemMetrics(SM_CYSCREEN) == h, "(called at %d) %dx%d, want %dx%d", line,
          GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), w, h);
    CHECK(GetSystemMetrics(SM_CXVIRTUALSCREEN) == w && GetSystemMetrics(SM_CYVIRTUALSCREEN) == h, "(called at %d) %dx%d, want %dx%d", line,
          GetSystemMetrics(SM_CXVIRTUALSCREEN), GetSystemMetrics(SM_CYVIRTUALSCREEN), w, h);
    CHECK(GetSystemMetrics(SM_CMONITORS) == 1, "(called at %d) %d", line, GetSystemMetrics(SM_CMONITORS));
    set_expect(100000, 100000, w - 1, h - 1, line);
    set_expect(-100000, -100000, 0, 0, line);
    set_expect(w / 2, h / 2, w / 2, h / 2, line);
}
#define DESKTOP(w, h) desktop_is(w, h, __LINE__)

static void test_gap(void)
{
    DEVMODEW dm = { .dmSize = sizeof dm };
    CHECK(hotplug(REMOVE_ALL, 0, 0), "no hook");
    DESKTOP(1920, 1080);   /* no output at all: the headless monitor */
    CHECK(hotplug(ADD, 0, 0), "add");
    DESKTOP(1920, 1080);   /* its mode has not come yet */
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmPelsWidth == 1920 && dm.dmPelsHeight == 1080 && dm.dmDisplayFrequency == 60,
          "%lux%lu@%lu", dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency);
    CHECK(hotplug(MODE, 1280, 720) && hotplug(DONE, 0, 0), "mode");
    DESKTOP(1280, 720);    /* the real mode takes over from the placeholder */
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm) && dm.dmPelsWidth == 1280 && dm.dmPelsHeight == 720 && dm.dmDisplayFrequency == 144,
          "%lux%lu@%lu", dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency);
    /* once more: the pool slot is reused, the old mode does not show through */
    CHECK(hotplug(REMOVE_ALL, 0, 0) && hotplug(ADD, 0, 0), "re-add");
    DESKTOP(1920, 1080);
    CHECK(hotplug(MODE, 2560, 1440) && hotplug(DONE, 0, 0), "mode");
    DESKTOP(2560, 1440);
}

static void test_xdg_output(void)
{
    /* xdg-output's logical size without a mode: it wins over the placeholder; its done event (version < 3) is a
     * topology change of its own */
    CHECK(hotplug(REMOVE_ALL, 0, 0), "remove");
    DWORD before = hotplug(ADD, 0, 0), after = hotplug(XDG_DONE, 1600, 900);
    CHECK(before && after == before + 1, "topology id %lu -> %lu", before, after);
    DESKTOP(1600, 900);
    CHECK(hotplug(MODE, 1600, 900) && hotplug(DONE, 0, 0), "mode");
    DESKTOP(1600, 900);
}

static void test_empty(void)
{
    /* a monitor with no size at all: every cursor call leaves the position as given, none aborts */
    RECT clip = { 10, 20, 30, 40 }, r;
    CHECK(hotplug(REMOVE_ALL, 0, 0) && hotplug(ADD, 0, 0) && hotplug(EMPTY, 0, 0), "empty");
    SET(-5, 7777, -5, 7777);
    SET(300, 200, 300, 200);
    POINT p = { -1, -1 };
    CHECK(hotplug(TRAY_CLICK, 50, 60) && GetCursorPos(&p) && p.x == 50 && p.y == 60, "%ld,%ld", p.x, p.y);
    CHECK(ClipCursor(&clip) && GetClipCursor(&r) && EqualRect(&r, &clip), "%ld,%ld-%ld,%ld", r.left, r.top, r.right, r.bottom);
    SET(500, 500, 29, 39);
    CHECK(ClipCursor(NULL), "gle %lu", GetLastError());
    CHECK(hotplug(MODE, 1280, 720) && hotplug(DONE, 0, 0), "mode");
    DESKTOP(1280, 720);
}

static volatile LONG stop, laps;
static DWORD WINAPI mover(void *arg)
{
    LONG sign = arg ? 1 : -1;
    while (!stop) {
        POINT p;
        MONITORINFO mi = { sizeof mi };
        CHECK(SetCursorPos(sign * 100000, sign * 100000) && GetCursorPos(&p), "gle %lu", GetLastError());
        CHECK(p.x >= 0 && p.x < 2560 && p.y >= 0 && p.y < 1440, "%ld,%ld", p.x, p.y);
        int w = GetSystemMetrics(SM_CXSCREEN), h = GetSystemMetrics(SM_CYSCREEN);
        CHECK(w >= 1280 && w <= 2560 && h >= 720 && h <= 1440, "%dx%d", w, h);
        /* the handle may be gone by now; a monitor that is there has a size */
        if (GetMonitorInfoW(MonitorFromPoint(p, MONITOR_DEFAULTTOPRIMARY), &mi))
            CHECK(mi.rcMonitor.right >= 1280 && mi.rcMonitor.bottom >= 720, "%ldx%ld", mi.rcMonitor.right, mi.rcMonitor.bottom);
        InterlockedIncrement(&laps);
    }
    return 0;
}
static void test_race(void)
{
    HANDLE t[2];
    for (int i = 0; i < 2; i++) { t[i] = CreateThread(NULL, 0, mover, (void *)(INT_PTR)i, 0, NULL); CHECK(t[i] != NULL, "gle %lu", GetLastError()); }
    for (int i = 0; i < 400; i++) {
        LONG l = laps;
        CHECK(hotplug(REMOVE_ALL, 0, 0) && hotplug(ADD, 0, 0), "round %d", i);
        /* some rounds hold the gap open until a mover went through it */
        for (DWORD t0 = GetTickCount(); !(i & 3) && laps < l + 3 && GetTickCount() - t0 < 1000;) SwitchToThread();
        CHECK(hotplug(MODE, i & 1 ? 1280 : 2560, i & 1 ? 720 : 1440) && hotplug(DONE, 0, 0), "round %d", i);
    }
    stop = 1;
    CHECK(WaitForMultipleObjects(2, t, TRUE, 30000) == WAIT_OBJECT_0, "movers hang");
    CHECK(laps > 100, "%ld laps", laps);
    DESKTOP(1280, 720);
}

/* ------------------------------------------------------------------ the descending axis */

static UINT32 encrypt(BYTE *out, const char *in, UINT32 n, WORD r)   /* Type 1 eexec / charstring encryption */
{
    for (UINT32 i = 0; i < n; i++) { out[i] = (BYTE)in[i] ^ (r >> 8); r = (WORD)((out[i] + r) * 52845u + 22719u); }
    return n;
}
static UINT32 make_mm_font(BYTE *out)
{
    static const char clear[] = "%!PS-AdobeFont-1.0: TtMM\n11 dict begin\n/FontInfo 5 dict dup begin\n"
        "/BlendDesignPositions [[0][1]] def\n/BlendDesignMap [[[900 0][100 1]]] def\n/BlendAxisTypes [/Weight] def\nend def\n"
        "/FontName /TtMM def\n/PaintType 0 def\n/FontType 1 def\n/FontMatrix [0.001 0 0 0.001 0 0] def\n"
        "/Encoding StandardEncoding def\n/FontBBox {0 0 1000 1000} def\n/WeightVector [0.5 0.5] def\ncurrentdict end\ncurrentfile eexec\n";
    static const char head[] = "\0\0\0\0dup /Private 8 dict dup begin\n/RD {string currentfile exch readstring pop} def\n/ND {def} def\n"
        "/lenIV 4 def\n/BlueValues [] def\n/CharStrings 1 dict dup begin\n/.notdef 8 RD ";
    static const char tail[] = " ND\nend\nend\nmark currentfile closefile\n";
    char priv[512];
    UINT32 n = 0, k = sizeof clear - 1;
    memcpy(out, clear, k);
    memcpy(priv, head, sizeof head - 1); n += sizeof head - 1;
    n += encrypt((BYTE *)priv + n, "\0\0\0\0\x8b\x8b\x0d\x0e", 8, 4330);   /* 0 0 hsbw endchar */
    memcpy(priv + n, tail, sizeof tail - 1); n += sizeof tail - 1;
    k += encrypt(out + k, priv, n, 55665);
    for (int i = 0; i < 8; i++) { out[k++] = '\n'; memset(out + k, '0', 64); k += 64; }
    memcpy(out + k, "\ncleartomark\n", 13);
    return k + 13;
}
static void test_descending_axis(void)
{
    IDWriteFactory6 *f = NULL;
    IDWriteInMemoryFontFileLoader *ldr = NULL;
    IDWriteFontFile *file = NULL;
    IDWriteFontResource *res = NULL;
    static BYTE font[4096];
    UINT32 size = make_mm_font(font);
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_ISOLATED, &IID_IDWriteFactory6, (IUnknown **)&f);
    CHECK(hr == S_OK && f, "%08lx", hr);
    if (!f) return;
    hr = IDWriteFactory5_CreateInMemoryFontFileLoader((IDWriteFactory5 *)f, &ldr);
    CHECK(hr == S_OK && ldr, "%08lx", hr);
    if (!ldr) return;
    hr = IDWriteFactory_RegisterFontFileLoader((IDWriteFactory *)f, (IDWriteFontFileLoader *)ldr);
    CHECK(hr == S_OK, "%08lx", hr);
    hr = IDWriteInMemoryFontFileLoader_CreateInMemoryFontFileReference(ldr, (IDWriteFactory *)f, font, size, NULL, &file);
    CHECK(hr == S_OK && file, "%08lx", hr);
    if (!file) return;
    hr = IDWriteFactory6_CreateFontResource(f, file, 0, &res);
    CHECK(hr == S_OK && res, "%08lx", hr);
    if (!res) return;
    DWRITE_FONT_AXIS_RANGE rng[8] = {};
    UINT32 n = IDWriteFontResource_GetFontAxisCount(res);
    CHECK(n >= 1 && n <= 8 && IDWriteFontResource_GetFontAxisRanges(res, rng, n) == S_OK, "%u axes", n);
    CHECK(rng[0].axisTag == DWRITE_FONT_AXIS_TAG_WEIGHT && rng[0].minValue == 900.0f && rng[0].maxValue == 100.0f,
          "axis %08x %g..%g: not the descending axis this test is about", rng[0].axisTag, rng[0].minValue, rng[0].maxValue);
    static const FLOAT want[] = { 50.0f, 400.0f, 950.0f };
    for (int i = 0; i < 3; i++) {
        DWRITE_FONT_AXIS_VALUE ax = { DWRITE_FONT_AXIS_TAG_WEIGHT, want[i] }, got[8] = {};
        IDWriteFontFace5 *face = NULL;
        hr = IDWriteFontResource_CreateFontFace(res, DWRITE_FONT_SIMULATIONS_NONE, &ax, 1, &face);
        CHECK(hr == S_OK && face, "%g: %08lx", want[i], hr);
        if (!face) continue;
        hr = IDWriteFontFace5_GetFontAxisValues(face, got, n);
        CHECK(hr == S_OK && got[0].axisTag == DWRITE_FONT_AXIS_TAG_WEIGHT && got[0].value == 900.0f, "%g: %08lx, %g", want[i], hr, got[0].value);
        IDWriteFontFace5_Release(face);
    }
    IDWriteFontResource_Release(res);
    IDWriteFontFile_Release(file);
    IDWriteFactory_UnregisterFontFileLoader((IDWriteFactory *)f, (IDWriteFontFileLoader *)ldr);
    IDWriteInMemoryFontFileLoader_Release(ldr);
    IDWriteFactory6_Release(f);
}

/* an argument runs one part: gap, xdg, empty, race, axis */
int main(int argc, char **argv)
{
    static const struct { const char *name; void (*fn)(void); } parts[] = {
        { "gap", test_gap }, { "xdg", test_xdg_output }, { "empty", test_empty }, { "race", test_race }, { "axis", test_descending_axis },
    };
    setvbuf(stdout, NULL, _IONBF, 0);
    hotplug = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaWlTestHotplug");
    if (!hotplug || !hotplug(REMOVE_ALL, 0, 0)) { printf("FAIL: no hotplug hook (TITANIA_TEST_HOOKS=1, no compositor)\n"); return 1; }
    for (int i = 0; i < ARRAYSIZE(parts); i++) {
        if (argc > 1 && strcmp(argv[1], parts[i].name)) continue;
        for (int aware = 0; aware < (parts[i].fn == test_race || parts[i].fn == test_descending_axis ? 1 : 2); aware++) {
            SetThreadDpiAwarenessContext(aware ? DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 : DPI_AWARENESS_CONTEXT_UNAWARE);
            parts[i].fn();
        }
        printf("%s done\n", parts[i].name);
    }
    if (fails) { printf("%ld failures\n", fails); return 1; }
    printf("TEST_AION2_HOTPLUG_CLAMP_1440 OK\n");
    return 0;
}
