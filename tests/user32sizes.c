/* user32 caller-supplied struct sizes (audit 2026-12-04, class 3): every accepted cbSize works and writes nothing
 * past it (guard bytes), every other size fails like Windows with the output untouched, including the 0xCCCCCCCC of
 * an uninitialised MSVC debug-build struct. Sizes and errors follow Wine's user32 tests (run against Windows).
 * Headless (no compositor needed). */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <wchar.h>
#include <windows.h>

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#define BUF 1024
#define GUARD 0xAB
static BYTE buf[BUF];
static void fill(UINT cb) { memset(buf, GUARD, sizeof buf); memcpy(buf, &cb, 4); }
/* nothing written at or past 'from' */
static int untouched_from(size_t from) { for (size_t i = from; i < BUF; i++) if (buf[i] != GUARD) return 0; return 1; }
/* bytes [4, 'to') all written by the call? (at least one non-guard byte per 4-byte word is too strict for zeros
 * from memset... GUARD is never a valid output byte for the fields checked here) */
static const UINT bad_sizes[] = { 0, 1, 4, 116, 200, 0xCCCCCCCC, 0xFFFFFFFF, 0xdeadbeef };

/* ---- SystemParametersInfo: the cbSize structs */
struct spi_case { const char *name; UINT get, set, w, w_old, a, a_old; int param_is_size; };
static const struct spi_case spi_cases[] = {
    { "NONCLIENTMETRICS", SPI_GETNONCLIENTMETRICS, SPI_SETNONCLIENTMETRICS, sizeof(NONCLIENTMETRICSW), offsetof(NONCLIENTMETRICSW, iPaddedBorderWidth),
      sizeof(NONCLIENTMETRICSA), offsetof(NONCLIENTMETRICSA, iPaddedBorderWidth), 0 },
    { "ICONMETRICS", SPI_GETICONMETRICS, SPI_SETICONMETRICS, sizeof(ICONMETRICSW), 0, sizeof(ICONMETRICSA), 0, 0 },
    { "MINIMIZEDMETRICS", SPI_GETMINIMIZEDMETRICS, SPI_SETMINIMIZEDMETRICS, sizeof(MINIMIZEDMETRICS), 0, sizeof(MINIMIZEDMETRICS), 0, 0 },
    { "ANIMATIONINFO", SPI_GETANIMATION, SPI_SETANIMATION, sizeof(ANIMATIONINFO), 0, sizeof(ANIMATIONINFO), 0, 0 },
    { "HIGHCONTRAST", SPI_GETHIGHCONTRAST, SPI_SETHIGHCONTRAST, sizeof(HIGHCONTRASTW), 0, sizeof(HIGHCONTRASTA), 0, 0 },
    { "FILTERKEYS", SPI_GETFILTERKEYS, SPI_SETFILTERKEYS, sizeof(FILTERKEYS), 0, sizeof(FILTERKEYS), 0, 0 },
    { "TOGGLEKEYS", SPI_GETTOGGLEKEYS, SPI_SETTOGGLEKEYS, sizeof(TOGGLEKEYS), 0, sizeof(TOGGLEKEYS), 0, 0 },
    { "MOUSEKEYS", SPI_GETMOUSEKEYS, SPI_SETMOUSEKEYS, sizeof(MOUSEKEYS), 0, sizeof(MOUSEKEYS), 0, 0 },
    { "STICKYKEYS", SPI_GETSTICKYKEYS, SPI_SETSTICKYKEYS, sizeof(STICKYKEYS), 0, sizeof(STICKYKEYS), 0, 0 },
    { "ACCESSTIMEOUT", SPI_GETACCESSTIMEOUT, SPI_SETACCESSTIMEOUT, sizeof(ACCESSTIMEOUT), 0, sizeof(ACCESSTIMEOUT), 0, 0 },
    { "SERIALKEYS", SPI_GETSERIALKEYS, SPI_SETSERIALKEYS, sizeof(SERIALKEYSW), 0, sizeof(SERIALKEYSA), 0, 0 },
    { "SOUNDSENTRY", SPI_GETSOUNDSENTRY, SPI_SETSOUNDSENTRY, sizeof(SOUNDSENTRYW), 0, sizeof(SOUNDSENTRYA), 0, 0 },
    { "AUDIODESCRIPTION", SPI_GETAUDIODESCRIPTION, SPI_SETAUDIODESCRIPTION, sizeof(AUDIODESCRIPTION), 0, sizeof(AUDIODESCRIPTION), 0, 1 },
};
static BOOL spi(int ansi, UINT a, UINT ui, void *p) { return ansi ? SystemParametersInfoA(a, ui, p, 0) : SystemParametersInfoW(a, ui, p, 0); }

static void test_spi_sizes(void)
{
    for (size_t k = 0; k < sizeof spi_cases / sizeof spi_cases[0]; k++) {
        const struct spi_case *c = &spi_cases[k];
        for (int ansi = 0; ansi < 2; ansi++) {
            UINT good[2] = { ansi ? c->a : c->w, ansi ? c->a_old : c->w_old };
            for (int g = 0; g < 2; g++) {
                UINT sz = good[g];
                if (!sz) continue;
                fill(sz);
                SetLastError(0xdeadbeef);
                BOOL ok = spi(ansi, c->get, c->param_is_size ? sz : 0, buf);
                if (!ok) printf("%s %c size %u: FALSE, error %lu\n", c->name, ansi ? 'A' : 'W', sz, GetLastError());
                CHECK(ok);
                CHECK(*(UINT *)buf == sz);
                if (!untouched_from(sz)) printf("%s %c size %u wrote past cbSize\n", c->name, ansi ? 'A' : 'W', sz);
                CHECK(untouched_from(sz));
                /* the whole struct is written: no guard byte left in the second DWORD (every struct has one) */
                CHECK(memcmp(buf + 4, "\xAB\xAB\xAB\xAB", 4) != 0);
                /* SET with the same struct (what GET returned) is accepted */
                CHECK(spi(ansi, c->set, c->param_is_size ? sz : 0, buf));
            }
            /* wrong sizes: FALSE, ERROR_INVALID_PARAMETER, nothing written */
            UINT extra[] = { good[0] - 1, good[0] + 1, good[1] ? good[1] - 1 : 2, good[1] ? good[1] + 1 : 3 };
            for (size_t i = 0; i < sizeof bad_sizes / sizeof bad_sizes[0] + 4; i++) {
                UINT sz = i < sizeof bad_sizes / sizeof bad_sizes[0] ? bad_sizes[i] : extra[i - sizeof bad_sizes / sizeof bad_sizes[0]];
                if (sz == good[0] || sz == good[1]) continue;
                fill(sz);
                SetLastError(0xdeadbeef);
                BOOL ok = spi(ansi, c->get, c->param_is_size ? sz : 0, buf);
                if (ok) printf("%s %c GET bad size %#x accepted\n", c->name, ansi ? 'A' : 'W', sz);
                CHECK(!ok);
                if (c->get == SPI_GETNONCLIENTMETRICS || c->get == SPI_GETICONMETRICS ||
                    c->get == SPI_GETMINIMIZEDMETRICS || c->get == SPI_GETHIGHCONTRAST ||
                    c->get == SPI_GETANIMATION || c->get == SPI_GETFILTERKEYS ||
                    c->get == SPI_GETTOGGLEKEYS || c->get == SPI_GETMOUSEKEYS ||
                    c->get == SPI_GETSTICKYKEYS || c->get == SPI_GETACCESSTIMEOUT ||
                    c->get == SPI_GETSOUNDSENTRY)
                    CHECK(GetLastError() == 0xdeadbeef);
                else
                    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
                CHECK(*(UINT *)buf == sz && untouched_from(4));
                fill(sz);
                CHECK(!spi(ansi, c->set, c->param_is_size ? sz : 0, buf));
                CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
            }
            /* NULL: fails (no crash) */
            CHECK(!spi(ansi, c->get, 0, NULL));
            CHECK(!spi(ansi, c->set, 0, NULL));
        }
    }
    /* the size table matches the SDK layouts */
    CHECK(sizeof(NONCLIENTMETRICSW) == 504 && sizeof(NONCLIENTMETRICSA) == 344);
    /* AUDIODESCRIPTION: uiParam must be the size too */
    AUDIODESCRIPTION ad;
    memset(&ad, 0xCC, sizeof ad); ad.cbSize = sizeof ad;
    SetLastError(0xdeadbeef);
    CHECK(!SystemParametersInfoW(SPI_GETAUDIODESCRIPTION, 0, &ad, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(ad.Enabled == (BOOL)0xCCCCCCCC);
    CHECK(SystemParametersInfoW(SPI_GETAUDIODESCRIPTION, sizeof ad, &ad, 0) && !ad.Enabled);

    /* NONCLIENTMETRICS values: old size has no iPaddedBorderWidth; fonts are filled */
    NONCLIENTMETRICSW ncm;
    memset(&ncm, 0xCC, sizeof ncm); ncm.cbSize = offsetof(NONCLIENTMETRICSW, iPaddedBorderWidth);
    CHECK(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, 0, &ncm, 0));
    CHECK(ncm.iPaddedBorderWidth == (int)0xCCCCCCCC);
    CHECK(ncm.iCaptionHeight > 0 && ncm.lfMessageFont.lfHeight != 0 && ncm.lfMessageFont.lfFaceName[0]);
    ncm.cbSize = sizeof ncm;
    CHECK(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0) && ncm.iPaddedBorderWidth != (int)0xCCCCCCCC);
    NONCLIENTMETRICSA ncma;
    memset(&ncma, 0xCC, sizeof ncma); ncma.cbSize = offsetof(NONCLIENTMETRICSA, iPaddedBorderWidth);
    CHECK(SystemParametersInfoA(SPI_GETNONCLIENTMETRICS, 0, &ncma, 0));
    CHECK(ncma.iPaddedBorderWidth == (int)0xCCCCCCCC && !strcmp(ncma.lfMessageFont.lfFaceName, "Segoe UI"));
    /* the W form refuses the A sizes and the other way round */
    ncm.cbSize = sizeof(NONCLIENTMETRICSA);
    CHECK(!SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, 0, &ncm, 0));
    ncma.cbSize = sizeof(NONCLIENTMETRICSW);
    CHECK(!SystemParametersInfoA(SPI_GETNONCLIENTMETRICS, 0, &ncma, 0));

    /* SystemParametersInfoForDpi goes through the same check */
    typedef BOOL (WINAPI *fordpi_t)(UINT, UINT, void *, UINT, UINT);
    fordpi_t fordpi = (fordpi_t)(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "SystemParametersInfoForDpi");
    CHECK(fordpi != NULL);
    if (fordpi) {
        fill(sizeof(NONCLIENTMETRICSW));
        CHECK(fordpi(SPI_GETNONCLIENTMETRICS, 0, buf, 0, 192) && untouched_from(sizeof(NONCLIENTMETRICSW)));
        fill(offsetof(NONCLIENTMETRICSW, iPaddedBorderWidth));
        CHECK(fordpi(SPI_GETNONCLIENTMETRICS, 0, buf, 0, 192) && untouched_from(offsetof(NONCLIENTMETRICSW, iPaddedBorderWidth)));
        fill(0xCCCCCCCC);
        CHECK(!fordpi(SPI_GETNONCLIENTMETRICS, 0, buf, 0, 192) && untouched_from(4));
        fill(300);
        CHECK(!fordpi(SPI_GETNONCLIENTMETRICS, 0, buf, 0, 192) && untouched_from(4));
    }

    /* the accessibility round trip games do: turn the StickyKeys hot key off, restore it */
    STICKYKEYS sk = { sizeof sk }, sk2 = { sizeof sk2 }, saved = { sizeof saved };
    CHECK(SystemParametersInfoW(SPI_GETSTICKYKEYS, sizeof sk, &saved, 0));
    CHECK(saved.dwFlags & SKF_AVAILABLE);
    sk.dwFlags = saved.dwFlags & ~(SKF_HOTKEYACTIVE | SKF_CONFIRMHOTKEY);
    CHECK(SystemParametersInfoW(SPI_SETSTICKYKEYS, sizeof sk, &sk, 0));
    CHECK(SystemParametersInfoW(SPI_GETSTICKYKEYS, sizeof sk2, &sk2, 0) && sk2.dwFlags == sk.dwFlags);
    CHECK(SystemParametersInfoW(SPI_SETSTICKYKEYS, sizeof saved, &saved, 0));
    CHECK(SystemParametersInfoW(SPI_GETSTICKYKEYS, sizeof sk2, &sk2, 0) && sk2.dwFlags == saved.dwFlags);
    FILTERKEYS fk; memset(&fk, 0xCC, sizeof fk); fk.cbSize = sizeof fk;
    CHECK(SystemParametersInfoA(SPI_GETFILTERKEYS, sizeof fk, &fk, 0) && !(fk.dwFlags & FKF_FILTERKEYSON) && fk.iBounceMSec != 0xCCCCCCCC);
    HIGHCONTRASTW hc; memset(&hc, 0xCC, sizeof hc); hc.cbSize = sizeof hc;
    /* bug: lpszDefaultScheme was written at offset sizeof(void *), over dwFlags on i386 */
    CHECK(SystemParametersInfoW(SPI_GETHIGHCONTRAST, 0, &hc, 0) && hc.dwFlags == (HCF_AVAILABLE | 0x7C) && !hc.lpszDefaultScheme);
}

/* ---- GetMonitorInfo: Wine's monitor test table */
static void test_monitor_info(void)
{
    POINT pt = { 0, 0 };
    HMONITOR mon = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    CHECK(mon != NULL);
    const UINT sizes[] = { 0, 1, 0xCCCCCCCC, 0xFFFFFFFF, 0xdeadbeef, sizeof(MONITORINFO) - 1, sizeof(MONITORINFO) + 1,
                           sizeof(MONITORINFOEXA) - 1, sizeof(MONITORINFOEXA) + 1, sizeof(MONITORINFOEXW) - 1, sizeof(MONITORINFOEXW) + 1,
                           sizeof(MONITORINFO), sizeof(MONITORINFOEXA), sizeof(MONITORINFOEXW) };
    for (int ansi = 0; ansi < 2; ansi++)
        for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
            UINT sz = sizes[i];
            /* W: MONITORINFO and MONITORINFOEXW; A: also MONITORINFOEXA (passes the others to W) */
            int good = sz == sizeof(MONITORINFO) || sz == sizeof(MONITORINFOEXW) || (ansi && sz == sizeof(MONITORINFOEXA));
            fill(sz);
            SetLastError(0xdeadbeef);
            BOOL ok = ansi ? GetMonitorInfoA(mon, (MONITORINFO *)buf) : GetMonitorInfoW(mon, (MONITORINFO *)buf);
            if (ok != good) printf("GetMonitorInfo%c size %#x -> %d\n", ansi ? 'A' : 'W', sz, ok);
            if (ok && !(((MONITORINFO *)buf)->dwFlags & 1)) printf("flags %#lx\n", ((MONITORINFO *)buf)->dwFlags);
            CHECK(ok == good);
            if (good) {
                CHECK(untouched_from(sz));
                CHECK(((MONITORINFO *)buf)->dwFlags & MONITORINFOF_PRIMARY);
                if (sz == sizeof(MONITORINFOEXW)) CHECK(!wcsncmp(((MONITORINFOEXW *)buf)->szDevice, L"\\\\.\\DISPLAY", 11));
                if (ansi && sz == sizeof(MONITORINFOEXA)) CHECK(!strncmp(((MONITORINFOEXA *)buf)->szDevice, "\\\\.\\DISPLAY", 11));
            } else CHECK(untouched_from(4));
        }
    CHECK(!GetMonitorInfoW(mon, NULL));
    CHECK(!GetMonitorInfoA(mon, NULL));
    /* an invalid handle with a good size still fails */
    MONITORINFO mi = { sizeof mi };
    CHECK(!GetMonitorInfoW((HMONITOR)(ULONG_PTR)0x7777, &mi));
}

/* ---- EnumDisplaySettings / ChangeDisplaySettings: DEVMODE dmSize, dmDriverExtra */
static void test_devmode(void)
{
    const size_t wend = offsetof(DEVMODEW, dmICMMethod), aend = offsetof(DEVMODEA, dmICMMethod);
    const WORD sizes[] = { 0, 1, sizeof(DEVMODEW), 0xCCCC, 0xFFFF };
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        /* the input dmSize is not looked at; the display fields are written and dmSize reports their end */
        memset(buf, GUARD, sizeof buf); ((DEVMODEW *)buf)->dmSize = sizes[i]; ((DEVMODEW *)buf)->dmDriverExtra = 0xCCCC;
        CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, (DEVMODEW *)buf));
        DEVMODEW *d = (DEVMODEW *)buf;
        CHECK(d->dmSize == wend && d->dmDriverExtra == 0 && d->dmSpecVersion == DM_SPECVERSION);
        /* bug: the headless monitor reported 1 bpp (its initializer predated emu_bpp) and was not primary */
        CHECK(d->dmPelsWidth > 0 && d->dmPelsWidth != 0xABABABAB && d->dmBitsPerPel == 32);
        CHECK(untouched_from(wend));
        memset(buf, GUARD, sizeof buf); ((DEVMODEA *)buf)->dmSize = sizes[i];
        CHECK(EnumDisplaySettingsA(NULL, 0, (DEVMODEA *)buf));
        DEVMODEA *a = (DEVMODEA *)buf;
        CHECK(a->dmSize == aend && a->dmDriverExtra == 0 && a->dmSpecVersion == DM_SPECVERSION && a->dmPelsWidth > 0);
        CHECK(untouched_from(aend));
    }
    /* an index past the list: FALSE, untouched */
    memset(buf, GUARD, sizeof buf);
    CHECK(!EnumDisplaySettingsW(NULL, 100000, (DEVMODEW *)buf) && untouched_from(0));
    memset(buf, GUARD, sizeof buf);
    CHECK(!EnumDisplaySettingsExA(NULL, 100000, (DEVMODEA *)buf, 0) && untouched_from(0));

    /* ChangeDisplaySettingsW/ExW: dmSize below dmICMMethod is DISP_CHANGE_BADMODE (Wine's monitor tests) */
    DEVMODEW dm; memset(&dm, 0, sizeof dm); dm.dmSize = sizeof dm;
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm));
    dm.dmSize = wend - 1;
    CHECK(ChangeDisplaySettingsW(&dm, CDS_TEST) == DISP_CHANGE_BADMODE);
    CHECK(ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_BADMODE);
    dm.dmSize = 0;
    CHECK(ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_BADMODE);
    dm.dmSize = wend;
    LONG cr = ChangeDisplaySettingsW(&dm, CDS_TEST);
    if (cr) printf("ChangeDisplaySettingsW %ld\n", cr);
    CHECK(cr == DISP_CHANGE_SUCCESSFUL);
    dm.dmSize = sizeof dm;
    CHECK(ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_SUCCESSFUL);
    /* the non-Ex forms reset dmDriverExtra, the Ex forms leave it */
    dm.dmDriverExtra = 1;
    CHECK(ChangeDisplaySettingsExW(NULL, &dm, NULL, CDS_TEST, NULL) == DISP_CHANGE_SUCCESSFUL && dm.dmDriverExtra == 1);
    CHECK(ChangeDisplaySettingsW(&dm, CDS_TEST) == DISP_CHANGE_SUCCESSFUL && dm.dmDriverExtra == 0);
    /* ANSI: any dmSize, 0 included */
    DEVMODEA dma; memset(&dma, 0, sizeof dma); dma.dmSize = sizeof dma;
    CHECK(EnumDisplaySettingsA(NULL, ENUM_CURRENT_SETTINGS, &dma));
    dma.dmSize = 0; dma.dmDriverExtra = 1;
    CHECK(ChangeDisplaySettingsExA(NULL, &dma, NULL, CDS_TEST, NULL) == DISP_CHANGE_SUCCESSFUL && dma.dmDriverExtra == 1);
    CHECK(ChangeDisplaySettingsA(&dma, CDS_TEST) == DISP_CHANGE_SUCCESSFUL && dma.dmDriverExtra == 0);
}

/* ---- EnumDisplayDevices: Win11 26100 accepts arbitrary cb (incl. 0, 4, 8, < DeviceID) and writes min(cb, sizeof) bytes (classified.tsv:16675-16677, S145-WO-41, S146-RP-14) */
static void test_display_devices(void)
{
    DISPLAY_DEVICEW full; memset(&full, 0, sizeof full); full.cb = sizeof full;
    CHECK(EnumDisplayDevicesW(NULL, 0, &full, 0) && full.DeviceName[0] && full.DeviceID[0] && full.DeviceKey[0]);
    const UINT okw[] = { offsetof(DISPLAY_DEVICEW, DeviceID), offsetof(DISPLAY_DEVICEW, DeviceKey) + 10, sizeof(DISPLAY_DEVICEW) };
    for (size_t i = 0; i < sizeof okw / sizeof okw[0]; i++) {
        fill(okw[i]);
        CHECK(EnumDisplayDevicesW(NULL, 0, (DISPLAY_DEVICEW *)buf, 0));
        DISPLAY_DEVICEW *d = (DISPLAY_DEVICEW *)buf;
        CHECK(!wcscmp(d->DeviceName, full.DeviceName) && d->StateFlags == full.StateFlags);
        CHECK(untouched_from(okw[i]));
    }
    const UINT badw[] = { 0, 4, offsetof(DISPLAY_DEVICEW, DeviceID) - 1 }, bada[] = { 0, 4, 8, offsetof(DISPLAY_DEVICEA, DeviceID) - 1 };
    for (size_t i = 0; i < sizeof badw / sizeof badw[0]; i++) {
        fill(badw[i]);
        CHECK(EnumDisplayDevicesW(NULL, 0, (DISPLAY_DEVICEW *)buf, 0) && untouched_from(badw[i] > 4 ? badw[i] : 4));
    }
    for (size_t i = 0; i < sizeof bada / sizeof bada[0]; i++) {
        fill(bada[i]);
        CHECK(EnumDisplayDevicesA(NULL, 0, (DISPLAY_DEVICEA *)buf, 0) && untouched_from(bada[i] > 4 ? bada[i] : 4));
    }
    const UINT oka[] = { offsetof(DISPLAY_DEVICEA, DeviceID), sizeof(DISPLAY_DEVICEA) };
    for (size_t i = 0; i < sizeof oka / sizeof oka[0]; i++) {
        fill(oka[i]);
        CHECK(EnumDisplayDevicesA(NULL, 0, (DISPLAY_DEVICEA *)buf, 0));
        CHECK(untouched_from(oka[i]));
        CHECK(!strncmp(((DISPLAY_DEVICEA *)buf)->DeviceName, "\\\\.\\DISPLAY", 11));
    }
    /* the monitor below the display, old size */
    fill(offsetof(DISPLAY_DEVICEW, DeviceID));
    CHECK(EnumDisplayDevicesW(full.DeviceName, 0, (DISPLAY_DEVICEW *)buf, 0) && untouched_from(offsetof(DISPLAY_DEVICEW, DeviceID)));
}

/* ---- window structs */
static void test_window_info(void)
{
    WNDCLASSW wc = { 0 }; wc.lpfnWndProc = DefWindowProcW; wc.lpszClassName = L"u32sizes";
    ATOM atom = RegisterClassW(&wc);
    CHECK(atom != 0);
    HWND h = CreateWindowExW(0, L"u32sizes", L"t", WS_OVERLAPPEDWINDOW, 50, 60, 300, 200, NULL, NULL, NULL, NULL);
    HWND c = CreateWindowExW(0, L"u32sizes", L"c", WS_CHILD | WS_BORDER | WS_VISIBLE, 10, 20, 100, 50, h, NULL, NULL, NULL);
    CHECK(h && c);
    /* GetWindowInfo ignores cbSize (Wine's win tests) and writes every field */
    WINDOWINFO ref; memset(&ref, 0xCC, sizeof ref); ref.cbSize = sizeof ref;
    CHECK(GetWindowInfo(h, &ref));
    RECT wr; GetWindowRect(h, &wr);
    CHECK(EqualRect(&ref.rcWindow, &wr));
    CHECK(ref.cxWindowBorders == (UINT)(ref.rcClient.left - ref.rcWindow.left));
    CHECK(ref.cyWindowBorders == (UINT)(ref.rcWindow.bottom - ref.rcClient.bottom));
    CHECK(ref.atomWindowType == atom && ref.wCreatorVersion == 0x0400);
    CHECK(ref.dwStyle == (DWORD)GetWindowLongW(h, GWL_STYLE));
    const UINT sizes[] = { 0, sizeof(WINDOWINFO) / 2, 0xCCCCCCCC, UINT_MAX };
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        WINDOWINFO wi; memset(&wi, 0xCC, sizeof wi); wi.cbSize = sizes[i];
        CHECK(GetWindowInfo(h, &wi));
        wi.cbSize = sizeof wi;
        CHECK(!memcmp(&wi, &ref, sizeof wi));
    }
    /* a child: screen coordinates like GetWindowRect */
    WINDOWINFO ci; memset(&ci, 0xCC, sizeof ci); ci.cbSize = sizeof ci;
    CHECK(GetWindowInfo(c, &ci));
    GetWindowRect(c, &wr);
    CHECK(EqualRect(&ci.rcWindow, &wr));
    RECT cr; GetClientRect(c, &cr); MapWindowPoints(c, NULL, (POINT *)&cr, 2);
    CHECK(EqualRect(&ci.rcClient, &cr));
    CHECK(ci.cxWindowBorders == 1 && ci.cyWindowBorders == 1);
    SetLastError(0xdeadbeef);
    CHECK(!GetWindowInfo(NULL, &ci) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE);

    /* GetTitleBarInfo: exactly sizeof(TITLEBARINFO) */
    const UINT tsz[] = { 0, sizeof(TITLEBARINFO) - 1, sizeof(TITLEBARINFO) + 1, 0xCCCCCCCC, sizeof(TITLEBARINFOEX) };
    for (size_t i = 0; i < sizeof tsz / sizeof tsz[0]; i++) {
        fill(tsz[i]);
        SetLastError(0xdeadbeef);
        CHECK(!GetTitleBarInfo(h, (TITLEBARINFO *)buf) && GetLastError() == ERROR_INVALID_PARAMETER && untouched_from(4));
    }
    fill(sizeof(TITLEBARINFO));
    CHECK(GetTitleBarInfo(h, (TITLEBARINFO *)buf) && untouched_from(sizeof(TITLEBARINFO)));

    /* ChangeWindowMessageFilterEx: optional CHANGEFILTERSTRUCT of exactly 8 bytes */
    CHANGEFILTERSTRUCT cf = { sizeof cf, 0xCCCCCCCC };
    CHECK(ChangeWindowMessageFilterEx(h, WM_USER, MSGFLT_ALLOW, &cf) && cf.ExtStatus == MSGFLTINFO_NONE);
    /* Win11 26100 (sweep121_win26100_{x64,x86}.tsv S121-OSS-37): MSGFLT_RESET requires message == 0 */
    SetLastError(0xdeadbeef);
    CHECK(!ChangeWindowMessageFilterEx(h, WM_USER, MSGFLT_RESET, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(ChangeWindowMessageFilterEx(h, 0, MSGFLT_RESET, NULL));
    /* ChangeWindowMessageFilter: MSGFLT_ADD or MSGFLT_REMOVE only (any flag was accepted) */
    CHECK(ChangeWindowMessageFilter(WM_USER, MSGFLT_ADD) && ChangeWindowMessageFilter(WM_USER, MSGFLT_REMOVE));
    SetLastError(0xdeadbeef); CHECK(!ChangeWindowMessageFilter(WM_USER, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef); CHECK(!ChangeWindowMessageFilter(WM_USER, 3) && GetLastError() == ERROR_INVALID_PARAMETER);
    const UINT fsz[] = { 0, 4, 12, 0xCCCCCCCC };
    for (size_t i = 0; i < sizeof fsz / sizeof fsz[0]; i++) {
        fill(fsz[i]);
        SetLastError(0xdeadbeef);
        CHECK(!ChangeWindowMessageFilterEx(h, WM_USER, MSGFLT_ALLOW, (CHANGEFILTERSTRUCT *)buf) && GetLastError() == ERROR_INVALID_PARAMETER);
        CHECK(untouched_from(4));
    }
    SetLastError(0xdeadbeef);
    CHECK(!ChangeWindowMessageFilterEx(h, WM_USER, 3, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    DestroyWindow(h);
}

static void test_cursor_info(void)
{
    const UINT sizes[] = { 0, sizeof(CURSORINFO) - 1, sizeof(CURSORINFO) + 1, 0xCCCCCCCC, 0xFFFFFFFF };
    for (size_t i = 0; i < sizeof sizes / sizeof sizes[0]; i++) {
        fill(sizes[i]);
        SetLastError(0xdeadbeef);
        CHECK(!GetCursorInfo((CURSORINFO *)buf) && GetLastError() == ERROR_INVALID_PARAMETER && untouched_from(4));
    }
    fill(sizeof(CURSORINFO));
    CHECK(GetCursorInfo((CURSORINFO *)buf) && untouched_from(sizeof(CURSORINFO)));
    CHECK(((CURSORINFO *)buf)->flags != 0xABABABAB);
    CHECK(!GetCursorInfo(NULL));
}

/* ---- menus: MENUITEMINFO current and pre-2000 sizes, MENUINFO */
static void test_menu_sizes(void)
{
    const UINT full = sizeof(MENUITEMINFOW), old = offsetof(MENUITEMINFOW, hbmpItem);
    CHECK(sizeof(MENUITEMINFOA) == full);
    HMENU m = CreatePopupMenu();
    for (int ansi = 0; ansi < 2; ansi++) {
        /* insert with the old size and the new one */
        MENUITEMINFOW mi; memset(&mi, 0, sizeof mi);
        mi.cbSize = old; mi.fMask = MIIM_ID | MIIM_STRING; mi.wID = 100 + ansi; mi.dwTypeData = ansi ? (LPWSTR)"old" : L"old";
        CHECK(ansi ? InsertMenuItemA(m, 0, TRUE, (MENUITEMINFOA *)&mi) : InsertMenuItemW(m, 0, TRUE, &mi));
        mi.cbSize = full; mi.fMask = MIIM_ID | MIIM_BITMAP; mi.wID = 200 + ansi; mi.hbmpItem = HBMMENU_POPUP_CLOSE;
        CHECK(ansi ? InsertMenuItemA(m, 1, TRUE, (MENUITEMINFOA *)&mi) : InsertMenuItemW(m, 1, TRUE, &mi));
        /* GET with the old size and MIIM_BITMAP: hbmpItem is past cbSize and stays untouched */
        fill(old); ((MENUITEMINFOW *)buf)->fMask = MIIM_ID | MIIM_BITMAP;
        CHECK(ansi ? GetMenuItemInfoA(m, 1, TRUE, (MENUITEMINFOA *)buf) : GetMenuItemInfoW(m, 1, TRUE, (MENUITEMINFOW *)buf));
        CHECK(((MENUITEMINFOW *)buf)->wID == 200u + ansi && untouched_from(old));
        fill(full); ((MENUITEMINFOW *)buf)->fMask = MIIM_ID | MIIM_BITMAP;
        CHECK(ansi ? GetMenuItemInfoA(m, 1, TRUE, (MENUITEMINFOA *)buf) : GetMenuItemInfoW(m, 1, TRUE, (MENUITEMINFOW *)buf));
        CHECK(((MENUITEMINFOW *)buf)->hbmpItem == HBMMENU_POPUP_CLOSE && untouched_from(full));
        /* SET with the old size */
        memset(&mi, 0, sizeof mi); mi.cbSize = old; mi.fMask = MIIM_ID; mi.wID = 300 + ansi;
        CHECK(ansi ? SetMenuItemInfoA(m, 1, TRUE, (MENUITEMINFOA *)&mi) : SetMenuItemInfoW(m, 1, TRUE, &mi));
        CHECK(GetMenuItemID(m, 1) == 300u + ansi);
        /* every other size: ERROR_INVALID_PARAMETER, before the menu handle is looked at; nothing written */
        const UINT bad[] = { 0, 4, old - 1, old + 1, full - 1, full + 1, 0xCCCCCCCC, 0xFFFFFFFF };
        for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
            HMENU hm = i & 1 ? m : NULL;
            fill(bad[i]); ((MENUITEMINFOW *)buf)->fMask = MIIM_ID | MIIM_BITMAP | MIIM_DATA | MIIM_STATE;
            memset(buf + 8, GUARD, 4);
            SetLastError(0xdeadbeef);
            CHECK(!(ansi ? GetMenuItemInfoA(hm, 0, TRUE, (MENUITEMINFOA *)buf) : GetMenuItemInfoW(hm, 0, TRUE, (MENUITEMINFOW *)buf)));
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER && untouched_from(8));
            SetLastError(0xdeadbeef);
            CHECK(!(ansi ? SetMenuItemInfoA(hm, 0, TRUE, (MENUITEMINFOA *)buf) : SetMenuItemInfoW(hm, 0, TRUE, (MENUITEMINFOW *)buf)));
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0xdeadbeef);
            CHECK(!(ansi ? InsertMenuItemA(hm, 0, TRUE, (MENUITEMINFOA *)buf) : InsertMenuItemW(hm, 0, TRUE, (MENUITEMINFOW *)buf)));
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
        }
        SetLastError(0xdeadbeef);
        CHECK(!(ansi ? InsertMenuItemA(m, 0, TRUE, NULL) : InsertMenuItemW(m, 0, TRUE, NULL)) && GetLastError() == ERROR_INVALID_PARAMETER);
        /* a good size with a bad menu still fails (Win11 GetMenuItemInfo sets ERROR_INVALID_PARAMETER) */
        mi.cbSize = full; mi.fMask = MIIM_ID;
        SetLastError(0xdeadbeef);
        CHECK(!(ansi ? GetMenuItemInfoA(NULL, 0, TRUE, (MENUITEMINFOA *)&mi) : GetMenuItemInfoW(NULL, 0, TRUE, &mi)));
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
        while (GetMenuItemCount(m) > 0) DeleteMenu(m, 0, MF_BYPOSITION);
    }
    CHECK(GetMenuItemCount(m) == 0);
    /* MENUINFO: exactly sizeof(MENUINFO), checked first (Wine's menu tests) */
    MENUINFO inf;
    SetLastError(0xdeadbeef);
    CHECK(!GetMenuInfo(m, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    const UINT msz[] = { 0, sizeof(MENUINFO) - 1, sizeof(MENUINFO) + 1, 0xCCCCCCCC };
    for (size_t i = 0; i < sizeof msz / sizeof msz[0]; i++) {
        fill(msz[i]); ((MENUINFO *)buf)->fMask = MIM_MAXHEIGHT | MIM_MENUDATA | MIM_STYLE;
        SetLastError(0xdeadbeef);
        CHECK(!GetMenuInfo(i & 1 ? m : NULL, (MENUINFO *)buf) && GetLastError() == ERROR_INVALID_PARAMETER && untouched_from(8));
        SetLastError(0xdeadbeef);
        CHECK(!SetMenuInfo(i & 1 ? m : NULL, (MENUINFO *)buf) && GetLastError() == ERROR_INVALID_PARAMETER);
    }
    memset(&inf, 0, sizeof inf); inf.cbSize = sizeof inf; inf.fMask = MIM_MENUDATA; inf.dwMenuData = 1234;
    CHECK(SetMenuInfo(m, &inf));
    inf.dwMenuData = 0;
    CHECK(GetMenuInfo(m, &inf) && inf.dwMenuData == 1234);
    DestroyMenu(m);
}

int main(void)
{
    test_spi_sizes();
    test_monitor_info();
    test_devmode();
    test_display_devices();
    test_window_info();
    test_cursor_info();
    test_menu_sizes();
    printf("%d checks, %d failures\n", checks, fails);
    if (!fails) printf("USER32SIZES OK\n");
    return fails != 0;
}
