/* CTL-102: controllers through raw input. They were in GetRawInputDeviceList and could be registered, but no WM_INPUT of them ever
 * came and RIDI_PREPARSEDDATA was empty: a game that reads pads this way saw the pad and got nothing.
 * What Windows does here is documented (learn.microsoft.com: RAWHID, RAWINPUTDEVICE, GetRawInputData, GetRawInputDeviceInfo,
 * WM_INPUT_DEVICE_CHANGE); no recording has a controller. "kept": Titania's answer, neither documented nor recorded.
 *
 * usage: test_pads_raw_1440.exe hid|evdev|late|flood DIR   (tests/fake_dinput.py DIR, TITANIA_INPUT_DIR=DIR/input, TITANIA_HID_ROOT=DIR/hid) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <hidsdi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "thread_wakes.h"

#ifdef _WIN64
_Static_assert(sizeof(RAWINPUTHEADER) == 24 && offsetof(RAWINPUT, data.hid.bRawData) == 32, "64-bit layout");
#else
_Static_assert(sizeof(RAWINPUTHEADER) == 16 && offsetof(RAWINPUT, data.hid.bRawData) == 24, "32-bit layout");
#endif

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); } } while (0)

static const char *dir;
static const char *host(const char *name)
{
    static char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s%s", dir, name);
    for (char *q = p; *q; q++) if (*q == '/') *q = '\\';
    return p;
}
static void cmd(const char *fmt, ...)
{
    char line[256];
    va_list ap;
    va_start(ap, fmt); int n = vsnprintf(line, sizeof line - 3, fmt, ap); va_end(ap);
    strcpy(line + n, " .");
    HANDLE f = CreateFileA(host("/cmd"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, line, (DWORD)strlen(line), &w, NULL), "%s", line);
    CloseHandle(f);
    for (int t = 0; t < 3000 && GetFileAttributesA(host("/cmd")) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
}
/* how many have the hidraw node open */
static int conns(int n)
{
    char b[16] = "";
    DWORD got = 0;
    cmd("conns %d", n);
    HANDLE f = CreateFileA(host("/got"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    ReadFile(f, b, sizeof b - 1, &got, NULL);
    CloseHandle(f);
    return atoi(b);
}
static BOOL conns_become(int n, int want) { for (int t = 0; t < 200; t++) { if (conns(n) == want) return TRUE; Sleep(5); } return FALSE; }
static int reader_threads(void)
{
    static struct thread_wakes t[256];
    int n = thread_wakes_now(t, 256), k = 0;
    for (int i = 0; i < n; i++) k += !strcmp(t[i].name, "tt-rawpads");
    return k;
}
/* the reader has taken every report that was sent: it sleeps, and has not been awake for 10 ms */
static BOOL reader_idle(void)
{
    static struct thread_wakes a[256], b[256];
    for (int t = 0; t < 400; t++) {
        int na = thread_wakes_now(a, 256), still = 0; Sleep(10);
        int nb = thread_wakes_now(b, 256);
        for (int i = 0; i < na; i++) for (int j = 0; j < nb; j++) if (!strcmp(a[i].name, "tt-rawpads") && a[i].tid == b[j].tid) still = a[i].n == b[j].n && b[j].state == 'S';
        if (still) return TRUE;
    }
    return FALSE;
}

/* ---- the window: every WM_INPUT and WM_INPUT_DEVICE_CHANGE it gets */
static struct got { WPARAM wp; UINT n; union { RAWINPUT ri; BYTE b[256]; }; } got[64];
static int n_got, n_nodata;
static struct { WPARAM wp; HANDLE dev; } chg[16];
static int n_chg;
static BOOL leave_input;                    /* WM_INPUT: only counted by the queue */
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT && !leave_input) {
        struct got *g = &got[n_got % 64];
        g->wp = GET_RAWINPUT_CODE_WPARAM(wp); g->n = sizeof g->b;
        if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, g->b, &g->n, sizeof(RAWINPUTHEADER)) == (UINT)-1) n_nodata++;
        n_got++;
    }
    if (m == WM_INPUT_DEVICE_CHANGE) { if (n_chg < 16) { chg[n_chg].wp = wp; chg[n_chg].dev = (HANDLE)lp; } n_chg++; }
    return DefWindowProcA(h, m, wp, lp);
}
static void pump(void) { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); }
static BOOL inputs(int n)                   /* n of them since the last reset come within 2 s */
{
    for (int t = 0; t < 400; t++) { pump(); if (n_got >= n) return TRUE; MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT); }
    return FALSE;
}
static BOOL changes(int n) { for (int t = 0; t < 400; t++) { pump(); if (n_chg >= n) return TRUE; Sleep(5); } return FALSE; }
static void reset(void) { pump(); n_got = n_nodata = n_chg = 0; memset(got, 0, sizeof got); }
static void quiet(int ms) { for (int t = 0; t < ms; t += 5) { Sleep(5); pump(); } }
static HWND window(void)
{
    static ATOM a;
    WNDCLASSA wc = { 0, proc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "rawpads" };
    if (!a) a = RegisterClassA(&wc);
    return CreateWindowExA(0, "rawpads", "p", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
}
static BOOL reg(USHORT usage, DWORD flags, HWND w)
{
    RAWINPUTDEVICE d = { 1, usage, flags, w };
    return RegisterRawInputDevices(&d, 1, sizeof d);
}

/* ---- the devices */
static HANDLE known[16];
static int n_known;
static HANDLE new_pad(void)                 /* waits for one that was not listed before */
{
    for (int t = 0; t < 600; t++) {
        RAWINPUTDEVICELIST l[32]; UINT n = 32;
        n = GetRawInputDeviceList(l, &n, sizeof *l);
        for (UINT i = 0; i < n && n != (UINT)-1; i++) {
            int k = 0;
            while (k < n_known && known[k] != l[i].hDevice) k++;
            if (l[i].dwType == RIM_TYPEHID && k == n_known) return known[n_known++] = l[i].hDevice;
        }
        Sleep(5);
    }
    printf("FAIL: the pad does not come\n");
    exit(1);
}
static char name[256];
static const char *pad_name(HANDLE dev) { UINT n = sizeof name; name[0] = 0; GetRawInputDeviceInfoA(dev, RIDI_DEVICENAME, name, &n); return name; }
static _Alignas(16) BYTE pp_buf[16384];
/* RIDI_PREPARSEDDATA; the size is documented as for the other commands */
static PHIDP_PREPARSED_DATA preparsed(HANDLE dev, UINT *len)
{
    UINT n = 0, small = 8, big = sizeof pp_buf;
    memset(pp_buf, 0, sizeof pp_buf);
    CHECK(GetRawInputDeviceInfoW(dev, RIDI_PREPARSEDDATA, NULL, &n) == 0 && n > 0, "size %u", n);
    SetLastError(0);
    CHECK(GetRawInputDeviceInfoW(dev, RIDI_PREPARSEDDATA, pp_buf, &small) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && small == n, "small %u", small);
    CHECK(GetRawInputDeviceInfoA(dev, RIDI_PREPARSEDDATA, pp_buf, &big) == n, "%u", big);
    *len = n;
    return (PHIDP_PREPARSED_DATA)pp_buf;
}
static RID_DEVICE_INFO info(HANDLE dev)
{
    RID_DEVICE_INFO i = { sizeof i };
    UINT n = sizeof i;
    CHECK(GetRawInputDeviceInfoW(dev, RIDI_DEVICEINFO, &i, &n) == sizeof i && i.dwType == RIM_TYPEHID, "RIDI_DEVICEINFO");
    return i;
}
static HIDP_CAPS caps_of(PHIDP_PREPARSED_DATA pp)
{
    HIDP_CAPS c;
    memset(&c, 0, sizeof c);
    CHECK(HidP_GetCaps(pp, &c) == HIDP_STATUS_SUCCESS, "HidP_GetCaps");
    return c;
}
/* the buttons of a block, as one number (button 1: bit 0) */
static ULONG buttons(PHIDP_PREPARSED_DATA pp, const struct got *g)
{
    USAGE u[32]; ULONG n = 32, r = 0;
    NTSTATUS st = HidP_GetUsages(HidP_Input, 9, 0, u, &n, pp, (char *)g->ri.data.hid.bRawData, g->ri.data.hid.dwSizeHid);
    if (st != HIDP_STATUS_SUCCESS) return 0xbad00000;
    for (ULONG i = 0; i < n; i++) r |= 1u << (u[i] - 1);
    return r;
}
static LONG value(PHIDP_PREPARSED_DATA pp, const struct got *g, USAGE u)
{
    ULONG v = 0;
    return HidP_GetUsageValue(HidP_Input, 1, 0, u, &v, pp, (char *)g->ri.data.hid.bRawData, g->ri.data.hid.dwSizeHid) == HIDP_STATUS_SUCCESS ? (LONG)v : -1;
}
static BOOL block_is(const struct got *g, HANDLE dev, const void *report, UINT n)
{
    return g->ri.header.dwType == RIM_TYPEHID && g->ri.header.hDevice == dev && g->ri.data.hid.dwSizeHid == n && g->ri.data.hid.dwCount == 1 &&
           g->ri.header.dwSize == offsetof(RAWINPUT, data.hid.bRawData) + n && g->n >= g->ri.header.dwSize && !memcmp(g->ri.data.hid.bRawData, report, n);
}

/* ---- pads with a hidraw node */
#define REST "01808080800000080000"
static const BYTE rest[10] = { 1, 0x80, 0x80, 0x80, 0x80, 0, 0, 8, 0, 0 }, cross[10] = { 1, 0x80, 0x80, 0x80, 0x80, 0, 0, 0x28, 0, 0 };
static DWORD WINAPI registers(void *w) { return reg(5, RIDEV_INPUTSINK, w); }
static void test_hid(void)
{
    UINT n;
    cmd("hidpad 1 sony"); cmd("plug event1 sony @1");
    HANDLE sony = new_pad();
    cmd("hidpad 2 stick"); cmd("plug event2 stick @2");
    HANDLE stick = new_pad();

    /* the description is the one hid.dll has */
    CHECK(strstr(pad_name(sony), "VID_054C&PID_0CE6") && strstr(name, "&IG_00"), "%s", name);   /* kept: XInput serves it too */
    HANDLE f = CreateFileA(name, 0, 3, NULL, OPEN_EXISTING, 0, NULL);
    PHIDP_PREPARSED_DATA hidd = NULL, pp = preparsed(sony, &n);
    HIDD_ATTRIBUTES at = { sizeof at };
    CHECK(f != INVALID_HANDLE_VALUE && HidD_GetPreparsedData(f, &hidd) && HidD_GetAttributes(f, &at), "%s", name);
    CHECK(hidd && !memcmp(hidd, pp, n), "RIDI_PREPARSEDDATA is not HidD_GetPreparsedData");
    HIDP_CAPS c = caps_of(pp);
    RID_DEVICE_INFO i = info(sony);
    CHECK(c.InputReportByteLength == 10 && c.UsagePage == 1 && c.Usage == 5, "%u %u %u", c.InputReportByteLength, c.UsagePage, c.Usage);
    CHECK(i.hid.dwVendorId == at.VendorID && i.hid.dwProductId == at.ProductID && i.hid.dwVersionNumber == at.VersionNumber && at.VersionNumber == 0x102 &&
          i.hid.usUsagePage == c.UsagePage && i.hid.usUsage == c.Usage, "%lx %lx %lx", i.hid.dwVendorId, i.hid.dwProductId, i.hid.dwVersionNumber);
    HidD_FreePreparsedData(hidd);
    CloseHandle(f);
    i = info(stick);
    CHECK(i.hid.dwVendorId == 0x79 && i.hid.usUsage == 4, "%lx %u", i.hid.dwVendorId, i.hid.usUsage);

    CHECK(conns(1) == 0 && conns(2) == 0 && reader_threads() == 0, "read before anybody asked");
    HWND w = window(), w2 = window(), front = window();
    ShowWindow(front, SW_SHOW); SetActiveWindow(front);
    /* registered by another thread, for a window of this one */
    DWORD ok = 0;
    HANDLE th = CreateThread(NULL, 0, registers, w, 0, NULL);
    WaitForSingleObject(th, 5000); GetExitCodeThread(th, &ok); CloseHandle(th);
    CHECK(ok == 1, "register");
    CHECK(conns_become(1, 1) && conns(2) == 0 && reader_threads() == 1, "the gamepad is read, the joystick not: %d", conns(2));
    UINT rn = 4; RAWINPUTDEVICE rd[4];
    CHECK(GetRegisteredRawInputDevices(rd, &rn, sizeof *rd) == 1 && rd[0].usUsage == 5 && rd[0].hwndTarget == w && rd[0].dwFlags == RIDEV_INPUTSINK, "%u", rn);

    reset();
    cmd("report 1 " REST);
    cmd("report 1 0203");                   /* the consumer control's report: not the gamepad's */
    cmd("report 1 01808080800000280000");
    CHECK(inputs(2), "%d WM_INPUT, none of a controller", n_got);
    CHECK(block_is(&got[0], sony, rest, 10) && block_is(&got[1], sony, cross, 10), "type %lu size %lu hid %lu x %lu", got[0].ri.header.dwType,
          got[0].ri.header.dwSize, got[0].ri.data.hid.dwSizeHid, got[0].ri.data.hid.dwCount);
    CHECK(got[0].wp == RIM_INPUT && got[0].ri.header.wParam == RIM_INPUT, "%u", (unsigned)got[0].wp);
    CHECK(buttons(pp, &got[0]) == 0 && buttons(pp, &got[1]) == 2 && value(pp, &got[1], 0x30) == 0x80, "%lx %lx", buttons(pp, &got[0]), buttons(pp, &got[1]));

    /* GetRawInputData: sizes */
    MSG m;
    cmd("report 1 " REST);
    for (int t = 0; t < 400 && !PeekMessageA(&m, NULL, WM_INPUT, WM_INPUT, PM_REMOVE); t++) Sleep(5);
    CHECK(m.message == WM_INPUT, "no WM_INPUT");
    HRAWINPUT hr = (HRAWINPUT)m.lParam;
    const UINT hs = sizeof(RAWINPUTHEADER), full = hs + 8 + 10;
    union { RAWINPUT ri; BYTE b[128]; } u;
    RAWINPUTHEADER hd;
    UINT z = 0;
    CHECK(GetRawInputData(hr, RID_INPUT, NULL, &z, hs) == 0 && z == full, "%u", z);
    z = 0; CHECK(GetRawInputData(hr, RID_HEADER, NULL, &z, hs) == 0 && z == hs, "%u", z);
    z = full - 1; memset(&u, 0x55, sizeof u); SetLastError(0);
    CHECK(GetRawInputData(hr, RID_INPUT, &u, &z, hs) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && z == full && u.b[0] == 0x55, "%u", z);
    z = sizeof u; CHECK(GetRawInputData(hr, RID_INPUT, &u, &z, hs) == full && u.b[full] == 0x55 && !memcmp(u.ri.data.hid.bRawData, rest, 10), "%u", z);
    z = sizeof hd; CHECK(GetRawInputData(hr, RID_HEADER, &hd, &z, hs) == hs && hd.dwSize == full && hd.dwType == RIM_TYPEHID && hd.hDevice == sony, "%lu", hd.dwSize);
    z = sizeof u; SetLastError(0); CHECK(GetRawInputData(hr, RID_INPUT, &u, &z, hs + 1) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER, "header size");
    z = sizeof u; SetLastError(0); CHECK(GetRawInputData(hr, RID_INPUT, (void *)8, &z, hs) == (UINT)-1 && GetLastError() == ERROR_NOACCESS, "bad buffer");

    /* GetRawInputBuffer: blocks of the 64-bit layout in both architectures, each at a multiple of 8 */
    static _Alignas(8) BYTE buf[4096];
    cmd("report 1 " REST); cmd("report 1 01808080800000280000");
    CHECK(reader_idle() && GetQueueStatus(QS_RAWINPUT), "no raw input waits");
    z = 0; CHECK(GetRawInputBuffer(NULL, &z, hs) == 0 && z == 24 + 8 + 10, "%u", z);
    z = sizeof buf; UINT k = GetRawInputBuffer((RAWINPUT *)buf, &z, hs);
    CHECK(k == 2 && *(DWORD *)buf == RIM_TYPEHID && *(DWORD *)(buf + 4) == 42 && *(uint64_t *)(buf + 8) == (uintptr_t)sony && *(DWORD *)(buf + 24) == 10 &&
          *(DWORD *)(buf + 28) == 1 && !memcmp(buf + 32, rest, 10) && !memcmp(buf + 48 + 32, cross, 10), "%u blocks", k);

    /* in the background: only RIDEV_INPUTSINK and RIDEV_EXINPUTSINK */
    DestroyWindow(front); reset();          /* the only visible one: the program has no active window */
    cmd("report 1 " REST);
    CHECK(inputs(1) && got[0].wp == RIM_INPUTSINK && got[0].ri.header.wParam == RIM_INPUTSINK, "%d, code %u", n_got, (unsigned)got[0].wp);
    CHECK(reg(5, RIDEV_EXINPUTSINK, w), "RIDEV_EXINPUTSINK"); reset();
    cmd("report 1 " REST);
    CHECK(inputs(1) && got[0].wp == RIM_INPUTSINK, "%d", n_got);
    CHECK(reg(5, 0, NULL) && reg(4, RIDEV_INPUTSINK, w2) && conns_become(2, 1), "both"); reset();
    cmd("report 1 " REST);                  /* not for a program in the background */
    cmd("report 2 7f8003");
    static const BYTE st[4] = { 0, 0x7f, 0x80, 3 };   /* no report IDs: a 0 in front, as ReadFile has it */
    CHECK(inputs(1) && n_got == 1 && block_is(&got[0], stick, st, 4), "%d", n_got);
    ShowWindow(w, SW_SHOW); SetActiveWindow(w); reset();
    cmd("report 1 " REST);                  /* without a window: to the one with the focus */
    CHECK(inputs(1) && block_is(&got[0], sony, rest, 10) && got[0].wp == RIM_INPUT, "%d", n_got);
    CHECK(reg(4, RIDEV_REMOVE, NULL) && conns_become(2, 0) && conns(1) == 1, "the joystick is read on");

    /* the whole page, and one usage taken out of it */
    CHECK(reg(5, RIDEV_REMOVE, NULL) && conns_become(1, 0), "RIDEV_REMOVE");
    CHECK(reg(0, RIDEV_PAGEONLY | RIDEV_INPUTSINK, w) && conns_become(1, 1) && conns_become(2, 1), "RIDEV_PAGEONLY"); reset();
    cmd("report 1 " REST); cmd("report 2 7f8003");
    CHECK(inputs(2), "%d", n_got);
    CHECK(reg(5, RIDEV_EXCLUDE, NULL) && conns_become(1, 0) && conns(2) == 1, "RIDEV_EXCLUDE"); reset();
    cmd("report 1 " REST); cmd("report 2 7f8003");
    CHECK(inputs(1), "%d", n_got); quiet(20);
    CHECK(n_got == 1 && got[0].ri.header.hDevice == stick, "%d", n_got);
    CHECK(reg(5, RIDEV_REMOVE, NULL) && conns_become(1, 1), "no longer excluded");

    /* the window goes, and its registration with it */
    DestroyWindow(w);
    CHECK(conns_become(1, 0) && conns_become(2, 0), "read on for a window that is gone");
    for (int t = 0; t < 200 && reader_threads(); t++) Sleep(5);
    CHECK(reader_threads() == 0, "the thread runs on");

    /* unplugged and plugged in again while registered */
    CHECK(reg(5, RIDEV_INPUTSINK | RIDEV_DEVNOTIFY, w2) && changes(1) && chg[0].wp == GIDC_ARRIVAL && chg[0].dev == sony, "%d", n_chg);
    CHECK(conns_become(1, 1), "read again"); reset();
    cmd("unplug event1"); cmd("unhid 1");
    CHECK(changes(1) && chg[0].wp == GIDC_REMOVAL && chg[0].dev == sony, "%d", n_chg);
    z = sizeof i; SetLastError(0);
    CHECK(GetRawInputDeviceInfoW(sony, RIDI_DEVICEINFO, &i, &z) == (UINT)-1 && GetLastError() == ERROR_INVALID_HANDLE, "a pad that is gone"); reset();
    cmd("hidpad 1 sony"); cmd("plug event3 sony @1");
    CHECK(changes(1) && chg[0].wp == GIDC_ARRIVAL && chg[0].dev != sony && conns_become(1, 1), "%d", n_chg);
    sony = chg[0].dev;
    cmd("report 1 " REST);
    CHECK(inputs(1) && block_is(&got[0], sony, rest, 10), "%d", n_got);
    CHECK(n_nodata == 0, "%d without data", n_nodata);
}

/* ---- pads that have only an evdev node (xpad, Steam's virtual pad, a hidraw node the user may not read) */
static void test_evdev(void)
{
    UINT n;
    HWND w = window();
    ShowWindow(w, SW_SHOW); SetActiveWindow(w);
    CHECK(reg(5, RIDEV_INPUTSINK | RIDEV_DEVNOTIFY, w), "register");
    cmd("plug event1 xbox");
    HANDLE a = new_pad();
    CHECK(changes(1) && chg[0].wp == GIDC_ARRIVAL && chg[0].dev == a, "%d", n_chg);
    cmd("plug event2 xbox");
    HANDLE b = new_pad();
    CHECK(changes(2) && chg[1].dev == b && a != b, "%d", n_chg);
    CHECK(strstr(pad_name(a), "VID_045E&PID_028E&IG_0"), "%s", name);   /* games skip it when they use XInput too */
    PHIDP_PREPARSED_DATA pp = preparsed(a, &n);
    HIDP_CAPS c = caps_of(pp);
    CHECK(c.UsagePage == 1 && c.Usage == 5 && c.NumberInputValueCaps == 6 && c.InputReportByteLength == 14, "usage %u values %u length %u", c.Usage, c.NumberInputValueCaps, c.InputReportByteLength);
    CHECK(info(a).hid.usUsage == 5 && info(a).hid.dwVendorId == 0x45e, "RIDI_DEVICEINFO");

    reset();
    cmd("event event1 1 304 1");            /* BTN_SOUTH */
    CHECK(inputs(1) && got[0].ri.header.hDevice == a && got[0].ri.data.hid.dwSizeHid == c.InputReportByteLength && got[0].ri.data.hid.dwCount == 1 &&
          got[0].ri.data.hid.bRawData[0] == 0, "%d", n_got);
    CHECK(buttons(pp, &got[0]) == 1 && value(pp, &got[0], 0x30) == 0 && value(pp, &got[0], 0x39) == 0, "%lx", buttons(pp, &got[0]));
    cmd("set event1 65535");
    CHECK(inputs(2) && value(pp, &got[1], 0x30) == 65535 && buttons(pp, &got[1]) == 1, "%ld", value(pp, &got[1], 0x30));
    cmd("event event1 3 1 32768"); cmd("event event1 3 5 1000");
    CHECK(inputs(4) && value(pp, &got[3], 0x31) == 32768 && value(pp, &got[3], 0x32) == 32267 && value(pp, &got[3], 0x35) == -1, "%ld %ld", value(pp, &got[3], 0x31), value(pp, &got[3], 0x32));
    cmd("event event1 3 16 1"); cmd("event event1 1 304 0");   /* the hat: 1..8 clockwise from the top, 0 in the middle */
    CHECK(inputs(6) && value(pp, &got[4], 0x39) == 3 && buttons(pp, &got[5]) == 0 && value(pp, &got[5], 0x39) == 3, "%ld", value(pp, &got[4], 0x39));
    cmd("event event2 1 305 1");
    CHECK(inputs(7) && got[6].ri.header.hDevice == b && buttons(pp, &got[6]) == 2, "the second pad");
    cmd("event event1 4 4 9");              /* EV_MSC and a report without a change: nothing */
    quiet(20);
    CHECK(n_got == 7, "%d", n_got);

    /* what happened while nobody was registered is in the next report */
    CHECK(reg(5, RIDEV_REMOVE, NULL), "remove");
    for (int t = 0; t < 200 && reader_threads(); t++) Sleep(5);
    CHECK(reader_threads() == 0, "the thread runs on"); reset();
    cmd("event event1 1 311 1");            /* BTN_TR */
    quiet(20);
    CHECK(n_got == 0 && reg(5, RIDEV_INPUTSINK, w), "%d", n_got);
    for (int t = 0; t < 200 && !reader_threads(); t++) Sleep(5);
    quiet(50); reset();
    cmd("event event1 1 304 1");
    CHECK(inputs(1) && buttons(pp, &got[0]) == 0x21, "%lx", buttons(pp, &got[0]));
    cmd("unplug event1"); cmd("event event2 1 305 0");
    CHECK(inputs(2) && got[1].ri.header.hDevice == b, "%d", n_got);

    /* a hidraw node that the user may read only a moment after the pad came: the pad's own reports; one he never may: these */
    CHECK(reg(5, RIDEV_INPUTSINK | RIDEV_DEVNOTIFY, w), "register"); reset();
    cmd("hidpad 1 sony 0"); cmd("plug event3 sony @1"); Sleep(50); cmd("mode 1 600");
    CHECK(changes(1) && chg[0].wp == GIDC_ARRIVAL && caps_of(preparsed(chg[0].dev, &n)).InputReportByteLength == 10 && conns_become(1, 1), "%d", n_chg);
    cmd("hidpad 2 sony 0"); cmd("plug event4 sony @2");
    CHECK(changes(2) && caps_of(pp = preparsed(b = chg[1].dev, &n)).InputReportByteLength == 16, "%d", n_chg); reset();
    cmd("event event4 1 304 1");
    CHECK(inputs(1) && got[0].ri.header.hDevice == b && buttons(pp, &got[0]) == 1, "%d", n_got);
    CHECK(n_nodata == 0, "%d without data", n_nodata);
}

/* ---- pads come whose hidraw node the user may not read (yet): what they are is open for half a second, and nobody waits for it */
static double ms(void) { LARGE_INTEGER t, f; QueryPerformanceCounter(&t); QueryPerformanceFrequency(&f); return (double)t.QuadPart * 1000 / (double)f.QuadPart; }
static HANDLE unreadable_pad(int n)
{
    cmd("hidpad %d sony 0", n); cmd("plug event%d sony @%d", n, n);
    return new_pad();
}
static DWORD WINAPI asks(void *dev) { UINT n = 0; return GetRawInputDeviceInfoW(dev, RIDI_PREPARSEDDATA, NULL, &n) ? 0 : n; }
static void test_late(void)
{
    UINT n;
    cmd("hidpad 1 sony"); cmd("plug event1 sony @1");
    HANDLE sony = new_pad(), late[4];
    HWND w = window(), w2 = window();
    ShowWindow(w, SW_SHOW); SetActiveWindow(w);
    CHECK(reg(5, RIDEV_INPUTSINK | RIDEV_DEVNOTIFY, w) && conns_become(1, 1), "register"); reset();

    late[0] = unreadable_pad(2);
    HANDLE th = CreateThread(NULL, 0, asks, late[0], 0, NULL);   /* only who asks for the description waits */
    double t = ms();
    cmd("report 1 01808080800000280000");
    CHECK(inputs(1) && block_is(&got[0], sony, cross, 10), "%d", n_got);
    t = ms() - t;
    CHECK(t < 50, "the other pad's report took %.1f ms", t);
    DWORD size = 0;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &size) && size > 0, "RIDI_PREPARSEDDATA: %lu", size);
    CloseHandle(th);

    late[1] = unreadable_pad(3);
    t = ms();
    RID_DEVICE_INFO i = info(late[1]);
    t = ms() - t;
    CHECK(t < 50, "RIDI_DEVICEINFO took %.1f ms", t);
    CHECK(i.hid.dwVendorId == 0x54c && i.hid.dwProductId == 0xce6 && i.hid.usUsagePage == 1 && i.hid.usUsage == 5, "%lx %lx %u", i.hid.dwVendorId, i.hid.dwProductId, i.hid.usUsage);

    late[2] = unreadable_pad(4);
    t = ms();
    CHECK(reg(4, RIDEV_INPUTSINK, w2), "register");
    t = ms() - t;
    CHECK(t < 50, "RegisterRawInputDevices took %.1f ms", t);

    late[3] = unreadable_pad(5);            /* without permission after all: the description made of what evdev knows */
    CHECK(caps_of(preparsed(late[3], &n)).InputReportByteLength == 16, "size %u", n);
    CHECK(changes(4), "%d", n_chg); quiet(20);
    CHECK(n_chg == 4, "%d", n_chg);
    for (int k = 0; k < 4; k++) CHECK(chg[k].wp == GIDC_ARRIVAL && chg[k].dev == late[k], "%d", k);
    RID_DEVICE_INFO now = info(late[1]);
    CHECK(!memcmp(&i, &now, sizeof i), "version %lx, then %lx", i.hid.dwVersionNumber, now.hid.dwVersionNumber);
    cmd("event event3 1 304 1");
    CHECK(inputs(2) && got[1].ri.header.hDevice == late[1], "%d", n_got);
}

/* ---- 12000 reports to a program that does not read: bounded, the newest state arrives, mouse and keyboard keep their places */
static void test_flood(void)
{
    cmd("hidpad 1 sony"); cmd("plug event1 sony @1");
    HANDLE sony = new_pad();
    HWND w = window();
    ShowWindow(w, SW_SHOW); SetForegroundWindow(w); SetFocus(w);
    RAWINPUTDEVICE rd[2] = { { 1, 5, RIDEV_INPUTSINK, w }, { 1, 2, RIDEV_INPUTSINK, w } };
    CHECK(RegisterRawInputDevices(rd, 2, sizeof *rd) && conns_become(1, 1), "register"); reset();
    cmd("report 1 " REST " 12000");
    cmd("report 1 01808080800000280000");
    for (int t = 0; t < 1000 && conns(1) != 1; t++) Sleep(1);
    CHECK(reader_idle(), "the reader still works");
    INPUT in[2] = { { .type = INPUT_MOUSE, .mi = { .dx = 3, .dwFlags = MOUSEEVENTF_MOVE } }, { .type = INPUT_KEYBOARD, .ki = { .wVk = 'A' } } };
    CHECK(SendInput(2, in, sizeof *in) == 2, "SendInput");
    int pads = 0, mice = 0, keys = 0, bad = 0;
    struct got last = { 0 };
    MSG m;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
        if (m.message == WM_KEYDOWN) keys++;
        if (m.message != WM_INPUT) continue;
        struct got g; g.n = sizeof g.b;
        if (GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, g.b, &g.n, sizeof(RAWINPUTHEADER)) == (UINT)-1) { bad++; continue; }
        if (g.ri.header.dwType == RIM_TYPEMOUSE) mice++; else { pads++; last = g; }
    }
    CHECK(bad == 0 && mice == 1 && keys == 1, "%d without data, %d moves, %d keys", bad, mice, keys);
    CHECK(pads >= 4000 && pads <= 5001 && block_is(&last, sony, cross, 10), "%d of the pad", pads);   /* the limit is Titania's: ask Windows */
    reset();
    cmd("report 1 " REST);
    CHECK(inputs(1) && block_is(&got[0], sony, rest, 10), "after the flood: %d", n_got);

    /* the pad's last block was read already, then the queue fills up with moves: its next one is not put into the old block */
    static INPUT moves[5100];
    for (int i = 0; i < 5100; i++) { moves[i].type = INPUT_MOUSE; moves[i].mi.dx = i % 2 ? 1 : -1; moves[i].mi.dwFlags = MOUSEEVENTF_MOVE; }
    CHECK(SendInput(5100, moves, sizeof *moves) == 5100, "SendInput");
    cmd("report 1 01808080800000280000");
    CHECK(reader_idle(), "the reader still works");
    BOOL pressed = FALSE;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
        struct got g; g.n = sizeof g.b;
        if (m.message == WM_INPUT && GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, g.b, &g.n, sizeof(RAWINPUTHEADER)) != (UINT)-1) pressed |= block_is(&g, sony, cross, 10);
    }
    CHECK(pressed, "the button is lost");
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    dir = argc > 2 ? argv[2] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(what, "hid")) test_hid();
    else if (!strcmp(what, "evdev")) test_evdev();
    else if (!strcmp(what, "late")) test_late();
    else if (!strcmp(what, "flood")) test_flood();
    else return 2;
    cmd("quit");
    printf(fails ? "%d FAILED\n" : "TEST_PADS_RAW_1440 OK\n", fails);
    return fails != 0;
}
