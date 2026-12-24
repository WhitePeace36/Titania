/* A controller that comes, goes or comes back while a program runs (HPL-1, 2, 3, 8, 10, CTL-119, CTRL-1440-8).
 * Microsoft, "Registering for device notification" and RegisterDeviceNotification: "Any application with a top-level window can receive
 * basic notifications by processing the WM_DEVICECHANGE message"; DBT_DEVNODES_CHANGED has lParam 0. Message-only windows get no
 * broadcasts ("Window Features"). No recording of Windows has a controller.
 *
 * usage: test_hotplug_1440.exe pads|hid|uevents|disk DIR   (tests/fake_dinput.py DIR, TITANIA_INPUT_DIR=DIR/input, TITANIA_HID_ROOT=DIR/hid) */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <dbt.h>
#include <hidsdi.h>
#include <setupapi.h>
#include <xinput.h>
#include <stdio.h>
#include <string.h>
#include "thread_wakes.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (error %lu)\n", GetLastError()); } } while (0)
static const GUID hid_guid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };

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
    CHECK(GetFileAttributesA(host("/cmd")) == INVALID_FILE_ATTRIBUTES, "not done: %s", line);
}

/* ---- what a window gets: N nodes changed, + arrival, - removal */
struct log { char order[64]; int n, nodes; char path[512]; };
static struct log plain, reg, msg_only;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    struct log *l = (struct log *)GetWindowLongPtrA(h, GWLP_USERDATA);
    if (m == WM_DEVICECHANGE && l) {
        char c = wp == DBT_DEVNODES_CHANGED ? 'N' : wp == DBT_DEVICEARRIVAL ? '+' : wp == DBT_DEVICEREMOVECOMPLETE ? '-' : '?';
        if (c == 'N') { l->nodes++; CHECK(!lp, "lParam"); }
        else if (l->n < 63) l->order[l->n++] = c;
        if ((c == '+' || c == '-') && ((DEV_BROADCAST_HDR *)lp)->dbch_devicetype == DBT_DEVTYP_DEVICEINTERFACE)
            snprintf(l->path, sizeof l->path, "%s", ((DEV_BROADCAST_DEVICEINTERFACE_A *)lp)->dbcc_name);
        return TRUE;
    }
    return DefWindowProcA(h, m, wp, lp);
}
static HWND window(struct log *l, HWND parent)
{
    static ATOM a;
    WNDCLASSA wc = { 0, proc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "hotplug" };
    if (!a) a = RegisterClassA(&wc);
    HWND w = CreateWindowExA(0, "hotplug", "w", WS_OVERLAPPEDWINDOW, 0, 0, 200, 100, parent, NULL, wc.hInstance, NULL);
    SetWindowLongPtrA(w, GWLP_USERDATA, (LONG_PTR)l);
    return w;
}
static HDEVNOTIFY want_hid(HWND w)
{
    DEV_BROADCAST_DEVICEINTERFACE_A f = { sizeof f, DBT_DEVTYP_DEVICEINTERFACE, 0, hid_guid, { 0 } };
    HDEVNOTIFY h = RegisterDeviceNotificationA(w, &f, DEVICE_NOTIFY_WINDOW_HANDLE);
    CHECK(h, "register");
    return h;
}
static void pump_for(DWORD ms)
{
    MSG m;
    for (DWORD end = GetTickCount() + ms; ; ) {
        while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);
        LONG left = (LONG)(end - GetTickCount());
        if (left <= 0) return;
        MsgWaitForMultipleObjects(0, NULL, FALSE, (DWORD)left, QS_ALLINPUT);
    }
}
static void reset(void) { memset(&plain, 0, sizeof plain); memset(&reg, 0, sizeof reg); }
static void started(void)                    /* what was there before the program is no change */
{
    pump_for(100);
    CHECK(!plain.nodes && !plain.n && !reg.nodes && !reg.n, "at the start: %d \"%s\", %d \"%s\"", plain.nodes, plain.order, reg.nodes, reg.order);
    reset();
}
/* the registered window gets `order`, the plain one a single DBT_DEVNODES_CHANGED; then nothing follows (a burst is over after 250 ms) */
static void expect(int line, const char *what, const char *order)
{
    for (int t = 0; t < 40 && !(plain.nodes && reg.n >= (int)strlen(order)); t++) pump_for(25);
    pump_for(300);
    if (strcmp(reg.order, order)) { fails++; printf("FAIL line %d: %s: the registered window got \"%s\", not \"%s\"\n", line, what, reg.order, order); }
    if (plain.nodes != 1 || plain.n) { fails++; printf("FAIL line %d: %s: the plain window got %d DBT_DEVNODES_CHANGED and \"%s\"\n", line, what, plain.nodes, plain.order); }
}
#define EXPECT(what, order) expect(__LINE__, what, order)

/* ---- the HID interfaces SetupDi lists; the one that contains `part` */
static char found[512];
static int listed(const char *part)
{
    int n = 0;
    HDEVINFO s = SetupDiGetClassDevsA(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    SP_DEVICE_INTERFACE_DATA d = { sizeof d };
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(s, NULL, &hid_guid, i, &d); i++) {
        union { SP_DEVICE_INTERFACE_DETAIL_DATA_A d; char b[600]; } u;
        u.d.cbSize = sizeof u.d;
        if (!SetupDiGetDeviceInterfaceDetailA(s, &d, &u.d, sizeof u, NULL, NULL)) { CHECK(0, "detail"); continue; }
        _strupr(u.d.DevicePath);             /* SetupDi gives small letters, the notification does not */
        if (strstr(u.d.DevicePath, part)) { n++; snprintf(found, sizeof found, "%s", u.d.DevicePath); }
    }
    SetupDiDestroyDeviceInfoList(s);
    return n;
}
static BOOL xinput(DWORD want) { XINPUT_STATE s; for (int t = 0; t < 200; t++) { if (XInputGetState(0, &s) == want) return TRUE; Sleep(5); } return FALSE; }

static HANDLE hung_ready, hung_end;
static DWORD WINAPI hung_window(void *arg)   /* a window that wants the messages and never takes one */
{
    (void)arg;
    want_hid(window(NULL, NULL));
    SetEvent(hung_ready);
    WaitForSingleObject(hung_end, INFINITE);
    return 0;
}

static void test_pads(void)
{
    const DWORD pid = linux_id(GetCurrentProcessId());
    cmd("plug event1 xbox");                 /* is there before anybody asks: never an arrival */
    window(&plain, NULL);
    HWND b = window(&reg, NULL);
    window(&msg_only, HWND_MESSAGE);
    CHECK(xinput(0), "pad 0");
    want_hid(b);
    CHECK(listed("IG_") == 1, "%d", listed("IG_"));
    started();

    cmd("plug event2 gaspad");
    EXPECT("an event-only pad comes", "+");
    CHECK(strstr(reg.path, "VID_045E&PID_0B13&IG_00"), "%s", reg.path);
    CHECK(listed("VID_045E&PID_0B13&IG_00") == 1 && !_stricmp(found, reg.path), "%s, %s", found, reg.path);
    HANDLE h = CreateFileA(reg.path, 0, 3, NULL, OPEN_EXISTING, 0, NULL);
    HIDD_ATTRIBUTES at = { sizeof at };
    PHIDP_PREPARSED_DATA pp = NULL;
    HIDP_CAPS caps = { 0 };
    CHECK(h != INVALID_HANDLE_VALUE && HidD_GetAttributes(h, &at) && at.VendorID == 0x045E && at.ProductID == 0x0B13, "%04x:%04x", at.VendorID, at.ProductID);
    CHECK(HidD_GetPreparsedData(h, &pp) && HidP_GetCaps(pp, &caps) == HIDP_STATUS_SUCCESS && caps.UsagePage == 1 && caps.Usage == 5, "%d:%d", caps.UsagePage, caps.Usage);
    if (pp) HidD_FreePreparsedData(pp);
    CloseHandle(h);
    /* the name raw input has for it is the same device */
    RAWINPUTDEVICELIST l[32]; UINT n = 32; char name[512] = ""; int same = 0;
    n = GetRawInputDeviceList(l, &n, sizeof *l);
    for (UINT i = 0; i < n && n != (UINT)-1; i++) {
        UINT k = sizeof name;
        if (l[i].dwType == RIM_TYPEHID && GetRawInputDeviceInfoA(l[i].hDevice, RIDI_DEVICENAME, name, &k) != (UINT)-1) same += !_stricmp(name, reg.path);
    }
    CHECK(same == 1, "raw input's name");

    reset();
    cmd("unplug event2");
    EXPECT("it goes", "-");
    CHECK(!listed("PID_0B13"), "still listed: %s", found);
    CHECK(CreateFileA(reg.path, 0, 3, NULL, OPEN_EXISTING, 0, NULL) == INVALID_HANDLE_VALUE && GetLastError() == ERROR_FILE_NOT_FOUND, "a pad that went");

    /* HPL-3, CTL-119: gone and back before anybody has looked */
    reset();
    cmd("replug event1 xbox %lu", pid);
    EXPECT("a pad goes and is back at once", "-+");
    CHECK(xinput(0), "CTL-119: XInput lost the pad");
    /* CTRL-1440-8: another pad with its name; first the old one is there for certain, whatever the row above did */
    cmd("unplug event1");
    CHECK(xinput(ERROR_DEVICE_NOT_CONNECTED), "unplugged");
    cmd("plug event1 xbox");
    CHECK(xinput(0), "plugged");
    pump_for(400);
    reset();
    cmd("replug event1 gaspad %lu", pid);
    EXPECT("another pad takes the node", "-+");
    CHECK(strstr(reg.path, "PID_0B13"), "%s", reg.path);
    CHECK(xinput(0), "CTRL-1440-8: XInput has no pad");

    /* a window that hangs does not hold up the others */
    DWORD tid;
    hung_ready = CreateEventA(NULL, FALSE, FALSE, NULL); hung_end = CreateEventA(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, hung_window, NULL, 0, &tid);
    WaitForSingleObject(hung_ready, 5000);
    reset();
    DWORD t0 = GetTickCount();
    cmd("unplug event1");
    while (!plain.nodes && GetTickCount() - t0 < 1500) pump_for(5);
    CHECK(plain.nodes == 1 && GetTickCount() - t0 < 1500, "%d after %lu ms", plain.nodes, GetTickCount() - t0);
    CHECK(xinput(ERROR_DEVICE_NOT_CONNECTED), "the pad is there still");
    SetEvent(hung_end);
    WaitForSingleObject(t, 5000);
    pump_for(300);
    CHECK(!msg_only.nodes && !msg_only.n, "a message-only window got a broadcast");
    int wakes = thread_wakes_most(300);
    printf("the most wake-ups of a thread in 300 ms: %d\n", wakes);
    CHECK(wakes >= 0 && wakes <= 1, "%d", wakes);
}

static void test_hid(void)                   /* pads with a hidraw node; nobody has asked for XInput */
{
    const DWORD pid = linux_id(GetCurrentProcessId());
    window(&plain, NULL);
    want_hid(window(&reg, NULL));
    started();
    cmd("hidpad 5 sony");
    EXPECT("a HID pad with two collections comes", "++");
    CHECK(strstr(reg.path, "VID_054C&PID_0CE6"), "%s", reg.path);
    HANDLE h = CreateFileA(reg.path, GENERIC_READ, 3, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "%s", reg.path);
    reset();
    cmd("rehid 5 sony %lu", pid);
    EXPECT("it goes and is back at once", "--++");
    CloseHandle(h);
    reset();
    cmd("mode 5 666");                       /* udev lets the user open it: look again, but nothing has arrived */
    EXPECT("its permissions change", "");
    reset();
    cmd("unhid 5");
    EXPECT("it goes", "--");
    reset();
    cmd("nodes 5");                          /* DVR-1: one plug, 20 changes over 200 ms */
    EXPECT("a device with five nodes comes", "");
}

static void test_uevents(void)               /* no inotify instance is left when the watcher starts */
{
    window(&plain, NULL);
    want_hid(window(&reg, NULL));
    started();
    cmd("hidpad 5 stick");
    cmd("uevent hidraw");
    EXPECT("without inotify", "+");
    reset();
    cmd("instances 100");
    cmd("unhid 5");
    cmd("uevent hidraw");
    EXPECT("without inotify, gone", "-");
    reset();
    cmd("hidpad 5 stick");                   /* no kernel event: inotify is back */
    EXPECT("with inotify again", "+");
}

static void put(const char *path, const char *text)
{
    HANDLE f = CreateFileA(path, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, text, (DWORD)strlen(text), &w, NULL), "%s", path);
    CloseHandle(f);
}
static void test_disk(void)                  /* HPL-10: DIR/sys/dev/block/8:33 leads to a USB disk, 8:49 to another one (TITANIA_FP_ROOT=DIR) */
{
    BOOL (WINAPI *mounts)(const char *) = (void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaDevNotifyTestMount");
    char unix_path[MAX_PATH], list[1024];
    snprintf(unix_path, sizeof unix_path, "%s/mountinfo", dir);
    window(&plain, NULL);
    const char *root = "20 1 8:1 / / rw - ext4 /dev/root rw\n";
    put(host("/mountinfo"), root);
    CHECK(mounts && mounts(NULL) && mounts(unix_path), "hook");
    struct { const char *line; const char *order; } t[] = {
        { "99 20 8:33 / /run/media/u/Disk rw - ext4 /dev/mapped rw\n", "+" },
        { "99 20 8:33 / /media/Disk rw - xfs /dev/mapped rw\n", "+" },
        { "99 20 8:33 / /mnt/dock rw - ext4 /dev/mapped rw\n", "" },            /* mounted by the user himself */
        { "99 20 8:33 / /run/mediator rw - ext4 /dev/mapped rw\n", "" },
        { "99 20 8:49 / /run/media/u/Inner rw - ext4 /dev/mapped rw\n", "" },   /* a disk inside the PC */
    };
    for (int i = 0; i < 5; i++) {
        memset(&plain, 0, sizeof plain);
        snprintf(list, sizeof list, "%s%s", root, t[i].line);
        put(host("/mountinfo"), list);
        mounts(unix_path); pump_for(10);
        CHECK(!strcmp(plain.order, t[i].order), "%d: \"%s\"", i, plain.order);
        put(host("/mountinfo"), root);
        mounts(unix_path); pump_for(10);
    }
    mounts(NULL);
}

int main(int argc, char **argv)
{
    if (argc < 3) return 2;
    setvbuf(stdout, NULL, _IONBF, 0);
    dir = argv[2];
    if (!strcmp(argv[1], "pads")) test_pads();
    else if (!strcmp(argv[1], "hid")) test_hid();
    else if (!strcmp(argv[1], "uevents")) test_uevents();
    else if (!strcmp(argv[1], "disk")) test_disk();
    else return 2;
    if (strcmp(argv[1], "disk")) cmd("quit");
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("TEST_HOTPLUG_1440 OK\n");
    return 0;
}
