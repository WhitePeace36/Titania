/*
 * Hunt-13 Wave 2B regression test: Gaming Input, Gamepads & Proton
 *   H13A-1  [P0] src/hid.cpp: tt_hid_refresh seen.resize(devs.size()) after re-locking devs_lock vs tt_hid_pads
 *   H13A-3  [FP] src/user32_input.cpp: Win11 26100 parity (ce4c553a2/sweep131): GetKeyboardState reads sync_keys without pulling key_async_seq until GetKeyState syncs
 *   H13A-4  [P1] src/proton.cpp: tt_proton_search under TITANIA_SERVICES_ENV must not overwrite system32
 *   H13A-6  [P1] src/wgi_ff.cpp: off-lock FFB getters, AsyncOp self-pin/h-pin/AppCall/UnwindUndo, get_Completed probe
 *   H13A-7  [P1] src/user32_rawinput.cpp + src/user32_events.cpp: seqlock GetRawInputData fast path & invalidation
 *   H13A-9  [P2] src/xinput.cpp: XInputGetKeystroke held-button repeat deadline & early key-up
 *   H13A-13 [P2] src/user32_rawinput.cpp: RIDEV_PAGEONLY | RIDEV_DEVNOTIFY initial GIDC_ARRIVAL respecting RIDEV_EXCLUDE
 *
 * Usage:
 *   test_h13_w2b_input_1440.exe core <dir>     (fake_dinput.py <dir>; TITANIA_INPUT_DIR=<dir>/input, TITANIA_HID_ROOT=<dir>/hid)
 *   test_h13_w2b_input_1440.exe proton <pfx>   (TITANIA_SERVICES_ENV=1, TITANIA_BUNDLED=0, TITANIA_PROTON=<dir>/proton)
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#define WIDL_using_Windows_Foundation_Numerics
#define WIDL_using_Windows_Gaming_Input
#define WIDL_using_Windows_Gaming_Input_ForceFeedback
#include <windows.h>
#include <initguid.h>
#include <hidsdi.h>
#include <setupapi.h>
#include <xinput.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.gaming.input.h>
#include <windows.gaming.input.forcefeedback.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef GIDC_ARRIVAL
#define GIDC_ARRIVAL 1
#endif
#ifndef WM_INPUT_DEVICE_CHANGE
#define WM_INPUT_DEVICE_CHANGE 0x00FE
#endif
#ifndef XINPUT_KEYSTROKE_KEYDOWN
#define XINPUT_KEYSTROKE_KEYDOWN 0x0001
#define XINPUT_KEYSTROKE_KEYUP   0x0002
#define XINPUT_KEYSTROKE_REPEAT  0x0004
#endif
#ifndef VK_PAD_A
#define VK_PAD_A 0x5800
#endif

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); fails++; \
    printf("FAIL line %d: %s (err=%lu) ", __LINE__, #c, (unsigned long)e_); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static const GUID hid_guid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };

/* ------------------------------------------------------------------ fake_dinput.py control */
static const char *g_dir;

static void host_path(char *out, size_t n, const char *base, const char *rel)
{
    snprintf(out, n, "Z:%s%s", base, rel);
    for (char *q = out; *q; q++) if (*q == '/') *q = '\\';
}

static void fake_cmd(const char *fmt, ...)
{
    char line[256], cmdp[MAX_PATH];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof line - 3, fmt, ap);
    va_end(ap);
    strcpy(line + n, " .");
    host_path(cmdp, sizeof cmdp, g_dir, "/cmd");
    HANDLE f = CreateFileA(cmdp, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, line, (DWORD)strlen(line), &w, NULL), "cmd %s", line);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    for (int t = 0; t < 3000 && GetFileAttributesA(cmdp) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
    CHECK(GetFileAttributesA(cmdp) == INVALID_FILE_ATTRIBUTES, "cmd timeout: %s", line);
}

/* ------------------------------------------------------------------ RawInput window state */
static int g_wm_input, g_wm_keydown, g_wm_keyup;
static int g_devchg_n;
static WPARAM g_devchg_wp[64];
static HANDLE g_devchg_h[64];
static int g_raw_read_ok, g_raw_read_bad, g_raw_mouse_seen, g_raw_kbd_seen;
static int g_read_in_wndproc;

static void reset_wnd(void)
{
    g_wm_input = g_wm_keydown = g_wm_keyup = 0;
    g_devchg_n = 0;
    g_raw_read_ok = g_raw_read_bad = g_raw_mouse_seen = g_raw_kbd_seen = 0;
}

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT) {
        g_wm_input++;
        if (g_read_in_wndproc) {
            RAWINPUTHEADER hdr;
            UINT hsz = sizeof hdr;
            UINT r1 = GetRawInputData((HRAWINPUT)lp, RID_HEADER, &hdr, &hsz, sizeof(RAWINPUTHEADER));
            BYTE buf[128];
            UINT dsz = sizeof buf;
            UINT r2 = GetRawInputData((HRAWINPUT)lp, RID_INPUT, buf, &dsz, sizeof(RAWINPUTHEADER));
            RAWINPUT *ri = (RAWINPUT *)buf;
            if (r1 == sizeof(RAWINPUTHEADER) && r2 >= sizeof(RAWINPUTHEADER) &&
                hdr.dwType == ri->header.dwType && hdr.dwSize == r2 && ri->header.dwSize == r2) {
                g_raw_read_ok++;
                if (ri->header.dwType == RIM_TYPEMOUSE) g_raw_mouse_seen++;
                else if (ri->header.dwType == RIM_TYPEKEYBOARD) g_raw_kbd_seen++;
            } else {
                g_raw_read_bad++;
            }
        }
        return 0;
    }
    if (m == WM_KEYDOWN || m == WM_SYSKEYDOWN) g_wm_keydown++;
    if (m == WM_KEYUP || m == WM_SYSKEYUP) g_wm_keyup++;
    if (m == WM_INPUT_DEVICE_CHANGE && g_devchg_n < 64) {
        g_devchg_wp[g_devchg_n] = wp;
        g_devchg_h[g_devchg_n] = (HANDLE)lp;
        g_devchg_n++;
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void pump_msgs(void)
{
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}

/* ------------------------------------------------------------------ H13A-3: GetKeyboardState */
static void test_h13a_3_get_keyboard_state(HWND hwnd)
{
    RAWINPUTDEVICE kreg = { 1, 6, RIDEV_NOLEGACY | RIDEV_INPUTSINK, hwnd };
    RAWINPUTDEVICE krem = { 1, 6, RIDEV_REMOVE, NULL };
    BYTE ks[256];
    INPUT down[2], up[2];
    memset(down, 0, sizeof down);
    memset(up, 0, sizeof up);

    down[0].type = INPUT_KEYBOARD; down[0].ki.wVk = VK_LSHIFT; down[0].ki.wScan = 0x2A;
    down[1].type = INPUT_KEYBOARD; down[1].ki.wVk = 'A';       down[1].ki.wScan = 0x1E;
    up[0].type   = INPUT_KEYBOARD; up[0].ki.wVk   = 'A';       up[0].ki.wScan   = 0x1E; up[0].ki.dwFlags = KEYEVENTF_KEYUP;
    up[1].type   = INPUT_KEYBOARD; up[1].ki.wVk   = VK_LSHIFT; up[1].ki.wScan   = 0x2A; up[1].ki.dwFlags = KEYEVENTF_KEYUP;

    pump_msgs();
    reset_wnd();
    CHECK(RegisterRawInputDevices(&kreg, 1, sizeof kreg), "H13A-3 reg RIDEV_NOLEGACY");
    CHECK(SendInput(2, down, sizeof down[0]) == 2, "H13A-3 SendInput down");
    pump_msgs();
    CHECK(g_wm_input >= 2 && g_wm_keydown == 0, "H13A-3 nolegacy wm_input=%d keydown=%d", g_wm_input, g_wm_keydown);

    /* Win11 26100 (sweep131 / ce4c553a2): GetKeyboardState must NOT pull async state before GetKeyState syncs it */
    memset(ks, 0, sizeof ks);
    CHECK(GetKeyboardState(ks), "H13A-3 GetKeyboardState pre-sync");
    CHECK((ks['A'] & 0x80) == 0, "H13A-3 pre-sync ks['A']=0x%02x (expected 0 on Win11)", ks['A']);
    CHECK((GetKeyState('A') & 0x8000) != 0, "H13A-3 GetKeyState('A') down");
    CHECK((GetKeyState(VK_LSHIFT) & 0x8000) != 0, "H13A-3 GetKeyState(VK_LSHIFT) down");
    CHECK(GetKeyboardState(ks), "H13A-3 GetKeyboardState post-sync");
    CHECK((ks['A'] & 0x80) != 0, "H13A-3 post-sync ks['A']=0x%02x", ks['A']);
    CHECK((ks[VK_LSHIFT] & 0x80) != 0, "H13A-3 post-sync ks[VK_LSHIFT]=0x%02x", ks[VK_LSHIFT]);

    CHECK(SendInput(2, up, sizeof up[0]) == 2, "H13A-3 SendInput up");
    pump_msgs();
    CHECK((GetKeyState('A') & 0x8000) == 0, "H13A-3 GetKeyState('A') up");
    CHECK((GetKeyState(VK_LSHIFT) & 0x8000) == 0, "H13A-3 GetKeyState(VK_LSHIFT) up");
    CHECK(GetKeyboardState(ks), "H13A-3 GetKeyboardState up");
    CHECK((ks['A'] & 0x80) == 0, "H13A-3 ks['A'] still down=0x%02x", ks['A']);
    CHECK((ks[VK_LSHIFT] & 0x80) == 0, "H13A-3 ks[VK_LSHIFT] still down=0x%02x", ks[VK_LSHIFT]);

    CHECK(RegisterRawInputDevices(&krem, 1, sizeof krem), "H13A-3 unreg");
}

/* ------------------------------------------------------------------ H13A-13: RIDEV_PAGEONLY | RIDEV_DEVNOTIFY */
static void count_arrivals(int *n_mouse, int *n_kbd, int *n_hid)
{
    *n_mouse = *n_kbd = *n_hid = 0;
    for (int i = 0; i < g_devchg_n; i++) {
        CHECK(g_devchg_wp[i] == GIDC_ARRIVAL, "H13A-13 wp=%u", (unsigned)g_devchg_wp[i]);
        RID_DEVICE_INFO info;
        UINT sz = sizeof info;
        memset(&info, 0, sizeof info);
        info.cbSize = sizeof info;
        UINT r = GetRawInputDeviceInfoW(g_devchg_h[i], RIDI_DEVICEINFO, &info, &sz);
        CHECK(r == sizeof info, "H13A-13 GetRawInputDeviceInfoW h=%p r=%u", g_devchg_h[i], r);
        if (r == sizeof info) {
            if (info.dwType == RIM_TYPEMOUSE) (*n_mouse)++;
            else if (info.dwType == RIM_TYPEKEYBOARD) (*n_kbd)++;
            else if (info.dwType == RIM_TYPEHID) (*n_hid)++;
        }
    }
}

static void test_h13a_13_pageonly_devnotify(HWND hwnd)
{
    int nm = 0, nk = 0, nh = 0;
    RAWINPUTDEVICE page_on = { 1, 0, RIDEV_PAGEONLY | RIDEV_DEVNOTIFY, hwnd };
    RAWINPUTDEVICE page_off = { 1, 0, RIDEV_REMOVE, NULL };
    RAWINPUTDEVICE excl_mouse[2] = {
        { 1, 0, RIDEV_PAGEONLY | RIDEV_DEVNOTIFY, hwnd },
        { 1, 2, RIDEV_EXCLUDE, NULL }
    };
    RAWINPUTDEVICE rem_both[2] = {
        { 1, 2, RIDEV_REMOVE, NULL },
        { 1, 0, RIDEV_REMOVE, NULL }
    };
    RAWINPUTDEVICE page_plus_mouse[2] = {
        { 1, 0, RIDEV_PAGEONLY | RIDEV_DEVNOTIFY, hwnd },
        { 1, 2, RIDEV_DEVNOTIFY, hwnd }
    };

    /* Case A: PAGEONLY | DEVNOTIFY notifies mouse + keyboard + present gamepad */
    pump_msgs();
    reset_wnd();
    CHECK(RegisterRawInputDevices(&page_on, 1, sizeof page_on), "H13A-13A reg");
    pump_msgs();
    count_arrivals(&nm, &nk, &nh);
    CHECK(nm == 1 && nk == 1 && nh >= 1, "H13A-13A mouse=%d kbd=%d hid=%d", nm, nk, nh);
    CHECK(RegisterRawInputDevices(&page_off, 1, sizeof page_off), "H13A-13A unreg");

    /* Case B: PAGEONLY | DEVNOTIFY + RIDEV_EXCLUDE(mouse) excludes mouse */
    pump_msgs();
    reset_wnd();
    CHECK(RegisterRawInputDevices(excl_mouse, 2, sizeof excl_mouse[0]), "H13A-13B reg");
    pump_msgs();
    count_arrivals(&nm, &nk, &nh);
    CHECK(nm == 0 && nk == 1 && nh >= 1, "H13A-13B mouse=%d kbd=%d hid=%d", nm, nk, nh);
    CHECK(RegisterRawInputDevices(rem_both, 2, sizeof rem_both[0]), "H13A-13B unreg");

    /* Case C: PAGEONLY | DEVNOTIFY + explicit mouse DEVNOTIFY emits mouse once (no dup) */
    pump_msgs();
    reset_wnd();
    CHECK(RegisterRawInputDevices(page_plus_mouse, 2, sizeof page_plus_mouse[0]), "H13A-13C reg");
    pump_msgs();
    count_arrivals(&nm, &nk, &nh);
    CHECK(nm == 1 && nk == 1 && nh >= 1, "H13A-13C mouse=%d kbd=%d hid=%d", nm, nk, nh);
    CHECK(RegisterRawInputDevices(rem_both, 2, sizeof rem_both[0]), "H13A-13C unreg");
}

/* ------------------------------------------------------------------ H13A-7: GetRawInputData fast path */
static volatile LONG g_ri_stop;
static DWORD WINAPI ri_sender_thread(void *arg)
{
    (void)arg;
    INPUT in;
    memset(&in, 0, sizeof in);
    in.type = INPUT_MOUSE;
    in.mi.dwFlags = MOUSEEVENTF_MOVE;
    in.mi.dx = 1;
    in.mi.dy = -1;
    for (int i = 0; i < 150 && !InterlockedCompareExchange(&g_ri_stop, 0, 0); i++) {
        SendInput(1, &in, sizeof in);
        if ((i & 15) == 15) Sleep(0);
    }
    return 0;
}

static void test_h13a_7_rawinput_data(HWND hwnd)
{
    RAWINPUTDEVICE r[2] = {
        { 1, 2, RIDEV_INPUTSINK, hwnd },
        { 1, 6, RIDEV_INPUTSINK, hwnd }
    };
    RAWINPUTDEVICE rem[2] = {
        { 1, 2, RIDEV_REMOVE, NULL },
        { 1, 6, RIDEV_REMOVE, NULL }
    };
    pump_msgs();
    reset_wnd();
    g_read_in_wndproc = 1;
    CHECK(RegisterRawInputDevices(r, 2, sizeof r[0]), "H13A-7 reg");

    /* Concurrent mouse SendInput + GetRawInputData (seqlock writer vs reader stress) */
    InterlockedExchange(&g_ri_stop, 0);
    HANDLE th = CreateThread(NULL, 0, ri_sender_thread, NULL, 0, NULL);
    CHECK(th != NULL, "H13A-7 CreateThread");
    INPUT kin[2];
    memset(kin, 0, sizeof kin);
    kin[0].type = INPUT_KEYBOARD; kin[0].ki.wVk = 'B'; kin[0].ki.wScan = 0x30;
    kin[1].type = INPUT_KEYBOARD; kin[1].ki.wVk = 'B'; kin[1].ki.wScan = 0x30; kin[1].ki.dwFlags = KEYEVENTF_KEYUP;
    SendInput(2, kin, sizeof kin[0]);
    for (int i = 0; i < 40; i++) {
        pump_msgs();
        if (WaitForSingleObject(th, 5) == WAIT_OBJECT_0) break;
    }
    InterlockedExchange(&g_ri_stop, 1);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    pump_msgs();
    CHECK(g_raw_read_ok >= 20 && g_raw_read_bad == 0 && g_raw_mouse_seen >= 10 && g_raw_kbd_seen >= 2,
          "H13A-7 ok=%d bad=%d mouse=%d kbd=%d", g_raw_read_ok, g_raw_read_bad, g_raw_mouse_seen, g_raw_kbd_seen);

    /* GetRawInputBuffer drains & invalidates handle so GetRawInputData rejects it */
    g_read_in_wndproc = 0;
    INPUT m = { 0 };
    m.type = INPUT_MOUSE; m.mi.dwFlags = MOUSEEVENTF_MOVE; m.mi.dx = 3;
    SendInput(1, &m, sizeof m);
    MSG msg;
    HRAWINPUT stale_h = NULL;
    if (PeekMessageW(&msg, hwnd, WM_INPUT, WM_INPUT, PM_NOREMOVE)) stale_h = (HRAWINPUT)msg.lParam;
    CHECK(stale_h != NULL, "H13A-7 peek WM_INPUT");
    BYTE rib[256];
    UINT rsz = sizeof rib;
    UINT cnt = GetRawInputBuffer((PRAWINPUT)rib, &rsz, sizeof(RAWINPUTHEADER));
    CHECK(cnt >= 1, "H13A-7 GetRawInputBuffer cnt=%u", cnt);
    if (stale_h) {
        BYTE tmp[64];
        UINT tsz = sizeof tmp;
        SetLastError(0);
        UINT rr = GetRawInputData(stale_h, RID_INPUT, tmp, &tsz, sizeof(RAWINPUTHEADER));
        CHECK(rr == (UINT)-1 && GetLastError() == ERROR_INVALID_HANDLE, "H13A-7 stale rr=%u err=%lu", rr, (unsigned long)GetLastError());
    }
    CHECK(RegisterRawInputDevices(rem, 2, sizeof rem[0]), "H13A-7 unreg");
}

/* ------------------------------------------------------------------ H13A-9: XInputGetKeystroke */
static void test_h13a_9_xinput_keystroke(void)
{
    XINPUT_KEYSTROKE ks;
    while (XInputGetKeystroke(0, 0, &ks) == ERROR_SUCCESS) {}

    /* Press and hold BTN_SOUTH (0x130 -> VK_PAD_A) */
    fake_cmd("event event0 1 304 1");
    DWORD got = ERROR_EMPTY;
    for (int t = 0; t < 100 && got != ERROR_SUCCESS; t++) {
        got = XInputGetKeystroke(0, 0, &ks);
        if (got != ERROR_SUCCESS) Sleep(5);
    }
    CHECK(got == ERROR_SUCCESS && ks.VirtualKey == VK_PAD_A && ks.Flags == XINPUT_KEYSTROKE_KEYDOWN,
          "H13A-9 down r=%lu vk=0x%x fl=0x%x", (unsigned long)got, ks.VirtualKey, ks.Flags);

    /* Tight polls during the 400 ms repeat delay must return ERROR_EMPTY (lockless due path) */
    for (int i = 0; i < 64; i++) {
        DWORD r = XInputGetKeystroke(0, 0, &ks);
        CHECK(r == ERROR_EMPTY, "H13A-9 early poll %d r=%lu", i, (unsigned long)r);
    }
    CHECK(XInputGetKeystroke(XUSER_INDEX_ANY, 0, &ks) == ERROR_EMPTY, "H13A-9 early ANY");

    /* Wait for initial repeat (~400 ms) */
    DWORD t0 = GetTickCount();
    got = ERROR_EMPTY;
    while (GetTickCount() - t0 < 800) {
        got = XInputGetKeystroke(0, 0, &ks);
        if (got == ERROR_SUCCESS) break;
        Sleep(10);
    }
    CHECK(got == ERROR_SUCCESS && ks.VirtualKey == VK_PAD_A &&
          ks.Flags == (XINPUT_KEYSTROKE_KEYDOWN | XINPUT_KEYSTROKE_REPEAT),
          "H13A-9 rep1 r=%lu vk=0x%x fl=0x%x dt=%lu", (unsigned long)got, ks.VirtualKey, ks.Flags, (unsigned long)(GetTickCount() - t0));

    /* Immediate poll right after repeat must return ERROR_EMPTY */
    CHECK(XInputGetKeystroke(0, 0, &ks) == ERROR_EMPTY, "H13A-9 post-rep1 empty");

    /* Wait for second repeat (~100 ms) */
    t0 = GetTickCount();
    got = ERROR_EMPTY;
    while (GetTickCount() - t0 < 400) {
        got = XInputGetKeystroke(XUSER_INDEX_ANY, 0, &ks);
        if (got == ERROR_SUCCESS) break;
        Sleep(10);
    }
    CHECK(got == ERROR_SUCCESS && ks.VirtualKey == VK_PAD_A &&
          ks.Flags == (XINPUT_KEYSTROKE_KEYDOWN | XINPUT_KEYSTROKE_REPEAT),
          "H13A-9 rep2 r=%lu vk=0x%x fl=0x%x", (unsigned long)got, ks.VirtualKey, ks.Flags);

    /* Release before next 100 ms repeat expires: keyq pushes KEYUP and sets due=0 immediately */
    fake_cmd("event event0 1 304 0");
    t0 = GetTickCount();
    got = ERROR_EMPTY;
    while (GetTickCount() - t0 < 500) {
        got = XInputGetKeystroke(XUSER_INDEX_ANY, 0, &ks);
        if (got == ERROR_SUCCESS && ks.Flags == XINPUT_KEYSTROKE_KEYUP) break;
        Sleep(5);
    }
    CHECK(got == ERROR_SUCCESS && ks.VirtualKey == VK_PAD_A && ks.Flags == XINPUT_KEYSTROKE_KEYUP,
          "H13A-9 up r=%lu vk=0x%x fl=0x%x", (unsigned long)got, ks.VirtualKey, ks.Flags);
    CHECK(XInputGetKeystroke(0, 0, &ks) == ERROR_EMPTY, "H13A-9 final empty");
}

/* ------------------------------------------------------------------ H13A-6: wgi_ff */
static BYTE *g_flip_page;
static volatile LONG g_flip_stop;
static volatile LONG g_veh_unwind_armed;
static jmp_buf g_veh_jb;

static LONG CALLBACK h13a6_veh(EXCEPTION_POINTERS *ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == EXCEPTION_ACCESS_VIOLATION && g_flip_page) {
        ULONG_PTR addr = ep->ExceptionRecord->ExceptionInformation[1];
        if (addr >= (ULONG_PTR)g_flip_page && addr < (ULONG_PTR)g_flip_page + 4096) {
            DWORD old = 0;
            VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
            return EXCEPTION_CONTINUE_EXECUTION;
        }
    }
    if (code == 0xE0001337u && InterlockedCompareExchange(&g_veh_unwind_armed, 0, 1) == 1) {
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI flip_prot_thread(void *arg)
{
    (void)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&g_flip_stop, 0, 0)) {
        VirtualProtect(g_flip_page, 4096, PAGE_READONLY, &old);
        VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
    }
    return 0;
}

typedef struct {
    IAsyncOperationCompletedHandler_boolean iface;
    LONG refs;
    int mode; /* 0=normal, 1=self-release op, 2=RaiseException */
    int calls;
    ULONG op_rc_after_rel;
    LONG h_refs_in_invoke;
    boolean res_in_invoke;
} BoolHandler;

static HRESULT WINAPI bh_qi(IAsyncOperationCompletedHandler_boolean *This, REFIID iid, void **out)
{
    (void)iid;
    *out = This;
    IAsyncOperationCompletedHandler_boolean_AddRef(This);
    return S_OK;
}
static ULONG WINAPI bh_addref(IAsyncOperationCompletedHandler_boolean *This)
{
    return (ULONG)InterlockedIncrement(&((BoolHandler *)This)->refs);
}
static ULONG WINAPI bh_release(IAsyncOperationCompletedHandler_boolean *This)
{
    return (ULONG)InterlockedDecrement(&((BoolHandler *)This)->refs);
}
static HRESULT WINAPI bh_invoke(IAsyncOperationCompletedHandler_boolean *This, IAsyncOperation_boolean *op, AsyncStatus st)
{
    BoolHandler *h = (BoolHandler *)This;
    (void)st;
    h->calls++;
    h->h_refs_in_invoke = InterlockedCompareExchange(&h->refs, 0, 0);
    if (h->mode == 1) {
        /* Drop caller's ONLY external ref to op while inside Invoke; op MUST stay alive via put_Completed self-pin */
        h->op_rc_after_rel = IAsyncOperation_boolean_Release(op);
        if (h->op_rc_after_rel >= 1) {
            boolean b = 7;
            if (IAsyncOperation_boolean_GetResults(op, &b) == S_OK) h->res_in_invoke = b;
        }
    } else if (h->mode == 2) {
        RaiseException(0xE0001337u, 0, 0, NULL);
    }
    return S_OK;
}
static IAsyncOperationCompletedHandler_booleanVtbl bh_vtbl = { bh_qi, bh_addref, bh_release, bh_invoke };

static void *wgi_activate(const WCHAR *cls)
{
    HSTRING s = NULL;
    IInspectable *o = NULL;
    WindowsCreateString(cls, (UINT32)wcslen(cls), &s);
    if (RoActivateInstance(s, &o) != S_OK) o = NULL;
    WindowsDeleteString(s);
    return o;
}

static void test_h13a_6_wgi_ff(void)
{
    /* Plug stick with FF enabled */
    fake_cmd("plug event1 stick");

    HSTRING s = NULL;
    IRawGameControllerStatics *raws = NULL;
    WindowsCreateString(L"Windows.Gaming.Input.RawGameController", 38, &s);
    HRESULT hr = RoGetActivationFactory(s, &IID_IRawGameControllerStatics, (void **)&raws);
    WindowsDeleteString(s);
    CHECK(hr == S_OK && raws != NULL, "H13A-6 RoGetActivationFactory hr=0x%08lx", (unsigned long)hr);
    if (!raws) return;

    IForceFeedbackMotor *m = NULL;
    for (int t = 0; t < 200 && !m; t++) {
        IVectorView_RawGameController *list = NULL;
        if (IRawGameControllerStatics_get_RawGameControllers(raws, &list) == S_OK && list) {
            UINT32 n = 0;
            IVectorView_RawGameController_get_Size(list, &n);
            for (UINT32 i = 0; i < n && !m; i++) {
                IRawGameController *rgc = NULL;
                if (IVectorView_RawGameController_GetAt(list, i, &rgc) == S_OK && rgc) {
                    IVectorView_ForceFeedbackMotor *ms = NULL;
                    if (IRawGameController_get_ForceFeedbackMotors(rgc, &ms) == S_OK && ms) {
                        UINT32 mn = 0;
                        IVectorView_ForceFeedbackMotor_get_Size(ms, &mn);
                        if (mn >= 1) IVectorView_ForceFeedbackMotor_GetAt(ms, 0, &m);
                        IVectorView_ForceFeedbackMotor_Release(ms);
                    }
                    IRawGameController_Release(rgc);
                }
            }
            IVectorView_RawGameController_Release(list);
        }
        if (!m) Sleep(10);
    }
    CHECK(m != NULL, "H13A-6 find ForceFeedbackMotor");
    if (!m) { IRawGameControllerStatics_Release(raws); return; }

    PVOID vh = AddVectoredExceptionHandler(1, h13a6_veh);
    CHECK(vh != NULL, "H13A-6 AddVectoredExceptionHandler");

    /* 6a: Self-pin `this` and pin `h` across Invoke */
    {
        IAsyncOperation_boolean *op = NULL;
        CHECK(IForceFeedbackMotor_TryEnableAsync(m, &op) == S_OK && op != NULL, "H13A-6a TryEnableAsync");
        if (op) {
            BoolHandler h = { { &bh_vtbl }, 0, 1, 0, 99, 0, 9 };
            CHECK(IAsyncOperation_boolean_put_Completed(op, &h.iface) == S_OK, "H13A-6a put_Completed");
            CHECK(h.calls == 1, "H13A-6a calls=%d", h.calls);
            CHECK(h.op_rc_after_rel >= 1, "H13A-6a op_rc_after_rel=%lu (expected >=1 self-pin)", (unsigned long)h.op_rc_after_rel);
            CHECK(h.h_refs_in_invoke >= 2, "H13A-6a h_refs_in_invoke=%ld (expected >=2)", (long)h.h_refs_in_invoke);
            CHECK(h.res_in_invoke == 1, "H13A-6a res_in_invoke=%u", (unsigned)h.res_in_invoke);
            CHECK(h.refs == 0, "H13A-6a h.refs after destroy=%ld (expected 0)", (long)h.refs);
        }
    }

    /* 6b: SEH unwind out of Invoke must release both self-pin and h call-pin via UnwindUndo */
    {
        IAsyncOperation_boolean *op = NULL;
        CHECK(IForceFeedbackMotor_TryEnableAsync(m, &op) == S_OK && op != NULL, "H13A-6b TryEnableAsync");
        if (op) {
            BoolHandler h = { { &bh_vtbl }, 0, 2, 0, 0, 0, 0 };
            int unwound = 0;
            if (setjmp(g_veh_jb) == 0) {
                InterlockedExchange(&g_veh_unwind_armed, 1);
                IAsyncOperation_boolean_put_Completed(op, &h.iface);
                InterlockedExchange(&g_veh_unwind_armed, 0);
            } else {
                unwound = 1;
            }
            CHECK(unwound == 1 && h.calls == 1, "H13A-6b unwound=%d calls=%d", unwound, h.calls);
            CHECK(h.refs == 1, "H13A-6b h.refs after unwind=%ld (expected 1 stored ref)", (long)h.refs);
            ULONG rc = IAsyncOperation_boolean_Release(op);
            CHECK(rc == 0, "H13A-6b op Release after unwind rc=%lu (expected 0, no leaked self-pin)", (unsigned long)rc);
            CHECK(h.refs == 0, "H13A-6b h.refs after op Release=%ld (expected 0)", (long)h.refs);
        }
    }

    /* 6c: get_Completed with read-only out pointer must fail cleanly without leaking h ref */
    {
        IAsyncOperation_boolean *op = NULL;
        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "H13A-6c VirtualAlloc RO");
        CHECK(IForceFeedbackMotor_TryEnableAsync(m, &op) == S_OK && op != NULL, "H13A-6c TryEnableAsync");
        if (op && ro) {
            BoolHandler h = { { &bh_vtbl }, 0, 0, 0, 0, 0, 0 };
            CHECK(IAsyncOperation_boolean_put_Completed(op, &h.iface) == S_OK, "H13A-6c put_Completed");
            CHECK(h.refs == 1, "H13A-6c h.refs=%ld", (long)h.refs);
            CHECK(IAsyncOperation_boolean_get_Completed(op, (IAsyncOperationCompletedHandler_boolean **)ro) == E_POINTER,
                  "H13A-6c get_Completed RO");
            CHECK(h.refs == 1, "H13A-6c h.refs leaked=%ld", (long)h.refs);
            IAsyncOperationCompletedHandler_boolean *got = NULL;
            CHECK(IAsyncOperation_boolean_get_Completed(op, &got) == S_OK && got == &h.iface && h.refs == 2,
                  "H13A-6c get_Completed OK refs=%ld", (long)h.refs);
            if (got) IAsyncOperationCompletedHandler_boolean_Release(got);
            IAsyncOperation_boolean_Release(op);
            CHECK(h.refs == 0, "H13A-6c h.refs final=%ld", (long)h.refs);
        }
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* 6d: Off-lock guest writes in all 5 FFB getters under concurrent PAGE_READONLY flipping */
    {
        IForceFeedbackEffect *cf = (IForceFeedbackEffect *)wgi_activate(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect");
        CHECK(cf != NULL, "H13A-6d ConstantForceEffect");
        g_flip_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(g_flip_page != NULL, "H13A-6d VirtualAlloc");
        if (cf && g_flip_page) {
            InterlockedExchange(&g_flip_stop, 0);
            HANDLE fth = CreateThread(NULL, 0, flip_prot_thread, NULL, 0, NULL);
            DOUBLE *dg = (DOUBLE *)(g_flip_page + 0);
            ForceFeedbackEffectState *st = (ForceFeedbackEffectState *)(g_flip_page + 16);
            boolean *bp = (boolean *)(g_flip_page + 32);
            for (int i = 0; i < 600; i++) {
                IForceFeedbackEffect_get_Gain(cf, dg);
                IForceFeedbackEffect_get_State(cf, st);
                IForceFeedbackMotor_get_AreEffectsPaused(m, bp);
                IForceFeedbackMotor_get_MasterGain(m, dg);
                IForceFeedbackMotor_get_IsEnabled(m, bp);
            }
            InterlockedExchange(&g_flip_stop, 1);
            if (fth) { WaitForSingleObject(fth, 2000); CloseHandle(fth); }
            DWORD old = 0;
            VirtualProtect(g_flip_page, 4096, PAGE_READWRITE, &old);
            CHECK(IForceFeedbackMotor_get_MasterGain(m, dg) == S_OK && *dg == 1.0, "H13A-6d master=%f", *dg);
            CHECK(IForceFeedbackEffect_get_Gain(cf, dg) == S_OK && *dg == 1.0, "H13A-6d gain=%f", *dg);
        }
        if (g_flip_page) { VirtualFree(g_flip_page, 0, MEM_RELEASE); g_flip_page = NULL; }
        if (cf) IForceFeedbackEffect_Release(cf);
    }

    if (vh) RemoveVectoredExceptionHandler(vh);
    IForceFeedbackMotor_Release(m);
    IRawGameControllerStatics_Release(raws);
}

/* ------------------------------------------------------------------ H13A-1 [P0]: hid.cpp seen OOB race */
static int count_hid_vidpid(const char *needle)
{
    int n = 0;
    HDEVINFO s = SetupDiGetClassDevsA(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (s == INVALID_HANDLE_VALUE) return -1;
    SP_DEVICE_INTERFACE_DATA d;
    memset(&d, 0, sizeof d);
    d.cbSize = sizeof d;
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(s, NULL, &hid_guid, i, &d); i++) {
        union { SP_DEVICE_INTERFACE_DETAIL_DATA_A d; char b[600]; } u;
        memset(&u, 0, sizeof u);
        u.d.cbSize = sizeof u.d;
        if (SetupDiGetDeviceInterfaceDetailA(s, &d, &u.d, sizeof u, NULL, NULL)) {
            _strupr(u.d.DevicePath);
            if (strstr(u.d.DevicePath, needle)) n++;
        }
    }
    SetupDiDestroyDeviceInfoList(s);
    return n;
}

static volatile LONG g_hid_race_stop;
static DWORD WINAPI hid_enum_thread(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_hid_race_stop, 0, 0)) {
        HDEVINFO s = SetupDiGetClassDevsA(&hid_guid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (s != INVALID_HANDLE_VALUE) SetupDiDestroyDeviceInfoList(s);
    }
    return 0;
}

static void test_h13a_1_hid_seen_race(void)
{
    /* Race tt_hid_refresh (SetupDiGetClassDevs) against tt_hid_pads (evdev pad plug + GetRawInputDeviceList)
     * while hidraw devices appear in TITANIA_HID_ROOT */
    InterlockedExchange(&g_hid_race_stop, 0);
    HANDLE th = CreateThread(NULL, 0, hid_enum_thread, NULL, 0, NULL);
    CHECK(th != NULL, "H13A-1 CreateThread");

    /* Plug hidpad 1 & 2 (hidraw0 is pre-created by fake_dinput.py) and evdev pads concurrently */
    fake_cmd("hidpad 1 sony");
    fake_cmd("plug event2 dpad");
    UINT nd = 0;
    GetRawInputDeviceList(NULL, &nd, sizeof(RAWINPUTDEVICELIST));
    fake_cmd("hidpad 2 sony");
    fake_cmd("plug event3 dpadhat");
    GetRawInputDeviceList(NULL, &nd, sizeof(RAWINPUTDEVICELIST));
    fake_cmd("plug event4 xbox");
    GetRawInputDeviceList(NULL, &nd, sizeof(RAWINPUTDEVICELIST));
    Sleep(80);

    InterlockedExchange(&g_hid_race_stop, 1);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }

    int seen_sony = count_hid_vidpid("VID_054C&PID_0CE6");
    CHECK(seen_sony >= 2, "H13A-1 sony hidraw present=%d (expected >=2)", seen_sony);
}

/* ------------------------------------------------------------------ H13A-4: proton services env */
static int run_proton_test(const char *pfx)
{
    char dllp[MAX_PATH], stubp[MAX_PATH], stp[MAX_PATH];
#ifdef _WIN64
    host_path(dllp, sizeof dllp, pfx, "/drive_c/windows/system32/d3d11.dll");
    host_path(stubp, sizeof stubp, pfx, "/drive_c/windows/system32/version.dll");
    host_path(stp, sizeof stp, pfx, "/.titania-stage-stamp-64");
#else
    host_path(dllp, sizeof dllp, pfx, "/drive_c/windows/SysWOW64/d3d11.dll");
    host_path(stubp, sizeof stubp, pfx, "/drive_c/windows/SysWOW64/version.dll");
    host_path(stp, sizeof stp, pfx, "/.titania-stage-stamp-32");
#endif
    /* Ensure a Titania builtin PE stub exists at system32/SysWOW64 d3d11.dll (like PROTON_NO_D3D11=1) */
    if (GetFileAttributesA(dllp) == INVALID_FILE_ATTRIBUTES) {
        CHECK(CopyFileA(stubp, dllp, FALSE), "H13A-4 seed builtin stub %s -> %s", stubp, dllp);
    }
    /* Snapshot existing system32/SysWOW64 d3d11.dll (Titania builtin PE stub) */
    HANDLE f = CreateFileA(dllp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "H13A-4 open existing %s", dllp);
    BYTE before[64];
    DWORD bsz = 0, bread = 0;
    if (f != INVALID_HANDLE_VALUE) {
        bsz = GetFileSize(f, NULL);
        ReadFile(f, before, sizeof before, &bread, NULL);
        CloseHandle(f);
    }
    CHECK(bsz > 0 && bread > 0, "H13A-4 existing d3d11 size=%lu", (unsigned long)bsz);

    /* Create sentinel stage stamp */
    HANDLE sf = CreateFileA(stp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD sw = 0;
    CHECK(sf != INVALID_HANDLE_VALUE && WriteFile(sf, "SENTINEL\n", 9, &sw, NULL), "H13A-4 write stamp %s", stp);
    if (sf != INVALID_HANDLE_VALUE) CloseHandle(sf);

    /* Load d3d11.dll under TITANIA_SERVICES_ENV=1: must NOT stage/overwrite system32 or unlink stamp */
    HMODULE h = LoadLibraryW(L"d3d11.dll");
    if (h) FreeLibrary(h);

    /* Verify d3d11.dll bytes and size are completely unchanged and stamp still exists */
    HANDLE f2 = CreateFileA(dllp, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f2 != INVALID_HANDLE_VALUE, "H13A-4 reopen %s", dllp);
    BYTE after[64];
    DWORD asz = 0, aread = 0;
    if (f2 != INVALID_HANDLE_VALUE) {
        asz = GetFileSize(f2, NULL);
        ReadFile(f2, after, sizeof after, &aread, NULL);
        CloseHandle(f2);
    }
    CHECK(asz == bsz && aread == bread && memcmp(before, after, bread) == 0,
          "H13A-4 d3d11.dll mutated! before=%lu after=%lu", (unsigned long)bsz, (unsigned long)asz);
    CHECK(GetFileAttributesA(stp) != INVALID_FILE_ATTRIBUTES, "H13A-4 stage stamp unlinked: %s", stp);

    if (fails) {
        printf("TEST_H13_W2B_INPUT_1440 PROTON FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H13_W2B_INPUT_1440 PROTON OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "noop"))
        return 0;
    if (argc >= 3 && !strcmp(argv[1], "proton"))
        return run_proton_test(argv[2]);

    if (argc < 3 || strcmp(argv[1], "core")) {
        printf("usage: test_h13_w2b_input_1440.exe core <dir> | proton <pfx>\n");
        return 2;
    }
    g_dir = argv[2];

    RoInitialize(RO_INIT_MULTITHREADED);

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"h13_w2b_inp_cls";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"h13_w2b", WS_OVERLAPPEDWINDOW,
                                0, 0, 200, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW");

    /* Plug xbox pad first for H13A-13 and H13A-9 */
    fake_cmd("plug event0 xbox");
    XINPUT_STATE xs;
    DWORD xst = ERROR_DEVICE_NOT_CONNECTED;
    for (int t = 0; t < 200 && xst != ERROR_SUCCESS; t++) {
        xst = XInputGetState(0, &xs);
        if (xst != ERROR_SUCCESS) Sleep(10);
    }
    CHECK(xst == ERROR_SUCCESS, "xbox pad connected");

    test_h13a_3_get_keyboard_state(hwnd);
    test_h13a_13_pageonly_devnotify(hwnd);
    test_h13a_7_rawinput_data(hwnd);
    test_h13a_9_xinput_keystroke();
    test_h13a_6_wgi_ff();
    test_h13a_1_hid_seen_race();

    if (hwnd) DestroyWindow(hwnd);
    RoUninitialize();

    if (fails) {
        printf("TEST_H13_W2B_INPUT_1440 CORE FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H13_W2B_INPUT_1440 CORE OK\n");
    return 0;
}
