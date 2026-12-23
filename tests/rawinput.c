/* Raw input (src/user32.cpp) as Windows has it, after Wine's Windows-verified user32 input tests
 * (test_RegisterRawInputDevices, test_GetRawInputBuffer, test_DefRawInputProc, test_rawinput):
 *  - RegisterRawInputDevices: entries checked before any is applied, one entry per usage (replaced,
 *    removed), RIDEV_PAGEONLY / RIDEV_EXCLUDE, a target per device, RIDEV_DEVNOTIFY arrivals;
 *    GetRegisteredRawInputDevices sorted by page and usage, its size errors.
 *  - GetRawInputBuffer: the calling thread's WM_INPUT messages, oldest first, taken out of the queue,
 *    64-bit blocks (24-byte header) also in 32-bit (WOW64) processes, 8-byte aligned, the buffer size
 *    quirks, GetMessageTime; a raw input thread like SDL3's (MsgWaitForMultipleObjects(QS_RAWINPUT)).
 *  - GetRawInputData: unknown commands, handles taken by GetRawInputBuffer, SendInput's dwExtraInfo.
 *  - RIDEV_NOLEGACY: raw input only, no WM_MOUSEMOVE / buttons / wheel / WM_KEYDOWN / WM_CHAR.
 *  - "bench": GetRawInputBuffer on an empty queue and per event, WM_INPUT latency from SendInput.
 * Input comes from SendInput / mouse_event / keybd_event (no compositor). */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <stddef.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

/* the block layout GetRawInputBuffer returns in both architectures (64-bit header) */
typedef struct { DWORD dwType, dwSize; ULONGLONG hDevice, wParam; } HDR64;
typedef struct { HDR64 header; union { RAWMOUSE mouse; RAWKEYBOARD keyboard; } data; } RAW64;
#define MOUSE_BLOCK (sizeof(HDR64) + sizeof(RAWMOUSE))   /* 48 */
#define KBD_BLOCK (sizeof(HDR64) + sizeof(RAWKEYBOARD))  /* 40 */
/* the other architecture's RAWINPUTHEADER size */
#define OTHER_HDR (sizeof(void *) == 8 ? 16 : 24)

static HWND win, win2;
static int n_input, n_move, n_lbutton, n_wheel, n_key, n_char, n_devchange, n_input2, n_user77;
static LPARAM last_move_lp;
static int last_wheel_delta;
static UINT ev_log[32];
static int ev_log_n;
static LPARAM devchange[8]; static WPARAM devchange_wp[8];
static RAWINPUT last_raw;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_INPUT: {
        UINT sz = sizeof last_raw;
        if (h == win2) n_input2++; else n_input++;
        GetRawInputData((HRAWINPUT)lp, RID_INPUT, &last_raw, &sz, sizeof(RAWINPUTHEADER));
        break;
    }
    case WM_INPUT_DEVICE_CHANGE: if (n_devchange < 8) { devchange_wp[n_devchange] = wp; devchange[n_devchange] = lp; } n_devchange++; return 0;
    case WM_MOUSEMOVE: n_move++; last_move_lp = lp; if (ev_log_n < 32) ev_log[ev_log_n++] = m; break;
    case WM_LBUTTONDOWN: case WM_LBUTTONUP: n_lbutton++; if (ev_log_n < 32) ev_log[ev_log_n++] = m; break;
    case WM_MOUSEWHEEL: n_wheel++; last_wheel_delta = (SHORT)HIWORD(wp); if (ev_log_n < 32) ev_log[ev_log_n++] = m; return 0;
    case WM_KEYDOWN: case WM_KEYUP: n_key++; if (ev_log_n < 32) ev_log[ev_log_n++] = m; break;
    case WM_CHAR: n_char++; break;
    case WM_USER + 77: n_user77++; return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static void reset(void) { n_input = n_move = n_lbutton = n_wheel = n_key = n_char = n_devchange = n_input2 = n_user77 = 0; last_move_lp = 0; last_wheel_delta = 0; ev_log_n = 0; memset(&last_raw, 0, sizeof last_raw); }
static void pump(void) { MSG m; for (int k = 0; k < 3; k++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } Sleep(2); } }
static void move(LONG dx, LONG dy, ULONG_PTR extra) { mouse_event(MOUSEEVENTF_MOVE, (DWORD)dx, (DWORD)dy, 0, extra); }
static BOOL reg(USHORT usage, DWORD flags, HWND target) { RAWINPUTDEVICE d = { 1, usage, flags, target }; return RegisterRawInputDevices(&d, 1, sizeof d); }
static void unreg(USHORT usage) { CHECK(reg(usage, RIDEV_REMOVE, NULL)); }
static UINT queued_inputs(void) { UINT n = 0; MSG m; while (PeekMessageW(&m, NULL, WM_INPUT, WM_INPUT, PM_REMOVE)) n++; return n; }

static void test_register(void)
{
    RAWINPUTDEVICE d[3] = { { 1, 5, 0, NULL }, { 1, 4, 0, NULL } }, out[4];
    UINT n;
    SetLastError(0xdeadbeef);
    CHECK(!RegisterRawInputDevices(NULL, 0, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!RegisterRawInputDevices(d, 2, 0) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!RegisterRawInputDevices(d, 2, sizeof d[0] + 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!RegisterRawInputDevices(NULL, 1, sizeof d[0]) && GetLastError() == ERROR_INVALID_PARAMETER);
    {
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL);
        if (noacc) {
            SetLastError(0xdeadbeef);
            CHECK(!RegisterRawInputDevices((const RAWINPUTDEVICE *)noacc, 1, sizeof d[0]) && GetLastError() == ERROR_NOACCESS);
            VirtualFree(noacc, 0, MEM_RELEASE);
        }
    }
    SetLastError(0);
    CHECK(!RegisterRawInputDevices(NULL, 0, sizeof d[0]) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!RegisterRawInputDevices(d, 0, sizeof d[0]) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(RegisterRawInputDevices(d, 2, sizeof d[0]));

    /* GetRegisteredRawInputDevices: sorted by usage (joystick before gamepad), size errors (bug: a stub that said 0) */
    SetLastError(0xdeadbeef);
    CHECK(GetRegisteredRawInputDevices(NULL, NULL, 0) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GetRegisteredRawInputDevices(NULL, &n, 0) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GetRegisteredRawInputDevices(out, NULL, sizeof out[0]) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    n = 0;
    CHECK(GetRegisteredRawInputDevices(NULL, &n, sizeof out[0]) == 0 && n == 2);
    n = 0; SetLastError(0xdeadbeef);
#ifdef _WIN64
    CHECK(GetRegisteredRawInputDevices(out, &n, sizeof out[0]) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER && n == 0);
#else
    CHECK(GetRegisteredRawInputDevices(out, &n, sizeof out[0]) == 0 && n == 2);   /* WoW64 passes no buffer for a count of 0 */
#endif
    n = 1; SetLastError(0xdeadbeef);
    CHECK(GetRegisteredRawInputDevices(out, &n, sizeof out[0]) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && n == 2);
    memset(out, 0xcc, sizeof out); n = 4;
    CHECK(GetRegisteredRawInputDevices(out, &n, sizeof out[0]) == 2 && n == 4);   /* a buffer that fits leaves the count alone */
    CHECK(out[0].usUsagePage == 1 && out[0].usUsage == 4 && out[1].usUsagePage == 1 && out[1].usUsage == 5 && !out[0].hwndTarget && !out[0].dwFlags);
    CHECK(out[2].usUsagePage == 0xcccc);                         /* untouched past the count */

    /* RIDEV_INPUTSINK needs a target, RIDEV_REMOVE must not have one; a bad entry anywhere fails the
     * whole call and changes nothing */
    RAWINPUTDEVICE bad[2] = { { 1, 2, 0, win }, { 1, 6, RIDEV_INPUTSINK, NULL } };
    SetLastError(0xdeadbeef);
    CHECK(!RegisterRawInputDevices(bad, 2, sizeof bad[0]) && GetLastError() == ERROR_INVALID_PARAMETER);
    bad[1] = (RAWINPUTDEVICE){ 1, 4, RIDEV_REMOVE, win };
    SetLastError(0xdeadbeef);
    CHECK(!RegisterRawInputDevices(bad, 2, sizeof bad[0]) && GetLastError() == ERROR_INVALID_PARAMETER);
    n = 4;
    CHECK(GetRegisteredRawInputDevices(out, &n, sizeof out[0]) == 2 && out[0].usUsage == 4 && out[1].usUsage == 5);
    /* the documented RAWINPUTDEVICE rules (bug: only the two above were checked; (1, 0, NOLEGACY) was
     * taken and then did nothing): usage page 0, RIDEV_PAGEONLY with a usage, RIDEV_EXCLUDE with a
     * target, RIDEV_NOLEGACY on a device that is no mouse or keyboard, RIDEV_EXINPUTSINK without a
     * target are ERROR_INVALID_PARAMETER; unknown flags, RIDEV_CAPTUREMOUSE or RIDEV_APPKEYS without
     * RIDEV_NOLEGACY ERROR_INVALID_FLAGS; nothing is applied */
    static const struct { RAWINPUTDEVICE d; DWORD err; } inval[] = {
        { { 0, 2, 0, NULL }, ERROR_INVALID_PARAMETER },
        { { 1, 2, RIDEV_PAGEONLY, NULL }, ERROR_INVALID_PARAMETER },
        { { 1, 2, RIDEV_EXCLUDE, (HWND)1 }, ERROR_INVALID_PARAMETER },
        { { 1, 5, RIDEV_NOLEGACY, NULL }, ERROR_INVALID_PARAMETER },
        { { 1, 0, RIDEV_NOLEGACY, NULL }, ERROR_INVALID_PARAMETER },
        { { 0x0C, 1, RIDEV_NOLEGACY, NULL }, ERROR_INVALID_PARAMETER },
        { { 1, 2, RIDEV_EXINPUTSINK, NULL }, ERROR_INVALID_PARAMETER },
        { { 1, 2, 0x8000, NULL }, ERROR_INVALID_FLAGS },
        { { 1, 2, RIDEV_CAPTUREMOUSE, NULL }, ERROR_INVALID_FLAGS },
        { { 1, 6, RIDEV_APPKEYS, NULL }, ERROR_INVALID_FLAGS },
        { { 1, 2, RIDEV_APPKEYS | RIDEV_NOLEGACY, NULL }, ERROR_INVALID_FLAGS },
    };
    for (size_t i = 0; i < sizeof inval / sizeof inval[0]; i++) {
        RAWINPUTDEVICE two[2] = { { 1, 6, 0, NULL }, inval[i].d };
        if (two[1].hwndTarget) two[1].hwndTarget = win;
        SetLastError(0xdeadbeef);
        BOOL r = RegisterRawInputDevices(two, 2, sizeof two[0]);
        CHECK(!r && GetLastError() == inval[i].err);
        if (r || GetLastError() != inval[i].err) printf("  entry %u: %d err %lu\n", (unsigned)i, r, GetLastError());
    }
    n = 4;
    CHECK(GetRegisteredRawInputDevices(out, &n, sizeof out[0]) == 2 && out[0].usUsage == 4 && out[1].usUsage == 5);
    /* the allowed combinations: NOLEGACY with CAPTUREMOUSE (mouse) or APPKEYS (keyboard), NOHOTKEYS
     * (the same bit as CAPTUREMOUSE) on a keyboard without NOLEGACY */
    RAWINPUTDEVICE okd[2] = { { 1, 2, RIDEV_NOLEGACY | RIDEV_CAPTUREMOUSE, NULL }, { 1, 6, RIDEV_NOHOTKEYS, NULL } };
    CHECK(RegisterRawInputDevices(okd, 2, sizeof okd[0]));
    okd[1].dwFlags = RIDEV_NOLEGACY | RIDEV_APPKEYS;
    CHECK(RegisterRawInputDevices(okd, 2, sizeof okd[0]));
    unreg(2); unreg(6);

    /* registering a usage again replaces its entry; another page sorts after page 1 */
    d[0] = (RAWINPUTDEVICE){ 1, 4, RIDEV_INPUTSINK, win };
    d[1] = (RAWINPUTDEVICE){ 0x0C, 1, 0, NULL };
    d[2] = (RAWINPUTDEVICE){ 1, 2, 0, NULL };
    CHECK(RegisterRawInputDevices(d, 3, sizeof d[0]));
    n = 4;
    CHECK(GetRegisteredRawInputDevices(out, &n, sizeof out[0]) == 4);
    CHECK(out[0].usUsage == 2 && out[1].usUsage == 4 && out[1].dwFlags == RIDEV_INPUTSINK && out[1].hwndTarget == win &&
          out[2].usUsage == 5 && out[3].usUsagePage == 0x0C);
    /* RIDEV_REMOVE drops the usage; removing one that is not registered is fine */
    RAWINPUTDEVICE rm[4] = { { 1, 4, RIDEV_REMOVE, NULL }, { 1, 5, RIDEV_REMOVE, NULL }, { 0x0C, 1, RIDEV_REMOVE, NULL }, { 1, 0x99, RIDEV_REMOVE, NULL } };
    CHECK(RegisterRawInputDevices(rm, 4, sizeof rm[0]));
    n = 4;
    CHECK(GetRegisteredRawInputDevices(out, &n, sizeof out[0]) == 1 && out[0].usUsage == 2);
    unreg(2);
    n = 4;
    CHECK(GetRegisteredRawInputDevices(out, &n, sizeof out[0]) == 0 && n == 4);
}

static void test_DefRawInputProc(void)
{
    SetLastError(0xdeadbeef);
    CHECK(DefRawInputProc(NULL, 0, sizeof(RAWINPUTHEADER)) == 0 && GetLastError() == 0xdeadbeef);
    CHECK(DefRawInputProc((RAWINPUT **)(ULONG_PTR)0xcafe, 0xbeef, sizeof(RAWINPUTHEADER)) == 0 && GetLastError() == 0xdeadbeef);
    /* bug: 0 for a wrong header size */
    CHECK(DefRawInputProc(NULL, 0, sizeof(RAWINPUTHEADER) - 1) == -1 && GetLastError() == 0xdeadbeef);
    CHECK(DefRawInputProc(NULL, 0, sizeof(RAWINPUTHEADER) + 1) == -1 && GetLastError() == 0xdeadbeef);
}

static void test_buffer(void)
{
    static char __attribute__((aligned(8))) buf[64 * sizeof(RAW64)];
    RAW64 *b64 = (RAW64 *)buf;
    UINT size;
    pump();
    CHECK(reg(2, RIDEV_INPUTSINK, win));

    SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer(NULL, NULL, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
    size = sizeof buf; SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, 0) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* no input: 0, size 0 */
    size = sizeof buf;
    CHECK(GetRawInputBuffer(NULL, &size, sizeof(RAWINPUTHEADER)) == 0 && size == 0);
    size = 0;
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == 0 && size == 0);
    size = sizeof buf;
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == 0 && size == 0);

    DWORD t1 = GetMessageTime();
    Sleep(20);
    move(5, 0, 0xdeadbeef);
    CHECK(GetMessageTime() == (LONG)t1);
    /* too small: the size of the block (bug: a stub that returned 0) */
    size = 0; SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && size == MOUSE_BLOCK);
    size = sizeof buf; SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER) + 1) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
    /* WOW64 returns 64-bit blocks but still wants its own header size */
    size = sizeof buf; SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, OTHER_HDR) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
    size = 0;
    CHECK(GetRawInputBuffer(NULL, &size, sizeof(RAWINPUTHEADER)) == 0 && size == MOUSE_BLOCK);
    /* exactly the block size: fails, but fills the buffer and takes the event (Windows' quirk) */
    size = MOUSE_BLOCK; memset(buf, 0, sizeof buf); SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
    CHECK(b64->header.dwType == RIM_TYPEMOUSE && b64->header.dwSize == MOUSE_BLOCK && b64->data.mouse.lLastX == 5 && b64->data.mouse.lLastY == 0);
    CHECK(b64->header.hDevice == 0 && b64->header.wParam == RIM_INPUT && b64->data.mouse.ulExtraInformation == 0xdeadbeef);   /* Windows: NULL hDevice + dwExtraInfo for SendInput/mouse_event */
    /* Win11 26100 (tests/conformance/windows-26100-x86_64.tsv user32:input 2612/2673): GetRawInputBuffer does not advance GetMessageTime */
    LONG t3 = GetMessageTime();
    CHECK(t3 == (LONG)t1);
    size = sizeof buf;
    CHECK(GetRawInputBuffer(NULL, &size, sizeof(RAWINPUTHEADER)) == 0 && size == 0);   /* nothing left */
    CHECK(queued_inputs() == 0);                                  /* the WM_INPUT left the queue */

    /* one more byte succeeds */
    move(5, 0, 0);
    /* a bad buffer or size pointer is ERROR_NOACCESS and takes nothing out of the queue (bug: a fault with
     * the event already taken; review 85) */
    {
        size = MOUSE_BLOCK + 1; SetLastError(0xdeadbeef);
        CHECK(GetRawInputBuffer((RAWINPUT *)(ULONG_PTR)0x10, &size, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
        SetLastError(0xdeadbeef);
        CHECK(GetRawInputBuffer((RAWINPUT *)buf, (UINT *)(ULONG_PTR)0x10, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
        char *ro = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD old;
        CHECK(ro && VirtualProtect(ro, 4096, PAGE_READONLY, &old));
        size = MOUSE_BLOCK + 1; SetLastError(0xdeadbeef);
        CHECK(GetRawInputBuffer((RAWINPUT *)ro, &size, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);   /* read-only */
        CHECK(VirtualProtect(ro, 4096, PAGE_READWRITE, &old) && VirtualProtect(ro + 4096, 4096, PAGE_NOACCESS, &old));
        size = MOUSE_BLOCK + 1; SetLastError(0xdeadbeef);
        CHECK(GetRawInputBuffer((RAWINPUT *)(ro + 4096 - 16), &size, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);   /* runs into a page without access */
        size = 16;   /* the part that is there: too small, as usual */
        CHECK(GetRawInputBuffer((RAWINPUT *)(ro + 4096 - 16), &size, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER);
        VirtualFree(ro, 0, MEM_RELEASE);
        CHECK(queued_inputs() == 1);   /* the event is still there (and now gone) */
        move(5, 0, 0);
    }
    size = MOUSE_BLOCK + 1; memset(buf, 0, sizeof buf);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == 1 && size == MOUSE_BLOCK + 1);
    CHECK(b64->header.dwType == RIM_TYPEMOUSE && b64->header.wParam == 0 && b64->data.mouse.lLastX == 5);

    /* a batch: every event in order, 8-byte aligned 64-bit blocks; a posted message between them stays */
    for (int i = 1; i <= 6; i++) { move(i, -i, 0); if (i == 3) PostMessageW(win, WM_USER + 7, 7, 0); }
    size = sizeof buf; memset(buf, 0, sizeof buf);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == 6 && size == sizeof buf);
    for (int i = 0; i < 6; i++) {
        RAW64 *r = (RAW64 *)(buf + i * MOUSE_BLOCK);
        CHECK(r->header.dwType == RIM_TYPEMOUSE && r->header.dwSize == MOUSE_BLOCK && r->data.mouse.lLastX == i + 1 && r->data.mouse.lLastY == -(i + 1));
    }
    MSG m;
    CHECK(PeekMessageW(&m, win, WM_USER + 7, WM_USER + 7, PM_REMOVE) && m.wParam == 7);
    CHECK(queued_inputs() == 0);

    /* a buffer for three of five: three now (size unchanged), the rest next time, in order */
    for (int i = 1; i <= 5; i++) move(10 * i, 0, 0);
    size = 3 * MOUSE_BLOCK + 1; memset(buf, 0, sizeof buf);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == 3 && size == 3 * MOUSE_BLOCK + 1);
    CHECK(((RAW64 *)(buf + 2 * MOUSE_BLOCK))->data.mouse.lLastX == 30 && ((RAW64 *)(buf + 3 * MOUSE_BLOCK))->header.dwType == 0);
    size = sizeof buf; memset(buf, 0, sizeof buf);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == 2 && b64->data.mouse.lLastX == 40 &&
          ((RAW64 *)(buf + MOUSE_BLOCK))->data.mouse.lLastX == 50);
    /* too small for the first of several: an error, nothing taken */
    move(1, 1, 0); move(2, 2, 0);
    size = MOUSE_BLOCK - 1; SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && size == MOUSE_BLOCK);
    CHECK(queued_inputs() == 2);

    /* keyboard blocks are smaller (40 bytes, still 8-byte aligned) */
    CHECK(reg(6, 0, win));
    keybd_event('X', 0, 0, 0); keybd_event('X', 0, KEYEVENTF_KEYUP, 0);
    move(3, 0, 0);
    size = 0;
    CHECK(GetRawInputBuffer(NULL, &size, sizeof(RAWINPUTHEADER)) == 0 && size == KBD_BLOCK);
    size = sizeof buf; memset(buf, 0, sizeof buf);
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == 3);
    RAW64 *k0 = (RAW64 *)buf, *k1 = (RAW64 *)(buf + KBD_BLOCK), *m2 = (RAW64 *)(buf + 2 * KBD_BLOCK);
    CHECK(k0->header.dwType == RIM_TYPEKEYBOARD && k0->header.dwSize == KBD_BLOCK && k0->data.keyboard.VKey == 'X' && k0->data.keyboard.Flags == RI_KEY_MAKE);
    CHECK(k1->header.dwType == RIM_TYPEKEYBOARD && k1->data.keyboard.VKey == 'X' && k1->data.keyboard.Flags == RI_KEY_BREAK && k1->data.keyboard.Message == WM_KEYUP);
    CHECK(m2->header.dwType == RIM_TYPEMOUSE && m2->data.mouse.lLastX == 3);
    pump();
    unreg(6);

    /* GetRawInputData: an unknown command; a handle GetRawInputBuffer took is no longer valid */
    move(4, 0, 0);
    CHECK(PeekMessageW(&m, win, WM_INPUT, WM_INPUT, PM_NOREMOVE) && m.message == WM_INPUT);
    RAWINPUT ri; UINT sz = sizeof ri;
    SetLastError(0xdeadbeef);
    CHECK(GetRawInputData((HRAWINPUT)m.lParam, 0, &ri, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(GetRawInputData(NULL, RID_INPUT, NULL, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_INVALID_HANDLE);
    sz = sizeof(RAWINPUTHEADER);
    CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_HEADER, &ri, &sz, sizeof(RAWINPUTHEADER)) == sizeof(RAWINPUTHEADER) &&
          ri.header.dwSize == sizeof(RAWINPUTHEADER) + sizeof(RAWMOUSE) && ri.header.dwType == RIM_TYPEMOUSE);
    /* Topic 383 M3: ERROR_INSUFFICIENT_BUFFER must write required size back to *pcbSize */
    sz = 4; SetLastError(0xdeadbeef);
    CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == sizeof(RAWINPUTHEADER) + sizeof(RAWMOUSE));
    sz = 4; SetLastError(0xdeadbeef);
    CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_HEADER, &ri, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == sizeof(RAWINPUTHEADER));
    /* bad pcbSize / pData pointers are ERROR_NOACCESS (bug: written unprobed, a fault in the runtime) */
    {
        char *ro = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL);
        SetLastError(0xdeadbeef);
        CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, &ri, (UINT *)(ULONG_PTR)0x10, sizeof(RAWINPUTHEADER)) == (UINT)-1 &&
              GetLastError() == ERROR_NOACCESS);
        SetLastError(0xdeadbeef);
        CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, NULL, (UINT *)ro, sizeof(RAWINPUTHEADER)) == (UINT)-1 &&
              GetLastError() == ERROR_NOACCESS);
        sz = sizeof ri; SetLastError(0xdeadbeef);
        CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, (void *)(ULONG_PTR)0x10, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 &&
              GetLastError() == ERROR_NOACCESS);
        sz = sizeof ri; SetLastError(0xdeadbeef);
        CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, ro, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 &&
              GetLastError() == ERROR_NOACCESS);
        sz = sizeof ri;   /* the event is still there */
        CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) == sizeof(RAWINPUTHEADER) + sizeof(RAWMOUSE));
        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    }
    size = sizeof buf;
    CHECK(GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)) == 1);
    sz = sizeof ri; SetLastError(0xdeadbeef);
    CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_INVALID_HANDLE);

    /* a long burst (8 kHz mouse, nobody reading for a while): every event keeps its own data; one
     * whose data was overwritten is gone, never another event's (bug: a 1024-entry ring wrapped and
     * old WM_INPUTs read new data) */
    pump();
    CHECK(reg(2, RIDEV_NOLEGACY | RIDEV_INPUTSINK, win));          /* only WM_INPUT in the queue */
    for (int i = 0; i < 3000; i++) move(1 + (i & 1), 0, (ULONG_PTR)i);
    UINT got = 0, bad = 0, next = 0;
    for (;;) {
        size = sizeof buf;
        UINT c = GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER));
        if (c == 0 || c == (UINT)-1) break;
        for (UINT i = 0; i < c; i++) {
            RAW64 *r = (RAW64 *)(buf + i * MOUSE_BLOCK);
            if (r->data.mouse.ulExtraInformation != next || r->data.mouse.lLastX != 1 + (LONG)(next & 1)) bad++;
            next = r->data.mouse.ulExtraInformation + 1;
            got++;
        }
    }
    CHECK(got == 3000 && bad == 0);
    if (got != 3000 || bad) printf("  burst: got %u, out of order %u\n", got, bad);

    /* a UI stall: 9000 events are all kept, each with its data (recorded on Windows 11 26100: this line with got == 9000, x64 and
     * x86). Longer than the queue (12000 events, 10000 entries): the queued WM_INPUTs keep their data, each its
     * own move, and what comes later is lost (recorded, q1440.raw.12000_moves_of_1: WM_INPUT=9987 or 9988,
     * sum_of_lLastX the same, largest=1) (bug: every dropped event still took a ring entry, overwriting the data of a queued one: after
     * the stall GetRawInputData failed for every queued WM_INPUT and GetRawInputBuffer returned
     * nothing of it) */
    for (int longer = 0; longer < 2; longer++) {
        pump();
        const int burst = longer ? 12000 : 9000;
        for (int i = 0; i < burst; i++) move(1, 0, (ULONG_PTR)i);
        CHECK(PeekMessageW(&m, win, WM_INPUT, WM_INPUT, PM_NOREMOVE) && m.message == WM_INPUT);
        sz = sizeof ri; memset(&ri, 0, sizeof ri);
        CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) == sizeof(RAWINPUTHEADER) + sizeof(RAWMOUSE) &&
              ri.data.mouse.lLastX == 1 && ri.data.mouse.ulExtraInformation == 0);
        LONG sum = 0; ULONG last_extra = 0; got = bad = next = 0;
        for (;;) {
            size = sizeof buf;
            UINT c = GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER));
            if (c == 0 || c == (UINT)-1) break;
            for (UINT i = 0; i < c; i++) {
                RAW64 *r = (RAW64 *)(buf + i * MOUSE_BLOCK);
                if (r->data.mouse.ulExtraInformation != got || r->data.mouse.lLastX != 1) bad++;
                last_extra = r->data.mouse.ulExtraInformation;
                sum += r->data.mouse.lLastX;
                got++;
            }
        }
        CHECK(sum == (LONG)got && bad == 0 && last_extra == got - 1 && (longer ? got >= 9987 && got <= 10000 : got == 9000));
        if (sum != (LONG)got || bad || last_extra != got - 1 || got < 9000) printf("  stall: %u blocks, sum %ld, last extra %lu, out of order %u\n", got, sum, last_extra, bad);
    }
    /* a button on a full queue is dropped, but never overwrites queued data */
    for (int i = 0; i < 12000; i++) move(1, 0, (ULONG_PTR)i);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    CHECK(PeekMessageW(&m, win, WM_INPUT, WM_INPUT, PM_NOREMOVE));
    sz = sizeof ri;
    CHECK(GetRawInputData((HRAWINPUT)m.lParam, RID_INPUT, &ri, &sz, sizeof(RAWINPUTHEADER)) != (UINT)-1 && ri.data.mouse.ulExtraInformation == 0);
    for (;;) { size = sizeof buf; UINT c = GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)); if (c == 0 || c == (UINT)-1) break; }
    unreg(2);
}

/* a raw input thread like SDL3's: a hidden window as the target (RIDEV_INPUTSINK), woken by
 * MsgWaitForMultipleObjects(QS_RAWINPUT), reading with GetRawInputBuffer */
static HANDLE ready, done;
static LONG thread_sum, thread_events;
static DWORD WINAPI raw_thread(void *arg)
{
    (void)arg;
    HWND h = CreateWindowExW(0, L"rawtest", L"sink", 0, 0, 0, 1, 1, HWND_MESSAGE, NULL, NULL, NULL);
    RAWINPUTDEVICE d = { 1, 2, RIDEV_INPUTSINK, h };
    BOOL ok = h && RegisterRawInputDevices(&d, 1, sizeof d);
    SetEvent(ready);
    if (!ok) return 1;
    static char __attribute__((aligned(8))) buf[16 * sizeof(RAW64)];
    DWORD end = GetTickCount() + 3000;
    while (thread_events < 20 && (LONG)(end - GetTickCount()) > 0) {
        if (MsgWaitForMultipleObjects(1, &done, FALSE, 1000, QS_RAWINPUT) == WAIT_OBJECT_0) break;
        for (;;) {
            UINT size = sizeof buf, n = GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER));
            if (!n || n == (UINT)-1) break;
            for (UINT i = 0; i < n; i++) { thread_sum += ((RAW64 *)(buf + i * MOUSE_BLOCK))->data.mouse.lLastX; thread_events++; }
        }
    }
    d.dwFlags = RIDEV_REMOVE; d.hwndTarget = NULL;
    RegisterRawInputDevices(&d, 1, sizeof d);
    DestroyWindow(h);
    return 0;
}
static void test_thread(void)
{
    ready = CreateEventW(NULL, TRUE, FALSE, NULL); done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, raw_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(ready, 5000) == WAIT_OBJECT_0);
    reset();
    for (int i = 1; i <= 20; i++) { move(i, 0, 0); if (i % 5 == 0) Sleep(5); }
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    CHECK(thread_events == 20 && thread_sum == 210);
    pump();
    CHECK(n_input == 0);                                          /* nothing for the main thread's window */
    SetEvent(done);
    CloseHandle(t); CloseHandle(ready); CloseHandle(done);
}

/* a target per device (bug: the last registration's target got everything) */
static void test_targets(void)
{
    RAWINPUTDEVICE d[2] = { { 1, 2, 0, win }, { 1, 6, 0, win2 } };
    CHECK(RegisterRawInputDevices(d, 2, sizeof d[0]));
    pump(); reset();
    move(2, 0, 0);
    pump();
    CHECK(n_input == 1 && n_input2 == 0 && last_raw.header.dwType == RIM_TYPEMOUSE && last_raw.data.mouse.lLastX == 2);
    reset();
    keybd_event('Q', 0, 0, 0); keybd_event('Q', 0, KEYEVENTF_KEYUP, 0);
    pump();
    CHECK(n_input2 == 2 && n_input == 0);
    /* RIDEV_PAGEONLY: the whole page (usage 0), RIDEV_EXCLUDE takes a usage out of it */
    RAWINPUTDEVICE rm[2] = { { 1, 2, RIDEV_REMOVE, NULL }, { 1, 6, RIDEV_REMOVE, NULL } };
    CHECK(RegisterRawInputDevices(rm, 2, sizeof rm[0]));
    CHECK(reg(0, RIDEV_PAGEONLY, win));
    reset();
    move(1, 0, 0); keybd_event('Q', 0, 0, 0); keybd_event('Q', 0, KEYEVENTF_KEYUP, 0);
    pump();
    CHECK(n_input == 3);
    CHECK(reg(6, RIDEV_EXCLUDE, NULL));
    reset();
    move(1, 0, 0); keybd_event('Q', 0, 0, 0); keybd_event('Q', 0, KEYEVENTF_KEYUP, 0);
    pump();
    CHECK(n_input == 1 && last_raw.header.dwType == RIM_TYPEMOUSE);
    unreg(6); unreg(0);
    reset();
    move(1, 0, 0);
    pump();
    CHECK(n_input == 0);
}

/* RIDEV_NOLEGACY: raw input only (bug: the window messages came too) */
static void test_nolegacy(void)
{
    RECT r; GetWindowRect(win, &r);
    SetCursorPos(r.left + 50, r.top + 50);
    pump(); reset();
    CHECK(reg(2, RIDEV_NOLEGACY, win));
    move(3, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    mouse_event(MOUSEEVENTF_WHEEL, 0, 0, WHEEL_DELTA, 0);
    SetCursorPos(r.left + 60, r.top + 60);
    pump();
    CHECK(n_input == 4 && n_move == 0 && n_lbutton == 0 && n_wheel == 0);
    POINT p; GetCursorPos(&p);
    CHECK(p.x == r.left + 60 && p.y == r.top + 60);               /* the cursor still moves */
    unreg(2);
    reset();
    move(3, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0); mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    pump();
    CHECK(n_input == 0 && n_move == 1 && n_lbutton == 2);
    /* a legacy registration keeps the window messages */
    CHECK(reg(2, 0, win));
    reset();
    move(3, 0, 0);
    pump();
    CHECK(n_input == 1 && n_move == 1);
    unreg(2);

    CHECK(reg(6, RIDEV_NOLEGACY, win));
    reset();
    keybd_event('A', 0, 0, 0);
    CHECK(GetAsyncKeyState('A') < 0);                             /* the key state still follows */
    keybd_event('A', 0, KEYEVENTF_KEYUP, 0);
    pump();
    CHECK(n_input == 2 && n_key == 0 && n_char == 0);
    /* the SendInput keys without a physical key: KEYEVENTF_UNICODE (VK_PACKET) and a virtual key no
     * layout key has (VK_BROWSER_BACK) make raw input and no window messages either (bug: they queued
     * WM_KEYDOWN/UP directly) */
    INPUT in[2] = { { INPUT_KEYBOARD }, { INPUT_KEYBOARD } };
    in[0].ki.wScan = 0x20AC; in[0].ki.dwFlags = KEYEVENTF_UNICODE;
    in[1].ki.wScan = 0x20AC; in[1].ki.dwFlags = KEYEVENTF_UNICODE | KEYEVENTF_KEYUP;
    reset();
    CHECK(SendInput(2, in, sizeof in[0]) == 2);
    pump();
    CHECK(n_input == 2 && n_key == 0 && n_char == 0 && last_raw.data.keyboard.VKey == VK_PACKET && last_raw.data.keyboard.Flags == RI_KEY_BREAK);
    reset();
    keybd_event(VK_BROWSER_BACK, 0, 0, 0); keybd_event(VK_BROWSER_BACK, 0, KEYEVENTF_KEYUP, 0);
    pump();
    CHECK(n_input == 2 && n_key == 0 && last_raw.data.keyboard.VKey == VK_BROWSER_BACK);
    unreg(6);
    reset();
    keybd_event('A', 0, 0, 0); keybd_event('A', 0, KEYEVENTF_KEYUP, 0);
    pump();
    CHECK(n_input == 0 && n_key == 2 && n_char == 1);
    reset();
    CHECK(SendInput(2, in, sizeof in[0]) == 2);
    pump();
    CHECK(n_input == 0 && n_key == 2);                            /* without the registration: the messages */
}

/* RIDEV_DEVNOTIFY: WM_INPUT_DEVICE_CHANGE (GIDC_ARRIVAL) for the devices there already, only with a target */
static void test_devnotify(void)
{
    RAWINPUTDEVICE d[2] = { { 1, 2, RIDEV_DEVNOTIFY, NULL }, { 1, 6, RIDEV_DEVNOTIFY, NULL } };
    pump(); reset();
    CHECK(RegisterRawInputDevices(d, 2, sizeof d[0]));
    pump();
    CHECK(n_devchange == 0);
    d[0].hwndTarget = d[1].hwndTarget = win;
    CHECK(RegisterRawInputDevices(d, 2, sizeof d[0]));
    pump();
    CHECK(n_devchange == 2);
    for (int i = 0; i < 2 && i < n_devchange; i++) {
        RID_DEVICE_INFO info = { sizeof info }; UINT sz = sizeof info;
        CHECK(devchange_wp[i] == GIDC_ARRIVAL);
        CHECK(GetRawInputDeviceInfoW((HANDLE)devchange[i], RIDI_DEVICEINFO, &info, &sz) == sizeof info && info.dwType == (DWORD)i);   /* mouse, keyboard */
        /* bad pcbSize / pData are ERROR_NOACCESS, not a fault */
        SetLastError(0xdeadbeef);
        CHECK(GetRawInputDeviceInfoW((HANDLE)devchange[i], RIDI_DEVICEINFO, &info, (UINT *)(ULONG_PTR)0x10) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
        sz = sizeof info; SetLastError(0xdeadbeef);
        CHECK(GetRawInputDeviceInfoW((HANDLE)devchange[i], RIDI_DEVICEINFO, (void *)(ULONG_PTR)0x10, &sz) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
        sz = 256; SetLastError(0xdeadbeef);
        CHECK(GetRawInputDeviceInfoW((HANDLE)devchange[i], RIDI_DEVICENAME, (void *)(ULONG_PTR)0x10, &sz) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
        /* the name is a Windows device interface path: no runtime name in it */
        char name[256]; UINT nsz = sizeof name;
        UINT need = 0;
        CHECK(GetRawInputDeviceInfoA((HANDLE)devchange[i], RIDI_DEVICENAME, NULL, &need) == 0 && need > 12);
        UINT small_sz = need - 1;
        SetLastError(0xdeadbeef);
        CHECK(GetRawInputDeviceInfoA((HANDLE)devchange[i], RIDI_DEVICENAME, name, &small_sz) == (UINT)-1 &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER && small_sz == need);
        UINT retA = GetRawInputDeviceInfoA((HANDLE)devchange[i], RIDI_DEVICENAME, name, &nsz);
        CHECK(retA == need && retA == strlen(name) + 1 && nsz == sizeof name && !strncmp(name, "\\\\?\\HID#VID_", 12));
        WCHAR wname[256]; UINT wnsz = 256, wneed = 0;
        CHECK(GetRawInputDeviceInfoW((HANDLE)devchange[i], RIDI_DEVICENAME, NULL, &wneed) == 0 && wneed == need);
        UINT retW = GetRawInputDeviceInfoW((HANDLE)devchange[i], RIDI_DEVICENAME, wname, &wnsz);
        CHECK(retW == wneed && retW == wcslen(wname) + 1 && wnsz == 256);
        for (char *c = name; *c; c++) *c = (char)tolower((unsigned char)*c);
        CHECK(!strstr(name, "titania"));
    }
    RAWINPUTDEVICE rm[2] = { { 1, 2, RIDEV_REMOVE, NULL }, { 1, 6, RIDEV_REMOVE, NULL } };
    CHECK(RegisterRawInputDevices(rm, 2, sizeof rm[0]));
}

/* WM_MOUSEMOVE & WM_MOUSEWHEEL coalescing across interleaved WM_INPUT (GW2 map-drag 2 FPS fix),
 * ordering barriers (buttons, keys, posted moves), and queue-overflow hardware WM_MOUSEMOVE eviction */
static void test_coalesce(void)
{
    RECT cr; GetClientRect(win, &cr);
    POINT origin = { 0, 0 }; ClientToScreen(win, &origin);
    SetCursorPos(origin.x + 20, origin.y + 40);
    pump(); reset();

    /* 1. Raw mouse registered WITHOUT RIDEV_NOLEGACY: 50 interleaved [WM_INPUT, WM_MOUSEMOVE]
     *    pairs must preserve all 50 WM_INPUTs while coalescing WM_MOUSEMOVE down to 1 latest move */
    CHECK(reg(2, 0, win));
    reset();
    for (int i = 0; i < 50; i++) move(1, 0, 0);
    pump();
    CHECK(n_input == 50 && n_move == 1);
    CHECK((short)LOWORD(last_move_lp) == 70 && (short)HIWORD(last_move_lp) == 40);

    /* 2. Mouse button barrier stops WM_MOUSEMOVE coalescing and preserves chronological order */
    reset();
    for (int i = 0; i < 10; i++) move(1, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTDOWN, 0, 0, 0, 0);
    for (int i = 0; i < 10; i++) move(1, 0, 0);
    mouse_event(MOUSEEVENTF_LEFTUP, 0, 0, 0, 0);
    for (int i = 0; i < 10; i++) move(1, 0, 0);
    pump();
    CHECK(n_input == 32 && n_move == 3 && n_lbutton == 2);
    CHECK(ev_log_n == 5 &&
          ev_log[0] == WM_MOUSEMOVE && ev_log[1] == WM_LBUTTONDOWN &&
          ev_log[2] == WM_MOUSEMOVE && ev_log[3] == WM_LBUTTONUP && ev_log[4] == WM_MOUSEMOVE);

    /* 3. Keyboard barrier stops WM_MOUSEMOVE coalescing */
    reset();
    for (int i = 0; i < 5; i++) move(1, 0, 0);
    keybd_event('A', 0, 0, 0);
    keybd_event('A', 0, KEYEVENTF_KEYUP, 0);
    for (int i = 0; i < 5; i++) move(1, 0, 0);
    pump();
    CHECK(n_move == 2 && n_key == 2);
    CHECK(ev_log_n == 4 &&
          ev_log[0] == WM_MOUSEMOVE && ev_log[1] == WM_KEYDOWN &&
          ev_log[2] == WM_KEYUP && ev_log[3] == WM_MOUSEMOVE);

    /* 4. WM_MOUSEWHEEL coalesces across interleaved WM_INPUT with additive delta; opposite-sign
     *    cancellation (sum == 0) and WM_MOUSEMOVE barrier do not merge */
    reset();
    for (int i = 0; i < 4; i++) mouse_event(MOUSEEVENTF_WHEEL, 0, 0, (DWORD)WHEEL_DELTA, 0);
    pump();
    CHECK(n_input == 4 && n_wheel == 1 && last_wheel_delta == 4 * WHEEL_DELTA);

    reset();
    mouse_event(MOUSEEVENTF_WHEEL, 0, 0, (DWORD)WHEEL_DELTA, 0);
    mouse_event(MOUSEEVENTF_WHEEL, 0, 0, (DWORD)-WHEEL_DELTA, 0);
    pump();
    CHECK(n_input == 2 && n_wheel == 2 && last_wheel_delta == -WHEEL_DELTA);

    reset();
    mouse_event(MOUSEEVENTF_WHEEL, 0, 0, (DWORD)WHEEL_DELTA, 0);
    move(2, 0, 0);
    mouse_event(MOUSEEVENTF_WHEEL, 0, 0, (DWORD)WHEEL_DELTA, 0);
    pump();
    CHECK(n_wheel == 2 && n_move == 1 && last_wheel_delta == WHEEL_DELTA);

    /* 5. Application-posted WM_MOUSEMOVE (QS_POSTED) stays uncoalesced (topic 83) */
    reset();
    PostMessageW(win, WM_MOUSEMOVE, 0, MAKELPARAM(10, 10));
    PostMessageW(win, WM_MOUSEMOVE, 0, MAKELPARAM(11, 11));
    PostMessageW(win, WM_MOUSEMOVE, 0, MAKELPARAM(12, 12));
    pump();
    CHECK(n_move == 3);

    unreg(2);

    /* 6. Posted messages cost no input: 1 hardware WM_MOUSEMOVE + 4094 posted messages, then WM_USER+77: nothing is dropped (recorded
     *    on Windows 11 26100, q1440.unread.the_question.*: the WM_MOUSEMOVE is there behind 10000 posted messages) */
    reset();
    SetCursorPos(origin.x + 20, origin.y + 40);
    pump(); reset();
    move(1, 0, 0);
    int posted = 0;
    for (int i = 0; i < 4094; i++) if (PostMessageW(win, WM_USER + 1, (WPARAM)i, 0)) posted++;
    CHECK(posted == 4094);
    CHECK(PostMessageW(win, WM_USER + 77, 0x1234, 0));
    pump();
    CHECK(n_user77 == 1 && n_move == 1);
    /* 7. Overflow of the input's own 10000 places: the hardware WM_MOUSEMOVE stays, the last key is lost, a message posted then is
     *    not (recorded on Windows 11 26100, q1440.lost.a_move_then_10000_key_events: moves=1 downs=5000 ups=4999) */
    reset();
    move(1, 0, 0);
    for (int i = 0; i < 10000; i++) keybd_event('A', 0, i & 1 ? KEYEVENTF_KEYUP : 0, 0);
    CHECK(PostMessageW(win, WM_USER + 77, 0x1234, 0));
    pump();
    CHECK(n_key == 9999 && n_user77 == 1 && n_move == 1);
}

/* Topic 360 H1: zero-syscall tt_probe_write_range in GetRawInputBuffer — bad/RO/guard pointers
 * return ERROR_NOACCESS without crashing or consuming queued WM_INPUT events. */
static void test_buffer_probe(void)
{
    char *mem = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(mem != NULL);
    if (!mem) return;
    DWORD old = 0;
    CHECK(VirtualProtect(mem, 4096, PAGE_READONLY, &old));

    pump();
    /* Empty queue with read-only size pointer must fail with ERROR_NOACCESS */
    SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer(NULL, (UINT *)mem, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);

    /* Non-empty queue: bad/RO size and data pointers must fail without losing the queued event */
    CHECK(reg(2, RIDEV_INPUTSINK | RIDEV_NOLEGACY, win));
    move(7, 0, 0);
    UINT sz = 128;
    SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer((RAWINPUT *)(mem + 4096), (UINT *)mem, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer((RAWINPUT *)mem, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer((RAWINPUT *)(ULONG_PTR)0x1234, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);

    /* Guard page spanning second page: first call fails with ERROR_NOACCESS (consuming guard), second succeeds */
    CHECK(VirtualProtect(mem, 4096, PAGE_READWRITE, &old));
    CHECK(VirtualProtect(mem + 4096, 4096, PAGE_READWRITE | PAGE_GUARD, &old));
    char *span = mem + 4096 - 16;   /* 16 bytes in page 0, rest in guarded page 1 */
    sz = 128;
    SetLastError(0xdeadbeef);
    CHECK(GetRawInputBuffer((RAWINPUT *)span, &sz, sizeof(RAWINPUTHEADER)) == (UINT)-1 && GetLastError() == ERROR_NOACCESS);
    sz = 128;
    UINT n = GetRawInputBuffer((RAWINPUT *)span, &sz, sizeof(RAWINPUTHEADER));
    CHECK(n == 1 && ((RAW64 *)span)->data.mouse.lLastX == 7);

    unreg(2);
    VirtualFree(mem, 0, MEM_RELEASE);
}

static double now_us(void) { LARGE_INTEGER f, c; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&c); return (double)c.QuadPart * 1e6 / (double)f.QuadPart; }
static void bench(void)
{
    static char __attribute__((aligned(8))) buf[256 * sizeof(RAW64)];
    CHECK(reg(2, RIDEV_NOLEGACY | RIDEV_INPUTSINK, win));
    pump();
    const int N = 1000000;
    double t0 = now_us();
    for (int i = 0; i < N; i++) { MSG m; PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); }
    printf("BENCH PeekMessage empty queue: %.1f ns/call\n", (now_us() - t0) * 1000.0 / N);
    t0 = now_us();
    for (int i = 0; i < N; i++) GetMessageTime();
    printf("BENCH GetMessageTime (call overhead): %.1f ns/call\n", (now_us() - t0) * 1000.0 / N);
    t0 = now_us();
    for (int i = 0; i < N; i++) { UINT size = sizeof buf; GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER)); }
    printf("BENCH GetRawInputBuffer empty queue: %.1f ns/call\n", (now_us() - t0) * 1000.0 / N);
    double cost = 0, send = 0; int events = 0;
    for (int round = 0; round < 200; round++) {
        double s0 = now_us();
        for (int i = 0; i < 128; i++) move(1, 0, 0);
        double s1 = now_us();
        UINT size = sizeof buf, n = GetRawInputBuffer((RAWINPUT *)buf, &size, sizeof(RAWINPUTHEADER));
        cost += now_us() - s1; send += s1 - s0;
        if (n != (UINT)-1) events += (int)n;
    }
    printf("BENCH GetRawInputBuffer 128 queued mouse events: %.1f ns/event (%d events); SendInput move with raw input: %.1f ns/event\n",
           cost * 1000.0 / events, events, send * 1000.0 / (200 * 128));
    unreg(2);
}

int main(int argc, char **argv)
{
    WNDCLASSW wc = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, LoadCursorW(NULL, (LPCWSTR)IDC_ARROW), NULL, NULL, L"rawtest" };
    RegisterClassW(&wc);
    win = CreateWindowExW(0, L"rawtest", L"raw", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, NULL, NULL);
    win2 = CreateWindowExW(0, L"rawtest", L"raw2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 450, 0, 200, 200, NULL, NULL, NULL, NULL);
    SetForegroundWindow(win); SetFocus(win);
    pump();
    if (argc > 1 && !strcmp(argv[1], "bench")) { bench(); printf(fails ? "rawinput: %d failures\n" : "RAWINPUT BENCH OK\n", fails); return !!fails; }
    test_register();
    test_DefRawInputProc();
    test_buffer();
    test_buffer_probe();
    test_thread();
    test_targets();
    test_nolegacy();
    test_devnotify();
    test_coalesce();
    DestroyWindow(win2); DestroyWindow(win);
    if (fails) { printf("rawinput: %d failures\n", fails); return 1; }
    printf("RAWINPUT OK\n");
    return 0;
}
