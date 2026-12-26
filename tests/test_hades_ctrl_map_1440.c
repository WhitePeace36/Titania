/* Regression test for Hades DX11 controller button/axis mapping across ALL 6 input APIs:
 *  - Root Cause #1: synthetic evdev HID & RawInput emit Windows xusb22/xinputhid 5-axis (combined Z) + 10-button layout
 *    instead of raw Linux evdev descriptor gaps (BTN_C/BTN_Z/BTN_TL2/BTN_TR2/BTN_MODE).
 *  - Root Cause #2: tt_pad_layout_of generalizes beyond vendor==0x045e (vid != 0x054c && vid != 0x057e) including
 *    0000:0000 BT pads, non-Microsoft XInput pads, seq_buttons (BTN_C && BTN_Z && !BTN_THUMBR), KEY_BACK (158) fallback,
 *    and ABS_HAT2 trigger-hat filtering.
 *  - Root Cause #3: xinput probe_evdev/add_pad sysfs HID_ID fallback for 0000:0000 + KEY_BACK (158) / KEY_HOMEPAGE (172)
 *    handling; WGI RawGameController uses tt_pad_layout_of for Xbox-class pads.
 *  - Negative guard: Sony (054c) and Nintendo (057e) stay on native 6-axis / raw-button layout.
 *
 * usage: test_hades_ctrl_map_1440.exe DIR
 *   (TITANIA_INPUT_DIR=DIR/input, TITANIA_HID_ROOT=DIR/hid) */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define INITGUID
#define DIRECTINPUT_VERSION 0x0800
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#define WIDL_using_Windows_Gaming_Input
#include <windows.h>
#include <initguid.h>
#include <dinput.h>
#include <mmsystem.h>
#include <hidsdi.h>
#include <hidpi.h>
#include <setupapi.h>
#include <xinput.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.gaming.input.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    DWORD dwPacketNumber;
    XINPUT_GAMEPAD Gamepad;
} XINPUT_STATE_EX;
typedef DWORD (WINAPI *pfn_XInputGetStateEx)(DWORD, XINPUT_STATE_EX *);

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf(" (err=%lu)\n", GetLastError()); } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { fails++; printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); } } while (0)

static const char *dir;
static IDirectInput8A *di;
static IRawGameControllerStatics *wgi_raws;
static pfn_XInputGetStateEx fn_XInputGetStateEx;

static const char *host(const char *name)
{
    static char p[MAX_PATH];
    snprintf(p, sizeof p, "Z:%s%s", dir, name);
    for (char *q = p; *q; q++) if (*q == '/') *q = '\\';
    return p;
}
static void cmd(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    va_start(ap, fmt); int n = vsnprintf(line, sizeof line - 3, fmt, ap); va_end(ap);
    strcpy(line + n, " .");
    HANDLE f = CreateFileA(host("/cmd"), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD w = 0;
    CHECK(f != INVALID_HANDLE_VALUE && WriteFile(f, line, (DWORD)strlen(line), &w, NULL), "%s", line);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    for (int t = 0; t < 3000 && GetFileAttributesA(host("/cmd")) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
    CHECK(GetFileAttributesA(host("/cmd")) == INVALID_FILE_ATTRIBUTES, "cmd timeout: %s", line);
}

static struct got { UINT n; union { RAWINPUT ri; BYTE b[256]; }; } got[64];
static int n_got;
static LRESULT CALLBACK wproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_INPUT) {
        struct got *g = &got[n_got % 64];
        g->n = sizeof g->b;
        if (GetRawInputData((HRAWINPUT)lp, RID_INPUT, g->b, &g->n, sizeof(RAWINPUTHEADER)) != (UINT)-1)
            n_got++;
    }
    return DefWindowProcA(h, m, wp, lp);
}
static void pump(void) { MSG m; while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m); }
static void reset_raw(void) { pump(); n_got = 0; }
static BOOL wait_inputs(int want)
{
    for (int t = 0; t < 400; t++) {
        pump();
        if (n_got >= want) return TRUE;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
    }
    return FALSE;
}

static HANDLE known_raw[16];
static int n_known_raw;
static HANDLE wait_new_raw(void)
{
    for (int t = 0; t < 500; t++) {
        RAWINPUTDEVICELIST l[32]; UINT n = 32;
        n = GetRawInputDeviceList(l, &n, sizeof *l);
        for (UINT i = 0; i < n && n != (UINT)-1; i++) {
            int k = 0;
            while (k < n_known_raw && known_raw[k] != l[i].hDevice) k++;
            if (l[i].dwType == RIM_TYPEHID && k == n_known_raw) return known_raw[n_known_raw++] = l[i].hDevice;
        }
        Sleep(5);
    }
    return NULL;
}
static void wait_no_raw(void)
{
    for (int t = 0; t < 400; t++) {
        RAWINPUTDEVICELIST l[32]; UINT n = 32;
        n = GetRawInputDeviceList(l, &n, sizeof *l);
        int hid = 0;
        for (UINT i = 0; i < n && n != (UINT)-1; i++) if (l[i].dwType == RIM_TYPEHID) hid++;
        if (!hid) return;
        Sleep(5);
    }
}

static ULONG parse_buttons(PHIDP_PREPARSED_DATA pp, const BYTE *rep, UINT len)
{
    USAGE u[32]; ULONG nu = 32, m = 0;
    if (HidP_GetUsages(HidP_Input, 9, 0, u, &nu, pp, (PCHAR)rep, len) != HIDP_STATUS_SUCCESS) return ~0ul;
    for (ULONG i = 0; i < nu; i++) if (u[i] >= 1 && u[i] <= 32) m |= 1ul << (u[i] - 1);
    return m;
}
static LONG parse_axis(PHIDP_PREPARSED_DATA pp, const BYTE *rep, UINT len, USAGE u)
{
    ULONG v = 0;
    return HidP_GetUsageValue(HidP_Input, 1, 0, u, &v, pp, (PCHAR)rep, len) == HIDP_STATUS_SUCCESS ? (LONG)v : -1;
}
static BOOL read_ov(HANDLE h, OVERLAPPED *ov, BYTE *buf, DWORD len)
{
    DWORD nr = 0;
    ResetEvent(ov->hEvent);
    BOOL ok = ReadFile(h, buf, len, &nr, ov);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        if (WaitForSingleObject(ov->hEvent, 2000) != WAIT_OBJECT_0) return FALSE;
        ok = GetOverlappedResult(h, ov, &nr, FALSE);
    }
    return ok && nr == len;
}

static BOOL get_btn_range(PHIDP_PREPARSED_DATA pp, USAGE *umin, USAGE *umax)
{
    HIDP_BUTTON_CAPS bc[4]; USHORT nbc = 4;
    if (HidP_GetButtonCaps(HidP_Input, bc, &nbc, pp) != HIDP_STATUS_SUCCESS || nbc < 1) return FALSE;
    *umin = bc[0].IsRange ? bc[0].Range.UsageMin : bc[0].NotRange.Usage;
    *umax = bc[0].IsRange ? bc[0].Range.UsageMax : bc[0].NotRange.Usage;
    return TRUE;
}

static BOOL verify_getdata_button(PHIDP_PREPARSED_DATA pp, const BYTE *rep, UINT len, USAGE want_usage)
{
    HIDP_BUTTON_CAPS bc[4]; USHORT nbc = 4;
    if (HidP_GetButtonCaps(HidP_Input, bc, &nbc, pp) != HIDP_STATUS_SUCCESS || nbc < 1) return FALSE;
    USHORT want_idx = bc[0].Range.DataIndexMin + (want_usage - bc[0].Range.UsageMin);
    HIDP_DATA d[32]; ULONG nd = 32;
    if (HidP_GetData(HidP_Input, d, &nd, pp, (PCHAR)rep, len) != HIDP_STATUS_SUCCESS) return FALSE;
    for (ULONG i = 0; i < nd; i++)
        if (d[i].DataIndex == want_idx && d[i].On) return TRUE;
    return FALSE;
}

struct found_di { int n; GUID g; DWORD vid, pid; };
static BOOL CALLBACK enum_di_cb(const DIDEVICEINSTANCEA *d, void *ctx)
{
    struct found_di *f = (struct found_di *)ctx;
    if (d->guidProduct.Data1 == MAKELONG(f->vid, f->pid)) { f->g = d->guidInstance; f->n++; }
    return DIENUM_CONTINUE;
}
static BOOL wait_di(DWORD vid, DWORD pid, GUID *out)
{
    for (int t = 0; t < 400; t++) {
        struct found_di f = { 0 }; f.vid = vid; f.pid = pid;
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, enum_di_cb, &f, DIEDFL_ATTACHEDONLY);
        if (f.n >= 1) { *out = f.g; return TRUE; }
        Sleep(5);
    }
    return FALSE;
}
static IDirectInputDevice8A *open_di(const GUID *g)
{
    IDirectInputDevice8A *j = NULL;
    CHECK_HR(IDirectInput8_CreateDevice(di, g, &j, NULL), DI_OK);
    if (j) {
        CHECK_HR(IDirectInputDevice8_SetDataFormat(j, &c_dfDIJoystick2), DI_OK);
        CHECK_HR(IDirectInputDevice8_SetCooperativeLevel(j, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND), DI_OK);
        CHECK_HR(IDirectInputDevice8_Acquire(j), DI_OK);
    }
    return j;
}

static IRawGameController *wait_wgi_raw(UINT16 vid, UINT16 pid)
{
    for (int t = 0; t < 400; t++) {
        IVectorView_RawGameController *v = NULL;
        if (SUCCEEDED(IRawGameControllerStatics_get_RawGameControllers(wgi_raws, &v)) && v) {
            UINT32 n = 0;
            IVectorView_RawGameController_get_Size(v, &n);
            for (UINT32 i = 0; i < n; i++) {
                IRawGameController *rc = NULL;
                if (SUCCEEDED(IVectorView_RawGameController_GetAt(v, i, &rc)) && rc) {
                    UINT16 rv = 0, rp = 0;
                    IRawGameController_get_HardwareVendorId(rc, &rv);
                    IRawGameController_get_HardwareProductId(rc, &rp);
                    if (rv == vid && rp == pid) { IVectorView_RawGameController_Release(v); return rc; }
                    IRawGameController_Release(rc);
                }
            }
            IVectorView_RawGameController_Release(v);
        }
        Sleep(5);
    }
    return NULL;
}
static void wait_no_wgi_raw(void)
{
    for (int t = 0; t < 400; t++) {
        IVectorView_RawGameController *v = NULL;
        UINT32 n = 1;
        if (SUCCEEDED(IRawGameControllerStatics_get_RawGameControllers(wgi_raws, &v)) && v) {
            IVectorView_RawGameController_get_Size(v, &n);
            IVectorView_RawGameController_Release(v);
        }
        if (n == 0) return;
        Sleep(5);
    }
}

static BOOL wait_winmm_slot(UINT16 vid, UINT16 pid, UINT *slot_out)
{
    for (int t = 0; t < 400; t++) {
        for (UINT s = 0; s < 16; s++) {
            JOYCAPSW c = { 0 };
            if (joyGetDevCapsW(s, &c, sizeof c) == JOYERR_NOERROR && c.wMid == vid && c.wPid == pid) {
                *slot_out = s;
                return TRUE;
            }
        }
        Sleep(5);
    }
    return FALSE;
}

static BOOL wait_xinput_btn(WORD want_mask, BOOL want_on)
{
    for (int t = 0; t < 200; t++) {
        XINPUT_STATE_EX xs = { 0 };
        if (fn_XInputGetStateEx && fn_XInputGetStateEx(0, &xs) == ERROR_SUCCESS) {
            BOOL is_on = (xs.Gamepad.wButtons & want_mask) == want_mask;
            if (is_on == want_on) return TRUE;
        }
        Sleep(2);
    }
    return FALSE;
}

static BOOL wait_di_btn(IDirectInputDevice8A *j, int idx, BYTE want)
{
    for (int t = 0; t < 200; t++) {
        DIJOYSTATE2 s = { 0 };
        if (IDirectInputDevice8_GetDeviceState(j, sizeof s, &s) == DI_OK && s.rgbButtons[idx] == want) return TRUE;
        Sleep(2);
    }
    return FALSE;
}

/* Verify all 10 buttons across HID ReadFile, RawInput WM_INPUT, DirectInput, WinMM, WGI RawGameController, and XInput */
static void check_all_10_buttons(const char *tag, const char *evnode, HANDLE raw_dev, HANDLE hhid,
                                 PHIDP_PREPARSED_DATA pp, DWORD rep_len, IDirectInputDevice8A *dij,
                                 UINT winmm_slot, IRawGameController *wgi_rc, const int codes[10])
{
    static const WORD xi_bits[10] = {
        0x1000 /* A */, 0x2000 /* B */, 0x4000 /* X */, 0x8000 /* Y */,
        0x0100 /* LB */, 0x0200 /* RB */, 0x0020 /* Back */, 0x0010 /* Start */,
        0x0040 /* LThumb */, 0x0080 /* RThumb */
    };
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BYTE rbuf[64] = { 0 };
    for (int i = 0; i < 10; i++) {
        ULONG want_bit = 1ul << i;
        reset_raw();
        cmd("event %s 1 %d 1", evnode, codes[i]);
        CHECK(read_ov(hhid, &ov, rbuf, rep_len), "%s btn %d ReadFile", tag, i);
        ULONG hb = parse_buttons(pp, rbuf, rep_len);
        CHECK(hb == want_bit, "%s btn %d (code %d) ReadFile mask=%#lx want=%#lx", tag, i, codes[i], hb, want_bit);
        CHECK(verify_getdata_button(pp, rbuf, rep_len, (USAGE)(i + 1)), "%s btn %d HidP_GetData usage %d", tag, i, i + 1);
        CHECK(wait_inputs(1) && got[0].ri.header.hDevice == raw_dev &&
              parse_buttons(pp, got[0].ri.data.hid.bRawData, got[0].ri.data.hid.dwSizeHid) == want_bit,
              "%s btn %d WM_INPUT mask=%#lx want=%#lx", tag, i,
              n_got ? parse_buttons(pp, got[0].ri.data.hid.bRawData, got[0].ri.data.hid.dwSizeHid) : ~0ul, want_bit);

        CHECK(wait_di_btn(dij, i, 0x80), "%s btn %d DirectInput rgbButtons[%d]", tag, i, i);
        DIJOYSTATE2 ds = { 0 };
        CHECK_HR(IDirectInputDevice8_GetDeviceState(dij, sizeof ds, &ds), DI_OK);
        for (int k = 0; k < 10; k++)
            CHECK(ds.rgbButtons[k] == (k == i ? 0x80 : 0), "%s btn %d DI stray rgbButtons[%d]=%#x", tag, i, k, ds.rgbButtons[k]);

        JOYINFOEX ji = { sizeof ji, JOY_RETURNBUTTONS };
        CHECK(joyGetPosEx(winmm_slot, &ji) == JOYERR_NOERROR && ji.dwButtons == want_bit,
              "%s btn %d winmm dwButtons=%#lx want=%#lx", tag, i, ji.dwButtons, want_bit);

        boolean wb[10] = { 0 }; GameControllerSwitchPosition wsw[2] = { 0 }; DOUBLE wax[6] = { 0 }; UINT64 ts = 0;
        CHECK_HR(IRawGameController_GetCurrentReading(wgi_rc, 10, wb, 1, wsw, 5, wax, &ts), S_OK);
        for (int k = 0; k < 10; k++)
            CHECK(wb[k] == (k == i ? 1 : 0), "%s btn %d WGI wb[%d]=%d", tag, i, k, wb[k]);

        CHECK(wait_xinput_btn(xi_bits[i], TRUE), "%s btn %d XInput bit %#x", tag, i, xi_bits[i]);

        /* release */
        reset_raw();
        cmd("event %s 1 %d 0", evnode, codes[i]);
        CHECK(read_ov(hhid, &ov, rbuf, rep_len) && parse_buttons(pp, rbuf, rep_len) == 0,
              "%s btn %d release ReadFile", tag, i);
        CHECK(wait_inputs(1) && parse_buttons(pp, got[0].ri.data.hid.bRawData, got[0].ri.data.hid.dwSizeHid) == 0,
              "%s btn %d release WM_INPUT", tag, i);
    }
    CloseHandle(ov.hEvent);
}

/* ---- Scenario 1: Exact Hades DX11 Bluetooth Xbox Wireless Controller (0000:0000 evdev + unreadable 045e:0b13 hidraw,
 *                   full descriptor gaps 0x130..0x13e, BT axes ABS_Z/RZ right stick + ABS_BRAKE/GAS triggers) ---- */
static void test_hades_bt_xbox(void)
{
    printf("-- S1: Hades BT Xbox (0000:0000 + sysfs HID_ID 045e:0b13 + descriptor gaps + BT axes) --\n");
    cmd("hidpad 1 xbox 0");
    cmd("plug event1 xbox_bt @1");
    HANDLE raw = wait_new_raw();
    CHECK(raw != NULL, "S1 raw pad arrived");
    if (!raw) return;

    char dname[512] = ""; UINT dsz = sizeof dname;
    CHECK(GetRawInputDeviceInfoA(raw, RIDI_DEVICENAME, dname, &dsz) != (UINT)-1, "S1 RIDI_DEVICENAME");
    CHECK(strstr(dname, "VID_045E&PID_0B13&IG_00") != NULL, "S1 dname=%s", dname);

    /* Root Cause #3: probe_evdev/add_pad sysfs HID_ID recovery -> DI, winmm, WGI all see 045e:0b13 (NOT 0000:0000)! */
    GUID dig = { 0 };
    CHECK(wait_di(0x045e, 0x0b13, &dig), "S1 DirectInput did not recover 045e:0b13 from sysfs HID_ID");
    IDirectInputDevice8A *dij = open_di(&dig);
    UINT winmm_slot = 0;
    CHECK(wait_winmm_slot(0x045e, 0x0b13, &winmm_slot), "S1 winmm did not recover 045e:0b13");
    IRawGameController *wgi_rc = wait_wgi_raw(0x045e, 0x0b13);
    CHECK(wgi_rc != NULL, "S1 WGI RawGameController did not recover 045e:0b13");

    HANDLE h = CreateFileA(dname, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "S1 CreateFile HID");
    if (h != INVALID_HANDLE_VALUE && dij && wgi_rc) {
        /* Wait for RawInput's 500ms unreadable-hidraw grace window and verify preparsed parity */
        BYTE raw_pp[4096]; UINT raw_pp_len = 0;
        CHECK(GetRawInputDeviceInfoA(raw, RIDI_PREPARSEDDATA, NULL, &raw_pp_len) == 0 && raw_pp_len > 0 && raw_pp_len <= sizeof raw_pp,
              "S1 RIDI_PREPARSEDDATA size=%u", raw_pp_len);
        CHECK(GetRawInputDeviceInfoA(raw, RIDI_PREPARSEDDATA, raw_pp, &raw_pp_len) == raw_pp_len, "S1 RIDI_PREPARSEDDATA read");
        PHIDP_PREPARSED_DATA pp = NULL;
        HIDP_CAPS hc = { 0 };
        CHECK(HidD_GetPreparsedData(h, &pp) && HidP_GetCaps(pp, &hc) == HIDP_STATUS_SUCCESS, "S1 HidP_GetCaps");
        CHECK(pp && !memcmp(pp, raw_pp, raw_pp_len), "S1 HidD_GetPreparsedData == RIDI_PREPARSEDDATA");
        USAGE umin = 0, umax = 0;
        CHECK(get_btn_range(pp, &umin, &umax) && umin == 1 && umax == 10, "S1 btn range %u..%u (want 1..10)", umin, umax);
        CHECK(hc.UsagePage == 1 && hc.Usage == 5 && hc.InputReportByteLength == 14 && hc.NumberInputValueCaps == 6,
              "S1 caps len=%u val=%u (want 14, 6)", hc.InputReportByteLength, hc.NumberInputValueCaps);

        /* DirectInput, WinMM, WGI counts must all agree: 5 axes, 10 buttons, 1 POV */
        DIDEVCAPS dc = { sizeof dc };
        CHECK_HR(IDirectInputDevice8_GetCapabilities(dij, &dc), DI_OK);
        CHECK(dc.dwAxes == 5 && dc.dwButtons == 10 && dc.dwPOVs == 1, "S1 DI caps %lu/%lu/%lu", dc.dwAxes, dc.dwButtons, dc.dwPOVs);
        JOYCAPSW jc = { 0 };
        CHECK(joyGetDevCapsW(winmm_slot, &jc, sizeof jc) == JOYERR_NOERROR && jc.wNumAxes == 5 && jc.wNumButtons == 10,
              "S1 winmm caps %u/%u", jc.wNumAxes, jc.wNumButtons);
        INT32 wna = 0, wnb = 0, wns = 0;
        IRawGameController_get_AxisCount(wgi_rc, &wna);
        IRawGameController_get_ButtonCount(wgi_rc, &wnb);
        IRawGameController_get_SwitchCount(wgi_rc, &wns);
        CHECK(wna == 5 && wnb == 10 && wns == 1, "S1 WGI caps %ld/%ld/%ld (want 5/10/1)", (long)wna, (long)wnb, (long)wns);

        /* Verify ALL 10 buttons A,B,X,Y,LB,RB,Back,Start,LThumb,RThumb (skipping BTN_C/BTN_Z/BTN_TL2/BTN_TR2/BTN_MODE!) */
        static const int bt_codes[10] = { 0x130, 0x131, 0x133, 0x134, 0x136, 0x137, 0x13a, 0x13b, 0x13d, 0x13e };
        check_all_10_buttons("S1", "event1", raw, h, pp, hc.InputReportByteLength, dij, winmm_slot, wgi_rc, bt_codes);

        /* Gap keys + Guide (BTN_MODE=0x13c) must NOT light up any button 1..10, while BTN_MODE sets XInput Guide (0x0400) */
        static const int gap_codes[5] = { 0x132, 0x135, 0x138, 0x139, 0x13c };
        for (int g = 0; g < 5; g++) {
            cmd("event event1 1 %d 1", gap_codes[g]);
            if (gap_codes[g] == 0x13c) CHECK(wait_xinput_btn(0x0400, TRUE), "S1 Guide bit on BTN_MODE");
            else Sleep(10);
            JOYINFOEX ji = { sizeof ji, JOY_RETURNBUTTONS };
            CHECK(joyGetPosEx(winmm_slot, &ji) == JOYERR_NOERROR && ji.dwButtons == 0, "S1 gap %#x winmm=%#lx", gap_codes[g], ji.dwButtons);
            DIJOYSTATE2 ds = { 0 };
            CHECK_HR(IDirectInputDevice8_GetDeviceState(dij, sizeof ds, &ds), DI_OK);
            for (int k = 0; k < 10; k++) CHECK(ds.rgbButtons[k] == 0, "S1 gap %#x DI btn[%d]", gap_codes[g], k);
            cmd("event event1 1 %d 0", gap_codes[g]);
            if (gap_codes[g] == 0x13c) CHECK(wait_xinput_btn(0x0400, FALSE), "S1 Guide release");
        }

        /* Axes: BT right stick on ABS_Z(2)/ABS_RZ(5) -> Rx(0x33)/Ry(0x34); triggers on ABS_BRAKE(10)/ABS_GAS(9) -> combined Z(0x32); Rz(0x35) absent! */
        OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BYTE rbuf[64] = { 0 };
        reset_raw();
        cmd("event event1 3 2 50000");   /* ABS_Z -> Rx */
        CHECK(read_ov(h, &ov, rbuf, hc.InputReportByteLength), "S1 ReadFile Rx");
        CHECK(parse_axis(pp, rbuf, hc.InputReportByteLength, 0x33) == 50000, "S1 Rx=%ld", parse_axis(pp, rbuf, hc.InputReportByteLength, 0x33));
        CHECK(parse_axis(pp, rbuf, hc.InputReportByteLength, 0x32) == 32767, "S1 Z rest=%ld (want 32767)", parse_axis(pp, rbuf, hc.InputReportByteLength, 0x32));
        CHECK(parse_axis(pp, rbuf, hc.InputReportByteLength, 0x35) == -1, "S1 Rz must be absent");
        CHECK(wait_inputs(1) && parse_axis(pp, got[0].ri.data.hid.bRawData, got[0].ri.data.hid.dwSizeHid, 0x33) == 50000, "S1 WM_INPUT Rx");

        reset_raw();
        cmd("event event1 3 5 40000");   /* ABS_RZ -> Ry */
        CHECK(read_ov(h, &ov, rbuf, hc.InputReportByteLength) && parse_axis(pp, rbuf, hc.InputReportByteLength, 0x34) == 40000, "S1 Ry");

        reset_raw();
        cmd("event event1 3 10 65535");  /* ABS_BRAKE (LT) full -> Z=65535 */
        CHECK(read_ov(h, &ov, rbuf, hc.InputReportByteLength) && parse_axis(pp, rbuf, hc.InputReportByteLength, 0x32) == 65535, "S1 LT Z=65535");
        boolean wb[10]; GameControllerSwitchPosition wsw[1]; DOUBLE wax[5]; UINT64 ts = 0;
        CHECK_HR(IRawGameController_GetCurrentReading(wgi_rc, 10, wb, 1, wsw, 5, wax, &ts), S_OK);
        CHECK(fabs(wax[2] - 1.0) < 0.001, "S1 WGI LT wax[2]=%f", wax[2]);

        reset_raw();
        cmd("event event1 3 9 65535");   /* ABS_GAS (RT) full too -> Z=32768 */
        CHECK(read_ov(h, &ov, rbuf, hc.InputReportByteLength) && parse_axis(pp, rbuf, hc.InputReportByteLength, 0x32) == 32768, "S1 LT+RT Z=32768");

        reset_raw();
        cmd("event event1 3 10 0");      /* RT only -> Z=0 */
        CHECK(read_ov(h, &ov, rbuf, hc.InputReportByteLength) && parse_axis(pp, rbuf, hc.InputReportByteLength, 0x32) == 0, "S1 RT Z=0");
        CHECK_HR(IRawGameController_GetCurrentReading(wgi_rc, 10, wb, 1, wsw, 5, wax, &ts), S_OK);
        CHECK(fabs(wax[2] - 0.0) < 0.001, "S1 WGI RT wax[2]=%f", wax[2]);

        /* Hat check */
        reset_raw();
        cmd("event event1 3 16 1");      /* ABS_HAT0X=+1 -> Right (3) */
        CHECK(read_ov(h, &ov, rbuf, hc.InputReportByteLength) && parse_axis(pp, rbuf, hc.InputReportByteLength, 0x39) == 3, "S1 hat right");

        CloseHandle(ov.hEvent);
        if (pp) HidD_FreePreparsedData(pp);
    }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (dij) IDirectInputDevice8_Release(dij);
    if (wgi_rc) IRawGameController_Release(wgi_rc);
    cmd("unplug event1"); cmd("unhid 1");
    wait_no_raw(); wait_no_wgi_raw();
}

/* ---- Scenario 2: Standalone 0000:0000 pad (no hidraw/sysfs) + KEY_BACK (158) + KEY_HOMEPAGE (172) + ABS_HAT2 triggers ---- */
static void test_key_back_hat2_zero_id(void)
{
    printf("-- S2: Standalone 0000:0000 + KEY_BACK(158) + KEY_HOMEPAGE(172) + ABS_HAT2 triggers --\n");
    cmd("plug event2 xbox_kb_hat2");
    HANDLE raw = wait_new_raw();
    CHECK(raw != NULL, "S2 raw pad arrived");
    if (!raw) return;

    char dname[512] = ""; UINT dsz = sizeof dname;
    CHECK(GetRawInputDeviceInfoA(raw, RIDI_DEVICENAME, dname, &dsz) != (UINT)-1, "S2 RIDI_DEVICENAME");
    GUID dig = { 0 };
    CHECK(wait_di(0x0000, 0x0000, &dig), "S2 DirectInput 0000:0000");
    IDirectInputDevice8A *dij = open_di(&dig);
    UINT winmm_slot = 0;
    CHECK(wait_winmm_slot(0x0000, 0x0000, &winmm_slot), "S2 winmm 0000:0000");
    IRawGameController *wgi_rc = wait_wgi_raw(0x0000, 0x0000);
    CHECK(wgi_rc != NULL, "S2 WGI 0000:0000");
    HANDLE h = CreateFileA(dname, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "S2 CreateFile HID");

    if (h != INVALID_HANDLE_VALUE && dij && wgi_rc) {
        PHIDP_PREPARSED_DATA pp = NULL; HIDP_CAPS hc = { 0 };
        CHECK(HidD_GetPreparsedData(h, &pp) && HidP_GetCaps(pp, &hc) == HIDP_STATUS_SUCCESS, "S2 caps");
        /* ABS_HAT2Y/X are triggers, NOT a second hat -> 5 axes + 1 hat = 6 values, 14 bytes! */
        CHECK(hc.InputReportByteLength == 14 && hc.NumberInputValueCaps == 6,
              "S2 caps len=%u val=%u (want 14, 6; ABS_HAT2 skipped as hat)", hc.InputReportByteLength, hc.NumberInputValueCaps);
        INT32 wna = 0, wnb = 0, wns = 0;
        IRawGameController_get_AxisCount(wgi_rc, &wna);
        IRawGameController_get_ButtonCount(wgi_rc, &wnb);
        IRawGameController_get_SwitchCount(wgi_rc, &wns);
        CHECK(wna == 5 && wnb == 10 && wns == 1, "S2 WGI %ld/%ld/%ld (want 5/10/1)", (long)wna, (long)wnb, (long)wns);

        /* KEY_BACK (158) replaces BTN_SELECT at button index 6 (usage 7); KEY_HOMEPAGE (172) -> XInput Guide */
        static const int kb_codes[10] = { 0x130, 0x131, 0x133, 0x134, 0x136, 0x137, 158 /* KEY_BACK */, 0x13b, 0x13d, 0x13e };
        check_all_10_buttons("S2", "event2", raw, h, pp, hc.InputReportByteLength, dij, winmm_slot, wgi_rc, kb_codes);

        cmd("event event2 1 172 1");   /* KEY_HOMEPAGE -> Guide */
        CHECK(wait_xinput_btn(0x0400, TRUE), "S2 KEY_HOMEPAGE -> XInput Guide");
        JOYINFOEX ji = { sizeof ji, JOY_RETURNBUTTONS };
        CHECK(joyGetPosEx(winmm_slot, &ji) == JOYERR_NOERROR && ji.dwButtons == 0, "S2 KEY_HOMEPAGE not in 1..10");
        cmd("event event2 1 172 0");
        CHECK(wait_xinput_btn(0x0400, FALSE), "S2 KEY_HOMEPAGE release");

        /* ABS_HAT2Y(21)=LT, ABS_HAT2X(20)=RT combine into Z (0x32) */
        OVERLAPPED ov = { 0 }; ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        BYTE rbuf[64] = { 0 };
        cmd("event event2 3 21 65535");  /* ABS_HAT2Y -> LT -> Z=65535 */
        CHECK(read_ov(h, &ov, rbuf, hc.InputReportByteLength) && parse_axis(pp, rbuf, hc.InputReportByteLength, 0x32) == 65535, "S2 HAT2Y LT");
        cmd("event event2 3 21 0");
        CHECK(read_ov(h, &ov, rbuf, hc.InputReportByteLength) && parse_axis(pp, rbuf, hc.InputReportByteLength, 0x32) == 32767, "S2 HAT2Y rest");
        cmd("event event2 3 20 65535");  /* ABS_HAT2X -> RT -> Z=0 */
        CHECK(read_ov(h, &ov, rbuf, hc.InputReportByteLength) && parse_axis(pp, rbuf, hc.InputReportByteLength, 0x32) == 0, "S2 HAT2X RT");
        CloseHandle(ov.hEvent);
        if (pp) HidD_FreePreparsedData(pp);
    }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (dij) IDirectInputDevice8_Release(dij);
    if (wgi_rc) IRawGameController_Release(wgi_rc);
    cmd("unplug event2");
    wait_no_raw(); wait_no_wgi_raw();
}

/* ---- Scenario 3: Non-Microsoft XInput seq_buttons pad (046d:c21d, BTN_C && BTN_Z && !BTN_THUMBR, BTN_TL2/TR2 present) ---- */
static void test_seq_buttons_non_ms(void)
{
    printf("-- S3: Non-MS XInput seq_buttons pad (046d:c21d) --\n");
    cmd("plug event3 seqpad");
    HANDLE raw = wait_new_raw();
    CHECK(raw != NULL, "S3 raw pad arrived");
    if (!raw) return;

    char dname[512] = ""; UINT dsz = sizeof dname;
    CHECK(GetRawInputDeviceInfoA(raw, RIDI_DEVICENAME, dname, &dsz) != (UINT)-1, "S3 RIDI_DEVICENAME");
    GUID dig = { 0 };
    CHECK(wait_di(0x046d, 0xc21d, &dig), "S3 DirectInput 046d:c21d");
    IDirectInputDevice8A *dij = open_di(&dig);
    UINT winmm_slot = 0;
    CHECK(wait_winmm_slot(0x046d, 0xc21d, &winmm_slot), "S3 winmm 046d:c21d");
    IRawGameController *wgi_rc = wait_wgi_raw(0x046d, 0xc21d);
    CHECK(wgi_rc != NULL, "S3 WGI 046d:c21d");
    HANDLE h = CreateFileA(dname, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "S3 CreateFile HID");

    if (h != INVALID_HANDLE_VALUE && dij && wgi_rc) {
        PHIDP_PREPARSED_DATA pp = NULL; HIDP_CAPS hc = { 0 };
        CHECK(HidD_GetPreparsedData(h, &pp) && HidP_GetCaps(pp, &hc) == HIDP_STATUS_SUCCESS, "S3 caps");
        CHECK(hc.InputReportByteLength == 14 && hc.NumberInputValueCaps == 6,
              "S3 caps len=%u val=%u (want 14, 6)", hc.InputReportByteLength, hc.NumberInputValueCaps);
        /* seq_buttons with BTN_TL2/TR2: A=304, B=305, X=306(C), Y=307(N), LB=308(W), RB=309(Z), Back=312(TL2), Start=313(TR2), L3=314(SEL), R3=315(START) */
        static const int seq_codes[10] = { 0x130, 0x131, 0x132, 0x133, 0x134, 0x135, 0x138, 0x139, 0x13a, 0x13b };
        check_all_10_buttons("S3", "event3", raw, h, pp, hc.InputReportByteLength, dij, winmm_slot, wgi_rc, seq_codes);
        if (pp) HidD_FreePreparsedData(pp);
    }
    if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
    if (dij) IDirectInputDevice8_Release(dij);
    if (wgi_rc) IRawGameController_Release(wgi_rc);
    cmd("unplug event3");
    wait_no_raw(); wait_no_wgi_raw();
}

/* ---- Scenario 4: Negative guard — Sony (054c:0ce6) and Nintendo (057e:2009) keep native 6-axis / raw-button layout ---- */
static void test_sony_nintendo_preserved(void)
{
    printf("-- S4: Sony (054c) & Nintendo (057e) layouts preserved --\n");
    static const struct { const char *kind; const char *node; UINT16 vid, pid; } devs[2] = {
        { "sony", "event4", 0x054c, 0x0ce6 },
        { "nintendo", "event5", 0x057e, 0x2009 },
    };
    for (int i = 0; i < 2; i++) {
        cmd("plug %s %s", devs[i].node, devs[i].kind);
        HANDLE raw = wait_new_raw();
        CHECK(raw != NULL, "S4 %s raw arrived", devs[i].kind);
        if (!raw) continue;
        char dname[512] = ""; UINT dsz = sizeof dname;
        CHECK(GetRawInputDeviceInfoA(raw, RIDI_DEVICENAME, dname, &dsz) != (UINT)-1, "S4 %s dname", devs[i].kind);
        HANDLE h = CreateFileA(dname, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            PHIDP_PREPARSED_DATA pp = NULL; HIDP_CAPS hc = { 0 };
            CHECK(HidD_GetPreparsedData(h, &pp) && HidP_GetCaps(pp, &hc) == HIDP_STATUS_SUCCESS, "S4 %s caps", devs[i].kind);
            /* Native evdev: 6 axes + 1 hat = 7 values, 15 buttons -> 1 + 12 + 2 + 1 = 16 bytes! */
            CHECK(hc.InputReportByteLength == 16 && hc.NumberInputValueCaps == 7,
                  "S4 %s len=%u val=%u (want 16, 7)", devs[i].kind, hc.InputReportByteLength, hc.NumberInputValueCaps);
            if (pp) HidD_FreePreparsedData(pp);
            CloseHandle(h);
        }
        GUID dig = { 0 };
        CHECK(wait_di(devs[i].vid, devs[i].pid, &dig), "S4 %s DI", devs[i].kind);
        IDirectInputDevice8A *dij = open_di(&dig);
        if (dij) {
            DIDEVCAPS dc = { sizeof dc };
            CHECK_HR(IDirectInputDevice8_GetCapabilities(dij, &dc), DI_OK);
            CHECK(dc.dwAxes == 6 && dc.dwButtons == 15, "S4 %s DI %lu/%lu (want 6/15)", devs[i].kind, dc.dwAxes, dc.dwButtons);
            IDirectInputDevice8_Release(dij);
        }
        IRawGameController *wgi_rc = wait_wgi_raw(devs[i].vid, devs[i].pid);
        if (wgi_rc) {
            INT32 wna = 0, wnb = 0;
            IRawGameController_get_AxisCount(wgi_rc, &wna);
            IRawGameController_get_ButtonCount(wgi_rc, &wnb);
            CHECK(wna == 6 && wnb == 15, "S4 %s WGI %ld/%ld (want 6/15)", devs[i].kind, (long)wna, (long)wnb);
            IRawGameController_Release(wgi_rc);
        }
        cmd("unplug %s", devs[i].node);
        wait_no_raw(); wait_no_wgi_raw();
    }
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc < 2) { printf("usage: %s DIR\n", argv[0]); return 2; }
    dir = argv[1];

    HMODULE xi = LoadLibraryA("xinput1_4.dll");
    if (xi) fn_XInputGetStateEx = (pfn_XInputGetStateEx)(void *)GetProcAddress(xi, (LPCSTR)100);
    CHECK(fn_XInputGetStateEx != NULL, "XInputGetStateEx #100");

    CHECK_HR(RoInitialize(RO_INIT_MULTITHREADED), S_OK);
    {
        HSTRING s = NULL;
        const WCHAR *cls = L"Windows.Gaming.Input.RawGameController";
        WindowsCreateString(cls, (UINT32)wcslen(cls), &s);
        CHECK_HR(RoGetActivationFactory(s, &IID_IRawGameControllerStatics, (void **)&wgi_raws), S_OK);
        WindowsDeleteString(s);
    }
    CHECK_HR(DirectInput8Create(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL), DI_OK);

    WNDCLASSA wc = { 0 }; wc.lpfnWndProc = wproc; wc.lpszClassName = "tt_hcm1440";
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowA("tt_hcm1440", "", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    ShowWindow(hwnd, SW_SHOW); SetActiveWindow(hwnd);
    RAWINPUTDEVICE rid = { 1, 5, RIDEV_INPUTSINK, hwnd };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid), "RegisterRawInputDevices");

    if (di && wgi_raws && hwnd) {
        test_hades_bt_xbox();
        test_key_back_hat2_zero_id();
        test_seq_buttons_non_ms();
        test_sony_nintendo_preserved();
    }

    cmd("quit");
    DestroyWindow(hwnd);
    if (di) IDirectInput8_Release(di);
    if (wgi_raws) IRawGameControllerStatics_Release(wgi_raws);
    RoUninitialize();
    printf(fails ? "%d FAILED\n" : "TEST_HADES_CTRL_MAP_1440 OK\n", fails);
    return fails != 0;
}
