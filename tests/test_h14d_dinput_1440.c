/*
 * Hunt-14 Priority #2B regression test: DirectInput, WGI, WGI-FF, XInput, HID
 *   H14D-3  [P1] src/dinput.cpp: CreateEffect unprobed e->dwSize AV + Effect leak
 *   H14D-4  [P1] src/dinput.cpp: Effect::Download concurrent double-upload slot leak & Start stale joy_id
 *   H14D-5  [P1] src/dinput.cpp: GetDeviceData discards queued events & overflow before probing full out
 *   H14D-6  [P1] src/wgi.cpp: ~ControllerPart tt_unwind_ending, fire()/reconcile() AppCall/probe/UnwindUndo,
 *                CustomControllerWrap AppCall + GetIids ng readability probe
 *   H14D-8  [P2] src/xinput.cpp, wgi.cpp, dinput.cpp, hid.cpp: signed 32/64-bit overflow in axis scaling
 *   H14D-9  [P2] src/wgi_ff.cpp: Effect::play_len signed 64-bit overflow truncating INT64_MAX+envelope to 1 ms
 *   H14D-10 [P2] src/dinput.cpp, wgi.cpp, hid.cpp: OOM & null safety smoke checks
 *   H14D-11 [P2] src/xinput.cpp: SYN_DROPPED drain loop EINTR retry / resync
 *   H14D-14 [P3] src/dinput.cpp: tt_dinput_foreground_lost vs Acquire exclusive mouse race
 *
 * Usage:
 *   test_h14d_dinput_1440.exe <dir>
 *   (TITANIA_INPUT_DIR=<dir>/in, TITANIA_HID_ROOT=<dir>/hid)
 */
#define _WIN32_WINNT 0x0A00
#define DIRECTINPUT_VERSION 0x0800
#define COBJMACROS
#define INITGUID
#define WIDL_using_Windows_Foundation
#define WIDL_using_Windows_Foundation_Collections
#define WIDL_using_Windows_Foundation_Numerics
#define WIDL_using_Windows_Gaming_Input
#define WIDL_using_Windows_Gaming_Input_ForceFeedback
#include <windows.h>
#include <initguid.h>
#include <dinput.h>
#include <hidsdi.h>
#include <setupapi.h>
#include <xinput.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.gaming.input.h>
#include <windows.gaming.input.forcefeedback.h>
#undef Size
#include <limits.h>
#include <math.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { DWORD e_ = GetLastError(); fails++; \
    printf("FAIL line %d: %s (err=%lu) ", __LINE__, #c, (unsigned long)e_); \
    printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static const char *g_dir;
static void *g_noaccess;

static const char *host_path(char *buf, size_t cap, const char *rel)
{
    snprintf(buf, cap, "Z:%s/%s", g_dir, rel);
    for (char *p = buf; *p; p++) if (*p == '/') *p = '\\';
    return buf;
}

static void trigger_cmd(const char *name)
{
    char p[MAX_PATH];
    HANDLE f = CreateFileA(host_path(p, sizeof p, name), GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(f, "1\n", 2, &w, NULL);
        CloseHandle(f);
    }
    for (int t = 0; t < 2000 && GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES; t++) Sleep(1);
}

static size_t read_host_file(const char *rel, char *buf, size_t cap)
{
    char p[MAX_PATH];
    HANDLE f = CreateFileA(host_path(p, sizeof p, rel), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    DWORD n = 0;
    if (f != INVALID_HANDLE_VALUE) {
        ReadFile(f, buf, (DWORD)(cap - 1), &n, NULL);
        CloseHandle(f);
    }
    buf[n] = 0;
    return n;
}

static volatile LONG g_veh_armed;
static volatile DWORD g_veh_code;
static jmp_buf g_veh_jb;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (InterlockedCompareExchange(&g_veh_armed, 0, 1) == 1) {
        g_veh_code = ep->ExceptionRecord->ExceptionCode;
        longjmp(g_veh_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ============================================================================
 * 1. H14D-8a: HID HidP_GetScaledUsageValue / HidP_SetScaledUsageValue 32-bit span
 * ============================================================================ */
static const GUID kHidGuid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };

static void test_h14d_8_hid(void)
{
    HDEVINFO info = SetupDiGetClassDevsW(&kHidGuid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(info != INVALID_HANDLE_VALUE, "H14D-8 HID SetupDiGetClassDevsW");
    if (info == INVALID_HANDLE_VALUE) return;

    HANDLE h = INVALID_HANDLE_VALUE;
    SP_DEVICE_INTERFACE_DATA did;
    did.cbSize = sizeof did;
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(info, NULL, &kHidGuid, i, &did); i++) {
        BYTE buf[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
        det->cbSize = sizeof(*det);
        if (!SetupDiGetDeviceInterfaceDetailW(info, &did, det, sizeof buf, NULL, NULL)) continue;
        HANDLE cand = CreateFileW(det->DevicePath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                  NULL, OPEN_EXISTING, 0, NULL);
        if (cand == INVALID_HANDLE_VALUE) continue;
        HIDD_ATTRIBUTES attr;
        attr.Size = sizeof attr;
        if (HidD_GetAttributes(cand, &attr) && attr.VendorID == 0x1209 && attr.ProductID == 0x1440) {
            h = cand;
            break;
        }
        CloseHandle(cand);
    }
    SetupDiDestroyDeviceInfoList(info);
    CHECK(h != INVALID_HANDLE_VALUE, "H14D-8 open synthetic HID 1209:1440");
    if (h == INVALID_HANDLE_VALUE) return;

    PHIDP_PREPARSED_DATA pp = NULL;
    CHECK(HidD_GetPreparsedData(h, &pp) && pp != NULL, "H14D-8 HidD_GetPreparsedData");
    if (pp) {
        HIDP_CAPS caps;
        CHECK(HidP_GetCaps(pp, &caps) == HIDP_STATUS_SUCCESS && caps.InputReportByteLength == 5,
              "H14D-8 HidP_GetCaps len=%u", (unsigned)caps.InputReportByteLength);

        const LONG vals[] = { INT32_MIN, -1000000000, 0, 1000000000, INT32_MAX };
        for (size_t i = 0; i < sizeof vals / sizeof vals[0]; i++) {
            BYTE rep[5] = { 0 };
            int32_t raw = vals[i];
            memcpy(rep + 1, &raw, 4);
            LONG got = 12345;
            NTSTATUS st = HidP_GetScaledUsageValue(HidP_Input, 1, 0, 0x30, &got, pp, (char *)rep, 5);
            CHECK(st == HIDP_STATUS_SUCCESS && got == vals[i],
                  "H14D-8 GetScaledUsageValue(%ld) st=0x%08lx got=%ld",
                  (long)vals[i], (unsigned long)st, (long)got);

            BYTE out_rep[5] = { 0 };
            st = HidP_SetScaledUsageValue(HidP_Input, 1, 0, 0x30, vals[i], pp, (char *)out_rep, 5);
            int32_t written = 0;
            memcpy(&written, out_rep + 1, 4);
            CHECK(st == HIDP_STATUS_SUCCESS && written == vals[i],
                  "H14D-8 SetScaledUsageValue(%ld) st=0x%08lx wrote=%ld",
                  (long)vals[i], (unsigned long)st, (long)written);
        }
        HidD_FreePreparsedData(pp);
    }
    CloseHandle(h);
}

/* ============================================================================
 * 2. DirectInput helpers + H14D-3, H14D-4, H14D-5, H14D-8 (dinput), H14D-10, H14D-14
 * ============================================================================ */
static struct { DWORD product; GUID guid; BOOL found; } g_di_find;
static BOOL CALLBACK di_enum_cb(const DIDEVICEINSTANCEA *inst, void *ctx)
{
    (void)ctx;
    if (inst->guidProduct.Data1 == g_di_find.product) {
        g_di_find.guid = inst->guidInstance;
        g_di_find.found = TRUE;
        return DIENUM_STOP;
    }
    return DIENUM_CONTINUE;
}

static BOOL di_wait_device(IDirectInput8A *di, DWORD vid, DWORD pid, GUID *out_guid)
{
    g_di_find.product = vid | (pid << 16);
    g_di_find.found = FALSE;
    for (int t = 0; t < 400 && !g_di_find.found; t++) {
        IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, di_enum_cb, NULL, DIEDFL_ATTACHEDONLY);
        if (!g_di_find.found) Sleep(5);
    }
    if (g_di_find.found) *out_guid = g_di_find.guid;
    return g_di_find.found;
}

static int g_enum_eff_count;
static BOOL CALLBACK count_eff_cb(LPDIRECTINPUTEFFECT ef, void *ctx)
{
    (void)ctx;
    if (ef) IDirectInputEffect_Release(ef);
    g_enum_eff_count++;
    return DIENUM_CONTINUE;
}

typedef struct {
    IDirectInputEffect *ef;
    HANDLE go;
    HRESULT hr;
} DlArgs;

static DWORD WINAPI dl_worker(void *p)
{
    DlArgs *a = (DlArgs *)p;
    WaitForSingleObject(a->go, 2000);
    a->hr = IDirectInputEffect_Download(a->ef);
    return 0;
}

static int g_enum_sem_count;
static BOOL CALLBACK enum_sem_cb(LPCDIDEVICEINSTANCEA inst, LPDIRECTINPUTDEVICE8A dev, DWORD flags, DWORD rem, void *ctx)
{
    (void)inst; (void)flags; (void)rem; (void)ctx;
    if (dev) g_enum_sem_count++;
    return DIENUM_STOP;
}

static void test_dinput_suite(HWND hwnd)
{
    IDirectInput8A *di = NULL;
    HRESULT hr = DirectInput8Create(GetModuleHandleA(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8A, (void **)&di, NULL);
    CHECK(hr == DI_OK && di != NULL, "DI8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) return;

    GUID stick_guid;
    CHECK(di_wait_device(di, 0x046D, 0xC215, &stick_guid), "find synthetic FF stick 046d:c215");
    if (!g_di_find.found) { IDirectInput8_Release(di); return; }

    IDirectInputDevice8A *dev = NULL;
    CHECK(IDirectInput8_CreateDevice(di, &stick_guid, &dev, NULL) == DI_OK && dev != NULL, "CreateDevice stick");
    if (!dev) { IDirectInput8_Release(di); return; }
    CHECK(IDirectInputDevice8_SetDataFormat(dev, &c_dfDIJoystick2) == DI_OK, "SetDataFormat");

    /* --- H14D-8: DirectInput DIPROP_CALIBRATION & scale_axis on [INT32_MIN, INT32_MAX] --- */
    {
        DIPROPCAL cal;
        memset(&cal, 0, sizeof cal);
        cal.diph.dwSize = sizeof cal;
        cal.diph.dwHeaderSize = sizeof cal.diph;
        cal.diph.dwObj = DIJOFS_X;
        cal.diph.dwHow = DIPH_BYOFFSET;
        hr = IDirectInputDevice8_GetProperty(dev, DIPROP_CALIBRATION, &cal.diph);
        CHECK(hr == DI_OK && cal.lMin == INT32_MIN && cal.lMax == INT32_MAX &&
              (cal.lCenter == -1 || cal.lCenter == 0),
              "H14D-8 DIPROP_CALIBRATION hr=0x%08lx min=%ld max=%ld center=%ld",
              (unsigned long)hr, (long)cal.lMin, (long)cal.lMax, (long)cal.lCenter);
    }

    /* --- H14D-5: GetDeviceData must NOT erase events or clear DI_BUFFEROVERFLOW on partial out probe failure --- */
    {
        DIPROPDWORD bs = { { sizeof bs, sizeof(DIPROPHEADER), 0, DIPH_DEVICE }, 3 };
        CHECK(IDirectInputDevice8_SetProperty(dev, DIPROP_BUFFERSIZE, &bs.diph) == DI_OK, "H14D-5 SetProperty BUFFERSIZE=3");
        CHECK(IDirectInputDevice8_SetCooperativeLevel(dev, hwnd, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND) == DI_OK, "H14D-5 SetCoop");
        CHECK(IDirectInputDevice8_Acquire(dev) == DI_OK, "H14D-5 Acquire");

        /* Inject 5 distinct X axis events so 3-item queue overflows and retains 3 events + overflow=true */
        trigger_cmd("cmd_burst");
        DIJOYSTATE2 st;
        memset(&st, 0, sizeof st);
        for (int t = 0; t < 200; t++) {
            DWORD peek_n = 3;
            DIDEVICEOBJECTDATA peek_buf[3];
            hr = IDirectInputDevice8_GetDeviceData(dev, sizeof(DIDEVICEOBJECTDATA), peek_buf, &peek_n, DIGDD_PEEK);
            if (hr == DI_BUFFEROVERFLOW && peek_n == 3) break;
            Sleep(5);
        }
        /* Check H14D-8 scale_axis at raw ABS_X=0 (final burst event sets ABS_X=0 -> midpoint ~32768) */
        CHECK(IDirectInputDevice8_GetDeviceState(dev, sizeof st, &st) == DI_OK, "H14D-8 GetDeviceState");
        CHECK(st.lX >= 32760 && st.lX <= 32775, "H14D-8 DI scale_axis at raw 0: lX=%ld (expected ~32768)", (long)st.lX);

        /* Place out buffer so element 0 is writable and element 1 hits PAGE_NOACCESS */
        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(two != NULL, "H14D-5 VirtualAlloc");
        if (two) {
            DWORD oldp = 0;
            VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
            DIDEVICEOBJECTDATA *partial = (DIDEVICEOBJECTDATA *)(two + 4096 - sizeof(DIDEVICEOBJECTDATA));
            DWORD cnt = 3;
            hr = IDirectInputDevice8_GetDeviceData(dev, sizeof(DIDEVICEOBJECTDATA), partial, &cnt, 0);
            CHECK(hr == E_POINTER, "H14D-5 partial out expected E_POINTER got 0x%08lx", (unsigned long)hr);

            /* Events and overflow flag MUST still be intact! */
            DIDEVICEOBJECTDATA good[3];
            DWORD got = 3;
            hr = IDirectInputDevice8_GetDeviceData(dev, sizeof(DIDEVICEOBJECTDATA), good, &got, 0);
            CHECK(hr == DI_BUFFEROVERFLOW && got == 3,
                  "H14D-5 rollback after E_POINTER: hr=0x%08lx got=%lu (expected DI_BUFFEROVERFLOW & 3)",
                  (unsigned long)hr, (unsigned long)got);
            VirtualFree(two, 0, MEM_RELEASE);
        }
        IDirectInputDevice8_Unacquire(dev);
    }

    /* --- H14D-3: CreateEffect unprobed e->dwSize AV + Effect leak --- */
    {
        IDirectInputEffect *ef = (IDirectInputEffect *)(uintptr_t)0x1234;
        HRESULT c_hr = DI_OK;
        int faulted = 0;
        if (setjmp(g_veh_jb) == 0) {
            InterlockedExchange(&g_veh_armed, 1);
            c_hr = IDirectInputDevice8_CreateEffect(dev, &GUID_ConstantForce, (const DIEFFECT *)g_noaccess, &ef, NULL);
            InterlockedExchange(&g_veh_armed, 0);
        } else {
            faulted = 1;
        }
        CHECK(!faulted && c_hr == E_POINTER && ef == NULL,
              "H14D-3 CreateEffect bad e: faulted=%d code=0x%08lx hr=0x%08lx ef=%p",
              faulted, (unsigned long)g_veh_code, (unsigned long)c_hr, (void *)ef);

        g_enum_eff_count = 0;
        IDirectInputDevice8_EnumCreatedEffectObjects(dev, count_eff_cb, NULL, 0);
        CHECK(g_enum_eff_count == 0, "H14D-3 CreateEffect leaked Effect (count=%d)", g_enum_eff_count);

        /* Also unprobed g and read-only out */
        ef = NULL;
        hr = IDirectInputDevice8_CreateEffect(dev, (const GUID *)g_noaccess, NULL, &ef, NULL);
        CHECK(hr == E_POINTER, "H14D-3 CreateEffect bad g hr=0x%08lx", (unsigned long)hr);
        hr = IDirectInputDevice8_CreateEffect(dev, &GUID_ConstantForce, NULL, (IDirectInputEffect **)g_noaccess, NULL);
        CHECK(hr == E_POINTER, "H14D-3 CreateEffect bad out hr=0x%08lx", (unsigned long)hr);
    }

    /* --- H14D-4: Effect::Download concurrent double-upload & Start --- */
    {
        CHECK(IDirectInputDevice8_SetCooperativeLevel(dev, hwnd, DISCL_EXCLUSIVE | DISCL_BACKGROUND) == DI_OK, "H14D-4 SetCoop excl");
        CHECK(IDirectInputDevice8_Acquire(dev) == DI_OK, "H14D-4 Acquire excl");

        DWORD axes[1] = { DIJOFS_X };
        LONG dirs[1] = { 10000 };
        DICONSTANTFORCE cf = { 5000 };
        DIEFFECT de;
        memset(&de, 0, sizeof de);
        de.dwSize = sizeof de;
        de.dwFlags = DIEFF_CARTESIAN | DIEFF_OBJECTOFFSETS;
        de.dwDuration = 1000000;
        de.dwGain = 10000;
        de.dwTriggerButton = DIEB_NOTRIGGER;
        de.cAxes = 1;
        de.rgdwAxes = axes;
        de.rglDirection = dirs;
        de.cbTypeSpecificParams = sizeof cf;
        de.lpvTypeSpecificParams = &cf;

        /* Run 12 rounds of 3 threads concurrently calling Download() on a fresh un-downloaded effect */
        int leaked_slots = 0;
        for (int round = 0; round < 12; round++) {
            IDirectInputEffect *ef = NULL;
            hr = IDirectInputDevice8_CreateEffect(dev, &GUID_ConstantForce, NULL, &ef, NULL);
            if (hr != DI_OK || !ef) { CHECK(0, "H14D-4 CreateEffect round %d", round); break; }
            hr = IDirectInputEffect_SetParameters(ef, &de, DIEP_ALLPARAMS | DIEP_NODOWNLOAD);
            CHECK(hr == DI_DOWNLOADSKIPPED, "H14D-4 SetParameters NODOWNLOAD hr=0x%08lx", (unsigned long)hr);

            HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
            DlArgs args[3];
            HANDLE th[3];
            for (int t = 0; t < 3; t++) {
                args[t].ef = ef; args[t].go = go; args[t].hr = E_FAIL;
                th[t] = CreateThread(NULL, 0, dl_worker, &args[t], 0, NULL);
            }
            Sleep(1);
            SetEvent(go);
            WaitForMultipleObjects(3, th, TRUE, 2000);
            for (int t = 0; t < 3; t++) {
                CloseHandle(th[t]);
                CHECK(args[t].hr == DI_OK, "H14D-4 round %d thread %d Download hr=0x%08lx", round, t, (unsigned long)args[t].hr);
            }
            CloseHandle(go);
            CHECK(IDirectInputEffect_Unload(ef) == DI_OK, "H14D-4 Unload");
            IDirectInputEffect_Release(ef);
        }
        /* Inspect event1.ff: every uploaded slot ID MUST have a matching erase ID */
        char fflog[65536];
        read_host_file("in/event1.ff", fflog, sizeof fflog);
        int uploaded_seen[128] = { 0 }, erased_seen[128] = { 0 };
        for (char *p = fflog; *p; ) {
            char *nl = strchr(p, '\n');
            if (nl) *nl = 0;
            int id = -1;
            if (sscanf(p, "upload %d ", &id) == 1 && id >= 0 && id < 128) uploaded_seen[id] = 1;
            else if (sscanf(p, "erase %d", &id) == 1 && id >= 0 && id < 128) erased_seen[id] = 1;
            if (!nl) break;
            p = nl + 1;
        }
        for (int i = 0; i < 128; i++) if (uploaded_seen[i] && !erased_seen[i]) leaked_slots++;
        CHECK(leaked_slots == 0, "H14D-4 concurrent Download leaked %d FF slots", leaked_slots);

        IDirectInputDevice8_Unacquire(dev);
    }

    /* --- H14D-14: Exclusive mouse foreground-loss vs Acquire/Unacquire hygiene --- */
    {
        IDirectInputDevice8A *mouse = NULL;
        if (IDirectInput8_CreateDevice(di, &GUID_SysMouse, &mouse, NULL) == DI_OK && mouse) {
            CHECK(IDirectInputDevice8_SetDataFormat(mouse, &c_dfDIMouse) == DI_OK, "H14D-14 mouse format");
            CHECK(IDirectInputDevice8_SetCooperativeLevel(mouse, hwnd, DISCL_EXCLUSIVE | DISCL_FOREGROUND) == DI_OK, "H14D-14 mouse coop");
            for (int i = 0; i < 5; i++) {
                IDirectInputDevice8_Acquire(mouse);
                IDirectInputDevice8_Unacquire(mouse);
            }
            IDirectInputDevice8_Release(mouse);
        }
    }

    /* --- H14D-10: EnumDevicesBySemantics smoke check --- */
    {
        DIACTIONA act;
        memset(&act, 0, sizeof act);
        act.uAppData = 1;
        act.dwSemantic = DIAXIS_ANY_1;
        act.lptszActionName = "Axis1";
        DIACTIONFORMATA af;
        memset(&af, 0, sizeof af);
        af.dwSize = sizeof af;
        af.dwActionSize = sizeof act;
        af.dwDataSize = 4;
        af.dwNumActions = 1;
        af.rgoAction = &act;
        af.guidActionMap = GUID_ConstantForce;
        af.dwGenre = 0x01000000u; /* DIVIRTUAL_FIGHTING_HAND2HAND */
        g_enum_sem_count = 0;
        CHECK(IDirectInput8_EnumDevicesBySemantics(di, NULL, &af, enum_sem_cb, NULL, DIEDBSFL_ATTACHEDONLY) == DI_OK && g_enum_sem_count == 1,
              "H14D-10 EnumDevicesBySemantics count=%d", g_enum_sem_count);
    }

    IDirectInputDevice8_Release(dev);
    IDirectInput8_Release(di);
}

/* ============================================================================
 * 3. H14D-8b (XInput) + H14D-11 (SYN_DROPPED resync)
 * ============================================================================ */
static void test_xinput_suite(void)
{
    XINPUT_STATE st;
    DWORD err = ERROR_DEVICE_NOT_CONNECTED;
    for (int t = 0; t < 300; t++) {
        memset(&st, 0, sizeof st);
        err = XInputGetState(0, &st);
        if (err == ERROR_SUCCESS && st.Gamepad.bLeftTrigger > 100 && st.Gamepad.bLeftTrigger < 150) break;
        Sleep(5);
    }
    CHECK(err == ERROR_SUCCESS, "H14D-8 XInputGetState err=%lu", (unsigned long)err);
    /* event2 has ABS_X/ABS_Z range [INT32_MIN, INT32_MAX] with initial values ABS_X=0, ABS_Z=0:
     * Midpoint of [-32768..32767] is -1..0; midpoint of [0..255] is 127..128. */
    CHECK(st.Gamepad.sThumbLX >= -2 && st.Gamepad.sThumbLX <= 2,
          "H14D-8 XInput stick(0) overflow: sThumbLX=%d (expected ~0)", (int)st.Gamepad.sThumbLX);
    CHECK(st.Gamepad.bLeftTrigger >= 126 && st.Gamepad.bLeftTrigger <= 129,
          "H14D-8 XInput trigger(0) overflow: bLeftTrigger=%u (expected ~127)", (unsigned)st.Gamepad.bLeftTrigger);

    /* Trigger SYN_DROPPED followed by ABS_X=INT32_MAX, ABS_Z=INT32_MAX, BTN_A=1 */
    trigger_cmd("cmd_syndrop");
    for (int t = 0; t < 300; t++) {
        if (XInputGetState(0, &st) == ERROR_SUCCESS && (st.Gamepad.wButtons & XINPUT_GAMEPAD_A)) break;
        Sleep(5);
    }
    CHECK((st.Gamepad.wButtons & XINPUT_GAMEPAD_A) != 0, "H14D-11 SYN_DROPPED button A after resync");
    CHECK(st.Gamepad.sThumbLX == 32767, "H14D-8 XInput stick(INT32_MAX)=%d (expected 32767)", (int)st.Gamepad.sThumbLX);
    CHECK(st.Gamepad.bLeftTrigger == 255, "H14D-8 XInput trigger(INT32_MAX)=%u (expected 255)", (unsigned)st.Gamepad.bLeftTrigger);
}

/* ============================================================================
 * 4. H14D-6 (WGI) + H14D-8 (WGI Dev::unit) + H14D-9 (WGI-FF play_len overflow)
 * ============================================================================ */
static const GUID kIID_FacMgrStatics = { 0x36CB66E3, 0xD0A1, 0x4986, { 0xA2, 0x4C, 0x40, 0xB1, 0x37, 0xDE, 0xBA, 0x9E } };
static const GUID kIID_FacMgrStatics2 = { 0xEACE5644, 0x19DF, 0x4115, { 0xB3, 0x2A, 0x27, 0x93, 0xE2, 0xAE, 0xA3, 0xBB } };
static const GUID kIID_DummyInner = { 0x99887766, 0x5544, 0x3322, { 0x11, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF } };

typedef struct {
    void **vtbl;
    LONG refs;
    int get_iids_calls;
} MockInnerObj;

static HRESULT WINAPI mi_qi(IUnknown *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &kIID_DummyInner)) {
        InterlockedIncrement(&((MockInnerObj *)t)->refs);
        *out = t;
        return S_OK;
    }
    return E_NOINTERFACE; /* intentionally NOT IGameController so WGI uses CustomControllerWrap */
}
static ULONG WINAPI mi_ar(IUnknown *t) { return (ULONG)InterlockedIncrement(&((MockInnerObj *)t)->refs); }
static ULONG WINAPI mi_rel(IUnknown *t) { return (ULONG)InterlockedDecrement(&((MockInnerObj *)t)->refs); }
static HRESULT WINAPI mi_get_iids(IUnknown *t, ULONG *c, GUID **g)
{
    ((MockInnerObj *)t)->get_iids_calls++;
    *c = 4;
    *g = (GUID *)g_noaccess; /* bogus unmapped pointer: CustomControllerWrap::GetIids MUST probe before reading! */
    return S_OK;
}
static HRESULT WINAPI mi_get_name(IUnknown *t, HSTRING *n) { (void)t; *n = NULL; return S_OK; }
static HRESULT WINAPI mi_get_trust(IUnknown *t, int *tr) { (void)t; *tr = 0; return S_OK; }
static void *g_mi_vtbl[6] = { (void *)mi_qi, (void *)mi_ar, (void *)mi_rel, (void *)mi_get_iids, (void *)mi_get_name, (void *)mi_get_trust };

typedef struct {
    void **vtbl;
    LONG refs;
    MockInnerObj *inner;
} MockWrapFactory;

static HRESULT WINAPI mf_qi(IUnknown *t, REFIID iid, void **out)
{
    (void)iid;
    InterlockedIncrement(&((MockWrapFactory *)t)->refs);
    *out = t;
    return S_OK;
}
static ULONG WINAPI mf_ar(IUnknown *t) { return (ULONG)InterlockedIncrement(&((MockWrapFactory *)t)->refs); }
static ULONG WINAPI mf_rel(IUnknown *t) { return (ULONG)InterlockedDecrement(&((MockWrapFactory *)t)->refs); }
static HRESULT WINAPI mf_noop(IUnknown *t) { (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mf_create(IUnknown *t, void *prov, IInspectable **out)
{
    (void)prov;
    MockWrapFactory *f = (MockWrapFactory *)t;
    InterlockedIncrement(&f->inner->refs);
    *out = (IInspectable *)f->inner;
    return S_OK;
}
static HRESULT WINAPI mf_added(IUnknown *t, void *gc) { (void)t; (void)gc; return S_OK; }
static HRESULT WINAPI mf_removed(IUnknown *t, void *gc) { (void)t; (void)gc; return S_OK; }
static void *g_mf_vtbl[9] = {
    (void *)mf_qi, (void *)mf_ar, (void *)mf_rel,
    (void *)mf_noop, (void *)mf_noop, (void *)mf_noop,
    (void *)mf_create, (void *)mf_added, (void *)mf_removed
};

typedef struct {
    void **vtbl;
    LONG refs;
    HANDLE fired;
    LONG calls;
} MockAddedHandler;

static HRESULT WINAPI ah_qi(IUnknown *t, REFIID iid, void **out)
{
    (void)iid;
    InterlockedIncrement(&((MockAddedHandler *)t)->refs);
    *out = t;
    return S_OK;
}
static ULONG WINAPI ah_ar(IUnknown *t) { return (ULONG)InterlockedIncrement(&((MockAddedHandler *)t)->refs); }
static ULONG WINAPI ah_ar_throw(IUnknown *t)
{
    (void)t;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return 1;
}
static ULONG WINAPI ah_rel(IUnknown *t) { return (ULONG)InterlockedDecrement(&((MockAddedHandler *)t)->refs); }
static HRESULT WINAPI ah_invoke(IUnknown *t, void *sender, void *args)
{
    (void)sender; (void)args;
    MockAddedHandler *h = (MockAddedHandler *)t;
    InterlockedIncrement(&h->calls);
    if (h->fired) SetEvent(h->fired);
    return S_OK;
}
static void *g_ah_good_vtbl[4] = { (void *)ah_qi, (void *)ah_ar, (void *)ah_rel, (void *)ah_invoke };
static void *g_ah_bad_vtbl[4] = { (void *)ah_qi, (void *)ah_ar, (void *)ah_rel, NULL /* filled with g_noaccess */ };
static void *g_ah_throw_vtbl[4] = { (void *)ah_qi, (void *)ah_ar_throw, (void *)ah_rel, (void *)ah_invoke };

static void *wgi_activate(const WCHAR *cls)
{
    HSTRING s = NULL;
    IInspectable *o = NULL;
    WindowsCreateString(cls, (UINT32)wcslen(cls), &s);
    if (RoActivateInstance(s, &o) != S_OK) o = NULL;
    WindowsDeleteString(s);
    return o;
}

static void test_wgi_suite(void)
{
    HSTRING s = NULL;
    IRawGameControllerStatics *raws = NULL;
    WindowsCreateString(L"Windows.Gaming.Input.RawGameController", 38, &s);
    HRESULT hr = RoGetActivationFactory(s, &IID_IRawGameControllerStatics, (void **)&raws);
    WindowsDeleteString(s);
    CHECK(hr == S_OK && raws != NULL, "WGI RawGameController statics hr=0x%08lx", (unsigned long)hr);
    if (!raws) return;

    IRawGameController *stick_rgc = NULL;
    IRawGameController *pad_rgc = NULL;
    for (int t = 0; t < 300 && (!stick_rgc || !pad_rgc); t++) {
        IVectorView_RawGameController *list = NULL;
        if (IRawGameControllerStatics_get_RawGameControllers(raws, &list) == S_OK && list) {
            UINT32 n = 0;
            IVectorView_RawGameController_get_Size(list, &n);
            for (UINT32 i = 0; i < n; i++) {
                IRawGameController *rgc = NULL;
                if (IVectorView_RawGameController_GetAt(list, i, &rgc) == S_OK && rgc) {
                    UINT16 vid = 0, pid = 0;
                    IRawGameController_get_HardwareVendorId(rgc, &vid);
                    IRawGameController_get_HardwareProductId(rgc, &pid);
                    if (vid == 0x046D && pid == 0xC215 && !stick_rgc) stick_rgc = rgc;
                    else if (vid == 0x045E && pid == 0x028E && !pad_rgc) pad_rgc = rgc;
                    else IRawGameController_Release(rgc);
                }
            }
            IVectorView_RawGameController_Release(list);
        }
        if (!stick_rgc || !pad_rgc) Sleep(10);
    }
    CHECK(stick_rgc != NULL && pad_rgc != NULL, "WGI found stick=%p pad=%p", (void *)stick_rgc, (void *)pad_rgc);

    /* --- H14D-8: WGI Dev::unit on full signed 32-bit axis [INT32_MIN, INT32_MAX] --- */
    if (stick_rgc) {
        boolean btns[16] = { 0 };
        GameControllerSwitchPosition sws[4] = { 0 };
        DOUBLE axes[8] = { -1, -1, -1, -1, -1, -1, -1, -1 };
        UINT64 ts = 0;
        hr = IRawGameController_GetCurrentReading(stick_rgc, 4, btns, 0, sws, 2, axes, &ts);
        CHECK(hr == S_OK && fabs(axes[0] - 0.5) < 0.01,
              "H14D-8 WGI Dev::unit(0) overflow: hr=0x%08lx axis0=%.6f (expected ~0.5)", (unsigned long)hr, axes[0]);
    }

    /* --- H14D-9: WGI-FF Effect::play_len signed 64-bit overflow with INT64_MAX sustain + envelope --- */
    if (stick_rgc) {
        IVectorView_ForceFeedbackMotor *ms = NULL;
        IForceFeedbackMotor *m = NULL;
        if (IRawGameController_get_ForceFeedbackMotors(stick_rgc, &ms) == S_OK && ms) {
            UINT32 mn = 0;
            IVectorView_ForceFeedbackMotor_get_Size(ms, &mn);
            if (mn >= 1) IVectorView_ForceFeedbackMotor_GetAt(ms, 0, &m);
            IVectorView_ForceFeedbackMotor_Release(ms);
        }
        CHECK(m != NULL, "H14D-9 ForceFeedbackMotor");
        if (m) {
            IForceFeedbackEffect *cf = (IForceFeedbackEffect *)wgi_activate(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect");
            IConstantForceEffect *c = NULL;
            CHECK(cf != NULL && IForceFeedbackEffect_QueryInterface(cf, &IID_IConstantForceEffect, (void **)&c) == S_OK && c != NULL,
                  "H14D-9 ConstantForceEffect");
            if (c) {
                Vector3 dir = { 1.0f, 0.0f, 0.0f };
                TimeSpan zero = { 0 };
                TimeSpan atk = { 1000000 };       /* 100 ms */
                TimeSpan inf = { INT64_MAX };     /* infinite sustain */
                TimeSpan rel = { 1000000 };       /* 100 ms */
                CHECK(IConstantForceEffect_SetParametersWithEnvelope(c, dir, 0.5f, 1.0f, 0.5f, zero, atk, inf, rel, 1) == S_OK,
                      "H14D-9 SetParametersWithEnvelope");
                IConstantForceEffect_Release(c);

                IAsyncOperation_ForceFeedbackLoadEffectResult *op = NULL;
                ForceFeedbackLoadEffectResult lres = ForceFeedbackLoadEffectResult_EffectStorageFull;
                CHECK(IForceFeedbackMotor_LoadEffectAsync(m, cf, &op) == S_OK && op != NULL, "H14D-9 LoadEffectAsync");
                if (op) {
                    IAsyncOperation_ForceFeedbackLoadEffectResult_GetResults(op, &lres);
                    IAsyncOperation_ForceFeedbackLoadEffectResult_Release(op);
                }
                CHECK(lres == ForceFeedbackLoadEffectResult_Succeeded, "H14D-9 load result=%d", (int)lres);
                CHECK(IForceFeedbackEffect_Start(cf) == S_OK, "H14D-9 Start");

                /* Verify uploaded replay.length is 0 (infinite), NOT 1 (1 ms from signed overflow) */
                char fflog[65536];
                read_host_file("in/event1.ff", fflog, sizeof fflog);
                const char *last_up = NULL;
                for (const char *p = fflog; (p = strstr(p, "upload ")) != NULL; p++) last_up = p;
                CHECK(last_up != NULL && strstr(last_up, " len 0 ") != NULL,
                      "H14D-9 overflowed play_len uploaded wrong length: %s", last_up ? last_up : "<none>");

                Sleep(25);
                ForceFeedbackEffectState fstate = ForceFeedbackEffectState_Stopped;
                CHECK(IForceFeedbackEffect_get_State(cf, &fstate) == S_OK && fstate == ForceFeedbackEffectState_Running,
                      "H14D-9 effect stopped prematurely after 25ms: state=%d", (int)fstate);

                IForceFeedbackEffect_Stop(cf);
                IAsyncOperation_boolean *uop = NULL;
                if (IForceFeedbackMotor_TryUnloadEffectAsync(m, cf, &uop) == S_OK && uop)
                    IAsyncOperation_boolean_Release(uop);
            }
            if (cf) IForceFeedbackEffect_Release(cf);
            IForceFeedbackMotor_Release(m);
        }
    }

    /* --- H14D-6a: CustomControllerWrap::GetIids bogus ng probe + AppCall forwarding --- */
    if (pad_rgc) {
        HSTRING fm_s = NULL;
        WindowsCreateString(L"Windows.Gaming.Input.Custom.GameControllerFactoryManager", 56, &fm_s);
        struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
            HRESULT (WINAPI *GetName)(void *, HSTRING *);
            HRESULT (WINAPI *GetTrust)(void *, int *);
            HRESULT (WINAPI *RegGip)(void *, void *, GUID);
            HRESULT (WINAPI *RegHwid)(void *, void *, UINT16, UINT16);
            HRESULT (WINAPI *RegXusb)(void *, void *, INT32, INT32);
        } **fm = NULL;
        struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
            HRESULT (WINAPI *GetName)(void *, HSTRING *);
            HRESULT (WINAPI *GetTrust)(void *, int *);
            HRESULT (WINAPI *TryGet)(void *, void *, void *, void **);
        } **fm2 = NULL;
        RoGetActivationFactory(fm_s, &kIID_FacMgrStatics, (void **)&fm);
        RoGetActivationFactory(fm_s, &kIID_FacMgrStatics2, (void **)&fm2);
        WindowsDeleteString(fm_s);
        CHECK(fm != NULL && fm2 != NULL, "H14D-6a FactoryManager statics");
        if (fm && fm2) {
            static MockInnerObj inner = { g_mi_vtbl, 1, 0 };
            static MockWrapFactory fac = { g_mf_vtbl, 1, &inner };
            CHECK((*fm)->RegHwid(fm, &fac, 0x045E, 0x028E) == S_OK, "H14D-6a RegisterHwid");
            IInspectable *wrap = NULL;
            CHECK((*fm2)->TryGet(fm2, &fac, pad_rgc, (void **)&wrap) == S_OK && wrap != NULL, "H14D-6a TryGet wrap");
            if (wrap) {
                ULONG nc = 99;
                GUID *ng = NULL;
                int faulted = 0;
                HRESULT ghr = E_FAIL;
                if (setjmp(g_veh_jb) == 0) {
                    InterlockedExchange(&g_veh_armed, 1);
                    ghr = IInspectable_GetIids(wrap, &nc, &ng);
                    InterlockedExchange(&g_veh_armed, 0);
                } else {
                    faulted = 1;
                }
                CHECK(!faulted && ghr == S_OK && nc == 2 && ng != NULL && inner.get_iids_calls == 1,
                      "H14D-6a CustomControllerWrap::GetIids faulted=%d hr=0x%08lx nc=%lu calls=%d",
                      faulted, (unsigned long)ghr, (unsigned long)nc, inner.get_iids_calls);
                if (ng) CoTaskMemFree(ng);

                /* Also verify QI/GetRuntimeClassName/GetTrustLevel forwarding */
                void *dum = NULL;
                CHECK(IInspectable_QueryInterface(wrap, &kIID_DummyInner, &dum) == S_OK && dum == &inner,
                      "H14D-6a CustomControllerWrap::QI forwarding");
                if (dum) ((IUnknown *)dum)->lpVtbl->Release((IUnknown *)dum);
                HSTRING rn = (HSTRING)(uintptr_t)0x1;
                CHECK(IInspectable_GetRuntimeClassName(wrap, &rn) == S_OK && rn == NULL,
                      "H14D-6a CustomControllerWrap::GetRuntimeClassName");
                TrustLevel tr = 99;
                CHECK(IInspectable_GetTrustLevel(wrap, &tr) == S_OK && tr == 0,
                      "H14D-6a CustomControllerWrap::GetTrustLevel");

                IInspectable_Release(wrap);
            }
            (*fm2)->Release(fm2);
            (*fm)->Release(fm);
        }
    }

    /* --- H14D-6b: fire() must probe Invoke slot & use AppCall without crashing dispatcher;
     * WgiBox::make must call com_addref_safe before allocation so AddRef() SEH unwind leaks nothing --- */
    {
        static MockAddedHandler throw_h = { g_ah_throw_vtbl, 1, NULL, 0 };
        EventRegistrationToken tok_throw = { 0 };
        int unwound = 0;
        if (setjmp(g_veh_jb) == 0) {
            InterlockedExchange(&g_veh_armed, 1);
            IRawGameControllerStatics_add_RawGameControllerAdded(raws, (IEventHandler_RawGameController *)&throw_h, &tok_throw);
            InterlockedExchange(&g_veh_armed, 0);
        } else {
            unwound = 1;
        }
        CHECK(unwound == 1 && g_veh_code == 0xE0001440u && tok_throw.value == 0 && throw_h.refs == 1,
              "H14D-6b WgiBox::make AddRef SEH unwind: unwound=%d code=0x%08lx tok=%lld refs=%ld",
              unwound, (unsigned long)g_veh_code, (long long)tok_throw.value, (long)throw_h.refs);

        g_ah_bad_vtbl[3] = g_noaccess;
        static MockAddedHandler bad_h = { g_ah_bad_vtbl, 1, NULL, 0 };
        static MockAddedHandler good_h = { g_ah_good_vtbl, 1, NULL, 0 };
        good_h.fired = CreateEventA(NULL, TRUE, FALSE, NULL);
        EventRegistrationToken tok_bad = { 0 }, tok_good = { 0 };
        CHECK(IRawGameControllerStatics_add_RawGameControllerAdded(raws, (IEventHandler_RawGameController *)&bad_h, &tok_bad) == S_OK,
              "H14D-6b add bad handler");
        CHECK(IRawGameControllerStatics_add_RawGameControllerAdded(raws, (IEventHandler_RawGameController *)&good_h, &tok_good) == S_OK,
              "H14D-6b add good handler");

        /* Plug event3 so WGI dispatcher calls fire(added[K_RAW], obj) */
        trigger_cmd("cmd_plug3");
        DWORD wr = WaitForSingleObject(good_h.fired, 2000);
        CHECK(wr == WAIT_OBJECT_0 && good_h.calls >= 1,
              "H14D-6b fire() survived bad-slot handler and invoked good handler (wait=%lu calls=%ld)",
              (unsigned long)wr, (long)good_h.calls);

        IRawGameControllerStatics_remove_RawGameControllerAdded(raws, tok_bad);
        IRawGameControllerStatics_remove_RawGameControllerAdded(raws, tok_good);
        /* wait for dispatcher thread to return from Invoke() and drop its call ref */
        for (int t = 0; t < 200 && (InterlockedCompareExchange(&bad_h.refs, 0, 0) != 1 || InterlockedCompareExchange(&good_h.refs, 0, 0) != 1); t++)
            Sleep(1);
        CHECK(bad_h.refs == 1 && good_h.refs == 1,
              "H14D-6b handler refs clean after remove (bad=%ld good=%ld)", (long)bad_h.refs, (long)good_h.refs);
        CloseHandle(good_h.fired);
    }

    if (stick_rgc) IRawGameController_Release(stick_rgc);
    if (pad_rgc) IRawGameController_Release(pad_rgc);
    IRawGameControllerStatics_Release(raws);
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        printf("FAIL: usage: %s <dir>\n", argv[0]);
        return 1;
    }
    g_dir = argv[1];
    RoInitialize(RO_INIT_MULTITHREADED);
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    WNDCLASSA wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H14DTestWnd";
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowA(wc.lpszClassName, "H14D", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowA");

    test_h14d_8_hid();
    test_dinput_suite(hwnd);
    test_xinput_suite();
    test_wgi_suite();

    if (hwnd) DestroyWindow(hwnd);
    if (vh) RemoveVectoredExceptionHandler(vh);
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);

    if (fails) {
        printf("TEST_H14D_DINPUT_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H14D_DINPUT_1440 OK\n");
    return 0;
}
