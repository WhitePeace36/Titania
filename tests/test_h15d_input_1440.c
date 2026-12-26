/*
 * Hunt-15 Priority #2B regression test: HID, DirectInput, IMM, WGI, WGI-FF, CursorIcon, NInput, User32-Input
 *   H15D-1  [P0 | i386]  src/hid.cpp: HidD_GetPreparsedData guest heap + HidP_* on non-LAA i386
 *   H15D-2  [P1 | i386]  src/dinput.cpp: GetdfDIJoystick() + EnumEffects/EnumDevices GuestScratch on non-LAA i386
 *   H15D-3  [P1 | i386]  src/hid.cpp: host-stack args into clamped hid_ioctl (SetNumInputBuffers/SetConfiguration/GetIndexedString)
 *   H15D-4  [P1 | both]  src/hid.cpp: HidP_TranslateUsages*ToI8042ScanCodes tt_code_callable + AppCall + GuestScratch
 *   H15D-5  [P1 | both]  src/imm.cpp: AppCall + tt_code_callable on guest callbacks/IME DDI + deferred free_mod_unwind
 *   H15D-6  [P1 | both]  src/wgi_ff.cpp: probe IAsyncOpHandler + guard Release() against tt_unwind_ending
 *   H15D-7  [P1 | i386]  src/imm.cpp: report_cursor GuestScratch for GetCaretPos/ClientToScreen
 *   H15D-8  [P1 | both]  src/cursoricon.cpp: LoadIconA/LoadCursorA bounded LPCSTR probe
 *   H15D-9  [P2 | both]  src/ninput.cpp: UnwindUndo for ctx->release() across dispatch_outputs
 *   H15D-10 [P2 | both]  src/wgi.cpp: View/Iterator::GetMany output probing & checked_mul (keeping Win11 E_BOUNDS)
 *   H15D-11 [P2 | both]  src/imm.cpp: ImmDestroyContext clears dangling ui_himc / IMMGWL_IMC
 *   H15D-12 [P2 | both]  src/dinput.cpp: Acquire JOY branch re-checks dv->is_acquired after lock reacquire
 *   H15D-13 [P2 | both]  src/wgi_ff.cpp: PauseAllEffects/ResumeAllEffects freezes Effect::started (gain & nogain)
 *   H15D-14 [P2 | both]  src/user32_input.cpp: LoadKeyboardLayoutW(KLF_ACTIVATE) calls tt_imm_on_layout_activated
 *   H15D-15 [P3 | both]  src/dinput.cpp: DInputBase::find_device probes cls/name/out
 *   H15D-16 [P3 | both]  src/user32_input.cpp & src/hid.cpp: core_to_bitmap TryBuf + open() EINTR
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
#include <hidpi.h>
#include <setupapi.h>
#include <imm.h>
#include <roapi.h>
#include <winstring.h>
#include <windows.gaming.input.h>
#include <windows.gaming.input.forcefeedback.h>
#undef Size
#include <setjmp.h>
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

/* =========================================================================
 * Self-exported Unicode IME entry points (for H15D-5, H15D-11, H15D-14)
 * ========================================================================= */
typedef struct {
    DWORD dwPrivateDataSize, fdwProperty, fdwConversionCaps, fdwSentenceCaps;
    DWORD fdwUICaps, fdwSCSCaps, fdwSelectCaps;
} H15_IMEINFO;

#ifdef __i386__
#define EXP_SYM(n) "_" n
#else
#define EXP_SYM(n) n
#endif

static volatile LONG g_ime_select_true;
static volatile LONG g_ime_select_false;
static volatile LONG g_ime_inquire_calls;
static volatile LONG g_ime_inquire_jump;
static jmp_buf g_ime_inquire_jb;
static volatile LONG g_ime_escape_calls;
static volatile LONG g_ime_enum_calls;

BOOL WINAPI h15_ImeInquire(H15_IMEINFO *info, WCHAR *cls, DWORD flags) __asm__(EXP_SYM("ImeInquire"));
BOOL WINAPI h15_ImeDestroy(UINT force) __asm__(EXP_SYM("ImeDestroy"));
BOOL WINAPI h15_ImeSelect(HIMC himc, BOOL sel) __asm__(EXP_SYM("ImeSelect"));
LRESULT WINAPI h15_ImeEscape(HIMC himc, UINT esc, void *data) __asm__(EXP_SYM("ImeEscape"));
BOOL WINAPI h15_NotifyIME(HIMC himc, DWORD act, DWORD idx, DWORD val) __asm__(EXP_SYM("NotifyIME"));

__asm__(
    ".section .drectve\n"
    ".ascii \" -export:ImeInquire -export:ImeDestroy -export:ImeSelect -export:ImeEscape -export:NotifyIME\"\n"
    ".text\n"
);

static LRESULT CALLBACK ime_ui_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

BOOL WINAPI h15_ImeInquire(H15_IMEINFO *info, WCHAR *cls, DWORD flags)
{
    (void)flags;
    InterlockedIncrement(&g_ime_inquire_calls);
    if (InterlockedExchange(&g_ime_inquire_jump, 0))
        longjmp(g_ime_inquire_jb, 1);
    memset(info, 0, sizeof *info);
    info->fdwProperty = 0x00080000u /* IME_PROP_UNICODE */;
    wcscpy(cls, L"H15ImeUI");
    return TRUE;
}
BOOL WINAPI h15_ImeDestroy(UINT force) { (void)force; return TRUE; }
BOOL WINAPI h15_ImeSelect(HIMC himc, BOOL sel)
{
    (void)himc;
    if (sel) InterlockedIncrement(&g_ime_select_true);
    else InterlockedIncrement(&g_ime_select_false);
    return TRUE;
}
LRESULT WINAPI h15_ImeEscape(HIMC himc, UINT esc, void *data)
{
    (void)himc; (void)esc; (void)data;
    InterlockedIncrement(&g_ime_escape_calls);
    return 1;
}
BOOL WINAPI h15_NotifyIME(HIMC himc, DWORD act, DWORD idx, DWORD val)
{
    (void)himc; (void)act; (void)idx; (void)val;
    return TRUE;
}

/* =========================================================================
 * 1. H15D-1 & H15D-3 & H15D-4: HID (hid.cpp)
 * ========================================================================= */
typedef struct {
    void *cookie;
    ULONG size;
    ULONG RingBufferSize;
} H15_HIDD_CFG;

static HANDLE open_fake_hid(void)
{
    GUID hg;
    HidD_GetHidGuid(&hg);
    HDEVINFO di = SetupDiGetClassDevsW(&hg, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    if (di == INVALID_HANDLE_VALUE) return INVALID_HANDLE_VALUE;
    SP_DEVICE_INTERFACE_DATA did = { sizeof did };
    HANDLE found = INVALID_HANDLE_VALUE;
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(di, NULL, &hg, i, &did); i++) {
        BYTE buf[1024];
        SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)buf;
        det->cbSize = sizeof *det;
        if (!SetupDiGetDeviceInterfaceDetailW(di, &did, det, sizeof buf, NULL, NULL)) continue;
        HANDLE h = CreateFileW(det->DevicePath, GENERIC_READ | GENERIC_WRITE,
                               FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h == INVALID_HANDLE_VALUE)
            h = CreateFileW(det->DevicePath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            HIDD_ATTRIBUTES att = { sizeof att };
            if (HidD_GetAttributes(h, &att) && att.VendorID == 0x1209 && att.ProductID == 0x1440) {
                found = h;
                break;
            }
            CloseHandle(h);
        }
    }
    SetupDiDestroyDeviceInfoList(di);
    return found;
}

static volatile int g_scan_called;
static volatile uintptr_t g_scan_ptr;
static volatile uint8_t g_scan_first;
static BOOLEAN scan_cb(void *ctx, PCHAR codes, ULONG len)
{
    (void)ctx;
    g_scan_called++;
    g_scan_ptr = (uintptr_t)codes;
    if (len && codes) g_scan_first = (uint8_t)codes[0];
    return TRUE;
}

static void test_hid(void)
{
    HANDLE h = open_fake_hid();
    CHECK(h != INVALID_HANDLE_VALUE, "H15D-1/3: open fake HID device");
    if (h != INVALID_HANDLE_VALUE) {
        /* H15D-1: HidD_GetPreparsedData -> HidP_GetCaps on non-LAA i386 */
        PHIDP_PREPARSED_DATA pp = NULL;
        CHECK(HidD_GetPreparsedData(h, &pp) && pp != NULL, "H15D-1: HidD_GetPreparsedData");
        if (pp) {
#ifdef __i386__
            CHECK((uintptr_t)pp <= 0x7FFEFFFFu, "H15D-1: pp=%p must be <= 0x7FFEFFFF on non-LAA i386", (void *)pp);
#endif
            HIDP_CAPS caps;
            memset(&caps, 0, sizeof caps);
            NTSTATUS st = HidP_GetCaps(pp, &caps);
            CHECK(st == HIDP_STATUS_SUCCESS, "H15D-1: HidP_GetCaps st=0x%08lx", (unsigned long)st);
            CHECK(caps.UsagePage == 1 && caps.Usage == 4, "H15D-1: caps UsagePage=%u Usage=%u", caps.UsagePage, caps.Usage);
            CHECK(HidD_FreePreparsedData(pp), "H15D-1: HidD_FreePreparsedData");
        }

        /* H15D-3: host-stack args into clamped hid_ioctl on non-LAA i386 */
        SetLastError(0);
        BOOL ok_num = HidD_SetNumInputBuffers(h, 64);
        CHECK(ok_num, "H15D-3: HidD_SetNumInputBuffers(64) failed");
        ULONG got_num = 0;
        CHECK(HidD_GetNumInputBuffers(h, &got_num) && got_num == 64,
              "H15D-3: HidD_GetNumInputBuffers=%lu", (unsigned long)got_num);

        HMODULE hhid = GetModuleHandleA("hid.dll");
        typedef BOOLEAN (WINAPI *pfn_getcfg)(HANDLE, H15_HIDD_CFG *, ULONG);
        typedef BOOLEAN (WINAPI *pfn_setcfg)(HANDLE, H15_HIDD_CFG *, ULONG);
        pfn_getcfg pGetCfg = hhid ? (pfn_getcfg)GetProcAddress(hhid, "HidD_GetConfiguration") : NULL;
        pfn_setcfg pSetCfg = hhid ? (pfn_setcfg)GetProcAddress(hhid, "HidD_SetConfiguration") : NULL;
        if (pGetCfg && pSetCfg) {
            H15_HIDD_CFG cfg;
            memset(&cfg, 0, sizeof cfg);
            CHECK(pGetCfg(h, &cfg, sizeof cfg), "H15D-3: HidD_GetConfiguration");
            cfg.RingBufferSize = 32;
            SetLastError(0);
            CHECK(pSetCfg(h, &cfg, sizeof cfg), "H15D-3: HidD_SetConfiguration(32)");
        }

        WCHAR sbuf[64] = { 0 };
        SetLastError(0);
        BOOL ok_idx = HidD_GetIndexedString(h, 1, sbuf, sizeof sbuf);
        DWORD err_idx = GetLastError();
        CHECK(!ok_idx && err_idx == ERROR_NOT_SUPPORTED,
              "H15D-3: HidD_GetIndexedString ok=%d err=%lu want ERROR_NOT_SUPPORTED(50)",
              ok_idx, (unsigned long)err_idx);

        CloseHandle(h);
    }

    /* H15D-4: valid callback checks GuestScratch + AppCall */
    USAGE u = 0x04; /* 'A' -> scan 0x1E */
    HIDP_KEYBOARD_MODIFIER_STATE mods;
    memset(&mods, 0, sizeof mods);
    g_scan_called = 0; g_scan_ptr = 0; g_scan_first = 0;
    NTSTATUS st = HidP_TranslateUsagesToI8042ScanCodes(&u, 1, HidP_Keyboard_Make, &mods, scan_cb, NULL);
    CHECK(st == HIDP_STATUS_SUCCESS && g_scan_called == 1 && g_scan_first == 0x1E,
          "H15D-4: valid translate st=0x%08lx called=%d sc=0x%02x",
          (unsigned long)st, g_scan_called, g_scan_first);
#ifdef __i386__
    CHECK(g_scan_ptr <= 0x7FFEFFFFu, "H15D-4: scan codes ptr=0x%lx must be <= 0x7FFEFFFF on i386",
          (unsigned long)g_scan_ptr);
#endif
}

static void test_hid_nx(void)
{
    /* H15D-4: non-executable fn rejected cleanly with STATUS_INVALID_PARAMETER (0xC000000D) */
    BYTE *nx = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(nx != NULL, "VirtualAlloc RW for H15D-4");
    if (nx) {
        nx[0] = 0xC3; /* ret in non-exec page */
        USAGE u = 0x04;
        USAGE_AND_PAGE up = { 0x07, 0x04 };
        HIDP_KEYBOARD_MODIFIER_STATE mods;
        memset(&mods, 0, sizeof mods);
        NTSTATUS st1 = HidP_TranslateUsagesToI8042ScanCodes(&u, 1, HidP_Keyboard_Make, &mods,
                                                            (PHIDP_INSERT_SCANCODES)(void *)nx, NULL);
        CHECK(st1 == (NTSTATUS)0xC000000Du, "H15D-4: NX TranslateUsages st=0x%08lx", (unsigned long)st1);
        typedef NTSTATUS (WINAPI *pfn_trans_up)(USAGE_AND_PAGE *, ULONG, HIDP_KEYBOARD_DIRECTION,
                                                PHIDP_KEYBOARD_MODIFIER_STATE, PHIDP_INSERT_SCANCODES, PVOID);
        HMODULE hhid = GetModuleHandleA("hid.dll");
        pfn_trans_up pTransUp = hhid ? (pfn_trans_up)GetProcAddress(hhid, "HidP_TranslateUsageAndPagesToI8042ScanCodes") : NULL;
        CHECK(pTransUp != NULL, "H15D-4: GetProcAddress HidP_TranslateUsageAndPagesToI8042ScanCodes");
        if (pTransUp) {
            NTSTATUS st2 = pTransUp(&up, 1, HidP_Keyboard_Make, &mods, (PHIDP_INSERT_SCANCODES)(void *)nx, NULL);
            CHECK(st2 == (NTSTATUS)0xC000000Du, "H15D-4: NX TranslateUsageAndPages st=0x%08lx", (unsigned long)st2);
        }
        VirtualFree(nx, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 2. H15D-2, H15D-12, H15D-15: DirectInput (dinput.cpp)
 * ========================================================================= */
typedef struct {
    IDirectInput8W *di;
    GUID joy_guid;
    int got_joy;
    int init_ok;
} DiEnumCtx;

static BOOL CALLBACK enum_dev_cb(LPCDIDEVICEINSTANCEW inst, LPVOID ref)
{
    DiEnumCtx *c = (DiEnumCtx *)ref;
    if ((inst->dwDevType & 0xFF) >= DI8DEVTYPE_JOYSTICK) {
        c->joy_guid = inst->guidInstance;
        c->got_joy = 1;
        /* H15D-2: pass callback's &inst->guidInstance directly to DevShell::Initialize */
        IDirectInputDevice8W *shell = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DirectInputDevice8, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IDirectInputDevice8W, (void **)&shell);
        if (SUCCEEDED(hr) && shell) {
            hr = IDirectInputDevice8_Initialize(shell, GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                                &inst->guidInstance);
            if (SUCCEEDED(hr)) c->init_ok = 1;
            else printf("H15D-2: DevShell::Initialize(&inst->guidInstance) hr=0x%08lx\n", (unsigned long)hr);
            IDirectInputDevice8_Release(shell);
        }
        return DIENUM_STOP;
    }
    return DIENUM_CONTINUE;
}

static BOOL CALLBACK enum_sem_cb(LPCDIDEVICEINSTANCEW inst, LPDIRECTINPUTDEVICE8W dev, DWORD flags, DWORD rem, LPVOID ref)
{
    (void)dev; (void)flags; (void)rem;
    DiEnumCtx *c = (DiEnumCtx *)ref;
    if ((inst->dwDevType & 0xFF) >= DI8DEVTYPE_JOYSTICK) {
#ifdef __i386__
        if ((uintptr_t)inst > 0x7FFEFFFFu) return DIENUM_STOP;
#endif
        IDirectInputDevice8W *shell = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_DirectInputDevice8, NULL, CLSCTX_INPROC_SERVER,
                                      &IID_IDirectInputDevice8W, (void **)&shell);
        if (SUCCEEDED(hr) && shell) {
            hr = IDirectInputDevice8_Initialize(shell, GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                                &inst->guidInstance);
            if (SUCCEEDED(hr)) c->init_ok = 1;
            IDirectInputDevice8_Release(shell);
        }
        return DIENUM_STOP;
    }
    return DIENUM_CONTINUE;
}

typedef struct {
    IDirectInputDevice8W *dev;
    int effect_seen;
    int create_ok;
} EffEnumCtx;

static BOOL CALLBACK enum_eff_cb(LPCDIEFFECTINFOW info, LPVOID ref)
{
    EffEnumCtx *c = (EffEnumCtx *)ref;
    c->effect_seen++;
    /* H15D-2: pass callback's &info->guid directly to CreateEffect */
    IDirectInputEffect *ef = NULL;
    HRESULT hr = IDirectInputDevice8_CreateEffect(c->dev, &info->guid, NULL, &ef, NULL);
    if (SUCCEEDED(hr) && ef) {
        c->create_ok = 1;
        IDirectInputEffect_Release(ef);
        return DIENUM_STOP;
    }
    printf("H15D-2: CreateEffect(&info->guid) hr=0x%08lx\n", (unsigned long)hr);
    return DIENUM_STOP;
}

typedef struct {
    IDirectInputDevice8W *dev;
    HRESULT hr;
} AcqThreadArg;

static DWORD WINAPI acq_thread(LPVOID p)
{
    AcqThreadArg *a = (AcqThreadArg *)p;
    a->hr = IDirectInputDevice8_Acquire(a->dev);
    return 0;
}

static void test_dinput(void)
{
    IDirectInput8W *di = NULL;
    HRESULT hr = DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                    &IID_IDirectInput8W, (void **)&di, NULL);
    CHECK(SUCCEEDED(hr) && di, "DirectInput8Create hr=0x%08lx", (unsigned long)hr);
    if (!di) return;

    /* H15D-2: EnumDevices -> DevShell::Initialize(&inst->guidInstance) */
    DiEnumCtx ec = { di, {0}, 0, 0 };
    hr = IDirectInput8_EnumDevices(di, DI8DEVCLASS_GAMECTRL, enum_dev_cb, &ec, DIEDFL_ATTACHEDONLY);
    CHECK(SUCCEEDED(hr) && ec.got_joy, "H15D-2: EnumDevices found joystick");
    CHECK(ec.init_ok, "H15D-2: DevShell::Initialize(&inst->guidInstance) succeeded on non-LAA i386");

    /* Review #1: EnumDevicesBySemantics -> DevShell::Initialize(&inst->guidInstance) on non-LAA i386 */
    DiEnumCtx sem_ec = { di, {0}, 0, 0 };
    DIACTIONFORMATW af;
    memset(&af, 0, sizeof af);
    af.dwSize = sizeof af;
    af.dwActionSize = sizeof(DIACTIONW);
    af.dwGenre = 0x01000000u; /* DIVIRTUAL_FIGHTING_HAND2HAND */
    af.guidActionMap.Data1 = 0x12345678u;
    hr = IDirectInput8_EnumDevicesBySemantics(di, NULL, &af, enum_sem_cb, &sem_ec, DIEDBSFL_ATTACHEDONLY);
    CHECK(SUCCEEDED(hr) && sem_ec.init_ok, "H15D-2/Rev1: EnumDevicesBySemantics GuestScratch hr=0x%08lx ok=%d",
          (unsigned long)hr, sem_ec.init_ok);

    if (ec.got_joy) {
        IDirectInputDevice8W *dev = NULL;
        hr = IDirectInput8_CreateDevice(di, &ec.joy_guid, &dev, NULL);
        CHECK(SUCCEEDED(hr) && dev, "CreateDevice hr=0x%08lx", (unsigned long)hr);
        if (dev) {
            /* H15D-2: GetdfDIJoystick() -> SetDataFormat() on non-LAA i386 */
            HMODULE hdi = GetModuleHandleA("dinput8.dll");
            typedef LPCDIDATAFORMAT (WINAPI *pfn_getdf)(void);
            pfn_getdf pGetdf = hdi ? (pfn_getdf)GetProcAddress(hdi, "GetdfDIJoystick") : NULL;
            CHECK(pGetdf != NULL, "GetdfDIJoystick export");
            if (pGetdf) {
                LPCDIDATAFORMAT df = pGetdf();
                CHECK(df != NULL, "GetdfDIJoystick() non-null");
#ifdef __i386__
                CHECK((uintptr_t)df <= 0x7FFEFFFFu, "H15D-2: GetdfDIJoystick=%p must be <= 0x7FFEFFFF", (const void *)df);
#endif
                hr = IDirectInputDevice8_SetDataFormat(dev, df);
                CHECK(SUCCEEDED(hr), "H15D-2: SetDataFormat(GetdfDIJoystick()) hr=0x%08lx", (unsigned long)hr);
            }

            /* H15D-2: EnumEffects -> CreateEffect(&info->guid) on non-LAA i386 */
            EffEnumCtx efc = { dev, 0, 0 };
            hr = IDirectInputDevice8_EnumEffects(dev, enum_eff_cb, &efc, DIEFT_ALL);
            CHECK(SUCCEEDED(hr) && efc.effect_seen > 0, "H15D-2: EnumEffects saw FF effects");
            CHECK(efc.create_ok, "H15D-2: CreateEffect(&info->guid) succeeded on non-LAA i386");

            /* H15D-12: Acquire JOY branch vs concurrent Unacquire using TitaniaDinputTest gap=10 */
            hr = IDirectInputDevice8_SetCooperativeLevel(dev, NULL, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND);
            CHECK(SUCCEEDED(hr), "SetCooperativeLevel hr=0x%08lx", (unsigned long)hr);
            typedef BOOL (WINAPI *pfn_ditest)(volatile LONG *);
            HMODULE hdi2 = GetModuleHandleA("dinput8.dll");
            pfn_ditest pDiTest = hdi2 ? (pfn_ditest)GetProcAddress(hdi2, "TitaniaDinputTest") : NULL;
            if (pDiTest) {
                volatile LONG gap = 10;
                if (pDiTest(&gap)) {
                    AcqThreadArg arg = { dev, E_FAIL };
                    HANDLE th = CreateThread(NULL, 0, acq_thread, &arg, 0, NULL);
                    for (int t = 0; t < 3000 && InterlockedCompareExchange(&gap, 11, 11) != 11; t++) Sleep(1);
                    CHECK(gap == 11, "H15D-12: Acquire reached gap==11 (got %ld)", (long)gap);
                    HRESULT uhr = IDirectInputDevice8_Unacquire(dev);
                    CHECK(uhr == DI_OK, "H15D-12: concurrent Unacquire hr=0x%08lx", (unsigned long)uhr);
                    InterlockedExchange(&gap, 12);
                    WaitForSingleObject(th, 5000);
                    CloseHandle(th);
                    pDiTest(NULL);
                    DIJOYSTATE js;
                    memset(&js, 0xAA, sizeof js);
                    HRESULT ghr = IDirectInputDevice8_GetDeviceState(dev, sizeof js, &js);
                    CHECK(ghr == DIERR_NOTACQUIRED, "H15D-12: still unacquired after race hr=0x%08lx", (unsigned long)ghr);
                }
            }

            IDirectInputDevice8_Release(dev);
        }
    }

    IDirectInput8_Release(di);
}

static void test_dinput_probes(void)
{
    /* H15D-15: DInputBase::find_device probes cls/name/out */
    IDirectInput8W *di = NULL;
    if (FAILED(DirectInput8Create(GetModuleHandleW(NULL), DIRECTINPUT_VERSION,
                                  &IID_IDirectInput8W, (void **)&di, NULL)) || !di)
        return;
    GUID out;
    HRESULT hr1 = IDirectInput8_FindDevice(di, (const GUID *)g_noaccess, L"Test", &out);
    CHECK(hr1 == E_POINTER, "H15D-15: FindDevice bad cls hr=0x%08lx", (unsigned long)hr1);
    static const GUID kHidClass = { 0x745a17a0, 0x74d3, 0x11d0, { 0xb6, 0xfe, 0x00, 0xa0, 0xc9, 0x0f, 0x57, 0xda } };
    HRESULT hr2 = IDirectInput8_FindDevice(di, &kHidClass, (LPCWSTR)g_noaccess, &out);
    CHECK(hr2 == E_POINTER, "H15D-15: FindDevice bad name hr=0x%08lx", (unsigned long)hr2);
    HRESULT hr3 = IDirectInput8_FindDevice(di, &kHidClass, L"Test", (GUID *)g_noaccess);
    CHECK(hr3 == E_POINTER, "H15D-15: FindDevice bad out hr=0x%08lx", (unsigned long)hr3);
    IDirectInput8_Release(di);
}

/* =========================================================================
 * 3. H15D-6, H15D-10, H15D-13: WGI & WGI-FF (wgi.cpp, wgi_ff.cpp)
 * ========================================================================= */
static HRESULT wgi_factory(const WCHAR *cls, REFIID iid, void **out)
{
    HSTRING hs = NULL;
    HRESULT hr = WindowsCreateString(cls, (UINT32)wcslen(cls), &hs);
    if (FAILED(hr)) return hr;
    hr = RoGetActivationFactory(hs, iid, out);
    WindowsDeleteString(hs);
    return hr;
}

/* Mock IAsyncOperationCompletedHandler for H15D-6 unwind test */
typedef struct {
    void **vtbl;
    LONG refs;
    int invoked;
    int release_op;
    int do_jump;
    jmp_buf *jb;
} MockOpHandler;

static HRESULT WINAPI mh_qi(void *self, REFIID iid, void **out)
{
    (void)iid;
    *out = self;
    InterlockedIncrement(&((MockOpHandler *)self)->refs);
    return S_OK;
}
static ULONG WINAPI mh_addref(void *self) { return (ULONG)InterlockedIncrement(&((MockOpHandler *)self)->refs); }
static ULONG WINAPI mh_release(void *self) { return (ULONG)InterlockedDecrement(&((MockOpHandler *)self)->refs); }
static HRESULT WINAPI mh_invoke(void *self, IInspectable *op, int status)
{
    (void)status;
    MockOpHandler *h = (MockOpHandler *)self;
    h->invoked++;
    if (h->release_op && op) IInspectable_Release(op);
    if (h->do_jump && h->jb) {
        h->do_jump = 0;
        longjmp(*h->jb, 1);
    }
    return S_OK;
}
static void *g_mh_vtbl[4] = { (void *)mh_qi, (void *)mh_addref, (void *)mh_release, (void *)mh_invoke };

typedef struct {
    IForceFeedbackEffect *fx_poll;
    IForceFeedbackEffect *fx_start;
    volatile LONG stop_flag;
    volatile LONG saw_stopped;
    volatile LONG start_now;
} PauseRaceCtx;

static DWORD WINAPI pause_race_thread(LPVOID p)
{
    PauseRaceCtx *c = (PauseRaceCtx *)p;
    while (!InterlockedCompareExchange(&c->stop_flag, 0, 0)) {
        ForceFeedbackEffectState st = ForceFeedbackEffectState_Running;
        if (SUCCEEDED(IForceFeedbackEffect_get_State(c->fx_poll, &st)) && st == ForceFeedbackEffectState_Stopped)
            InterlockedIncrement(&c->saw_stopped);
        if (InterlockedExchange(&c->start_now, 0))
            IForceFeedbackEffect_Start(c->fx_start);
    }
    return 0;
}

static void test_motor_pause(IForceFeedbackMotor *motor, const char *label)
{
    IInspectable *fx_insp = NULL;
    HSTRING cls = NULL;
    WindowsCreateString(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect", 54, &cls);
    HRESULT hr = RoActivateInstance(cls, &fx_insp);
    WindowsDeleteString(cls);
    CHECK(SUCCEEDED(hr) && fx_insp, "H15D-13(%s): activate ConstantForceEffect hr=0x%08lx", label, (unsigned long)hr);
    if (!fx_insp) return;

    IForceFeedbackEffect *fx = NULL;
    IConstantForceEffect *cfx = NULL;
    IInspectable_QueryInterface(fx_insp, &IID_IForceFeedbackEffect, (void **)&fx);
    IInspectable_QueryInterface(fx_insp, &IID_IConstantForceEffect, (void **)&cfx);
    IInspectable_Release(fx_insp);
    CHECK(fx && cfx, "H15D-13(%s): QI effect interfaces", label);
    if (!fx || !cfx) { if (fx) IForceFeedbackEffect_Release(fx); if (cfx) IConstantForceEffect_Release(cfx); return; }

    Vector3 v = { 0.5f, 0.0f, 0.0f };
    TimeSpan dur80 = { 80 * 10000LL }; /* 80 ms */
    CHECK(SUCCEEDED(IConstantForceEffect_SetParameters(cfx, v, dur80)), "H15D-13(%s): SetParameters 80ms", label);

    IAsyncOperation_ForceFeedbackLoadEffectResult *op = NULL;
    hr = IForceFeedbackMotor_LoadEffectAsync(motor, fx, &op);
    CHECK(SUCCEEDED(hr) && op, "H15D-13(%s): LoadEffectAsync hr=0x%08lx", label, (unsigned long)hr);
    if (op) IAsyncOperation_ForceFeedbackLoadEffectResult_Release(op);

    /* Case A: Start 80ms effect -> wait 15ms -> Pause -> wait 110ms (> 80ms!) -> still Paused -> Resume -> Running! */
    CHECK(SUCCEEDED(IForceFeedbackEffect_Start(fx)), "H15D-13(%s): Start", label);
    ForceFeedbackEffectState st = ForceFeedbackEffectState_Stopped;
    IForceFeedbackEffect_get_State(fx, &st);
    CHECK(st == ForceFeedbackEffectState_Running, "H15D-13(%s): initial Running (got %d)", label, (int)st);
    Sleep(15);
    CHECK(SUCCEEDED(IForceFeedbackMotor_PauseAllEffects(motor)), "H15D-13(%s): PauseAllEffects", label);
    IForceFeedbackEffect_get_State(fx, &st);
    CHECK(st == ForceFeedbackEffectState_Paused, "H15D-13(%s): Paused right after pause (got %d)", label, (int)st);
    Sleep(110);
    IForceFeedbackEffect_get_State(fx, &st);
    CHECK(st == ForceFeedbackEffectState_Paused, "H15D-13(%s): STILL Paused after 110ms > 80ms dur (got %d)", label, (int)st);
    CHECK(SUCCEEDED(IForceFeedbackMotor_ResumeAllEffects(motor)), "H15D-13(%s): ResumeAllEffects", label);
    IForceFeedbackEffect_get_State(fx, &st);
    CHECK(st == ForceFeedbackEffectState_Running, "H15D-13(%s): Running after Resume (got %d)", label, (int)st);
    IForceFeedbackEffect_Stop(fx);

    /* Case B: Expired-before-pause -> PauseAllEffects must NOT report Paused for already-finished effect */
    TimeSpan dur25 = { 25 * 10000LL };
    CHECK(SUCCEEDED(IConstantForceEffect_SetParameters(cfx, v, dur25)), "H15D-13(%s): SetParameters 25ms", label);
    CHECK(SUCCEEDED(IForceFeedbackEffect_Start(fx)), "H15D-13(%s): Start 25ms", label);
    Sleep(55);
    CHECK(SUCCEEDED(IForceFeedbackMotor_PauseAllEffects(motor)), "H15D-13(%s): Pause after expiry", label);
    IForceFeedbackEffect_get_State(fx, &st);
    CHECK(st == ForceFeedbackEffectState_Stopped, "H15D-13(%s): expired effect stays Stopped when paused (got %d)", label, (int)st);
    IForceFeedbackMotor_ResumeAllEffects(motor);

    /* Review #2 & #3: concurrent get_State() & Start() across ResumeAllEffects() */
    IInspectable *fx2_insp = NULL;
    HSTRING cls2 = NULL;
    WindowsCreateString(L"Windows.Gaming.Input.ForceFeedback.ConstantForceEffect", 54, &cls2);
    if (SUCCEEDED(RoActivateInstance(cls2, &fx2_insp)) && fx2_insp) {
        IForceFeedbackEffect *fx2 = NULL;
        IConstantForceEffect *cfx2 = NULL;
        IInspectable_QueryInterface(fx2_insp, &IID_IForceFeedbackEffect, (void **)&fx2);
        IInspectable_QueryInterface(fx2_insp, &IID_IConstantForceEffect, (void **)&cfx2);
        IInspectable_Release(fx2_insp);
        if (fx2 && cfx2) {
            TimeSpan dur35 = { 35 * 10000LL };
            IConstantForceEffect_SetParameters(cfx, v, dur80);
            IConstantForceEffect_SetParameters(cfx2, v, dur35);
            IAsyncOperation_ForceFeedbackLoadEffectResult *op2 = NULL;
            if (SUCCEEDED(IForceFeedbackMotor_LoadEffectAsync(motor, fx2, &op2)) && op2)
                IAsyncOperation_ForceFeedbackLoadEffectResult_Release(op2);

            IForceFeedbackEffect_Start(fx);
            Sleep(10);
            IForceFeedbackMotor_PauseAllEffects(motor);
            Sleep(95); /* > 80ms duration of fx */
            PauseRaceCtx rc = { fx, fx2, 0, 0, 0 };
            HANDLE rth = CreateThread(NULL, 0, pause_race_thread, &rc, 0, NULL);
            Sleep(2);
            InterlockedExchange(&rc.start_now, 1);
            IForceFeedbackMotor_ResumeAllEffects(motor);
            Sleep(5);
            InterlockedExchange(&rc.stop_flag, 1);
            WaitForSingleObject(rth, 5000);
            CloseHandle(rth);
            CHECK(rc.saw_stopped == 0, "H15D-13/Rev3(%s): get_State must not spuriously see Stopped during resume (saw=%ld)",
                  label, (long)rc.saw_stopped);
            /* fx2 was started with 35ms duration concurrently with ResumeAllEffects: must NOT have started shifted +95ms! */
            Sleep(60);
            ForceFeedbackEffectState st2 = ForceFeedbackEffectState_Running;
            IForceFeedbackEffect_get_State(fx2, &st2);
            CHECK(st2 == ForceFeedbackEffectState_Stopped,
                  "H15D-13/Rev2(%s): concurrently started 35ms effect expired on time (st2=%d)", label, (int)st2);
            IForceFeedbackEffect_Stop(fx);
            IForceFeedbackEffect_Stop(fx2);
            IAsyncOperation_boolean *uop2 = NULL;
            if (SUCCEEDED(IForceFeedbackMotor_TryUnloadEffectAsync(motor, fx2, &uop2)) && uop2)
                IAsyncOperation_boolean_Release(uop2);
        }
        if (cfx2) IConstantForceEffect_Release(cfx2);
        if (fx2) IForceFeedbackEffect_Release(fx2);
    }
    WindowsDeleteString(cls2);

    IAsyncOperation_boolean *uop = NULL;
    if (SUCCEEDED(IForceFeedbackMotor_TryUnloadEffectAsync(motor, fx, &uop)) && uop)
        IAsyncOperation_boolean_Release(uop);
    IConstantForceEffect_Release(cfx);
    IForceFeedbackEffect_Release(fx);
}

static void test_wgi(void)
{
    /* H15D-10: View::GetMany preserves Win11 E_BOUNDS on start >= size AND probes out/n/checked_mul */
    IGamepadStatics *gp_stat = NULL;
    HRESULT hr = wgi_factory(L"Windows.Gaming.Input.Gamepad", &IID_IGamepadStatics, (void **)&gp_stat);
    CHECK(SUCCEEDED(hr) && gp_stat, "H15D-10: Gamepad factory hr=0x%08lx", (unsigned long)hr);
    if (gp_stat) {
        IVectorView_Gamepad *v = NULL;
        hr = IGamepadStatics_get_Gamepads(gp_stat, &v);
        CHECK(SUCCEEDED(hr) && v, "H15D-10: get_Gamepads hr=0x%08lx", (unsigned long)hr);
        if (v) {
            UINT32 n = 99;
            IGamepad *g = NULL;
            /* Win11 26100 parity (commit 51fd6394e): start == size (0 == 0) returns E_BOUNDS */
            CHECK(IVectorView_Gamepad_GetMany(v, 0, 1, &g, &n) == E_BOUNDS && n == 0,
                  "H15D-10: Win11 E_BOUNDS on empty GetMany(0,1)");
            /* H15D-10: unmapped n / unmapped out / overflow cap return E_POINTER without crashing */
            CHECK(IVectorView_Gamepad_GetMany(v, 0, 0, NULL, (UINT32 *)g_noaccess) == E_POINTER,
                  "H15D-10: unmapped n returns E_POINTER");
            CHECK(IVectorView_Gamepad_GetMany(v, 0, 1, (IGamepad **)g_noaccess, &n) == E_POINTER,
                  "H15D-10: unmapped out returns E_POINTER");
            CHECK(IVectorView_Gamepad_GetMany(v, 0, 0x40000001u, &g, &n) == E_POINTER,
                  "H15D-10: huge cap overflow returns E_POINTER");
            IVectorView_Gamepad_Release(v);
        }
        IGamepadStatics_Release(gp_stat);
    }

    /* H15D-13 & H15D-6: RawGameController -> ForceFeedbackMotors */
    IRawGameControllerStatics *raw_stat = NULL;
    hr = wgi_factory(L"Windows.Gaming.Input.RawGameController", &IID_IRawGameControllerStatics, (void **)&raw_stat);
    CHECK(SUCCEEDED(hr) && raw_stat, "RawGameController factory hr=0x%08lx", (unsigned long)hr);
    if (!raw_stat) return;

    IVectorView_RawGameController *rv = NULL;
    UINT32 rcount = 0;
    for (int t = 0; t < 100; t++) {
        if (rv) { IVectorView_RawGameController_Release(rv); rv = NULL; }
        if (SUCCEEDED(IRawGameControllerStatics_get_RawGameControllers(raw_stat, &rv)) && rv) {
            IVectorView_RawGameController_get_Size(rv, &rcount);
            if (rcount >= 2) break;
        }
        Sleep(10);
    }
    CHECK(rcount >= 2, "H15D-13: saw %u synthetic FF sticks (want >= 2)", (unsigned)rcount);
    int tested_motors = 0;
    for (UINT32 i = 0; rv && i < rcount; i++) {
        IRawGameController *rc = NULL;
        if (FAILED(IVectorView_RawGameController_GetAt(rv, i, &rc)) || !rc) continue;
        IVectorView_ForceFeedbackMotor *mv = NULL;
        if (SUCCEEDED(IRawGameController_get_ForceFeedbackMotors(rc, &mv)) && mv) {
            UINT32 mcount = 0;
            IVectorView_ForceFeedbackMotor_get_Size(mv, &mcount);
            if (mcount > 0) {
                IForceFeedbackMotor *motor = NULL;
                if (SUCCEEDED(IVectorView_ForceFeedbackMotor_GetAt(mv, 0, &motor)) && motor) {
                    char lbl[32];
                    snprintf(lbl, sizeof lbl, "motor%u", (unsigned)i);
                    test_motor_pause(motor, lbl);
                    if (tested_motors == 0) {
                        /* H15D-6: AsyncOp hostile handler & SEH unwind */
                        IAsyncOperation_boolean *op1 = NULL;
                        if (SUCCEEDED(IForceFeedbackMotor_TryEnableAsync(motor, &op1)) && op1) {
                            HRESULT hr_bad = IAsyncOperation_boolean_put_Completed(
                                op1, (IAsyncOperationCompletedHandler_boolean *)g_noaccess);
                            CHECK(hr_bad == E_INVALIDARG, "H15D-6: unmapped handler hr=0x%08lx", (unsigned long)hr_bad);

                            /* Bad vtable slot (non-exec Invoke) */
                            static void *bad_vtbl[4];
                            bad_vtbl[0] = (void *)mh_qi;
                            bad_vtbl[1] = (void *)mh_addref;
                            bad_vtbl[2] = (void *)mh_release;
                            bad_vtbl[3] = g_noaccess;
                            void *bad_obj = (void *)bad_vtbl;
                            HRESULT hr_bad2 = IAsyncOperation_boolean_put_Completed(
                                op1, (IAsyncOperationCompletedHandler_boolean *)&bad_obj);
                            CHECK(hr_bad2 == E_INVALIDARG, "H15D-6: non-callable Invoke hr=0x%08lx", (unsigned long)hr_bad2);

                            /* SEH/longjmp unwind out of Invoke while handler releases caller's ref on AsyncOp */
                            jmp_buf jb;
                            MockOpHandler mh = { g_mh_vtbl, 1, 0, 1, 1, &jb };
                            if (setjmp(jb) == 0) {
                                IAsyncOperation_boolean_put_Completed(
                                    op1, (IAsyncOperationCompletedHandler_boolean *)&mh);
                            }
                            CHECK(mh.invoked == 1 && mh.refs == 1,
                                  "H15D-6: unwind handler invoked=%d refs=%ld (no leak)",
                                  mh.invoked, (long)mh.refs);
                            /* op1 was already released inside mh_invoke and undo_self */
                        }
                    }
                    tested_motors++;
                    IForceFeedbackMotor_Release(motor);
                }
            }
            IVectorView_ForceFeedbackMotor_Release(mv);
        }
        IRawGameController_Release(rc);
    }
    CHECK(tested_motors >= 2, "H15D-13: tested both gain and nogain motors (%d)", tested_motors);
    if (rv) IVectorView_RawGameController_Release(rv);
    IRawGameControllerStatics_Release(raw_stat);
}

/* =========================================================================
 * 4. H15D-5, H15D-7, H15D-11, H15D-14: IMM & User32 Keyboard Layout
 * ========================================================================= */
static BOOL CALLBACK imm_enum_cb(HIMC h, LPARAM lp)
{
    (void)h; (void)lp;
    InterlockedIncrement(&g_ime_enum_calls);
    return TRUE;
}

static void test_imm_and_kbd(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = ime_ui_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H15ImeUI";
    wc.cbWndExtra = 32;
    RegisterClassW(&wc);

    WNDCLASSW wc2 = { 0 };
    wc2.lpfnWndProc = DefWindowProcW;
    wc2.hInstance = GetModuleHandleW(NULL);
    wc2.lpszClassName = L"H15MainWnd";
    RegisterClassW(&wc2);

    HWND hwnd = CreateWindowExW(0, L"H15MainWnd", L"H15", WS_OVERLAPPEDWINDOW,
                                0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExW for IMM tests");
    if (!hwnd) return;
    SetFocus(hwnd);

    /* H15D-7: report_cursor on non-LAA i386 must NOT fail GetCaretPos with ERROR_NOACCESS (998) */
    HIMC def_imc = ImmGetContext(hwnd);
    CHECK(def_imc != NULL, "ImmGetContext");
    if (def_imc) {
        COMPOSITIONFORM cf;
        memset(&cf, 0, sizeof cf);
        cf.dwStyle = CFS_DEFAULT; /* !have_pos -> falls through to GetCaretPos */
        SetLastError(0x1234);
        ImmSetCompositionWindow(def_imc, &cf);
        DWORD le = GetLastError();
        CHECK(le != ERROR_NOACCESS, "H15D-7: report_cursor clobbered LastError to ERROR_NOACCESS(998) (le=%lu)",
              (unsigned long)le);
        ImmReleaseContext(hwnd, def_imc);
    }

    /* H15D-5: ImmInstallIMEW + unwind in ImeInquire (deferred FreeLibrary, no deadlock/crash) */
    WCHAR self_path[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self_path, MAX_PATH);
    HKL ime_hkl = ImmInstallIMEW(self_path, L"H15TestIME");
    CHECK(ime_hkl != NULL, "H15D-5/14: ImmInstallIMEW");
    if (ime_hkl) {
        /* First trigger an unwind inside ImeInquire during ImmEscapeW (exercises free_mod_unwind deferral) */
        g_ime_inquire_jump = 1;
        if (setjmp(g_ime_inquire_jb) == 0) {
            ImmEscapeW(ime_hkl, NULL, 0x1000, NULL);
        }
        CHECK(g_ime_inquire_calls >= 1, "H15D-5: ImeInquire unwind path ran");

        /* Next call drains deferred_free_libs cleanly and loads IME properly */
        g_ime_escape_calls = 0;
        LRESULT er = ImmEscapeW(ime_hkl, NULL, 0x1005, NULL);
        CHECK(er == 1 && g_ime_escape_calls >= 1, "H15D-5: ImmEscapeW after deferred unwind er=%ld calls=%ld",
              (long)er, (long)g_ime_escape_calls);

        /* H15D-5: ImmEnumInputContext with valid callback */
        g_ime_enum_calls = 0;
        CHECK(ImmEnumInputContext(0, imm_enum_cb, 0) && g_ime_enum_calls >= 1,
              "H15D-5: ImmEnumInputContext calls=%ld", (long)g_ime_enum_calls);

        /* H15D-14: Activate IME HKL, then switch away using LoadKeyboardLayoutW(KLF_ACTIVATE) */
        g_ime_select_true = 0;
        g_ime_select_false = 0;
        ActivateKeyboardLayout(ime_hkl, 0);
        CHECK(g_ime_select_true >= 1, "H15D-14: ActivateKeyboardLayout selected IME (calls=%ld)",
              (long)g_ime_select_true);

        /* H15D-11: Associate custom HIMC -> UI window gets it -> ImmDestroyContext clears ui_himc & IMMGWL_IMC */
        HIMC custom = ImmCreateContext();
        CHECK(custom != NULL, "H15D-11: ImmCreateContext");
        if (custom) {
            ImmAssociateContext(hwnd, custom);
            HWND ui_wnd = FindWindowExW(NULL, NULL, L"H15ImeUI", NULL);
            if (ui_wnd) {
                LONG_PTR before = GetWindowLongPtrW(ui_wnd, 0);
                CHECK((HIMC)before == custom, "H15D-11: ui_wnd IMMGWL_IMC set to custom (%p vs %p)",
                      (void *)before, (void *)custom);
            }
            CHECK(ImmDestroyContext(custom), "H15D-11: ImmDestroyContext(custom)");
            if (ui_wnd) {
                LONG_PTR after = GetWindowLongPtrW(ui_wnd, 0);
                CHECK((HIMC)after != custom, "H15D-11: ui_wnd IMMGWL_IMC must not retain freed custom HIMC (%p)",
                      (void *)after);
            }
        }

        /* Now switch away via LoadKeyboardLayoutW(..., KLF_ACTIVATE) -> must invoke tt_imm_on_layout_activated -> ImeSelect(FALSE)! */
        HKL us = LoadKeyboardLayoutW(L"00000409", KLF_ACTIVATE);
        CHECK(us != NULL, "H15D-14: LoadKeyboardLayoutW(00000409, KLF_ACTIVATE)");
        CHECK(g_ime_select_false >= 1,
              "H15D-14: LoadKeyboardLayoutW(KLF_ACTIVATE) must call tt_imm_on_layout_activated -> ImeSelect(FALSE) (calls=%ld)",
              (long)g_ime_select_false);
    }

    DestroyWindow(hwnd);
}

/* =========================================================================
 * 5. H15D-9: ninput.cpp SEH unwind across dispatch_outputs
 * ========================================================================= */
typedef struct {
    DWORD pointerType;
    UINT32 pointerId;
    UINT32 frameId;
    UINT32 pointerFlags;
    HANDLE sourceDevice;
    HWND hwndTarget;
    POINT ptPixelLocation;
    POINT ptHimetricLocation;
    POINT ptPixelLocationRaw;
    POINT ptHimetricLocationRaw;
    DWORD dwTime;
    UINT32 historyCount;
    INT32 InputData;
    DWORD dwKeyStates;
    UINT64 PerformanceCount;
    int ButtonChangeType;
} H15_POINTER_INFO;

typedef struct { UINT32 interactionId; UINT32 enable; } H15_IC_CFG;

static jmp_buf g_ninput_jb;
static volatile int g_ninput_cb_hits;
static void WINAPI ninput_unwind_cb(void *ctx, const void *out)
{
    (void)ctx; (void)out;
    g_ninput_cb_hits++;
    longjmp(g_ninput_jb, 1);
}

static void test_ninput(void)
{
    HMODULE m = LoadLibraryA("ninput.dll");
    CHECK(m != NULL, "H15D-9: LoadLibraryA ninput.dll");
    if (!m) return;

    typedef HRESULT (WINAPI *pfn_create)(HANDLE *);
    typedef HRESULT (WINAPI *pfn_destroy)(HANDLE);
    typedef HRESULT (WINAPI *pfn_setcfg)(HANDLE, UINT32, const H15_IC_CFG *);
    typedef HRESULT (WINAPI *pfn_regcb)(HANDLE, void *, void *);
    typedef HRESULT (WINAPI *pfn_addptr)(HANDLE, UINT32);
    typedef HRESULT (WINAPI *pfn_bufpkt)(HANDLE, UINT32, const H15_POINTER_INFO *);
    typedef HRESULT (WINAPI *pfn_procbuf)(HANDLE);
    typedef HRESULT (WINAPI *pfn_procframes)(HANDLE, UINT32, UINT32, const H15_POINTER_INFO *);
    typedef HRESULT (WINAPI *pfn_stop)(HANDLE);

    pfn_create pCreate = (pfn_create)GetProcAddress(m, "CreateInteractionContext");
    pfn_destroy pDestroy = (pfn_destroy)GetProcAddress(m, "DestroyInteractionContext");
    pfn_setcfg pSetCfg = (pfn_setcfg)GetProcAddress(m, "SetInteractionConfigurationInteractionContext");
    pfn_regcb pRegCb = (pfn_regcb)GetProcAddress(m, "RegisterOutputCallbackInteractionContext");
    pfn_addptr pAddPtr = (pfn_addptr)GetProcAddress(m, "AddPointerInteractionContext");
    pfn_bufpkt pBufPkt = (pfn_bufpkt)GetProcAddress(m, "BufferPointerPacketsInteractionContext");
    pfn_procbuf pProcBuf = (pfn_procbuf)GetProcAddress(m, "ProcessBufferedPacketsInteractionContext");
    pfn_procframes pProcFrames = (pfn_procframes)GetProcAddress(m, "ProcessPointerFramesInteractionContext");
    pfn_stop pStop = (pfn_stop)GetProcAddress(m, "StopInteractionContext");
    CHECK(pCreate && pDestroy && pSetCfg && pRegCb && pAddPtr && pBufPkt && pProcBuf && pProcFrames && pStop,
          "H15D-9: ninput exports");
    if (!pCreate || !pDestroy || !pSetCfg || !pRegCb || !pAddPtr || !pBufPkt || !pProcBuf || !pProcFrames || !pStop)
        return;

    HANDLE ic = NULL;
    CHECK(SUCCEEDED(pCreate(&ic)) && ic, "H15D-9: CreateInteractionContext");
    H15_IC_CFG cfg = { 2 /* INTERACTION_ID_TAP */, 1 /* ENABLE */ };
    CHECK(SUCCEEDED(pSetCfg(ic, 1, &cfg)), "H15D-9: SetInteractionConfiguration");
    CHECK(SUCCEEDED(pRegCb(ic, (void *)ninput_unwind_cb, NULL)), "H15D-9: RegisterOutputCallback");
    CHECK(SUCCEEDED(pAddPtr(ic, 1)), "H15D-9: AddPointer");

    H15_POINTER_INFO down;
    memset(&down, 0, sizeof down);
    down.pointerType = 2 /* PT_TOUCH */;
    down.pointerId = 1;
    down.frameId = 1;
    down.pointerFlags = 0x00010000u | 0x00000004u | 0x00000002u; /* DOWN | INCONTACT | INRANGE */
    down.sourceDevice = (HANDLE)(uintptr_t)0x1234;
    down.ptPixelLocation.x = 50;
    down.ptPixelLocation.y = 50;
    down.dwTime = 100;

    H15_POINTER_INFO up = down;
    up.frameId = 2;
    up.pointerFlags = 0x00040000u; /* UP */
    up.dwTime = 120;

    /* Trigger tap output via ProcessPointerFrames and longjmp out of callback */
    g_ninput_cb_hits = 0;
    pProcFrames(ic, 1, 1, &down);
    if (setjmp(g_ninput_jb) == 0) {
        pProcFrames(ic, 1, 1, &up);
    }
    CHECK(g_ninput_cb_hits == 1, "H15D-9: ProcessPointerFrames callback unwound (%d)", g_ninput_cb_hits);

    /* Also test ProcessBufferedPackets unwind */
    H15_POINTER_INFO batch[2] = { up, down }; /* newest-first */
    batch[0].frameId = 4; batch[0].dwTime = 220;
    batch[1].frameId = 3; batch[1].dwTime = 200;
    CHECK(SUCCEEDED(pBufPkt(ic, 2, batch)), "H15D-9: BufferPointerPackets");
    if (setjmp(g_ninput_jb) == 0) {
        pProcBuf(ic);
    }
    CHECK(g_ninput_cb_hits == 2, "H15D-9: ProcessBufferedPackets callback unwound (%d)", g_ninput_cb_hits);

    /* DestroyInteractionContext must succeed cleanly */
    CHECK(SUCCEEDED(pDestroy(ic)), "H15D-9: DestroyInteractionContext");
    CHECK(pDestroy(ic) == E_HANDLE, "H15D-9: second DestroyInteractionContext returns E_HANDLE");
}

/* =========================================================================
 * 6. H15D-8 (cursoricon.cpp) & H15D-16 (user32_input.cpp core_to_bitmap)
 * ========================================================================= */
static void test_cursoricon_and_bmp(void)
{
    /* H15D-16: OS/2 BITMAPCOREHEADER .bmp via LoadImageW (core_to_bitmap TryBuf path) */
    char bmp_path_a[MAX_PATH];
    host_path(bmp_path_a, sizeof bmp_path_a, "core_os2.bmp");
    /* 14B BITMAPFILEHEADER + 12B BITMAPCOREHEADER + 2 rows of 2px 24bpp (padded to 8B each = 16B) = 42B */
    BYTE bmp[42];
    memset(bmp, 0, sizeof bmp);
    bmp[0] = 'B'; bmp[1] = 'M';
    *(DWORD *)(bmp + 2) = sizeof bmp;
    *(DWORD *)(bmp + 10) = 26; /* bfOffBits */
    *(DWORD *)(bmp + 14) = 12; /* bcSize = BITMAPCOREHEADER */
    *(WORD  *)(bmp + 18) = 2;  /* bcWidth */
    *(WORD  *)(bmp + 20) = 2;  /* bcHeight */
    *(WORD  *)(bmp + 22) = 1;  /* bcPlanes */
    *(WORD  *)(bmp + 24) = 24; /* bcBitCount */
    for (int i = 26; i < 42; i++) bmp[i] = 0x7F;

    HANDLE f = CreateFileA(bmp_path_a, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "H15D-16: create core_os2.bmp");
    if (f != INVALID_HANDLE_VALUE) {
        DWORD w = 0;
        WriteFile(f, bmp, sizeof bmp, &w, NULL);
        CloseHandle(f);
        WCHAR bmp_path_w[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, bmp_path_a, -1, bmp_path_w, MAX_PATH);
        HBITMAP h1 = (HBITMAP)LoadImageW(NULL, bmp_path_w, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE);
        CHECK(h1 != NULL, "H15D-16: LoadImageW OS/2 core BMP DDB");
        if (h1) DeleteObject(h1);
        HBITMAP h2 = (HBITMAP)LoadImageW(NULL, bmp_path_w, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE | LR_CREATEDIBSECTION);
        CHECK(h2 != NULL, "H15D-16: LoadImageW OS/2 core BMP DIBSection");
        if (h2) DeleteObject(h2);
    }

    /* H15D-8: LoadIconA / LoadCursorA unprobed LPCSTR must return NULL + ERROR_NOACCESS */
    SetLastError(0);
    HICON hi = LoadIconA(NULL, (LPCSTR)g_noaccess);
    CHECK(hi == NULL && GetLastError() == ERROR_NOACCESS,
          "H15D-8: LoadIconA(noaccess) hi=%p err=%lu", (void *)hi, (unsigned long)GetLastError());
    SetLastError(0);
    HCURSOR hc = LoadCursorA(NULL, (LPCSTR)g_noaccess);
    CHECK(hc == NULL && GetLastError() == ERROR_NOACCESS,
          "H15D-8: LoadCursorA(noaccess) hc=%p err=%lu", (void *)hc, (unsigned long)GetLastError());
}

int main(int argc, char **argv)
{
    g_dir = argc > 1 ? argv[1] : ".";
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_noaccess != NULL, "VirtualAlloc PAGE_NOACCESS");
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    RoInitialize(RO_INIT_MULTITHREADED);

    /* Non-crashing behavioral checks first (so golden prints all failures clearly) */
    test_hid();
    test_dinput();
    test_imm_and_kbd();
    test_ninput();
    /* Probe / NX / fault-safety checks */
    test_wgi();
    test_hid_nx();
    test_dinput_probes();
    test_cursoricon_and_bmp();

    RoUninitialize();
    CoUninitialize();
    if (g_noaccess) VirtualFree(g_noaccess, 0, MEM_RELEASE);
    if (!fails) printf("TEST_H15D_INPUT_1440 OK\n");
    else printf("TEST_H15D_INPUT_1440 FAILED (%d)\n", fails);
    fflush(stdout);
    return fails ? 1 : 0;
}
