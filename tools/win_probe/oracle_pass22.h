/*
 * oracle_pass22.h: Oracle Pass 22 — Input/HID/Controllers, WASAPI/Audio Validation,
 * Nested SEH/FP-SIMD/WoW64, & URL/Clipboard/OLE/ODBC/SmartCard.
 *
 *   p22.input.*  Raw Input, HID (HidD/HidP), DirectInput 8, XInput
 *   p22.audio.*  WASAPI (IMMDeviceEnumerator/IAudioClient), WinMM format validation
 *   p22.seh.*    INT_DIVIDE_BY_ZERO, SSE MXCSR FP faults, Nested SEH/Collided Unwind,
 *                SetThreadStackGuarantee, WoW64 interop
 *   p22.misc.*   WinHTTP/WinINet URL cracking & creation, Clipboard formats,
 *                OLE apartment init, ODBC handles/diagnostics, SmartCard (winscard)
 *
 * Included by errcode_oracle.c right before main(). Entry point:
 *   probe_pass22_all()
 */

#include <xmmintrin.h>

#define P22_MISSING 0xDEADFEEDu
#define P22_N(a)    (sizeof(a) / sizeof((a)[0]))
#define P22_VTBL(p) (*(void ***)(p))
#define P22_M(p, slot, ret, args) ((ret (WINAPI *) args)(P22_VTBL(p)[slot]))

#ifdef _MSC_VER
#define P22_NOINLINE __declspec(noinline)
#define P22_SSE_FN   __declspec(noinline)
#define P22_DISARM() ((void)0)
#else
#define P22_NOINLINE __attribute__((noinline))
#if defined(__GNUC__) && !defined(__SSE__)
#define P22_SSE_FN   __attribute__((target("sse"), noinline))
#else
#define P22_SSE_FN   __attribute__((noinline))
#endif
#define P22_DISARM() do { g_veh_armed = 0; } while (0)
#endif

static void p22_rel(void **pp)
{
    if (pp && *pp) {
        void *p = *pp;
        *pp = NULL;
        P22_M(p, 2, ULONG, (void *))(p);
    }
}

static WCHAR p22_wlow(WCHAR c)
{
    return (c >= L'A' && c <= L'Z') ? (WCHAR)(c + 32) : c;
}

static int p22_wstr_isuffix(const WCHAR *s, const WCHAR *sfx)
{
    size_t sn = wcslen(s);
    size_t xn = wcslen(sfx);
    if (sn < xn) return 0;
    for (size_t i = 0; i < xn; i++) {
        if (p22_wlow(s[sn - xn + i]) != p22_wlow(sfx[i])) return 0;
    }
    return 1;
}

static int p22_is_drive_prefix(const WCHAR *s)
{
    return ((s[0] >= L'A' && s[0] <= L'Z') || (s[0] >= L'a' && s[0] <= L'z')) &&
           s[1] == L':' && s[2] == L'\\';
}

static const char *p22_wa(const WCHAR *w)
{
    static char buf[4][64];
    static unsigned idx;
    char *d = buf[idx++ & 3];
    size_t i = 0;
    if (!w) return "(null)";
    for (; w[i] && i < 63; i++)
        d[i] = (w[i] >= 32 && w[i] < 127) ? (char)w[i] : '.';
    d[i] = 0;
    return d;
}

/* ================================================================== 1. p22.input.* */

typedef struct {
    HANDLE hDevice;
    DWORD  dwType;
} P22_RAWINPUTDEVICELIST;

typedef struct {
    USHORT usUsagePage;
    USHORT usUsage;
    DWORD  dwFlags;
    HWND   hwndTarget;
} P22_RAWINPUTDEVICE;

typedef struct {
    DWORD cbSize;
    DWORD dwType;
    union {
        struct {
            DWORD dwId;
            DWORD dwNumberOfButtons;
            DWORD dwSampleRate;
            BOOL  fHasHorizontalWheel;
        } mouse;
        struct {
            DWORD dwType;
            DWORD dwSubType;
            DWORD dwKeyboardMode;
            DWORD dwNumberOfFunctionKeys;
            DWORD dwNumberOfIndicators;
            DWORD dwNumberOfKeysTotal;
        } keyboard;
        struct {
            DWORD  dwVendorId;
            DWORD  dwProductId;
            DWORD  dwVersionNumber;
            USHORT usUsagePage;
            USHORT usUsage;
        } hid;
    } u;
} P22_RID_DEVICE_INFO;

typedef struct {
    ULONG  Size;
    USHORT VendorID;
    USHORT ProductID;
    USHORT VersionNumber;
} P22_HIDD_ATTRIBUTES;

typedef struct {
    USHORT Usage;
    USHORT UsagePage;
    USHORT InputReportByteLength;
    USHORT OutputReportByteLength;
    USHORT FeatureReportByteLength;
    USHORT Reserved[17];
    USHORT NumberLinkCollectionNodes;
    USHORT NumberInputButtonCaps;
    USHORT NumberInputValueCaps;
    USHORT NumberInputDataIndices;
    USHORT NumberOutputButtonCaps;
    USHORT NumberOutputValueCaps;
    USHORT NumberOutputDataIndices;
    USHORT NumberFeatureButtonCaps;
    USHORT NumberFeatureValueCaps;
    USHORT NumberFeatureDataIndices;
} P22_HIDP_CAPS;

typedef struct {
    const GUID *pguid;
    DWORD       dwOfs;
    DWORD       dwType;
    DWORD       dwFlags;
} P22_DIOBJECTDATAFORMAT;

typedef struct {
    DWORD                   dwSize;
    DWORD                   dwObjSize;
    DWORD                   dwFlags;
    DWORD                   dwDataSize;
    DWORD                   dwNumObjs;
    P22_DIOBJECTDATAFORMAT *rgodf;
} P22_DIDATAFORMAT;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    DWORD dwDevType;
    DWORD dwAxes;
    DWORD dwButtons;
    DWORD dwPOVs;
    DWORD dwFFSamplePeriod;
    DWORD dwFFMinTimeResolution;
    DWORD dwFirmwareRevision;
    DWORD dwHardwareRevision;
    DWORD dwFFDriverVersion;
} P22_DIDEVCAPS;

typedef struct {
    DWORD dwSize;
    GUID  guidInstance;
    GUID  guidProduct;
    DWORD dwDevType;
    WCHAR tszInstanceName[260];
    WCHAR tszProductName[260];
    GUID  guidFFDriver;
    WORD  wUsagePage;
    WORD  wUsage;
} P22_DIDEVICEINSTANCEW;

typedef struct {
    int count;
    int stop_first;
} P22_DI_ENUM_CTX;

static BOOL CALLBACK p22_di_enum_cb(const P22_DIDEVICEINSTANCEW *inst, LPVOID pvRef)
{
    P22_DI_ENUM_CTX *c = (P22_DI_ENUM_CTX *)pvRef;
    (void)inst;
    if (!c) return FALSE;
    c->count++;
    return c->stop_first ? FALSE : TRUE;
}

typedef struct {
    DWORD dwPacketNumber;
    WORD  wButtons;
    BYTE  bLeftTrigger;
    BYTE  bRightTrigger;
    SHORT sThumbLX;
    SHORT sThumbLY;
    SHORT sThumbRX;
    SHORT sThumbRY;
} P22_XINPUT_STATE;

typedef struct {
    WORD wLeftMotorSpeed;
    WORD wRightMotorSpeed;
} P22_XINPUT_VIBRATION;

typedef struct {
    BYTE                 Type;
    BYTE                 SubType;
    WORD                 Flags;
    WORD                 wButtons;
    BYTE                 bLeftTrigger;
    BYTE                 bRightTrigger;
    SHORT                sThumbLX;
    SHORT                sThumbLY;
    SHORT                sThumbRX;
    SHORT                sThumbRY;
    P22_XINPUT_VIBRATION Vibration;
} P22_XINPUT_CAPABILITIES;

typedef struct {
    BYTE BatteryType;
    BYTE BatteryLevel;
} P22_XINPUT_BATTERY_INFORMATION;

typedef struct {
    WORD  VirtualKey;
    WCHAR Unicode;
    WORD  Flags;
    BYTE  UserIndex;
    BYTE  HidCode;
} P22_XINPUT_KEYSTROKE;

static void probe_p22_input(void)
{
    HINSTANCE hInst = GetModuleHandleW(NULL);
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize        = sizeof(wc);
    wc.lpfnWndProc   = DefWindowProcW;
    wc.hInstance     = hInst;
    wc.lpszClassName = L"P22InputTestWnd";
    ATOM cls_atom    = RegisterClassExW(&wc);
    HWND hwnd        = cls_atom
        ? CreateWindowExW(0, L"P22InputTestWnd", L"", WS_OVERLAPPEDWINDOW,
                          0, 0, 64, 64, NULL, NULL, hInst, NULL)
        : NULL;

    /* --- 1A. Raw Input (user32.dll) --- */
    {
        typedef UINT (WINAPI *fn_GetRawInputDeviceList)(P22_RAWINPUTDEVICELIST *, PUINT, UINT);
        typedef UINT (WINAPI *fn_GetRawInputDeviceInfoW)(HANDLE, UINT, LPVOID, PUINT);
        typedef BOOL (WINAPI *fn_RegisterRawInputDevices)(const P22_RAWINPUTDEVICE *, UINT, UINT);
        typedef UINT (WINAPI *fn_GetRegisteredRawInputDevices)(P22_RAWINPUTDEVICE *, PUINT, UINT);

        fn_GetRawInputDeviceList        pList = (fn_GetRawInputDeviceList)gpa("user32.dll", "GetRawInputDeviceList");
        fn_GetRawInputDeviceInfoW       pInfo = (fn_GetRawInputDeviceInfoW)gpa("user32.dll", "GetRawInputDeviceInfoW");
        fn_RegisterRawInputDevices      pReg  = (fn_RegisterRawInputDevices)gpa("user32.dll", "RegisterRawInputDevices");
        fn_GetRegisteredRawInputDevices pGReg = (fn_GetRegisteredRawInputDevices)gpa("user32.dll", "GetRegisteredRawInputDevices");

        UINT dev_count = 0;
        P22_RAWINPUTDEVICELIST devs[64];
        UINT devs_got = 0;

        PROBE_BEGIN("p22.input.raw.GetDeviceList.count_query");
            if (!pList) { _ret = P22_MISSING; }
            else {
                UINT n = 0xDEADu;
                UINT rc = pList(NULL, &n, (UINT)sizeof(P22_RAWINPUTDEVICELIST));
                DWORD gle = GetLastError();
                if (rc == 0) dev_count = n;
                _ret = (rc == 0) ? 1u : (uint32_t)rc;
                SetLastError(gle);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetDeviceList.null_count");
            if (!pList) { _ret = P22_MISSING; }
            else _ret = (uint32_t)pList(NULL, NULL, (UINT)sizeof(P22_RAWINPUTDEVICELIST));
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetDeviceList.bad_cbsize");
            if (!pList) { _ret = P22_MISSING; }
            else {
                UINT n = 0;
                _ret = (uint32_t)pList(NULL, &n, 1u);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetDeviceList.full_query");
            if (!pList) { _ret = P22_MISSING; }
            else {
                UINT cap = (UINT)P22_N(devs);
                if (dev_count > cap) cap = (UINT)P22_N(devs);
                UINT rc = pList(devs, &cap, (UINT)sizeof(P22_RAWINPUTDEVICELIST));
                int valid = 1;
                if (rc != (UINT)-1) {
                    devs_got = rc;
                    for (UINT i = 0; i < rc && i < (UINT)P22_N(devs); i++) {
                        if (devs[i].dwType > 2u || devs[i].hDevice == NULL) valid = 0;
                    }
                    _ret = valid ? 1u : 0u;
                } else {
                    _ret = (uint32_t)rc;
                }
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetDeviceInfoW.bad_handle");
            if (!pInfo) { _ret = P22_MISSING; }
            else {
                UINT sz = 0;
                _ret = (uint32_t)pInfo(g_bogus_h, 0x20000007u /* RIDI_DEVICENAME */, NULL, &sz);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetDeviceInfoW.null_handle");
            if (!pInfo) { _ret = P22_MISSING; }
            else {
                UINT sz = 0;
                _ret = (uint32_t)pInfo(NULL, 0x20000007u, NULL, &sz);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetDeviceInfoW.null_pcbsize");
            if (!pInfo) { _ret = P22_MISSING; }
            else _ret = (uint32_t)pInfo(g_bogus_h, 0x20000007u, NULL, NULL);
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetDeviceInfoW.bad_cmd");
            if (!pInfo) { _ret = P22_MISSING; }
            else {
                UINT sz = 0;
                _ret = (uint32_t)pInfo(g_bogus_h, 0x12345678u, NULL, &sz);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetDeviceInfoW.first_devicename");
            if (!pInfo) { _ret = P22_MISSING; }
            else if (devs_got == 0) {
                _ret = 1u;
                SetLastError(GLE_SENTINEL);
            } else {
                UINT sz = 0;
                UINT r1 = pInfo(devs[0].hDevice, 0x20000007u, NULL, &sz);
                WCHAR name[512];
                memset(name, 0, sizeof(name));
                UINT cap = (UINT)P22_N(name);
                UINT r2 = (r1 == 0 && sz > 0 && sz <= cap)
                    ? pInfo(devs[0].hDevice, 0x20000007u, name, &cap) : (UINT)-1;
                _ret = (r1 == 0 && r2 != (UINT)-1 && name[0] != 0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetDeviceInfoW.first_deviceinfo");
            if (!pInfo) { _ret = P22_MISSING; }
            else if (devs_got == 0) {
                _ret = 1u;
                SetLastError(GLE_SENTINEL);
            } else {
                P22_RID_DEVICE_INFO di;
                memset(&di, 0, sizeof(di));
                di.cbSize = (DWORD)sizeof(di);
                UINT sz = (UINT)sizeof(di);
                UINT rc = pInfo(devs[0].hDevice, 0x2000000bu /* RIDI_DEVICEINFO */, &di, &sz);
                _ret = (rc == (UINT)sizeof(di) && di.cbSize == (DWORD)sizeof(di) &&
                        di.dwType == devs[0].dwType) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetDeviceInfoW.first_preparsed");
            if (!pInfo) { _ret = P22_MISSING; }
            else if (devs_got == 0) {
                _ret = 1u;
                SetLastError(GLE_SENTINEL);
            } else {
                UINT sz = 0;
                UINT rc = pInfo(devs[0].hDevice, 0x20000005u /* RIDI_PREPARSEDDATA */, NULL, &sz);
                _ret = (rc == 0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.Register.bad_cbsize");
            if (!pReg) { _ret = P22_MISSING; }
            else {
                P22_RAWINPUTDEVICE r = { 1, 2, 0, NULL };
                _ret = (uint32_t)pReg(&r, 1, 4u);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.Register.null_devices");
            if (!pReg) { _ret = P22_MISSING; }
            else _ret = (uint32_t)pReg(NULL, 1, (UINT)sizeof(P22_RAWINPUTDEVICE));
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.Register.zero_count");
            if (!pReg) { _ret = P22_MISSING; }
            else {
                P22_RAWINPUTDEVICE r = { 1, 2, 0, NULL };
                _ret = (uint32_t)pReg(&r, 0, (UINT)sizeof(P22_RAWINPUTDEVICE));
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.Register.remove_with_hwnd");
            if (!pReg || !hwnd) { _ret = P22_MISSING; }
            else {
                P22_RAWINPUTDEVICE r = { 1, 2, 0x00000001u /* RIDEV_REMOVE */, hwnd };
                _ret = (uint32_t)pReg(&r, 1, (UINT)sizeof(r));
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.Register.inputsink_null_hwnd");
            if (!pReg) { _ret = P22_MISSING; }
            else {
                P22_RAWINPUTDEVICE r = { 1, 2, 0x00000100u /* RIDEV_INPUTSINK */, NULL };
                _ret = (uint32_t)pReg(&r, 1, (UINT)sizeof(r));
            }
        PROBE_END();

        UINT base_reg = 0;
        if (pGReg) pGReg(NULL, &base_reg, (UINT)sizeof(P22_RAWINPUTDEVICE));

        PROBE_BEGIN("p22.input.raw.Register.mouse_kbd_inputsink");
            if (!pReg || !hwnd) { _ret = P22_MISSING; }
            else {
                P22_RAWINPUTDEVICE r[2] = {
                    { 1, 2, 0x00000100u, hwnd },
                    { 1, 6, 0x00000100u, hwnd }
                };
                _ret = (uint32_t)pReg(r, 2, (UINT)sizeof(P22_RAWINPUTDEVICE));
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetRegistered.bad_cbsize");
            if (!pGReg) { _ret = P22_MISSING; }
            else {
                UINT n = 0;
                _ret = (uint32_t)pGReg(NULL, &n, 1u);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.GetRegistered.size_and_readback");
            if (!pGReg || !hwnd) { _ret = P22_MISSING; }
            else {
                UINT n = 0;
                UINT r1 = pGReg(NULL, &n, (UINT)sizeof(P22_RAWINPUTDEVICE));
                P22_RAWINPUTDEVICE out[16];
                UINT cap = (UINT)P22_N(out);
                UINT r2 = pGReg(out, &cap, (UINT)sizeof(P22_RAWINPUTDEVICE));
                int found_m = 0, found_k = 0;
                if (r2 != (UINT)-1) {
                    for (UINT i = 0; i < r2 && i < (UINT)P22_N(out); i++) {
                        if (out[i].usUsagePage == 1 && out[i].usUsage == 2 &&
                            (out[i].dwFlags & 0x00000100u) && out[i].hwndTarget == hwnd)
                            found_m = 1;
                        if (out[i].usUsagePage == 1 && out[i].usUsage == 6 &&
                            (out[i].dwFlags & 0x00000100u) && out[i].hwndTarget == hwnd)
                            found_k = 1;
                    }
                }
                _ret = (r1 == 0 && n >= base_reg + 2u && r2 != (UINT)-1 && found_m && found_k) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.raw.Register.remove_valid");
            if (!pReg) { _ret = P22_MISSING; }
            else {
                P22_RAWINPUTDEVICE r[2] = {
                    { 1, 2, 0x00000001u, NULL },
                    { 1, 6, 0x00000001u, NULL }
                };
                BOOL ok = pReg(r, 2, (UINT)sizeof(P22_RAWINPUTDEVICE));
                UINT after = 0xDEADu;
                if (pGReg) pGReg(NULL, &after, (UINT)sizeof(P22_RAWINPUTDEVICE));
                _ret = (ok && (!pGReg || after == base_reg)) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
    }

    /* --- 1B. HID (hid.dll) --- */
    {
        typedef void     (WINAPI *fn_HidD_GetHidGuid)(GUID *);
        typedef BOOLEAN  (WINAPI *fn_HidD_GetAttributes)(HANDLE, P22_HIDD_ATTRIBUTES *);
        typedef BOOLEAN  (WINAPI *fn_HidD_GetPreparsedData)(HANDLE, void **);
        typedef NTSTATUS (WINAPI *fn_HidP_GetCaps)(void *, P22_HIDP_CAPS *);
        typedef NTSTATUS (WINAPI *fn_HidP_GetButtonCaps)(int, void *, USHORT *, void *);
        typedef NTSTATUS (WINAPI *fn_HidP_GetValueCaps)(int, void *, USHORT *, void *);
        typedef NTSTATUS (WINAPI *fn_HidP_GetUsages)(int, USHORT, USHORT, USHORT *, ULONG *, void *, char *, ULONG);
        typedef NTSTATUS (WINAPI *fn_HidP_GetUsageValue)(int, USHORT, USHORT, USHORT, ULONG *, void *, char *, ULONG);

        fn_HidD_GetHidGuid       pGuid = (fn_HidD_GetHidGuid)gpa("hid.dll", "HidD_GetHidGuid");
        fn_HidD_GetAttributes    pAttr = (fn_HidD_GetAttributes)gpa("hid.dll", "HidD_GetAttributes");
        fn_HidD_GetPreparsedData pPpd  = (fn_HidD_GetPreparsedData)gpa("hid.dll", "HidD_GetPreparsedData");
        fn_HidP_GetCaps          pCaps = (fn_HidP_GetCaps)gpa("hid.dll", "HidP_GetCaps");
        fn_HidP_GetButtonCaps    pBCap = (fn_HidP_GetButtonCaps)gpa("hid.dll", "HidP_GetButtonCaps");
        fn_HidP_GetValueCaps     pVCap = (fn_HidP_GetValueCaps)gpa("hid.dll", "HidP_GetValueCaps");
        fn_HidP_GetUsages        pUsg  = (fn_HidP_GetUsages)gpa("hid.dll", "HidP_GetUsages");
        fn_HidP_GetUsageValue    pUVal = (fn_HidP_GetUsageValue)gpa("hid.dll", "HidP_GetUsageValue");

        static const GUID k_hid_guid = {
            0x4D1E55B2u, 0xF16Fu, 0x11CFu, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 }
        };
        static unsigned char bogus_ppd[64];
        memset(bogus_ppd, 0xAA, sizeof(bogus_ppd));

        PROBE_BEGIN("p22.input.hid.GetHidGuid");
            if (!pGuid) { _ret = P22_MISSING; }
            else {
                GUID g;
                memset(&g, 0, sizeof(g));
                pGuid(&g);
                _ret = (memcmp(&g, &k_hid_guid, sizeof(g)) == 0) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.hid.GetAttributes.invalid_handle");
            if (!pAttr) { _ret = P22_MISSING; }
            else {
                P22_HIDD_ATTRIBUTES a;
                memset(&a, 0, sizeof(a));
                a.Size = (ULONG)sizeof(a);
                _ret = (uint32_t)pAttr(INVALID_HANDLE_VALUE, &a);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.hid.GetAttributes.null_handle");
            if (!pAttr) { _ret = P22_MISSING; }
            else {
                P22_HIDD_ATTRIBUTES a;
                memset(&a, 0, sizeof(a));
                a.Size = (ULONG)sizeof(a);
                _ret = (uint32_t)pAttr(NULL, &a);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.hid.GetPreparsedData.invalid_handle");
            if (!pPpd) { _ret = P22_MISSING; }
            else {
                void *ppd = NULL;
                _ret = (uint32_t)pPpd(INVALID_HANDLE_VALUE, &ppd);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.hid.GetCaps.null_ppd");
            if (!pCaps) { _ret = P22_MISSING; }
            else {
                P22_HIDP_CAPS c;
                memset(&c, 0, sizeof(c));
                _ret = (uint32_t)pCaps(NULL, &c);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.hid.GetCaps.bad_ppd");
            if (!pCaps) { _ret = P22_MISSING; }
            else {
                P22_HIDP_CAPS c;
                memset(&c, 0, sizeof(c));
                _ret = (uint32_t)pCaps(bogus_ppd, &c);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.hid.GetButtonCaps.null_ppd");
            if (!pBCap) { _ret = P22_MISSING; }
            else {
                unsigned char bc[128];
                USHORT len = 1;
                _ret = (uint32_t)pBCap(0, bc, &len, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.hid.GetValueCaps.null_ppd");
            if (!pVCap) { _ret = P22_MISSING; }
            else {
                unsigned char vc[128];
                USHORT len = 1;
                _ret = (uint32_t)pVCap(0, vc, &len, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.hid.GetUsages.null_ppd");
            if (!pUsg) { _ret = P22_MISSING; }
            else {
                USHORT usages[8];
                ULONG ulen = 8;
                char rep[16];
                memset(rep, 0, sizeof(rep));
                _ret = (uint32_t)pUsg(0, 1, 0, usages, &ulen, NULL, rep, (ULONG)sizeof(rep));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.hid.GetUsageValue.null_ppd");
            if (!pUVal) { _ret = P22_MISSING; }
            else {
                ULONG val = 0;
                char rep[16];
                memset(rep, 0, sizeof(rep));
                _ret = (uint32_t)pUVal(0, 1, 0, 0x30u, &val, NULL, rep, (ULONG)sizeof(rep));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
    }

    /* --- 1C. DirectInput 8 (dinput8.dll) --- */
    {
        typedef HRESULT (WINAPI *fn_DirectInput8Create)(HINSTANCE, DWORD, const GUID *, void **, void *);
        fn_DirectInput8Create pDi8 = (fn_DirectInput8Create)gpa("dinput8.dll", "DirectInput8Create");

        static const GUID k_iid_di8w = {
            0xBF798031u, 0x483Au, 0x4DA2u, { 0xAA, 0x99, 0x5D, 0x64, 0xED, 0x36, 0x97, 0x00 }
        };
        static const GUID k_guid_syskbd = {
            0x6F1D2B61u, 0xD5A0u, 0x11CFu, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 }
        };
        static const GUID k_guid_key = {
            0x55728220u, 0xD33Cu, 0x11CFu, { 0xBF, 0xC7, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 }
        };

        PROBE_BEGIN("p22.input.di8.Create.old_version");
            if (!pDi8) { _ret = P22_MISSING; }
            else {
                void *d = NULL;
                _ret = (uint32_t)pDi8(hInst, 0x0700u, &k_iid_di8w, &d, NULL);
                p22_rel(&d);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.di8.Create.beta_version");
            if (!pDi8) { _ret = P22_MISSING; }
            else {
                void *d = NULL;
                _ret = (uint32_t)pDi8(hInst, 0x0900u, &k_iid_di8w, &d, NULL);
                p22_rel(&d);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.di8.Create.null_ppv");
            if (!pDi8) { _ret = P22_MISSING; }
            else {
                _ret = (uint32_t)pDi8(hInst, 0x0800u, &k_iid_di8w, NULL, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        void * volatile di_v = NULL;
        PROBE_BEGIN("p22.input.di8.Create.valid");
            if (!pDi8) { _ret = P22_MISSING; }
            else {
                void *d = NULL;
                _ret = (uint32_t)pDi8(hInst, 0x0800u, &k_iid_di8w, &d, NULL);
                di_v = d;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        void *di = di_v;
        if (di) {
            typedef HRESULT (WINAPI *fn_EnumDevices)(void *, DWORD, BOOL (CALLBACK *)(const P22_DIDEVICEINSTANCEW *, LPVOID), LPVOID, DWORD);
            typedef HRESULT (WINAPI *fn_CreateDevice)(void *, const GUID *, void **, void *);
            fn_EnumDevices  pEnum = (fn_EnumDevices)P22_VTBL(di)[4];
            fn_CreateDevice pCDev = (fn_CreateDevice)P22_VTBL(di)[3];

            PROBE_BEGIN("p22.input.di8.EnumDevices.all");
                P22_DI_ENUM_CTX c = { 0, 0 };
                HRESULT hr = pEnum(di, 0u /* DI8DEVCLASS_ALL */, p22_di_enum_cb, &c, 0u);
                _ret = (hr == 0 && c.count > 0) ? 1u : (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.input.di8.EnumDevices.keyboard");
                P22_DI_ENUM_CTX c = { 0, 0 };
                HRESULT hr = pEnum(di, 3u /* DI8DEVCLASS_KEYBOARD */, p22_di_enum_cb, &c, 0u);
                _ret = (hr == 0 && c.count >= 1) ? 1u : (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.input.di8.EnumDevices.pointer");
                P22_DI_ENUM_CTX c = { 0, 0 };
                HRESULT hr = pEnum(di, 2u /* DI8DEVCLASS_POINTER */, p22_di_enum_cb, &c, 0u);
                _ret = (hr == 0 && c.count >= 1) ? 1u : (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.input.di8.EnumDevices.gamectrl");
                P22_DI_ENUM_CTX c = { 0, 0 };
                HRESULT hr = pEnum(di, 4u /* DI8DEVCLASS_GAMECTRL */, p22_di_enum_cb, &c, 0u);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.input.di8.EnumDevices.early_stop");
                P22_DI_ENUM_CTX c = { 0, 1 };
                HRESULT hr = pEnum(di, 0u, p22_di_enum_cb, &c, 0u);
                _ret = (hr == 0 && c.count == 1) ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "hr=0x%lx cnt=%d", (unsigned long)(uint32_t)hr, c.count);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            void * volatile dev_v = NULL;
            PROBE_BEGIN("p22.input.di8.CreateDevice.syskbd");
                void *d = NULL;
                _ret = (uint32_t)pCDev(di, &k_guid_syskbd, &d, NULL);
                dev_v = d;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            void *dev = dev_v;
            if (dev) {
                typedef HRESULT (WINAPI *fn_GetCaps)(void *, P22_DIDEVCAPS *);
                typedef HRESULT (WINAPI *fn_SetDF)(void *, const P22_DIDATAFORMAT *);
                typedef HRESULT (WINAPI *fn_SetCoop)(void *, HWND, DWORD);
                typedef HRESULT (WINAPI *fn_GetInfo)(void *, P22_DIDEVICEINSTANCEW *);

                fn_GetCaps pGCaps = (fn_GetCaps)P22_VTBL(dev)[3];
                fn_SetDF   pSetDF = (fn_SetDF)P22_VTBL(dev)[11];
                fn_SetCoop pCoop  = (fn_SetCoop)P22_VTBL(dev)[13];
                fn_GetInfo pGInfo = (fn_GetInfo)P22_VTBL(dev)[15];

                PROBE_BEGIN("p22.input.di8.Device.SetDataFormat_null");
                    _ret = (uint32_t)pSetDF(dev, NULL);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p22.input.di8.Device.SetDataFormat_valid");
                    P22_DIOBJECTDATAFORMAT objs[4];
                    for (DWORD i = 0; i < 4; i++) {
                        objs[i].pguid   = &k_guid_key;
                        objs[i].dwOfs   = i;
                        objs[i].dwType  = 0x8000000Cu | (i << 8); /* DIDFT_OPTIONAL|DIDFT_BUTTON|instance */
                        objs[i].dwFlags = 0;
                    }
                    P22_DIDATAFORMAT df;
                    df.dwSize     = (DWORD)sizeof(df);
                    df.dwObjSize  = (DWORD)sizeof(P22_DIOBJECTDATAFORMAT);
                    df.dwFlags    = 0x00000002u; /* DIDF_RELAXIS */
                    df.dwDataSize = 256u;
                    df.dwNumObjs  = 4u;
                    df.rgodf      = objs;
                    _ret = (uint32_t)pSetDF(dev, &df);
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p22.input.di8.Device.SetCooperativeLevel");
                    if (!hwnd) { _ret = P22_MISSING; }
                    else {
                        _ret = (uint32_t)pCoop(dev, hwnd, 0x0000000Au /* DISCL_NONEXCLUSIVE|DISCL_BACKGROUND */);
                        SetLastError(GLE_SENTINEL);
                    }
                PROBE_END();

                PROBE_BEGIN("p22.input.di8.Device.GetCapabilities");
                    P22_DIDEVCAPS caps;
                    memset(&caps, 0, sizeof(caps));
                    caps.dwSize = (DWORD)sizeof(caps);
                    HRESULT hr = pGCaps(dev, &caps);
                    _ret = (hr == 0 && (caps.dwDevType & 0xFFu) == 0x13u /* DI8DEVTYPE_KEYBOARD */) ? 1u : (uint32_t)hr;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                PROBE_BEGIN("p22.input.di8.Device.GetDeviceInfo");
                    P22_DIDEVICEINSTANCEW dii;
                    memset(&dii, 0, sizeof(dii));
                    dii.dwSize = (DWORD)sizeof(dii);
                    HRESULT hr = pGInfo(dev, &dii);
                    int match = (hr == 0 &&
                                 memcmp(&dii.guidInstance, &k_guid_syskbd, sizeof(GUID)) == 0 &&
                                 (dii.dwDevType & 0xFFu) == 0x13u);
                    _ret = match ? 1u : (uint32_t)hr;
                    SetLastError(GLE_SENTINEL);
                PROBE_END();

                p22_rel(&dev);
            }
            p22_rel(&di);
        }
    }

    /* --- 1D. XInput (xinput1_4.dll / xinput1_3.dll) --- */
    {
        const char *xdll = "xinput1_4.dll";
        if (!gpa(xdll, "XInputGetState")) xdll = "xinput1_3.dll";

        typedef DWORD (WINAPI *fn_XInputGetState)(DWORD, P22_XINPUT_STATE *);
        typedef DWORD (WINAPI *fn_XInputSetState)(DWORD, P22_XINPUT_VIBRATION *);
        typedef DWORD (WINAPI *fn_XInputGetCaps)(DWORD, DWORD, P22_XINPUT_CAPABILITIES *);
        typedef DWORD (WINAPI *fn_XInputGetBat)(DWORD, BYTE, P22_XINPUT_BATTERY_INFORMATION *);
        typedef DWORD (WINAPI *fn_XInputGetKey)(DWORD, DWORD, P22_XINPUT_KEYSTROKE *);

        fn_XInputGetState pGet = (fn_XInputGetState)gpa(xdll, "XInputGetState");
        fn_XInputSetState pSet = (fn_XInputSetState)gpa(xdll, "XInputSetState");
        fn_XInputGetCaps  pCap = (fn_XInputGetCaps)gpa(xdll, "XInputGetCapabilities");
        fn_XInputGetBat   pBat = (fn_XInputGetBat)gpa(xdll, "XInputGetBatteryInformation");
        fn_XInputGetKey   pKey = (fn_XInputGetKey)gpa(xdll, "XInputGetKeystroke");

        PROBE_BEGIN("p22.input.xinput.GetState.slots_0_3");
            if (!pGet) { _ret = P22_MISSING; }
            else {
                DWORD all_ok = 1, last = 0;
                for (DWORD i = 0; i < 4; i++) {
                    P22_XINPUT_STATE st;
                    memset(&st, 0, sizeof(st));
                    last = pGet(i, &st);
                    if (last != 1167u /* ERROR_DEVICE_NOT_CONNECTED */) all_ok = 0;
                }
                _ret = all_ok ? 1167u : last;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetState.slot_4");
            if (!pGet) { _ret = P22_MISSING; }
            else {
                P22_XINPUT_STATE st;
                memset(&st, 0, sizeof(st));
                _ret = pGet(4u, &st);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetState.null_out");
            if (!pGet) { _ret = P22_MISSING; }
            else {
                _ret = pGet(0u, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.SetState.slots_0_3");
            if (!pSet) { _ret = P22_MISSING; }
            else {
                DWORD all_ok = 1, last = 0;
                P22_XINPUT_VIBRATION v = { 0, 0 };
                for (DWORD i = 0; i < 4; i++) {
                    last = pSet(i, &v);
                    if (last != 1167u) all_ok = 0;
                }
                _ret = all_ok ? 1167u : last;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.SetState.slot_4");
            if (!pSet) { _ret = P22_MISSING; }
            else {
                P22_XINPUT_VIBRATION v = { 0, 0 };
                _ret = pSet(4u, &v);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.SetState.null_out");
            if (!pSet) { _ret = P22_MISSING; }
            else {
                _ret = pSet(0u, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetCapabilities.slots_0_3");
            if (!pCap) { _ret = P22_MISSING; }
            else {
                DWORD all_ok = 1, last = 0;
                for (DWORD i = 0; i < 4; i++) {
                    P22_XINPUT_CAPABILITIES c;
                    memset(&c, 0, sizeof(c));
                    last = pCap(i, 0u, &c);
                    if (last != 1167u) all_ok = 0;
                }
                _ret = all_ok ? 1167u : last;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetCapabilities.slot_4");
            if (!pCap) { _ret = P22_MISSING; }
            else {
                P22_XINPUT_CAPABILITIES c;
                memset(&c, 0, sizeof(c));
                _ret = pCap(4u, 0u, &c);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetCapabilities.null_out");
            if (!pCap) { _ret = P22_MISSING; }
            else {
                _ret = pCap(0u, 0u, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetBatteryInfo.slot_0");
            if (!pBat) { _ret = P22_MISSING; }
            else {
                P22_XINPUT_BATTERY_INFORMATION b;
                memset(&b, 0, sizeof(b));
                _ret = pBat(0u, 0 /* BATTERY_DEVTYPE_GAMEPAD */, &b);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetBatteryInfo.slot_4");
            if (!pBat) { _ret = P22_MISSING; }
            else {
                P22_XINPUT_BATTERY_INFORMATION b;
                memset(&b, 0, sizeof(b));
                _ret = pBat(4u, 0, &b);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetBatteryInfo.null_out");
            if (!pBat) { _ret = P22_MISSING; }
            else {
                _ret = pBat(0u, 0, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetKeystroke.slot_0");
            if (!pKey) { _ret = P22_MISSING; }
            else {
                P22_XINPUT_KEYSTROKE ks;
                memset(&ks, 0, sizeof(ks));
                _ret = pKey(0u, 0u, &ks);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetKeystroke.slot_4");
            if (!pKey) { _ret = P22_MISSING; }
            else {
                P22_XINPUT_KEYSTROKE ks;
                memset(&ks, 0, sizeof(ks));
                _ret = pKey(4u, 0u, &ks);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.input.xinput.GetKeystroke.null_out");
            if (!pKey) { _ret = P22_MISSING; }
            else {
                _ret = pKey(0u, 0u, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
    }

    if (hwnd) DestroyWindow(hwnd);
    if (cls_atom) UnregisterClassW(L"P22InputTestWnd", hInst);
}

/* ================================================================== 2. p22.audio.* */

#pragma pack(push, 1)
typedef struct {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} P22_WAVEFORMATEX;
#pragma pack(pop)

static void probe_p22_audio(void)
{
    /* --- 2A. WASAPI (mmdevapi.dll + COM CLSID_MMDeviceEnumerator) --- */
    {
        typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
        typedef void    (WINAPI *fn_CoUninit)(void);
        typedef HRESULT (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
        typedef void    (WINAPI *fn_CoTaskMemFree)(void *);

        fn_CoInitEx        pCoInit = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
        fn_CoUninit        pCoUn   = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
        fn_CoCreateInstance pCoCI  = (fn_CoCreateInstance)gpa("ole32.dll", "CoCreateInstance");
        fn_CoTaskMemFree   pCoFree = (fn_CoTaskMemFree)gpa("ole32.dll", "CoTaskMemFree");

        static const GUID k_clsid_mmdev = {
            0xBCDE0395u, 0xE52Fu, 0x467Cu, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E }
        };
        static const GUID k_iid_mmdev = {
            0xA95664D2u, 0x9614u, 0x4F35u, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 }
        };
        static const GUID k_iid_ac = {
            0x1CB9AD4Cu, 0xDBFAu, 0x4C32u, { 0xB1, 0x78, 0xC2, 0xF5, 0x68, 0xA7, 0x03, 0xB2 }
        };

        HRESULT init_hr = (HRESULT)0x80004005u;
        if (pCoInit) init_hr = pCoInit(NULL, 0u /* COINIT_MULTITHREADED */);
        int need_uninit = (init_hr == 0 || init_hr == 1);

        void * volatile enm_v = NULL;
        PROBE_BEGIN("p22.audio.wasapi.CoCreate");
            if (!pCoCI) { _ret = P22_MISSING; }
            else {
                void *m = NULL;
                _ret = (uint32_t)pCoCI(&k_clsid_mmdev, NULL, 0x17u /* CLSCTX_ALL */, &k_iid_mmdev, &m);
                enm_v = m;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        void *enm = enm_v;
        if (enm) {
            typedef HRESULT (WINAPI *fn_EnumEndpoints)(void *, int, DWORD, void **);
            typedef HRESULT (WINAPI *fn_GetDefEp)(void *, int, int, void **);
            typedef HRESULT (WINAPI *fn_GetDev)(void *, LPCWSTR, void **);
            typedef HRESULT (WINAPI *fn_RegNotif)(void *, void *);
            typedef HRESULT (WINAPI *fn_GetCount)(void *, UINT *);

            fn_EnumEndpoints pEnumEp  = (fn_EnumEndpoints)P22_VTBL(enm)[3];
            fn_GetDefEp      pDefEp   = (fn_GetDefEp)P22_VTBL(enm)[4];
            fn_GetDev        pGetDev  = (fn_GetDev)P22_VTBL(enm)[5];
            fn_RegNotif      pRegN    = (fn_RegNotif)P22_VTBL(enm)[6];
            fn_RegNotif      pUnregN  = (fn_RegNotif)P22_VTBL(enm)[7];

            PROBE_BEGIN("p22.audio.wasapi.Enum.render_active");
                void *col = NULL;
                HRESULT hr = pEnumEp(enm, 0 /* eRender */, 1u /* DEVICE_STATE_ACTIVE */, &col);
                UINT cnt = 0xDEADu;
                HRESULT hr2 = (hr == 0 && col) ? ((fn_GetCount)P22_VTBL(col)[3])(col, &cnt) : hr;
                p22_rel(&col);
                _ret = (hr == 0 && hr2 == 0) ? 1u : (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.Enum.capture_active");
                void *col = NULL;
                HRESULT hr = pEnumEp(enm, 1 /* eCapture */, 1u, &col);
                UINT cnt = 0xDEADu;
                HRESULT hr2 = (hr == 0 && col) ? ((fn_GetCount)P22_VTBL(col)[3])(col, &cnt) : hr;
                p22_rel(&col);
                _ret = (hr == 0 && hr2 == 0) ? 1u : (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.Enum.all_active");
                void *col = NULL;
                HRESULT hr = pEnumEp(enm, 2 /* eAll */, 1u, &col);
                UINT cnt = 0xDEADu;
                HRESULT hr2 = (hr == 0 && col) ? ((fn_GetCount)P22_VTBL(col)[3])(col, &cnt) : hr;
                p22_rel(&col);
                _ret = (hr == 0 && hr2 == 0) ? 1u : (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.Enum.all_maskall");
                void *col = NULL;
                HRESULT hr = pEnumEp(enm, 2, 0xFu /* DEVICE_STATEMASK_ALL */, &col);
                p22_rel(&col);
                _ret = (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.Enum.bad_flow");
                void *col = NULL;
                _ret = (uint32_t)pEnumEp(enm, 3, 1u, &col);
                p22_rel(&col);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.Enum.bad_mask");
                void *col = NULL;
                _ret = (uint32_t)pEnumEp(enm, 0, 0x100u, &col);
                p22_rel(&col);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.Enum.null_out");
                _ret = (uint32_t)pEnumEp(enm, 0, 1u, NULL);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            void * volatile def_ep_v = NULL;
            PROBE_BEGIN("p22.audio.wasapi.GetDefault.render_console");
                void *ep = NULL;
                HRESULT hr = pDefEp(enm, 0, 0, &ep);
                if (hr == 0 && ep) def_ep_v = ep;
                else p22_rel(&ep);
                /* Normalize: S_OK (device present) or E_NOTFOUND (headless CI) both valid */
                _ret = (hr == 0 || hr == (HRESULT)0x80070490u) ? 1u : (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.GetDefault.capture_console");
                void *ep = NULL;
                HRESULT hr = pDefEp(enm, 1, 0, &ep);
                p22_rel(&ep);
                _ret = (hr == 0 || hr == (HRESULT)0x80070490u) ? 1u : (uint32_t)hr;
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.GetDefault.eAll_invalid");
                void *ep = NULL;
                _ret = (uint32_t)pDefEp(enm, 2 /* eAll */, 0, &ep);
                p22_rel(&ep);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.GetDefault.bad_flow");
                void *ep = NULL;
                _ret = (uint32_t)pDefEp(enm, 99, 0, &ep);
                p22_rel(&ep);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.GetDefault.bad_role");
                void *ep = NULL;
                _ret = (uint32_t)pDefEp(enm, 0, 99, &ep);
                p22_rel(&ep);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.GetDefault.null_out");
                _ret = (uint32_t)pDefEp(enm, 0, 0, NULL);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.GetDevice.nonexistent");
                void *ep = NULL;
                _ret = (uint32_t)pGetDev(enm, L"p22_nonexistent_audio_endpoint", &ep);
                p22_rel(&ep);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.GetDevice.empty");
                void *ep = NULL;
                _ret = (uint32_t)pGetDev(enm, L"", &ep);
                p22_rel(&ep);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.GetDevice.null_id");
                void *ep = NULL;
                _ret = (uint32_t)pGetDev(enm, NULL, &ep);
                p22_rel(&ep);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.GetDevice.null_out");
                _ret = (uint32_t)pGetDev(enm, L"p22_nonexistent_audio_endpoint", NULL);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.RegNotify.null");
                _ret = (uint32_t)pRegN(enm, NULL);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.UnregNotify.null");
                _ret = (uint32_t)pUnregN(enm, NULL);
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            void *def_ep = def_ep_v;
            void * volatile ac_v = NULL;
            if (def_ep) {
                typedef HRESULT (WINAPI *fn_Activate)(void *, const GUID *, DWORD, void *, void **);
                fn_Activate pAct = (fn_Activate)P22_VTBL(def_ep)[3];
                void *ac = NULL;
                if (pAct(def_ep, &k_iid_ac, 0x17u, NULL, &ac) == 0 && ac) ac_v = ac;
            }
            void *ac = ac_v;
            typedef HRESULT (WINAPI *fn_IsFmtSup)(void *, int, const void *, void **);
            typedef HRESULT (WINAPI *fn_GetMixFmt)(void *, void **);

            PROBE_BEGIN("p22.audio.wasapi.AudioClient.IsFormatSupported_null_fmt");
                if (!ac) { _ret = 1u; }
                else {
                    void *closest = NULL;
                    HRESULT hr = ((fn_IsFmtSup)P22_VTBL(ac)[7])(ac, 0, NULL, &closest);
                    if (closest && pCoFree) pCoFree(closest);
                    _ret = (hr == (HRESULT)0x80004003u /* E_POINTER */) ? 1u : (uint32_t)hr;
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.AudioClient.IsFormatSupported_bad_mode");
                if (!ac) { _ret = 1u; }
                else {
                    P22_WAVEFORMATEX wf = { 1, 2, 48000, 192000, 4, 16, 0 };
                    void *closest = NULL;
                    HRESULT hr = ((fn_IsFmtSup)P22_VTBL(ac)[7])(ac, 99, &wf, &closest);
                    if (closest && pCoFree) pCoFree(closest);
                    _ret = (hr == (HRESULT)0x80070057u /* E_INVALIDARG */) ? 1u : (uint32_t)hr;
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.AudioClient.IsFormatSupported_null_closest_shared");
                if (!ac) { _ret = 1u; }
                else {
                    P22_WAVEFORMATEX wf = { 1, 2, 48000, 192000, 4, 16, 0 };
                    HRESULT hr = ((fn_IsFmtSup)P22_VTBL(ac)[7])(ac, 0, &wf, NULL);
                    _ret = (hr == (HRESULT)0x80004003u /* E_POINTER */) ? 1u : (uint32_t)hr;
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            PROBE_BEGIN("p22.audio.wasapi.AudioClient.GetMixFormat");
                if (!ac) { _ret = 1u; }
                else {
                    P22_WAVEFORMATEX *pwf = NULL;
                    HRESULT hr = ((fn_GetMixFmt)P22_VTBL(ac)[8])(ac, (void **)&pwf);
                    int ok = (hr == 0 && pwf && pwf->nChannels > 0 && pwf->nSamplesPerSec > 0);
                    if (pwf && pCoFree) pCoFree(pwf);
                    _ret = ok ? 1u : (uint32_t)hr;
                }
                SetLastError(GLE_SENTINEL);
            PROBE_END();

            p22_rel(&ac);
            p22_rel(&def_ep);
            p22_rel(&enm);
        }
        if (need_uninit && pCoUn) pCoUn();
    }

    /* --- 2B. WinMM (winmm.dll) --- */
    {
        typedef UINT (WINAPI *fn_GetNumDevs)(void);
        typedef UINT (WINAPI *fn_GetDevCapsW)(UINT_PTR, void *, UINT);
        typedef UINT (WINAPI *fn_waveOutOpen)(HANDLE *, UINT, const P22_WAVEFORMATEX *, DWORD_PTR, DWORD_PTR, DWORD);

        fn_GetNumDevs  pWoN  = (fn_GetNumDevs)gpa("winmm.dll", "waveOutGetNumDevs");
        fn_GetDevCapsW pWoC  = (fn_GetDevCapsW)gpa("winmm.dll", "waveOutGetDevCapsW");
        fn_waveOutOpen pWoO  = (fn_waveOutOpen)gpa("winmm.dll", "waveOutOpen");
        fn_GetNumDevs  pWiN  = (fn_GetNumDevs)gpa("winmm.dll", "waveInGetNumDevs");
        fn_GetDevCapsW pWiC  = (fn_GetDevCapsW)gpa("winmm.dll", "waveInGetDevCapsW");
        fn_GetNumDevs  pMxN  = (fn_GetNumDevs)gpa("winmm.dll", "mixerGetNumDevs");
        fn_GetDevCapsW pMxC  = (fn_GetDevCapsW)gpa("winmm.dll", "mixerGetDevCapsW");
        fn_GetNumDevs  pMoN  = (fn_GetNumDevs)gpa("winmm.dll", "midiOutGetNumDevs");
        fn_GetDevCapsW pMoC  = (fn_GetDevCapsW)gpa("winmm.dll", "midiOutGetDevCapsW");

        UINT wo_devs = 0;
        PROBE_BEGIN("p22.audio.winmm.waveOutGetNumDevs");
            if (!pWoN) { _ret = P22_MISSING; }
            else {
                wo_devs = pWoN();
                _ret = 1u; /* device count is host-dependent; verify callable */
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutGetDevCapsW.bad_id");
            if (!pWoC) { _ret = P22_MISSING; }
            else {
                unsigned char caps[128];
                memset(caps, 0, sizeof(caps));
                _ret = pWoC(9999u, caps, 84u /* sizeof(WAVEOUTCAPSW) */);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutGetDevCapsW.null_out");
            if (!pWoC) { _ret = P22_MISSING; }
            else {
                UINT rc = pWoC(9999u, NULL, 84u);
                _ret = rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutOpen.query_pcm_44100_16_2");
            if (!pWoO) { _ret = P22_MISSING; }
            else {
                P22_WAVEFORMATEX wf = { 1, 2, 44100, 176400, 4, 16, 0 };
                UINT rc = pWoO(NULL, (UINT)-1, &wf, 0, 0, 1u /* WAVE_FORMAT_QUERY */);
                _ret = (rc == 0u || (wo_devs == 0u && (rc == 2u || rc == 6u))) ? 1u : rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutOpen.query_pcm_48000_16_2");
            if (!pWoO) { _ret = P22_MISSING; }
            else {
                P22_WAVEFORMATEX wf = { 1, 2, 48000, 192000, 4, 16, 0 };
                UINT rc = pWoO(NULL, (UINT)-1, &wf, 0, 0, 1u);
                _ret = (rc == 0u || (wo_devs == 0u && (rc == 2u || rc == 6u))) ? 1u : rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutOpen.query_float_48000_32_2");
            if (!pWoO) { _ret = P22_MISSING; }
            else {
                P22_WAVEFORMATEX wf = { 3 /* IEEE_FLOAT */, 2, 48000, 384000, 8, 32, 0 };
                UINT rc = pWoO(NULL, (UINT)-1, &wf, 0, 0, 1u);
                _ret = (rc == 0u || rc == 32u || (wo_devs == 0u && (rc == 2u || rc == 6u))) ? 1u : rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutOpen.null_wfx");
            if (!pWoO) { _ret = P22_MISSING; }
            else {
                _ret = pWoO(NULL, (UINT)-1, NULL, 0, 0, 1u);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutOpen.bad_devid");
            if (!pWoO) { _ret = P22_MISSING; }
            else {
                P22_WAVEFORMATEX wf = { 1, 2, 44100, 176400, 4, 16, 0 };
                _ret = pWoO(NULL, 9999u, &wf, 0, 0, 1u);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutOpen.bad_channels_0");
            if (!pWoO) { _ret = P22_MISSING; }
            else {
                P22_WAVEFORMATEX wf = { 1, 0, 44100, 0, 0, 16, 0 };
                UINT rc = pWoO(NULL, (UINT)-1, &wf, 0, 0, 1u);
                /* WAVERR_BADFORMAT(32) / INVALPARAM(11) or BADDEVICEID(2)/NODRIVER(6) when headless */
                _ret = (rc == 32u || rc == 11u || (wo_devs == 0u && (rc == 2u || rc == 6u))) ? 1u : rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutOpen.bad_rate_0");
            if (!pWoO) { _ret = P22_MISSING; }
            else {
                P22_WAVEFORMATEX wf = { 1, 2, 0, 0, 4, 16, 0 };
                UINT rc = pWoO(NULL, (UINT)-1, &wf, 0, 0, 1u);
                _ret = (rc == 32u || rc == 11u || (wo_devs == 0u && (rc == 2u || rc == 6u))) ? 1u : rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutOpen.bad_bits_7");
            if (!pWoO) { _ret = P22_MISSING; }
            else {
                P22_WAVEFORMATEX wf = { 1, 2, 44100, 88200, 2, 7, 0 };
                UINT rc = pWoO(NULL, (UINT)-1, &wf, 0, 0, 1u);
                _ret = (rc == 32u || rc == 11u || (wo_devs == 0u && (rc == 2u || rc == 6u))) ? 1u : rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveOutOpen.null_phwo_no_query");
            if (!pWoO) { _ret = P22_MISSING; }
            else {
                P22_WAVEFORMATEX wf = { 1, 2, 44100, 176400, 4, 16, 0 };
                _ret = pWoO(NULL, (UINT)-1, &wf, 0, 0, 0u);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveInGetNumDevs");
            if (!pWiN) { _ret = P22_MISSING; }
            else { (void)pWiN(); _ret = 1u; SetLastError(GLE_SENTINEL); }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.waveInGetDevCapsW.bad_id");
            if (!pWiC) { _ret = P22_MISSING; }
            else {
                unsigned char caps[128];
                memset(caps, 0, sizeof(caps));
                _ret = pWiC(9999u, caps, 80u /* sizeof(WAVEINCAPSW) */);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.mixerGetNumDevs");
            if (!pMxN) { _ret = P22_MISSING; }
            else { (void)pMxN(); _ret = 1u; SetLastError(GLE_SENTINEL); }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.mixerGetDevCapsW.bad_id");
            if (!pMxC) { _ret = P22_MISSING; }
            else {
                unsigned char caps[128];
                memset(caps, 0, sizeof(caps));
                _ret = pMxC(9999u, caps, 80u /* sizeof(MIXERCAPSW) */);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.midiOutGetNumDevs");
            if (!pMoN) { _ret = P22_MISSING; }
            else { (void)pMoN(); _ret = 1u; SetLastError(GLE_SENTINEL); }
        PROBE_END();

        PROBE_BEGIN("p22.audio.winmm.midiOutGetDevCapsW.bad_id");
            if (!pMoC) { _ret = P22_MISSING; }
            else {
                unsigned char caps[128];
                memset(caps, 0, sizeof(caps));
                _ret = pMoC(9999u, caps, 84u /* sizeof(MIDIOUTCAPSW) */);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
    }
}

/* ================================================================== 3. p22.seh.* */

static P22_SSE_FN unsigned int p22_get_csr(void)
{
    return _mm_getcsr();
}

static P22_SSE_FN void p22_set_csr(unsigned int v)
{
    _mm_setcsr(v);
}

static P22_SSE_FN float p22_sse_div(float a, float b)
{
    return _mm_cvtss_f32(_mm_div_ss(_mm_set_ss(a), _mm_set_ss(b)));
}

static P22_NOINLINE int p22_int_div(int a, int b)
{
    volatile int va = a;
    volatile int vb = b;
    return va / vb;
}

static volatile int       g_p22_veh_mode    = 0;
static volatile DWORD     g_p22_veh_tid     = 0;
static volatile DWORD     g_p22_veh_code    = 0;
static volatile DWORD     g_p22_veh_nparams = 0xDEADu;
static volatile DWORD     g_p22_veh_hits    = 0;
static volatile DWORD     g_p22_veh_mxcsr   = 0;
static volatile DWORD     g_p22_saved_mxcsr = 0x1F80u;
static volatile DWORD     g_p22_veh_code2   = 0;
static volatile int       g_p22_param_match = 0;
static char               g_p22_trace[64];
static volatile int       g_p22_trace_len   = 0;
#ifndef _MSC_VER
static jmp_buf            g_p22_jmp;
#endif

static void p22_trace_append(const char *s)
{
    int pos = g_p22_trace_len;
    while (*s && pos < (int)sizeof(g_p22_trace) - 1) {
        g_p22_trace[pos++] = *s++;
    }
    g_p22_trace[pos] = 0;
    g_p22_trace_len = pos;
}

static void p22_ctx_set_mxcsr(PCONTEXT ctx, DWORD val)
{
#ifdef _WIN64
    ctx->MxCsr = val;
    ctx->FltSave.MxCsr = val;
#else
    memcpy(ctx->ExtendedRegisters + 24, &val, sizeof(val));
#endif
}

static DWORD p22_ctx_get_mxcsr(const CONTEXT *ctx)
{
#ifdef _WIN64
    return ctx->MxCsr;
#else
    DWORD v = 0;
    memcpy(&v, ctx->ExtendedRegisters + 24, sizeof(v));
    return v;
#endif
}

static LONG CALLBACK p22_seh_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_p22_veh_mode || GetCurrentThreadId() != g_p22_veh_tid)
        return EXCEPTION_CONTINUE_SEARCH;

    DWORD c = ep->ExceptionRecord->ExceptionCode;

    if (g_p22_veh_mode == 1) {
        /* Mode 1: observe integer divide/overflow, then hand off to __except / longjmp */
        if (c == EXCEPTION_INT_DIVIDE_BY_ZERO || c == EXCEPTION_INT_OVERFLOW) {
            g_p22_veh_code    = c;
            g_p22_veh_nparams = ep->ExceptionRecord->NumberParameters;
            g_p22_veh_mode    = 0;
#ifdef _MSC_VER
            return EXCEPTION_CONTINUE_SEARCH;
#else
            longjmp(g_p22_jmp, 1);
#endif
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (g_p22_veh_mode == 2) {
        /* Mode 2: SSE FP fault -> restore ContextRecord MXCSR & continue execution.
         * x64 delivers FLT_DIVIDE_BY_ZERO/FLT_INVALID_OPERATION; x86 delivers
         * STATUS_FLOAT_MULTIPLE_TRAPS (0xC00002B5) / MULTIPLE_FAULTS (0xC00002B4). */
        if (c == EXCEPTION_FLT_DIVIDE_BY_ZERO ||
            c == EXCEPTION_FLT_INVALID_OPERATION ||
            c == 0xC00002B4u ||
            c == 0xC00002B5u) {
            g_p22_veh_hits++;
            if (g_p22_veh_hits == 1) {
                g_p22_veh_code    = c;
                g_p22_veh_nparams = ep->ExceptionRecord->NumberParameters;
                g_p22_veh_mxcsr   = p22_ctx_get_mxcsr(ep->ContextRecord);
                p22_ctx_set_mxcsr(ep->ContextRecord, g_p22_saved_mxcsr);
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            /* Safety net: never infinite-loop if NtContinue didn't apply MXCSR */
            g_p22_veh_mode = 0;
#ifdef _MSC_VER
            return EXCEPTION_CONTINUE_SEARCH;
#else
            longjmp(g_p22_jmp, 1);
#endif
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (g_p22_veh_mode == 3) {
        /* Mode 3: nested RaiseException inside VEH */
        if (c == 0xE0220001u) {
            p22_trace_append("O1:");
            ULONG_PTR a2 = 2u;
            RaiseException(0xE0220002u, 0, 1, &a2);
            p22_trace_append("O1E");
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (c == 0xE0220002u) {
            p22_trace_append("I2:");
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (g_p22_veh_mode == 4) {
        /* Mode 4: 3-level nested RaiseException */
        if (c == 0xE0220001u) {
            p22_trace_append("1>");
            RaiseException(0xE0220002u, 0, 0, NULL);
            p22_trace_append("<1");
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (c == 0xE0220002u) {
            p22_trace_append("2>");
            RaiseException(0xE0220003u, 0, 0, NULL);
            p22_trace_append("<2");
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (c == 0xE0220003u) {
            p22_trace_append("3");
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (g_p22_veh_mode == 5) {
        /* Mode 5: attempt CONTINUE_EXECUTION on EXCEPTION_NONCONTINUABLE -> 0xC0000025 */
        if (c == 0xE0220004u) {
            g_p22_veh_code = c;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        if (c == 0xC0000025u /* STATUS_NONCONTINUABLE_EXCEPTION */) {
            g_p22_veh_code2 = c;
            g_p22_veh_mode  = 0;
#ifdef _MSC_VER
            return EXCEPTION_CONTINUE_SEARCH;
#else
            longjmp(g_p22_jmp, 1);
#endif
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    if (g_p22_veh_mode == 6) {
        /* Mode 6: parameter truncation / null args verification */
        if (c == 0xE0220005u || c == 0xE0220006u) {
            g_p22_veh_code    = c;
            g_p22_veh_nparams = ep->ExceptionRecord->NumberParameters;
            int ok = 1;
            if (c == 0xE0220005u) {
                for (DWORD i = 0; i < ep->ExceptionRecord->NumberParameters && i < 15u; i++) {
                    if (ep->ExceptionRecord->ExceptionInformation[i] != (ULONG_PTR)(0x2200u + i))
                        ok = 0;
                }
            }
            g_p22_param_match = ok;
            return EXCEPTION_CONTINUE_EXECUTION;
        }
        return EXCEPTION_CONTINUE_SEARCH;
    }

    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    BOOL  q0_ok;
    ULONG q0_val;
    BOOL  set16_ok;
    ULONG set16_prev;
    BOOL  q1_ok;
    ULONG q1_val;
    BOOL  set4_ok;
    ULONG set4_prev;
    BOOL  q2_ok;
    ULONG q2_val;
    BOOL  huge_ok;
    DWORD huge_gle;
} P22_STKG_RES;

static DWORD WINAPI p22_stkg_worker(LPVOID param)
{
    typedef BOOL (WINAPI *fn_SetThreadStackGuarantee)(PULONG);
    fn_SetThreadStackGuarantee pSG = (fn_SetThreadStackGuarantee)gpa("kernel32.dll", "SetThreadStackGuarantee");
    P22_STKG_RES *r = (P22_STKG_RES *)param;
    if (!pSG || !r) return 0;

    ULONG v = 0;
    r->q0_ok  = pSG(&v);
    r->q0_val = v;

    v = 16384u;
    r->set16_ok   = pSG(&v);
    r->set16_prev = v;

    v = 0;
    r->q1_ok  = pSG(&v);
    r->q1_val = v;

    /* Setting smaller non-zero value must succeed and keep the larger guarantee */
    v = 4096u;
    r->set4_ok   = pSG(&v);
    r->set4_prev = v;

    v = 0;
    r->q2_ok  = pSG(&v);
    r->q2_val = v;

    v = 0x7FFFF000u;
    SetLastError(GLE_SENTINEL);
    r->huge_ok  = pSG(&v);
    r->huge_gle = GetLastError();
    return 0;
}

#ifdef _MSC_VER
static P22_NOINLINE DWORD p22_run_collided_unwind(int *finally_ran, int *abnormal_flag)
{
    DWORD caught = 0;
    *finally_ran = 0;
    *abnormal_flag = 0;
    __try {
        __try {
            RaiseException(0xE0220010u, 0, 0, NULL);
        } __finally {
            *finally_ran = 1;
            if (AbnormalTermination()) {
                *abnormal_flag = 1;
                RaiseException(0xE0220011u, 0, 0, NULL);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        caught = GetExceptionCode();
    }
    return caught;
}
#endif

static void probe_p22_seh(void)
{
    PVOID hVeh = AddVectoredExceptionHandler(1, p22_seh_veh);
    g_p22_veh_tid = GetCurrentThreadId();
    unsigned int orig_csr = p22_get_csr();
    g_p22_saved_mxcsr = orig_csr;

    /* --- 3A. Integer & SSE FP-SIMD Exceptions + MXCSR Restoration --- */
    PROBE_BEGIN("p22.seh.int_div0.code_and_nparams");
        if (!hVeh) { _ret = P22_MISSING; }
        else {
            P22_DISARM();
            g_p22_veh_code = 0;
            g_p22_veh_nparams = 0xDEADu;
            g_p22_veh_mode = 1;
#ifdef _MSC_VER
            __try {
                volatile int r = p22_int_div(1, 0);
                (void)r;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                if (!g_p22_veh_code) g_p22_veh_code = GetExceptionCode();
            }
#else
            if (setjmp(g_p22_jmp) == 0) {
                volatile int r = p22_int_div(1, 0);
                (void)r;
            }
#endif
            g_p22_veh_mode = 0;
            _ret = g_p22_veh_code;
            snprintf(_extra, sizeof(_extra), "np=%lu", (unsigned long)g_p22_veh_nparams);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p22.seh.int_overflow.min_div_neg1");
        if (!hVeh) { _ret = P22_MISSING; }
        else {
            P22_DISARM();
            g_p22_veh_code = 0;
            g_p22_veh_nparams = 0xDEADu;
            g_p22_veh_mode = 1;
#ifdef _MSC_VER
            __try {
                volatile int r = p22_int_div((int)0x80000000u, -1);
                (void)r;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                if (!g_p22_veh_code) g_p22_veh_code = GetExceptionCode();
            }
#else
            if (setjmp(g_p22_jmp) == 0) {
                volatile int r = p22_int_div((int)0x80000000u, -1);
                (void)r;
            }
#endif
            g_p22_veh_mode = 0;
            _ret = g_p22_veh_code;
            snprintf(_extra, sizeof(_extra), "np=%lu", (unsigned long)g_p22_veh_nparams);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p22.seh.mxcsr.default_masked");
        unsigned int csr = p22_get_csr();
        _ret = ((csr & 0x1F80u) == 0x1F80u) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p22.seh.mxcsr.masked_div0_sticky");
        p22_set_csr((orig_csr & ~0x003Fu) | 0x1F80u);
        volatile float q = p22_sse_div(1.0f, 0.0f);
        unsigned int csr = p22_get_csr();
        uint32_t bits = 0;
        float qv = q;
        memcpy(&bits, &qv, 4);
        p22_set_csr(orig_csr);
        _ret = ((csr & 0x04u /* ZE */) != 0 && bits == 0x7F800000u) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p22.seh.mxcsr.masked_invalid_sticky");
        p22_set_csr((orig_csr & ~0x003Fu) | 0x1F80u);
        volatile float q = p22_sse_div(0.0f, 0.0f);
        unsigned int csr = p22_get_csr();
        float qv = q;
        p22_set_csr(orig_csr);
        _ret = ((csr & 0x01u /* IE */) != 0 && (qv != qv)) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    DWORD flt_div0_hits = 0;
    unsigned int flt_div0_after_csr = 0;
    PROBE_BEGIN("p22.seh.flt_div0.unmasked_code");
        if (!hVeh) { _ret = P22_MISSING; }
        else {
            P22_DISARM();
            g_p22_saved_mxcsr = (orig_csr & ~0x003Fu) | 0x1F80u;
            g_p22_veh_code    = 0;
            g_p22_veh_nparams = 0xDEADu;
            g_p22_veh_hits    = 0;
            g_p22_veh_mxcsr   = 0;
            g_p22_veh_mode    = 2;
            p22_set_csr((orig_csr & ~0x023Fu)); /* unmask ZM (bit 9), clear sticky */
#ifdef _MSC_VER
            __try {
                volatile float r = p22_sse_div(1.0f, 0.0f);
                (void)r;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                if (!g_p22_veh_code) g_p22_veh_code = GetExceptionCode();
            }
#else
            if (setjmp(g_p22_jmp) == 0) {
                volatile float r = p22_sse_div(1.0f, 0.0f);
                (void)r;
            }
#endif
            g_p22_veh_mode = 0;
            flt_div0_hits = g_p22_veh_hits;
            flt_div0_after_csr = p22_get_csr();
            p22_set_csr(orig_csr);
            _ret = g_p22_veh_code;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p22.seh.flt_div0.mxcsr_restored");
        _ret = (flt_div0_hits == 1u && (flt_div0_after_csr & 0x1F80u) == 0x1F80u) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "hits=%lu", (unsigned long)flt_div0_hits);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    DWORD flt_inv_hits = 0;
    unsigned int flt_inv_after_csr = 0;
    PROBE_BEGIN("p22.seh.flt_invalid.unmasked_code");
        if (!hVeh) { _ret = P22_MISSING; }
        else {
            P22_DISARM();
            g_p22_saved_mxcsr = (orig_csr & ~0x003Fu) | 0x1F80u;
            g_p22_veh_code    = 0;
            g_p22_veh_nparams = 0xDEADu;
            g_p22_veh_hits    = 0;
            g_p22_veh_mxcsr   = 0;
            g_p22_veh_mode    = 2;
            p22_set_csr((orig_csr & ~0x00BFu)); /* unmask IM (bit 7), clear sticky */
#ifdef _MSC_VER
            __try {
                volatile float r = p22_sse_div(0.0f, 0.0f);
                (void)r;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                if (!g_p22_veh_code) g_p22_veh_code = GetExceptionCode();
            }
#else
            if (setjmp(g_p22_jmp) == 0) {
                volatile float r = p22_sse_div(0.0f, 0.0f);
                (void)r;
            }
#endif
            g_p22_veh_mode = 0;
            flt_inv_hits = g_p22_veh_hits;
            flt_inv_after_csr = p22_get_csr();
            p22_set_csr(orig_csr);
            _ret = g_p22_veh_code;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p22.seh.flt_invalid.mxcsr_restored");
        _ret = (flt_inv_hits == 1u && (flt_inv_after_csr & 0x1F80u) == 0x1F80u) ? 1u : 0u;
        snprintf(_extra, sizeof(_extra), "hits=%lu", (unsigned long)flt_inv_hits);
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    PROBE_BEGIN("p22.seh.mxcsr.clean_after_faults");
        unsigned int cur = p22_get_csr();
        _ret = ((cur & 0x1F80u) == (orig_csr & 0x1F80u)) ? 1u : 0u;
        SetLastError(GLE_SENTINEL);
    PROBE_END();

    /* --- 3B. Nested SEH / Collided Unwind / Non-Continuable / Stack Guarantee --- */
    PROBE_BEGIN("p22.seh.nested_veh.raise_in_veh");
        if (!hVeh) { _ret = P22_MISSING; }
        else {
            P22_DISARM();
            g_p22_trace[0] = 0;
            g_p22_trace_len = 0;
            g_p22_veh_mode = 3;
            ULONG_PTR a1 = 1u;
            RaiseException(0xE0220001u, 0, 1, &a1);
            g_p22_veh_mode = 0;
            _ret = (strcmp(g_p22_trace, "O1:I2:O1E") == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "t=%s", g_p22_trace);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p22.seh.nested_veh.depth3");
        if (!hVeh) { _ret = P22_MISSING; }
        else {
            P22_DISARM();
            g_p22_trace[0] = 0;
            g_p22_trace_len = 0;
            g_p22_veh_mode = 4;
            RaiseException(0xE0220001u, 0, 0, NULL);
            g_p22_veh_mode = 0;
            _ret = (strcmp(g_p22_trace, "1>2>3<2<1") == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "t=%s", g_p22_trace);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p22.seh.noncontinuable.continue_attempt");
        if (!hVeh) { _ret = P22_MISSING; }
        else {
            P22_DISARM();
            g_p22_veh_code  = 0;
            g_p22_veh_code2 = 0;
            g_p22_veh_mode  = 5;
#ifdef _MSC_VER
            __try {
                RaiseException(0xE0220004u, EXCEPTION_NONCONTINUABLE, 0, NULL);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                if (!g_p22_veh_code2) g_p22_veh_code2 = GetExceptionCode();
            }
#else
            if (setjmp(g_p22_jmp) == 0) {
                RaiseException(0xE0220004u, EXCEPTION_NONCONTINUABLE, 0, NULL);
            }
#endif
            g_p22_veh_mode = 0;
            _ret = g_p22_veh_code2;
            snprintf(_extra, sizeof(_extra), "first=0x%lx", (unsigned long)g_p22_veh_code);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p22.seh.raise.param_truncation_15");
        if (!hVeh) { _ret = P22_MISSING; }
        else {
            P22_DISARM();
            ULONG_PTR args[20];
            for (DWORD i = 0; i < 20u; i++) args[i] = (ULONG_PTR)(0x2200u + i);
            g_p22_veh_code = 0;
            g_p22_veh_nparams = 0;
            g_p22_param_match = 0;
            g_p22_veh_mode = 6;
            RaiseException(0xE0220005u, 0, 20u, args);
            g_p22_veh_mode = 0;
            _ret = (g_p22_veh_code == 0xE0220005u && g_p22_veh_nparams == 15u && g_p22_param_match) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "np=%lu", (unsigned long)g_p22_veh_nparams);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

    PROBE_BEGIN("p22.seh.raise.null_args_nonzero_count");
        if (!hVeh) { _ret = P22_MISSING; }
        else {
            P22_DISARM();
            g_p22_veh_code = 0;
            g_p22_veh_nparams = 0xDEADu;
            g_p22_veh_mode = 6;
            RaiseException(0xE0220006u, 0, 3u, NULL);
            g_p22_veh_mode = 0;
            _ret = (g_p22_veh_code == 0xE0220006u && g_p22_veh_nparams == 0u) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "np=%lu", (unsigned long)g_p22_veh_nparams);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

#ifdef _MSC_VER
    PROBE_BEGIN("p22.seh.collided_unwind.finally_raises");
        {
            int fin = 0, abn = 0;
            DWORD code = p22_run_collided_unwind(&fin, &abn);
            _ret = (fin == 1 && abn == 1 && code == 0xE0220011u) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "c=0x%lx fin=%d abn=%d", (unsigned long)code, fin, abn);
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
#else
    printf("p22.seh.collided_unwind.finally_raises\tSKIP\t-\t-\tmingw_no_seh_finally\n");
    fflush(stdout);
#endif

    PROBE_BEGIN("p22.seh.rtl_unwind.export_present");
        {
            void *pU = gpa("ntdll.dll", "RtlUnwind");
#ifdef _WIN64
            void *pUx = gpa("ntdll.dll", "RtlUnwindEx");
            _ret = (pU && pUx) ? 1u : 0u;
#else
            _ret = pU ? 1u : 0u;
#endif
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();

#ifdef _WIN64
    PROBE_BEGIN("p22.seh.rtl_lookup_func_entry.self");
        typedef void *(NTAPI *fn_RtlLookupFE)(DWORD64, PDWORD64, PVOID);
        fn_RtlLookupFE pLFE = (fn_RtlLookupFE)gpa("ntdll.dll", "RtlLookupFunctionEntry");
        if (!pLFE) { _ret = P22_MISSING; }
        else {
            DWORD64 base = 0;
            void *rf = pLFE((DWORD64)(uintptr_t)&p22_int_div, &base, NULL);
            DWORD64 base0 = 0xDEADu;
            void *rf0 = pLFE(0u, &base0, NULL);
            _ret = (rf != NULL && base != 0 && rf0 == NULL) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        }
    PROBE_END();
#else
    printf("p22.seh.rtl_lookup_func_entry.self\tSKIP\t-\t-\tx64_only\n");
    fflush(stdout);
#endif

    if (hVeh) RemoveVectoredExceptionHandler(hVeh);
    g_p22_veh_tid = 0;

    /* SetThreadStackGuarantee on fresh worker thread (avoids mutating main thread) */
    {
        typedef BOOL (WINAPI *fn_SetThreadStackGuarantee)(PULONG);
        fn_SetThreadStackGuarantee pSG = (fn_SetThreadStackGuarantee)gpa("kernel32.dll", "SetThreadStackGuarantee");

        P22_STKG_RES sr;
        memset(&sr, 0, sizeof(sr));
        HANDLE th = CreateThread(NULL, 0, p22_stkg_worker, &sr, 0, NULL);
        DWORD wrc = th ? WaitForSingleObject(th, 2000u) : WAIT_FAILED;
        if (th) CloseHandle(th);

        PROBE_BEGIN("p22.seh.stack_guarantee.query_zero");
            if (!pSG) { _ret = P22_MISSING; }
            else {
                _ret = (wrc == WAIT_OBJECT_0 && sr.q0_ok) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.stack_guarantee.set_16384");
            if (!pSG) { _ret = P22_MISSING; }
            else {
                _ret = (wrc == WAIT_OBJECT_0 && sr.set16_ok && sr.set16_prev == sr.q0_val) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.stack_guarantee.query_after_set");
            if (!pSG) { _ret = P22_MISSING; }
            else {
                _ret = (wrc == WAIT_OBJECT_0 && sr.q1_ok && sr.q1_val >= 16384u && (sr.q1_val & 0xFFFu) == 0u) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.stack_guarantee.smaller_keeps_current");
            if (!pSG) { _ret = P22_MISSING; }
            else {
                _ret = (wrc == WAIT_OBJECT_0 && sr.set4_ok && sr.set4_prev == sr.q1_val &&
                        sr.q2_ok && sr.q2_val == sr.q1_val) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.stack_guarantee.huge_overflow");
            if (!pSG) { _ret = P22_MISSING; }
            else {
                _ret = (wrc == WAIT_OBJECT_0 && !sr.huge_ok) ? 0u : 1u;
                SetLastError(sr.huge_gle);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.stack_guarantee.null_ptr");
            if (!pSG) { _ret = P22_MISSING; }
            else _ret = (uint32_t)pSG(NULL);
        PROBE_END();
    }

    /* --- 3C. WoW64 Interop (kernel32.dll) --- */
    {
        typedef BOOL (WINAPI *fn_IsWow64Process)(HANDLE, PBOOL);
        typedef BOOL (WINAPI *fn_IsWow64Process2)(HANDLE, USHORT *, USHORT *);
        typedef UINT (WINAPI *fn_GetSysWow64DirW)(LPWSTR, UINT);
        typedef UINT (WINAPI *fn_GetSysWow64Dir2W)(LPWSTR, UINT, WORD);
        typedef BOOL (WINAPI *fn_Wow64DisableFsRedir)(PVOID *);
        typedef BOOL (WINAPI *fn_Wow64RevertFsRedir)(PVOID);

        fn_IsWow64Process     pWow1 = (fn_IsWow64Process)gpa("kernel32.dll", "IsWow64Process");
        fn_IsWow64Process2    pWow2 = (fn_IsWow64Process2)gpa("kernel32.dll", "IsWow64Process2");
        fn_GetSysWow64DirW    pDir1 = (fn_GetSysWow64DirW)gpa("kernel32.dll", "GetSystemWow64DirectoryW");
        fn_GetSysWow64Dir2W   pDir2 = (fn_GetSysWow64Dir2W)gpa("kernelbase.dll", "GetSystemWow64Directory2W");
        if (!pDir2) pDir2 = (fn_GetSysWow64Dir2W)gpa("kernel32.dll", "GetSystemWow64Directory2W");
        fn_Wow64DisableFsRedir pDis = (fn_Wow64DisableFsRedir)gpa("kernel32.dll", "Wow64DisableWow64FsRedirection");
        fn_Wow64RevertFsRedir  pRev = (fn_Wow64RevertFsRedir)gpa("kernel32.dll", "Wow64RevertWow64FsRedirection");

        PROBE_BEGIN("p22.seh.wow64.IsWow64Process.curproc");
            if (!pWow1) { _ret = P22_MISSING; }
            else {
                BOOL w = 2;
                BOOL ok = pWow1(GetCurrentProcess(), &w);
                _ret = (uint32_t)ok;
                snprintf(_extra, sizeof(_extra), "wow=%d", w ? 1 : 0);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.IsWow64Process.null_out");
            if (!pWow1) { _ret = P22_MISSING; }
            else _ret = (uint32_t)pWow1(GetCurrentProcess(), NULL);
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.IsWow64Process.bogus_handle");
            if (!pWow1) { _ret = P22_MISSING; }
            else {
                BOOL w = 0;
                _ret = (uint32_t)pWow1(g_bogus_h, &w);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.IsWow64Process2.curproc");
            if (!pWow2) { _ret = P22_MISSING; }
            else {
                USHORT pm = 0xFFFFu, nm = 0xFFFFu;
                BOOL ok = pWow2(GetCurrentProcess(), &pm, &nm);
                _ret = (uint32_t)ok;
                snprintf(_extra, sizeof(_extra), "pm=0x%x nm=0x%x", (unsigned)pm, (unsigned)nm);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.IsWow64Process2.null_native");
            if (!pWow2) { _ret = P22_MISSING; }
            else {
                USHORT pm = 0xFFFFu;
                BOOL ok = pWow2(GetCurrentProcess(), &pm, NULL);
                _ret = (uint32_t)ok;
                snprintf(_extra, sizeof(_extra), "pm=0x%x", (unsigned)pm);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.IsWow64Process2.null_proc");
            if (!pWow2) { _ret = P22_MISSING; }
            else {
                USHORT nm = 0xFFFFu;
                _ret = (uint32_t)pWow2(GetCurrentProcess(), NULL, &nm);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.IsWow64Process2.bogus_handle");
            if (!pWow2) { _ret = P22_MISSING; }
            else {
                USHORT pm = 0, nm = 0;
                _ret = (uint32_t)pWow2(g_bogus_h, &pm, &nm);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.GetSystemWow64DirW.small_buf");
            if (!pDir1) { _ret = P22_MISSING; }
            else {
                WCHAR b[4] = { 0 };
                UINT n = pDir1(b, 4u);
                _ret = (n > 4u && n < MAX_PATH) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.GetSystemWow64DirW.null_zero");
            if (!pDir1) { _ret = P22_MISSING; }
            else {
                UINT n = pDir1(NULL, 0u);
                _ret = (n > 8u && n < MAX_PATH) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.GetSystemWow64DirW.valid");
            if (!pDir1) { _ret = P22_MISSING; }
            else {
                WCHAR b[MAX_PATH];
                memset(b, 0, sizeof(b));
                UINT n = pDir1(b, MAX_PATH);
                _ret = (n > 0u && n < MAX_PATH && p22_is_drive_prefix(b) &&
                        p22_wstr_isuffix(b, L"\\SysWOW64")) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.GetSystemWow64Dir2W.i386");
            if (!pDir2) { _ret = P22_MISSING; }
            else {
                WCHAR b[MAX_PATH];
                memset(b, 0, sizeof(b));
                UINT n = pDir2(b, MAX_PATH, 0x014Cu /* IMAGE_FILE_MACHINE_I386 */);
                _ret = (n > 0u && n < MAX_PATH && p22_is_drive_prefix(b) &&
                        p22_wstr_isuffix(b, L"\\SysWOW64")) ? 1u : 0u;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.GetSystemWow64Dir2W.amd64");
            if (!pDir2) { _ret = P22_MISSING; }
            else {
                WCHAR b[MAX_PATH];
                memset(b, 0, sizeof(b));
                UINT n = pDir2(b, MAX_PATH, 0x8664u /* IMAGE_FILE_MACHINE_AMD64 */);
                if (n > 0u && n < MAX_PATH && p22_is_drive_prefix(b)) {
                    _ret = p22_wstr_isuffix(b, L"\\System32") ? 1u : 2u;
                    SetLastError(GLE_SENTINEL);
                } else {
                    _ret = 0u;
                }
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.GetSystemWow64Dir2W.unknown_0");
            if (!pDir2) { _ret = P22_MISSING; }
            else {
                WCHAR b[MAX_PATH];
                memset(b, 0, sizeof(b));
                _ret = pDir2(b, MAX_PATH, 0u);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.GetSystemWow64Dir2W.bad_machine");
            if (!pDir2) { _ret = P22_MISSING; }
            else {
                WCHAR b[MAX_PATH];
                memset(b, 0, sizeof(b));
                _ret = pDir2(b, MAX_PATH, 0xBEEFu);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.FsRedirection.disable_revert");
            if (!pDis || !pRev) { _ret = P22_MISSING; }
            else {
                PVOID old1 = NULL;
                BOOL ok1 = pDis(&old1);
                DWORD gle1 = GetLastError();
                BOOL ok2 = ok1 ? pRev(old1) : FALSE;
                _ret = (uint32_t)ok1;
                snprintf(_extra, sizeof(_extra), "rev=%d", ok2 ? 1 : 0);
                SetLastError(gle1);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.FsRedirection.nested");
            if (!pDis || !pRev) { _ret = P22_MISSING; }
            else {
                PVOID o1 = (PVOID)(uintptr_t)0x1111u, o2 = (PVOID)(uintptr_t)0x2222u;
                BOOL d1 = pDis(&o1);
                BOOL d2 = d1 ? pDis(&o2) : FALSE;
                BOOL r2 = d2 ? pRev(o2) : FALSE;
                BOOL r1 = d1 ? pRev(o1) : FALSE;
                _ret = (uint32_t)((d1 ? 1u : 0u) | (d2 ? 2u : 0u) | (r2 ? 4u : 0u) | (r1 ? 8u : 0u));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.seh.wow64.FsRedirection.null_disable");
            if (!pDis) { _ret = P22_MISSING; }
            else _ret = (uint32_t)pDis(NULL);
        PROBE_END();
    }
}

/* ================================================================== 4. p22.misc.* */

typedef struct {
    DWORD  dwStructSize;
    LPWSTR lpszScheme;
    DWORD  dwSchemeLength;
    int    nScheme;
    LPWSTR lpszHostName;
    DWORD  dwHostNameLength;
    WORD   nPort;
    LPWSTR lpszUserName;
    DWORD  dwUserNameLength;
    LPWSTR lpszPassword;
    DWORD  dwPasswordLength;
    LPWSTR lpszUrlPath;
    DWORD  dwUrlPathLength;
    LPWSTR lpszExtraInfo;
    DWORD  dwExtraInfoLength;
} P22_URL_COMPONENTSW;

typedef struct {
    int     mode; /* 0 = MTA + OleInit, 1 = STA + OleInit, 2 = fresh OleInit x2 */
    HRESULT hr1;
    HRESULT hr2;
} P22_OLE_TH_CTX;

static DWORD WINAPI p22_ole_worker(LPVOID param)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_OleInit)(void *);
    typedef void    (WINAPI *fn_OleUninit)(void);

    fn_CoInitEx  pCoInit = (fn_CoInitEx)gpa("ole32.dll", "CoInitializeEx");
    fn_CoUninit  pCoUn   = (fn_CoUninit)gpa("ole32.dll", "CoUninitialize");
    fn_OleInit   pOleIn  = (fn_OleInit)gpa("ole32.dll", "OleInitialize");
    fn_OleUninit pOleUn  = (fn_OleUninit)gpa("ole32.dll", "OleUninitialize");
    P22_OLE_TH_CTX *c = (P22_OLE_TH_CTX *)param;
    if (!c || !pOleIn || !pOleUn) return 0;

    if (c->mode == 0 && pCoInit && pCoUn) {
        c->hr1 = pCoInit(NULL, 0u /* COINIT_MULTITHREADED */);
        c->hr2 = pOleIn(NULL);
        if (c->hr2 == 0 || c->hr2 == 1) pOleUn();
        if (c->hr1 == 0 || c->hr1 == 1) pCoUn();
    } else if (c->mode == 1 && pCoInit && pCoUn) {
        c->hr1 = pCoInit(NULL, 2u /* COINIT_APARTMENTTHREADED */);
        c->hr2 = pOleIn(NULL);
        if (c->hr2 == 0 || c->hr2 == 1) pOleUn();
        if (c->hr1 == 0 || c->hr1 == 1) pCoUn();
    } else if (c->mode == 2) {
        c->hr1 = pOleIn(NULL);
        c->hr2 = pOleIn(NULL);
        if (c->hr2 == 0 || c->hr2 == 1) pOleUn();
        if (c->hr1 == 0 || c->hr1 == 1) pOleUn();
    }
    return 0;
}

static void p22_init_uc(P22_URL_COMPONENTSW *uc,
                        WCHAR *sch, DWORD schl, WCHAR *host, DWORD hostl,
                        WCHAR *usr, DWORD usrl, WCHAR *pwd, DWORD pwdl,
                        WCHAR *path, DWORD pathl, WCHAR *ext, DWORD extl)
{
    memset(uc, 0, sizeof(*uc));
    uc->dwStructSize     = (DWORD)sizeof(*uc);
    uc->lpszScheme       = sch;  uc->dwSchemeLength    = schl;
    uc->lpszHostName     = host; uc->dwHostNameLength  = hostl;
    uc->lpszUserName     = usr;  uc->dwUserNameLength  = usrl;
    uc->lpszPassword     = pwd;  uc->dwPasswordLength  = pwdl;
    uc->lpszUrlPath      = path; uc->dwUrlPathLength   = pathl;
    uc->lpszExtraInfo    = ext;  uc->dwExtraInfoLength = extl;
}

static void probe_p22_misc(void)
{
    /* --- 4A. URL Cracking & Creation (winhttp.dll & wininet.dll) --- */
    {
        typedef BOOL (WINAPI *fn_CrackUrl)(LPCWSTR, DWORD, DWORD, P22_URL_COMPONENTSW *);
        typedef BOOL (WINAPI *fn_CreateUrl)(P22_URL_COMPONENTSW *, DWORD, LPWSTR, LPDWORD);

        fn_CrackUrl  pWHCrack  = (fn_CrackUrl)gpa("winhttp.dll", "WinHttpCrackUrl");
        fn_CreateUrl pWHCreate = (fn_CreateUrl)gpa("winhttp.dll", "WinHttpCreateUrl");
        fn_CrackUrl  pINCrack  = (fn_CrackUrl)gpa("wininet.dll", "InternetCrackUrlW");

        WCHAR sch[32], host[64], usr[32], pwd[32], path[64], ext[64];
        P22_URL_COMPONENTSW uc;

        PROBE_BEGIN("p22.misc.url.winhttp.http_basic");
            if (!pWHCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pWHCrack(L"http://example.com/a/b?k=v", 0, 0, &uc);
                snprintf(_extra, sizeof(_extra), "s=%d h=%s p=%u u=%s e=%s",
                         uc.nScheme, p22_wa(host), (unsigned)uc.nPort, p22_wa(path), p22_wa(ext));
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.winhttp.https_port");
            if (!pWHCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pWHCrack(L"https://api.test:8443/v1", 0, 0, &uc);
                snprintf(_extra, sizeof(_extra), "s=%d h=%s p=%u u=%s",
                         uc.nScheme, p22_wa(host), (unsigned)uc.nPort, p22_wa(path));
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.winhttp.ipv6_frag");
            if (!pWHCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pWHCrack(L"https://[::1]:8443/a/b?k=v#frag", 0, 0, &uc);
                snprintf(_extra, sizeof(_extra), "s=%d h=%s p=%u u=%s e=%s",
                         uc.nScheme, p22_wa(host), (unsigned)uc.nPort, p22_wa(path), p22_wa(ext));
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.winhttp.userinfo");
            if (!pWHCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pWHCrack(L"http://u:p@host/p", 0, 0, &uc);
                snprintf(_extra, sizeof(_extra), "usr=%s pwd=%s h=%s u=%s",
                         p22_wa(usr), p22_wa(pwd), p22_wa(host), p22_wa(path));
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.winhttp.decode");
            if (!pWHCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pWHCrack(L"http://host/a%20b?x=1%2B2", 0, 0x10000000u /* ICU_DECODE */, &uc);
                snprintf(_extra, sizeof(_extra), "u=[%s] e=[%s]", p22_wa(path), p22_wa(ext));
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.winhttp.no_scheme");
            if (!pWHCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pWHCrack(L"example.com/path", 0, 0, &uc);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.winhttp.empty");
            if (!pWHCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pWHCrack(L"", 0, 0, &uc);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.winhttp.small_host_buf");
            if (!pWHCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 4, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pWHCrack(L"http://verylonghostname.example/p", 0, 0, &uc);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.winhttp.bad_struct_size");
            if (!pWHCrack) { _ret = P22_MISSING; }
            else {
                memset(&uc, 0, sizeof(uc));
                uc.dwStructSize = 4u;
                _ret = (uint32_t)pWHCrack(L"http://example.com/", 0, 0, &uc);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.winhttp.create_roundtrip");
            if (!pWHCreate) { _ret = P22_MISSING; }
            else {
                memset(&uc, 0, sizeof(uc));
                uc.dwStructSize     = (DWORD)sizeof(uc);
                uc.nScheme          = 2; /* INTERNET_SCHEME_HTTPS */
                uc.lpszHostName     = (LPWSTR)L"example.com";
                uc.dwHostNameLength = 11u;
                uc.nPort            = 8443u;
                uc.lpszUrlPath      = (LPWSTR)L"/a/b";
                uc.dwUrlPathLength  = 4u;
                uc.lpszExtraInfo    = (LPWSTR)L"?k=v";
                uc.dwExtraInfoLength = 4u;
                DWORD need = 0;
                BOOL r0 = pWHCreate(&uc, 0, NULL, &need);
                DWORD gle0 = GetLastError();
                WCHAR out[128];
                memset(out, 0, sizeof(out));
                DWORD cap = (DWORD)P22_N(out);
                BOOL r1 = pWHCreate(&uc, 0, out, &cap);
                int match = (!r0 && gle0 == ERROR_INSUFFICIENT_BUFFER && r1 &&
                             wcscmp(out, L"https://example.com:8443/a/b?k=v") == 0);
                _ret = match ? 1u : 0u;
                snprintf(_extra, sizeof(_extra), "out=%s", p22_wa(out));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.wininet.http_basic");
            if (!pINCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pINCrack(L"http://example.com/a/b?k=v", 0, 0, &uc);
                snprintf(_extra, sizeof(_extra), "s=%d h=%s p=%u u=%s e=%s",
                         uc.nScheme, p22_wa(host), (unsigned)uc.nPort, p22_wa(path), p22_wa(ext));
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.wininet.https_ipv6");
            if (!pINCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pINCrack(L"https://[::1]:8443/a/b?k=v#frag", 0, 0, &uc);
                snprintf(_extra, sizeof(_extra), "s=%d h=%s p=%u u=%s e=%s",
                         uc.nScheme, p22_wa(host), (unsigned)uc.nPort, p22_wa(path), p22_wa(ext));
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.wininet.userinfo");
            if (!pINCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pINCrack(L"http://u:p@host/p", 0, 0, &uc);
                snprintf(_extra, sizeof(_extra), "usr=%s pwd=%s h=%s u=%s",
                         p22_wa(usr), p22_wa(pwd), p22_wa(host), p22_wa(path));
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.wininet.decode");
            if (!pINCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pINCrack(L"http://host/a%20b?x=1%2B2", 0, 0x10000000u, &uc);
                snprintf(_extra, sizeof(_extra), "u=[%s] e=[%s]", p22_wa(path), p22_wa(ext));
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.wininet.no_scheme");
            if (!pINCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pINCrack(L"example.com/path", 0, 0, &uc);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.wininet.empty");
            if (!pINCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 64, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pINCrack(L"", 0, 0, &uc);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.wininet.small_host_buf");
            if (!pINCrack) { _ret = P22_MISSING; }
            else {
                p22_init_uc(&uc, sch, 32, host, 4, usr, 32, pwd, 32, path, 64, ext, 64);
                _ret = (uint32_t)pINCrack(L"http://verylonghostname.example/p", 0, 0, &uc);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.url.wininet.bad_struct_size");
            if (!pINCrack) { _ret = P22_MISSING; }
            else {
                memset(&uc, 0, sizeof(uc));
                uc.dwStructSize = 4u;
                _ret = (uint32_t)pINCrack(L"http://example.com/", 0, 0, &uc);
            }
        PROBE_END();
    }

    /* --- 4B. Clipboard Formats & OLE Apartment --- */
    {
        UINT cf1 = 0;
        PROBE_BEGIN("p22.misc.clip.register_range");
            cf1 = RegisterClipboardFormatW(L"P22_UniqueClipFmt_Alpha");
            _ret = (cf1 >= 0xC000u && cf1 <= 0xFFFFu) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p22.misc.clip.register_case_insensitive");
            UINT cf2 = RegisterClipboardFormatW(L"p22_uniqueclipfmt_alpha");
            _ret = (cf1 != 0 && cf2 == cf1) ? 1u : 0u;
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p22.misc.clip.getname_roundtrip");
            WCHAR nb[64];
            memset(nb, 0, sizeof(nb));
            int n = cf1 ? GetClipboardFormatNameW(cf1, nb, (int)P22_N(nb)) : 0;
            _ret = (n == 23 && wcscmp(nb, L"P22_UniqueClipFmt_Alpha") == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "n=%d s=%s", n, p22_wa(nb));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p22.misc.clip.getname_small_buf");
            WCHAR nb[16];
            memset(nb, 0, sizeof(nb));
            int n = cf1 ? GetClipboardFormatNameW(cf1, nb, 6) : 0;
            _ret = (n == 5 && wcscmp(nb, L"P22_U") == 0) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "n=%d s=%s", n, p22_wa(nb));
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p22.misc.clip.register_empty");
            _ret = (uint32_t)RegisterClipboardFormatW(L"");
        PROBE_END();

        PROBE_BEGIN("p22.misc.clip.register_null");
            _ret = (uint32_t)RegisterClipboardFormatW(NULL);
        PROBE_END();

        PROBE_BEGIN("p22.misc.clip.getname_std_cf_text");
            WCHAR nb[32];
            memset(nb, 0, sizeof(nb));
            _ret = (uint32_t)GetClipboardFormatNameW(1u /* CF_TEXT */, nb, 32);
        PROBE_END();

        PROBE_BEGIN("p22.misc.ole.init_on_mta_thread");
            P22_OLE_TH_CTX c = { 0, (HRESULT)0x80004005u, (HRESULT)0x80004005u };
            HANDLE th = CreateThread(NULL, 0, p22_ole_worker, &c, 0, NULL);
            DWORD w = th ? WaitForSingleObject(th, 2000u) : WAIT_FAILED;
            if (th) CloseHandle(th);
            _ret = (w == WAIT_OBJECT_0) ? (uint32_t)c.hr2 : 0xDEAD0001u;
            snprintf(_extra, sizeof(_extra), "co=0x%lx", (unsigned long)(uint32_t)c.hr1);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p22.misc.ole.init_on_sta_thread");
            P22_OLE_TH_CTX c = { 1, (HRESULT)0x80004005u, (HRESULT)0x80004005u };
            HANDLE th = CreateThread(NULL, 0, p22_ole_worker, &c, 0, NULL);
            DWORD w = th ? WaitForSingleObject(th, 2000u) : WAIT_FAILED;
            if (th) CloseHandle(th);
            _ret = (w == WAIT_OBJECT_0) ? (uint32_t)c.hr2 : 0xDEAD0001u;
            snprintf(_extra, sizeof(_extra), "co=0x%lx", (unsigned long)(uint32_t)c.hr1);
            SetLastError(GLE_SENTINEL);
        PROBE_END();

        PROBE_BEGIN("p22.misc.ole.init_fresh_twice");
            P22_OLE_TH_CTX c = { 2, (HRESULT)0x80004005u, (HRESULT)0x80004005u };
            HANDLE th = CreateThread(NULL, 0, p22_ole_worker, &c, 0, NULL);
            DWORD w = th ? WaitForSingleObject(th, 2000u) : WAIT_FAILED;
            if (th) CloseHandle(th);
            _ret = (w == WAIT_OBJECT_0 && c.hr1 == 0 && c.hr2 == 1) ? 1u : 0u;
            snprintf(_extra, sizeof(_extra), "h1=0x%lx h2=0x%lx",
                     (unsigned long)(uint32_t)c.hr1, (unsigned long)(uint32_t)c.hr2);
            SetLastError(GLE_SENTINEL);
        PROBE_END();
    }

    /* --- 4C. ODBC (odbc32.dll) --- */
    {
        typedef short (WINAPI *fn_SQLAllocHandle)(short, void *, void **);
        typedef short (WINAPI *fn_SQLFreeHandle)(short, void *);
        typedef short (WINAPI *fn_SQLSetEnvAttr)(void *, int, void *, int);
        typedef short (WINAPI *fn_SQLGetEnvAttr)(void *, int, void *, int, int *);
        typedef short (WINAPI *fn_SQLGetDiagRecW)(short, void *, short, WCHAR *, int *, WCHAR *, short, short *);

        fn_SQLAllocHandle pAlloc = (fn_SQLAllocHandle)gpa("odbc32.dll", "SQLAllocHandle");
        fn_SQLFreeHandle  pFree  = (fn_SQLFreeHandle)gpa("odbc32.dll", "SQLFreeHandle");
        fn_SQLSetEnvAttr  pSetE  = (fn_SQLSetEnvAttr)gpa("odbc32.dll", "SQLSetEnvAttr");
        fn_SQLGetEnvAttr  pGetE  = (fn_SQLGetEnvAttr)gpa("odbc32.dll", "SQLGetEnvAttr");
        fn_SQLGetDiagRecW pDiag  = (fn_SQLGetDiagRecW)gpa("odbc32.dll", "SQLGetDiagRecW");

        void * volatile henv_v = NULL;
        void * volatile hdbc_v = NULL;

        PROBE_BEGIN("p22.misc.odbc.AllocEnv");
            if (!pAlloc) { _ret = P22_MISSING; }
            else {
                void *h = NULL;
                short rc = pAlloc(1 /* SQL_HANDLE_ENV */, NULL, &h);
                henv_v = h;
                _ret = (uint32_t)(int)rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        void *henv = henv_v;
        PROBE_BEGIN("p22.misc.odbc.SetEnvAttr.odbc3");
            if (!pSetE || !henv) { _ret = P22_MISSING; }
            else {
                short rc = pSetE(henv, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3u, 0);
                _ret = (uint32_t)(int)rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.odbc.GetEnvAttr.odbc3");
            if (!pGetE || !henv) { _ret = P22_MISSING; }
            else {
                int ver = 0, slen = 0;
                short rc = pGetE(henv, 200, &ver, (int)sizeof(ver), &slen);
                _ret = (rc == 0 && ver == 3) ? 1u : (uint32_t)(int)rc;
                snprintf(_extra, sizeof(_extra), "ver=%d", ver);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.odbc.AllocDbc");
            if (!pAlloc || !henv) { _ret = P22_MISSING; }
            else {
                void *h = NULL;
                short rc = pAlloc(2 /* SQL_HANDLE_DBC */, henv, &h);
                hdbc_v = h;
                _ret = (uint32_t)(int)rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.odbc.SetEnvAttr.bad_attr");
            if (!pSetE || !henv) { _ret = P22_MISSING; }
            else {
                short rc = pSetE(henv, 999999, (void *)(uintptr_t)1u, 0);
                _ret = (uint32_t)(int)rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.odbc.GetDiagRecW.after_bad_attr");
            if (!pDiag || !henv) { _ret = P22_MISSING; }
            else {
                WCHAR state[8];
                WCHAR msg[128];
                int native_err = 0;
                short mlen = 0;
                memset(state, 0, sizeof(state));
                memset(msg, 0, sizeof(msg));
                short rc = pDiag(1, henv, 1, state, &native_err, msg, (short)P22_N(msg), &mlen);
                _ret = (uint32_t)(int)rc;
                snprintf(_extra, sizeof(_extra), "state=%s", p22_wa(state));
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.odbc.AllocHandle.bad_type");
            if (!pAlloc) { _ret = P22_MISSING; }
            else {
                void *h = NULL;
                short rc = pAlloc(99, NULL, &h);
                _ret = (uint32_t)(int)rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        void *hdbc = hdbc_v;
        PROBE_BEGIN("p22.misc.odbc.FreeHandle.dbc");
            if (!pFree || !hdbc) { _ret = P22_MISSING; }
            else {
                short rc = pFree(2, hdbc);
                hdbc = NULL;
                _ret = (uint32_t)(int)rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.odbc.FreeHandle.env");
            if (!pFree || !henv) { _ret = P22_MISSING; }
            else {
                short rc = pFree(1, henv);
                henv = NULL;
                _ret = (uint32_t)(int)rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
    }

    /* --- 4D. SmartCard (winscard.dll) --- */
    {
        typedef LONG (WINAPI *fn_SCardEst)(DWORD, LPCVOID, LPCVOID, ULONG_PTR *);
        typedef LONG (WINAPI *fn_SCardValid)(ULONG_PTR);
        typedef LONG (WINAPI *fn_SCardListW)(ULONG_PTR, LPCWSTR, LPWSTR, LPDWORD);
        typedef LONG (WINAPI *fn_SCardRel)(ULONG_PTR);

        fn_SCardEst   pEst = (fn_SCardEst)gpa("winscard.dll", "SCardEstablishContext");
        fn_SCardValid pVal = (fn_SCardValid)gpa("winscard.dll", "SCardIsValidContext");
        fn_SCardListW pLst = (fn_SCardListW)gpa("winscard.dll", "SCardListReadersW");
        fn_SCardRel   pRel = (fn_SCardRel)gpa("winscard.dll", "SCardReleaseContext");

        PROBE_BEGIN("p22.misc.scard.EstablishContext.bad_scope");
            if (!pEst) { _ret = P22_MISSING; }
            else {
                ULONG_PTR ctx = 0;
                _ret = (uint32_t)pEst(99u, NULL, NULL, &ctx);
                if (ctx && pRel) pRel(ctx);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.scard.EstablishContext.null_out");
            if (!pEst) { _ret = P22_MISSING; }
            else {
                _ret = (uint32_t)pEst(0u /* SCARD_SCOPE_USER */, NULL, NULL, NULL);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.scard.EstablishContext.nonnull_res1");
            if (!pEst) { _ret = P22_MISSING; }
            else {
                ULONG_PTR ctx = 0;
                _ret = (uint32_t)pEst(0u, (const void *)(uintptr_t)1u, NULL, &ctx);
                if (ctx && pRel) pRel(ctx);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        ULONG_PTR volatile sc_ctx_v = 0;
        PROBE_BEGIN("p22.misc.scard.EstablishContext.user");
            if (!pEst) { _ret = P22_MISSING; }
            else {
                ULONG_PTR ctx = 0;
                LONG rc = pEst(0u, NULL, NULL, &ctx);
                if (rc == 0) sc_ctx_v = ctx;
                /* Normalize: SCARD_S_SUCCESS (0) or SCARD_E_NO_SERVICE (0x8010001D) when service stopped */
                _ret = (rc == 0 || rc == (LONG)0x8010001Du) ? 1u : (uint32_t)rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.scard.IsValidContext.zero");
            if (!pVal) { _ret = P22_MISSING; }
            else {
                _ret = (uint32_t)pVal(0u);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        ULONG_PTR sc_ctx = sc_ctx_v;
        PROBE_BEGIN("p22.misc.scard.IsValidContext.active");
            if (!pVal) { _ret = P22_MISSING; }
            else if (!sc_ctx) {
                _ret = 1u;
                SetLastError(GLE_SENTINEL);
            } else {
                LONG rc = pVal(sc_ctx);
                _ret = (rc == 0) ? 1u : (uint32_t)rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.scard.ListReadersW.query");
            if (!pLst) { _ret = P22_MISSING; }
            else if (!sc_ctx) {
                _ret = 1u;
                SetLastError(GLE_SENTINEL);
            } else {
                DWORD cch = 0;
                LONG rc = pLst(sc_ctx, NULL, NULL, &cch);
                _ret = (rc == 0 || rc == (LONG)0x8010002Eu /* NO_READERS */ ||
                        rc == (LONG)0x8010001Du /* NO_SERVICE */) ? 1u : (uint32_t)rc;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.scard.ReleaseContext.zero");
            if (!pRel) { _ret = P22_MISSING; }
            else {
                _ret = (uint32_t)pRel(0u);
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();

        PROBE_BEGIN("p22.misc.scard.ReleaseContext.active");
            if (!pRel) { _ret = P22_MISSING; }
            else if (!sc_ctx) {
                _ret = 1u;
                SetLastError(GLE_SENTINEL);
            } else {
                LONG rc1 = pRel(sc_ctx);
                LONG rc2 = pVal ? pVal(sc_ctx) : (LONG)0x80100003u;
                sc_ctx = 0;
                _ret = (rc1 == 0 && rc2 == (LONG)0x80100003u /* SCARD_E_INVALID_HANDLE */) ? 1u : (uint32_t)rc1;
                SetLastError(GLE_SENTINEL);
            }
        PROBE_END();
    }
}

static void probe_pass22_all(void)
{
    probe_p22_input();
    probe_p22_audio();
    probe_p22_seh();
    probe_p22_misc();
}
