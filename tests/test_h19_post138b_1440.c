/*
 * test_h19_post138b_1440.c: Regression tests for Hunt-19 P2 post-138-b batch:
 *   - SIB-H16P13-WMSG: RegisterWindowMessageW/A probe guest pointer (no host AV)
 *   - H19B-10: devenum.cpp enumerates >16 controllers via SetupDi (XUSB)
 *   - H19B-13: user32_pointer.cpp (>64 synthetic devices, >32/>64 frame history,
 *              >65536 GetRawPointerDeviceData cells, >256 notify/PTP windows, >256 GestureConfig)
 *   - H19B-13: user32_rim_inject_ext.cpp (>64 KiB payloads, >64 queued RIM packets,
 *              >64 feature reports, >256 ext device props, >4 KiB inertia, >1024 InjectMouseInput)
 *   - H19B-13: user32_shell_legacy_ext.cpp (>16 SoftModalMessageBox buttons & >32 KiB text,
 *              >64 msg caps/wnd, >256 tracked entries)
 *   - H19C-8:  crypto.cpp CheckSignatureInFile / SystemFunction035 (>32768-byte path & noacc probe)
 *   - H19C-10: msi_product.cpp (>65536 MsiDetermineApplicablePatches/PatchSequence entries),
 *              msi_rollback.cpp (>65536 MU_REG_TREE values/budget in meta-undo replay),
 *              wmi.cpp (StdRegProv GetExpandedStringValue >32768 chars & GetStringValue >1 MiB)
 */
#define INITGUID
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <setupapi.h>
#include <msi.h>
#include <msiquery.h>
#include <wbemcli.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

DEFINE_GUID(HID_GUID_, 0x4D1E55B2, 0xF16F, 0x11CF, 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30);

/* ---- ABI structs for dynamic user32 pointer / RIM / shell-legacy calls ---- */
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
    DWORD ButtonChangeType;
} TT_POINTER_INFO;

typedef struct {
    TT_POINTER_INFO pointerInfo;
    UINT32 touchFlags;
    UINT32 touchMask;
    RECT rcContact;
    RECT rcContactRaw;
    UINT32 orientation;
    UINT32 pressure;
} TT_POINTER_TOUCH_INFO;

typedef struct {
    DWORD type;
#ifdef _WIN64
    DWORD pad_;
#endif
    union {
        TT_POINTER_TOUCH_INFO touchInfo;
        BYTE raw[144];
    };
} TT_POINTER_TYPE_INFO;

typedef struct {
    INT32 logicalMin;
    INT32 logicalMax;
    INT32 physicalMin;
    INT32 physicalMax;
    UINT32 unit;
    UINT32 unitExponent;
    USHORT usagePageId;
    USHORT usageId;
} TT_POINTER_DEVICE_PROPERTY;

typedef struct {
    DWORD dwID;
    DWORD dwWant;
    DWORD dwBlock;
} TT_GESTURECONFIG;

typedef struct {
    DWORD dwPropertyId;
    DWORD dwValue;
} TT_EXT_PTR_PROP;

typedef struct {
    LONG dx;
    LONG dy;
    DWORD mouseData;
    DWORD dwFlags;
    DWORD time;
    ULONG_PTR dwExtraInfo;
} TT_MOUSEINPUT;

typedef struct {
    MSGBOXPARAMSW mbp;
    HWND pwndOwner;
    DWORD dwPadding;
    WORD wLanguageId;
    int *pidButton;
    LPCWSTR *ppszButtonText;
    DWORD cButtons;
    UINT DefButton;
    UINT CancelId;
    DWORD dwTimeout;
} TT_MSGBOXDATA;

/* -------------------------------------------------------------------------
 * 1. SIB-H16P13-WMSG: RegisterWindowMessageW/A probe invalid guest pointers
 * ------------------------------------------------------------------------- */
static void test_sib_wmsg(void)
{
    BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(two != NULL, "VirtualAlloc two pages");
    if (!two) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");

    /* Direct PAGE_NOACCESS pointer */
    SetLastError(0);
    UINT r = RegisterWindowMessageW((LPCWSTR)(two + 4096));
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS,
          "RegisterWindowMessageW(noacc) r=%u err=%lu", r, (unsigned long)GetLastError());

    SetLastError(0);
    r = RegisterWindowMessageA((LPCSTR)(two + 4096));
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS,
          "RegisterWindowMessageA(noacc) r=%u err=%lu", r, (unsigned long)GetLastError());

    /* Non-terminated string crossing into PAGE_NOACCESS */
    WCHAR *strad_w = (WCHAR *)(two + 4096 - 16);
    for (int i = 0; i < 8; i++) strad_w[i] = L'A';
    SetLastError(0);
    r = RegisterWindowMessageW(strad_w);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS,
          "RegisterWindowMessageW(straddle) r=%u err=%lu", r, (unsigned long)GetLastError());

    char *strad_a = (char *)(two + 4096 - 16);
    memset(strad_a, 'B', 16);
    SetLastError(0);
    r = RegisterWindowMessageA(strad_a);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS,
          "RegisterWindowMessageA(straddle) r=%u err=%lu", r, (unsigned long)GetLastError());

    /* Preserved valid semantics: empty string keeps LastError, >255 -> ERROR_MORE_DATA */
    SetLastError(0x12345678u);
    r = RegisterWindowMessageW(L"");
    CHECK(r == 0 && GetLastError() == 0x12345678u, "RegisterWindowMessageW(\"\") r=%u err=%#lx", r, (unsigned long)GetLastError());
    SetLastError(0x12345678u);
    r = RegisterWindowMessageA("");
    CHECK(r == 0 && GetLastError() == 0x12345678u, "RegisterWindowMessageA(\"\") r=%u err=%#lx", r, (unsigned long)GetLastError());

    WCHAR longw[270];
    for (int i = 0; i < 260; i++) longw[i] = L'Z';
    longw[260] = 0;
    SetLastError(0);
    r = RegisterWindowMessageW(longw);
    CHECK(r == 0 && GetLastError() == ERROR_MORE_DATA, "RegisterWindowMessageW(>255) r=%u err=%lu", r, (unsigned long)GetLastError());

    UINT okm = RegisterWindowMessageW(L"TitaniaH19Post138B_WMsg");
    CHECK(okm >= 0xC000u && okm <= 0xFFFFu, "RegisterWindowMessageW valid=%#x", okm);
    CHECK(RegisterWindowMessageA("TitaniaH19Post138B_WMsg") == okm, "RegisterWindowMessageA matches W");

    VirtualFree(two, 0, MEM_RELEASE);
}

/* -------------------------------------------------------------------------
 * 2. H19B-10: devenum.cpp enumerates >16 controllers via SetupDi (HID)
 * ------------------------------------------------------------------------- */
static void test_h19b10_devenum(void)
{
    char envbuf[32];
    if (!GetEnvironmentVariableA("TITANIA_INPUT_DIR", envbuf, sizeof envbuf))
        return; /* only run when harness provides 20 synthetic pads */

    HDEVINFO set = SetupDiGetClassDevsW(&HID_GUID_, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
    CHECK(set != INVALID_HANDLE_VALUE, "SetupDiGetClassDevsW(HID) failed");
    if (set == INVALID_HANDLE_VALUE) return;

    DWORD pad_count = 0;
    SP_DEVICE_INTERFACE_DATA ifd;
    memset(&ifd, 0, sizeof ifd);
    ifd.cbSize = sizeof ifd;
    for (DWORD i = 0; SetupDiEnumDeviceInterfaces(set, NULL, &HID_GUID_, i, &ifd); i++) {
        union { SP_DEVICE_INTERFACE_DETAIL_DATA_W d; char b[1024]; } u;
        u.d.cbSize = sizeof u.d;
        if (SetupDiGetDeviceInterfaceDetailW(set, &ifd, &u.d, sizeof u, NULL, NULL)) {
            if (wcsstr(u.d.DevicePath, L"vid_045e&pid_028e")) pad_count++;
        }
    }
    SetupDiDestroyDeviceInfoList(set);
    CHECK(pad_count >= 20u, "H19B-10 HID pad count=%lu (expected >= 20, old cap was 16)", (unsigned long)pad_count);
}

/* -------------------------------------------------------------------------
 * 3. H19B-13: user32_pointer.cpp artificial caps
 * ------------------------------------------------------------------------- */
static void test_h19b13_pointer(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef HANDLE (WINAPI *cspd_t)(DWORD, ULONG, DWORD);
    typedef void   (WINAPI *dspd_t)(HANDLE);
    typedef BOOL   (WINAPI *ispi_t)(HANDLE, const void *, UINT32);
    typedef BOOL   (WINAPI *gpih_t)(UINT32, UINT32 *, void *);
    typedef BOOL   (WINAPI *grpd_t)(UINT32, UINT32, UINT32, const void *, LONG *);
    typedef BOOL   (WINAPI *rpdn_t)(HWND, BOOL);
    typedef BOOL   (WINAPI *rptw_t)(HWND, DWORD);
    typedef BOOL   (WINAPI *sgc_t)(HWND, DWORD, UINT, const void *, UINT);
    typedef BOOL   (WINAPI *ggc_t)(HWND, DWORD, DWORD, UINT *, void *, UINT);

    cspd_t pCreate = (cspd_t)(void *)GetProcAddress(u32, "CreateSyntheticPointerDevice");
    dspd_t pDestroy = (dspd_t)(void *)GetProcAddress(u32, "DestroySyntheticPointerDevice");
    ispi_t pInject = (ispi_t)(void *)GetProcAddress(u32, "InjectSyntheticPointerInput");
    gpih_t pGetHist = (gpih_t)(void *)GetProcAddress(u32, "GetPointerInfoHistory");
    grpd_t pGetRaw = (grpd_t)(void *)GetProcAddress(u32, "GetRawPointerDeviceData");
    typedef BOOL   (WINAPI *gpft_t)(UINT32, UINT32, UINT64 *);
    typedef BOOL   (WINAPI *gpit_t)(UINT32, UINT32, void *);
    rpdn_t pRegNotify = (rpdn_t)(void *)GetProcAddress(u32, "RegisterPointerDeviceNotifications");
    rptw_t pRegPtp = (rptw_t)(void *)GetProcAddress(u32, "RegisterPrecisionTouchpadWindow");
    sgc_t  pSetGC = (sgc_t)(void *)GetProcAddress(u32, "SetGestureConfig");
    ggc_t  pGetGC = (ggc_t)(void *)GetProcAddress(u32, "GetGestureConfig");
    gpft_t pGetFT = (gpft_t)(void *)GetProcAddress(u32, "GetPointerFrameTimes");
    gpit_t pGetIT = (gpit_t)(void *)GetProcAddress(u32, "GetPointerInputTransform");
    CHECK(pCreate && pDestroy && pInject && pGetHist && pGetRaw && pRegNotify && pRegPtp && pSetGC && pGetGC && pGetFT && pGetIT,
          "pointer exports present");
    if (!pCreate || !pDestroy || !pInject || !pGetHist || !pGetRaw || !pRegNotify || !pRegPtp || !pSetGC || !pGetGC || !pGetFT || !pGetIT)
        return;

    /* R1 review #2 regression: invalid pointerId + oversized historyCount must return ERROR_INVALID_PARAMETER, not ERROR_NOT_ENOUGH_MEMORY */
    {
        TT_POINTER_DEVICE_PROPERTY dummy_prop = { 0, 0, 0, 0, 0, 0, 0x01, 0x30 };
        LONG dummy_val = 0;
        UINT64 dummy_time = 0;
        float dummy_xform[16] = { 0 };
        SetLastError(0);
        CHECK(!pGetRaw(0xDEADBEEFu, 0x20000000u, 1u, &dummy_prop, &dummy_val) && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetRawPointerDeviceData(bad_id, huge) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pGetFT(0xDEADBEEFu, 0x20000000u, &dummy_time) && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetPointerFrameTimes(bad_id, huge) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!pGetIT(0xDEADBEEFu, 0x20000000u, dummy_xform) && GetLastError() == ERROR_INVALID_PARAMETER,
              "GetPointerInputTransform(bad_id, huge) err=%lu", (unsigned long)GetLastError());
    }

    /* 3a. >64 synthetic pointer devices */
    enum { NDEV = 70 };
    HANDLE devs[NDEV];
    int created = 0;
    for (int i = 0; i < NDEV; i++) {
        devs[i] = pCreate(2u /* PT_TOUCH */, 1u, 3u /* POINTER_FEEDBACK_NONE */);
        if (devs[i]) created++;
    }
    CHECK(created == NDEV, "H19B-13 CreateSyntheticPointerDevice created %d/%d (old cap 64)", created, NDEV);
    for (int i = 1; i < NDEV; i++) {
        if (devs[i]) pDestroy(devs[i]);
    }

    /* 3b. >64 frames & >32 history entries for a single pointer */
    if (devs[0]) {
        enum { NFRAMES = 70 };
        const UINT32 pid = 777u;
        for (int i = 0; i < NFRAMES; i++) {
            TT_POINTER_TYPE_INFO pti;
            memset(&pti, 0, sizeof pti);
            pti.type = 2u /* PT_TOUCH */;
            pti.touchInfo.pointerInfo.pointerType = 2u;
            pti.touchInfo.pointerInfo.pointerId = pid;
            pti.touchInfo.pointerInfo.pointerFlags =
                (i == 0) ? (0x00000002u | 0x00000004u | 0x00010000u) /* INRANGE|INCONTACT|DOWN */
                         : (0x00000002u | 0x00000004u | 0x00020000u) /* INRANGE|INCONTACT|UPDATE */;
            pti.touchInfo.pointerInfo.ptPixelLocation.x = 100 + i;
            pti.touchInfo.pointerInfo.ptPixelLocation.y = 200 + i;
            pti.touchInfo.pressure = 512u;
            CHECK(pInject(devs[0], &pti, 1u), "InjectSyntheticPointerInput frame %d", i);
        }
        UINT32 hcnt = 0;
        CHECK(pGetHist(pid, &hcnt, NULL) && hcnt == NFRAMES,
              "H19B-13 GetPointerInfoHistory count=%u (expected %d, old cap 32/64)", hcnt, NFRAMES);
        if (hcnt == NFRAMES) {
            TT_POINTER_INFO *hist = (TT_POINTER_INFO *)calloc(NFRAMES, sizeof(*hist));
            CHECK(hist != NULL, "calloc hist");
            if (hist) {
                UINT32 qcnt = NFRAMES;
                CHECK(pGetHist(pid, &qcnt, hist) && qcnt == NFRAMES, "GetPointerInfoHistory read %u", qcnt);
                CHECK(hist[0].ptPixelLocation.x == 100 + NFRAMES - 1 &&
                      hist[NFRAMES - 1].ptPixelLocation.x == 100,
                      "history order newest=%ld oldest=%ld",
                      (long)hist[0].ptPixelLocation.x, (long)hist[NFRAMES - 1].ptPixelLocation.x);
                free(hist);
            }
        }

        /* 3c. GetRawPointerDeviceData with historyCount * propertiesCount > 65536 */
        const UINT32 nprops = 1000u; /* 70 * 1000 = 70000 > 65536 */
        TT_POINTER_DEVICE_PROPERTY *props = (TT_POINTER_DEVICE_PROPERTY *)calloc(nprops, sizeof(*props));
        LONG *vals = (LONG *)calloc((size_t)NFRAMES * nprops, sizeof(LONG));
        if (props && vals) {
            for (UINT32 p = 0; p < nprops; p++) {
                props[p].usagePageId = 0x01;
                props[p].usageId = (p & 1u) ? 0x31 : 0x30;
            }
            CHECK(pGetRaw(pid, NFRAMES, nprops, props, vals),
                  "H19B-13 GetRawPointerDeviceData(70x1000=70000>65536) err=%lu", (unsigned long)GetLastError());
            CHECK(vals[0] == 100 + NFRAMES - 1 && vals[1] == 200 + NFRAMES - 1,
                  "GetRawPointerDeviceData values=(%ld,%ld)", (long)vals[0], (long)vals[1]);
        }
        free(props);
        free(vals);
        pDestroy(devs[0]);
    }

    /* 3d. >256 notify windows & PTP windows + >256 GestureConfig entries */
    enum { NWINS = 260 };
    HWND wins[NWINS];
    int n_notify_ok = 0, n_ptp_ok = 0;
    for (int i = 0; i < NWINS; i++) {
        wins[i] = CreateWindowExA(0, "STATIC", "p", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (wins[i]) {
            if (pRegNotify(wins[i], FALSE)) n_notify_ok++;
            if (pRegPtp(wins[i], 1u)) n_ptp_ok++;
        }
    }
    CHECK(n_notify_ok == NWINS, "H19B-13 RegisterPointerDeviceNotifications %d/%d (old cap 256)", n_notify_ok, NWINS);
    CHECK(n_ptp_ok == NWINS, "H19B-13 RegisterPrecisionTouchpadWindow %d/%d (old cap 256)", n_ptp_ok, NWINS);

    if (wins[0]) {
        enum { NGC = 300 };
        TT_GESTURECONFIG *gcs = (TT_GESTURECONFIG *)calloc(NGC, sizeof(*gcs));
        if (gcs) {
            for (UINT i = 0; i < NGC; i++) { gcs[i].dwID = i + 1u; gcs[i].dwWant = 1u; gcs[i].dwBlock = 0u; }
            CHECK(pSetGC(wins[0], 0, NGC, gcs, sizeof(*gcs)),
                  "H19B-13 SetGestureConfig(300>256) err=%lu", (unsigned long)GetLastError());
            for (UINT i = 0; i < NGC; i++) gcs[i].dwWant = 0;
            UINT qgc = NGC;
            CHECK(pGetGC(wins[0], 0, 0, &qgc, gcs, sizeof(*gcs)) && gcs[NGC - 1].dwWant == 1u,
                  "H19B-13 GetGestureConfig(300>256) err=%lu", (unsigned long)GetLastError());
            free(gcs);
        }
    }
    for (int i = 0; i < NWINS; i++) {
        if (wins[i]) DestroyWindow(wins[i]);
    }
}

/* -------------------------------------------------------------------------
 * 4. H19B-13: user32_rim_inject_ext.cpp artificial caps
 * ------------------------------------------------------------------------- */
static void test_h19b13_rim_inject(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef LONG (WINAPI *rim_reg_t)(DWORD, const void *, DWORD, DWORD, HANDLE, void *, void *, DWORD, HANDLE *);
    typedef LONG (WINAPI *rim_unreg_t)(HANDLE);
    typedef LONG (WINAPI *rim_read_t)(HANDLE, HANDLE, void *, DWORD, DWORD, DWORD *, void *);
    typedef LONG (WINAPI *rim_addobs_t)(void *, DWORD, HANDLE, DWORD, DWORD, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rim_updobs_t)(HANDLE, DWORD, void *, DWORD);
    typedef LONG (WINAPI *rim_remobs_t)(HANDLE);
    typedef LONG (WINAPI *rim_ioctl_t)(HANDLE, HANDLE, DWORD, const void *, DWORD, void *, DWORD, DWORD *, DWORD);
    typedef LONG (WINAPI *rim_setprop_t)(HANDLE, const void *, DWORD);
    typedef BOOL (WINAPI *get_extprop_t)(HANDLE, void *);
    typedef BOOL (WINAPI *init_dev_t)(USHORT, USHORT, const void *, DWORD, HMONITOR, DWORD, HANDLE *);
    typedef BOOL (WINAPI *inj_dev_t)(HANDLE, const void *, DWORD);
    typedef BOOL (WINAPI *inj_hid_t)(HANDLE, const void *, DWORD);
    typedef BOOL (WINAPI *set_feat_t)(HANDLE, const void *, DWORD);
    typedef BOOL (WINAPI *rem_dev_t)(HANDLE);
    typedef BOOL (WINAPI *rep_inertia_t)(HWND, UINT32, DWORD, const void *, DWORD);
    typedef BOOL (WINAPI *inj_mouse_t)(const void *, UINT32);

    rim_reg_t     pRimReg = (rim_reg_t)(void *)GetProcAddress(u32, "RIMRegisterForInput");
    rim_unreg_t   pRimUnreg = (rim_unreg_t)(void *)GetProcAddress(u32, "RIMUnregisterForInput");
    rim_read_t    pRimRead = (rim_read_t)(void *)GetProcAddress(u32, "RIMReadInput");
    rim_addobs_t  pAddObs = (rim_addobs_t)(void *)GetProcAddress(u32, "RIMAddInputObserver");
    rim_updobs_t  pUpdObs = (rim_updobs_t)(void *)GetProcAddress(u32, "RIMUpdateInputObserverRegistration");
    rim_remobs_t  pRemObs = (rim_remobs_t)(void *)GetProcAddress(u32, "RIMRemoveInputObserver");
    rim_ioctl_t   pIoctl = (rim_ioctl_t)(void *)GetProcAddress(u32, "RIMDeviceIoControl");
    rim_setprop_t pSetProp = (rim_setprop_t)(void *)GetProcAddress(u32, "RIMSetExtendedDeviceProperty");
    get_extprop_t pGetProp = (get_extprop_t)(void *)GetProcAddress(u32, "GetExtendedPointerDeviceProperty");
    init_dev_t    pInitDev = (init_dev_t)(void *)GetProcAddress(u32, "InitializeInputDeviceInjection");
    inj_dev_t     pInjDev = (inj_dev_t)(void *)GetProcAddress(u32, "InjectDeviceInput");
    inj_hid_t     pInjHid = (inj_hid_t)(void *)GetProcAddress(u32, "InjectGenericHidInput");
    set_feat_t    pSetFeat = (set_feat_t)(void *)GetProcAddress(u32, "SetFeatureReportResponse");
    rem_dev_t     pRemDev = (rem_dev_t)(void *)GetProcAddress(u32, "RemoveInjectionDevice");
    rep_inertia_t pRepInertia = (rep_inertia_t)(void *)GetProcAddress(u32, "ReportInertia");
    inj_mouse_t   pInjMouse = (inj_mouse_t)(void *)GetProcAddress(u32, "InjectMouseInput");
    CHECK(pRimReg && pRimUnreg && pRimRead && pAddObs && pUpdObs && pRemObs && pIoctl &&
          pSetProp && pGetProp && pInitDev && pInjDev && pInjHid && pSetFeat && pRemDev &&
          pRepInertia && pInjMouse, "RIM/inject exports present");
    if (!pRimReg || !pRimUnreg || !pRimRead || !pAddObs || !pUpdObs || !pRemObs || !pIoctl ||
        !pSetProp || !pGetProp || !pInitDev || !pInjDev || !pInjHid || !pSetFeat || !pRemDev ||
        !pRepInertia || !pInjMouse)
        return;

    const DWORD BIG = 70000u; /* > 65536 MAX_INJ_PAYLOAD_BYTES_ */
    BYTE *big = (BYTE *)malloc(BIG);
    BYTE *out = (BYTE *)malloc(BIG);
    CHECK(big && out, "malloc big");
    if (!big || !out) { free(big); free(out); return; }
    memset(big, 0x5A, BIG);
    big[0] = 0x42;
    big[BIG - 1] = 0xA5;

    /* 4a. >64 KiB descriptor in InitializeInputDeviceInjection */
    HANDLE hDev = NULL;
    CHECK(pInitDev(0xFF00u, 0x0001u, big, BIG, NULL, 0, &hDev) && hDev != NULL,
          "H19B-13 InitializeInputDeviceInjection(70KB) err=%lu", (unsigned long)GetLastError());

    /* 4b. >64 KiB buffer in RIMAddInputObserver / RIMUpdateInputObserverRegistration */
    HANDLE hObs = NULL;
    LONG st = pAddObs(out, BIG, NULL, 0x0004u /* RIM_INPUT_HID */, 0xFF00u, 0x0001u, 0, &hObs);
    CHECK(st == 0 && hObs != NULL, "H19B-13 RIMAddInputObserver(70KB) st=%#lx", (long)st);
    if (hObs) {
        st = pUpdObs(hObs, 0, out, BIG);
        CHECK(st == 0, "H19B-13 RIMUpdateInputObserverRegistration(70KB) st=%#lx", (long)st);
        pRemObs(hObs);
    }

    HANDLE hRim = NULL;
    st = pRimReg(0x0004u /* RIM_INPUT_HID */, NULL, 0xFF00u, 0x0001u, NULL, NULL, NULL, 0, &hRim);
    CHECK(st == 0 && hRim != NULL, "RIMRegisterForInput st=%#lx", (long)st);

    if (hDev && hRim) {
        /* 4c. >64 KiB payloads in InjectDeviceInput, InjectGenericHidInput, SetFeatureReportResponse, RIMDeviceIoControl */
        CHECK(pInjDev(hDev, big, BIG), "H19B-13 InjectDeviceInput(70KB) err=%lu", (unsigned long)GetLastError());
        CHECK(pInjHid(hDev, big, BIG), "H19B-13 InjectGenericHidInput(70KB) err=%lu", (unsigned long)GetLastError());
        CHECK(pSetFeat(hDev, big, BIG), "H19B-13 SetFeatureReportResponse(70KB) err=%lu", (unsigned long)GetLastError());

        memset(out, 0, BIG);
        out[0] = 0x42;
        DWORD ret = 0;
        st = pIoctl(hRim, hDev, 0x000B0192u /* IOCTL_HID_GET_FEATURE */, NULL, 0, out, BIG, &ret, 0);
        CHECK(st == 0 && ret == BIG && out[BIG - 1] == 0xA5,
              "H19B-13 RIMDeviceIoControl(GET_FEATURE 70KB) st=%#lx ret=%lu", (long)st, (unsigned long)ret);

        /* Drain the 2 packets from 4c before testing >64 queue depth */
        struct { LONG status; ULONG_PTR info; } iosb = { 0, 0 };
        DWORD dummy_n = 0;
        for (int d = 0; d < 2; d++) pRimRead(hRim, hDev, out, BIG, 0, &dummy_n, &iosb);

        /* 4d. >64 queued RIM packets (old cap 64 dropped oldest 6!) */
        for (DWORD i = 0; i < 70u; i++) {
            BYTE pkt[4];
            memcpy(pkt, &i, 4);
            CHECK(pInjDev(hDev, pkt, 4u), "InjectDeviceInput pkt %lu", (unsigned long)i);
        }
        DWORD first_seq = 0xFFFFFFFFu, last_seq = 0xFFFFFFFFu;
        int got_pkts = 0;
        for (int i = 0; i < 70; i++) {
            DWORD seq = 0xEEEEEEEEu, nread = 0;
            memset(&iosb, 0, sizeof iosb);
            st = pRimRead(hRim, hDev, &seq, sizeof seq, 0, &nread, &iosb);
            if (st == 0 && nread == 4u && iosb.info == 4u) {
                if (got_pkts == 0) first_seq = seq;
                last_seq = seq;
                got_pkts++;
            }
        }
        CHECK(got_pkts == 70 && first_seq == 0u && last_seq == 69u,
              "H19B-13 RIM queue >64: got=%d first=%lu last=%lu", got_pkts, (unsigned long)first_seq, (unsigned long)last_seq);

        /* 4e. >64 distinct feature reports (old cap 64 evicted report ID 1!) */
        for (BYTE rid = 1; rid <= 70; rid++) {
            BYTE rep[4] = { rid, (BYTE)(rid ^ 0x55u), 0x11, 0x22 };
            CHECK(pSetFeat(hDev, rep, sizeof rep), "SetFeatureReportResponse rid=%u", rid);
        }
        BYTE qrep[4] = { 1, 0, 0, 0 };
        ret = 0;
        st = pIoctl(hRim, hDev, 0x000B0192u, NULL, 0, qrep, sizeof qrep, &ret, 0);
        CHECK(st == 0 && ret == 4u && qrep[1] == (BYTE)(1u ^ 0x55u),
              "H19B-13 feature report #1 retained after 70 inserts st=%#lx", (long)st);

        /* 4f. >256 extended device properties & >64 KiB property blob */
        DWORD big_prop_id = 999u;
        memcpy(big, &big_prop_id, 4);
        st = pSetProp(hDev, big, BIG);
        CHECK(st == 0, "H19B-13 RIMSetExtendedDeviceProperty(70KB) st=%#lx", (long)st);

        for (DWORD pid = 1u; pid <= 260u; pid++) {
            TT_EXT_PTR_PROP ep = { pid, pid * 10u + 7u };
            st = pSetProp(hDev, &ep, sizeof ep);
            CHECK(st == 0, "RIMSetExtendedDeviceProperty pid=%lu st=%#lx", (unsigned long)pid, (long)st);
        }
        TT_EXT_PTR_PROP qep = { 1u, 0u };
        CHECK(pGetProp(hDev, &qep) && qep.dwValue == 17u,
              "H19B-13 ext prop #1 retained after 260 inserts val=%lu", (unsigned long)qep.dwValue);
    }

    if (hRim) pRimUnreg(hRim);
    if (hDev) pRemDev(hDev);

    /* 4g. ReportInertia >4096 bytes & InjectMouseInput >1024 events */
    HWND w = CreateWindowExA(0, "STATIC", "i", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (w) {
        CHECK(pRepInertia(w, 1u, 0, big, 5000u),
              "H19B-13 ReportInertia(5000>4096) err=%lu", (unsigned long)GetLastError());
        DestroyWindow(w);
    }
    TT_MOUSEINPUT *mi = (TT_MOUSEINPUT *)calloc(1050, sizeof(*mi));
    if (mi) {
        for (int i = 0; i < 1050; i++) mi[i].dwFlags = MOUSEEVENTF_MOVE;
        CHECK(pInjMouse(mi, 1050u),
              "H19B-13 InjectMouseInput(1050>1024) err=%lu", (unsigned long)GetLastError());
        free(mi);
    }

    free(big);
    free(out);
}

/* -------------------------------------------------------------------------
 * 5. H19B-13: user32_shell_legacy_ext.cpp artificial caps
 * ------------------------------------------------------------------------- */
static void test_h19b13_shell_legacy(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    typedef int  (WINAPI *smb_t)(void *);
    typedef BOOL (WINAPI *swmc_t)(HWND, UINT, DWORD, DWORD);
    typedef BOOL (WINAPI *suoc_t)(HANDLE, DWORD, BOOL, DWORD);

    smb_t  pSmb = (smb_t)(void *)GetProcAddress(u32, "SoftModalMessageBox");
    swmc_t pSwmc = (swmc_t)(void *)GetProcAddress(u32, "SetWindowMessageCapability");
    suoc_t pSuoc = (suoc_t)(void *)GetProcAddress(u32, "SetUserObjectCapability");
    CHECK(pSmb && pSwmc && pSuoc, "shell_legacy exports present");
    if (!pSmb || !pSwmc || !pSuoc) return;

    /* 5a. SoftModalMessageBox with >16 buttons & >32768-char text */
    SetEnvironmentVariableA("TITANIA_MSGBOX", "auto");
    enum { NBTN = 20 };
    int ids[NBTN];
    LPCWSTR txts[NBTN];
    for (int i = 0; i < NBTN; i++) { ids[i] = 1000 + i; txts[i] = L"Btn"; }
    WCHAR *long_txt = (WCHAR *)malloc(35000 * sizeof(WCHAR));
    if (long_txt) {
        for (int i = 0; i < 34000; i++) long_txt[i] = L'M';
        long_txt[34000] = 0;
        TT_MSGBOXDATA mbd;
        memset(&mbd, 0, sizeof mbd);
        mbd.mbp.cbSize = sizeof(mbd.mbp);
        mbd.mbp.lpszText = long_txt;
        mbd.mbp.lpszCaption = L"Cap";
        mbd.mbp.dwStyle = MB_OK;
        mbd.pidButton = ids;
        mbd.ppszButtonText = txts;
        mbd.cButtons = NBTN;
        mbd.DefButton = NBTN - 1;
        int ans = pSmb(&mbd);
        CHECK(ans == 1000 + NBTN - 1,
              "H19B-13 SoftModalMessageBox(20 buttons > 16) ans=%d err=%lu", ans, (unsigned long)GetLastError());
        free(long_txt);
    }

    /* 5b. >64 message caps per window & >256 tracked object caps */
    HWND w = CreateWindowExA(0, "STATIC", "s", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (w) {
        int ok_m = 0;
        for (UINT m = WM_USER + 1; m <= WM_USER + 70; m++) {
            if (pSwmc(w, m, 1u, 0u)) ok_m++;
        }
        CHECK(ok_m == 70, "SetWindowMessageCapability >64 ok=%d", ok_m);
        DestroyWindow(w);
    }
    HANDLE evs[260];
    int ok_o = 0;
    for (int i = 0; i < 260; i++) {
        evs[i] = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (evs[i] && pSuoc(evs[i], 1u, TRUE, 0u)) ok_o++;
    }
    CHECK(ok_o == 260, "SetUserObjectCapability >256 ok=%d", ok_o);
    for (int i = 0; i < 260; i++) if (evs[i]) CloseHandle(evs[i]);
}

/* -------------------------------------------------------------------------
 * 6. H19C-8: crypto.cpp CheckSignatureInFile / SystemFunction035 >32768 path
 * ------------------------------------------------------------------------- */
static void test_h19c8_crypto(void)
{
    HMODULE csp = LoadLibraryA("cryptsp.dll");
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    typedef BOOL (WINAPI *csig_t)(const char *);
    csig_t pCsig = csp ? (csig_t)(void *)GetProcAddress(csp, "CheckSignatureInFile") : NULL;
    csig_t pSf35 = adv ? (csig_t)(void *)GetProcAddress(adv, "SystemFunction035") : NULL;
    CHECK(pCsig && pSf35, "CheckSignatureInFile / SystemFunction035 loaded");
    if (!pCsig || !pSf35) return;

    /* >32768-byte path must NOT be rejected with ERROR_INVALID_PARAMETER (87) */
    const size_t PLEN = 33500u;
    char *lpath = (char *)malloc(PLEN + 1);
    CHECK(lpath != NULL, "malloc lpath");
    if (lpath) {
        memcpy(lpath, "C:\\nonexistent_h19c8\\", 21);
        memset(lpath + 21, 'a', PLEN - 21 - 4);
        memcpy(lpath + PLEN - 4, ".dll", 4);
        lpath[PLEN] = '\0';

        SetLastError(0);
        BOOL r1 = pCsig(lpath);
        DWORD e1 = GetLastError();
        CHECK(!r1 && e1 == ERROR_FILE_NOT_FOUND,
              "H19C-8 CheckSignatureInFile(>32768) r=%d err=%lu (expected ERROR_FILE_NOT_FOUND=2, old cap gave 87)",
              r1, (unsigned long)e1);

        SetLastError(0);
        BOOL r2 = pSf35(lpath);
        DWORD e2 = GetLastError();
        CHECK(!r2 && e2 == ERROR_FILE_NOT_FOUND,
              "H19C-8 SystemFunction035(>32768) r=%d err=%lu", r2, (unsigned long)e2);
        free(lpath);
    }

    /* Unmapped pointer must fail cleanly without crashing */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    if (noacc) {
        SetLastError(0);
        BOOL r3 = pCsig((const char *)noacc);
        CHECK(!r3 && GetLastError() == ERROR_INVALID_PARAMETER,
              "CheckSignatureInFile(noacc) r=%d err=%lu", r3, (unsigned long)GetLastError());
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

/* -------------------------------------------------------------------------
 * 7. H19C-10: msi_product.cpp (>65536 patches) & msi_rollback.cpp (>65536 tree)
 * ------------------------------------------------------------------------- */
static void put_u32le(BYTE *p, DWORD v)
{
    p[0] = (BYTE)(v & 0xFFu);
    p[1] = (BYTE)((v >> 8) & 0xFFu);
    p[2] = (BYTE)((v >> 16) & 0xFFu);
    p[3] = (BYTE)((v >> 24) & 0xFFu);
}

static void test_h19c10_msi(void)
{
    WCHAR tmpdir[MAX_PATH], msi_w[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    wsprintfW(msi_w, L"%sh19_post138b_%lu.msi", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(msi_w);

    MSIHANDLE db = 0;
    UINT r = MsiOpenDatabaseW(msi_w, (LPCWSTR)MSIDBOPEN_CREATE, &db);
    CHECK(r == ERROR_SUCCESS && db != 0, "MsiOpenDatabaseW create r=%u", r);
    if (r == ERROR_SUCCESS && db) {
        MSIHANDLE v = 0;
        if (MsiDatabaseOpenViewW(db, L"CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)", &v) == ERROR_SUCCESS) {
            MsiViewExecute(v, 0);
            MsiCloseHandle(v);
        }
        if (MsiDatabaseOpenViewW(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductCode', '{11111111-2222-3333-4444-555555555555}')", &v) == ERROR_SUCCESS) {
            MsiViewExecute(v, 0);
            MsiCloseHandle(v);
        }
        if (MsiDatabaseOpenViewW(db, L"INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '1.0.0')", &v) == ERROR_SUCCESS) {
            MsiViewExecute(v, 0);
            MsiCloseHandle(v);
        }
        MsiDatabaseCommit(db);
        MsiCloseHandle(db);
    }

    /* 7a. MsiDetermineApplicablePatchesW & A with n = 65537 (> 65536 old cap) */
    const DWORD NP = 65537u;
    MSIPATCHSEQUENCEINFOW *sw = (MSIPATCHSEQUENCEINFOW *)calloc(NP, sizeof(*sw));
    MSIPATCHSEQUENCEINFOA *sa = (MSIPATCHSEQUENCEINFOA *)calloc(NP, sizeof(*sa));
    CHECK(sw && sa, "calloc patch arrays");
    if (sw && sa) {
        for (DWORD i = 0; i < NP; i++) {
            sw[i].szPatchData = L"<xml/>";
            sw[i].ePatchDataType = MSIPATCH_DATATYPE_XMLBLOB;
            sa[i].szPatchData = "<xml/>";
            sa[i].ePatchDataType = MSIPATCH_DATATYPE_XMLBLOB;
        }
        r = MsiDetermineApplicablePatchesW(msi_w, NP, sw);
        CHECK(r == ERROR_SUCCESS && sw[NP - 1].dwOrder == (DWORD)-1 && sw[NP - 1].uStatus != 0,
              "H19C-10 MsiDetermineApplicablePatchesW(65537) r=%u order=%lu st=%u",
              r, (unsigned long)sw[NP - 1].dwOrder, sw[NP - 1].uStatus);

        char msi_a[MAX_PATH];
        WideCharToMultiByte(CP_ACP, 0, msi_w, -1, msi_a, MAX_PATH, NULL, NULL);
        r = MsiDetermineApplicablePatchesA(msi_a, NP, sa);
        CHECK(r == ERROR_SUCCESS && sa[NP - 1].dwOrder == (DWORD)-1 && sa[NP - 1].uStatus != 0,
              "H19C-10 MsiDetermineApplicablePatchesA(65537) r=%u order=%lu st=%u",
              r, (unsigned long)sa[NP - 1].dwOrder, sa[NP - 1].uStatus);

        /* 7b. MsiDeterminePatchSequenceW & A with n = 65537 on unknown product: must return ERROR_UNKNOWN_PRODUCT, not ERROR_INVALID_PARAMETER */
        r = MsiDeterminePatchSequenceW(L"{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}", NULL,
                                       MSIINSTALLCONTEXT_USERUNMANAGED, NP, sw);
        CHECK(r == ERROR_UNKNOWN_PRODUCT,
              "H19C-10 MsiDeterminePatchSequenceW(65537) r=%u (expected ERROR_UNKNOWN_PRODUCT=1605)", r);

        r = MsiDeterminePatchSequenceA("{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}", NULL,
                                       MSIINSTALLCONTEXT_USERUNMANAGED, NP, sa);
        CHECK(r == ERROR_UNKNOWN_PRODUCT,
              "H19C-10 MsiDeterminePatchSequenceA(65537) r=%u (expected ERROR_UNKNOWN_PRODUCT=1605)", r);
    }
    free(sw);
    free(sa);

    /* 7c. msi_rollback.cpp: replay_meta_undo MU_REG_TREE with nv = 65537 (> 65536 & > budget) */
    const WCHAR *RB_KEY = L"Software\\TitaniaH19Rb1440";
    const WCHAR *RB_STALE = L"Software\\TitaniaH19Rb1440\\Stale";
    RegDeleteTreeW(HKEY_CURRENT_USER, RB_KEY);
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, RB_STALE, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0,
          "create stale rollback key");
    if (hk) RegCloseKey(hk);

    /* Build C:\Config.Msi\tt991440\meta-undo with one MU_REG_TREE record having 65537 values (link=1 so write_tree opens once) */
    CreateDirectoryW(L"C:\\Config.Msi", NULL);
    WCHAR rbdir[64];
    wsprintfW(rbdir, L"C:\\Config.Msi\\tt%lu", (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(rbdir, NULL);
    WCHAR rbfile[96];
    wsprintfW(rbfile, L"%s\\meta-undo", rbdir);

    const DWORD NV = 65537u;
    const DWORD kbytes = (DWORD)(wcslen(RB_KEY) * 2u);
    /* payload = r(4) + view(4) + mw(4) + key_len(4) + key(kbytes) + link(1) + nv(4) + NV*(name_len(4)+name(2)+type(4)+dlen(4)+data(4)) + ns(4) */
    const DWORD val_sz = 18u;
    const DWORD plen = 16u + kbytes + 5u + NV * val_sz + 4u;
    const DWORD total = 13u + plen;
    BYTE *buf = (BYTE *)malloc(total);
    CHECK(buf != NULL, "malloc meta-undo");
    if (buf) {
        size_t o = 0;
        put_u32le(buf + o, 0x444E554Du); o += 4; /* "MUND" */
        put_u32le(buf + o, plen); o += 4;
        buf[o++] = 4u; /* MU_REG_TREE */
        put_u32le(buf + o, 0x80000001u); o += 4; /* HKEY_CURRENT_USER */
        put_u32le(buf + o, 0u); o += 4; /* view */
        put_u32le(buf + o, 0u); o += 4; /* mw */
        put_u32le(buf + o, kbytes); o += 4;
        memcpy(buf + o, RB_KEY, kbytes); o += kbytes;
        buf[o++] = 1u; /* link=true so write_tree opens the key once */
        put_u32le(buf + o, NV); o += 4;
        for (DWORD i = 0; i < NV; i++) {
            put_u32le(buf + o, 2u); o += 4;
            buf[o++] = 'v'; buf[o++] = 0;
            put_u32le(buf + o, REG_DWORD); o += 4;
            put_u32le(buf + o, 4u); o += 4;
            put_u32le(buf + o, 0x12345678u); o += 4;
        }
        put_u32le(buf + o, 0u); o += 4; /* ns = 0 */
        put_u32le(buf + o, 0x52444E45u); o += 4; /* "ENDR" */

        HANDLE hf = CreateFileW(rbfile, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW meta-undo");
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(hf, buf, total, &wr, NULL);
            CloseHandle(hf);
        }
        free(buf);

        /* Trigger rb_sweep via MsiInstallProductW on our minimal MSI */
        MsiSetInternalUI(INSTALLUILEVEL_NONE, NULL);
        MsiInstallProductW(msi_w, L"ACTION=INSTALL");

        /* If replay_meta_undo parsed the >65536 tree, reg_delete_tree deleted RB_STALE! */
        HKEY hcheck = NULL;
        LONG sr = RegOpenKeyExW(HKEY_CURRENT_USER, RB_STALE, 0, KEY_READ, &hcheck);
        if (hcheck) RegCloseKey(hcheck);
        CHECK(sr == ERROR_FILE_NOT_FOUND,
              "H19C-10 msi_rollback MU_REG_TREE(nv=65537) stale key open rc=%ld (expected ERROR_FILE_NOT_FOUND=2)",
              (long)sr);
        RegDeleteTreeW(HKEY_CURRENT_USER, RB_KEY);
    }

    DeleteFileW(rbfile);
    RemoveDirectoryW(rbdir);
    DeleteFileW(msi_w);
}

/* -------------------------------------------------------------------------
 * 8. H19C-10: wmi.cpp StdRegProv GetExpandedStringValue >32768 & GetStringValue >1 MiB
 * ------------------------------------------------------------------------- */
static void test_h19c10_wmi(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (long)hr);
    if (FAILED(hr)) return;

    IWbemLocator *loc = NULL;
    IWbemServices *svc = NULL;
    hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(hr == S_OK && loc != NULL, "CoCreateInstance WbemLocator hr=%#lx", (long)hr);
    if (loc) {
        BSTR ns = SysAllocString(L"root\\default");
        hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(ns);
        IWbemLocator_Release(loc);
        CHECK(hr == S_OK && svc != NULL, "ConnectServer root\\default hr=%#lx", (long)hr);
    }
    if (!svc) { CoUninitialize(); return; }

    const WCHAR *SUB = L"Software\\TitaniaH19Wmi1440";
    RegDeleteTreeW(HKEY_CURRENT_USER, SUB);
    HKEY hk = NULL;
    CHECK(RegCreateKeyExW(HKEY_CURRENT_USER, SUB, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == 0, "RegCreateKeyExW");

    /* 8a. GetExpandedStringValue expanding to 40,000 WCHARs (>32768 old cap) */
    WCHAR env_val[4001];
    for (int i = 0; i < 4000; i++) env_val[i] = L'E';
    env_val[4000] = 0;
    CHECK(SetEnvironmentVariableW(L"TT_H19C10_BIG", env_val), "SetEnvironmentVariableW");

    WCHAR raw_exp[256];
    raw_exp[0] = 0;
    for (int i = 0; i < 10; i++) wcscat(raw_exp, L"%TT_H19C10_BIG%"); /* expands to 40,000 'E's */
    if (hk) {
        CHECK(RegSetValueExW(hk, L"BigExp", 0, REG_EXPAND_SZ, (const BYTE *)raw_exp,
                             (DWORD)((wcslen(raw_exp) + 1) * sizeof(WCHAR))) == 0, "RegSetValueExW BigExp");
    }

    /* 8b. GetStringValue on >1 MiB (1,050,000 bytes > 1<<20) REG_SZ */
    const DWORD BIG_CHARS = 530000u; /* 1,060,002 bytes > 1 MiB */
    WCHAR *big_sz = (WCHAR *)malloc((BIG_CHARS + 1) * sizeof(WCHAR));
    if (hk && big_sz) {
        for (DWORD i = 0; i < BIG_CHARS; i++) big_sz[i] = L'S';
        big_sz[BIG_CHARS] = 0;
        CHECK(RegSetValueExW(hk, L"BigSz", 0, REG_SZ, (const BYTE *)big_sz,
                             (BIG_CHARS + 1) * sizeof(WCHAR)) == 0, "RegSetValueExW BigSz");
    }
    free(big_sz);
    if (hk) RegCloseKey(hk);

    IWbemClassObject *cls = NULL;
    BSTR bcls = SysAllocString(L"StdRegProv");
    hr = IWbemServices_GetObject(svc, bcls, 0, NULL, &cls, NULL);
    CHECK(hr == S_OK && cls != NULL, "GetObject StdRegProv hr=%#lx", (long)hr);

    if (cls) {
        /* Call GetExpandedStringValue */
        IWbemClassObject *in_sig = NULL, *args = NULL, *res = NULL;
        if (IWbemClassObject_GetMethod(cls, L"GetExpandedStringValue", 0, &in_sig, NULL) == S_OK && in_sig) {
            if (IWbemClassObject_SpawnInstance(in_sig, 0, &args) == S_OK && args) {
                VARIANT v;
                V_VT(&v) = VT_I4; V_I4(&v) = (LONG)0x80000001u;
                IWbemClassObject_Put(args, L"hDefKey", 0, &v, 0);
                V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(SUB);
                IWbemClassObject_Put(args, L"sSubKeyName", 0, &v, 0); VariantClear(&v);
                V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"BigExp");
                IWbemClassObject_Put(args, L"sValueName", 0, &v, 0); VariantClear(&v);

                BSTR bmeth = SysAllocString(L"GetExpandedStringValue");
                hr = IWbemServices_ExecMethod(svc, bcls, bmeth, 0, NULL, args, &res, NULL);
                SysFreeString(bmeth);
                CHECK(hr == S_OK && res != NULL, "ExecMethod GetExpandedStringValue hr=%#lx", (long)hr);
                if (res) {
                    VARIANT rv, sv;
                    VariantInit(&rv); VariantInit(&sv);
                    IWbemClassObject_Get(res, L"ReturnValue", 0, &rv, NULL, NULL);
                    IWbemClassObject_Get(res, L"sValue", 0, &sv, NULL, NULL);
                    UINT slen = (V_VT(&sv) == VT_BSTR && V_BSTR(&sv)) ? SysStringLen(V_BSTR(&sv)) : 0u;
                    CHECK(V_I4(&rv) == 0 && slen == 40000u && V_BSTR(&sv)[0] == L'E' && V_BSTR(&sv)[39999] == L'E',
                          "H19C-10 StdRegProv::GetExpandedStringValue(>32768) rc=%ld len=%u",
                          (long)V_I4(&rv), slen);
                    VariantClear(&rv); VariantClear(&sv);
                    IWbemClassObject_Release(res);
                }
                IWbemClassObject_Release(args);
            }
            IWbemClassObject_Release(in_sig);
        }

        /* Call GetStringValue for >1 MiB value */
        in_sig = NULL; args = NULL; res = NULL;
        if (IWbemClassObject_GetMethod(cls, L"GetStringValue", 0, &in_sig, NULL) == S_OK && in_sig) {
            if (IWbemClassObject_SpawnInstance(in_sig, 0, &args) == S_OK && args) {
                VARIANT v;
                V_VT(&v) = VT_I4; V_I4(&v) = (LONG)0x80000001u;
                IWbemClassObject_Put(args, L"hDefKey", 0, &v, 0);
                V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(SUB);
                IWbemClassObject_Put(args, L"sSubKeyName", 0, &v, 0); VariantClear(&v);
                V_VT(&v) = VT_BSTR; V_BSTR(&v) = SysAllocString(L"BigSz");
                IWbemClassObject_Put(args, L"sValueName", 0, &v, 0); VariantClear(&v);

                BSTR bmeth = SysAllocString(L"GetStringValue");
                hr = IWbemServices_ExecMethod(svc, bcls, bmeth, 0, NULL, args, &res, NULL);
                SysFreeString(bmeth);
                CHECK(hr == S_OK && res != NULL, "ExecMethod GetStringValue hr=%#lx", (long)hr);
                if (res) {
                    VARIANT rv, sv;
                    VariantInit(&rv); VariantInit(&sv);
                    IWbemClassObject_Get(res, L"ReturnValue", 0, &rv, NULL, NULL);
                    IWbemClassObject_Get(res, L"sValue", 0, &sv, NULL, NULL);
                    UINT slen = (V_VT(&sv) == VT_BSTR && V_BSTR(&sv)) ? SysStringLen(V_BSTR(&sv)) : 0u;
                    CHECK(V_I4(&rv) == 0 && slen == BIG_CHARS && V_BSTR(&sv)[0] == L'S' && V_BSTR(&sv)[BIG_CHARS - 1] == L'S',
                          "H19C-10 StdRegProv::GetStringValue(>1MiB) rc=%ld len=%u",
                          (long)V_I4(&rv), slen);
                    VariantClear(&rv); VariantClear(&sv);
                    IWbemClassObject_Release(res);
                }
                IWbemClassObject_Release(args);
            }
            IWbemClassObject_Release(in_sig);
        }

        IWbemClassObject_Release(cls);
    }

    SysFreeString(bcls);
    RegDeleteTreeW(HKEY_CURRENT_USER, SUB);
    IWbemServices_Release(svc);
    CoUninitialize();
}

int main(void)
{
    test_sib_wmsg();
    test_h19b10_devenum();
    test_h19b13_pointer();
    test_h19b13_rim_inject();
    test_h19b13_shell_legacy();
    test_h19c8_crypto();
    test_h19c10_msi();
    test_h19c10_wmi();

    if (g_fails) {
        fprintf(stderr, "TEST_H19_POST138B_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H19_POST138B_1440 OK\n");
    return 0;
}
