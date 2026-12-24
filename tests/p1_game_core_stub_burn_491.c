/*
 * Topic 491 unit test:
 *  1. P1-2 Audio (100%): midimap!modmCallback, winmm!mmioInstallIOProc16, msacm32!DriverProc
 *  2. P1-3 Input (100%): user32 11 pointer/precision-touchpad exports + cfgmgr32/setupapi CMP/CM upgrades
 *  3. P1-4 Video (100%): avicap32!capGetDriverDescriptionW, msvfw32!StretchDIB & ICMThunk,
 *                        dxva2!UABGetCertificate, strmdll!SelectCrabis & SelectHelper
 *  4. P1-8 Game-Core:    user32!PaintMonitor & RIMEnableMonitorMappingForDevice,
 *                        dwmapi (8 upgraded functions), imm32 (15 upgraded functions),
 *                        advapi32 (CredProfileLoadedEx, I_ScSendTSMessage),
 *                        shell32 (16 upgraded functions)
 *  5. P2-1 Launcher-UI:  msctfp!GetProxyDllInfo, msctf!TF_RunInputCPL, ninput!DefaultInputHandler,
 *                        tiptsf (7 exports), uiautomationcore (3 leak/logging exports),
 *                        explorerframe (EXPLORERFRAME_110/111/134 by name & ordinal),
 *                        msimtf!MsimtfIsWindowFiltered
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static void *g_bad_ptr = NULL;

static LRESULT CALLBACK dummy_io_proc(char *lpmmioinfo, UINT uMsg, LPARAM lParam1, LPARAM lParam2)
{
    (void)lpmmioinfo; (void)uMsg; (void)lParam1; (void)lParam2;
    return 0;
}

static volatile int g_midi_cb_calls = 0;
static UINT g_midi_cb_msg = 0;
static DWORD_PTR g_midi_cb_inst = 0;
static DWORD_PTR g_midi_cb_p1 = 0;
static DWORD_PTR g_midi_cb_p2 = 0;

static void CALLBACK test_midi_cb(HANDLE hmo, UINT wMsg, DWORD_PTR dwInstance, DWORD_PTR dwParam1, DWORD_PTR dwParam2)
{
    (void)hmo;
    g_midi_cb_calls++;
    g_midi_cb_msg = wMsg;
    g_midi_cb_inst = dwInstance;
    g_midi_cb_p1 = dwParam1;
    g_midi_cb_p2 = dwParam2;
}

#pragma pack(push, 1)
typedef struct {
    DWORD dwStreamID;
    UINT  wDeviceID;
} TT_MIDIOPENSTRMID;

typedef struct {
    HANDLE            hMidi;
    DWORD_PTR         dwCallback;
    DWORD_PTR         dwInstance;
    DWORD_PTR         dnDevNode;
    DWORD             cIds;
    TT_MIDIOPENSTRMID rgIds;
} TT_MIDIOPENDESC;
#pragma pack(pop)

static void test_p1_2_audio(void)
{
    HMODULE hMidimap = LoadLibraryA("midimap.dll");
    CHECK(hMidimap != NULL, "LoadLibrary(midimap.dll)");
    if (hMidimap) {
        typedef void (WINAPI *modm_cb_t)(HANDLE, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
        typedef DWORD (WINAPI *mod_msg_t)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
        modm_cb_t pCb = (modm_cb_t)GetProcAddress(hMidimap, "modmCallback");
        mod_msg_t pMod = (mod_msg_t)GetProcAddress(hMidimap, "modMessage");
        CHECK(pCb != NULL && pMod != NULL, "midimap!modmCallback & modMessage resolved");
        if (pCb && pMod) {
            /* Invalid message and unknown instance must be safely ignored */
            pCb(NULL, 0, 0, 0, 0);
            pCb(NULL, 0x3C7 /* MOM_OPEN */, 0xDEADBEEFu, 0, 0);

            /* C1 regression: positive delivery via CALLBACK_FUNCTION (0x30000 -> DCB_FUNCTION=3) */
            TT_MIDIOPENDESC desc;
            memset(&desc, 0, sizeof(desc));
            desc.hMidi = (HANDLE)0x1234;
            desc.dwCallback = (DWORD_PTR)test_midi_cb;
            desc.dwInstance = (DWORD_PTR)0x55AA1234u;
            DWORD_PTR user_id = 0;
            DWORD mr = pMod(0, 3 /* MODM_OPEN */, (DWORD_PTR)&user_id, (DWORD_PTR)&desc, 0x00030000u /* CALLBACK_FUNCTION */);
            CHECK(mr == 0 && user_id != 0, "midimap MODM_OPEN CALLBACK_FUNCTION");
            if (mr == 0 && user_id != 0) {
                g_midi_cb_calls = 0;
                g_midi_cb_msg = 0;
                g_midi_cb_inst = 0;
                g_midi_cb_p1 = 0;
                g_midi_cb_p2 = 0;
                pCb(NULL, 0x3C9 /* MOM_DONE */, user_id, 0x1111u, 0x2222u);
                CHECK(g_midi_cb_calls == 1 && g_midi_cb_msg == 0x3C9u &&
                      g_midi_cb_inst == (DWORD_PTR)0x55AA1234u &&
                      g_midi_cb_p1 == 0x1111u && g_midi_cb_p2 == 0x2222u,
                      "C1: modmCallback delivers CALLBACK_FUNCTION via DriverCallback");
                CHECK(pMod(0, 4 /* MODM_CLOSE */, user_id, 0, 0) == 0, "midimap MODM_CLOSE CALLBACK_FUNCTION");
            }

            /* C1 regression: positive delivery via CALLBACK_EVENT (0x50000 -> DCB_EVENT=5) */
            HANDLE hEv = CreateEventA(NULL, TRUE, FALSE, NULL);
            CHECK(hEv != NULL, "CreateEventA for midimap CALLBACK_EVENT");
            if (hEv) {
                memset(&desc, 0, sizeof(desc));
                desc.hMidi = (HANDLE)0x5678;
                desc.dwCallback = (DWORD_PTR)hEv;
                user_id = 0;
                mr = pMod(0, 3 /* MODM_OPEN */, (DWORD_PTR)&user_id, (DWORD_PTR)&desc, 0x00050000u /* CALLBACK_EVENT */);
                CHECK(mr == 0 && user_id != 0, "midimap MODM_OPEN CALLBACK_EVENT");
                if (mr == 0 && user_id != 0) {
                    ResetEvent(hEv);
                    pCb(NULL, 0x3C9 /* MOM_DONE */, user_id, 0, 0);
                    CHECK(WaitForSingleObject(hEv, 0) == WAIT_OBJECT_0, "C1: modmCallback signals CALLBACK_EVENT");
                    CHECK(pMod(0, 4 /* MODM_CLOSE */, user_id, 0, 0) == 0, "midimap MODM_CLOSE CALLBACK_EVENT");
                }
                CloseHandle(hEv);
            }
        }
    }

    HMODULE hWinmm = LoadLibraryA("winmm.dll");
    CHECK(hWinmm != NULL, "LoadLibrary(winmm.dll)");
    if (hWinmm) {
        typedef void *(WINAPI *mmio16_t)(DWORD, void *, DWORD);
        mmio16_t p16 = (mmio16_t)GetProcAddress(hWinmm, "mmioInstallIOProc16");
        CHECK(p16 != NULL, "winmm!mmioInstallIOProc16 resolved");
        if (p16) {
            DWORD fcc = 0x54534554u; /* 'TEST' */
            CHECK(p16(0, (void *)dummy_io_proc, 0x00010000u) == NULL, "mmioInstallIOProc16 rejects fcc=0");
            CHECK(p16(fcc, g_bad_ptr, 0x00010000u) == NULL, "mmioInstallIOProc16 rejects unreadable proc");
            CHECK(p16(fcc, (void *)dummy_io_proc, 0x80000000u) == NULL, "mmioInstallIOProc16 rejects bad flags");
            void *inst = p16(fcc, (void *)dummy_io_proc, 0x00010000u /* MMIO_INSTALLPROC */);
            CHECK(inst == (void *)dummy_io_proc, "mmioInstallIOProc16 install succeeds");
            void *found = p16(fcc, NULL, 0x00040000u /* MMIO_FINDPROC */);
            CHECK(found == (void *)dummy_io_proc, "mmioInstallIOProc16 find succeeds");
            void *rem = p16(fcc, NULL, 0x00020000u /* MMIO_REMOVEPROC */);
            CHECK(rem == (void *)dummy_io_proc, "mmioInstallIOProc16 remove succeeds");
            CHECK(p16(fcc, NULL, 0x00040000u) == NULL, "mmioInstallIOProc16 removed");
        }
    }

    HMODULE hAcm = LoadLibraryA("msacm32.dll");
    CHECK(hAcm != NULL, "LoadLibrary(msacm32.dll)");
    if (hAcm) {
        typedef LRESULT (WINAPI *drv_proc_t)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
        drv_proc_t pDrv = (drv_proc_t)GetProcAddress(hAcm, "DriverProc");
        CHECK(pDrv != NULL, "msacm32!DriverProc resolved");
        if (pDrv) {
            CHECK(pDrv(0, NULL, 1 /* DRV_LOAD */, 0, 0) == 1, "msacm32 DriverProc DRV_LOAD");
            CHECK(pDrv(0, NULL, 7 /* DRV_QUERYCONFIGURE */, 0, 0) == 0, "msacm32 DriverProc DRV_QUERYCONFIGURE");
            CHECK(pDrv(0, NULL, 8 /* DRV_CONFIGURE */, 0, 0) == 1 /* DRVCNF_OK */, "M1: msacm32 DriverProc DRV_CONFIGURE == DRVCNF_OK(1)");
            CHECK(pDrv(0, NULL, 9 /* DRV_INSTALL */, 0, 0) == 2 /* DRVCNF_RESTART */, "M1: msacm32 DriverProc DRV_INSTALL == DRVCNF_RESTART(2)");
        }
    }
}

/* Exact Windows POINTER_INFO / POINTER_TOUCH_INFO / POINTER_TYPE_INFO layout */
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
    UINT32 pad_;
    TT_POINTER_TOUCH_INFO touchInfo;
} TT_POINTER_TYPE_INFO;

typedef struct {
    DWORD pointerType;
    ULONG maxCount;
    DWORD feedbackMode;
    HMONITOR hMonitor;
    ULONG deviceWidth;
    ULONG deviceHeight;
    DWORD options;
} TT_SYNTH_DEV_PARAMS;

static void test_p1_3_input(HWND hwnd)
{
    HMODULE hUser = GetModuleHandleA("user32.dll");
    CHECK(hUser != NULL, "GetModuleHandle(user32.dll)");

    typedef HANDLE (WINAPI *cspd2_t)(const void *);
    typedef BOOL (WINAPI *isp_t)(HANDLE, const void *, UINT32);
    typedef void (WINAPI *dspd_t)(HANDLE);
    typedef BOOL (WINAPI *gpdis_t)(HANDLE, DWORD *);
    typedef BOOL (WINAPI *gpdo_t)(HANDLE, DWORD *);
    typedef BOOL (WINAPI *gpft_t)(UINT32, UINT32, UINT64 *);
    typedef BOOL (WINAPI *gpti_t)(UINT32, void *);
    typedef BOOL (WINAPI *gptih_t)(UINT32, UINT32 *, void *);
    typedef BOOL (WINAPI *gpftih_t)(UINT32, UINT32 *, UINT32 *, void *);
    typedef BOOL (WINAPI *mit_t)(const void *);
    typedef BOOL (WINAPI *rptpt_t)(DWORD);
    typedef BOOL (WINAPI *rptpw_t)(HWND, DWORD);
    typedef BOOL (WINAPI *iti_t)(UINT32, DWORD);

    cspd2_t pCreate2 = (cspd2_t)GetProcAddress(hUser, "CreateSyntheticPointerDevice2");
    isp_t pInject = (isp_t)GetProcAddress(hUser, "InjectSyntheticPointerInput");
    dspd_t pDestroy = (dspd_t)GetProcAddress(hUser, "DestroySyntheticPointerDevice");
    gpdis_t pInputSpace = (gpdis_t)GetProcAddress(hUser, "GetPointerDeviceInputSpace");
    gpdo_t pOrient = (gpdo_t)GetProcAddress(hUser, "GetPointerDeviceOrientation");
    gpft_t pArrTimes = (gpft_t)GetProcAddress(hUser, "GetPointerFrameArrivalTimes");
    gpft_t pFrmTimes = (gpft_t)GetProcAddress(hUser, "GetPointerFrameTimes");
    gpti_t pPadInfo = (gpti_t)GetProcAddress(hUser, "GetPointerTouchpadInfo");
    gptih_t pPadHist = (gptih_t)GetProcAddress(hUser, "GetPointerTouchpadInfoHistory");
    gptih_t pPadFrame = (gptih_t)GetProcAddress(hUser, "GetPointerFrameTouchpadInfo");
    gpftih_t pPadFrameHist = (gpftih_t)GetProcAddress(hUser, "GetPointerFrameTouchpadInfoHistory");
    mit_t pMit = (mit_t)GetProcAddress(hUser, "MITSynthesizeTouchInput");
    rptpt_t pRegThr = (rptpt_t)GetProcAddress(hUser, "RegisterPrecisionTouchpadThread");
    rptpw_t pRegWnd = (rptpw_t)GetProcAddress(hUser, "RegisterPrecisionTouchpadWindow");
    iti_t pInitTouch = (iti_t)GetProcAddress(hUser, "InitializeTouchInjection");

    CHECK(pInputSpace && pOrient && pArrTimes && pFrmTimes, "user32 device/frame-time exports resolved");
    CHECK(pPadInfo && pPadHist && pPadFrame && pPadFrameHist, "user32 touchpad query exports resolved");
    CHECK(pMit && pRegThr && pRegWnd, "user32 MIT/precision-touchpad exports resolved");

    /* Verify ordinals match Windows spec */
    CHECK(GetProcAddress(hUser, MAKEINTRESOURCEA(1503)) == (FARPROC)pArrTimes, "user32 ordinal 1503");
    {
        FARPROC p2688 = GetProcAddress(hUser, MAKEINTRESOURCEA(2688));
        FARPROC p2689 = GetProcAddress(hUser, MAKEINTRESOURCEA(2689));
        CHECK(p2688 != NULL && p2688 == GetProcAddress(hUser, "RegisterTouchpadCapableThread"), "user32 ordinal 2688");
        CHECK(p2689 != NULL && p2689 == GetProcAddress(hUser, "RegisterTouchpadCapableWindow"), "user32 ordinal 2689");
    }
    CHECK(GetProcAddress(hUser, MAKEINTRESOURCEA(2691)) == (FARPROC)pPadInfo, "user32 ordinal 2691");
    CHECK(GetProcAddress(hUser, MAKEINTRESOURCEA(2692)) == (FARPROC)pPadHist, "user32 ordinal 2692");
    CHECK(GetProcAddress(hUser, MAKEINTRESOURCEA(2693)) == (FARPROC)pPadFrame, "user32 ordinal 2693");
    CHECK(GetProcAddress(hUser, MAKEINTRESOURCEA(2694)) == (FARPROC)pPadFrameHist, "user32 ordinal 2694");

    /* Precision touchpad registration & edge cases */
    if (pRegThr) {
        CHECK(pRegThr(1) == TRUE, "RegisterPrecisionTouchpadThread(1)");
        CHECK(pRegThr(0xFFFF0000u) == FALSE, "RegisterPrecisionTouchpadThread rejects bad flags");
    }
    if (pRegWnd) {
        CHECK(pRegWnd(NULL, 0) == FALSE, "RegisterPrecisionTouchpadWindow rejects NULL");
        CHECK(pRegWnd(hwnd, 1) == TRUE, "RegisterPrecisionTouchpadWindow valid hwnd");
        CHECK(pRegWnd(hwnd, 0x10000u) == FALSE, "RegisterPrecisionTouchpadWindow rejects bad flags");
    }

    /* Create synthetic PT_TOUCHPAD device and inject 2 frames */
    if (pCreate2 && pInject && pDestroy && pInputSpace && pOrient && pPadInfo && pPadHist && pPadFrame && pPadFrameHist && pArrTimes && pFrmTimes) {
        TT_SYNTH_DEV_PARAMS sp;
        memset(&sp, 0, sizeof(sp));
        sp.pointerType = 5; /* PT_TOUCHPAD */
        sp.maxCount = 2;
        sp.feedbackMode = 3; /* POINTER_FEEDBACK_NONE */
        sp.deviceWidth = 10000;
        sp.deviceHeight = 6000;
        sp.options = 1; /* SDCO_PHYSICAL_SIZE */
        HANDLE dev = pCreate2(&sp);
        CHECK(dev != NULL, "CreateSyntheticPointerDevice2(PT_TOUCHPAD)");

        DWORD space = 99, orient = 99;
        CHECK(pInputSpace(dev, &space) == TRUE && space == 0, "GetPointerDeviceInputSpace");
        CHECK(pInputSpace(dev, (DWORD *)g_bad_ptr) == FALSE, "GetPointerDeviceInputSpace rejects bad ptr");
        CHECK(pOrient(dev, &orient) == TRUE && orient == 0, "GetPointerDeviceOrientation");
        CHECK(pOrient(dev, (DWORD *)g_bad_ptr) == FALSE, "GetPointerDeviceOrientation rejects bad ptr");

        TT_POINTER_TYPE_INFO item;
        memset(&item, 0, sizeof(item));
        item.type = 5; /* PT_TOUCHPAD */
        item.touchInfo.pointerInfo.pointerType = 5;
        item.touchInfo.pointerInfo.pointerId = 42;
        item.touchInfo.pointerInfo.pointerFlags = 0x00010007u; /* DOWN | INCONTACT | INRANGE | NEW */
        item.touchInfo.pointerInfo.hwndTarget = hwnd;
        item.touchInfo.pointerInfo.ptPixelLocation.x = 120;
        item.touchInfo.pointerInfo.ptPixelLocation.y = 240;
        item.touchInfo.pointerInfo.PerformanceCount = 123456789ULL;
        CHECK(pInject(dev, &item, 1) == TRUE, "InjectSyntheticPointerInput touchpad frame 1");

        TT_POINTER_TOUCH_INFO out_tp;
        memset(&out_tp, 0, sizeof(out_tp));
        CHECK(pPadInfo(42, &out_tp) == TRUE && out_tp.pointerInfo.pointerId == 42, "GetPointerTouchpadInfo");
        CHECK(pPadInfo(42, g_bad_ptr) == FALSE, "GetPointerTouchpadInfo rejects bad ptr");

        UINT32 cnt = 1;
        memset(&out_tp, 0, sizeof(out_tp));
        CHECK(pPadHist(42, &cnt, &out_tp) == TRUE && cnt == 1, "GetPointerTouchpadInfoHistory");
        cnt = 1;
        memset(&out_tp, 0, sizeof(out_tp));
        CHECK(pPadFrame(42, &cnt, &out_tp) == TRUE && cnt == 1, "GetPointerFrameTouchpadInfo");
        UINT32 ec = 1, pc = 1;
        memset(&out_tp, 0, sizeof(out_tp));
        CHECK(pPadFrameHist(42, &ec, &pc, &out_tp) == TRUE && ec == 1 && pc == 1, "GetPointerFrameTouchpadInfoHistory");

        UINT64 ts = 0;
        CHECK(pArrTimes(42, 1, &ts) == TRUE && ts == 123456789ULL, "GetPointerFrameArrivalTimes");
        CHECK(pArrTimes(42, 1, (UINT64 *)g_bad_ptr) == FALSE, "GetPointerFrameArrivalTimes rejects bad ptr");
        ts = 0;
        CHECK(pFrmTimes(42, 1, &ts) == TRUE && ts == 123456789ULL, "GetPointerFrameTimes");
        CHECK(pFrmTimes(42, 1, (UINT64 *)g_bad_ptr) == FALSE, "GetPointerFrameTimes rejects bad ptr");

        pDestroy(dev);
    }

    if (pMit && pInitTouch) {
        CHECK(pMit(NULL) == FALSE, "MITSynthesizeTouchInput rejects NULL");
        CHECK(pMit(g_bad_ptr) == FALSE, "MITSynthesizeTouchInput rejects bad ptr");
        CHECK(pInitTouch(4, 3) == TRUE, "InitializeTouchInjection");
        TT_POINTER_TOUCH_INFO ti;
        memset(&ti, 0, sizeof(ti));
        ti.pointerInfo.pointerType = 2; /* PT_TOUCH */
        ti.pointerInfo.pointerId = 55;
        ti.pointerInfo.pointerFlags = 0x00010007u;
        ti.pointerInfo.hwndTarget = hwnd;
        CHECK(pMit(&ti) == TRUE, "MITSynthesizeTouchInput valid touch");
    }

    /* cfgmgr32 / setupapi upgrades */
    HMODULE hCfg = LoadLibraryA("cfgmgr32.dll");
    HMODULE hSetup = LoadLibraryA("setupapi.dll");
    CHECK(hCfg != NULL && hSetup != NULL, "LoadLibrary(cfgmgr32/setupapi)");
    if (hCfg) {
        typedef DWORD (WINAPI *cm_restore_t)(DWORD *);
        typedef DWORD (WINAPI *cm_scheme_t)(const GUID *, DWORD *);
        typedef DWORD (WINAPI *cmp_init_t)(ULONG);
        typedef DWORD (WINAPI *cmp_logon_t)(ULONG, DWORD);
        cm_restore_t pRes = (cm_restore_t)GetProcAddress(hCfg, "CM_RestoreAll_DefaultPowerSchemes");
        cm_scheme_t pSetSch = (cm_scheme_t)GetProcAddress(hCfg, "CM_Set_ActiveScheme");
        cm_scheme_t pResSch = (cm_scheme_t)GetProcAddress(hCfg, "CM_Restore_DefaultPowerScheme");
        cmp_init_t pInit = (cmp_init_t)GetProcAddress(hCfg, "CMP_Init_Detection");
        cmp_logon_t pLogon = (cmp_logon_t)GetProcAddress(hCfg, "CMP_Report_LogOn");
        CHECK(pRes && pSetSch && pResSch && pInit && pLogon, "cfgmgr32 CM/CMP exports resolved");
        if (pRes) {
            DWORD err = 0xDEADBEEFu;
            CHECK(pRes(NULL) == ERROR_SUCCESS, "CM_RestoreAll_DefaultPowerSchemes(NULL)");
            CHECK(pRes(&err) == ERROR_SUCCESS && err == ERROR_SUCCESS, "H3: CM_RestoreAll_DefaultPowerSchemes(&err)");
            CHECK(pRes((DWORD *)g_bad_ptr) == ERROR_INVALID_PARAMETER, "H3: CM_RestoreAll_DefaultPowerSchemes rejects unwritable pError");
        }
        if (pSetSch && pResSch) {
            GUID g = { 0x381b4222u, 0xf694u, 0x41f0u, { 0x96u, 0x85u, 0xffu, 0x5bu, 0xb2u, 0x60u, 0xdfu, 0x2eu } };
            DWORD err = 0xCAFEBABEu;
            CHECK(pSetSch(&g, &err) == ERROR_SUCCESS && err == ERROR_SUCCESS, "H3: CM_Set_ActiveScheme writes *pError=ERROR_SUCCESS");
            err = 0xCAFEBABEu;
            CHECK(pResSch(&g, &err) == ERROR_SUCCESS && err == ERROR_SUCCESS, "H3: CM_Restore_DefaultPowerScheme writes *pError=ERROR_SUCCESS");
        }
        if (pInit) {
            CHECK(pInit(0) != 0, "CMP_Init_Detection(0) fails");
            CHECK(pInit(7) == 0, "CMP_Init_Detection(7) succeeds");
        }
        if (pLogon) {
            CHECK(pLogon(0, 100) != 0, "CMP_Report_LogOn(0, 100) fails");
            CHECK(pLogon(7, 0) != 0, "CMP_Report_LogOn(7, 0) fails");
            CHECK(pLogon(7, GetCurrentProcessId()) == 0, "CMP_Report_LogOn valid succeeds");
        }
    }
    if (hSetup) {
        CHECK(GetProcAddress(hSetup, "CMP_Init_Detection") != NULL, "setupapi!CMP_Init_Detection resolved");
        CHECK(GetProcAddress(hSetup, "CMP_Report_LogOn") != NULL, "setupapi!CMP_Report_LogOn resolved");
    }
}

static void test_p1_4_video(void)
{
    HMODULE hAvi = LoadLibraryA("avicap32.dll");
    CHECK(hAvi != NULL, "LoadLibrary(avicap32.dll)");
    if (hAvi) {
        typedef BOOL (WINAPI *cap_desc_w_t)(UINT, LPWSTR, INT, LPWSTR, INT);
        cap_desc_w_t pW = (cap_desc_w_t)GetProcAddress(hAvi, "capGetDriverDescriptionW");
        CHECK(pW != NULL, "avicap32!capGetDriverDescriptionW resolved");
        if (pW) {
            WCHAR n[64] = {0}, v[64] = {0};
            /* Index 99 is out of range and must return FALSE cleanly */
            CHECK(pW(99, n, 64, v, 64) == FALSE, "capGetDriverDescriptionW out of range");
        }
    }

    HMODULE hVfw = LoadLibraryA("msvfw32.dll");
    CHECK(hVfw != NULL, "LoadLibrary(msvfw32.dll)");
    if (hVfw) {
        typedef LRESULT (WINAPI *icm_thunk_t)(DWORD, DWORD, DWORD, DWORD);
        icm_thunk_t pThunk = (icm_thunk_t)GetProcAddress(hVfw, "ICMThunk");
        CHECK(pThunk != NULL, "msvfw32!ICMThunk resolved");
        CHECK(GetProcAddress(hVfw, "StretchDIB") != NULL, "msvfw32!StretchDIB resolved");
        if (pThunk) {
            CHECK(pThunk(0, 0, 0, 0) == -1 /* ICERR_UNSUPPORTED */, "H2: ICMThunk(0,0,0,0) -> UNSUPPORTED");
            CHECK(pThunk(1, 0, 0, 0) == -6 /* ICERR_BADPARAM */, "ICMThunk hic!=0,msg=0 -> BADPARAM");
            CHECK(pThunk(0, 1, 0, 0) == -8 /* ICERR_BADHANDLE */, "ICMThunk hic=0,msg!=0 -> BADHANDLE");
            CHECK(pThunk(1, 1, 0, 0) == -1 /* ICERR_UNSUPPORTED */, "ICMThunk unsupported");
        }
    }

    HMODULE hDxva = LoadLibraryA("dxva2.dll");
    CHECK(hDxva != NULL, "LoadLibrary(dxva2.dll)");
    if (hDxva) {
        typedef HRESULT (WINAPI *uab_t)(HANDLE, DWORD, void *);
        uab_t pUab = (uab_t)GetProcAddress(hDxva, "UABGetCertificate");
        CHECK(pUab != NULL, "dxva2!UABGetCertificate resolved");
        if (pUab) {
            BYTE buf[16];
            memset(buf, 0xAA, sizeof(buf));
            CHECK(pUab(NULL, 0, NULL) == E_INVALIDARG, "UABGetCertificate(NULL,0,NULL) -> E_INVALIDARG");
            CHECK(pUab((HANDLE)1, 16, g_bad_ptr) == E_POINTER, "UABGetCertificate rejects bad ptr");
            HRESULT hr = pUab((HANDLE)1, 16, buf);
            CHECK(FAILED(hr) && buf[0] == 0xAA, "H1: UABGetCertificate preserves caller buffer and returns OPM error");
        }
    }

    HMODULE hStrm = LoadLibraryA("strmdll.dll");
    CHECK(hStrm != NULL, "LoadLibrary(strmdll.dll)");
    if (hStrm) {
        typedef HRESULT (WINAPI *sel_t)(void *, void *);
        sel_t pCrabis = (sel_t)GetProcAddress(hStrm, "SelectCrabis");
        sel_t pHelper = (sel_t)GetProcAddress(hStrm, "SelectHelper");
        CHECK(pCrabis && pHelper, "strmdll SelectCrabis/SelectHelper resolved");
        if (pCrabis && pHelper) {
            void *dummy_in = (void *)0x1234;
            void *out_p = (void *)0x5678;
            CHECK(pCrabis(NULL, NULL) == E_NOTIMPL, "H2: SelectCrabis(NULL,NULL) == E_NOTIMPL");
            CHECK(pHelper(NULL, NULL) == E_NOTIMPL, "H2: SelectHelper(NULL,NULL) == E_NOTIMPL");
            CHECK(pCrabis(&dummy_in, g_bad_ptr) == E_POINTER, "SelectCrabis rejects bad dst");
            CHECK(pCrabis(&dummy_in, &out_p) == E_NOINTERFACE && out_p == (void *)0x5678, "H2: SelectCrabis preserves arg2");
            CHECK(pHelper(&dummy_in, &out_p) == E_NOINTERFACE && out_p == (void *)0x5678, "H2: SelectHelper preserves arg2");
            CHECK(pHelper(g_bad_ptr, &out_p) == E_POINTER, "SelectHelper rejects bad src");
        }
    }
}

static void test_p1_8_game_core(HWND hwnd)
{
    /* user32 PaintMonitor + RIMEnableMonitorMappingForDevice */
    HMODULE hUser = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *pm_t)(HMONITOR, HDC, const RECT *);
    typedef BOOL (WINAPI *rim_t)(HANDLE, HANDLE, HMONITOR);
    pm_t pPm = (pm_t)GetProcAddress(hUser, "PaintMonitor");
    rim_t pRim = (rim_t)GetProcAddress(hUser, "RIMEnableMonitorMappingForDevice");
    CHECK(pPm && pRim, "user32 PaintMonitor & RIMEnableMonitorMappingForDevice resolved");
    if (pPm) {
        HDC hdc = GetDC(hwnd);
        RECT rc = { 0, 0, 16, 16 };
        CHECK(pPm(NULL, NULL, &rc) == FALSE, "PaintMonitor rejects NULL HDC");
        CHECK(pPm(NULL, hdc, (const RECT *)g_bad_ptr) == FALSE, "PaintMonitor rejects bad clip rect");
        CHECK(pPm(NULL, hdc, &rc) == TRUE, "PaintMonitor valid HDC+rect");
        if (hdc) ReleaseDC(hwnd, hdc);
    }
    if (pRim) {
        CHECK(pRim(NULL, NULL, NULL) == FALSE, "RIMEnableMonitorMappingForDevice rejects NULL dev");
        CHECK(pRim((HANDLE)1, (HANDLE)2, NULL) == TRUE, "RIMEnableMonitorMappingForDevice valid");
    }

    /* dwmapi upgraded functions */
    HMODULE hDwm = LoadLibraryA("dwmapi.dll");
    CHECK(hDwm != NULL, "LoadLibrary(dwmapi.dll)");
    if (hDwm) {
        typedef BOOL (WINAPI *ddwp_t)(HWND, UINT, WPARAM, LPARAM, LRESULT *);
        typedef HRESULT (WINAPI *tc_t)(DWORD, BOOL, POINT);
        typedef HRESULT (WINAPI *ttc_t)(DWORD, BOOL, POINT, int);
        typedef HRESULT (WINAPI *bind_t)(HWND, void *, void *);
        typedef HRESULT (WINAPI *unbind_t)(HWND, void *);
        typedef HRESULT (WINAPI *upd_t)(HWND, ULONGLONG, DWORD, HMONITOR, const RECT *);
        typedef HRESULT (WINAPI *fsd_t)(void *);
        typedef HRESULT (WINAPI *flick_t)(DWORD, DWORD, DWORD);

        ddwp_t pDdwp = (ddwp_t)GetProcAddress(hDwm, "DwmDefWindowProc");
        tc_t pTc = (tc_t)GetProcAddress(hDwm, "DwmTetherContact");
        ttc_t pTtc = (ttc_t)GetProcAddress(hDwm, "DwmTetherTextContact");
        bind_t pBind = (bind_t)GetProcAddress(hDwm, "DwmpDxBindSwapChain");
        unbind_t pUnbind = (unbind_t)GetProcAddress(hDwm, "DwmpDxUnbindSwapChain");
        upd_t pUpd = (upd_t)GetProcAddress(hDwm, "DwmpDxUpdateWindowSharedSurface");
        fsd_t pFsd = (fsd_t)GetProcAddress(hDwm, "DwmpFreeSecurityDescriptor");
        flick_t pFlick = (flick_t)GetProcAddress(hDwm, "DwmpRenderFlick");

        LRESULT lr = 99;
        CHECK(pDdwp && pDdwp(hwnd, WM_NCHITTEST, 0, 0, &lr) == FALSE && lr == 0, "DwmDefWindowProc zeroes lr");
        CHECK(pDdwp && pDdwp(hwnd, WM_NCHITTEST, 0, 0, (LRESULT *)g_bad_ptr) == FALSE, "DwmDefWindowProc rejects bad ptr");

        POINT pt = { 10, 20 };
        CHECK(pTc && pTc(0, TRUE, pt) == E_INVALIDARG && pTc(1, TRUE, pt) == S_OK && pTc(1, FALSE, pt) == S_OK, "DwmTetherContact");
        CHECK(pTtc && pTtc(0, TRUE, pt, 1) == E_INVALIDARG && pTtc(1, TRUE, pt, 1) == S_OK, "DwmTetherTextContact");

        void *dummy_sc = (void *)&lr;
        CHECK(pBind && pBind(NULL, dummy_sc, NULL) == E_INVALIDARG && pBind(hwnd, g_bad_ptr, NULL) == E_INVALIDARG, "DwmpDxBindSwapChain invalid");
        CHECK(pBind && pBind(hwnd, dummy_sc, NULL) == S_OK, "DwmpDxBindSwapChain valid");
        CHECK(pUnbind && pUnbind(NULL, dummy_sc) == E_INVALIDARG && pUnbind(hwnd, dummy_sc) == S_OK, "DwmpDxUnbindSwapChain");
        RECT dirty = { 0, 0, 10, 10 };
        HMONITOR hMon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY);
        CHECK(pUpd && pUpd(NULL, 1, 0, hMon, &dirty) == E_INVALIDARG && pUpd(hwnd, 1, 0, hMon, (const RECT *)g_bad_ptr) == E_INVALIDARG, "H4: DwmpDxUpdateWindowSharedSurface invalid");
        CHECK(pUpd && pUpd(hwnd, 1, 0, hMon, &dirty) == S_OK, "H4: DwmpDxUpdateWindowSharedSurface valid HMONITOR + RECT");
        DWORD fake_sd = 1;
        CHECK(pFsd && pFsd(NULL) == E_INVALIDARG && pFsd(g_bad_ptr) == E_INVALIDARG && pFsd(&fake_sd) == S_OK, "DwmpFreeSecurityDescriptor");
        CHECK(pFlick && pFlick(0x10005u, 0, 0) == S_OK && pFlick(1, 0x10000u, 0) == E_INVALIDARG, "L1: DwmpRenderFlick accepts full FLICK_DATA");
    }

    /* imm32 upgraded functions */
    HMODULE hImm = LoadLibraryA("imm32.dll");
    CHECK(hImm != NULL, "LoadLibrary(imm32.dll)");
    if (hImm) {
        typedef LRESULT (WINAPI *sendex_t)(HWND, LPARAM);
        typedef LRESULT (WINAPI *senddef_t)(UINT, WPARAM, LPARAM);
        typedef void *(WINAPI *lockdpi_t)(void *);
        typedef void (WINAPI *unlockdpi_t)(void *);
        typedef BOOL (WINAPI *penaux_t)(HWND, void *);
        typedef DWORD (WINAPI *putmenu_t)(void *);
        typedef BOOL (WINAPI *regcli_t)(void *, HINSTANCE);
        typedef BOOL (WINAPI *setcon_t)(HWND, BOOL);
        typedef LRESULT (WINAPI *sysh_t)(void *, WPARAM, LPARAM);
        typedef BOOL (WINAPI *guidmap_t)(void *);
        typedef LONG (WINAPI *lastwnd_t)(LPARAM);
        typedef LONG (WINAPI *ctfnot_t)(void *, DWORD, DWORD);
        typedef LONG (WINAPI *ctfhkl_t)(void *, DWORD);
        typedef void *(WINAPI *createctx_t)(void);
        typedef BOOL (WINAPI *destroyctx_t)(void *);

        createctx_t pCreate = (createctx_t)GetProcAddress(hImm, "ImmCreateContext");
        destroyctx_t pDestroy = (destroyctx_t)GetProcAddress(hImm, "ImmDestroyContext");
        void *himc = pCreate ? pCreate() : NULL;

        sendex_t pExA = (sendex_t)GetProcAddress(hImm, "ImmSendIMEMessageExA");
        sendex_t pExW = (sendex_t)GetProcAddress(hImm, "ImmSendIMEMessageExW");
        senddef_t pDef = (senddef_t)GetProcAddress(hImm, "ImmSendMessageToActiveDefImeWndW");
        lockdpi_t pLD = (lockdpi_t)GetProcAddress(hImm, "ImmLockImeDpi");
        unlockdpi_t pUD = (unlockdpi_t)GetProcAddress(hImm, "ImmUnlockImeDpi");
        penaux_t pPen = (penaux_t)GetProcAddress(hImm, "ImmPenAuxInput");
        putmenu_t pPut = (putmenu_t)GetProcAddress(hImm, "ImmPutImeMenuItemsIntoMappedFile");
        regcli_t pReg = (regcli_t)GetProcAddress(hImm, "ImmRegisterClient");
        setcon_t pCon = (setcon_t)GetProcAddress(hImm, "ImmSetActiveContextConsoleIME");
        sysh_t pSys = (sysh_t)GetProcAddress(hImm, "ImmSystemHandler");
        guidmap_t pGm = (guidmap_t)GetProcAddress(hImm, "CtfImmIsGuidMapEnable");
        lastwnd_t pLw = (lastwnd_t)GetProcAddress(hImm, "CtfImmLastEnabledWndDestroy");
        ctfnot_t pCn = (ctfnot_t)GetProcAddress(hImm, "CtfImmNotify");
        ctfhkl_t pRem = (ctfhkl_t)GetProcAddress(hImm, "CtfImmSetDefaultRemoteKeyboardLayout");
        ctfhkl_t pTim = (ctfhkl_t)GetProcAddress(hImm, "CtfImmTIMActivate");

        CHECK(pExA && pExA(hwnd, 0) == 0, "ImmSendIMEMessageExA");
        CHECK(pExW && pExW(hwnd, 0) == 0, "ImmSendIMEMessageExW");
        CHECK(pDef && pDef(0, 0, 0) == 0, "ImmSendMessageToActiveDefImeWndW");
        CHECK(pLD && pUD && pLD(NULL) == NULL, "ImmLockImeDpi(NULL)");
        {
            /* M2 regression: verify IMEDPI_ has full readable layout (>= 160 bytes) and unlocks cleanly */
            typedef HKL (WINAPI *inst_ime_t)(LPCWSTR, LPCWSTR);
            inst_ime_t pInstIme = (inst_ime_t)GetProcAddress(hImm, "ImmInstallIMEW");
            if (pInstIme && pLD && pUD) {
                HKL hkl = pInstIme(L"testime491.ime", L"Test IME 491");
                if (hkl) {
                    unsigned char *dpi = (unsigned char *)pLD(hkl);
                    CHECK(dpi != NULL, "M2: ImmLockImeDpi returns non-NULL for installed IME HKL");
                    if (dpi) {
                        volatile unsigned char tail = dpi[159];
                        (void)tail;
                        g_pass++;
                        pUD(dpi);
                    }
                }
            }
        }
        DWORD pen_val = 1;
        CHECK(pPen && pPen(hwnd, g_bad_ptr) == FALSE && pPen(hwnd, &pen_val) == FALSE, "ImmPenAuxInput");
        CHECK(pPut && pPut(himc) == 0, "ImmPutImeMenuItemsIntoMappedFile");
        void *shared = &pen_val;
        CHECK(pReg && pReg(NULL, GetModuleHandleA(NULL)) == FALSE && pReg(g_bad_ptr, GetModuleHandleA(NULL)) == FALSE, "ImmRegisterClient invalid");
        CHECK(pReg && pReg(shared, GetModuleHandleA(NULL)) == TRUE, "ImmRegisterClient valid");
        CHECK(pCon && pCon(NULL, TRUE) == FALSE && pCon(hwnd, TRUE) == TRUE, "ImmSetActiveContextConsoleIME");
        CHECK(pSys && pSys(NULL, 0x1B, 1) == 0 && pSys(himc, 0x1B, 1) == 1, "ImmSystemHandler");
        CHECK(pGm && pGm(himc) == FALSE, "CtfImmIsGuidMapEnable");
        CHECK(pLw && pLw(0) == 0, "CtfImmLastEnabledWndDestroy");
        CHECK(pCn && pCn(NULL, 0, 0) == (LONG)E_INVALIDARG && pCn(himc, 0, 0) == 0, "CtfImmNotify");
        CHECK(pRem && pRem(NULL, 0x10000u) == (LONG)E_INVALIDARG && pRem(NULL, 0) == 0, "CtfImmSetDefaultRemoteKeyboardLayout");
        CHECK(pTim && pTim(NULL, 0x10000u) == (LONG)E_INVALIDARG && pTim(NULL, 0) == 0, "CtfImmTIMActivate");
        {
            /* L3 regression: per-thread TSF disable causes CtfImmTIMActivate to fail */
            typedef BOOL (WINAPI *dtsf_t)(DWORD);
            dtsf_t pDtsf = (dtsf_t)GetProcAddress(hImm, "ImmDisableTextFrameService");
            if (pDtsf && pTim) {
                CHECK(pDtsf(GetCurrentThreadId()) == TRUE, "ImmDisableTextFrameService(current thread)");
                CHECK(pTim(NULL, 0) == (LONG)E_FAIL, "L3: CtfImmTIMActivate respects per-thread TSF disable");
            }
        }
        if (himc && pDestroy) pDestroy(himc);
    }

    /* advapi32 upgraded functions */
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    CHECK(hAdv != NULL, "LoadLibrary(advapi32.dll)");
    if (hAdv) {
        typedef BOOL (WINAPI *cpl_t)(DWORD);
        typedef BOOL (WINAPI *cpl0_t)(void);
        typedef DWORD (WINAPI *ts_t)(DWORD, DWORD, void *, DWORD);
        cpl_t pCpl = (cpl_t)GetProcAddress(hAdv, "CredProfileLoadedEx");
        cpl0_t pCpl0 = (cpl0_t)GetProcAddress(hAdv, "CredProfileLoaded");
        cpl0_t pCpu0 = (cpl0_t)GetProcAddress(hAdv, "CredProfileUnloaded");
        ts_t pTs = (ts_t)GetProcAddress(hAdv, "I_ScSendTSMessage");
        CHECK(pCpl && pCpl(0) == TRUE && pCpl(0x100u) == FALSE, "CredProfileLoadedEx");
        CHECK(pCpu0 && pCpl0 && pCpu0() == TRUE && pCpl0() == TRUE, "M3: CredProfileLoaded succeeds after CredProfileUnloaded");
        DWORD payload = 42;
        CHECK(pTs && pTs(0, 1, &payload, sizeof(payload)) == ERROR_INVALID_PARAMETER, "I_ScSendTSMessage op=0");
        CHECK(pTs && pTs(1, 1, g_bad_ptr, 4) == ERROR_INVALID_PARAMETER, "I_ScSendTSMessage bad ptr");
        CHECK(pTs && pTs(1, 1, &payload, sizeof(payload)) == ERROR_SUCCESS, "I_ScSendTSMessage valid");
    }

    /* shell32 upgraded functions */
    HMODULE hSh = LoadLibraryA("shell32.dll");
    CHECK(hSh != NULL, "LoadLibrary(shell32.dll)");
    if (hSh) {
        typedef void (WINAPI *fil_t)(HANDLE, int);
        typedef int (WINAPI *ovw_t)(LPCWSTR, int);
        typedef int (WINAPI *ova_t)(LPCSTR, int);
        typedef void *(WINAPI *shfimp_t)(HMENU, HWND, UINT, UINT);
        typedef int (WINAPI *pick_t)(HWND, LPWSTR, UINT, int *);
        typedef int (WINAPI *rst_t)(HWND, LPCWSTR, DWORD);
        typedef DWORD (WINAPI *fmt_t)(HWND, UINT, UINT, UINT);
        typedef BOOL (WINAPI *objp_t)(HWND, DWORD, LPCWSTR, LPCWSTR);
        typedef HRESULT (WINAPI *cfcw_t)(HWND, HANDLE, DWORD, DWORD);
        typedef void (WINAPI *openw_t)(HWND, HINSTANCE, LPCWSTR, int);
        typedef void (WINAPI *opena_t)(HWND, HINSTANCE, LPCSTR, int);
        typedef DWORD (WINAPI *shhw_t)(HWND, HINSTANCE, LPCWSTR, int);
        typedef DWORD (WINAPI *shha_t)(HWND, HINSTANCE, LPCSTR, int);

        fil_t pFil = (fil_t)GetProcAddress(hSh, "FreeIconList");
        ovw_t pOvw = (ovw_t)GetProcAddress(hSh, "SHGetIconOverlayIndexW");
        ova_t pOva = (ova_t)GetProcAddress(hSh, "SHGetIconOverlayIndexA");
        shfimp_t pShf = (shfimp_t)GetProcAddress(hSh, "SHFind_InitMenuPopup");
        pick_t pPick = (pick_t)GetProcAddress(hSh, "PickIconDlg");
        rst_t pRst = (rst_t)GetProcAddress(hSh, "RestartDialog");
        fmt_t pFmt = (fmt_t)GetProcAddress(hSh, "SHFormatDrive");
        objp_t pObj = (objp_t)GetProcAddress(hSh, "SHObjectProperties");
        cfcw_t pCfc = (cfcw_t)GetProcAddress(hSh, "Control_FillCache_RunDLL");
        cfcw_t pCfcA = (cfcw_t)GetProcAddress(hSh, "Control_FillCache_RunDLLA");
        cfcw_t pCfcW = (cfcw_t)GetProcAddress(hSh, "Control_FillCache_RunDLLW");
        openw_t pOpenW = (openw_t)GetProcAddress(hSh, "OpenAs_RunDLLW");
        opena_t pOpenA = (opena_t)GetProcAddress(hSh, "OpenAs_RunDLLA");
        shhw_t pShhW = (shhw_t)GetProcAddress(hSh, "SHHelpShortcuts_RunDLLW");
        shha_t pShhA = (shha_t)GetProcAddress(hSh, "SHHelpShortcuts_RunDLLA");
        shha_t pShh = (shha_t)GetProcAddress(hSh, "SHHelpShortcuts_RunDLL");

        if (pFil) { pFil(NULL, 0); g_pass++; }
        CHECK(pOvw && pOvw(NULL, 0x0FFFFFFE) == 2 && pOvw((LPCWSTR)g_bad_ptr, 0) == -1, "SHGetIconOverlayIndexW");
        CHECK(pOva && pOva(NULL, 0x0FFFFFFF) == 1 && pOva((LPCSTR)g_bad_ptr, 0) == -1, "SHGetIconOverlayIndexA");
        CHECK(pShf && pShf(NULL, hwnd, 1, 10) == NULL, "SHFind_InitMenuPopup(NULL)");

        WCHAR icon_buf[64] = L"shell32.dll";
        int idx = 0;
        CHECK(pPick && pPick(hwnd, (LPWSTR)g_bad_ptr, 64, &idx) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "PickIconDlg bad path");
        CHECK(pPick && pPick(hwnd, icon_buf, 64, &idx) == 0 && GetLastError() == ERROR_CANCELLED, "PickIconDlg cancelled");

        CHECK(pRst && pRst(hwnd, (LPCWSTR)g_bad_ptr, 0) == 0, "RestartDialog bad prompt");
        CHECK(pRst && pRst(hwnd, L"Test", 0) == IDNO, "RestartDialog returns IDNO");

        CHECK(pFmt && pFmt(hwnd, 99, 0xFFFF, 0) == 0xFFFFFFFFu && pFmt(hwnd, 2, 0xFFFF, 0) == 0xFFFFFFFDu, "SHFormatDrive");

        CHECK(pObj && pObj(hwnd, 99, L"C:\\", NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "SHObjectProperties bad type");
        CHECK(pObj && pObj(hwnd, 2, (LPCWSTR)g_bad_ptr, NULL) == FALSE && GetLastError() == ERROR_INVALID_PARAMETER, "SHObjectProperties bad ptr");
        CHECK(pObj && pObj(hwnd, 2, L"C:\\Windows", NULL) == FALSE && GetLastError() == ERROR_NOT_SUPPORTED, "SHObjectProperties valid");

        CHECK(pCfc && pCfc(hwnd, NULL, 0, 0) == S_OK && pCfcA && pCfcA(hwnd, NULL, 0, 0) == S_OK && pCfcW && pCfcW(hwnd, NULL, 0, 0) == S_OK, "Control_FillCache_RunDLL*");
        if (pOpenW && pOpenA) {
            pOpenW(hwnd, NULL, (LPCWSTR)g_bad_ptr, SW_SHOW);
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "OpenAs_RunDLLW bad ptr");
            pOpenA(hwnd, NULL, (LPCSTR)g_bad_ptr, SW_SHOW);
            CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "OpenAs_RunDLLA bad ptr");
        }
        CHECK(pShhW && pShhW(hwnd, NULL, (LPCWSTR)g_bad_ptr, 0) == ERROR_INVALID_PARAMETER && pShhW(hwnd, NULL, L"AddPrinter", 0) == 0, "SHHelpShortcuts_RunDLLW");
        CHECK(pShhA && pShhA(hwnd, NULL, "FontsFolder", 0) == 0 && pShh && pShh(hwnd, NULL, "FontsFolder", 0) == 0, "SHHelpShortcuts_RunDLLA/base");
    }
}

static void test_p2_1_launcher_ui(HWND hwnd)
{
    /* msctfp!GetProxyDllInfo */
    HMODULE hMsctfp = LoadLibraryA("msctfp.dll");
    CHECK(hMsctfp != NULL, "LoadLibrary(msctfp.dll)");
    if (hMsctfp) {
        typedef void (WINAPI *gpdi_t)(const void ***, const GUID **);
        gpdi_t pGpdi = (gpdi_t)GetProcAddress(hMsctfp, "GetProxyDllInfo");
        CHECK(pGpdi != NULL, "msctfp!GetProxyDllInfo resolved");
        if (pGpdi) {
            const void **proxy_list = NULL;
            const GUID *clsid = NULL;
            pGpdi(&proxy_list, &clsid);
            CHECK(proxy_list != NULL && clsid != NULL, "msctfp!GetProxyDllInfo outputs valid pointers");
            pGpdi((const void ***)g_bad_ptr, (const GUID **)g_bad_ptr);
            g_pass++;
        }
    }

    /* msctf!TF_RunInputCPL */
    HMODULE hMsctf = LoadLibraryA("msctf.dll");
    CHECK(hMsctf != NULL, "LoadLibrary(msctf.dll)");
    if (hMsctf) {
        typedef HRESULT (WINAPI *runcpl_t)(void);
        runcpl_t pCpl = (runcpl_t)GetProcAddress(hMsctf, "TF_RunInputCPL");
        CHECK(pCpl && pCpl() == S_OK, "msctf!TF_RunInputCPL");
    }

    /* ninput!DefaultInputHandler (name + ordinal 1) */
    HMODULE hNinput = LoadLibraryA("ninput.dll");
    CHECK(hNinput != NULL, "LoadLibrary(ninput.dll)");
    if (hNinput) {
        typedef LRESULT (WINAPI *dih_t)(HWND, UINT, WPARAM, LPARAM);
        dih_t pDih = (dih_t)GetProcAddress(hNinput, "DefaultInputHandler");
        CHECK(pDih != NULL, "ninput!DefaultInputHandler resolved");
        CHECK(GetProcAddress(hNinput, MAKEINTRESOURCEA(1)) == (FARPROC)pDih, "ninput ordinal 1");
        if (pDih) {
            CHECK(pDih(NULL, WM_NULL, 0, 0) == 0, "DefaultInputHandler(NULL)");
            CHECK(pDih(hwnd, WM_NULL, 0, 0) == 0, "DefaultInputHandler(hwnd)");
        }
    }

    /* tiptsf (7 exports) */
    HMODULE hTip = LoadLibraryA("tiptsf.dll");
    CHECK(hTip != NULL, "LoadLibrary(tiptsf.dll)");
    if (hTip) {
        typedef HRESULT (WINAPI *adv_t)(HWND, DWORD);
        typedef HRESULT (WINAPI *unadv_t)(HWND);
        typedef HRESULT (WINAPI *trk_t)(void);
        typedef void (WINAPI *pce_t)(HANDLE, DWORD, HWND, LONG, LONG, DWORD, DWORD);
        typedef HRESULT (WINAPI *pcce_t)(HWND, DWORD, LONG, LONG);
        typedef LRESULT (WINAPI *rmwp_t)(HWND, UINT, WPARAM, LPARAM);

        adv_t pAdv = (adv_t)GetProcAddress(hTip, "AdviseHook");
        unadv_t pUnadv = (unadv_t)GetProcAddress(hTip, "UnadviseHook");
        trk_t pStart = (trk_t)GetProcAddress(hTip, "StartCaretTracking");
        trk_t pEnd = (trk_t)GetProcAddress(hTip, "EndCaretTracking");
        pce_t pPce = (pce_t)GetProcAddress(hTip, "ProcessCaretEvents");
        pcce_t pPcce = (pcce_t)GetProcAddress(hTip, "ProcessCiceroCaretEvent");
        rmwp_t pRm = (rmwp_t)GetProcAddress(hTip, "RestrictedModeMsgWndProc");

        CHECK(pAdv && pUnadv && pStart && pEnd && pPce && pPcce && pRm, "tiptsf all 7 exports resolved");
        if (pAdv && pUnadv && pStart && pEnd && pPce && pPcce && pRm) {
            CHECK(pAdv(NULL, 0) == E_INVALIDARG && pAdv(hwnd, 0) == S_OK, "tiptsf AdviseHook");
            CHECK(pStart() == S_OK, "tiptsf StartCaretTracking");
            pPce(NULL, 0x800B /* EVENT_OBJECT_LOCATIONCHANGE */, hwnd, -8, 0, GetCurrentThreadId(), 0);
            CHECK(pPcce(NULL, 1, 0, 0) == E_INVALIDARG && pPcce(hwnd, 0x800B, -8, 0) == S_OK, "tiptsf ProcessCiceroCaretEvent");
            CHECK(pEnd() == S_OK, "tiptsf EndCaretTracking");
            CHECK(pUnadv(NULL) == E_INVALIDARG && pUnadv(hwnd) == S_OK, "tiptsf UnadviseHook");
            CHECK(pRm(hwnd, WM_NULL, 0, 0) == 0, "tiptsf RestrictedModeMsgWndProc");
        }
    }

    /* uiautomationcore (3 leak/logging exports) */
    HMODULE hUia = LoadLibraryA("uiautomationcore.dll");
    CHECK(hUia != NULL, "LoadLibrary(uiautomationcore.dll)");
    if (hUia) {
        typedef void (WINAPI *ign_t)(void);
        typedef BOOL (WINAPI *chk_t)(void);
        typedef HRESULT (WINAPI *upd_t)(void *);
        ign_t pIgn = (ign_t)GetProcAddress(hUia, "IgnoreLeaksInCurrentlyTrackedMemory");
        chk_t pChk = (chk_t)GetProcAddress(hUia, "PostTestCheckForLeaks");
        upd_t pUpd = (upd_t)GetProcAddress(hUia, "UpdateErrorLoggingCallback");
        CHECK(pIgn && pChk && pUpd, "uiautomationcore leak/logging exports resolved");
        if (pIgn && pChk && pUpd) {
            pIgn();
            CHECK(pChk() == TRUE, "PostTestCheckForLeaks clean");
            CHECK(pUpd(g_bad_ptr) == E_INVALIDARG, "UpdateErrorLoggingCallback rejects bad ptr");
            CHECK(pUpd((void *)dummy_io_proc) == S_OK && pUpd(NULL) == S_OK, "UpdateErrorLoggingCallback set/clear");
        }
    }

    /* explorerframe (EXPLORERFRAME_110/111/134 by name & ordinal) */
    HMODULE hEf = LoadLibraryA("explorerframe.dll");
    CHECK(hEf != NULL, "LoadLibrary(explorerframe.dll)");
    if (hEf) {
        typedef HRESULT (WINAPI *ef110_t)(HWND, void *, DWORD);
        typedef HRESULT (WINAPI *ef111_t)(void *, const GUID *, void **);
        typedef HRESULT (WINAPI *ef134_t)(HWND, DWORD, void *);
        ef110_t p110 = (ef110_t)GetProcAddress(hEf, "EXPLORERFRAME_110");
        ef111_t p111 = (ef111_t)GetProcAddress(hEf, "EXPLORERFRAME_111");
        ef134_t p134 = (ef134_t)GetProcAddress(hEf, "EXPLORERFRAME_134");
        CHECK(p110 && p111 && p134, "explorerframe 110/111/134 resolved by name");
        CHECK(GetProcAddress(hEf, MAKEINTRESOURCEA(110)) == (FARPROC)p110, "explorerframe ordinal 110");
        CHECK(GetProcAddress(hEf, MAKEINTRESOURCEA(111)) == (FARPROC)p111, "explorerframe ordinal 111");
        CHECK(GetProcAddress(hEf, MAKEINTRESOURCEA(134)) == (FARPROC)p134, "explorerframe ordinal 134");
        if (p110 && p111 && p134) {
            CHECK(p110(hwnd, g_bad_ptr, 0) == E_POINTER && p110(NULL, NULL, 0) == E_INVALIDARG && p110(hwnd, NULL, 0) == S_FALSE, "EXPLORERFRAME_110");
            GUID iid = {0};
            void *out_p = (void *)1;
            CHECK(p111(hwnd, &iid, (void **)g_bad_ptr) == E_POINTER, "EXPLORERFRAME_111 bad arg3");
            CHECK(p111(hwnd, &iid, &out_p) == E_NOINTERFACE && out_p == (void *)1, "L2: EXPLORERFRAME_111 preserves arg3");
            DWORD out_d = 99;
            CHECK(p134(hwnd, 0, g_bad_ptr) == E_POINTER && p134(hwnd, 0, &out_d) == S_FALSE && out_d == 99, "L2: EXPLORERFRAME_134 preserves arg3");
        }
    }

    /* msimtf!MsimtfIsWindowFiltered */
    HMODULE hMsimtf = LoadLibraryA("msimtf.dll");
    CHECK(hMsimtf != NULL, "LoadLibrary(msimtf.dll)");
    if (hMsimtf) {
        typedef BOOL (WINAPI *filt_t)(HWND);
        filt_t pFilt = (filt_t)GetProcAddress(hMsimtf, "MsimtfIsWindowFiltered");
        CHECK(pFilt && pFilt(NULL) == FALSE && pFilt(hwnd) == FALSE, "MsimtfIsWindowFiltered");
    }
}

int main(void)
{
    g_bad_ptr = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    CHECK(g_bad_ptr != NULL, "VirtualAlloc PAGE_NOACCESS guard page");

    HWND hwnd = CreateWindowExA(0, "STATIC", "test491", WS_OVERLAPPEDWINDOW,
                                0, 0, 200, 150, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hwnd != NULL, "CreateWindowExA test window");

    test_p1_2_audio();
    test_p1_3_input(hwnd);
    test_p1_4_video();
    test_p1_8_game_core(hwnd);
    test_p2_1_launcher_ui(hwnd);

    if (hwnd) DestroyWindow(hwnd);
    if (g_bad_ptr) VirtualFree(g_bad_ptr, 0, MEM_RELEASE);

    printf("p1_game_core_stub_burn_491: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("P1_GAME_CORE_STUB_BURN_491 OK\n");
        return 0;
    }
    return 1;
}
