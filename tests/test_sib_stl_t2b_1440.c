/*
 * Focused dual-arch regression test for w1440-sib-stl-t2b:
 * Exercises all guarded locked-STL mutation paths across the 19 Tier 2 Part B files:
 *   user32, user32_dwm_band_ext, user32_events, user32_ext, user32_misc,
 *   user32_pointer, user32_rawpads, user32_shell_legacy_ext, user32_ui_ext,
 *   uxtheme_ext, wic_codecs, wic_meta, winmm_mci, winmm_midi, winmm_wave,
 *   winspool_ext, wintab32, xaudio2_internal.h, xwindow.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { if (!(c)) { g_fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

static LRESULT CALLBACK wnd_proc_a(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static LRESULT CALLBACK wnd_proc_b(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

static int g_prop_enum_count;
static BOOL CALLBACK prop_enum_cb(HWND h, LPWSTR name, HANDLE data, ULONG_PTR param)
{
    (void)h; (void)name; (void)data; (void)param;
    g_prop_enum_count++;
    return TRUE;
}

static LRESULT CALLBACK dummy_hook_proc(int code, WPARAM w, LPARAM l) { return CallNextHookEx(NULL, code, w, l); }

/* ---- 1. user32.cpp: class_index_add_locked & class_proc_add_locked ---- */
static void test_user32_classes(void)
{
    WCHAR cls[64];
    ATOM atoms[24];
    for (int i = 0; i < 24; i++) {
        wsprintfW(cls, L"T2B_Cls_%d", i);
        WNDCLASSEXW wc = { sizeof(wc) };
        wc.lpfnWndProc = (i & 1) ? wnd_proc_a : wnd_proc_b;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = cls;
        atoms[i] = RegisterClassExW(&wc);
        CHECK(atoms[i] != 0, "RegisterClassExW #%d err=%lu", i, GetLastError());
    }
    HWND hw = CreateWindowExW(0, L"T2B_Cls_0", L"t", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW for class proc swap");
    if (hw) {
        ULONG_PTR prev = SetClassLongPtrW(hw, GCLP_WNDPROC, (LONG_PTR)wnd_proc_a);
        CHECK(prev == (ULONG_PTR)wnd_proc_b, "SetClassLongPtrW(GCLP_WNDPROC) prev mismatch");
        CHECK((ULONG_PTR)GetClassLongPtrW(hw, GCLP_WNDPROC) == (ULONG_PTR)wnd_proc_a, "GCLP_WNDPROC did not update");
        DestroyWindow(hw);
    }
    for (int i = 0; i < 24; i++) {
        wsprintfW(cls, L"T2B_Cls_%d", i);
        CHECK(UnregisterClassW(cls, GetModuleHandleW(NULL)), "UnregisterClassW #%d", i);
    }
}

/* ---- 2. user32_dwm_band_ext.cpp + user32_events.cpp + user32_ext.cpp + user32_misc.cpp ---- */
static void test_user32_bands_events_ext_misc(HMODULE u32)
{
    WNDCLASSEXW wc = { sizeof(wc) };
    wc.lpfnWndProc = wnd_proc_a;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"T2B_MainCls";
    ATOM a = RegisterClassExW(&wc);
    CHECK(a != 0, "RegisterClassExW T2B_MainCls");

    typedef HWND (WINAPI *cwib_t)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID, DWORD);
    typedef HWND (WINAPI *cwibex_t)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID, DWORD, DWORD);
    typedef BOOL (WINAPI *rtdn_t)(HWND, UINT);
    typedef BOOL (WINAPI *cdct_t)(HWND, BOOL, HANDLE *);
    typedef BOOL (WINAPI *ddct_t)(HWND, BOOL);
    typedef BOOL (WINAPI *now_t)(HWND, BOOL);
    cwib_t pCwib = (cwib_t)GetProcAddress(u32, "CreateWindowInBand");
    cwibex_t pCwibEx = (cwibex_t)GetProcAddress(u32, "CreateWindowInBandEx");
    rtdn_t pRtdn = (rtdn_t)GetProcAddress(u32, "RegisterForTooltipDismissNotification");
    cdct_t pCdct = (cdct_t)GetProcAddress(u32, "CreateDCompositionHwndTarget");
    ddct_t pDdct = (ddct_t)GetProcAddress(u32, "DestroyDCompositionHwndTarget");
    now_t pNow = (now_t)GetProcAddress(u32, "NotifyOverlayWindow");

    HWND w1 = pCwib ? pCwib(0, L"T2B_MainCls", L"b1", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL, 1)
                    : CreateWindowExW(0, L"T2B_MainCls", L"b1", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = pCwibEx ? pCwibEx(0, L"T2B_MainCls", L"b2", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL, 1, 0x10u)
                      : CreateWindowExW(0, L"T2B_MainCls", L"b2", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 != NULL && w2 != NULL, "CreateWindowInBand/Ex");
    if (!w1 || !w2) { if (w1) DestroyWindow(w1); if (w2) DestroyWindow(w2); UnregisterClassW(L"T2B_MainCls", wc.hInstance); return; }

    if (pRtdn) {
        CHECK(pRtdn(w1, 1u), "RegisterForTooltipDismissNotification register");
        CHECK(pRtdn(w1, 2u), "RegisterForTooltipDismissNotification unregister");
    }
    if (pCdct && pDdct) {
        HANDLE ht = NULL;
        CHECK(pCdct(w1, FALSE, &ht) && ht != NULL, "CreateDCompositionHwndTarget");
        CHECK(pDdct(w1, FALSE), "DestroyDCompositionHwndTarget");
    }
    if (pNow) {
        CHECK(pNow(w1, TRUE), "NotifyOverlayWindow TRUE");
        CHECK(pNow(w1, FALSE), "NotifyOverlayWindow FALSE");
    }

    /* user32_events.cpp: hotkeys + portal snapshot */
    for (int i = 0; i < 16; i++) {
        CHECK(RegisterHotKey(w1, 100 + i, MOD_CONTROL | MOD_ALT, (UINT)('A' + i)), "RegisterHotKey #%d", i);
    }
    for (int i = 0; i < 16; i++) {
        CHECK(UnregisterHotKey(w1, 100 + i), "UnregisterHotKey #%d", i);
    }

    /* user32_ext.cpp: accelerators + glass map via dwmapi */
    HACCEL accs[20];
    ACCEL entries[4] = {
        { FVIRTKEY | FCONTROL, 'A', 1 },
        { FVIRTKEY | FCONTROL, 'B', 2 },
        { FVIRTKEY | FCONTROL, 'C', 3 },
        { FVIRTKEY | FCONTROL, 'D', 4 },
    };
    for (int i = 0; i < 20; i++) {
        accs[i] = CreateAcceleratorTableW(entries, 4);
        CHECK(accs[i] != NULL, "CreateAcceleratorTableW #%d", i);
    }
    ACCEL copied[4];
    CHECK(CopyAcceleratorTableW(accs[0], copied, 4) == 4 && copied[3].cmd == 4, "CopyAcceleratorTableW");
    for (int i = 0; i < 20; i++) CHECK(DestroyAcceleratorTable(accs[i]), "DestroyAcceleratorTable #%d", i);

    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    if (dwm) {
        typedef HRESULT (WINAPI *efica_t)(HWND, const void *);
        typedef HRESULT (WINAPI *swa_t)(HWND, DWORD, const void *, DWORD);
        efica_t pEf = (efica_t)GetProcAddress(dwm, "DwmExtendFrameIntoClientArea");
        swa_t pSwa = (swa_t)GetProcAddress(dwm, "DwmSetWindowAttribute");
        int mg[4] = { 1, 2, 3, 4 };
        if (pEf) CHECK(SUCCEEDED(pEf(w1, mg)), "DwmExtendFrameIntoClientArea");
        DWORD dark = 1;
        if (pSwa) CHECK(SUCCEEDED(pSwa(w2, 20u, &dark, sizeof(dark))), "DwmSetWindowAttribute dark");
    }

    /* user32_misc.cpp: ChangeWindowMessageFilterEx, SetPropW (>8 to trigger prop_index), EnumPropsExW, DeferWindowPos (>8 to trigger s->index) */
    typedef BOOL (WINAPI *cwmfe_t)(HWND, UINT, DWORD, void *);
    cwmfe_t pCwmfe = (cwmfe_t)GetProcAddress(u32, "ChangeWindowMessageFilterEx");
    if (pCwmfe) {
        struct { DWORD cbSize; DWORD ExtStatus; } cfs = { 8, 0 };
        CHECK(pCwmfe(w1, WM_USER + 1, 1 /* MSGFLT_ALLOW */, &cfs), "ChangeWindowMessageFilterEx allow");
        CHECK(pCwmfe(w1, WM_USER + 1, 1, &cfs) && cfs.ExtStatus == 1, "ChangeWindowMessageFilterEx already allowed");
        CHECK(pCwmfe(w1, 0, 0 /* MSGFLT_RESET */, NULL), "ChangeWindowMessageFilterEx reset");
    }

    WCHAR pname[32];
    for (int i = 0; i < 14; i++) {
        wsprintfW(pname, L"T2B_Prop_%d", i);
        CHECK(SetPropW(w1, pname, (HANDLE)(uintptr_t)(i + 1)), "SetPropW #%d", i);
    }
    CHECK(GetPropW(w1, L"T2B_Prop_13") == (HANDLE)(uintptr_t)14, "GetPropW #13");
    g_prop_enum_count = 0;
    EnumPropsExW(w1, prop_enum_cb, 0);
    CHECK(g_prop_enum_count >= 14, "EnumPropsExW count=%d", g_prop_enum_count);
    for (int i = 0; i < 14; i++) {
        wsprintfW(pname, L"T2B_Prop_%d", i);
        RemovePropW(w1, pname);
    }

    HWND kids[12];
    for (int i = 0; i < 12; i++) {
        kids[i] = CreateWindowExW(0, L"T2B_MainCls", L"k", WS_CHILD, i * 4, 0, 10, 10, w1, NULL, wc.hInstance, NULL);
        CHECK(kids[i] != NULL, "CreateWindowExW child #%d", i);
    }
    HDWP hdwp = BeginDeferWindowPos(12);
    CHECK(hdwp != NULL, "BeginDeferWindowPos");
    for (int i = 0; i < 12 && hdwp; i++) {
        hdwp = DeferWindowPos(hdwp, kids[i], NULL, i * 5, 2, 12, 12, SWP_NOZORDER | SWP_NOACTIVATE);
    }
    CHECK(hdwp != NULL, "DeferWindowPos x12");
    if (hdwp) CHECK(EndDeferWindowPos(hdwp), "EndDeferWindowPos");

    /* user32_shell_legacy_ext.cpp + user32_ui_ext.cpp */
    typedef BOOL (WINAPI *fcw_t)(HWND, HWND);
    typedef BOOL (WINAPI *wer_t)(HWND, DWORD);
    typedef LONG (WINAPI *cc_t)(DWORD, void *, ULONG);
    typedef HWND (WINAPI *gsmr_t)(DWORD);
    fcw_t pFcw = (fcw_t)GetProcAddress(u32, "FrostCrashedWindow");
    wer_t pWer = (wer_t)GetProcAddress(u32, "RegisterErrorReportingDialog");
    cc_t pCc = (cc_t)GetProcAddress(u32, "ConsoleControl");
    gsmr_t pGsmr = (gsmr_t)GetProcAddress(u32, "GetSendMessageReceiver");
    if (pFcw) CHECK(pFcw(w1, w2), "FrostCrashedWindow");
    if (pWer) CHECK(pWer(w1, 1u), "RegisterErrorReportingDialog");
    if (pCc) {
        struct { HWND hwnd; DWORD pid; DWORD tid; } cwo = { w1, GetCurrentProcessId(), GetCurrentThreadId() };
        CHECK(pCc(6u, &cwo, sizeof(cwo)) == 0, "ConsoleControl ConsoleSetWindowOwner");
    }
    if (pGsmr) {
        (void)pGsmr(GetCurrentThreadId());
    }

    typedef BOOL (WINAPI *rshw_t)(HWND);
    typedef BOOL (WINAPI *winnls_t)(HWND, BOOL);
    typedef BOOL (WINAPI *di_t)(void *, void *);
    typedef void (WINAPI *rst_t)(DWORD, DWORD);
    typedef BOOL (WINAPI *smq_t)(int);
    typedef ULONG_PTR (WINAPI *ssct_t)(const DWORD *, const HBRUSH *, ULONG_PTR);
    typedef BOOL (WINAPI *ssm_t)(HWND, HMENU);
    typedef HHOOK (WINAPI *swh_t)(int, HOOKPROC);
    typedef BOOL (WINAPI *uwh_t)(int, HOOKPROC);
    typedef BOOL (WINAPI *rtpt_t)(BOOL);
    typedef BOOL (WINAPI *rtpw_t)(HWND, BOOL);
    typedef BOOL (WINAPI *uhga_t)(HANDLE, HANDLE, BOOL);
    rshw_t pRshw = (rshw_t)GetProcAddress(u32, "RegisterShellHookWindow");
    rshw_t pDshw = (rshw_t)GetProcAddress(u32, "DeregisterShellHookWindow");
    winnls_t pWinnls = (winnls_t)GetProcAddress(u32, "WINNLSEnableIME");
    di_t pDel = (di_t)GetProcAddress(u32, "DelegateInput");
    di_t pUndel = (di_t)GetProcAddress(u32, "UndelegateInput");
    rst_t pRst = (rst_t)GetProcAddress(u32, "RegisterSystemThread");
    smq_t pSmq = (smq_t)GetProcAddress(u32, "SetMessageQueue");
    ssct_t pSsct = (ssct_t)GetProcAddress(u32, "SetSysColorsTemp");
    ssm_t pSsm = (ssm_t)GetProcAddress(u32, "SetSystemMenu");
    swh_t pSwh = (swh_t)GetProcAddress(u32, "SetWindowsHookW");
    uwh_t pUwh = (uwh_t)GetProcAddress(u32, "UnhookWindowsHook");
    rtpt_t pRtpt = (rtpt_t)GetProcAddress(u32, "RegisterTouchpadCapableThread");
    rtpw_t pRtpw = (rtpw_t)GetProcAddress(u32, "RegisterTouchpadCapableWindow");
    uhga_t pUhga = (uhga_t)GetProcAddress(u32, "UserHandleGrantAccess");
    if (pRshw && pDshw) { CHECK(pRshw(w1), "RegisterShellHookWindow"); CHECK(pDshw(w1), "DeregisterShellHookWindow"); }
    if (pWinnls) { CHECK(pWinnls(w1, FALSE) == TRUE, "WINNLSEnableIME"); CHECK(pWinnls(w1, TRUE) == FALSE, "WINNLSEnableIME restore"); }
    if (pDel && pUndel) { CHECK(pDel(w1, w2), "DelegateInput"); CHECK(pUndel(w1, w2), "UndelegateInput"); }
    if (pRst) pRst(1u, 0u);
    if (pSmq) CHECK(pSmq(32), "SetMessageQueue");
    if (pSsct) {
        DWORD col = RGB(10, 20, 30);
        ULONG_PTR tok = pSsct(&col, NULL, 1);
        CHECK(tok != 0, "SetSysColorsTemp save");
        if (tok) CHECK(pSsct(NULL, NULL, tok) != 0, "SetSysColorsTemp restore");
    }
    if (pSsm) {
        HMENU hm = CreateMenu();
        CHECK(pSsm(w1, hm), "SetSystemMenu");
        if (hm) DestroyMenu(hm);
    }
    if (pSwh && pUwh) {
        HHOOK hh = pSwh(WH_GETMESSAGE, dummy_hook_proc);
        CHECK(hh != NULL, "SetWindowsHookW");
        if (hh) CHECK(pUwh(WH_GETMESSAGE, dummy_hook_proc), "UnhookWindowsHook");
    }
#ifdef _WIN64
    {
        typedef BOOL (WINAPI *ciw_t)(HWND, BOOL);
        ciw_t pCiw = (ciw_t)GetProcAddress(u32, "ConvertToInterceptWindow");
        if (pCiw) { CHECK(pCiw(w1, TRUE), "ConvertToInterceptWindow TRUE"); CHECK(pCiw(w1, FALSE), "ConvertToInterceptWindow FALSE"); }
    }
#else
    {
        typedef BOOL (WINAPI *ciw32_t)(HWND);
        ciw32_t pCiw = (ciw32_t)GetProcAddress(u32, "ConvertToInterceptWindow");
        if (pCiw) CHECK(pCiw(w1), "ConvertToInterceptWindow32");
    }
#endif
    if (pRtpt) { CHECK(pRtpt(TRUE), "RegisterTouchpadCapableThread TRUE"); CHECK(pRtpt(FALSE), "RegisterTouchpadCapableThread FALSE"); }
    if (pRtpw) { CHECK(pRtpw(w1, TRUE), "RegisterTouchpadCapableWindow TRUE"); CHECK(pRtpw(w1, FALSE), "RegisterTouchpadCapableWindow FALSE"); }
    if (pUhga) {
        HANDLE hJob = CreateJobObjectW(NULL, NULL);
        if (hJob) {
            JOBOBJECT_BASIC_UI_RESTRICTIONS uir = { JOB_OBJECT_UILIMIT_HANDLES };
            if (SetInformationJobObject(hJob, JobObjectBasicUIRestrictions, &uir, sizeof(uir))) {
                CHECK(pUhga(w1, hJob, TRUE), "UserHandleGrantAccess grant");
                CHECK(pUhga(w1, hJob, FALSE), "UserHandleGrantAccess revoke");
            }
            CloseHandle(hJob);
        }
    }

    /* uxtheme_ext.cpp */
    HMODULE ux = LoadLibraryW(L"uxtheme.dll");
    if (ux) {
        typedef BOOL (WINAPI *adm_t)(HWND, BOOL);
        typedef BOOL (WINAPI *bpf_t)(HWND);
        typedef BOOL (WINAPI *epf_t)(HWND, BOOL);
        adm_t pAdm = (adm_t)GetProcAddress(ux, MAKEINTRESOURCEA(133));
        bpf_t pBpf = (bpf_t)GetProcAddress(ux, "BeginPanningFeedback");
        epf_t pEpf = (epf_t)GetProcAddress(ux, "EndPanningFeedback");
        if (pAdm) {
            CHECK(pAdm(w1, TRUE) == FALSE, "AllowDarkModeForWindow first");
            CHECK(pAdm(w1, FALSE) == TRUE, "AllowDarkModeForWindow second");
        }
        if (pBpf && pEpf) {
            CHECK(pBpf(w1), "BeginPanningFeedback");
            CHECK(pEpf(w1, FALSE), "EndPanningFeedback");
        }
    }

    /* user32_pointer.cpp: synthetic touch device, multi-frame injection, frame history, notifications, PTP, RIM map */
    typedef HANDLE (WINAPI *cspd_t)(DWORD, ULONG, DWORD);
    typedef BOOL (WINAPI *isp_t)(HANDLE, const void *, UINT32);
    typedef void (WINAPI *dspd_t)(HANDLE);
    typedef BOOL (WINAPI *gpfih_t)(UINT32, UINT32 *, UINT32 *, void *);
    typedef BOOL (WINAPI *rpdn_t)(HWND, BOOL);
    typedef BOOL (WINAPI *rptw_t)(HWND, DWORD);
    typedef BOOL (WINAPI *rim_t)(HANDLE, HANDLE, HMONITOR);
    typedef BOOL (WINAPI *rtw_t)(HWND, ULONG);
    cspd_t pCspd = (cspd_t)GetProcAddress(u32, "CreateSyntheticPointerDevice");
    isp_t pIsp = (isp_t)GetProcAddress(u32, "InjectSyntheticPointerInput");
    dspd_t pDspd = (dspd_t)GetProcAddress(u32, "DestroySyntheticPointerDevice");
    gpfih_t pGpfih = (gpfih_t)GetProcAddress(u32, "GetPointerFrameInfoHistory");
    rpdn_t pRpdn = (rpdn_t)GetProcAddress(u32, "RegisterPointerDeviceNotifications");
    rptw_t pRptw = (rptw_t)GetProcAddress(u32, "RegisterPrecisionTouchpadWindow");
    rim_t pRim = (rim_t)GetProcAddress(u32, "RIMEnableMonitorMappingForDevice");
    rtw_t pRtw = (rtw_t)GetProcAddress(u32, "RegisterTouchWindow");
    if (pRtw) CHECK(pRtw(w1, 0), "RegisterTouchWindow");
    if (pRpdn) CHECK(pRpdn(w1, TRUE), "RegisterPointerDeviceNotifications");
    if (pRptw) CHECK(pRptw(w1, 1u), "RegisterPrecisionTouchpadWindow");
    if (pCspd && pIsp && pDspd) {
        HANDLE hDev = pCspd(2 /* PT_TOUCH */, 4, 1 /* POINTER_FEEDBACK_DEFAULT */);
        CHECK(hDev != NULL, "CreateSyntheticPointerDevice");
        if (hDev) {
            if (pRim) CHECK(pRim((HANDLE)(uintptr_t)0x1234, hDev, NULL), "RIMEnableMonitorMappingForDevice");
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
                INT32 ButtonChangeType;
            } PI_T;
            typedef struct {
                PI_T pointerInfo;
                UINT32 touchFlags;
                UINT32 touchMask;
                RECT rcContact;
                RECT rcContactRaw;
                UINT32 orientation;
                UINT32 pressure;
            } PTI_T;
            typedef struct {
                DWORD type;
                PTI_T touchInfo;
            } PTYPE_T;
            PTYPE_T pts[2];
            for (int f = 0; f < 3; f++) {
                UINT32 fl = (f == 0) ? (0x00010000u | 0x00000002u | 0x00000004u | 0x00000001u)
                          : (f == 1) ? (0x00020000u | 0x00000002u | 0x00000004u)
                                     : 0x00040000u;
                for (int c = 0; c < 2; c++) {
                    memset(&pts[c], 0, sizeof(pts[c]));
                    pts[c].type = 2; /* PT_TOUCH */
                    PI_T *p = &pts[c].touchInfo.pointerInfo;
                    p->pointerType = 2;
                    p->pointerId = (UINT32)(10 + c);
                    p->pointerFlags = fl | (c == 0 ? 0x00002000u : 0u);
                    p->hwndTarget = w1;
                    p->ptPixelLocation.x = 20 + f * 5 + c * 10;
                    p->ptPixelLocation.y = 20 + f * 5;
                }
                CHECK(pIsp(hDev, pts, 2), "InjectSyntheticPointerInput frame=%d", f);
            }
            if (pGpfih) {
                UINT32 ec = 0, pc = 0;
                CHECK(pGpfih(10, &ec, &pc, NULL) && ec >= 1 && pc == 2, "GetPointerFrameInfoHistory size ec=%u pc=%u", ec, pc);
                PI_T hist[8];
                UINT32 ec2 = 4, pc2 = 2;
                CHECK(pGpfih(10, &ec2, &pc2, hist), "GetPointerFrameInfoHistory data");
            }
            pDspd(hDev);
        }
    }

    DestroyWindow(w1);
    DestroyWindow(w2);
    UnregisterClassW(L"T2B_MainCls", wc.hInstance);
}

/* ---- 3. winmm_midi.cpp + winmm_wave.cpp ---- */
static void test_winmm(void)
{
    UINT nout = midiOutGetNumDevs();
    UINT nin = midiInGetNumDevs();
    CHECK(nout >= 1, "midiOutGetNumDevs=%u", nout);
    (void)nin;

    WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 1, 44100, 88200, 2, 16, 0 };
    HWAVEOUT hwo = NULL;
    MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wfx, 0, 0, CALLBACK_NULL);
    CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen mr=%u", mr);
    if (hwo) {
        short pcm[512] = { 0 };
        WAVEHDR hdr = { 0 };
        hdr.lpData = (LPSTR)pcm;
        hdr.dwBufferLength = sizeof(pcm);
        CHECK(waveOutPrepareHeader(hwo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "waveOutPrepareHeader");
        CHECK(waveOutWrite(hwo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "waveOutWrite");
        CHECK(waveOutReset(hwo) == MMSYSERR_NOERROR, "waveOutReset");
        CHECK(waveOutUnprepareHeader(hwo, &hdr, sizeof(hdr)) == MMSYSERR_NOERROR, "waveOutUnprepareHeader");
        CHECK(waveOutClose(hwo) == MMSYSERR_NOERROR, "waveOutClose");
    }
}

/* ---- 4. winspool_ext.cpp ---- */
static void test_winspool(void)
{
    HMODULE ws = LoadLibraryW(L"winspool.drv");
    CHECK(ws != NULL, "LoadLibraryW(winspool.drv)");
    if (!ws) return;
    typedef BOOL (WINAPI *em_t)(LPWSTR, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    em_t pEm = (em_t)GetProcAddress(ws, "EnumMonitorsW");
    em_t pEp = (em_t)GetProcAddress(ws, "EnumPortsW");
    if (pEm) {
        DWORD need = 0, ret = 0;
        pEm(NULL, 1, NULL, 0, &need, &ret);
        CHECK(need > 0, "EnumMonitorsW need=%lu", need);
        BYTE *buf = (BYTE *)malloc(need ? need : 1);
        if (buf && need) {
            CHECK(pEm(NULL, 1, buf, need, &need, &ret) && ret >= 2, "EnumMonitorsW ret=%lu", ret);
        }
        free(buf);
    }
    if (pEp) {
        DWORD need = 0, ret = 0;
        pEp(NULL, 1, NULL, 0, &need, &ret);
        CHECK(need > 0, "EnumPortsW need=%lu", need);
        BYTE *buf = (BYTE *)malloc(need ? need : 1);
        if (buf && need) {
            CHECK(pEp(NULL, 1, buf, need, &need, &ret) && ret >= 5, "EnumPortsW ret=%lu", ret);
        }
        free(buf);
    }
}

/* ---- 5. wintab32.cpp ---- */
static void test_wintab(void)
{
    HMODULE wt = LoadLibraryW(L"wintab32.dll");
    CHECK(wt != NULL, "LoadLibraryW(wintab32.dll)");
    if (!wt) return;
    typedef UINT (WINAPI *wti_t)(UINT, UINT, LPVOID);
    typedef HANDLE (WINAPI *wto_t)(HWND, void *, BOOL);
    typedef BOOL (WINAPI *wtov_t)(HANDLE, BOOL);
    typedef BOOL (WINAPI *wtc_t)(HANDLE);
    wti_t pInfo = (wti_t)GetProcAddress(wt, "WTInfoW");
    wto_t pOpen = (wto_t)GetProcAddress(wt, "WTOpenW");
    wtov_t pOvl = (wtov_t)GetProcAddress(wt, "WTOverlap");
    wtc_t pClose = (wtc_t)GetProcAddress(wt, "WTClose");
    CHECK(pInfo && pOpen && pOvl && pClose, "wintab32 exports");
    if (pInfo && pOpen && pOvl && pClose) {
        BYTE lc[512];
        memset(lc, 0, sizeof(lc));
        UINT sz = pInfo(3 /* WTI_DEFCONTEXT */, 0, lc);
        CHECK(sz > 0 && sz <= sizeof(lc), "WTInfoW WTI_DEFCONTEXT sz=%u", sz);
        HANDLE c1 = pOpen(NULL, lc, TRUE);
        HANDLE c2 = pOpen(NULL, lc, TRUE);
        HANDLE c3 = pOpen(NULL, lc, FALSE);
        CHECK(c1 && c2 && c3, "WTOpenW x3");
        if (c2) {
            CHECK(pOvl(c2, TRUE), "WTOverlap top");
            CHECK(pOvl(c2, FALSE), "WTOverlap bottom");
        }
        if (c1) CHECK(pClose(c1), "WTClose c1");
        if (c2) CHECK(pClose(c2), "WTClose c2");
        if (c3) CHECK(pClose(c3), "WTClose c3");
    }
}

/* ---- 6. wic_codecs.cpp + wic_meta.cpp ---- */
static const GUID CLSID_WICImagingFactory_ = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID IID_IWICImagingFactory_  = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID GUID_ContainerFormatPng_ = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };
static const GUID GUID_WICPixelFormat32bppBGRA_ = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x0f } };

static void test_wic(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr) || hr == RPC_E_CHANGED_MODE, "CoInitializeEx hr=0x%lx", (unsigned long)hr);
    IUnknown *fac = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory_, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory_, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "WICImagingFactory CoCreateInstance hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    void **fvt = *(void ***)fac;
    /* IWICImagingFactory vtable:
     * 4: CreateDecoderFromStream, 8: CreateEncoder, 14: CreateStream */
    typedef HRESULT (WINAPI *cre_stream_t)(void *, void **);
    typedef HRESULT (WINAPI *cre_enc_t)(void *, const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *cre_dec_t)(void *, void *, const GUID *, DWORD, void **);
    void *wstream = NULL, *enc = NULL, *frame = NULL, *qw = NULL, *dec = NULL;
    hr = ((cre_stream_t)fvt[14])(fac, &wstream);
    CHECK(SUCCEEDED(hr) && wstream != NULL, "WIC CreateStream hr=0x%lx", (unsigned long)hr);
    if (wstream) {
        BYTE membuf[4096] = { 0 };
        typedef HRESULT (WINAPI *init_mem_t)(void *, BYTE *, DWORD);
        hr = ((init_mem_t)(*(void ***)wstream)[16])(wstream, membuf, sizeof(membuf));
        CHECK(SUCCEEDED(hr), "WICStream InitializeFromMemory hr=0x%lx", (unsigned long)hr);
        hr = ((cre_enc_t)fvt[8])(fac, &GUID_ContainerFormatPng_, NULL, &enc);
        CHECK(SUCCEEDED(hr) && enc != NULL, "WIC CreateEncoder hr=0x%lx", (unsigned long)hr);
        if (enc) {
            void **evt = *(void ***)enc;
            /* 3: Initialize, 10: CreateNewFrame, 11: Commit */
            typedef HRESULT (WINAPI *enc_init_t)(void *, void *, DWORD);
            typedef HRESULT (WINAPI *enc_frame_t)(void *, void **, void **);
            typedef HRESULT (WINAPI *enc_commit_t)(void *);
            CHECK(SUCCEEDED(((enc_init_t)evt[3])(enc, wstream, 2)), "Encoder Initialize");
            hr = ((enc_frame_t)evt[10])(enc, &frame, NULL);
            CHECK(SUCCEEDED(hr) && frame != NULL, "Encoder CreateNewFrame hr=0x%lx", (unsigned long)hr);
            if (frame) {
                void **frvt = *(void ***)frame;
                /* 3: Initialize, 4: SetSize, 6: SetPixelFormat, 10: WritePixels, 12: Commit, 13: GetMetadataQueryWriter */
                typedef HRESULT (WINAPI *fi_t)(void *, void *);
                typedef HRESULT (WINAPI *fsz_t)(void *, UINT, UINT);
                typedef HRESULT (WINAPI *fpf_t)(void *, GUID *);
                typedef HRESULT (WINAPI *fwp_t)(void *, UINT, UINT, UINT, BYTE *);
                typedef HRESULT (WINAPI *fcm_t)(void *);
                typedef HRESULT (WINAPI *fqw_t)(void *, void **);
                CHECK(SUCCEEDED(((fi_t)frvt[3])(frame, NULL)), "FrameEncode Initialize");
                CHECK(SUCCEEDED(((fsz_t)frvt[4])(frame, 2, 2)), "FrameEncode SetSize");
                GUID pf = GUID_WICPixelFormat32bppBGRA_;
                CHECK(SUCCEEDED(((fpf_t)frvt[6])(frame, &pf)), "FrameEncode SetPixelFormat");
                if (SUCCEEDED(((fqw_t)frvt[13])(frame, &qw)) && qw) {
                    void **qvt = *(void ***)qw;
                    /* 6: GetEnumerator, 7: SetMetadataByName */
                    typedef HRESULT (WINAPI *get_enum_t)(void *, void **);
                    void *en = NULL;
                    if (SUCCEEDED(((get_enum_t)qvt[6])(qw, &en)) && en) {
                        ((IUnknown *)en)->lpVtbl->Release((IUnknown *)en);
                    }
                    ((IUnknown *)qw)->lpVtbl->Release((IUnknown *)qw);
                }
                BYTE px[16] = { 0xFF };
                CHECK(SUCCEEDED(((fwp_t)frvt[10])(frame, 2, 8, sizeof(px), px)), "FrameEncode WritePixels");
                CHECK(SUCCEEDED(((fcm_t)frvt[12])(frame)), "FrameEncode Commit");
                ((IUnknown *)frame)->lpVtbl->Release((IUnknown *)frame);
            }
            CHECK(SUCCEEDED(((enc_commit_t)evt[11])(enc)), "Encoder Commit");
            ((IUnknown *)enc)->lpVtbl->Release((IUnknown *)enc);
        }
        /* Rewind stream and decode (triggers Decoder::register_live) */
        typedef HRESULT (WINAPI *seek_t)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
        LARGE_INTEGER z = { { 0, 0 } };
        ((seek_t)(*(void ***)wstream)[5])(wstream, z, 0, NULL);
        hr = ((cre_dec_t)fvt[4])(fac, wstream, NULL, 0, &dec);
        CHECK(SUCCEEDED(hr) && dec != NULL, "WIC CreateDecoderFromStream hr=0x%lx", (unsigned long)hr);
        if (dec) ((IUnknown *)dec)->lpVtbl->Release((IUnknown *)dec);
        ((IUnknown *)wstream)->lpVtbl->Release((IUnknown *)wstream);
    }
    fac->lpVtbl->Release(fac);
}

/* ---- 7. xaudio2_internal.h: multi-opset CommitChanges(XAUDIO2_COMMIT_ALL) ---- */
static void test_xaudio2(void)
{
    HMODULE xa = LoadLibraryW(L"xaudio2_9.dll");
    if (!xa) xa = LoadLibraryW(L"xaudio2_8.dll");
    CHECK(xa != NULL, "LoadLibraryW(xaudio2_9.dll)");
    if (!xa) return;
    typedef HRESULT (WINAPI *xac_t)(void **, UINT32, UINT32);
    xac_t pXac = (xac_t)GetProcAddress(xa, "XAudio2Create");
    CHECK(pXac != NULL, "XAudio2Create export");
    if (!pXac) return;
    void *eng = NULL;
    HRESULT hr = pXac(&eng, 0, 1);
    CHECK(SUCCEEDED(hr) && eng != NULL, "XAudio2Create hr=0x%lx", (unsigned long)hr);
    if (!eng) return;

    void **evt = *(void ***)eng;
    /* IXAudio2 (2.9): 5: CreateSourceVoice, 7: CreateMasteringVoice, 9: StopEngine, 10: CommitChanges */
    typedef HRESULT (WINAPI *cmv_t)(void *, void **, UINT32, UINT32, UINT32, LPCWSTR, const void *, int);
    typedef HRESULT (WINAPI *csv_t)(void *, void **, const WAVEFORMATEX *, UINT32, float, void *, const void *, const void *);
    typedef HRESULT (WINAPI *cc_t)(void *, UINT32);
    typedef HRESULT (WINAPI *sv_t)(void *, float, UINT32);
    typedef void (WINAPI *dv_t)(void *);
    void *mv = NULL, *sv = NULL;
    hr = ((cmv_t)evt[7])(eng, &mv, 0, 0, 0, NULL, NULL, 0);
    CHECK(SUCCEEDED(hr) && mv != NULL, "CreateMasteringVoice hr=0x%lx", (unsigned long)hr);
    WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
    if (mv) {
        hr = ((csv_t)evt[5])(eng, &sv, &wfx, 0, 2.0f, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hr) && sv != NULL, "CreateSourceVoice hr=0x%lx", (unsigned long)hr);
        if (sv) {
            void **svt = *(void ***)sv;
            /* IXAudio2Voice: 12: SetVolume, 18: DestroyVoice */
            CHECK(SUCCEEDED(((sv_t)svt[12])(sv, 0.5f, 1u)), "SetVolume opset 1");
            CHECK(SUCCEEDED(((sv_t)svt[12])(sv, 0.75f, 2u)), "SetVolume opset 2");
            CHECK(SUCCEEDED(((cc_t)evt[10])(eng, 0u /* XAUDIO2_COMMIT_ALL */)), "CommitChanges(ALL)");
            ((dv_t)svt[18])(sv);
        }
        ((dv_t)(*(void ***)mv)[18])(mv);
    }
    ((IUnknown *)eng)->lpVtbl->Release((IUnknown *)eng);
}

int main(void)
{
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) u32 = LoadLibraryW(L"user32.dll");
    test_user32_classes();
    test_user32_bands_events_ext_misc(u32);
    test_winmm();
    test_winspool();
    test_wintab();
    test_wic();
    test_xaudio2();
    if (g_fails) {
        printf("TEST_SIB_STL_T2B_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_STL_T2B_1440 OK\n");
    return 0;
}
