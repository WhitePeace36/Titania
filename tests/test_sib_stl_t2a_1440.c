/* Regression test for sib-h69-locked-stl Tier 2 Part A (Graphics/D2D1/GDI/DWM/IMM/ACM/CMS/NInput/RichEdit/Dialog/D3DCompiler/Vulkan) */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL [%d]: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. DWM ---- */
typedef HRESULT (WINAPI *pDwmAttachMilContent_t)(HWND);
typedef HRESULT (WINAPI *pDwmDetachMilContent_t)(HWND);
typedef HRESULT (WINAPI *pDwmRegisterThumbnail_t)(HWND, HWND, HANDLE *);
typedef HRESULT (WINAPI *pDwmUnregisterThumbnail_t)(HANDLE);
typedef HRESULT (WINAPI *pDwmShowContact_t)(DWORD, DWORD);
typedef HRESULT (WINAPI *pDwmTetherContact_t)(DWORD, BOOL, POINT);
typedef HRESULT (WINAPI *pDwmSetIconicThumbnail_t)(HWND, HBITMAP, DWORD);
typedef HRESULT (WINAPI *pDwmSetIconicLivePreviewBitmap_t)(HWND, HBITMAP, const POINT *, DWORD);
typedef HRESULT (WINAPI *pDwmInvalidateIconicBitmaps_t)(HWND);

static void test_dwm(HWND w1, HWND w2)
{
    HMODULE hdwm = LoadLibraryA("dwmapi.dll");
    CHECK(hdwm != NULL, "load dwmapi.dll");
    if (!hdwm) return;

    pDwmAttachMilContent_t pAttach = (pDwmAttachMilContent_t)GetProcAddress(hdwm, "DwmAttachMilContent");
    pDwmDetachMilContent_t pDetach = (pDwmDetachMilContent_t)GetProcAddress(hdwm, "DwmDetachMilContent");
    pDwmRegisterThumbnail_t pRegTh = (pDwmRegisterThumbnail_t)GetProcAddress(hdwm, "DwmRegisterThumbnail");
    pDwmUnregisterThumbnail_t pUnregTh = (pDwmUnregisterThumbnail_t)GetProcAddress(hdwm, "DwmUnregisterThumbnail");
    pDwmShowContact_t pShowC = (pDwmShowContact_t)GetProcAddress(hdwm, "DwmShowContact");
    pDwmTetherContact_t pTether = (pDwmTetherContact_t)GetProcAddress(hdwm, "DwmTetherContact");
    pDwmSetIconicThumbnail_t pIconTh = (pDwmSetIconicThumbnail_t)GetProcAddress(hdwm, "DwmSetIconicThumbnail");
    pDwmSetIconicLivePreviewBitmap_t pIconPrev = (pDwmSetIconicLivePreviewBitmap_t)GetProcAddress(hdwm, "DwmSetIconicLivePreviewBitmap");
    pDwmInvalidateIconicBitmaps_t pIconInv = (pDwmInvalidateIconicBitmaps_t)GetProcAddress(hdwm, "DwmInvalidateIconicBitmaps");

    if (pAttach && pDetach) {
        CHECK(SUCCEEDED(pAttach(w1)), "DwmAttachMilContent");
        CHECK(SUCCEEDED(pAttach(w1)), "DwmAttachMilContent idempotent");
        CHECK(SUCCEEDED(pDetach(w1)), "DwmDetachMilContent");
    }
    if (pRegTh && pUnregTh) {
        HANDLE th = NULL;
        CHECK(SUCCEEDED(pRegTh(w1, w2, &th)) && th != NULL, "DwmRegisterThumbnail");
        if (th) CHECK(SUCCEEDED(pUnregTh(th)), "DwmUnregisterThumbnail");
    }
    if (pShowC) {
        CHECK(SUCCEEDED(pShowC(101, 1)), "DwmShowContact insert");
        CHECK(SUCCEEDED(pShowC(101, 0)), "DwmShowContact update");
    }
    if (pTether) {
        POINT pt = { 10, 20 };
        CHECK(SUCCEEDED(pTether(202, TRUE, pt)), "DwmTetherContact enable");
        CHECK(SUCCEEDED(pTether(202, FALSE, pt)), "DwmTetherContact disable");
    }
    if (pIconTh && pIconPrev && pIconInv) {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateCompatibleBitmap(dc, 16, 16);
        CHECK(bm != NULL, "CreateCompatibleBitmap for DWM iconic");
        if (bm) {
            POINT pt = { 0, 0 };
            CHECK(SUCCEEDED(pIconTh(w1, bm, 0)), "DwmSetIconicThumbnail");
            CHECK(SUCCEEDED(pIconPrev(w1, bm, &pt, 0)), "DwmSetIconicLivePreviewBitmap");
            CHECK(SUCCEEDED(pIconInv(w1)), "DwmInvalidateIconicBitmaps");
            DeleteObject(bm);
        }
        DeleteDC(dc);
    }
}

/* ---- 2. GDI (gdi_ext + gdi_opm_icm_dpi) ---- */
typedef BOOL (WINAPI *pSetICMProfileW_t)(HDC, LPWSTR);
typedef BOOL (WINAPI *pColorMatchToTarget_t)(HDC, HDC, DWORD);
typedef HBITMAP (WINAPI *pCreateDPIScaledCompatibleBitmap_t)(HDC, int, int, UINT);
typedef HBITMAP (WINAPI *pCreateDPIScaledDIBSection_t)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD, UINT);
typedef DWORD (WINAPI *pSetLayoutWidth_t)(HDC, LONG, DWORD);

static void test_gdi(void)
{
    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    CHECK(hgdi != NULL, "gdi32.dll loaded");
    if (!hgdi) return;

    HDC dc1 = CreateCompatibleDC(NULL);
    HDC dc2 = CreateCompatibleDC(NULL);
    CHECK(dc1 && dc2, "CreateCompatibleDC");
    if (!dc1 || !dc2) return;

    pSetICMProfileW_t pSetIcm = (pSetICMProfileW_t)GetProcAddress(hgdi, "SetICMProfileW");
    pColorMatchToTarget_t pCmt = (pColorMatchToTarget_t)GetProcAddress(hgdi, "ColorMatchToTarget");
    pCreateDPIScaledCompatibleBitmap_t pDpiBmp = (pCreateDPIScaledCompatibleBitmap_t)GetProcAddress(hgdi, "CreateDPIScaledCompatibleBitmap");
    pCreateDPIScaledDIBSection_t pDpiDib = (pCreateDPIScaledDIBSection_t)GetProcAddress(hgdi, "CreateDPIScaledDIBSection");
    pSetLayoutWidth_t pSetLw = (pSetLayoutWidth_t)GetProcAddress(hgdi, "SetLayoutWidth");

    if (pSetIcm) {
        WCHAR prof[] = L"sRGB Color Space Profile.icm";
        CHECK(pSetIcm(dc1, prof) != FALSE, "SetICMProfileW insert");
        CHECK(pSetIcm(dc1, prof) != FALSE, "SetICMProfileW update");
    }
    if (pCmt) {
        CHECK(pCmt(dc1, dc2, 1 /* CS_ENABLE */) != FALSE, "ColorMatchToTarget enable");
        CHECK(pCmt(dc1, dc2, 2 /* CS_DISABLE */) != FALSE, "ColorMatchToTarget disable");
        CHECK(pCmt(dc1, dc2, 3 /* CS_DELETE_TRANSFORM */) != FALSE, "ColorMatchToTarget delete");
    }
    if (pDpiBmp) {
        HBITMAP hb = pDpiBmp(dc1, 8, 8, 2);
        CHECK(hb != NULL, "CreateDPIScaledCompatibleBitmap");
        if (hb) DeleteObject(hb);
    }
    if (pDpiDib) {
        BITMAPINFO bmi;
        memset(&bmi, 0, sizeof(bmi));
        bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth = 8;
        bmi.bmiHeader.biHeight = -8;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        void *bits = NULL;
        HBITMAP hb = pDpiDib(dc1, &bmi, DIB_RGB_COLORS, &bits, NULL, 0, 2);
        CHECK(hb != NULL && bits != NULL, "CreateDPIScaledDIBSection");
        if (hb) DeleteObject(hb);
    }
    if (pSetLw) {
        DWORD prev = pSetLw(dc1, 100, 1 /* LAYOUT_RTL */);
        CHECK(prev != 0xFFFFFFFFu, "SetLayoutWidth");
    }

    DeleteDC(dc2);
    DeleteDC(dc1);
}

/* ---- 3. IMM ---- */
typedef HANDLE (WINAPI *pImmCreateContext_t)(void);
typedef BOOL (WINAPI *pImmDestroyContext_t)(HANDLE);
typedef HANDLE (WINAPI *pImmAssociateContext_t)(HWND, HANDLE);
typedef BOOL (WINAPI *pImmAssociateContextEx_t)(HWND, HANDLE, DWORD);
typedef void *(WINAPI *pImmLockIMC_t)(HANDLE);
typedef BOOL (WINAPI *pImmUnlockIMC_t)(HANDLE);
typedef BOOL (WINAPI *pImmEnumInputContext_t)(DWORD, BOOL (WINAPI *)(HANDLE, LPARAM), LPARAM);
typedef BOOL (WINAPI *pImmSetHotKey_t)(DWORD, UINT, UINT, HKL);
typedef BOOL (WINAPI *pImmWINNLSEnableIME_t)(HWND, BOOL);
typedef BOOL (WINAPI *pImmWINNLSGetEnableStatus_t)(HWND);
typedef BOOL (WINAPI *pImmRegisterWordW_t)(HKL, LPCWSTR, DWORD, LPCWSTR);
typedef BOOL (WINAPI *pImmUnregisterWordW_t)(HKL, LPCWSTR, DWORD, LPCWSTR);
typedef UINT (WINAPI *pImmEnumRegisterWordW_t)(HKL, int (WINAPI *)(LPCWSTR, DWORD, LPCWSTR, void *), LPCWSTR, DWORD, LPCWSTR, void *);
typedef UINT (WINAPI *pImmEnumRegisterWordA_t)(HKL, int (WINAPI *)(LPCSTR, DWORD, LPCSTR, void *), LPCSTR, DWORD, LPCSTR, void *);

static int g_imm_enum_cnt = 0;
static BOOL WINAPI imm_enum_cb(HANDLE himc, LPARAM lp)
{
    (void)himc; (void)lp;
    g_imm_enum_cnt++;
    return TRUE;
}
static int g_regword_cnt = 0;
static int WINAPI regword_w_cb(LPCWSTR r, DWORD s, LPCWSTR w, void *d)
{
    (void)r; (void)s; (void)w; (void)d;
    g_regword_cnt++;
    return 1;
}
static int WINAPI regword_a_cb(LPCSTR r, DWORD s, LPCSTR w, void *d)
{
    (void)r; (void)s; (void)w; (void)d;
    g_regword_cnt++;
    return 1;
}

static void test_imm(HWND w1)
{
    HMODULE himm = LoadLibraryA("imm32.dll");
    CHECK(himm != NULL, "load imm32.dll");
    if (!himm) return;

    pImmCreateContext_t pCreate = (pImmCreateContext_t)GetProcAddress(himm, "ImmCreateContext");
    pImmDestroyContext_t pDestroy = (pImmDestroyContext_t)GetProcAddress(himm, "ImmDestroyContext");
    pImmAssociateContext_t pAssoc = (pImmAssociateContext_t)GetProcAddress(himm, "ImmAssociateContext");
    pImmAssociateContextEx_t pAssocEx = (pImmAssociateContextEx_t)GetProcAddress(himm, "ImmAssociateContextEx");
    pImmLockIMC_t pLock = (pImmLockIMC_t)GetProcAddress(himm, "ImmLockIMC");
    pImmUnlockIMC_t pUnlock = (pImmUnlockIMC_t)GetProcAddress(himm, "ImmUnlockIMC");
    pImmEnumInputContext_t pEnum = (pImmEnumInputContext_t)GetProcAddress(himm, "ImmEnumInputContext");
    pImmSetHotKey_t pHotKey = (pImmSetHotKey_t)GetProcAddress(himm, "ImmSetHotKey");
    pImmWINNLSEnableIME_t pWinNlsEn = (pImmWINNLSEnableIME_t)GetProcAddress(himm, "ImmWINNLSEnableIME");
    pImmWINNLSGetEnableStatus_t pWinNlsGet = (pImmWINNLSGetEnableStatus_t)GetProcAddress(himm, "ImmWINNLSGetEnableStatus");
    pImmRegisterWordW_t pRegW = (pImmRegisterWordW_t)GetProcAddress(himm, "ImmRegisterWordW");
    pImmUnregisterWordW_t pUnregW = (pImmUnregisterWordW_t)GetProcAddress(himm, "ImmUnregisterWordW");
    pImmEnumRegisterWordW_t pEnumRW = (pImmEnumRegisterWordW_t)GetProcAddress(himm, "ImmEnumRegisterWordW");
    pImmEnumRegisterWordA_t pEnumRA = (pImmEnumRegisterWordA_t)GetProcAddress(himm, "ImmEnumRegisterWordA");

    if (pCreate && pDestroy && pAssoc && pAssocEx && pLock && pUnlock && pEnum) {
        HANDLE imc = pCreate();
        CHECK(imc != NULL, "ImmCreateContext");
        if (imc) {
            void *ic = pLock(imc);
            CHECK(ic != NULL, "ImmLockIMC");
            if (ic) CHECK(pUnlock(imc) != FALSE, "ImmUnlockIMC");

            HANDLE old = pAssoc(w1, imc);
            CHECK(old != NULL || GetLastError() == 0, "ImmAssociateContext");
            CHECK(pAssocEx(w1, imc, 0) != FALSE, "ImmAssociateContextEx");
            g_imm_enum_cnt = 0;
            CHECK(pEnum(0, imm_enum_cb, 0) != FALSE && g_imm_enum_cnt >= 1, "ImmEnumInputContext");
            CHECK(pAssocEx(w1, NULL, 0x0010 /* IACE_DEFAULT */) != FALSE, "ImmAssociateContextEx default");
            CHECK(pDestroy(imc) != FALSE, "ImmDestroyContext");
        }
    }
    if (pHotKey) {
        CHECK(pHotKey(0x10, 1, 'A', (HKL)(uintptr_t)0x04090409) != FALSE, "ImmSetHotKey set");
        CHECK(pHotKey(0x10, 0, 0, NULL) != FALSE, "ImmSetHotKey clear");
    }
    if (pWinNlsEn && pWinNlsGet) {
        pWinNlsEn(w1, FALSE);
        CHECK(pWinNlsGet(w1) == FALSE, "ImmWINNLSEnableIME FALSE");
        pWinNlsEn(w1, TRUE);
        CHECK(pWinNlsGet(w1) == TRUE, "ImmWINNLSEnableIME TRUE");
    }
    if (pRegW && pUnregW && pEnumRW && pEnumRA) {
        HKL ime_kl = (HKL)(uintptr_t)0xE0010411u;
        if (pRegW(ime_kl, L"yomi", 1, L"tango")) {
            g_regword_cnt = 0;
            pEnumRW(ime_kl, regword_w_cb, NULL, 0, NULL, NULL);
            CHECK(g_regword_cnt >= 1, "ImmEnumRegisterWordW");
            g_regword_cnt = 0;
            pEnumRA(ime_kl, regword_a_cb, NULL, 0, NULL, NULL);
            CHECK(g_regword_cnt >= 1, "ImmEnumRegisterWordA");
            CHECK(pUnregW(ime_kl, L"yomi", 1, L"tango") != FALSE, "ImmUnregisterWordW");
        }
    }
}

/* ---- 4. MSACM ---- */
typedef struct {
    WORD  wFormatTag;
    WORD  nChannels;
    DWORD nSamplesPerSec;
    DWORD nAvgBytesPerSec;
    WORD  nBlockAlign;
    WORD  wBitsPerSample;
    WORD  cbSize;
} MY_WAVEFORMATEX;

typedef DWORD (WINAPI *pAcmStreamOpen_t)(HANDLE *, HANDLE, const MY_WAVEFORMATEX *, const MY_WAVEFORMATEX *, void *, DWORD_PTR, DWORD_PTR, DWORD);
typedef DWORD (WINAPI *pAcmStreamClose_t)(HANDLE, DWORD);

static void test_msacm(void)
{
    HMODULE hacm = LoadLibraryA("msacm32.dll");
    CHECK(hacm != NULL, "load msacm32.dll");
    if (!hacm) return;

    pAcmStreamOpen_t pOpen = (pAcmStreamOpen_t)GetProcAddress(hacm, "acmStreamOpen");
    pAcmStreamClose_t pClose = (pAcmStreamClose_t)GetProcAddress(hacm, "acmStreamClose");
    if (pOpen && pClose) {
        MY_WAVEFORMATEX src = { 1, 2, 44100, 176400, 4, 16, 0 };
        MY_WAVEFORMATEX dst = { 1, 2, 48000, 192000, 4, 16, 0 };
        HANDLE has = NULL;
        DWORD mr = pOpen(&has, NULL, &src, &dst, NULL, 0, 0, 0);
        CHECK(mr == 0 && has != NULL, "acmStreamOpen PCM");
        if (has) CHECK(pClose(has, 0) == 0, "acmStreamClose");
    }
}

/* ---- 5. MSCMS ---- */
typedef BOOL (WINAPI *pSetStandardColorSpaceProfileW_t)(LPCWSTR, DWORD, LPCWSTR);
typedef BOOL (WINAPI *pAssociateColorProfileWithDeviceW_t)(LPCWSTR, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *pDisassociateColorProfileFromDeviceW_t)(LPCWSTR, LPCWSTR, LPCWSTR);
typedef BOOL (WINAPI *pRegisterCMMW_t)(LPCWSTR, DWORD, LPCWSTR);
typedef BOOL (WINAPI *pUnregisterCMMW_t)(LPCWSTR, DWORD);

static void test_mscms(void)
{
    HMODULE hcms = LoadLibraryA("mscms.dll");
    CHECK(hcms != NULL, "load mscms.dll");
    if (!hcms) return;

    pSetStandardColorSpaceProfileW_t pSetStd = (pSetStandardColorSpaceProfileW_t)GetProcAddress(hcms, "SetStandardColorSpaceProfileW");
    pAssociateColorProfileWithDeviceW_t pAssoc = (pAssociateColorProfileWithDeviceW_t)GetProcAddress(hcms, "AssociateColorProfileWithDeviceW");
    pDisassociateColorProfileFromDeviceW_t pDisassoc = (pDisassociateColorProfileFromDeviceW_t)GetProcAddress(hcms, "DisassociateColorProfileFromDeviceW");
    pRegisterCMMW_t pRegCmm = (pRegisterCMMW_t)GetProcAddress(hcms, "RegisterCMMW");
    pUnregisterCMMW_t pUnregCmm = (pUnregisterCMMW_t)GetProcAddress(hcms, "UnregisterCMMW");

    if (pSetStd) {
        CHECK(pSetStd(NULL, 0x73524742u /* 'sRGB' */, L"test_srgb.icm") != FALSE, "SetStandardColorSpaceProfileW insert");
        CHECK(pSetStd(NULL, 0x73524742u, L"test_srgb2.icm") != FALSE, "SetStandardColorSpaceProfileW update");
        CHECK(pSetStd(NULL, 0x73524742u, NULL) != FALSE, "SetStandardColorSpaceProfileW clear");
    }
    if (pAssoc && pDisassoc) {
        CHECK(pAssoc(NULL, L"prof_a.icm", L"DISPLAY_T2A") != FALSE, "AssociateColorProfileWithDeviceW #1");
        CHECK(pAssoc(NULL, L"prof_b.icm", L"DISPLAY_T2A") != FALSE, "AssociateColorProfileWithDeviceW #2");
        CHECK(pDisassoc(NULL, L"prof_a.icm", L"DISPLAY_T2A") != FALSE, "DisassociateColorProfileFromDeviceW #1");
        CHECK(pDisassoc(NULL, L"prof_b.icm", L"DISPLAY_T2A") != FALSE, "DisassociateColorProfileFromDeviceW #2");
    }
    if (pRegCmm && pUnregCmm) {
        CHECK(pRegCmm(NULL, 0x54324131u /* 'T2A1' */, L"testcmm.dll") != FALSE, "RegisterCMMW");
        CHECK(pUnregCmm(NULL, 0x54324131u) != FALSE, "UnregisterCMMW");
    }
}

/* ---- 6. NInput ---- */
typedef struct {
    UINT32 interactionId;
    UINT32 enable;
} MY_IC_CFG;

typedef struct {
    DWORD  pointerType;
    UINT32 pointerId;
    UINT32 frameId;
    UINT32 pointerFlags;
    HANDLE sourceDevice;
    HWND   hwndTarget;
    POINT  ptPixelLocation;
    POINT  ptHimetricLocation;
    POINT  ptPixelLocationRaw;
    POINT  ptHimetricLocationRaw;
    DWORD  dwTime;
    UINT32 historyCount;
    INT32  InputData;
    DWORD  dwKeyStates;
    UINT64 PerformanceCount;
    INT32  ButtonChangeType;
} MY_POINTER_INFO;

typedef void (WINAPI *MY_IC_CB)(void *, const void *);
typedef HRESULT (WINAPI *pCreateIC_t)(HANDLE *);
typedef HRESULT (WINAPI *pDestroyIC_t)(HANDLE);
typedef HRESULT (WINAPI *pSetCfgIC_t)(HANDLE, UINT32, const MY_IC_CFG *);
typedef HRESULT (WINAPI *pRegCbIC_t)(HANDLE, MY_IC_CB, void *);
typedef HRESULT (WINAPI *pProcFramesIC_t)(HANDLE, UINT32, UINT32, const MY_POINTER_INFO *);
typedef HRESULT (WINAPI *pProcInertiaIC_t)(HANDLE);
typedef HRESULT (WINAPI *pStopIC_t)(HANDLE);

static int g_ninput_events = 0;
static void WINAPI ninput_cb(void *ctx, const void *out)
{
    (void)ctx; (void)out;
    g_ninput_events++;
}

static void test_ninput(void)
{
    HMODULE hni = LoadLibraryA("ninput.dll");
    CHECK(hni != NULL, "load ninput.dll");
    if (!hni) return;

    pCreateIC_t pCreate = (pCreateIC_t)GetProcAddress(hni, "CreateInteractionContext");
    pDestroyIC_t pDestroy = (pDestroyIC_t)GetProcAddress(hni, "DestroyInteractionContext");
    pSetCfgIC_t pSetCfg = (pSetCfgIC_t)GetProcAddress(hni, "SetInteractionConfigurationInteractionContext");
    pRegCbIC_t pRegCb = (pRegCbIC_t)GetProcAddress(hni, "RegisterOutputCallbackInteractionContext");
    pProcFramesIC_t pProc = (pProcFramesIC_t)GetProcAddress(hni, "ProcessPointerFramesInteractionContext");
    pProcInertiaIC_t pInertia = (pProcInertiaIC_t)GetProcAddress(hni, "ProcessInertiaInteractionContext");
    pStopIC_t pStop = (pStopIC_t)GetProcAddress(hni, "StopInteractionContext");

    if (!pCreate || !pDestroy || !pSetCfg || !pRegCb || !pProc || !pInertia || !pStop) return;
    HANDLE ic = NULL;
    CHECK(SUCCEEDED(pCreate(&ic)) && ic != NULL, "CreateInteractionContext");
    if (!ic) return;

    MY_IC_CFG cfgs[2] = {
        { 1 /* MANIPULATION */, 0x0001 | 0x0002 | 0x0004 | 0x0040 /* X|Y|INERTIA */ },
        { 2 /* TAP */, 0x0001 }
    };
    CHECK(SUCCEEDED(pSetCfg(ic, 2, cfgs)), "SetInteractionConfigurationInteractionContext");
    CHECK(SUCCEEDED(pRegCb(ic, ninput_cb, NULL)), "RegisterOutputCallbackInteractionContext");

    g_ninput_events = 0;
    MY_POINTER_INFO pi;
    memset(&pi, 0, sizeof(pi));
    pi.pointerType = 2 /* PT_TOUCH */;
    pi.pointerId = 1;
    pi.sourceDevice = (HANDLE)(uintptr_t)0x1234;
    pi.ptPixelLocation.x = 100;
    pi.ptPixelLocation.y = 100;
    pi.dwTime = 1000;
    pi.pointerFlags = 0x00010000u /* DOWN */;
    CHECK(SUCCEEDED(pProc(ic, 1, 1, &pi)), "ninput DOWN");

    pi.ptPixelLocation.x = 140;
    pi.dwTime = 1016;
    pi.pointerFlags = 0x00020000u /* UPDATE */;
    CHECK(SUCCEEDED(pProc(ic, 1, 1, &pi)), "ninput UPDATE");

    pi.ptPixelLocation.x = 180;
    pi.dwTime = 1032;
    pi.pointerFlags = 0x00040000u /* UP */;
    CHECK(SUCCEEDED(pProc(ic, 1, 1, &pi)), "ninput UP");

    CHECK(SUCCEEDED(pInertia(ic)), "ninput ProcessInertia");
    CHECK(SUCCEEDED(pStop(ic)), "ninput StopInteractionContext");
    CHECK(g_ninput_events >= 2, "ninput emitted manipulation + inertia/cancel outputs");

    CHECK(SUCCEEDED(pDestroy(ic)), "DestroyInteractionContext");
}

/* ---- 7. RichEdit (richedit.cpp + richedit_rtf.cpp intern_tab) ---- */
typedef struct {
    DWORD_PTR dwCookie;
    DWORD     dwError;
    DWORD (CALLBACK *pfnCallback)(DWORD_PTR, LPBYTE, LONG, LONG *);
} MY_EDITSTREAM;

typedef struct {
    const char *data;
    LONG len;
    LONG pos;
} RtfFeed;

static DWORD CALLBACK rtf_stream_in(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    RtfFeed *f = (RtfFeed *)(uintptr_t)cookie;
    LONG rem = f->len - f->pos;
    if (rem <= 0) { *pcb = 0; return 0; }
    if (cb > rem) cb = rem;
    memcpy(buf, f->data + f->pos, (size_t)cb);
    f->pos += cb;
    *pcb = cb;
    return 0;
}

static void test_richedit(HWND parent)
{
    HMODULE hre = LoadLibraryA("msftedit.dll");
    if (!hre) hre = LoadLibraryA("riched20.dll");
    CHECK(hre != NULL, "load msftedit/riched20");
    if (!hre) return;

    HWND re = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | 0x0004 /* ES_MULTILINE */,
                              0, 0, 200, 100, parent, NULL, GetModuleHandleW(NULL), NULL);
    if (!re) {
        re = CreateWindowExW(0, L"RichEdit20W", L"", WS_CHILD | WS_VISIBLE | WS_VSCROLL | 0x0004,
                             0, 0, 200, 100, parent, NULL, GetModuleHandleW(NULL), NULL);
    }
    CHECK(re != NULL, "CreateWindowExW RichEdit");
    if (!re) return;

    /* Stream RTF with distinct fonts to exercise tt_re::intern / intern_tab */
    static const char rtf[] =
        "{\\rtf1\\ansi{\\fonttbl{\\f0 Arial;}{\\f1 Consolas;}{\\f2 Georgia;}}"
        "\\f0 Hello \\f1 World \\f2 SibStlT2A\\par Line2\\par Line3\\par}";
    RtfFeed feed = { rtf, (LONG)(sizeof(rtf) - 1), 0 };
    MY_EDITSTREAM es = { (DWORD_PTR)(uintptr_t)&feed, 0, rtf_stream_in };
    SendMessageW(re, WM_USER + 73 /* EM_STREAMIN */, 0x0002 /* SF_RTF */, (LPARAM)&es);
    CHECK(es.dwError == 0, "RichEdit EM_STREAMIN RTF");

    void *ole = NULL;
    LRESULT got = SendMessageW(re, WM_USER + 60 /* EM_GETOLEINTERFACE */, 0, (LPARAM)&ole);
    CHECK(got != 0 && ole != NULL, "RichEdit EM_GETOLEINTERFACE (re_unk_register)");
    if (ole) {
        typedef ULONG (WINAPI *rel_t)(void *);
        rel_t rel = ((rel_t *)(*(void ***)ole))[2];
        rel(ole);
    }
    DestroyWindow(re);
}

/* ---- 8. Dialog ---- */
static INT_PTR CALLBACK dummy_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)w; (void)l;
    if (m == WM_INITDIALOG) return TRUE;
    return FALSE;
}

static void test_dialog(void)
{
#pragma pack(push, 2)
    struct {
        DLGTEMPLATE dt;
        WORD menu;
        WORD cls;
        WORD title;
    } tpl;
#pragma pack(pop)
    memset(&tpl, 0, sizeof(tpl));
    tpl.dt.style = WS_POPUP;
    tpl.dt.cx = 80;
    tpl.dt.cy = 40;
    HWND dlg = CreateDialogIndirectParamW(GetModuleHandleW(NULL), &tpl.dt, NULL, dummy_dlg_proc, 0);
    CHECK(dlg != NULL, "CreateDialogIndirectParamW");
    if (dlg) {
        SendMessageW(dlg, DM_SETDEFID, 1, 0);
        DestroyWindow(dlg);
    }
}

/* ---- 9. D2D1 (d2d1_effect GetRegisteredEffects + d2d1_geom PathGeometry Sink) ---- */
static const GUID MY_IID_ID2D1Factory1 = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };

typedef HRESULT (WINAPI *pD2D1CreateFactory_t)(UINT32, const GUID *, const void *, void **);

static void test_d2d1(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "load d2d1.dll");
    if (!hd2d) return;

    pD2D1CreateFactory_t pCreate = (pD2D1CreateFactory_t)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory proc");
    if (!pCreate) return;

    void *fac = NULL;
    HRESULT hr = pCreate(1 /* MULTI_THREADED */, &MY_IID_ID2D1Factory1, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory(ID2D1Factory1)");
    if (!fac) return;

    void **vt = *(void ***)fac;
    /* ID2D1Factory::CreatePathGeometry is slot 10 */
    typedef HRESULT (WINAPI *pCreatePath_t)(void *, void **);
    void *pg = NULL;
    hr = ((pCreatePath_t)vt[10])(fac, &pg);
    CHECK(SUCCEEDED(hr) && pg != NULL, "ID2D1Factory::CreatePathGeometry");
    if (pg) {
        void **pvt = *(void ***)pg;
        /* ID2D1PathGeometry::Open is slot 17 */
        typedef HRESULT (WINAPI *pOpen_t)(void *, void **);
        void *sink = NULL;
        hr = ((pOpen_t)pvt[17])(pg, &sink);
        CHECK(SUCCEEDED(hr) && sink != NULL, "ID2D1PathGeometry::Open");
        if (sink) {
            void **svt = *(void ***)sink;
            typedef struct { float x, y; } P2F;
            typedef struct { P2F p1, p2, p3; } BEZ;
            /* ID2D1SimplifiedGeometrySink: BeginFigure=5, AddLines=6, AddBeziers=7, EndFigure=8, Close=9 */
            typedef void (WINAPI *pBegin_t)(void *, P2F, UINT32);
            typedef void (WINAPI *pLines_t)(void *, const P2F *, UINT32);
            typedef void (WINAPI *pBezs_t)(void *, const BEZ *, UINT32);
            typedef void (WINAPI *pEnd_t)(void *, UINT32);
            typedef HRESULT (WINAPI *pClose_t)(void *);
            typedef ULONG (WINAPI *pRel_t)(void *);

            P2F p0 = { 0.0f, 0.0f };
            P2F pts[3] = { { 10.0f, 0.0f }, { 10.0f, 10.0f }, { 0.0f, 10.0f } };
            BEZ bz = { { 2.0f, 10.0f }, { 4.0f, 8.0f }, { 0.0f, 0.0f } };
            ((pBegin_t)svt[5])(sink, p0, 0);
            ((pLines_t)svt[6])(sink, pts, 3);
            ((pBezs_t)svt[7])(sink, &bz, 1);
            ((pEnd_t)svt[8])(sink, 1);
            CHECK(SUCCEEDED(((pClose_t)svt[9])(sink)), "ID2D1GeometrySink::Close");
            ((pRel_t)svt[2])(sink);
        }
        typedef ULONG (WINAPI *pRel_t)(void *);
        ((pRel_t)pvt[2])(pg);
    }

    /* ID2D1Factory1::GetRegisteredEffects is slot 25 */
    typedef HRESULT (WINAPI *pGetRegEff_t)(void *, GUID *, UINT32, UINT32 *, UINT32 *);
    GUID effs[16];
    UINT32 ret = 0, reg = 0;
    hr = ((pGetRegEff_t)vt[25])(fac, effs, 16, &ret, &reg);
    CHECK((SUCCEEDED(hr) || hr == (HRESULT)0x8007007A /* D2DERR_INSUFFICIENT_BUFFER */) && ret > 0 && reg >= ret,
          "ID2D1Factory1::GetRegisteredEffects");

    typedef ULONG (WINAPI *pRel_t)(void *);
    ((pRel_t)vt[2])(fac);
}

/* ---- 10. D3DCompiler (d3dcompiler_link.cpp) ---- */
typedef struct {
    const char *Name;
    const char *SemanticName;
    UINT        Type;
    UINT        Class;
    UINT        Rows;
    UINT        Columns;
    UINT        InterpolationMode;
    UINT        Flags;
    UINT        FirstInRegister;
    UINT        FirstInComponent;
    UINT        FirstOutRegister;
    UINT        FirstOutComponent;
} MY_PARAM_DESC;

typedef HRESULT (WINAPI *pD3DCreateFLG_t)(UINT, void **);
typedef HRESULT (WINAPI *pD3DCreateLinker_t)(void **);

static void test_d3dcompiler_link(void)
{
    HMODULE hdc = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(hdc != NULL, "load d3dcompiler_47.dll");
    if (!hdc) return;

    pD3DCreateFLG_t pFlg = (pD3DCreateFLG_t)GetProcAddress(hdc, "D3DCreateFunctionLinkingGraph");
    pD3DCreateLinker_t pLnk = (pD3DCreateLinker_t)GetProcAddress(hdc, "D3DCreateLinker");
    if (!pFlg || !pLnk) return;

    typedef ULONG (WINAPI *pRel_t)(void *);
    void *flg = NULL;
    CHECK(SUCCEEDED(pFlg(0, &flg)) && flg != NULL, "D3DCreateFunctionLinkingGraph");
    if (flg) {
        void **fvt = *(void ***)flg;
        /* ID3D11FunctionLinkingGraph: CreateModuleInstance=3, SetInputSignature=4, SetOutputSignature=5, PassValueWithSwizzle=8 */
        typedef HRESULT (WINAPI *pSetSig_t)(void *, const MY_PARAM_DESC *, UINT, void **);
        typedef HRESULT (WINAPI *pPassSw_t)(void *, void *, INT, const char *, void *, INT, const char *);
        typedef HRESULT (WINAPI *pCreateMi_t)(void *, void **, void **);

        MY_PARAM_DESC inp = { "pos", "POSITION", 3 /* FLOAT */, 1 /* VECTOR */, 1, 4, 2 /* LINEAR */, 1 /* IN */, 0, 0, 0, 0 };
        MY_PARAM_DESC outp = { "svpos", "SV_POSITION", 3, 1, 1, 4, 2, 2 /* OUT */, 0, 0, 0, 0 };
        void *in_node = NULL, *out_node = NULL;
        CHECK(SUCCEEDED(((pSetSig_t)fvt[4])(flg, &inp, 1, &in_node)) && in_node, "FLG SetInputSignature");
        CHECK(SUCCEEDED(((pSetSig_t)fvt[5])(flg, &outp, 1, &out_node)) && out_node, "FLG SetOutputSignature");
        if (in_node && out_node) {
            CHECK(SUCCEEDED(((pPassSw_t)fvt[8])(flg, in_node, 0, "xyzw", out_node, 0, "xyzw")), "FLG PassValueWithSwizzle");
            void *mi = NULL, *msg = NULL;
            CHECK(SUCCEEDED(((pCreateMi_t)fvt[3])(flg, &mi, &msg)) && mi, "FLG CreateModuleInstance");
            if (msg) ((pRel_t)(*(void ***)msg)[2])(msg);
            if (mi) {
                /* ID3D11ModuleInstance: BindConstantBuffer=3, BindResource=5 */
                void **mvt = *(void ***)mi;
                typedef HRESULT (WINAPI *pBindCB_t)(void *, UINT, UINT, UINT);
                typedef HRESULT (WINAPI *pBindRes_t)(void *, UINT, UINT, UINT);
                CHECK(SUCCEEDED(((pBindCB_t)mvt[3])(mi, 0, 1, 0)), "ModuleInstance::BindConstantBuffer");
                CHECK(SUCCEEDED(((pBindRes_t)mvt[5])(mi, 0, 0, 4)), "ModuleInstance::BindResource");

                void *lnk = NULL;
                CHECK(SUCCEEDED(pLnk(&lnk)) && lnk, "D3DCreateLinker");
                if (lnk) {
                    void **lvt = *(void ***)lnk;
                    /* ID3D11Linker: UseLibrary=4, AddClipPlaneFromCBuffer=5 */
                    typedef HRESULT (WINAPI *pUseLib_t)(void *, void *);
                    typedef HRESULT (WINAPI *pClip_t)(void *, UINT, UINT);
                    CHECK(SUCCEEDED(((pUseLib_t)lvt[4])(lnk, mi)), "Linker::UseLibrary");
                    CHECK(SUCCEEDED(((pClip_t)lvt[5])(lnk, 0, 0)), "Linker::AddClipPlaneFromCBuffer");
                    ((pRel_t)lvt[2])(lnk);
                }
                ((pRel_t)mvt[2])(mi);
            }
        }
        if (in_node) ((pRel_t)(*(void ***)in_node)[2])(in_node);
        if (out_node) ((pRel_t)(*(void ***)out_node)[2])(out_node);
        ((pRel_t)fvt[2])(flg);
    }
}

/* ---- 11. Concurrent stress ---- */
static DWORD WINAPI stress_worker(LPVOID arg)
{
    int id = (int)(intptr_t)arg;
    HMODULE hdwm = GetModuleHandleA("dwmapi.dll");
    HMODULE hcms = GetModuleHandleA("mscms.dll");
    pDwmShowContact_t pShowC = hdwm ? (pDwmShowContact_t)GetProcAddress(hdwm, "DwmShowContact") : NULL;
    pDwmTetherContact_t pTether = hdwm ? (pDwmTetherContact_t)GetProcAddress(hdwm, "DwmTetherContact") : NULL;
    pRegisterCMMW_t pRegCmm = hcms ? (pRegisterCMMW_t)GetProcAddress(hcms, "RegisterCMMW") : NULL;
    pUnregisterCMMW_t pUnregCmm = hcms ? (pUnregisterCMMW_t)GetProcAddress(hcms, "UnregisterCMMW") : NULL;

    for (int i = 0; i < 64; i++) {
        DWORD key = (DWORD)(1000 + id * 100 + i);
        if (pShowC) pShowC(key, (DWORD)(i & 1));
        if (pTether) {
            POINT pt = { i, id };
            pTether(key, TRUE, pt);
            pTether(key, FALSE, pt);
        }
        if (pRegCmm && pUnregCmm) {
            pRegCmm(NULL, key, L"stresscmm.dll");
            pUnregCmm(NULL, key);
        }
    }
    return 0;
}

int main(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SibStlT2AClass";
    RegisterClassW(&wc);

    HWND w1 = CreateWindowExW(0, wc.lpszClassName, L"W1", WS_OVERLAPPEDWINDOW, 0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, wc.lpszClassName, L"W2", WS_OVERLAPPEDWINDOW, 0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 != NULL && w2 != NULL, "CreateWindowExW w1/w2");

    if (w1 && w2) {
        test_dwm(w1, w2);
        test_gdi();
        test_imm(w1);
        test_msacm();
        test_mscms();
        test_ninput();
        test_richedit(w1);
        test_dialog();
        test_d2d1();
        test_d3dcompiler_link();

        HANDLE ths[4];
        for (int i = 0; i < 4; i++)
            ths[i] = CreateThread(NULL, 0, stress_worker, (LPVOID)(intptr_t)i, 0, NULL);
        WaitForMultipleObjects(4, ths, TRUE, 10000);
        for (int i = 0; i < 4; i++) if (ths[i]) CloseHandle(ths[i]);
    }

    if (w2) DestroyWindow(w2);
    if (w1) DestroyWindow(w1);

    if (g_fail) {
        printf("TEST_SIB_STL_T2A_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_STL_T2A_1440 OK\n");
    return 0;
}
