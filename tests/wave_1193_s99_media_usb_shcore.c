/*
 * wave_1193_s99_media_usb_shcore.c - Wave #20 Sweep99 D1+D2 Win11 26100 parity regression test:
 *   rtworkq, evr, quartz, wmvcore, ksuser, winusb, ninput, shcore.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <objidl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* VEH helper for verifying real Win11 STATUS_ACCESS_VIOLATION parity */
static volatile LONG g_av_armed = 0;
static volatile DWORD g_av_code = 0;
static DWORD g_main_tid = 0;
static jmp_buf g_av_jb;

static LONG CALLBACK av_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_av_armed || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    if (c == EXCEPTION_ACCESS_VIOLATION) {
        g_av_armed = 0;
        g_av_code = c;
        longjmp(g_av_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define EXPECT_AV(stmt, label) do { \
    g_av_code = 0; \
    if (setjmp(g_av_jb) == 0) { g_av_armed = 1; stmt; g_av_armed = 0; } \
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, "%s expected AV, got 0x%08lX", (label), (unsigned long)g_av_code); \
} while (0)

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kIID_IRtwqPlatformEvents = { 0x63d9255a, 0x7ff1, 0x4b61, { 0x8f, 0xaf, 0xed, 0x64, 0x60, 0xd1, 0xaf, 0x53 } };
static const GUID kIID_IWMWriterSink = { 0x96406be4, 0x2b2b, 0x11d3, { 0xb3, 0x6b, 0x00, 0xc0, 0x4f, 0x61, 0x08, 0xff } };
static const GUID kIID_IWMIndexer = { 0x6d7cdc71, 0x9888, 0x11d3, { 0x8e, 0xdc, 0x00, 0xc0, 0x4f, 0x61, 0x09, 0xcf } };

/* Minimal IRtwqPlatformEvents */
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *InitializationComplete)(void *);
    HRESULT (STDMETHODCALLTYPE *ShutdownStart)(void *);
    HRESULT (STDMETHODCALLTYPE *ShutdownComplete)(void *);
} PevVtbl;
typedef struct { const PevVtbl *lpVtbl; volatile LONG refs; } PevObj;
static HRESULT STDMETHODCALLTYPE pev_qi(void *t, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    if (IsEqualGUID(r, &kIID_IUnknown) || IsEqualGUID(r, &kIID_IRtwqPlatformEvents)) {
        *p = t; InterlockedIncrement(&((PevObj *)t)->refs); return S_OK;
    }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE pev_addref(void *t) { return (ULONG)InterlockedIncrement(&((PevObj *)t)->refs); }
static ULONG STDMETHODCALLTYPE pev_release(void *t) { return (ULONG)InterlockedDecrement(&((PevObj *)t)->refs); }
static HRESULT STDMETHODCALLTYPE pev_noop(void *t) { (void)t; return S_OK; }
static const PevVtbl kPevVtbl = { pev_qi, pev_addref, pev_release, pev_noop, pev_noop, pev_noop };

static void test_rtworkq(void)
{
    HMODULE m = LoadLibraryA("rtworkq.dll");
    CHECK(m != NULL, "load rtworkq.dll");
    if (!m) return;

    HRESULT (WINAPI *pStartup)(void) = (void *)GetProcAddress(m, "RtwqStartup");
    HRESULT (WINAPI *pShutdown)(void) = (void *)GetProcAddress(m, "RtwqShutdown");
    HRESULT (WINAPI *pAlloc)(DWORD, DWORD *) = (void *)GetProcAddress(m, "RtwqAllocateWorkQueue");
    HRESULT (WINAPI *pUnlock)(DWORD) = (void *)GetProcAddress(m, "RtwqUnlockWorkQueue");
    HRESULT (WINAPI *pAddPer)(void *, IUnknown *, DWORD *) = (void *)GetProcAddress(m, "RtwqAddPeriodicCallback");
    HRESULT (WINAPI *pSetDl)(DWORD, LONGLONG, HANDLE *) = (void *)GetProcAddress(m, "RtwqSetDeadline");
    HRESULT (WINAPI *pCanDl)(HANDLE) = (void *)GetProcAddress(m, "RtwqCancelDeadline");
    HRESULT (WINAPI *pSetLR)(DWORD, BOOL) = (void *)GetProcAddress(m, "RtwqSetLongRunning");
    HRESULT (WINAPI *pGetTid)(DWORD, DWORD *) = (void *)GetProcAddress(m, "RtwqGetWorkQueueMMCSSTaskId");
    HRESULT (WINAPI *pRegPe)(void *) = (void *)GetProcAddress(m, "RtwqRegisterPlatformEvents");
    HRESULT (WINAPI *pBReg)(DWORD, LPCWSTR, DWORD, LONG, void *, IUnknown *) = (void *)GetProcAddress(m, "RtwqBeginRegisterWorkQueueWithMMCSS");
    HRESULT (WINAPI *pBUnreg)(DWORD, void *, IUnknown *) = (void *)GetProcAddress(m, "RtwqBeginUnregisterWorkQueueWithMMCSS");

    CHECK(pStartup && pShutdown && pAlloc && pUnlock && pAddPer && pSetDl && pCanDl && pSetLR && pGetTid && pRegPe && pBReg && pBUnreg,
          "rtworkq exports");
    if (!pStartup || !pShutdown) return;

    CHECK(pStartup() == S_OK, "RtwqStartup");

    DWORD q = 0;
    CHECK(pAlloc(0, NULL) == E_POINTER, "RtwqAllocateWorkQueue(0, NULL) == E_POINTER");
    CHECK(pAlloc(4, NULL) == E_POINTER, "RtwqAllocateWorkQueue(4, NULL) == E_POINTER");
    CHECK(pAlloc(4, &q) == E_INVALIDARG && q == 0, "RtwqAllocateWorkQueue(4, &q) == E_INVALIDARG");
    CHECK(pAlloc(0, &q) == S_OK && q != 0, "RtwqAllocateWorkQueue(0, &q) == S_OK");

    DWORD pk = 0;
    CHECK(pAddPer(NULL, NULL, &pk) == E_POINTER, "RtwqAddPeriodicCallback(NULL) == E_POINTER");

    HANDLE dh = NULL;
    CHECK(pSetDl(0xDEADu, 5000000LL, &dh) == S_OK && dh != NULL, "RtwqSetDeadline(0xDEAD) == S_OK");
    if (dh) CHECK(pCanDl(dh) == S_OK, "RtwqCancelDeadline");
    CHECK(pSetDl(0x99999u, 5000000LL, &dh) == (HRESULT)0xC00D36FFu, "RtwqSetDeadline invalid private queue");

    /* Reference-counted RtwqSetLongRunning */
    CHECK(pSetLR(q, FALSE) == E_INVALIDARG, "SetLongRunning(FALSE) at 0 -> E_INVALIDARG");
    CHECK(pSetLR(q, TRUE) == S_OK, "SetLongRunning(TRUE) 0->1");
    CHECK(pSetLR(q, TRUE) == S_OK, "SetLongRunning(TRUE) 1->2");
    CHECK(pSetLR(q, FALSE) == S_OK, "SetLongRunning(FALSE) 2->1");
    CHECK(pSetLR(q, FALSE) == S_OK, "SetLongRunning(FALSE) 1->0");
    CHECK(pSetLR(q, FALSE) == E_INVALIDARG, "SetLongRunning(FALSE) back at 0 -> E_INVALIDARG");

    DWORD tid = 99;
    CHECK(pGetTid(q, &tid) == E_FAIL, "GetWorkQueueMMCSSTaskId unregistered -> E_FAIL");

    PevObj pev = { &kPevVtbl, 1 };
    CHECK(pRegPe(NULL) == E_POINTER, "RegisterPlatformEvents(NULL) -> E_POINTER");
    CHECK(pRegPe(&pev) == E_UNEXPECTED, "RegisterPlatformEvents while started -> E_UNEXPECTED");

    CHECK(pBReg(0xDEADu, L"", 0, 0, NULL, NULL) == (HRESULT)0x8007060Eu, "BeginRegisterMMCSS empty class -> ERROR_INVALID_TASK_NAME");
    CHECK(pBUnreg(0xDEADu, NULL, NULL) == (HRESULT)0xC00D36B6u, "BeginUnregisterMMCSS unregistered -> MF_E_NOT_INITIALIZED");

    CHECK(pUnlock(q) == S_OK, "RtwqUnlockWorkQueue");
    CHECK(pShutdown() == S_OK, "RtwqShutdown");
}

static void test_evr(void)
{
    HMODULE m = LoadLibraryA("evr.dll");
    CHECK(m != NULL, "load evr.dll");
    if (!m) return;

    HRESULT (WINAPI *pStride)(DWORD, DWORD, LONG *) = (void *)GetProcAddress(m, "MFGetStrideForBitmapInfoHeader");
    HRESULT (WINAPI *pCreateMt)(const void *, void **) = (void *)GetProcAddress(m, "MFCreateVideoMediaType");
    HRESULT (WINAPI *pFromBmi)(const BITMAPINFOHEADER *, DWORD, DWORD, DWORD, UINT64, UINT64, UINT64, DWORD, void **) =
        (void *)GetProcAddress(m, "MFCreateVideoMediaTypeFromBitMapInfoHeader");
    HRESULT (WINAPI *pFromSurf)(IUnknown *, void **) = (void *)GetProcAddress(m, "MFCreateVideoSampleFromSurface");

    CHECK(pStride && pCreateMt && pFromBmi && pFromSurf, "evr exports");
    if (!pStride || !pCreateMt || !pFromBmi || !pFromSurf) return;

    LONG st = 123;
    CHECK(pStride(22u, 0, &st) == (HRESULT)0xC00D36B4u && st == 0, "MFGetStride width=0 -> MF_E_INVALIDMEDIATYPE");
    CHECK(pStride(0x32595559u, 0, &st) == (HRESULT)0xC00D36B4u && st == 0, "MFGetStride YUY2 width=0");
    CHECK(pStride(22u, 0, NULL) == E_POINTER, "MFGetStride NULL out -> E_POINTER");

    void *mt = NULL;
    CHECK(pCreateMt(NULL, &mt) == S_OK && mt != NULL, "MFCreateVideoMediaType(NULL) -> S_OK");
    if (mt) { IUnknown_Release((IUnknown *)mt); mt = NULL; }

    BITMAPINFOHEADER bmi;
    memset(&bmi, 0, sizeof(bmi));
    bmi.biSize = sizeof(bmi); bmi.biWidth = 64; bmi.biHeight = 48; bmi.biPlanes = 1; bmi.biBitCount = 32;
    CHECK(pFromBmi(&bmi, 1, 1, 2, 0, 30, 1, 0, &mt) == E_FAIL && mt == NULL, "MFCreateVideoMediaTypeFromBitMapInfoHeader -> E_FAIL");

    CHECK(pFromSurf(NULL, NULL) == E_INVALIDARG, "MFCreateVideoSampleFromSurface(NULL, NULL) -> E_INVALIDARG");
}

static void test_quartz(void)
{
    HMODULE m = LoadLibraryA("quartz.dll");
    CHECK(m != NULL, "load quartz.dll");
    if (!m) return;

    DWORD (WINAPI *pErrA)(HRESULT, LPSTR, DWORD) = (void *)GetProcAddress(m, "AMGetErrorTextA");
    DWORD (WINAPI *pErrW)(HRESULT, LPWSTR, DWORD) = (void *)GetProcAddress(m, "AMGetErrorTextW");
    LONG  (WINAPI *pToDb)(LONG) = (void *)GetProcAddress(m, "AmpFactorToDB");
    LONG  (WINAPI *pToAmp)(LONG) = (void *)GetProcAddress(m, "DBToAmpFactor");
    void  (WINAPI *pProxy)(const void ***, const CLSID **) = (void *)GetProcAddress(m, "GetProxyDllInfo");

    CHECK(pErrA && pErrW && pToDb && pToAmp && pProxy, "quartz exports");
    if (!pErrA || !pErrW || !pToDb || !pToAmp || !pProxy) return;

    char ba[128] = { 0 };
    WCHAR bw[128] = { 0 };
    CHECK(pErrA(S_OK, ba, 128) > 0 && ba[0] != 0, "AMGetErrorTextA(S_OK)");
    CHECK(pErrW(S_OK, bw, 128) > 0 && bw[0] != 0, "AMGetErrorTextW(S_OK)");
    CHECK(pErrA(S_FALSE, ba, 128) > 0 && ba[0] != 0, "AMGetErrorTextA(S_FALSE)");
    CHECK(pErrW(S_FALSE, bw, 128) > 0 && bw[0] != 0, "AMGetErrorTextW(S_FALSE)");

    CHECK(pToDb(-4668) == 0, "AmpFactorToDB(-4668) == 0");
    CHECK(pToDb(0) == -10000, "AmpFactorToDB(0) == -10000");
    CHECK(pToDb(65535) == 0, "AmpFactorToDB(65535) == 0");
    CHECK(pToDb(843) == -3780, "AmpFactorToDB(843) == -3780");
    CHECK(pToDb(12204) == -1450, "AmpFactorToDB(12204) == -1450");
    CHECK(pToDb(14309) == -1320, "AmpFactorToDB(14309) == -1320");

    CHECK(pToAmp(933) == 65535, "DBToAmpFactor(933) == 65535");
    CHECK(pToAmp(-10000) == 0, "DBToAmpFactor(-10000) == 0");
    CHECK(pToAmp(-4617) == 320, "DBToAmpFactor(-4617) == 320");
    CHECK(pToAmp(-4594) == 332, "DBToAmpFactor(-4594) == 332");
    CHECK(pToAmp(-728) == 28280, "DBToAmpFactor(-728) == 28280");
    CHECK(pToAmp(-1085) == 18684, "DBToAmpFactor(-1085) == 18684");

    const void **pinfo = (const void **)1;
    const CLSID *pclsid = (const CLSID *)1;
    pProxy(&pinfo, &pclsid);
    CHECK(pinfo == NULL && pclsid == NULL, "quartz!GetProxyDllInfo outputs NULL");
}

static void test_wmvcore_ksuser(void)
{
    HMODULE mw = LoadLibraryA("wmvcore.dll");
    CHECK(mw != NULL, "load wmvcore.dll");
    if (mw) {
        HRESULT (WINAPI *pVal)(BYTE *, DWORD *) = (void *)GetProcAddress(mw, "WMValidateData");
        HRESULT (WINAPI *pProt)(LPCWSTR, BOOL *) = (void *)GetProcAddress(mw, "WMIsContentProtected");
        HRESULT (WINAPI *pIdx)(void **) = (void *)GetProcAddress(mw, "WMCreateIndexer");
        HRESULT (WINAPI *pFs)(void **) = (void *)GetProcAddress(mw, "WMCreateWriterFileSink");
        HRESULT (WINAPI *pNs)(void **) = (void *)GetProcAddress(mw, "WMCreateWriterNetworkSink");
        HRESULT (WINAPI *pPs)(void **) = (void *)GetProcAddress(mw, "WMCreateWriterPushSink");
        HRESULT (WINAPI *volatile pSr)(IUnknown *, DWORD, void **) = (void *)GetProcAddress(mw, "WMCreateSyncReader");
        HRESULT (WINAPI *volatile pWr)(IUnknown *, void **) = (void *)GetProcAddress(mw, "WMCreateWriter");

        DWORD sz = 0;
        CHECK(pVal && pVal(NULL, &sz) == S_OK && sz == 512, "WMValidateData(NULL, &sz) -> 512 (got %lu)", (unsigned long)sz);
        BYTE b32[32] = { 0 };
        sz = 0;
        CHECK(pVal && pVal(b32, &sz) == (HRESULT)0xC00D07D1u && sz == 512, "WMValidateData(buf, 0) -> ASF_E_BUFFERTOOSMALL & 512");

        BOOL prot = FALSE;
        CHECK(pProt && pProt(L"C:\\nonexistent_wave_1193.wmv", &prot) == (HRESULT)0x80070002u && prot == TRUE,
              "WMIsContentProtected missing file -> FILE_NOT_FOUND & prot=TRUE");
        prot = FALSE;
        CHECK(pProt && pProt(NULL, &prot) == E_INVALIDARG && prot == FALSE, "WMIsContentProtected(NULL) -> E_INVALIDARG");

        void *o = NULL, *q = NULL;
        CHECK(pIdx && pIdx(&o) == S_OK && o != NULL, "WMCreateIndexer -> S_OK");
        if (o) {
            CHECK(IUnknown_QueryInterface((IUnknown *)o, &kIID_IWMIndexer, &q) == S_OK && q != NULL, "QI IWMIndexer");
            if (q) IUnknown_Release((IUnknown *)q);
            IUnknown_Release((IUnknown *)o); o = NULL;
        }
        CHECK(pFs && pFs(NULL) == E_UNEXPECTED, "WMCreateWriterFileSink(NULL) -> E_UNEXPECTED");
        CHECK(pFs && pFs(&o) == S_OK && o != NULL, "WMCreateWriterFileSink -> S_OK");
        if (o) {
            q = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)o, &kIID_IWMWriterSink, &q) == S_OK && q != NULL, "FileSink QI IWMWriterSink");
            if (q) IUnknown_Release((IUnknown *)q);
            IUnknown_Release((IUnknown *)o); o = NULL;
        }
        CHECK(pNs && pNs(NULL) == E_POINTER, "WMCreateWriterNetworkSink(NULL) -> E_POINTER");
        CHECK(pNs && pNs(&o) == S_OK && o != NULL, "WMCreateWriterNetworkSink -> S_OK");
        if (o) { IUnknown_Release((IUnknown *)o); o = NULL; }
        CHECK(pPs && pPs(&o) == S_OK && o != NULL, "WMCreateWriterPushSink -> S_OK");
        if (o) { IUnknown_Release((IUnknown *)o); o = NULL; }

        if (pSr) EXPECT_AV((void)pSr(NULL, 0, NULL), "WMCreateSyncReader(NULL, 0, NULL)");
        if (pWr) EXPECT_AV((void)pWr(NULL, NULL), "WMCreateWriter(NULL, NULL)");
    }

    HMODULE mk = LoadLibraryA("ksuser.dll");
    CHECK(mk != NULL, "load ksuser.dll");
    if (mk) {
        DWORD   (WINAPI *volatile pAlloc)(HANDLE, void *, HANDLE *) = (void *)GetProcAddress(mk, "KsCreateAllocator");
        HRESULT (WINAPI *volatile pAlloc2)(HANDLE, void *, HANDLE *) = (void *)GetProcAddress(mk, "KsCreateAllocator2");
        DWORD   (WINAPI *volatile pPin)(HANDLE, void *, DWORD, HANDLE *) = (void *)GetProcAddress(mk, "KsCreatePin");
        HANDLE h = NULL;
        if (pAlloc)  EXPECT_AV((void)pAlloc(NULL, NULL, &h), "KsCreateAllocator(NULL, NULL)");
        if (pAlloc2) EXPECT_AV((void)pAlloc2(NULL, NULL, &h), "KsCreateAllocator2(NULL, NULL)");
        if (pPin)    EXPECT_AV((void)pPin(NULL, NULL, 0, &h), "KsCreatePin(NULL, NULL)");
    }
}

static void test_winusb(void)
{
    HMODULE m = LoadLibraryA("winusb.dll");
    CHECK(m != NULL, "load winusb.dll");
    if (!m) return;

    BOOL (WINAPI *volatile pInit)(HANDLE, void **) = (void *)GetProcAddress(m, "WinUsb_Initialize");
    BOOL (WINAPI *pFree)(void *) = (void *)GetProcAddress(m, "WinUsb_Free");
    BOOL (WINAPI *volatile pGor)(void *, LPOVERLAPPED, LPDWORD, BOOL) = (void *)GetProcAddress(m, "WinUsb_GetOverlappedResult");

    CHECK(pInit && pFree && pGor, "winusb exports");
    if (!pInit || !pFree || !pGor) return;

    CHECK(pFree(NULL) == TRUE, "WinUsb_Free(NULL) -> TRUE");
    EXPECT_AV((void)pInit(INVALID_HANDLE_VALUE, NULL), "WinUsb_Initialize(INVALID, NULL)");
    OVERLAPPED ov;
    DWORD xfer = 0;
    memset(&ov, 0, sizeof(ov));
    EXPECT_AV((void)pGor(NULL, &ov, &xfer, FALSE), "WinUsb_GetOverlappedResult(NULL)");
}

typedef struct { UINT32 interactionId; UINT32 enable; } NinCfg;
typedef struct { UINT32 threshold; float distance; } NinCs;
typedef struct {
    UINT32 pointerType, pointerId, frameId, pointerFlags;
    HANDLE sourceDevice; HWND hwndTarget;
    POINT ptPixelLocation, ptHimetricLocation, ptPixelLocationRaw, ptHimetricLocationRaw;
    DWORD dwTime; UINT32 historyCount; INT32 InputData; DWORD dwKeyStates;
    UINT64 PerformanceCount; UINT32 ButtonChangeType;
} NinPtr;
static void CALLBACK nin_cb(void *cd, const void *out) { (void)cd; (void)out; }

static void test_ninput(void)
{
    HMODULE m = LoadLibraryA("ninput.dll");
    CHECK(m != NULL, "load ninput.dll");
    if (!m) return;

    HRESULT (WINAPI *pCreate)(HANDLE *) = (void *)GetProcAddress(m, "CreateInteractionContext");
    HRESULT (WINAPI *pDestroy)(HANDLE) = (void *)GetProcAddress(m, "DestroyInteractionContext");
    HRESULT (WINAPI *pSetCfg)(HANDLE, UINT32, const NinCfg *) = (void *)GetProcAddress(m, "SetInteractionConfigurationInteractionContext");
    HRESULT (WINAPI *pSetIn)(HANDLE, UINT32, float) = (void *)GetProcAddress(m, "SetInertiaParameterInteractionContext");
    HRESULT (WINAPI *pGetIn)(HANDLE, UINT32, float *) = (void *)GetProcAddress(m, "GetInertiaParameterInteractionContext");
    HRESULT (WINAPI *pSetCs)(HANDLE, UINT32, NinCs *) = (void *)GetProcAddress(m, "SetCrossSlideParametersInteractionContext");
    HRESULT (WINAPI *pGetCs)(HANDLE, UINT32, float *) = (void *)GetProcAddress(m, "GetCrossSlideParameterInteractionContext");
    HRESULT (WINAPI *pSetMw)(HANDLE, UINT32, float) = (void *)GetProcAddress(m, "SetMouseWheelParameterInteractionContext");
    HRESULT (WINAPI *pRegCb)(HANDLE, void (CALLBACK *)(void *, const void *), void *) = (void *)GetProcAddress(m, "RegisterOutputCallbackInteractionContext");
    HRESULT (WINAPI *pBuf)(HANDLE, UINT32, const NinPtr *) = (void *)GetProcAddress(m, "BufferPointerPacketsInteractionContext");
    HRESULT (WINAPI *pProcB)(HANDLE) = (void *)GetProcAddress(m, "ProcessBufferedPacketsInteractionContext");
    HRESULT (WINAPI *pProcF)(HANDLE, UINT32, UINT32, const NinPtr *) = (void *)GetProcAddress(m, "ProcessPointerFramesInteractionContext");

    HANDLE ic = NULL;
    CHECK(pCreate && pCreate(&ic) == S_OK && ic != NULL, "CreateInteractionContext");
    if (!ic) return;

    float v = 0.0f;
    CHECK(pSetIn(ic, 1, 0.002f) == S_OK, "SetInertiaParameter");
    CHECK(pGetIn(ic, 1, &v) == (HRESULT)0x8000000Eu && v == 0.0f, "GetInertiaParameter unconfigured -> E_ILLEGAL_METHOD_CALL");
    NinCs cs[2] = { { 0, 10.0f }, { 1, 20.0f } };
    CHECK(pSetCs(ic, 2, cs) == S_OK, "SetCrossSlideParameters");
    CHECK(pGetCs(ic, 0, &v) == (HRESULT)0x8000000Eu && v == 0.0f, "GetCrossSlideParameter unconfigured -> E_ILLEGAL_METHOD_CALL");

    /* Once configured, getters succeed */
    NinCfg cfg[2] = { { 1, 0x21u }, { 6, 0x01u } };
    CHECK(pSetCfg(ic, 2, cfg) == S_OK, "enable inertia + cross-slide");
    CHECK(pGetIn(ic, 1, &v) == S_OK && v > 0.0019f && v < 0.0021f, "GetInertiaParameter configured -> S_OK");
    CHECK(pGetCs(ic, 0, &v) == S_OK && v > 9.9f && v < 10.1f, "GetCrossSlideParameter configured -> S_OK");

    CHECK(pSetMw(ic, 3, 1.0f) == E_INVALIDARG, "SetMouseWheelParameter(SCALE, 1.0) -> E_INVALIDARG");
    CHECK(pSetMw(ic, 3, 2.0f) == S_OK, "SetMouseWheelParameter(SCALE, 2.0) -> S_OK");

    CHECK(pRegCb(NULL, NULL, NULL) == (HRESULT)0x80070006u, "RegisterOutputCallback(NULL, NULL) -> E_HANDLE");
    CHECK(pRegCb(ic, NULL, NULL) == E_POINTER, "RegisterOutputCallback(ic, NULL) -> E_POINTER");
    CHECK(pRegCb(ic, nin_cb, NULL) == S_OK, "RegisterOutputCallback(ic, cb) -> S_OK");

    NinPtr pi;
    memset(&pi, 0, sizeof(pi));
    pi.pointerType = 2; pi.pointerId = 1; pi.frameId = 1; pi.pointerFlags = 0x00010006u;
    pi.ptPixelLocation.x = 100; pi.ptPixelLocation.y = 100; pi.dwTime = 1000; pi.historyCount = 1;
    CHECK(pBuf(ic, 1, &pi) == S_OK, "BufferPointerPackets");
    CHECK(pProcB(ic) == (HRESULT)0x80400003u, "ProcessBufferedPackets NULL sourceDevice -> INPUT_E_PACKET");
    CHECK(pProcF(ic, 1, 1, &pi) == (HRESULT)0x80400003u, "ProcessPointerFrames NULL sourceDevice -> INPUT_E_PACKET");
    pi.sourceDevice = (HANDLE)(ULONG_PTR)1;
    CHECK(pProcF(ic, 1, 1, &pi) == S_OK, "ProcessPointerFrames valid sourceDevice -> S_OK");

    CHECK(pDestroy(ic) == S_OK, "DestroyInteractionContext");
}

static void test_shcore(void)
{
    HMODULE m = LoadLibraryA("shcore.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(m != NULL && ole != NULL, "load shcore.dll & ole32.dll");
    if (!m || !ole) return;

    int     (WINAPI *pScale)(int) = (void *)GetProcAddress(m, "GetScaleFactorForDevice");
    HRESULT (WINAPI *pIso)(BOOL *) = (void *)GetProcAddress(m, "IsProcessInIsolatedContainer");
    HRESULT (WINAPI *pWdag)(void *, BOOL *) = (void *)GetProcAddress(m, "IsProcessInWDAGContainer");
    HRESULT (WINAPI *pWs)(IStream *, PCWSTR) = (void *)GetProcAddress(m, "IStream_WriteStr");
    HRESULT (WINAPI *pCp)(IStream *, IStream *, DWORD) = (void *)GetProcAddress(m, "IStream_Copy");
    HRESULT (WINAPI *pQt)(DWORD, DWORD, DWORD, DWORD, void *, void **) = (void *)GetProcAddress(m, "SHTaskPoolQueueTask");
    HRESULT (WINAPI *pCreateStm)(HGLOBAL, BOOL, IStream **) = (void *)GetProcAddress(ole, "CreateStreamOnHGlobal");

    CHECK(pScale && pScale(0) > 0 && pScale(1) > 0 && pScale(2) > 0 && pScale(99) == 0,
          "GetScaleFactorForDevice 0..2 > 0, 99 == 0");

    BOOL b = TRUE;
    CHECK(pIso && pIso(NULL) == (HRESULT)ERROR_INVALID_PARAMETER, "IsProcessInIsolatedContainer(NULL) -> 0x57");
    CHECK(pIso && pIso(&b) == E_NOTIMPL && b == FALSE, "IsProcessInIsolatedContainer(&b) -> E_NOTIMPL");
    b = TRUE;
    CHECK(pWdag && pWdag(NULL, NULL) == (HRESULT)ERROR_INVALID_PARAMETER, "IsProcessInWDAGContainer(NULL) -> 0x57");
    CHECK(pWdag && pWdag(NULL, &b) == E_NOTIMPL && b == FALSE, "IsProcessInWDAGContainer(&b) -> E_NOTIMPL");

    if (pCreateStm && pWs && pCp) {
        IStream *s1 = NULL, *s2 = NULL;
        CHECK(pCreateStm(NULL, TRUE, &s1) == S_OK && pCreateStm(NULL, TRUE, &s2) == S_OK, "CreateStreamOnHGlobal");
        if (s1 && s2) {
            LARGE_INTEGER z; z.QuadPart = 0;
            CHECK(pWs(s1, L"ABC") == S_OK, "IStream_WriteStr"); /* 8 bytes: 2 + 3*2 */
            IStream_Seek(s1, z, STREAM_SEEK_SET, NULL);
            CHECK(pCp(s1, s2, 64) == E_FAIL, "IStream_Copy short read -> E_FAIL");
            IStream_Seek(s1, z, STREAM_SEEK_SET, NULL);
            IStream_Seek(s2, z, STREAM_SEEK_SET, NULL);
            CHECK(pCp(s1, s2, 8) == S_OK, "IStream_Copy exact read -> S_OK");
            IStream_Release(s1);
            IStream_Release(s2);
        }
    }

    if (pQt) EXPECT_AV((void)pQt(0, 0, 0, 0, NULL, NULL), "SHTaskPoolQueueTask NULL pTask");
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, av_veh);

    test_rtworkq();
    test_evr();
    test_quartz();
    test_wmvcore_ksuser();
    test_winusb();
    test_ninput();
    test_shcore();

    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        printf("WAVE_1193 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1193 OK (%d checks)\n", g_pass);
    return 0;
}
