/*
 * wave_1227_w24_s108_p3.c - Wave #24 sweep108 real Win11 26100 parity regression test:
 *   1. dxtrans.dll: DllEnumClassObjects(0)=S_OK / (9999)=S_FALSE, DllCanUnloadNow refcount,
 *                   DXLinearInterpolateArray nCount==1 direct copy & nCount>=2 interpolation,
 *                   DXDitherArray fmt==0 no-op & RGB555/RGB565 quantization.
 *   2. netcfgx.dll: DllGetClassObject(CLSID_CNetCfg)=CLASS_E_CLASSNOTAVAILABLE, DllCanUnloadNow=S_OK,
 *                   CoCreateInstance(CLSID_CNetCfg)=S_OK, NetPropPageProvider(NULL) AV.
 *   3. wlanui.dll:  WLInvokeProfileUI(NULL guid) AV, WLInvokeProfileUIFromXMLFile(NULL) -> 0xE.
 *   4. dsquery.dll: DllGetClassObject(CLSID_CommonQuery, bogus_iid)=CLASS_E_CLASSNOTAVAILABLE,
 *                   ICommonQuery::OpenQueryWindow(NULL)=E_INVALIDARG, bad cbStruct (0/4)=S_OK.
 *   5. pwrshplugin.dll: GetCLRVersionForPSVersion(NULL) 0xFFFA0000 (x64) / AV (x86),
 *                       WSManPluginStartup(NULL ctx) AV, PerformWSManPluginReportCompletion(NULL) 1 (x64) / AV (x86),
 *                       WSManPluginShell/Command/Send/Receive/Signal/Connect(NULL) preserve LastError==0.
 *   6. RtlRunOnce* / InitOnce*: exact STATUS_INVALID_PARAMETER_2 (0xC00000F0) / STATUS_INVALID_PARAMETER_3 (0xC00000F1),
 *                               sync-in-progress rejecting ASYNC Complete, InitOnceBeginInitialize(NULL pending) AV.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_checks = 0;
static int g_fails  = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

static volatile LONG  g_veh_armed;
static volatile DWORD g_veh_code;
static DWORD          g_main_tid;
static jmp_buf        g_veh_jb;

static LONG CALLBACK w1227_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed || GetCurrentThreadId() != g_main_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_veh_jb, 1);
}

#define EXPECT_AV(desc, stmt) do { \
    g_veh_code = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        stmt; \
        g_veh_armed = 0; \
        CHECK(0, "%s did not raise ACCESS_VIOLATION", (desc)); \
    } else { \
        CHECK(g_veh_code == 0xC0000005u, "%s raised %08lX expected C0000005", (desc), (unsigned long)g_veh_code); \
    } \
} while (0)

static void *gpa(HMODULE m, const char *s) { return m ? (void *)GetProcAddress(m, s) : NULL; }

static const GUID G_BOGUS           = { 0xDEADBEEF, 0x4242, 0x1080, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88 } };
static const GUID G_CLSID_CNetCfg   = { 0x5B035261, 0x40F9, 0x11D1, { 0xAA,0xEC,0x00,0x80,0x5F,0xC1,0x27,0x0E } };
static const GUID G_IID_INetCfg     = { 0xC0E8AE93, 0x306E, 0x11D1, { 0xAA,0xCF,0x00,0x80,0x5F,0xC1,0x27,0x0E } };
static const GUID G_CLSID_CommonQry = { 0x83BC5EC0, 0x6F2A, 0x11D0, { 0xA1,0xC4,0x00,0xAA,0x00,0xC1,0x6E,0x65 } };
static const GUID G_IID_ICommonQry  = { 0xAB50DEC0, 0x6F1D, 0x11D0, { 0xA1,0xC4,0x00,0xAA,0x00,0xC1,0x6E,0x65 } };

typedef struct { BYTE B, G, R, A; } W1227_DXS;
typedef struct { W1227_DXS *pSamples; ULONG cSamples; ULONG x; ULONG y; DWORD fmt; } W1227_DXDITHER;
typedef struct { float frac; unsigned short idx; BYTE weight; BYTE pad; } W1227_DXLIMAP;

static void test_dxtrans_parity(void)
{
    HMODULE m = LoadLibraryA("dxtrans.dll");
    CHECK(m != NULL, "dxtrans LoadLibraryA");
    if (!m) return;

    typedef HRESULT (WINAPI *fn_DCO)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_DCU)(void);
    typedef HRESULT (WINAPI *fn_Enum)(ULONG, GUID *, IUnknown **);
    typedef void    (WINAPI *fn_Dither)(const W1227_DXDITHER *);
    typedef void    (WINAPI *fn_Lerp)(const W1227_DXS *, W1227_DXLIMAP *, W1227_DXS *, ULONG);

    fn_DCO  pDCO  = (fn_DCO)gpa(m, "DllGetClassObject");
    fn_DCU  pDCU  = (fn_DCU)gpa(m, "DllCanUnloadNow");
    fn_Enum pEnum = (fn_Enum)gpa(m, "DllEnumClassObjects");
#ifdef _WIN64
    fn_Dither pDit = (fn_Dither)gpa(m, "?DXDitherArray@@YAXPEBUDXDITHERDESC@@@Z");
    fn_Lerp   pLrp = (fn_Lerp)gpa(m, "?DXLinearInterpolateArray@@YAXPEBVDXBASESAMPLE@@PEAUDXLIMAPINFO@@PEAV1@K@Z");
#else
    fn_Dither pDit = (fn_Dither)gpa(m, "?DXDitherArray@@YGXPBUDXDITHERDESC@@@Z");
    fn_Lerp   pLrp = (fn_Lerp)gpa(m, "?DXLinearInterpolateArray@@YGXPBVDXBASESAMPLE@@PAUDXLIMAPINFO@@PAV1@K@Z");
#endif
    CHECK(pDCO && pDCU && pEnum && pDit && pLrp, "dxtrans exports");
    if (!pDCO || !pDCU || !pEnum || !pDit || !pLrp) return;

    void *bad = (void *)(uintptr_t)1;
    CHECK(pDCO(&G_BOGUS, &IID_IClassFactory, &bad) == (HRESULT)0x80040111 && bad == NULL, "dxtrans DCO bogus");
    CHECK(pDCU() == S_OK, "dxtrans DCU idle");

    GUID g0; memset(&g0, 0, sizeof(g0));
    IUnknown *u0 = NULL, *u9 = (IUnknown *)(uintptr_t)1;
    CHECK(pEnum(0, &g0, &u0) == S_OK && u0 != NULL, "DllEnumClassObjects(0) == S_OK");
    CHECK(pDCU() == S_FALSE, "dxtrans DCU busy while class object held");
    if (u0) {
        IClassFactory *cf = NULL;
        CHECK(IUnknown_QueryInterface(u0, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "u0 QI IClassFactory");
        if (cf) IClassFactory_Release(cf);
        IUnknown_Release(u0);
    }
    CHECK(pDCU() == S_OK, "dxtrans DCU idle after release");
    CHECK(pEnum(9999u, &g0, &u9) == S_FALSE && u9 == NULL, "DllEnumClassObjects(9999) == S_FALSE");

    /* DXLinearInterpolateArray: nCount==1 copies pSrc[Index] directly (Win11 26100) */
    W1227_DXS lsrc[2] = { { 0, 100, 200, 255 }, { 200, 100, 0, 255 } };
    W1227_DXLIMAP map[2] = { { 0.5f, 0, 128, 0 }, { 0.0f, 1, 0, 0 } };
    W1227_DXS ldst[2] = { { 0, 0, 0, 0 }, { 0, 0, 0, 0 } };
    pLrp(lsrc, map, ldst, 1);
    CHECK(ldst[0].B == 0 && ldst[0].G == 100 && ldst[0].R == 200 && ldst[0].A == 255,
          "DXLinearInterpolateArray(1) got %u:%u:%u:%u", ldst[0].B, ldst[0].G, ldst[0].R, ldst[0].A);
    pLrp(lsrc, map, ldst, 2);
    CHECK(ldst[0].B >= 99 && ldst[0].B <= 101 && ldst[0].G == 100 && ldst[0].R >= 99 && ldst[0].R <= 101 &&
          ldst[1].B == 200 && ldst[1].G == 100 && ldst[1].R == 0 && ldst[1].A == 255,
          "DXLinearInterpolateArray(2) got [0]=%u:%u:%u [1]=%u:%u:%u",
          ldst[0].B, ldst[0].G, ldst[0].R, ldst[1].B, ldst[1].G, ldst[1].R);

    /* DXDitherArray: fmt==0 leaves samples unchanged; RGB555/RGB565 quantizes */
    W1227_DXS dpx[4] = { {123,123,123,255}, {123,123,123,255}, {123,123,123,255}, {123,123,123,255} };
    W1227_DXDITHER dd = { dpx, 4, 0, 0, 0 };
    pDit(&dd);
    CHECK(dpx[0].B == 123 && dpx[0].G == 123 && dpx[0].R == 123,
          "DXDitherArray(fmt=0) got %u:%u:%u", dpx[0].B, dpx[0].G, dpx[0].R);
    dd.fmt = 6; /* DXPF_RGB565 */
    pDit(&dd);
    CHECK((dpx[0].R & 7) == 0 && (dpx[0].G & 3) == 0 && (dpx[0].B & 7) == 0,
          "DXDitherArray(RGB565) got %u:%u:%u", dpx[0].B, dpx[0].G, dpx[0].R);
}

static void test_netcfgx_parity(void)
{
    HMODULE m = LoadLibraryA("netcfgx.dll");
    CHECK(m != NULL, "netcfgx LoadLibraryA");
    if (!m) return;

    typedef HRESULT (WINAPI *fn_DCO)(const GUID *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_DCU)(void);
    typedef BOOL    (WINAPI *fn_Prop)(void *, void *, LPARAM);

    fn_DCO  pDCO  = (fn_DCO)gpa(m, "DllGetClassObject");
    fn_DCU  pDCU  = (fn_DCU)gpa(m, "DllCanUnloadNow");
    fn_Prop pProp = (fn_Prop)gpa(m, "NetPropPageProvider");
    CHECK(pDCO && pDCU && pProp, "netcfgx exports");
    if (!pDCO || !pDCU || !pProp) return;

    void *cf = (void *)(uintptr_t)1;
    CHECK(pDCO(&G_CLSID_CNetCfg, &IID_IClassFactory, &cf) == (HRESULT)0x80040111 && cf == NULL,
          "netcfgx DCO(CLSID_CNetCfg) == CLASS_E_CLASSNOTAVAILABLE");
    CHECK(pDCO(&G_CLSID_CNetCfg, &G_BOGUS, &cf) == (HRESULT)0x80040111, "netcfgx DCO bogus iid");
    CHECK(pDCU() == S_OK, "netcfgx DllCanUnloadNow == S_OK");

    /* CoCreateInstance(CLSID_CNetCfg) still works! */
    void *nc = NULL;
    CHECK(CoCreateInstance(&G_CLSID_CNetCfg, NULL, CLSCTX_INPROC_SERVER, &G_IID_INetCfg, &nc) == S_OK && nc != NULL,
          "CoCreateInstance(CLSID_CNetCfg, IID_INetCfg)");
    if (nc) IUnknown_Release((IUnknown *)nc);
    nc = NULL;
    CHECK(CoCreateInstance(&G_CLSID_CNetCfg, NULL, CLSCTX_INPROC_SERVER, &G_BOGUS, &nc) == E_NOINTERFACE,
          "CoCreateInstance(CLSID_CNetCfg, bogus)");

    EXPECT_AV("NetPropPageProvider(NULL, NULL, 0)", (void)pProp(NULL, NULL, 0));
}

static void test_wlanui_dsquery_parity(void)
{
    /* wlanui */
    HMODULE mw = LoadLibraryA("wlanui.dll");
    CHECK(mw != NULL, "wlanui LoadLibraryA");
    if (mw) {
        typedef HRESULT (WINAPI *fn_Inv)(HWND, const GUID *, const WCHAR *, DWORD, DWORD, void *, void *, DWORD *);
        typedef HRESULT (WINAPI *fn_Xml)(HWND, const WCHAR *, DWORD, DWORD, const GUID *, void *, void *, void *, WCHAR **, DWORD *);
        fn_Inv pInv = (fn_Inv)gpa(mw, "WLInvokeProfileUI");
        fn_Xml pXml = (fn_Xml)gpa(mw, "WLInvokeProfileUIFromXMLFile");
        CHECK(pInv && pXml, "wlanui exports");
        if (pInv && pXml) {
            DWORD rsn = 0;
            EXPECT_AV("WLInvokeProfileUI(NULL guid)", (void)pInv(NULL, NULL, L"Prof", 0, 0, NULL, NULL, &rsn));
            WCHAR *xml = (WCHAR *)(uintptr_t)1;
            HRESULT h1 = pXml(NULL, NULL, 0, 0, &G_BOGUS, NULL, NULL, NULL, &xml, &rsn);
            HRESULT h2 = pXml(NULL, NULL, 0, 0, NULL, NULL, NULL, NULL, NULL, NULL);
            CHECK(h1 == (HRESULT)0x0000000Eu && xml == NULL && h2 == (HRESULT)0x0000000Eu,
                  "WLInvokeProfileUIFromXMLFile(NULL) h1=%08lX h2=%08lX xml=%p",
                  (unsigned long)h1, (unsigned long)h2, (void *)xml);
        }
    }

    /* dsquery */
    HMODULE md = LoadLibraryA("dsquery.dll");
    CHECK(md != NULL, "dsquery LoadLibraryA");
    if (md) {
        typedef HRESULT (WINAPI *fn_DCO)(const GUID *, const GUID *, void **);
        typedef struct {
            DWORD cbStruct, dwFlags;
            GUID clsidHandler; void *pHandlerParameters;
            GUID clsidDefaultForm; void *pPersistQuery; void *pFormParameters;
        } W1227_OQW;
        typedef HRESULT (STDMETHODCALLTYPE *fn_OQW)(void *, HWND, W1227_OQW *, void **);

        fn_DCO pDCO = (fn_DCO)gpa(md, "DllGetClassObject");
        CHECK(pDCO != NULL, "dsquery DCO");
        if (pDCO) {
            IClassFactory *cf = NULL;
            void *bad = (void *)(uintptr_t)1;
            CHECK(pDCO(&G_CLSID_CommonQry, &IID_IClassFactory, (void **)&cf) == S_OK && cf != NULL, "dsq DCO valid");
            CHECK(pDCO(&G_CLSID_CommonQry, &G_BOGUS, &bad) == (HRESULT)0x80040111 && bad == NULL,
                  "dsq DCO(valid clsid, bogus iid) == CLASS_E_CLASSNOTAVAILABLE");
            if (cf) {
                void *cq = NULL;
                CHECK(IClassFactory_CreateInstance(cf, NULL, &G_IID_ICommonQry, &cq) == S_OK && cq != NULL, "dsq create");
                if (cq) {
                    fn_OQW pOqw = (fn_OQW)((*(void ***)cq)[3]);
                    W1227_OQW oqw;
                    memset(&oqw, 0, sizeof(oqw));
                    CHECK(pOqw(cq, NULL, NULL, NULL) == E_INVALIDARG, "dsq OQW(NULL) == E_INVALIDARG");
                    oqw.cbStruct = 0;
                    CHECK(pOqw(cq, NULL, &oqw, NULL) == S_OK, "dsq OQW(cbStruct=0) == S_OK");
                    oqw.cbStruct = 4;
                    CHECK(pOqw(cq, NULL, &oqw, NULL) == S_OK, "dsq OQW(cbStruct=4) == S_OK");
                    oqw.cbStruct = sizeof(oqw);
                    CHECK(pOqw(cq, NULL, &oqw, NULL) == S_FALSE, "dsq OQW(valid cbStruct) == S_FALSE");
                    IUnknown_Release((IUnknown *)cq);
                }
                IClassFactory_Release(cf);
            }
        }
    }
}

static void test_pwrshplugin_parity(void)
{
    HMODULE m = LoadLibraryA("pwrshplugin.dll");
    CHECK(m != NULL, "pwrshplugin LoadLibraryA");
    if (!m) return;

    typedef DWORD (WINAPI *fn_Clr)(const WCHAR *, WCHAR *, DWORD *);
    typedef DWORD (WINAPI *fn_Rep)(void *, DWORD, DWORD, const WCHAR *);
    typedef DWORD (WINAPI *fn_Start)(DWORD, const WCHAR *, const WCHAR *, void **);
    typedef void  (WINAPI *fn_Rel1)(void *);
    typedef void  (WINAPI *fn_Rel2)(void *, void *);
    typedef void  (WINAPI *fn_Shell)(void *, void *, DWORD, void *, void *);
    typedef void  (WINAPI *fn_Cmd)(void *, DWORD, void *, const WCHAR *, void *);
    typedef void  (WINAPI *fn_Send)(void *, DWORD, void *, void *, const WCHAR *, void *);
    typedef void  (WINAPI *fn_Recv)(void *, DWORD, void *, void *, void *);
    typedef void  (WINAPI *fn_Sig)(void *, DWORD, void *, void *, const WCHAR *);
    typedef void  (WINAPI *fn_Conn)(void *, DWORD, void *, void *, void *);

    fn_Clr   pClr   = (fn_Clr)gpa(m, "GetCLRVersionForPSVersion");
    fn_Rep   pRep   = (fn_Rep)gpa(m, "PerformWSManPluginReportCompletion");
    fn_Start pStart = (fn_Start)gpa(m, "WSManPluginStartup");
    fn_Rel1  pRelSh = (fn_Rel1)gpa(m, "WSManPluginReleaseShellContext");
    fn_Rel2  pRelCm = (fn_Rel2)gpa(m, "WSManPluginReleaseCommandContext");
    fn_Shell pShell = (fn_Shell)gpa(m, "WSManPluginShell");
    fn_Cmd   pCmd   = (fn_Cmd)gpa(m, "WSManPluginCommand");
    fn_Send  pSend  = (fn_Send)gpa(m, "WSManPluginSend");
    fn_Recv  pRecv  = (fn_Recv)gpa(m, "WSManPluginReceive");
    fn_Sig   pSig   = (fn_Sig)gpa(m, "WSManPluginSignal");
    fn_Conn  pConn  = (fn_Conn)gpa(m, "WSManPluginConnect");
    CHECK(pClr && pRep && pStart && pRelSh && pRelCm && pShell && pCmd && pSend && pRecv && pSig && pConn,
          "pwrshplugin exports");
    if (!pClr || !pRep || !pStart) return;

#ifdef _WIN64
    CHECK(pClr(NULL, NULL, NULL) == 0xFFFA0000u, "GetCLRVersionForPSVersion(NULL) x64 == 0xFFFA0000");
    CHECK(pRep(NULL, 0, 0, NULL) == 1u, "PerformWSManPluginReportCompletion(NULL) x64 == 1");
#else
    EXPECT_AV("GetCLRVersionForPSVersion(NULL) x86", (void)pClr(NULL, NULL, NULL));
    EXPECT_AV("PerformWSManPluginReportCompletion(NULL) x86", (void)pRep(NULL, 0, 0, NULL));
#endif
    EXPECT_AV("WSManPluginStartup(0, NULL, NULL, NULL)", (void)pStart(0, NULL, NULL, NULL));
    EXPECT_AV("WSManPluginStartup(1, NULL, NULL, NULL)", (void)pStart(1, NULL, NULL, NULL));

    pRelSh(NULL);
    pRelCm(NULL, NULL);

    SetLastError(0); pShell(NULL, NULL, 0, NULL, NULL); CHECK(GetLastError() == 0, "WSManPluginShell(NULL) GLE==0");
    SetLastError(0); pCmd(NULL, 0, NULL, NULL, NULL);   CHECK(GetLastError() == 0, "WSManPluginCommand(NULL) GLE==0");
    SetLastError(0); pSend(NULL, 0, NULL, NULL, NULL, NULL); CHECK(GetLastError() == 0, "WSManPluginSend(NULL) GLE==0");
    SetLastError(0); pRecv(NULL, 0, NULL, NULL, NULL);  CHECK(GetLastError() == 0, "WSManPluginReceive(NULL) GLE==0");
    SetLastError(0); pSig(NULL, 0, NULL, NULL, NULL);   CHECK(GetLastError() == 0, "WSManPluginSignal(NULL) GLE==0");
    SetLastError(0); pConn(NULL, 0, NULL, NULL, NULL);  CHECK(GetLastError() == 0, "WSManPluginConnect(NULL) GLE==0");
}

static void test_runonce_initonce_parity(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    typedef void (WINAPI *fn_Init)(void *);
    typedef LONG (WINAPI *fn_Beg)(void *, ULONG, PVOID *);
    typedef LONG (WINAPI *fn_Comp)(void *, ULONG, PVOID);

    fn_Init pInit = (fn_Init)gpa(nt, "RtlRunOnceInitialize");
    fn_Beg  pBeg  = (fn_Beg)gpa(nt, "RtlRunOnceBeginInitialize");
    fn_Comp pComp = (fn_Comp)gpa(nt, "RtlRunOnceComplete");
    CHECK(pInit && pBeg && pComp, "RtlRunOnce* exports");
    if (!pInit || !pBeg || !pComp) return;

    /* Exact 9-step rsm sequence from Win11 26100 */
    INIT_ONCE ro;
    pInit(&ro);
    PVOID ctx = NULL;
    CHECK(pBeg(&ro, 0x1u, &ctx) == (LONG)0xC0000001u, "rsm[1] CHECK_ONLY fresh == STATUS_UNSUCCESSFUL");
    CHECK(pBeg(&ro, 0x3u, &ctx) == (LONG)0xC00000F0u, "rsm[2] CHECK_ONLY|ASYNC == STATUS_INVALID_PARAMETER_2");
    CHECK(pComp(&ro, 0u, (PVOID)(uintptr_t)0x1060u) == (LONG)0xC0000001u, "rsm[3] Complete fresh == STATUS_UNSUCCESSFUL");
    CHECK(pBeg(&ro, 0u, &ctx) == 0x00000103L, "rsm[4] sync Begin == STATUS_PENDING");
    CHECK(pComp(&ro, 0x4u, (PVOID)(uintptr_t)0x1060u) == (LONG)0xC00000F1u, "rsm[5] INIT_FAILED+ctx == STATUS_INVALID_PARAMETER_3");
    CHECK(pComp(&ro, 0x6u, NULL) == (LONG)0xC00000F0u, "rsm[6] INIT_FAILED|ASYNC == STATUS_INVALID_PARAMETER_2");
    CHECK(pComp(&ro, 0x2u, (PVOID)(uintptr_t)0x1060u) == (LONG)0xC00000F0u, "rsm[7] ASYNC Complete on sync-in-progress == STATUS_INVALID_PARAMETER_2");
    CHECK(pComp(&ro, 0u, (PVOID)(uintptr_t)0x1060u) == 0L, "rsm[8] sync Complete still succeeds == STATUS_SUCCESS");
    CHECK(pComp(&ro, 0u, (PVOID)(uintptr_t)0x1064u) == (LONG)0xC0000001u, "rsm[9] duplicate Complete == STATUS_UNSUCCESSFUL");

    /* Invalid flag bits -> STATUS_INVALID_PARAMETER_2 */
    INIT_ONCE ro2;
    pInit(&ro2);
    CHECK(pBeg(&ro2, 0x100u, NULL) == (LONG)0xC00000F0u, "RtlRunOnceBeginInitialize(0x100) == STATUS_INVALID_PARAMETER_2");
    CHECK(pComp(&ro2, 0x100u, NULL) == (LONG)0xC00000F0u, "RtlRunOnceComplete(0x100) == STATUS_INVALID_PARAMETER_2");

    /* Win32 InitOnce: sync-in-progress rejects INIT_ONCE_ASYNC, then still completes synchronously */
    INIT_ONCE io;
    InitOnceInitialize(&io);
    BOOL pend = FALSE;
    SetLastError(0);
    CHECK(!InitOnceBeginInitialize(&io, 0x100u, &pend, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "InitOnceBeginInitialize(0x100) -> FALSE + ERROR_INVALID_PARAMETER");
    CHECK(InitOnceBeginInitialize(&io, 0, &pend, NULL) && pend, "InitOnceBeginInitialize sync");
    SetLastError(0);
    CHECK(!InitOnceComplete(&io, INIT_ONCE_ASYNC, (PVOID)(uintptr_t)0x1060u) && GetLastError() == ERROR_INVALID_PARAMETER,
          "InitOnceComplete(ASYNC on sync-in-progress) rejected");
    CHECK(InitOnceComplete(&io, 0, (PVOID)(uintptr_t)0x1060u), "InitOnceComplete sync succeeds after rejected async");

    /* Win32 InitOnceBeginInitialize with NULL pending raises ACCESS_VIOLATION (Win11 26100) */
    INIT_ONCE io_null;
    InitOnceInitialize(&io_null);
    EXPECT_AV("InitOnceBeginInitialize(0, NULL pending)", (void)InitOnceBeginInitialize(&io_null, 0, NULL, NULL));
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, w1227_veh);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);

    test_dxtrans_parity();
    test_netcfgx_parity();
    test_wlanui_dsquery_parity();
    test_pwrshplugin_parity();
    test_runonce_initonce_parity();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails == 0) {
        printf("WAVE_1227 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "WAVE_1227 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
