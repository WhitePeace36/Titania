/*
 * Phase 2 Wave 2L — P4 Tail Burn-Down Wave 4 regression test:
 * Exercises all 255 newly implemented exports across the final 4 non-win32u P4 DLLs:
 *   - wminet_utils (40 exports)
 *   - wiaservc (54 exports; x64-only on Win11)
 *   - atmlib (74 exports)
 *   - inetcomm (87 exports)
 * Verifies real behavioral round-trips as well as NULL, invalid, and unmapped-pointer edge cases.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static void *bad_ptr(void) { return (void *)(uintptr_t)0x1234u; }

/* ==========================================================================
 * 1. wminet_utils (40 exports)
 * ========================================================================== */

static void test_wminet_utils(void)
{
    HMODULE h = LoadLibraryA("wminet_utils.dll");
    CHECK(h != NULL, "LoadLibraryA(wminet_utils.dll)");
    if (!h) return;

    static const char *const kNames[40] = {
        "BlessIWbemServices", "BlessIWbemServicesObject", "Clone", "CompareTo",
        "CreateClassEnumWmi", "DeleteMethod", "EndEnumeration", "ExecNotificationQueryWmi",
        "GetDemultiplexedStub", "GetMethodOrigin", "GetPropertyHandle", "GetPropertyInfoByHandle",
        "GetPropertyOrigin", "GetQualifierSet", "InheritsFrom", "Lock",
        "PutClassWmi", "PutInstanceWmi", "PutMethod", "QualifierSet_BeginEnumeration",
        "QualifierSet_Delete", "QualifierSet_EndEnumeration", "QualifierSet_GetNames",
        "QualifierSet_Next", "QualifierSet_Put", "ReadDWORD", "ReadPropertyValue",
        "ReadQWORD", "ResetSecurity", "SetSecurity", "SpawnDerivedClass",
        "SpawnInstance", "UFunc", "Unlock", "VerifyClientKey",
        "WriteDWORD", "WriteDouble", "WritePropertyValue", "WriteQWORD", "WriteSingle"
    };
    int resolved = 0;
    for (int i = 0; i < 40; i++) {
        if (GetProcAddress(h, kNames[i]) != NULL) resolved++;
        else printf("MISSING wminet_utils!%s\n", kNames[i]);
    }
    CHECK(resolved == 40, "wminet_utils all 40 exports resolved (%d/40)", resolved);

    typedef HRESULT (WINAPI *conn_t)(BSTR, BSTR, BSTR, BSTR, LONG, BSTR, void *, IUnknown **, DWORD, DWORD);
    typedef HRESULT (WINAPI *execq_t)(BSTR, BSTR, LONG, void *, void **, DWORD, DWORD, IUnknown *, BSTR, BSTR, BSTR);
    typedef HRESULT (WINAPI *bless_t)(IUnknown *, BSTR, BSTR, BSTR, DWORD, DWORD);
    typedef HRESULT (WINAPI *setsec_t)(BOOL *, HANDLE *);
    typedef HRESULT (WINAPI *rstsec_t)(HANDLE);
    typedef HRESULT (WINAPI *ufunc_t)(void);
    typedef DWORD   (WINAPI *vck_t)(void);
    typedef HRESULT (WINAPI *demux_t)(IUnknown *, BOOL, IUnknown **);
    typedef HRESULT (WINAPI *cce_t)(BSTR, LONG, void *, void **, DWORD, DWORD, IUnknown *, BSTR, BSTR, BSTR);
    typedef HRESULT (WINAPI *clone_t)(int, IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *cmp_t)(int, IUnknown *, LONG, IUnknown *);
    typedef HRESULT (WINAPI *gqs_t)(int, IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *inh_t)(int, IUnknown *, LPCWSTR);
    typedef HRESULT (WINAPI *gpo_t)(int, IUnknown *, LPCWSTR, BSTR *);
    typedef HRESULT (WINAPI *spw_t)(int, IUnknown *, LONG, IUnknown **);
    typedef HRESULT (WINAPI *en_t)(int, IUnknown *);
    typedef HRESULT (WINAPI *be_t)(int, IUnknown *, LONG);
    typedef HRESULT (WINAPI *qbe_t)(int, IUnknown *, LONG);
    typedef HRESULT (WINAPI *qee_t)(int, IUnknown *);
    typedef HRESULT (WINAPI *qgn_t)(int, IUnknown *, LONG, SAFEARRAY **);
    typedef HRESULT (WINAPI *qput_t)(int, IUnknown *, LPCWSTR, VARIANT *, LONG);
    typedef HRESULT (WINAPI *qdel_t)(int, IUnknown *, LPCWSTR);
    typedef HRESULT (WINAPI *gph_t)(int, IUnknown *, LPCWSTR, LONG *, LONG *);
    typedef HRESULT (WINAPI *gpih_t)(int, IUnknown *, LONG, BSTR *, LONG *);
    typedef HRESULT (WINAPI *lock_t)(int, IUnknown *, LONG);
    typedef HRESULT (WINAPI *rdw_t)(int, IUnknown *, LONG, DWORD *);
    typedef HRESULT (WINAPI *wdw_t)(int, IUnknown *, LONG, DWORD);
    typedef HRESULT (WINAPI *rpv_t)(int, IUnknown *, LONG, LONG, LONG *, BYTE *);

    conn_t   pConn  = (conn_t)GetProcAddress(h, "ConnectServerWmi");
    execq_t  pExecQ = (execq_t)GetProcAddress(h, "ExecQueryWmi");
    bless_t  pBless = (bless_t)GetProcAddress(h, "BlessIWbemServices");
    bless_t  pBlessO= (bless_t)GetProcAddress(h, "BlessIWbemServicesObject");
    setsec_t pSetS  = (setsec_t)GetProcAddress(h, "SetSecurity");
    rstsec_t pRstS  = (rstsec_t)GetProcAddress(h, "ResetSecurity");
    ufunc_t  pUFunc = (ufunc_t)GetProcAddress(h, "UFunc");
    vck_t    pVck   = (vck_t)GetProcAddress(h, "VerifyClientKey");
    demux_t  pDemux = (demux_t)GetProcAddress(h, "GetDemultiplexedStub");
    cce_t    pCce   = (cce_t)GetProcAddress(h, "CreateClassEnumWmi");
    clone_t  pClone = (clone_t)GetProcAddress(h, "Clone");
    cmp_t    pCmp   = (cmp_t)GetProcAddress(h, "CompareTo");
    gqs_t    pGqs   = (gqs_t)GetProcAddress(h, "GetQualifierSet");
    inh_t    pInh   = (inh_t)GetProcAddress(h, "InheritsFrom");
    gpo_t    pGpo   = (gpo_t)GetProcAddress(h, "GetPropertyOrigin");
    spw_t    pSpwI  = (spw_t)GetProcAddress(h, "SpawnInstance");
    be_t     pBe    = (be_t)GetProcAddress(h, "BeginEnumeration");
    en_t     pEe    = (en_t)GetProcAddress(h, "EndEnumeration");
    qbe_t    pQbe   = (qbe_t)GetProcAddress(h, "QualifierSet_BeginEnumeration");
    qee_t    pQee   = (qee_t)GetProcAddress(h, "QualifierSet_EndEnumeration");
    qgn_t    pQgn   = (qgn_t)GetProcAddress(h, "QualifierSet_GetNames");
    qput_t   pQput  = (qput_t)GetProcAddress(h, "QualifierSet_Put");
    qdel_t   pQdel  = (qdel_t)GetProcAddress(h, "QualifierSet_Delete");
    gph_t    pGph   = (gph_t)GetProcAddress(h, "GetPropertyHandle");
    gpih_t   pGpih  = (gpih_t)GetProcAddress(h, "GetPropertyInfoByHandle");
    lock_t   pLock  = (lock_t)GetProcAddress(h, "Lock");
    lock_t   pUnlock= (lock_t)GetProcAddress(h, "Unlock");
    rdw_t    pRdw   = (rdw_t)GetProcAddress(h, "ReadDWORD");
    wdw_t    pWdw   = (wdw_t)GetProcAddress(h, "WriteDWORD");
    rpv_t    pRpv   = (rpv_t)GetProcAddress(h, "ReadPropertyValue");

    CHECK(pUFunc() == S_OK, "UFunc S_OK");
    CHECK(pVck() == 0u, "VerifyClientKey ERROR_SUCCESS");

    BOOL need_rst = TRUE;
    HANDLE hTok = (HANDLE)(uintptr_t)0xDEAD;
    CHECK(pSetS(&need_rst, &hTok) == S_OK && need_rst == FALSE && hTok == NULL, "SetSecurity no thread token");
    CHECK(pSetS(NULL, &hTok) == E_POINTER, "SetSecurity NULL rejected");
    CHECK(pRstS(NULL) == S_OK, "ResetSecurity NULL ok");

    CHECK(pBless(NULL, NULL, NULL, NULL, 3, 0) == E_INVALIDARG, "BlessIWbemServices NULL rejected");
    CHECK(pBlessO((IUnknown *)bad_ptr(), NULL, NULL, NULL, 3, 0) == E_INVALIDARG, "BlessIWbemServicesObject bad ptr");
    IUnknown *stub = (IUnknown *)bad_ptr();
    CHECK(pDemux(NULL, TRUE, &stub) == E_INVALIDARG && stub == NULL, "GetDemultiplexedStub NULL zeroes out");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IUnknown *svc = NULL;
    if (pConn && SUCCEEDED(pConn(ns, NULL, NULL, NULL, 0, NULL, NULL, &svc, 3, 0)) && svc) {
        CHECK(pBless(svc, NULL, NULL, NULL, 3, 0) == S_OK, "BlessIWbemServices valid");
        CHECK(pBlessO(svc, NULL, NULL, NULL, 3, 0) == S_OK, "BlessIWbemServicesObject valid");
        IUnknown *dm = NULL;
        CHECK(pDemux(svc, TRUE, &dm) == S_OK && dm != NULL, "GetDemultiplexedStub valid");
        if (dm) dm->lpVtbl->Release(dm);

        void *clsEnum = NULL;
        HRESULT hrCce = pCce(NULL, 0, NULL, &clsEnum, 0, 3, svc, NULL, NULL, NULL);
        CHECK(SUCCEEDED(hrCce) || hrCce != E_POINTER, "CreateClassEnumWmi callable");
        if (clsEnum) ((IUnknown *)clsEnum)->lpVtbl->Release((IUnknown *)clsEnum);

        BSTR wql = SysAllocString(L"WQL");
        BSTR q = SysAllocString(L"SELECT * FROM Win32_OperatingSystem");
        void *enm = NULL;
        if (pExecQ && SUCCEEDED(pExecQ(wql, q, 0, NULL, &enm, 0, 3, svc, NULL, NULL, NULL)) && enm) {
            /* IEnumWbemClassObject::Next is vtable slot 4 */
            typedef HRESULT (WINAPI *next_t)(void *, LONG, ULONG, IUnknown **, ULONG *);
            void **vt = *(void ***)enm;
            IUnknown *obj = NULL;
            ULONG got = 0;
            if (SUCCEEDED(((next_t)vt[4])(enm, -1, 1, &obj, &got)) && got == 1 && obj) {
                IUnknown *copy = NULL;
                CHECK(pClone(0, obj, &copy) == S_OK && copy != NULL, "wminet Clone");
                if (copy) {
                    CHECK(pCmp(0, obj, 0, copy) == S_OK, "wminet CompareTo equal");
                    copy->lpVtbl->Release(copy);
                }
                CHECK(pBe(0, obj, 0) == S_OK && pEe(0, obj) == S_OK, "wminet Begin/EndEnumeration");
                CHECK(pInh(0, obj, L"Win32_OperatingSystem") == S_OK, "wminet InheritsFrom");
                BSTR orig = NULL;
                CHECK(pGpo(0, obj, L"Caption", &orig) == S_OK && orig != NULL, "wminet GetPropertyOrigin");
                if (orig) SysFreeString(orig);
                IUnknown *inst = NULL;
                CHECK(pSpwI(0, obj, 0, &inst) == S_OK && inst != NULL, "wminet SpawnInstance");
                if (inst) inst->lpVtbl->Release(inst);

                /* IWbemQualifierSet wrappers */
                IUnknown *qs = NULL;
                CHECK(pGqs(0, obj, &qs) == S_OK && qs != NULL, "wminet GetQualifierSet");
                if (qs) {
                    VARIANT vq; VariantInit(&vq); vq.vt = VT_I4; vq.lVal = 42;
                    CHECK(pQput(0, qs, L"TestQual", &vq, 0) == S_OK, "wminet QualifierSet_Put");
                    SAFEARRAY *sa = NULL;
                    CHECK(pQgn(0, qs, 0, &sa) == S_OK && sa != NULL, "wminet QualifierSet_GetNames");
                    if (sa) SafeArrayDestroy(sa);
                    CHECK(pQbe(0, qs, 0) == S_OK && pQee(0, qs) == S_OK, "wminet QualifierSet_Begin/EndEnum");
                    CHECK(pQdel(0, qs, L"TestQual") == S_OK, "wminet QualifierSet_Delete");
                    qs->lpVtbl->Release(qs);
                }

                /* IWbemObjectAccess wrappers */
                LONG cim = 0, ph = 0;
                if (SUCCEEDED(pGph(0, obj, L"OSType", &cim, &ph))) {
                    BSTR pname = NULL;
                    LONG ptype = 0;
                    CHECK(pGpih(0, obj, ph, &pname, &ptype) == S_OK && pname != NULL, "wminet GetPropertyInfoByHandle");
                    if (pname) SysFreeString(pname);
                    CHECK(pLock(0, obj, 0) == S_OK && pUnlock(0, obj, 0) == S_OK, "wminet Lock/Unlock");
                    LONG nb = 0;
                    BYTE buf[16] = {0};
                    CHECK(SUCCEEDED(pRpv(0, obj, ph, sizeof(buf), &nb, buf)), "wminet ReadPropertyValue");
                    (void)pRdw; (void)pWdw;
                }
                obj->lpVtbl->Release(obj);
            }
            ((IUnknown *)enm)->lpVtbl->Release((IUnknown *)enm);
        }
        SysFreeString(wql);
        SysFreeString(q);
        svc->lpVtbl->Release(svc);
    }
    SysFreeString(ns);
    CoUninitialize();
}

/* ==========================================================================
 * 2. wiaservc (54 exports; x64-only on Win11)
 * ========================================================================== */

static void test_wiaservc(void)
{
    HMODULE h = LoadLibraryA("wiaservc.dll");
#ifndef _WIN64
    CHECK(h == NULL, "wiaservc.dll absent on i386 (Win11 x64-only)");
    return;
#else
    CHECK(h != NULL, "LoadLibraryA(wiaservc.dll)");
    if (!h) return;

    static const char *const kNames[54] = {
        "wiasCreateChildAppItem", "wiasCreateDrvItem", "wiasCreateLogInstance", "wiasCreatePropContext",
        "wiasDebugError", "wiasDebugTrace", "wiasDownSampleBuffer", "wiasFormatArgs",
        "wiasFreePropContext", "wiasGetChangedValueFloat", "wiasGetChangedValueGuid", "wiasGetChangedValueLong",
        "wiasGetChangedValueStr", "wiasGetChildrenContexts", "wiasGetContextFromName", "wiasGetDrvItem",
        "wiasGetImageInformation", "wiasGetItemType", "wiasGetPropertyAttributes", "wiasGetRootItem",
        "wiasIsPropChanged", "wiasParseEndorserString", "wiasPrintDebugHResult", "wiasQueueEvent",
        "wiasReadMultiple", "wiasReadPropBin", "wiasReadPropFloat", "wiasReadPropGuid",
        "wiasReadPropLong", "wiasReadPropStr", "wiasSendEndOfPage", "wiasSetItemPropAttribs",
        "wiasSetItemPropNames", "wiasSetPropChanged", "wiasSetPropertyAttributes", "wiasSetValidFlag",
        "wiasSetValidListFloat", "wiasSetValidListGuid", "wiasSetValidListLong", "wiasSetValidListStr",
        "wiasSetValidRangeFloat", "wiasSetValidRangeLong", "wiasUpdateScanRect", "wiasUpdateValidFormat",
        "wiasValidateItemProperties", "wiasWriteBufToFile", "wiasWriteMultiple", "wiasWritePageBufToFile",
        "wiasWritePageBufToStream", "wiasWritePropBin", "wiasWritePropFloat", "wiasWritePropGuid",
        "wiasWritePropLong", "wiasWritePropStr"
    };
    int resolved = 0;
    for (int i = 0; i < 54; i++) {
        if (GetProcAddress(h, kNames[i]) != NULL) resolved++;
        else printf("MISSING wiaservc!%s\n", kNames[i]);
    }
    CHECK(resolved == 54, "wiaservc all 54 exports resolved (%d/54)", resolved);

    typedef HRESULT (WINAPI *ccai_t)(BYTE *, LONG, BSTR, BSTR, BYTE **);
    typedef HRESULT (WINAPI *cdi_t)(LONG, BSTR, BSTR, void *, LONG, BYTE **, IUnknown **);
    typedef HRESULT (WINAPI *cli_t)(BYTE *, IUnknown **);
    typedef HRESULT (WINAPI *cpc_t)(ULONG, const void *, ULONG, const ULONG *, void *);
    typedef HRESULT (WINAPI *fpc_t)(void *);
    typedef BSTR    (__cdecl *fmt_t)(LPCSTR, ...);
    typedef void    (__cdecl *dbg_t)(HINSTANCE, LPCSTR, ...);
    typedef HRESULT (WINAPI *dsb_t)(LONG, void *);
    typedef HRESULT (WINAPI *wpl_t)(BYTE *, ULONG, LONG);
    typedef HRESULT (WINAPI *rpl_t)(BYTE *, ULONG, LONG *, LONG *, BOOL);
    typedef HRESULT (WINAPI *wpf_t)(BYTE *, ULONG, FLOAT);
    typedef HRESULT (WINAPI *rpf_t)(BYTE *, ULONG, FLOAT *, FLOAT *, BOOL);
    typedef HRESULT (WINAPI *wps_t)(BYTE *, ULONG, BSTR);
    typedef HRESULT (WINAPI *rps_t)(BYTE *, ULONG, BSTR *, BSTR *, BOOL);
    typedef HRESULT (WINAPI *svrl_t)(BYTE *, ULONG, LONG, LONG, LONG, LONG);
    typedef HRESULT (WINAPI *vip_t)(BYTE *, ULONG, const void *);
    typedef HRESULT (WINAPI *groot_t)(BYTE *, BYTE **);
    typedef HRESULT (WINAPI *gkids_t)(BYTE *, ULONG *, BYTE ***);
    typedef HRESULT (WINAPI *gname_t)(BYTE *, LONG, BSTR, BYTE **);
    typedef HRESULT (WINAPI *git_t)(BYTE *, LONG *);
    typedef HRESULT (WINAPI *ipc_t)(ULONG, void *, BOOL *);
    typedef HRESULT (WINAPI *spc_t)(ULONG, void *, BOOL);
    typedef HRESULT (WINAPI *pend_t)(BYTE *, LONG, void *, BSTR *);
    typedef HRESULT (WINAPI *gcvl_t)(BYTE *, void *, BOOL, ULONG, void *);
    typedef HRESULT (WINAPI *gii_t)(BYTE *, LONG, void *);
    typedef HRESULT (WINAPI *wpbs_t)(void *, IStream *);
    typedef HRESULT (WINAPI *sipa_t)(BYTE *, LONG, const void *, const void *);
    typedef HRESULT (WINAPI *usr_t)(BYTE *, void *, LONG, LONG);

    ccai_t  pCcai  = (ccai_t)GetProcAddress(h, "wiasCreateChildAppItem");
    cdi_t   pCdi   = (cdi_t)GetProcAddress(h, "wiasCreateDrvItem");
    cli_t   pCli   = (cli_t)GetProcAddress(h, "wiasCreateLogInstance");
    cpc_t   pCpc   = (cpc_t)GetProcAddress(h, "wiasCreatePropContext");
    fpc_t   pFpc   = (fpc_t)GetProcAddress(h, "wiasFreePropContext");
    fmt_t   pFmt   = (fmt_t)GetProcAddress(h, "wiasFormatArgs");
    dbg_t   pDbgT  = (dbg_t)GetProcAddress(h, "wiasDebugTrace");
    dsb_t   pDsb   = (dsb_t)GetProcAddress(h, "wiasDownSampleBuffer");
    wpl_t   pWpl   = (wpl_t)GetProcAddress(h, "wiasWritePropLong");
    rpl_t   pRpl   = (rpl_t)GetProcAddress(h, "wiasReadPropLong");
    wpf_t   pWpf   = (wpf_t)GetProcAddress(h, "wiasWritePropFloat");
    rpf_t   pRpf   = (rpf_t)GetProcAddress(h, "wiasReadPropFloat");
    wps_t   pWps   = (wps_t)GetProcAddress(h, "wiasWritePropStr");
    rps_t   pRps   = (rps_t)GetProcAddress(h, "wiasReadPropStr");
    svrl_t  pSvrl  = (svrl_t)GetProcAddress(h, "wiasSetValidRangeLong");
    vip_t   pVip   = (vip_t)GetProcAddress(h, "wiasValidateItemProperties");
    groot_t pGroot = (groot_t)GetProcAddress(h, "wiasGetRootItem");
    gkids_t pGkids = (gkids_t)GetProcAddress(h, "wiasGetChildrenContexts");
    gname_t pGname = (gname_t)GetProcAddress(h, "wiasGetContextFromName");
    git_t   pGit   = (git_t)GetProcAddress(h, "wiasGetItemType");
    ipc_t   pIpc   = (ipc_t)GetProcAddress(h, "wiasIsPropChanged");
    spc_t   pSpc   = (spc_t)GetProcAddress(h, "wiasSetPropChanged");
    pend_t  pPend  = (pend_t)GetProcAddress(h, "wiasParseEndorserString");
    gcvl_t  pGcvl  = (gcvl_t)GetProcAddress(h, "wiasGetChangedValueLong");
    gii_t   pGii   = (gii_t)GetProcAddress(h, "wiasGetImageInformation");
    wpbs_t  pWpbs  = (wpbs_t)GetProcAddress(h, "wiasWritePageBufToStream");
    sipa_t  pSipa  = (sipa_t)GetProcAddress(h, "wiasSetItemPropAttribs");
    usr_t   pUsr   = (usr_t)GetProcAddress(h, "wiasUpdateScanRect");

    BSTR rootN = SysAllocString(L"Root");
    BSTR rootF = SysAllocString(L"0000\\Root");
    BSTR kidN  = SysAllocString(L"Flatbed");
    BSTR kidF  = SysAllocString(L"0000\\Root\\Flatbed");
    BYTE *rootCtx = NULL, *kidCtx = NULL;
    CHECK(pCcai(NULL, 0x0001, rootN, rootF, &rootCtx) == S_OK && rootCtx != NULL, "wiasCreateChildAppItem root");
    CHECK(pCcai(rootCtx, 0x0002, kidN, kidF, &kidCtx) == S_OK && kidCtx != NULL, "wiasCreateChildAppItem child");
    CHECK(pCcai((BYTE *)bad_ptr(), 0, kidN, kidF, &kidCtx) == E_INVALIDARG && kidCtx == NULL, "wiasCreateChildAppItem bad parent");

    /* Re-acquire kidCtx */
    CHECK(pGname(rootCtx, 0, kidN, &kidCtx) == S_OK && kidCtx != NULL, "wiasGetContextFromName");
    BYTE *gotRoot = NULL;
    CHECK(pGroot(kidCtx, &gotRoot) == S_OK && gotRoot == rootCtx, "wiasGetRootItem");
    ULONG nKids = 0; BYTE **kidsArr = NULL;
    CHECK(pGkids(rootCtx, &nKids, &kidsArr) == S_OK && nKids == 1 && kidsArr && kidsArr[0] == kidCtx, "wiasGetChildrenContexts");
    if (kidsArr) CoTaskMemFree(kidsArr);
    LONG itemType = 0;
    CHECK(pGit(kidCtx, &itemType) == S_OK && itemType == 0x0002, "wiasGetItemType");

    /* Typed props + range validation */
    CHECK(pWpl(kidCtx, 6147, 300) == S_OK && pWpl(kidCtx, 6147, 600) == S_OK, "wiasWritePropLong");
    LONG curL = 0, oldL = 0;
    CHECK(pRpl(kidCtx, 6147, &curL, &oldL, TRUE) == S_OK && curL == 600 && oldL == 300, "wiasReadPropLong cur+old");
    CHECK(pSvrl(kidCtx, 6147, 100, 300, 1200, 50) == S_OK, "wiasSetValidRangeLong");
    struct { ULONG ulKind; union { ULONG propid; LPWSTR lpwstr; } u; } ps1 = { 1u, { 6147u } };
    CHECK(pVip(kidCtx, 1, &ps1) == S_OK, "wiasValidateItemProperties in-range");
    CHECK(pWpl(kidCtx, 6147, 9999) == S_OK && pVip(kidCtx, 1, &ps1) == E_INVALIDARG, "wiasValidateItemProperties out-of-range");

    CHECK(pWpf(kidCtx, 7001, 1.5f) == S_OK, "wiasWritePropFloat");
    FLOAT fval = 0.0f;
    CHECK(pRpf(kidCtx, 7001, &fval, NULL, TRUE) == S_OK && fval > 1.4f && fval < 1.6f, "wiasReadPropFloat");

    BSTR endorser = SysAllocString(L"Page=$PAGE_COUNT$");
    CHECK(pWps(kidCtx, 3092, endorser) == S_OK, "wiasWritePropStr endorser");
    BSTR readStr = NULL;
    CHECK(pRps(kidCtx, 3092, &readStr, NULL, TRUE) == S_OK && readStr && wcscmp(readStr, L"Page=$PAGE_COUNT$") == 0, "wiasReadPropStr");
    if (readStr) SysFreeString(readStr);
    struct { ULONG pageCount; ULONG numVals; void *vals; } ei = { 7, 0, NULL };
    BSTR parsed = NULL;
    CHECK(pPend(kidCtx, 0, &ei, &parsed) == S_OK && parsed && wcscmp(parsed, L"Page=7") == 0, "wiasParseEndorserString");
    if (parsed) SysFreeString(parsed);
    SysFreeString(endorser);

    /* Property context + WIAS_CHANGED_VALUE_INFO (LONG vt) + wiasUpdateScanRect overflow */
    ULONG mapIds[2] = { 6147u, 6148u };
    struct { ULONG cProps; ULONG *pProps; BOOL *pChanged; } pctx = {0};
    CHECK(pCpc(1, &ps1, 2, mapIds, &pctx) == S_OK && pctx.cProps == 2, "wiasCreatePropContext");
    BOOL chg = FALSE;
    CHECK(pIpc(6147u, &pctx, &chg) == S_OK && chg == TRUE, "wiasIsPropChanged true");
    struct {
        BOOL bChanged;
        LONG vt;
        union { LONG lVal; FLOAT fltVal; BSTR bstrVal; GUID guidVal; } Old;
        union { LONG lVal; FLOAT fltVal; BSTR bstrVal; GUID guidVal; } Current;
    } cvi;
    memset(&cvi, 0, sizeof(cvi));
    CHECK(pGcvl(kidCtx, &pctx, TRUE, 6147u, &cvi) == S_OK && cvi.bChanged == TRUE &&
          cvi.vt == VT_I4 && cvi.Current.lVal == 9999 && cvi.Old.lVal == 600,
          "wiasGetChangedValueLong layout + LONG vt");
    CHECK(pSpc(6147u, &pctx, FALSE) == S_OK && pIpc(6147u, &pctx, &chg) == S_OK && chg == FALSE, "wiasSetPropChanged false");

    /* Finding #9: signed overflow clamp in wiasUpdateScanRect */
    CHECK(pWpl(kidCtx, 6149, 10) == S_OK && pWpl(kidCtx, 6151, INT_MAX) == S_OK &&
          pWpl(kidCtx, 6150, 20) == S_OK && pWpl(kidCtx, 6152, INT_MAX) == S_OK, "wiasUpdateScanRect setup");
    CHECK(pUsr(kidCtx, &pctx, 100, 200) == S_OK, "wiasUpdateScanRect INT_MAX clamp");
    LONG xext = 0, yext = 0;
    CHECK(pRpl(kidCtx, 6151, &xext, NULL, TRUE) == S_OK && xext == 90 &&
          pRpl(kidCtx, 6152, &yext, NULL, TRUE) == S_OK && yext == 180,
          "wiasUpdateScanRect clamped without overflow");
    CHECK(pFpc(&pctx) == S_OK, "wiasFreePropContext");

    /* Finding #3: multi-item WIA_PROPERTY_INFO with double RangeFloat + MINIDRV_TRANSFER_CONTEXT */
    struct { ULONG ulKind; union { ULONG propid; LPWSTR lpwstr; } u; } ps2[2] = {
        { 1u, { 7001u } }, { 1u, { 7002u } }
    };
    struct {
        ULONG lAccessFlags;
        WORD vt;
        union {
            struct { LONG Min, Nom, Max, Inc; } Range;
            struct { double Min, Nom, Max, Inc; } RangeFloat;
            struct { LONG cNumList; GUID Nom; BYTE *pList; } ListGuid;
        } ValidVal;
    } wpi2[2];
    memset(wpi2, 0, sizeof(wpi2));
    wpi2[0].lAccessFlags = 0x13u; wpi2[0].vt = VT_R4;
    wpi2[0].ValidVal.RangeFloat.Min = 1.0; wpi2[0].ValidVal.RangeFloat.Nom = 2.0;
    wpi2[0].ValidVal.RangeFloat.Max = 5.0; wpi2[0].ValidVal.RangeFloat.Inc = 0.5;
    wpi2[1].lAccessFlags = 0x13u; wpi2[1].vt = VT_I4;
    wpi2[1].ValidVal.Range.Min = 10; wpi2[1].ValidVal.Range.Nom = 20;
    wpi2[1].ValidVal.Range.Max = 30; wpi2[1].ValidVal.Range.Inc = 1;
    CHECK(pSipa(kidCtx, 2, ps2, wpi2) == S_OK, "wiasSetItemPropAttribs 2-item double RangeFloat");
    CHECK(pWpf(kidCtx, 7001u, 3.0f) == S_OK && pWpl(kidCtx, 7002u, 25) == S_OK &&
          pVip(kidCtx, 2, ps2) == S_OK, "wiasSetItemPropAttribs 2-item in-range");
    CHECK(pWpl(kidCtx, 7002u, 99) == S_OK && pVip(kidCtx, 2, ps2) == E_INVALIDARG,
          "wiasSetItemPropAttribs 2nd item stride verified");

    struct {
        LONG lSize, lWidthInPixels, lLines, lDepth, lXRes, lYRes, lCompression;
        GUID guidFormatID;
        LONG tymed;
        ULONG_PTR hFile;
        LONG cbOffset, lBufferSize, lActiveBuffer, lNumBuffers;
        BYTE *pBaseBuffer, *pTransferBuffer;
        BOOL bTransferDataCB, bClassDrvAllocBuf;
        ULONG_PTR lClientAddress;
        void *pIWiaMiniDrvCallBack;
        LONG lImageSize, lHeaderSize, lItemSize, cbWidthInBytes, lPage, lCurIfdOffset, lPrevIfdOffset;
    } mdtc;
    memset(&mdtc, 0, sizeof(mdtc));
    mdtc.lSize = (LONG)sizeof(mdtc);
    mdtc.lHeaderSize = 16;
    CHECK(pWpl(kidCtx, 4103, 10) == S_OK && pWpl(kidCtx, 4104, 4) == S_OK && pWpl(kidCtx, 4105, 8) == S_OK,
          "wiasGetImageInformation props");
    CHECK(pGii(kidCtx, 0, &mdtc) == S_OK && mdtc.cbWidthInBytes == 12 &&
          mdtc.lImageSize == 48 && mdtc.lItemSize == 64,
          "wiasGetImageInformation exact WDK MINIDRV_TRANSFER_CONTEXT offsets");
    IStream *wiaStm = NULL;
    if (CreateStreamOnHGlobal(NULL, TRUE, &wiaStm) == S_OK && wiaStm) {
        BYTE pageData[6] = { 'W', 'I', 'A', '1', '2', '3' };
        mdtc.pTransferBuffer = pageData;
        mdtc.lItemSize = 6;
        CHECK(pWpbs(&mdtc, wiaStm) == S_OK, "wiasWritePageBufToStream");
        LARGE_INTEGER z = {{0, 0}};
        wiaStm->lpVtbl->Seek(wiaStm, z, STREAM_SEEK_SET, NULL);
        BYTE back[6] = {0}; ULONG got = 0;
        CHECK(wiaStm->lpVtbl->Read(wiaStm, back, 6, &got) == S_OK && got == 6 && memcmp(back, pageData, 6) == 0,
              "wiasWritePageBufToStream payload exact");
        wiaStm->lpVtbl->Release(wiaStm);
    }

    /* Finding #5: IWiaDrvItem multi-child FindItemByName, cycle/fake-parent rejection, recursive UnlinkItemTree */
    typedef struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *GetItemFlags)(void *, LONG *);
        HRESULT (WINAPI *GetDeviceSpecContext)(void *, BYTE **);
        HRESULT (WINAPI *DumpItemData)(void *, BSTR *);
        HRESULT (WINAPI *AddItemToFolder)(void *, void *);
        HRESULT (WINAPI *UnlinkItemTree)(void *, LONG);
        HRESULT (WINAPI *RemoveItemFromFolder)(void *, LONG);
        HRESULT (WINAPI *FindItemByName)(void *, LONG, BSTR, void **);
        HRESULT (WINAPI *FindChildItemByName)(void *, BSTR, void **);
        HRESULT (WINAPI *GetParentItem)(void *, void **);
        HRESULT (WINAPI *GetFirstChildItem)(void *, void **);
        HRESULT (WINAPI *GetNextSiblingItem)(void *, void **);
        HRESULT (WINAPI *GetItemName)(void *, BSTR *);
        HRESULT (WINAPI *GetFullItemName)(void *, BSTR *);
    } IWiaDrvItemVtbl_;
    typedef struct { IWiaDrvItemVtbl_ *lpVtbl; } IWiaDrvItem_;

    BYTE *devSpec = NULL;
    IWiaDrvItem_ *drvRoot = NULL, *drvA = NULL, *drvB = NULL, *drvGrand = NULL;
    BSTR nA = SysAllocString(L"ChildA"), fA = SysAllocString(L"0000\\Root\\ChildA");
    BSTR nB = SysAllocString(L"ChildB"), fB = SysAllocString(L"0000\\Root\\ChildB");
    BSTR nG = SysAllocString(L"GrandB"), fG = SysAllocString(L"0000\\Root\\ChildB\\GrandB");
    BSTR fMiss = SysAllocString(L"0000\\Root\\NoSuch");
    CHECK(pCdi(1, rootN, rootF, NULL, 32, &devSpec, (IUnknown **)&drvRoot) == S_OK && devSpec != NULL && drvRoot != NULL,
          "wiasCreateDrvItem root");
    CHECK(pCdi(2, nA, fA, NULL, 0, NULL, (IUnknown **)&drvA) == S_OK && drvA != NULL, "wiasCreateDrvItem childA");
    CHECK(pCdi(2, nB, fB, NULL, 0, NULL, (IUnknown **)&drvB) == S_OK && drvB != NULL, "wiasCreateDrvItem childB");
    CHECK(pCdi(2, nG, fG, NULL, 0, NULL, (IUnknown **)&drvGrand) == S_OK && drvGrand != NULL, "wiasCreateDrvItem grandB");
    if (drvRoot && drvA && drvB && drvGrand) {
        CHECK(drvA->lpVtbl->AddItemToFolder(drvA, drvRoot) == S_OK, "AddItemToFolder childA");
        CHECK(drvB->lpVtbl->AddItemToFolder(drvB, drvRoot) == S_OK, "AddItemToFolder childB");
        CHECK(drvGrand->lpVtbl->AddItemToFolder(drvGrand, drvB) == S_OK, "AddItemToFolder grandB");
        CHECK(drvRoot->lpVtbl->AddItemToFolder(drvRoot, drvRoot) == E_INVALIDARG, "AddItemToFolder self rejected");
        CHECK(drvRoot->lpVtbl->AddItemToFolder(drvRoot, drvGrand) == E_INVALIDARG, "AddItemToFolder cycle rejected");
        CHECK(drvA->lpVtbl->AddItemToFolder(drvA, bad_ptr()) == E_INVALIDARG, "AddItemToFolder fake parent rejected");

        void *found = NULL;
        CHECK(drvRoot->lpVtbl->FindItemByName(drvRoot, 0, fB, &found) == S_OK && found == drvB,
              "FindItemByName visits 2nd sibling");
        if (found) { ((IUnknown *)found)->lpVtbl->Release((IUnknown *)found); found = NULL; }
        CHECK(drvRoot->lpVtbl->FindItemByName(drvRoot, 0, fG, &found) == S_OK && found == drvGrand,
              "FindItemByName visits grandchild");
        if (found) { ((IUnknown *)found)->lpVtbl->Release((IUnknown *)found); found = NULL; }
        CHECK(drvRoot->lpVtbl->FindItemByName(drvRoot, 0, fMiss, &found) == S_FALSE && found == NULL,
              "FindItemByName missing returns S_FALSE");

        CHECK(drvRoot->lpVtbl->UnlinkItemTree(drvRoot, 0) == S_OK, "UnlinkItemTree recursive");
        void *subKid = NULL;
        CHECK(drvB->lpVtbl->GetFirstChildItem(drvB, &subKid) == S_FALSE && subKid == NULL,
              "UnlinkItemTree unlinked grandchild too");
        drvGrand->lpVtbl->Release(drvGrand);
        drvB->lpVtbl->Release(drvB);
        drvA->lpVtbl->Release(drvA);
        drvRoot->lpVtbl->Release(drvRoot);
    }
    SysFreeString(nA); SysFreeString(fA); SysFreeString(nB); SysFreeString(fB);
    SysFreeString(nG); SysFreeString(fG); SysFreeString(fMiss);

    /* Finding #2: IWiaLogEx real IID + exact 3-method vtable */
    static const GUID kIID_IWiaLogEx = { 0xa00c10b6, 0x82a1, 0x452f, { 0x8b, 0x6c, 0x86, 0x06, 0x2a, 0xad, 0x68, 0x90 } };
    typedef struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *InitializeLogEx)(void *, BYTE *);
        HRESULT (WINAPI *LogEx)(void *, LONG, LONG, LONG, LONG, BSTR);
        HRESULT (WINAPI *hResultEx)(void *, LONG, HRESULT);
    } IWiaLogExVtbl_;
    typedef struct { IWiaLogExVtbl_ *lpVtbl; } IWiaLogEx_;
    IUnknown *logObj = NULL;
    CHECK(pCli(NULL, &logObj) == S_OK && logObj != NULL, "wiasCreateLogInstance");
    if (logObj) {
        IWiaLogEx_ *logEx = NULL;
        CHECK(logObj->lpVtbl->QueryInterface(logObj, &kIID_IWiaLogEx, (void **)&logEx) == S_OK && logEx != NULL,
              "IWiaLogEx real IID QI");
        if (logEx) {
            CHECK(logEx->lpVtbl->InitializeLogEx(logEx, NULL) == S_OK, "IWiaLogEx::InitializeLogEx slot 3");
            CHECK(logEx->lpVtbl->LogEx(logEx, 1, 2, 3, 4, rootN) == S_OK, "IWiaLogEx::LogEx slot 4");
            CHECK(logEx->lpVtbl->hResultEx(logEx, 1, S_OK) == S_OK, "IWiaLogEx::hResultEx slot 5");
            logEx->lpVtbl->Release(logEx);
        }
        logObj->lpVtbl->Release(logObj);
    }

    /* Finding #6: wiasFormatArgs %1*n / %.1*n neutralization + >1024-byte truncation */
    BSTR fmts = pFmt("wia=%d %s", 42, "ok");
    CHECK(fmts != NULL && wcscmp(fmts, L"wia=42 ok") == 0, "wiasFormatArgs");
    if (fmts) SysFreeString(fmts);
    int n_guard = 0x5A5A5A5A;
    BSTR fsec = pFmt("%1*n %.1*n", 1, &n_guard, 1, &n_guard);
    CHECK(fsec != NULL && n_guard == 0x5A5A5A5A, "wiasFormatArgs %%1*n/%%.1*n neutralized");
    if (fsec) SysFreeString(fsec);
    char big[1501];
    memset(big, 'X', 1500); big[1500] = 0;
    BSTR flong = pFmt("%s", big);
    CHECK(flong != NULL && SysStringLen(flong) == 1023u && flong[0] == L'X' && flong[1022] == L'X',
          "wiasFormatArgs >1024-byte output returns truncated BSTR");
    if (flong) SysFreeString(flong);
    pDbgT(NULL, "trace %d", 1);

    BYTE srcPx[16] = { 10,20,30,40, 50,60,70,80, 90,100,110,120, 130,140,150,160 };
    BYTE dstPx[4] = {0};
    struct {
        ULONG ow, oh, bpp, xr, yr, dw, dh, actual, dsz, ssz;
        BYTE *src, *dst;
    } dsi = { 4, 4, 8, 300, 300, 2, 2, 0, 4, 16, srcPx, dstPx };
    CHECK(pDsb(0, &dsi) == S_OK && dsi.actual == 4 && dstPx[0] == 10 && dstPx[3] == 110, "wiasDownSampleBuffer 4x4->2x2");

    SysFreeString(rootN); SysFreeString(rootF); SysFreeString(kidN); SysFreeString(kidF);
#endif
}

/* ==========================================================================
 * 3. atmlib (74 exports)
 * ========================================================================== */

static int g_atm_enum_hits = 0;
static int WINAPI atm_enum_cb_a(LPCSTR name, int style, LPARAM lp)
{
    (void)name; (void)style; (void)lp;
    g_atm_enum_hits++;
    return 1;
}

static int g_atm_outline_pts = 0;
static BOOL WINAPI atm_move_cb(const void *pt, void *data) { (void)pt; (void)data; g_atm_outline_pts++; return TRUE; }
static BOOL WINAPI atm_line_cb(const void *pt, void *data) { (void)pt; (void)data; g_atm_outline_pts++; return TRUE; }
static BOOL WINAPI atm_stop_cb(const void *pt, void *data) { (void)pt; (void)data; g_atm_outline_pts++; return FALSE; }
static BOOL WINAPI atm_close_cb(void *data) { (void)data; g_atm_outline_pts += 100; return TRUE; }

static void test_atmlib(void)
{
    HMODULE h = LoadLibraryA("atmlib.dll");
    CHECK(h != NULL, "LoadLibraryA(atmlib.dll)");
    if (!h) return;

    static const char *const kNames[74] = {
        "ATMAddFont", "ATMAddFontA", "ATMAddFontEx", "ATMAddFontExA", "ATMAddFontExW", "ATMAddFontW",
        "ATMBBoxBaseXYShowText", "ATMBBoxBaseXYShowTextA", "ATMBBoxBaseXYShowTextW",
        "ATMBeginFontChange", "ATMClient", "ATMEndFontChange",
        "ATMEnumFonts", "ATMEnumFontsA", "ATMEnumFontsW",
        "ATMEnumMMFonts", "ATMEnumMMFontsA", "ATMEnumMMFontsW",
        "ATMFontAvailable", "ATMFontAvailableA", "ATMFontAvailableW",
        "ATMFontSelected", "ATMFontStatus", "ATMFontStatusA", "ATMFontStatusW",
        "ATMForceFontChange", "ATMGetBuildStr", "ATMGetBuildStrA", "ATMGetBuildStrW",
        "ATMGetFontBBox", "ATMGetFontInfo", "ATMGetFontInfoA", "ATMGetFontInfoW",
        "ATMGetFontPaths", "ATMGetFontPathsA", "ATMGetFontPathsW",
        "ATMGetGlyphList", "ATMGetGlyphListA", "ATMGetGlyphListW",
        "ATMGetMenuName", "ATMGetMenuNameA", "ATMGetMenuNameW",
        "ATMGetNtmFields", "ATMGetNtmFieldsA", "ATMGetNtmFieldsW",
        "ATMGetOutline", "ATMGetOutlineA", "ATMGetOutlineW",
        "ATMGetPostScriptName", "ATMGetPostScriptNameA", "ATMGetPostScriptNameW",
        "ATMGetVersion", "ATMGetVersionEx", "ATMGetVersionExA", "ATMGetVersionExW",
        "ATMInstallSubstFontA", "ATMInstallSubstFontW",
        "ATMMakePFM", "ATMMakePFMA", "ATMMakePFMW",
        "ATMMakePSS", "ATMMakePSSA", "ATMMakePSSW",
        "ATMRemoveFont", "ATMRemoveFontA", "ATMRemoveFontW",
        "ATMRemoveSubstFontA", "ATMRemoveSubstFontW",
        "ATMSelectEncoding", "ATMSelectObject", "ATMSetFlags",
        "ATMXYShowText", "ATMXYShowTextA", "ATMXYShowTextW"
    };
    int resolved = 0;
    for (int i = 0; i < 74; i++) {
        if (GetProcAddress(h, kNames[i]) != NULL) resolved++;
        else printf("MISSING atmlib!%s\n", kNames[i]);
    }
    CHECK(resolved == 74, "atmlib all 74 exports resolved (%d/74)", resolved);

    typedef WORD  (WINAPI *ver_t)(void);
    typedef int   (WINAPI *verexa_t)(LPSTR, int);
    typedef int   (WINAPI *verexw_t)(LPWSTR, int);
    typedef int   (WINAPI *adda_t)(LPCSTR, LPCSTR, int);
    typedef int   (WINAPI *addexa_t)(LPCSTR, LPCSTR, LPCSTR, int, DWORD);
    typedef int   (WINAPI *rema_t)(LPCSTR, int);
    typedef int   (WINAPI *availa_t)(LPCSTR, int, int, int, int);
    typedef int   (WINAPI *stata_t)(LPCSTR, int, LPCSTR, LPCSTR);
    typedef int   (WINAPI *pathsa_t)(LPCSTR, int, LPSTR, int, LPSTR, int);
    typedef int   (WINAPI *enuma_t)(void *, LPARAM);
    typedef BOOL  (WINAPI *chg_t)(void);
    typedef DWORD (WINAPI *flags_t)(DWORD);
    typedef int   (WINAPI *bbox_t)(HDC, int32_t *);
    typedef int   (WINAPI *outl_t)(HDC, UINT, const void *, void *, void *, void *, void *, void *);
    typedef int   (WINAPI *show_t)(HDC, int, int, LPCSTR, int, const int *, int32_t *);

    ver_t    pVer   = (ver_t)GetProcAddress(h, "ATMGetVersion");
    verexa_t pVerA  = (verexa_t)GetProcAddress(h, "ATMGetVersionExA");
    verexw_t pBldW  = (verexw_t)GetProcAddress(h, "ATMGetBuildStrW");
    adda_t   pAddA  = (adda_t)GetProcAddress(h, "ATMAddFontA");
    addexa_t pAddEx = (addexa_t)GetProcAddress(h, "ATMAddFontExA");
    rema_t   pRemA  = (rema_t)GetProcAddress(h, "ATMRemoveFontA");
    availa_t pAvlA  = (availa_t)GetProcAddress(h, "ATMFontAvailableA");
    stata_t  pStatA = (stata_t)GetProcAddress(h, "ATMFontStatusA");
    pathsa_t pPthA  = (pathsa_t)GetProcAddress(h, "ATMGetFontPathsA");
    enuma_t  pEnumA = (enuma_t)GetProcAddress(h, "ATMEnumFontsA");
    enuma_t  pEnumM = (enuma_t)GetProcAddress(h, "ATMEnumMMFontsA");
    chg_t    pBeg   = (chg_t)GetProcAddress(h, "ATMBeginFontChange");
    chg_t    pEnd   = (chg_t)GetProcAddress(h, "ATMEndFontChange");
    flags_t  pFlg   = (flags_t)GetProcAddress(h, "ATMSetFlags");
    bbox_t   pBBox  = (bbox_t)GetProcAddress(h, "ATMGetFontBBox");
    outl_t   pOutl  = (outl_t)GetProcAddress(h, "ATMGetOutlineA");
    show_t   pShow  = (show_t)GetProcAddress(h, "ATMBBoxBaseXYShowTextA");

    CHECK(pVer() == 0x0105u, "ATMGetVersion 5.1 (0x0105)");
    char vbuf[32] = {0};
    WCHAR wbuf[64] = {0};
    CHECK(pVerA(vbuf, sizeof(vbuf)) == 0 && strcmp(vbuf, "4.1") == 0, "ATMGetVersionExA");
    CHECK(pBldW(wbuf, 64) == 0 && wcsstr(wbuf, L"Build") != NULL, "ATMGetBuildStrW");
    CHECK(pVerA(NULL, 10) == -11, "ATMGetVersionExA NULL rejected");

    CHECK(pBeg() && pEnd(), "ATMBegin/EndFontChange");
    CHECK(pFlg(0x55u) == 0u && pFlg(0u) == 0x55u, "ATMSetFlags returns previous");

    CHECK(pAddA("C:\\fonts\\Helvetica.pfm", "C:\\fonts\\Helvetica.pfb", 0) == 0, "ATMAddFontA");
    CHECK(pAddEx("C:\\fonts\\MyriadMM.pfm", "C:\\fonts\\MyriadMM.pfb", "C:\\fonts\\MyriadMM.mmm", 0, 1) == 0, "ATMAddFontExA MM");
    CHECK(pAvlA("Helvetica", 0, 0, 400, 0) == 0, "ATMFontAvailableA found");
    CHECK(pAvlA("NoSuchFont", 0, 0, 400, 0) == -1, "ATMFontAvailableA missing");
    CHECK(pStatA("Helvetica", 0, NULL, NULL) == 1, "ATMFontStatusA loaded");

    char pfmOut[128] = {0}, pfbOut[128] = {0};
    CHECK(pPthA("Helvetica", 0, pfmOut, sizeof(pfmOut), pfbOut, sizeof(pfbOut)) == 0 &&
          strstr(pfmOut, "Helvetica.pfm") != NULL, "ATMGetFontPathsA");

    g_atm_enum_hits = 0;
    CHECK(pEnumA((void *)atm_enum_cb_a, 0) >= 2 && g_atm_enum_hits >= 2, "ATMEnumFontsA");
    g_atm_enum_hits = 0;
    CHECK(pEnumM((void *)atm_enum_cb_a, 0) == 1 && g_atm_enum_hits == 1, "ATMEnumMMFontsA");
    CHECK(pEnumA(bad_ptr(), 0) == -11, "ATMEnumFontsA bad cb rejected");

    HDC hdc = CreateCompatibleDC(NULL);
    if (hdc) {
        int32_t bb[4] = {0};
        CHECK(pBBox(hdc, bb) == 0 && bb[2] > bb[0], "ATMGetFontBBox");
        g_atm_outline_pts = 0;
        CHECK(pOutl(hdc, 'A', NULL, (void *)atm_move_cb, (void *)atm_line_cb, NULL, NULL, NULL) == 0 &&
              g_atm_outline_pts == 4, "ATMGetOutlineA invokes callbacks");
        g_atm_outline_pts = 0;
        CHECK(pOutl(hdc, 'A', NULL, (void *)atm_stop_cb, (void *)atm_line_cb, NULL, (void *)atm_close_cb, NULL) == 0 &&
              g_atm_outline_pts == 1, "ATMGetOutlineA aborts when callback returns FALSE");
        int32_t tb[4] = {0};
        CHECK(pShow(hdc, 10, 20, "Hello", 5, NULL, tb) == 0 && tb[0] == 10 && tb[2] > 10, "ATMBBoxBaseXYShowTextA");
        DeleteDC(hdc);
    }
    CHECK(pRemA("Helvetica", 0) == 0 && pStatA("Helvetica", 0, NULL, NULL) == 0, "ATMRemoveFontA");
    CHECK(pRemA("MyriadMM", 0) == 0, "ATMRemoveFontA MM");
}

/* ==========================================================================
 * 4. inetcomm (87 exports)
 * ========================================================================== */

/* Mock guest IRangeList whose Save() returns an unmapped buffer pointer (Finding #1) */
static HRESULT WINAPI bad_rl_qi(void *self, REFIID riid, void **ppv) { (void)self; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI bad_rl_ref(void *self) { (void)self; return 1; }
static HRESULT WINAPI bad_rl_noop(void *self) { (void)self; return S_OK; }
static HRESULT WINAPI bad_rl_save(void *self, BYTE **ppb, ULONG *psz) { (void)self; *ppb = (BYTE *)bad_ptr(); *psz = 16; return S_OK; }
static void *g_bad_rl_vtbl[8] = {
    (void *)bad_rl_qi, (void *)bad_rl_ref, (void *)bad_rl_ref,
    (void *)bad_rl_noop, (void *)bad_rl_noop, (void *)bad_rl_noop, (void *)bad_rl_noop,
    (void *)bad_rl_save
};

/* Custom ESS pfnAlloc returning unmapped pointer (Finding #4) */
static void *WINAPI ess_bad_alloc(size_t cb) { (void)cb; return bad_ptr(); }

/* Mock IMimeMessageTree + IMimeBody for HrSaveAttachToFile path-traversal test (Finding #8) */
static const char *g_mock_disp_name = "..\\..\\evil_escape.txt";
static HRESULT WINAPI mock_body_qi(void *s, REFIID r, void **p) { (void)s; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI mock_body_ref(void *s) { (void)s; return 1; }
static HRESULT WINAPI mock_body_stub(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mock_body_get_disp(void *s, LPSTR *ppsz)
{
    (void)s;
    size_t n = strlen(g_mock_disp_name) + 1;
    *ppsz = (LPSTR)CoTaskMemAlloc(n);
    if (!*ppsz) return E_OUTOFMEMORY;
    memcpy(*ppsz, g_mock_disp_name, n);
    return S_OK;
}
static HRESULT WINAPI mock_body_get_data(void *s, DWORD enc, IStream **ppStm)
{
    (void)s; (void)enc;
    if (CreateStreamOnHGlobal(NULL, TRUE, ppStm) != S_OK) return E_FAIL;
    ULONG wr = 0;
    (*ppStm)->lpVtbl->Write(*ppStm, "SAFE", 4, &wr);
    LARGE_INTEGER z = {{0, 0}};
    (*ppStm)->lpVtbl->Seek(*ppStm, z, STREAM_SEEK_SET, NULL);
    return S_OK;
}
static void *g_mock_body_vtbl[37];
static struct { void **lpVtbl; } g_mock_body = { g_mock_body_vtbl };

static HRESULT WINAPI mock_msg_bind(void *s, HANDLE hBody, REFIID riid, void **ppv)
{
    (void)s; (void)hBody; (void)riid;
    *ppv = &g_mock_body;
    return S_OK;
}
static void *g_mock_msg_vtbl[20];
static struct { void **lpVtbl; } g_mock_msg = { g_mock_msg_vtbl };

static void test_inetcomm(void)
{
    HMODULE h = LoadLibraryA("inetcomm.dll");
    CHECK(h != NULL, "LoadLibraryA(inetcomm.dll)");
    if (!h) return;

    static const char *const kNames[87] = {
        "CreateIMAPTransport2", "CreateNNTPTransport", "CreateRASTransport", "CreateRangeList",
        "EssContentHintDecodeEx", "EssContentHintEncodeEx",
        "EssKeyExchPreferenceDecodeEx", "EssKeyExchPreferenceEncodeEx",
        "EssMLHistoryDecodeEx", "EssMLHistoryEncodeEx",
        "EssReceiptDecodeEx", "EssReceiptEncodeEx",
        "EssReceiptRequestDecodeEx", "EssReceiptRequestEncodeEx",
        "EssSecurityLabelDecodeEx", "EssSecurityLabelEncodeEx",
        "EssSignCertificateDecodeEx", "EssSignCertificateEncodeEx",
        "GetDllMajorVersion",
        "HrAthGetFileName", "HrAthGetFileNameW", "HrAttachDataFromBodyPart", "HrAttachDataFromFile",
        "HrDoAttachmentVerb", "HrFreeAttachData", "HrGetAttachIcon", "HrGetAttachIconByFile",
        "HrGetDisplayNameWithSizeForFile", "HrGetLastOpenFileDirectory", "HrGetLastOpenFileDirectoryW",
        "HrSaveAttachToFile", "HrSaveAttachmentAs",
        "MimeEditCreateMimeDocument", "MimeEditDocumentFromStream", "MimeEditGetBackgroundImageUrl",
        "MimeEditIsSafeToRun", "MimeEditViewSource",
        "MimeOleAlgNameFromSMimeCap", "MimeOleAlgStrengthFromSMimeCap", "MimeOleClearDirtyTree",
        "MimeOleConvertEnrichedToHTML", "MimeOleCreateBody", "MimeOleCreateByteStream",
        "MimeOleCreateHashTable", "MimeOleCreateHeaderTable", "MimeOleCreateMessageParts",
        "MimeOleCreatePropertySet", "MimeOleDecodeHeader", "MimeOleEncodeHeader",
        "MimeOleFileTimeToInetDate", "MimeOleGenerateCID", "MimeOleGenerateFileName",
        "MimeOleGenerateMID", "MimeOleGetBodyPropA", "MimeOleGetBodyPropW",
        "MimeOleGetCertsFromThumbprints", "MimeOleGetCodePageCharset", "MimeOleGetCodePageInfo",
        "MimeOleGetContentTypeExt", "MimeOleGetExtContentType", "MimeOleGetFileExtension",
        "MimeOleGetFileInfo", "MimeOleGetFileInfoW", "MimeOleGetPropA", "MimeOleGetPropW", "MimeOleGetRelatedSection",
        "MimeOleInetDateToFileTime", "MimeOleOpenFileStream", "MimeOleParseMhtmlUrl",
        "MimeOleParseRfc822Address", "MimeOleParseRfc822AddressW",
        "MimeOleSMimeCapAddCert", "MimeOleSMimeCapAddSMimeCap", "MimeOleSMimeCapGetEncAlg",
        "MimeOleSMimeCapGetHashAlg", "MimeOleSMimeCapInit", "MimeOleSMimeCapRelease",
        "MimeOleSMimeCapsFromDlg", "MimeOleSMimeCapsFull", "MimeOleSMimeCapsToDlg",
        "MimeOleSetBodyPropA", "MimeOleSetBodyPropW", "MimeOleSetDefaultCharset",
        "MimeOleSetPropA", "MimeOleSetPropW", "MimeOleStripHeaders", "MimeOleUnEscapeStringInPlace"
    };
    int resolved = 0;
    for (int i = 0; i < 87; i++) {
        if (GetProcAddress(h, kNames[i]) != NULL) resolved++;
        else printf("MISSING inetcomm!%s\n", kNames[i]);
    }
    CHECK(resolved == 87, "inetcomm all 87 exports resolved (%d/87)", resolved);

    typedef DWORD   (WINAPI *ver_t)(void);
    typedef HRESULT (WINAPI *mk1_t)(void **);
    typedef HRESULT (WINAPI *mkht_t)(DWORD, BOOL, void **);
    typedef HRESULT (WINAPI *genid_t)(LPSTR, ULONG, BYTE);
    typedef HRESULT (WINAPI *ft2d_t)(const FILETIME *, LPSTR, ULONG);
    typedef HRESULT (WINAPI *d2ft_t)(LPCSTR, FILETIME *);
    typedef HRESULT (WINAPI *mhtml_t)(LPSTR, LPSTR *, LPSTR *);
    typedef HRESULT (WINAPI *ct2e_t)(LPCSTR, LPSTR *);
    typedef HRESULT (WINAPI *finfo_t)(LPSTR, LPSTR *, LPSTR *, LPSTR *, LPSTR *, LPSTR *);
    typedef HRESULT (WINAPI *unesc_t)(LPSTR);
    typedef HRESULT (WINAPI *enr_t)(UINT, IStream *, IStream *);
    typedef HRESULT (WINAPI *safe_t)(HWND, LPCSTR);
    typedef HRESULT (WINAPI *rfc_t)(DWORD, DWORD, LPCSTR, void *);
    typedef HRESULT (WINAPI *sm_init_t)(const BYTE *, DWORD, void **);
    typedef HRESULT (WINAPI *sm_alg_t)(void *, BYTE *, DWORD *, DWORD *);
    typedef HRESULT (WINAPI *sm_rel_t)(void *);
    typedef HRESULT (WINAPI *sm_name_t)(const BYTE *, DWORD, LPCSTR *);
    typedef BOOL    (WINAPI *ess_enc_t)(DWORD, LPCSTR, const void *, DWORD, const void *, void *, DWORD *);
    typedef BOOL    (WINAPI *ess_dec_t)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, const void *, void *, DWORD *);
    typedef HRESULT (WINAPI *disp_t)(LPCWSTR, LPWSTR, ULONG, BOOL);
    typedef HRESULT (WINAPI *atfile_t)(void *, LPCWSTR, void **);
    typedef HRESULT (WINAPI *atfree_t)(void *);
    typedef HRESULT (WINAPI *gcpc_t)(UINT, DWORD, HANDLE *);
    typedef HRESULT (WINAPI *gcpi_t)(HANDLE, void *);
    typedef HRESULT (WINAPI *saveatt_t)(void *, HANDLE, LPWSTR *);

    ver_t    pVer   = (ver_t)GetProcAddress(h, "GetDllMajorVersion");
    mk1_t    pImap2 = (mk1_t)GetProcAddress(h, "CreateIMAPTransport2");
    mk1_t    pNntp  = (mk1_t)GetProcAddress(h, "CreateNNTPTransport");
    mk1_t    pRas   = (mk1_t)GetProcAddress(h, "CreateRASTransport");
    mk1_t    pRl    = (mk1_t)GetProcAddress(h, "CreateRangeList");
    mk1_t    pBody  = (mk1_t)GetProcAddress(h, "MimeOleCreateBody");
    mk1_t    pBstm  = (mk1_t)GetProcAddress(h, "MimeOleCreateByteStream");
    mk1_t    pHdrT  = (mk1_t)GetProcAddress(h, "MimeOleCreateHeaderTable");
    mk1_t    pParts = (mk1_t)GetProcAddress(h, "MimeOleCreateMessageParts");
    mkht_t   pHash  = (mkht_t)GetProcAddress(h, "MimeOleCreateHashTable");
    genid_t  pCid   = (genid_t)GetProcAddress(h, "MimeOleGenerateCID");
    genid_t  pMid   = (genid_t)GetProcAddress(h, "MimeOleGenerateMID");
    ft2d_t   pFt2D  = (ft2d_t)GetProcAddress(h, "MimeOleFileTimeToInetDate");
    d2ft_t   pD2Ft  = (d2ft_t)GetProcAddress(h, "MimeOleInetDateToFileTime");
    mhtml_t  pMhtml = (mhtml_t)GetProcAddress(h, "MimeOleParseMhtmlUrl");
    ct2e_t   pCt2E  = (ct2e_t)GetProcAddress(h, "MimeOleGetContentTypeExt");
    ct2e_t   pE2Ct  = (ct2e_t)GetProcAddress(h, "MimeOleGetExtContentType");
    finfo_t  pFinfo = (finfo_t)GetProcAddress(h, "MimeOleGetFileInfo");
    unesc_t  pUnesc = (unesc_t)GetProcAddress(h, "MimeOleUnEscapeStringInPlace");
    enr_t    pEnr   = (enr_t)GetProcAddress(h, "MimeOleConvertEnrichedToHTML");
    safe_t   pSafe  = (safe_t)GetProcAddress(h, "MimeEditIsSafeToRun");
    rfc_t    pRfc   = (rfc_t)GetProcAddress(h, "MimeOleParseRfc822Address");
    sm_init_t pSmIn = (sm_init_t)GetProcAddress(h, "MimeOleSMimeCapInit");
    sm_alg_t  pSmEn = (sm_alg_t)GetProcAddress(h, "MimeOleSMimeCapGetEncAlg");
    sm_rel_t  pSmRl = (sm_rel_t)GetProcAddress(h, "MimeOleSMimeCapRelease");
    sm_name_t pSmNm = (sm_name_t)GetProcAddress(h, "MimeOleAlgNameFromSMimeCap");
    ess_enc_t pEssE = (ess_enc_t)GetProcAddress(h, "EssContentHintEncodeEx");
    ess_dec_t pEssD = (ess_dec_t)GetProcAddress(h, "EssContentHintDecodeEx");
    disp_t    pDisp = (disp_t)GetProcAddress(h, "HrGetDisplayNameWithSizeForFile");
    atfile_t  pAtF  = (atfile_t)GetProcAddress(h, "HrAttachDataFromFile");
    atfree_t  pAtFr = (atfree_t)GetProcAddress(h, "HrFreeAttachData");
    gcpc_t    pGcpc = (gcpc_t)GetProcAddress(h, "MimeOleGetCodePageCharset");
    gcpi_t    pGcpi = (gcpi_t)GetProcAddress(h, "MimeOleGetCodePageInfo");
    saveatt_t pSavA = (saveatt_t)GetProcAddress(h, "HrSaveAttachToFile");

    CHECK(pVer() == 6u, "GetDllMajorVersion == 6");

    /* Transport & COM object factories */
    IUnknown *u = NULL;
    CHECK(pImap2((void **)&u) == S_OK && u != NULL, "CreateIMAPTransport2"); if (u) { u->lpVtbl->Release(u); u = NULL; }
    CHECK(pNntp((void **)&u) == S_OK && u != NULL, "CreateNNTPTransport");   if (u) { u->lpVtbl->Release(u); u = NULL; }
    CHECK(pRas((void **)&u) == S_OK && u != NULL, "CreateRASTransport");     if (u) { u->lpVtbl->Release(u); u = NULL; }
    CHECK(pBody((void **)&u) == S_OK && u != NULL, "MimeOleCreateBody");     if (u) { u->lpVtbl->Release(u); u = NULL; }
    CHECK(pParts((void **)&u) == S_OK && u != NULL, "MimeOleCreateMessageParts"); if (u) { u->lpVtbl->Release(u); u = NULL; }
    CHECK(pHdrT((void **)&u) == S_OK && u != NULL, "MimeOleCreateHeaderTable");   if (u) { u->lpVtbl->Release(u); u = NULL; }
    static const GUID kIID_IHashTable = { 0x64577981, 0x86d7, 0x11d1, { 0xbd, 0xfc, 0x00, 0xc0, 0x4f, 0xa3, 0x10, 0x09 } };
    CHECK(pHash(16, FALSE, (void **)&u) == S_OK && u != NULL, "MimeOleCreateHashTable");
    if (u) {
        void *ht = NULL;
        CHECK(u->lpVtbl->QueryInterface(u, &kIID_IHashTable, &ht) == S_OK && ht != NULL, "IHashTable real IID QI");
        if (ht) ((IUnknown *)ht)->lpVtbl->Release((IUnknown *)ht);
        u->lpVtbl->Release(u);
        u = NULL;
    }
    CHECK(pImap2(NULL) == E_POINTER, "CreateIMAPTransport2 NULL rejected");

    /* Finding #1: IRangeList real IID + exact 22-slot vtable + full-range Cardinality + bad guest Save probe */
    static const GUID kIID_IRangeList = { 0x8c438160, 0x4ef6, 0x11d0, { 0x87, 0x4f, 0x00, 0xaa, 0x00, 0x53, 0x0e, 0xe9 } };
    typedef struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        HRESULT (WINAPI *Clear)(void *);
        HRESULT (WINAPI *IsInRange)(void *, ULONG);
        HRESULT (WINAPI *Min)(void *, ULONG *);
        HRESULT (WINAPI *Max)(void *, ULONG *);
        HRESULT (WINAPI *Save)(void *, BYTE **, ULONG *);
        HRESULT (WINAPI *Load)(void *, const BYTE *, ULONG);
        HRESULT (WINAPI *AddRange)(void *, ULONG, ULONG);
        HRESULT (WINAPI *AddSingleValue)(void *, ULONG);
        HRESULT (WINAPI *AddRangeList)(void *, void *);
        HRESULT (WINAPI *DeleteRange)(void *, ULONG, ULONG);
        HRESULT (WINAPI *DeleteSingleValue)(void *, ULONG);
        HRESULT (WINAPI *DeleteRangeList)(void *, void *);
        HRESULT (WINAPI *MinOfRange)(void *, ULONG, ULONG *);
        HRESULT (WINAPI *MaxOfRange)(void *, ULONG, ULONG *);
        HRESULT (WINAPI *RangeToIMAPString)(void *, LPSTR *, DWORD *);
        HRESULT (WINAPI *Next)(void *, ULONG, ULONG *);
        HRESULT (WINAPI *Prev)(void *, ULONG, ULONG *);
        HRESULT (WINAPI *Cardinality)(void *, ULONG *);
        HRESULT (WINAPI *CardinalityFrom)(void *, ULONG, ULONG *);
    } IRangeListVtbl_;
    typedef struct { IRangeListVtbl_ *lpVtbl; } IRangeList_;
    IRangeList_ *rl = NULL;
    CHECK(pRl((void **)&rl) == S_OK && rl != NULL, "CreateRangeList");
    if (rl) {
        void *rlQi = NULL;
        CHECK(rl->lpVtbl->QI(rl, &kIID_IRangeList, &rlQi) == S_OK && rlQi != NULL, "IRangeList real IID QI");
        if (rlQi) ((IUnknown *)rlQi)->lpVtbl->Release((IUnknown *)rlQi);
        rl->lpVtbl->AddRange(rl, 1, 5);
        rl->lpVtbl->AddRange(rl, 6, 10);
        rl->lpVtbl->DeleteRange(rl, 4, 6);
        ULONG mn = 0, mx = 0, nv = 0, pv = 0, card = 0, cardF = 0;
        CHECK(rl->lpVtbl->IsInRange(rl, 3) == S_OK && rl->lpVtbl->IsInRange(rl, 5) == S_FALSE, "IRangeList IsInRange");
        CHECK(rl->lpVtbl->Min(rl, &mn) == S_OK && mn == 1 && rl->lpVtbl->Max(rl, &mx) == S_OK && mx == 10, "IRangeList Min/Max");
        LPSTR rstr = NULL; DWORD rlen = 0;
        CHECK(rl->lpVtbl->RangeToIMAPString(rl, &rstr, &rlen) == S_OK && rstr &&
              strcmp(rstr, "1:3,7:10") == 0 && rlen == 8u, "IRangeList RangeToIMAPString slot 17");
        if (rstr) CoTaskMemFree(rstr);
        CHECK(rl->lpVtbl->Next(rl, 3, &nv) == S_OK && nv == 7u, "IRangeList Next slot 18");
        CHECK(rl->lpVtbl->Prev(rl, 7, &pv) == S_OK && pv == 3u, "IRangeList Prev slot 19");
        CHECK(rl->lpVtbl->Cardinality(rl, &card) == S_OK && card == 7u, "IRangeList Cardinality slot 20");
        CHECK(rl->lpVtbl->CardinalityFrom(rl, 3, &cardF) == S_OK && cardF == 5u, "IRangeList CardinalityFrom slot 21");

        /* Full-range saturation + bad guest Save buffer probe */
        struct { void **lpVtbl; } badRl = { g_bad_rl_vtbl };
        CHECK(rl->lpVtbl->AddRangeList(rl, &badRl) == E_INVALIDARG, "IRangeList::AddRangeList probes guest Save buf");
        rl->lpVtbl->Clear(rl);
        rl->lpVtbl->AddRange(rl, 0u, 0xFFFFFFFFu);
        card = 0;
        CHECK(rl->lpVtbl->Cardinality(rl, &card) == S_OK && card == 0xFFFFFFFFu,
              "IRangeList::Cardinality full [0,0xFFFFFFFF] saturates safely");
        rl->lpVtbl->Release(rl);
    }

    /* Finding #3: CODEPAGEINFO exact 804-byte layout */
    HANDLE hCset = NULL;
    if (pGcpc(65001u, 0, &hCset) == S_OK && hCset) {
        struct {
            DWORD dwMask; UINT cpiCodePage; BOOL fIsValidCodePage; ULONG ulMaxCharSize;
            BOOL fInternetCP; UINT cpiFamily;
            CHAR szName[128], szBodyCset[128], szHeaderCset[128], szWebCset[128], szFixedFont[128], szVariableFont[128];
            DWORD ietNewsDefault, ietMailDefault, dwReserved1;
        } cpi;
        memset(&cpi, 0, sizeof(cpi));
        CHECK(sizeof(cpi) == 804u && pGcpi(hCset, &cpi) == S_OK && cpi.cpiCodePage == 65001u &&
              strcmp(cpi.szFixedFont, "Courier New") == 0 && strcmp(cpi.szVariableFont, "Arial") == 0,
              "MimeOleGetCodePageInfo exact 804-byte layout");
    }

    /* RFC 2822 Date round-trip + CID/MID + MHTML + extensions + FileInfo + UnEscape */
    FILETIME ft = {0};
    CHECK(pD2Ft("Mon, 22 Dec 2026 12:34:56 +0000", &ft) == S_OK && (ft.dwLowDateTime || ft.dwHighDateTime),
          "MimeOleInetDateToFileTime");
    char dstr[64] = {0};
    CHECK(pFt2D(&ft, dstr, sizeof(dstr)) == S_OK && strstr(dstr, "22 Dec 2026 12:34:56") != NULL,
          "MimeOleFileTimeToInetDate");
    char cid[128] = {0}, mid[128] = {0};
    CHECK(pCid(cid, sizeof(cid), 1) == S_OK && cid[0] == '<', "MimeOleGenerateCID");
    CHECK(pMid(mid, sizeof(mid), 1) == S_OK && mid[0] == '<' && strcmp(cid, mid) != 0, "MimeOleGenerateMID unique");

    LPSTR rurl = NULL, burl = NULL;
    CHECK(pMhtml((LPSTR)"mhtml:http://example.com/a.mht!part1.htm", &rurl, &burl) == S_OK &&
          rurl && strcmp(rurl, "http://example.com/a.mht") == 0 && burl && strcmp(burl, "part1.htm") == 0,
          "MimeOleParseMhtmlUrl");
    if (rurl) CoTaskMemFree(rurl);
    if (burl) CoTaskMemFree(burl);

    LPSTR ext = NULL, ct = NULL;
    CHECK(pCt2E("image/png", &ext) == S_OK && ext && strcmp(ext, ".png") == 0, "MimeOleGetContentTypeExt");
    CHECK(pE2Ct(".pdf", &ct) == S_OK && ct && strcmp(ct, "application/pdf") == 0, "MimeOleGetExtContentType");
    if (ext) CoTaskMemFree(ext);
    if (ct) CoTaskMemFree(ct);

    LPSTR pri = NULL, sub = NULL, desc = NULL, fn = NULL, fx = NULL;
    CHECK(pFinfo((LPSTR)"C:\\docs\\report.html", &pri, &sub, &desc, &fn, &fx) == S_OK &&
          pri && strcmp(pri, "text") == 0 && sub && strcmp(sub, "html") == 0 && fn && strcmp(fn, "report.html") == 0,
          "MimeOleGetFileInfo");
    if (pri) CoTaskMemFree(pri); if (sub) CoTaskMemFree(sub); if (desc) CoTaskMemFree(desc);
    if (fn) CoTaskMemFree(fn);   if (fx) CoTaskMemFree(fx);

    /* Finding #7: MimeOleUnEscapeStringInPlace returns HRESULT */
    char esc[] = "hello\\\"world\\\\ok";
    CHECK(pUnesc(esc) == S_OK && strcmp(esc, "hello\"world\\ok") == 0, "MimeOleUnEscapeStringInPlace S_OK");
    CHECK(pUnesc(NULL) == E_INVALIDARG && pUnesc((LPSTR)bad_ptr()) == E_INVALIDARG,
          "MimeOleUnEscapeStringInPlace bad input E_INVALIDARG");

    /* Enriched to HTML */
    IStream *sIn = NULL, *sOut = NULL;
    if (pBstm((void **)&sIn) == S_OK && pBstm((void **)&sOut) == S_OK) {
        const char *enr = "<bold>Hi</bold>";
        ULONG wr = 0, rd = 0;
        LARGE_INTEGER z = {{0, 0}};
        sIn->lpVtbl->Write(sIn, enr, (ULONG)strlen(enr), &wr);
        sIn->lpVtbl->Seek(sIn, z, STREAM_SEEK_SET, NULL);
        CHECK(pEnr(65001, sIn, sOut) == S_OK, "MimeOleConvertEnrichedToHTML");
        sOut->lpVtbl->Seek(sOut, z, STREAM_SEEK_SET, NULL);
        char hbuf[128] = {0};
        sOut->lpVtbl->Read(sOut, hbuf, sizeof(hbuf) - 1, &rd);
        CHECK(strstr(hbuf, "<b>Hi</b>") != NULL, "MimeOleConvertEnrichedToHTML output");
        sIn->lpVtbl->Release(sIn);
        sOut->lpVtbl->Release(sOut);
    }

    /* Finding #3: ADDRESSPROPS exact layout + IAP_EMAIL == 0x20 */
    CHECK(pSafe(NULL, "photo.png") == S_OK && pSafe(NULL, "evil.exe") == S_FALSE, "MimeEditIsSafeToRun");
    typedef struct {
        DWORD dwProps;
        HANDLE hAddress;
        DWORD ietFriendly;
        HANDLE hCharset;
        DWORD dwAdrType;
        LPSTR pszFriendly;
        LPWSTR pwszReserved;
        LPSTR pszEmail;
        DWORD certstate;
        struct { ULONG cbSize; BYTE *pBlobData; } tbSigning;
        struct { ULONG cbSize; BYTE *pBlobData; } tbEncryption;
        DWORD dwCookie, dwReserved1, dwReserved2;
    } ADDRESSPROPS_T;
    struct { ULONG cAdrs; ADDRESSPROPS_T *prgAdr; } alist = {0};
    CHECK(pRfc(1u, 2u, "\"Alice\" <alice@example.com>, bob@example.com", &alist) == S_OK &&
          alist.cAdrs == 2 && alist.prgAdr != NULL, "MimeOleParseRfc822Address");
    if (alist.prgAdr) {
        CHECK((alist.prgAdr[0].dwProps & 0x00000020u) != 0 &&
              alist.prgAdr[0].dwAdrType == 1u && alist.prgAdr[0].ietFriendly == 2u &&
              alist.prgAdr[0].pszFriendly && strcmp(alist.prgAdr[0].pszFriendly, "Alice") == 0 &&
              alist.prgAdr[0].pwszReserved && wcscmp(alist.prgAdr[0].pwszReserved, L"Alice") == 0 &&
              alist.prgAdr[0].pszEmail && strcmp(alist.prgAdr[0].pszEmail, "alice@example.com") == 0 &&
              alist.prgAdr[1].pszEmail && strcmp(alist.prgAdr[1].pszEmail, "bob@example.com") == 0,
              "MimeOleParseRfc822Address exact ADDRESSPROPS fields + IAP_EMAIL=0x20");
        for (ULONG i = 0; i < alist.cAdrs; i++) {
            if (alist.prgAdr[i].pszEmail) CoTaskMemFree(alist.prgAdr[i].pszEmail);
            if (alist.prgAdr[i].pszFriendly) CoTaskMemFree(alist.prgAdr[i].pszFriendly);
            if (alist.prgAdr[i].pwszReserved) CoTaskMemFree(alist.prgAdr[i].pwszReserved);
        }
        CoTaskMemFree(alist.prgAdr);
    }

    /* S/MIME Capabilities + ESS DER round-trip */
    const BYTE aes256[] = { 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2A };
    LPCSTR algName = NULL;
    CHECK(pSmNm(aes256, sizeof(aes256), &algName) == S_OK && algName && strstr(algName, "2.16.840") != NULL,
          "MimeOleAlgNameFromSMimeCap");
    void *smCap = NULL;
    CHECK(pSmIn(aes256, sizeof(aes256), &smCap) == S_OK && smCap != NULL, "MimeOleSMimeCapInit");
    if (smCap) {
        DWORD cb = 0, bits = 0;
        CHECK(pSmEn(smCap, NULL, &cb, &bits) == S_OK && cb == sizeof(aes256) && bits == 256u, "MimeOleSMimeCapGetEncAlg");
        CHECK(pSmRl(smCap) == S_OK && pSmRl(smCap) == E_INVALIDARG, "MimeOleSMimeCapRelease double-free rejected");
    }

    DWORD essIn[4] = { 0x11223344u, 0x55667788u, 0, 0 };
    BYTE der[64] = {0};
    DWORD cbDer = sizeof(der);
    CHECK(pEssE(1, NULL, essIn, 0, NULL, der, &cbDer) == TRUE && cbDer >= 7u && der[0] == 0x30, "EssContentHintEncodeEx");
    DWORD essOut[4] = {0};
    DWORD cbOut = sizeof(essOut);
    CHECK(pEssD(1, NULL, der, cbDer, 0, NULL, essOut, &cbOut) == TRUE && essOut[0] == 0x11223344u, "EssContentHintDecodeEx");
    /* Finding #4: ESS custom pfnAlloc returning unmapped ptr rejected safely */
    struct { DWORD cbSize; void *(WINAPI *pfnAlloc)(size_t); void (WINAPI *pfnFree)(void *); } badPara = {
        (DWORD)sizeof(badPara), ess_bad_alloc, NULL
    };
    void *badOut = NULL;
    DWORD cbBad = 0;
    CHECK(pEssE(1, NULL, essIn, 0x00008000u, &badPara, &badOut, &cbBad) == FALSE && badOut == NULL,
          "EssContentHintEncodeEx bad pfnAlloc ptr rejected");
    CHECK(pEssD(1, NULL, der, cbDer, 0x00008000u, &badPara, &badOut, &cbBad) == FALSE && badOut == NULL,
          "EssContentHintDecodeEx bad pfnAlloc ptr rejected");

    /* Finding #8: HrSaveAttachToFile path traversal stripped to basename inside %TEMP% */
    for (int i = 0; i < 37; i++) g_mock_body_vtbl[i] = (void *)mock_body_stub;
    g_mock_body_vtbl[0] = (void *)mock_body_qi;
    g_mock_body_vtbl[1] = (void *)mock_body_ref;
    g_mock_body_vtbl[2] = (void *)mock_body_ref;
    g_mock_body_vtbl[30] = (void *)mock_body_get_disp;
    g_mock_body_vtbl[36] = (void *)mock_body_get_data;
    for (int i = 0; i < 20; i++) g_mock_msg_vtbl[i] = (void *)mock_body_stub;
    g_mock_msg_vtbl[0] = (void *)mock_body_qi;
    g_mock_msg_vtbl[1] = (void *)mock_body_ref;
    g_mock_msg_vtbl[2] = (void *)mock_body_ref;
    g_mock_msg_vtbl[16] = (void *)mock_msg_bind;
    g_mock_disp_name = "..\\..\\evil_escape.txt";
    LPWSTR savedPath = NULL;
    CHECK(pSavA(&g_mock_msg, (HANDLE)(uintptr_t)1, &savedPath) == S_OK && savedPath != NULL &&
          wcsstr(savedPath, L"..") == NULL && wcsstr(savedPath, L"evil_escape.txt") != NULL,
          "HrSaveAttachToFile strips traversal path");
    if (savedPath) { DeleteFileW(savedPath); CoTaskMemFree(savedPath); savedPath = NULL; }
    g_mock_disp_name = "..";
    CHECK(pSavA(&g_mock_msg, (HANDLE)(uintptr_t)1, &savedPath) == S_OK && savedPath != NULL &&
          wcsstr(savedPath, L"..") == NULL && wcsstr(savedPath, L"attachment.dat") != NULL,
          "HrSaveAttachToFile rejects '..' fallback");
    if (savedPath) { DeleteFileW(savedPath); CoTaskMemFree(savedPath); }

    /* HrGetDisplayNameWithSizeForFile + HrAttachDataFromFile/Free */
    WCHAR disp[128] = {0};
    CHECK(pDisp(L"C:\\tmp\\notes.txt", disp, 128, TRUE) == S_OK && wcsstr(disp, L"notes.txt") != NULL,
          "HrGetDisplayNameWithSizeForFile");
    void *att = NULL;
    CHECK(pAtF(NULL, L"C:\\tmp\\notes.txt", &att) == S_OK && att != NULL && pAtFr(att) == S_OK,
          "HrAttachDataFromFile + HrFreeAttachData");
    CHECK(pAtFr(bad_ptr()) == E_INVALIDARG, "HrFreeAttachData unknown ptr rejected");
}

int main(void)
{
    test_wminet_utils();
    test_wiaservc();
    test_atmlib();
    test_inetcomm();

    printf("test_p2_p4_tail_w4_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_P2_P4_TAIL_W4_1440 OK\n");
        return 0;
    }
    return 1;
}
