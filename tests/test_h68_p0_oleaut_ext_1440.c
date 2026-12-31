/*
 * Regression tests for Hunt 68 P0/P1/P2/P3 fixes:
 *  - src/oleaut32_ext.cpp (H68-AV-02, H68-AV-03, H68-LIM-01):
 *      CreateTypeLibView / CreateTypeInfoView / LiveTypeComp bad-pointer /
 *      PAGE_READONLY / PAGE_NOACCESS fault safety & leak-free rollback, plus
 *      unbounded >65536-char IsName / FindName (no 65536-char cap).
 *  - src/coremessaging.cpp (Hunt 68 P3 #1):
 *      DispatcherQueue / Controller / Timer / Deferral / ShutdownAsyncAction /
 *      ActivationFactory QueryInterface bad REFIID & read-only/unmapped ppv
 *      fault safety + refcount rollback.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static const GUID kIID_IUnknown_l    = { 0x00000000, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_IInspectable  = { 0xAF86E2E0, 0xB12D, 0x4C6A, { 0x9C,0x5A,0xD7,0xAA,0x65,0x10,0x1E,0x90 } };
static const GUID kIID_IActFactory   = { 0x00000035, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_ITypeInfo_l   = { 0x00020401, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_ITypeLib_l    = { 0x00020402, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_ITypeLib2_l   = { 0x00020411, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_ITypeComp_l   = { 0x00020403, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kGUID_Type1        = { 0x68001440, 0x1001, 0x4001, { 0x80,0x01,0,0,0,0,0,1 } };
static const GUID kGUID_Cust1        = { 0x68001440, 0x1002, 0x4002, { 0x80,0x02,0,0,0,0,0,2 } };

static const GUID kIID_IAsyncAction  = { 0x5A648006, 0x843A, 0x4DA9, { 0x86,0x5B,0x9D,0x26,0xE5,0xDF,0xAD,0x7B } };
static const GUID kIID_IAsyncInfo    = { 0x00000036, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_IDispQueue    = { 0x603E88E4, 0xA338, 0x4FFE, { 0xA4,0x57,0xA5,0xCF,0xB9,0xCE,0xB8,0x99 } };
static const GUID kIID_IDispQueue2   = { 0xC822C647, 0x30EF, 0x506E, { 0xBD,0x1E,0xA6,0x47,0xAE,0x66,0x75,0xFF } };
static const GUID kIID_IDispQCtrl    = { 0x22F34E66, 0x50DB, 0x4E36, { 0xA9,0x8D,0x61,0xC0,0x1B,0x38,0x4D,0x20 } };
static const GUID kIID_IDispQTimer   = { 0x5FEABB1D, 0xA31C, 0x4727, { 0xB1,0xAC,0x37,0x45,0x46,0x49,0xD5,0x6A } };
static const GUID kIID_IDispQStatics = { 0xA96D83D7, 0x9371, 0x4517, { 0x92,0x45,0xD0,0x82,0x4A,0xC1,0x2C,0x74 } };
static const GUID kIID_IDQCtrlStat   = { 0x0A6C98E0, 0x5198, 0x49A2, { 0xA3,0x13,0x3F,0x70,0xD1,0xF1,0x3C,0x27 } };
static const GUID kIID_IDeferral     = { 0xD6269732, 0x3B7F, 0x46A7, { 0xB4,0x0B,0x4F,0xDC,0xA2,0xA2,0xC6,0x93 } };
static const GUID kIID_IClosable     = { 0x30D5A829, 0x7FA4, 0x4026, { 0x83,0xBB,0xD7,0x5B,0xAE,0x4E,0xA9,0x9E } };

static void *g_ro_page = NULL;
static void *g_noacc_page = NULL;

static ULONG get_refcount(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void check_qi_fault_safety(const char *tag, IUnknown *obj, const GUID *valid_iid, const GUID *alt_iid, int check_refs)
{
    ULONG r0 = get_refcount(obj);
    void *out = (void *)(uintptr_t)0xdeadbeef;
    HRESULT hr;

    hr = IUnknown_QueryInterface(obj, valid_iid, NULL);
    CHECK(hr == E_POINTER, "%s QI(NULL out) hr=0x%lx", tag, (unsigned long)hr);

    hr = IUnknown_QueryInterface(obj, valid_iid, (void **)g_ro_page);
    CHECK(hr == E_POINTER, "%s QI(RO out) hr=0x%lx", tag, (unsigned long)hr);

    hr = IUnknown_QueryInterface(obj, valid_iid, (void **)g_noacc_page);
    CHECK(hr == E_POINTER, "%s QI(NOACCESS out) hr=0x%lx", tag, (unsigned long)hr);

    out = (void *)(uintptr_t)0xdeadbeef;
    hr = IUnknown_QueryInterface(obj, (const GUID *)NULL, &out);
    CHECK(hr == E_POINTER && out == NULL, "%s QI(NULL iid) hr=0x%lx out=%p", tag, (unsigned long)hr, out);

    out = (void *)(uintptr_t)0xdeadbeef;
    hr = IUnknown_QueryInterface(obj, (const GUID *)g_noacc_page, &out);
    CHECK(hr == E_POINTER && out == NULL, "%s QI(NOACCESS iid) hr=0x%lx out=%p", tag, (unsigned long)hr, out);

    if (alt_iid) {
        hr = IUnknown_QueryInterface(obj, alt_iid, (void **)g_ro_page);
        CHECK(hr == E_POINTER, "%s QI(alt RO out) hr=0x%lx", tag, (unsigned long)hr);
        out = NULL;
        hr = IUnknown_QueryInterface(obj, alt_iid, &out);
        CHECK(hr == S_OK && out != NULL, "%s QI(alt valid) hr=0x%lx", tag, (unsigned long)hr);
        if (out) IUnknown_Release((IUnknown *)out);
    }

    if (check_refs) {
        ULONG r1 = get_refcount(obj);
        CHECK(r1 == r0, "%s refcount unchanged after failed QIs (%lu vs %lu)", tag, (unsigned long)r1, (unsigned long)r0);
    }
}

static void test_oleaut_createtypelib(void)
{
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, L"h68_p0_oleaut_test.tlb", &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
    if (!ctl) return;

    CHECK(ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"MyH68Lib") == S_OK, "SetName");
    CHECK(ICreateTypeLib2_SetDocString(ctl, (LPOLESTR)L"LibDoc68") == S_OK, "SetDocString");
    CHECK(ICreateTypeLib2_SetHelpFileName(ctl, (LPOLESTR)L"help68.chm") == S_OK, "SetHelpFileName");
    CHECK(ICreateTypeLib2_SetHelpContext(ctl, 42) == S_OK, "SetHelpContext");

    ICreateTypeInfo *cti = NULL;
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"BadOut", TKIND_INTERFACE, (ICreateTypeInfo **)g_ro_page) == E_POINTER, "CreateTypeInfo RO out");
    CHECK(ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"BadOut", TKIND_INTERFACE, (ICreateTypeInfo **)g_noacc_page) == E_POINTER, "CreateTypeInfo NOACCESS out");
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"ITestH68", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo hr=0x%lx", (unsigned long)hr);
    if (cti) {
        CHECK(ICreateTypeInfo_SetGuid(cti, &kGUID_Type1) == S_OK, "CTI SetGuid");
        CHECK(ICreateTypeInfo_SetDocString(cti, (LPOLESTR)L"TypeDoc68") == S_OK, "CTI SetDocString");
        CHECK(ICreateTypeInfo_SetHelpContext(cti, 77) == S_OK, "CTI SetHelpContext");
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 1001;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        CHECK(ICreateTypeInfo_AddFuncDesc(cti, 0, &fd) == S_OK, "CTI AddFuncDesc");
    }

    ICreateTypeInfo *cti_rec = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"RecH68", TKIND_RECORD, &cti_rec);
    CHECK(hr == S_OK && cti_rec != NULL, "CreateTypeInfo TKIND_RECORD hr=0x%lx", (unsigned long)hr);
    if (cti_rec) {
        VARDESC vd;
        memset(&vd, 0, sizeof(vd));
        vd.memid = 2001;
        vd.varkind = VAR_PERINSTANCE;
        vd.elemdescVar.tdesc.vt = VT_I4;
        CHECK(ICreateTypeInfo_AddVarDesc(cti_rec, 0, &vd) == S_OK, "CTI AddVarDesc on TKIND_RECORD");
    }

    ITypeLib *tl = NULL;
    ITypeLib2 *tl2 = NULL;
    hr = ICreateTypeLib2_QueryInterface(ctl, &kIID_ITypeLib_l, (void **)&tl);
    CHECK(hr == S_OK && tl != NULL, "QI ITypeLib hr=0x%lx", (unsigned long)hr);
    hr = ICreateTypeLib2_QueryInterface(ctl, &kIID_ITypeLib2_l, (void **)&tl2);
    CHECK(hr == S_OK && tl2 != NULL, "QI ITypeLib2 hr=0x%lx", (unsigned long)hr);

    check_qi_fault_safety("CreateTypeLib2", (IUnknown *)ctl, &kIID_ITypeLib_l, &kIID_ITypeLib2_l, 1);
    if (cti) check_qi_fault_safety("CreateTypeInfo2", (IUnknown *)cti, &kIID_ITypeInfo_l, &kIID_IUnknown_l, 1);

    if (tl) {
        /* GetTypeInfo / GetTypeInfoType / GetTypeInfoOfGuid / GetLibAttr */
        ITypeInfo *ti = NULL;
        CHECK(ITypeLib_GetTypeInfo(tl, 0, NULL) == E_INVALIDARG, "GetTypeInfo NULL");
        CHECK(ITypeLib_GetTypeInfo(tl, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "GetTypeInfo RO");
        CHECK(ITypeLib_GetTypeInfo(tl, 0, (ITypeInfo **)g_noacc_page) == E_POINTER, "GetTypeInfo NOACCESS");
        CHECK(ITypeLib_GetTypeInfo(tl, 0, &ti) == S_OK && ti != NULL, "GetTypeInfo valid");

        TYPEKIND tk = (TYPEKIND)-1;
        CHECK(ITypeLib_GetTypeInfoType(tl, 0, NULL) == E_INVALIDARG, "GetTypeInfoType NULL");
        CHECK(ITypeLib_GetTypeInfoType(tl, 0, (TYPEKIND *)g_ro_page) == E_POINTER, "GetTypeInfoType RO");
        CHECK(ITypeLib_GetTypeInfoType(tl, 0, (TYPEKIND *)g_noacc_page) == E_POINTER, "GetTypeInfoType NOACCESS");
        CHECK(ITypeLib_GetTypeInfoType(tl, 0, &tk) == S_OK && tk == TKIND_INTERFACE, "GetTypeInfoType valid");

        ITypeInfo *ti_g = (ITypeInfo *)(uintptr_t)0xdeadbeef;
        CHECK(ITypeLib_GetTypeInfoOfGuid(tl, &kGUID_Type1, NULL) == E_INVALIDARG, "GetTypeInfoOfGuid NULL out");
        CHECK(ITypeLib_GetTypeInfoOfGuid(tl, &kGUID_Type1, (ITypeInfo **)g_ro_page) == E_POINTER, "GetTypeInfoOfGuid RO out");
        CHECK(ITypeLib_GetTypeInfoOfGuid(tl, &kGUID_Type1, (ITypeInfo **)g_noacc_page) == E_POINTER, "GetTypeInfoOfGuid NOACCESS out");
        CHECK(ITypeLib_GetTypeInfoOfGuid(tl, (const GUID *)NULL, &ti_g) == E_INVALIDARG && ti_g == NULL, "GetTypeInfoOfGuid NULL guid");
        ti_g = (ITypeInfo *)(uintptr_t)0xdeadbeef;
        CHECK(ITypeLib_GetTypeInfoOfGuid(tl, (const GUID *)g_noacc_page, &ti_g) == E_POINTER && ti_g == NULL, "GetTypeInfoOfGuid NOACCESS guid");
        CHECK(ITypeLib_GetTypeInfoOfGuid(tl, &kGUID_Type1, &ti_g) == S_OK && ti_g != NULL, "GetTypeInfoOfGuid valid");
        if (ti_g) ITypeInfo_Release(ti_g);

        TLIBATTR *la = NULL;
        CHECK(ITypeLib_GetLibAttr(tl, NULL) == E_INVALIDARG, "GetLibAttr NULL");
        CHECK(ITypeLib_GetLibAttr(tl, (TLIBATTR **)g_ro_page) == E_POINTER, "GetLibAttr RO");
        CHECK(ITypeLib_GetLibAttr(tl, (TLIBATTR **)g_noacc_page) == E_POINTER, "GetLibAttr NOACCESS");
        CHECK(ITypeLib_GetLibAttr(tl, &la) == S_OK && la != NULL, "GetLibAttr valid");
        if (la) ITypeLib_ReleaseTLibAttr(tl, la);

        /* GetDocumentation bad pointers + rollback */
        BSTR bN = (BSTR)(uintptr_t)1, bD = (BSTR)(uintptr_t)1, bH = (BSTR)(uintptr_t)1;
        DWORD hc = 999;
        CHECK(ITypeLib_GetDocumentation(tl, -1, (BSTR *)g_ro_page, &bD, &hc, &bH) == E_POINTER, "GetDoc RO pName");
        CHECK(ITypeLib_GetDocumentation(tl, -1, &bN, (BSTR *)g_noacc_page, &hc, &bH) == E_POINTER, "GetDoc NOACCESS pDoc");
        CHECK(ITypeLib_GetDocumentation(tl, -1, &bN, &bD, (DWORD *)g_ro_page, &bH) == E_POINTER, "GetDoc RO pHelp");
        CHECK(ITypeLib_GetDocumentation(tl, -1, &bN, &bD, &hc, (BSTR *)g_ro_page) == E_POINTER, "GetDoc RO pHelpFile");
        bN = bD = bH = NULL; hc = 0;
        CHECK(ITypeLib_GetDocumentation(tl, -1, &bN, &bD, &hc, &bH) == S_OK, "GetDoc valid");
        CHECK(bN && wcscmp(bN, L"MyH68Lib") == 0, "GetDoc name");
        CHECK(bD && wcscmp(bD, L"LibDoc68") == 0, "GetDoc doc");
        CHECK(hc == 42, "GetDoc helpctx=%lu", (unsigned long)hc);
        CHECK(bH && wcscmp(bH, L"help68.chm") == 0, "GetDoc helpfile");
        SysFreeString(bN); SysFreeString(bD); SysFreeString(bH);

        /* CreateTypeInfoView bad-pointer & rollback checks (review items #2, #3, #4) */
        if (ti) {
            CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, (BSTR *)g_ro_page, NULL, NULL, NULL) == E_POINTER, "TI GetDoc RO");
            CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, &bN, &bD, &hc, (BSTR *)g_noacc_page) == E_POINTER, "TI GetDoc NOACCESS hf");
            CHECK(ITypeInfo_GetDocumentation(ti, MEMBERID_NIL, NULL, NULL, &hc, NULL) == S_OK && hc == 77, "TI GetDoc NULL name/doc");
            CHECK(ITypeInfo_GetContainingTypeLib(ti, (ITypeLib **)g_ro_page, NULL) == E_POINTER, "GetContainingTypeLib RO out");
            CHECK(ITypeInfo_GetContainingTypeLib(ti, NULL, (UINT *)g_noacc_page) == E_POINTER, "GetContainingTypeLib NOACCESS idx");
            ITypeLib *ct = NULL; UINT cidx = 99;
            CHECK(ITypeInfo_GetContainingTypeLib(ti, &ct, &cidx) == S_OK && ct != NULL && cidx == 0, "GetContainingTypeLib valid");
            if (ct) ITypeLib_Release(ct);

            /* Unprobed CreateTypeInfoView getters + ITypeInfo2 getters */
            CHECK(ITypeInfo_GetTypeAttr(ti, (TYPEATTR **)g_ro_page) == E_POINTER, "TI GetTypeAttr RO");
            CHECK(ITypeInfo_GetFuncDesc(ti, 0, (FUNCDESC **)g_ro_page) == E_POINTER, "TI GetFuncDesc RO");
            CHECK(ITypeInfo_GetVarDesc(ti, 0, (VARDESC **)g_ro_page) == E_POINTER, "TI GetVarDesc RO");
            CHECK(ITypeInfo_GetRefTypeOfImplType(ti, 0, (HREFTYPE *)g_ro_page) == E_POINTER, "TI GetRefTypeOfImplType RO");
            CHECK(ITypeInfo_GetRefTypeOfImplType(ti, 0, (HREFTYPE *)g_noacc_page) == E_POINTER, "TI GetRefTypeOfImplType NOACCESS");
            CHECK(ITypeInfo_GetImplTypeFlags(ti, 0, (INT *)g_ro_page) == E_POINTER, "TI GetImplTypeFlags RO");
            CHECK(ITypeInfo_GetImplTypeFlags(ti, 0, (INT *)g_noacc_page) == E_POINTER, "TI GetImplTypeFlags NOACCESS");
            CHECK(ITypeInfo_GetRefTypeInfo(ti, 0, (ITypeInfo **)g_ro_page) == E_POINTER, "TI GetRefTypeInfo RO");
            CHECK(ITypeInfo_GetMops(ti, 1001, (BSTR *)g_ro_page) == E_POINTER, "TI GetMops RO");
            CHECK(ITypeInfo_GetMops(ti, 1001, (BSTR *)g_noacc_page) == E_POINTER, "TI GetMops NOACCESS");
            if (cti) {
                CHECK(ICreateTypeInfo_AddRefTypeInfo(cti, ti, (HREFTYPE *)g_ro_page) == E_POINTER, "CTI AddRefTypeInfo RO");
                /* >65536-char SetMops / GetMops round-trip */
                const size_t kMopsLen = 70000;
                WCHAR *mops_in = (WCHAR *)calloc(kMopsLen + 1, sizeof(WCHAR));
                if (mops_in) {
                    for (size_t i = 0; i < kMopsLen; ++i) mops_in[i] = L'M';
                    mops_in[kMopsLen] = 0;
                    BSTR bm_in = SysAllocString(mops_in);
                    BSTR bm_out = NULL;
                    CHECK(bm_in && ICreateTypeInfo_SetMops(cti, 0, bm_in) == S_OK, "CTI SetMops >65536");
                    CHECK(ITypeInfo_GetMops(ti, 1001, &bm_out) == S_OK && bm_out && wcslen(bm_out) == kMopsLen, "TI GetMops >65536");
                    if (bm_out) SysFreeString(bm_out);
                    if (bm_in) SysFreeString(bm_in);
                    free(mops_in);
                }
            }

            ITypeInfo2 *ti2 = NULL;
            static const GUID kIID_ITypeInfo2_l = { 0x00020412, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
            if (ITypeInfo_QueryInterface(ti, &kIID_ITypeInfo2_l, (void **)&ti2) == S_OK && ti2) {
                TYPEKIND tk2 = (TYPEKIND)-1;
                ULONG tf2 = 999;
                UINT vidx = 99;
                VARIANT vc;
                VariantInit(&vc);
                CHECK(ITypeInfo2_GetTypeKind(ti2, (TYPEKIND *)g_ro_page) == E_POINTER, "TI2 GetTypeKind RO");
                CHECK(ITypeInfo2_GetTypeKind(ti2, (TYPEKIND *)g_noacc_page) == E_POINTER, "TI2 GetTypeKind NOACCESS");
                CHECK(ITypeInfo2_GetTypeKind(ti2, &tk2) == S_OK && tk2 == TKIND_INTERFACE, "TI2 GetTypeKind valid");
                CHECK(ITypeInfo2_GetTypeFlags(ti2, (ULONG *)g_ro_page) == E_POINTER, "TI2 GetTypeFlags RO");
                CHECK(ITypeInfo2_GetTypeFlags(ti2, (ULONG *)g_noacc_page) == E_POINTER, "TI2 GetTypeFlags NOACCESS");
                CHECK(ITypeInfo2_GetTypeFlags(ti2, &tf2) == S_OK, "TI2 GetTypeFlags valid");
                CHECK(ITypeInfo2_GetVarIndexOfMemId(ti2, 2001, (UINT *)g_ro_page) == E_POINTER, "TI2 GetVarIndexOfMemId RO");
                CHECK(ITypeInfo2_GetDocumentation2(ti2, MEMBERID_NIL, 0, (BSTR *)g_ro_page, NULL, NULL) == E_POINTER, "TI2 GetDocumentation2 RO pHelp");
                CHECK(ITypeInfo2_GetDocumentation2(ti2, MEMBERID_NIL, 0, NULL, (DWORD *)g_noacc_page, NULL) == E_POINTER, "TI2 GetDocumentation2 NOACCESS pCtx");
                CHECK(ITypeInfo2_GetDocumentation2(ti2, MEMBERID_NIL, 0, NULL, NULL, (BSTR *)g_ro_page) == E_POINTER, "TI2 GetDocumentation2 RO pDll");
                CHECK(ITypeInfo2_GetCustData(ti2, (const GUID *)g_noacc_page, &vc) == E_POINTER, "TI2 GetCustData NOACCESS guid");
                CHECK(ITypeInfo2_GetCustData(ti2, &kGUID_Cust1, (VARIANT *)g_ro_page) == E_POINTER, "TI2 GetCustData RO out");
                CHECK(ITypeInfo2_GetFuncCustData(ti2, 0, (const GUID *)g_noacc_page, &vc) == E_POINTER, "TI2 GetFuncCustData NOACCESS guid");
                CHECK(ITypeInfo2_GetParamCustData(ti2, 0, 0, (const GUID *)g_noacc_page, &vc) == E_POINTER, "TI2 GetParamCustData NOACCESS guid");
                CHECK(ITypeInfo2_GetVarCustData(ti2, 0, (const GUID *)g_noacc_page, &vc) == E_POINTER, "TI2 GetVarCustData NOACCESS guid");
                CHECK(ITypeInfo2_GetImplTypeCustData(ti2, 0, (const GUID *)g_noacc_page, &vc) == E_POINTER, "TI2 GetImplTypeCustData NOACCESS guid");
                ITypeInfo2_Release(ti2);
            }
            ITypeInfo_Release(ti);
        }
        if (cti_rec) {
            ITypeInfo2 *rti2 = NULL;
            static const GUID kIID_ITypeInfo2_r = { 0x00020412, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
            if (ICreateTypeInfo_QueryInterface(cti_rec, &kIID_ITypeInfo2_r, (void **)&rti2) == S_OK && rti2) {
                UINT vidx = 99;
                CHECK(ITypeInfo2_GetVarIndexOfMemId(rti2, 2001, (UINT *)g_ro_page) == E_POINTER, "Rec TI2 GetVarIndexOfMemId RO");
                CHECK(ITypeInfo2_GetVarIndexOfMemId(rti2, 2001, &vidx) == S_OK && vidx == 0, "Rec TI2 GetVarIndexOfMemId valid");
                ITypeInfo2_Release(rti2);
            }
        }

        /* LiveTypeComp::QueryInterface + Bind/BindType bad pointers */
        ITypeComp *tc = NULL;
        CHECK(ITypeLib_GetTypeComp(tl, &tc) == S_OK && tc != NULL, "GetTypeComp valid");
        if (tc) {
            ITypeInfo *b_ti = NULL;
            DESCKIND b_dk = DESCKIND_NONE;
            BINDPTR b_bp;
            ITypeComp *b_tc = NULL;
            memset(&b_bp, 0, sizeof(b_bp));
            check_qi_fault_safety("LiveTypeComp", (IUnknown *)tc, &kIID_ITypeComp_l, &kIID_IUnknown_l, 1);
            CHECK(ITypeComp_Bind(tc, (LPOLESTR)L"ITestH68", 0, 0, (ITypeInfo **)g_ro_page, &b_dk, &b_bp) == E_POINTER, "LiveTypeComp Bind RO ppTInfo");
            CHECK(ITypeComp_Bind(tc, (LPOLESTR)L"ITestH68", 0, 0, &b_ti, (DESCKIND *)g_ro_page, &b_bp) == E_POINTER, "LiveTypeComp Bind RO pDescKind");
            CHECK(ITypeComp_Bind(tc, (LPOLESTR)L"ITestH68", 0, 0, &b_ti, &b_dk, (BINDPTR *)g_noacc_page) == E_POINTER, "LiveTypeComp Bind NOACCESS pBindPtr");
            CHECK(ITypeComp_BindType(tc, (LPOLESTR)L"ITestH68", 0, (ITypeInfo **)g_ro_page, &b_tc) == E_POINTER, "LiveTypeComp BindType RO ppTInfo");
            CHECK(ITypeComp_BindType(tc, (LPOLESTR)L"ITestH68", 0, &b_ti, (ITypeComp **)g_noacc_page) == E_POINTER, "LiveTypeComp BindType NOACCESS ppTComp");
            ITypeComp_Release(tc);
        }

        /* ITypeLib2::GetCustData / GetLibStatistics / GetDocumentation2 */
        if (tl2) {
            VARIANT v;
            VariantInit(&v);
            CHECK(ITypeLib2_GetCustData(tl2, &kGUID_Cust1, (VARIANT *)g_ro_page) == E_POINTER, "GetCustData RO out");
            CHECK(ITypeLib2_GetCustData(tl2, (const GUID *)g_noacc_page, &v) == E_POINTER, "GetCustData NOACCESS guid");
            CHECK(ITypeLib2_GetLibStatistics(tl2, (ULONG *)g_ro_page, NULL) == E_POINTER, "GetLibStatistics RO");
            CHECK(ITypeLib2_GetLibStatistics(tl2, NULL, (ULONG *)g_noacc_page) == E_POINTER, "GetLibStatistics NOACCESS");
            CHECK(ITypeLib2_GetDocumentation2(tl2, -1, 0, (BSTR *)g_ro_page, NULL, NULL) == E_POINTER, "GetDocumentation2 RO");
        }

        /* IsName bad pointers + RO string buffer + writable canonicalization */
        BOOL found = FALSE;
        WCHAR namebuf[64] = L"myh68lib";
        CHECK(ITypeLib_IsName(tl, namebuf, 0, NULL) == E_INVALIDARG, "IsName NULL pfName");
        CHECK(ITypeLib_IsName(tl, namebuf, 0, (BOOL *)g_ro_page) == E_POINTER, "IsName RO pfName");
        CHECK(ITypeLib_IsName(tl, namebuf, 0, (BOOL *)g_noacc_page) == E_POINTER, "IsName NOACCESS pfName");
        CHECK(ITypeLib_IsName(tl, NULL, 0, &found) == E_INVALIDARG && !found, "IsName NULL buf");
        CHECK(ITypeLib_IsName(tl, (WCHAR *)g_noacc_page, 0, &found) == E_INVALIDARG && !found, "IsName NOACCESS buf");

        /* Read-only literal buffer matching lib name must NOT fault on writeback */
        WCHAR *ro_str = (WCHAR *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_str != NULL, "alloc ro_str");
        if (ro_str) {
            DWORD oldp = 0;
            wcscpy(ro_str, L"myh68lib");
            VirtualProtect(ro_str, 4096, PAGE_READONLY, &oldp);
            found = FALSE;
            hr = ITypeLib_IsName(tl, ro_str, 0, &found);
            CHECK(hr == S_OK && found == TRUE, "IsName RO matching buf hr=0x%lx found=%d", (unsigned long)hr, found);
            VirtualFree(ro_str, 0, MEM_RELEASE);
        }

        found = FALSE;
        hr = ITypeLib_IsName(tl, namebuf, 0, &found);
        CHECK(hr == S_OK && found == TRUE && wcscmp(namebuf, L"MyH68Lib") == 0, "IsName canonicalize");

        /* H68-LIM-01: >65536-char type name in IsName and FindName */
        const size_t kLongLen = 70000;
        WCHAR *long_def = (WCHAR *)calloc(kLongLen + 1, sizeof(WCHAR));
        WCHAR *long_qry = (WCHAR *)calloc(kLongLen + 1, sizeof(WCHAR));
        CHECK(long_def != NULL && long_qry != NULL, "alloc 70000-char names");
        if (long_def && long_qry) {
            for (size_t i = 0; i < kLongLen; ++i) {
                long_def[i] = (i % 2 == 0) ? L'A' : L'b';
                long_qry[i] = (i % 2 == 0) ? L'a' : L'B';
            }
            long_def[0] = L'L'; long_qry[0] = L'l';
            long_def[kLongLen] = 0; long_qry[kLongLen] = 0;

            ICreateTypeInfo *cti_long = NULL;
            hr = ICreateTypeLib2_CreateTypeInfo(ctl, long_def, TKIND_INTERFACE, &cti_long);
            CHECK(hr == S_OK && cti_long != NULL, "CreateTypeInfo 70000-char hr=0x%lx", (unsigned long)hr);

            found = FALSE;
            hr = ITypeLib_IsName(tl, long_qry, 0, &found);
            CHECK(hr == S_OK && found == TRUE, "IsName >65536 chars hr=0x%lx found=%d", (unsigned long)hr, found);
            CHECK(wcscmp(long_qry, long_def) == 0, "IsName >65536 chars canonicalized in-place");

            /* FindName with >65536-char name + bad pointer safety (no dangling ppTInfo on rgMemId fault) */
            ITypeInfo *fn_ti[2] = { NULL, NULL };
            MEMBERID fn_mid[2] = { 0, 0 };
            USHORT fn_cnt = 2;
            CHECK(ITypeLib_FindName(tl, long_qry, 0, fn_ti, fn_mid, (USHORT *)g_ro_page) == E_POINTER, "FindName RO pcFound");
            CHECK(ITypeLib_FindName(tl, long_qry, 0, (ITypeInfo **)g_ro_page, fn_mid, &fn_cnt) == E_POINTER, "FindName RO ppTInfo");
            fn_cnt = 2;
            fn_ti[0] = NULL;
            CHECK(ITypeLib_FindName(tl, long_qry, 0, fn_ti, (MEMBERID *)g_noacc_page, &fn_cnt) == E_POINTER && fn_ti[0] == NULL,
                  "FindName NOACCESS rgMemId leaves ppTInfo[0]==NULL");
            fn_cnt = 2;
            hr = ITypeLib_FindName(tl, long_qry, 0, fn_ti, fn_mid, &fn_cnt);
            CHECK(hr == S_OK && fn_cnt == 1 && fn_ti[0] != NULL && fn_mid[0] == MEMBERID_NIL,
                  "FindName >65536 chars hr=0x%lx cnt=%u", (unsigned long)hr, (unsigned)fn_cnt);
            if (fn_ti[0]) ITypeInfo_Release(fn_ti[0]);

            if (cti_long) ICreateTypeInfo_Release(cti_long);
        }
        free(long_def);
        free(long_qry);
    }

    if (tl2) ITypeLib2_Release(tl2);
    if (tl) ITypeLib_Release(tl);
    if (cti_rec) ICreateTypeInfo_Release(cti_rec);
    if (cti) ICreateTypeInfo_Release(cti);
    ICreateTypeLib2_Release(ctl);
}

/* ---- CoreMessaging P3 #1 QI tests ---- */

typedef struct CM_IUnknownVtbl {
    HRESULT (WINAPI *QueryInterface)(void *self, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *self);
    ULONG   (WINAPI *Release)(void *self);
} CM_IUnknownVtbl;

typedef struct CM_IInspectableVtbl {
    CM_IUnknownVtbl unk;
    HRESULT (WINAPI *GetIids)(void *self, ULONG *cnt, GUID **iids);
    HRESULT (WINAPI *GetRuntimeClassName)(void *self, void **name);
    HRESULT (WINAPI *GetTrustLevel)(void *self, int *lvl);
} CM_IInspectableVtbl;

typedef struct CM_IDispQCtrlVtbl {
    CM_IInspectableVtbl insp;
    HRESULT (WINAPI *get_DispatcherQueue)(void *self, void **dq);
    HRESULT (WINAPI *ShutdownQueueAsync)(void *self, void **op);
} CM_IDispQCtrlVtbl;

typedef struct CM_IDispQVtbl {
    CM_IInspectableVtbl insp;
    HRESULT (WINAPI *CreateTimer)(void *self, void **timer);
    HRESULT (WINAPI *TryEnqueue)(void *self, void *cb, BYTE *res);
    HRESULT (WINAPI *TryEnqueueWithPriority)(void *self, int prio, void *cb, BYTE *res);
    HRESULT (WINAPI *add_ShutdownStarting)(void *self, void *handler, int64_t *token);
    HRESULT (WINAPI *remove_ShutdownStarting)(void *self, int64_t token);
    HRESULT (WINAPI *add_ShutdownCompleted)(void *self, void *handler, int64_t *token);
    HRESULT (WINAPI *remove_ShutdownCompleted)(void *self, int64_t token);
} CM_IDispQVtbl;

typedef struct CM_IShutdownArgsVtbl {
    CM_IInspectableVtbl insp;
    HRESULT (WINAPI *GetDeferral)(void *self, void **deferral);
} CM_IShutdownArgsVtbl;

typedef struct CM_IDeferralVtbl {
    CM_IInspectableVtbl insp;
    HRESULT (WINAPI *Complete)(void *self);
} CM_IDeferralVtbl;

typedef struct ShutdownHandlerObj {
    const void *lpVtbl;
    LONG refs;
    int fired;
} ShutdownHandlerObj;

static HRESULT WINAPI sh_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    *ppv = self;
    InterlockedIncrement(&((ShutdownHandlerObj *)self)->refs);
    return S_OK;
}
static ULONG WINAPI sh_addref(void *self) { return (ULONG)InterlockedIncrement(&((ShutdownHandlerObj *)self)->refs); }
static ULONG WINAPI sh_release(void *self) { return (ULONG)InterlockedDecrement(&((ShutdownHandlerObj *)self)->refs); }
static HRESULT WINAPI sh_invoke(void *self, void *sender, void *args)
{
    (void)sender;
    ((ShutdownHandlerObj *)self)->fired = 1;
    if (args) {
        const CM_IShutdownArgsVtbl *av = *(const CM_IShutdownArgsVtbl **)args;
        void *def = NULL;
        HRESULT hr = av->GetDeferral(args, &def);
        CHECK(hr == S_OK && def != NULL, "GetDeferral hr=0x%lx", (unsigned long)hr);
        if (def) {
            check_qi_fault_safety("ShutdownDeferral", (IUnknown *)def, &kIID_IDeferral, &kIID_IClosable, 1);
            const CM_IDeferralVtbl *dv = *(const CM_IDeferralVtbl **)def;
            CHECK(dv->Complete(def) == S_OK, "Deferral Complete");
            dv->insp.unk.Release(def);
        }
    }
    return S_OK;
}

typedef struct CM_HandlerVtbl {
    CM_IUnknownVtbl unk;
    HRESULT (WINAPI *Invoke)(void *self, void *sender, void *args);
} CM_HandlerVtbl;

static const CM_HandlerVtbl g_sh_vtbl = { { sh_qi, sh_addref, sh_release }, sh_invoke };

static void test_coremessaging_qi(void)
{
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary coremessaging.dll");
    if (!hcm) return;

    typedef HRESULT (WINAPI *pfn_create_cur_t)(void **);
    pfn_create_cur_t pCreateCur = (pfn_create_cur_t)(void *)GetProcAddress(hcm, "CreateDispatcherQueueForCurrentThread");
    CHECK(pCreateCur != NULL, "GetProcAddress CreateDispatcherQueueForCurrentThread");
    if (pCreateCur) {
        void *ctrl = NULL;
        HRESULT hr = pCreateCur(&ctrl);
        CHECK(hr == S_OK && ctrl != NULL, "CreateDispatcherQueueForCurrentThread hr=0x%lx", (unsigned long)hr);
        if (ctrl) {
            check_qi_fault_safety("DispatcherQueueController", (IUnknown *)ctrl, &kIID_IDispQCtrl, &kIID_IInspectable, 1);

            const CM_IDispQCtrlVtbl *cv = *(const CM_IDispQCtrlVtbl **)ctrl;
            void *dq = NULL;
            hr = cv->get_DispatcherQueue(ctrl, &dq);
            CHECK(hr == S_OK && dq != NULL, "get_DispatcherQueue hr=0x%lx", (unsigned long)hr);
            if (dq) {
                check_qi_fault_safety("DispatcherQueue", (IUnknown *)dq, &kIID_IDispQueue, &kIID_IDispQueue2, 1);

                const CM_IDispQVtbl *qv = *(const CM_IDispQVtbl **)dq;
                void *timer = NULL;
                hr = qv->CreateTimer(dq, &timer);
                CHECK(hr == S_OK && timer != NULL, "CreateTimer hr=0x%lx", (unsigned long)hr);
                if (timer) {
                    check_qi_fault_safety("DispatcherQueueTimer", (IUnknown *)timer, &kIID_IDispQTimer, &kIID_IInspectable, 1);
                    IUnknown_Release((IUnknown *)timer);
                }

                /* Attach ShutdownStarting handler to test ShutdownDeferral QI + ShutdownAsyncAction QI */
                ShutdownHandlerObj sh = { &g_sh_vtbl, 1, 0 };
                int64_t tok = 0;
                hr = qv->add_ShutdownStarting(dq, &sh, &tok);
                CHECK(hr == S_OK, "add_ShutdownStarting hr=0x%lx", (unsigned long)hr);

                void *async_op = NULL;
                hr = cv->ShutdownQueueAsync(ctrl, &async_op);
                CHECK(hr == S_OK && async_op != NULL, "ShutdownQueueAsync hr=0x%lx", (unsigned long)hr);
                if (async_op) {
                    check_qi_fault_safety("ShutdownAsyncAction", (IUnknown *)async_op, &kIID_IAsyncAction, &kIID_IAsyncInfo, 1);
                }

                /* Pump messages briefly so ShutdownStarting fires and exercises ShutdownDeferral */
                MSG msg;
                for (int i = 0; i < 64 && !sh.fired; ++i) {
                    if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    } else {
                        Sleep(1);
                    }
                }
                CHECK(sh.fired == 1, "ShutdownStarting handler fired (exercised ShutdownDeferral QI)");
                if (async_op) IUnknown_Release((IUnknown *)async_op);
                IUnknown_Release((IUnknown *)dq);
            }
            IUnknown_Release((IUnknown *)ctrl);
        }
    }

    /* Activation factories: DispatcherQueueFactory & DispatcherQueueControllerFactory */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *pfn_roinit_t)(int);
        typedef void    (WINAPI *pfn_rouninit_t)(void);
        typedef HRESULT (WINAPI *pfn_wcs_t)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *pfn_wds_t)(void *);
        typedef HRESULT (WINAPI *pfn_roget_t)(void *, const GUID *, void **);
        pfn_roinit_t pRoInit = (pfn_roinit_t)(void *)GetProcAddress(hcb, "RoInitialize");
        pfn_rouninit_t pRoUninit = (pfn_rouninit_t)(void *)GetProcAddress(hcb, "RoUninitialize");
        pfn_wcs_t pWcs = (pfn_wcs_t)(void *)GetProcAddress(hcb, "WindowsCreateString");
        pfn_wds_t pWds = (pfn_wds_t)(void *)GetProcAddress(hcb, "WindowsDeleteString");
        pfn_roget_t pRoGet = (pfn_roget_t)(void *)GetProcAddress(hcb, "RoGetActivationFactory");
        if (pRoInit && pRoUninit && pWcs && pWds && pRoGet) {
            HRESULT rhr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
            void *hs = NULL, *fac = NULL;
            const WCHAR *c1 = L"Windows.System.DispatcherQueue";
            if (pWcs(c1, (UINT32)wcslen(c1), &hs) == S_OK) {
                HRESULT hr = pRoGet(hs, &kIID_IActFactory, &fac);
                CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory DispatcherQueue hr=0x%lx", (unsigned long)hr);
                if (fac) {
                    check_qi_fault_safety("DispatcherQueueFactory", (IUnknown *)fac, &kIID_IActFactory, &kIID_IDispQStatics, 0);
                    IUnknown_Release((IUnknown *)fac);
                }
                pWds(hs);
            }
            hs = NULL; fac = NULL;
            const WCHAR *c2 = L"Windows.System.DispatcherQueueController";
            if (pWcs(c2, (UINT32)wcslen(c2), &hs) == S_OK) {
                HRESULT hr = pRoGet(hs, &kIID_IActFactory, &fac);
                CHECK(hr == S_OK && fac != NULL, "RoGetActivationFactory DispatcherQueueController hr=0x%lx", (unsigned long)hr);
                if (fac) {
                    check_qi_fault_safety("DispatcherQueueControllerFactory", (IUnknown *)fac, &kIID_IActFactory, &kIID_IDQCtrlStat, 0);
                    IUnknown_Release((IUnknown *)fac);
                }
                pWds(hs);
            }
            if (rhr >= 0) pRoUninit();
        }
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page != NULL && g_noacc_page != NULL, "guard pages allocated");
    if (g_ro_page && g_noacc_page) {
        test_oleaut_createtypelib();
        test_coremessaging_qi();
    }
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_noacc_page) VirtualFree(g_noacc_page, 0, MEM_RELEASE);

    if (g_fail) {
        printf("TEST_H68_P0_OLEAUT_EXT_1440 FAIL (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_H68_P0_OLEAUT_EXT_1440 OK (%d passed)\n", g_pass);
    return 0;
}
