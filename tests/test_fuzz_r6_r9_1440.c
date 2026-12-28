/*
 * Pass-2 Waves R6 + R9 Win11 26100 Parity Regression Test (7 confirmed bugs + E2E contracts):
 *   R6-1: CreateTypeLib2(SYS_WIN64/SYS_WIN32) TKIND_RECORD/TKIND_UNION LayOut oInst + GetRecordInfoFromTypeInfo
 *   R6-2: VarNumFromParseNum fractional VTBIT_R8|VTBIT_DECIMAL -> VT_DECIMAL + integer/currency/exp contracts
 *   R6-3: HSTRING_UserMarshal/Unmarshal(MSHCTX_INPROC) bare ULONG -> 0x8007000E vs valid USER_MARSHAL_CB round-trip
 *   R6-4: CoGetApartmentID(0)->E_INVALIDARG, CoTestCancel() empty->RPC_E_CALL_COMPLETE, EnableHookObject->E_UNEXPECTED,
 *         IsErrorPropagationEnabled()->FALSE (unpackaged) + full lifecycles
 *   R9-1: SdbOpenDatabase unknown PATH_TYPE fallback to DOS_PATH + GLE preservation + full SDB read/write round-trip
 *   R9-2: TranslateInfStringW/ExW/A & SetupGetLineTextW raw [Strings]/[Strings.*] vs expanded non-[Strings] sections
 *   R9-3: ImageEnumerateCertificates header-only PE rejection vs real PE unsigned/signed/add/remove round-trip
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#ifndef COBJMACROS
#define COBJMACROS
#endif
#ifndef INITGUID
#define INITGUID
#endif

#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <rpc.h>
#include <rpcndr.h>
#include <imagehlp.h>
#include <wintrust.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <math.h>
#include <setjmp.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* Minimal VEH harness for catching RpcRaiseException (0x8007000E) cleanly on MinGW x64/i386 */
static jmp_buf g_exc_jb;
static volatile LONG g_exc_armed = 0;
static volatile DWORD g_exc_code = 0;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (g_exc_armed && ep && ep->ExceptionRecord) {
        DWORD c = ep->ExceptionRecord->ExceptionCode;
        if (c == 0x8007000Eu || (c >= 1700u && c <= 1999u)) {
            g_exc_code = c;
            g_exc_armed = 0;
            longjmp(g_exc_jb, 1);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void write_file_bytes_w(const WCHAR *path, const void *data, DWORD len)
{
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, data, len, &wr, NULL);
        CloseHandle(hf);
    }
}

/* ============================================================================
 * R6-1: CreateTypeLib2 TKIND_RECORD/TKIND_UNION LayOut oInst + GetRecordInfoFromTypeInfo
 * ============================================================================ */
static void test_r6_record_info(const WCHAR *tmp_dir)
{
    static const GUID kLibG = { 0x1440F601, 0x2026, 0x4896, { 0xA1, 0xB2, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06 } };
    static const GUID kRecG = { 0x1440F602, 0x2026, 0x4896, { 0xA1, 0xB2, 0x01, 0x02, 0x03, 0x04, 0x05, 0x07 } };
    static const GUID kUniG = { 0x1440F603, 0x2026, 0x4896, { 0xA1, 0xB2, 0x01, 0x02, 0x03, 0x04, 0x05, 0x08 } };

    WCHAR tlb_path[MAX_PATH];
    _snwprintf(tlb_path, MAX_PATH, L"%ls\\r6_rec.tlb", tmp_dir);
    tlb_path[MAX_PATH - 1] = 0;

    ICreateTypeLib2 *ctl = NULL;
    SYSKIND sk = (sizeof(void *) == 8) ? SYS_WIN64 : SYS_WIN32;
    HRESULT hr = CreateTypeLib2(sk, tlb_path, &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%lx", (unsigned long)hr);
    if (hr != S_OK || !ctl) return;

    ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"R6RecLib");
    ICreateTypeLib2_SetGuid(ctl, &kLibG);

    /* TKIND_RECORD with default align=4 and intentionally stale caller oInst=sizeof(void*) */
    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"R6Struct", TKIND_RECORD, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo(RECORD) hr=0x%lx", (unsigned long)hr);
    if (cti) {
        ICreateTypeInfo_SetGuid(cti, &kRecG);
        VARDESC vd;
        memset(&vd, 0, sizeof vd);
        vd.memid = 0; vd.varkind = VAR_PERINSTANCE; vd.oInst = 0;
        vd.elemdescVar.tdesc.vt = VT_I4;
        CHECK(ICreateTypeInfo_AddVarDesc(cti, 0, &vd) == S_OK, "AddVarDesc 0");
        ICreateTypeInfo_SetVarName(cti, 0, (LPOLESTR)L"id");

        memset(&vd, 0, sizeof vd);
        vd.memid = 1; vd.varkind = VAR_PERINSTANCE; vd.oInst = (ULONG)sizeof(void *);
        vd.elemdescVar.tdesc.vt = VT_BSTR;
        CHECK(ICreateTypeInfo_AddVarDesc(cti, 1, &vd) == S_OK, "AddVarDesc 1");
        ICreateTypeInfo_SetVarName(cti, 1, (LPOLESTR)L"label");

        CHECK(ICreateTypeInfo_LayOut(cti) == S_OK, "LayOut(RECORD)");

        /* Verify live ITypeInfo view reports laid-out oInst=4 and cbSizeInstance=12(x64)/8(x86) */
        ITypeInfo *live_ti = NULL;
        if (ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&live_ti) == S_OK && live_ti) {
            TYPEATTR *ta = NULL;
            if (ITypeInfo_GetTypeAttr(live_ti, &ta) == S_OK && ta) {
                ULONG exp_sz = (sizeof(void *) == 8) ? 12u : 8u;
                CHECK(ta->cbSizeInstance == exp_sz, "live cbSizeInstance=%lu exp=%lu",
                      (unsigned long)ta->cbSizeInstance, (unsigned long)exp_sz);
                ITypeInfo_ReleaseTypeAttr(live_ti, ta);
            }
            VARDESC *gv = NULL;
            if (ITypeInfo_GetVarDesc(live_ti, 1, &gv) == S_OK && gv) {
                CHECK(gv->oInst == 4u, "live v1.oInst=%lu exp=4", (unsigned long)gv->oInst);
                ITypeInfo_ReleaseVarDesc(live_ti, gv);
            }
            /* SetAlignment(1) vs SetAlignment(4) + DeleteVarDesc/AddVarDesc dirty & re-layout oInst */
            ICreateTypeInfo2 *cti2 = NULL;
            if (ICreateTypeInfo_QueryInterface(cti, &IID_ICreateTypeInfo2, (void **)&cti2) == S_OK && cti2) {
                CHECK(ICreateTypeInfo2_DeleteVarDesc(cti2, 0) == S_OK, "DeleteVarDesc(0)");
                VARDESC vd0;
                memset(&vd0, 0, sizeof vd0);
                vd0.memid = 0; vd0.varkind = VAR_PERINSTANCE; vd0.oInst = 99;
                vd0.elemdescVar.tdesc.vt = VT_I1;
                CHECK(ICreateTypeInfo_AddVarDesc(cti, 0, &vd0) == S_OK, "AddVarDesc(0, VT_I1)");
                CHECK(ICreateTypeInfo_SetAlignment(cti, 1) == S_OK, "SetAlignment(1)");
                gv = NULL;
                if (ITypeInfo_GetVarDesc(live_ti, 1, &gv) == S_OK && gv) {
                    CHECK(gv->oInst == 1u, "re-laid align=1 v1.oInst=%lu exp=1", (unsigned long)gv->oInst);
                    ITypeInfo_ReleaseVarDesc(live_ti, gv);
                }
                CHECK(ICreateTypeInfo_SetAlignment(cti, 4) == S_OK, "SetAlignment(4)");
                gv = NULL;
                if (ITypeInfo_GetVarDesc(live_ti, 1, &gv) == S_OK && gv) {
                    CHECK(gv->oInst == 4u, "re-laid align=4 v1.oInst=%lu exp=4", (unsigned long)gv->oInst);
                    ITypeInfo_ReleaseVarDesc(live_ti, gv);
                }
                /* Restore original (VT_I4, VT_BSTR) fields for SaveAllChanges + IRecordInfo test */
                CHECK(ICreateTypeInfo2_DeleteVarDesc(cti2, 0) == S_OK, "DeleteVarDesc(0) restore");
                memset(&vd0, 0, sizeof vd0);
                vd0.memid = 0; vd0.varkind = VAR_PERINSTANCE; vd0.oInst = 0;
                vd0.elemdescVar.tdesc.vt = VT_I4;
                CHECK(ICreateTypeInfo_AddVarDesc(cti, 0, &vd0) == S_OK, "AddVarDesc(0, VT_I4) restore");
                ICreateTypeInfo_SetVarName(cti, 0, (LPOLESTR)L"id");
                ICreateTypeInfo_SetVarName(cti, 1, (LPOLESTR)L"label");
                CHECK(ICreateTypeInfo_LayOut(cti) == S_OK, "re-LayOut(RECORD)");
                ICreateTypeInfo2_Release(cti2);
            }
            ITypeInfo_Release(live_ti);
        }
        ICreateTypeInfo_Release(cti);
    }

    /* TKIND_UNION: LayOut resets all VAR_PERINSTANCE oInst to 0 even if caller passed non-zero */
    ICreateTypeInfo *ctu = NULL;
    if (ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"R6Union", TKIND_UNION, &ctu) == S_OK && ctu) {
        ICreateTypeInfo_SetGuid(ctu, &kUniG);
        VARDESC vd;
        memset(&vd, 0, sizeof vd);
        vd.memid = 0; vd.varkind = VAR_PERINSTANCE; vd.oInst = 4;
        vd.elemdescVar.tdesc.vt = VT_I4;
        ICreateTypeInfo_AddVarDesc(ctu, 0, &vd);
        ICreateTypeInfo_SetVarName(ctu, 0, (LPOLESTR)L"u32");
        memset(&vd, 0, sizeof vd);
        vd.memid = 1; vd.varkind = VAR_PERINSTANCE; vd.oInst = 12;
        vd.elemdescVar.tdesc.vt = VT_R8;
        ICreateTypeInfo_AddVarDesc(ctu, 1, &vd);
        ICreateTypeInfo_SetVarName(ctu, 1, (LPOLESTR)L"f64");
        ICreateTypeInfo_LayOut(ctu);
        ITypeInfo *uti = NULL;
        if (ICreateTypeInfo_QueryInterface(ctu, &IID_ITypeInfo, (void **)&uti) == S_OK && uti) {
            VARDESC *gv = NULL;
            if (ITypeInfo_GetVarDesc(uti, 1, &gv) == S_OK && gv) {
                CHECK(gv->oInst == 0u, "union v1.oInst=%lu exp=0", (unsigned long)gv->oInst);
                ITypeInfo_ReleaseVarDesc(uti, gv);
            }
            ITypeInfo_Release(uti);
        }
        ICreateTypeInfo_Release(ctu);
    }

    CHECK(ICreateTypeLib2_SaveAllChanges(ctl) == S_OK, "SaveAllChanges");
    ICreateTypeLib2_Release(ctl);

    /* Reload from disk and test full IRecordInfo lifecycle */
    ITypeLib *tl = NULL;
    hr = LoadTypeLibEx(tlb_path, REGKIND_NONE, &tl);
    CHECK(hr == S_OK && tl != NULL, "LoadTypeLibEx hr=0x%lx", (unsigned long)hr);
    if (tl) {
        ITypeInfo *ti = NULL;
        hr = ITypeLib_GetTypeInfo(tl, 0, &ti);
        CHECK(hr == S_OK && ti != NULL, "GetTypeInfo(0) hr=0x%lx", (unsigned long)hr);
        if (ti) {
            IRecordInfo *ri = NULL;
            hr = GetRecordInfoFromTypeInfo(ti, &ri);
            CHECK(hr == S_OK && ri != NULL, "GetRecordInfoFromTypeInfo hr=0x%lx", (unsigned long)hr);
            if (ri) {
                ULONG sz = 0, nf = 0;
                ULONG exp_sz = (sizeof(void *) == 8) ? 12u : 8u;
                CHECK(IRecordInfo_GetSize(ri, &sz) == S_OK && sz == exp_sz, "IRecordInfo::GetSize=%lu", (unsigned long)sz);
                CHECK(IRecordInfo_GetFieldNames(ri, &nf, NULL) == S_OK && nf == 2, "IRecordInfo::GetFieldNames=%lu", (unsigned long)nf);
                void *rec = IRecordInfo_RecordCreate(ri);
                CHECK(rec != NULL, "RecordCreate");
                if (rec) {
                    VARIANT vi, vs, vo;
                    VariantInit(&vi); VariantInit(&vs); VariantInit(&vo);
                    V_VT(&vi) = VT_I4; V_I4(&vi) = 777;
                    V_VT(&vs) = VT_BSTR; V_BSTR(&vs) = SysAllocString(L"WaveR6");
                    CHECK(IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, rec, L"id", &vi) == S_OK, "PutField id");
                    CHECK(IRecordInfo_PutField(ri, INVOKE_PROPERTYPUT, rec, L"label", &vs) == S_OK, "PutField label");
                    CHECK(IRecordInfo_GetField(ri, rec, L"id", &vo) == S_OK && V_VT(&vo) == VT_I4 && V_I4(&vo) == 777, "GetField id");
                    VariantClear(&vo);
                    CHECK(IRecordInfo_GetField(ri, rec, L"label", &vo) == S_OK && V_VT(&vo) == VT_BSTR && wcscmp(V_BSTR(&vo), L"WaveR6") == 0, "GetField label");
                    VariantClear(&vo);
                    void *copy = NULL;
                    CHECK(IRecordInfo_RecordCreateCopy(ri, rec, &copy) == S_OK && copy != NULL, "RecordCreateCopy");
                    if (copy) {
                        CHECK(IRecordInfo_GetField(ri, copy, L"label", &vo) == S_OK && V_VT(&vo) == VT_BSTR && wcscmp(V_BSTR(&vo), L"WaveR6") == 0, "copy label");
                        VariantClear(&vo);
                        IRecordInfo_RecordDestroy(ri, copy);
                    }
                    VariantClear(&vs);
                    IRecordInfo_RecordDestroy(ri, rec);
                }
                IRecordInfo_Release(ri);
            }
            ITypeInfo_Release(ti);
        }
        ITypeLib_Release(tl);
    }
    DeleteFileW(tlb_path);
}

/* ============================================================================
 * R6-2: VarNumFromParseNum fractional VTBIT_R8|VTBIT_DECIMAL + priority contracts
 * ============================================================================ */
static void test_r6_var_num_parse(void)
{
    const LCID us = 0x0409u;
    NUMPARSE np;
    BYTE digs[64];
    VARIANT v;

    /* 1. Fractional "-1234.56" with VTBIT_R8 | VTBIT_DECIMAL -> VT_DECIMAL (Win11 26100) */
    memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_STD;
    memset(digs, 0, sizeof digs);
    CHECK(VarParseNumFromStr(L"-1234.56", us, 0, &np, digs) == S_OK, "parse -1234.56");
    VariantInit(&v);
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_R8 | VTBIT_DECIMAL, &v) == S_OK, "VarNumFromParseNum R8|DEC");
    CHECK(V_VT(&v) == VT_DECIMAL && V_DECIMAL(&v).scale == 2 && V_DECIMAL(&v).sign == 0x80 &&
          V_DECIMAL(&v).Hi32 == 0 && V_DECIMAL(&v).Lo64 == 123456ULL,
          "expected VT_DECIMAL(-1234.56), got vt=%u scale=%u sign=0x%x lo=%llu",
          (unsigned)V_VT(&v), (unsigned)V_DECIMAL(&v).scale, (unsigned)V_DECIMAL(&v).sign,
          (unsigned long long)V_DECIMAL(&v).Lo64);
    VariantClear(&v);

    /* 2. Fractional "-1234.56" with VTBIT_R8 only -> VT_R8 */
    VariantInit(&v);
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_R8, &v) == S_OK && V_VT(&v) == VT_R8 && fabs(V_R8(&v) + 1234.56) < 1e-9,
          "VarNumFromParseNum R8 only");
    VariantClear(&v);

    /* 3. Exact integer "1" preserves Win11 priority R4 > R8 > CY > DECIMAL */
    memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_STD;
    CHECK(VarParseNumFromStr(L"1", us, 0, &np, digs) == S_OK, "parse 1");
    VariantInit(&v);
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_R4 | VTBIT_R8, &v) == S_OK && V_VT(&v) == VT_R4 && V_R4(&v) == 1.0f, "1 R4|R8 -> R4");
    VariantClear(&v);
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_R8 | VTBIT_CY, &v) == S_OK && V_VT(&v) == VT_R8 && V_R8(&v) == 1.0, "1 R8|CY -> R8");
    VariantClear(&v);
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_CY | VTBIT_DECIMAL, &v) == S_OK && V_VT(&v) == VT_CY && V_CY(&v).int64 == 10000, "1 CY|DEC -> CY");
    VariantClear(&v);

    /* 4. Exponent string "1.25e2" prefers VT_R8 over VT_DECIMAL */
    memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_STD;
    CHECK(VarParseNumFromStr(L"1.25e2", us, 0, &np, digs) == S_OK, "parse 1.25e2");
    VariantInit(&v);
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_R8 | VTBIT_DECIMAL, &v) == S_OK && V_VT(&v) == VT_R8 && fabs(V_R8(&v) - 125.0) < 1e-9,
          "exponent R8|DEC -> R8");
    VariantClear(&v);

    /* 5. Currency "$12.34" prefers VT_CY over VT_DECIMAL */
    memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_STD | NUMPRS_CURRENCY;
    CHECK(VarParseNumFromStr(L"$12.34", us, 0, &np, digs) == S_OK, "parse $12.34");
    VariantInit(&v);
    CHECK(VarNumFromParseNum(&np, digs, VTBIT_CY | VTBIT_DECIMAL, &v) == S_OK && V_VT(&v) == VT_CY && V_CY(&v).int64 == 123400,
          "currency CY|DEC -> CY");
    VariantClear(&v);
}

/* ============================================================================
 * R6-3: HSTRING_UserMarshal/Unmarshal (MSHCTX_INPROC bare ULONG vs USER_MARSHAL_CB)
 * ============================================================================ */
static void test_r6_hstring_marshal(HMODULE cb)
{
    typedef void *HSTR_;
    typedef HRESULT (WINAPI *wcs_t)(LPCWSTR, UINT32, HSTR_ *);
    typedef HRESULT (WINAPI *wds_t)(HSTR_);
    typedef HRESULT (WINAPI *wcmp_t)(HSTR_, HSTR_, INT32 *);
    typedef ULONG (WINAPI *hsz_t)(ULONG *, ULONG, HSTR_ *);
    typedef BYTE *(WINAPI *hm_t)(ULONG *, BYTE *, HSTR_ *);
    typedef BYTE *(WINAPI *hu_t)(ULONG *, BYTE *, HSTR_ *);
    typedef void (WINAPI *hf_t)(ULONG *, HSTR_ *);

    wcs_t  pWCS = (wcs_t)GetProcAddress(cb, "WindowsCreateString");
    wds_t  pWDS = (wds_t)GetProcAddress(cb, "WindowsDeleteString");
    wcmp_t pCmp = (wcmp_t)GetProcAddress(cb, "WindowsCompareStringOrdinal");
    hsz_t  pSz  = (hsz_t)GetProcAddress(cb, "HSTRING_UserSize");
    hm_t   pMa  = (hm_t)GetProcAddress(cb, "HSTRING_UserMarshal");
    hu_t   pUn  = (hu_t)GetProcAddress(cb, "HSTRING_UserUnmarshal");
    hf_t   pFr  = (hf_t)GetProcAddress(cb, "HSTRING_UserFree");
    hm_t   pMa64 = (hm_t)GetProcAddress(cb, "HSTRING_UserMarshal64");
    CHECK(pWCS && pWDS && pCmp && pSz && pMa && pUn && pFr && pMa64, "combase HSTRING exports");
    if (!(pWCS && pWDS && pCmp && pSz && pMa && pUn && pFr && pMa64)) return;

    HSTR_ hs = NULL;
    CHECK(pWCS(L"R6WireStr", 9, &hs) == S_OK && hs != NULL, "WindowsCreateString");
    union { uint64_t a; BYTE b[128]; } wire;
    memset(wire.b, 0, sizeof wire.b);

    /* Bare ULONG flags = MSHCTX_INPROC: UserSize succeeds (16/8), UserMarshal raises 0x8007000E */
    ULONG bare_in = MSHCTX_INPROC;
    ULONG exp_in_sz = (sizeof(void *) == 8) ? 16u : 8u;
    CHECK(pSz(&bare_in, 0, &hs) == exp_in_sz, "HSTRING_UserSize(bare inproc)=%lu", (unsigned long)exp_in_sz);

    g_exc_code = 0;
    if (setjmp(g_exc_jb) == 0) {
        g_exc_armed = 1;
        pMa(&bare_in, wire.b, &hs);
        g_exc_armed = 0;
    }
    CHECK(g_exc_code == 0x8007000Eu, "HSTRING_UserMarshal(bare inproc) raised 0x%lx exp 0x8007000e", (unsigned long)g_exc_code);

    g_exc_code = 0;
    if (setjmp(g_exc_jb) == 0) {
        g_exc_armed = 1;
        pMa64(&bare_in, wire.b, &hs);
        g_exc_armed = 0;
    }
    CHECK(g_exc_code == 0x8007000Eu, "HSTRING_UserMarshal64(bare inproc) raised 0x%lx exp 0x8007000e", (unsigned long)g_exc_code);

    /* Valid USER_MARSHAL_CB with MSHCTX_INPROC succeeds full round-trip */
    MIDL_STUB_MESSAGE sm;
    memset(&sm, 0, sizeof sm);
    sm.BufferStart = wire.b;
    sm.BufferEnd = wire.b + sizeof wire.b;
    USER_MARSHAL_CB cb_in;
    memset(&cb_in, 0, sizeof cb_in);
    cb_in.Flags = (0x0010u << 16) | MSHCTX_INPROC;
    cb_in.pStubMsg = &sm;
    cb_in.Signature = 0x55535243u;
    memset(wire.b, 0, sizeof wire.b);
    BYTE *em = pMa(&cb_in.Flags, wire.b, &hs);
    CHECK(em == wire.b + exp_in_sz, "HSTRING_UserMarshal(USER_MARSHAL_CB inproc) len");
    HSTR_ hs_out = NULL;
    BYTE *eu = pUn(&cb_in.Flags, wire.b, &hs_out);
    INT32 cmp = -1;
    CHECK(eu == em && hs_out == hs && pCmp(hs, hs_out, &cmp) == S_OK && cmp == 0, "HSTRING_UserUnmarshal(USER_MARSHAL_CB inproc)");
    pFr(&cb_in.Flags, &hs_out);
    CHECK(hs_out == NULL, "HSTRING_UserFree");

    /* MSHCTX_LOCAL round-trip */
    ULONG loc = MSHCTX_LOCAL;
    ULONG lsz = pSz(&loc, 0, &hs);
    CHECK(lsz == 8u + 18u, "HSTRING_UserSize(local)=%lu", (unsigned long)lsz);
    memset(wire.b, 0, sizeof wire.b);
    em = pMa(&loc, wire.b, &hs);
    hs_out = NULL;
    eu = pUn(&loc, wire.b, &hs_out);
    cmp = -1;
    CHECK(em == wire.b + lsz && eu == em && hs_out && hs_out != hs &&
          pCmp(hs, hs_out, &cmp) == S_OK && cmp == 0, "HSTRING_UserMarshal(local) round-trip");
    pFr(&loc, &hs_out);
    pWDS(hs);
}

/* ============================================================================
 * R6-4: CoGetApartmentID, CoTestCancel, EnableHookObject, IsErrorPropagationEnabled
 * ============================================================================ */
typedef struct R6CancelObj R6CancelObj;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(R6CancelObj *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(R6CancelObj *);
    ULONG   (WINAPI *Release)(R6CancelObj *);
    HRESULT (WINAPI *Cancel)(R6CancelObj *, ULONG);
    HRESULT (WINAPI *TestCancel)(R6CancelObj *);
} R6CancelVtbl;
struct R6CancelObj { const R6CancelVtbl *lpVtbl; LONG refs; LONG canceled; };

static const GUID kIID_ICancelMethodCalls = { 0x00000029, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static HRESULT WINAPI r6c_qi(R6CancelObj *s, REFIID r, void **o)
{
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &kIID_ICancelMethodCalls)) {
        InterlockedIncrement(&s->refs); *o = s; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI r6c_ar(R6CancelObj *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI r6c_rl(R6CancelObj *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI r6c_cancel(R6CancelObj *s, ULONG t) { (void)t; s->canceled = 1; return S_OK; }
static HRESULT WINAPI r6c_test(R6CancelObj *s) { return s->canceled ? (HRESULT)0x80010002 : (HRESULT)0x80010115; }
static const R6CancelVtbl g_r6c_vtbl = { r6c_qi, r6c_ar, r6c_rl, r6c_cancel, r6c_test };

static void test_r6_combase_co_ext(HMODULE cb)
{
    typedef HRESULT (WINAPI *aptid_t)(DWORD, DWORD *);
    typedef HRESULT (WINAPI *tcan_t)(void);
    typedef HRESULT (WINAPI *scan_t)(IUnknown *);
    typedef HRESULT (WINAPI *ccan_t)(DWORD, ULONG);
    typedef HRESULT (WINAPI *eho_t)(BOOL, BOOL *);
    typedef HRESULT (WINAPI *ghi_t)(void **);
    typedef BOOL    (WINAPI *iepe_t)(void);

    aptid_t pApt  = (aptid_t)GetProcAddress(cb, "CoGetApartmentID");
    tcan_t  pTCan = (tcan_t)GetProcAddress(cb, "CoTestCancel");
    scan_t  pSCan = (scan_t)GetProcAddress(cb, "CoSetCancelObject");
    ccan_t  pCCan = (ccan_t)GetProcAddress(cb, "CoCancelCall");
    eho_t   pEHO  = (eho_t)GetProcAddress(cb, "EnableHookObject");
    ghi_t   pGHI  = (ghi_t)GetProcAddress(cb, "GetHookInterface");
    iepe_t  pIEPE = (iepe_t)GetProcAddress(cb, "IsErrorPropagationEnabled");
    CHECK(pApt && pTCan && pSCan && pCCan && pEHO && pGHI && pIEPE, "combase co_ext exports");
    if (!(pApt && pTCan && pSCan && pCCan && pEHO && pGHI && pIEPE)) return;

    /* Pre-CoInit: CoGetApartmentID -> CO_E_NOTINITIALIZED */
    DWORD aid = 0x999;
    CHECK(pApt(0, &aid) == CO_E_NOTINITIALIZED && aid == 0, "CoGetApartmentID before CoInit");

    CHECK(OleInitialize(NULL) == S_OK, "OleInitialize");

    /* CoGetApartmentID(0) -> E_INVALIDARG (Win11 26100); CURRENT / MTA succeed */
    aid = 0x555;
    CHECK(pApt(0, &aid) == E_INVALIDARG && aid == 0, "CoGetApartmentID(0) -> E_INVALIDARG");
    CHECK(pApt(0xFFFFFFFFu, &aid) == S_OK && aid != 0, "CoGetApartmentID(CURRENT) -> S_OK, non-zero");
    CHECK(pApt(1u, &aid) == S_OK && aid == 0, "CoGetApartmentID(MTA) -> S_OK, 0");

    /* CoTestCancel: empty stack -> RPC_E_CALL_COMPLETE; active stack -> PENDING / CANCELED */
    CHECK(pTCan() == (HRESULT)0x80010117, "CoTestCancel empty -> RPC_E_CALL_COMPLETE");
    R6CancelObj co = { &g_r6c_vtbl, 1, 0 };
    CHECK(pSCan((IUnknown *)&co) == S_OK && co.refs == 2, "CoSetCancelObject push");
    CHECK(pTCan() == (HRESULT)0x80010115, "CoTestCancel active -> RPC_S_CALLPENDING");
    CHECK(pCCan(0, 0) == S_OK && co.canceled == 1, "CoCancelCall");
    CHECK(pTCan() == (HRESULT)0x80010002, "CoTestCancel canceled -> RPC_E_CALL_CANCELED");
    CHECK(pSCan(NULL) == S_OK && co.refs == 1, "CoSetCancelObject pop");
    CHECK(pTCan() == (HRESULT)0x80010117, "CoTestCancel after pop -> RPC_E_CALL_COMPLETE");

    /* EnableHookObject -> E_UNEXPECTED, GetHookInterface -> E_NOINTERFACE */
    BOOL prev = TRUE;
    CHECK(pEHO(FALSE, &prev) == E_UNEXPECTED, "EnableHookObject(FALSE) -> E_UNEXPECTED");
    CHECK(pEHO(TRUE, &prev) == E_UNEXPECTED, "EnableHookObject(TRUE) -> E_UNEXPECTED");
    void *hki = (void *)(uintptr_t)0x1234;
    CHECK(pGHI(&hki) == E_NOINTERFACE && hki == NULL, "GetHookInterface -> E_NOINTERFACE");

    /* IsErrorPropagationEnabled -> FALSE for unpackaged Win32 process */
    CHECK(pIEPE() == FALSE, "IsErrorPropagationEnabled unpackaged -> FALSE");
}

/* ============================================================================
 * R9-1: apphelp SdbOpenDatabase unknown PATH_TYPE + GLE preservation + round-trip
 * ============================================================================ */
static void test_r9_apphelp(const WCHAR *tmp_dir)
{
    HMODULE ha = LoadLibraryA("apphelp.dll");
    CHECK(ha != NULL, "LoadLibrary(apphelp.dll)");
    if (!ha) return;

    typedef void *PDB_;
    typedef PDB_  (WINAPI *open_t)(LPCWSTR, DWORD);
    typedef PDB_  (WINAPI *create_t)(LPCWSTR, DWORD);
    typedef void  (WINAPI *close_t)(PDB_);
    typedef DWORD (WINAPI *begin_t)(PDB_, WORD);
    typedef BOOL  (WINAPI *end_t)(PDB_, DWORD);
    typedef BOOL  (WINAPI *wrdw_t)(PDB_, WORD, DWORD);
    typedef DWORD (WINAPI *first_t)(PDB_, DWORD);
    typedef DWORD (WINAPI *rddw_t)(PDB_, DWORD, DWORD);

    open_t   pOpen  = (open_t)GetProcAddress(ha, "SdbOpenDatabase");
    create_t pCre   = (create_t)GetProcAddress(ha, "SdbCreateDatabase");
    close_t  pCls   = (close_t)GetProcAddress(ha, "SdbCloseDatabase");
    close_t  pClsW  = (close_t)GetProcAddress(ha, "SdbCloseDatabaseWrite");
    begin_t  pBeg   = (begin_t)GetProcAddress(ha, "SdbBeginWriteListTag");
    end_t    pEnd   = (end_t)GetProcAddress(ha, "SdbEndWriteListTag");
    wrdw_t   pWrDw  = (wrdw_t)GetProcAddress(ha, "SdbWriteDWORDTag");
    first_t  pFirst = (first_t)GetProcAddress(ha, "SdbGetFirstChild");
    rddw_t   pRdDw  = (rddw_t)GetProcAddress(ha, "SdbReadDWORDTag");
    CHECK(pOpen && pCre && pCls && pClsW && pBeg && pEnd && pWrDw && pFirst && pRdDw, "apphelp exports");
    if (!(pOpen && pCre && pCls && pClsW && pBeg && pEnd && pWrDw && pFirst && pRdDw)) { FreeLibrary(ha); return; }

    WCHAR sdb_path[MAX_PATH], nt_path[MAX_PATH + 8], missing_path[MAX_PATH];
    _snwprintf(sdb_path, MAX_PATH, L"%ls\\r9_test.sdb", tmp_dir);
    _snwprintf(nt_path, MAX_PATH + 8, L"\\??\\%ls", sdb_path);
    _snwprintf(missing_path, MAX_PATH, L"%ls\\no_such_r9.sdb", tmp_dir);

    /* Write valid SDB with TAG_DATABASE(0x7001) -> TAG_SIZE(0x4001)=0xCAFEBABE */
    PDB_ wdb = pCre(sdb_path, 0);
    CHECK(wdb != NULL, "SdbCreateDatabase");
    if (wdb) {
        DWORD lst = pBeg(wdb, 0x7001u);
        CHECK(lst != 0 && pWrDw(wdb, 0x4001u, 0xCAFEBABEu) && pEnd(wdb, lst), "write SDB tags");
        pClsW(wdb);
    }

    /* Unknown PATH_TYPE (99) opens as DOS_PATH and preserves GLE */
    SetLastError(0x55AA1234u);
    PDB_ db99 = pOpen(sdb_path, 99u);
    DWORD gle = GetLastError();
    CHECK(db99 != NULL && gle == 0x55AA1234u, "SdbOpenDatabase(type=99) db=%p gle=0x%lx", db99, (unsigned long)gle);
    if (db99) {
        DWORD tdb = pFirst(db99, 0);
        DWORD tch = pFirst(db99, tdb);
        CHECK(pRdDw(db99, tch, 0) == 0xCAFEBABEu, "SDB DWORD round-trip via type=99");
        pCls(db99);
    }

    /* Nonexistent path returns NULL and preserves GLE (Win11 26100) */
    SetLastError(0x55AA1234u);
    CHECK(pOpen(missing_path, 0) == NULL && GetLastError() == 0x55AA1234u, "SdbOpenDatabase(missing) preserves GLE");

    /* Empty string sets ERROR_INVALID_NAME (123); NULL returns NULL safely */
    SetLastError(0x55AA1234u);
    CHECK(pOpen(L"", 0) == NULL && GetLastError() == ERROR_INVALID_NAME, "SdbOpenDatabase(L\"\") -> GLE=123");
    CHECK(pOpen(NULL, 0) == NULL, "SdbOpenDatabase(NULL) safe NULL");

    /* NT_PATH still works and preserves GLE */
    SetLastError(0x55AA1234u);
    PDB_ dbnt = pOpen(nt_path, 1u);
    CHECK(dbnt != NULL && GetLastError() == 0x55AA1234u, "SdbOpenDatabase(NT_PATH) preserves GLE");
    if (dbnt) pCls(dbnt);

    DeleteFileW(sdb_path);
    FreeLibrary(ha);
}

/* ============================================================================
 * R9-2: advpack TranslateInfString(Ex)W/A + setupapi [Strings] raw text parity
 * ============================================================================ */
static void test_r9_advpack_inf(const WCHAR *tmp_dir)
{
    HMODULE hap = LoadLibraryA("advpack.dll");
    CHECK(hap != NULL, "LoadLibrary(advpack.dll)");
    if (!hap) return;

    typedef HRESULT (WINAPI *tw_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, DWORD *, void *);
    typedef HRESULT (WINAPI *ta_t)(LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPSTR, DWORD, DWORD *, void *);
    typedef HRESULT (WINAPI *open_t)(LPCWSTR, LPCWSTR, DWORD, void **, void *);
    typedef HRESULT (WINAPI *texw_t)(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, DWORD *, void *);
    typedef HRESULT (WINAPI *cls_t)(void *);

    tw_t   pTW   = (tw_t)GetProcAddress(hap, "TranslateInfStringW");
    ta_t   pTA   = (ta_t)GetProcAddress(hap, "TranslateInfStringA");
    open_t pOpen = (open_t)GetProcAddress(hap, "OpenINFEngineW");
    texw_t pExW  = (texw_t)GetProcAddress(hap, "TranslateInfStringExW");
    cls_t  pCls  = (cls_t)GetProcAddress(hap, "CloseINFEngine");
    CHECK(pTW && pTA && pOpen && pExW && pCls, "advpack exports");
    if (!(pTW && pTA && pOpen && pExW && pCls)) { FreeLibrary(hap); return; }

    static const char kInf[] =
        "[Version]\r\nSignature=\"$Windows NT$\"\r\n"
        "[DefaultInstall]\r\n"
        "[Strings]\r\nAppTitle=\"TitaniaSeed\"\r\nGreeting=\"Hello %AppTitle%\"\r\n"
        "[Strings.0409]\r\nLocGreet=\"Hi %AppTitle%\"\r\n"
        "[MySec]\r\nTitle=\"App: %AppTitle%\"\r\nMsg=\"%Greeting%\"\r\n";

    WCHAR inf_w[MAX_PATH];
    char inf_a[MAX_PATH];
    _snwprintf(inf_w, MAX_PATH, L"%ls\\r9_inf.inf", tmp_dir);
    write_file_bytes_w(inf_w, kInf, (DWORD)(sizeof(kInf) - 1));
    WideCharToMultiByte(CP_ACP, 0, inf_w, -1, inf_a, MAX_PATH, NULL, NULL);

    WCHAR wout[128];
    DWORD req = 0;

    /* [Strings] section values are NOT %...%-expanded (Win11 26100: req=17, "Hello %AppTitle%") */
    memset(wout, 0, sizeof wout);
    CHECK(pTW(inf_w, NULL, L"Strings", L"Greeting", wout, 128, &req, NULL) == S_OK &&
          req == 17u && wcscmp(wout, L"Hello %AppTitle%") == 0,
          "TranslateInfStringW([Strings]) req=%lu out=%ls", (unsigned long)req, wout);

    /* [Strings.0409] is also raw */
    memset(wout, 0, sizeof wout); req = 0;
    CHECK(pTW(inf_w, NULL, L"Strings.0409", L"LocGreet", wout, 128, &req, NULL) == S_OK &&
          req == 14u && wcscmp(wout, L"Hi %AppTitle%") == 0,
          "TranslateInfStringW([Strings.0409]) req=%lu", (unsigned long)req);

    /* Non-[Strings] section DOES expand %AppTitle% (single pass) */
    memset(wout, 0, sizeof wout); req = 0;
    CHECK(pTW(inf_w, NULL, L"MySec", L"Title", wout, 128, &req, NULL) == S_OK &&
          req == 17u && wcscmp(wout, L"App: TitaniaSeed") == 0,
          "TranslateInfStringW([MySec] Title) req=%lu out=%ls", (unsigned long)req, wout);

    /* Single-pass expansion of %Greeting% -> "Hello %AppTitle%" (not recursive) */
    memset(wout, 0, sizeof wout); req = 0;
    CHECK(pTW(inf_w, NULL, L"MySec", L"Msg", wout, 128, &req, NULL) == S_OK &&
          req == 17u && wcscmp(wout, L"Hello %AppTitle%") == 0,
          "TranslateInfStringW([MySec] Msg single-pass) req=%lu", (unsigned long)req);

    /* OpenINFEngineW / TranslateInfStringExW / TranslateInfStringA end-to-end */
    void *hinf = NULL;
    CHECK(pOpen(inf_w, NULL, 0, &hinf, NULL) == S_OK && hinf != NULL, "OpenINFEngineW");
    if (hinf) {
        memset(wout, 0, sizeof wout); req = 0;
        CHECK(pExW(hinf, inf_w, L"Strings", L"Greeting", wout, 128, &req, NULL) == S_OK &&
              req == 17u && wcscmp(wout, L"Hello %AppTitle%") == 0,
              "TranslateInfStringExW([Strings])");
        CHECK(pCls(hinf) == S_OK, "CloseINFEngine");
    }
    char aout[128] = {0}; req = 0;
    CHECK(pTA(inf_a, NULL, "Strings", "Greeting", aout, 128, &req, NULL) == S_OK &&
          req == 17u && strcmp(aout, "Hello %AppTitle%") == 0,
          "TranslateInfStringA([Strings]) req=%lu out=%s", (unsigned long)req, aout);

    /* Sibling SetupGetMultiSzFieldW on [Strings] also returns raw unsubstituted text */
    HMODULE hsp = LoadLibraryA("setupapi.dll");
    if (hsp) {
        typedef struct { PVOID Inf; PVOID CurrentInf; UINT Section; UINT Line; } R9InfCtx;
        typedef PVOID (WINAPI *open_inf_t)(LPCWSTR, LPCWSTR, DWORD, PUINT);
        typedef void  (WINAPI *close_inf_t)(PVOID);
        typedef BOOL  (WINAPI *find_line_t)(PVOID, LPCWSTR, LPCWSTR, R9InfCtx *);
        typedef BOOL  (WINAPI *get_msz_t)(R9InfCtx *, DWORD, LPWSTR, DWORD, PDWORD);
        open_inf_t  pOpenInf = (open_inf_t)GetProcAddress(hsp, "SetupOpenInfFileW");
        close_inf_t pClsInf  = (close_inf_t)GetProcAddress(hsp, "SetupCloseInfFile");
        find_line_t pFindLn  = (find_line_t)GetProcAddress(hsp, "SetupFindFirstLineW");
        get_msz_t   pGetMsz  = (get_msz_t)GetProcAddress(hsp, "SetupGetMultiSzFieldW");
        if (pOpenInf && pClsInf && pFindLn && pGetMsz) {
            PVOID h = pOpenInf(inf_w, NULL, 2 /* INF_STYLE_WIN4 */, NULL);
            CHECK(h != INVALID_HANDLE_VALUE, "SetupOpenInfFileW");
            if (h != INVALID_HANDLE_VALUE) {
                R9InfCtx ctx;
                memset(&ctx, 0, sizeof ctx);
                CHECK(pFindLn(h, L"Strings", L"Greeting", &ctx), "SetupFindFirstLineW([Strings])");
                WCHAR msz[64] = {0}; DWORD mreq = 0;
                CHECK(pGetMsz(&ctx, 1, msz, 64, &mreq) && wcscmp(msz, L"Hello %AppTitle%") == 0 && msz[17] == 0,
                      "SetupGetMultiSzFieldW([Strings]) raw=%ls", msz);
                pClsInf(h);
            }
        }
        FreeLibrary(hsp);
    }

    DeleteFileW(inf_w);
    FreeLibrary(hap);
}

/* ============================================================================
 * R9-3: imagehlp ImageEnumerateCertificates header-only PE vs valid PE round-trip
 * ============================================================================ */
static void test_r9_imagehlp(const WCHAR *tmp_dir)
{
    HMODULE hih = LoadLibraryA("imagehlp.dll");
    CHECK(hih != NULL, "LoadLibrary(imagehlp.dll)");
    if (!hih) return;

    typedef BOOL (WINAPI *enum_t)(HANDLE, WORD, PDWORD, PDWORD, DWORD);
    typedef BOOL (WINAPI *add_t)(HANDLE, LPWIN_CERTIFICATE, PDWORD);
    typedef BOOL (WINAPI *hdr_t)(HANDLE, DWORD, LPWIN_CERTIFICATE);
    typedef BOOL (WINAPI *rem_t)(HANDLE, DWORD);

    enum_t pEnum = (enum_t)GetProcAddress(hih, "ImageEnumerateCertificates");
    add_t  pAdd  = (add_t)GetProcAddress(hih, "ImageAddCertificate");
    hdr_t  pHdr  = (hdr_t)GetProcAddress(hih, "ImageGetCertificateHeader");
    rem_t  pRem  = (rem_t)GetProcAddress(hih, "ImageRemoveCertificate");
    CHECK(pEnum && pAdd && pHdr && pRem, "imagehlp exports");
    if (!(pEnum && pAdd && pHdr && pRem)) { FreeLibrary(hih); return; }

    /* 1. Header-only 512B PE (FileSize == SizeOfHeaders == 0x200, .text PointerToRawData == 0x200, SizeOfRawData == 0) */
    static const uint8_t kHeaderOnlyPe[512] = {
        'M','Z', 0x90,0x00, 0x03,0x00, 0,0, 0x04,0, 0,0, 0xFF,0xFF, 0,0,
        0xB8,0, 0,0, 0,0, 0,0, 0x40,0, 0,0, 0,0, 0,0,
        0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
        0x80,0x00,0x00,0x00,
        0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
        0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0,
        'P','E',0,0, 0x4C,0x01, 0x01,0x00, 0,0,0,0, 0,0,0,0, 0,0,0,0, 0xE0,0x00, 0x02,0x01,
        0x0B,0x01, 14,0, 0x00,0x02,0,0, 0,0,0,0, 0,0,0,0, 0x00,0x10,0,0, 0x00,0x10,0,0, 0x00,0x20,0,0,
        0x00,0x00,0x40,0x00, 0x00,0x10,0,0, 0x00,0x02,0,0, 6,0,0,0, 0,0,0,0, 6,0,0,0, 0,0,0,0,
        0x00,0x20,0,0, 0x00,0x02,0,0, 0,0,0,0, 3,0,0,0,
        0,0,0x10,0, 0,0x10,0,0, 0,0,0x10,0, 0,0x10,0,0, 0,0,0,0, 16,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0, 0,0,0,0,0,0,0,0,
        '.','t','e','x','t',0,0,0, 0x00,0x01,0,0, 0x00,0x10,0,0, 0x00,0x00,0,0, 0x00,0x02,0,0,
        0,0,0,0, 0,0,0,0, 0,0,0,0, 0x20,0x00,0x00,0x60
    };
    WCHAR tiny_pe[MAX_PATH], copy_pe[MAX_PATH], self_exe[MAX_PATH];
    _snwprintf(tiny_pe, MAX_PATH, L"%ls\\r9_tiny.exe", tmp_dir);
    write_file_bytes_w(tiny_pe, kHeaderOnlyPe, (DWORD)sizeof kHeaderOnlyPe);

    HANDLE hf = CreateFileW(tiny_pe, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open tiny PE");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD cnt = 99;
        CHECK(!pEnum(hf, 0xFFFFu, &cnt, NULL, 0) && cnt == 99u, "header-only PE 0xFFFF -> FALSE, cnt untouched");
        cnt = 99;
        CHECK(!pEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && cnt == 99u, "header-only PE ANY -> FALSE, cnt untouched");
        BYTE tiny_cert[40];
        memset(tiny_cert, 0, sizeof tiny_cert);
        WIN_CERTIFICATE *twc = (WIN_CERTIFICATE *)tiny_cert;
        twc->dwLength = 24;
        twc->wRevision = WIN_CERT_REVISION_2_0;
        twc->wCertificateType = WIN_CERT_TYPE_PKCS_SIGNED_DATA;
        DWORD tidx = 99;
        CHECK(!pAdd(hf, twc, &tidx) && GetLastError() == ERROR_INVALID_PARAMETER && tidx == 99u,
              "ImageAddCertificate rejects header-only PE");
        CloseHandle(hf);
    }
    DeleteFileW(tiny_pe);

    /* 2. Full valid PE copy of self: unsigned -> TRUE cnt=0, add -> cnt=1, header -> match, remove -> cnt=0 */
    CHECK(GetModuleFileNameW(NULL, self_exe, MAX_PATH) > 0, "GetModuleFileNameW");
    _snwprintf(copy_pe, MAX_PATH, L"%ls\\r9_self.exe", tmp_dir);
    CHECK(CopyFileW(self_exe, copy_pe, FALSE), "CopyFileW self");
    hf = CreateFileW(copy_pe, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open self copy");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD cnt = 99;
        CHECK(pEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && cnt == 0u, "valid unsigned PE -> TRUE, cnt=0");

        BYTE cert_buf[40];
        memset(cert_buf, 0, sizeof cert_buf);
        WIN_CERTIFICATE *wc = (WIN_CERTIFICATE *)cert_buf;
        wc->dwLength = 24;
        wc->wRevision = WIN_CERT_REVISION_2_0;
        wc->wCertificateType = WIN_CERT_TYPE_PKCS_SIGNED_DATA;
        DWORD idx = 99;
        CHECK(pAdd(hf, wc, &idx) && idx == 0u, "ImageAddCertificate");
        cnt = 0;
        DWORD indices[2] = { 99, 99 };
        CHECK(pEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, indices, 2) && cnt == 1u && indices[0] == 0u, "enum after add");
        WIN_CERTIFICATE hdr;
        memset(&hdr, 0, sizeof hdr);
        CHECK(pHdr(hf, 0, &hdr) && hdr.dwLength == 24 && hdr.wCertificateType == WIN_CERT_TYPE_PKCS_SIGNED_DATA, "ImageGetCertificateHeader");
        CHECK(pRem(hf, 0), "ImageRemoveCertificate");
        cnt = 99;
        CHECK(pEnum(hf, CERT_SECTION_TYPE_ANY, &cnt, NULL, 0) && cnt == 0u, "enum after remove -> 0");
        CloseHandle(hf);
    }
    DeleteFileW(copy_pe);
    FreeLibrary(hih);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    WCHAR tmp_root[MAX_PATH], tmp_dir[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_root);
    _snwprintf(tmp_dir, MAX_PATH, L"%lstt_r6r9_%lu", tmp_root, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tmp_dir, NULL);

    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase.dll)");
    if (cb) {
        test_r6_combase_co_ext(cb); /* runs pre-CoInit check then OleInitialize(NULL) */
        test_r6_hstring_marshal(cb);
    }
    test_r6_record_info(tmp_dir);
    test_r6_var_num_parse();
    test_r9_apphelp(tmp_dir);
    test_r9_advpack_inf(tmp_dir);
    test_r9_imagehlp(tmp_dir);

    OleUninitialize();
    if (cb) FreeLibrary(cb);
    RemoveDirectoryW(tmp_dir);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_R6_R9_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_R6_R9_1440 OK\n");
    return 0;
}
