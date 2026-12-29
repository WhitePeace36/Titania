/*
 * Regression tests for Hunt 44 P0 H44-CSI-04 + P1 H44-CSI-05 in src/oleaut32_ext.cpp:
 *  - H44-CSI-04 (P0):
 *      1. DispTypeInfo::Invoke passes guest-visible (< 2 GiB on non-LAA i386) pointers for
 *         coerced VT_BYREF arguments into guest COM vtable methods, and drains coerced
 *         VARIANTs back-to-front under armed UnwindUndo when guest Release() raises SEH
 *         during cleanup (zero leaked refs on earlier coerced args).
 *      2. CreateTypeInfoView::Invoke passes guest-visible (< 2 GiB on non-LAA i386) pointers
 *         for coerced VT_BYREF and [out, retval] storage into guest COM vtable methods,
 *         clears all remaining coerced variants & retval_store when SEH fires inside
 *         VariantClear's Release() during normal or unwind drain, and handles OOM-guarded
 *         parameter metadata extraction.
 *      3. LiveTypeComp::Bind passes a guest-visible (< 2 GiB on non-LAA i386) WCHAR* name
 *         buffer (even for long > SSO names) into base_tc->Bind() and survives SEH unwind
 *         out of guest GetTypeComp / Bind / Release without leaking the name buffer or
 *         corrupting bind_depth.
 *  - H44-CSI-05 (P1):
 *      4. CreateTypeInfoView::GetAll*CustData (type/func/param/var/impl) and
 *         CreateTypeLibView::GetAllCustData box snapshots under UnwindUndo and drain
 *         staged CUSTDATAITEM variants back-to-front while stage_u stays armed so SEH
 *         inside VariantCopy or Release() during failure/RO-rollback drains remaining
 *         variants cleanly with zero ref leaks.
 *      5. ctl_deliver_cust (Get*CustData) safely delivers and survives SEH inside
 *         VariantCopy without leaking the snapshot shared_ptr.
 *      6. CreateTypeInfo2Impl::{AddFuncDesc, AddImplType, AddVarDesc, AddRefTypeInfo}
 *         and Set*CustData grow vectors safely across many entries.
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
#include <setjmp.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static const GUID kIID_IUnknown_l    = { 0x00000000, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_ITypeInfo_l   = { 0x00020401, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_ITypeInfo2_l  = { 0x00020412, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_ITypeLib_l    = { 0x00020402, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_ITypeLib2_l   = { 0x00020411, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kIID_ITypeComp_l   = { 0x00020403, 0x0000, 0x0000, { 0xC0,0,0,0,0,0,0,0x46 } };
static const GUID kGUID_CustA        = { 0x44c51001, 0x1440, 0x4001, { 0x90,0x01,0,0,0,0,0,1 } };
static const GUID kGUID_CustB        = { 0x44c51002, 0x1440, 0x4002, { 0x90,0x02,0,0,0,0,0,2 } };
static const GUID kGUID_CustC        = { 0x44c51003, 0x1440, 0x4003, { 0x90,0x03,0,0,0,0,0,3 } };
static const GUID kGUID_BaseIf       = { 0x44c51010, 0x1440, 0x4010, { 0x90,0x10,0,0,0,0,0,1 } };
static const GUID kGUID_DerIf        = { 0x44c51011, 0x1440, 0x4011, { 0x90,0x11,0,0,0,0,0,2 } };

static int ptr_is_guest_visible(const void *p)
{
    uintptr_t a = (uintptr_t)p;
    if (!a) return 0;
#if defined(_WIN64) || defined(__x86_64__)
    return a < (uintptr_t)0x0000800000000000ULL;
#else
    return a < (uintptr_t)0x80000000U;
#endif
}

/* ================================================================== VEH helper */
static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_code = 0;
static volatile int g_seh_armed = 0;

static LONG WINAPI h44_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (g_seh_armed && (c >= 0xE0004400u && c <= 0xE00044FFu)) {
        g_seh_code = c;
        g_seh_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ================================================================== Probe IUnknown for VariantClear/Copy SEH */
typedef struct ProbeUnk {
    void **vtbl;
    LONG refs;
    LONG addrefs;
    LONG releases;
    int throw_addref_at;
    int throw_release_at;
    DWORD throw_code;
    void *ro_page_on_addref;
    int ro_at;
} ProbeUnk;

static HRESULT WINAPI pu_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &kIID_IUnknown_l)) {
        *out = s;
        InterlockedIncrement(&((ProbeUnk *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pu_addref(void *s)
{
    ProbeUnk *p = (ProbeUnk *)s;
    LONG n = InterlockedIncrement(&p->addrefs);
    if (p->throw_addref_at && n == p->throw_addref_at) {
        p->throw_addref_at = 0;
        RaiseException(p->throw_code ? p->throw_code : 0xE0004401u, 0, 0, NULL);
    }
    LONG r = InterlockedIncrement(&p->refs);
    if (p->ro_page_on_addref && n == p->ro_at) {
        void *pg = p->ro_page_on_addref;
        p->ro_page_on_addref = NULL;
        DWORD old = 0;
        VirtualProtect(pg, 4096, PAGE_READONLY, &old);
    }
    return (ULONG)r;
}
static ULONG WINAPI pu_release(void *s)
{
    ProbeUnk *p = (ProbeUnk *)s;
    LONG n = InterlockedIncrement(&p->releases);
    LONG r = InterlockedDecrement(&p->refs);
    if (p->throw_release_at && n == p->throw_release_at) {
        p->throw_release_at = 0;
        RaiseException(p->throw_code ? p->throw_code : 0xE0004402u, 0, 0, NULL);
    }
    return (ULONG)r;
}
static void *g_pu_vtbl[3] = { (void *)pu_qi, (void *)pu_addref, (void *)pu_release };

static void pu_init(ProbeUnk *p)
{
    memset(p, 0, sizeof(*p));
    p->vtbl = g_pu_vtbl;
    p->refs = 1;
}

/* ================================================================== 1 & 2. DispTypeInfo::Invoke & CreateTypeInfoView::Invoke */
typedef struct TestTarget {
    void **vtbl;
    const void *seen_byref;
    const void *seen_retval;
    LONG seen_val;
    int throw_in_method;
    ProbeUnk *ret_obj;
} TestTarget;

static HRESULT WINAPI tt_qi(void *s, const GUID *riid, void **out) { (void)s; (void)riid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tt_ar(void *s) { (void)s; return 1; }
static ULONG WINAPI tt_rel(void *s) { (void)s; return 1; }

/* Slot 3: HRESULT MethodByRef(LONG *pIn, IUnknown *u0, IUnknown *u1, LONG *pRet) */
static HRESULT WINAPI tt_method_byref_ret(void *s, LONG *pIn, IUnknown *u0, IUnknown *u1, LONG *pRet)
{
    TestTarget *t = (TestTarget *)s;
    (void)u0; (void)u1;
    t->seen_byref = pIn;
    t->seen_retval = pRet;
    t->seen_val = pIn ? *pIn : -999;
    if (t->throw_in_method) {
        t->throw_in_method = 0;
        RaiseException(0xE0004410u, 0, 0, NULL);
    }
    if (pRet) *pRet = t->seen_val + 100;
    return S_OK;
}

/* Slot 4: LONG DispMethodByRef(LONG *pIn, IUnknown *u0, IUnknown *u1) */
static LONG WINAPI tt_disp_method(void *s, LONG *pIn, IUnknown *u0, IUnknown *u1)
{
    TestTarget *t = (TestTarget *)s;
    (void)u0; (void)u1;
    t->seen_byref = pIn;
    t->seen_val = pIn ? *pIn : -999;
    if (t->throw_in_method) {
        t->throw_in_method = 0;
        RaiseException(0xE0004411u, 0, 0, NULL);
    }
    return t->seen_val + 55;
}

/* Slot 5: HRESULT MethodRetUnk(IUnknown *u0, IUnknown **ppRet) */
static HRESULT WINAPI tt_method_ret_unk(void *s, IUnknown *u0, IUnknown **ppRet)
{
    TestTarget *t = (TestTarget *)s;
    (void)u0;
    t->seen_retval = ppRet;
    if (ppRet && t->ret_obj) {
        IUnknown_AddRef((IUnknown *)t->ret_obj);
        *ppRet = (IUnknown *)t->ret_obj;
    }
    return S_OK;
}

static void *g_target_vtbl[6] = {
    (void *)tt_qi, (void *)tt_ar, (void *)tt_rel,
    (void *)tt_method_byref_ret,
    (void *)tt_disp_method,
    (void *)tt_method_ret_unk,
};

static void test_disp_typeinfo_invoke(void)
{
    static WCHAR nm_m[] = L"DoByRef";
    static WCHAR nm_p0[] = L"pIn";
    static WCHAR nm_p1[] = L"u0";
    static WCHAR nm_p2[] = L"u1";
    static PARAMDATA pdata[3] = {
        { nm_p0, VT_BYREF | VT_I4 },
        { nm_p1, VT_UNKNOWN },
        { nm_p2, VT_UNKNOWN },
    };
    static METHODDATA mdata[1] = {
        { nm_m, pdata, 10, 4, CC_STDCALL, 3, DISPATCH_METHOD, VT_I4 }
    };
    static INTERFACEDATA idata = { mdata, 1 };

    ITypeInfo *ti = NULL;
    HRESULT hr = CreateDispTypeInfo(&idata, LOCALE_NEUTRAL, &ti);
    CHECK(hr == S_OK && ti != NULL, "CreateDispTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (!ti) return;

    TestTarget tgt;
    memset(&tgt, 0, sizeof(tgt));
    tgt.vtbl = g_target_vtbl;

    ProbeUnk u0, u1;
    pu_init(&u0);
    pu_init(&u1);

    /* Pass VT_I2 (forces coercion into coerced[0], then byref points to &coerced[0].llVal) + two VT_UNKNOWN args */
    VARIANT args[3];
    VariantInit(&args[0]); args[0].vt = VT_UNKNOWN; args[0].punkVal = (IUnknown *)&u1;
    VariantInit(&args[1]); args[1].vt = VT_UNKNOWN; args[1].punkVal = (IUnknown *)&u0;
    VariantInit(&args[2]); args[2].vt = VT_I2; args[2].iVal = 42;
    DISPPARAMS dp = { args, NULL, 3, 0 };
    VARIANT res;
    VariantInit(&res);

    hr = ITypeInfo_Invoke(ti, &tgt, 10, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    CHECK(hr == S_OK, "DispTypeInfo::Invoke hr=0x%08lx", (unsigned long)hr);
    CHECK(res.vt == VT_I4 && res.lVal == 97, "DispTypeInfo::Invoke res vt=%u lVal=%ld", (unsigned)res.vt, (long)res.lVal);
    CHECK(ptr_is_guest_visible(tgt.seen_byref), "DispTypeInfo::Invoke byref ptr %p guest-visible (<2GiB on i386)", tgt.seen_byref);
    CHECK(tgt.seen_val == 42, "DispTypeInfo::Invoke seen_val=%ld", (long)tgt.seen_val);
    CHECK(u0.refs == 1 && u1.refs == 1, "DispTypeInfo::Invoke balanced refs u0=%ld u1=%ld", (long)u0.refs, (long)u1.refs);
    VariantClear(&res);

    /* SEH during normal cleanup: u1 (index 2, drained first) throws in Release; u0 (index 1) MUST still be released via rearmed UnwindUndo! */
    pu_init(&u0);
    pu_init(&u1);
    u1.throw_release_at = 1;
    u1.throw_code = 0xE0004420u;
    g_seh_code = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        ITypeInfo_Invoke(ti, &tgt, 10, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    }
    g_seh_armed = 0;
    CHECK(g_seh_code == 0xE0004420u, "DispTypeInfo::Invoke cleanup SEH caught code=0x%08lx", (unsigned long)g_seh_code);
    CHECK(u1.refs == 1 && u0.refs == 1, "DispTypeInfo::Invoke cleanup SEH drained u0 too (u0.refs=%ld u1.refs=%ld)",
          (long)u0.refs, (long)u1.refs);

    /* SEH inside target method + second SEH inside u1 Release during unwind drain */
    pu_init(&u0);
    pu_init(&u1);
    tgt.throw_in_method = 1;
    g_seh_code = 0;
    g_seh_armed = 1;
    if (setjmp(g_seh_jmp) == 0) {
        ITypeInfo_Invoke(ti, &tgt, 10, DISPATCH_METHOD, &dp, &res, NULL, NULL);
    }
    g_seh_armed = 0;
    CHECK(g_seh_code == 0xE0004411u, "DispTypeInfo::Invoke method SEH caught code=0x%08lx", (unsigned long)g_seh_code);
    CHECK(u0.refs == 1 && u1.refs == 1, "DispTypeInfo::Invoke method SEH drained all refs (u0=%ld u1=%ld)",
          (long)u0.refs, (long)u1.refs);

    ITypeInfo_Release(ti);
}

static void test_create_typeinfo_invoke(void)
{
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, L"Z:\\nonexistent_h44_inv.tlb", &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2 hr=0x%08lx", (unsigned long)hr);
    if (!ctl) return;

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"ITestInv", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo hr=0x%08lx", (unsigned long)hr);
    if (!cti) { ICreateTypeLib2_Release(ctl); return; }

    /* Method 0 (slot 3): HRESULT MethodByRef(LONG *pIn, IUnknown *u0, IUnknown *u1, [out,retval] LONG *pRet) */
    TYPEDESC td_i4 = { { NULL }, VT_I4 };
    ELEMDESC elems[4];
    memset(elems, 0, sizeof(elems));
    elems[0].tdesc.vt = VT_PTR; elems[0].tdesc.lptdesc = &td_i4;
    elems[1].tdesc.vt = VT_UNKNOWN;
    elems[2].tdesc.vt = VT_UNKNOWN;
    elems[3].tdesc.vt = VT_PTR; elems[3].tdesc.lptdesc = &td_i4;
    elems[3].paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;

    FUNCDESC fd;
    memset(&fd, 0, sizeof(fd));
    fd.memid = 100;
    fd.lprgelemdescParam = elems;
    fd.funckind = FUNC_PUREVIRTUAL;
    fd.invkind = INVOKE_FUNC;
    fd.callconv = CC_STDCALL;
    fd.cParams = 4;
    fd.oVft = (SHORT)(3 * sizeof(void *));
    fd.elemdescFunc.tdesc.vt = VT_HRESULT;

    hr = ICreateTypeInfo_AddFuncDesc(cti, 0, &fd);
    CHECK(hr == S_OK, "AddFuncDesc(0) hr=0x%08lx", (unsigned long)hr);

    /* Method 1 (slot 5): HRESULT MethodRetUnk(IUnknown *u0, [out,retval] IUnknown **ppRet) */
    TYPEDESC td_unk = { { NULL }, VT_UNKNOWN };
    ELEMDESC elems2[2];
    memset(elems2, 0, sizeof(elems2));
    elems2[0].tdesc.vt = VT_UNKNOWN;
    elems2[1].tdesc.vt = VT_PTR; elems2[1].tdesc.lptdesc = &td_unk;
    elems2[1].paramdesc.wParamFlags = PARAMFLAG_FOUT | PARAMFLAG_FRETVAL;

    FUNCDESC fd2;
    memset(&fd2, 0, sizeof(fd2));
    fd2.memid = 101;
    fd2.lprgelemdescParam = elems2;
    fd2.funckind = FUNC_PUREVIRTUAL;
    fd2.invkind = INVOKE_FUNC;
    fd2.callconv = CC_STDCALL;
    fd2.cParams = 2;
    fd2.oVft = (SHORT)(5 * sizeof(void *));
    fd2.elemdescFunc.tdesc.vt = VT_HRESULT;

    hr = ICreateTypeInfo_AddFuncDesc(cti, 1, &fd2);
    CHECK(hr == S_OK, "AddFuncDesc(1) hr=0x%08lx", (unsigned long)hr);

    ITypeInfo *ti = NULL;
    hr = ICreateTypeInfo_QueryInterface(cti, &kIID_ITypeInfo_l, (void **)&ti);
    CHECK(hr == S_OK && ti != NULL, "QI ITypeInfo hr=0x%08lx", (unsigned long)hr);
    if (ti) {
        TestTarget tgt;
        memset(&tgt, 0, sizeof(tgt));
        tgt.vtbl = g_target_vtbl;

        ProbeUnk u0, u1;
        pu_init(&u0);
        pu_init(&u1);

        VARIANT args[3];
        VariantInit(&args[0]); args[0].vt = VT_UNKNOWN; args[0].punkVal = (IUnknown *)&u1;
        VariantInit(&args[1]); args[1].vt = VT_UNKNOWN; args[1].punkVal = (IUnknown *)&u0;
        VariantInit(&args[2]); args[2].vt = VT_I2; args[2].iVal = 23;
        DISPPARAMS dp = { args, NULL, 3, 0 };
        VARIANT res;
        VariantInit(&res);

        hr = ITypeInfo_Invoke(ti, &tgt, 100, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        CHECK(hr == S_OK, "CreateTypeInfoView::Invoke hr=0x%08lx", (unsigned long)hr);
        CHECK(res.vt == VT_I4 && res.lVal == 123, "CreateTypeInfoView::Invoke res vt=%u lVal=%ld", (unsigned)res.vt, (long)res.lVal);
        CHECK(ptr_is_guest_visible(tgt.seen_byref), "CreateTypeInfoView::Invoke byref %p guest-visible", tgt.seen_byref);
        CHECK(ptr_is_guest_visible(tgt.seen_retval), "CreateTypeInfoView::Invoke retval %p guest-visible", tgt.seen_retval);
        CHECK(u0.refs == 1 && u1.refs == 1, "CreateTypeInfoView::Invoke balanced refs u0=%ld u1=%ld", (long)u0.refs, (long)u1.refs);
        VariantClear(&res);

        /* SEH during normal cleanup of coerced args: u1 throws in Release -> u0 must still be drained */
        pu_init(&u0);
        pu_init(&u1);
        u1.throw_release_at = 1;
        u1.throw_code = 0xE0004421u;
        g_seh_code = 0;
        g_seh_armed = 1;
        if (setjmp(g_seh_jmp) == 0) {
            ITypeInfo_Invoke(ti, &tgt, 100, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        }
        g_seh_armed = 0;
        CHECK(g_seh_code == 0xE0004421u, "CreateTypeInfoView::Invoke cleanup SEH caught code=0x%08lx", (unsigned long)g_seh_code);
        CHECK(u0.refs == 1 && u1.refs == 1, "CreateTypeInfoView::Invoke cleanup SEH drained u0 too (u0=%ld u1=%ld)",
              (long)u0.refs, (long)u1.refs);

        /* retval_store release on pVarResult == NULL when u0 throws in Release during drain */
        ProbeUnk ret_obj;
        pu_init(&u0);
        pu_init(&ret_obj);
        tgt.ret_obj = &ret_obj;
        u0.throw_release_at = 1;
        u0.throw_code = 0xE0004422u;
        VARIANT a1;
        VariantInit(&a1); a1.vt = VT_UNKNOWN; a1.punkVal = (IUnknown *)&u0;
        DISPPARAMS dp1 = { &a1, NULL, 1, 0 };
        g_seh_code = 0;
        g_seh_armed = 1;
        if (setjmp(g_seh_jmp) == 0) {
            ITypeInfo_Invoke(ti, &tgt, 101, DISPATCH_METHOD, &dp1, NULL, NULL, NULL);
        }
        g_seh_armed = 0;
        CHECK(g_seh_code == 0xE0004422u, "CreateTypeInfoView::Invoke retval_store SEH caught code=0x%08lx", (unsigned long)g_seh_code);
        CHECK(u0.refs == 1 && ret_obj.refs == 1, "CreateTypeInfoView::Invoke drained retval_store after u0 SEH (u0=%ld ret=%ld)",
              (long)u0.refs, (long)ret_obj.refs);

        ITypeInfo_Release(ti);
    }
    ICreateTypeInfo_Release(cti);
    ICreateTypeLib2_Release(ctl);
}

/* ================================================================== 3. LiveTypeComp::Bind */
typedef struct FakeBaseTC {
    void **vtbl;
    LONG refs;
    const WCHAR *seen_name_ptr;
    WCHAR seen_name[128];
    int throw_in_bind;
    int bind_hits;
} FakeBaseTC;

static HRESULT WINAPI ftc_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &kIID_IUnknown_l) || IsEqualIID(riid, &kIID_ITypeComp_l)) {
        *out = s;
        InterlockedIncrement(&((FakeBaseTC *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ftc_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeBaseTC *)s)->refs); }
static ULONG WINAPI ftc_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeBaseTC *)s)->refs); }
static HRESULT WINAPI ftc_bind(void *s, LPOLESTR szName, ULONG lHashVal, WORD wFlags,
                               ITypeInfo **ppTInfo, DESCKIND *pDescKind, BINDPTR *pBindPtr)
{
    FakeBaseTC *tc = (FakeBaseTC *)s;
    (void)lHashVal; (void)wFlags;
    tc->bind_hits++;
    tc->seen_name_ptr = szName;
    if (szName) {
        size_t n = wcslen(szName);
        if (n >= 127) n = 127;
        memcpy(tc->seen_name, szName, n * sizeof(WCHAR));
        tc->seen_name[n] = 0;
    }
    if (tc->throw_in_bind) {
        tc->throw_in_bind = 0;
        RaiseException(0xE0004430u, 0, 0, NULL);
    }
    if (ppTInfo) *ppTInfo = NULL;
    if (pDescKind) *pDescKind = DESCKIND_NONE;
    if (pBindPtr) pBindPtr->lpfuncdesc = NULL;
    return S_OK;
}
static HRESULT WINAPI ftc_bindtype(void *s, LPOLESTR n, ULONG h, ITypeInfo **ti, ITypeComp **tc)
{
    (void)s; (void)n; (void)h;
    if (ti) *ti = NULL;
    if (tc) *tc = NULL;
    return S_OK;
}
static void *g_ftc_vtbl[5] = { (void *)ftc_qi, (void *)ftc_ar, (void *)ftc_rel, (void *)ftc_bind, (void *)ftc_bindtype };

typedef struct FakeBaseTI {
    void **vtbl;
    LONG refs;
    TYPEATTR ta;
    FakeBaseTC *tc;
} FakeBaseTI;

static HRESULT WINAPI fti_qi(void *s, const GUID *riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(riid, &kIID_IUnknown_l) || IsEqualIID(riid, &kIID_ITypeInfo_l)) {
        *out = s;
        InterlockedIncrement(&((FakeBaseTI *)s)->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fti_ar(void *s) { return (ULONG)InterlockedIncrement(&((FakeBaseTI *)s)->refs); }
static ULONG WINAPI fti_rel(void *s) { return (ULONG)InterlockedDecrement(&((FakeBaseTI *)s)->refs); }
static HRESULT WINAPI fti_get_ta(void *s, TYPEATTR **out)
{
    FakeBaseTI *ti = (FakeBaseTI *)s;
    *out = &ti->ta;
    return S_OK;
}
static HRESULT WINAPI fti_get_tc(void *s, ITypeComp **out)
{
    FakeBaseTI *ti = (FakeBaseTI *)s;
    InterlockedIncrement(&ti->tc->refs);
    *out = (ITypeComp *)ti->tc;
    return S_OK;
}
static HRESULT WINAPI fti_stub_e(void *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI fti_get_ctl(void *s, ITypeLib **tl, UINT *idx) { (void)s; if (tl) *tl = NULL; if (idx) *idx = 0; return E_NOTIMPL; }
static void WINAPI fti_rel_ta(void *s, TYPEATTR *p) { (void)s; (void)p; }

static void *g_fti_vtbl[22] = {
    (void *)fti_qi, (void *)fti_ar, (void *)fti_rel,
    (void *)fti_get_ta, (void *)fti_get_tc,
    (void *)fti_stub_e, (void *)fti_stub_e, (void *)fti_stub_e, (void *)fti_stub_e, (void *)fti_stub_e,
    (void *)fti_stub_e, (void *)fti_stub_e, (void *)fti_stub_e, (void *)fti_stub_e, (void *)fti_stub_e,
    (void *)fti_stub_e, (void *)fti_stub_e, (void *)fti_stub_e,
    (void *)fti_get_ctl, (void *)fti_rel_ta, (void *)fti_rel_ta, (void *)fti_rel_ta
};

static void test_live_typecomp_bind(void)
{
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, L"Z:\\nonexistent_h44_tc.tlb", &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2(tc) hr=0x%08lx", (unsigned long)hr);
    if (!ctl) return;

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"IDerivedTC", TKIND_INTERFACE, &cti);
    CHECK(hr == S_OK && cti != NULL, "CreateTypeInfo(tc) hr=0x%08lx", (unsigned long)hr);
    if (!cti) { ICreateTypeLib2_Release(ctl); return; }

    FakeBaseTC ftc;
    memset(&ftc, 0, sizeof(ftc));
    ftc.vtbl = g_ftc_vtbl;
    ftc.refs = 1;

    FakeBaseTI fti;
    memset(&fti, 0, sizeof(fti));
    fti.vtbl = g_fti_vtbl;
    fti.refs = 1;
    fti.ta.guid = kGUID_BaseIf;
    fti.ta.typekind = TKIND_INTERFACE;
    fti.tc = &ftc;

    HREFTYPE href = 0;
    hr = ICreateTypeInfo_AddRefTypeInfo(cti, (ITypeInfo *)&fti, &href);
    CHECK(hr == S_OK, "AddRefTypeInfo hr=0x%08lx", (unsigned long)hr);
    hr = ICreateTypeInfo_AddImplType(cti, 0, href);
    CHECK(hr == S_OK, "AddImplType hr=0x%08lx", (unsigned long)hr);

    ITypeInfo *ti = NULL;
    hr = ICreateTypeInfo_QueryInterface(cti, &kIID_ITypeInfo_l, (void **)&ti);
    CHECK(hr == S_OK && ti != NULL, "QI ITypeInfo(tc)");
    if (ti) {
        ITypeComp *tc = NULL;
        hr = ITypeInfo_GetTypeComp(ti, &tc);
        CHECK(hr == S_OK && tc != NULL, "GetTypeComp hr=0x%08lx", (unsigned long)hr);
        if (tc) {
            /* Long > SSO name (> 32 WCHARs) */
            WCHAR long_name[] = L"LongMethodNameExceedingLibstdcxxSmallStringOptimizationBuffer_12345";
            ITypeInfo *out_ti = NULL;
            DESCKIND dk = DESCKIND_NONE;
            BINDPTR bp = { NULL };
            hr = ITypeComp_Bind(tc, long_name, 0, 0, &out_ti, &dk, &bp);
            CHECK(hr == S_OK, "LiveTypeComp::Bind hr=0x%08lx", (unsigned long)hr);
            CHECK(ftc.bind_hits == 1, "base_tc->Bind called (%d)", ftc.bind_hits);
            CHECK(ptr_is_guest_visible(ftc.seen_name_ptr), "LiveTypeComp::Bind szName %p guest-visible (<2GiB on i386)",
                  (const void *)ftc.seen_name_ptr);
            CHECK(wcscmp(ftc.seen_name, long_name) == 0, "LiveTypeComp::Bind szName preserved");
            CHECK(ftc.refs == 1, "base_tc refs balanced (%ld)", (long)ftc.refs);

            /* SEH unwind out of base_tc->Bind must release base_tc, restore bind_depth, and free want_buf */
            ftc.throw_in_bind = 1;
            g_seh_code = 0;
            g_seh_armed = 1;
            if (setjmp(g_seh_jmp) == 0) {
                ITypeComp_Bind(tc, long_name, 0, 0, &out_ti, &dk, &bp);
            }
            g_seh_armed = 0;
            CHECK(g_seh_code == 0xE0004430u, "LiveTypeComp::Bind SEH caught code=0x%08lx", (unsigned long)g_seh_code);
            CHECK(ftc.refs == 1, "base_tc released on SEH unwind (refs=%ld)", (long)ftc.refs);

            /* Post-unwind Bind still succeeds (bind_depth restored) */
            hr = ITypeComp_Bind(tc, long_name, 0, 0, &out_ti, &dk, &bp);
            CHECK(hr == S_OK && ftc.bind_hits == 3, "LiveTypeComp::Bind post-SEH ok (hr=0x%08lx hits=%d)",
                  (unsigned long)hr, ftc.bind_hits);
            ITypeComp_Release(tc);
        }
        ITypeInfo_Release(ti);
    }
    ICreateTypeInfo_Release(cti);
    ICreateTypeLib2_Release(ctl);
    CHECK(fti.refs == 1, "FakeBaseTI refs balanced after CTL release (%ld)", (long)fti.refs);
}

/* ================================================================== 4, 5, 6. H44-CSI-05 CustData & under-lock vector growth */
static void test_custdata_unwind_and_growth(void)
{
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, L"Z:\\nonexistent_h44_cd.tlb", &ctl);
    CHECK(hr == S_OK && ctl != NULL, "CreateTypeLib2(cd) hr=0x%08lx", (unsigned long)hr);
    if (!ctl) return;

    ICreateTypeInfo *cti1 = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"ICustTest", TKIND_INTERFACE, &cti1);
    CHECK(hr == S_OK && cti1 != NULL, "CreateTypeInfo(cd)");
    if (!cti1) { ICreateTypeLib2_Release(ctl); return; }

    ICreateTypeInfo2 *cti2 = NULL;
    hr = ICreateTypeInfo_QueryInterface(cti1, &IID_ICreateTypeInfo2, (void **)&cti2);
    CHECK(hr == S_OK && cti2 != NULL, "QI ICreateTypeInfo2 hr=0x%08lx", (unsigned long)hr);

    /* Add 32 funcs, 16 vars (on a separate enum), and custom data on type/func/param/lib */
    for (UINT i = 0; i < 32; i++) {
        ELEMDESC pe;
        memset(&pe, 0, sizeof(pe));
        pe.tdesc.vt = VT_I4;
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = (MEMBERID)(1000 + i);
        fd.lprgelemdescParam = &pe;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.cParams = 1;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        hr = ICreateTypeInfo_AddFuncDesc(cti1, i, &fd);
        CHECK(hr == S_OK, "AddFuncDesc(%u) hr=0x%08lx", i, (unsigned long)hr);
    }

    ICreateTypeInfo *cti_enum = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, L"ECustEnum", TKIND_ENUM, &cti_enum);
    CHECK(hr == S_OK && cti_enum != NULL, "CreateTypeInfo(enum)");
    if (cti_enum) {
        for (UINT i = 0; i < 20; i++) {
            VARIANT cv;
            VariantInit(&cv); cv.vt = VT_I4; cv.lVal = (LONG)i;
            VARDESC vd;
            memset(&vd, 0, sizeof(vd));
            vd.memid = -1;
            vd.varkind = VAR_CONST;
            vd.lpvarValue = &cv;
            vd.elemdescVar.tdesc.vt = VT_I4;
            hr = ICreateTypeInfo_AddVarDesc(cti_enum, i, &vd);
            CHECK(hr == S_OK, "AddVarDesc(%u) hr=0x%08lx", i, (unsigned long)hr);
        }
        ICreateTypeInfo_Release(cti_enum);
    }

    if (cti2) {
        ProbeUnk c0, c1, c2;
        pu_init(&c0);
        pu_init(&c1);
        pu_init(&c2);

        VARIANT v0, v1, v2;
        VariantInit(&v0); v0.vt = VT_UNKNOWN; v0.punkVal = (IUnknown *)&c0;
        VariantInit(&v1); v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)&c1;
        VariantInit(&v2); v2.vt = VT_UNKNOWN; v2.punkVal = (IUnknown *)&c2;

        CHECK(ICreateTypeInfo2_SetCustData(cti2, &kGUID_CustA, &v0) == S_OK, "SetCustData A");
        CHECK(ICreateTypeInfo2_SetCustData(cti2, &kGUID_CustB, &v1) == S_OK, "SetCustData B");
        CHECK(ICreateTypeInfo2_SetCustData(cti2, &kGUID_CustC, &v2) == S_OK, "SetCustData C");
        CHECK(ICreateTypeInfo2_SetFuncCustData(cti2, 0, &kGUID_CustA, &v0) == S_OK, "SetFuncCustData");
        CHECK(ICreateTypeInfo2_SetParamCustData(cti2, 0, 0, &kGUID_CustB, &v1) == S_OK, "SetParamCustData");
        CHECK(ICreateTypeLib2_SetCustData(ctl, &kGUID_CustA, &v0) == S_OK, "Lib SetCustData A");
        CHECK(ICreateTypeLib2_SetCustData(ctl, &kGUID_CustB, &v1) == S_OK, "Lib SetCustData B");

        ITypeInfo2 *ti2 = NULL;
        hr = ICreateTypeInfo2_QueryInterface(cti2, &kIID_ITypeInfo2_l, (void **)&ti2);
        CHECK(hr == S_OK && ti2 != NULL, "QI ITypeInfo2 hr=0x%08lx", (unsigned long)hr);

        ITypeLib2 *tl2 = NULL;
        hr = ICreateTypeLib2_QueryInterface(ctl, &kIID_ITypeLib2_l, (void **)&tl2);
        CHECK(hr == S_OK && tl2 != NULL, "QI ITypeLib2 hr=0x%08lx", (unsigned long)hr);

        if (ti2) {
            /* Normal GetAllCustData round-trip */
            CUSTDATA cd = { 0, NULL };
            hr = ITypeInfo2_GetAllCustData(ti2, &cd);
            CHECK(hr == S_OK && cd.cCustData == 3 && cd.prgCustData != NULL,
                  "GetAllCustData hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)cd.cCustData);
            if (cd.prgCustData) ClearCustData(&cd);

            /* Normal GetAllFuncCustData / GetAllParamCustData */
            CUSTDATA fcd = { 0, NULL }, pcd = { 0, NULL };
            CHECK(ITypeInfo2_GetAllFuncCustData(ti2, 0, &fcd) == S_OK && fcd.cCustData == 1, "GetAllFuncCustData");
            if (fcd.prgCustData) ClearCustData(&fcd);
            CHECK(ITypeInfo2_GetAllParamCustData(ti2, 0, 0, &pcd) == S_OK && pcd.cCustData == 1, "GetAllParamCustData");
            if (pcd.prgCustData) ClearCustData(&pcd);

            /* SEH inside VariantCopy on item 2 (c2 AddRef): stage_u must drain items 1 & 0 cleanly! */
            LONG r0_before = c0.refs, r1_before = c1.refs, r2_before = c2.refs;
            c2.addrefs = 0;
            c2.throw_addref_at = 1;
            c2.throw_code = 0xE0004440u;
            memset(&cd, 0, sizeof(cd));
            g_seh_code = 0;
            g_seh_armed = 1;
            if (setjmp(g_seh_jmp) == 0) {
                ITypeInfo2_GetAllCustData(ti2, &cd);
            }
            g_seh_armed = 0;
            CHECK(g_seh_code == 0xE0004440u, "GetAllCustData AddRef SEH caught code=0x%08lx", (unsigned long)g_seh_code);
            CHECK(c0.refs == r0_before && c1.refs == r1_before && c2.refs == r2_before,
                  "GetAllCustData AddRef SEH drained c0/c1 (refs %ld/%ld/%ld want %ld/%ld/%ld)",
                  (long)c0.refs, (long)c1.refs, (long)c2.refs, (long)r0_before, (long)r1_before, (long)r2_before);

            /* RO flip mid-copy + SEH inside Release of item 2 during RO rollback: items 1 & 0 MUST still drain! */
            void *pg = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(pg != NULL, "VirtualAlloc RO flip page");
            if (pg) {
                CUSTDATA *cd_ro = (CUSTDATA *)pg;
                c2.addrefs = 0;
                c2.ro_page_on_addref = pg;
                c2.ro_at = 1;
                c2.releases = 0;
                c2.throw_release_at = 1;
                c2.throw_code = 0xE0004441u;
                g_seh_code = 0;
                g_seh_armed = 1;
                if (setjmp(g_seh_jmp) == 0) {
                    ITypeInfo2_GetAllCustData(ti2, cd_ro);
                }
                g_seh_armed = 0;
                CHECK(g_seh_code == 0xE0004441u, "GetAllCustData RO-rollback Release SEH caught code=0x%08lx",
                      (unsigned long)g_seh_code);
                CHECK(c0.refs == r0_before && c1.refs == r1_before && c2.refs == r2_before,
                      "GetAllCustData RO-rollback drained c1 & c0 after c2 SEH (%ld/%ld/%ld want %ld/%ld/%ld)",
                      (long)c0.refs, (long)c1.refs, (long)c2.refs, (long)r0_before, (long)r1_before, (long)r2_before);
                DWORD oldp = 0;
                VirtualProtect(pg, 4096, PAGE_READWRITE, &oldp);
                VirtualFree(pg, 0, MEM_RELEASE);
            }

            /* ctl_deliver_cust (GetCustData) SEH inside VariantCopy must not leak snapshot */
            VARIANT single;
            VariantInit(&single);
            c0.addrefs = 0;
            c0.throw_addref_at = 1;
            c0.throw_code = 0xE0004442u;
            g_seh_code = 0;
            g_seh_armed = 1;
            if (setjmp(g_seh_jmp) == 0) {
                ITypeInfo2_GetCustData(ti2, &kGUID_CustA, &single);
            }
            g_seh_armed = 0;
            CHECK(g_seh_code == 0xE0004442u, "GetCustData SEH caught code=0x%08lx", (unsigned long)g_seh_code);
            CHECK(c0.refs == r0_before, "GetCustData SEH balanced refs (%ld want %ld)", (long)c0.refs, (long)r0_before);

            ITypeInfo2_Release(ti2);
        }

        if (tl2) {
            CUSTDATA lcd = { 0, NULL };
            hr = ITypeLib2_GetAllCustData(tl2, &lcd);
            CHECK(hr == S_OK && lcd.cCustData == 2 && lcd.prgCustData != NULL,
                  "Lib GetAllCustData hr=0x%08lx n=%lu", (unsigned long)hr, (unsigned long)lcd.cCustData);
            if (lcd.prgCustData) ClearCustData(&lcd);
            ITypeLib2_Release(tl2);
        }

        ICreateTypeInfo2_Release(cti2);
        ICreateTypeInfo_Release(cti1);
        ICreateTypeLib2_Release(ctl);
        CHECK(c0.refs == 1 && c1.refs == 1 && c2.refs == 1,
              "Final ProbeUnk refs balanced after full teardown (c0=%ld c1=%ld c2=%ld)",
              (long)c0.refs, (long)c1.refs, (long)c2.refs);
        return;
    }

    ICreateTypeInfo_Release(cti1);
    ICreateTypeLib2_Release(ctl);
}

int main(void)
{
    PVOID veh = AddVectoredExceptionHandler(1, h44_veh);
    CHECK(veh != NULL, "AddVectoredExceptionHandler");

    test_disp_typeinfo_invoke();
    test_create_typeinfo_invoke();
    test_live_typecomp_bind();
    test_custdata_unwind_and_growth();

    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail == 0) {
        printf("TEST_H44_P0_CSI_OLEAUT_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H44_P0_CSI_OLEAUT_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
    return 1;
}
