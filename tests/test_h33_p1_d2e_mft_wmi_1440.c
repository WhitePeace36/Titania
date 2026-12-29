/*
 * Bug Hunt 33 P1/P2/P3 regression tests (d2d1_effect, mftransform, wmi, p4_doc_satellites, webservices_xml):
 *   1. H33-AV-05 [P1] (src/d2d1_effect.cpp): effect_create boxes CustomEffectDesc + VertexBufferCache
 *      shared_ptrs in tt::Box<CreateState> across guest factory / QI / Initialize AppCalls so SEH
 *      unwind does not leak refs, plus tt_poke on built-in effect output.
 *   2. H33-AV-02 [P1] (src/mftransform.cpp): GetInputAvailableType builds local IMFMediaType and
 *      publishes once via tt_poke; GetStreamLimits/GetStreamCount/GetInputAvailableType/
 *      GetOutputAvailableType/GetInputCurrentType/GetOutputCurrentType probe unwritable out-ptrs.
 *   3. H33-SC-09 [P2] #7 & H33-SC-12 [P3] (src/wmi.cpp): WMI object-path parser accepts >1024 key
 *      clauses with zero-allocation iterative expr destruction & OOM-guarded eval stacks;
 *      OpenNamespace strips leading backslashes in O(N).
 *   4. H33-SC-09 [P2] #5 (src/p4_doc_satellites.cpp): DRMEncrypt/DRMDecrypt remove the artificial
 *      16 MiB cap (17 MiB streaming round-trip + overlapping buffer).
 *   5. H33-UNIFY-11 [P3] (src/webservices_xml.cpp): OOM-safe xml_escape_text_into preserves exact
 *      text & attribute escaping across writer serialization and reader canonicalization.
 */
#define COBJMACROS
#define INITGUID
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wbemidl.h>
#include <mfapi.h>
#include <mftransform.h>
#include <mferror.h>
#include <webservices.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0331440u

static jmp_buf g_jb;
static volatile LONG g_armed = 0;
static DWORD g_main_tid = 0;

static LONG CALLBACK test_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != TEST_EXC_CODE ||
        GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define CATCH_EXC(call) __extension__({ int c_ = 0; if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else c_ = 1; g_armed = 0; c_; })

/* ============================================================================
 * 1. H33-AV-05: src/d2d1_effect.cpp (effect_create unwind + bad out-ptr)
 * ============================================================================ */
static const GUID IID_IUnknown_              = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ID2D1Factory1_         = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1Device2_          = { 0xa44472e1, 0x8dfb, 0x4e60, { 0x84, 0x92, 0x6e, 0x28, 0x61, 0xc9, 0xca, 0x8b } };
static const GUID IID_ID3D11Device_          = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_         = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_  = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_           = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_ID2D1EffectImpl_       = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID CLSID_D2D1Composite_       = { 0x48fc9f51, 0xf6ac, 0x48f1, { 0x8b, 0x58, 0x3b, 0x28, 0xac, 0x46, 0xf7, 0x6d } };
static const GUID CLSID_H33CustomEffect_     = { 0x331440ab, 0x2345, 0x4678, { 0x89, 0xab, 0xcd, 0xef, 0x10, 0x20, 0x30, 0x40 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }
static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p); }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static ULONG get_refcount(void *p) { com_addref(p); return com_rel(p); }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }

typedef struct MockD3D { void **vt; LONG refs; int kind; } MockD3D;
static void *g_dev_vt[64];
static void *g_ctx_vt[140];
static void *g_res_vt[8];

static MockD3D *md3d_new(void **vt, int kind)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof *o);
    o->vt = vt; o->refs = 1; o->kind = kind;
    return o;
}
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_release(MockD3D *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) free(o); return (ULONG)r; }
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_)) { md3d_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (guid_eq(iid, &IID_ID3D11Device_) || guid_eq(iid, &IID_ID3D11Device1_) || guid_eq(iid, &IID_IDXGIDevice_))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && guid_eq(iid, &IID_ID3D11DeviceContext1_)) { md3d_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_create_buf(MockD3D *d, const void *desc, const void *init, void **out) { (void)d; (void)desc; (void)init; *out = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_shader(MockD3D *d, const void *code, SIZE_T n, void *cl, void **out) { (void)d; (void)code; (void)n; (void)cl; *out = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_state(MockD3D *d, const void *desc, void **out) { (void)d; (void)desc; *out = md3d_new(g_res_vt, 3); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_removed(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_imm_ctx(MockD3D *d, void **out) { (void)d; *out = md3d_new(g_ctx_vt, 2); }
static HRESULT WINAPI md3d_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *ch, void **out)
{ (void)d; (void)f; (void)fl; (void)n; (void)sdk; (void)iid; if (ch) *ch = 0xb000; *out = md3d_new(g_res_vt, 3); return S_OK; }

static void init_d3d_vtables(void)
{
    g_res_vt[0] = (void *)md3d_qi; g_res_vt[1] = (void *)md3d_addref; g_res_vt[2] = (void *)md3d_release;
    g_ctx_vt[0] = (void *)md3d_qi; g_ctx_vt[1] = (void *)md3d_addref; g_ctx_vt[2] = (void *)md3d_release;
    g_dev_vt[0] = (void *)md3d_qi; g_dev_vt[1] = (void *)md3d_addref; g_dev_vt[2] = (void *)md3d_release;
    g_dev_vt[3] = (void *)md3d_create_buf; g_dev_vt[5] = (void *)md3d_create_buf;
    g_dev_vt[7] = (void *)md3d_create_buf; g_dev_vt[9] = (void *)md3d_create_buf;
    g_dev_vt[12] = (void *)md3d_create_shader; g_dev_vt[15] = (void *)md3d_create_shader;
    g_dev_vt[20] = (void *)md3d_create_state; g_dev_vt[22] = (void *)md3d_create_state;
    g_dev_vt[23] = (void *)md3d_create_state;
    g_dev_vt[37] = (void *)md3d_fl; g_dev_vt[39] = (void *)md3d_removed;
    g_dev_vt[40] = (void *)md3d_imm_ctx; g_dev_vt[47] = (void *)md3d_ctx_state;
}

typedef struct { void **vt; LONG refs; } MockImpl;
static volatile int g_throw_mode = 0; /* 1=factory, 2=qi, 3=init */
static volatile LONG g_impl_live = 0;

static HRESULT WINAPI mi_qi(MockImpl *m, const GUID *iid, void **out)
{
    if (g_throw_mode == 2) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_) || guid_eq(iid, &IID_ID2D1EffectImpl_)) {
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mi_addref(MockImpl *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mi_release(MockImpl *m)
{
    LONG r = InterlockedDecrement(&m->refs);
    if (!r) { InterlockedDecrement(&g_impl_live); free(m); }
    return (ULONG)r;
}
static HRESULT WINAPI mi_init(MockImpl *m, void *ectx, void *graph)
{
    (void)m; (void)ectx; (void)graph;
    if (g_throw_mode == 3) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI mi_prep(MockImpl *m, UINT32 c) { (void)m; (void)c; return S_OK; }
static HRESULT WINAPI mi_setg(MockImpl *m, void *g) { (void)m; (void)g; return S_OK; }
static void *g_mi_vt[6] = { (void *)mi_qi, (void *)mi_addref, (void *)mi_release, (void *)mi_init, (void *)mi_prep, (void *)mi_setg };

static HRESULT WINAPI create_h33_impl(void **out)
{
    if (g_throw_mode == 1) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    MockImpl *m = (MockImpl *)calloc(1, sizeof *m);
    m->vt = g_mi_vt;
    m->refs = 1;
    InterlockedIncrement(&g_impl_live);
    *out = m;
    return S_OK;
}

static void test_d2d1_effect_create_unwind(void *ro_page)
{
    HMODULE d2d = LoadLibraryA("d2d1.dll");
    CHECK(d2d != NULL, "load d2d1.dll");
    if (!d2d) return;
    typedef HRESULT (WINAPI *pfn_CreateFactory)(UINT32, const GUID *, const void *, void **);
    pfn_CreateFactory pCF = (pfn_CreateFactory)(void *)GetProcAddress(d2d, "D2D1CreateFactory");
    CHECK(pCF != NULL, "D2D1CreateFactory");
    if (!pCF) return;

    void *fac = NULL;
    HRESULT hr = pCF(1, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    MockD3D *mdev = md3d_new(g_dev_vt, 1);
    void *dev = NULL, *dev2 = NULL, *dc = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mdev, &dev);
    if (SUCCEEDED(hr) && dev) hr = com_qi(dev, &IID_ID2D1Device2_, &dev2);
    if (SUCCEEDED(hr) && dev2) hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev2, 12))(dev2, 0, &dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "D2D1 DC setup hr=%#lx", (unsigned long)hr);

    if (dc) {
        /* Bad / read-only out-pointer on built-in effect must return E_POINTER without crashing */
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_D2D1Composite_, (void **)ro_page);
        CHECK(hr == E_POINTER, "CreateEffect(built-in, ro_page) hr=%#lx", (unsigned long)hr);

        static const WCHAR xml[] =
            L"<?xml version='1.0'?><Effect>"
            L"<Property name='DisplayName' type='string' value='H33'/>"
            L"<Property name='Author' type='string' value='T'/>"
            L"<Property name='Category' type='string' value='T'/>"
            L"<Property name='Description' type='string' value='T'/>"
            L"<Inputs minimum='0' maximum='1'><Input name='In0'/></Inputs>"
            L"</Effect>";
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *))vt_slot(fac, 23))(
            fac, &CLSID_H33CustomEffect_, xml, NULL, 0, (void *)create_h33_impl);
        CHECK(SUCCEEDED(hr), "RegisterEffectFromString hr=%#lx", (unsigned long)hr);

        ULONG dev_rc0 = get_refcount(dev);
        for (int mode = 1; mode <= 3; mode++) {
            g_throw_mode = mode;
            void *fx = (void *)(uintptr_t)0xdeadbeef;
            int caught = CATCH_EXC(((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_H33CustomEffect_, &fx));
            CHECK(caught == 1 && fx == NULL && g_impl_live == 0 && get_refcount(dev) == dev_rc0,
                  "H33-AV-05 unwind mode=%d caught=%d live=%ld dev_rc=%lu/%lu",
                  mode, caught, (long)g_impl_live, (unsigned long)get_refcount(dev), (unsigned long)dev_rc0);
        }

        /* Normal create + release after unwinds */
        g_throw_mode = 0;
        void *fx = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_H33CustomEffect_, &fx);
        CHECK(SUCCEEDED(hr) && fx != NULL && g_impl_live == 1, "H33-AV-05 post-unwind CreateEffect hr=%#lx live=%ld", (unsigned long)hr, (long)g_impl_live);
        if (fx) com_rel(fx);
        CHECK(g_impl_live == 0, "H33-AV-05 post-unwind Release live=%ld", (long)g_impl_live);

        /* UnregisterEffect (slot 24 on ID2D1Factory1) */
        hr = ((HRESULT (WINAPI *)(void *, const GUID *))vt_slot(fac, 24))(fac, &CLSID_H33CustomEffect_);
        CHECK(SUCCEEDED(hr), "UnregisterEffect hr=%#lx", (unsigned long)hr);
        com_rel(dc);
    }
    com_rel(dev2);
    com_rel(dev);
    com_rel(mdev);
    com_rel(fac);
}

/* ============================================================================
 * 2. H33-AV-02: src/mftransform.cpp (GetInputAvailableType + unprobed out-ptrs)
 * ============================================================================ */
static const GUID CLSID_CMSAACDecMFT_     = { 0x32d186a7, 0x218f, 0x4c75, { 0x88, 0x76, 0xdd, 0x77, 0x27, 0x3a, 0x89, 0x99 } };
static const GUID CLSID_CColorConvertDMO_ = { 0x98230571, 0x0087, 0x4204, { 0xb0, 0x20, 0x32, 0x82, 0x53, 0x8e, 0x57, 0xd3 } };
static const GUID CLSID_CResamplerDMO_    = { 0xf447b69e, 0x1884, 0x4a7e, { 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3 } };

static void test_mftransform_probes(void *ro_page)
{
    static const GUID *const clsids[3] = { &CLSID_CMSAACDecMFT_, &CLSID_CColorConvertDMO_, &CLSID_CResamplerDMO_ };
    for (int ci = 0; ci < 3; ci++) {
        IMFTransform *mft = NULL;
        HRESULT hr = CoCreateInstance(clsids[ci], NULL, CLSCTX_INPROC_SERVER, &IID_IMFTransform, (void **)&mft);
        CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance MFT[%d] hr=%#lx", ci, (unsigned long)hr);
        if (!mft) continue;

        DWORD a = 0, b = 0, c = 0, d = 0;
        CHECK(IMFTransform_GetStreamLimits(mft, (DWORD *)ro_page, &b, &c, &d) == E_POINTER, "MFT[%d] GetStreamLimits ro", ci);
        CHECK(IMFTransform_GetStreamLimits(mft, &a, &b, &c, (DWORD *)(uintptr_t)0x1234) == E_POINTER, "MFT[%d] GetStreamLimits bad", ci);
        CHECK(IMFTransform_GetStreamCount(mft, (DWORD *)ro_page, &b) == E_POINTER, "MFT[%d] GetStreamCount ro", ci);
        CHECK(IMFTransform_GetStreamCount(mft, &a, (DWORD *)(uintptr_t)0x1234) == E_POINTER, "MFT[%d] GetStreamCount bad", ci);

        /* H33-AV-02: unwritable/bad out-pointer on GetInputAvailableType, GetOutputAvailableType, GetInput/OutputCurrentType */
        CHECK(IMFTransform_GetInputAvailableType(mft, 0, 0, (IMFMediaType **)ro_page) == E_POINTER, "MFT[%d] GetInputAvailableType ro", ci);
        CHECK(IMFTransform_GetInputAvailableType(mft, 0, 0, (IMFMediaType **)(uintptr_t)0x1234) == E_POINTER, "MFT[%d] GetInputAvailableType bad", ci);
        CHECK(IMFTransform_GetOutputAvailableType(mft, 0, 0, (IMFMediaType **)ro_page) == E_POINTER, "MFT[%d] GetOutputAvailableType ro", ci);
        CHECK(IMFTransform_GetOutputAvailableType(mft, 0, 0, (IMFMediaType **)(uintptr_t)0x1234) == E_POINTER, "MFT[%d] GetOutputAvailableType bad", ci);
        CHECK(IMFTransform_GetInputCurrentType(mft, 0, (IMFMediaType **)ro_page) == E_POINTER, "MFT[%d] GetInputCurrentType ro", ci);
        CHECK(IMFTransform_GetOutputCurrentType(mft, 0, (IMFMediaType **)ro_page) == E_POINTER, "MFT[%d] GetOutputCurrentType ro", ci);

        /* Valid GetInputAvailableType still succeeds and sets major/subtype cleanly */
        IMFMediaType *mt = NULL;
        hr = IMFTransform_GetInputAvailableType(mft, 0, 0, &mt);
        CHECK(SUCCEEDED(hr) && mt != NULL, "MFT[%d] GetInputAvailableType(0) hr=%#lx", ci, (unsigned long)hr);
        if (mt) {
            GUID maj = {0}, sub = {0};
            CHECK(SUCCEEDED(IMFMediaType_GetGUID(mt, &MF_MT_MAJOR_TYPE, &maj)), "MFT[%d] major type", ci);
            CHECK(SUCCEEDED(IMFMediaType_GetGUID(mt, &MF_MT_SUBTYPE, &sub)), "MFT[%d] subtype", ci);
            IMFMediaType_Release(mt);
        }
        IMFTransform_Release(mft);
    }
}

/* ============================================================================
 * 3. H33-SC-09 #7 & H33-SC-12: src/wmi.cpp (>1024 key clauses + OpenNamespace)
 * ============================================================================ */
static void test_wmi_clauses_and_ns(void)
{
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL, "CoCreateInstance WbemLocator hr=%#lx", (unsigned long)hr);
    if (!loc) return;

    BSTR ns = SysAllocString(L"ROOT\\CIMV2");
    IWbemServices *svc = NULL;
    hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
    SysFreeString(ns);
    CHECK(SUCCEEDED(hr) && svc != NULL, "ConnectServer ROOT\\CIMV2 hr=%#lx", (unsigned long)hr);
    if (!svc) { IWbemLocator_Release(loc); return; }

    /* H33-SC-09 #7: >1024 key clauses (1200) in ASSOCIATORS OF {class.k='v',...} must NOT fail WBEM_E_INVALID_QUERY */
    const int kClauses = 1200;
    const WCHAR *clause = L"DeviceID='C:'";
    size_t clen = wcslen(clause);
    size_t total = 64 + (size_t)kClauses * (clen + 1);
    WCHAR *qbuf = (WCHAR *)calloc(total, sizeof(WCHAR));
    CHECK(qbuf != NULL, "alloc WMI query");
    if (qbuf) {
        size_t pos = 0;
        const WCHAR *pfx = L"ASSOCIATORS OF {Win32_LogicalDisk.";
        size_t plen = wcslen(pfx);
        memcpy(qbuf + pos, pfx, plen * sizeof(WCHAR)); pos += plen;
        for (int i = 0; i < kClauses; i++) {
            if (i) qbuf[pos++] = L',';
            memcpy(qbuf + pos, clause, clen * sizeof(WCHAR));
            pos += clen;
        }
        qbuf[pos++] = L'}';
        qbuf[pos] = 0;

        BSTR wql = SysAllocString(L"WQL");
        BSTR q = SysAllocString(qbuf);
        IEnumWbemClassObject *en = NULL;
        hr = IWbemServices_ExecQuery(svc, wql, q, WBEM_FLAG_FORWARD_ONLY, NULL, &en);
        CHECK(SUCCEEDED(hr) && en != NULL, "H33-SC-09 #7: ExecQuery 1200 key clauses hr=%#lx", (unsigned long)hr);
        if (en) {
            IWbemClassObject *obj = NULL;
            ULONG got = 0;
            HRESULT nhr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &got);
            CHECK(nhr == S_OK || nhr == WBEM_S_FALSE, "H33-SC-09 #7: Next hr=%#lx got=%lu", (unsigned long)nhr, (unsigned long)got);
            if (obj) IWbemClassObject_Release(obj);
            IEnumWbemClassObject_Release(en);
        }
        SysFreeString(q);
        SysFreeString(wql);
        free(qbuf);
    }

    /* H33-SC-12: OpenNamespace with long leading backslash run */
    {
        WCHAR long_ns[4020];
        for (int i = 0; i < 4000; i++) long_ns[i] = L'\\';
        wcscpy(long_ns + 4000, L"ROOT\\CIMV2");
        BSTR bns = SysAllocString(long_ns);
        IWbemServices *sub = NULL;
        hr = IWbemServices_OpenNamespace(svc, bns, 0, NULL, &sub, NULL);
        SysFreeString(bns);
        CHECK(SUCCEEDED(hr) && sub != NULL, "H33-SC-12: OpenNamespace leading backslashes hr=%#lx", (unsigned long)hr);
        if (sub) IWbemServices_Release(sub);
    }

    IWbemServices_Release(svc);
    IWbemLocator_Release(loc);
}

/* ============================================================================
 * 4. H33-SC-09 #5: src/p4_doc_satellites.cpp (DRMEncrypt/DRMDecrypt > 16 MiB)
 * ============================================================================ */
typedef ULONG DRMHANDLE_t;
typedef ULONG DRMENVHANDLE_t;
typedef ULONG DRMPUBHANDLE_t;
typedef HRESULT (WINAPI *DRMCB_t)(UINT, HRESULT, void *, void *);
typedef struct { UINT uVersion; WCHAR *wszIDType; WCHAR *wszID; } DRMID_t;
typedef struct {
    UINT uVersion;
    DRMHANDLE_t hEnablingPrincipal;
    DRMHANDLE_t hSecureStore;
    WCHAR *wszRightsRequested;
    WCHAR *wszRightsGroup;
    UINT idResource_ver;
    WCHAR *idResource_type;
    WCHAR *idResource_id;
    UINT cAuthenticatorCount;
    DRMHANDLE_t *rghAuthenticators;
    WCHAR *wszDefaultEnablingPrincipalCredentials;
    DWORD dwFlags;
} DRMBOUNDLICENSEPARAMS_t;

static WCHAR g_drm_lic[4096];
static HRESULT WINAPI drm_cb(UINT msg, HRESULT hr, void *pvParam, void *pvCtx)
{
    (void)hr; (void)pvCtx;
    if (msg == 5u /* DRM_MSG_SIGN_ISSUANCE_LICENSE */ && pvParam) {
        wcsncpy(g_drm_lic, (const WCHAR *)pvParam, 4095);
        g_drm_lic[4095] = 0;
    }
    return S_OK;
}

static void test_msdrm_large_crypto(void)
{
    HMODULE h = LoadLibraryA("msdrm.dll");
    CHECK(h != NULL, "load msdrm.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_InitEnv)(UINT, UINT, WCHAR *, WCHAR *, WCHAR *, DRMENVHANDLE_t *, DRMHANDLE_t *);
    typedef HRESULT (WINAPI *fn_CrPrinc)(DRMENVHANDLE_t, DRMHANDLE_t, WCHAR *, DRMID_t *, WCHAR *, DRMHANDLE_t *);
    typedef HRESULT (WINAPI *fn_CrUser)(WCHAR *, WCHAR *, WCHAR *, DRMPUBHANDLE_t *);
    typedef HRESULT (WINAPI *fn_CrRight)(WCHAR *, void *, void *, UINT, WCHAR **, WCHAR **, DRMPUBHANDLE_t *);
    typedef HRESULT (WINAPI *fn_CrIL)(void *, void *, WCHAR *, WCHAR *, DRMPUBHANDLE_t, WCHAR *, DRMHANDLE_t, DRMPUBHANDLE_t *);
    typedef HRESULT (WINAPI *fn_AddRWU)(DRMPUBHANDLE_t, DRMPUBHANDLE_t, DRMPUBHANDLE_t);
    typedef HRESULT (WINAPI *fn_SignIL)(DRMENVHANDLE_t, DRMPUBHANDLE_t, UINT, BYTE *, UINT, WCHAR *, WCHAR *, DRMCB_t, void *, void *);
    typedef HRESULT (WINAPI *fn_CrBound)(DRMENVHANDLE_t, DRMBOUNDLICENSEPARAMS_t *, WCHAR *, DRMHANDLE_t *, DRMHANDLE_t *);
    typedef HRESULT (WINAPI *fn_CrCrypto)(DRMHANDLE_t, WCHAR *, DRMHANDLE_t, WCHAR *, DRMHANDLE_t *);
    typedef HRESULT (WINAPI *fn_RunCrypto)(DRMHANDLE_t, UINT, UINT, BYTE *, UINT *, BYTE *);
    typedef HRESULT (WINAPI *fn_CloseH)(DRMHANDLE_t);

    fn_InitEnv   pInitEnv   = (fn_InitEnv)(void *)GetProcAddress(h, "DRMInitEnvironment");
    fn_CrPrinc   pCrPrinc   = (fn_CrPrinc)(void *)GetProcAddress(h, "DRMCreateEnablingPrincipal");
    fn_CrUser    pCrUser    = (fn_CrUser)(void *)GetProcAddress(h, "DRMCreateUser");
    fn_CrRight   pCrRight   = (fn_CrRight)(void *)GetProcAddress(h, "DRMCreateRight");
    fn_CrIL      pCrIL      = (fn_CrIL)(void *)GetProcAddress(h, "DRMCreateIssuanceLicense");
    fn_AddRWU    pAddRWU    = (fn_AddRWU)(void *)GetProcAddress(h, "DRMAddRightWithUser");
    fn_SignIL    pSignIL    = (fn_SignIL)(void *)GetProcAddress(h, "DRMGetSignedIssuanceLicense");
    fn_CrBound   pCrBound   = (fn_CrBound)(void *)GetProcAddress(h, "DRMCreateBoundLicense");
    fn_CrCrypto  pCrEnc     = (fn_CrCrypto)(void *)GetProcAddress(h, "DRMCreateEnablingBitsEncryptor");
    fn_CrCrypto  pCrDec     = (fn_CrCrypto)(void *)GetProcAddress(h, "DRMCreateEnablingBitsDecryptor");
    fn_RunCrypto pEnc       = (fn_RunCrypto)(void *)GetProcAddress(h, "DRMEncrypt");
    fn_RunCrypto pDec       = (fn_RunCrypto)(void *)GetProcAddress(h, "DRMDecrypt");
    fn_CloseH    pCloseH    = (fn_CloseH)(void *)GetProcAddress(h, "DRMCloseHandle");
    fn_CloseH    pCloseEnv  = (fn_CloseH)(void *)GetProcAddress(h, "DRMCloseEnvironmentHandle");
    fn_CloseH    pClosePub  = (fn_CloseH)(void *)GetProcAddress(h, "DRMClosePubHandle");
    CHECK(pInitEnv && pCrPrinc && pCrUser && pCrRight && pCrIL && pAddRWU && pSignIL &&
          pCrBound && pCrEnc && pCrDec && pEnc && pDec && pCloseH && pCloseEnv && pClosePub, "msdrm exports");
    if (!pInitEnv || !pEnc || !pDec) return;

    DRMENVHANDLE_t hEnv = 0;
    DRMHANDLE_t hLib = 0, hPrinc = 0, hBound = 0, hErr = 0, hEnc = 0, hDec = 0;
    DRMPUBHANDLE_t hUser = 0, hRight = 0, hIL = 0;
    DRMID_t pid = { 0, (WCHAR *)L"Windows", (WCHAR *)L"UserH33" };

    CHECK(pInitEnv(0, 0, (WCHAR *)L"SoftwareSecRep", (WCHAR *)L"<M/>", (WCHAR *)L"<C/>", &hEnv, &hLib) == S_OK, "DRMInitEnvironment");
    CHECK(pCrPrinc(hEnv, hLib, (WCHAR *)L"Principal", &pid, (WCHAR *)L"<CREDS/>", &hPrinc) == S_OK, "DRMCreateEnablingPrincipal");
    CHECK(pCrUser((WCHAR *)L"u@h33", (WCHAR *)L"S-1-5-21-1", (WCHAR *)L"Windows", &hUser) == S_OK, "DRMCreateUser");
    CHECK(pCrRight((WCHAR *)L"VIEW", NULL, NULL, 0, NULL, NULL, &hRight) == S_OK, "DRMCreateRight");
    CHECK(pCrIL(NULL, NULL, (WCHAR *)L"RMS", (WCHAR *)L"https://rms.local", hUser, NULL, 0, &hIL) == S_OK, "DRMCreateIssuanceLicense");
    CHECK(pAddRWU(hIL, hRight, hUser) == S_OK, "DRMAddRightWithUser");
    g_drm_lic[0] = 0;
    CHECK(pSignIL(hEnv, hIL, 0, NULL, 0, (WCHAR *)L"AES", NULL, drm_cb, NULL, NULL) == S_OK && g_drm_lic[0], "DRMGetSignedIssuanceLicense");

    DRMBOUNDLICENSEPARAMS_t blp;
    memset(&blp, 0, sizeof(blp));
    blp.hEnablingPrincipal = hPrinc;
    blp.wszRightsRequested = (WCHAR *)L"VIEW";
    blp.wszRightsGroup = (WCHAR *)L"Main-Rights";
    CHECK(pCrBound(hEnv, &blp, g_drm_lic, &hBound, &hErr) == S_OK && hBound, "DRMCreateBoundLicense");
    CHECK(pCrEnc(hBound, (WCHAR *)L"VIEW", 0, NULL, &hEnc) == S_OK && hEnc, "DRMCreateEnablingBitsEncryptor");
    CHECK(pCrDec(hBound, (WCHAR *)L"VIEW", 0, NULL, &hDec) == S_OK && hDec, "DRMCreateEnablingBitsDecryptor");

    /* H33-SC-09 #5: 17 MiB (>16 MiB former artificial cap) size query + encrypt + decrypt round-trip */
    const UINT kBig = 17u * 1024u * 1024u + 13u;
    BYTE *buf = (BYTE *)VirtualAlloc(NULL, kBig, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(buf != NULL, "VirtualAlloc 17 MiB");
    if (buf && hEnc && hDec) {
        /* Stamp head, middle, and tail sentinels */
        for (UINT i = 0; i < 4096; i++) buf[i] = (BYTE)((i * 29u + 7u) & 0xFFu);
        for (UINT i = 0; i < 4096; i++) buf[8u * 1024u * 1024u + i] = (BYTE)((i * 53u + 3u) & 0xFFu);
        for (UINT i = 0; i < 4096; i++) buf[kBig - 4096u + i] = (BYTE)((i * 71u + 11u) & 0xFFu);

        UINT need = 0;
        HRESULT hr = pEnc(hEnc, 0, kBig, buf, &need, NULL);
        CHECK(hr == S_OK && need == kBig, "H33-SC-09 #5: DRMEncrypt 17MiB size query hr=%#lx need=%u", (unsigned long)hr, need);

        UINT outSz = kBig;
        hr = pEnc(hEnc, 0, kBig, buf, &outSz, buf); /* in-place encrypt */
        CHECK(hr == S_OK && outSz == kBig && buf[0] != 7u, "H33-SC-09 #5: DRMEncrypt 17MiB hr=%#lx", (unsigned long)hr);

        outSz = kBig;
        hr = pDec(hDec, 0, kBig, buf, &outSz, buf); /* in-place decrypt */
        CHECK(hr == S_OK && outSz == kBig, "H33-SC-09 #5: DRMDecrypt 17MiB hr=%#lx", (unsigned long)hr);
        int ok = 1;
        for (UINT i = 0; i < 4096 && ok; i++) if (buf[i] != (BYTE)((i * 29u + 7u) & 0xFFu)) ok = 0;
        for (UINT i = 0; i < 4096 && ok; i++) if (buf[8u * 1024u * 1024u + i] != (BYTE)((i * 53u + 3u) & 0xFFu)) ok = 0;
        for (UINT i = 0; i < 4096 && ok; i++) if (buf[kBig - 4096u + i] != (BYTE)((i * 71u + 11u) & 0xFFu)) ok = 0;
        CHECK(ok, "H33-SC-09 #5: 17MiB round-trip data mismatch");

        /* Overlapping forward shift (out > in) still works */
        BYTE ov[2048 + 64];
        for (UINT i = 0; i < 2048; i++) ov[i] = (BYTE)(i ^ 0xA5u);
        UINT ovSz = 2048;
        CHECK(pEnc(hEnc, 0, 2048, ov, &ovSz, ov + 32) == S_OK && ovSz == 2048, "DRMEncrypt overlap");
        CHECK(pDec(hDec, 0, 2048, ov + 32, &ovSz, ov) == S_OK && ovSz == 2048, "DRMDecrypt overlap");
        int ov_ok = 1;
        for (UINT i = 0; i < 2048 && ov_ok; i++) if (ov[i] != (BYTE)(i ^ 0xA5u)) ov_ok = 0;
        CHECK(ov_ok, "DRM overlap round-trip matches");

        VirtualFree(buf, 0, MEM_RELEASE);
    }

    if (hEnc) pCloseH(hEnc);
    if (hDec) pCloseH(hDec);
    if (hBound) pCloseH(hBound);
    if (hErr) pCloseH(hErr);
    if (hIL) pClosePub(hIL);
    if (hRight) pClosePub(hRight);
    if (hUser) pClosePub(hUser);
    if (hPrinc) pCloseH(hPrinc);
    if (hLib) pCloseH(hLib);
    if (hEnv) pCloseEnv(hEnv);
}

/* ============================================================================
 * 5. H33-UNIFY-11: src/webservices_xml.cpp (OOM-safe xml_escape_text_into)
 * ============================================================================ */
static void test_webservices_xml_escape(void)
{
    HMODULE h = LoadLibraryA("webservices.dll");
    CHECK(h != NULL, "load webservices.dll");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_CrWr)(const void *, ULONG, WS_XML_WRITER **, WS_ERROR *);
    typedef void    (WINAPI *fn_FrWr)(WS_XML_WRITER *);
    typedef HRESULT (WINAPI *fn_SetOut)(WS_XML_WRITER *, const WS_XML_WRITER_ENCODING *, const WS_XML_WRITER_OUTPUT *, const void *, ULONG, WS_ERROR *);
    typedef HRESULT (WINAPI *fn_StEl)(WS_XML_WRITER *, const WS_XML_STRING *, const WS_XML_STRING *, const WS_XML_STRING *, WS_ERROR *);
    typedef HRESULT (WINAPI *fn_StAt)(WS_XML_WRITER *, const WS_XML_STRING *, const WS_XML_STRING *, const WS_XML_STRING *, BOOL, WS_ERROR *);
    typedef HRESULT (WINAPI *fn_WrCh)(WS_XML_WRITER *, const BYTE *, ULONG, WS_ERROR *);
    typedef HRESULT (WINAPI *fn_End)(WS_XML_WRITER *, WS_ERROR *);
    typedef HRESULT (WINAPI *fn_GetProp)(WS_XML_WRITER *, WS_XML_WRITER_PROPERTY_ID, void *, ULONG, WS_ERROR *);

    fn_CrWr    pCrWr    = (fn_CrWr)(void *)GetProcAddress(h, "WsCreateWriter");
    fn_FrWr    pFrWr    = (fn_FrWr)(void *)GetProcAddress(h, "WsFreeWriter");
    fn_SetOut  pSetOut  = (fn_SetOut)(void *)GetProcAddress(h, "WsSetOutput");
    fn_StEl    pStEl    = (fn_StEl)(void *)GetProcAddress(h, "WsWriteStartElement");
    fn_StAt    pStAt    = (fn_StAt)(void *)GetProcAddress(h, "WsWriteStartAttribute");
    fn_WrCh    pWrCh    = (fn_WrCh)(void *)GetProcAddress(h, "WsWriteCharsUtf8");
    fn_End     pEndAt   = (fn_End)(void *)GetProcAddress(h, "WsWriteEndAttribute");
    fn_End     pEndEl   = (fn_End)(void *)GetProcAddress(h, "WsWriteEndElement");
    fn_GetProp pGetProp = (fn_GetProp)(void *)GetProcAddress(h, "WsGetWriterProperty");
    CHECK(pCrWr && pFrWr && pSetOut && pStEl && pStAt && pWrCh && pEndAt && pEndEl && pGetProp, "webservices exports");
    if (!pCrWr || !pSetOut) return;

    WS_XML_WRITER *w = NULL;
    CHECK(pCrWr(NULL, 0, &w, NULL) == S_OK && w != NULL, "WsCreateWriter");
    if (!w) return;

    WS_XML_WRITER_TEXT_ENCODING enc = { { WS_XML_WRITER_ENCODING_TYPE_TEXT }, WS_CHARSET_UTF8 };
    WS_XML_WRITER_BUFFER_OUTPUT out = { { WS_XML_WRITER_OUTPUT_TYPE_BUFFER } };
    CHECK(pSetOut(w, &enc.encoding, &out.output, NULL, 0, NULL) == S_OK, "WsSetOutput");

    WS_XML_STRING el = WS_XML_STRING_VALUE("E");
    WS_XML_STRING at = WS_XML_STRING_VALUE("a");
    WS_XML_STRING ns = { 0, NULL, NULL, 0 };
    const char *aval = "x&<\"'\r\n\ty";
    const char *tval = "p&q<r>s\rt";

    CHECK(pStEl(w, NULL, &el, &ns, NULL) == S_OK, "WsWriteStartElement");
    CHECK(pStAt(w, NULL, &at, &ns, FALSE, NULL) == S_OK, "WsWriteStartAttribute");
    CHECK(pWrCh(w, (const BYTE *)aval, (ULONG)strlen(aval), NULL) == S_OK, "WsWriteCharsUtf8 attr");
    CHECK(pEndAt(w, NULL) == S_OK, "WsWriteEndAttribute");
    CHECK(pWrCh(w, (const BYTE *)tval, (ULONG)strlen(tval), NULL) == S_OK, "WsWriteCharsUtf8 text");
    CHECK(pEndEl(w, NULL) == S_OK, "WsWriteEndElement");

    WS_BYTES bytes = { 0, NULL };
    CHECK(pGetProp(w, WS_XML_WRITER_PROPERTY_BYTES, &bytes, sizeof(bytes), NULL) == S_OK && bytes.length > 0 && bytes.bytes != NULL,
          "WsGetWriterProperty(BYTES)");
    if (bytes.bytes && bytes.length > 0) {
        char *s = (char *)malloc(bytes.length + 1);
        memcpy(s, bytes.bytes, bytes.length);
        s[bytes.length] = 0;
        CHECK(strstr(s, "a=\"x&amp;&lt;&quot;'&#xD;&#xA;&#x9;y\"") != NULL, "XML attr escape mismatch: %s", s);
        CHECK(strstr(s, ">p&amp;q&lt;r&gt;s&#xD;t</E>") != NULL, "XML text escape mismatch: %s", s);
        free(s);
    }
    pFrWr(w);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);
    init_d3d_vtables();
    HRESULT cohr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(cohr), "CoInitializeEx hr=%#lx", (unsigned long)cohr);

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");

    if (ro_page) {
        test_d2d1_effect_create_unwind(ro_page);
        test_mftransform_probes(ro_page);
    }
    test_wmi_clauses_and_ns();
    test_msdrm_large_crypto();
    test_webservices_xml_escape();

    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (SUCCEEDED(cohr)) CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_H33_P1_D2E_MFT_WMI_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H33_P1_D2E_MFT_WMI_1440 OK\n");
    return 0;
}
