/*
 * Focused dual-arch regression test for Bug Hunt 73 Domain-3 Perf (Part A):
 *   - H73-PRF-01: LockUndo bounded lock-free NoStop reuse pool via DXGI & D3D9 device manager
 *                 LockDevice / UnlockDevice (>64 cycles, busy failure, saved state)
 *   - H73-PRF-02: xmllite XmlReader GetPrefix / GetLocalName / GetNamespaceUri /
 *                 GetQualifiedName / GetValue / GetBaseUri (elements, attrs, comments, errors)
 *   - H73-PRF-03: 0-spill COM Release/AddRef (StdDispatch, DXVA2/MF managers, etc.)
 *   - H73-PRF-04: Pure-canary TT_NOSP entry points (VarBstrCat, SysReAllocString, DispGetParam,
 *                 D2D1GetGradientMeshInteriorPointsFromCoonsPatch, D2D1 SVG Paint/Doc,
 *                 DmoParamInfo::GetParamInfo, NDR short/long/double_from_ndr*)
 *   - H73-PRF-06: AggCom/DmoParts::answer (dsound_fx), Transform::inner_qi & tear-offs
 *                 (mftransform), and d2d::factory_* / SVG GetFactory
 *   - H73-PRF-07: mfformat MFInitVideoFormat / MFInitVideoFormat_RGB / MFCalculateImageSize
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <xmllite.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <initguid.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef _WIN64
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", (label)); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { (void)(label); call_stmt; } while (0)
#endif

#define SLOT(o, i) ((*(void ***)(o))[i])
static const GUID IID_Bogus_H73 = { 0x73737373, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x73 } };

/* =========================================================================
 * 1. H73-PRF-02: XmlReader string getters (GetPrefix/LocalName/NamespaceUri/
 *    QualifiedName/Value/BaseUri)
 * ========================================================================= */
static void test_xmllite_getters(void)
{
    HMODULE hxml = LoadLibraryA("xmllite.dll");
    CHECK(hxml != NULL, "LoadLibraryA(xmllite.dll)");
    if (!hxml) return;
    typedef HRESULT (WINAPI *create_reader_t)(REFIID, void **, IMalloc *);
    create_reader_t pCreateXmlReader = (create_reader_t)(void *)GetProcAddress(hxml, "CreateXmlReader");
    CHECK(pCreateXmlReader != NULL, "GetProcAddress(CreateXmlReader)");
    if (!pCreateXmlReader) { FreeLibrary(hxml); return; }

    IXmlReader *r = NULL;
    HRESULT hr = pCreateXmlReader(&IID_IXmlReader, (void **)&r, NULL);
    CHECK(hr == S_OK && r != NULL, "CreateXmlReader hr=0x%08lx", (unsigned long)hr);
    if (!r) { FreeLibrary(hxml); return; }

    const char xml[] =
        "<p:root xmlns:p=\"urn:ns1\" p:a=\"v1\" b=\"v2\">hello<!--cmt--></p:root>";
    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "CreateStreamOnHGlobal");
    if (stm) {
        ULONG written = 0;
        LARGE_INTEGER zero = { { 0, 0 } };
        IStream_Write(stm, xml, (ULONG)(sizeof(xml) - 1), &written);
        IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);
        hr = IXmlReader_SetInput(r, (IUnknown *)stm);
        CHECK(hr == S_OK, "IXmlReader_SetInput hr=0x%08lx", (unsigned long)hr);

        XmlNodeType nt = XmlNodeType_None;
        hr = IXmlReader_Read(r, &nt);
        CHECK(hr == S_OK && nt == XmlNodeType_Element, "Read element hr=0x%08lx nt=%d", (unsigned long)hr, (int)nt);

        const WCHAR *s = NULL;
        UINT len = 999;
        XMM_CHECK("XmlReader::GetPrefix", hr = IXmlReader_GetPrefix(r, &s, &len));
        CHECK(hr == S_OK && len == 1 && s && wcscmp(s, L"p") == 0, "elem prefix");

        XMM_CHECK("XmlReader::GetLocalName", hr = IXmlReader_GetLocalName(r, &s, &len));
        CHECK(hr == S_OK && len == 4 && s && wcscmp(s, L"root") == 0, "elem local");

        XMM_CHECK("XmlReader::GetNamespaceUri", hr = IXmlReader_GetNamespaceUri(r, &s, &len));
        CHECK(hr == S_OK && len == 7 && s && wcscmp(s, L"urn:ns1") == 0, "elem ns");

        XMM_CHECK("XmlReader::GetQualifiedName", hr = IXmlReader_GetQualifiedName(r, &s, &len));
        CHECK(hr == S_OK && len == 6 && s && wcscmp(s, L"p:root") == 0, "elem qname");

        XMM_CHECK("XmlReader::GetBaseUri", hr = IXmlReader_GetBaseUri(r, &s, &len));
        CHECK(hr == S_OK && len == 0 && s && s[0] == 0, "elem baseuri");

        /* Check attributes (skip xmlns:p, check p:a and b) */
        int saw_pa = 0, saw_b = 0;
        for (hr = IXmlReader_MoveToFirstAttribute(r); hr == S_OK; hr = IXmlReader_MoveToNextAttribute(r)) {
            const WCHAR *qn = NULL, *pf = NULL, *ln = NULL, *ns = NULL, *val = NULL;
            UINT qn_l = 0, pf_l = 0, ln_l = 0, ns_l = 0, val_l = 0;
            XMM_CHECK("XmlReader attr QName", hr = IXmlReader_GetQualifiedName(r, &qn, &qn_l));
            CHECK(hr == S_OK && qn != NULL, "attr qname");
            XMM_CHECK("XmlReader attr Prefix", hr = IXmlReader_GetPrefix(r, &pf, &pf_l));
            XMM_CHECK("XmlReader attr LocalName", hr = IXmlReader_GetLocalName(r, &ln, &ln_l));
            XMM_CHECK("XmlReader attr NsUri", hr = IXmlReader_GetNamespaceUri(r, &ns, &ns_l));
            XMM_CHECK("XmlReader attr Value", hr = IXmlReader_GetValue(r, &val, &val_l));
            if (qn && wcscmp(qn, L"p:a") == 0) {
                saw_pa = 1;
                CHECK(pf_l == 1 && wcscmp(pf, L"p") == 0, "attr p:a prefix");
                CHECK(ln_l == 1 && wcscmp(ln, L"a") == 0, "attr p:a local");
                CHECK(ns_l == 7 && wcscmp(ns, L"urn:ns1") == 0, "attr p:a ns");
                CHECK(val_l == 2 && wcscmp(val, L"v1") == 0, "attr p:a val");
            } else if (qn && wcscmp(qn, L"b") == 0) {
                saw_b = 1;
                CHECK(pf_l == 0 && pf && pf[0] == 0, "attr b empty prefix");
                CHECK(ln_l == 1 && wcscmp(ln, L"b") == 0, "attr b local");
                CHECK(ns_l == 0 && ns && ns[0] == 0, "attr b empty ns");
                CHECK(val_l == 2 && wcscmp(val, L"v2") == 0, "attr b val");
            }
        }
        CHECK(saw_pa && saw_b, "saw both p:a and b attrs");

        /* Text node */
        hr = IXmlReader_Read(r, &nt);
        CHECK(hr == S_OK && nt == XmlNodeType_Text, "Read text nt=%d", (int)nt);
        XMM_CHECK("XmlReader text GetValue", hr = IXmlReader_GetValue(r, &s, &len));
        CHECK(hr == S_OK && len == 5 && s && wcscmp(s, L"hello") == 0, "text value");

        /* Comment node (exercises get_value_cold -> finish_pending_comment) */
        hr = IXmlReader_Read(r, &nt);
        CHECK(hr == S_OK && nt == XmlNodeType_Comment, "Read comment nt=%d", (int)nt);
        XMM_CHECK("XmlReader comment GetValue", hr = IXmlReader_GetValue(r, &s, &len));
        CHECK(hr == S_OK && len == 3 && s && wcscmp(s, L"cmt") == 0, "comment value");

        /* Bad out pointer check */
        XMM_CHECK("XmlReader bad ptr", hr = IXmlReader_GetLocalName(r, (const WCHAR **)(uintptr_t)0x10, &len));
        CHECK(hr == E_POINTER, "bad ptr hr=0x%08lx", (unsigned long)hr);

        IStream_Release(stm);
    }
    IXmlReader_Release(r);
    FreeLibrary(hxml);
}

/* =========================================================================
 * 2. H73-PRF-04: oleaut32 VarBstrCat, SysReAllocString, DispGetParam
 * ========================================================================= */
static void test_oleaut32_nosp(void)
{
    BSTR a = SysAllocString(L"Hello ");
    BSTR b = SysAllocString(L"World");
    BSTR cat = NULL;
    HRESULT hr = E_FAIL;

    XMM_CHECK("VarBstrCat", hr = VarBstrCat(a, b, &cat));
    CHECK(hr == S_OK && cat != NULL && wcscmp(cat, L"Hello World") == 0, "VarBstrCat hr=0x%08lx", (unsigned long)hr);
    if (cat) SysFreeString(cat);

    cat = NULL;
    XMM_CHECK("VarBstrCat NULL+b", hr = VarBstrCat(NULL, b, &cat));
    CHECK(hr == S_OK && cat != NULL && wcscmp(cat, L"World") == 0, "VarBstrCat(NULL,b)");
    if (cat) SysFreeString(cat);

    XMM_CHECK("VarBstrCat bad out", hr = VarBstrCat(a, b, NULL));
    CHECK(hr == E_INVALIDARG, "VarBstrCat(NULL out) hr=0x%08lx", (unsigned long)hr);

    INT ok = 0;
    XMM_CHECK("SysReAllocString grow", ok = SysReAllocString(&a, L"ExpandedString12345"));
    CHECK(ok == TRUE && a != NULL && wcscmp(a, L"ExpandedString12345") == 0, "SysReAllocString grow");
    XMM_CHECK("SysReAllocString NULL", ok = SysReAllocString(&a, NULL));
    CHECK(ok == TRUE && a == NULL, "SysReAllocString NULL");

    SysFreeString(b);

    /* DispGetParam: positional + named + type conversion + missing */
    VARIANT args[2];
    VariantInit(&args[0]);
    VariantInit(&args[1]);
    args[0].vt = VT_I4; args[0].lVal = 42;            /* pos 1 (reverse order) */
    args[1].vt = VT_BSTR; args[1].bstrVal = SysAllocString(L"123"); /* pos 0 */
    DISPPARAMS dp;
    dp.rgvarg = args;
    dp.rgdispidNamedArgs = NULL;
    dp.cArgs = 2;
    dp.cNamedArgs = 0;

    VARIANT out;
    VariantInit(&out);
    UINT argerr = 99;
    XMM_CHECK("DispGetParam pos0->I4", hr = DispGetParam(&dp, 0, VT_I4, &out, &argerr));
    CHECK(hr == S_OK && out.vt == VT_I4 && out.lVal == 123, "DispGetParam pos0 hr=0x%08lx val=%ld", (unsigned long)hr, (long)out.lVal);
    VariantClear(&out);

    XMM_CHECK("DispGetParam pos1->I4", hr = DispGetParam(&dp, 1, VT_I4, &out, &argerr));
    CHECK(hr == S_OK && out.vt == VT_I4 && out.lVal == 42, "DispGetParam pos1");
    VariantClear(&out);

    XMM_CHECK("DispGetParam missing", hr = DispGetParam(&dp, 5, VT_I4, &out, &argerr));
    CHECK(hr == DISP_E_PARAMNOTFOUND, "DispGetParam missing hr=0x%08lx", (unsigned long)hr);

    DISPID named = 7;
    dp.rgdispidNamedArgs = &named;
    dp.cNamedArgs = 1;
    XMM_CHECK("DispGetParam named", hr = DispGetParam(&dp, 7, VT_I4, &out, &argerr));
    CHECK(hr == S_OK && out.vt == VT_I4 && out.lVal == 42, "DispGetParam named");
    VariantClear(&out);

    VariantClear(&args[1]);
}

/* =========================================================================
 * 3. H73-PRF-04 & H73-PRF-06: D2D1 CoonsPatch & SVG GetFactory/Paint/Doc
 * ========================================================================= */
static const GUID kIID_ID3D11Device_h73  = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID kIID_ID3D11Device1_h73 = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID kIID_IDXGIDevice_h73   = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID kIID_ID3D11DevCtx1_h73 = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID kIID_ID2D1Factory7_h73 = { 0xbdc2bdd3, 0xb96c, 0x4de6, { 0xbd, 0xf7, 0x99, 0xd4, 0x74, 0x54, 0x54, 0xde } };
static const GUID kIID_ID2D1SvgDoc_h73   = { 0x86b88e4d, 0xafa4, 0x4d7b, { 0x88, 0xe4, 0x68, 0xa5, 0x1c, 0x4a, 0x0a, 0xec } };

typedef struct { void **vtbl; LONG refs; int kind; } MockD3D73;
static void *g_m73_dev_vt[52];
static void *g_m73_ctx_vt[136];
static void *g_m73_res_vt[16];

static MockD3D73 *m73_new(void **vt, int kind)
{
    MockD3D73 *o = (MockD3D73 *)calloc(1, sizeof(*o));
    o->vtbl = vt; o->refs = 1; o->kind = kind;
    return o;
}
static ULONG WINAPI m73_addref(MockD3D73 *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI m73_release(MockD3D73 *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return (ULONG)r;
}
static HRESULT WINAPI m73_qi(MockD3D73 *o, REFIID iid, void **out)
{
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown)) { m73_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (IsEqualIID(iid, &kIID_ID3D11Device_h73) || IsEqualIID(iid, &kIID_ID3D11Device1_h73) || IsEqualIID(iid, &kIID_IDXGIDevice_h73))) {
        m73_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && IsEqualIID(iid, &kIID_ID3D11DevCtx1_h73)) { m73_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}
static void WINAPI m73_noop(void) {}
static HRESULT WINAPI m73_ok(void) { return S_OK; }
static UINT WINAPI m73_fl(MockD3D73 *d) { (void)d; return 0xb000; }
static void WINAPI m73_imm_ctx(MockD3D73 *d, void **out) { (void)d; *out = m73_new(g_m73_ctx_vt, 2); }

static void test_d2d1_coons_and_svg(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll)");
    if (!hd2d) return;

    /* 3a. Coons patch interior points (H73-PRF-04) */
    typedef void (WINAPI *coons_t)(
        const D2D1_POINT_2F *, const D2D1_POINT_2F *, const D2D1_POINT_2F *, const D2D1_POINT_2F *,
        const D2D1_POINT_2F *, const D2D1_POINT_2F *, const D2D1_POINT_2F *, const D2D1_POINT_2F *,
        const D2D1_POINT_2F *, const D2D1_POINT_2F *, const D2D1_POINT_2F *, const D2D1_POINT_2F *,
        D2D1_POINT_2F *, D2D1_POINT_2F *, D2D1_POINT_2F *, D2D1_POINT_2F *);
    coons_t pCoons = (coons_t)(void *)GetProcAddress(hd2d, "D2D1GetGradientMeshInteriorPointsFromCoonsPatch");
    CHECK(pCoons != NULL, "GetProcAddress(D2D1GetGradientMeshInteriorPointsFromCoonsPatch)");
    if (pCoons) {
        /* Unit square [0,3]x[0,3]: interior points must be (1,1), (2,1), (1,2), (2,2) */
        D2D1_POINT_2F p[12] = {
            {0,0}, {1,0}, {2,0}, {3,0},
            {3,1}, {3,2}, {3,3},
            {2,3}, {1,3}, {0,3},
            {0,2}, {0,1}
        };
        D2D1_POINT_2F t11 = {0,0}, t12 = {0,0}, t21 = {0,0}, t22 = {0,0};
        XMM_CHECK("CoonsPatch", pCoons(&p[0], &p[1], &p[2], &p[3], &p[4], &p[5],
                                       &p[6], &p[7], &p[8], &p[9], &p[10], &p[11],
                                       &t11, &t12, &t21, &t22));
        CHECK(fabsf(t11.x - 1.f) < 1e-4f && fabsf(t11.y - 1.f) < 1e-4f, "t11=(%.2f,%.2f)", t11.x, t11.y);
        CHECK(fabsf(t12.x - 2.f) < 1e-4f && fabsf(t12.y - 1.f) < 1e-4f, "t12=(%.2f,%.2f)", t12.x, t12.y);
        CHECK(fabsf(t21.x - 1.f) < 1e-4f && fabsf(t21.y - 2.f) < 1e-4f, "t21=(%.2f,%.2f)", t21.x, t21.y);
        CHECK(fabsf(t22.x - 2.f) < 1e-4f && fabsf(t22.y - 2.f) < 1e-4f, "t22=(%.2f,%.2f)", t22.x, t22.y);
    }

    /* 3b. SVG Doc / Elem / Paint GetFactory + Paint Set/GetColor + Doc QI & GetViewportSize */
    for (int i = 0; i < 16; i++) g_m73_res_vt[i] = (void *)m73_noop;
    for (int i = 0; i < 52; i++) g_m73_dev_vt[i] = (void *)m73_ok;
    for (int i = 0; i < 136; i++) g_m73_ctx_vt[i] = (void *)m73_noop;
    g_m73_res_vt[0] = (void *)m73_qi; g_m73_res_vt[1] = (void *)m73_addref; g_m73_res_vt[2] = (void *)m73_release;
    g_m73_dev_vt[0] = (void *)m73_qi; g_m73_dev_vt[1] = (void *)m73_addref; g_m73_dev_vt[2] = (void *)m73_release;
    g_m73_dev_vt[37] = (void *)m73_fl; g_m73_dev_vt[40] = (void *)m73_imm_ctx;
    g_m73_ctx_vt[0] = (void *)m73_qi; g_m73_ctx_vt[1] = (void *)m73_addref; g_m73_ctx_vt[2] = (void *)m73_release;

    typedef HRESULT (WINAPI *d2d_create_fac_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_create_fac_t pCreateFac = (d2d_create_fac_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreateFac != NULL, "GetProcAddress(D2D1CreateFactory)");
    if (pCreateFac) {
        ID2D1Factory1 *fac = NULL;
        HRESULT hr = pCreateFac(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory7_h73, NULL, (void **)&fac);
        CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory7 hr=0x%08lx", (unsigned long)hr);
        if (fac) {
            MockD3D73 *mdev = m73_new(g_m73_dev_vt, 1);
            ID2D1Device *d2dev = NULL;
            hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &d2dev);
            CHECK(hr == S_OK && d2dev != NULL, "CreateDevice hr=0x%08lx", (unsigned long)hr);
            if (d2dev) {
                ID2D1DeviceContext *dc = NULL;
                hr = ID2D1Device_CreateDeviceContext(d2dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
                CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=0x%08lx", (unsigned long)hr);
                if (dc) {
                    typedef HRESULT (WINAPI *create_svg_t)(void *, IStream *, D2D1_SIZE_F, void **);
                    typedef void (WINAPI *get_fac_t)(void *, ID2D1Factory **);
                    typedef D2D1_SIZE_F *(WINAPI *get_vp_t)(void *, D2D1_SIZE_F *);
                    typedef void (WINAPI *get_root_t)(void *, void **);
                    typedef HRESULT (WINAPI *create_paint_t)(void *, UINT32, const D2D1_COLOR_F *, const WCHAR *, void **);
                    typedef HRESULT (WINAPI *set_color_t)(void *, const D2D1_COLOR_F *);
                    typedef void (WINAPI *get_color_t)(void *, D2D1_COLOR_F *);

                    const int dc6_base = (int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *));
                    void *doc = NULL;
                    D2D1_SIZE_F vp = { 320.0f, 240.0f };
                    hr = ((create_svg_t)SLOT(dc, dc6_base + 23))(dc, NULL, vp, &doc);
                    CHECK(hr == S_OK && doc != NULL, "CreateSvgDocument hr=0x%08lx", (unsigned long)hr);
                    if (doc) {
                        /* Doc::QueryInterface (H73-PRF-04) */
                        void *doc2 = NULL;
                        XMM_CHECK("SvgDoc::QI", hr = IUnknown_QueryInterface((IUnknown *)doc, &kIID_ID2D1SvgDoc_h73, &doc2));
                        CHECK(hr == S_OK && doc2 == doc, "SvgDoc QI");
                        if (doc2) IUnknown_Release((IUnknown *)doc2);

                        /* Doc::GetFactory (H73-PRF-06) */
                        ID2D1Factory *f1 = NULL;
                        XMM_CHECK("SvgDoc::GetFactory", ((get_fac_t)SLOT(doc, 3))(doc, &f1));
                        CHECK(f1 != NULL, "SvgDoc::GetFactory non-null");
                        if (f1) IUnknown_Release((IUnknown *)f1);

                        /* Doc::GetViewportSize (H73-PRF-04) */
                        D2D1_SIZE_F got_vp = { 0, 0 };
                        XMM_CHECK("SvgDoc::GetViewportSize", ((get_vp_t)SLOT(doc, 5))(doc, &got_vp));
                        CHECK(fabsf(got_vp.width - 320.0f) < 1e-3f && fabsf(got_vp.height - 240.0f) < 1e-3f,
                              "SvgDoc vp=(%.1f,%.1f)", got_vp.width, got_vp.height);

                        /* Elem::GetFactory (H73-PRF-06) */
                        void *root = NULL;
                        ((get_root_t)SLOT(doc, 7))(doc, &root);
                        CHECK(root != NULL, "SvgDoc::GetRoot");
                        if (root) {
                            ID2D1Factory *f2 = NULL;
                            XMM_CHECK("SvgElem::GetFactory", ((get_fac_t)SLOT(root, 3))(root, &f2));
                            CHECK(f2 != NULL, "SvgElem::GetFactory non-null");
                            if (f2) IUnknown_Release((IUnknown *)f2);
                            IUnknown_Release((IUnknown *)root);
                        }

                        /* Paint::GetFactory (H73-PRF-06), SetColor, GetColor (H73-PRF-04) */
                        void *paint = NULL;
                        D2D1_COLOR_F c0 = { 0.25f, 0.5f, 0.75f, 1.0f };
                        hr = ((create_paint_t)SLOT(doc, 11))(doc, 2 /* COLOR */, &c0, NULL, &paint);
                        CHECK(hr == S_OK && paint != NULL, "CreatePaint hr=0x%08lx", (unsigned long)hr);
                        if (paint) {
                            ID2D1Factory *f3 = NULL;
                            XMM_CHECK("SvgPaint::GetFactory", ((get_fac_t)SLOT(paint, 3))(paint, &f3));
                            CHECK(f3 != NULL, "SvgPaint::GetFactory non-null");
                            if (f3) IUnknown_Release((IUnknown *)f3);

                            D2D1_COLOR_F c1 = { 0.1f, 0.2f, 0.3f, 0.4f }, cg = { 0, 0, 0, 0 };
                            XMM_CHECK("SvgPaint::SetColor", hr = ((set_color_t)SLOT(paint, 8))(paint, &c1));
                            CHECK(hr == S_OK, "SvgPaint::SetColor hr=0x%08lx", (unsigned long)hr);
                            XMM_CHECK("SvgPaint::GetColor", ((get_color_t)SLOT(paint, 9))(paint, &cg));
                            CHECK(fabsf(cg.r - 0.1f) < 1e-4f && fabsf(cg.a - 0.4f) < 1e-4f, "SvgPaint color");
                            IUnknown_Release((IUnknown *)paint);
                        }
                        IUnknown_Release((IUnknown *)doc);
                    }
                    IUnknown_Release((IUnknown *)dc);
                }
                IUnknown_Release((IUnknown *)d2dev);
            }
            m73_release(mdev);
            IUnknown_Release((IUnknown *)fac);
        }
    }
    FreeLibrary(hd2d);
}

/* =========================================================================
 * 4. H73-PRF-06 & H73-PRF-04: dsound_fx AggCom QI & DmoParamInfo::GetParamInfo
 * ========================================================================= */
static const GUID kCLSID_DSFX_Chorus   = { 0xefe6629c, 0x81f7, 0x4281, { 0xbd, 0x91, 0xc9, 0xd6, 0x04, 0xa9, 0x5a, 0xf6 } };
static const GUID kCLSID_DSFX_I3DL2    = { 0xef985e71, 0xd5c7, 0x42d4, { 0xba, 0x4d, 0x2d, 0x07, 0x3e, 0x2e, 0x96, 0xf4 } };
static const GUID kIID_IMediaObject    = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97, 0xc5, 0xec, 0x79, 0x8e, 0x59, 0xbc, 0xf4 } };
static const GUID kIID_IMediaParamInfo = { 0x6d6cbb60, 0xa223, 0x44aa, { 0x84, 0x2f, 0xa2, 0xf0, 0x67, 0x50, 0xbe, 0x6d } };
static const GUID kIID_DSFX_Chorus     = { 0x880842e3, 0x145f, 0x43e6, { 0xa9, 0x34, 0xa7, 0x18, 0x06, 0xe5, 0x05, 0x47 } };
static const GUID kIID_DSFX_I3DL2      = { 0x4b166a6a, 0x0d66, 0x43f3, { 0x80, 0xe3, 0xee, 0x62, 0x80, 0xde, 0xe1, 0xa4 } };

typedef struct {
    DWORD mpType;
    DWORD mopCaps;
    float mpdMinValue;
    float mpdMaxValue;
    float mpdNeutralValue;
    WCHAR szUnitText[32];
    WCHAR szLabel[32];
} MP_PARAMINFO_T;

static void test_dsound_fx_qi_and_paraminfo(void)
{
    const GUID *clsids[2] = { &kCLSID_DSFX_Chorus, &kCLSID_DSFX_I3DL2 };
    const GUID *iids[2] = { &kIID_DSFX_Chorus, &kIID_DSFX_I3DL2 };
    for (int k = 0; k < 2; k++) {
        IUnknown *obj = NULL;
        HRESULT hr = CoCreateInstance(clsids[k], NULL, CLSCTX_INPROC_SERVER, iids[k], (void **)&obj);
        CHECK(hr == S_OK && obj != NULL, "CoCreateInstance(DSFX %d) hr=0x%08lx", k, (unsigned long)hr);
        if (!obj) continue;

        IUnknown *mo = NULL, *mpi = NULL, *unk = NULL;
        void *bad = (void *)0x1;
        XMM_CHECK("DSFX QI IMediaObject", hr = IUnknown_QueryInterface(obj, &kIID_IMediaObject, (void **)&mo));
        CHECK(hr == S_OK && mo != NULL, "DSFX %d QI IMediaObject hr=0x%08lx", k, (unsigned long)hr);

        XMM_CHECK("DSFX QI IMediaParamInfo", hr = IUnknown_QueryInterface(obj, &kIID_IMediaParamInfo, (void **)&mpi));
        CHECK(hr == S_OK && mpi != NULL, "DSFX %d QI IMediaParamInfo hr=0x%08lx", k, (unsigned long)hr);

        XMM_CHECK("DSFX QI IUnknown", hr = IUnknown_QueryInterface(obj, &IID_IUnknown, (void **)&unk));
        CHECK(hr == S_OK && unk != NULL, "DSFX %d QI IUnknown", k);

        XMM_CHECK("DSFX QI bogus", hr = IUnknown_QueryInterface(obj, &IID_Bogus_H73, &bad));
        CHECK(hr == E_NOINTERFACE && bad == NULL, "DSFX %d QI bogus", k);

        if (unk) {
            IUnknown *fx2 = NULL;
            XMM_CHECK("DSFX InnerUnk QI", hr = IUnknown_QueryInterface(unk, iids[k], (void **)&fx2));
            CHECK(hr == S_OK && fx2 != NULL, "DSFX %d InnerUnk QI", k);
            if (fx2) IUnknown_Release(fx2);
            IUnknown_Release(unk);
        }
        if (mpi) {
            typedef HRESULT (WINAPI *get_param_info_t)(void *, DWORD, MP_PARAMINFO_T *);
            MP_PARAMINFO_T pi;
            memset(&pi, 0, sizeof(pi));
            /* IMediaParamInfo: 0=QI, 1=AddRef, 2=Release, 3=GetParamCount, 4=GetParamInfo */
            XMM_CHECK("DmoParamInfo::GetParamInfo", hr = ((get_param_info_t)SLOT(mpi, 4))(mpi, 0, &pi));
            CHECK(hr == S_OK && pi.szLabel[0] != 0, "DSFX %d GetParamInfo(0) hr=0x%08lx", k, (unsigned long)hr);
            XMM_CHECK("DmoParamInfo::GetParamInfo OOB", hr = ((get_param_info_t)SLOT(mpi, 4))(mpi, 999, &pi));
            CHECK(hr == E_INVALIDARG, "DSFX %d GetParamInfo(999) hr=0x%08lx", k, (unsigned long)hr);
            IUnknown_Release(mpi);
        }
        if (mo) IUnknown_Release(mo);
        IUnknown_Release(obj);
    }
}

/* =========================================================================
 * 5. H73-PRF-06: mftransform Transform::inner_qi & tear-offs
 * ========================================================================= */
static const GUID kCLSID_ResamplerMFT = { 0xf447b69e, 0x1884, 0x4a7e, { 0x80, 0x55, 0x34, 0x6f, 0x74, 0xd6, 0xed, 0xb3 } };
static const GUID kCLSID_ResizerDMO   = { 0x1ea1ea14, 0x48f4, 0x4054, { 0xad, 0x1a, 0xe8, 0xae, 0xe1, 0x0a, 0xc8, 0x05 } };
static const GUID kIID_IMFTransform   = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };
static const GUID kIID_IPropertyStore = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };
static const GUID kIID_IWMResizerProp = { 0x57665d4c, 0x0414, 0x4faa, { 0x90, 0x5b, 0x10, 0xe5, 0x46, 0xf8, 0x1c, 0x33 } };

static void test_mftransform_qi(void)
{
    IUnknown *mft = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ResamplerMFT, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, (void **)&mft);
    CHECK(hr == S_OK && mft != NULL, "CoCreateInstance(ResamplerMFT) hr=0x%08lx", (unsigned long)hr);
    if (mft) {
        IUnknown *dmo = NULL, *ps = NULL, *back = NULL;
        void *bad = (void *)0x1;
        XMM_CHECK("MFT QI DMO", hr = IUnknown_QueryInterface(mft, &kIID_IMediaObject, (void **)&dmo));
        CHECK(hr == S_OK && dmo != NULL, "MFT QI DMO hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("MFT QI PropStore", hr = IUnknown_QueryInterface(mft, &kIID_IPropertyStore, (void **)&ps));
        CHECK(hr == S_OK && ps != NULL, "MFT QI PropStore hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("MFT QI bogus", hr = IUnknown_QueryInterface(mft, &IID_Bogus_H73, &bad));
        CHECK(hr == E_NOINTERFACE && bad == NULL, "MFT QI bogus");

        if (dmo) {
            XMM_CHECK("DmoTearOff QI MFT", hr = IUnknown_QueryInterface(dmo, &kIID_IMFTransform, (void **)&back));
            CHECK(hr == S_OK && back == mft, "DmoTearOff QI MFT");
            if (back) IUnknown_Release(back);
            IUnknown_Release(dmo);
        }
        if (ps) {
            back = NULL;
            XMM_CHECK("PropStoreTearOff QI MFT", hr = IUnknown_QueryInterface(ps, &kIID_IMFTransform, (void **)&back));
            CHECK(hr == S_OK && back == mft, "PropStoreTearOff QI MFT");
            if (back) IUnknown_Release(back);
            IUnknown_Release(ps);
        }
        IUnknown_Release(mft);
    }

    IUnknown *res = NULL;
    hr = CoCreateInstance(&kCLSID_ResizerDMO, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, (void **)&res);
    CHECK(hr == S_OK && res != NULL, "CoCreateInstance(ResizerDMO) hr=0x%08lx", (unsigned long)hr);
    if (res) {
        IUnknown *rp = NULL, *back = NULL;
        XMM_CHECK("Resizer QI ResizerProps", hr = IUnknown_QueryInterface(res, &kIID_IWMResizerProp, (void **)&rp));
        CHECK(hr == S_OK && rp != NULL, "Resizer QI ResizerProps hr=0x%08lx", (unsigned long)hr);
        if (rp) {
            XMM_CHECK("ResizerPropsTearOff QI MFT", hr = IUnknown_QueryInterface(rp, &kIID_IMFTransform, (void **)&back));
            CHECK(hr == S_OK && back == res, "ResizerPropsTearOff QI MFT");
            if (back) IUnknown_Release(back);
            IUnknown_Release(rp);
        }
        IUnknown_Release(res);
    }
}

/* =========================================================================
 * 6. H73-PRF-07: mfformat MFInitVideoFormat / MFInitVideoFormat_RGB / MFCalculateImageSize
 * ========================================================================= */
static const GUID kMFVideoFormat_NV12 = { 0x3231564e, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

static void test_mfformat_nosp(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibraryA(mfplat.dll)");
    if (!hmf) return;

    typedef HRESULT (WINAPI *init_vf_t)(void *, DWORD);
    typedef HRESULT (WINAPI *init_vf_rgb_t)(void *, DWORD, DWORD, DWORD);
    typedef HRESULT (WINAPI *calc_img_t)(const GUID *, UINT32, UINT32, UINT32 *);
    init_vf_t pInitVF = (init_vf_t)(void *)GetProcAddress(hmf, "MFInitVideoFormat");
    init_vf_rgb_t pInitVFRGB = (init_vf_rgb_t)(void *)GetProcAddress(hmf, "MFInitVideoFormat_RGB");
    calc_img_t pCalcImg = (calc_img_t)(void *)GetProcAddress(hmf, "MFCalculateImageSize");
    CHECK(pInitVF && pInitVFRGB && pCalcImg, "mfplat format exports");
    if (pInitVF && pInitVFRGB && pCalcImg) {
        BYTE vf[512];
        memset(vf, 0xAA, sizeof(vf));
        HRESULT hr = E_FAIL;
        XMM_CHECK("MFInitVideoFormat", hr = pInitVF(vf, 4 /* MFStdVideoFormat_ATSC_HD1080i */));
        CHECK(hr == S_OK && *(DWORD *)vf >= 160, "MFInitVideoFormat hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)*(DWORD *)vf);
        XMM_CHECK("MFInitVideoFormat bad", hr = pInitVF(vf, 99));
        CHECK(hr == E_INVALIDARG, "MFInitVideoFormat(99) hr=0x%08lx", (unsigned long)hr);

        memset(vf, 0xBB, sizeof(vf));
        XMM_CHECK("MFInitVideoFormat_RGB", hr = pInitVFRGB(vf, 128, 64, 21 /* D3DFMT_A8R8G8B8 */));
        CHECK(hr == S_OK && *(DWORD *)vf >= 160, "MFInitVideoFormat_RGB hr=0x%08lx", (unsigned long)hr);

        UINT32 sz = 0;
        XMM_CHECK("MFCalculateImageSize", hr = pCalcImg(&kMFVideoFormat_NV12, 640, 480, &sz));
        CHECK(hr == S_OK && sz == 640u * 480u * 3u / 2u, "MFCalculateImageSize NV12 hr=0x%08lx sz=%u", (unsigned long)hr, (unsigned)sz);
    }
    FreeLibrary(hmf);
}

/* =========================================================================
 * 7. H73-PRF-04: rpcrt4 NDR scalar decoders
 * ========================================================================= */
typedef struct {
    void *Handle;
    unsigned long DataRepresentation;
    void *Buffer;
    unsigned int BufferLength;
    unsigned int ProcNum;
    void *TransferSyntax;
    void *RpcInterfaceInformation;
    void *ReservedForRuntime;
    void *ManagerEpv;
    void *ImportContext;
    unsigned long RpcFlags;
} RPC_MESSAGE_T;

static void test_rpcrt4_ndr_scalars(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibraryA(rpcrt4.dll)");
    if (!hrpc) return;

    typedef void (WINAPI *short_ndr_t)(RPC_MESSAGE_T *, unsigned short *);
    typedef void (WINAPI *double_ndr_t)(RPC_MESSAGE_T *, void *);
    typedef void (WINAPI *short_tmp_t)(unsigned char **, unsigned short *, ULONG);
    typedef void (WINAPI *long_tmp_t)(unsigned char **, ULONG *, ULONG);

    short_ndr_t pShort = (short_ndr_t)(void *)GetProcAddress(hrpc, "short_from_ndr");
    double_ndr_t pDouble = (double_ndr_t)(void *)GetProcAddress(hrpc, "double_from_ndr");
    short_tmp_t pShortTmp = (short_tmp_t)(void *)GetProcAddress(hrpc, "short_from_ndr_temp");
    long_tmp_t pLongTmp = (long_tmp_t)(void *)GetProcAddress(hrpc, "long_from_ndr_temp");
    CHECK(pShort && pDouble && pShortTmp && pLongTmp, "rpcrt4 NDR exports");
    if (pShort && pDouble && pShortTmp && pLongTmp) {
        __attribute__((aligned(16))) unsigned char buf[32];
        memset(buf, 0, sizeof(buf));
        unsigned short sv = 0x1234;
        double dv = 3.141592653589793;
        ULONG lv = 0xDEADBEEFu;
        memcpy(buf + 2, &sv, 2);
        memcpy(buf + 8, &dv, 8);
        memcpy(buf + 16, &lv, 4);

        RPC_MESSAGE_T msg;
        memset(&msg, 0, sizeof(msg));
        msg.Buffer = buf + 1; /* misaligned by 1 -> aligns to +2 */
        unsigned short out_s = 0;
        XMM_CHECK("short_from_ndr", pShort(&msg, &out_s));
        CHECK(out_s == 0x1234 && msg.Buffer == buf + 4, "short_from_ndr val=0x%x off=%td", out_s, (unsigned char *)msg.Buffer - buf);

        double out_d = 0.0;
        XMM_CHECK("double_from_ndr", pDouble(&msg, &out_d));
        CHECK(fabs(out_d - dv) < 1e-12 && msg.Buffer == buf + 16, "double_from_ndr val=%.6f off=%td", out_d, (unsigned char *)msg.Buffer - buf);

        unsigned char *p = buf + 2;
        out_s = 0;
        XMM_CHECK("short_from_ndr_temp", pShortTmp(&p, &out_s, 0));
        CHECK(out_s == 0x1234 && p == buf + 4, "short_from_ndr_temp");

        p = buf + 16;
        ULONG out_l = 0;
        XMM_CHECK("long_from_ndr_temp", pLongTmp(&p, &out_l, 0));
        CHECK(out_l == 0xDEADBEEFu && p == buf + 20, "long_from_ndr_temp");
    }
    FreeLibrary(hrpc);
}

/* =========================================================================
 * 8. H73-PRF-01: VideoDeviceHandles LockUndo pool reuse (>64 cycles, DXGI + D3D9)
 * ========================================================================= */
static const GUID kIID_IDirect3DDevice9_h73 = { 0xd0223b96, 0xbf7a, 0x43fd, { 0x92, 0xbd, 0xa4, 0x3b, 0x0d, 0x82, 0xb9, 0xeb } };

typedef struct { void **vtbl; LONG refs; int accept_d3d9; } MockVidDev;
static void *g_mv_vt[8];
static HRESULT WINAPI mv_qi(MockVidDev *o, REFIID iid, void **out)
{
    *out = NULL;
    if (IsEqualIID(iid, &IID_IUnknown) ||
        (!o->accept_d3d9 && IsEqualIID(iid, &kIID_ID3D11Device_h73)) ||
        (o->accept_d3d9 && IsEqualIID(iid, &kIID_IDirect3DDevice9_h73))) {
        InterlockedIncrement(&o->refs);
        *out = o;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mv_addref(MockVidDev *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI mv_release(MockVidDev *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return (ULONG)r;
}

static void test_video_device_handles_pool(void)
{
    for (int i = 0; i < 8; i++) g_mv_vt[i] = (void *)m73_ok;
    g_mv_vt[0] = (void *)mv_qi; g_mv_vt[1] = (void *)mv_addref; g_mv_vt[2] = (void *)mv_release;

    /* 8a. DXGI device manager (MFCreateDXGIDeviceManager) */
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *create_dxgi_mgr_t)(UINT *, void **);
        typedef HRESULT (WINAPI *reset_dev_t)(void *, IUnknown *, UINT);
        typedef HRESULT (WINAPI *open_h_t)(void *, HANDLE *);
        typedef HRESULT (WINAPI *close_h_t)(void *, HANDLE);
        typedef HRESULT (WINAPI *lock_dxgi_t)(void *, HANDLE, REFIID, void **, BOOL);
        typedef HRESULT (WINAPI *unlock_dxgi_t)(void *, HANDLE, BOOL);

        create_dxgi_mgr_t pCreate = (create_dxgi_mgr_t)(void *)GetProcAddress(hmf, "MFCreateDXGIDeviceManager");
        CHECK(pCreate != NULL, "GetProcAddress(MFCreateDXGIDeviceManager)");
        if (pCreate) {
            UINT tok = 0;
            void *mgr = NULL;
            HRESULT hr = pCreate(&tok, &mgr);
            CHECK(hr == S_OK && mgr != NULL, "MFCreateDXGIDeviceManager hr=0x%08lx", (unsigned long)hr);
            if (mgr) {
                MockVidDev *dev = (MockVidDev *)calloc(1, sizeof(*dev));
                dev->vtbl = g_mv_vt; dev->refs = 1; dev->accept_d3d9 = 0;
                /* IMFDXGIDeviceManager: 3=CloseDeviceHandle, 4=GetVideoService, 5=LockDevice,
                   6=OpenDeviceHandle, 7=ResetDevice, 8=TestDevice, 9=UnlockDevice */
                hr = ((reset_dev_t)SLOT(mgr, 7))(mgr, (IUnknown *)dev, tok);
                CHECK(hr == S_OK, "DXGI ResetDevice hr=0x%08lx", (unsigned long)hr);
                HANDLE h = NULL;
                hr = ((open_h_t)SLOT(mgr, 6))(mgr, &h);
                CHECK(hr == S_OK && h != NULL, "DXGI OpenDeviceHandle hr=0x%08lx", (unsigned long)hr);
                if (h) {
                    /* Exercise > 64 LockDevice/UnlockDevice cycles to stress LockUndo pool reuse */
                    for (int i = 0; i < 150; i++) {
                        void *d = NULL;
                        hr = ((lock_dxgi_t)SLOT(mgr, 5))(mgr, h, &kIID_ID3D11Device_h73, &d, FALSE);
                        if (hr != S_OK || d != dev) {
                            CHECK(0, "DXGI LockDevice iter %d hr=0x%08lx", i, (unsigned long)hr);
                            break;
                        }
                        IUnknown_Release((IUnknown *)d);
                        hr = ((unlock_dxgi_t)SLOT(mgr, 9))(mgr, h, FALSE);
                        if (hr != S_OK) {
                            CHECK(0, "DXGI UnlockDevice iter %d hr=0x%08lx", i, (unsigned long)hr);
                            break;
                        }
                    }
                    CHECK(dev->refs == 2, "DXGI dev refs after 150 cycles = %ld (expected 2)", (long)dev->refs);
                    /* QI failure rollback path (recycles LockUndo & unlocks cleanly) */
                    void *bad = NULL;
                    hr = ((lock_dxgi_t)SLOT(mgr, 5))(mgr, h, &IID_Bogus_H73, &bad, FALSE);
                    CHECK(hr == E_NOINTERFACE && bad == NULL, "DXGI LockDevice QI fail hr=0x%08lx", (unsigned long)hr);
                    /* Must still be unlocked after QI rollback */
                    void *d = NULL;
                    hr = ((lock_dxgi_t)SLOT(mgr, 5))(mgr, h, &kIID_ID3D11Device_h73, &d, FALSE);
                    CHECK(hr == S_OK && d == dev, "DXGI LockDevice after QI rollback hr=0x%08lx", (unsigned long)hr);
                    if (d) IUnknown_Release((IUnknown *)d);
                    ((unlock_dxgi_t)SLOT(mgr, 9))(mgr, h, FALSE);
                    ((close_h_t)SLOT(mgr, 3))(mgr, h);
                }
                IUnknown_Release((IUnknown *)mgr);
                CHECK(dev->refs == 1, "DXGI dev refs after mgr release = %ld", (long)dev->refs);
                mv_release(dev);
            }
        }
        FreeLibrary(hmf);
    }

    /* 8b. D3D9 device manager (DXVA2CreateDirect3DDeviceManager9) — per-handle lock + busy + DeviceManager9::QI */
    HMODULE hdx = LoadLibraryA("dxva2.dll");
    if (hdx) {
        typedef HRESULT (WINAPI *create_dm9_t)(UINT *, void **);
        typedef HRESULT (WINAPI *reset_dev9_t)(void *, void *, UINT);
        typedef HRESULT (WINAPI *open_h9_t)(void *, HANDLE *);
        typedef HRESULT (WINAPI *close_h9_t)(void *, HANDLE);
        typedef HRESULT (WINAPI *lock_d9_t)(void *, HANDLE, void **, BOOL);
        typedef HRESULT (WINAPI *unlock_d9_t)(void *, HANDLE, BOOL);

        create_dm9_t pCreate9 = (create_dm9_t)(void *)GetProcAddress(hdx, "DXVA2CreateDirect3DDeviceManager9");
        CHECK(pCreate9 != NULL, "GetProcAddress(DXVA2CreateDirect3DDeviceManager9)");
        if (pCreate9) {
            UINT tok = 0;
            void *mgr = NULL;
            HRESULT hr = pCreate9(&tok, &mgr);
            CHECK(hr == S_OK && mgr != NULL, "DXVA2CreateDirect3DDeviceManager9 hr=0x%08lx", (unsigned long)hr);
            if (mgr) {
                /* DeviceManager9::QueryInterface (H73-PRF-04) */
                IUnknown *unk = NULL;
                XMM_CHECK("DeviceManager9::QI", hr = IUnknown_QueryInterface((IUnknown *)mgr, &IID_IUnknown, (void **)&unk));
                CHECK(hr == S_OK && unk != NULL, "DeviceManager9 QI");
                if (unk) IUnknown_Release(unk);

                MockVidDev *dev = (MockVidDev *)calloc(1, sizeof(*dev));
                dev->vtbl = g_mv_vt; dev->refs = 1; dev->accept_d3d9 = 1;
                /* IDirect3DDeviceManager9: 3=ResetDevice, 4=OpenDeviceHandle, 5=CloseDeviceHandle,
                   6=TestDevice, 7=LockDevice, 8=UnlockDevice */
                hr = ((reset_dev9_t)SLOT(mgr, 3))(mgr, dev, tok);
                CHECK(hr == S_OK, "DM9 ResetDevice hr=0x%08lx", (unsigned long)hr);
                HANDLE h1 = NULL, h2 = NULL;
                hr = ((open_h9_t)SLOT(mgr, 4))(mgr, &h1);
                CHECK(hr == S_OK && h1 != NULL, "DM9 OpenDeviceHandle h1");
                hr = ((open_h9_t)SLOT(mgr, 4))(mgr, &h2);
                CHECK(hr == S_OK && h2 != NULL, "DM9 OpenDeviceHandle h2");
                if (h1 && h2) {
                    for (int i = 0; i < 100; i++) {
                        void *d = NULL, *d2 = NULL;
                        hr = ((lock_d9_t)SLOT(mgr, 7))(mgr, h1, &d, FALSE);
                        if (hr != S_OK || d != dev) {
                            CHECK(0, "DM9 LockDevice iter %d hr=0x%08lx", i, (unsigned long)hr);
                            break;
                        }
                        /* Non-blocking lock on h2 while h1 holds lock -> E_VIDEO_DEVICE_LOCKED (early return recycle) */
                        hr = ((lock_d9_t)SLOT(mgr, 7))(mgr, h2, &d2, FALSE);
                        if (hr != (HRESULT)0x80041002 || d2 != NULL) {
                            CHECK(0, "DM9 busy lock iter %d hr=0x%08lx", i, (unsigned long)hr);
                            IUnknown_Release((IUnknown *)d);
                            ((unlock_d9_t)SLOT(mgr, 8))(mgr, h1, FALSE);
                            break;
                        }
                        IUnknown_Release((IUnknown *)d);
                        hr = ((unlock_d9_t)SLOT(mgr, 8))(mgr, h1, FALSE);
                        if (hr != S_OK) {
                            CHECK(0, "DM9 UnlockDevice iter %d hr=0x%08lx", i, (unsigned long)hr);
                            break;
                        }
                    }
                    ((close_h9_t)SLOT(mgr, 5))(mgr, h2);
                    ((close_h9_t)SLOT(mgr, 5))(mgr, h1);
                }
                IUnknown_Release((IUnknown *)mgr);
                CHECK(dev->refs == 1, "DM9 dev refs after release = %ld", (long)dev->refs);
                mv_release(dev);
            }
        }
        FreeLibrary(hdx);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_xmllite_getters();
    test_oleaut32_nosp();
    test_d2d1_coons_and_svg();
    test_dsound_fx_qi_and_paraminfo();
    test_mftransform_qi();
    test_mfformat_nosp();
    test_rpcrt4_ndr_scalars();
    test_video_device_handles_pool();

    CoUninitialize();
    printf("checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails == 0 && g_checks >= 50) {
        printf("TEST_H73_P1_PERF1_1440 OK\n");
        return 0;
    }
    return 1;
}
