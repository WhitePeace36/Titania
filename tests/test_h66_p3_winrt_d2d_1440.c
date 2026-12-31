/*
 * Dual-arch regression test for Hunt 65/66/67 P3 WinRT + D2D1 performance fixes:
 *   1. src/winrt_classes_ext.cpp (TT_NOSP on TearOff/factory QueryInterface forwarders):
 *      - Verifies COM identity, reflexivity, unsupported IID, NULL/PAGE_READONLY out-ptr,
 *        and PAGE_NOACCESS IID fault safety across multiple WinRT factory/instance tear-offs.
 *   2. src/d2d1_target.cpp (RT::MaskBox persistent RT-owned Mask scratch):
 *      - Verifies repeated FillGeometry/DrawGeometry/rotated FillRectangle scratch reuse,
 *        oversized (>4 MiB) mask trim + subsequent reuse, and nested/reentrant MaskBox
 *        allocation inside IDWriteFontFace::GetGlyphRunOutline callback on the same RT.
 *   3. src/d2d1_target.cpp (rt_* hot-path TT_NOSP + ClipEntry::MaskPtr):
 *      - Exercises all modified rt_* draw, clip, layer (with/without geometricMask),
 *        command-list recording, drawing-state save/restore (with/without params),
 *        SetTextRenderingParams/GetTextRenderingParams (fast NULL + non-NULL paths),
 *        BeginDraw/EndDraw/Flush, and fault-safety probes.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#ifndef ID2D1Image
typedef struct ID2D1Image ID2D1Image;
#endif
#define LIST_CLOSE(l) (((HRESULT (WINAPI *)(void *))(*(void ***)(l))[5])(l))
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *g_ro_page;
static void *g_noacc_page;

/* ---- Part 1: WinRT TearOff/Factory QueryInterface regression ---- */
typedef void *HSTRING_;
static const GUID IID_IActivationFactory_t = { 0x00000035, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID IID_IInspectable_t       = { 0xaf86e2e0, 0xb12d, 0x4c6a, { 0x9c,0x5a,0xd7,0xaa,0x65,0x10,0x1e,0x90 } };
static const GUID IID_IClosable_t          = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83,0xbb,0xd7,0x5b,0xae,0x4e,0xa9,0x9e } };
static const GUID IID_IStringable_t        = { 0x96369f54, 0x8eb6, 0x48f0, { 0xab,0xce,0xc1,0xb2,0x11,0xe6,0x27,0xc3 } };
static const GUID IID_ILanguageFactory_t   = { 0x9b0252ac, 0x0c27, 0x44f8, { 0xb7,0x92,0x97,0x93,0xfb,0x66,0xc6,0x3e } };
static const GUID IID_ILanguageStatics_t   = { 0xb23cd557, 0x0865, 0x46d4, { 0x89,0xb8,0xd5,0x9b,0xe8,0x99,0x0f,0x0d } };
static const GUID IID_ILanguageStatics2_t  = { 0x30199f6e, 0x914b, 0x4b2a, { 0x9d,0x6e,0xe3,0xb0,0xe2,0x7d,0xbe,0x4f } };
static const GUID IID_ILanguage_t          = { 0xea79a752, 0xf7c2, 0x4265, { 0xb1,0xbd,0xc4,0xde,0xc4,0xe4,0xf0,0x80 } };
static const GUID IID_ILanguage2_t         = { 0x6a47e5b5, 0xd94d, 0x4886, { 0xa4,0x04,0xa5,0xa5,0xb9,0xd5,0xb4,0x94 } };
static const GUID IID_IJsonValueStatics_t  = { 0x5f6b544a, 0x2f53, 0x48e1, { 0x91,0xa3,0xf7,0x8b,0x50,0xa6,0x34,0x5c } };
static const GUID IID_IBogus_t             = { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01 } };

typedef struct IUnk_ IUnk_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUnk_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUnk_ *);
    ULONG   (WINAPI *Release)(IUnk_ *);
} IUnkVtbl_;
struct IUnk_ { const IUnkVtbl_ *lpVtbl; };

typedef struct ILangFac_ ILangFac_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ILangFac_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(ILangFac_ *);
    ULONG   (WINAPI *Release)(ILangFac_ *);
    void *insp[3];
    HRESULT (WINAPI *CreateLanguage)(ILangFac_ *, HSTRING_, IUnk_ **);
} ILangFacVtbl_;
struct ILangFac_ { const ILangFacVtbl_ *lpVtbl; };

typedef struct IJsonStatics_ IJsonStatics_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IJsonStatics_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IJsonStatics_ *);
    ULONG   (WINAPI *Release)(IJsonStatics_ *);
    void *insp[3];
    HRESULT (WINAPI *Parse)(IJsonStatics_ *, HSTRING_, IUnk_ **);
} IJsonStaticsVtbl_;
struct IJsonStatics_ { const IJsonStaticsVtbl_ *lpVtbl; };

static void check_tearoff_qi(IUnk_ *tearoff, IUnk_ *primary_unk, const GUID *self_iid, const char *label)
{
    void *out = (void *)(uintptr_t)0xdeadbeef;
    HRESULT hr = tearoff->lpVtbl->QueryInterface(tearoff, &IID_IUnknown, &out);
    CHECK(hr == S_OK && out == (void *)primary_unk, "%s: QI(IUnknown) hr=%#lx out=%p exp=%p", label, (unsigned long)hr, out, (void *)primary_unk);
    if (out) ((IUnk_ *)out)->lpVtbl->Release((IUnk_ *)out);

    out = NULL;
    hr = tearoff->lpVtbl->QueryInterface(tearoff, &IID_IInspectable_t, &out);
    CHECK(hr == S_OK && out != NULL, "%s: QI(IInspectable) hr=%#lx", label, (unsigned long)hr);
    if (out) ((IUnk_ *)out)->lpVtbl->Release((IUnk_ *)out);

    out = NULL;
    hr = tearoff->lpVtbl->QueryInterface(tearoff, self_iid, &out);
    CHECK(hr == S_OK && out == (void *)tearoff, "%s: QI(self) hr=%#lx out=%p exp=%p", label, (unsigned long)hr, out, (void *)tearoff);
    if (out) ((IUnk_ *)out)->lpVtbl->Release((IUnk_ *)out);

    out = (void *)(uintptr_t)0xdeadbeef;
    hr = tearoff->lpVtbl->QueryInterface(tearoff, &IID_IBogus_t, &out);
    CHECK(hr == E_NOINTERFACE && out == NULL, "%s: QI(bogus) hr=%#lx out=%p", label, (unsigned long)hr, out);

    hr = tearoff->lpVtbl->QueryInterface(tearoff, self_iid, NULL);
    CHECK(hr == E_POINTER, "%s: QI(NULL out) hr=%#lx", label, (unsigned long)hr);

    hr = tearoff->lpVtbl->QueryInterface(tearoff, self_iid, (void **)g_ro_page);
    CHECK(hr == E_POINTER, "%s: QI(RO out) hr=%#lx", label, (unsigned long)hr);

    out = (void *)(uintptr_t)0xdeadbeef;
    hr = tearoff->lpVtbl->QueryInterface(tearoff, (const GUID *)g_noacc_page, &out);
    CHECK(FAILED(hr) && out == NULL, "%s: QI(NOACCESS iid) hr=%#lx out=%p", label, (unsigned long)hr, out);

    for (int i = 0; i < 500; i++) {
        out = NULL;
        hr = tearoff->lpVtbl->QueryInterface(tearoff, self_iid, &out);
        if (hr != S_OK || out != (void *)tearoff) {
            CHECK(0, "%s: loop QI iter %d failed hr=%#lx", label, i, (unsigned long)hr);
            break;
        }
        ((IUnk_ *)out)->lpVtbl->Release((IUnk_ *)out);
    }
}

static void test_winrt_tearoff_qi(void)
{
    HMODULE combase = LoadLibraryA("combase.dll");
    CHECK(combase != NULL, "LoadLibrary(combase.dll)");
    if (!combase) return;
    HRESULT (WINAPI *pRoInit)(int) = (HRESULT (WINAPI *)(int))GetProcAddress(combase, "RoInitialize");
    void (WINAPI *pRoUninit)(void) = (void (WINAPI *)(void))GetProcAddress(combase, "RoUninitialize");
    HRESULT (WINAPI *pRoGetAF)(HSTRING_, const GUID *, void **) =
        (HRESULT (WINAPI *)(HSTRING_, const GUID *, void **))GetProcAddress(combase, "RoGetActivationFactory");
    HRESULT (WINAPI *pRoAct)(HSTRING_, IUnk_ **) =
        (HRESULT (WINAPI *)(HSTRING_, IUnk_ **))GetProcAddress(combase, "RoActivateInstance");
    HRESULT (WINAPI *pWinCreateStr)(const WCHAR *, UINT32, HSTRING_ *) =
        (HRESULT (WINAPI *)(const WCHAR *, UINT32, HSTRING_ *))GetProcAddress(combase, "WindowsCreateString");
    HRESULT (WINAPI *pWinDeleteStr)(HSTRING_) =
        (HRESULT (WINAPI *)(HSTRING_))GetProcAddress(combase, "WindowsDeleteString");
    CHECK(pRoInit && pRoUninit && pRoGetAF && pRoAct && pWinCreateStr && pWinDeleteStr, "combase exports");
    if (!pRoInit || !pRoUninit || !pRoGetAF || !pRoAct || !pWinCreateStr || !pWinDeleteStr) return;

    HRESULT hr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
    CHECK(SUCCEEDED(hr) || hr == S_FALSE, "RoInitialize hr=%#lx", (unsigned long)hr);

    /* 1. LanguageFactory tear-offs (FactoryTearOff, StaticsTearOff, Statics2TearOff) + LanguageImpl::Lang2TearOff */
    HSTRING_ cls = NULL;
    pWinCreateStr(L"Windows.Globalization.Language", 30, &cls);
    IUnk_ *af = NULL;
    hr = pRoGetAF(cls, &IID_IActivationFactory_t, (void **)&af);
    CHECK(hr == S_OK && af != NULL, "LanguageFactory IActivationFactory hr=%#lx", (unsigned long)hr);
    if (af) {
        IUnk_ *af_unk = NULL;
        af->lpVtbl->QueryInterface(af, &IID_IUnknown, (void **)&af_unk);
        ILangFac_ *lf = NULL;
        IUnk_ *ls1 = NULL, *ls2 = NULL;
        CHECK(af->lpVtbl->QueryInterface(af, &IID_ILanguageFactory_t, (void **)&lf) == S_OK && lf, "LanguageFactory::FactoryTearOff");
        CHECK(af->lpVtbl->QueryInterface(af, &IID_ILanguageStatics_t, (void **)&ls1) == S_OK && ls1, "LanguageFactory::StaticsTearOff");
        CHECK(af->lpVtbl->QueryInterface(af, &IID_ILanguageStatics2_t, (void **)&ls2) == S_OK && ls2, "LanguageFactory::Statics2TearOff");
        if (lf) check_tearoff_qi((IUnk_ *)lf, af_unk, &IID_ILanguageFactory_t, "LanguageFactory::FactoryTearOff");
        if (ls1) check_tearoff_qi(ls1, af_unk, &IID_ILanguageStatics_t, "LanguageFactory::StaticsTearOff");
        if (ls2) check_tearoff_qi(ls2, af_unk, &IID_ILanguageStatics2_t, "LanguageFactory::Statics2TearOff");
        if (lf) {
            HSTRING_ tag = NULL;
            pWinCreateStr(L"en-US", 5, &tag);
            IUnk_ *lang = NULL;
            hr = lf->lpVtbl->CreateLanguage(lf, tag, &lang);
            CHECK(hr == S_OK && lang != NULL, "CreateLanguage(en-US) hr=%#lx", (unsigned long)hr);
            if (lang) {
                IUnk_ *lang_unk = NULL, *lang2 = NULL;
                lang->lpVtbl->QueryInterface(lang, &IID_IUnknown, (void **)&lang_unk);
                hr = lang->lpVtbl->QueryInterface(lang, &IID_ILanguage2_t, (void **)&lang2);
                CHECK(hr == S_OK && lang2 != NULL, "LanguageImpl::Lang2TearOff hr=%#lx", (unsigned long)hr);
                if (lang2) {
                    check_tearoff_qi(lang2, lang_unk, &IID_ILanguage2_t, "LanguageImpl::Lang2TearOff");
                    lang2->lpVtbl->Release(lang2);
                }
                if (lang_unk) lang_unk->lpVtbl->Release(lang_unk);
                lang->lpVtbl->Release(lang);
            }
            pWinDeleteStr(tag);
            lf->lpVtbl->Release(lf);
        }
        if (ls1) ls1->lpVtbl->Release(ls1);
        if (ls2) ls2->lpVtbl->Release(ls2);
        if (af_unk) af_unk->lpVtbl->Release(af_unk);
        af->lpVtbl->Release(af);
    }
    pWinDeleteStr(cls);

    /* 2. DataWriterImpl::ClosableTearOff */
    cls = NULL;
    pWinCreateStr(L"Windows.Storage.Streams.DataWriter", 34, &cls);
    IUnk_ *dw = NULL;
    hr = pRoAct(cls, &dw);
    CHECK(hr == S_OK && dw != NULL, "RoActivateInstance(DataWriter) hr=%#lx", (unsigned long)hr);
    if (dw) {
        IUnk_ *dw_unk = NULL, *dw_close = NULL;
        dw->lpVtbl->QueryInterface(dw, &IID_IUnknown, (void **)&dw_unk);
        hr = dw->lpVtbl->QueryInterface(dw, &IID_IClosable_t, (void **)&dw_close);
        CHECK(hr == S_OK && dw_close != NULL, "DataWriterImpl::ClosableTearOff hr=%#lx", (unsigned long)hr);
        if (dw_close) {
            check_tearoff_qi(dw_close, dw_unk, &IID_IClosable_t, "DataWriterImpl::ClosableTearOff");
            dw_close->lpVtbl->Release(dw_close);
        }
        if (dw_unk) dw_unk->lpVtbl->Release(dw_unk);
        dw->lpVtbl->Release(dw);
    }
    pWinDeleteStr(cls);

    /* 3. JsonValueImpl::StringableTearOff */
    cls = NULL;
    pWinCreateStr(L"Windows.Data.Json.JsonValue", 27, &cls);
    IJsonStatics_ *js = NULL;
    hr = pRoGetAF(cls, &IID_IJsonValueStatics_t, (void **)&js);
    CHECK(hr == S_OK && js != NULL, "JsonValue IJsonValueStatics hr=%#lx", (unsigned long)hr);
    if (js) {
        HSTRING_ txt = NULL;
        pWinCreateStr(L"42", 2, &txt);
        IUnk_ *jv = NULL;
        hr = js->lpVtbl->Parse(js, txt, &jv);
        CHECK(hr == S_OK && jv != NULL, "JsonValue::Parse hr=%#lx", (unsigned long)hr);
        if (jv) {
            IUnk_ *jv_unk = NULL, *jv_str = NULL;
            jv->lpVtbl->QueryInterface(jv, &IID_IUnknown, (void **)&jv_unk);
            hr = jv->lpVtbl->QueryInterface(jv, &IID_IStringable_t, (void **)&jv_str);
            CHECK(hr == S_OK && jv_str != NULL, "JsonValueImpl::StringableTearOff hr=%#lx", (unsigned long)hr);
            if (jv_str) {
                check_tearoff_qi(jv_str, jv_unk, &IID_IStringable_t, "JsonValueImpl::StringableTearOff");
                jv_str->lpVtbl->Release(jv_str);
            }
            if (jv_unk) jv_unk->lpVtbl->Release(jv_unk);
            jv->lpVtbl->Release(jv);
        }
        pWinDeleteStr(txt);
        js->lpVtbl->Release(js);
    }
    pWinDeleteStr(cls);

    pRoUninit();
}

/* ---- Parts 2 & 3: D2D1 MaskBox scratch reuse + rt_* hot-path regression ---- */
static const GUID IID_ID3D11Device_         = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_        = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_ = { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_          = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_ID3D11Texture2D_      = { 0x6f15aaf2, 0xd208, 0x4e89, { 0x9a, 0xb4, 0x48, 0x95, 0x35, 0xd3, 0x4f, 0x9c } };

typedef struct MockD3D {
    void **vt;
    LONG refs;
    int kind;
    struct MockD3D *owner;
    UINT w, h, fmt, bind, usage, cpu, misc;
} MockD3D;

static void *g_dev_vt[64], *g_ctx_vt[140], *g_res_vt[16];
static BYTE g_map_buf[256 * 1024];

static MockD3D *md3d_new(void **vt, int kind, MockD3D *owner)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof *o);
    o->vt = vt; o->refs = 1; o->kind = kind; o->owner = owner;
    return o;
}
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_rel(MockD3D *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) free(o); return (ULONG)r; }
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) ||
        (o->kind == 1 && (IsEqualGUID(iid, &IID_ID3D11Device_) || IsEqualGUID(iid, &IID_ID3D11Device1_) || IsEqualGUID(iid, &IID_IDXGIDevice_))) ||
        (o->kind == 2 && IsEqualGUID(iid, &IID_ID3D11DeviceContext1_)) ||
        (o->kind == 3 && IsEqualGUID(iid, &IID_ID3D11Texture2D_))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_mk_res(MockD3D *d, const void *a, const void *b, void **out)
{ (void)a; (void)b; *out = md3d_new(g_res_vt, 3, d); return S_OK; }
static HRESULT WINAPI md3d_mk_tex2d(MockD3D *d, const UINT *desc, const void *init, void **out)
{
    (void)init;
    MockD3D *t = md3d_new(g_res_vt, 3, d);
    if (desc) { t->w = desc[0]; t->h = desc[1]; t->fmt = desc[4]; t->usage = desc[7]; t->bind = desc[8]; t->cpu = desc[9]; t->misc = desc[10]; }
    *out = t;
    return S_OK;
}
static HRESULT WINAPI md3d_mk_sh(MockD3D *d, const void *a, SIZE_T b, void *c, void **out)
{ (void)a; (void)b; (void)c; *out = md3d_new(g_res_vt, 3, d); return S_OK; }
static HRESULT WINAPI md3d_mk_st(MockD3D *d, const void *a, void **out)
{ (void)a; *out = md3d_new(g_res_vt, 3, d); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_rem(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_ctx(MockD3D *d, void **out) { *out = md3d_new(g_ctx_vt, 2, d); }
static HRESULT WINAPI md3d_cstate(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT s, const GUID *i, UINT *c, void **out)
{ (void)f; (void)fl; (void)n; (void)s; (void)i; if (c) *c = 0xb000; *out = md3d_new(g_res_vt, 3, d); return S_OK; }
static void WINAPI mres_get_dev(MockD3D *r, void **out) { *out = r->owner; if (r->owner) md3d_addref(r->owner); }
static void WINAPI mres_tex_desc(MockD3D *r, UINT *desc)
{
    if (!desc) return;
    memset(desc, 0, 11 * sizeof(UINT));
    desc[0] = r->w ? r->w : 64; desc[1] = r->h ? r->h : 64;
    desc[2] = 1; desc[3] = 1; desc[4] = r->fmt ? r->fmt : 87;
    desc[5] = 1; desc[6] = 0; desc[7] = r->usage; desc[8] = r->bind; desc[9] = r->cpu; desc[10] = r->misc;
}
static void WINAPI mctx_a0(void *c) { (void)c; }
static void WINAPI mctx_a1(void *c, uintptr_t a1) { (void)c; (void)a1; }
static void WINAPI mctx_a2(void *c, uintptr_t a1, uintptr_t a2) { (void)c; (void)a1; (void)a2; }
static void WINAPI mctx_a3(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3) { (void)c; (void)a1; (void)a2; (void)a3; }
static void WINAPI mctx_a4(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4) { (void)c; (void)a1; (void)a2; (void)a3; (void)a4; }
static void WINAPI mctx_a6(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6)
{ (void)c; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; }
static void WINAPI mctx_a8(void *c, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4, uintptr_t a5, uintptr_t a6, uintptr_t a7, uintptr_t a8)
{ (void)c; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5; (void)a6; (void)a7; (void)a8; }
typedef struct { void *pData; UINT RowPitch; UINT DepthPitch; } MAPPED_;
static HRESULT WINAPI mctx_map(void *c, void *res, UINT sub, UINT type, UINT flags, MAPPED_ *m)
{ (void)c; (void)res; (void)sub; (void)type; (void)flags; if (m) { m->pData = g_map_buf; m->RowPitch = 1024; m->DepthPitch = sizeof g_map_buf; } return S_OK; }
static void WINAPI mctx_swap_state(void *c, void *st, void **prev) { (void)c; (void)st; if (prev) *prev = NULL; }

static void init_mock_d3d_vtables(void)
{
    g_res_vt[0] = (void *)md3d_qi; g_res_vt[1] = (void *)md3d_addref; g_res_vt[2] = (void *)md3d_rel;
    g_res_vt[3] = (void *)mres_get_dev; g_res_vt[10] = (void *)mres_tex_desc;
    g_ctx_vt[0] = (void *)md3d_qi; g_ctx_vt[1] = (void *)md3d_addref; g_ctx_vt[2] = (void *)md3d_rel;
    g_ctx_vt[7] = (void *)mctx_a3; g_ctx_vt[8] = (void *)mctx_a3; g_ctx_vt[9] = (void *)mctx_a3;
    g_ctx_vt[10] = (void *)mctx_a3; g_ctx_vt[11] = (void *)mctx_a3; g_ctx_vt[13] = (void *)mctx_a2;
    g_ctx_vt[14] = (void *)mctx_map; g_ctx_vt[15] = (void *)mctx_a2; g_ctx_vt[16] = (void *)mctx_a3;
    g_ctx_vt[17] = (void *)mctx_a1; g_ctx_vt[21] = (void *)mctx_a4; g_ctx_vt[23] = (void *)mctx_a3;
    g_ctx_vt[24] = (void *)mctx_a1; g_ctx_vt[25] = (void *)mctx_a3; g_ctx_vt[33] = (void *)mctx_a3;
    g_ctx_vt[35] = (void *)mctx_a3; g_ctx_vt[36] = (void *)mctx_a2; g_ctx_vt[43] = (void *)mctx_a1;
    g_ctx_vt[44] = (void *)mctx_a2; g_ctx_vt[45] = (void *)mctx_a2; g_ctx_vt[46] = (void *)mctx_a8;
    g_ctx_vt[47] = (void *)mctx_a2; g_ctx_vt[48] = (void *)mctx_a6; g_ctx_vt[50] = (void *)mctx_a2;
    g_ctx_vt[60] = (void *)mctx_a3; g_ctx_vt[64] = (void *)mctx_a3; g_ctx_vt[111] = (void *)mctx_a0;
    g_ctx_vt[131] = (void *)mctx_swap_state;
    g_dev_vt[0] = (void *)md3d_qi; g_dev_vt[1] = (void *)md3d_addref; g_dev_vt[2] = (void *)md3d_rel;
    g_dev_vt[3] = (void *)md3d_mk_res; g_dev_vt[5] = (void *)md3d_mk_tex2d; g_dev_vt[7] = (void *)md3d_mk_res;
    g_dev_vt[9] = (void *)md3d_mk_res; g_dev_vt[12] = (void *)md3d_mk_sh; g_dev_vt[15] = (void *)md3d_mk_sh;
    g_dev_vt[20] = (void *)md3d_mk_st; g_dev_vt[22] = (void *)md3d_mk_st; g_dev_vt[23] = (void *)md3d_mk_st;
    g_dev_vt[37] = (void *)md3d_fl; g_dev_vt[39] = (void *)md3d_rem; g_dev_vt[40] = (void *)md3d_ctx;
    g_dev_vt[47] = (void *)md3d_cstate;
}

/* Reentrant IDWriteFontFace that invokes FillGeometry on the same DC inside GetGlyphRunOutline */
typedef struct {
    void **vt;
    LONG refs;
    ID2D1DeviceContext *dc;
    ID2D1Geometry *geom;
    ID2D1Brush *brush;
    LONG nested_calls;
} ReentFontFace;

static void *g_rff_vt[20];
static HRESULT WINAPI rff_qi(ReentFontFace *f, const GUID *iid, void **out)
{
    *out = NULL;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IDWriteFontFace)) {
        InterlockedIncrement(&f->refs); *out = f; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI rff_addref(ReentFontFace *f) { return (ULONG)InterlockedIncrement(&f->refs); }
static ULONG WINAPI rff_rel(ReentFontFace *f) { return (ULONG)InterlockedDecrement(&f->refs); }
static void WINAPI rff_metrics(ReentFontFace *f, DWRITE_FONT_METRICS *m)
{ (void)f; memset(m, 0, sizeof *m); m->designUnitsPerEm = 1000; m->ascent = 800; m->descent = 200; }
static HRESULT WINAPI rff_glyph_metrics(ReentFontFace *f, const UINT16 *idx, UINT32 n, DWRITE_GLYPH_METRICS *out, BOOL sw)
{ (void)f; (void)idx; (void)sw; for (UINT32 i = 0; i < n; i++) { memset(&out[i], 0, sizeof out[i]); out[i].advanceWidth = 500; } return S_OK; }
static HRESULT WINAPI rff_outline(ReentFontFace *f, FLOAT em, const UINT16 *idx, const FLOAT *adv,
                                  const DWRITE_GLYPH_OFFSET *off, UINT32 n, BOOL sw, BOOL rtl,
                                  ID2D1SimplifiedGeometrySink *sink)
{
    (void)em; (void)idx; (void)adv; (void)off; (void)n; (void)sw; (void)rtl;
    /* Reentrantly call FillGeometry on the SAME RT while glyph_slot's MaskBox is active! */
    if (f->dc && f->geom && f->brush) {
        InterlockedIncrement(&f->nested_calls);
        ID2D1RenderTarget_FillGeometry((ID2D1RenderTarget *)f->dc, f->geom, f->brush, NULL);
    }
    D2D1_POINT_2F p0 = { 0.f, 0.f };
    D2D1_POINT_2F pts[3] = { { 12.f, 0.f }, { 12.f, 12.f }, { 0.f, 12.f } };
    ID2D1SimplifiedGeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
    ID2D1SimplifiedGeometrySink_AddLines(sink, pts, 3);
    ID2D1SimplifiedGeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    return S_OK;
}

static ID2D1PathGeometry *make_triangle(ID2D1Factory1 *fac, float x0, float y0, float sz, D2D1_FILL_MODE mode)
{
    ID2D1PathGeometry *pg = NULL;
    if (FAILED(ID2D1Factory_CreatePathGeometry((ID2D1Factory *)fac, &pg)) || !pg) return NULL;
    ID2D1GeometrySink *sink = NULL;
    if (SUCCEEDED(ID2D1PathGeometry_Open(pg, &sink)) && sink) {
        D2D1_POINT_2F p0 = { x0, y0 };
        D2D1_POINT_2F p1 = { x0 + sz, y0 + sz * 0.3f };
        D2D1_POINT_2F p2 = { x0 + sz * 0.2f, y0 + sz };
        ID2D1GeometrySink_SetFillMode(sink, mode);
        ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
        ID2D1GeometrySink_AddLine(sink, p1);
        ID2D1GeometrySink_AddLine(sink, p2);
        ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
        ID2D1GeometrySink_Close(sink);
        IUnknown_Release((IUnknown *)sink);
    }
    return pg;
}

static void test_d2d1_mask_and_rt(void)
{
    init_mock_d3d_vtables();
    g_rff_vt[0] = (void *)rff_qi; g_rff_vt[1] = (void *)rff_addref; g_rff_vt[2] = (void *)rff_rel;
    g_rff_vt[8] = (void *)rff_metrics; g_rff_vt[10] = (void *)rff_glyph_metrics; g_rff_vt[14] = (void *)rff_outline;

    ID2D1Factory1 *fac = NULL;
    D2D1_FACTORY_OPTIONS fopt = { D2D1_DEBUG_LEVEL_NONE };
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, &fopt, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    MockD3D *mdev = md3d_new(g_dev_vt, 1, NULL);
    ID2D1Device *dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &dev);
    CHECK(hr == S_OK && dev != NULL, "CreateDevice hr=%#lx", (unsigned long)hr);
    if (!dev) { md3d_rel(mdev); IUnknown_Release((IUnknown *)fac); return; }

    ID2D1DeviceContext *dc = NULL;
    hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(hr == S_OK && dc != NULL, "CreateDeviceContext hr=%#lx", (unsigned long)hr);
    if (!dc) { IUnknown_Release((IUnknown *)dev); md3d_rel(mdev); IUnknown_Release((IUnknown *)fac); return; }
    ID2D1RenderTarget *rt = (ID2D1RenderTarget *)dc;

    D2D1_BITMAP_PROPERTIES1 bp;
    memset(&bp, 0, sizeof bp);
    bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    bp.dpiX = 96.f; bp.dpiY = 96.f; bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
    D2D1_BITMAP_PROPERTIES1 bp_src = bp;
    bp_src.bitmapOptions = D2D1_BITMAP_OPTIONS_NONE;

    ID2D1Bitmap1 *tgt = NULL, *big_tgt = NULL, *src_bmp = NULL;
    D2D1_SIZE_U sz_256 = { 256, 256 }, sz_big = { 2500, 2500 }, sz_32 = { 32, 32 };
    hr = dc->lpVtbl->CreateBitmap(dc, sz_256, NULL, 0, &bp, &tgt);
    CHECK(hr == S_OK && tgt != NULL, "CreateBitmap(256x256) hr=%#lx", (unsigned long)hr);
    hr = dc->lpVtbl->CreateBitmap(dc, sz_big, NULL, 0, &bp, &big_tgt);
    CHECK(hr == S_OK && big_tgt != NULL, "CreateBitmap(2500x2500) hr=%#lx", (unsigned long)hr);
    hr = dc->lpVtbl->CreateBitmap(dc, sz_32, NULL, 0, &bp_src, &src_bmp);
    CHECK(hr == S_OK && src_bmp != NULL, "CreateBitmap(32x32 src) hr=%#lx", (unsigned long)hr);

    ID2D1SolidColorBrush *brush = NULL;
    D2D1_COLOR_F red = { 1.f, 0.2f, 0.1f, 1.f };
    hr = ID2D1RenderTarget_CreateSolidColorBrush(rt, &red, NULL, &brush);
    CHECK(hr == S_OK && brush != NULL, "CreateSolidColorBrush hr=%#lx", (unsigned long)hr);

    ID2D1PathGeometry *tri1 = make_triangle(fac, 10.f, 10.f, 80.f, D2D1_FILL_MODE_WINDING);
    ID2D1PathGeometry *tri2 = make_triangle(fac, 5.f, 5.f, 120.f, D2D1_FILL_MODE_ALTERNATE);
    ID2D1PathGeometry *big_tri = make_triangle(fac, 0.f, 0.f, 2400.f, D2D1_FILL_MODE_WINDING);
    CHECK(tri1 && tri2 && big_tri, "CreatePathGeometry triangles");

    if (!tgt || !big_tgt || !src_bmp || !brush || !tri1 || !tri2 || !big_tri) goto cleanup;

    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);

    /* A. EndDraw / Flush outside BeginDraw -> D2DERR_WRONG_STATE */
    D2D1_TAG t1 = 123, t2 = 456;
    hr = ID2D1RenderTarget_EndDraw(rt, &t1, &t2);
    CHECK(hr == (HRESULT)D2DERR_WRONG_STATE && t1 == 0 && t2 == 0, "EndDraw outside BeginDraw hr=%#lx", (unsigned long)hr);
    t1 = 123; t2 = 456;
    hr = ID2D1RenderTarget_Flush(rt, &t1, &t2);
    CHECK(hr == (HRESULT)D2DERR_WRONG_STATE && t1 == 0 && t2 == 0, "Flush outside BeginDraw hr=%#lx", (unsigned long)hr);
    hr = ID2D1RenderTarget_Flush(rt, (D2D1_TAG *)g_ro_page, NULL);
    CHECK(hr == E_POINTER, "Flush(RO tag) hr=%#lx", (unsigned long)hr);
    hr = ID2D1RenderTarget_EndDraw(rt, (D2D1_TAG *)g_ro_page, NULL);
    CHECK(hr == E_POINTER, "EndDraw(RO tag) hr=%#lx", (unsigned long)hr);

    /* B. GetFactory + TextRenderingParams fast NULL path & non-NULL path */
    ID2D1Factory *got_fac = NULL;
    ID2D1RenderTarget_GetFactory(rt, &got_fac);
    CHECK(got_fac == (ID2D1Factory *)fac, "GetFactory match");
    if (got_fac) IUnknown_Release((IUnknown *)got_fac);
    ID2D1RenderTarget_GetFactory(rt, (ID2D1Factory **)g_ro_page);

    IDWriteRenderingParams *rp = (IDWriteRenderingParams *)(uintptr_t)0xdeadbeef;
    ID2D1RenderTarget_GetTextRenderingParams(rt, &rp);
    CHECK(rp == NULL, "GetTextRenderingParams initial NULL fast path");
    ID2D1RenderTarget_SetTextRenderingParams(rt, NULL); /* NULL->NULL fast path */
    ID2D1RenderTarget_GetTextRenderingParams(rt, (IDWriteRenderingParams **)g_ro_page);

    IDWriteFactory *dwf = NULL;
    IDWriteRenderingParams *dw_rp = NULL;
    if (SUCCEEDED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&dwf)) && dwf) {
        if (SUCCEEDED(IDWriteFactory_CreateRenderingParams(dwf, &dw_rp)) && dw_rp) {
            ID2D1RenderTarget_SetTextRenderingParams(rt, dw_rp);
            rp = NULL;
            ID2D1RenderTarget_GetTextRenderingParams(rt, &rp);
            CHECK(rp == dw_rp, "GetTextRenderingParams non-NULL roundtrip");
            if (rp) IUnknown_Release((IUnknown *)rp);
        }
    }

    /* C. SaveDrawingState / RestoreDrawingState (both non-NULL params and NULL params fast path) */
    ID2D1DrawingStateBlock *dsb = NULL;
    hr = ID2D1Factory_CreateDrawingStateBlock((ID2D1Factory *)fac, NULL, NULL, &dsb);
    CHECK(hr == S_OK && dsb != NULL, "CreateDrawingStateBlock hr=%#lx", (unsigned long)hr);
    if (dsb) {
        D2D1_MATRIX_3X2_F xf_a = { 2.f, 0.f, 0.f, 3.f, 10.f, 20.f };
        D2D1_MATRIX_3X2_F xf_b = { 1.f, 0.f, 0.f, 1.f, 0.f, 0.f };
        D2D1_MATRIX_3X2_F xf_got;
        memset(&xf_got, 0, sizeof xf_got);
        ID2D1RenderTarget_SetTransform(rt, &xf_a);
        ID2D1RenderTarget_SetTags(rt, 0x11, 0x22);
        ID2D1RenderTarget_SaveDrawingState(rt, dsb); /* with dw_rp if created */

        ID2D1RenderTarget_SetTransform(rt, &xf_b);
        ID2D1RenderTarget_SetTags(rt, 0, 0);
        ID2D1RenderTarget_SetTextRenderingParams(rt, NULL);
        ID2D1RenderTarget_RestoreDrawingState(rt, dsb);
        ID2D1RenderTarget_GetTransform(rt, &xf_got);
        D2D1_TAG gt1 = 0, gt2 = 0;
        ID2D1RenderTarget_GetTags(rt, &gt1, &gt2);
        CHECK(xf_got._11 == 2.f && xf_got._22 == 3.f && gt1 == 0x11 && gt2 == 0x22, "Save/RestoreDrawingState with params");

        /* Now clear params on both dc and dsb to test fast !params path */
        ID2D1RenderTarget_SetTextRenderingParams(rt, NULL);
        ID2D1RenderTarget_SaveDrawingState(rt, dsb); /* clears dsb params */
        xf_a._31 = 77.f;
        ID2D1RenderTarget_SetTransform(rt, &xf_a);
        ID2D1RenderTarget_SaveDrawingState(rt, dsb); /* fast path: !s->params && !r->params */
        ID2D1RenderTarget_SetTransform(rt, &xf_b);
        ID2D1RenderTarget_RestoreDrawingState(rt, dsb); /* fast path: !s->params && !r->params */
        ID2D1RenderTarget_GetTransform(rt, &xf_got);
        CHECK(xf_got._31 == 77.f, "Save/RestoreDrawingState fast !params path");
        ID2D1RenderTarget_SetTransform(rt, &xf_b);
        IUnknown_Release((IUnknown *)dsb);
    }
    if (dw_rp) IUnknown_Release((IUnknown *)dw_rp);
    if (dwf) IUnknown_Release((IUnknown *)dwf);

    /* D. Repeated FillGeometry / DrawGeometry / rotated FillRectangle / clips / layers (MaskBox reuse + ClipEntry::MaskPtr) */
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_Clear(rt, &red);
    ID2D1RenderTarget_Clear(rt, NULL);

    /* Nested PushAxisAlignedClip / PopAxisAlignedClip (64 deep) */
    D2D1_RECT_F rc = { 4.f, 4.f, 250.f, 250.f };
    for (int i = 0; i < 64; i++) ID2D1RenderTarget_PushAxisAlignedClip(rt, &rc, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    for (int i = 0; i < 64; i++) ID2D1RenderTarget_PopAxisAlignedClip(rt);

    /* 200 geometry fills reusing RT::mask_scratch across aliased & AA, winding & alternate */
    for (int i = 0; i < 200; i++) {
        D2D1_MATRIX_3X2_F rot = { 0.866f, 0.5f, -0.5f, 0.866f, (float)(i & 15), (float)((i >> 4) & 15) };
        ID2D1RenderTarget_SetTransform(rt, &rot);
        ID2D1RenderTarget_SetAntialiasMode(rt, (i & 1) ? D2D1_ANTIALIAS_MODE_ALIASED : D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        ID2D1RenderTarget_FillGeometry(rt, (i & 2) ? (ID2D1Geometry *)tri1 : (ID2D1Geometry *)tri2, (ID2D1Brush *)brush, NULL);
        if ((i & 7) == 0) ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)brush);
    }
    D2D1_MATRIX_3X2_F ident = { 1.f, 0.f, 0.f, 1.f, 0.f, 0.f };
    ID2D1RenderTarget_SetTransform(rt, &ident);
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    /* All hot rt_* draw methods */
    D2D1_POINT_2F l0 = { 1.f, 1.f }, l1 = { 50.f, 60.f };
    ID2D1RenderTarget_DrawLine(rt, l0, l1, (ID2D1Brush *)brush, 2.f, NULL);
    ID2D1RenderTarget_DrawRectangle(rt, &rc, (ID2D1Brush *)brush, 2.f, NULL);
    ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)brush);
    D2D1_ROUNDED_RECT rrc = { rc, 8.f, 8.f };
    ID2D1RenderTarget_DrawRoundedRectangle(rt, &rrc, (ID2D1Brush *)brush, 2.f, NULL);
    ID2D1RenderTarget_FillRoundedRectangle(rt, &rrc, (ID2D1Brush *)brush);
    D2D1_ELLIPSE ell = { { 100.f, 100.f }, 40.f, 25.f };
    ID2D1RenderTarget_DrawEllipse(rt, &ell, (ID2D1Brush *)brush, 2.f, NULL);
    ID2D1RenderTarget_FillEllipse(rt, &ell, (ID2D1Brush *)brush);
    ID2D1RenderTarget_DrawGeometry(rt, (ID2D1Geometry *)tri1, (ID2D1Brush *)brush, 2.f, NULL);
    ID2D1RenderTarget_DrawBitmap(rt, (ID2D1Bitmap *)src_bmp, &rc, 0.75f, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, NULL);

    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
    ID2D1RenderTarget_FillOpacityMask(rt, (ID2D1Bitmap *)src_bmp, (ID2D1Brush *)brush, D2D1_OPACITY_MASK_CONTENT_GRAPHICS, &rc, NULL);
    ID2D1Mesh *mesh = NULL;
    if (SUCCEEDED(ID2D1RenderTarget_CreateMesh(rt, &mesh)) && mesh) {
        ID2D1TessellationSink *ts = NULL;
        if (SUCCEEDED(ID2D1Mesh_Open(mesh, &ts)) && ts) {
            D2D1_TRIANGLE tr = { { 0.f, 0.f }, { 30.f, 0.f }, { 15.f, 30.f } };
            ID2D1TessellationSink_AddTriangles(ts, &tr, 1);
            ID2D1TessellationSink_Close(ts);
            IUnknown_Release((IUnknown *)ts);
        }
        ID2D1RenderTarget_FillMesh(rt, mesh, (ID2D1Brush *)brush);
        IUnknown_Release((IUnknown *)mesh);
    }
    ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    /* PushLayer / PopLayer WITH geometricMask (ClipEntry::MaskPtr) and WITHOUT geometricMask */
    D2D1_LAYER_PARAMETERS lp_mask = {
        rc, (ID2D1Geometry *)tri1, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, ident, 0.5f, NULL, D2D1_LAYER_OPTIONS_NONE
    };
    ID2D1RenderTarget_PushLayer(rt, &lp_mask, NULL);
    ID2D1RenderTarget_FillRectangle(rt, &rc, (ID2D1Brush *)brush);
    ID2D1RenderTarget_PopLayer(rt);

    D2D1_LAYER_PARAMETERS lp_nomask = {
        rc, NULL, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, ident, 0.8f, NULL, D2D1_LAYER_OPTIONS_NONE
    };
    ID2D1RenderTarget_PushLayer(rt, &lp_nomask, NULL);
    ID2D1RenderTarget_PopLayer(rt);

    /* Reentrant MaskBox test: DrawGlyphRun triggers rff_outline -> FillGeometry on SAME dc while outer MaskBox is live */
    ReentFontFace rff = { g_rff_vt, 1, dc, (ID2D1Geometry *)tri1, (ID2D1Brush *)brush, 0 };
    UINT16 gidx = 1;
    FLOAT gadv = 10.f;
    DWRITE_GLYPH_RUN gr;
    memset(&gr, 0, sizeof gr);
    gr.fontFace = (IDWriteFontFace *)&rff;
    gr.fontEmSize = 16.f;
    gr.glyphCount = 1;
    gr.glyphIndices = &gidx;
    gr.glyphAdvances = &gadv;
    D2D1_POINT_2F gorg = { 20.f, 40.f };
    ID2D1RenderTarget_DrawGlyphRun(rt, gorg, &gr, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    CHECK(rff.nested_calls == 1, "Reentrant MaskBox glyph outline callback ran (%ld)", (long)rff.nested_calls);

    hr = ID2D1RenderTarget_Flush(rt, &t1, &t2);
    CHECK(hr == S_OK, "Flush inside BeginDraw hr=%#lx", (unsigned long)hr);
    hr = ID2D1RenderTarget_EndDraw(rt, &t1, &t2);
    CHECK(hr == S_OK, "EndDraw after hot draw/mask/reentrancy batch hr=%#lx", (unsigned long)hr);

    /* E. Oversized (>4 MiB) mask fill on 2500x2500 target (trim) + subsequent reuse on 256x256 */
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)big_tgt);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)big_tri, (ID2D1Brush *)brush, NULL);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    CHECK(hr == S_OK, "EndDraw after >4MiB oversized mask fill hr=%#lx", (unsigned long)hr);

    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);
    ID2D1RenderTarget_BeginDraw(rt);
    for (int i = 0; i < 30; i++)
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)tri1, (ID2D1Brush *)brush, NULL);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    CHECK(hr == S_OK, "EndDraw after post-trim scratch reuse hr=%#lx", (unsigned long)hr);

    /* F. CommandList recording (exercises record_bitmap / record_opacity_mask / pop_clip_list / pop_layer_list) */
    ID2D1CommandList *cl = NULL;
    hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
    CHECK(hr == S_OK && cl != NULL, "CreateCommandList hr=%#lx", (unsigned long)hr);
    if (cl) {
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl);
        ID2D1RenderTarget_BeginDraw(rt);
        ID2D1RenderTarget_PushAxisAlignedClip(rt, &rc, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        ID2D1RenderTarget_DrawBitmap(rt, (ID2D1Bitmap *)src_bmp, &rc, 1.f, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, NULL);
        ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_ALIASED);
        ID2D1RenderTarget_FillOpacityMask(rt, (ID2D1Bitmap *)src_bmp, (ID2D1Brush *)brush, D2D1_OPACITY_MASK_CONTENT_GRAPHICS, &rc, NULL);
        ID2D1RenderTarget_SetAntialiasMode(rt, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
        ID2D1RenderTarget_PushLayer(rt, &lp_mask, NULL);
        ID2D1RenderTarget_FillGeometry(rt, (ID2D1Geometry *)tri1, (ID2D1Brush *)brush, NULL);
        ID2D1RenderTarget_PopLayer(rt);
        ID2D1RenderTarget_PopAxisAlignedClip(rt);
        hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
        CHECK(hr == S_OK, "CommandList EndDraw hr=%#lx", (unsigned long)hr);
        hr = LIST_CLOSE(cl);
        CHECK(hr == S_OK, "CommandList Close hr=%#lx", (unsigned long)hr);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt);
        IUnknown_Release((IUnknown *)cl);
    }

    /* G. Unbalanced clip / layer & fault-safety probes on rt_* */
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PopAxisAlignedClip(rt);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    CHECK(hr == (HRESULT)D2DERR_PUSH_POP_UNBALANCED, "Unbalanced PopAxisAlignedClip hr=%#lx", (unsigned long)hr);

    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PopLayer(rt);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    CHECK(hr == (HRESULT)D2DERR_PUSH_POP_UNBALANCED, "Unbalanced PopLayer hr=%#lx", (unsigned long)hr);

    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PushLayer(rt, &lp_mask, NULL);
    ID2D1RenderTarget_PopAxisAlignedClip(rt); /* wrong pop while masked layer on top */
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    CHECK(hr == (HRESULT)D2DERR_POP_CALL_DID_NOT_MATCH_PUSH, "Mismatched PopAxisAlignedClip on layer hr=%#lx", (unsigned long)hr);

    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_FillRectangle(rt, (const D2D1_RECT_F *)g_noacc_page, (ID2D1Brush *)brush);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "FillRectangle(NOACCESS) hr=%#lx", (unsigned long)hr);

    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_PushAxisAlignedClip(rt, (const D2D1_RECT_F *)g_noacc_page, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "PushAxisAlignedClip(NOACCESS) hr=%#lx", (unsigned long)hr);

    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_Clear(rt, (const D2D1_COLOR_F *)g_noacc_page);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "Clear(NOACCESS) hr=%#lx", (unsigned long)hr);

    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_DrawBitmap(rt, (ID2D1Bitmap *)src_bmp, (const D2D1_RECT_F *)g_noacc_page, 1.f, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR, NULL);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    CHECK(hr == E_INVALIDARG, "DrawBitmap(NOACCESS) hr=%#lx", (unsigned long)hr);

cleanup:
    if (tri1) IUnknown_Release((IUnknown *)tri1);
    if (tri2) IUnknown_Release((IUnknown *)tri2);
    if (big_tri) IUnknown_Release((IUnknown *)big_tri);
    if (brush) IUnknown_Release((IUnknown *)brush);
    if (src_bmp) IUnknown_Release((IUnknown *)src_bmp);
    if (big_tgt) IUnknown_Release((IUnknown *)big_tgt);
    if (tgt) IUnknown_Release((IUnknown *)tgt);
    ID2D1DeviceContext_SetTarget(dc, NULL);
    IUnknown_Release((IUnknown *)dc);
    IUnknown_Release((IUnknown *)dev);
    md3d_rel(mdev);
    IUnknown_Release((IUnknown *)fac);
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_noacc_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_noacc_page, "VirtualAlloc guard pages");
    if (!g_ro_page || !g_noacc_page) return 1;

    test_winrt_tearoff_qi();
    test_d2d1_mask_and_rt();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_noacc_page, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_H66_P3_WINRT_D2D_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H66_P3_WINRT_D2D_1440 OK\n");
    return 0;
}
