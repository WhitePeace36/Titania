/*
 * Hunt-13 Wave 5A regression tests — Direct2D & DirectWrite (H13U-2, 3, 4, 5, 6, 7, 8, 15):
 *   - H13U-2  (d2d1.cpp):        CreateGdiMetafile safe s->Release() & CallRefs; GdiMetafile::Stream
 *                                sink/sink1 vtable probing & CallRefs on SEH unwind.
 *   - H13U-3  (d2d1_list.cpp,    DrawGlyphRun/DrawGlyphRun1 off-lock run/desc snapshot, IDWriteFontFace
 *              d2d1_target.cpp): probe & FUnlock+AppCall (atlas, outline, CommandList::glyphs, Measure).
 *   - H13U-4  (d2d1_target.cpp): DrawText/DrawTextLayout/TextRenderer::DrawInlineObject off-lock rect,
 *                                layout/inline probing, FUnlock+AppCall, unwind safety.
 *   - H13U-5  (d2d1_target.cpp): HwndRTObj::Resize & CreateHwndRenderTarget off FLock + clear drawing
 *                                state on Resize failure.
 *   - H13U-6  (d2d1_target.cpp): FillOpacityMask1 probe_opt + built-in GetEffectRequiredInputRectangles
 *                                off-lock guest copy.
 *   - H13U-7  (d2d1.cpp):        SvgGlyphStyle ComBox<ID2D1Brush> off-lock AddRef/Release under AppCall.
 *   - H13U-8  (dwrite.cpp):      IDWriteRenderingParams (8/10/11 slots) probe + CallOut + UnwindUndo in
 *                                FontFace2/3::GetRecommendedRenderingMode & BitmapRenderTarget::DrawGlyphRun.
 *   - H13U-15 (dwrite_layout.cpp, SEH unwind refcount safety in TextLayout::Draw (self, Laid, r1) &
 *              d2d1_target.cpp): RT::end_draw (IWICBitmapLock).
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <d3d11.h>
#include <dxgi.h>
#include <wincodec.h>
#include <dwrite.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define SLOT(o, i) ((*(void ***)(o))[i])
#define BAD_PTR ((void *)(uintptr_t)0x10)
#define DC_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *))) /* 92 */
#define DC4_CREATE_SVG_GLYPH_STYLE 16
#define D2DERR_WRONG_STATE_VAL ((HRESULT)0x88990001u)
#define TEST_SEH_CODE 0xE0001440u

DEFINE_GUID(IID_ID2D1Factory1_L,         0xbb12d362, 0xdaee, 0x4b9a, 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f);
DEFINE_GUID(IID_ID2D1Multithread_L,      0x31e6e7bc, 0xe0ff, 0x4d46, 0x8c, 0x64, 0xa0, 0xa8, 0xc4, 0x1c, 0x15, 0xd3);
DEFINE_GUID(IID_ID2D1DeviceContext4_L,   0x8c427831, 0x3d90, 0x4476, 0xb6, 0x47, 0xc4, 0xfa, 0xe3, 0x49, 0xe4, 0xdb);
DEFINE_GUID(IID_ID2D1GdiMetafileSink_L,  0x82237326, 0x8111, 0x4f7c, 0xbc, 0xf4, 0xb5, 0xc1, 0x17, 0x55, 0x64, 0xfe);
DEFINE_GUID(IID_ID2D1GdiMetafileSink1_L, 0xfd0ecb6b, 0x91e6, 0x411e, 0x86, 0x55, 0x39, 0x5e, 0x76, 0x0f, 0x91, 0xb4);
DEFINE_GUID(IID_ISeqStream_L,            0x0c733a30, 0x2a1c, 0x11ce, 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d);
DEFINE_GUID(IID_IStream_L,               0x0000000c, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(CLSID_D2D12DAffine_L,        0x6aa97485, 0x6354, 0x4cfc, 0x90, 0x8c, 0xe4, 0xa7, 0x4f, 0x62, 0xc9, 0x6c);
DEFINE_GUID(IID_IDWriteFactory_L,        0xb859ee5a, 0xd838, 0x4b5b, 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48);
DEFINE_GUID(IID_IDWriteFontFace2_L,      0xd8b768ff, 0x64bc, 0x4e66, 0x98, 0x2b, 0xec, 0x8e, 0x87, 0xf6, 0x93, 0xf7);
DEFINE_GUID(IID_IDWriteFontFace3_L,      0xd37d7598, 0x09be, 0x4222, 0xa2, 0x36, 0x20, 0x81, 0x34, 0x1c, 0xc1, 0xf2);
DEFINE_GUID(IID_IDWriteRenderingParams2_L, 0xf9d711c3, 0x9777, 0x40ae, 0x87, 0xe8, 0x3e, 0x5a, 0xf9, 0xbf, 0x09, 0x48);
DEFINE_GUID(IID_IDWriteRenderingParams3_L, 0xb7924baa, 0x391b, 0x412a, 0x8c, 0x5c, 0xe4, 0x4c, 0xc2, 0xd8, 0x67, 0xdc);
DEFINE_GUID(IID_IDWriteTextRenderer1_L,  0xd3e0e934, 0x22a0, 0x427e, 0xaa, 0xe4, 0x7d, 0x95, 0x74, 0xb5, 0x9d, 0xb1);

/* ---- VEH + setjmp helper for SEH unwind leak checks ---- */
static DWORD g_veh_tid = 0;
static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static jmp_buf g_veh_jmp;

static LONG CALLBACK test_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_veh_armed && GetCurrentThreadId() == g_veh_tid && code == TEST_SEH_CODE) {
        g_veh_code = code;
        g_veh_armed = 0;
        longjmp(g_veh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static ULONG get_refcount(void *unk)
{
    IUnknown_AddRef((IUnknown *)unk);
    return IUnknown_Release((IUnknown *)unk);
}

/* ---- Allocate an N-slot vtable right before a PAGE_NOACCESS guard page ---- */
static void **alloc_trunc_vtbl(size_t n_slots, void **src_slots, void **out_region)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    size_t ps = si.dwPageSize ? si.dwPageSize : 4096;
    char *mem = (char *)VirtualAlloc(NULL, ps * 2, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!mem) return NULL;
    DWORD old = 0;
    VirtualProtect(mem + ps, ps, PAGE_NOACCESS, &old);
    void **vt = (void **)(mem + ps - n_slots * sizeof(void *));
    for (size_t i = 0; i < n_slots; i++) vt[i] = src_slots[i];
    *out_region = mem;
    return vt;
}

/* ---- ID2D1Multithread off-FLock probe ---- */
typedef void (WINAPI *pMtEnter)(void *);
typedef void (WINAPI *pMtLeave)(void *);
static DWORD WINAPI mt_probe_worker(LPVOID arg)
{
    void *mt = arg;
    ((pMtEnter)SLOT(mt, 4))(mt);
    ((pMtLeave)SLOT(mt, 5))(mt);
    return 1;
}
static int check_mt_unlocked(void *mt)
{
    HANDLE th = CreateThread(NULL, 0, mt_probe_worker, mt, 0, NULL);
    if (!th) return 0;
    DWORD w = WaitForSingleObject(th, 1500);
    DWORD code = 0;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &code);
    else TerminateThread(th, 0);
    CloseHandle(th);
    return w == WAIT_OBJECT_0 && code == 1;
}

static HRESULT make_d3d_dxgi(ID3D11Device **out_dev, ID3D11DeviceContext **out_ctx, IDXGIDevice **out_dxgi)
{
    *out_dev = NULL; *out_ctx = NULL; *out_dxgi = NULL;
    HMODULE m = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                 const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                 ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pD3D11CreateDevice fn = m ? (pD3D11CreateDevice)(void *)GetProcAddress(m, "D3D11CreateDevice") : NULL;
    if (!fn) return E_FAIL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    HRESULT hr = fn(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    &fl, 1, D3D11_SDK_VERSION, out_dev, NULL, out_ctx);
    if (FAILED(hr) || !*out_dev) return hr;
    return IUnknown_QueryInterface((IUnknown *)*out_dev, &IID_IDXGIDevice, (void **)out_dxgi);
}

/* =========================================================================
 * 1. H13U-2: CreateGdiMetafile safe s->Release() + CallRefs; GdiMetafile::Stream
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG rel_calls;
    void *qi_target;
    const BYTE *data;
    size_t len;
    size_t pos;
    int throw_on_read;
} TestMetaStream;

static HRESULT STDMETHODCALLTYPE tms_qi(TestMetaStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_ISeqStream_L) || IsEqualIID(iid, &IID_IStream_L)) {
        if (s->qi_target) { *out = s->qi_target; return S_OK; }
        *out = s;
        InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tms_addref(TestMetaStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE tms_release(TestMetaStream *s)
{
    InterlockedIncrement(&s->rel_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT STDMETHODCALLTYPE tms_read(TestMetaStream *s, void *buf, ULONG cb, ULONG *got)
{
    if (s->throw_on_read) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    size_t rem = s->pos < s->len ? s->len - s->pos : 0;
    ULONG n = rem < cb ? (ULONG)rem : cb;
    if (n) memcpy(buf, s->data + s->pos, n);
    s->pos += n;
    if (got) *got = n;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tms_write(TestMetaStream *s, const void *b, ULONG c, ULONG *w)
{ (void)s; (void)b; (void)c; if (w) *w = 0; return E_NOTIMPL; }
static void *g_tms_vtbl[5] = { (void *)tms_qi, (void *)tms_addref, (void *)tms_release, (void *)tms_read, (void *)tms_write };

typedef struct {
    void **vtbl;
    LONG refs;
    LONG rel_calls;
    void *qi_sink1;
    int throw_on_rec;
    int rec_calls;
} TestMetaSink;

static HRESULT STDMETHODCALLTYPE sink_qi(TestMetaSink *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_ID2D1GdiMetafileSink1_L) && s->qi_sink1) {
        *out = s->qi_sink1;
        if (s->qi_sink1 == s) InterlockedIncrement(&s->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE sink_addref(TestMetaSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG STDMETHODCALLTYPE sink_release(TestMetaSink *s)
{
    InterlockedIncrement(&s->rel_calls);
    return (ULONG)InterlockedDecrement(&s->refs);
}
static HRESULT STDMETHODCALLTYPE sink_proc(TestMetaSink *s, DWORD type, const void *data, DWORD sz)
{
    (void)type; (void)data; (void)sz;
    s->rec_calls++;
    if (s->throw_on_rec) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_proc1(TestMetaSink *s, DWORD type, const void *data, DWORD sz, UINT32 flags)
{
    (void)type; (void)data; (void)sz; (void)flags;
    s->rec_calls++;
    if (s->throw_on_rec) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static void *g_sink_vtbl[5] = { (void *)sink_qi, (void *)sink_addref, (void *)sink_release, (void *)sink_proc, (void *)sink_proc1 };

static void build_minimal_emf(BYTE *buf, size_t *out_len)
{
    memset(buf, 0, 108);
    DWORD htype = 1, hsize = 88, sig = 0x464d4520u;
    int32_t bounds[4] = { 0, 0, 10, 10 };
    int32_t frame[4] = { 0, 0, 1000, 1000 };
    int32_t dev[2] = { 100, 100 }, mm[2] = { 100, 100 };
    memcpy(buf + 0, &htype, 4);
    memcpy(buf + 4, &hsize, 4);
    memcpy(buf + 8, bounds, 16);
    memcpy(buf + 24, frame, 16);
    memcpy(buf + 40, &sig, 4);
    memcpy(buf + 72, dev, 8);
    memcpy(buf + 80, mm, 8);
    DWORD eof_type = 14, eof_size = 20;
    memcpy(buf + 88, &eof_type, 4);
    memcpy(buf + 92, &eof_size, 4);
    *out_len = 108;
}

static void test_h13u2(ID2D1Factory1 *f1)
{
    typedef HRESULT (WINAPI *pCreateGdiMetafile)(ID2D1Factory1 *, IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *pMetaStream)(IUnknown *, void *);
    pCreateGdiMetafile create_mf = (pCreateGdiMetafile)SLOT(f1, 21);

    /* 1a. QI returns 2-slot-before-PAGE_NOACCESS (no Release slot!) -> must NOT SIGSEGV */
    void *reg2 = NULL;
    void **vt2 = alloc_trunc_vtbl(2, g_tms_vtbl, &reg2);
    TestMetaStream bad2 = { vt2, 1, 0, NULL, NULL, 0, 0, 0 };
    TestMetaStream outer = { g_tms_vtbl, 1, 0, &bad2, NULL, 0, 0, 0 };
    IUnknown *mf = NULL;
    HRESULT hr = create_mf(f1, (IUnknown *)&outer, &mf);
    CHECK(hr == E_INVALIDARG && !mf, "H13U-2 CreateGdiMetafile 2-slot s: hr=%#lx mf=%p", (unsigned long)hr, mf);

    /* 1b. QI returns 3-slot-before-PAGE_NOACCESS (valid IUnknown, missing Read) -> must Release once & E_INVALIDARG */
    void *reg3 = NULL;
    void **vt3 = alloc_trunc_vtbl(3, g_tms_vtbl, &reg3);
    TestMetaStream bad3 = { vt3, 1, 0, NULL, NULL, 0, 0, 0 };
    outer.qi_target = &bad3;
    hr = create_mf(f1, (IUnknown *)&outer, &mf);
    CHECK(hr == E_INVALIDARG && !mf && bad3.rel_calls == 1,
          "H13U-2 CreateGdiMetafile 3-slot s: hr=%#lx rel=%ld", (unsigned long)hr, (long)bad3.rel_calls);

    /* 1c. SEH unwind inside s->Read -> must Release s via CallRefs */
    TestMetaStream throw_s = { g_tms_vtbl, 1, 0, NULL, NULL, 0, 0, 1 };
    g_veh_code = 0;
    g_veh_armed = 1;
    if (setjmp(g_veh_jmp) == 0) {
        create_mf(f1, (IUnknown *)&throw_s, &mf);
    }
    g_veh_armed = 0;
    CHECK(g_veh_code == TEST_SEH_CODE && throw_s.rel_calls == 1 && throw_s.refs == 1,
          "H13U-2 CreateGdiMetafile SEH unwind s release: code=%#lx rel=%ld refs=%ld",
          (unsigned long)g_veh_code, (long)throw_s.rel_calls, (long)throw_s.refs);

    /* Create a real minimal EMF metafile for Stream tests */
    BYTE emf[128];
    size_t emf_len = 0;
    build_minimal_emf(emf, &emf_len);
    TestMetaStream good_s = { g_tms_vtbl, 1, 0, NULL, emf, emf_len, 0, 0 };
    hr = create_mf(f1, (IUnknown *)&good_s, &mf);
    CHECK(hr == S_OK && mf != NULL, "H13U-2 CreateGdiMetafile valid EMF: hr=%#lx mf=%p", (unsigned long)hr, mf);

    if (mf) {
        pMetaStream stream_fn = (pMetaStream)SLOT(mf, 4);

        /* 1d. 3-slot sink (missing ProcessRecord) -> E_INVALIDARG without crash */
        void *sreg3 = NULL;
        void **svt3 = alloc_trunc_vtbl(3, g_sink_vtbl, &sreg3);
        TestMetaSink bad_sink = { svt3, 1, 0, NULL, 0, 0 };
        hr = stream_fn(mf, &bad_sink);
        CHECK(hr == E_INVALIDARG, "H13U-2 Stream 3-slot sink: hr=%#lx", (unsigned long)hr);

        /* 1e. 4-slot sink whose QI(Sink1) returns 4-slot-before-PAGE_NOACCESS sink1 -> Release sink1 & E_INVALIDARG */
        void *sreg4 = NULL;
        void **svt4 = alloc_trunc_vtbl(4, g_sink_vtbl, &sreg4);
        TestMetaSink bad_sink1 = { svt4, 1, 0, NULL, 0, 0 };
        TestMetaSink outer_sink = { g_sink_vtbl, 1, 0, &bad_sink1, 0, 0 };
        hr = stream_fn(mf, &outer_sink);
        CHECK(hr == E_INVALIDARG && bad_sink1.rel_calls == 1,
              "H13U-2 Stream 4-slot sink1: hr=%#lx rel=%ld", (unsigned long)hr, (long)bad_sink1.rel_calls);

        /* 1f. SEH unwind inside ProcessRecord1 -> must Release BOTH mf and sink1 */
        ULONG rc_before = get_refcount(mf);
        TestMetaSink throw_sink = { g_sink_vtbl, 1, 0, NULL, 1, 0 };
        throw_sink.qi_sink1 = &throw_sink;
        g_veh_code = 0;
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            stream_fn(mf, &throw_sink);
        }
        g_veh_armed = 0;
        ULONG rc_after = get_refcount(mf);
        CHECK(g_veh_code == TEST_SEH_CODE && rc_after == rc_before && throw_sink.rel_calls == 1 && throw_sink.refs == 1,
              "H13U-2 Stream SEH unwind: code=%#lx rc=%lu->%lu sink_rel=%ld sink_refs=%ld",
              (unsigned long)g_veh_code, (unsigned long)rc_before, (unsigned long)rc_after,
              (long)throw_sink.rel_calls, (long)throw_sink.refs);

        if (sreg3) VirtualFree(sreg3, 0, MEM_RELEASE);
        if (sreg4) VirtualFree(sreg4, 0, MEM_RELEASE);
        REL(mf);
    }
    if (reg2) VirtualFree(reg2, 0, MEM_RELEASE);
    if (reg3) VirtualFree(reg3, 0, MEM_RELEASE);
}

/* =========================================================================
 * 2. H13U-7: SvgGlyphStyle ComBox off-FLock AddRef/Release
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *inner;
    void *mt;
    int addref_calls;
    int addref_ok;
    int release_calls;
    int release_ok;
} DelegBrush;

static HRESULT STDMETHODCALLTYPE db_qi(DelegBrush *b, REFIID iid, void **out)
{
    return IUnknown_QueryInterface(b->inner, iid, out);
}
static ULONG STDMETHODCALLTYPE db_addref(DelegBrush *b)
{
    b->addref_calls++;
    if (b->mt && check_mt_unlocked(b->mt)) b->addref_ok++;
    return (ULONG)InterlockedIncrement(&b->refs);
}
static ULONG STDMETHODCALLTYPE db_release(DelegBrush *b)
{
    b->release_calls++;
    if (b->mt && check_mt_unlocked(b->mt)) b->release_ok++;
    return (ULONG)InterlockedDecrement(&b->refs);
}
static void *g_db_vtbl[3] = { (void *)db_qi, (void *)db_addref, (void *)db_release };

static void test_h13u7(ID2D1DeviceContext *dc, ID2D1SolidColorBrush *real_brush, void *mt)
{
    IUnknown *dc4 = NULL;
    HRESULT hr = IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext4_L, (void **)&dc4);
    CHECK(hr == S_OK && dc4 != NULL, "H13U-7 QI ID2D1DeviceContext4: hr=%#lx", (unsigned long)hr);
    if (!dc4) return;

    typedef HRESULT (WINAPI *pCreateSvgGlyphStyle)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *pSetFill)(IUnknown *, ID2D1Brush *);
    typedef void    (WINAPI *pGetFill)(IUnknown *, ID2D1Brush **);
    typedef HRESULT (WINAPI *pSetStroke)(IUnknown *, ID2D1Brush *, FLOAT, const FLOAT *, UINT32, FLOAT);
    typedef void    (WINAPI *pGetStroke)(IUnknown *, ID2D1Brush **, FLOAT *, FLOAT *, UINT32, FLOAT *);

    IUnknown *style = NULL;
    hr = ((pCreateSvgGlyphStyle)SLOT(dc4, DC_BASE + DC4_CREATE_SVG_GLYPH_STYLE))(dc4, &style);
    CHECK(hr == S_OK && style != NULL, "H13U-7 CreateSvgGlyphStyle: hr=%#lx", (unsigned long)hr);
    if (style) {
        DelegBrush wrap = { g_db_vtbl, 1, (IUnknown *)real_brush, mt, 0, 0, 0, 0 };
        hr = ((pSetFill)SLOT(style, 4))(style, (ID2D1Brush *)&wrap);
        CHECK(hr == S_OK && wrap.addref_calls == 1 && wrap.addref_ok == 1,
              "H13U-7 SetFill off-FLock: hr=%#lx ar=%d/%d", (unsigned long)hr, wrap.addref_ok, wrap.addref_calls);

        ID2D1Brush *got = NULL;
        ((pGetFill)SLOT(style, 5))(style, &got);
        CHECK(got == (ID2D1Brush *)&wrap && wrap.addref_calls == 2 && wrap.addref_ok == 2,
              "H13U-7 GetFill off-FLock: got=%p ar=%d/%d", got, wrap.addref_ok, wrap.addref_calls);
        if (got) IUnknown_Release((IUnknown *)got);

        hr = ((pSetStroke)SLOT(style, 6))(style, (ID2D1Brush *)&wrap, 2.0f, NULL, 0, 0.0f);
        CHECK(hr == S_OK && wrap.addref_calls == 3 && wrap.addref_ok == 3,
              "H13U-7 SetStroke off-FLock: hr=%#lx ar=%d/%d", (unsigned long)hr, wrap.addref_ok, wrap.addref_calls);

        got = NULL;
        FLOAT sw = 0;
        ((pGetStroke)SLOT(style, 8))(style, &got, &sw, NULL, 0, NULL);
        CHECK(got == (ID2D1Brush *)&wrap && sw == 2.0f && wrap.addref_calls == 4 && wrap.addref_ok == 4,
              "H13U-7 GetStroke off-FLock: got=%p sw=%f ar=%d/%d", got, sw, wrap.addref_ok, wrap.addref_calls);
        if (got) IUnknown_Release((IUnknown *)got);

        /* Clear fill & release style -> both Releases run off-FLock */
        ((pSetFill)SLOT(style, 4))(style, NULL);
        REL(style);
        CHECK(wrap.release_calls == 4 && wrap.release_ok == 4 && wrap.refs == 1,
              "H13U-7 Release off-FLock: rel=%d/%d refs=%ld", wrap.release_ok, wrap.release_calls, (long)wrap.refs);
    }
    REL(dc4);
}

/* =========================================================================
 * 3. H13U-3: DrawGlyphRun/DrawGlyphRun1 off-FLock run/desc/IDWriteFontFace
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    void *mt;
    int addref_calls, addref_ok;
    int metrics_calls, metrics_ok;
    int dgm_calls, dgm_ok;
    int outline_calls, outline_ok;
    /* R1-1 / R1-2 / R1-3 hooks */
    ID2D1DeviceContext *detach_dc;
    ID2D1CommandList *release_cl;
    int null_addref_in_outline;
    ID2D1DeviceContext *reenter_dc;
    ID2D1SolidColorBrush *reenter_brush;
    void *reenter_tr1;
    int reenter_done;
} CustomFontFace;

static HRESULT STDMETHODCALLTYPE cff_qi(CustomFontFace *f, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = f; InterlockedIncrement(&f->refs); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE cff_addref(CustomFontFace *f)
{
    f->addref_calls++;
    if (f->mt && check_mt_unlocked(f->mt)) f->addref_ok++;
    if (f->detach_dc) {
        ID2D1DeviceContext *dc = f->detach_dc;
        ID2D1CommandList *cl = f->release_cl;
        f->detach_dc = NULL;
        f->release_cl = NULL;
        ID2D1DeviceContext_SetTarget(dc, NULL);
        if (cl) IUnknown_Release((IUnknown *)cl);
    }
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG STDMETHODCALLTYPE cff_release(CustomFontFace *f)
{
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT STDMETHODCALLTYPE cff_stub(void) { return E_NOTIMPL; }
static void STDMETHODCALLTYPE cff_metrics(CustomFontFace *f, DWRITE_FONT_METRICS *m)
{
    f->metrics_calls++;
    if (f->mt && check_mt_unlocked(f->mt)) f->metrics_ok++;
    memset(m, 0, sizeof(*m));
    m->designUnitsPerEm = 1000;
    m->ascent = 800;
    m->descent = 200;
}
static HRESULT STDMETHODCALLTYPE cff_dgm(CustomFontFace *f, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL sw)
{
    (void)g; (void)sw;
    f->dgm_calls++;
    if (f->mt && check_mt_unlocked(f->mt)) f->dgm_ok++;
    for (UINT32 i = 0; i < n; i++) {
        memset(&m[i], 0, sizeof(m[i]));
        m[i].advanceWidth = 500;
    }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE cff_outline(CustomFontFace *f, FLOAT em, const UINT16 *g, const FLOAT *adv,
                                             const DWRITE_GLYPH_OFFSET *off, UINT32 n, BOOL sw, BOOL rtl,
                                             ID2D1SimplifiedGeometrySink *sink)
{
    (void)em; (void)g; (void)adv; (void)off; (void)n; (void)sw; (void)rtl;
    f->outline_calls++;
    if (f->mt && check_mt_unlocked(f->mt)) f->outline_ok++;
    if (f->null_addref_in_outline) {
        f->null_addref_in_outline = 0;
        f->vtbl[1] = NULL;
    }
    if (f->reenter_dc && !f->reenter_done) {
        f->reenter_done = 1;
        UINT16 g2 = 2;
        DWRITE_GLYPH_RUN r2 = { (IDWriteFontFace *)f, 16.0f, 1, &g2, NULL, NULL, FALSE, 0 };
        D2D1_POINT_2F p20 = { 20.0f, 20.0f };
        ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)f->reenter_dc, p20,
                                       &r2, (ID2D1Brush *)f->reenter_brush, DWRITE_MEASURING_MODE_NATURAL);
    }
    if (f->reenter_tr1 && !f->reenter_done) {
        f->reenter_done = 1;
        typedef HRESULT (WINAPI *pDrawGlyphRun1)(void *, void *, FLOAT, FLOAT, UINT32, DWRITE_MEASURING_MODE,
                                                 const DWRITE_GLYPH_RUN *, const DWRITE_GLYPH_RUN_DESCRIPTION *, IUnknown *);
        UINT16 g2 = 2;
        DWRITE_GLYPH_RUN r2 = { (IDWriteFontFace *)f, 300.0f, 1, &g2, NULL, NULL, FALSE, 0 };
        ((pDrawGlyphRun1)SLOT(f->reenter_tr1, 10))(f->reenter_tr1, NULL, 5.0f, 5.0f, 2, DWRITE_MEASURING_MODE_NATURAL, &r2, NULL, NULL);
    }
    if (sink) {
        D2D1_POINT_2F p0 = { 0.0f, 0.0f };
        D2D1_POINT_2F pts[2] = { { 10.0f, 0.0f }, { 10.0f, 10.0f } };
        ID2D1SimplifiedGeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
        ID2D1SimplifiedGeometrySink_AddLines(sink, pts, 2);
        ID2D1SimplifiedGeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
    }
    return S_OK;
}
static void *g_cff_vtbl[18] = {
    (void *)cff_qi, (void *)cff_addref, (void *)cff_release,
    (void *)cff_stub, (void *)cff_stub, (void *)cff_stub, (void *)cff_stub, (void *)cff_stub,
    (void *)cff_metrics, (void *)cff_stub, (void *)cff_dgm,
    (void *)cff_stub, (void *)cff_stub, (void *)cff_stub, (void *)cff_outline,
    (void *)cff_stub, (void *)cff_stub, (void *)cff_stub
};

#define DC_BEGIN(dc) ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)(dc))
#define DC_END(dc) ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)(dc), NULL, NULL)
#define DC_DRAW_GLYPH_RUN1(dc, o, r, d, b, m) ((dc)->lpVtbl->DrawGlyphRun((dc), (o), (r), (d), (b), (m)))
#define DC_FILL_OPACITY_MASK1(dc, mk, b, dst, src) ((dc)->lpVtbl->FillOpacityMask((dc), (mk), (b), (dst), (src)))
#define DC_SET_AA(dc, m) ID2D1RenderTarget_SetAntialiasMode((ID2D1RenderTarget *)(dc), (m))

static void test_h13u3(ID2D1DeviceContext *dc, ID2D1Bitmap1 *bmp, ID2D1SolidColorBrush *brush, void *mt)
{
    D2D1_POINT_2F org = { 10.0f, 20.0f };
    UINT16 gi[1] = { 1 };

    /* 3a. Direct draw: bad run / bad desc / truncated fontFace -> E_INVALIDARG, no tt_host_fault_fatal */
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp);
    DC_BEGIN(dc);
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, (const DWRITE_GLYPH_RUN *)BAD_PTR, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    HRESULT hr = DC_END(dc);
    CHECK(hr == E_INVALIDARG, "H13U-3 DrawGlyphRun(BAD_PTR): hr=%#lx", (unsigned long)hr);

    void *freg3 = NULL;
    void **fvt3 = alloc_trunc_vtbl(3, g_cff_vtbl, &freg3);
    CustomFontFace bad_ff = { fvt3, 1, NULL, 0, 0, 0, 0, 0, 0, 0, 0 };
    DWRITE_GLYPH_RUN bad_run = { (IDWriteFontFace *)&bad_ff, 16.0f, 1, gi, NULL, NULL, FALSE, 0 };
    DC_BEGIN(dc);
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &bad_run, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    hr = DC_END(dc);
    CHECK(hr == E_INVALIDARG, "H13U-3 DrawGlyphRun(3-slot fontFace): hr=%#lx", (unsigned long)hr);

    /* 3b. Direct draw: custom fontFace on atlas path (glyphAdvances == NULL) + large-em outline path.
     * Device::faces caches a COM reference to fontFace until Device destruction, so keep it static. */
    static CustomFontFace ff;
    memset(&ff, 0, sizeof(ff));
    ff.vtbl = g_cff_vtbl;
    ff.refs = 1;
    ff.mt = mt;
    DWRITE_GLYPH_RUN atlas_run = { (IDWriteFontFace *)&ff, 16.0f, 1, gi, NULL, NULL, FALSE, 0 };
    DC_BEGIN(dc);
    DC_DRAW_GLYPH_RUN1(dc, org, &atlas_run, (const DWRITE_GLYPH_RUN_DESCRIPTION *)BAD_PTR, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    hr = DC_END(dc);
    CHECK(hr == E_INVALIDARG, "H13U-3 DrawGlyphRun1(BAD_PTR desc): hr=%#lx", (unsigned long)hr);

    DC_BEGIN(dc);
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &atlas_run, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    hr = DC_END(dc);
    CHECK(hr == S_OK && ff.metrics_calls > 0 && ff.metrics_ok == ff.metrics_calls &&
          ff.dgm_calls > 0 && ff.dgm_ok == ff.dgm_calls &&
          ff.outline_calls > 0 && ff.outline_ok == ff.outline_calls &&
          ff.addref_calls > 0 && ff.addref_ok == ff.addref_calls,
          "H13U-3 atlas off-FLock: hr=%#lx m=%d/%d dgm=%d/%d out=%d/%d ar=%d/%d",
          (unsigned long)hr, ff.metrics_ok, ff.metrics_calls, ff.dgm_ok, ff.dgm_calls,
          ff.outline_ok, ff.outline_calls, ff.addref_ok, ff.addref_calls);

    int prev_out = ff.outline_calls;
    DWRITE_GLYPH_RUN big_run = { (IDWriteFontFace *)&ff, 300.0f, 1, gi, NULL, NULL, FALSE, 0 };
    DC_BEGIN(dc);
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &big_run, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    hr = DC_END(dc);
    CHECK(hr == S_OK && ff.outline_calls > prev_out && ff.outline_ok == ff.outline_calls,
          "H13U-3 outline_run off-FLock: hr=%#lx out=%d/%d", (unsigned long)hr, ff.outline_ok, ff.outline_calls);

    /* 3c. CommandList::glyphs + Measure::DrawGlyphRun */
    ID2D1CommandList *cl = NULL;
    hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
    CHECK(hr == S_OK && cl != NULL, "H13U-3 CreateCommandList: hr=%#lx", (unsigned long)hr);
    if (cl) {
        int prev_ar = ff.addref_calls;
        int prev_ol = ff.outline_calls;
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl);
        DC_BEGIN(dc);
        DC_DRAW_GLYPH_RUN1(dc, org, &atlas_run, NULL, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
        hr = DC_END(dc);
        CHECK(hr == S_OK && ff.addref_calls > prev_ar && ff.addref_ok == ff.addref_calls,
              "H13U-3 CommandList::glyphs AddRef off-FLock: hr=%#lx ar=%d/%d",
              (unsigned long)hr, ff.addref_ok, ff.addref_calls);
        typedef HRESULT (WINAPI *pClClose)(ID2D1CommandList *);
        hr = ((pClClose)SLOT(cl, 5))(cl);
        CHECK(hr == S_OK, "H13U-3 CommandList::Close: hr=%#lx", (unsigned long)hr);
        D2D1_RECT_F lb = {};
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp);
        hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)cl, &lb);
        CHECK(hr == S_OK && ff.outline_calls > prev_ol && ff.outline_ok == ff.outline_calls,
              "H13U-3 Measure::DrawGlyphRun off-FLock: hr=%#lx out=%d/%d",
              (unsigned long)hr, ff.outline_ok, ff.outline_calls);
        REL(cl);
    }

    /* 3d. CommandList recording with BAD_PTR run & BAD_PTR desc */
    ID2D1CommandList *cl2 = NULL;
    if (SUCCEEDED(ID2D1DeviceContext_CreateCommandList(dc, &cl2)) && cl2) {
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl2);
        DC_BEGIN(dc);
        DC_DRAW_GLYPH_RUN1(dc, org, (const DWRITE_GLYPH_RUN *)BAD_PTR, NULL, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
        hr = DC_END(dc);
        CHECK(hr == E_INVALIDARG, "H13U-3 CommandList DrawGlyphRun1(BAD_PTR run): hr=%#lx", (unsigned long)hr);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp);
        REL(cl2);
    }

    /* 3e. R1-1: CommandList::glyphs UAF + detached-list guard across FUnlock */
    ID2D1CommandList *cl_uaf = NULL;
    if (SUCCEEDED(ID2D1DeviceContext_CreateCommandList(dc, &cl_uaf)) && cl_uaf) {
        static CustomFontFace ff_uaf;
        memset(&ff_uaf, 0, sizeof(ff_uaf));
        ff_uaf.vtbl = g_cff_vtbl;
        ff_uaf.refs = 1;
        ff_uaf.detach_dc = dc;
        ff_uaf.release_cl = cl_uaf;
        DWRITE_GLYPH_RUN urun = { (IDWriteFontFace *)&ff_uaf, 16.0f, 1, gi, NULL, NULL, FALSE, 0 };
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl_uaf);
        DC_BEGIN(dc);
        DC_DRAW_GLYPH_RUN1(dc, org, &urun, NULL, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
        hr = DC_END(dc);
        CHECK(hr == D2DERR_WRONG_STATE_VAL && ff_uaf.refs == 1,
              "H13U-3 R1-1 CommandList::glyphs UAF on detach+release: hr=%#lx refs=%ld",
              (unsigned long)hr, (long)ff_uaf.refs);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp);
    }

    /* 3f. R1-2: glyph_slot unchecked com_addref_safe failure + re-entrant duplicate-face convergence */
    static void *mut_vtbl[18];
    memcpy(mut_vtbl, g_cff_vtbl, sizeof(mut_vtbl));
    static CustomFontFace ff_bad_ar;
    memset(&ff_bad_ar, 0, sizeof(ff_bad_ar));
    ff_bad_ar.vtbl = mut_vtbl;
    ff_bad_ar.refs = 1;
    ff_bad_ar.null_addref_in_outline = 1;
    DWRITE_GLYPH_RUN bad_ar_run = { (IDWriteFontFace *)&ff_bad_ar, 16.0f, 1, gi, NULL, NULL, FALSE, 0 };
    DC_BEGIN(dc);
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &bad_ar_run, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    hr = DC_END(dc);
    CHECK(hr == E_INVALIDARG && ff_bad_ar.refs == 1,
          "H13U-3 R1-2 glyph_slot com_addref_safe failure: hr=%#lx refs=%ld", (unsigned long)hr, (long)ff_bad_ar.refs);

    static CustomFontFace ff_dup;
    memset(&ff_dup, 0, sizeof(ff_dup));
    ff_dup.vtbl = g_cff_vtbl;
    ff_dup.refs = 1;
    ff_dup.reenter_dc = dc;
    ff_dup.reenter_brush = brush;
    DWRITE_GLYPH_RUN dup_run = { (IDWriteFontFace *)&ff_dup, 16.0f, 1, gi, NULL, NULL, FALSE, 0 };
    DC_BEGIN(dc);
    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &dup_run, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
    hr = DC_END(dc);
    CHECK(hr == S_OK && ff_dup.reenter_done == 1 && ff_dup.refs == 2,
          "H13U-3 R1-2 glyph_slot re-entrant dup face ref balance: hr=%#lx done=%d refs=%ld",
          (unsigned long)hr, ff_dup.reenter_done, (long)ff_dup.refs);

    ff.mt = NULL;
    if (freg3) VirtualFree(freg3, 0, MEM_RELEASE);
}

/* =========================================================================
 * 4. H13U-4: DrawText / DrawTextLayout / TextRenderer::DrawInlineObject
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    void *mt;
    int draw_calls, draw_ok;
} CustomInline;

static HRESULT STDMETHODCALLTYPE ci_qi(CustomInline *o, REFIID iid, void **out)
{ (void)o; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE ci_addref(CustomInline *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG STDMETHODCALLTYPE ci_release(CustomInline *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT STDMETHODCALLTYPE ci_draw(CustomInline *o, void *ctx, IDWriteTextRenderer *r, FLOAT x, FLOAT y, BOOL sw, BOOL rtl, IUnknown *eff)
{
    (void)ctx; (void)r; (void)x; (void)y; (void)sw; (void)rtl; (void)eff;
    o->draw_calls++;
    if (o->mt && check_mt_unlocked(o->mt)) o->draw_ok++;
    return S_OK;
}
static void *g_ci_vtbl[4] = { (void *)ci_qi, (void *)ci_addref, (void *)ci_release, (void *)ci_draw };

typedef struct {
    void **vtbl;
    LONG refs;
    void *mt;
    IDWriteInlineObject *good_inl;
    IDWriteInlineObject *bad_inl;
    int draw_calls, draw_ok;
    HRESULT bad_inl_hr;
    int throw_on_draw;
    CustomFontFace *reenter_vert_ff;
} CustomLayout;

static HRESULT STDMETHODCALLTYPE cl_qi(CustomLayout *l, REFIID iid, void **out)
{ (void)l; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE cl_addref(CustomLayout *l) { return (ULONG)InterlockedIncrement(&l->refs); }
static ULONG STDMETHODCALLTYPE cl_release(CustomLayout *l) { return (ULONG)InterlockedDecrement(&l->refs); }
static HRESULT STDMETHODCALLTYPE cl_stub(void) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE cl_draw(CustomLayout *l, void *ctx, IDWriteTextRenderer *r, FLOAT x, FLOAT y)
{
    l->draw_calls++;
    if (l->mt && check_mt_unlocked(l->mt)) l->draw_ok++;
    if (l->throw_on_draw) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (l->reenter_vert_ff) {
        void *tr1 = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)r, &IID_IDWriteTextRenderer1_L, &tr1)) && tr1) {
            typedef HRESULT (WINAPI *pDrawGlyphRun1)(void *, void *, FLOAT, FLOAT, UINT32, DWRITE_MEASURING_MODE,
                                                     const DWRITE_GLYPH_RUN *, const DWRITE_GLYPH_RUN_DESCRIPTION *, IUnknown *);
            l->reenter_vert_ff->reenter_tr1 = tr1;
            l->reenter_vert_ff->reenter_done = 0;
            UINT16 g1 = 1;
            DWRITE_GLYPH_RUN r1 = { (IDWriteFontFace *)l->reenter_vert_ff, 300.0f, 1, &g1, NULL, NULL, FALSE, 0 };
            ((pDrawGlyphRun1)SLOT(tr1, 10))(tr1, ctx, x, y, 1, DWRITE_MEASURING_MODE_NATURAL, &r1, NULL, NULL);
            l->reenter_vert_ff->reenter_tr1 = NULL;
            IUnknown_Release((IUnknown *)tr1);
        }
        return S_OK;
    }
    if (l->bad_inl)
        l->bad_inl_hr = IDWriteTextRenderer_DrawInlineObject(r, ctx, x, y, l->bad_inl, FALSE, FALSE, NULL);
    if (l->good_inl)
        return IDWriteTextRenderer_DrawInlineObject(r, ctx, x, y, l->good_inl, FALSE, FALSE, NULL);
    return S_OK;
}
static void *g_cl_vtbl[60];

static void test_h13u4(ID2D1DeviceContext *dc, ID2D1Bitmap1 *bmp, ID2D1SolidColorBrush *brush,
                       IDWriteTextFormat *fmt, void *mt)
{
    for (int i = 0; i < 60; i++) g_cl_vtbl[i] = (void *)cl_stub;
    g_cl_vtbl[0] = (void *)cl_qi;
    g_cl_vtbl[1] = (void *)cl_addref;
    g_cl_vtbl[2] = (void *)cl_release;
    g_cl_vtbl[58] = (void *)cl_draw;

    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp);
    D2D1_POINT_2F p0 = { 0.0f, 0.0f };
    D2D1_POINT_2F p5 = { 5.0f, 5.0f };

    /* 4a. DrawText with BAD_PTR rect -> E_INVALIDARG, no tt_host_fault_fatal */
    DC_BEGIN(dc);
    ID2D1RenderTarget_DrawText((ID2D1RenderTarget *)dc, L"Hi", 2, fmt, (const D2D1_RECT_F *)BAD_PTR,
                               (ID2D1Brush *)brush, D2D1_DRAW_TEXT_OPTIONS_NONE, DWRITE_MEASURING_MODE_NATURAL);
    HRESULT hr = DC_END(dc);
    CHECK(hr == E_INVALIDARG, "H13U-4 DrawText(BAD_PTR rect): hr=%#lx", (unsigned long)hr);

    /* 4b. DrawTextLayout with BAD_PTR and truncated 10-slot layout -> E_INVALIDARG */
    void *lreg10 = NULL;
    void **lvt10 = alloc_trunc_vtbl(10, g_cl_vtbl, &lreg10);
    CustomLayout bad_lay = { lvt10, 1, NULL, NULL, NULL, 0, 0, S_OK, 0 };
    DC_BEGIN(dc);
    ID2D1RenderTarget_DrawTextLayout((ID2D1RenderTarget *)dc, p0,
                                     (IDWriteTextLayout *)&bad_lay, (ID2D1Brush *)brush, D2D1_DRAW_TEXT_OPTIONS_NONE);
    hr = DC_END(dc);
    CHECK(hr == E_INVALIDARG, "H13U-4 DrawTextLayout(10-slot layout): hr=%#lx", (unsigned long)hr);

    /* 4c. Custom layout & inline object run off-FLock; truncated 3-slot inline object returns E_INVALIDARG */
    void *ireg3 = NULL;
    void **ivt3 = alloc_trunc_vtbl(3, g_ci_vtbl, &ireg3);
    CustomInline bad_inl = { ivt3, 1, NULL, 0, 0 };
    CustomInline good_inl = { g_ci_vtbl, 1, mt, 0, 0 };
    CustomLayout lay = { g_cl_vtbl, 1, mt, (IDWriteInlineObject *)&good_inl, (IDWriteInlineObject *)&bad_inl, 0, 0, S_OK, 0 };

    DC_BEGIN(dc);
    ID2D1RenderTarget_DrawTextLayout((ID2D1RenderTarget *)dc, p5,
                                     (IDWriteTextLayout *)&lay, (ID2D1Brush *)brush, D2D1_DRAW_TEXT_OPTIONS_NONE);
    hr = DC_END(dc);
    CHECK(hr == S_OK && lay.draw_calls == 1 && lay.draw_ok == 1 &&
          lay.bad_inl_hr == E_INVALIDARG && good_inl.draw_calls == 1 && good_inl.draw_ok == 1,
          "H13U-4 DrawTextLayout+DrawInlineObject off-FLock: hr=%#lx lay=%d/%d bad_inl=%#lx inl=%d/%d",
          (unsigned long)hr, lay.draw_ok, lay.draw_calls, (unsigned long)lay.bad_inl_hr, good_inl.draw_ok, good_inl.draw_calls);

    /* 4d. SEH unwind out of custom layout Draw -> FLock unlocked & EndDraw still works cleanly */
    lay.throw_on_draw = 1;
    DC_BEGIN(dc);
    g_veh_code = 0;
    g_veh_armed = 1;
    if (setjmp(g_veh_jmp) == 0) {
        ID2D1RenderTarget_DrawTextLayout((ID2D1RenderTarget *)dc, p0,
                                         (IDWriteTextLayout *)&lay, (ID2D1Brush *)brush, D2D1_DRAW_TEXT_OPTIONS_NONE);
    }
    g_veh_armed = 0;
    CHECK(g_veh_code == TEST_SEH_CODE && check_mt_unlocked(mt),
          "H13U-4 DrawTextLayout SEH unwind FLock unlocked: code=%#lx", (unsigned long)g_veh_code);
    hr = DC_END(dc);
    CHECK(hr == S_OK, "H13U-4 EndDraw after SEH unwind: hr=%#lx", (unsigned long)hr);

    /* 4e. R1-3: Re-entrant vertical TextRenderer::turned preserves outer rt->xf */
    static CustomFontFace ff_vert;
    memset(&ff_vert, 0, sizeof(ff_vert));
    ff_vert.vtbl = g_cff_vtbl;
    ff_vert.refs = 1;
    CustomLayout vlay = { g_cl_vtbl, 1, NULL, NULL, NULL, 0, 0, S_OK, 0, &ff_vert };
    D2D1_MATRIX_3X2_F orig_xf = { { { 2.0f, 0.0f, 0.0f, 3.0f, 7.0f, 11.0f } } };
    D2D1_MATRIX_3X2_F id_xf   = { { { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f } } };
    D2D1_MATRIX_3X2_F after_xf = {};
    ID2D1RenderTarget_SetTransform((ID2D1RenderTarget *)dc, &orig_xf);
    DC_BEGIN(dc);
    ID2D1RenderTarget_DrawTextLayout((ID2D1RenderTarget *)dc, p5,
                                     (IDWriteTextLayout *)&vlay, (ID2D1Brush *)brush, D2D1_DRAW_TEXT_OPTIONS_NONE);
    ID2D1RenderTarget_GetTransform((ID2D1RenderTarget *)dc, &after_xf);
    hr = DC_END(dc);
    ID2D1RenderTarget_SetTransform((ID2D1RenderTarget *)dc, &id_xf);
    CHECK(hr == S_OK && ff_vert.reenter_done == 1 &&
          memcmp(&after_xf, &orig_xf, sizeof(orig_xf)) == 0,
          "H13U-4 R1-3 re-entrant vertical turned preserves xf: hr=%#lx reenter=%d xf=(%f,%f,%f,%f,%f,%f)",
          (unsigned long)hr, ff_vert.reenter_done,
          after_xf._11, after_xf._12, after_xf._21, after_xf._22, after_xf._31, after_xf._32);

    if (lreg10) VirtualFree(lreg10, 0, MEM_RELEASE);
    if (ireg3) VirtualFree(ireg3, 0, MEM_RELEASE);
}

/* =========================================================================
 * 5. H13U-5: HwndRTObj::Resize bad ptr + failure clears drawing state
 * ========================================================================= */
static void test_h13u5(ID2D1Factory1 *f1)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H13U5Wnd";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, L"H13U5Wnd", L"H13U5", WS_OVERLAPPEDWINDOW,
                                0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "H13U-5 CreateWindowExW");
    if (!hwnd) return;

    D2D1_RENDER_TARGET_PROPERTIES rp = {};
    rp.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    rp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    rp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    D2D1_HWND_RENDER_TARGET_PROPERTIES hp = {};
    hp.hwnd = hwnd;
    hp.pixelSize.width = 64;
    hp.pixelSize.height = 64;
    hp.presentOptions = D2D1_PRESENT_OPTIONS_IMMEDIATELY;

    ID2D1HwndRenderTarget *hrt = NULL;
    HRESULT hr = ID2D1Factory_CreateHwndRenderTarget((ID2D1Factory *)f1, &rp, &hp, &hrt);
    CHECK(hr == S_OK && hrt != NULL, "H13U-5 CreateHwndRenderTarget: hr=%#lx", (unsigned long)hr);
    if (hrt) {
        /* 5a. Resize(BAD_PTR) -> E_INVALIDARG without crash */
        hr = ID2D1HwndRenderTarget_Resize(hrt, (const D2D1_SIZE_U *)BAD_PTR);
        CHECK(hr == E_INVALIDARG, "H13U-5 Resize(BAD_PTR): hr=%#lx", (unsigned long)hr);

        /* 5b. Mid-frame failing Resize (> MAX_BITMAP=16384) must not crash DXVK or wedge drawing state */
        ID2D1HwndRenderTarget_BeginDraw(hrt);
        D2D1_SIZE_U huge = { 16385u, 16u };
        hr = ID2D1HwndRenderTarget_Resize(hrt, &huge);
        CHECK(FAILED(hr), "H13U-5 Resize(>MAX_BITMAP) failed as expected: hr=%#lx", (unsigned long)hr);

        hr = ID2D1HwndRenderTarget_EndDraw(hrt, NULL, NULL);
        CHECK(hr == S_OK, "H13U-5 EndDraw after failed Resize: hr=%#lx", (unsigned long)hr);

        D2D1_SIZE_U ok_sz = { 32, 32 };
        hr = ID2D1HwndRenderTarget_Resize(hrt, &ok_sz);
        CHECK(hr == S_OK, "H13U-5 Resize(32x32) recovery: hr=%#lx", (unsigned long)hr);

        ID2D1HwndRenderTarget_BeginDraw(hrt);
        hr = ID2D1HwndRenderTarget_EndDraw(hrt, NULL, NULL);
        CHECK(hr == S_OK, "H13U-5 BeginDraw/EndDraw after Resize (not wedged): hr=%#lx", (unsigned long)hr);

        /* 5c. R1-4: Mid-frame PushAxisAlignedClip + PushLayer + Resize keeps layer/clip state valid */
        ID2D1Layer *layer = NULL;
        hr = ID2D1RenderTarget_CreateLayer((ID2D1RenderTarget *)hrt, NULL, &layer);
        CHECK(hr == S_OK && layer != NULL, "H13U-5 R1-4 CreateLayer: hr=%#lx", (unsigned long)hr);
        if (layer) {
            D2D1_RECT_F clip_r = { 0.0f, 0.0f, 16.0f, 16.0f };
            D2D1_LAYER_PARAMETERS lp = {};
            lp.contentBounds = clip_r;
            lp.maskTransform = (D2D1_MATRIX_3X2_F){ { { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f } } };
            lp.opacity = 1.0f;
            ID2D1HwndRenderTarget_BeginDraw(hrt);
            ID2D1RenderTarget_PushAxisAlignedClip((ID2D1RenderTarget *)hrt, &clip_r, D2D1_ANTIALIAS_MODE_ALIASED);
            ID2D1RenderTarget_PushLayer((ID2D1RenderTarget *)hrt, &lp, layer);
            /* Failing Resize (> MAX_BITMAP) leaves clip/layer intact; Pop + EndDraw succeeds */
            hr = ID2D1HwndRenderTarget_Resize(hrt, &huge);
            CHECK(FAILED(hr), "H13U-5 R1-4 Resize(>MAX_BITMAP) with pushed layer: hr=%#lx", (unsigned long)hr);
            ID2D1RenderTarget_PopLayer((ID2D1RenderTarget *)hrt);
            ID2D1RenderTarget_PopAxisAlignedClip((ID2D1RenderTarget *)hrt);
            hr = ID2D1HwndRenderTarget_EndDraw(hrt, NULL, NULL);
            CHECK(hr == S_OK, "H13U-5 R1-4 EndDraw after PopLayer/PopClip: hr=%#lx", (unsigned long)hr);
            REL(layer);
        }
        REL(hrt);
    }
    DestroyWindow(hwnd);
}

/* =========================================================================
 * 6. H13U-6: FillOpacityMask1 probe_opt + built-in GetEffectRequiredInputRectangles
 * ========================================================================= */
static void test_h13u6(ID2D1DeviceContext *dc, ID2D1Bitmap1 *bmp, ID2D1SolidColorBrush *brush)
{
    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp);
    DC_SET_AA(dc, D2D1_ANTIALIAS_MODE_ALIASED);

    /* 6a. FillOpacityMask1 with BAD_PTR dst / src -> E_INVALIDARG, no tt_host_fault_fatal */
    DC_BEGIN(dc);
    DC_FILL_OPACITY_MASK1(dc, (ID2D1Bitmap *)bmp, (ID2D1Brush *)brush, (const D2D1_RECT_F *)BAD_PTR, NULL);
    HRESULT hr = DC_END(dc);
    CHECK(hr == E_INVALIDARG, "H13U-6 FillOpacityMask1(BAD_PTR dst): hr=%#lx", (unsigned long)hr);

    DC_BEGIN(dc);
    DC_FILL_OPACITY_MASK1(dc, (ID2D1Bitmap *)bmp, (ID2D1Brush *)brush, NULL, (const D2D1_RECT_F *)BAD_PTR);
    hr = DC_END(dc);
    CHECK(hr == E_INVALIDARG, "H13U-6 FillOpacityMask1(BAD_PTR src): hr=%#lx", (unsigned long)hr);
    DC_SET_AA(dc, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);

    /* 6b. Built-in GetEffectRequiredInputRectangles: valid + read-only out page */
    ID2D1Effect *eff = NULL;
    hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_D2D12DAffine_L, &eff);
    CHECK(hr == S_OK && eff != NULL, "H13U-6 CreateEffect(2DAffine): hr=%#lx", (unsigned long)hr);
    if (eff) {
        typedef void (WINAPI *pEffSetInput)(ID2D1Effect *, UINT32, ID2D1Image *, BOOL);
        ((pEffSetInput)SLOT(eff, 14))(eff, 0, (ID2D1Image *)bmp, TRUE);
        D2D1_EFFECT_INPUT_DESCRIPTION desc = {};
        desc.effect = eff;
        desc.inputIndex = 0;
        desc.inputRectangle = (D2D1_RECT_F){ 0.0f, 0.0f, 32.0f, 32.0f };
        D2D1_RECT_F req = { 0, 0, 32.0f, 32.0f };
        D2D1_RECT_F out_r = {};
        hr = ID2D1DeviceContext_GetEffectRequiredInputRectangles(dc, eff, &req, &desc, &out_r, 1);
        CHECK(hr == S_OK && out_r.right >= 32.0f && out_r.bottom >= 32.0f,
              "H13U-6 GetEffectRequiredInputRectangles valid: hr=%#lx rect=(%f,%f,%f,%f)",
              (unsigned long)hr, out_r.left, out_r.top, out_r.right, out_r.bottom);

        /* Read-only output buffer -> E_INVALIDARG without faulting under FLock */
        void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        if (ro) {
            hr = ID2D1DeviceContext_GetEffectRequiredInputRectangles(dc, eff, &req, &desc, (D2D1_RECT_F *)ro, 1);
            CHECK(hr == E_INVALIDARG, "H13U-6 GetEffectRequiredInputRectangles(PAGE_READONLY out): hr=%#lx", (unsigned long)hr);
            VirtualFree(ro, 0, MEM_RELEASE);
        }
        REL(eff);
    }
}

/* =========================================================================
 * 7. H13U-8: IDWriteRenderingParams probe + CallOut + UnwindUndo
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG rel_calls;
    void *qi_p2;
    void *qi_p3;
    int throw_on_gridfit;
    int throw_on_mode1;
} TestParams;

static HRESULT STDMETHODCALLTYPE tp_qi(TestParams *p, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IDWriteRenderingParams2_L) && p->qi_p2) {
        *out = p->qi_p2;
        if (p->qi_p2 == p) InterlockedIncrement(&p->refs);
        return S_OK;
    }
    if (IsEqualIID(iid, &IID_IDWriteRenderingParams3_L) && p->qi_p3) {
        *out = p->qi_p3;
        if (p->qi_p3 == p) InterlockedIncrement(&p->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tp_addref(TestParams *p) { return (ULONG)InterlockedIncrement(&p->refs); }
static ULONG STDMETHODCALLTYPE tp_release(TestParams *p)
{
    InterlockedIncrement(&p->rel_calls);
    return (ULONG)InterlockedDecrement(&p->refs);
}
static FLOAT STDMETHODCALLTYPE tp_f1(TestParams *p) { (void)p; return 1.8f; }
static int   STDMETHODCALLTYPE tp_i0(TestParams *p) { (void)p; return 0; }
static int   STDMETHODCALLTYPE tp_rm(TestParams *p) { (void)p; return 4; }
static int   STDMETHODCALLTYPE tp_gf(TestParams *p)
{
    if (p->throw_on_gridfit) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 1;
}
static int   STDMETHODCALLTYPE tp_rm1(TestParams *p)
{
    if (p->throw_on_mode1) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return 4;
}
static void *g_tp_vtbl[11] = {
    (void *)tp_qi, (void *)tp_addref, (void *)tp_release,
    (void *)tp_f1, (void *)tp_f1, (void *)tp_f1, (void *)tp_i0, (void *)tp_rm,
    (void *)tp_f1, (void *)tp_gf, (void *)tp_rm1
};

static void test_h13u8(IDWriteFactory *dwf)
{
    IDWriteFontCollection *coll = NULL;
    HRESULT hr = IDWriteFactory_GetSystemFontCollection(dwf, &coll, FALSE);
    CHECK(hr == S_OK && coll != NULL, "H13U-8 GetSystemFontCollection: hr=%#lx", (unsigned long)hr);
    if (!coll) return;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    if (SUCCEEDED(IDWriteFontCollection_GetFontFamily(coll, 0, &fam)) && fam) {
        if (SUCCEEDED(IDWriteFontFamily_GetFont(fam, 0, &font)) && font)
            IDWriteFont_CreateFontFace(font, &face);
    }
    CHECK(face != NULL, "H13U-8 CreateFontFace");
    if (!face) { REL(font); REL(fam); REL(coll); return; }

    void *ff2 = NULL, *ff3 = NULL;
    IUnknown_QueryInterface((IUnknown *)face, &IID_IDWriteFontFace2_L, &ff2);
    IUnknown_QueryInterface((IUnknown *)face, &IID_IDWriteFontFace3_L, &ff3);
    CHECK(ff2 != NULL && ff3 != NULL, "H13U-8 QI FontFace2/3: %p %p", ff2, ff3);

    typedef HRESULT (WINAPI *pRecMode2)(void *, FLOAT, FLOAT, FLOAT, const DWRITE_MATRIX *, BOOL, int, int, IDWriteRenderingParams *, int *, int *);
    typedef HRESULT (WINAPI *pRecMode3)(void *, FLOAT, FLOAT, FLOAT, const DWRITE_MATRIX *, BOOL, int, int, IDWriteRenderingParams *, int *, int *);

    void *reg4 = NULL, *reg5 = NULL;
    void **vt4 = alloc_trunc_vtbl(4, g_tp_vtbl, &reg4);
    void **vt5 = alloc_trunc_vtbl(5, g_tp_vtbl, &reg5);
    TestParams bad4 = { vt4, 1, 0, NULL, NULL, 0, 0 };
    TestParams bad5 = { vt5, 1, 0, NULL, NULL, 0, 0 };
    int mode = 0, gf = 0;

    if (ff2) {
        pRecMode2 rm2 = (pRecMode2)SLOT(ff2, 34);
        /* 7a. Truncated 4-slot params -> E_INVALIDARG */
        hr = rm2(ff2, 16.0f, 96.0f, 96.0f, NULL, FALSE, 0, 0, (IDWriteRenderingParams *)&bad4, &mode, &gf);
        CHECK(hr == E_INVALIDARG, "H13U-8 FF2::GetRecMode(4-slot params): hr=%#lx", (unsigned long)hr);

        /* 7b. QI(Params2) returns 5-slot-before-PAGE_NOACCESS p2 -> Release p2 & E_INVALIDARG */
        bad5.rel_calls = 0;
        TestParams outer2 = { g_tp_vtbl, 1, 0, &bad5, NULL, 0, 0 };
        hr = rm2(ff2, 16.0f, 96.0f, 96.0f, NULL, FALSE, 0, 0, (IDWriteRenderingParams *)&outer2, &mode, &gf);
        CHECK(hr == E_INVALIDARG && bad5.rel_calls == 1,
              "H13U-8 FF2::GetRecMode(5-slot p2): hr=%#lx rel=%ld", (unsigned long)hr, (long)bad5.rel_calls);

        /* 7c. SEH unwind inside p2->GetGridFitMode() -> UnwindUndo releases p2 */
        TestParams throw2 = { g_tp_vtbl, 1, 0, NULL, NULL, 1, 0 };
        throw2.qi_p2 = &throw2;
        g_veh_code = 0;
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0)
            rm2(ff2, 16.0f, 96.0f, 96.0f, NULL, FALSE, 0, 0, (IDWriteRenderingParams *)&throw2, &mode, &gf);
        g_veh_armed = 0;
        CHECK(g_veh_code == TEST_SEH_CODE && throw2.rel_calls == 1 && throw2.refs == 1,
              "H13U-8 FF2 SEH unwind p2 release: code=%#lx rel=%ld refs=%ld",
              (unsigned long)g_veh_code, (long)throw2.rel_calls, (long)throw2.refs);
    }

    if (ff3) {
        pRecMode3 rm3 = (pRecMode3)SLOT(ff3, 44);
        /* 7d. Truncated 4-slot params -> E_INVALIDARG */
        hr = rm3(ff3, 16.0f, 96.0f, 96.0f, NULL, FALSE, 0, 0, (IDWriteRenderingParams *)&bad4, &mode, &gf);
        CHECK(hr == E_INVALIDARG, "H13U-8 FF3::GetRecMode(4-slot params): hr=%#lx", (unsigned long)hr);

        /* 7e. QI(Params3) returns 5-slot-before-PAGE_NOACCESS p3 -> Release p3 & E_INVALIDARG */
        bad5.rel_calls = 0;
        TestParams outer3 = { g_tp_vtbl, 1, 0, NULL, &bad5, 0, 0 };
        hr = rm3(ff3, 16.0f, 96.0f, 96.0f, NULL, FALSE, 0, 0, (IDWriteRenderingParams *)&outer3, &mode, &gf);
        CHECK(hr == E_INVALIDARG && bad5.rel_calls == 1,
              "H13U-8 FF3::GetRecMode(5-slot p3): hr=%#lx rel=%ld", (unsigned long)hr, (long)bad5.rel_calls);

        /* 7f. SEH unwind inside p3->GetRenderingMode1() -> UnwindUndo releases p3 */
        TestParams throw3 = { g_tp_vtbl, 1, 0, NULL, NULL, 0, 1 };
        throw3.qi_p3 = &throw3;
        g_veh_code = 0;
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0)
            rm3(ff3, 16.0f, 96.0f, 96.0f, NULL, FALSE, 0, 0, (IDWriteRenderingParams *)&throw3, &mode, &gf);
        g_veh_armed = 0;
        CHECK(g_veh_code == TEST_SEH_CODE && throw3.rel_calls == 1 && throw3.refs == 1,
              "H13U-8 FF3 SEH unwind p3 release: code=%#lx rel=%ld refs=%ld",
              (unsigned long)g_veh_code, (long)throw3.rel_calls, (long)throw3.refs);
    }

    /* 7g. BitmapRenderTarget::DrawGlyphRun with truncated 4-slot params -> E_INVALIDARG */
    IDWriteGdiInterop *gdi = NULL;
    IDWriteBitmapRenderTarget *brt = NULL;
    if (SUCCEEDED(IDWriteFactory_GetGdiInterop(dwf, &gdi)) && gdi) {
        if (SUCCEEDED(IDWriteGdiInterop_CreateBitmapRenderTarget(gdi, NULL, 32, 32, &brt)) && brt) {
            UINT16 g0 = 1;
            DWRITE_GLYPH_RUN gr = { face, 16.0f, 1, &g0, NULL, NULL, FALSE, 0 };
            RECT bb = {};
            hr = IDWriteBitmapRenderTarget_DrawGlyphRun(brt, 0.0f, 16.0f, DWRITE_MEASURING_MODE_NATURAL,
                                                        &gr, (IDWriteRenderingParams *)&bad4, 0, &bb);
            CHECK(hr == E_INVALIDARG, "H13U-8 BitmapRT::DrawGlyphRun(4-slot params): hr=%#lx", (unsigned long)hr);
            REL(brt);
        }
        REL(gdi);
    }

    if (reg4) VirtualFree(reg4, 0, MEM_RELEASE);
    if (reg5) VirtualFree(reg5, 0, MEM_RELEASE);
    REL(ff3); REL(ff2); REL(face); REL(font); REL(fam); REL(coll);
}

/* =========================================================================
 * 8. H13U-15: SEH unwind in TextLayout::Draw (self + r1) & RT::end_draw (IWICBitmapLock)
 * ========================================================================= */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG rel_calls;
    int throw_on_glyph;
} ThrowTR1;

static HRESULT STDMETHODCALLTYPE tr1_qi(ThrowTR1 *t, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IDWriteTextRenderer1_L) || IsEqualIID(iid, &IID_IUnknown)) {
        *out = t;
        InterlockedIncrement(&t->refs);
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tr1_addref(ThrowTR1 *t) { return (ULONG)InterlockedIncrement(&t->refs); }
static ULONG STDMETHODCALLTYPE tr1_release(ThrowTR1 *t)
{
    InterlockedIncrement(&t->rel_calls);
    return (ULONG)InterlockedDecrement(&t->refs);
}
static HRESULT STDMETHODCALLTYPE tr1_nosnap(ThrowTR1 *t, void *c, BOOL *d) { (void)t; (void)c; *d = TRUE; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_xform(ThrowTR1 *t, void *c, DWRITE_MATRIX *m)
{ (void)t; (void)c; m->m11 = 1; m->m12 = 0; m->m21 = 0; m->m22 = 1; m->dx = 0; m->dy = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_ppd(ThrowTR1 *t, void *c, FLOAT *p) { (void)t; (void)c; *p = 1.0f; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_glyph(ThrowTR1 *t, void *c, FLOAT x, FLOAT y, DWRITE_MEASURING_MODE mm,
                                           const DWRITE_GLYPH_RUN *r, const DWRITE_GLYPH_RUN_DESCRIPTION *d, IUnknown *e)
{
    (void)c; (void)x; (void)y; (void)mm; (void)r; (void)d; (void)e;
    if (t->throw_on_glyph) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tr1_ul(ThrowTR1 *t, void *c, FLOAT x, FLOAT y, const DWRITE_UNDERLINE *u, IUnknown *e)
{ (void)t; (void)c; (void)x; (void)y; (void)u; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_st(ThrowTR1 *t, void *c, FLOAT x, FLOAT y, const DWRITE_STRIKETHROUGH *s, IUnknown *e)
{ (void)t; (void)c; (void)x; (void)y; (void)s; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_in(ThrowTR1 *t, void *c, FLOAT x, FLOAT y, IDWriteInlineObject *o, BOOL sw, BOOL rtl, IUnknown *e)
{ (void)t; (void)c; (void)x; (void)y; (void)o; (void)sw; (void)rtl; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_glyph1(ThrowTR1 *t, void *c, FLOAT x, FLOAT y, UINT32 ang, DWRITE_MEASURING_MODE mm,
                                            const DWRITE_GLYPH_RUN *r, const DWRITE_GLYPH_RUN_DESCRIPTION *d, IUnknown *e)
{
    (void)c; (void)x; (void)y; (void)ang; (void)mm; (void)r; (void)d; (void)e;
    if (t->throw_on_glyph) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tr1_ul1(ThrowTR1 *t, void *c, FLOAT x, FLOAT y, UINT32 a, const DWRITE_UNDERLINE *u, IUnknown *e)
{ (void)t; (void)c; (void)x; (void)y; (void)a; (void)u; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_st1(ThrowTR1 *t, void *c, FLOAT x, FLOAT y, UINT32 a, const DWRITE_STRIKETHROUGH *s, IUnknown *e)
{ (void)t; (void)c; (void)x; (void)y; (void)a; (void)s; (void)e; return S_OK; }
static HRESULT STDMETHODCALLTYPE tr1_in1(ThrowTR1 *t, void *c, FLOAT x, FLOAT y, UINT32 a, IDWriteInlineObject *o, BOOL sw, BOOL rtl, IUnknown *e)
{ (void)t; (void)c; (void)x; (void)y; (void)a; (void)o; (void)sw; (void)rtl; (void)e; return S_OK; }
static void *g_tr1_vtbl[14] = {
    (void *)tr1_qi, (void *)tr1_addref, (void *)tr1_release,
    (void *)tr1_nosnap, (void *)tr1_xform, (void *)tr1_ppd,
    (void *)tr1_glyph, (void *)tr1_ul, (void *)tr1_st, (void *)tr1_in,
    (void *)tr1_glyph1, (void *)tr1_ul1, (void *)tr1_st1, (void *)tr1_in1
};

/* Custom IWICBitmap + IWICBitmapLock for RT::end_draw SEH unwind test */
typedef struct {
    void **vtbl;
    LONG refs;
    LONG rel_calls;
    BYTE pixels[16 * 16 * 4];
    int throw_on_stride;
} CustomWicLock;

static HRESULT STDMETHODCALLTYPE wlk_qi(CustomWicLock *l, REFIID iid, void **out)
{ (void)l; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG STDMETHODCALLTYPE wlk_addref(CustomWicLock *l) { return (ULONG)InterlockedIncrement(&l->refs); }
static ULONG STDMETHODCALLTYPE wlk_release(CustomWicLock *l)
{
    InterlockedIncrement(&l->rel_calls);
    return (ULONG)InterlockedDecrement(&l->refs);
}
static HRESULT STDMETHODCALLTYPE wlk_size(CustomWicLock *l, UINT *w, UINT *h) { (void)l; *w = 16; *h = 16; return S_OK; }
static HRESULT STDMETHODCALLTYPE wlk_stride(CustomWicLock *l, UINT *s)
{
    if (l->throw_on_stride) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *s = 16 * 4;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE wlk_data(CustomWicLock *l, UINT *sz, BYTE **p)
{
    *sz = sizeof(l->pixels);
    *p = l->pixels;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE wlk_fmt(CustomWicLock *l, GUID *g)
{ (void)l; *g = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static void *g_wlk_vtbl[7] = {
    (void *)wlk_qi, (void *)wlk_addref, (void *)wlk_release,
    (void *)wlk_size, (void *)wlk_stride, (void *)wlk_data, (void *)wlk_fmt
};

typedef struct {
    void **vtbl;
    LONG refs;
    CustomWicLock *lock_obj;
} CustomWicBmp;

static HRESULT STDMETHODCALLTYPE wbm_qi(CustomWicBmp *b, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICBitmap) || IsEqualIID(iid, &IID_IWICBitmapSource)) {
        *out = b; InterlockedIncrement(&b->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE wbm_addref(CustomWicBmp *b) { return (ULONG)InterlockedIncrement(&b->refs); }
static ULONG STDMETHODCALLTYPE wbm_release(CustomWicBmp *b) { return (ULONG)InterlockedDecrement(&b->refs); }
static HRESULT STDMETHODCALLTYPE wbm_size(CustomWicBmp *b, UINT *w, UINT *h) { (void)b; *w = 16; *h = 16; return S_OK; }
static HRESULT STDMETHODCALLTYPE wbm_fmt(CustomWicBmp *b, GUID *g) { (void)b; *g = GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT STDMETHODCALLTYPE wbm_res(CustomWicBmp *b, double *x, double *y) { (void)b; *x = 96.0; *y = 96.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE wbm_pal(CustomWicBmp *b, IWICPalette *p) { (void)b; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT STDMETHODCALLTYPE wbm_copy(CustomWicBmp *b, const WICRect *r, UINT s, UINT sz, BYTE *buf)
{ (void)b; (void)r; (void)s; if (buf && sz) memset(buf, 0, sz); return S_OK; }
static HRESULT STDMETHODCALLTYPE wbm_lock(CustomWicBmp *b, const WICRect *r, DWORD flags, IWICBitmapLock **out)
{
    (void)r; (void)flags;
    InterlockedIncrement(&b->lock_obj->refs);
    *out = (IWICBitmapLock *)b->lock_obj;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE wbm_setpal(CustomWicBmp *b, IWICPalette *p) { (void)b; (void)p; return S_OK; }
static HRESULT STDMETHODCALLTYPE wbm_setres(CustomWicBmp *b, double x, double y) { (void)b; (void)x; (void)y; return S_OK; }
static void *g_wbm_vtbl[11] = {
    (void *)wbm_qi, (void *)wbm_addref, (void *)wbm_release,
    (void *)wbm_size, (void *)wbm_fmt, (void *)wbm_res, (void *)wbm_pal, (void *)wbm_copy,
    (void *)wbm_lock, (void *)wbm_setpal, (void *)wbm_setres
};

static void test_h13u15(IDWriteFactory *dwf, IDWriteTextFormat *fmt, ID2D1Factory1 *f1, void *mt)
{
    /* 8a. TextLayout::Draw SEH unwind -> must release self and r1 */
    IDWriteTextLayout *layout = NULL;
    HRESULT hr = IDWriteFactory_CreateTextLayout(dwf, L"Hello", 5, fmt, 200.0f, 200.0f, &layout);
    CHECK(hr == S_OK && layout != NULL, "H13U-15 CreateTextLayout: hr=%#lx", (unsigned long)hr);
    if (layout) {
        IDWriteTextLayout_SetReadingDirection(layout, DWRITE_READING_DIRECTION_TOP_TO_BOTTOM);
        IDWriteTextLayout_SetFlowDirection(layout, DWRITE_FLOW_DIRECTION_LEFT_TO_RIGHT);
        ULONG rc_before = get_refcount(layout);
        ThrowTR1 tr = { g_tr1_vtbl, 1, 0, 1 };
        g_veh_code = 0;
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            IDWriteTextLayout_Draw(layout, NULL, (IDWriteTextRenderer *)&tr, 0.0f, 0.0f);
        }
        g_veh_armed = 0;
        ULONG rc_after = get_refcount(layout);
        CHECK(g_veh_code == TEST_SEH_CODE && rc_after == rc_before && tr.rel_calls == 1 && tr.refs == 1,
              "H13U-15 TextLayout::Draw SEH unwind: code=%#lx rc=%lu->%lu r1_rel=%ld r1_refs=%ld",
              (unsigned long)g_veh_code, (unsigned long)rc_before, (unsigned long)rc_after,
              (long)tr.rel_calls, (long)tr.refs);
        REL(layout);
    }

    /* 8b. RT::end_draw (RT_WIC) SEH unwind -> must release IWICBitmapLock and leave FLock unlocked */
    CustomWicLock wlk = { g_wlk_vtbl, 1, 0, { 0 }, 0 };
    CustomWicBmp wbm = { g_wbm_vtbl, 1, &wlk };
    D2D1_RENDER_TARGET_PROPERTIES rp = {};
    rp.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
    rp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
    rp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
    ID2D1RenderTarget *wrt = NULL;
    hr = ID2D1Factory_CreateWicBitmapRenderTarget((ID2D1Factory *)f1, (IWICBitmap *)&wbm, &rp, &wrt);
    CHECK(hr == S_OK && wrt != NULL, "H13U-15 CreateWicBitmapRenderTarget: hr=%#lx", (unsigned long)hr);
    if (wrt) {
        ID2D1RenderTarget_BeginDraw(wrt);
        CHECK(wlk.refs == 2, "H13U-15 WIC lock held during BeginDraw: refs=%ld", (long)wlk.refs);
        wlk.throw_on_stride = 1;
        g_veh_code = 0;
        g_veh_armed = 1;
        if (setjmp(g_veh_jmp) == 0) {
            ID2D1RenderTarget_EndDraw(wrt, NULL, NULL);
        }
        g_veh_armed = 0;
        CHECK(g_veh_code == TEST_SEH_CODE && wlk.rel_calls == 1 && wlk.refs == 1 && check_mt_unlocked(mt),
              "H13U-15 RT::end_draw SEH unwind WIC lock: code=%#lx rel=%ld refs=%ld",
              (unsigned long)g_veh_code, (long)wlk.rel_calls, (long)wlk.refs);
        REL(wrt);
    }
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    g_veh_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, test_veh);

    IDWriteFactory *dwf = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_L, (IUnknown **)&dwf);
    CHECK(hr == S_OK && dwf != NULL, "DWriteCreateFactory: hr=%#lx", (unsigned long)hr);

    IDWriteTextFormat *fmt = NULL;
    if (dwf) {
        hr = IDWriteFactory_CreateTextFormat(dwf, L"Arial", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                             DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL, 16.0f, L"en-us", &fmt);
        CHECK(hr == S_OK && fmt != NULL, "CreateTextFormat: hr=%#lx", (unsigned long)hr);
    }

    ID2D1Factory1 *f1 = NULL;
    D2D1_FACTORY_OPTIONS opts = { D2D1_DEBUG_LEVEL_NONE };
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1_L, &opts, (void **)&f1);
    CHECK(hr == S_OK && f1 != NULL, "D2D1CreateFactory(MT): hr=%#lx", (unsigned long)hr);

    void *mt = NULL;
    if (f1) {
        hr = IUnknown_QueryInterface((IUnknown *)f1, &IID_ID2D1Multithread_L, &mt);
        CHECK(hr == S_OK && mt != NULL, "QI ID2D1Multithread: hr=%#lx", (unsigned long)hr);
    }

    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    IDXGIDevice *dxgi = NULL;
    ID2D1Device *d2dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    ID2D1Bitmap1 *bmp = NULL;
    ID2D1SolidColorBrush *brush = NULL;

    if (f1 && SUCCEEDED(make_d3d_dxgi(&d3d, &d3dctx, &dxgi)) && dxgi) {
        if (SUCCEEDED(ID2D1Factory1_CreateDevice(f1, dxgi, &d2dev)) && d2dev) {
            if (SUCCEEDED(ID2D1Device_CreateDeviceContext(d2dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc)) && dc) {
                D2D1_BITMAP_PROPERTIES1 bp = {};
                bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
                bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
                bp.dpiX = 96.0f; bp.dpiY = 96.0f;
                bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
                D2D1_SIZE_U bsz = { 64, 64 };
                dc->lpVtbl->CreateBitmap(dc, bsz, NULL, 0, &bp, &bmp);
                D2D1_COLOR_F col = { 1.0f, 0.0f, 0.0f, 1.0f };
                ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &col, NULL, &brush);
            }
        }
    }
    CHECK(dc && bmp && brush, "D2D1 DeviceContext + target + brush setup: dc=%p bmp=%p br=%p", dc, bmp, brush);

    if ((!only || !strcmp(only, "h13u2")) && f1) test_h13u2(f1);
    if ((!only || !strcmp(only, "h13u7")) && dc && brush && mt) test_h13u7(dc, brush, mt);
    if ((!only || !strcmp(only, "h13u3")) && dc && bmp && brush && mt) test_h13u3(dc, bmp, brush, mt);
    if ((!only || !strcmp(only, "h13u4")) && dc && bmp && brush && fmt && mt) test_h13u4(dc, bmp, brush, fmt, mt);
    if ((!only || !strcmp(only, "h13u5")) && f1) test_h13u5(f1);
    if ((!only || !strcmp(only, "h13u6")) && dc && bmp && brush) test_h13u6(dc, bmp, brush);
    if ((!only || !strcmp(only, "h13u8")) && dwf) test_h13u8(dwf);
    if ((!only || !strcmp(only, "h13u15")) && dwf && fmt && f1 && mt) test_h13u15(dwf, fmt, f1, mt);

    REL(brush); REL(bmp); REL(dc); REL(d2dev); REL(dxgi); REL(d3dctx); REL(d3d);
    REL(mt); REL(f1); REL(fmt); REL(dwf);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fail) {
        fprintf(stderr, "TEST_H13_W5A_D2D_DW_1440 FAILED (%d/%d failed)\n", g_fail, g_pass + g_fail);
        return 1;
    }
    printf("TEST_H13_W5A_D2D_DW_1440 OK (%d checks)\n", g_pass);
    return 0;
}
