/*
 * Hunt-14 Priority #6B regression tests — D2D1 & WIC:
 *   - H14P6B-3  (d2d1_geom, d2d1_effect, d2d1_target, wic, wic_codecs):
 *               Re-entrant COM self-UAF (self-pin AddRef/Release with SEH UnwindUndo/CallRefs
 *               across guest COM callbacks so re-entrant Release cannot destroy `this` mid-call).
 *   - H14P6B-4  (wic_meta.cpp): MetaReader::GetValue & RemoveValue self-pin + re-entrant
 *               items mutation (reallocation / shrink) across sub->GetMetadataFormat AppCall.
 *   - H14P6B-10 (d2d1_target.cpp): DCFront::GetGlyphRunWorldBounds fontFace COM probe,
 *               AppCall, and SEH UnwindUndo on PathSink.
 *   - H14P6B-11 (d2d1_target, d2d1_effect_render, d2d1_list, d2d1): replay_depth SEH unwind
 *               guard (no permanent D2DERR_CYCLIC_GRAPH), Player* SEH unwind, unprobed math/create ptrs.
 *   - H14P6B-12 (wic_codecs.cpp): PNG tEXt VT_LPSTR with NULL pszVal no crash; Encoder::Commit
 *               SEH unwind safety across stream->Write.
 *   - H14P6B-38 (wic_meta.cpp, wic_formats.cpp): QueryReader::GetEnumerator decimal formatting
 *               for k >= 10 ("/[10]tEXt"), and TIFF IFD huge StripOffsets/ColorMap count cap.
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
#include <wincodecsdk.h>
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
#define TEST_SEH_CODE 0xE0001440u
#define D2DERR_CYCLIC_GRAPH_VAL ((HRESULT)0x88990020u)
#define WINCODEC_ERR_BADHEADER_VAL ((HRESULT)0x88982F61u)

DEFINE_GUID(IID_ID2D1Factory1_L,      0xbb12d362, 0xdaee, 0x4b9a, 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f);
DEFINE_GUID(IID_ID2D1DeviceContext2_L, 0x394ea6a3, 0x0c34, 0x4321, 0x95, 0x0b, 0x6c, 0xa2, 0x0f, 0x0b, 0xe6, 0xc7);
DEFINE_GUID(IID_IWICComponentFactory_L, 0x412d0c3a, 0x9650, 0x44fa, 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb);
DEFINE_GUID(CLSID_CustomFxTest_L,     0x77141440, 0x1234, 0x4567, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67);
DEFINE_GUID(IID_ID2D1EffectImpl_L,    0xa248fd3f, 0x3e6c, 0x4e63, 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9);
DEFINE_GUID(IID_ID2D1TransformNode_L, 0xb2efe1e7, 0x729f, 0x4102, 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66);
DEFINE_GUID(GUID_MetaSubFmt_L,        0x55141440, 0xaaaa, 0x4bbb, 0x8c, 0xcc, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66);

/* ---- VEH + setjmp helper for SEH unwind tests ---- */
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
    hr = IUnknown_QueryInterface((IUnknown *)*out_dev, &IID_IDXGIDevice, (void **)out_dxgi);
    return hr;
}

/* =====================================================================
 * H14P6B-3a: Re-entrant COM self-UAF in d2d1_geom.cpp (Simplify / Stream)
 * ===================================================================== */
typedef struct SelfRelSink {
    ID2D1SimplifiedGeometrySink iface;
    LONG refs;
    IUnknown *target;
    ULONG rem_after_release;
    int begin_count;
    int released_once;
    int raise_seh;
} SelfRelSink;

static HRESULT STDMETHODCALLTYPE srs_qi(IUnknown *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID2D1SimplifiedGeometrySink)) {
        IUnknown_AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE srs_ar(IUnknown *s) { return (ULONG)InterlockedIncrement(&((SelfRelSink *)s)->refs); }
static ULONG STDMETHODCALLTYPE srs_rel(IUnknown *s) { return (ULONG)InterlockedDecrement(&((SelfRelSink *)s)->refs); }
static void STDMETHODCALLTYPE srs_set_fill(ID2D1SimplifiedGeometrySink *s, D2D1_FILL_MODE m) { (void)s; (void)m; }
static void STDMETHODCALLTYPE srs_set_flags(ID2D1SimplifiedGeometrySink *s, D2D1_PATH_SEGMENT f) { (void)s; (void)f; }
static void STDMETHODCALLTYPE srs_begin(ID2D1SimplifiedGeometrySink *s, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b)
{
    SelfRelSink *x = (SelfRelSink *)s;
    (void)p; (void)b;
    x->begin_count++;
    if (!x->released_once && x->target) {
        x->released_once = 1;
        /* Drop the caller's ONLY reference while Simplify/Stream is mid-loop.
         * If the host holds a self-pin, Release returns >= 1 and object stays alive. */
        x->rem_after_release = IUnknown_Release(x->target);
        x->target = NULL;
        if (x->raise_seh) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    }
}
static void STDMETHODCALLTYPE srs_lines(ID2D1SimplifiedGeometrySink *s, const D2D1_POINT_2F *p, UINT32 n) { (void)s; (void)p; (void)n; }
static void STDMETHODCALLTYPE srs_beziers(ID2D1SimplifiedGeometrySink *s, const D2D1_BEZIER_SEGMENT *b, UINT32 n) { (void)s; (void)b; (void)n; }
static void STDMETHODCALLTYPE srs_end(ID2D1SimplifiedGeometrySink *s, D2D1_FIGURE_END e) { (void)s; (void)e; }
static HRESULT STDMETHODCALLTYPE srs_close(ID2D1SimplifiedGeometrySink *s) { (void)s; return S_OK; }

static ID2D1SimplifiedGeometrySinkVtbl g_srs_vtbl = {
    { srs_qi, srs_ar, srs_rel }, srs_set_fill, srs_set_flags, srs_begin, srs_lines, srs_beziers, srs_end, srs_close
};

static ID2D1PathGeometry *make_multi_fig_path(ID2D1Factory *f)
{
    ID2D1PathGeometry *pg = NULL;
    if (FAILED(ID2D1Factory_CreatePathGeometry(f, &pg)) || !pg) return NULL;
    ID2D1GeometrySink *gs = NULL;
    if (FAILED(ID2D1PathGeometry_Open(pg, &gs)) || !gs) { REL(pg); return NULL; }
    for (int i = 0; i < 16; i++) {
        D2D1_POINT_2F a = { (float)i * 10.f, 0.f };
        D2D1_POINT_2F b = { (float)i * 10.f + 5.f, 10.f };
        D2D1_POINT_2F c = { (float)i * 10.f + 10.f, 0.f };
        ID2D1GeometrySink_BeginFigure(gs, a, D2D1_FIGURE_BEGIN_FILLED);
        ID2D1GeometrySink_AddLine(gs, b);
        ID2D1GeometrySink_AddLine(gs, c);
        ID2D1GeometrySink_EndFigure(gs, D2D1_FIGURE_END_CLOSED);
    }
    ID2D1GeometrySink_Close(gs);
    REL(gs);
    return pg;
}

static void test_h14p6b_3_geom(ID2D1Factory *f)
{
    /* Simplify: guest drops last ref on BeginFigure #1, loop must continue safely across all 16 figures */
    ID2D1PathGeometry *pg = make_multi_fig_path(f);
    CHECK(pg != NULL, "geom Simplify path created");
    if (pg) {
        SelfRelSink sink = { { &g_srs_vtbl }, 1, (IUnknown *)pg, 0, 0, 0, 0 };
        HRESULT hr = ID2D1PathGeometry_Simplify(pg, D2D1_GEOMETRY_SIMPLIFICATION_OPTION_LINES, NULL, 0.25f, &sink.iface);
        CHECK(hr == S_OK, "H14P6B-3 Simplify hr=%#lx", (unsigned long)hr);
        CHECK(sink.rem_after_release >= 1, "H14P6B-3 Simplify self-pin held: rem=%lu", (unsigned long)sink.rem_after_release);
        CHECK(sink.begin_count == 16, "H14P6B-3 Simplify iterated all 16 figs: got=%d", sink.begin_count);
    }

    /* PathGeometry::Stream */
    pg = make_multi_fig_path(f);
    if (pg) {
        SelfRelSink sink = { { &g_srs_vtbl }, 1, (IUnknown *)pg, 0, 0, 0, 0 };
        HRESULT hr = ID2D1PathGeometry_Stream(pg, (ID2D1GeometrySink *)&sink.iface);
        CHECK(hr == S_OK, "H14P6B-3 Stream hr=%#lx", (unsigned long)hr);
        CHECK(sink.rem_after_release >= 1, "H14P6B-3 Stream self-pin held: rem=%lu", (unsigned long)sink.rem_after_release);
        CHECK(sink.begin_count == 16, "H14P6B-3 Stream iterated all 16 figs: got=%d", sink.begin_count);
    }

    /* SEH unwind out of Simplify must release the self-pin cleanly */
    pg = make_multi_fig_path(f);
    if (pg) {
        IUnknown_AddRef((IUnknown *)pg); /* hold extra ref so we can inspect refcount after unwind */
        SelfRelSink sink = { { &g_srs_vtbl }, 1, (IUnknown *)pg, 0, 0, 0, 1 };
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            ID2D1PathGeometry_Simplify(pg, D2D1_GEOMETRY_SIMPLIFICATION_OPTION_LINES, NULL, 0.25f, &sink.iface);
            g_veh_armed = 0;
        }
        CHECK(g_veh_code == TEST_SEH_CODE, "H14P6B-3 Simplify SEH caught");
        CHECK(sink.rem_after_release >= 2, "H14P6B-3 Simplify SEH self-pin held: rem=%lu", (unsigned long)sink.rem_after_release);
        ULONG rc = get_refcount(pg);
        CHECK(rc == 1, "H14P6B-3 Simplify SEH self-pin unwound without leak: rc=%lu", (unsigned long)rc);
        REL(pg);
    }
}

/* =====================================================================
 * H14P6B-3b: Re-entrant COM self-UAF in wic.cpp & wic_codecs.cpp
 * ===================================================================== */
typedef struct SelfRelStream {
    IStream iface;
    LONG refs;
    IUnknown *target;
    ULONG rem_after_release;
    int released_once;
    int raise_on_write;
    const BYTE *data;
    ULONG len;
    ULONG pos;
    int raise_on_addref;
} SelfRelStream;

static HRESULT STDMETHODCALLTYPE srm_qi(IStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        IStream_AddRef(s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE srm_ar(IStream *s)
{
    SelfRelStream *x = (SelfRelStream *)s;
    if (x->raise_on_addref) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (!x->released_once && x->target) {
        x->released_once = 1;
        x->rem_after_release = IUnknown_Release(x->target);
        x->target = NULL;
    }
    return (ULONG)InterlockedIncrement(&x->refs);
}
static ULONG STDMETHODCALLTYPE srm_rel(IStream *s) { return (ULONG)InterlockedDecrement(&((SelfRelStream *)s)->refs); }
static HRESULT STDMETHODCALLTYPE srm_read(IStream *s, void *pv, ULONG cb, ULONG *pcbRead)
{
    SelfRelStream *x = (SelfRelStream *)s;
    ULONG rem = x->pos < x->len ? x->len - x->pos : 0;
    ULONG n = cb < rem ? cb : rem;
    if (n && x->data) memcpy(pv, x->data + x->pos, n);
    x->pos += n;
    if (pcbRead) *pcbRead = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT STDMETHODCALLTYPE srm_write(IStream *s, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    SelfRelStream *x = (SelfRelStream *)s;
    (void)pv;
    if (x->raise_on_write) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    if (pcbWritten) *pcbWritten = cb;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE srm_seek(IStream *s, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *np)
{
    SelfRelStream *x = (SelfRelStream *)s;
    int64_t b = origin == STREAM_SEEK_SET ? 0 : origin == STREAM_SEEK_CUR ? (int64_t)x->pos : (int64_t)x->len;
    int64_t p = b + move.QuadPart;
    if (p < 0) return STG_E_INVALIDFUNCTION;
    if ((uint64_t)p > x->len) p = x->len;
    x->pos = (ULONG)p;
    if (np) np->QuadPart = x->pos;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE srm_setsize(IStream *s, ULARGE_INTEGER n) { (void)s; (void)n; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srm_copyto(IStream *s, IStream *d, ULARGE_INTEGER n, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)d; (void)n; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srm_commit(IStream *s, DWORD f) { (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE srm_revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srm_lock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srm_unlock(IStream *s, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)s; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srm_stat(IStream *s, STATSTG *st, DWORD f)
{
    SelfRelStream *x = (SelfRelStream *)s;
    (void)f;
    if (!st) return E_INVALIDARG;
    memset(st, 0, sizeof *st);
    st->type = STGTY_STREAM;
    st->cbSize.QuadPart = x->len;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE srm_clone(IStream *s, IStream **o) { (void)s; if (o) *o = NULL; return E_NOTIMPL; }

static IStreamVtbl g_srm_vtbl = {
    srm_qi, srm_ar, srm_rel, srm_read, srm_write, srm_seek,
    srm_setsize, srm_copyto, srm_commit, srm_revert, srm_lock, srm_unlock, srm_stat, srm_clone
};

typedef struct SelfRelSource {
    IWICBitmapSource iface;
    LONG refs;
    IUnknown *target;
    ULONG rem_after_release;
    int released_once;
} SelfRelSource;

static HRESULT STDMETHODCALLTYPE src_qi(IWICBitmapSource *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICBitmapSource)) {
        IUnknown_AddRef((IUnknown *)s); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE src_ar(IWICBitmapSource *s) { return (ULONG)InterlockedIncrement(&((SelfRelSource *)s)->refs); }
static ULONG STDMETHODCALLTYPE src_rel(IWICBitmapSource *s) { return (ULONG)InterlockedDecrement(&((SelfRelSource *)s)->refs); }
static HRESULT STDMETHODCALLTYPE src_getsize(IWICBitmapSource *s, UINT *w, UINT *h)
{
    SelfRelSource *x = (SelfRelSource *)s;
    if (!x->released_once && x->target) {
        x->released_once = 1;
        x->rem_after_release = IUnknown_Release(x->target);
        x->target = NULL;
    }
    if (w) *w = 4;
    if (h) *h = 4;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_getfmt(IWICBitmapSource *s, WICPixelFormatGUID *f)
{
    SelfRelSource *x = (SelfRelSource *)s;
    if (!x->released_once && x->target) {
        x->released_once = 1;
        x->rem_after_release = IUnknown_Release(x->target);
        x->target = NULL;
    }
    if (f) *f = GUID_WICPixelFormat32bppBGRA;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_getres(IWICBitmapSource *s, double *x, double *y) { (void)s; if (x) *x = 96.0; if (y) *y = 96.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE src_copypal(IWICBitmapSource *s, IWICPalette *p) { (void)s; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT STDMETHODCALLTYPE src_copypx(IWICBitmapSource *s, const WICRect *rc, UINT st, UINT sz, BYTE *buf)
{
    (void)s; (void)rc; (void)st;
    if (buf && sz) memset(buf, 0x77, sz);
    return S_OK;
}
static IWICBitmapSourceVtbl g_src_vtbl = { src_qi, src_ar, src_rel, src_getsize, src_getfmt, src_getres, src_copypal, src_copypx };

static void test_h14p6b_3_wic(IWICImagingFactory *wf)
{
    /* WicStream::InitializeFromIStream */
    IWICStream *ws = NULL;
    if (SUCCEEDED(IWICImagingFactory_CreateStream(wf, &ws)) && ws) {
        SelfRelStream st = { { &g_srm_vtbl }, 1, (IUnknown *)ws, 0, 0, 0, NULL, 0, 0 };
        HRESULT hr = IWICStream_InitializeFromIStream(ws, &st.iface);
        CHECK(hr == S_OK, "H14P6B-3 WicStream::InitializeFromIStream hr=%#lx", (unsigned long)hr);
        CHECK(st.rem_after_release >= 1, "H14P6B-3 WicStream self-pin held: rem=%lu", (unsigned long)st.rem_after_release);
    }

    /* Converter::Initialize */
    IWICFormatConverter *fc = NULL;
    if (SUCCEEDED(IWICImagingFactory_CreateFormatConverter(wf, &fc)) && fc) {
        SelfRelSource sr = { { &g_src_vtbl }, 1, (IUnknown *)fc, 0, 0 };
        HRESULT hr = IWICFormatConverter_Initialize(fc, &sr.iface, &GUID_WICPixelFormat32bppBGRA,
                                                    WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
        CHECK(hr == S_OK, "H14P6B-3 Converter::Initialize hr=%#lx", (unsigned long)hr);
        CHECK(sr.rem_after_release >= 1, "H14P6B-3 Converter self-pin held: rem=%lu", (unsigned long)sr.rem_after_release);
    }

    /* Scaler::Initialize */
    IWICBitmapScaler *sc = NULL;
    if (SUCCEEDED(IWICImagingFactory_CreateBitmapScaler(wf, &sc)) && sc) {
        SelfRelSource sr = { { &g_src_vtbl }, 1, (IUnknown *)sc, 0, 0 };
        HRESULT hr = IWICBitmapScaler_Initialize(sc, &sr.iface, 2, 2, WICBitmapInterpolationModeNearestNeighbor);
        CHECK(hr == S_OK, "H14P6B-3 Scaler::Initialize hr=%#lx", (unsigned long)hr);
        CHECK(sr.rem_after_release >= 1, "H14P6B-3 Scaler self-pin held: rem=%lu", (unsigned long)sr.rem_after_release);
    }

    /* Clipper::Initialize */
    IWICBitmapClipper *cl = NULL;
    if (SUCCEEDED(IWICImagingFactory_CreateBitmapClipper(wf, &cl)) && cl) {
        SelfRelSource sr = { { &g_src_vtbl }, 1, (IUnknown *)cl, 0, 0 };
        WICRect rc = { 0, 0, 2, 2 };
        HRESULT hr = IWICBitmapClipper_Initialize(cl, &sr.iface, &rc);
        CHECK(hr == S_OK, "H14P6B-3 Clipper::Initialize hr=%#lx", (unsigned long)hr);
        CHECK(sr.rem_after_release >= 1, "H14P6B-3 Clipper self-pin held: rem=%lu", (unsigned long)sr.rem_after_release);
    }

    /* FlipRotator::Initialize */
    IWICBitmapFlipRotator *fr = NULL;
    if (SUCCEEDED(IWICImagingFactory_CreateBitmapFlipRotator(wf, &fr)) && fr) {
        SelfRelSource sr = { { &g_src_vtbl }, 1, (IUnknown *)fr, 0, 0 };
        HRESULT hr = IWICBitmapFlipRotator_Initialize(fr, &sr.iface, WICBitmapTransformRotate90);
        CHECK(hr == S_OK, "H14P6B-3 FlipRotator::Initialize hr=%#lx", (unsigned long)hr);
        CHECK(sr.rem_after_release >= 1, "H14P6B-3 FlipRotator self-pin held: rem=%lu", (unsigned long)sr.rem_after_release);
    }

    /* Encoder::Initialize (wic_codecs.cpp) */
    IWICBitmapEncoder *enc = NULL;
    if (SUCCEEDED(IWICImagingFactory_CreateEncoder(wf, &GUID_ContainerFormatPng, NULL, &enc)) && enc) {
        SelfRelStream st = { { &g_srm_vtbl }, 1, (IUnknown *)enc, 0, 0, 0, NULL, 0, 0 };
        HRESULT hr = IWICBitmapEncoder_Initialize(enc, &st.iface, WICBitmapEncoderNoCache);
        CHECK(hr == S_OK, "H14P6B-3 Encoder::Initialize hr=%#lx", (unsigned long)hr);
        CHECK(st.rem_after_release >= 1, "H14P6B-3 Encoder self-pin held: rem=%lu", (unsigned long)st.rem_after_release);
    }
}

/* =====================================================================
 * H14P6B-4: MetaReader::GetValue & RemoveValue re-entrant items mutation
 * ===================================================================== */
typedef struct MutatingMetaReader {
    IWICMetadataReader iface;
    LONG refs;
    IWICMetadataWriter *parent;
    GUID fmt;
    int mode; /* 1: SetValue x64 (reallocate items), 2: RemoveValueByIndex(0) (shrink items) */
    int called;
    ULONG rem_after_release;
    int do_self_rel;
} MutatingMetaReader;

static HRESULT STDMETHODCALLTYPE mmr_qi(IWICMetadataReader *r, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataReader)) {
        IUnknown_AddRef((IUnknown *)r); *out = r; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mmr_ar(IWICMetadataReader *r) { return (ULONG)InterlockedIncrement(&((MutatingMetaReader *)r)->refs); }
static ULONG STDMETHODCALLTYPE mmr_rel(IWICMetadataReader *r) { return (ULONG)InterlockedDecrement(&((MutatingMetaReader *)r)->refs); }
static HRESULT STDMETHODCALLTYPE mmr_getfmt(IWICMetadataReader *r, GUID *f)
{
    MutatingMetaReader *m = (MutatingMetaReader *)r;
    m->called++;
    if (m->do_self_rel && m->parent) {
        m->do_self_rel = 0;
        IUnknown_AddRef((IUnknown *)m->parent); /* extra ref to inspect after call */
        m->rem_after_release = IUnknown_Release((IUnknown *)m->parent);
        /* Also test dropping the caller's ref temporarily: refcount inside call must be >= 2 (caller + self-pin) */
    }
    if (m->parent && m->mode == 1) {
        m->mode = 0;
        /* Insert 64 items to force std::vector reallocation of parent->items mid-iteration */
        for (int k = 100; k < 164; k++) {
            PROPVARIANT id = {}, val = {};
            id.vt = VT_UI2; id.uiVal = (USHORT)k;
            val.vt = VT_UI4; val.ulVal = (ULONG)k;
            IWICMetadataWriter_SetValue(m->parent, NULL, &id, &val);
        }
    } else if (m->parent && m->mode == 2) {
        m->mode = 0;
        /* Shrink parent->items completely while RemoveValue holds index k! */
        UINT cnt = 0;
        if (SUCCEEDED(IWICMetadataWriter_GetCount(m->parent, &cnt))) {
            while (cnt > 0) {
                IWICMetadataWriter_RemoveValueByIndex(m->parent, cnt - 1);
                cnt--;
            }
        }
    }
    if (f) *f = m->fmt;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mmr_getinfo(IWICMetadataReader *r, IWICMetadataHandlerInfo **o) { (void)r; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE mmr_getcnt(IWICMetadataReader *r, UINT *c) { (void)r; if (c) *c = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE mmr_getbyidx(IWICMetadataReader *r, UINT i, PROPVARIANT *s, PROPVARIANT *id, PROPVARIANT *v)
{ (void)r; (void)i; (void)s; (void)id; (void)v; return E_INVALIDARG; }
static HRESULT STDMETHODCALLTYPE mmr_getval(IWICMetadataReader *r, const PROPVARIANT *s, const PROPVARIANT *id, PROPVARIANT *v)
{ (void)r; (void)s; (void)id; (void)v; return WINCODEC_ERR_PROPERTYNOTFOUND; }
static HRESULT STDMETHODCALLTYPE mmr_getenum(IWICMetadataReader *r, IWICEnumMetadataItem **e) { (void)r; if (e) *e = NULL; return E_NOTIMPL; }

static IWICMetadataReaderVtbl g_mmr_vtbl = {
    mmr_qi, mmr_ar, mmr_rel, mmr_getfmt, mmr_getinfo, mmr_getcnt, mmr_getbyidx, mmr_getval, mmr_getenum
};

/* R1 #2: custom reader whose Release() re-entrantly removes items[0] from parent */
typedef struct RelRemoveReader {
    IWICMetadataReader iface;
    LONG refs;
    IWICMetadataWriter *parent;
    int armed;
    int removed;
    int addref_after_remove;
} RelRemoveReader;

static HRESULT STDMETHODCALLTYPE rrr_qi(IWICMetadataReader *r, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataReader)) {
        InterlockedIncrement(&((RelRemoveReader *)r)->refs); *out = r; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE rrr_ar(IWICMetadataReader *r)
{
    RelRemoveReader *x = (RelRemoveReader *)r;
    if (x->removed) x->addref_after_remove = 1;
    return (ULONG)InterlockedIncrement(&x->refs);
}
static ULONG STDMETHODCALLTYPE rrr_rel(IWICMetadataReader *r)
{
    RelRemoveReader *x = (RelRemoveReader *)r;
    ULONG n = (ULONG)InterlockedDecrement(&x->refs);
    if (x->armed && x->parent) {
        x->armed = 0;
        IWICMetadataWriter_RemoveValueByIndex(x->parent, 0);
        x->removed = 1;
    }
    return n;
}
static HRESULT STDMETHODCALLTYPE rrr_getfmt(IWICMetadataReader *r, GUID *f)
{
    RelRemoveReader *x = (RelRemoveReader *)r;
    x->armed = 1;
    if (f) *f = GUID_MetaSubFmt_L;
    return S_OK;
}
static IWICMetadataReaderVtbl g_rrr_vtbl = {
    rrr_qi, rrr_ar, rrr_rel, rrr_getfmt, mmr_getinfo, mmr_getcnt, mmr_getbyidx, mmr_getval, mmr_getenum
};

/* R1 #3/#4: custom IWICMetadataWriter for FrameEncodeBlockWriter::GetEnumerator & BlockWriterEnum::Next/Clone */
typedef struct SelfRelMetaWriter {
    IWICMetadataWriter iface;
    LONG refs;
    IWICMetadataBlockWriter *bw_remove;
    IUnknown *drop_target;
    ULONG rem_after_release;
    int armed;
    int removed;
    int addref_after_remove;
} SelfRelMetaWriter;

static HRESULT STDMETHODCALLTYPE srmw_qi(IWICMetadataWriter *w, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataReader) || IsEqualIID(iid, &IID_IWICMetadataWriter)) {
        InterlockedIncrement(&((SelfRelMetaWriter *)w)->refs); *out = w; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE srmw_ar(IWICMetadataWriter *w)
{
    SelfRelMetaWriter *x = (SelfRelMetaWriter *)w;
    if (x->removed) x->addref_after_remove = 1;
    if (x->armed) {
        x->armed = 0;
        if (x->bw_remove) {
            IWICMetadataBlockWriter *bw = x->bw_remove;
            x->bw_remove = NULL;
            IWICMetadataBlockWriter_RemoveWriterByIndex(bw, 1);
        }
        if (x->drop_target) {
            IUnknown *t = x->drop_target;
            x->drop_target = NULL;
            x->rem_after_release = IUnknown_Release(t);
        }
    }
    return (ULONG)InterlockedIncrement(&x->refs);
}
static ULONG STDMETHODCALLTYPE srmw_rel(IWICMetadataWriter *w)
{
    SelfRelMetaWriter *x = (SelfRelMetaWriter *)w;
    ULONG n = (ULONG)InterlockedDecrement(&x->refs);
    if (n == 1) x->removed = 1; /* dropped back to caller's base ref */
    return n;
}
static HRESULT STDMETHODCALLTYPE srmw_getfmt(IWICMetadataWriter *w, GUID *f) { (void)w; if (f) *f = GUID_MetadataFormatChunktEXt; return S_OK; }
static HRESULT STDMETHODCALLTYPE srmw_getinfo(IWICMetadataWriter *w, IWICMetadataHandlerInfo **o) { (void)w; if (o) *o = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srmw_getcnt(IWICMetadataWriter *w, UINT *c) { (void)w; if (c) *c = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE srmw_getbyidx(IWICMetadataWriter *w, UINT i, PROPVARIANT *s, PROPVARIANT *id, PROPVARIANT *v)
{ (void)w; (void)i; (void)s; (void)id; (void)v; return E_INVALIDARG; }
static HRESULT STDMETHODCALLTYPE srmw_getval(IWICMetadataWriter *w, const PROPVARIANT *s, const PROPVARIANT *id, PROPVARIANT *v)
{ (void)w; (void)s; (void)id; (void)v; return WINCODEC_ERR_PROPERTYNOTFOUND; }
static HRESULT STDMETHODCALLTYPE srmw_getenum(IWICMetadataWriter *w, IWICEnumMetadataItem **e) { (void)w; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE srmw_setval(IWICMetadataWriter *w, const PROPVARIANT *s, const PROPVARIANT *id, const PROPVARIANT *v)
{ (void)w; (void)s; (void)id; (void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE srmw_setbyidx(IWICMetadataWriter *w, UINT i, const PROPVARIANT *s, const PROPVARIANT *id, const PROPVARIANT *v)
{ (void)w; (void)i; (void)s; (void)id; (void)v; return S_OK; }
static HRESULT STDMETHODCALLTYPE srmw_remval(IWICMetadataWriter *w, const PROPVARIANT *s, const PROPVARIANT *id)
{ (void)w; (void)s; (void)id; return S_OK; }
static HRESULT STDMETHODCALLTYPE srmw_rembyidx(IWICMetadataWriter *w, UINT i) { (void)w; (void)i; return S_OK; }

static IWICMetadataWriterVtbl g_srmw_vtbl = {
    srmw_qi, srmw_ar, srmw_rel, srmw_getfmt, srmw_getinfo, srmw_getcnt, srmw_getbyidx, srmw_getval, srmw_getenum,
    srmw_setval, srmw_setbyidx, srmw_remval, srmw_rembyidx
};

/* R2 #2: custom IUnknown whose Release() re-entrantly calls QueryWriter::RemoveMetadataByName */
typedef struct ReentQwUnk {
    IUnknown iface;
    LONG refs;
    IWICMetadataQueryWriter *qw;
    int armed;
    HRESULT inner_hr;
    int rel_calls;
} ReentQwUnk;

static HRESULT STDMETHODCALLTYPE rqu_qi(IUnknown *u, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&((ReentQwUnk *)u)->refs); *out = u; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE rqu_ar(IUnknown *u) { return (ULONG)InterlockedIncrement(&((ReentQwUnk *)u)->refs); }
static ULONG STDMETHODCALLTYPE rqu_rel(IUnknown *u)
{
    ReentQwUnk *x = (ReentQwUnk *)u;
    x->rel_calls++;
    ULONG n = (ULONG)InterlockedDecrement(&x->refs);
    if (x->armed && x->qw) {
        x->armed = 0;
        x->inner_hr = IWICMetadataQueryWriter_RemoveMetadataByName(x->qw, L"/custom/item");
    }
    return n;
}
static IUnknownVtbl g_rqu_vtbl = { rqu_qi, rqu_ar, rqu_rel };

static void test_h14p6b_4_meta(IWICComponentFactory *cf)
{
    IWICMetadataWriter *mw = NULL;
    HRESULT hr = IWICComponentFactory_CreateMetadataWriter(cf, &GUID_MetadataFormatIfd, NULL, 0, &mw);
    CHECK(hr == S_OK && mw != NULL, "H14P6B-4 CreateMetadataWriter hr=%#lx", (unsigned long)hr);
    if (!mw) return;

    /* Put a normal item at index 0, then our mutating sub-reader at index 1 */
    PROPVARIANT id0 = {}, v0 = {};
    id0.vt = VT_UI2; id0.uiVal = 1;
    v0.vt = VT_UI4; v0.ulVal = 42;
    IWICMetadataWriter_SetValue(mw, NULL, &id0, &v0);

    MutatingMetaReader mmr = { { &g_mmr_vtbl }, 1, mw, GUID_MetaSubFmt_L, 1, 0, 0, 1 };
    PROPVARIANT id1 = {}, v1 = {};
    id1.vt = VT_UI2; id1.uiVal = 2;
    v1.vt = VT_UNKNOWN; v1.punkVal = (IUnknown *)&mmr.iface;
    hr = IWICMetadataWriter_SetValue(mw, NULL, &id1, &v1);
    CHECK(hr == S_OK, "H14P6B-4 SetValue sub-reader hr=%#lx", (unsigned long)hr);

    /* GetValue by CLSID: GetMetadataFormat reallocates mw->items via 64 SetValue calls! */
    GUID want = GUID_MetaSubFmt_L;
    PROPVARIANT qid = {}, qout = {};
    qid.vt = VT_CLSID; qid.puuid = &want;
    hr = IWICMetadataWriter_GetValue(mw, NULL, &qid, &qout);
    CHECK(hr == S_OK && qout.vt == VT_UNKNOWN && qout.punkVal != NULL,
          "H14P6B-4 GetValue survived reallocation hr=%#lx vt=%u", (unsigned long)hr, (unsigned)qout.vt);
    CHECK(mmr.rem_after_release >= 2, "H14P6B-4 GetValue self-pin held: rc=%lu", (unsigned long)mmr.rem_after_release);
    if (qout.vt == VT_UNKNOWN && qout.punkVal) IUnknown_Release(qout.punkVal);

    /* RemoveValue by CLSID: GetMetadataFormat empties mw->items while RemoveValue is at index 1! */
    mmr.mode = 2;
    hr = IWICMetadataWriter_RemoveValue(mw, NULL, &qid);
    CHECK(hr == WINCODEC_ERR_PROPERTYNOTFOUND || hr == S_OK,
          "H14P6B-4 RemoveValue survived shrink hr=%#lx", (unsigned long)hr);
    REL(mw);

    /* R1 #2: MetaReader::GetValue where sub->Release() re-entrantly removes items[0] */
    mw = NULL;
    if (SUCCEEDED(IWICComponentFactory_CreateMetadataWriter(cf, &GUID_MetadataFormatIfd, NULL, 0, &mw)) && mw) {
        RelRemoveReader rrr = { { &g_rrr_vtbl }, 1, mw, 0, 0, 0 };
        PROPVARIANT sid = {}, sv = {};
        sid.vt = VT_UI2; sid.uiVal = 9;
        sv.vt = VT_UNKNOWN; sv.punkVal = (IUnknown *)&rrr.iface;
        IWICMetadataWriter_SetValue(mw, NULL, &sid, &sv);
        PROPVARIANT qout2 = {};
        hr = IWICMetadataWriter_GetValue(mw, NULL, &qid, &qout2);
        CHECK(hr == S_OK && qout2.vt == VT_UNKNOWN && qout2.punkVal != NULL,
              "R1-2 GetValue copied before sub->Release() hr=%#lx", (unsigned long)hr);
        CHECK(rrr.removed == 1 && rrr.addref_after_remove == 0,
              "R1-2 no AddRef after Release removed item: removed=%d bad=%d", rrr.removed, rrr.addref_after_remove);
        if (qout2.vt == VT_UNKNOWN && qout2.punkVal) IUnknown_Release(qout2.punkVal);
        /* Also test R1 #6: IPersistStream::Load (MetaReader::load_stream) self-pin */
        IPersistStream *ps = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)mw, &IID_IPersistStream, (void **)&ps)) && ps) {
            static const BYTE txt[12] = { 'k', 'e', 'y', 0, 'v', 'a', 'l', 0, 0, 0, 0, 0 };
            SelfRelStream st = { { &g_srm_vtbl }, 1, (IUnknown *)ps, 0, 0, 0, txt, 8, 0, 0 };
            hr = IPersistStream_Load(ps, &st.iface);
            CHECK(hr == S_OK, "R1-6 MetaReader::load_stream hr=%#lx", (unsigned long)hr);
            CHECK(st.rem_after_release >= 2, "R1-6 MetaReader::load_stream self-pin held: rem=%lu", (unsigned long)st.rem_after_release);

            /* R2 #1: MetaReader::load_stream SEH unwind in new stream's AddRef must NOT double-Release old_stream */
            IPersistStream *ps2 = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)mw, &IID_IPersistStream, (void **)&ps2)) && ps2) {
                CHECK(st.refs == 2, "R2-1 old_stream refs before throwing Load: %ld", (long)st.refs);
                SelfRelStream st_throw = { { &g_srm_vtbl }, 1, NULL, 0, 1, 0, txt, 8, 0, 1 };
                g_veh_code = 0;
                if (setjmp(g_veh_jmp) == 0) {
                    g_veh_armed = 1;
                    IPersistStream_Load(ps2, &st_throw.iface);
                    g_veh_armed = 0;
                }
                CHECK(g_veh_code == TEST_SEH_CODE, "R2-1 load_stream AddRef SEH caught");
                CHECK(st.refs == 1, "R2-1 old_stream released once on SEH unwind: refs=%ld", (long)st.refs);
                REL(ps2);
                /* Destroying mw must NOT release old_stream a second time! */
                REL(mw);
                CHECK(st.refs == 1, "R2-1 old_stream not double-released in ~MetaReader: refs=%ld", (long)st.refs);
            }
        }
        REL(mw);
    }
}

/* =====================================================================
 * H14P6B-10 & H14P6B-11: GetGlyphRunWorldBounds + replay_depth SEH unwind
 * ===================================================================== */
typedef struct ThrowFontFace {
    void **vtbl;
    LONG refs;
    int throw_outline;
    int calls;
} ThrowFontFace;

static HRESULT STDMETHODCALLTYPE tff_qi(void *p, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&((ThrowFontFace *)p)->refs); *out = p; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tff_ar(void *p) { return (ULONG)InterlockedIncrement(&((ThrowFontFace *)p)->refs); }
static ULONG STDMETHODCALLTYPE tff_rel(void *p) { return (ULONG)InterlockedDecrement(&((ThrowFontFace *)p)->refs); }
static HRESULT STDMETHODCALLTYPE tff_stub(void *p) { (void)p; return E_NOTIMPL; }
static void STDMETHODCALLTYPE tff_metrics(void *p, DWRITE_FONT_METRICS *m)
{
    (void)p;
    if (m) { memset(m, 0, sizeof *m); m->designUnitsPerEm = 1000; m->ascent = 800; m->descent = 200; }
}
static HRESULT STDMETHODCALLTYPE tff_gmetrics(void *p, const UINT16 *g, UINT32 n, DWRITE_GLYPH_METRICS *m, BOOL s)
{
    (void)p; (void)g; (void)s;
    for (UINT32 i = 0; i < n; i++) { memset(&m[i], 0, sizeof m[i]); m[i].advanceWidth = 500; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tff_outline(void *p, FLOAT em, const UINT16 *g, const FLOAT *a,
                                             const DWRITE_GLYPH_OFFSET *o, UINT32 n, BOOL sw, BOOL rtl,
                                             ID2D1SimplifiedGeometrySink *sink)
{
    ThrowFontFace *ff = (ThrowFontFace *)p;
    (void)em; (void)g; (void)a; (void)o; (void)n; (void)sw; (void)rtl; (void)sink;
    ff->calls++;
    if (ff->throw_outline) RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return S_OK;
}

static void test_h14p6b_10_11_d2d(ID2D1Factory1 *f1, ID2D1DeviceContext *dc, ID2D1Bitmap1 *target_bmp)
{
    /* H14P6B-10a: GetGlyphRunWorldBounds with BAD_PTR fontFace must return E_INVALIDARG (no SIGSEGV) */
    UINT16 gi = 1;
    DWRITE_GLYPH_RUN gr = {};
    gr.fontFace = (IDWriteFontFace *)BAD_PTR;
    gr.fontEmSize = 12.0f;
    gr.glyphCount = 1;
    gr.glyphIndices = &gi;
    D2D1_POINT_2F org = { 0.f, 0.f };
    D2D1_RECT_F bounds = {};
    HRESULT hr = ID2D1DeviceContext_GetGlyphRunWorldBounds(dc, org, &gr, DWRITE_MEASURING_MODE_NATURAL, &bounds);
    CHECK(hr == E_INVALIDARG, "H14P6B-10 bad fontFace -> E_INVALIDARG, got=%#lx", (unsigned long)hr);

    /* H14P6B-10b: truncated 3-slot vtable before guard page -> E_INVALIDARG */
    void *base_slots[3] = { (void *)tff_qi, (void *)tff_ar, (void *)tff_rel };
    void *reg = NULL;
    void **trunc_vt = alloc_trunc_vtbl(3, base_slots, &reg);
    if (trunc_vt) {
        ThrowFontFace trunc_ff = { trunc_vt, 1, 0, 0 };
        gr.fontFace = (IDWriteFontFace *)&trunc_ff;
        hr = ID2D1DeviceContext_GetGlyphRunWorldBounds(dc, org, &gr, DWRITE_MEASURING_MODE_NATURAL, &bounds);
        CHECK(hr == E_INVALIDARG, "H14P6B-10 trunc fontFace -> E_INVALIDARG, got=%#lx", (unsigned long)hr);
        VirtualFree(reg, 0, MEM_RELEASE);
    }

    /* H14P6B-10c: SEH unwind in GetGlyphRunOutline must not leak DC refcount (ComPin UnwindUndo) */
    void *ff_vtbl[18];
    for (int i = 0; i < 18; i++) ff_vtbl[i] = (void *)tff_stub;
    ff_vtbl[0] = (void *)tff_qi;
    ff_vtbl[1] = (void *)tff_ar;
    ff_vtbl[2] = (void *)tff_rel;
    ff_vtbl[8] = (void *)tff_metrics;
    ff_vtbl[10] = (void *)tff_gmetrics;
    ff_vtbl[14] = (void *)tff_outline;
    ThrowFontFace ff = { ff_vtbl, 1, 1, 0 };
    gr.fontFace = (IDWriteFontFace *)&ff;
    ULONG rc_before = get_refcount(dc);
    g_veh_code = 0;
    if (setjmp(g_veh_jmp) == 0) {
        g_veh_armed = 1;
        ID2D1DeviceContext_GetGlyphRunWorldBounds(dc, org, &gr, DWRITE_MEASURING_MODE_NATURAL, &bounds);
        g_veh_armed = 0;
    }
    ULONG rc_after = get_refcount(dc);
    CHECK(g_veh_code == TEST_SEH_CODE, "H14P6B-10 GetGlyphRunWorldBounds SEH caught");
    CHECK(rc_after == rc_before, "H14P6B-10 GetGlyphRunWorldBounds SEH no DC ref leak: before=%lu after=%lu",
          (unsigned long)rc_before, (unsigned long)rc_after);

    /* H14P6B-11a: replay_depth SEH unwind must NOT permanently jam device with D2DERR_CYCLIC_GRAPH */
    ID2D1CommandList *throw_cl = NULL, *ok_cl = NULL;
    ID2D1SolidColorBrush *brush = NULL;
    D2D1_COLOR_F white = { 1.f, 1.f, 1.f, 1.f };
    ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &white, NULL, &brush);
    if (SUCCEEDED(ID2D1DeviceContext_CreateCommandList(dc, &throw_cl)) && throw_cl &&
        SUCCEEDED(ID2D1DeviceContext_CreateCommandList(dc, &ok_cl)) && ok_cl && brush) {
        typedef HRESULT (WINAPI *pClClose)(ID2D1CommandList *);
        /* Record throwing glyph run into throw_cl (non-throwing during record) */
        ff.throw_outline = 0;
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)throw_cl);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &gr, (ID2D1Brush *)brush, DWRITE_MEASURING_MODE_NATURAL);
        ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
        ((pClClose)SLOT(throw_cl, 5))(throw_cl);

        /* Record simple rectangle into ok_cl */
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)ok_cl);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        D2D1_RECT_F r = { 0.f, 0.f, 4.f, 4.f };
        ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &r, (ID2D1Brush *)brush);
        ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
        ((pClClose)SLOT(ok_cl, 5))(ok_cl);

        /* Draw throw_cl 20 times (> MAX_LIST_DEPTH == 16), throwing SEH inside glyph outline each time */
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target_bmp);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        ff.throw_outline = 1;
        int caught = 0;
        for (int i = 0; i < 20; i++) {
            g_veh_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)throw_cl, NULL, NULL,
                                             D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR,
                                             D2D1_COMPOSITE_MODE_SOURCE_OVER);
                g_veh_armed = 0;
            }
            if (g_veh_code == TEST_SEH_CODE) caught++;
        }
        CHECK(caught == 20, "H14P6B-11 replay_depth SEH caught 20/20: got=%d", caught);

        /* Now draw ok_cl and EndDraw: must NOT fail with D2DERR_CYCLIC_GRAPH! */
        ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)ok_cl, NULL, NULL,
                                     D2D1_INTERPOLATION_MODE_NEAREST_NEIGHBOR,
                                     D2D1_COMPOSITE_MODE_SOURCE_OVER);
        HRESULT end_hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
        CHECK(end_hr == S_OK, "H14P6B-11 replay_depth unwound cleanly (no D2DERR_CYCLIC_GRAPH): hr=%#lx",
              (unsigned long)end_hr);
    }
    REL(throw_cl);
    REL(ok_cl);
    REL(brush);

    /* H14P6B-11b: unprobed guest pointers in d2d1.cpp exports */
    D2D1_POINT_2F pt = { 1.f, 2.f };
    D2D1MakeRotateMatrix(45.f, pt, (D2D1_MATRIX_3X2_F *)BAD_PTR);
    D2D1MakeSkewMatrix(10.f, 10.f, pt, (D2D1_MATRIX_3X2_F *)BAD_PTR);
    CHECK(D2D1IsMatrixInvertible((const D2D1_MATRIX_3X2_F *)BAD_PTR) == FALSE, "H14P6B-11 D2D1IsMatrixInvertible(BAD_PTR)");
    CHECK(D2D1InvertMatrix((D2D1_MATRIX_3X2_F *)BAD_PTR) == FALSE, "H14P6B-11 D2D1InvertMatrix(BAD_PTR)");
    void *dummy_f = NULL;
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, (const IID *)BAD_PTR, NULL, &dummy_f);
    CHECK(hr == E_INVALIDARG, "H14P6B-11 D2D1CreateFactory(BAD_PTR iid) hr=%#lx", (unsigned long)hr);

    /* R1 #7: list_bounds (GetImageLocalBounds on CommandList) SEH unwind must not leak Measure/DC */
    ID2D1CommandList *lb_cl = NULL;
    ID2D1SolidColorBrush *lb_br = NULL;
    ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &white, NULL, &lb_br);
    if (SUCCEEDED(ID2D1DeviceContext_CreateCommandList(dc, &lb_cl)) && lb_cl && lb_br) {
        typedef HRESULT (WINAPI *pClClose)(ID2D1CommandList *);
        ff.throw_outline = 0;
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)lb_cl);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &gr, (ID2D1Brush *)lb_br, DWRITE_MEASURING_MODE_NATURAL);
        ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
        ((pClClose)SLOT(lb_cl, 5))(lb_cl);
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)target_bmp);
        ff.throw_outline = 1;
        ULONG cl_rc0 = get_refcount(lb_cl);
        g_veh_code = 0;
        if (setjmp(g_veh_jmp) == 0) {
            g_veh_armed = 1;
            ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)lb_cl, &bounds);
            g_veh_armed = 0;
        }
        ULONG cl_rc1 = get_refcount(lb_cl);
        CHECK(g_veh_code == TEST_SEH_CODE, "R1-7 list_bounds SEH caught");
        CHECK(cl_rc1 == cl_rc0, "R1-7 list_bounds SEH no CommandList ref leak: %lu vs %lu",
              (unsigned long)cl_rc0, (unsigned long)cl_rc1);
    }
    REL(lb_cl);
    REL(lb_br);

    /* R1 #1: Factory::CreateGdiMetafile must hold Factory self-pin past inner stream read block */
    {
        ID2D1Factory1 *mf_fac = NULL;
        if (SUCCEEDED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1_L, NULL, (void **)&mf_fac)) && mf_fac) {
            /* Minimal valid EMF: 88B EMR_HEADER + 20B EMR_EOF = 108 bytes */
            BYTE emf[108];
            memset(emf, 0, sizeof emf);
            /* EMR_HEADER: type=1, size=88, sig=" EMF" at +40, nBytes=108 at +48, nRecords=2 at +52 */
            emf[0] = 1; emf[4] = 88;
            emf[40] = ' '; emf[41] = 'E'; emf[42] = 'M'; emf[43] = 'F';
            emf[48] = 108; emf[52] = 2;
            /* EMR_EOF at +88: type=14, size=20 */
            emf[88] = 14; emf[92] = 20; emf[104] = 20;
            SelfRelStream st = { { &g_srm_vtbl }, 1, (IUnknown *)mf_fac, 0, 0, 0, emf, sizeof emf, 0 };
            IUnknown *gmf = NULL;
            /* ID2D1Factory1::CreateGdiMetafile is slot 21 on ID2D1Factory1 */
            typedef HRESULT (WINAPI *pCreateGdiMetafile)(ID2D1Factory1 *, IStream *, IUnknown **);
            HRESULT mhr = ((pCreateGdiMetafile)SLOT(mf_fac, 21))(mf_fac, &st.iface, &gmf);
            CHECK(mhr == S_OK && gmf != NULL, "R1-1 CreateGdiMetafile survived Factory release hr=%#lx", (unsigned long)mhr);
            CHECK(st.rem_after_release >= 1, "R1-1 CreateGdiMetafile Factory self-pin held: rem=%lu", (unsigned long)st.rem_after_release);
            REL(gmf);
        }
    }

    /* R1 #5: ImageSource::EnsureCached (ensure()) self-pin across WIC callback */
    {
        IUnknown *dc2 = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)dc, &IID_ID2D1DeviceContext2_L, (void **)&dc2)) && dc2) {
            SelfRelSource sr = { { &g_src_vtbl }, 1, NULL, 0, 0 };
            IUnknown *imgsrc = NULL;
            /* ID2D1DeviceContext2::CreateImageSourceFromWic is slot 104 (DC1:92..94, DC2:95..104) */
            /* Wait: verify via slot index: DC(92) + DC1(2: CreateFilledGeometryRealization, CreateStrokedGeometryRealization, DrawGeometryRealization = 3 -> 95)
             * DC2: CreateInk(95), CreateInkStyle(96), CreateGradientMesh(97), CreateImageSourceFromWic(98) */
            typedef HRESULT (WINAPI *pCreateImgSrcWic)(IUnknown *, IWICBitmapSource *, UINT32, UINT32, IUnknown **);
            HRESULT ihr = ((pCreateImgSrcWic)SLOT(dc2, 98))(dc2, &sr.iface, 2 /* CACHE_ON_DEMAND */, 1 /* PREMULTIPLIED */, &imgsrc);
            if (SUCCEEDED(ihr) && imgsrc) {
                sr.target = imgsrc;
                /* ID2D1ImageSourceFromWic::EnsureCached is slot 6 (IUnknown 0..2, Resource::GetFactory 3, OfferResources 4, TryReclaimResources 5, EnsureCached 6) */
                typedef HRESULT (WINAPI *pEnsureCached)(IUnknown *, const D2D1_RECT_U *);
                HRESULT ehr = ((pEnsureCached)SLOT(imgsrc, 6))(imgsrc, NULL);
                CHECK(ehr == S_OK, "R1-5 ImageSource::EnsureCached survived self-release hr=%#lx", (unsigned long)ehr);
                CHECK(sr.rem_after_release >= 1, "R1-5 ImageSource::ensure self-pin held: rem=%lu", (unsigned long)sr.rem_after_release);
            }
            REL(dc2);
        }
    }
    (void)f1;
}

/* =====================================================================
 * H14P6B-12: PNG tEXt VT_LPSTR NULL pszVal + Encoder::Commit SEH unwind
 * ===================================================================== */
static void test_h14p6b_12_png_text_and_seh(IWICImagingFactory *wf)
{
    /* PNG tEXt with VT_LPSTR and pszVal == NULL must not crash */
    IWICBitmapEncoder *enc = NULL;
    HRESULT hr = IWICImagingFactory_CreateEncoder(wf, &GUID_ContainerFormatPng, NULL, &enc);
    CHECK(hr == S_OK && enc != NULL, "H14P6B-12 CreateEncoder PNG hr=%#lx", (unsigned long)hr);
    if (enc) {
        IStream *mem = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &mem);
        hr = IWICBitmapEncoder_Initialize(enc, mem, WICBitmapEncoderNoCache);
        IWICBitmapFrameEncode *fe = NULL;
        if (SUCCEEDED(hr)) hr = IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL);
        if (SUCCEEDED(hr) && fe) {
            IWICBitmapFrameEncode_Initialize(fe, NULL);
            IWICBitmapFrameEncode_SetSize(fe, 2, 2);
            GUID pf = GUID_WICPixelFormat32bppBGRA;
            IWICBitmapFrameEncode_SetPixelFormat(fe, &pf);
            IWICMetadataQueryWriter *qw = NULL;
            if (SUCCEEDED(IWICBitmapFrameEncode_GetMetadataQueryWriter(fe, &qw)) && qw) {
                PROPVARIANT null_str = {};
                null_str.vt = VT_LPSTR;
                null_str.pszVal = NULL;
                IWICMetadataQueryWriter_SetMetadataByName(qw, L"/tEXt/{str=Author}", &null_str);
                REL(qw);
            }
            BYTE px[2 * 2 * 4] = { 0 };
            IWICBitmapFrameEncode_WritePixels(fe, 2, 8, sizeof px, px);
            IWICBitmapFrameEncode_Commit(fe);
            hr = IWICBitmapEncoder_Commit(enc);
            CHECK(hr == S_OK, "H14P6B-12 PNG tEXt NULL pszVal Commit hr=%#lx", (unsigned long)hr);
            REL(fe);
        }
        REL(mem);
        REL(enc);
    }

    /* Encoder::Commit SEH unwind across stream->Write */
    enc = NULL;
    if (SUCCEEDED(IWICImagingFactory_CreateEncoder(wf, &GUID_ContainerFormatPng, NULL, &enc)) && enc) {
        SelfRelStream st = { { &g_srm_vtbl }, 1, NULL, 0, 1, 1, NULL, 0, 0 };
        IWICBitmapEncoder_Initialize(enc, &st.iface, WICBitmapEncoderNoCache);
        IWICBitmapFrameEncode *fe = NULL;
        if (SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL)) && fe) {
            IWICBitmapFrameEncode_Initialize(fe, NULL);
            IWICBitmapFrameEncode_SetSize(fe, 2, 2);
            GUID pf = GUID_WICPixelFormat32bppBGRA;
            IWICBitmapFrameEncode_SetPixelFormat(fe, &pf);
            BYTE px[2 * 2 * 4] = { 0 };
            IWICBitmapFrameEncode_WritePixels(fe, 2, 8, sizeof px, px);
            IWICBitmapFrameEncode_Commit(fe);
            ULONG rc_before = get_refcount(enc);
            g_veh_code = 0;
            if (setjmp(g_veh_jmp) == 0) {
                g_veh_armed = 1;
                IWICBitmapEncoder_Commit(enc);
                g_veh_armed = 0;
            }
            ULONG rc_after = get_refcount(enc);
            CHECK(g_veh_code == TEST_SEH_CODE, "H14P6B-12 Encoder::Commit SEH caught");
            CHECK(rc_after == rc_before, "H14P6B-12 Encoder::Commit SEH no ref leak: before=%lu after=%lu",
                  (unsigned long)rc_before, (unsigned long)rc_after);
            REL(fe);
        }
        REL(enc);
    }

    /* R1 #3 & #4: FrameEncodeBlockWriter::GetEnumerator live loop + BlockWriterEnum::Next/Clone self-pin */
    enc = NULL;
    if (SUCCEEDED(IWICImagingFactory_CreateEncoder(wf, &GUID_ContainerFormatPng, NULL, &enc)) && enc) {
        IStream *mem = NULL;
        CreateStreamOnHGlobal(NULL, TRUE, &mem);
        IWICBitmapEncoder_Initialize(enc, mem, WICBitmapEncoderNoCache);
        IWICBitmapFrameEncode *fe = NULL;
        if (SUCCEEDED(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL)) && fe) {
            IWICBitmapFrameEncode_Initialize(fe, NULL);
            IWICMetadataBlockWriter *bw = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)fe, &IID_IWICMetadataBlockWriter, (void **)&bw)) && bw) {
                SelfRelMetaWriter w0 = { { &g_srmw_vtbl }, 1, bw, NULL, 0, 0, 0, 0 };
                SelfRelMetaWriter w1 = { { &g_srmw_vtbl }, 1, NULL, NULL, 0, 0, 0, 0 };
                IWICMetadataBlockWriter_AddWriter(bw, &w0.iface);
                IWICMetadataBlockWriter_AddWriter(bw, &w1.iface);
                /* Arm w0 so GetEnumerator's AddRef on w0 removes w1 from bw mid-loop */
                w0.armed = 1;
                IEnumUnknown *eu = NULL;
                hr = IWICMetadataBlockWriter_GetEnumerator(bw, &eu);
                CHECK(hr == S_OK && eu != NULL, "R1-3 BlockWriter GetEnumerator survived re-entrant remove hr=%#lx", (unsigned long)hr);
                CHECK(w1.removed == 1 && w1.addref_after_remove == 0,
                      "R1-3 GetEnumerator did not AddRef removed w1: removed=%d bad=%d", w1.removed, w1.addref_after_remove);
                if (eu) {
                    /* R1 #4a: BlockWriterEnum::Clone self-pin */
                    w0.drop_target = (IUnknown *)eu;
                    w0.rem_after_release = 0;
                    w0.armed = 1;
                    IEnumUnknown *eu_clone = NULL;
                    hr = IEnumUnknown_Clone(eu, &eu_clone);
                    CHECK(hr == S_OK && eu_clone != NULL, "R1-4 BlockWriterEnum::Clone survived self-release hr=%#lx", (unsigned long)hr);
                    CHECK(w0.rem_after_release >= 1, "R1-4 BlockWriterEnum::Clone self-pin held: rem=%lu", (unsigned long)w0.rem_after_release);
                    /* R1 #4b: BlockWriterEnum::Next self-pin on eu_clone */
                    if (eu_clone) {
                        w0.drop_target = (IUnknown *)eu_clone;
                        w0.rem_after_release = 0;
                        w0.armed = 1;
                        IUnknown *got_item = NULL;
                        ULONG fetched = 0;
                        hr = IEnumUnknown_Next(eu_clone, 1, &got_item, &fetched);
                        CHECK(hr == S_OK && fetched == 1, "R1-4 BlockWriterEnum::Next survived self-release hr=%#lx", (unsigned long)hr);
                        CHECK(w0.rem_after_release >= 1, "R1-4 BlockWriterEnum::Next self-pin held: rem=%lu", (unsigned long)w0.rem_after_release);
                        REL(got_item);
                    }
                }
                REL(bw);
            }

            /* R2 #2: QueryWriter::RemoveMetadataByName erases item BEFORE wic_pv_clear (re-entrant Release safety) */
            IWICMetadataQueryWriter *qw2 = NULL;
            if (SUCCEEDED(IWICBitmapFrameEncode_GetMetadataQueryWriter(fe, &qw2)) && qw2) {
                ReentQwUnk rqu = { { &g_rqu_vtbl }, 1, qw2, 0, S_OK, 0 };
                PROPVARIANT pv = {};
                pv.vt = VT_UNKNOWN;
                pv.punkVal = &rqu.iface;
                hr = IWICMetadataQueryWriter_SetMetadataByName(qw2, L"/custom/item", &pv);
                CHECK(hr == S_OK && rqu.refs == 2, "R2-2 SetMetadataByName VT_UNKNOWN hr=%#lx refs=%ld", (unsigned long)hr, (long)rqu.refs);
                rqu.armed = 1;
                hr = IWICMetadataQueryWriter_RemoveMetadataByName(qw2, L"/custom/item");
                CHECK(hr == S_OK, "R2-2 RemoveMetadataByName outer hr=%#lx", (unsigned long)hr);
                CHECK(rqu.inner_hr == WINCODEC_ERR_PROPERTYNOTFOUND, "R2-2 re-entrant RemoveMetadataByName saw item erased: hr=%#lx", (unsigned long)rqu.inner_hr);
                CHECK(rqu.rel_calls == 1 && rqu.refs == 1, "R2-2 no double-Release in RemoveMetadataByName: calls=%d refs=%ld", rqu.rel_calls, (long)rqu.refs);
                REL(qw2);
            }
            REL(fe);
        }
        REL(mem);
        REL(enc);
    }
}

/* =====================================================================
 * H14P6B-38: QueryReader k >= 10 formatting + TIFF huge IFD count cap
 * ===================================================================== */
typedef struct MultiBlockReader {
    IWICMetadataBlockReader iface;
    LONG refs;
    UINT count;
    IWICMetadataReader *readers[12];
} MultiBlockReader;

static HRESULT STDMETHODCALLTYPE mbr_qi(IWICMetadataBlockReader *b, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataBlockReader)) {
        IUnknown_AddRef((IUnknown *)b); *out = b; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE mbr_ar(IWICMetadataBlockReader *b) { return (ULONG)InterlockedIncrement(&((MultiBlockReader *)b)->refs); }
static ULONG STDMETHODCALLTYPE mbr_rel(IWICMetadataBlockReader *b) { return (ULONG)InterlockedDecrement(&((MultiBlockReader *)b)->refs); }
static HRESULT STDMETHODCALLTYPE mbr_getcf(IWICMetadataBlockReader *b, GUID *g) { (void)b; if (g) *g = GUID_ContainerFormatPng; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbr_getcnt(IWICMetadataBlockReader *b, UINT *c) { if (c) *c = ((MultiBlockReader *)b)->count; return S_OK; }
static HRESULT STDMETHODCALLTYPE mbr_getbyidx(IWICMetadataBlockReader *b, UINT i, IWICMetadataReader **r)
{
    MultiBlockReader *m = (MultiBlockReader *)b;
    if (!r || i >= m->count) return E_INVALIDARG;
    IUnknown_AddRef((IUnknown *)m->readers[i]);
    *r = m->readers[i];
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mbr_getenum(IWICMetadataBlockReader *b, IEnumUnknown **e) { (void)b; if (e) *e = NULL; return E_NOTIMPL; }

static IWICMetadataBlockReaderVtbl g_mbr_vtbl = { mbr_qi, mbr_ar, mbr_rel, mbr_getcf, mbr_getcnt, mbr_getbyidx, mbr_getenum };

static void wr16(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }

static void test_h14p6b_38_meta_and_tiff(IWICImagingFactory *wf, IWICComponentFactory *cf)
{
    /* H14P6B-38a: 12 duplicate tEXt blocks -> entries 10 & 11 must be "/[10]tEXt" & "/[11]tEXt" */
    MultiBlockReader mbr = { { &g_mbr_vtbl }, 1, 12, { NULL } };
    int ok_all = 1;
    for (UINT i = 0; i < 12; i++) {
        IWICMetadataWriter *w = NULL;
        if (FAILED(IWICComponentFactory_CreateMetadataWriter(cf, &GUID_MetadataFormatChunktEXt, NULL, 0, &w)) || !w) {
            ok_all = 0; break;
        }
        mbr.readers[i] = (IWICMetadataReader *)w;
    }
    if (ok_all) {
        IWICMetadataQueryReader *qr = NULL;
        HRESULT hr = IWICComponentFactory_CreateQueryReaderFromBlockReader(cf, &mbr.iface, &qr);
        CHECK(hr == S_OK && qr != NULL, "H14P6B-38 CreateQueryReaderFromBlockReader hr=%#lx", (unsigned long)hr);
        if (qr) {
            IEnumString *es = NULL;
            hr = IWICMetadataQueryReader_GetEnumerator(qr, &es);
            CHECK(hr == S_OK && es != NULL, "H14P6B-38 GetEnumerator hr=%#lx", (unsigned long)hr);
            if (es) {
                LPOLESTR names[12] = { NULL };
                ULONG got = 0;
                hr = IEnumString_Next(es, 12, names, &got);
                CHECK(got == 12, "H14P6B-38 got 12 names: got=%lu", (unsigned long)got);
                if (got == 12) {
                    CHECK(wcscmp(names[10], L"/[10]tEXt") == 0, "H14P6B-38 index 10 = /[10]tEXt (not /[:]tEXt)");
                    CHECK(wcscmp(names[11], L"/[11]tEXt") == 0, "H14P6B-38 index 11 = /[11]tEXt (not /[;]tEXt)");
                }
                for (ULONG i = 0; i < got; i++) if (names[i]) CoTaskMemFree(names[i]);
                REL(es);
            }
            REL(qr);
        }
    }
    for (UINT i = 0; i < 12; i++) REL(mbr.readers[i]);

    /* H14P6B-38b: Artificial 65536 StripOffsets cap removed in 14b5a3867; in-bounds c=100000 succeeds,
     * while OOB c=200000 (> 128 KiB buffer) is rejected with WINCODEC_ERR_BADHEADER */
    size_t sz = 128 * 1024;
    BYTE *tif = (BYTE *)calloc(1, sz);
    if (tif) {
        tif[0] = 'I'; tif[1] = 'I'; wr16(tif + 2, 42); wr32(tif + 4, 8);
        /* IFD at offset 8 with 6 tags: Width(256), Height(257), BPS(258), Photo(262), StripOffsets(273, c=100000), StripByteCounts(279) */
        wr16(tif + 8, 6);
        BYTE *e = tif + 10;
        wr16(e, 256); wr16(e + 2, 4); wr32(e + 4, 1); wr32(e + 8, 1); e += 12;
        wr16(e, 257); wr16(e + 2, 4); wr32(e + 4, 1); wr32(e + 8, 1); e += 12;
        wr16(e, 258); wr16(e + 2, 3); wr32(e + 4, 1); wr16(e + 8, 8); e += 12;
        wr16(e, 262); wr16(e + 2, 3); wr32(e + 4, 1); wr16(e + 8, 1); e += 12;
        BYTE *e_strip = e;
        wr16(e, 273); wr16(e + 2, 1); wr32(e + 4, 100000); wr32(e + 8, 0); e += 12; /* type=BYTE, count=100000, off=0 */
        wr16(e, 279); wr16(e + 2, 4); wr32(e + 4, 1); wr32(e + 8, 1); e += 12;
        wr32(e, 0);

        IWICStream *ws = NULL;
        IWICBitmapDecoder *dec = NULL;
        if (SUCCEEDED(IWICImagingFactory_CreateStream(wf, &ws)) && ws &&
            SUCCEEDED(IWICStream_InitializeFromMemory(ws, tif, (DWORD)sz)) &&
            SUCCEEDED(IWICImagingFactory_CreateDecoder(wf, &GUID_ContainerFormatTiff, NULL, &dec)) && dec) {
            HRESULT hr = IWICBitmapDecoder_Initialize(dec, (IStream *)ws, WICDecodeMetadataCacheOnDemand);
            CHECK(hr == S_OK, "H14P6B-38 TIFF StripOffsets in-bounds c=100000 accepted: hr=%#lx", (unsigned long)hr);
        }
        REL(dec);
        REL(ws);

        wr32(e_strip + 4, 200000); /* OOB: 200000 > 128 KiB buffer */
        ws = NULL; dec = NULL;
        if (SUCCEEDED(IWICImagingFactory_CreateStream(wf, &ws)) && ws &&
            SUCCEEDED(IWICStream_InitializeFromMemory(ws, tif, (DWORD)sz)) &&
            SUCCEEDED(IWICImagingFactory_CreateDecoder(wf, &GUID_ContainerFormatTiff, NULL, &dec)) && dec) {
            HRESULT hr = IWICBitmapDecoder_Initialize(dec, (IStream *)ws, WICDecodeMetadataCacheOnDemand);
            CHECK(hr == WINCODEC_ERR_BADHEADER_VAL, "H14P6B-38 TIFF StripOffsets OOB c=200000 rejected: hr=%#lx", (unsigned long)hr);
        }
        REL(dec);
        REL(ws);
        free(tif);
    }
}

int main(void)
{
    g_veh_tid = GetCurrentThreadId();
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    ID2D1Factory1 *f1 = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1_L, NULL, (void **)&f1);
    CHECK(hr == S_OK && f1 != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);

    IWICImagingFactory *wf = NULL;
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wf);
    CHECK(hr == S_OK && wf != NULL, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);

    IWICComponentFactory *cf = NULL;
    if (wf) IUnknown_QueryInterface((IUnknown *)wf, &IID_IWICComponentFactory_L, (void **)&cf);
    CHECK(cf != NULL, "QI IWICComponentFactory");

    if (f1) test_h14p6b_3_geom((ID2D1Factory *)f1);
    if (wf) test_h14p6b_3_wic(wf);
    if (cf) test_h14p6b_4_meta(cf);
    if (wf) test_h14p6b_12_png_text_and_seh(wf);
    if (wf && cf) test_h14p6b_38_meta_and_tiff(wf, cf);

    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dctx = NULL;
    IDXGIDevice *dxgi = NULL;
    ID2D1Device *d2dev = NULL;
    ID2D1DeviceContext *dc = NULL;
    ID2D1Bitmap1 *bmp = NULL;
    if (f1 && SUCCEEDED(make_d3d_dxgi(&d3d, &d3dctx, &dxgi)) && dxgi) {
        if (SUCCEEDED(ID2D1Factory1_CreateDevice(f1, dxgi, &d2dev)) && d2dev) {
            if (SUCCEEDED(ID2D1Device_CreateDeviceContext(d2dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc)) && dc) {
                D2D1_BITMAP_PROPERTIES1 bp = {};
                bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
                bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
                bp.dpiX = 96.f; bp.dpiY = 96.f;
                bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
                D2D1_SIZE_U sz = { 16, 16 };
                if (SUCCEEDED(dc->lpVtbl->CreateBitmap(dc, sz, NULL, 0, &bp, &bmp)) && bmp) {
                    ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)bmp);
                    test_h14p6b_10_11_d2d(f1, dc, bmp);
                }
            }
        }
    }
    REL(bmp); REL(dc); REL(d2dev); REL(dxgi); REL(d3dctx); REL(d3d);
    REL(cf); REL(wf); REL(f1);
    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fail == 0 && g_pass > 0) {
        printf("TEST_H14_P6B_D2D_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_H14_P6B_D2D_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
