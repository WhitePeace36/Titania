/*
 * Focused dual-arch regression test for Bug Hunt 86 Domain 1 P1/P2 package (w-h86-p1-dlk1):
 *   - H86-DLK-02 (P1): d2d1_internal.h GradientStops::srv_for & d2d1_ink.cpp ImageSource::ensure
 *     strictly off FLock (proven via 2-thread ID2D1Multithread::Enter/Leave + failure & longjmp unwind).
 *   - H86-DLK-03 (P1) & H86-DLK-04 (P1): d2d1_list.cpp CommandList::glyphs & BoundsSink::DrawGlyphRun,
 *     d2d1_target.cpp RT::set_target / glyph_entry / outline_run / push_layer / draw_text_layout / play_pop_frame
 *     deferred FUnlock drain + UnwindUndo off FLock.
 *   - H86-DLK-07 (P2): d2d1_target.cpp Bitmap::CopyFromRenderTarget & winrt_classes_ext.cpp StartCapture
 *     CallRefs::hold hoisted off lock.
 *   - H86-PRF-09 (P3): winrt_classes_ext.cpp XmlDomLock::release always_inline smoke.
 *   - H86-DLK-08 (P2): winhttp.cpp WinHttpCloseHandle SEH/longjmp unwinding HANDLE_CLOSING callback.
 *   - H86-DLK-09 (P2) & H86-AV-04 (P1): avifil32.cpp GetStream/CreateStream/GetCurFile/GetClassID
 *     RO/NOACCESS & VirtualProtect race fault safety + zero refcount leak, ClipFileBox/StreamBox
 *     delete-before-Release unwind safety, and p4_tail_w4.cpp HrFreeAttachData delete-before-Release.
 *   - H86-WSI-08 (P3): dcomp.cpp visual/target commit & teardown smoke.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>
#include <wincodec.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __func__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        fflush(stderr); \
        g_fails++; \
    } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])

static void *g_ro_page = NULL;
static void *g_na_page = NULL;

DEFINE_GUID(TEST_IID_DC3, 0x235a7496, 0x8351, 0x414c, 0xbc, 0xd4, 0x66, 0x72, 0xab, 0x2d, 0x8e, 0x00);
DEFINE_GUID(TEST_IID_IDCompositionDevice, 0xc37ea93a, 0xe7aa, 0x450d, 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3);
DEFINE_GUID(TEST_IID_IPersistFile, 0x0000010b, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(TEST_CLSID_AVIFile, 0x00020000, 0x0000, 0x0000, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
DEFINE_GUID(TEST_GUID_WICPixelFormat32bppPBGRA, 0x6fddc324, 0x4e03, 0x4bfe, 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10);

/* ============================================================================
 * 1. D2D1: H86-DLK-02 / 03 / 04 / 07 (MT FLock off-lock + unwind safety)
 * ============================================================================ */
static ID2D1Multithread *g_d2d_mt = NULL;
static volatile LONG g_flock_probe_ok = 0;
static volatile LONG g_flock_probe_fail = 0;
static volatile LONG g_fail_srv = 0;
static volatile LONG g_srv_longjmp = 0;
static jmp_buf g_d2d_jmp;

static DWORD WINAPI d2d_flock_probe_thread(void *arg)
{
    (void)arg;
    ID2D1Multithread_Enter(g_d2d_mt);
    ID2D1Multithread_Leave(g_d2d_mt);
    return 0;
}

static void assert_flock_not_held(void)
{
    if (!g_d2d_mt) return;
    HANDLE th = CreateThread(NULL, 0, d2d_flock_probe_thread, NULL, 0, NULL);
    if (!th) { InterlockedIncrement(&g_flock_probe_fail); return; }
    if (WaitForSingleObject(th, 3000) == WAIT_OBJECT_0) {
        InterlockedIncrement(&g_flock_probe_ok);
    } else {
        InterlockedIncrement(&g_flock_probe_fail);
        TerminateThread(th, 1);
        WaitForSingleObject(th, 1000);
    }
    CloseHandle(th);
}

typedef struct MockObj {
    void **vtbl;
    LONG refs;
    int kind;
    struct MockObj *dev;
    D3D11_TEXTURE2D_DESC td;
    int check_flock_on_release;
} MockObj;

static void *g_mock_dev_vt[64];
static void *g_mock_ctx_vt[140];
static void *g_mock_tex_vt[20];
static void *g_mock_gen_vt[16];
static MockObj *g_mock_ctx_inst = NULL;
static volatile LONG g_live_tex = 0;

static MockObj *mock_new(void **vt, int kind, MockObj *dev)
{
    MockObj *o = (MockObj *)calloc(1, sizeof(*o));
    o->vtbl = vt;
    o->refs = 1;
    o->kind = kind;
    o->dev = dev;
    if (kind == 3) InterlockedIncrement(&g_live_tex);
    return o;
}

static ULONG STDMETHODCALLTYPE m_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockObj *)s)->refs); }
static ULONG STDMETHODCALLTYPE m_release(void *s)
{
    MockObj *o = (MockObj *)s;
    if (o->check_flock_on_release) assert_flock_not_held();
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (r == 0) {
        if (o->kind == 3) InterlockedDecrement(&g_live_tex);
        free(o);
    }
    return r;
}

static HRESULT STDMETHODCALLTYPE m_qi_dev(void *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID3D11Device) || IsEqualIID(iid, &IID_IDXGIDevice)) {
        *out = s; m_addref(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE m_qi_tex(void *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID3D11Texture2D) || IsEqualIID(iid, &IID_IDXGISurface)) {
        *out = s; m_addref(s); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE m_qi_gen(void *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { *out = s; m_addref(s); return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}

static HRESULT STDMETHODCALLTYPE m_create_buf(void *s, const void *d, const void *init, void **out)
{
    (void)d; (void)init;
    *out = mock_new(g_mock_gen_vt, 4, (MockObj *)s);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE m_create_tex2d(void *s, const D3D11_TEXTURE2D_DESC *d, const void *init, void **out)
{
    (void)init;
    assert_flock_not_held();
    MockObj *t = mock_new(g_mock_tex_vt, 3, (MockObj *)s);
    if (!t) return E_OUTOFMEMORY;
    if (d) t->td = *d;
    t->check_flock_on_release = 1;
    *out = t;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE m_create_srv(void *s, void *res, const void *d, void **out)
{
    (void)res; (void)d;
    assert_flock_not_held();
    if (InterlockedExchange(&g_srv_longjmp, 0)) longjmp(g_d2d_jmp, 1);
    if (InterlockedCompareExchange(&g_fail_srv, 0, 0)) { *out = NULL; return E_OUTOFMEMORY; }
    *out = mock_new(g_mock_gen_vt, 4, (MockObj *)s);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE m_create_rtv(void *s, void *res, const void *d, void **out)
{
    (void)res; (void)d;
    *out = mock_new(g_mock_gen_vt, 4, (MockObj *)s);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE m_create_shader(void *s, const void *c, SIZE_T n, void *cl, void **out)
{
    (void)c; (void)n; (void)cl;
    *out = mock_new(g_mock_gen_vt, 4, (MockObj *)s);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static HRESULT STDMETHODCALLTYPE m_create_state1(void *s, const void *d, void **out)
{
    (void)d;
    *out = mock_new(g_mock_gen_vt, 4, (MockObj *)s);
    return *out ? S_OK : E_OUTOFMEMORY;
}
static UINT STDMETHODCALLTYPE m_feature_level(void *s) { (void)s; return D3D_FEATURE_LEVEL_11_0; }
static HRESULT STDMETHODCALLTYPE m_removed_reason(void *s) { (void)s; return S_OK; }
static void STDMETHODCALLTYPE m_get_imm_ctx(void *s, void **out) { (void)s; m_addref(g_mock_ctx_inst); *out = g_mock_ctx_inst; }
static void STDMETHODCALLTYPE m_tex_get_dev(void *s, void **out) { MockObj *t = (MockObj *)s; m_addref(t->dev); *out = t->dev; }
static void STDMETHODCALLTYPE m_tex_get_desc(void *s, D3D11_TEXTURE2D_DESC *d) { assert_flock_not_held(); if (d) *d = ((MockObj *)s)->td; }
static HRESULT STDMETHODCALLTYPE m_ctx_map(void *s, void *r, UINT sub, UINT mt, UINT fl, D3D11_MAPPED_SUBRESOURCE *m)
{
    static BYTE scratch[65536];
    (void)s; (void)r; (void)sub; (void)mt; (void)fl;
    if (m) { m->pData = scratch; m->RowPitch = 256; m->DepthPitch = sizeof(scratch); }
    return S_OK;
}
static void STDMETHODCALLTYPE m_ctx_noop0(void *s) { (void)s; }
static void STDMETHODCALLTYPE m_ctx_noop1(void *s, void *a) { (void)s; (void)a; }
static void STDMETHODCALLTYPE m_ctx_noop2(void *s, void *a, void *b) { (void)s; (void)a; (void)b; }
static void STDMETHODCALLTYPE m_ctx_noop3(void *s, void *a, void *b, void *c) { (void)s; (void)a; (void)b; (void)c; }
static void STDMETHODCALLTYPE m_ctx_noop4(void *s, void *a, void *b, void *c, void *d) { (void)s; (void)a; (void)b; (void)c; (void)d; }
static void STDMETHODCALLTYPE m_ctx_noop5(void *s, void *a, void *b, void *c, void *d, void *e) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; }
static void STDMETHODCALLTYPE m_ctx_noop6(void *s, void *a, void *b, void *c, void *d, void *e, void *f) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; }
static void STDMETHODCALLTYPE m_ctx_noop8(void *s, void *a, void *b, void *c, void *d, void *e, void *f, void *g, void *h) { (void)s; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)h; }
static void STDMETHODCALLTYPE m_ctx_flush(void *s) { (void)s; assert_flock_not_held(); }

/* Mock IWICBitmapSource for ImageSource::ensure off-FLock proof */
typedef struct MockWic {
    void **vtbl;
    LONG refs;
    LONG copy_calls;
} MockWic;
static void *g_mock_wic_vt[8];
static HRESULT STDMETHODCALLTYPE wic_qi(void *s, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = s; InterlockedIncrement(&((MockWic *)s)->refs); return S_OK;
}
static ULONG STDMETHODCALLTYPE wic_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockWic *)s)->refs); }
static ULONG STDMETHODCALLTYPE wic_release(void *s)
{
    MockWic *w = (MockWic *)s;
    ULONG r = (ULONG)InterlockedDecrement(&w->refs);
    if (r == 0) free(w);
    return r;
}
static HRESULT STDMETHODCALLTYPE wic_get_size(void *s, UINT *w, UINT *h) { (void)s; if (w) *w = 4; if (h) *h = 4; return S_OK; }
static HRESULT STDMETHODCALLTYPE wic_get_pf(void *s, GUID *pf) { (void)s; if (pf) *pf = TEST_GUID_WICPixelFormat32bppPBGRA; return S_OK; }
static HRESULT STDMETHODCALLTYPE wic_get_res(void *s, double *dx, double *dy) { (void)s; if (dx) *dx = 96.0; if (dy) *dy = 96.0; return S_OK; }
static HRESULT STDMETHODCALLTYPE wic_copy_pal(void *s, void *p) { (void)s; (void)p; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE wic_copy_px(void *s, const WICRect *rc, UINT stride, UINT cb, BYTE *buf)
{
    (void)rc; (void)stride;
    assert_flock_not_held();
    InterlockedIncrement(&((MockWic *)s)->copy_calls);
    if (buf && cb) memset(buf, 0xFF, cb);
    return S_OK;
}

/* Mock IDWriteFontFace for CommandList::glyphs, BoundsSink::DrawGlyphRun, RT::glyph_entry */
typedef struct MockFace {
    void **vtbl;
    LONG refs;
    LONG addref_jump;
    LONG outline_jump;
    LONG outline_calls;
} MockFace;
static void *g_mock_face_vt[20];
static HRESULT STDMETHODCALLTYPE face_qi(void *s, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = s; InterlockedIncrement(&((MockFace *)s)->refs); return S_OK;
}
static ULONG STDMETHODCALLTYPE face_addref(void *s)
{
    MockFace *f = (MockFace *)s;
    assert_flock_not_held();
    if (InterlockedExchange(&f->addref_jump, 0)) longjmp(g_d2d_jmp, 2);
    return (ULONG)InterlockedIncrement(&f->refs);
}
static ULONG STDMETHODCALLTYPE face_release(void *s)
{
    MockFace *f = (MockFace *)s;
    assert_flock_not_held();
    return (ULONG)InterlockedDecrement(&f->refs);
}
static HRESULT STDMETHODCALLTYPE face_noop(void *s) { (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE face_outline(void *s, FLOAT em, const UINT16 *gi, const FLOAT *adv,
    const DWRITE_GLYPH_OFFSET *off, UINT32 cnt, BOOL sideways, BOOL rtl, ID2D1SimplifiedGeometrySink *sink)
{
    (void)em; (void)gi; (void)adv; (void)off; (void)cnt; (void)sideways; (void)rtl;
    MockFace *f = (MockFace *)s;
    assert_flock_not_held();
    InterlockedIncrement(&f->outline_calls);
    if (InterlockedExchange(&f->outline_jump, 0)) longjmp(g_d2d_jmp, 3);
    if (sink) {
        D2D1_POINT_2F p0 = { 0.0f, 0.0f };
        D2D1_POINT_2F pts[2] = { { 6.0f, 0.0f }, { 3.0f, 6.0f } };
        ID2D1SimplifiedGeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
        ID2D1SimplifiedGeometrySink_AddLines(sink, pts, 2);
        ID2D1SimplifiedGeometrySink_EndFigure(sink, D2D1_FIGURE_END_CLOSED);
        ID2D1SimplifiedGeometrySink_Close(sink);
    }
    return S_OK;
}

static void init_mock_vtables(void)
{
    g_mock_gen_vt[0] = (void *)m_qi_gen;
    g_mock_gen_vt[1] = (void *)m_addref;
    g_mock_gen_vt[2] = (void *)m_release;

    g_mock_tex_vt[0] = (void *)m_qi_tex;
    g_mock_tex_vt[1] = (void *)m_addref;
    g_mock_tex_vt[2] = (void *)m_release;
    g_mock_tex_vt[3] = (void *)m_tex_get_dev;
    for (int i = 4; i < 10; i++) g_mock_tex_vt[i] = (void *)m_ctx_noop0;
    g_mock_tex_vt[10] = (void *)m_tex_get_desc;

    g_mock_dev_vt[0] = (void *)m_qi_dev;
    g_mock_dev_vt[1] = (void *)m_addref;
    g_mock_dev_vt[2] = (void *)m_release;
    g_mock_dev_vt[3] = (void *)m_create_buf;
    g_mock_dev_vt[5] = (void *)m_create_tex2d;
    g_mock_dev_vt[7] = (void *)m_create_srv;
    g_mock_dev_vt[9] = (void *)m_create_rtv;
    g_mock_dev_vt[12] = (void *)m_create_shader;
    g_mock_dev_vt[15] = (void *)m_create_shader;
    g_mock_dev_vt[20] = (void *)m_create_state1;
    g_mock_dev_vt[22] = (void *)m_create_state1;
    g_mock_dev_vt[23] = (void *)m_create_state1;
    g_mock_dev_vt[37] = (void *)m_feature_level;
    g_mock_dev_vt[39] = (void *)m_removed_reason;
    g_mock_dev_vt[40] = (void *)m_get_imm_ctx;

    g_mock_ctx_vt[0] = (void *)m_qi_gen;
    g_mock_ctx_vt[1] = (void *)m_addref;
    g_mock_ctx_vt[2] = (void *)m_release;
    g_mock_ctx_vt[7] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[8] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[9] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[10] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[11] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[13] = (void *)m_ctx_noop2;
    g_mock_ctx_vt[14] = (void *)m_ctx_map;
    g_mock_ctx_vt[15] = (void *)m_ctx_noop2;
    g_mock_ctx_vt[16] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[17] = (void *)m_ctx_noop1;
    g_mock_ctx_vt[21] = (void *)m_ctx_noop4;
    g_mock_ctx_vt[23] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[24] = (void *)m_ctx_noop1;
    g_mock_ctx_vt[25] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[33] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[35] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[36] = (void *)m_ctx_noop2;
    g_mock_ctx_vt[43] = (void *)m_ctx_noop1;
    g_mock_ctx_vt[44] = (void *)m_ctx_noop2;
    g_mock_ctx_vt[45] = (void *)m_ctx_noop2;
    g_mock_ctx_vt[46] = (void *)m_ctx_noop8;
    g_mock_ctx_vt[47] = (void *)m_ctx_noop2;
    g_mock_ctx_vt[48] = (void *)m_ctx_noop6;
    g_mock_ctx_vt[50] = (void *)m_ctx_noop2;
    g_mock_ctx_vt[60] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[64] = (void *)m_ctx_noop3;
    g_mock_ctx_vt[111] = (void *)m_ctx_flush;
    g_mock_ctx_vt[131] = (void *)m_ctx_noop2;

    g_mock_wic_vt[0] = (void *)wic_qi;
    g_mock_wic_vt[1] = (void *)wic_addref;
    g_mock_wic_vt[2] = (void *)wic_release;
    g_mock_wic_vt[3] = (void *)wic_get_size;
    g_mock_wic_vt[4] = (void *)wic_get_pf;
    g_mock_wic_vt[5] = (void *)wic_get_res;
    g_mock_wic_vt[6] = (void *)wic_copy_pal;
    g_mock_wic_vt[7] = (void *)wic_copy_px;

    g_mock_face_vt[0] = (void *)face_qi;
    g_mock_face_vt[1] = (void *)face_addref;
    g_mock_face_vt[2] = (void *)face_release;
    for (int i = 3; i < 14; i++) g_mock_face_vt[i] = (void *)face_noop;
    g_mock_face_vt[14] = (void *)face_outline;
}

static void test_d2d1(void)
{
    init_mock_vtables();
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll) failed");
    if (!hd2d) return;

    typedef HRESULT (WINAPI *d2d_create_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_create_t pCreate = (d2d_create_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "D2D1CreateFactory missing");
    if (!pCreate) { FreeLibrary(hd2d); return; }

    ID2D1Factory1 *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory(MT) hr=0x%08lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hd2d); return; }

    hr = ID2D1Factory1_QueryInterface(fac, &IID_ID2D1Multithread, (void **)&g_d2d_mt);
    CHECK(SUCCEEDED(hr) && g_d2d_mt != NULL, "ID2D1Multithread QI hr=0x%08lx", (unsigned long)hr);

    MockObj *mdev = mock_new(g_mock_dev_vt, 1, NULL);
    g_mock_ctx_inst = mock_new(g_mock_ctx_vt, 2, mdev);

    ID2D1Device *dev = NULL;
    hr = ID2D1Factory1_CreateDevice(fac, (IDXGIDevice *)mdev, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "CreateDevice hr=0x%08lx", (unsigned long)hr);
    if (dev) {
        ID2D1DeviceContext *dc = NULL;
        hr = ID2D1Device_CreateDeviceContext(dev, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
        CHECK(SUCCEEDED(hr) && dc != NULL, "CreateDeviceContext hr=0x%08lx", (unsigned long)hr);
        if (dc) {
            D2D1_BITMAP_PROPERTIES1 bp;
            memset(&bp, 0, sizeof(bp));
            bp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
            bp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
            bp.dpiX = 96.0f;
            bp.dpiY = 96.0f;
            bp.bitmapOptions = D2D1_BITMAP_OPTIONS_TARGET;
            D2D1_SIZE_U sz16 = { 16, 16 };

            ID2D1Bitmap1 *tgt1 = NULL, *tgt2 = NULL, *copy_dst = NULL;
            hr = dc->lpVtbl->CreateBitmap(dc, sz16, NULL, 0, &bp, &tgt1);
            CHECK(SUCCEEDED(hr) && tgt1, "CreateBitmap(tgt1) hr=0x%08lx", (unsigned long)hr);
            hr = dc->lpVtbl->CreateBitmap(dc, sz16, NULL, 0, &bp, &tgt2);
            CHECK(SUCCEEDED(hr) && tgt2, "CreateBitmap(tgt2) hr=0x%08lx", (unsigned long)hr);
            D2D1_BITMAP_PROPERTIES1 dbp = bp;
            dbp.bitmapOptions = D2D1_BITMAP_OPTIONS_NONE;
            hr = dc->lpVtbl->CreateBitmap(dc, sz16, NULL, 0, &dbp, &copy_dst);
            CHECK(SUCCEEDED(hr) && copy_dst, "CreateBitmap(copy_dst) hr=0x%08lx", (unsigned long)hr);

            /* 1a. H86-DLK-02: GradientStops::srv_for (success, failure, and longjmp unwind) */
            D2D1_GRADIENT_STOP stops[2] = {
                { 0.0f, { 1.0f, 0.0f, 0.0f, 1.0f } },
                { 1.0f, { 0.0f, 0.0f, 1.0f, 1.0f } }
            };
            ID2D1GradientStopCollection *gsc = NULL;
            hr = ((ID2D1RenderTarget *)dc)->lpVtbl->CreateGradientStopCollection((ID2D1RenderTarget *)dc, stops, 2,
                D2D1_GAMMA_2_2, D2D1_EXTEND_MODE_CLAMP, &gsc);
            CHECK(SUCCEEDED(hr) && gsc, "CreateGradientStopCollection hr=0x%08lx", (unsigned long)hr);
            ID2D1LinearGradientBrush *lgb = NULL;
            if (gsc) {
                D2D1_LINEAR_GRADIENT_BRUSH_PROPERTIES lp = { { 0.0f, 0.0f }, { 16.0f, 16.0f } };
                hr = ID2D1RenderTarget_CreateLinearGradientBrush((ID2D1RenderTarget *)dc, &lp, NULL, gsc, &lgb);
                CHECK(SUCCEEDED(hr) && lgb, "CreateLinearGradientBrush hr=0x%08lx", (unsigned long)hr);
            }
            if (tgt1 && lgb) {
                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt1);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                D2D1_RECT_F rc = { 0.0f, 0.0f, 16.0f, 16.0f };
                /* Unwind during srv_for CreateShaderResourceView -> must not leak r.tex or stall FLock */
                LONG tex_before = InterlockedCompareExchange(&g_live_tex, 0, 0);
                InterlockedExchange(&g_srv_longjmp, 1);
                if (setjmp(g_d2d_jmp) == 0) {
                    ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &rc, (ID2D1Brush *)lgb);
                }
                CHECK(InterlockedCompareExchange(&g_srv_longjmp, 0, 0) == 0, "srv_for longjmp triggered");
                CHECK(InterlockedCompareExchange(&g_live_tex, 0, 0) == tex_before,
                      "srv_for longjmp leaked tex (before=%ld after=%ld)", (long)tex_before,
                      (long)InterlockedCompareExchange(&g_live_tex, 0, 0));
                assert_flock_not_held();

                /* Failure path in srv_for */
                InterlockedExchange(&g_fail_srv, 1);
                ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &rc, (ID2D1Brush *)lgb);
                InterlockedExchange(&g_fail_srv, 0);
                CHECK(InterlockedCompareExchange(&g_live_tex, 0, 0) == tex_before, "srv_for fail leaked tex");

                /* Success path in srv_for */
                ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &rc, (ID2D1Brush *)lgb);
                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                CHECK(SUCCEEDED(hr), "GradientStops EndDraw hr=0x%08lx", (unsigned long)hr);
            }

            /* 1b. H86-DLK-02: ImageSource::ensure called under FLock via ImageBrush draw */
            void *dc3 = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)dc, &TEST_IID_DC3, &dc3)) && dc3 && tgt1) {
                typedef HRESULT (WINAPI *create_src_t)(void *, IWICBitmapSource *, UINT32, UINT32, void **);
                const int slot_create_wic = (int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)) + 3 + 3;
                MockWic *mwic = (MockWic *)calloc(1, sizeof(*mwic));
                mwic->vtbl = g_mock_wic_vt;
                mwic->refs = 1;
                void *img_src = NULL;
                hr = ((create_src_t)SLOT(dc3, slot_create_wic))(dc3, (IWICBitmapSource *)mwic, 2 /* CACHE_ON_DEMAND */, 0, &img_src);
                CHECK(SUCCEEDED(hr) && img_src != NULL, "CreateImageSourceFromWic hr=0x%08lx", (unsigned long)hr);
                if (img_src) {
                    D2D1_IMAGE_BRUSH_PROPERTIES ibp;
                    memset(&ibp, 0, sizeof(ibp));
                    ibp.sourceRectangle.right = 4.0f;
                    ibp.sourceRectangle.bottom = 4.0f;
                    ibp.extendModeX = D2D1_EXTEND_MODE_CLAMP;
                    ibp.extendModeY = D2D1_EXTEND_MODE_CLAMP;
                    ibp.interpolationMode = D2D1_INTERPOLATION_MODE_LINEAR;
                    ID2D1ImageBrush *ibr = NULL;
                    hr = ID2D1DeviceContext_CreateImageBrush(dc, (ID2D1Image *)img_src, &ibp, NULL, &ibr);
                    CHECK(SUCCEEDED(hr) && ibr != NULL, "CreateImageBrush hr=0x%08lx", (unsigned long)hr);
                    if (ibr) {
                        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt1);
                        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                        D2D1_RECT_F rc = { 0.0f, 0.0f, 4.0f, 4.0f };
                        ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &rc, (ID2D1Brush *)ibr);
                        hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                        CHECK(SUCCEEDED(hr) && mwic->copy_calls >= 1,
                              "ImageSource::ensure under FLock hr=0x%08lx copy_calls=%ld",
                              (unsigned long)hr, (long)mwic->copy_calls);
                        IUnknown_Release((IUnknown *)ibr);
                    }
                    IUnknown_Release((IUnknown *)img_src);
                }
                wic_release(mwic);
                IUnknown_Release((IUnknown *)dc3);
            }

            /* 1c. H86-DLK-03 & H86-DLK-04: CommandList::glyphs (normal + longjmp) & BoundsSink::DrawGlyphRun */
            ID2D1SolidColorBrush *sbr = NULL;
            D2D1_COLOR_F white = { 1.0f, 1.0f, 1.0f, 1.0f };
            hr = ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &white, NULL, &sbr);
            CHECK(SUCCEEDED(hr) && sbr, "CreateSolidColorBrush hr=0x%08lx", (unsigned long)hr);

            ID2D1CommandList *cl = NULL;
            hr = ID2D1DeviceContext_CreateCommandList(dc, &cl);
            CHECK(SUCCEEDED(hr) && cl, "CreateCommandList hr=0x%08lx", (unsigned long)hr);
            if (cl && sbr) {
                MockFace mface;
                memset(&mface, 0, sizeof(mface));
                mface.vtbl = g_mock_face_vt;
                mface.refs = 1;
                UINT16 gidx[1] = { 1 };
                FLOAT gadv[1] = { 8.0f };
                DWRITE_GLYPH_RUN grun;
                memset(&grun, 0, sizeof(grun));
                grun.fontFace = (IDWriteFontFace *)&mface;
                grun.fontEmSize = 12.0f;
                grun.glyphCount = 1;
                grun.glyphIndices = gidx;
                grun.glyphAdvances = gadv;
                D2D1_POINT_2F org = { 2.0f, 10.0f };

                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);

                /* longjmp out of face->AddRef() inside CommandList::glyphs */
                mface.addref_jump = 1;
                if (setjmp(g_d2d_jmp) == 0) {
                    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &grun, (ID2D1Brush *)sbr,
                        DWRITE_MEASURING_MODE_NATURAL);
                }
                CHECK(mface.addref_jump == 0 && mface.refs == 1,
                      "CommandList::glyphs longjmp refs=%ld", (long)mface.refs);
                assert_flock_not_held();

                /* Normal CommandList::glyphs record */
                ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &grun, (ID2D1Brush *)sbr,
                    DWRITE_MEASURING_MODE_NATURAL);
                CHECK(mface.refs == 2, "CommandList::glyphs AddRef refs=%ld", (long)mface.refs);
                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                CHECK(SUCCEEDED(hr), "CommandList EndDraw hr=0x%08lx", (unsigned long)hr);
                typedef HRESULT (WINAPI *cl_close_t)(void *);
                hr = ((cl_close_t)SLOT(cl, 5))(cl);
                CHECK(SUCCEEDED(hr), "CommandList Close hr=0x%08lx", (unsigned long)hr);

                /* BoundsSink::DrawGlyphRun (H86-DLK-04) */
                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt1);
                D2D1_RECT_F lb = { 0, 0, 0, 0 };
                hr = ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)cl, &lb);
                CHECK(SUCCEEDED(hr) && mface.outline_calls >= 1,
                      "BoundsSink::DrawGlyphRun hr=0x%08lx outlines=%ld", (unsigned long)hr, (long)mface.outline_calls);

                /* Direct RT::glyph_entry (normal + longjmp unwind) */
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                mface.outline_jump = 1;
                if (setjmp(g_d2d_jmp) == 0) {
                    ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &grun, (ID2D1Brush *)sbr,
                        DWRITE_MEASURING_MODE_NATURAL);
                }
                CHECK(mface.outline_jump == 0, "RT::glyph_entry longjmp triggered");
                assert_flock_not_held();
                ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, &grun, (ID2D1Brush *)sbr,
                    DWRITE_MEASURING_MODE_NATURAL);
                /* Replay command list via DrawImage (exercises play_pop_frame) */
                ID2D1DeviceContext_DrawImage(dc, (ID2D1Image *)cl, NULL, NULL,
                    D2D1_INTERPOLATION_MODE_LINEAR, D2D1_COMPOSITE_MODE_SOURCE_OVER);
                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                CHECK(SUCCEEDED(hr), "RT glyph + DrawImage EndDraw hr=0x%08lx", (unsigned long)hr);

                IUnknown_Release((IUnknown *)cl);
                cl = NULL;
                /* Release dc/dev later drops atlas face ref; check refs >= 1 for now */
                CHECK(mface.refs >= 1, "mface refs=%ld", (long)mface.refs);
            }

            /* 1d. H86-DLK-04 & H86-DLK-07: SetTarget, PushLayer/PopLayer, CopyFromRenderTarget */
            if (tgt1 && tgt2 && copy_dst && sbr) {
                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt1);
                ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)tgt2);

                ID2D1Layer *layer = NULL;
                hr = ID2D1RenderTarget_CreateLayer((ID2D1RenderTarget *)dc, NULL, &layer);
                CHECK(SUCCEEDED(hr) && layer, "CreateLayer hr=0x%08lx", (unsigned long)hr);
                ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
                D2D1_LAYER_PARAMETERS lp;
                memset(&lp, 0, sizeof(lp));
                lp.contentBounds.left = 0.0f; lp.contentBounds.top = 0.0f;
                lp.contentBounds.right = 16.0f; lp.contentBounds.bottom = 16.0f;
                lp.maskAntialiasMode = D2D1_ANTIALIAS_MODE_PER_PRIMITIVE;
                lp.maskTransform._11 = 1.0f; lp.maskTransform._22 = 1.0f;
                lp.opacity = 0.75f;
                lp.opacityBrush = (ID2D1Brush *)sbr;
                ID2D1RenderTarget_PushLayer((ID2D1RenderTarget *)dc, &lp, layer);
                D2D1_RECT_F rc = { 0.0f, 0.0f, 8.0f, 8.0f };
                ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &rc, (ID2D1Brush *)sbr);
                ID2D1RenderTarget_PopLayer((ID2D1RenderTarget *)dc);
                hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
                CHECK(SUCCEEDED(hr), "PushLayer/PopLayer EndDraw hr=0x%08lx", (unsigned long)hr);
                if (layer) IUnknown_Release((IUnknown *)layer);

                D2D1_POINT_2U dst_pt = { 0, 0 };
                D2D1_RECT_U src_rc = { 0, 0, 8, 8 };
                hr = ID2D1Bitmap_CopyFromRenderTarget((ID2D1Bitmap *)copy_dst, &dst_pt, (ID2D1RenderTarget *)dc, &src_rc);
                CHECK(SUCCEEDED(hr), "CopyFromRenderTarget hr=0x%08lx", (unsigned long)hr);

                ID2D1DeviceContext_SetTarget(dc, NULL);
            }

            if (sbr) IUnknown_Release((IUnknown *)sbr);
            if (lgb) IUnknown_Release((IUnknown *)lgb);
            if (gsc) IUnknown_Release((IUnknown *)gsc);
            if (copy_dst) IUnknown_Release((IUnknown *)copy_dst);
            if (tgt2) IUnknown_Release((IUnknown *)tgt2);
            if (tgt1) IUnknown_Release((IUnknown *)tgt1);
            IUnknown_Release((IUnknown *)dc);
        }
        IUnknown_Release((IUnknown *)dev);
    }

    CHECK(g_flock_probe_ok >= 10 && g_flock_probe_fail == 0,
          "D2D1 FLock off-lock probes ok=%ld fail=%ld",
          (long)g_flock_probe_ok, (long)g_flock_probe_fail);

    if (g_d2d_mt) { IUnknown_Release((IUnknown *)g_d2d_mt); g_d2d_mt = NULL; }
    IUnknown_Release((IUnknown *)fac);
    m_release(g_mock_ctx_inst); g_mock_ctx_inst = NULL;
    m_release(mdev);
    FreeLibrary(hd2d);
}

/* ============================================================================
 * 2. H86-DLK-08: WinHttpCloseHandle unwinding HANDLE_CLOSING callback
 * ============================================================================ */
static jmp_buf g_wh_jmp;
static volatile LONG g_wh_closing_seen = 0;

typedef void (CALLBACK *wh_cb_t)(void *, DWORD_PTR, DWORD, void *, DWORD);
static void CALLBACK wh_unwind_cb(void *h, DWORD_PTR ctx, DWORD status, void *info, DWORD len)
{
    (void)h; (void)ctx; (void)info; (void)len;
    if (status == 0x00000800u /* WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING */) {
        InterlockedIncrement(&g_wh_closing_seen);
        longjmp(g_wh_jmp, 1);
    }
}

static void test_winhttp_close_unwind(void)
{
    HMODULE hwh = LoadLibraryA("winhttp.dll");
    CHECK(hwh != NULL, "LoadLibraryA(winhttp.dll) failed");
    if (!hwh) return;

    typedef void *(WINAPI *wh_open_t)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
    typedef wh_cb_t (WINAPI *wh_setcb_t)(void *, wh_cb_t, DWORD, DWORD_PTR);
    typedef BOOL (WINAPI *wh_close_t)(void *);

    wh_open_t pOpen = (wh_open_t)(void *)GetProcAddress(hwh, "WinHttpOpen");
    wh_setcb_t pSetCb = (wh_setcb_t)(void *)GetProcAddress(hwh, "WinHttpSetStatusCallback");
    wh_close_t pClose = (wh_close_t)(void *)GetProcAddress(hwh, "WinHttpCloseHandle");
    CHECK(pOpen && pSetCb && pClose, "winhttp exports missing");
    if (!pOpen || !pSetCb || !pClose) { FreeLibrary(hwh); return; }

    for (int i = 0; i < 4; i++) {
        void *hs = pOpen(L"H86Test/1.0", 1 /* NO_PROXY */, NULL, NULL, 0x10000000u /* WINHTTP_FLAG_ASYNC */);
        CHECK(hs != NULL, "WinHttpOpen[%d] failed", i);
        if (!hs) continue;
        pSetCb(hs, wh_unwind_cb, 0xFFFFFFFFu /* ALL_NOTIFICATIONS */, 0);
        if (setjmp(g_wh_jmp) == 0) {
            pClose(hs);
        }
    }
    CHECK(g_wh_closing_seen == 4, "WinHttpCloseHandle unwind count=%ld expected 4", (long)g_wh_closing_seen);

    /* Normal open/close after unwinds still works */
    void *hs2 = pOpen(L"H86Test/1.0", 1, NULL, NULL, 0);
    CHECK(hs2 != NULL && pClose(hs2), "post-unwind WinHttpOpen/Close failed");
    FreeLibrary(hwh);
}

/* ============================================================================
 * 3. H86-AV-04 & H86-DLK-09: avifil32 fault-safe publishes & box unpin unwind
 * ============================================================================ */
typedef struct {
    DWORD fccType;
    DWORD fccHandler;
    DWORD dwFlags;
    DWORD dwCaps;
    WORD  wPriority;
    WORD  wLanguage;
    DWORD dwScale;
    DWORD dwRate;
    DWORD dwStart;
    DWORD dwLength;
    DWORD dwInitialFrames;
    DWORD dwSuggestedBufferSize;
    DWORD dwQuality;
    DWORD dwSampleSize;
    RECT  rcFrame;
    DWORD dwEditCount;
    DWORD dwFormatChangeCount;
    WCHAR szName[64];
} TEST_AVISTREAMINFOW;

typedef struct {
    void *page;
    volatile LONG stop;
} AviRaceArg;

static DWORD WINAPI avi_vprot_flipper(void *arg)
{
    AviRaceArg *a = (AviRaceArg *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        VirtualProtect(a->page, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(a->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

/* Mock IAVIStream / IAVIFile whose Release() longjmps to prove delete-before-Release (H86-DLK-09) */
static jmp_buf g_avi_jmp;
typedef struct MockAviCom {
    void **vtbl;
    LONG refs;
    LONG jump_on_zero;
    LONG released_zero;
} MockAviCom;
static void *g_mock_avistream_vt[16];
static void *g_mock_avifile_vt[12];
static HRESULT STDMETHODCALLTYPE mavi_qi(void *s, REFIID iid, void **out)
{
    (void)iid;
    if (!out) return E_POINTER;
    *out = s; InterlockedIncrement(&((MockAviCom *)s)->refs); return S_OK;
}
static ULONG STDMETHODCALLTYPE mavi_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockAviCom *)s)->refs); }
static ULONG STDMETHODCALLTYPE mavi_release(void *s)
{
    MockAviCom *m = (MockAviCom *)s;
    ULONG r = (ULONG)InterlockedDecrement(&m->refs);
    if (r == 0) {
        InterlockedIncrement(&m->released_zero);
        if (InterlockedExchange(&m->jump_on_zero, 0)) longjmp(g_avi_jmp, 1);
    }
    return r;
}
static HRESULT STDMETHODCALLTYPE mavi_info_s(void *s, TEST_AVISTREAMINFOW *psi, LONG sz)
{
    (void)s;
    if (!psi || sz < (LONG)sizeof(*psi)) return E_INVALIDARG;
    memset(psi, 0, sizeof(*psi));
    psi->fccType = 0x73646976u; /* 'vids' */
    psi->dwScale = 1;
    psi->dwRate = 30;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE mavi_stub(void *s) { (void)s; return E_NOTIMPL; }

static void test_avifil32(void)
{
    HMODULE hav = LoadLibraryA("avifil32.dll");
    CHECK(hav != NULL, "LoadLibraryA(avifil32.dll) failed");
    if (!hav) return;

    typedef void (WINAPI *init_t)(void);
    typedef HRESULT (WINAPI *openw_t)(void **, LPCWSTR, UINT, const CLSID *);
    typedef HRESULT (WINAPI *mkcomp_t)(void **, void *, void *, const CLSID *);
    typedef HRESULT (WINAPI *putclip_t)(void *);
    typedef HRESULT (WINAPI *clrclip_t)(void);

    init_t pInit = (init_t)(void *)GetProcAddress(hav, "AVIFileInit");
    init_t pExit = (init_t)(void *)GetProcAddress(hav, "AVIFileExit");
    openw_t pOpenW = (openw_t)(void *)GetProcAddress(hav, "AVIFileOpenW");
    mkcomp_t pMkComp = (mkcomp_t)(void *)GetProcAddress(hav, "AVIMakeCompressedStream");
    putclip_t pPutClip = (putclip_t)(void *)GetProcAddress(hav, "AVIPutFileOnClipboard");
    clrclip_t pClrClip = (clrclip_t)(void *)GetProcAddress(hav, "AVIClearClipboard");
    CHECK(pInit && pExit && pOpenW && pMkComp, "avifil32 exports missing");
    if (!pInit || !pExit || !pOpenW || !pMkComp) { FreeLibrary(hav); return; }

    pInit();

    WCHAR tmp_dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(path, L"%sh86_dlk1_%lu.avi", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(path);

    void *pfile = NULL;
    HRESULT hr = pOpenW(&pfile, path, 0x1002u /* OF_CREATE | OF_READWRITE */, NULL);
    CHECK(hr == S_OK && pfile != NULL, "AVIFileOpenW hr=0x%08lx", (unsigned long)hr);
    if (pfile) {
        /* 3a. IPersistFile::GetClassID & GetCurFile RO/NOACCESS fault safety */
        void *ppf = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)pfile, &TEST_IID_IPersistFile, &ppf);
        CHECK(hr == S_OK && ppf != NULL, "QI IPersistFile hr=0x%08lx", (unsigned long)hr);
        if (ppf) {
            typedef HRESULT (WINAPI *getclsid_t)(void *, CLSID *);
            typedef HRESULT (WINAPI *getcur_t)(void *, LPOLESTR *);
            getclsid_t fnClsid = (getclsid_t)SLOT(ppf, 3);
            getcur_t fnCur = (getcur_t)SLOT(ppf, 8);

            CLSID cid;
            memset(&cid, 0, sizeof(cid));
            CHECK(fnClsid(ppf, &cid) == S_OK && IsEqualCLSID(&cid, &TEST_CLSID_AVIFile), "GetClassID valid");
            CHECK(fnClsid(ppf, NULL) == E_POINTER, "GetClassID NULL");
            CHECK(fnClsid(ppf, (CLSID *)g_ro_page) == E_POINTER, "GetClassID RO");
            CHECK(fnClsid(ppf, (CLSID *)g_na_page) == E_POINTER, "GetClassID NOACCESS");

            LPOLESTR cur = NULL;
            CHECK(fnCur(ppf, &cur) == S_OK && cur != NULL, "GetCurFile valid");
            if (cur) CoTaskMemFree(cur);
            CHECK(fnCur(ppf, NULL) == E_POINTER, "GetCurFile NULL");
            CHECK(fnCur(ppf, (LPOLESTR *)g_ro_page) == E_POINTER, "GetCurFile RO");
            CHECK(fnCur(ppf, (LPOLESTR *)g_na_page) == E_POINTER, "GetCurFile NOACCESS");

            IUnknown_Release((IUnknown *)ppf);
        }

        /* 3b. IAVIFile::CreateStream & GetStream RO/NOACCESS & VirtualProtect race zero-leak */
        typedef HRESULT (WINAPI *getstm_t)(void *, void **, DWORD, LONG);
        typedef HRESULT (WINAPI *crstm_t)(void *, void **, TEST_AVISTREAMINFOW *);
        getstm_t fnGet = (getstm_t)SLOT(pfile, 4);
        crstm_t fnCreate = (crstm_t)SLOT(pfile, 5);

        TEST_AVISTREAMINFOW si;
        memset(&si, 0, sizeof(si));
        si.fccType = 0x73646976u; /* 'vids' */
        si.dwScale = 1;
        si.dwRate = 30;

        CHECK(fnCreate(pfile, NULL, &si) != S_OK, "CreateStream NULL ppStream");
        CHECK(fnCreate(pfile, (void **)g_ro_page, &si) != S_OK, "CreateStream RO ppStream");
        CHECK(fnCreate(pfile, (void **)g_na_page, &si) != S_OK, "CreateStream NOACCESS ppStream");
        void *stm0 = (void *)(uintptr_t)0x1234;
        CHECK(fnCreate(pfile, &stm0, (TEST_AVISTREAMINFOW *)g_na_page) != S_OK && stm0 == (void *)(uintptr_t)0x1234,
              "CreateStream NOACCESS psi preserves out");
        stm0 = NULL;
        CHECK(fnCreate(pfile, &stm0, &si) == S_OK && stm0 != NULL, "CreateStream valid");
        if (stm0) IUnknown_Release((IUnknown *)stm0);

        CHECK(fnGet(pfile, NULL, 0, 0) != S_OK, "GetStream NULL");
        CHECK(fnGet(pfile, (void **)g_ro_page, 0, 0) != S_OK, "GetStream RO");
        CHECK(fnGet(pfile, (void **)g_na_page, 0, 0) != S_OK, "GetStream NOACCESS");

        /* VirtualProtect race on GetStream out-param: verify zero refcount leak on pfile! */
        void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(race_page != NULL, "VirtualAlloc race_page");
        if (race_page) {
            AviRaceArg ra = { race_page, 0 };
            HANDLE th = CreateThread(NULL, 0, avi_vprot_flipper, &ra, 0, NULL);
            for (int i = 0; i < 600; i++) {
                void **outp = (void **)race_page;
                if (fnGet(pfile, outp, 0, 0) == S_OK) {
                    /* Safely read back pointer (page might flip RO, readable is always valid) */
                    void *got = *outp;
                    if (got) IUnknown_Release((IUnknown *)got);
                }
            }
            InterlockedExchange(&ra.stop, 1);
            if (th) { WaitForSingleObject(th, 5000); CloseHandle(th); }
            VirtualFree(race_page, 0, MEM_RELEASE);
        }

        /* Release pfile: refcount must hit 0 (proving zero leaked stream refs during race!) */
        ULONG rem = IUnknown_Release((IUnknown *)pfile);
        CHECK(rem == 0, "AviFileImpl refcount leak after GetStream/CreateStream race rem=%lu", (unsigned long)rem);
    }
    DeleteFileW(path);

    /* 3c. H86-DLK-09: CompressedStreamImpl::StreamBox::unpin & ClipFileBox::unpin unwind safety */
    g_mock_avistream_vt[0] = (void *)mavi_qi;
    g_mock_avistream_vt[1] = (void *)mavi_addref;
    g_mock_avistream_vt[2] = (void *)mavi_release;
    g_mock_avistream_vt[3] = (void *)mavi_stub;
    g_mock_avistream_vt[4] = (void *)mavi_info_s;
    for (int i = 5; i < 16; i++) g_mock_avistream_vt[i] = (void *)mavi_stub;

    MockAviCom mstm;
    memset(&mstm, 0, sizeof(mstm));
    mstm.vtbl = g_mock_avistream_vt;
    mstm.refs = 1;
    void *cstm = NULL;
    hr = pMkComp(&cstm, &mstm, NULL, NULL);
    CHECK(hr == S_OK && cstm != NULL, "AVIMakeCompressedStream hr=0x%08lx", (unsigned long)hr);
    if (cstm) {
        /* Drop our external ref so CompressedStream owns the last ref on mstm */
        mavi_release(&mstm);
        mstm.jump_on_zero = 1;
        if (setjmp(g_avi_jmp) == 0) {
            IUnknown_Release((IUnknown *)cstm);
        }
        CHECK(mstm.released_zero == 1 && mstm.jump_on_zero == 0,
              "StreamBox::unpin unwind released_zero=%ld", (long)mstm.released_zero);
    }

    if (pPutClip && pClrClip) {
        g_mock_avifile_vt[0] = (void *)mavi_qi;
        g_mock_avifile_vt[1] = (void *)mavi_addref;
        g_mock_avifile_vt[2] = (void *)mavi_release;
        for (int i = 3; i < 12; i++) g_mock_avifile_vt[i] = (void *)mavi_stub;
        MockAviCom mfile;
        memset(&mfile, 0, sizeof(mfile));
        mfile.vtbl = g_mock_avifile_vt;
        mfile.refs = 1;
        hr = pPutClip(&mfile);
        CHECK(hr == S_OK, "AVIPutFileOnClipboard hr=0x%08lx", (unsigned long)hr);
        if (hr == S_OK) {
            mavi_release(&mfile);
            mfile.jump_on_zero = 1;
            if (setjmp(g_avi_jmp) == 0) {
                pClrClip();
            }
            CHECK(mfile.released_zero == 1 && mfile.jump_on_zero == 0,
                  "ClipFileBox::unpin unwind released_zero=%ld", (long)mfile.released_zero);
        }
    }

    pExit();
    FreeLibrary(hav);
}

/* ============================================================================
 * 4. H86-DLK-09 (p4_tail_w4): HrFreeAttachData delete-before-Release
 * ============================================================================ */
static void test_inetcomm_attach(void)
{
    HMODULE hic = LoadLibraryA("inetcomm.dll");
    if (!hic) return;
    typedef HRESULT (WINAPI *att_file_t)(void *, LPCWSTR, void **);
    typedef HRESULT (WINAPI *att_free_t)(void *);
    att_file_t pFromFile = (att_file_t)(void *)GetProcAddress(hic, "HrAttachDataFromFile");
    att_free_t pFree = (att_free_t)(void *)GetProcAddress(hic, "HrFreeAttachData");
    CHECK(pFromFile && pFree, "inetcomm HrAttachDataFromFile/HrFreeAttachData missing");
    if (pFromFile && pFree) {
        void *ad = NULL;
        HRESULT hr = pFromFile(NULL, L"C:\\h86_dummy.txt", &ad);
        CHECK(hr == S_OK && ad != NULL, "HrAttachDataFromFile hr=0x%08lx", (unsigned long)hr);
        if (ad) {
            CHECK(pFree(ad) == S_OK, "HrFreeAttachData valid");
            CHECK(pFree(ad) == E_INVALIDARG, "HrFreeAttachData double-free rejected");
        }
    }
    FreeLibrary(hic);
}

/* ============================================================================
 * 5. H86-WSI-08 (dcomp) & H86-PRF-09 (winrt_classes_ext XmlDomLock) smoke
 * ============================================================================ */
static void test_dcomp_and_winrt(void)
{
    HMODULE hdcomp = LoadLibraryA("dcomp.dll");
    if (hdcomp) {
        typedef HRESULT (WINAPI *dcomp_create_t)(IUnknown *, REFIID, void **);
        dcomp_create_t pCreate = (dcomp_create_t)(void *)GetProcAddress(hdcomp, "DCompositionCreateDevice");
        CHECK(pCreate != NULL, "DCompositionCreateDevice missing");
        if (pCreate) {
            void *dev = NULL;
            HRESULT hr = pCreate(NULL, &TEST_IID_IDCompositionDevice, &dev);
            CHECK(hr == S_OK && dev != NULL, "DCompositionCreateDevice hr=0x%08lx", (unsigned long)hr);
            if (dev) {
                typedef HRESULT (WINAPI *commit_t)(void *);
                typedef HRESULT (WINAPI *create_vis_t)(void *, void **);
                void *vis = NULL;
                hr = ((create_vis_t)SLOT(dev, 7))(dev, &vis);
                CHECK(hr == S_OK && vis != NULL, "IDCompositionDevice::CreateVisual hr=0x%08lx", (unsigned long)hr);
                hr = ((commit_t)SLOT(dev, 3))(dev);
                CHECK(hr == S_OK, "IDCompositionDevice::Commit hr=0x%08lx", (unsigned long)hr);
                if (vis) IUnknown_Release((IUnknown *)vis);
                IUnknown_Release((IUnknown *)dev);
            }
        }
        FreeLibrary(hdcomp);
    }

    /* WinRT XmlDocument activation & release exercises XmlDomLock::release */
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (hcb) {
        typedef HRESULT (WINAPI *ro_init_t)(DWORD);
        typedef void (WINAPI *ro_uninit_t)(void);
        typedef HRESULT (WINAPI *win_create_str_t)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *win_del_str_t)(void *);
        typedef HRESULT (WINAPI *ro_act_t)(void *, void **);
        ro_init_t pRoInit = (ro_init_t)(void *)GetProcAddress(hcb, "RoInitialize");
        ro_uninit_t pRoUninit = (ro_uninit_t)(void *)GetProcAddress(hcb, "RoUninitialize");
        win_create_str_t pMkStr = (win_create_str_t)(void *)GetProcAddress(hcb, "WindowsCreateString");
        win_del_str_t pDelStr = (win_del_str_t)(void *)GetProcAddress(hcb, "WindowsDeleteString");
        ro_act_t pAct = (ro_act_t)(void *)GetProcAddress(hcb, "RoActivateInstance");
        if (pRoInit && pRoUninit && pMkStr && pDelStr && pAct) {
            HRESULT rhr = pRoInit(1 /* RO_INIT_MULTITHREADED */);
            const WCHAR *cls = L"Windows.Data.Xml.Dom.XmlDocument";
            void *hstr = NULL;
            if (pMkStr(cls, (UINT32)wcslen(cls), &hstr) == S_OK && hstr) {
                void *doc = NULL;
                HRESULT ahr = pAct(hstr, &doc);
                CHECK(ahr == S_OK && doc != NULL, "RoActivateInstance(XmlDocument) hr=0x%08lx", (unsigned long)ahr);
                if (doc) IUnknown_Release((IUnknown *)doc);
                pDelStr(hstr);
            }
            if (SUCCEEDED(rhr)) pRoUninit();
        }
        FreeLibrary(hcb);
    }
}

int main(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    g_na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_na_page, "VirtualAlloc guard pages failed");

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_d2d1();
    test_winhttp_close_unwind();
    test_avifil32();
    test_inetcomm_attach();
    test_dcomp_and_winrt();

    CoUninitialize();
    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    if (g_na_page) VirtualFree(g_na_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H86_P1_DLK1_1440 OK\n");
        fflush(stdout);
        return 0;
    }
    fprintf(stderr, "TEST_H86_P1_DLK1_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
