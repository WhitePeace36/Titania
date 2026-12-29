/*
 * Regression test for Hunt 30-32 wave w1440-h32-perf-d2d-gdi:
 *   1. src/d2d1.cpp (H32-CONT-08 sharded live_map rwlock + H31-GFX-04 PrintControl / SvgGlyphStyle SEH unwind & probes)
 *   2. src/gdi.cpp (H32-PERF-08 zero-spill DeleteObject, UnrealizeObject, BitmapDimension, Palette, BitmapBits, DIBits, GetObject)
 *   3. src/user32_display.cpp (H32-PERF-07 zero-spill GetSystemMetrics, GetSystemMetricsForDpi, DPI, MonitorFrom*, GetMonitorInfo)
 *   4. src/sync.cpp (H32-PERF-12 zero-spill SetWaitableTimer[Ex], Tls/FlsAlloc/Free)
 *   5. src/windows_storage.cpp (H30-NSCS-09 CFSFolder_IsCommonItem dynamic >260-char PIDL path)
 *   6. src/crypt_asn1.cpp (H30-NSCS-02 CryptDecodeObjectEx / CryptEncodeObjectEx RO pcbStructInfo/pvStructInfo probes & tt_poke)
 *   7. src/gdiplus_image.cpp (H31-WGD-03 GdipCreateCachedBitmap + H31-WGD-07 GdipCreateEffect/GetEffectParameterSize RO probes)
 *   8. src/dshow_source.cpp (H30-GUM-02 AsyncReader::Request/SyncReadAligned & AsyncPin::Connect FilterPin UAF protection)
 *   9. src/mfsinks.cpp (Hunt 29 P0 StreamSink::ProcessSample sink pin across guest IMFSample AppCalls)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_checks = 0;
static int g_fails = 0;
#define CHECK(c, ...) do { \
    g_checks++; \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define TEST_EXC_CODE 0xE0003240u

static jmp_buf g_jb;
static volatile LONG g_armed;
static DWORD g_main_tid;

static LONG CALLBACK veh_handler(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != TEST_EXC_CODE ||
        GetCurrentThreadId() != g_main_tid || !g_armed)
        return EXCEPTION_CONTINUE_SEARCH;
    g_armed = 0;
    longjmp(g_jb, 1);
}

#define CATCH_EXC(call) __extension__({ int caught_ = 0; if (!setjmp(g_jb)) { g_armed = 1; (void)(call); } else caught_ = 1; g_armed = 0; caught_; })

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_addref(void *p) { return ((ULONG (WINAPI *)(void *))vt_slot(p, 1))(p); }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static ULONG com_refcnt(void *p) { com_addref(p); return com_rel(p); }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }
static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }

/* =========================================================================
 * 1. D2D1: H32-CONT-08 sharded live_map + H31-GFX-04 PrintControl / SvgGlyphStyle
 * ========================================================================= */
static const GUID IID_IUnknown_            = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ID2D1Factory1_       = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1DeviceContext4_ = { 0x8c427831, 0x3d90, 0x4476, { 0xb6, 0x47, 0xc4, 0xfa, 0xe3, 0x49, 0xe4, 0xdb } };
static const GUID IID_ID3D11Device_        = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_       = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_= { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_         = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };

typedef struct { float left, top, right, bottom; } D2D_RECT_F_;
typedef struct { float r, g, b, a; } D2D_COLOR_F_;
typedef struct { float x, y; } D2D_POINT_2F_;

/* Minimal mock D3D11/DXGI device for CreateDevice + CreateDeviceContext + CreatePrintControl */
typedef struct MockD3D {
    void **vt;
    LONG refs;
    int kind; /* 0=dev, 1=ctx, 2=res */
    struct MockD3D *dev;
} MockD3D;

static void *g_d3d_dev_vt[56];
static void *g_d3d_ctx_vt[120];
static void *g_d3d_res_vt[16];

static MockD3D *d3d_new(void **vt, int kind, MockD3D *dev)
{
    MockD3D *o = (MockD3D *)calloc(1, sizeof(*o));
    o->vt = vt; o->refs = 1; o->kind = kind; o->dev = dev;
    return o;
}
static ULONG WINAPI d3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI d3d_release(MockD3D *o)
{
    LONG r = InterlockedDecrement(&o->refs);
    if (r == 0) free(o);
    return (ULONG)r;
}
static HRESULT WINAPI d3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (guid_eq(iid, &IID_IUnknown_) ||
        (o->kind == 0 && (guid_eq(iid, &IID_ID3D11Device_) || guid_eq(iid, &IID_ID3D11Device1_) || guid_eq(iid, &IID_IDXGIDevice_))) ||
        (o->kind == 1 && guid_eq(iid, &IID_ID3D11DeviceContext1_))) {
        d3d_addref(o); *out = o; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static HRESULT WINAPI d3d_create_obj(MockD3D *d, const void *a, const void *b, void **out) { (void)a; (void)b; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }
static HRESULT WINAPI d3d_create_sh(MockD3D *d, const void *a, SIZE_T b, void *c, void **out) { (void)a; (void)b; (void)c; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }
static HRESULT WINAPI d3d_create_st(MockD3D *d, const void *a, void **out) { (void)a; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }
static UINT WINAPI d3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI d3d_rem(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI d3d_imm_ctx(MockD3D *d, void **out) { *out = d3d_new(g_d3d_ctx_vt, 1, d); }
static HRESULT WINAPI d3d_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *ch, void **out)
{ (void)f; (void)fl; (void)n; (void)sdk; (void)iid; if (ch) *ch = 0xb000; *out = d3d_new(g_d3d_res_vt, 2, d); return S_OK; }

static void init_d3d_vt(void)
{
    g_d3d_res_vt[0] = (void *)d3d_qi; g_d3d_res_vt[1] = (void *)d3d_addref; g_d3d_res_vt[2] = (void *)d3d_release;
    g_d3d_ctx_vt[0] = (void *)d3d_qi; g_d3d_ctx_vt[1] = (void *)d3d_addref; g_d3d_ctx_vt[2] = (void *)d3d_release;
    g_d3d_dev_vt[0] = (void *)d3d_qi; g_d3d_dev_vt[1] = (void *)d3d_addref; g_d3d_dev_vt[2] = (void *)d3d_release;
    g_d3d_dev_vt[3] = (void *)d3d_create_obj; g_d3d_dev_vt[5] = (void *)d3d_create_obj;
    g_d3d_dev_vt[7] = (void *)d3d_create_obj; g_d3d_dev_vt[9] = (void *)d3d_create_obj;
    g_d3d_dev_vt[12] = (void *)d3d_create_sh; g_d3d_dev_vt[15] = (void *)d3d_create_sh;
    g_d3d_dev_vt[20] = (void *)d3d_create_st; g_d3d_dev_vt[22] = (void *)d3d_create_st;
    g_d3d_dev_vt[23] = (void *)d3d_create_st;
    g_d3d_dev_vt[37] = (void *)d3d_fl; g_d3d_dev_vt[39] = (void *)d3d_rem;
    g_d3d_dev_vt[40] = (void *)d3d_imm_ctx; g_d3d_dev_vt[47] = (void *)d3d_ctx_state;
}

/* Throwing COM object for PrintControl AddRef/Release SEH unwind tests */
typedef struct ThrowUnk {
    void **vt;
    LONG refs;
    int throw_on_addref;
    int throw_on_release;
} ThrowUnk;

static HRESULT WINAPI tu_qi(ThrowUnk *o, const GUID *iid, void **out) { (void)o; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI tu_addref(ThrowUnk *o)
{
    if (o->throw_on_addref) RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&o->refs);
}
static ULONG WINAPI tu_release(ThrowUnk *o)
{
    if (o->throw_on_release) {
        InterlockedDecrement(&o->refs);
        RaiseException(TEST_EXC_CODE, 0, 0, NULL);
    }
    return (ULONG)InterlockedDecrement(&o->refs);
}
static void *g_tu_vt[4] = { (void *)tu_qi, (void *)tu_addref, (void *)tu_release, NULL };

typedef struct {
    void *fac;
    volatile LONG errors;
} LiveStressCtx;

static DWORD WINAPI d2d_live_stress_thread(void *arg)
{
    LiveStressCtx *ctx = (LiveStressCtx *)arg;
    typedef HRESULT (WINAPI *crect_t)(void *, const D2D_RECT_F_ *, void **);
    typedef HRESULT (WINAPI *fill_contains_t)(void *, D2D_POINT_2F_, const void *, float, BOOL *);
    crect_t pCreateRect = (crect_t)vt_slot(ctx->fac, 5);
    for (int i = 0; i < 200; i++) {
        D2D_RECT_F_ r = { 0.0f, 0.0f, 100.0f + (float)(i & 15), 100.0f };
        void *geom = NULL;
        if (FAILED(pCreateRect(ctx->fac, &r, &geom)) || !geom) {
            InterlockedIncrement(&ctx->errors);
            continue;
        }
        fill_contains_t pFill = (fill_contains_t)vt_slot(geom, 7);
        D2D_POINT_2F_ pt = { 50.0f, 50.0f };
        BOOL inside = FALSE;
        if (FAILED(pFill(geom, pt, NULL, 0.25f, &inside)) || !inside)
            InterlockedIncrement(&ctx->errors);
        com_rel(geom);
    }
    return 0;
}

static void test_d2d1(BYTE *ro_page)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary d2d1.dll");
    if (!hd2d) return;
    typedef HRESULT (WINAPI *cfac_t)(UINT32, const GUID *, const void *, void **);
    cfac_t pCreateFactory = (cfac_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    CHECK(pCreateFactory != NULL, "D2D1CreateFactory export");
    if (!pCreateFactory) { FreeLibrary(hd2d); return; }

    void *fac = NULL;
    HRESULT hr = pCreateFactory(1 /* MULTI_THREADED */, &IID_ID2D1Factory1_, NULL, &fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory(MT) hr=%#lx", (unsigned long)hr);
    if (!fac) { FreeLibrary(hd2d); return; }

    /* H32-CONT-08: 4-thread concurrent live_reg / live_pin_raw / live_unreg across shards */
    LiveStressCtx sctx = { fac, 0 };
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) ths[i] = CreateThread(NULL, 0, d2d_live_stress_thread, &sctx, 0, NULL);
    WaitForMultipleObjects(4, ths, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(ths[i]);
    CHECK(sctx.errors == 0, "H32-CONT-08 concurrent D2D1 live_map stress errors=%ld", (long)sctx.errors);

    /* Create Device + DeviceContext4 on mock D3D11 device */
    init_d3d_vt();
    MockD3D *mdev = d3d_new(g_d3d_dev_vt, 0, NULL);
    void *dev = NULL;
    typedef HRESULT (WINAPI *cdev_t)(void *, void *, void **);
    hr = ((cdev_t)vt_slot(fac, 17))(fac, mdev, &dev);
    CHECK(SUCCEEDED(hr) && dev != NULL, "ID2D1Factory1::CreateDevice hr=%#lx", (unsigned long)hr);
    if (dev) {
        /* H31-GFX-04 #4: Device::CreatePrintControl SEH unwind & RO probe conservation */
        typedef HRESULT (WINAPI *cpc_t)(void *, void *, void *, const void *, void **);
        cpc_t pCreatePC = (cpc_t)vt_slot(dev, 5);
        ThrowUnk wic = { g_tu_vt, 1, 0, 0 };
        ThrowUnk tgt = { g_tu_vt, 1, 1, 0 }; /* throws in target->AddRef() */
        ULONG dev_refs0 = com_refcnt(dev);
        void *pc = (void *)(uintptr_t)0x1234;
        int caught = CATCH_EXC(pCreatePC(dev, &wic, &tgt, NULL, &pc));
        CHECK(caught == 1, "CreatePrintControl target->AddRef throw caught");
        CHECK(pc == NULL, "CreatePrintControl zeroed *out before throw");
        CHECK(wic.refs == 1, "CreatePrintControl SEH released wic ref (refs=%ld)", (long)wic.refs);
        CHECK(com_refcnt(dev) == dev_refs0, "CreatePrintControl SEH conserved dev refs (%lu vs %lu)",
              (unsigned long)com_refcnt(dev), (unsigned long)dev_refs0);

        /* Throw in wic->AddRef() */
        wic.throw_on_addref = 1; tgt.throw_on_addref = 0;
        caught = CATCH_EXC(pCreatePC(dev, &wic, &tgt, NULL, &pc));
        CHECK(caught == 1 && com_refcnt(dev) == dev_refs0 && tgt.refs == 1,
              "CreatePrintControl wic->AddRef throw conserved refs");

        /* RO out pointer returns E_POINTER with zero ref leak */
        wic.throw_on_addref = 0; tgt.throw_on_addref = 0;
        hr = pCreatePC(dev, &wic, &tgt, NULL, (void **)ro_page);
        CHECK(hr == E_POINTER && wic.refs == 1 && tgt.refs == 1 && com_refcnt(dev) == dev_refs0,
              "CreatePrintControl RO out hr=%#lx wic=%ld tgt=%ld", (unsigned long)hr, (long)wic.refs, (long)tgt.refs);

        /* Valid CreatePrintControl + Close() when target->Release() throws still releases wic */
        hr = pCreatePC(dev, &wic, &tgt, NULL, &pc);
        CHECK(SUCCEEDED(hr) && pc != NULL && wic.refs == 2 && tgt.refs == 2,
              "CreatePrintControl ok hr=%#lx wic=%ld tgt=%ld", (unsigned long)hr, (long)wic.refs, (long)tgt.refs);
        if (pc) {
            typedef HRESULT (WINAPI *pc_close_t)(void *);
            tgt.throw_on_release = 1;
            caught = CATCH_EXC(((pc_close_t)vt_slot(pc, 4))(pc));
            CHECK(caught == 1 && wic.refs == 1 && tgt.refs == 1,
                  "PrintControl::Close SEH still released wic (wic=%ld tgt=%ld)", (long)wic.refs, (long)tgt.refs);
            tgt.throw_on_release = 0;
            com_rel(pc);
            CHECK(com_refcnt(dev) == dev_refs0, "PrintControl released dev ref");
        }

        /* H31-GFX-04 #5: SvgGlyphStyle SetFill/GetFill/SetStroke/GetStroke + RO probe */
        void *dc = NULL, *dc4 = NULL;
        typedef HRESULT (WINAPI *cdc_t)(void *, UINT32, void **);
        hr = ((cdc_t)vt_slot(dev, 4))(dev, 0, &dc);
        if (SUCCEEDED(hr) && dc) {
            hr = com_qi(dc, &IID_ID2D1DeviceContext4_, &dc4);
            CHECK(SUCCEEDED(hr) && dc4 != NULL, "QI ID2D1DeviceContext4 hr=%#lx", (unsigned long)hr);
            if (dc4) {
                typedef HRESULT (WINAPI *csvg_t)(void *, void **);
                typedef HRESULT (WINAPI *csb_t)(void *, const D2D_COLOR_F_ *, const void *, void **);
                void *style = NULL, *brush = NULL;
                D2D_COLOR_F_ col = { 1.0f, 0.5f, 0.25f, 1.0f };
                hr = ((csb_t)vt_slot(dc4, 8))(dc4, &col, NULL, &brush);
                CHECK(SUCCEEDED(hr) && brush != NULL, "CreateSolidColorBrush hr=%#lx", (unsigned long)hr);
                hr = ((csvg_t)vt_slot(dc4, 108))(dc4, &style);
                CHECK(SUCCEEDED(hr) && style != NULL, "CreateSvgGlyphStyle hr=%#lx", (unsigned long)hr);
                if (style && brush) {
                    typedef HRESULT (WINAPI *setfill_t)(void *, void *);
                    typedef void    (WINAPI *getfill_t)(void *, void **);
                    typedef HRESULT (WINAPI *setstroke_t)(void *, void *, float, const float *, UINT32, float);
                    typedef void    (WINAPI *getstroke_t)(void *, void **, float *, float *, UINT32, float *);
                    float dashes[3] = { 2.0f, 4.0f, 6.0f };
                    CHECK(SUCCEEDED(((setfill_t)vt_slot(style, 4))(style, brush)), "SvgGlyphStyle::SetFill");
                    CHECK(SUCCEEDED(((setstroke_t)vt_slot(style, 6))(style, brush, 3.0f, dashes, 3, 1.5f)), "SvgGlyphStyle::SetStroke");
                    ULONG brefs = com_refcnt(brush);
                    /* RO output pointers must not fault or leak brush ref */
                    ((getfill_t)vt_slot(style, 5))(style, (void **)ro_page);
                    ((getstroke_t)vt_slot(style, 8))(style, (void **)ro_page, (float *)ro_page, (float *)ro_page, 3, (float *)ro_page);
                    CHECK(com_refcnt(brush) == brefs, "SvgGlyphStyle RO GetFill/GetStroke conserved brush refs");
                    /* Valid round-trip */
                    void *fb = NULL, *sb = NULL;
                    float sw = 0.0f, off = 0.0f, got_d[3] = { 0 };
                    ((getfill_t)vt_slot(style, 5))(style, &fb);
                    ((getstroke_t)vt_slot(style, 8))(style, &sb, &sw, got_d, 3, &off);
                    CHECK(fb == brush && sb == brush && sw == 3.0f && off == 1.5f && got_d[0] == 2.0f && got_d[2] == 6.0f,
                          "SvgGlyphStyle round-trip");
                    if (fb) com_rel(fb);
                    if (sb) com_rel(sb);
                }
                if (style) com_rel(style);
                if (brush) com_rel(brush);
                com_rel(dc4);
            }
            com_rel(dc);
        }
        com_rel(dev);
    }
    d3d_release(mdev);
    com_rel(fac);
    FreeLibrary(hd2d);
}

/* =========================================================================
 * 2. GDI: H32-PERF-08 zero-spill exports parity & edge cases
 * ========================================================================= */
static void test_gdi(BYTE *ro_page)
{
    CHECK(!DeleteObject(NULL), "DeleteObject(NULL)");
    CHECK(!DeleteObject((HGDIOBJ)(uintptr_t)0x12345678u), "DeleteObject(bogus)");
    HGDIOBJ stock_br = GetStockObject(WHITE_BRUSH);
    CHECK(stock_br != NULL && DeleteObject(stock_br), "DeleteObject(stock) == TRUE");
    CHECK(GetObjectType(stock_br) == OBJ_BRUSH, "stock brush survives DeleteObject");

    HPEN pen = CreatePen(PS_SOLID, 2, RGB(10, 20, 30));
    CHECK(pen != NULL && UnrealizeObject(pen), "UnrealizeObject(pen)");
    CHECK(!UnrealizeObject(NULL), "UnrealizeObject(NULL)");
    LOGPEN lp;
    CHECK(GetObjectW(pen, sizeof(lp), &lp) == sizeof(lp) && lp.lopnColor == RGB(10, 20, 30), "GetObjectW(pen)");
    CHECK(GetObjectW(pen, sizeof(lp), ro_page) == 0, "GetObjectW(RO) == 0");
    CHECK(GetObjectA(pen, sizeof(lp), ro_page) == 0, "GetObjectA(RO) == 0");
    CHECK(DeleteObject(pen), "DeleteObject(pen)");
    CHECK(!DeleteObject(pen), "double DeleteObject(pen) == FALSE");

    /* Bitmap dimension + small & large (>64 KiB) Get/SetBitmapBits + GetDIBits */
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hbm = CreateBitmap(16, 16, 1, 32, NULL);
    CHECK(hdc != NULL && hbm != NULL, "CreateCompatibleDC / CreateBitmap");
    SIZE old_sz = { 0, 0 }, cur_sz = { 0, 0 };
    CHECK(SetBitmapDimensionEx(hbm, 123, 456, &old_sz), "SetBitmapDimensionEx");
    CHECK(GetBitmapDimensionEx(hbm, &cur_sz) && cur_sz.cx == 123 && cur_sz.cy == 456, "GetBitmapDimensionEx");
    CHECK(!GetBitmapDimensionEx(hbm, (SIZE *)ro_page), "GetBitmapDimensionEx(RO)");
    CHECK(!SetBitmapDimensionEx(hbm, 1, 2, (SIZE *)ro_page), "SetBitmapDimensionEx(RO)");

    DWORD px[16 * 16], back[16 * 16];
    for (int i = 0; i < 256; i++) px[i] = 0xFF000000u | (DWORD)i;
    CHECK(SetBitmapBits(hbm, sizeof(px), px) == (LONG)sizeof(px), "SetBitmapBits small");
    CHECK(GetBitmapBits(hbm, sizeof(back), back) == (LONG)sizeof(back) && memcmp(px, back, sizeof(px)) == 0, "GetBitmapBits small");
    CHECK(GetBitmapBits(hbm, sizeof(back), ro_page) == 0, "GetBitmapBits(RO)");

    /* Large >64 KiB bitmap bits path */
    HBITMAP big = CreateBitmap(256, 128, 1, 32, NULL);
    DWORD *bpx = (DWORD *)calloc(256 * 128, 4);
    DWORD *bback = (DWORD *)calloc(256 * 128, 4);
    if (big && bpx && bback) {
        bpx[0] = 0x11223344u; bpx[256 * 128 - 1] = 0x55667788u;
        CHECK(SetBitmapBits(big, 256 * 128 * 4, bpx) == 256 * 128 * 4, "SetBitmapBits large");
        CHECK(GetBitmapBits(big, 256 * 128 * 4, bback) == 256 * 128 * 4 &&
              bback[0] == 0x11223344u && bback[256 * 128 - 1] == 0x55667788u, "GetBitmapBits large");
    }
    free(bpx); free(bback);
    if (big) DeleteObject(big);

    /* Overlapping DIB section GetBitmapBits / SetBitmapBits (top-down & bottom-up, forward & backward) */
    {
        BITMAPINFO dbi;
        memset(&dbi, 0, sizeof(dbi));
        dbi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        dbi.bmiHeader.biWidth = 64;
        dbi.bmiHeader.biHeight = -2;
        dbi.bmiHeader.biPlanes = 1;
        dbi.bmiHeader.biBitCount = 32;
        dbi.bmiHeader.biCompression = BI_RGB;
        BYTE *td = NULL, *bu = NULL, seed[512], exp_buf[512];
        for (int i = 0; i < 512; i++) seed[i] = (BYTE)(i * 7 + 1);
        HBITMAP htd = CreateDIBSection(hdc, &dbi, DIB_RGB_COLORS, (void **)&td, NULL, 0);
        CHECK(htd != NULL && td != NULL, "CreateDIBSection top-down for overlap");
        if (htd && td) {
            memcpy(td, seed, 256); memcpy(exp_buf, seed, 256); memmove(exp_buf + 17, exp_buf, 150);
            CHECK(GetBitmapBits(htd, 150, td + 17) == 150 && memcmp(td, exp_buf, 256) == 0,
                  "GetBitmapBits top-down overlapping dst>src");
            memcpy(td, seed, 256); memcpy(exp_buf, seed, 256); memmove(exp_buf, exp_buf + 17, 150);
            CHECK(SetBitmapBits(htd, 150, td + 17) == 150 && memcmp(td, exp_buf, 256) == 0,
                  "SetBitmapBits top-down overlapping dst<src");
            DeleteObject(htd);
        }
        dbi.bmiHeader.biHeight = 2;
        HBITMAP hbu = CreateDIBSection(hdc, &dbi, DIB_RGB_COLORS, (void **)&bu, NULL, 0);
        CHECK(hbu != NULL && bu != NULL, "CreateDIBSection bottom-up for overlap");
        if (hbu && bu) {
            /* bottom-up: row 0 (top) starts at bu + 256; bu + 256 - 17 is inside row 1 */
            memcpy(bu, seed, 512); memcpy(exp_buf, seed, 512); memmove(exp_buf + 256, exp_buf + 256 - 17, 150);
            CHECK(SetBitmapBits(hbu, 150, bu + 256 - 17) == 150 && memcmp(bu, exp_buf, 512) == 0,
                  "SetBitmapBits bottom-up overlapping dst>src");
            memcpy(bu, seed, 512); memcpy(exp_buf, seed, 512); memmove(exp_buf + 256 - 17, exp_buf + 256, 150);
            CHECK(GetBitmapBits(hbu, 150, bu + 256 - 17) == 150 && memcmp(bu, exp_buf, 512) == 0,
                  "GetBitmapBits bottom-up overlapping dst<src");
            DeleteObject(hbu);
        }
    }

    /* GetDIBits header query + pixels + RO probe */
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    CHECK(GetDIBits(hdc, hbm, 0, 16, NULL, &bi, DIB_RGB_COLORS) != 0 && bi.bmiHeader.biWidth == 16 && bi.bmiHeader.biHeight == 16,
          "GetDIBits header query");
    bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    CHECK(GetDIBits(hdc, hbm, 0, 16, back, &bi, DIB_RGB_COLORS) == 16, "GetDIBits pixels");
    CHECK(GetDIBits(hdc, hbm, 0, 16, ro_page, &bi, DIB_RGB_COLORS) == 0, "GetDIBits RO bits");

    /* GetNearestPaletteIndex */
    struct { WORD ver, n; PALETTEENTRY e[4]; } lp4 = {
        0x300, 4, { {0,0,0,0}, {255,0,0,0}, {0,255,0,0}, {0,0,255,0} }
    };
    HPALETTE pal = CreatePalette((const LOGPALETTE *)&lp4);
    CHECK(pal != NULL, "CreatePalette");
    if (pal) {
        CHECK(GetNearestPaletteIndex(pal, RGB(10, 250, 5)) == 2, "GetNearestPaletteIndex green");
        CHECK(GetNearestPaletteIndex(pal, RGB(250, 0, 0)) == 1, "GetNearestPaletteIndex red");
        DeleteObject(pal);
    }
    DeleteObject(hbm);
    DeleteDC(hdc);
}

/* =========================================================================
 * 3. User32 Display: H32-PERF-07 zero-spill GetSystemMetrics / DPI / Monitor
 * ========================================================================= */
static void test_user32_display(BYTE *ro_page)
{
    CHECK(GetSystemMetrics(SM_CXBORDER) == 1 && GetSystemMetrics(SM_CYBORDER) == 1, "SM_CXBORDER");
    CHECK(GetSystemMetrics(SM_CXICON) == 32 && GetSystemMetrics(SM_CMOUSEBUTTONS) == 5, "SM_CXICON/CMOUSEBUTTONS");
    CHECK(GetSystemMetrics(SM_CXSCREEN) > 0 && GetSystemMetrics(SM_CYSCREEN) > 0, "SM_CXSCREEN/CYSCREEN");
    CHECK(GetSystemMetrics(SM_CMONITORS) >= 1, "SM_CMONITORS");
    CHECK(GetSystemMetrics(SM_CYCAPTION) > 0 && GetSystemMetrics(SM_CXVSCROLL) > 0, "SM_CYCAPTION/CXVSCROLL");
    SetLastError(0);
    CHECK(GetSystemMetrics(SM_MEDIACENTER) == 0 && GetLastError() == ERROR_FILE_NOT_FOUND, "SM_MEDIACENTER");
    SetLastError(0);
    CHECK(GetSystemMetrics(-5) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetSystemMetrics(-5)");

    HMODULE hu32 = GetModuleHandleA("user32.dll");
    typedef int (WINAPI *gsm_dpi_t)(int, UINT);
    typedef UINT (WINAPI *gdfs_t)(void);
    typedef HANDLE (WINAPI *gtdac_t)(void);
    gsm_dpi_t pGsmDpi = (gsm_dpi_t)(void *)GetProcAddress(hu32, "GetSystemMetricsForDpi");
    gdfs_t pGdfs = (gdfs_t)(void *)GetProcAddress(hu32, "GetDpiForSystem");
    gtdac_t pGtdac = (gtdac_t)(void *)GetProcAddress(hu32, "GetThreadDpiAwarenessContext");
    if (pGsmDpi) {
        CHECK(pGsmDpi(SM_CXICON, 96) == 32 && pGsmDpi(SM_CXICON, 192) == 64, "GetSystemMetricsForDpi 96/192");
        SetLastError(0);
        CHECK(pGsmDpi(SM_CXICON, 0) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetSystemMetricsForDpi(0)");
    }
    if (pGdfs) CHECK(pGdfs() >= 96, "GetDpiForSystem");
    if (pGtdac) CHECK(pGtdac() != NULL, "GetThreadDpiAwarenessContext");
    (void)IsProcessDPIAware();

    /* MonitorFrom* and GetMonitorInfoW/A */
    POINT pt = { 10, 10 };
    HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    CHECK(hm != NULL, "MonitorFromPoint");
    CHECK(MonitorFromPoint(pt, 99) == NULL && GetLastError() == ERROR_INVALID_FLAGS, "MonitorFromPoint bad flags");
    RECT rc = { 0, 0, 100, 100 };
    CHECK(MonitorFromRect(&rc, MONITOR_DEFAULTTOPRIMARY) == hm, "MonitorFromRect");
    CHECK(MonitorFromRect(NULL, MONITOR_DEFAULTTOPRIMARY) == NULL, "MonitorFromRect(NULL)");
    CHECK(MonitorFromWindow(NULL, MONITOR_DEFAULTTOPRIMARY) == hm, "MonitorFromWindow(NULL, PRIMARY)");
    CHECK(MonitorFromWindow(NULL, MONITOR_DEFAULTTONULL) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "MonitorFromWindow(NULL, NULL)");
    CHECK(MonitorFromWindow(GetDesktopWindow(), MONITOR_DEFAULTTONULL) == hm, "MonitorFromWindow(Desktop)");

    MONITORINFOEXW miw;
    memset(&miw, 0, sizeof(miw));
    miw.cbSize = sizeof(miw);
    CHECK(GetMonitorInfoW(hm, (LPMONITORINFO)&miw) && miw.rcMonitor.right > miw.rcMonitor.left, "GetMonitorInfoW EX");
    MONITORINFOEXA mia;
    memset(&mia, 0, sizeof(mia));
    mia.cbSize = sizeof(mia);
    CHECK(GetMonitorInfoA(hm, (LPMONITORINFO)&mia) && mia.szDevice[0] != 0, "GetMonitorInfoA EX");
    CHECK(!GetMonitorInfoW(hm, (LPMONITORINFO)ro_page), "GetMonitorInfoW RO");
    CHECK(!GetMonitorInfoA(hm, (LPMONITORINFO)ro_page), "GetMonitorInfoA RO");
}

/* =========================================================================
 * 4. Sync: H32-PERF-12 WaitableTimer + TLS/FLS
 * ========================================================================= */
static volatile LONG g_timer_apc_fired = 0;
static void WINAPI timer_apc_cb(void *arg, DWORD lo, DWORD hi)
{
    (void)lo; (void)hi;
    if (arg == (void *)(uintptr_t)0xCAFE) InterlockedIncrement(&g_timer_apc_fired);
}
static volatile LONG g_fls_cb_hits = 0;
static void WINAPI fls_test_cb(void *v)
{
    if (v == (void *)(uintptr_t)0xBEEF) InterlockedIncrement(&g_fls_cb_hits);
}

static void test_sync(BYTE *unmapped)
{
    HANDLE tm = CreateWaitableTimerW(NULL, TRUE, NULL);
    CHECK(tm != NULL, "CreateWaitableTimerW");
    if (tm) {
        LARGE_INTEGER due;
        due.QuadPart = -100000LL; /* 10 ms */
        CHECK(SetWaitableTimer(tm, &due, 0, NULL, NULL, FALSE), "SetWaitableTimer relative");
        CHECK(WaitForSingleObject(tm, 2000) == WAIT_OBJECT_0, "WaitableTimer fired");

        /* APC completion callback */
        g_timer_apc_fired = 0;
        due.QuadPart = -50000LL; /* 5 ms */
        CHECK(SetWaitableTimer(tm, &due, 0, timer_apc_cb, (void *)(uintptr_t)0xCAFE, FALSE), "SetWaitableTimer APC");
        for (int i = 0; i < 40 && !g_timer_apc_fired; i++) SleepEx(20, TRUE);
        CHECK(g_timer_apc_fired == 1, "WaitableTimer APC fired (%ld)", (long)g_timer_apc_fired);

        /* SetWaitableTimerEx with invalid wc and valid due */
        HMODULE hk32 = GetModuleHandleA("kernel32.dll");
        typedef BOOL (WINAPI *swtex_t)(HANDLE, const LARGE_INTEGER *, LONG, void *, void *, void *, ULONG);
        swtex_t pEx = (swtex_t)(void *)GetProcAddress(hk32, "SetWaitableTimerEx");
        if (pEx) {
            due.QuadPart = -50000000LL;
            CHECK(!pEx(tm, &due, 0, NULL, NULL, unmapped, 0), "SetWaitableTimerEx unmapped wc");
            CHECK(pEx(tm, &due, 0, NULL, NULL, NULL, 0), "SetWaitableTimerEx NULL wc");
            CHECK(CancelWaitableTimer(tm), "CancelWaitableTimer");
        }
        /* DuplicateHandle normal + bad target */
        HANDLE dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), tm, GetCurrentProcess(), &dup, 0, FALSE, DUPLICATE_SAME_ACCESS) && dup != NULL,
              "DuplicateHandle ok");
        if (dup) CloseHandle(dup);
        CloseHandle(tm);
    }

    /* TlsAlloc / TlsFree */
    DWORD tls = TlsAlloc();
    CHECK(tls != TLS_OUT_OF_INDEXES, "TlsAlloc");
    CHECK(TlsSetValue(tls, (void *)(uintptr_t)0x1234) && TlsGetValue(tls) == (void *)(uintptr_t)0x1234, "TlsSet/Get");
    CHECK(TlsFree(tls), "TlsFree");
    CHECK(!TlsFree(tls), "double TlsFree");
    CHECK(!TlsFree(16), "TlsFree(16) rejected");
    CHECK(!TlsFree(99999), "TlsFree(oob) rejected");

    /* FlsAlloc / FlsFree */
    DWORD fls = FlsAlloc(fls_test_cb);
    CHECK(fls != FLS_OUT_OF_INDEXES, "FlsAlloc");
    CHECK(FlsSetValue(fls, (void *)(uintptr_t)0xBEEF) && FlsGetValue(fls) == (void *)(uintptr_t)0xBEEF, "FlsSet/Get");
    g_fls_cb_hits = 0;
    CHECK(FlsFree(fls) && g_fls_cb_hits == 1, "FlsFree invoked cb (%ld)", (long)g_fls_cb_hits);
    CHECK(!FlsFree(fls), "double FlsFree");
    CHECK(!FlsFree(0), "FlsFree(0) rejected");
}

/* =========================================================================
 * 5. windows.storage: H30-NSCS-09 CFSFolder_IsCommonItem >260-char PIDL
 * ========================================================================= */
static void test_windows_storage(void)
{
    HMODULE hws = LoadLibraryA("windows.storage.dll");
    HMODULE hsh = LoadLibraryA("shell32.dll");
    CHECK(hws != NULL && hsh != NULL, "LoadLibrary windows.storage / shell32");
    if (!hws || !hsh) return;

    typedef BOOL (WINAPI *is_common_t)(const void *);
    typedef void *(WINAPI *il_from_path_t)(const WCHAR *);
    typedef void (WINAPI *il_free_t)(void *);
    is_common_t pIsCommon = (is_common_t)(void *)GetProcAddress(hws, "CFSFolder_IsCommonItem");
    il_from_path_t pILCreate = (il_from_path_t)(void *)GetProcAddress(hsh, "SHSimpleIDListFromPath");
    il_free_t pILFree = (il_free_t)(void *)GetProcAddress(hsh, "ILFree");
    CHECK(pIsCommon && pILCreate && pILFree, "CFSFolder_IsCommonItem / SHSimpleIDListFromPath exports");
    if (!pIsCommon || !pILCreate || !pILFree) return;

    /* Build a >300-char path under C:\ProgramData */
    WCHAR long_common[420];
    wcscpy(long_common, L"C:\\ProgramData");
    for (int i = 0; i < 16; i++) wcscat(long_common, L"\\sub_dir_long_1234567");
    CHECK(wcslen(long_common) > 300, "long_common len=%u", (unsigned)wcslen(long_common));
    void *pidl_c = pILCreate(long_common);
    CHECK(pidl_c != NULL, "ILCreateFromPathW long ProgramData");
    if (pidl_c) {
        CHECK(pIsCommon(pidl_c) == TRUE, "H30-NSCS-09 CFSFolder_IsCommonItem(>300 chars ProgramData) == TRUE");
        pILFree(pidl_c);
    }

    WCHAR long_other[420];
    wcscpy(long_other, L"C:\\NotCommonDir");
    for (int i = 0; i < 16; i++) wcscat(long_other, L"\\sub_dir_long_1234567");
    void *pidl_o = pILCreate(long_other);
    CHECK(pidl_o != NULL, "ILCreateFromPathW long other");
    if (pidl_o) {
        CHECK(pIsCommon(pidl_o) == FALSE, "CFSFolder_IsCommonItem(>300 chars non-common) == FALSE");
        pILFree(pidl_o);
    }
}

/* =========================================================================
 * 6. crypt_asn1: H30-NSCS-02 CryptDecodeObjectEx / CryptEncodeObjectEx RO probes
 * ========================================================================= */
static void test_crypt_asn1(BYTE *ro_page, BYTE *unmapped)
{
    HMODULE hcr = LoadLibraryA("crypt32.dll");
    CHECK(hcr != NULL, "LoadLibrary crypt32.dll");
    if (!hcr) return;
    typedef BOOL (WINAPI *dec_ex_t)(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, void *, DWORD *);
    typedef BOOL (WINAPI *enc_ex_t)(DWORD, LPCSTR, const void *, DWORD, void *, void *, DWORD *);
    dec_ex_t pDec = (dec_ex_t)(void *)GetProcAddress(hcr, "CryptDecodeObjectEx");
    enc_ex_t pEnc = (enc_ex_t)(void *)GetProcAddress(hcr, "CryptEncodeObjectEx");
    CHECK(pDec && pEnc, "CryptDecodeObjectEx / CryptEncodeObjectEx exports");
    if (!pDec || !pEnc) { FreeLibrary(hcr); return; }

    static const BYTE der_int[3] = { 0x02, 0x01, 0x2A }; /* INTEGER 42 */
    int val = 0;
    DWORD cb = sizeof(val);
    CHECK(pDec(1 /* X509_ASN_ENCODING */, (LPCSTR)27 /* X509_INTEGER */, der_int, 3, 0, NULL, &val, &cb) && val == 42,
          "CryptDecodeObjectEx valid int=%d", val);

    /* RO pcbStructInfo with invalid blob / unknown OID / valid blob must fail cleanly without SIGSEGV */
    CHECK(!pDec(1, (LPCSTR)27, der_int, 3, 0, NULL, &val, (DWORD *)ro_page), "CryptDecodeObjectEx RO len");
    CHECK(!pDec(1, (LPCSTR)27, unmapped, 3, 0, NULL, &val, (DWORD *)ro_page), "CryptDecodeObjectEx unmapped blob + RO len");
    CHECK(!pDec(1, "1.2.3.4.5.99999", der_int, 3, 0, NULL, &val, (DWORD *)ro_page), "CryptDecodeObjectEx unknown OID + RO len");
    CHECK(!pDec(1, (LPCSTR)27, der_int, 3, 0x8000 /* ALLOC */, NULL, ro_page, &cb), "CryptDecodeObjectEx ALLOC RO out");
    CHECK(!pEnc(1, (LPCSTR)27, &val, 0, NULL, NULL, (DWORD *)ro_page), "CryptEncodeObjectEx RO len");
    CHECK(!pEnc(1, (LPCSTR)27, &val, 0x8000 /* ALLOC */, NULL, ro_page, &cb), "CryptEncodeObjectEx ALLOC RO out");

    FreeLibrary(hcr);
}

/* =========================================================================
 * 7. gdiplus_image: H31-WGD-03 GdipCreateCachedBitmap + H31-WGD-07 GdipCreateEffect/Size
 * ========================================================================= */
static void test_gdiplus_image(BYTE *ro_page)
{
    HMODULE hgp = LoadLibraryA("gdiplus.dll");
    CHECK(hgp != NULL, "LoadLibrary gdiplus.dll");
    if (!hgp) return;

    typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_ext; } GpStartupIn;
    typedef int (WINAPI *start_t)(ULONG_PTR *, const GpStartupIn *, void *);
    typedef void (WINAPI *shut_t)(ULONG_PTR);
    typedef int (WINAPI *cbmp_t)(INT, INT, INT, INT, BYTE *, void **);
    typedef int (WINAPI *cgrp_t)(void *, void **);
    typedef int (WINAPI *ccbmp_t)(void *, void *, void **);
    typedef int (WINAPI *dcbmp_t)(void *);
    typedef int (WINAPI *del_t)(void *);
    typedef int (WINAPI *ceff_t)(GUID, void **);
    typedef int (WINAPI *geffsz_t)(void *, UINT *);

    start_t pStart = (start_t)(void *)GetProcAddress(hgp, "GdiplusStartup");
    shut_t pShut = (shut_t)(void *)GetProcAddress(hgp, "GdiplusShutdown");
    cbmp_t pCreateBmp = (cbmp_t)(void *)GetProcAddress(hgp, "GdipCreateBitmapFromScan0");
    cgrp_t pImgCtx = (cgrp_t)(void *)GetProcAddress(hgp, "GdipGetImageGraphicsContext");
    ccbmp_t pCreateCached = (ccbmp_t)(void *)GetProcAddress(hgp, "GdipCreateCachedBitmap");
    dcbmp_t pDelCached = (dcbmp_t)(void *)GetProcAddress(hgp, "GdipDeleteCachedBitmap");
    del_t pDelImg = (del_t)(void *)GetProcAddress(hgp, "GdipDisposeImage");
    del_t pDelGrp = (del_t)(void *)GetProcAddress(hgp, "GdipDeleteGraphics");
    ceff_t pCreateEff = (ceff_t)(void *)GetProcAddress(hgp, "GdipCreateEffect");
    del_t pDelEff = (del_t)(void *)GetProcAddress(hgp, "GdipDeleteEffect");
    geffsz_t pGetEffSz = (geffsz_t)(void *)GetProcAddress(hgp, "GdipGetEffectParameterSize");

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart && pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    void *bmp = NULL, *grp = NULL, *cb = NULL;
    CHECK(pCreateBmp(8, 8, 0, 0x26200A /* 32bppARGB */, NULL, &bmp) == 0 && bmp != NULL, "GdipCreateBitmapFromScan0");
    CHECK(pImgCtx(bmp, &grp) == 0 && grp != NULL, "GdipGetImageGraphicsContext");
    if (bmp && grp) {
        CHECK(pCreateCached(bmp, grp, NULL) == 2 /* InvalidParameter */, "GdipCreateCachedBitmap(NULL)");
        CHECK(pCreateCached(bmp, grp, (void **)ro_page) == 2 /* InvalidParameter */, "H31-WGD-03 GdipCreateCachedBitmap(RO)");
        CHECK(pCreateCached(bmp, grp, &cb) == 0 && cb != NULL, "GdipCreateCachedBitmap valid");
        if (cb) CHECK(pDelCached(cb) == 0, "GdipDeleteCachedBitmap");
    }
    if (grp) pDelGrp(grp);
    if (bmp) pDelImg(bmp);

    /* BlurEffectGuid = {633c80a4-1843-482b-9ef2-be2834c5fdd4} */
    GUID blur_guid = { 0x633c80a4, 0x1843, 0x482b, { 0x9e, 0xf2, 0xbe, 0x28, 0x34, 0xc5, 0xfd, 0xd4 } };
    void *ef = NULL;
    UINT sz = 0;
    CHECK(pCreateEff(blur_guid, NULL) == 2, "GdipCreateEffect(NULL)");
    CHECK(pCreateEff(blur_guid, (void **)ro_page) == 2, "H31-WGD-07 GdipCreateEffect(RO)");
    CHECK(pCreateEff(blur_guid, &ef) == 0 && ef != NULL, "GdipCreateEffect(Blur)");
    if (ef) {
        CHECK(pGetEffSz(ef, NULL) == 2, "GdipGetEffectParameterSize(NULL)");
        CHECK(pGetEffSz(ef, (UINT *)ro_page) == 2, "H31-WGD-07 GdipGetEffectParameterSize(RO)");
        CHECK(pGetEffSz(ef, &sz) == 0 && sz > 0, "GdipGetEffectParameterSize valid sz=%u", sz);
        CHECK(pDelEff(ef) == 0, "GdipDeleteEffect");
    }
    pShut(tok);
    FreeLibrary(hgp);
}

/* =========================================================================
 * 8. dshow_source: H30-GUM-02 AsyncReader::Request/SyncReadAligned & AsyncPin::Connect
 * ========================================================================= */
static const GUID CLSID_AsyncReader_      = { 0xe436ebb5, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IBaseFilter_        = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IFileSourceFilter_  = { 0x56a868a6, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
static const GUID IID_IAsyncReader_       = { 0x56a868aa, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct {
    void **vt;
    LONG refs;
    BYTE buf[64];
    LONG actual;
    void *drop_filter;
    void *drop_pin;
    void *drop_reader;
    int dropped;
} MockMediaSample;

static void sample_drop_filter(MockMediaSample *s)
{
    if (!s->dropped) {
        s->dropped = 1;
        if (s->drop_reader) { com_rel(s->drop_reader); s->drop_reader = NULL; }
        if (s->drop_pin)    { com_rel(s->drop_pin);    s->drop_pin = NULL; }
        if (s->drop_filter) { com_rel(s->drop_filter); s->drop_filter = NULL; }
    }
}
static HRESULT WINAPI ms_qi(MockMediaSample *s, const GUID *iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI ms_addref(MockMediaSample *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ms_release(MockMediaSample *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ms_get_ptr(MockMediaSample *s, BYTE **p) { sample_drop_filter(s); *p = s->buf; return S_OK; }
static LONG WINAPI ms_get_size(MockMediaSample *s) { (void)s; return 64; }
static HRESULT WINAPI ms_get_time(MockMediaSample *s, LONGLONG *st, LONGLONG *en) { sample_drop_filter(s); *st = 0; *en = 16LL * 10000000LL; return S_OK; }
static HRESULT WINAPI ms_set_actual(MockMediaSample *s, LONG n) { s->actual = n; return S_OK; }
static HRESULT WINAPI ms_stub(MockMediaSample *s) { (void)s; return S_OK; }
static LONG WINAPI ms_get_actual(MockMediaSample *s) { return s->actual; }

static void *g_ms_vt[18] = {
    (void *)ms_qi, (void *)ms_addref, (void *)ms_release,
    (void *)ms_get_ptr, (void *)ms_get_size, (void *)ms_get_time, (void *)ms_stub,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_get_actual, (void *)ms_set_actual, (void *)ms_stub, (void *)ms_stub,
    (void *)ms_stub, (void *)ms_stub, (void *)ms_stub
};

/* Custom IPin that drops AsyncReaderFilter inside QueryDirection during AsyncPin::Connect */
typedef struct {
    void **vt;
    LONG refs;
    void *drop_filter;
    void *drop_pin;
} MockRecvPin;
static HRESULT WINAPI rp_qi(MockRecvPin *p, const GUID *iid, void **out) { (void)p; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI rp_addref(MockRecvPin *p) { return (ULONG)InterlockedIncrement(&p->refs); }
static ULONG WINAPI rp_release(MockRecvPin *p) { return (ULONG)InterlockedDecrement(&p->refs); }
static HRESULT WINAPI rp_qdir(MockRecvPin *p, int *dir)
{
    if (p->drop_pin)    { com_rel(p->drop_pin);    p->drop_pin = NULL; }
    if (p->drop_filter) { com_rel(p->drop_filter); p->drop_filter = NULL; }
    *dir = 1 /* PINDIR_OUTPUT (rejects connection cleanly after filter ref drop) */;
    return S_OK;
}
static HRESULT WINAPI rp_fail(MockRecvPin *p) { (void)p; return E_FAIL; }
static void *g_rp_vt[16] = {
    (void *)rp_qi, (void *)rp_addref, (void *)rp_release,
    (void *)rp_fail, (void *)rp_fail, (void *)rp_fail, (void *)rp_fail,
    (void *)rp_fail, (void *)rp_fail, (void *)rp_qdir, (void *)rp_fail,
    (void *)rp_fail, (void *)rp_fail, (void *)rp_fail, (void *)rp_fail, (void *)rp_fail
};

static void test_dshow_source(void)
{
    HMODULE hole = LoadLibraryA("ole32.dll");
    CHECK(hole != NULL, "LoadLibrary ole32.dll");
    if (!hole) return;
    typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
    typedef void    (WINAPI *couninit_t)(void);
    typedef HRESULT (WINAPI *coci_t)(const GUID *, void *, DWORD, const GUID *, void **);
    coinit_t pCoInit = (coinit_t)(void *)GetProcAddress(hole, "CoInitializeEx");
    couninit_t pCoUninit = (couninit_t)(void *)GetProcAddress(hole, "CoUninitialize");
    coci_t pCoCI = (coci_t)(void *)GetProcAddress(hole, "CoCreateInstance");
    if (!pCoInit || !pCoUninit || !pCoCI) return;
    pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp_dir);
    GetTempFileNameW(tmp_dir, L"h32", 0, tmp_file);
    HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        const char data[] = "0123456789ABCDEF0123456789ABCDEF";
        DWORD nw = 0;
        WriteFile(hf, data, sizeof(data) - 1, &nw, NULL);
        CloseHandle(hf);
    }

    for (int mode = 0; mode < 3; mode++) {
        void *flt = NULL, *fs = NULL, *ep = NULL, *pin = NULL, *ar = NULL;
        HRESULT hr = pCoCI(&CLSID_AsyncReader_, NULL, 1 /* CLSCTX_INPROC_SERVER */, &IID_IBaseFilter_, &flt);
        CHECK(SUCCEEDED(hr) && flt != NULL, "CoCreateInstance AsyncReader mode=%d hr=%#lx", mode, (unsigned long)hr);
        if (!flt) continue;
        hr = com_qi(flt, &IID_IFileSourceFilter_, &fs);
        CHECK(SUCCEEDED(hr) && fs != NULL, "QI IFileSourceFilter");
        if (fs) {
            typedef HRESULT (WINAPI *load_t)(void *, const WCHAR *, const void *);
            hr = ((load_t)vt_slot(fs, 3))(fs, tmp_file, NULL);
            CHECK(SUCCEEDED(hr), "IFileSourceFilter::Load hr=%#lx", (unsigned long)hr);
            com_rel(fs);
        }
        typedef HRESULT (WINAPI *enumpins_t)(void *, void **);
        typedef HRESULT (WINAPI *next_t)(void *, ULONG, void **, ULONG *);
        hr = ((enumpins_t)vt_slot(flt, 10))(flt, &ep);
        if (SUCCEEDED(hr) && ep) {
            ULONG got = 0;
            ((next_t)vt_slot(ep, 3))(ep, 1, &pin, &got);
            com_rel(ep);
        }
        CHECK(pin != NULL, "AsyncReader EnumPins got pin");
        if (!pin) { com_rel(flt); continue; }

        if (mode < 2) {
            hr = com_qi(pin, &IID_IAsyncReader_, &ar);
            CHECK(SUCCEEDED(hr) && ar != NULL, "QI IAsyncReader");
            if (ar) {
                MockMediaSample smp;
                memset(&smp, 0, sizeof(smp));
                smp.vt = g_ms_vt; smp.refs = 1;
                smp.drop_filter = flt; smp.drop_pin = pin; smp.drop_reader = ar;
                if (mode == 0) {
                    typedef HRESULT (WINAPI *req_t)(void *, void *, DWORD_PTR);
                    hr = ((req_t)vt_slot(ar, 4))(ar, &smp, 0);
                    CHECK(SUCCEEDED(hr) && smp.dropped && smp.actual == 16 && memcmp(smp.buf, "0123456789ABCDEF", 16) == 0,
                          "H30-GUM-02 AsyncReader::Request pinned filter hr=%#lx actual=%ld", (unsigned long)hr, (long)smp.actual);
                } else {
                    typedef HRESULT (WINAPI *sra_t)(void *, void *);
                    hr = ((sra_t)vt_slot(ar, 6))(ar, &smp);
                    CHECK(SUCCEEDED(hr) && smp.dropped && smp.actual == 16 && memcmp(smp.buf, "0123456789ABCDEF", 16) == 0,
                          "H30-GUM-02 AsyncReader::SyncReadAligned pinned filter hr=%#lx actual=%ld", (unsigned long)hr, (long)smp.actual);
                }
            } else { com_rel(pin); com_rel(flt); }
        } else {
            /* mode == 2: AsyncPin::Connect drops filter inside QueryDirection */
            MockRecvPin rp = { g_rp_vt, 1, flt, pin };
            struct {
                GUID maj, sub; BOOL fixed, temp; ULONG sz; GUID fmt; void *unk; ULONG cb; BYTE *pb;
            } mt;
            memset(&mt, 0, sizeof(mt));
            mt.maj.Data1 = 0x11111111u;
            mt.fmt.Data1 = 0x22222222u;
            typedef HRESULT (WINAPI *conn_t)(void *, void *, const void *);
            hr = ((conn_t)vt_slot(pin, 3))(pin, &rp, &mt);
            CHECK(hr == (HRESULT)0x80040208u /* VFW_E_INVALID_DIRECTION */ && rp.drop_filter == NULL,
                  "AsyncPin::Connect pinned filter across QueryDirection hr=%#lx", (unsigned long)hr);
        }
    }

    DeleteFileW(tmp_file);
    pCoUninit();
    FreeLibrary(hole);
}

/* =========================================================================
 * 9. mfsinks: Hunt 29 P0 StreamSink::ProcessSample pins sink across IMFSample AppCalls
 * ========================================================================= */
static const GUID IID_IMFMediaSink_   = { 0x6ef2a660, 0x47c0, 0x4666, { 0xb1, 0x3d, 0xcb, 0xb7, 0x17, 0xf2, 0xfa, 0x2c } };
static const GUID MF_MT_MAJOR_TYPE_   = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID MFMediaType_Audio_  = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };

typedef struct {
    void **vt;
    LONG refs;
    LONG addrefs;
    LONG releases;
    void *drop_ss;
    void *drop_sink;
    int dropped;
} MockMFSample;

static HRESULT WINAPI mfs_qi(MockMFSample *s, const GUID *iid, void **out) { (void)s; (void)iid; if (out) *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI mfs_addref(MockMFSample *s)
{
    InterlockedIncrement(&s->addrefs);
    if (!s->dropped) {
        s->dropped = 1;
        if (s->drop_ss)   { com_rel(s->drop_ss);   s->drop_ss = NULL; }
        if (s->drop_sink) { com_rel(s->drop_sink); s->drop_sink = NULL; }
    }
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI mfs_release(MockMFSample *s) { InterlockedIncrement(&s->releases); return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mfs_notimpl(MockMFSample *s) { (void)s; return E_NOTIMPL; }
static HRESULT WINAPI mfs_get_dur(MockMFSample *s, LONGLONG *d) { (void)s; if (d) *d = 100000; return S_OK; }
static HRESULT WINAPI mfs_get_time(MockMFSample *s, LONGLONG *t) { (void)s; if (t) *t = 0; return S_OK; }

static void *g_mfs_vt[48];

typedef struct { void **vt; LONG refs; } MockGrabCb;
static HRESULT WINAPI gcb_qi(MockGrabCb *c, const GUID *iid, void **out)
{
    if (guid_eq(iid, &IID_IUnknown_)) { InterlockedIncrement(&c->refs); *out = c; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI gcb_addref(MockGrabCb *c) { return (ULONG)InterlockedIncrement(&c->refs); }
static ULONG WINAPI gcb_release(MockGrabCb *c) { return (ULONG)InterlockedDecrement(&c->refs); }
static HRESULT WINAPI gcb_ok(MockGrabCb *c) { (void)c; return S_OK; }
static void *g_gcb_vt[16] = {
    (void *)gcb_qi, (void *)gcb_addref, (void *)gcb_release,
    (void *)gcb_ok, (void *)gcb_ok, (void *)gcb_ok, (void *)gcb_ok,
    (void *)gcb_ok, (void *)gcb_ok, (void *)gcb_ok, (void *)gcb_ok,
    (void *)gcb_ok, (void *)gcb_ok, (void *)gcb_ok, (void *)gcb_ok, (void *)gcb_ok
};

static void test_mfsinks(void)
{
    HMODULE hmf = LoadLibraryA("mf.dll");
    HMODULE hmfp = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL && hmfp != NULL, "LoadLibrary mf.dll / mfplat.dll");
    if (!hmf || !hmfp) return;

    typedef HRESULT (WINAPI *mfstart_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mfshut_t)(void);
    typedef HRESULT (WINAPI *cmt_t)(void **);
    typedef HRESULT (WINAPI *csg_t)(void *, void *, void **);
    mfstart_t pStart = (mfstart_t)(void *)GetProcAddress(hmfp, "MFStartup");
    mfshut_t pShut = (mfshut_t)(void *)GetProcAddress(hmfp, "MFShutdown");
    cmt_t pCreateMT = (cmt_t)(void *)GetProcAddress(hmfp, "MFCreateMediaType");
    csg_t pCreateSG = (csg_t)(void *)GetProcAddress(hmf, "MFCreateSampleGrabberSinkActivate");
    CHECK(pStart && pShut && pCreateMT && pCreateSG, "MF exports");
    if (!pStart || !pShut || !pCreateMT || !pCreateSG) return;

    pStart(0x00020070u, 0);
    MockGrabCb cb = { g_gcb_vt, 1 };
    void *mt = NULL, *act = NULL, *sink = NULL, *ss = NULL;
    HRESULT hr = pCreateMT(&mt);
    if (SUCCEEDED(hr) && mt) {
        typedef HRESULT (WINAPI *setguid_t)(void *, const GUID *, const GUID *);
        ((setguid_t)vt_slot(mt, 24))(mt, &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_);
        hr = pCreateSG(mt, &cb, &act);
        CHECK(SUCCEEDED(hr) && act != NULL, "MFCreateSampleGrabberSinkActivate hr=%#lx", (unsigned long)hr);
        if (act) {
            typedef HRESULT (WINAPI *actobj_t)(void *, const GUID *, void **);
            hr = ((actobj_t)vt_slot(act, 33))(act, &IID_IMFMediaSink_, &sink);
            CHECK(SUCCEEDED(hr) && sink != NULL, "IMFActivate::ActivateObject hr=%#lx", (unsigned long)hr);
            com_rel(act);
        }
        com_rel(mt);
    }
    if (sink) {
        typedef HRESULT (WINAPI *getss_t)(void *, DWORD, void **);
        hr = ((getss_t)vt_slot(sink, 7))(sink, 0, &ss);
        CHECK(SUCCEEDED(hr) && ss != NULL, "IMFMediaSink::GetStreamSinkByIndex(0) hr=%#lx", (unsigned long)hr);
        if (ss) {
            for (int i = 0; i < 48; i++) g_mfs_vt[i] = (void *)mfs_notimpl;
            g_mfs_vt[0] = (void *)mfs_qi;
            g_mfs_vt[1] = (void *)mfs_addref;
            g_mfs_vt[2] = (void *)mfs_release;
            g_mfs_vt[35] = (void *)mfs_get_time;
            g_mfs_vt[37] = (void *)mfs_get_dur;
            MockMFSample smp = { g_mfs_vt, 1, 0, 0, ss, sink, 0 };
            /* IMFStreamSink::ProcessSample is slot 10 (IUnknown 0..2, EventGen 3..6, GetMediaSink 7, GetIdentifier 8, GetMediaTypeHandler 9, ProcessSample 10) */
            typedef HRESULT (WINAPI *proc_t)(void *, void *);
            hr = ((proc_t)vt_slot(ss, 10))(ss, &smp);
            CHECK(smp.dropped == 1, "mfsinks StreamSink::ProcessSample survived reentrant last Release (hr=%#lx)", (unsigned long)hr);
            CHECK(smp.refs == 1, "mfsinks StreamSink::ProcessSample balanced sample refs (%ld add=%ld rel=%ld hr=%#lx)",
                  (long)smp.refs, (long)smp.addrefs, (long)smp.releases, (unsigned long)hr);
        } else {
            com_rel(sink);
        }
    }

    /* Post-Shutdown + Release: ProcessSample on surviving IMFStreamSink must pin via internal ref (not resurrect app_refs_ 0->1->0) */
    {
        void *mt2 = NULL, *act2 = NULL, *sink2 = NULL, *ss2 = NULL;
        hr = pCreateMT(&mt2);
        if (SUCCEEDED(hr) && mt2) {
            typedef HRESULT (WINAPI *setguid_t)(void *, const GUID *, const GUID *);
            ((setguid_t)vt_slot(mt2, 24))(mt2, &MF_MT_MAJOR_TYPE_, &MFMediaType_Audio_);
            hr = pCreateSG(mt2, &cb, &act2);
            if (SUCCEEDED(hr) && act2) {
                typedef HRESULT (WINAPI *actobj_t)(void *, const GUID *, void **);
                hr = ((actobj_t)vt_slot(act2, 33))(act2, &IID_IMFMediaSink_, &sink2);
                com_rel(act2);
            }
            com_rel(mt2);
        }
        CHECK(sink2 != NULL, "mfsinks shutdown+release test created sink2");
        if (sink2) {
            typedef HRESULT (WINAPI *getss_t)(void *, DWORD, void **);
            typedef HRESULT (WINAPI *shut_t)(void *);
            typedef HRESULT (WINAPI *proc_t)(void *, void *);
            hr = ((getss_t)vt_slot(sink2, 7))(sink2, 0, &ss2);
            CHECK(SUCCEEDED(hr) && ss2 != NULL, "mfsinks shutdown+release got ss2 hr=%#lx", (unsigned long)hr);
            hr = ((shut_t)vt_slot(sink2, 11))(sink2);
            CHECK(SUCCEEDED(hr), "mfsinks sink2->Shutdown hr=%#lx", (unsigned long)hr);
            com_rel(sink2);
            if (ss2) {
                MockMFSample smp2 = { g_mfs_vt, 1, 0, 0, NULL, NULL, 1 };
                hr = ((proc_t)vt_slot(ss2, 10))(ss2, &smp2);
                CHECK(hr == (HRESULT)0xC00D4A38u /* MF_E_STREAMSINK_REMOVED */,
                      "mfsinks ProcessSample after Shutdown+Release hr=%#lx", (unsigned long)hr);
                CHECK(smp2.refs == 1, "mfsinks post-shutdown ProcessSample balanced sample refs=%ld", (long)smp2.refs);
                com_rel(ss2);
            }
        }
    }
    pShut();
    FreeLibrary(hmf);
    FreeLibrary(hmfp);
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD oldp = 0;
    VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp);
    BYTE *unmapped = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);

    test_d2d1(ro_page);
    test_gdi(ro_page);
    test_user32_display(ro_page);
    test_sync(unmapped);
    test_windows_storage();
    test_crypt_asn1(ro_page, unmapped);
    test_gdiplus_image(ro_page);
    test_dshow_source();
    test_mfsinks();

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(unmapped, 0, MEM_RELEASE);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_H32_PERF_D2D_GDI_1440 FAILED (%d/%d)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H32_PERF_D2D_GDI_1440 OK (%d checks)\n", g_checks);
    return 0;
}
