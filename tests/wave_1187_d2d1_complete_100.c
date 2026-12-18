/* wave_1187_d2d1_complete_100: Direct2D 100% interface closure regression test.
 * Covers all 17 newly completed interfaces, QI chains, methods, error paths, and GPU rendering:
 *   1. ID2D1Factory8 / ID2D1Device7 / ID2D1DeviceContext7
 *   2. ID2D1SvgGlyphStyle
 *   3. ID2D1GradientMesh (bounds, GetPatches, DrawGradientMesh pixels, command list)
 *   4. ID2D1GdiMetafile (+ ID2D1GdiMetafile1) & ID2D1GdiMetafileSink (+ Sink1)
 *   5. ID2D1PrintControl (AddPage, tags, Close, D2DERR_PRINT_JOB_CLOSED)
 *   6. ID2D1ResourceTexture (Create/Find/Update 1D & 2D)
 *   7. ID2D1RenderInfo / ID2D1DrawInfo / ID2D1ComputeInfo
 *   8. ID2D1Transform / ID2D1DrawTransform / ID2D1ComputeTransform / ID2D1SourceTransform / ID2D1AnalysisTransform
 */
#define COBJMACROS
#define CINTERFACE
#include <math.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <dwrite.h>

typedef struct ID2D1Image ID2D1Image;

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define REL(o) IUnknown_Release((IUnknown *)(o))
#define QI(o, iid, p) IUnknown_QueryInterface((IUnknown *)(o), iid, (void **)(p))
#define SLOT(o, i) ((*(void ***)(o))[i])
#define AS_RT(dc) ((ID2D1RenderTarget *)(dc))
#define COUNT(a) ((int)(sizeof(a) / sizeof *(a)))
#define GARBAGE ((void *)(ULONG_PTR)0xdeadbeef)

#define D2DERR_WRONG_STATE_          ((HRESULT)0x88990001)
#define D2DERR_WRONG_FACTORY_        ((HRESULT)0x88990012)
#define D2DERR_WRONG_RESOURCE_DOMAIN_ ((HRESULT)0x88990015)
#define D2DERR_CYCLIC_GRAPH_         ((HRESULT)0x88990020)
#define D2DERR_PRINT_JOB_CLOSED_     ((HRESULT)0x8899002B)
#define HR_NOT_FOUND                 ((HRESULT)0x80070490)

/* ---- IIDs ---- */
static const GUID IID_Factory0  = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID IID_Factory1  = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_Factory7  = { 0xbdc2bdd3, 0xb96c, 0x4de6, { 0xbd, 0xf7, 0x99, 0xd4, 0x74, 0x54, 0x54, 0xde } };
static const GUID IID_Factory8  = { 0x677c9311, 0xf36d, 0x4b1f, { 0xae, 0x86, 0x86, 0xd1, 0x22, 0x3f, 0xfd, 0x3a } };
static const GUID IID_Device0   = { 0x47dd575d, 0xac05, 0x4cdd, { 0x80, 0x49, 0x9b, 0x02, 0xcd, 0x16, 0xf4, 0x4c } };
static const GUID IID_Device6   = { 0x7bfef914, 0x2d75, 0x4bad, { 0xbe, 0x87, 0xe1, 0x8d, 0xdb, 0x07, 0x7b, 0x6d } };
static const GUID IID_Device7   = { 0xf07c8968, 0xdd4e, 0x4ba6, { 0x9c, 0xbd, 0xeb, 0x6d, 0x37, 0x52, 0xdc, 0xbb } };
static const GUID IID_DC0       = { 0xe8f7fe7a, 0x191c, 0x466d, { 0xad, 0x95, 0x97, 0x56, 0x78, 0xbd, 0xa9, 0x98 } };
static const GUID IID_DC6       = { 0x985f7e37, 0x4ed0, 0x4a19, { 0x98, 0xa3, 0x15, 0xb0, 0xed, 0xfd, 0xe3, 0x06 } };
static const GUID IID_DC7       = { 0xec891cf7, 0x9b69, 0x4851, { 0x9d, 0xef, 0x4e, 0x09, 0x15, 0x77, 0x1e, 0x62 } };
static const GUID IID_Res       = { 0x2cd90691, 0x12e2, 0x11dc, { 0x9f, 0xed, 0x00, 0x11, 0x43, 0xa0, 0x55, 0xf9 } };
static const GUID IID_SvgStyle  = { 0xaf671749, 0xd241, 0x4db8, { 0x8e, 0x41, 0xdc, 0xc2, 0xe5, 0xc1, 0xa4, 0x38 } };
static const GUID IID_GradMesh  = { 0xf292e401, 0xc050, 0x4cde, { 0x83, 0xd7, 0x04, 0x96, 0x2d, 0x3b, 0x23, 0xc2 } };
static const GUID IID_GdiMf     = { 0x2f543dc3, 0xcfc1, 0x4211, { 0x86, 0x4f, 0xcf, 0xd9, 0x1c, 0x6f, 0x33, 0x95 } };
static const GUID IID_GdiMf1    = { 0x2e69f9e8, 0xdd3f, 0x4bf9, { 0x95, 0xba, 0xc0, 0x4f, 0x49, 0xd7, 0x88, 0xdf } };
static const GUID IID_GdiSink   = { 0x82237326, 0x8111, 0x4f7c, { 0xbc, 0xf4, 0xb5, 0xc1, 0x17, 0x55, 0x64, 0xfe } };
static const GUID IID_GdiSink1  = { 0xfd0ecb6b, 0x91e6, 0x411e, { 0x86, 0x55, 0x39, 0x5e, 0x76, 0x0f, 0x91, 0xb4 } };
static const GUID IID_PrintCtrl = { 0x2c1d867d, 0xc290, 0x41c8, { 0xae, 0x7e, 0x34, 0xa9, 0x87, 0x02, 0xe9, 0xa5 } };
static const GUID IID_ResTex    = { 0x688d15c3, 0x02b0, 0x438d, { 0xb1, 0x3a, 0xd1, 0xb4, 0x4c, 0x32, 0xc3, 0x9a } };
static const GUID IID_RenderInf = { 0x519ae1bd, 0xd19a, 0x420d, { 0xb8, 0x49, 0x36, 0x4f, 0x59, 0x47, 0x76, 0xb7 } };
static const GUID IID_DrawInf   = { 0x693ce632, 0x7f2f, 0x45de, { 0x93, 0xfe, 0x18, 0xd8, 0x8b, 0x37, 0xaa, 0x21 } };
static const GUID IID_CompInf   = { 0x5598b14b, 0x9fd7, 0x48b7, { 0x9b, 0xdb, 0x8f, 0x09, 0x64, 0xeb, 0x38, 0xbc } };
static const GUID IID_TransNode = { 0xb2efe1e7, 0x729f, 0x4102, { 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66 } };
static const GUID IID_Trans     = { 0xef1a287d, 0x342a, 0x4f76, { 0x8f, 0xdb, 0xda, 0x0d, 0x6e, 0xa9, 0xf9, 0x2b } };
static const GUID IID_DrawTr    = { 0x36bfdcb6, 0x9739, 0x435d, { 0xa3, 0x0d, 0xa6, 0x53, 0xbe, 0xff, 0x6a, 0x6f } };
static const GUID IID_CompTr    = { 0x0d85573c, 0x01e3, 0x4f7d, { 0xbf, 0xd9, 0x0d, 0x60, 0x60, 0x8b, 0xf3, 0xc3 } };
static const GUID IID_SrcTr     = { 0xdb1800dd, 0x0c34, 0x4cf9, { 0xbe, 0x90, 0x31, 0xcc, 0x0a, 0x56, 0x53, 0xe1 } };
static const GUID IID_AnalTr    = { 0x0359dc30, 0x95e6, 0x4568, { 0x90, 0x55, 0x27, 0x72, 0x0d, 0x13, 0x0e, 0x93 } };
static const GUID IID_EffImpl   = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID IID_EffCtx    = { 0x3d9f916b, 0x27dc, 0x4ad7, { 0xb4, 0xf1, 0x64, 0x94, 0x53, 0x40, 0xf5, 0x63 } };
static const GUID IID_CmdSink   = { 0x54d7898a, 0xa061, 0x40a7, { 0xbe, 0xc7, 0xe4, 0x65, 0xbc, 0xba, 0x2c, 0x4f } };
static const GUID IID_CmdSink1  = { 0x9eb767fd, 0x4269, 0x4467, { 0xb8, 0xc2, 0xeb, 0x30, 0xcb, 0x30, 0x57, 0x43 } };
static const GUID IID_CmdSink2  = { 0x3bab440e, 0x417e, 0x47df, { 0xa2, 0xe2, 0xbc, 0x0b, 0xe6, 0xa0, 0x09, 0x16 } };

static const GUID CLSID_DrawFx  = { 0x11870001, 0x1234, 0x4abc, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07 } };
static const GUID CLSID_CompFx  = { 0x11870002, 0x1234, 0x4abc, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x08 } };
static const GUID CLSID_SrcFx   = { 0x11870003, 0x1234, 0x4abc, { 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x09 } };
static const GUID GUID_TestPS   = { 0x11871001, 0xaaaa, 0x4bbb, { 0x91, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x01 } };
static const GUID GUID_TestVS   = { 0x11871002, 0xaaaa, 0x4bbb, { 0x91, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x02 } };
static const GUID GUID_TestCS   = { 0x11871003, 0xaaaa, 0x4bbb, { 0x91, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x03 } };
static const GUID GUID_TestVB   = { 0x11871004, 0xaaaa, 0x4bbb, { 0x91, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x04 } };
static const GUID GUID_TestRT   = { 0x11871005, 0xaaaa, 0x4bbb, { 0x91, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x05 } };
static const GUID GUID_Missing  = { 0x11879999, 0xaaaa, 0x4bbb, { 0x91, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x99 } };

/* ---- vtable slot indices ---- */
#define F8_CREATE_DEVICE 33
#define F1_CREATE_GDI_METAFILE 21
#define DEV_CREATE_PRINT_CTRL 5
#define DEV7_CREATE_DC 21
#define DC_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *))) /* 92 */
enum {
    DC2_CREATE_GRADIENT_MESH = 5,
    DC2_GET_GRADIENT_MESH_BOUNDS = 9,
    DC2_DRAW_GRADIENT_MESH = 11,
    DC2_DRAW_GDI_METAFILE1 = 12,
    DC4_CREATE_SVG_GLYPH_STYLE = 16,
    DC4_DRAW_TEXT2 = 17,
    DC4_DRAW_SVG_GLYPH_RUN = 20,
    DC7_GET_PAINT_FEATURE_LEVEL = 28,
    DC7_DRAW_PAINT_GLYPH_RUN = 29,
    DC7_DRAW_GLYPH_RUN_WITH_COLOR_SUPPORT = 30
};

/* ---- local SDK structs ---- */
typedef struct {
    D2D1_POINT_2F p[16];
    D2D1_COLOR_F c00, c03, c30, c33;
    UINT32 topEdge, leftEdge, bottomEdge, rightEdge;
} GM_PATCH;

typedef struct { UINT32 fontSubset; FLOAT rasterDPI; UINT32 colorSpace; } PRINT_PROPS;
typedef struct { INT32 left, top, right, bottom; } RECT_L;
typedef struct { UINT32 filter, lodCount; } INPUT_DESC;
typedef struct { UINT32 startVertex, vertexCount; } VERTEX_RANGE;
typedef struct { UINT32 src, dst, op, srcA, dstA, opA; float factor[4]; } BLEND_DESC;
typedef struct {
    const UINT32 *extents;
    UINT32 dimensions;
    UINT32 bufferPrecision;
    UINT32 channelDepth;
    UINT32 filter;
    const UINT32 *extendModes;
} RES_TEX_PROPS;
typedef struct { UINT32 inputCount, usage; const BYTE *data; UINT32 byteWidth; } VB_PROPS;

/* ---- minimal IStream over memory buffer ---- */
typedef struct {
    void **lpVtbl;
    LONG refs;
    const BYTE *data;
    ULONG size, pos;
} MemStream;

static HRESULT WINAPI ms_qi(MemStream *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_IStream)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(MemStream *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ms_release(MemStream *s) { ULONG r = (ULONG)InterlockedDecrement(&s->refs); if (!r) free(s); return r; }
static HRESULT WINAPI ms_read(MemStream *s, void *buf, ULONG cb, ULONG *got)
{
    ULONG rem = s->pos < s->size ? s->size - s->pos : 0;
    ULONG n = cb < rem ? cb : rem;
    if (n) memcpy(buf, s->data + s->pos, n);
    s->pos += n;
    if (got) *got = n;
    return n == cb ? S_OK : S_FALSE;
}
static HRESULT WINAPI ms_write(MemStream *s, const void *buf, ULONG cb, ULONG *put) { (void)s; (void)buf; (void)cb; if (put) *put = 0; return E_NOTIMPL; }
static void *ms_vtbl[] = { ms_qi, ms_addref, ms_release, ms_read, ms_write };
static IUnknown *make_stream(const BYTE *data, ULONG size)
{
    MemStream *s = (MemStream *)calloc(1, sizeof(*s));
    s->lpVtbl = ms_vtbl; s->refs = 1; s->data = data; s->size = size; s->pos = 0;
    return (IUnknown *)s;
}

/* ---- Dummy IUnknown for PrintControl ---- */
typedef struct { void **lpVtbl; LONG refs; } DummyObj;
static HRESULT WINAPI dum_qi(DummyObj *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dum_addref(DummyObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI dum_release(DummyObj *o) { ULONG r = (ULONG)InterlockedDecrement(&o->refs); if (!r) free(o); return r; }
static void *dum_vtbl[] = { dum_qi, dum_addref, dum_release };
static IUnknown *make_dummy(void) { DummyObj *o = (DummyObj *)calloc(1, sizeof(*o)); o->lpVtbl = dum_vtbl; o->refs = 1; return (IUnknown *)o; }

/* ---- Adversarial TransformNode returning huge input count (> 65536) ---- */
typedef struct { void **lpVtbl; LONG refs; } HugeNode;
static HRESULT WINAPI hn_qi(HugeNode *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_TransNode)) {
        InterlockedIncrement(&o->refs); *out = o; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI hn_addref(HugeNode *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI hn_release(HugeNode *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static UINT32 WINAPI hn_incnt(HugeNode *o) { (void)o; return 100000u; }
static void *hn_vtbl[] = { hn_qi, hn_addref, hn_release, hn_incnt };

/* ---- ID2D1GdiMetafileSink / Sink1 test implementations ---- */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int use_sink1;
    int count;
    DWORD types[8];
    DWORD sizes[8];
    DWORD first_payload_u32;
    int abort_on;
} TestMfSink;

static HRESULT WINAPI mfs_qi(TestMfSink *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_GdiSink) ||
        (s->use_sink1 && IsEqualGUID(iid, &IID_GdiSink1))) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mfs_addref(TestMfSink *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mfs_release(TestMfSink *s) { ULONG r = (ULONG)InterlockedDecrement(&s->refs); if (!r) free(s); return r; }
static HRESULT WINAPI mfs_proc(TestMfSink *s, DWORD type, const void *data, DWORD size)
{
    if (s->count < 8) {
        s->types[s->count] = type;
        s->sizes[s->count] = size;
        if (type == 77 && data && size >= 4) memcpy(&s->first_payload_u32, data, 4);
    }
    s->count++;
    if (s->abort_on && s->count == s->abort_on) return E_ABORT;
    return S_OK;
}
static HRESULT WINAPI mfs_proc1(TestMfSink *s, DWORD type, const void *data, DWORD size, UINT32 flags)
{
    ok(flags == 0, "Sink1 ProcessRecord flags=%u", flags);
    return mfs_proc(s, type, data, size);
}
static void *mfs_vtbl[] = { mfs_qi, mfs_addref, mfs_release, mfs_proc, mfs_proc1 };

/* ---- CommandSink2 recorder for GradientMesh & GdiMetafile ---- */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int saw_gm, saw_mf, saw_mf1;
} TestCmdSink2;

static HRESULT WINAPI cs_qi(TestCmdSink2 *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_CmdSink) ||
        IsEqualGUID(iid, &IID_CmdSink1) || IsEqualGUID(iid, &IID_CmdSink2)) {
        InterlockedIncrement(&s->refs); *out = s; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cs_addref(TestCmdSink2 *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI cs_release(TestCmdSink2 *s) { ULONG r = (ULONG)InterlockedDecrement(&s->refs); if (!r) free(s); return r; }
static HRESULT WINAPI cs_ok0(void *s) { (void)s; return S_OK; }
static HRESULT WINAPI cs_ok1(void *s, ULONG_PTR a) { (void)s; (void)a; return S_OK; }
static HRESULT WINAPI cs_ok2(void *s, ULONG_PTR a, ULONG_PTR b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI cs_tags(void *s, D2D1_TAG a, D2D1_TAG b) { (void)s; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI cs_glyphs(void *s, D2D1_POINT_2F o, const void *r, const void *d, void *b, UINT32 m) { (void)s;(void)o;(void)r;(void)d;(void)b;(void)m; return S_OK; }
static HRESULT WINAPI cs_line(void *s, D2D1_POINT_2F a, D2D1_POINT_2F b, void *br, FLOAT w, void *st) { (void)s;(void)a;(void)b;(void)br;(void)w;(void)st; return S_OK; }
static HRESULT WINAPI cs_geom(void *s, void *g, void *br, FLOAT w, void *st) { (void)s;(void)g;(void)br;(void)w;(void)st; return S_OK; }
static HRESULT WINAPI cs_bmp(void *s, void *b, const void *d, FLOAT o, UINT32 i, const void *sr, const void *p) { (void)s;(void)b;(void)d;(void)o;(void)i;(void)sr;(void)p; return S_OK; }
static HRESULT WINAPI cs_img(void *s, void *i, const void *o, const void *r, UINT32 im, UINT32 cm) { (void)s;(void)i;(void)o;(void)r;(void)im;(void)cm; return S_OK; }
static HRESULT WINAPI cs_mf(TestCmdSink2 *s, void *mf, const D2D1_POINT_2F *off) { (void)off; if (mf) s->saw_mf++; return S_OK; }
static HRESULT WINAPI cs_opm(void *s, void *m, void *b, const void *d, const void *sr) { (void)s;(void)m;(void)b;(void)d;(void)sr; return S_OK; }
static HRESULT WINAPI cs_fgeom(void *s, void *g, void *b, void *o) { (void)s;(void)g;(void)b;(void)o; return S_OK; }
static HRESULT WINAPI cs_gm(TestCmdSink2 *s, void *gm) { if (gm) s->saw_gm++; return S_OK; }
static HRESULT WINAPI cs_mf1(TestCmdSink2 *s, void *mf, const D2D1_RECT_F *dst, const D2D1_RECT_F *src) { (void)dst; (void)src; if (mf) s->saw_mf1++; return S_OK; }

static void *cs_vtbl[] = {
    cs_qi, cs_addref, cs_release,
    cs_ok0, cs_ok0, cs_ok1, cs_tags, cs_ok1, cs_ok1, cs_ok1, cs_ok1, cs_ok1, cs_ok1,
    cs_glyphs, cs_line, cs_geom, cs_geom, cs_bmp, cs_img, cs_mf, cs_ok2, cs_opm, cs_fgeom, cs_ok2, cs_ok2, cs_ok2, cs_ok0, cs_ok0,
    cs_ok1, /* SetPrimitiveBlend1 */
    cs_fgeom, cs_gm, cs_mf1
};

/* ---- Fake minimal valid DXBC containers for PS (0), VS (1), CS (5) ---- */
static void make_dxbc(BYTE out[48], UINT16 stage)
{
    memset(out, 0, 48);
    memcpy(out, "DXBC", 4);
    UINT32 total = 48, nchunks = 1, off = 36;
    UINT32 ver = ((UINT32)stage << 16) | 0x0040u;
    memcpy(out + 24, &total, 4);
    memcpy(out + 28, &nchunks, 4);
    memcpy(out + 32, &off, 4);
    memcpy(out + 36, "SHDR", 4);
    memcpy(out + 44, &ver, 4);
}

/* ---- Build a minimal valid EMF in memory (EMR_HEADER + record 77 + EMR_EOF) ---- */
static ULONG build_emf(BYTE *buf)
{
    /* EMR_HEADER (88 bytes) + custom record 77 (12 bytes: 8 hdr + 4 payload) + EMR_EOF (20 bytes) = 120 bytes */
    memset(buf, 0, 120);
    DWORD v;
    v = 1; memcpy(buf + 0, &v, 4);          /* EMR_HEADER */
    v = 88; memcpy(buf + 4, &v, 4);         /* nSize */
    INT32 bounds[4] = { 0, 0, 100, 50 };
    memcpy(buf + 8, bounds, 16);
    INT32 frame[4] = { 0, 0, 2540, 1270 };  /* 25.4mm x 12.7mm -> 96 x 48 DIPs */
    memcpy(buf + 24, frame, 16);
    v = 0x464d4520u; memcpy(buf + 40, &v, 4); /* " EMF" */
    v = 0x00010000u; memcpy(buf + 44, &v, 4);
    v = 120; memcpy(buf + 48, &v, 4);       /* nBytes */
    v = 3; memcpy(buf + 52, &v, 4);         /* nRecords */
    INT32 dev[2] = { 960, 480 }, mm[2] = { 254, 127 }; /* 96 DPI */
    memcpy(buf + 72, dev, 8);
    memcpy(buf + 80, mm, 8);

    v = 77; memcpy(buf + 88, &v, 4);        /* custom record type */
    v = 12; memcpy(buf + 92, &v, 4);        /* nSize */
    v = 0x1187cafeu; memcpy(buf + 96, &v, 4);

    v = 14; memcpy(buf + 100, &v, 4);       /* EMR_EOF */
    v = 20; memcpy(buf + 104, &v, 4);
    v = 20; memcpy(buf + 116, &v, 4);
    return 120;
}

/* ---- Custom Effect Implementations for DrawTransform, ComputeTransform, SourceTransform, AnalysisTransform ---- */
static struct {
    int draw_set_info, draw_map_in, draw_map_out, draw_map_inv, draw_analysis;
    int comp_set_info, comp_threadgroups;
    int src_set_info, src_draw;
} g_fx_hits;

typedef struct {
    void **impl_vtbl;
    void **tr_vtbl;
    void **an_vtbl;
    LONG refs;
    int kind; /* 0=Draw+Analysis, 1=Compute, 2=Source */
    IUnknown *ectx;
    IUnknown *info;
} CustomFxObj;

static CustomFxObj *from_tr(void *p) { return (CustomFxObj *)((BYTE *)p - offsetof(CustomFxObj, tr_vtbl)); }
static CustomFxObj *from_an(void *p) { return (CustomFxObj *)((BYTE *)p - offsetof(CustomFxObj, an_vtbl)); }

static HRESULT WINAPI cfx_qi(CustomFxObj *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown) || IsEqualGUID(iid, &IID_EffImpl)) {
        InterlockedIncrement(&o->refs); *out = &o->impl_vtbl; return S_OK;
    }
    if (IsEqualGUID(iid, &IID_TransNode) || IsEqualGUID(iid, &IID_Trans) ||
        (o->kind == 0 && IsEqualGUID(iid, &IID_DrawTr)) ||
        (o->kind == 1 && IsEqualGUID(iid, &IID_CompTr)) ||
        (o->kind == 2 && IsEqualGUID(iid, &IID_SrcTr))) {
        InterlockedIncrement(&o->refs); *out = &o->tr_vtbl; return S_OK;
    }
    if (o->kind == 0 && IsEqualGUID(iid, &IID_AnalTr)) {
        InterlockedIncrement(&o->refs); *out = &o->an_vtbl; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI cfx_addref(CustomFxObj *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI cfx_release(CustomFxObj *o)
{
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (!r) {
        if (o->info) REL(o->info);
        if (o->ectx) REL(o->ectx);
        free(o);
    }
    return r;
}
static HRESULT WINAPI cfx_tr_qi(void *p, REFIID iid, void **out) { return cfx_qi(from_tr(p), iid, out); }
static ULONG WINAPI cfx_tr_addref(void *p) { return cfx_addref(from_tr(p)); }
static ULONG WINAPI cfx_tr_release(void *p) { return cfx_release(from_tr(p)); }
static HRESULT WINAPI cfx_an_qi(void *p, REFIID iid, void **out) { return cfx_qi(from_an(p), iid, out); }
static ULONG WINAPI cfx_an_addref(void *p) { return cfx_addref(from_an(p)); }
static ULONG WINAPI cfx_an_release(void *p) { return cfx_release(from_an(p)); }

static HRESULT WINAPI cfx_init(CustomFxObj *o, IUnknown *ectx, IUnknown *graph)
{
    o->ectx = ectx;
    IUnknown_AddRef(ectx);

    /* Test ID2D1EffectContext::CreateResourceTexture / FindResourceTexture / ID2D1ResourceTexture::Update */
    if (o->kind == 0) {
        UINT32 ext2[2] = { 4, 2 }, em2[2] = { 0, 0 };
        RES_TEX_PROPS rtp = { ext2, 2, 1 /* 8BPC_UNORM */, 4, 0, em2 };
        BYTE init_px[4 * 2 * 4];
        memset(init_px, 0x55, sizeof(init_px));
        UINT32 stride = 4 * 4;
        IUnknown *rt = GARBAGE, *rt2 = GARBAGE;
        typedef HRESULT (WINAPI *crt_t)(void *, const GUID *, const RES_TEX_PROPS *, const BYTE *, const UINT32 *, UINT32, IUnknown **);
        typedef HRESULT (WINAPI *frt_t)(void *, const GUID *, IUnknown **);
        typedef HRESULT (WINAPI *upd_t)(void *, const UINT32 *, const UINT32 *, const UINT32 *, UINT32, const BYTE *, UINT32);
        HRESULT hr = ((crt_t)SLOT(ectx, 15))(ectx, &GUID_TestRT, &rtp, init_px, &stride, sizeof(init_px), &rt);
        ok(hr == S_OK && rt && rt != GARBAGE, "CreateResourceTexture 2D: %#lx", hr);
        if (rt) {
            void *qi_rt = NULL;
            ok(QI(rt, &IID_ResTex, &qi_rt) == S_OK && qi_rt == rt, "QI ID2D1ResourceTexture");
            if (qi_rt) REL(qi_rt);
            hr = ((frt_t)SLOT(ectx, 16))(ectx, &GUID_TestRT, &rt2);
            ok(hr == S_OK && rt2 == rt, "FindResourceTexture hit: %#lx", hr);
            if (rt2) REL(rt2);
            rt2 = GARBAGE;
            hr = ((frt_t)SLOT(ectx, 16))(ectx, &GUID_Missing, &rt2);
            ok(hr == HR_NOT_FOUND && !rt2, "FindResourceTexture miss: %#lx %p", hr, (void *)rt2);
            UINT32 lo[2] = { 1, 0 }, hi[2] = { 3, 2 };
            BYTE patch[2 * 2 * 4];
            memset(patch, 0xAA, sizeof(patch));
            UINT32 ps = 2 * 4;
            ok(((upd_t)SLOT(rt, 3))(rt, lo, hi, &ps, 2, patch, sizeof(patch)) == S_OK, "ResourceTexture::Update subrect");
            UINT32 bad_hi[2] = { 5, 2 };
            ok(((upd_t)SLOT(rt, 3))(rt, lo, bad_hi, &ps, 2, patch, sizeof(patch)) == E_INVALIDARG, "ResourceTexture::Update OOB");
            ok(((upd_t)SLOT(rt, 3))(rt, lo, hi, &ps, 1, patch, sizeof(patch)) == E_INVALIDARG, "ResourceTexture::Update bad dims");
            REL(rt);
        }
        /* Load PS, VS, CS and VertexBuffer on this device */
        BYTE ps_bc[48], vs_bc[48], cs_bc[48];
        make_dxbc(ps_bc, 0); make_dxbc(vs_bc, 1); make_dxbc(cs_bc, 5);
        typedef HRESULT (WINAPI *load_s_t)(void *, const GUID *, const BYTE *, UINT32);
        ok(((load_s_t)SLOT(ectx, 11))(ectx, &GUID_TestPS, ps_bc, sizeof(ps_bc)) == S_OK, "LoadPixelShader");
        ok(((load_s_t)SLOT(ectx, 12))(ectx, &GUID_TestVS, vs_bc, sizeof(vs_bc)) == S_OK, "LoadVertexShader");
        ok(((load_s_t)SLOT(ectx, 13))(ectx, &GUID_TestCS, cs_bc, sizeof(cs_bc)) == S_OK, "LoadComputeShader");
        VB_PROPS vbp = { 1, 0, NULL, 64 };
        IUnknown *vb = NULL;
        typedef HRESULT (WINAPI *cvb_t)(void *, const VB_PROPS *, const GUID *, const void *, IUnknown **);
        ok(((cvb_t)SLOT(ectx, 17))(ectx, &vbp, &GUID_TestVB, NULL, &vb) == S_OK && vb, "CreateVertexBuffer");
        if (vb) REL(vb);

        /* Verify TransformGraph rejects huge GetInputCount (> 65536) cleanly */
        HugeNode hn = { hn_vtbl, 1 };
        typedef HRESULT (WINAPI *add_node_t)(void *, void *);
        ok(((add_node_t)SLOT(graph, 5))(graph, &hn) == E_INVALIDARG && hn.refs == 1,
           "TransformGraph::AddNode rejects huge GetInputCount (refs=%ld)", (long)hn.refs);
    }

    typedef HRESULT (WINAPI *set_single_t)(void *, void *);
    return ((set_single_t)SLOT(graph, 4))(graph, &o->tr_vtbl);
}
static HRESULT WINAPI cfx_prepare(CustomFxObj *o, UINT32 ct) { (void)o; (void)ct; return S_OK; }
static HRESULT WINAPI cfx_setgraph(CustomFxObj *o, IUnknown *g) { (void)o; (void)g; return S_OK; }

static UINT32 WINAPI cfx_get_in_cnt(void *p) { return from_tr(p)->kind == 2 ? 0u : 1u; }
static HRESULT WINAPI cfx_map_out_to_in(void *p, const RECT_L *out_r, RECT_L *in_r, UINT32 n)
{
    CustomFxObj *o = from_tr(p);
    if (o->kind == 0) g_fx_hits.draw_map_out++;
    if (n && in_r && out_r) in_r[0] = *out_r;
    return S_OK;
}
static HRESULT WINAPI cfx_map_in_to_out(void *p, const RECT_L *in_r, const RECT_L *in_op, UINT32 n, RECT_L *out_r, RECT_L *out_op)
{
    CustomFxObj *o = from_tr(p);
    (void)in_op;
    if (o->kind == 0) {
        g_fx_hits.draw_map_in++;
        *out_r = (n && in_r) ? in_r[0] : (RECT_L){ 0, 0, 16, 16 };
    } else if (o->kind == 1) {
        *out_r = (n && in_r) ? in_r[0] : (RECT_L){ 0, 0, 16, 16 };
    } else {
        *out_r = (RECT_L){ 0, 0, 8, 8 };
    }
    if (out_op) memset(out_op, 0, sizeof(*out_op));
    return S_OK;
}
static HRESULT WINAPI cfx_map_inv(void *p, UINT32 idx, RECT_L in_r, RECT_L *out_r)
{
    (void)idx;
    if (from_tr(p)->kind == 0) g_fx_hits.draw_map_inv++;
    *out_r = in_r;
    return S_OK;
}

static HRESULT WINAPI cfx_set_draw_info(void *p, IUnknown *info)
{
    CustomFxObj *o = from_tr(p);
    g_fx_hits.draw_set_info++;
    /* Verify Wine/Win11 refcount == 1 and QI chain */
    IUnknown_AddRef(info);
    ULONG rc = IUnknown_Release(info);
    ok(rc == 1, "DrawInfo initial refcount=%lu, want 1", rc);
    void *qi_p = NULL;
    ok(QI(info, &IID_RenderInf, &qi_p) == S_OK && qi_p == info, "DrawInfo QI ID2D1RenderInfo");
    if (qi_p) REL(qi_p);
    ok(QI(info, &IID_DrawInf, &qi_p) == S_OK && qi_p == info, "DrawInfo QI ID2D1DrawInfo");
    if (qi_p) REL(qi_p);
    ok(QI(info, &IID_EffCtx, &qi_p) == E_NOINTERFACE && !qi_p, "DrawInfo !QI ID2D1EffectContext");

    /* Exercise ID2D1RenderInfo + ID2D1DrawInfo methods */
    typedef HRESULT (WINAPI *sid_t)(void *, UINT32, INPUT_DESC);
    typedef HRESULT (WINAPI *sob_t)(void *, UINT32, UINT32);
    typedef void (WINAPI *sc_t)(void *, BOOL);
    typedef void (WINAPI *sih_t)(void *, UINT32);
    typedef HRESULT (WINAPI *scb_t)(void *, const BYTE *, UINT32);
    typedef HRESULT (WINAPI *srt_t)(void *, UINT32, IUnknown *);
    typedef HRESULT (WINAPI *sps_t)(void *, const GUID *, UINT32);
    typedef HRESULT (WINAPI *svp_t)(void *, IUnknown *, UINT32, const BLEND_DESC *, const VERTEX_RANGE *, const GUID *);
    INPUT_DESC idesc = { 0x15, 0 };
    ok(((sid_t)SLOT(info, 3))(info, 0, idesc) == S_OK, "DrawInfo::SetInputDescription(0)");
    ok(((sid_t)SLOT(info, 3))(info, 1, idesc) == E_INVALIDARG, "DrawInfo::SetInputDescription(1) OOB");
    ok(((sob_t)SLOT(info, 4))(info, 1, 4) == S_OK, "DrawInfo::SetOutputBuffer(8BPC, 4)");
    ok(((sob_t)SLOT(info, 4))(info, 1, 2) == E_INVALIDARG, "DrawInfo::SetOutputBuffer bad depth 2");
    ((sc_t)SLOT(info, 5))(info, TRUE);
    ((sih_t)SLOT(info, 6))(info, 32);
    BYTE cb[16] = { 1, 2, 3, 4 };
    ok(((scb_t)SLOT(info, 7))(info, cb, sizeof(cb)) == S_OK, "SetPixelShaderConstantBuffer");
    ok(((scb_t)SLOT(info, 9))(info, cb, sizeof(cb)) == S_OK, "SetVertexShaderConstantBuffer");
    IUnknown *rt = NULL, *vb = NULL;
    typedef HRESULT (WINAPI *find_t)(void *, const GUID *, IUnknown **);
    ok(((find_t)SLOT(o->ectx, 16))(o->ectx, &GUID_TestRT, &rt) == S_OK && rt, "FindResourceTexture in SetDrawInfo");
    ok(((srt_t)SLOT(info, 8))(info, 0, rt) == S_OK, "DrawInfo::SetResourceTexture(0)");
    ok(((srt_t)SLOT(info, 8))(info, 16, rt) == E_INVALIDARG, "DrawInfo::SetResourceTexture(16) OOB");
    if (rt) REL(rt);
    ok(((sps_t)SLOT(info, 10))(info, &GUID_TestPS, 0) == S_OK, "DrawInfo::SetPixelShader loaded");
    ok(((sps_t)SLOT(info, 10))(info, &GUID_Missing, 0) == HR_NOT_FOUND, "DrawInfo::SetPixelShader missing");
    ok(((find_t)SLOT(o->ectx, 18))(o->ectx, &GUID_TestVB, &vb) == S_OK && vb, "FindVertexBuffer in SetDrawInfo");
    VERTEX_RANGE vr = { 0, 4 };
    ok(((svp_t)SLOT(info, 11))(info, vb, 0, NULL, &vr, &GUID_TestVS) == S_OK, "DrawInfo::SetVertexProcessing");
    ok(((svp_t)SLOT(info, 11))(info, vb, 0, NULL, &vr, &GUID_Missing) == HR_NOT_FOUND, "DrawInfo::SetVertexProcessing missing VS");
    if (vb) REL(vb);
    o->info = info;
    IUnknown_AddRef(info);
    return S_OK;
}
static HRESULT WINAPI cfx_analysis(void *p, const BYTE *data, UINT32 sz)
{
    (void)p;
    ok(data != NULL && sz > 0, "AnalysisTransform::ProcessAnalysisResults data=%p sz=%u", (const void *)data, sz);
    g_fx_hits.draw_analysis++;
    return S_OK;
}

static HRESULT WINAPI cfx_set_comp_info(void *p, IUnknown *info)
{
    CustomFxObj *o = from_tr(p);
    g_fx_hits.comp_set_info++;
    IUnknown_AddRef(info);
    ok(IUnknown_Release(info) == 1, "ComputeInfo initial refcount == 1");
    void *qi_p = NULL;
    ok(QI(info, &IID_RenderInf, &qi_p) == S_OK && qi_p == info, "ComputeInfo QI ID2D1RenderInfo");
    if (qi_p) REL(qi_p);
    ok(QI(info, &IID_CompInf, &qi_p) == S_OK && qi_p == info, "ComputeInfo QI ID2D1ComputeInfo");
    if (qi_p) REL(qi_p);
    typedef HRESULT (WINAPI *scb_t)(void *, const BYTE *, UINT32);
    typedef HRESULT (WINAPI *scs_t)(void *, const GUID *);
    typedef HRESULT (WINAPI *srt_t)(void *, UINT32, IUnknown *);
    typedef HRESULT (WINAPI *find_t)(void *, const GUID *, IUnknown **);
    BYTE cb[16] = { 9 };
    ok(((scb_t)SLOT(info, 7))(info, cb, sizeof(cb)) == S_OK, "SetComputeShaderConstantBuffer");
    ok(((scs_t)SLOT(info, 8))(info, &GUID_TestCS) == S_OK, "SetComputeShader loaded");
    ok(((scs_t)SLOT(info, 8))(info, &GUID_Missing) == HR_NOT_FOUND, "SetComputeShader missing");
    IUnknown *rt = NULL;
    ok(((find_t)SLOT(o->ectx, 16))(o->ectx, &GUID_TestRT, &rt) == S_OK && rt, "cross-effect FindResourceTexture");
    ok(((srt_t)SLOT(info, 9))(info, 0, rt) == S_OK, "ComputeInfo::SetResourceTexture");
    if (rt) REL(rt);
    o->info = info;
    IUnknown_AddRef(info);
    return S_OK;
}
static HRESULT WINAPI cfx_calc_tg(void *p, const RECT_L *out_r, UINT32 *dx, UINT32 *dy, UINT32 *dz)
{
    (void)p; (void)out_r;
    g_fx_hits.comp_threadgroups++;
    *dx = 2; *dy = 2; *dz = 1;
    return S_OK;
}

static HRESULT WINAPI cfx_set_render_info(void *p, IUnknown *info)
{
    CustomFxObj *o = from_tr(p);
    g_fx_hits.src_set_info++;
    IUnknown_AddRef(info);
    ok(IUnknown_Release(info) == 1, "RenderInfo initial refcount == 1");
    void *qi_p = NULL;
    ok(QI(info, &IID_RenderInf, &qi_p) == S_OK && qi_p == info, "RenderInfo QI ID2D1RenderInfo");
    if (qi_p) REL(qi_p);
    ok(QI(info, &IID_DrawInf, &qi_p) == E_NOINTERFACE && !qi_p, "RenderInfo !QI ID2D1DrawInfo");
    o->info = info;
    IUnknown_AddRef(info);
    return S_OK;
}
static HRESULT WINAPI cfx_src_draw(void *p, ID2D1Bitmap1 *target, const RECT_L *draw_r, D2D1_POINT_2U origin)
{
    (void)p; (void)origin;
    g_fx_hits.src_draw++;
    UINT32 w = (UINT32)(draw_r->right - draw_r->left), h = (UINT32)(draw_r->bottom - draw_r->top);
    if (w && h && w <= 64 && h <= 64) {
        DWORD px[64 * 64];
        for (UINT32 i = 0; i < w * h; i++) px[i] = 0xff00ff00u; /* solid green BGRA */
        D2D1_RECT_U dst = { 0, 0, w, h };
        return ID2D1Bitmap_CopyFromMemory((ID2D1Bitmap *)target, &dst, px, w * 4);
    }
    return S_OK;
}

static void *cfx_impl_vtbl[] = { cfx_qi, cfx_addref, cfx_release, cfx_init, cfx_prepare, cfx_setgraph };
static void *cfx_draw_vtbl[] = { cfx_tr_qi, cfx_tr_addref, cfx_tr_release, cfx_get_in_cnt, cfx_map_out_to_in, cfx_map_in_to_out, cfx_map_inv, cfx_set_draw_info };
static void *cfx_comp_vtbl[] = { cfx_tr_qi, cfx_tr_addref, cfx_tr_release, cfx_get_in_cnt, cfx_map_out_to_in, cfx_map_in_to_out, cfx_map_inv, cfx_set_comp_info, cfx_calc_tg };
static void *cfx_src_vtbl[]  = { cfx_tr_qi, cfx_tr_addref, cfx_tr_release, cfx_get_in_cnt, cfx_map_out_to_in, cfx_map_in_to_out, cfx_map_inv, cfx_set_render_info, cfx_src_draw };
static void *cfx_an_vtbl[]   = { cfx_an_qi, cfx_an_addref, cfx_an_release, cfx_analysis };

static HRESULT create_cfx(int kind, IUnknown **out)
{
    CustomFxObj *o = (CustomFxObj *)calloc(1, sizeof(*o));
    if (!o) return E_OUTOFMEMORY;
    o->impl_vtbl = cfx_impl_vtbl;
    o->tr_vtbl = kind == 0 ? cfx_draw_vtbl : kind == 1 ? cfx_comp_vtbl : cfx_src_vtbl;
    o->an_vtbl = cfx_an_vtbl;
    o->refs = 1;
    o->kind = kind;
    *out = (IUnknown *)&o->impl_vtbl;
    return S_OK;
}
static HRESULT WINAPI create_draw_fx(IUnknown **out) { return create_cfx(0, out); }
static HRESULT WINAPI create_comp_fx(IUnknown **out) { return create_cfx(1, out); }
static HRESULT WINAPI create_src_fx(IUnknown **out)  { return create_cfx(2, out); }

/* ---- GPU globals ---- */
#define W 32
static ID3D11Device *g_d3d;
static ID3D11DeviceContext *g_d3dctx;
static IDXGIDevice *g_dxgi;
static ID3D11Texture2D *g_tex, *g_staging;
static DWORD g_pix[W * W];

static void readback(void)
{
    ID3D11DeviceContext_CopyResource(g_d3dctx, (ID3D11Resource *)g_staging, (ID3D11Resource *)g_tex);
    D3D11_MAPPED_SUBRESOURCE m;
    memset(g_pix, 0xcc, sizeof(g_pix));
    if (SUCCEEDED(ID3D11DeviceContext_Map(g_d3dctx, (ID3D11Resource *)g_staging, 0, D3D11_MAP_READ, 0, &m))) {
        for (int y = 0; y < W; y++) memcpy(g_pix + y * W, (BYTE *)m.pData + y * m.RowPitch, W * 4);
        ID3D11DeviceContext_Unmap(g_d3dctx, (ID3D11Resource *)g_staging, 0);
    }
}

static void test_factory8_and_metafile_nogpu(void)
{
    void *f8 = GARBAGE, *p = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_Factory8, NULL, &f8);
    ok(hr == S_OK && f8 && f8 != GARBAGE, "D2D1CreateFactory(ID2D1Factory8): %#lx", hr);
    if (hr != S_OK) return;
    ok(QI(f8, &IID_Factory0, &p) == S_OK && p, "F8 -> F0"); if (p) REL(p);
    ok(QI(f8, &IID_Factory1, &p) == S_OK && p, "F8 -> F1"); if (p) REL(p);
    ok(QI(f8, &IID_Factory7, &p) == S_OK && p, "F8 -> F7"); if (p) REL(p);
    ok(QI(f8, &IID_Factory8, &p) == S_OK && p, "F8 -> F8"); if (p) REL(p);

    /* ID2D1Factory1::CreateGdiMetafile + ID2D1GdiMetafile / ID2D1GdiMetafile1 / ID2D1GdiMetafileSink / Sink1 */
    typedef HRESULT (WINAPI *cgm_t)(void *, IUnknown *, void **);
    void *mf = GARBAGE;
    ok(((cgm_t)SLOT(f8, F1_CREATE_GDI_METAFILE))(f8, NULL, &mf) == E_INVALIDARG && !mf, "CreateGdiMetafile(NULL stream)");
    ok(((cgm_t)SLOT(f8, F1_CREATE_GDI_METAFILE))(f8, NULL, NULL) == E_POINTER, "CreateGdiMetafile(NULL out)");
    IUnknown *non_stream = make_dummy();
    mf = GARBAGE;
    ok(((cgm_t)SLOT(f8, F1_CREATE_GDI_METAFILE))(f8, non_stream, &mf) == E_INVALIDARG && !mf, "CreateGdiMetafile(non-IStream IUnknown)");
    REL(non_stream);
    BYTE bad[16] = { 1, 2, 3 };
    IUnknown *bs = make_stream(bad, sizeof(bad));
    mf = GARBAGE;
    ok(((cgm_t)SLOT(f8, F1_CREATE_GDI_METAFILE))(f8, bs, &mf) == E_INVALIDARG && !mf, "CreateGdiMetafile(bad EMF)");
    REL(bs);

    BYTE emf[120];
    ULONG elen = build_emf(emf);
    IUnknown *es = make_stream(emf, elen);
    mf = GARBAGE;
    hr = ((cgm_t)SLOT(f8, F1_CREATE_GDI_METAFILE))(f8, es, &mf);
    REL(es);
    ok(hr == S_OK && mf && mf != GARBAGE, "CreateGdiMetafile(valid EMF): %#lx", hr);
    if (hr == S_OK) {
        void *q = NULL;
        ok(QI(mf, &IID_Res, &q) == S_OK && q, "GdiMetafile -> ID2D1Resource"); if (q) REL(q);
        ok(QI(mf, &IID_GdiMf, &q) == S_OK && q, "GdiMetafile -> ID2D1GdiMetafile"); if (q) REL(q);
        ok(QI(mf, &IID_GdiMf1, &q) == S_OK && q, "GdiMetafile -> ID2D1GdiMetafile1"); if (q) REL(q);
        ID2D1Factory *got_f = NULL;
        ID2D1Resource_GetFactory((ID2D1Resource *)mf, &got_f);
        ok(got_f != NULL, "GdiMetafile::GetFactory"); if (got_f) REL(got_f);

        typedef HRESULT (WINAPI *stream_t)(void *, void *);
        typedef HRESULT (WINAPI *gb_t)(void *, D2D1_RECT_F *);
        typedef HRESULT (WINAPI *gdpi_t)(void *, FLOAT *, FLOAT *);
        D2D1_RECT_F b = { -1, -1, -1, -1 }, sb = { -1, -1, -1, -1 };
        ok(((gb_t)SLOT(mf, 5))(mf, &b) == S_OK, "GdiMetafile::GetBounds");
        ok(fabsf(b.left) < 0.01f && fabsf(b.top) < 0.01f && fabsf(b.right - 96.0f) < 0.1f && fabsf(b.bottom - 48.0f) < 0.1f,
           "GdiMetafile bounds=(%.1f,%.1f,%.1f,%.1f)", b.left, b.top, b.right, b.bottom);
        ok(((gb_t)SLOT(mf, 5))(mf, NULL) == E_POINTER, "GdiMetafile::GetBounds(NULL)");
        FLOAT dx = 0, dy = 0;
        ok(((gdpi_t)SLOT(mf, 6))(mf, &dx, &dy) == S_OK && fabsf(dx - 96.0f) < 0.1f && fabsf(dy - 96.0f) < 0.1f, "GdiMetafile1::GetDpi");
        ok(((gb_t)SLOT(mf, 7))(mf, &sb) == S_OK && fabsf(sb.right - 96.0f) < 0.1f, "GdiMetafile1::GetSourceBounds");

        /* Stream into ID2D1GdiMetafileSink */
        TestMfSink *s0 = (TestMfSink *)calloc(1, sizeof(*s0));
        s0->lpVtbl = mfs_vtbl; s0->refs = 1;
        ok(((stream_t)SLOT(mf, 4))(mf, NULL) == E_INVALIDARG, "GdiMetafile::Stream(NULL)");
        ok(((stream_t)SLOT(mf, 4))(mf, s0) == S_OK, "GdiMetafile::Stream(Sink)");
        ok(s0->count == 3 && s0->types[0] == 1 && s0->types[1] == 77 && s0->sizes[1] == 4 &&
           s0->first_payload_u32 == 0x1187cafeu && s0->types[2] == 14,
           "GdiMetafile::Stream records count=%d types=%lu,%lu,%lu payload=%#lx",
           s0->count, s0->types[0], s0->types[1], s0->types[2], s0->first_payload_u32);
        s0->count = 0; s0->abort_on = 2;
        ok(((stream_t)SLOT(mf, 4))(mf, s0) == E_ABORT && s0->count == 2, "GdiMetafile::Stream early abort");
        REL(s0);

        /* Stream into ID2D1GdiMetafileSink1 */
        TestMfSink *s1 = (TestMfSink *)calloc(1, sizeof(*s1));
        s1->lpVtbl = mfs_vtbl; s1->refs = 1; s1->use_sink1 = 1;
        ok(((stream_t)SLOT(mf, 4))(mf, s1) == S_OK && s1->count == 3, "GdiMetafile::Stream(Sink1)");
        REL(s1);
        REL(mf);
    }
    ok(REL(f8) == 0, "F8 released cleanly");
}

static volatile LONG g_w1187_veh_armed;
static volatile DWORD g_w1187_veh_code;
static jmp_buf g_w1187_veh_jb;
static LONG CALLBACK w1187_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_w1187_veh_armed) return EXCEPTION_CONTINUE_SEARCH;
    g_w1187_veh_armed = 0;
    g_w1187_veh_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_w1187_veh_jb, 1);
}

static void test_gpu(void)
{
    void *f8 = NULL, *f8_other = NULL, *dev7 = NULL, *dc7 = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_Factory8, NULL, &f8);
    ok(hr == S_OK && f8, "F8 create: %#lx", hr);
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_Factory8, NULL, &f8_other);
    ok(hr == S_OK && f8_other, "F8 other create: %#lx", hr);
    if (!f8 || !f8_other) return;

    typedef HRESULT (WINAPI *cdev_t)(void *, void *, void **);
    typedef HRESULT (WINAPI *cdc_t)(void *, UINT32, void **);
    hr = ((cdev_t)SLOT(f8, F8_CREATE_DEVICE))(f8, g_dxgi, &dev7);
    ok(hr == S_OK && dev7, "ID2D1Factory8::CreateDevice -> ID2D1Device7: %#lx", hr);
    /* Win11 26100 (sweep101 fuzz.s101_shell_net_com.007): ID2D1Factory8::CreateDevice(NULL) raises STATUS_ACCESS_VIOLATION */
    {
        void *bad_d = GARBAGE;
        PVOID vh = AddVectoredExceptionHandler(1, w1187_veh);
        g_w1187_veh_code = 0;
        if (setjmp(g_w1187_veh_jb) == 0) {
            g_w1187_veh_armed = 1;
            ((cdev_t)SLOT(f8, F8_CREATE_DEVICE))(f8, NULL, &bad_d);
            g_w1187_veh_armed = 0;
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
        ok(g_w1187_veh_code == EXCEPTION_ACCESS_VIOLATION && !bad_d, "F8::CreateDevice(NULL) AV: %#lx", (unsigned long)g_w1187_veh_code);
    }
    if (!dev7) { REL(f8_other); REL(f8); return; }
    void *q = NULL;
    ok(QI(dev7, &IID_Device0, &q) == S_OK && q, "Dev7 -> Dev0"); if (q) REL(q);
    ok(QI(dev7, &IID_Device6, &q) == S_OK && q, "Dev7 -> Dev6"); if (q) REL(q);
    ok(QI(dev7, &IID_Device7, &q) == S_OK && q, "Dev7 -> Dev7"); if (q) REL(q);

    hr = ((cdc_t)SLOT(dev7, DEV7_CREATE_DC))(dev7, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc7);
    ok(hr == S_OK && dc7, "ID2D1Device7::CreateDeviceContext -> ID2D1DeviceContext7: %#lx", hr);
    void *bad_c = GARBAGE;
    ok(((cdc_t)SLOT(dev7, DEV7_CREATE_DC))(dev7, 2, &bad_c) == E_INVALIDARG && !bad_c, "Dev7::CreateDeviceContext(bad)");
    if (!dc7) { REL(dev7); REL(f8_other); REL(f8); return; }
    ok(QI(dc7, &IID_DC0, &q) == S_OK && q, "DC7 -> DC0"); if (q) REL(q);
    ok(QI(dc7, &IID_DC6, &q) == S_OK && q, "DC7 -> DC6"); if (q) REL(q);
    ok(QI(dc7, &IID_DC7, &q) == S_OK && q, "DC7 -> DC7"); if (q) REL(q);

    /* Also check tear-off on DCRenderTarget answers ID2D1DeviceContext7 */
    D2D1_RENDER_TARGET_PROPERTIES rtp = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 0, 0, 0, 0 };
    ID2D1DCRenderTarget *dcrt = NULL;
    if (SUCCEEDED(ID2D1Factory_CreateDCRenderTarget((ID2D1Factory *)f8, &rtp, &dcrt)) && dcrt) {
        void *to7 = NULL;
        ok(QI(dcrt, &IID_DC7, &to7) == S_OK && to7, "DCRenderTarget tear-off -> ID2D1DeviceContext7");
        if (to7) REL(to7);
        REL(dcrt);
    }

    /* Bind render target texture */
    IDXGISurface *surf = NULL;
    ID2D1Bitmap1 *target = NULL;
    ID3D11Texture2D_QueryInterface(g_tex, &IID_IDXGISurface, (void **)&surf);
    D2D1_BITMAP_PROPERTIES1 bp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96,
                                   D2D1_BITMAP_OPTIONS_TARGET | D2D1_BITMAP_OPTIONS_CANNOT_DRAW, NULL };
    hr = ID2D1DeviceContext_CreateBitmapFromDxgiSurface((ID2D1DeviceContext *)dc7, surf, &bp, &target);
    IDXGISurface_Release(surf);
    ok(hr == S_OK && target, "CreateBitmapFromDxgiSurface: %#lx", hr);
    ID2D1DeviceContext_SetTarget((ID2D1DeviceContext *)dc7, (ID2D1Image *)target);

    /* Other-factory objects for wrong-factory checks */
    void *other_dev = NULL, *other_dc = NULL;
    ((cdev_t)SLOT(f8_other, F8_CREATE_DEVICE))(f8_other, g_dxgi, &other_dev);
    ((cdc_t)SLOT(other_dev, DEV7_CREATE_DC))(other_dev, 0, &other_dc);

    /* ---- 1. ID2D1SvgGlyphStyle ---- */
    typedef HRESULT (WINAPI *csgs_t)(void *, void **);
    void *style = GARBAGE, *other_style = NULL;
    ok(((csgs_t)SLOT(dc7, DC_BASE + DC4_CREATE_SVG_GLYPH_STYLE))(dc7, NULL) == E_POINTER, "CreateSvgGlyphStyle(NULL)");
    hr = ((csgs_t)SLOT(dc7, DC_BASE + DC4_CREATE_SVG_GLYPH_STYLE))(dc7, &style);
    ok(hr == S_OK && style && style != GARBAGE, "CreateSvgGlyphStyle: %#lx", hr);
    ((csgs_t)SLOT(other_dc, DC_BASE + DC4_CREATE_SVG_GLYPH_STYLE))(other_dc, &other_style);
    if (style) {
        ok(QI(style, &IID_Res, &q) == S_OK && q, "SvgGlyphStyle -> ID2D1Resource"); if (q) REL(q);
        ok(QI(style, &IID_SvgStyle, &q) == S_OK && q, "SvgGlyphStyle -> ID2D1SvgGlyphStyle"); if (q) REL(q);
        ID2D1SolidColorBrush *br = NULL, *obr = NULL;
        D2D1_COLOR_F red = { 1, 0, 0, 1 };
        ID2D1RenderTarget_CreateSolidColorBrush(AS_RT(dc7), &red, NULL, &br);
        ID2D1RenderTarget_CreateSolidColorBrush(AS_RT(other_dc), &red, NULL, &obr);
        typedef HRESULT (WINAPI *sfill_t)(void *, ID2D1Brush *);
        typedef void (WINAPI *gfill_t)(void *, ID2D1Brush **);
        typedef HRESULT (WINAPI *sstr_t)(void *, ID2D1Brush *, FLOAT, const FLOAT *, UINT32, FLOAT);
        typedef UINT32 (WINAPI *gdc_t)(void *);
        typedef void (WINAPI *gstr_t)(void *, ID2D1Brush **, FLOAT *, FLOAT *, UINT32, FLOAT *);
        ID2D1Brush *got_b = GARBAGE;
        ((gfill_t)SLOT(style, 5))(style, &got_b);
        ok(got_b == NULL, "SvgGlyphStyle initial fill == NULL");
        ok(((sfill_t)SLOT(style, 4))(style, (ID2D1Brush *)br) == S_OK, "SvgGlyphStyle::SetFill");
        ((gfill_t)SLOT(style, 5))(style, &got_b);
        ok(got_b == (ID2D1Brush *)br, "SvgGlyphStyle::GetFill matches"); if (got_b) REL(got_b);
        ok(((sfill_t)SLOT(style, 4))(style, (ID2D1Brush *)obr) == D2DERR_WRONG_FACTORY_, "SetFill wrong factory");
        FLOAT dashes[2] = { 2.0f, 3.0f }, got_d[3] = { 9, 9, 9 };
        ok(((sstr_t)SLOT(style, 6))(style, (ID2D1Brush *)br, 2.5f, dashes, 2, 0.75f) == S_OK, "SetStroke");
        ok(((gdc_t)SLOT(style, 7))(style) == 2, "GetStrokeDashesCount == 2");
        FLOAT got_w = 0, got_off = 0;
        got_b = NULL;
        ((gstr_t)SLOT(style, 8))(style, &got_b, &got_w, got_d, 3, &got_off);
        ok(got_b == (ID2D1Brush *)br && got_w == 2.5f && got_off == 0.75f &&
           got_d[0] == 2.0f && got_d[1] == 3.0f && got_d[2] == 0.0f, "GetStroke values");
        if (got_b) REL(got_b);
        /* Overflow guard: huge dashesCount (0x40000001 * 4 wraps on 32-bit) must not crash or clobber buffer */
        got_d[0] = 42.0f;
        ((gstr_t)SLOT(style, 8))(style, NULL, NULL, got_d, 0x40000001u, NULL);
        ok(got_d[0] == 42.0f, "GetStroke overflow dashesCount safely ignored");
        ok(((sstr_t)SLOT(style, 6))(style, NULL, -1.0f, NULL, 0, 0.0f) == E_INVALIDARG, "SetStroke negative width");
        FLOAT bad_dash[1] = { -2.0f };
        ok(((sstr_t)SLOT(style, 6))(style, NULL, 1.0f, bad_dash, 1, 0.0f) == E_INVALIDARG, "SetStroke negative dash");
        ok(((sstr_t)SLOT(style, 6))(style, (ID2D1Brush *)obr, 1.0f, NULL, 0, 0.0f) == D2DERR_WRONG_FACTORY_, "SetStroke wrong factory");
        if (br) REL(br);
        if (obr) REL(obr);
    }

    /* ---- 2. ID2D1DeviceContext7 methods ---- */
    typedef UINT32 (WINAPI *gpfl_t)(void *);
    typedef void (WINAPI *dpgr_t)(void *, D2D1_POINT_2F, const DWRITE_GLYPH_RUN *, ID2D1Brush *, UINT32, UINT32);
    typedef void (WINAPI *dgrcs_t)(void *, D2D1_POINT_2F, const DWRITE_GLYPH_RUN *, const DWRITE_GLYPH_RUN_DESCRIPTION *, ID2D1Brush *, void *, UINT32, UINT32, UINT32);
    UINT32 pfl = ((gpfl_t)SLOT(dc7, DC_BASE + DC7_GET_PAINT_FEATURE_LEVEL))(dc7);
    ok(pfl == 2u, "GetPaintFeatureLevel=%u (COLR_V1)", pfl);
    ID2D1RenderTarget_BeginDraw(AS_RT(dc7));
    ((dpgr_t)SLOT(dc7, DC_BASE + DC7_DRAW_PAINT_GLYPH_RUN))(dc7, (D2D1_POINT_2F){ 0, 0 }, NULL, NULL, 0, 0);
    ok(ID2D1RenderTarget_EndDraw(AS_RT(dc7), NULL, NULL) == E_INVALIDARG, "DrawPaintGlyphRun(NULL run) -> E_INVALIDARG");
    DWRITE_GLYPH_RUN empty_run = { 0 };
    ID2D1RenderTarget_BeginDraw(AS_RT(dc7));
    ((dpgr_t)SLOT(dc7, DC_BASE + DC7_DRAW_PAINT_GLYPH_RUN))(dc7, (D2D1_POINT_2F){ 0, 0 }, &empty_run, NULL, 0, 0);
    ok(ID2D1RenderTarget_EndDraw(AS_RT(dc7), NULL, NULL) == S_OK, "DrawPaintGlyphRun(empty run, NULL brush)");
    ID2D1RenderTarget_BeginDraw(AS_RT(dc7));
    ((dgrcs_t)SLOT(dc7, DC_BASE + DC7_DRAW_GLYPH_RUN_WITH_COLOR_SUPPORT))(dc7, (D2D1_POINT_2F){ 0, 0 }, &empty_run, NULL, NULL, style, 0, 0, 2);
    ok(ID2D1RenderTarget_EndDraw(AS_RT(dc7), NULL, NULL) == E_INVALIDARG, "DrawGlyphRunWithColorSupport bad snap");
    ID2D1RenderTarget_BeginDraw(AS_RT(dc7));
    ((dgrcs_t)SLOT(dc7, DC_BASE + DC7_DRAW_GLYPH_RUN_WITH_COLOR_SUPPORT))(dc7, (D2D1_POINT_2F){ 0, 0 }, &empty_run, NULL, NULL, other_style, 0, 0, 0);
    ok(ID2D1RenderTarget_EndDraw(AS_RT(dc7), NULL, NULL) == D2DERR_WRONG_FACTORY_, "DrawGlyphRunWithColorSupport wrong-factory style");

    /* ---- 3. ID2D1GradientMesh ---- */
    GM_PATCH patch;
    memset(&patch, 0, sizeof(patch));
    for (int r = 0; r < 4; r++)
        for (int c = 0; c < 4; c++)
            patch.p[r * 4 + c] = (D2D1_POINT_2F){ (float)c * (32.0f / 3.0f), (float)r * (32.0f / 3.0f) };
    patch.c00 = (D2D1_COLOR_F){ 1, 0, 0, 1 };
    patch.c03 = (D2D1_COLOR_F){ 0, 0, 1, 1 };
    patch.c30 = (D2D1_COLOR_F){ 1, 0, 0, 1 };
    patch.c33 = (D2D1_COLOR_F){ 0, 0, 1, 1 };
    typedef HRESULT (WINAPI *cgmesh_t)(void *, const GM_PATCH *, UINT32, void **);
    typedef HRESULT (WINAPI *gmb_t)(void *, void *, D2D1_RECT_F *);
    typedef void (WINAPI *dgm_t)(void *, void *);
    void *gm = GARBAGE;
    ok(((cgmesh_t)SLOT(dc7, DC_BASE + DC2_CREATE_GRADIENT_MESH))(dc7, &patch, 1, NULL) == E_POINTER, "CreateGradientMesh(NULL out)");
    ok(((cgmesh_t)SLOT(dc7, DC_BASE + DC2_CREATE_GRADIENT_MESH))(dc7, NULL, 1, &gm) == E_INVALIDARG && !gm, "CreateGradientMesh(NULL patches)");
    ok(((cgmesh_t)SLOT(dc7, DC_BASE + DC2_CREATE_GRADIENT_MESH))(dc7, &patch, 0, &gm) == E_INVALIDARG && !gm, "CreateGradientMesh(0 count)");
    hr = ((cgmesh_t)SLOT(dc7, DC_BASE + DC2_CREATE_GRADIENT_MESH))(dc7, &patch, 1, &gm);
    ok(hr == S_OK && gm && gm != GARBAGE, "CreateGradientMesh: %#lx", hr);
    if (gm) {
        ok(QI(gm, &IID_Res, &q) == S_OK && q, "GradientMesh -> ID2D1Resource"); if (q) REL(q);
        ok(QI(gm, &IID_GradMesh, &q) == S_OK && q, "GradientMesh -> ID2D1GradientMesh"); if (q) REL(q);
        typedef UINT32 (WINAPI *gpc_t)(void *);
        typedef HRESULT (WINAPI *gp_t)(void *, UINT32, GM_PATCH *, UINT32);
        ok(((gpc_t)SLOT(gm, 4))(gm) == 1, "GradientMesh::GetPatchCount == 1");
        GM_PATCH got_p;
        memset(&got_p, 0, sizeof(got_p));
        ok(((gp_t)SLOT(gm, 5))(gm, 0, &got_p, 1) == S_OK && !memcmp(&got_p, &patch, sizeof(patch)), "GradientMesh::GetPatches");
        ok(((gp_t)SLOT(gm, 5))(gm, 1, &got_p, 1) == E_INVALIDARG, "GradientMesh::GetPatches OOB");

        D2D1_RECT_F b = {};
        ok(((gmb_t)SLOT(dc7, DC_BASE + DC2_GET_GRADIENT_MESH_BOUNDS))(dc7, gm, &b) == S_OK, "GetGradientMeshWorldBounds");
        ok(fabsf(b.left) < 0.1f && fabsf(b.top) < 0.1f && fabsf(b.right - 32.0f) < 0.1f && fabsf(b.bottom - 32.0f) < 0.1f,
           "GradientMesh bounds=(%.1f,%.1f,%.1f,%.1f)", b.left, b.top, b.right, b.bottom);
        ok(((gmb_t)SLOT(other_dc, DC_BASE + DC2_GET_GRADIENT_MESH_BOUNDS))(other_dc, gm, &b) == D2DERR_WRONG_FACTORY_,
           "GetGradientMeshWorldBounds wrong factory");

        /* Draw gradient mesh and verify left side is red-ish, right side is blue-ish */
        D2D1_COLOR_F blk = { 0, 0, 0, 1 };
        ID2D1RenderTarget_BeginDraw(AS_RT(dc7));
        ID2D1RenderTarget_Clear(AS_RT(dc7), &blk);
        ((dgm_t)SLOT(dc7, DC_BASE + DC2_DRAW_GRADIENT_MESH))(dc7, gm);
        ok(ID2D1RenderTarget_EndDraw(AS_RT(dc7), NULL, NULL) == S_OK, "DrawGradientMesh EndDraw");
        readback();
        DWORD lp = g_pix[16 * W + 2], rp = g_pix[16 * W + 29];
        ok(((lp >> 16) & 0xff) > 150 && (lp & 0xff) < 100, "GradientMesh left red px=%08lx", (unsigned long)lp);
        ok((rp & 0xff) > 150 && ((rp >> 16) & 0xff) < 100, "GradientMesh right blue px=%08lx", (unsigned long)rp);
    }

    /* ---- 4. GdiMetafile + GradientMesh in CommandList & ID2D1PrintControl ---- */
    BYTE emf[120];
    ULONG elen = build_emf(emf);
    IUnknown *es = make_stream(emf, elen);
    void *mf = NULL;
    typedef HRESULT (WINAPI *cgm_t)(void *, IUnknown *, void **);
    ok(((cgm_t)SLOT(f8, F1_CREATE_GDI_METAFILE))(f8, es, &mf) == S_OK && mf, "CreateGdiMetafile for DC");
    REL(es);

    ID2D1CommandList *cl = NULL;
    hr = ID2D1DeviceContext_CreateCommandList((ID2D1DeviceContext *)dc7, &cl);
    ok(hr == S_OK && cl, "CreateCommandList: %#lx", hr);
    if (cl && gm && mf) {
        ID2D1DeviceContext_SetTarget((ID2D1DeviceContext *)dc7, (ID2D1Image *)cl);
        ID2D1RenderTarget_BeginDraw(AS_RT(dc7));
        ID2D1RenderTarget_SetTags(AS_RT(dc7), 0x11870001ull, 0x11870002ull);
        ((dgm_t)SLOT(dc7, DC_BASE + DC2_DRAW_GRADIENT_MESH))(dc7, gm);
        D2D1_POINT_2F off = { 2, 3 };
        ID2D1DeviceContext_DrawGdiMetafile((ID2D1DeviceContext *)dc7, (ID2D1GdiMetafile *)mf, &off);
        typedef void (WINAPI *dmf1_t)(void *, void *, const D2D1_RECT_F *, const D2D1_RECT_F *);
        D2D1_RECT_F dst = { 0, 0, 10, 10 };
        ((dmf1_t)SLOT(dc7, DC_BASE + DC2_DRAW_GDI_METAFILE1))(dc7, mf, &dst, NULL);
        ok(ID2D1RenderTarget_EndDraw(AS_RT(dc7), NULL, NULL) == S_OK, "CommandList EndDraw");

        /* Test PrintControl rejects open CommandList before Close() */
        IUnknown *wic_dum = make_dummy(), *doc_dum = make_dummy();
        typedef HRESULT (WINAPI *cpc_t)(void *, IUnknown *, IUnknown *, const PRINT_PROPS *, void **);
        typedef HRESULT (WINAPI *addp_t)(void *, ID2D1CommandList *, D2D1_SIZE_F, IUnknown *, D2D1_TAG *, D2D1_TAG *);
        typedef HRESULT (WINAPI *cls_t)(void *);
        void *pc = GARBAGE;
        ok(((cpc_t)SLOT(dev7, DEV_CREATE_PRINT_CTRL))(dev7, wic_dum, doc_dum, NULL, NULL) == E_POINTER, "CreatePrintControl(NULL out)");
        ok(((cpc_t)SLOT(dev7, DEV_CREATE_PRINT_CTRL))(dev7, NULL, doc_dum, NULL, &pc) == E_INVALIDARG && !pc, "CreatePrintControl(NULL wic)");
        PRINT_PROPS pp = { 0, 300.0f, 1 };
        hr = ((cpc_t)SLOT(dev7, DEV_CREATE_PRINT_CTRL))(dev7, wic_dum, doc_dum, &pp, &pc);
        ok(hr == S_OK && pc && pc != GARBAGE, "CreatePrintControl: %#lx", hr);
        if (pc) {
            ok(QI(pc, &IID_PrintCtrl, &q) == S_OK && q, "PrintControl -> ID2D1PrintControl"); if (q) REL(q);
            ok(((addp_t)SLOT(pc, 3))(pc, cl, (D2D1_SIZE_F){ 612, 792 }, NULL, NULL, NULL) == D2DERR_WRONG_STATE_,
               "PrintControl::AddPage open CommandList -> WRONG_STATE");
            typedef HRESULT (WINAPI *cl_close_t)(void *);
            ok(((cl_close_t)SLOT(cl, 5))(cl) == S_OK, "CommandList::Close");
            ok(((addp_t)SLOT(pc, 3))(pc, NULL, (D2D1_SIZE_F){ 612, 792 }, NULL, NULL, NULL) == E_INVALIDARG, "AddPage(NULL)");
            ok(((addp_t)SLOT(pc, 3))(pc, cl, (D2D1_SIZE_F){ 0, 792 }, NULL, NULL, NULL) == E_INVALIDARG, "AddPage(zero width)");
            D2D1_TAG t1 = 0, t2 = 0;
            ok(((addp_t)SLOT(pc, 3))(pc, cl, (D2D1_SIZE_F){ 612, 792 }, NULL, &t1, &t2) == S_OK &&
               t1 == 0x11870001ull && t2 == 0x11870002ull, "PrintControl::AddPage tags=(%llx,%llx)", (unsigned long long)t1, (unsigned long long)t2);
            ok(((cls_t)SLOT(pc, 4))(pc) == S_OK, "PrintControl::Close");
            ok(((cls_t)SLOT(pc, 4))(pc) == D2DERR_PRINT_JOB_CLOSED_, "PrintControl::Close twice -> PRINT_JOB_CLOSED");
            ok(((addp_t)SLOT(pc, 3))(pc, cl, (D2D1_SIZE_F){ 612, 792 }, NULL, NULL, NULL) == D2DERR_PRINT_JOB_CLOSED_,
               "PrintControl::AddPage after Close -> PRINT_JOB_CLOSED");
            REL(pc);
        }
        REL(doc_dum); REL(wic_dum);

        /* Stream CommandList into CommandSink2 to verify GradientMesh + GdiMetafile ops */
        TestCmdSink2 *cs2 = (TestCmdSink2 *)calloc(1, sizeof(*cs2));
        cs2->lpVtbl = cs_vtbl; cs2->refs = 1;
        typedef HRESULT (WINAPI *cl_stream2_t)(void *, void *);
        ok(((cl_stream2_t)SLOT(cl, 4))(cl, cs2) == S_OK, "CommandList::Stream");
        ok(cs2->saw_gm == 1 && cs2->saw_mf == 1 && cs2->saw_mf1 == 1,
           "CommandSink2 saw gm=%d mf=%d mf1=%d", cs2->saw_gm, cs2->saw_mf, cs2->saw_mf1);
        REL(cs2);
        ID2D1DeviceContext_SetTarget((ID2D1DeviceContext *)dc7, (ID2D1Image *)target);
        REL(cl);

        /* Bad-pointer offset/dst on DrawGdiMetafile/DrawGdiMetafile1 must fail cleanly without faulting under RTL */
        ID2D1RenderTarget_BeginDraw(AS_RT(dc7));
        ID2D1DeviceContext_DrawGdiMetafile((ID2D1DeviceContext *)dc7, (ID2D1GdiMetafile *)mf, (const D2D1_POINT_2F *)(ULONG_PTR)1);
        ok(ID2D1RenderTarget_EndDraw(AS_RT(dc7), NULL, NULL) == E_INVALIDARG, "DrawGdiMetafile(bad offset) -> E_INVALIDARG");
        ID2D1RenderTarget_BeginDraw(AS_RT(dc7));
        typedef void (WINAPI *dmf1_bad_t)(void *, void *, const D2D1_RECT_F *, const D2D1_RECT_F *);
        ((dmf1_bad_t)SLOT(dc7, DC_BASE + DC2_DRAW_GDI_METAFILE1))(dc7, mf, (const D2D1_RECT_F *)(ULONG_PTR)1, NULL);
        ok(ID2D1RenderTarget_EndDraw(AS_RT(dc7), NULL, NULL) == E_INVALIDARG, "DrawGdiMetafile1(bad dst) -> E_INVALIDARG");
    }

    /* ---- 5. Custom Effect Authoring: DrawTransform + AnalysisTransform + ComputeTransform + SourceTransform ---- */
    static const WCHAR xml_1in[] =
        L"<?xml version='1.0'?><Effect>"
        L"<Property name='DisplayName' type='string' value='TestFx'/>"
        L"<Property name='Author' type='string' value='Titania'/>"
        L"<Property name='Category' type='string' value='Test'/>"
        L"<Property name='Description' type='string' value='Test'/>"
        L"<Inputs><Input name='Source'/></Inputs></Effect>";
    static const WCHAR xml_0in[] =
        L"<?xml version='1.0'?><Effect>"
        L"<Property name='DisplayName' type='string' value='SrcFx'/>"
        L"<Property name='Author' type='string' value='Titania'/>"
        L"<Property name='Category' type='string' value='Test'/>"
        L"<Property name='Description' type='string' value='Test'/>"
        L"<Inputs></Inputs></Effect>";

    typedef HRESULT (WINAPI *reg_t)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *);
    typedef HRESULT (WINAPI *unreg_t)(void *, const GUID *);
    ok(((reg_t)SLOT(f8, 23))(f8, &CLSID_DrawFx, xml_1in, NULL, 0, (void *)create_draw_fx) == S_OK, "Register DrawFx");
    ok(((reg_t)SLOT(f8, 23))(f8, &CLSID_CompFx, xml_1in, NULL, 0, (void *)create_comp_fx) == S_OK, "Register CompFx");
    ok(((reg_t)SLOT(f8, 23))(f8, &CLSID_SrcFx,  xml_0in, NULL, 0, (void *)create_src_fx)  == S_OK, "Register SrcFx");

    ID2D1Effect *fx_draw = NULL, *fx_comp = NULL, *fx_src = NULL;
    ok(ID2D1DeviceContext_CreateEffect((ID2D1DeviceContext *)dc7, &CLSID_DrawFx, &fx_draw) == S_OK && fx_draw, "CreateEffect DrawFx");
    ok(ID2D1DeviceContext_CreateEffect((ID2D1DeviceContext *)dc7, &CLSID_CompFx, &fx_comp) == S_OK && fx_comp, "CreateEffect CompFx");
    ok(ID2D1DeviceContext_CreateEffect((ID2D1DeviceContext *)dc7, &CLSID_SrcFx,  &fx_src)  == S_OK && fx_src,  "CreateEffect SrcFx");

    if (fx_draw && fx_comp && fx_src) {
        ID2D1Bitmap1 *in_bmp = NULL;
        D2D1_BITMAP_PROPERTIES1 ibp = { { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, 0, NULL };
        D2D1_SIZE_U sz16 = { 16, 16 };
        ok(((ID2D1DeviceContext *)dc7)->lpVtbl->CreateBitmap((ID2D1DeviceContext *)dc7, sz16, NULL, 0, &ibp, &in_bmp) == S_OK && in_bmp, "CreateBitmap 16x16 input");
        typedef void (WINAPI *fx_setin_t)(void *, UINT32, ID2D1Image *, BOOL);
        if (in_bmp) {
            ((fx_setin_t)SLOT(fx_draw, 14))(fx_draw, 0, (ID2D1Image *)in_bmp, FALSE);
            ((fx_setin_t)SLOT(fx_comp, 14))(fx_comp, 0, (ID2D1Image *)in_bmp, FALSE);
        }
        ID2D1Image *out_d = NULL, *out_c = NULL, *out_s = NULL;
        typedef void (WINAPI *fx_getout_t)(void *, ID2D1Image **);
        ((fx_getout_t)SLOT(fx_draw, 18))(fx_draw, &out_d);
        ((fx_getout_t)SLOT(fx_comp, 18))(fx_comp, &out_c);
        ((fx_getout_t)SLOT(fx_src,  18))(fx_src,  &out_s);

        D2D1_RECT_F lb = {};
        ok(ID2D1DeviceContext_GetImageLocalBounds((ID2D1DeviceContext *)dc7, out_d, &lb) == S_OK && lb.right == 16.0f && lb.bottom == 16.0f,
           "DrawFx local bounds=(%.1f,%.1f,%.1f,%.1f)", lb.left, lb.top, lb.right, lb.bottom);
        D2D1_RECT_F inv = { 1, 2, 5, 6 };
        ok(ID2D1DeviceContext_InvalidateEffectInputRectangle((ID2D1DeviceContext *)dc7, fx_draw, 0, &inv) == S_OK, "InvalidateEffectInputRectangle");
        D2D1_EFFECT_INPUT_DESCRIPTION eid = { fx_draw, 0, { 0, 0, 16, 16 } };
        D2D1_RECT_F req = {};
        ok(ID2D1DeviceContext_GetEffectRequiredInputRectangles((ID2D1DeviceContext *)dc7, fx_draw, &inv, &eid, &req, 1) == S_OK && req.right == 5.0f,
           "GetEffectRequiredInputRectangles");

        D2D1_COLOR_F blk = { 0, 0, 0, 1 };
        ID2D1RenderTarget_BeginDraw(AS_RT(dc7));
        ID2D1RenderTarget_Clear(AS_RT(dc7), &blk);
        ID2D1DeviceContext_DrawImage((ID2D1DeviceContext *)dc7, out_d, NULL, NULL, 0, 0);
        ID2D1DeviceContext_DrawImage((ID2D1DeviceContext *)dc7, out_c, NULL, NULL, 0, 0);
        ID2D1DeviceContext_DrawImage((ID2D1DeviceContext *)dc7, out_s, NULL, NULL, 0, 0);
        ok(ID2D1RenderTarget_EndDraw(AS_RT(dc7), NULL, NULL) == S_OK, "CustomEffects DrawImage EndDraw");
        readback();
        ok(g_pix[4 * W + 4] == 0xff00ff00u, "SourceTransform::Draw green pixel=%08lx", (unsigned long)g_pix[4 * W + 4]);
        ok(g_pix[12 * W + 12] == 0xff000000u, "outside SourceTransform black pixel=%08lx", (unsigned long)g_pix[12 * W + 12]);

        ok(g_fx_hits.draw_set_info == 1 && g_fx_hits.draw_map_in >= 1 && g_fx_hits.draw_map_out >= 1 &&
           g_fx_hits.draw_map_inv == 1 && g_fx_hits.draw_analysis == 1,
           "DrawTransform/Analysis hits: set=%d in=%d out=%d inv=%d an=%d",
           g_fx_hits.draw_set_info, g_fx_hits.draw_map_in, g_fx_hits.draw_map_out, g_fx_hits.draw_map_inv, g_fx_hits.draw_analysis);
        ok(g_fx_hits.comp_set_info == 1 && g_fx_hits.comp_threadgroups == 1,
           "ComputeTransform hits: set=%d tg=%d", g_fx_hits.comp_set_info, g_fx_hits.comp_threadgroups);
        ok(g_fx_hits.src_set_info == 1 && g_fx_hits.src_draw == 1,
           "SourceTransform hits: set=%d draw=%d", g_fx_hits.src_set_info, g_fx_hits.src_draw);

        /* Cyclic custom effect graph must return D2DERR_CYCLIC_GRAPH cleanly instead of recursing forever */
        ((fx_setin_t)SLOT(fx_draw, 14))(fx_draw, 0, out_d, FALSE);
        ok(ID2D1DeviceContext_GetImageLocalBounds((ID2D1DeviceContext *)dc7, out_d, &lb) == D2DERR_CYCLIC_GRAPH_,
           "Cyclic custom effect GetImageLocalBounds -> D2DERR_CYCLIC_GRAPH");
        ID2D1RenderTarget_BeginDraw(AS_RT(dc7));
        ID2D1DeviceContext_DrawImage((ID2D1DeviceContext *)dc7, out_d, NULL, NULL, 0, 0);
        ok(ID2D1RenderTarget_EndDraw(AS_RT(dc7), NULL, NULL) == D2DERR_CYCLIC_GRAPH_,
           "Cyclic custom effect DrawImage -> D2DERR_CYCLIC_GRAPH");
        ((fx_setin_t)SLOT(fx_draw, 14))(fx_draw, 0, NULL, FALSE);

        REL(out_d); REL(out_c); REL(out_s);
        if (in_bmp) REL(in_bmp);
    }
    if (fx_draw) REL(fx_draw);
    if (fx_comp) REL(fx_comp);
    if (fx_src)  REL(fx_src);
    ok(((unreg_t)SLOT(f8, 24))(f8, &CLSID_DrawFx) == S_OK, "Unregister DrawFx");
    ok(((unreg_t)SLOT(f8, 24))(f8, &CLSID_CompFx) == S_OK, "Unregister CompFx");
    ok(((unreg_t)SLOT(f8, 24))(f8, &CLSID_SrcFx)  == S_OK, "Unregister SrcFx");

    if (mf) REL(mf);
    if (gm) REL(gm);
    if (style) REL(style);
    if (other_style) REL(other_style);
    if (other_dc) REL(other_dc);
    if (other_dev) REL(other_dev);
    if (target) REL(target);
    ULONG rc_dc = REL(dc7), rc_dev = REL(dev7), rc_fother = REL(f8_other), rc_f8 = REL(f8);
    ok(rc_dc == 0, "DC7 released cleanly (rc=%lu)", rc_dc);
    ok(rc_dev == 0, "Dev7 released cleanly (rc=%lu)", rc_dev);
    ok(rc_fother == 0, "F8 other released cleanly (rc=%lu)", rc_fother);
    ok(rc_f8 == 0, "F8 released cleanly (rc=%lu)", rc_f8);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    test_factory8_and_metafile_nogpu();
    if (argc < 2 || strcmp(argv[1], "nogpu")) {
        D3D_FEATURE_LEVEL fl;
        PFN_D3D11_CREATE_DEVICE create = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(LoadLibraryA("d3d11.dll"), "D3D11CreateDevice");
        HRESULT hr = !create ? E_FAIL : create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &g_d3d, &fl, &g_d3dctx);
        ok(hr == S_OK, "D3D11CreateDevice: %#lx", hr);
        if (SUCCEEDED(hr)) {
            ID3D11Device_QueryInterface(g_d3d, &IID_IDXGIDevice, (void **)&g_dxgi);
            D3D11_TEXTURE2D_DESC d = { W, W, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT,
                                       D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, 0 };
            ID3D11Device_CreateTexture2D(g_d3d, &d, NULL, &g_tex);
            d.Usage = D3D11_USAGE_STAGING; d.BindFlags = 0; d.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
            ID3D11Device_CreateTexture2D(g_d3d, &d, NULL, &g_staging);
            test_gpu();
            if (g_tex) ID3D11Texture2D_Release(g_tex);
            if (g_staging) ID3D11Texture2D_Release(g_staging);
            if (g_dxgi) IDXGIDevice_Release(g_dxgi);
            ID3D11DeviceContext_Release(g_d3dctx);
            ID3D11Device_Release(g_d3d);
        }
    }
    printf("%d checks, %d failures\n%s\n", checks, failures, failures ? "WAVE_1187_D2D1_COMPLETE_100 FAIL" : "WAVE_1187_D2D1_COMPLETE_100 OK");
    return failures ? 1 : 0;
}
