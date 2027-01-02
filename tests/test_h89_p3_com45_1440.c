/*
 * Regression test for Bug Hunt 89 P3 COM45 (H84-AV-12 Wave 45 Final D2D1 COM Fault-Safety Sweep):
 *  1. src/d2d1_geom.cpp: StrokeStyle, Rect/RoundedRect/Ellipse/Group/Transformed/PathGeometry
 *     fault-safe out-param clear/publish, GetFactory/GetDashes/GetSourceGeometries/GetSourceGeometry/
 *     GetTransform/GetBounds/GetWidenedBounds/StrokeContainsPoint/FillContainsPoint/CompareWithGeometry/
 *     ComputeArea/ComputeLength/ComputePointAtLength (multi-out non-clobber)/GetSegmentCount/
 *     GetFigureCount/ComputePointAndSegmentAtLength (no clobber on WRONG_STATE), zero refcount leaks,
 *     and x64 XMM6-15 preservation.
 *  2. src/d2d1_svg.cpp: AttrT/Elem/Doc QI single-snapshot & fault-safety, GetFactory/Clone/
 *     CreatePathGeometry/CreatePaint/CreateStrokeDashArray/CreatePointCollection/CreatePathData/
 *     CreateChild/FindElementById/Deserialize/GetAttributeObj/GetAttributePod fault-safe clear/publish,
 *     and GetSpecifiedAttributeName* non-clobber of inherited when primary out fails.
 *  3. src/d2d1_list.cpp: CommandList::glyphs fault-safe single-snapshot read of guest DWRITE_GLYPH_RUN,
 *     list_bounds fault-safe out write, PushLayer zeroed padding, and Stream replay.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <wincodec.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } else { \
        g_fail++; fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); fprintf(stderr, "\n"); \
    } \
} while (0)
#define SLOT(o, i) ((*(void ***)(o))[i])

static const GUID kIID_ID2D1Factory1 =
    { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID kIID_ID2D1StrokeStyle1 =
    { 0x10a72a66, 0xe91c, 0x43f4, { 0x99, 0x3f, 0xdd, 0xf4, 0xb8, 0x2b, 0x0b, 0x4a } };
static const GUID kIID_ID2D1PathGeometry1 =
    { 0x62baa2d2, 0xab54, 0x41b7, { 0xb8, 0x72, 0x78, 0x7e, 0x01, 0x06, 0xa4, 0x21 } };
static const GUID kIID_ID2D1DeviceContext =
    { 0xe8f7fe7a, 0x191c, 0x466d, { 0xad, 0x95, 0x97, 0x56, 0x78, 0xbd, 0xa9, 0x98 } };
static const GUID kIID_ID2D1DeviceContext5 =
    { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
static const GUID kIID_ID2D1SvgAttribute =
    { 0xc9cdb0dd, 0xf8c9, 0x4e70, { 0xb7, 0xc2, 0x30, 0x1c, 0x80, 0x29, 0x2c, 0x5e } };
static const GUID kIID_ID2D1SvgPaint =
    { 0xd59bab0a, 0x68a2, 0x455b, { 0xa5, 0xdc, 0x9e, 0xb2, 0x85, 0x4e, 0x24, 0x90 } };
static const GUID kIID_ID2D1SvgElement =
    { 0xac7b67a6, 0x183e, 0x49c1, { 0xa8, 0x23, 0x0e, 0xbe, 0x40, 0xb0, 0xdb, 0x29 } };
static const GUID kIID_ID2D1SvgDocument =
    { 0x86b88e4d, 0xafa4, 0x4d7b, { 0x88, 0xe4, 0x68, 0xa5, 0x1c, 0x4a, 0x0a, 0xec } };
static const GUID kIID_UnknownBogus =
    { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
static const GUID kCLSID_WICImagingFactory =
    { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID kIID_IWICImagingFactory =
    { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
static const GUID kGUID_WICPixelFormat32bppPBGRA =
    { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x10 } };

static ULONG refcount_of(void *u)
{
    IUnknown_AddRef((IUnknown *)u);
    return IUnknown_Release((IUnknown *)u);
}

#if defined(__x86_64__)
typedef struct { uint64_t lo, hi; } XmmVal;
static void xmm_load_pattern(const XmmVal p[10])
{
    __asm__ volatile(
        "movdqu   0(%0), %%xmm6\n\t"
        "movdqu  16(%0), %%xmm7\n\t"
        "movdqu  32(%0), %%xmm8\n\t"
        "movdqu  48(%0), %%xmm9\n\t"
        "movdqu  64(%0), %%xmm10\n\t"
        "movdqu  80(%0), %%xmm11\n\t"
        "movdqu  96(%0), %%xmm12\n\t"
        "movdqu 112(%0), %%xmm13\n\t"
        "movdqu 128(%0), %%xmm14\n\t"
        "movdqu 144(%0), %%xmm15\n\t"
        : : "r"(p) : "memory",
        "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15");
}
static void xmm_save_pattern(XmmVal p[10])
{
    __asm__ volatile(
        "movdqu %%xmm6,    0(%0)\n\t"
        "movdqu %%xmm7,   16(%0)\n\t"
        "movdqu %%xmm8,   32(%0)\n\t"
        "movdqu %%xmm9,   48(%0)\n\t"
        "movdqu %%xmm10,  64(%0)\n\t"
        "movdqu %%xmm11,  80(%0)\n\t"
        "movdqu %%xmm12,  96(%0)\n\t"
        "movdqu %%xmm13, 112(%0)\n\t"
        "movdqu %%xmm14, 128(%0)\n\t"
        "movdqu %%xmm15, 144(%0)\n\t"
        : : "r"(p) : "memory");
}
static int xmm_equal(const XmmVal a[10], const XmmVal b[10])
{
    return memcmp(a, b, 10 * sizeof(XmmVal)) == 0;
}
#endif

static void check_qi_fault_safety(void *obj, const GUID *valid_iid, const char *label)
{
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    qi_t fn_qi = (qi_t)SLOT(obj, 0);
    ULONG r0 = refcount_of(obj);
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(guard && ro, "%s: VirtualAlloc", label);
    if (!guard || !ro) return;

    CHECK(fn_qi(obj, valid_iid, NULL) == E_POINTER, "%s: QI(NULL out)", label);
    CHECK(fn_qi(obj, valid_iid, (void **)ro) == E_POINTER, "%s: QI(RO out)", label);
    CHECK(fn_qi(obj, valid_iid, (void **)guard) == E_POINTER, "%s: QI(NOACCESS out)", label);

    void *p = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(fn_qi(obj, NULL, &p) == E_POINTER && p == NULL, "%s: QI(NULL iid) clears out", label);
    p = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(fn_qi(obj, (const GUID *)guard, &p) == E_POINTER && p == NULL, "%s: QI(NOACCESS iid) clears out", label);
    p = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(fn_qi(obj, &kIID_UnknownBogus, &p) == E_NOINTERFACE && p == NULL, "%s: QI(bogus iid) clears out", label);
    CHECK(refcount_of(obj) == r0, "%s: QI failure refcount leak (%lu vs %lu)", label,
          (unsigned long)refcount_of(obj), (unsigned long)r0);

    p = NULL;
    CHECK(fn_qi(obj, valid_iid, &p) == S_OK && p != NULL, "%s: QI(valid)", label);
    if (p) IUnknown_Release((IUnknown *)p);
    CHECK(refcount_of(obj) == r0, "%s: QI happy refcount match", label);

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(guard, 0, MEM_RELEASE);
}

/* =========================================================================
 * 1. d2d1_geom.cpp
 * ========================================================================= */
typedef struct {
    D2D1_POINT_2F point;
    D2D1_POINT_2F unitTangentVector;
    UINT32 endSegment;
    UINT32 endFigure;
    FLOAT lengthToEndSegment;
} MY_POINT_DESC;

static void test_d2d1_geom(ID2D1Factory1 *fac, BYTE *noacc, BYTE *ro, BYTE *rw_then_noacc)
{
    ID2D1Factory *f0 = (ID2D1Factory *)fac;
    ULONG fac_refs = refcount_of(fac);

    /* StrokeStyle1 */
    D2D1_STROKE_STYLE_PROPERTIES1 sp1;
    memset(&sp1, 0, sizeof sp1);
    sp1.startCap = D2D1_CAP_STYLE_FLAT;
    sp1.endCap = D2D1_CAP_STYLE_FLAT;
    sp1.dashCap = D2D1_CAP_STYLE_FLAT;
    sp1.lineJoin = D2D1_LINE_JOIN_MITER;
    sp1.miterLimit = 10.0f;
    sp1.dashStyle = D2D1_DASH_STYLE_CUSTOM;
    FLOAT dashes[2] = { 3.0f, 1.5f };

    typedef HRESULT (WINAPI *create_ss1_t)(ID2D1Factory1 *, const D2D1_STROKE_STYLE_PROPERTIES1 *, const FLOAT *, UINT32, void **);
    create_ss1_t fnCreateSS1 = (create_ss1_t)SLOT(fac, 18); /* ID2D1Factory1::CreateStrokeStyle1 */
    CHECK(fnCreateSS1(fac, &sp1, dashes, 2, NULL) == E_POINTER, "CreateStrokeStyle1(NULL out)");
    CHECK(fnCreateSS1(fac, &sp1, dashes, 2, (void **)ro) == E_POINTER, "CreateStrokeStyle1(RO out)");
    CHECK(fnCreateSS1(fac, &sp1, dashes, 2, (void **)noacc) == E_POINTER, "CreateStrokeStyle1(NOACCESS out)");
    void *ss_out = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(fnCreateSS1(fac, &sp1, (const FLOAT *)noacc, 2, &ss_out) == E_INVALIDARG && ss_out == NULL,
          "CreateStrokeStyle1(bad dashes) clears out");

    ID2D1StrokeStyle *ss = NULL;
    CHECK(fnCreateSS1(fac, &sp1, dashes, 2, (void **)&ss) == S_OK && ss != NULL, "CreateStrokeStyle1(valid)");
    if (ss) {
        check_qi_fault_safety(ss, &kIID_ID2D1StrokeStyle1, "StrokeStyle1");
        ULONG fr = refcount_of(fac);
        ID2D1Resource_GetFactory((ID2D1Resource *)ss, NULL);
        ID2D1Resource_GetFactory((ID2D1Resource *)ss, (ID2D1Factory **)ro);
        ID2D1Resource_GetFactory((ID2D1Resource *)ss, (ID2D1Factory **)noacc);
        CHECK(refcount_of(fac) == fr, "StrokeStyle::GetFactory(bad) no ref leak");
        ID2D1Factory *gf = NULL;
        ID2D1Resource_GetFactory((ID2D1Resource *)ss, &gf);
        CHECK(gf != NULL, "StrokeStyle::GetFactory(valid)");
        if (gf) IUnknown_Release((IUnknown *)gf);
        CHECK(refcount_of(fac) == fr, "StrokeStyle::GetFactory(valid) ref balanced");

        ID2D1StrokeStyle_GetDashes(ss, NULL, 2);
        ID2D1StrokeStyle_GetDashes(ss, (FLOAT *)ro, 2);
        ID2D1StrokeStyle_GetDashes(ss, (FLOAT *)noacc, 2);
        ID2D1StrokeStyle_GetDashes(ss, (FLOAT *)(rw_then_noacc - 4), 2);
        FLOAT d_out[4] = { -1.f, -1.f, -1.f, -1.f };
        ID2D1StrokeStyle_GetDashes(ss, d_out, 4);
        CHECK(d_out[0] == 3.0f && d_out[1] == 1.5f && d_out[2] == 0.0f && d_out[3] == 0.0f,
              "StrokeStyle::GetDashes happy + zero tail");
    }

    /* RectangleGeometry */
    D2D1_RECT_F rc = { 10.f, 20.f, 110.f, 70.f };
    CHECK(ID2D1Factory_CreateRectangleGeometry(f0, &rc, NULL) == E_POINTER, "CreateRectGeom(NULL out)");
    CHECK(ID2D1Factory_CreateRectangleGeometry(f0, &rc, (ID2D1RectangleGeometry **)ro) == E_POINTER, "CreateRectGeom(RO out)");
    ID2D1RectangleGeometry *rg = (ID2D1RectangleGeometry *)(uintptr_t)0xdeadbeefu;
    CHECK(ID2D1Factory_CreateRectangleGeometry(f0, (const D2D1_RECT_F *)noacc, &rg) == E_INVALIDARG && rg == NULL,
          "CreateRectGeom(bad in) clears out");
    CHECK(ID2D1Factory_CreateRectangleGeometry(f0, &rc, &rg) == S_OK && rg != NULL, "CreateRectGeom(valid)");
    if (rg) {
        ULONG fr = refcount_of(fac);
        ID2D1Resource_GetFactory((ID2D1Resource *)rg, NULL);
        ID2D1Resource_GetFactory((ID2D1Resource *)rg, (ID2D1Factory **)ro);
        ID2D1Resource_GetFactory((ID2D1Resource *)rg, (ID2D1Factory **)noacc);
        CHECK(refcount_of(fac) == fr, "RectGeom::GetFactory(bad) no ref leak");

        /* GetBounds, GetWidenedBounds, StrokeContainsPoint, FillContainsPoint, CompareWithGeometry, ComputeArea, ComputeLength */
        CHECK(ID2D1Geometry_GetBounds((ID2D1Geometry *)rg, NULL, (D2D1_RECT_F *)ro) == E_INVALIDARG, "GetBounds(RO)");
        CHECK(ID2D1Geometry_GetBounds((ID2D1Geometry *)rg, NULL, (D2D1_RECT_F *)noacc) == E_INVALIDARG, "GetBounds(NOACCESS)");
        CHECK(ID2D1Geometry_GetBounds((ID2D1Geometry *)rg, NULL, (D2D1_RECT_F *)(rw_then_noacc - 8)) == E_INVALIDARG, "GetBounds(straddle)");
        D2D1_RECT_F b = { 0 };
        CHECK(ID2D1Geometry_GetBounds((ID2D1Geometry *)rg, NULL, &b) == S_OK && b.left == 10.f && b.right == 110.f, "GetBounds(valid)");

        CHECK(ID2D1Geometry_GetWidenedBounds((ID2D1Geometry *)rg, 4.f, ss, NULL, 0.25f, (D2D1_RECT_F *)ro) == E_INVALIDARG, "GetWidenedBounds(RO)");
        CHECK(ID2D1Geometry_GetWidenedBounds((ID2D1Geometry *)rg, 4.f, ss, NULL, 0.25f, &b) == S_OK && b.left <= 9.f, "GetWidenedBounds(valid)");

        D2D1_POINT_2F pt_edge = { 10.f, 40.f }, pt_in = { 50.f, 40.f };
        CHECK(ID2D1Geometry_StrokeContainsPoint((ID2D1Geometry *)rg, pt_edge, 4.f, NULL, NULL, 0.25f, (BOOL *)ro) == E_INVALIDARG,
              "StrokeContainsPoint(RO)");
        CHECK(ID2D1Geometry_StrokeContainsPoint((ID2D1Geometry *)rg, pt_edge, 4.f, NULL, NULL, 0.25f, (BOOL *)noacc) == E_INVALIDARG,
              "StrokeContainsPoint(NOACCESS)");
        BOOL hit = FALSE;
        CHECK(ID2D1Geometry_StrokeContainsPoint((ID2D1Geometry *)rg, pt_edge, 4.f, NULL, NULL, 0.25f, &hit) == S_OK && hit == TRUE,
              "StrokeContainsPoint(valid)");

        CHECK(ID2D1Geometry_FillContainsPoint((ID2D1Geometry *)rg, pt_in, NULL, 0.25f, (BOOL *)ro) == E_INVALIDARG,
              "FillContainsPoint(RO)");
        hit = FALSE;
        CHECK(ID2D1Geometry_FillContainsPoint((ID2D1Geometry *)rg, pt_in, NULL, 0.25f, &hit) == S_OK && hit == TRUE,
              "FillContainsPoint(valid)");

        CHECK(ID2D1Geometry_CompareWithGeometry((ID2D1Geometry *)rg, (ID2D1Geometry *)rg, NULL, 0.25f, (D2D1_GEOMETRY_RELATION *)ro) == E_INVALIDARG,
              "CompareWithGeometry(RO)");
        D2D1_GEOMETRY_RELATION rel = D2D1_GEOMETRY_RELATION_UNKNOWN;
        CHECK(ID2D1Geometry_CompareWithGeometry((ID2D1Geometry *)rg, (ID2D1Geometry *)rg, NULL, 0.25f, &rel) == S_OK &&
              rel != D2D1_GEOMETRY_RELATION_UNKNOWN, "CompareWithGeometry(valid)");

        CHECK(ID2D1Geometry_ComputeArea((ID2D1Geometry *)rg, NULL, 0.25f, (FLOAT *)ro) == E_INVALIDARG, "ComputeArea(RO)");
        FLOAT area = 0.f;
        CHECK(ID2D1Geometry_ComputeArea((ID2D1Geometry *)rg, NULL, 0.25f, &area) == S_OK && fabsf(area - 5000.f) < 1.f,
              "ComputeArea(valid) area=%g", area);

        CHECK(ID2D1Geometry_ComputeLength((ID2D1Geometry *)rg, NULL, 0.25f, (FLOAT *)ro) == E_INVALIDARG, "ComputeLength(RO)");
        FLOAT len = 0.f;
        CHECK(ID2D1Geometry_ComputeLength((ID2D1Geometry *)rg, NULL, 0.25f, &len) == S_OK && fabsf(len - 300.f) < 1.f,
              "ComputeLength(valid) len=%g", len);

        /* ComputePointAtLength: multi-out non-clobber! */
        D2D1_POINT_2F p_sent = { 777.f, 888.f }, t_sent = { 333.f, 444.f };
        CHECK(ID2D1Geometry_ComputePointAtLength((ID2D1Geometry *)rg, 50.f, NULL, 0.25f, &p_sent, (D2D1_POINT_2F *)ro) == E_INVALIDARG &&
              p_sent.x == 777.f && p_sent.y == 888.f,
              "ComputePointAtLength(valid pt, RO tan) non-clobber");
        CHECK(ID2D1Geometry_ComputePointAtLength((ID2D1Geometry *)rg, 50.f, NULL, 0.25f, (D2D1_POINT_2F *)noacc, &t_sent) == E_INVALIDARG &&
              t_sent.x == 333.f && t_sent.y == 444.f,
              "ComputePointAtLength(NOACCESS pt, valid tan) non-clobber");
        CHECK(ID2D1Geometry_ComputePointAtLength((ID2D1Geometry *)rg, 50.f, NULL, 0.25f, &p_sent, &t_sent) == S_OK &&
              fabsf(p_sent.x - 60.f) < 0.5f && fabsf(p_sent.y - 20.f) < 0.5f && fabsf(t_sent.x - 1.f) < 0.1f,
              "ComputePointAtLength(valid) pt=(%g,%g) tan=(%g,%g)", p_sent.x, p_sent.y, t_sent.x, t_sent.y);
    }

    /* GroupGeometry: GetSourceGeometries fault-safety + zero refcount leak */
    ID2D1Geometry *srcs[1] = { (ID2D1Geometry *)rg };
    ID2D1GeometryGroup *grp = NULL;
    CHECK(ID2D1Factory_CreateGeometryGroup(f0, D2D1_FILL_MODE_ALTERNATE, srcs, 1, (ID2D1GeometryGroup **)ro) == E_POINTER,
          "CreateGeometryGroup(RO out)");
    CHECK(ID2D1Factory_CreateGeometryGroup(f0, D2D1_FILL_MODE_ALTERNATE, srcs, 1, &grp) == S_OK && grp != NULL,
          "CreateGeometryGroup(valid)");
    if (grp && rg) {
        ULONG r_before = refcount_of(rg);
        ID2D1GeometryGroup_GetSourceGeometries(grp, NULL, 1);
        ID2D1GeometryGroup_GetSourceGeometries(grp, (ID2D1Geometry **)ro, 1);
        ID2D1GeometryGroup_GetSourceGeometries(grp, (ID2D1Geometry **)noacc, 1);
        ID2D1GeometryGroup_GetSourceGeometries(grp, (ID2D1Geometry **)(rw_then_noacc - sizeof(void *)), 2);
        CHECK(refcount_of(rg) == r_before, "GetSourceGeometries(bad/straddle) no ref leak (%lu vs %lu)",
              (unsigned long)refcount_of(rg), (unsigned long)r_before);

        ID2D1Geometry *got[2] = { (ID2D1Geometry *)(uintptr_t)0x1, (ID2D1Geometry *)(uintptr_t)0x2 };
        ID2D1GeometryGroup_GetSourceGeometries(grp, got, 2);
        CHECK(got[0] == (ID2D1Geometry *)rg && got[1] == NULL, "GetSourceGeometries(valid + pad NULL)");
        if (got[0]) IUnknown_Release((IUnknown *)got[0]);
        CHECK(refcount_of(rg) == r_before, "GetSourceGeometries(valid) ref balanced");
    }

    /* TransformedGeometry: GetSourceGeometry + GetTransform */
    D2D1_MATRIX_3X2_F xf = { 2.f, 0.f, 0.f, 3.f, 5.f, 6.f };
    ID2D1TransformedGeometry *xg = NULL;
    CHECK(ID2D1Factory_CreateTransformedGeometry(f0, (ID2D1Geometry *)rg, &xf, (ID2D1TransformedGeometry **)ro) == E_POINTER,
          "CreateTransformedGeometry(RO out)");
    CHECK(ID2D1Factory_CreateTransformedGeometry(f0, (ID2D1Geometry *)rg, &xf, &xg) == S_OK && xg != NULL,
          "CreateTransformedGeometry(valid)");
    if (xg && rg) {
        ULONG r_before = refcount_of(rg);
        ID2D1TransformedGeometry_GetSourceGeometry(xg, NULL);
        ID2D1TransformedGeometry_GetSourceGeometry(xg, (ID2D1Geometry **)ro);
        ID2D1TransformedGeometry_GetSourceGeometry(xg, (ID2D1Geometry **)noacc);
        CHECK(refcount_of(rg) == r_before, "Xform::GetSourceGeometry(bad) no ref leak");
        ID2D1Geometry *src_out = NULL;
        ID2D1TransformedGeometry_GetSourceGeometry(xg, &src_out);
        CHECK(src_out == (ID2D1Geometry *)rg, "Xform::GetSourceGeometry(valid)");
        if (src_out) IUnknown_Release((IUnknown *)src_out);
        CHECK(refcount_of(rg) == r_before, "Xform::GetSourceGeometry(valid) ref balanced");

        ID2D1TransformedGeometry_GetTransform(xg, NULL);
        ID2D1TransformedGeometry_GetTransform(xg, (D2D1_MATRIX_3X2_F *)ro);
        ID2D1TransformedGeometry_GetTransform(xg, (D2D1_MATRIX_3X2_F *)noacc);
        D2D1_MATRIX_3X2_F xf_out = { 0 };
        ID2D1TransformedGeometry_GetTransform(xg, &xf_out);
        CHECK(xf_out._11 == 2.f && xf_out._22 == 3.f && xf_out._31 == 5.f && xf_out._32 == 6.f,
              "Xform::GetTransform(valid)");
    }

    /* PathGeometry1: Open rollback, GetSegmentCount/GetFigureCount, ComputePointAndSegmentAtLength non-clobber */
    typedef HRESULT (WINAPI *create_pg1_t)(ID2D1Factory1 *, void **);
    create_pg1_t fnCreatePG1 = (create_pg1_t)SLOT(fac, 19); /* ID2D1Factory1::CreatePathGeometry1 */
    CHECK(fnCreatePG1(fac, (void **)ro) == E_POINTER, "CreatePathGeometry1(RO out)");
    ID2D1PathGeometry *pg = NULL;
    CHECK(fnCreatePG1(fac, (void **)&pg) == S_OK && pg != NULL, "CreatePathGeometry1(valid)");
    if (pg) {
        check_qi_fault_safety(pg, &kIID_ID2D1PathGeometry1, "PathGeometry1");
        CHECK(ID2D1PathGeometry_Open(pg, NULL) == E_POINTER, "PathGeometry::Open(NULL)");
        CHECK(ID2D1PathGeometry_Open(pg, (ID2D1GeometrySink **)ro) == E_POINTER, "PathGeometry::Open(RO)");
        CHECK(ID2D1PathGeometry_Open(pg, (ID2D1GeometrySink **)noacc) == E_POINTER, "PathGeometry::Open(NOACCESS)");

        /* Unclosed ComputePointAndSegmentAtLength must NOT clobber desc! */
        typedef HRESULT (WINAPI *cpt_seg_t)(void *, FLOAT, UINT32, const D2D1_MATRIX_3X2_F *, FLOAT, MY_POINT_DESC *);
        cpt_seg_t fnCptSeg = (cpt_seg_t)SLOT(pg, 21);
        MY_POINT_DESC desc;
        memset(&desc, 0x5A, sizeof desc);
        CHECK(fnCptSeg(pg, 0.f, 0, NULL, 0.25f, &desc) == (HRESULT)0x88990001 /* D2DERR_WRONG_STATE */,
              "ComputePointAndSegmentAtLength(unclosed) WRONG_STATE");
        CHECK(desc.endSegment == 0x5A5A5A5Au && desc.endFigure == 0x5A5A5A5Au,
              "ComputePointAndSegmentAtLength(unclosed) non-clobber");

        ID2D1GeometrySink *sink = NULL;
        CHECK(ID2D1PathGeometry_Open(pg, &sink) == S_OK && sink != NULL, "PathGeometry::Open(after failed Open)");
        if (sink) {
            D2D1_POINT_2F p0 = { 0.f, 0.f }, p1 = { 100.f, 0.f };
            ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_FILLED);
            ID2D1GeometrySink_AddLine(sink, p1);
            ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_OPEN);
            CHECK(ID2D1GeometrySink_Close(sink) == S_OK, "Sink::Close");
            IUnknown_Release((IUnknown *)sink);
        }
        CHECK(ID2D1PathGeometry_GetSegmentCount(pg, NULL) == E_INVALIDARG, "GetSegmentCount(NULL)");
        CHECK(ID2D1PathGeometry_GetSegmentCount(pg, (UINT32 *)ro) == E_INVALIDARG, "GetSegmentCount(RO)");
        CHECK(ID2D1PathGeometry_GetFigureCount(pg, (UINT32 *)noacc) == E_INVALIDARG, "GetFigureCount(NOACCESS)");
        UINT32 sc = 0, fc = 0;
        CHECK(ID2D1PathGeometry_GetSegmentCount(pg, &sc) == S_OK && sc == 1, "GetSegmentCount=%u", sc);
        CHECK(ID2D1PathGeometry_GetFigureCount(pg, &fc) == S_OK && fc == 1, "GetFigureCount=%u", fc);
        CHECK(fnCptSeg(pg, 25.f, 0, NULL, 0.25f, (MY_POINT_DESC *)ro) == E_INVALIDARG, "ComputePointAndSegmentAtLength(RO)");
        memset(&desc, 0xCC, sizeof desc);
        CHECK(fnCptSeg(pg, 25.f, 0, NULL, 0.25f, &desc) == S_OK &&
              fabsf(desc.point.x - 25.f) < 0.5f && fabsf(desc.unitTangentVector.x - 1.f) < 0.1f &&
              desc.endSegment == 0 && desc.endFigure == 0 && desc.lengthToEndSegment == 0.f,
              "ComputePointAndSegmentAtLength(valid + zeroed tail)");

#if defined(__x86_64__)
        XmmVal pat[10], after[10];
        for (int i = 0; i < 10; i++) { pat[i].lo = 0x1122334455667700ULL + i; pat[i].hi = 0xFFEEDDCCBBAA9900ULL + i; }
        ID2D1Factory *xfac = NULL;
        UINT32 xsc = 0, xfc = 0;
        D2D1_MATRIX_3X2_F xm = { 0 };
        ID2D1Geometry *xsrc = NULL;
        xmm_load_pattern(pat);
        ID2D1Resource_GetFactory((ID2D1Resource *)pg, &xfac);
        ID2D1PathGeometry_GetSegmentCount(pg, &xsc);
        ID2D1PathGeometry_GetFigureCount(pg, &xfc);
        ID2D1TransformedGeometry_GetTransform(xg, &xm);
        ID2D1TransformedGeometry_GetSourceGeometry(xg, &xsrc);
        xmm_save_pattern(after);
        CHECK(xmm_equal(pat, after), "x64 XMM6-15 preserved across d2d1_geom calls");
        if (xfac) IUnknown_Release((IUnknown *)xfac);
        if (xsrc) IUnknown_Release((IUnknown *)xsrc);
#endif
    }

    if (pg) IUnknown_Release((IUnknown *)pg);
    if (xg) IUnknown_Release((IUnknown *)xg);
    if (grp) IUnknown_Release((IUnknown *)grp);
    if (rg) IUnknown_Release((IUnknown *)rg);
    if (ss) IUnknown_Release((IUnknown *)ss);
    CHECK(refcount_of(fac) == fac_refs, "d2d1_geom factory refcount restored (%lu vs %lu)",
          (unsigned long)refcount_of(fac), (unsigned long)fac_refs);
}

/* =========================================================================
 * 2. d2d1_svg.cpp + 3. d2d1_list.cpp (via WIC ID2D1DeviceContext5)
 * ========================================================================= */
#define DC1_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
enum {
    DC5_CREATE_SVG = DC1_BASE + 23,
    DOC_GET_ROOT = 7,
    DOC_FIND_ID = 8,
    DOC_DESERIALIZE = 10,
    DOC_CREATE_PAINT = 11,
    DOC_CREATE_DASHES = 12,
    DOC_CREATE_POINTS = 13,
    DOC_CREATE_PATH = 14,
    ATTR_GET_ELEM = 4,
    ATTR_CLONE = 5,
    PATH_CREATE_GEOM = 14,
    EL_GET_DOC = 4,
    EL_GET_PARENT = 8,
    EL_GET_FIRST = 10,
    EL_GET_LAST = 11,
    EL_GET_PREV = 12,
    EL_GET_NEXT = 13,
    EL_CREATE_CHILD = 18,
    EL_SPEC_NAME = 21,
    EL_SPEC_NAME_LEN = 22,
    EL_SET_POD = 28,
    EL_SET_STR = 29,
    EL_GET_OBJ = 30,
    EL_GET_POD = 31,
};

typedef struct { FLOAT value; UINT32 units; } SVG_LENGTH_T;

static void test_d2d1_svg(void *dc5, ID2D1Factory1 *fac, BYTE *noacc, BYTE *ro)
{
    typedef HRESULT (WINAPI *create_doc_t)(void *, IStream *, D2D1_SIZE_F, void **);
    D2D1_SIZE_F vp = { 64.f, 64.f }, bad_vp = { 0.f, 0.f };
    CHECK(((create_doc_t)SLOT(dc5, DC5_CREATE_SVG))(dc5, NULL, vp, NULL) == E_POINTER, "CreateSvgDoc(NULL out)");
    CHECK(((create_doc_t)SLOT(dc5, DC5_CREATE_SVG))(dc5, NULL, vp, (void **)ro) == E_POINTER, "CreateSvgDoc(RO out)");
    void *bad_doc = (void *)(uintptr_t)0xdeadbeefu;
    CHECK(((create_doc_t)SLOT(dc5, DC5_CREATE_SVG))(dc5, NULL, bad_vp, &bad_doc) == E_INVALIDARG && bad_doc == NULL,
          "CreateSvgDoc(bad vp) clears out");

    void *doc = NULL;
    CHECK(((create_doc_t)SLOT(dc5, DC5_CREATE_SVG))(dc5, NULL, vp, &doc) == S_OK && doc != NULL, "CreateSvgDoc(valid)");
    if (!doc) return;

    check_qi_fault_safety(doc, &kIID_ID2D1SvgDocument, "SvgDocument");
    ULONG fr = refcount_of(fac);
    ID2D1Resource_GetFactory((ID2D1Resource *)doc, NULL);
    ID2D1Resource_GetFactory((ID2D1Resource *)doc, (ID2D1Factory **)ro);
    ID2D1Resource_GetFactory((ID2D1Resource *)doc, (ID2D1Factory **)noacc);
    CHECK(refcount_of(fac) == fr, "SvgDoc::GetFactory(bad) no ref leak");

    void *root = NULL;
    typedef void (WINAPI *get_iface_t)(void *, void **);
    ((get_iface_t)SLOT(doc, DOC_GET_ROOT))(doc, &root);
    CHECK(root != NULL, "SvgDoc::GetRoot");
    if (root) {
        check_qi_fault_safety(root, &kIID_ID2D1SvgElement, "SvgElement");
        ULONG rr = refcount_of(root);
        ((get_iface_t)SLOT(doc, DOC_GET_ROOT))(doc, (void **)ro);
        ((get_iface_t)SLOT(doc, DOC_GET_ROOT))(doc, (void **)noacc);
        CHECK(refcount_of(root) == rr, "SvgDoc::GetRoot(bad) no ref leak");

        ULONG dr = refcount_of(doc);
        ((get_iface_t)SLOT(root, EL_GET_DOC))(root, (void **)ro);
        ((get_iface_t)SLOT(root, EL_GET_DOC))(root, (void **)noacc);
        CHECK(refcount_of(doc) == dr, "SvgElem::GetDocument(bad) no ref leak");

        /* CreateChild */
        typedef HRESULT (WINAPI *create_child_t)(void *, const WCHAR *, void **);
        CHECK(((create_child_t)SLOT(root, EL_CREATE_CHILD))(root, L"rect", (void **)ro) == E_POINTER, "CreateChild(RO)");
        void *c_out = (void *)(uintptr_t)0xdeadbeefu;
        CHECK(((create_child_t)SLOT(root, EL_CREATE_CHILD))(root, L"bogusTag", &c_out) == E_INVALIDARG && c_out == NULL,
              "CreateChild(bad tag) clears out");
        void *rect = NULL;
        CHECK(((create_child_t)SLOT(root, EL_CREATE_CHILD))(root, L"rect", &rect) == S_OK && rect != NULL,
              "CreateChild(rect)");

        if (rect) {
            typedef HRESULT (WINAPI *set_str_t)(void *, const WCHAR *, UINT32, const WCHAR *);
            typedef HRESULT (WINAPI *spec_name_t)(void *, UINT32, WCHAR *, UINT32, BOOL *);
            typedef HRESULT (WINAPI *spec_name_len_t)(void *, UINT32, UINT32 *, BOOL *);
            typedef HRESULT (WINAPI *get_pod_t)(void *, const WCHAR *, UINT32, void *, UINT32);
            CHECK(((set_str_t)SLOT(rect, EL_SET_STR))(rect, L"fill", 0, L"inherit") == S_OK, "SetAttributeStr(fill=inherit)");

            /* Multi-out non-clobber: inherited must NOT be touched when primary out fails! */
            BOOL inh_sent = 0x12345678;
            CHECK(((spec_name_t)SLOT(rect, EL_SPEC_NAME))(rect, 0, NULL, 16, &inh_sent) == E_INVALIDARG && inh_sent == 0x12345678,
                  "GetSpecifiedAttributeName(NULL buf) non-clobber inherited");
            inh_sent = 0x12345678;
            WCHAR small_buf[2] = { 0 };
            CHECK(((spec_name_t)SLOT(rect, EL_SPEC_NAME))(rect, 0, small_buf, 2, &inh_sent) == (HRESULT)0x8007007A && inh_sent == 0x12345678,
                  "GetSpecifiedAttributeName(too small) non-clobber inherited");
            inh_sent = 0x12345678;
            CHECK(((spec_name_t)SLOT(rect, EL_SPEC_NAME))(rect, 0, (WCHAR *)ro, 16, &inh_sent) == E_INVALIDARG && inh_sent == 0x12345678,
                  "GetSpecifiedAttributeName(RO buf) non-clobber inherited");
            inh_sent = 0x12345678;
            CHECK(((spec_name_len_t)SLOT(rect, EL_SPEC_NAME_LEN))(rect, 0, (UINT32 *)ro, &inh_sent) == E_INVALIDARG && inh_sent == 0x12345678,
                  "GetSpecifiedAttributeNameLength(RO len) non-clobber inherited");
            /* Reverse multi-out non-clobber: primary out must NOT be touched when optional inherited is bad! */
            WCHAR name_sent[16] = L"SENTINEL";
            CHECK(((spec_name_t)SLOT(rect, EL_SPEC_NAME))(rect, 0, name_sent, 16, (BOOL *)ro) == E_INVALIDARG &&
                  wcscmp(name_sent, L"SENTINEL") == 0,
                  "GetSpecifiedAttributeName(valid buf, RO inherited) non-clobber buf");
            CHECK(((spec_name_t)SLOT(rect, EL_SPEC_NAME))(rect, 0, name_sent, 16, (BOOL *)noacc) == E_INVALIDARG &&
                  wcscmp(name_sent, L"SENTINEL") == 0,
                  "GetSpecifiedAttributeName(valid buf, NOACCESS inherited) non-clobber buf");
            UINT32 len_sent = 0x77777777u;
            CHECK(((spec_name_len_t)SLOT(rect, EL_SPEC_NAME_LEN))(rect, 0, &len_sent, (BOOL *)ro) == E_INVALIDARG &&
                  len_sent == 0x77777777u,
                  "GetSpecifiedAttributeNameLength(valid len, RO inherited) non-clobber len");
            CHECK(((spec_name_len_t)SLOT(rect, EL_SPEC_NAME_LEN))(rect, 0, &len_sent, (BOOL *)noacc) == E_INVALIDARG &&
                  len_sent == 0x77777777u,
                  "GetSpecifiedAttributeNameLength(valid len, NOACCESS inherited) non-clobber len");

            /* GetAttributePod zeroed local Pod + fault-safety */
            CHECK(((set_str_t)SLOT(rect, EL_SET_STR))(rect, L"x", 0, L"12.5") == S_OK, "SetAttributeStr(x=12.5)");
            SVG_LENGTH_T len_v = { 0, 0 };
            CHECK(((get_pod_t)SLOT(rect, EL_GET_POD))(rect, L"x", 13, (void *)ro, sizeof len_v) == E_INVALIDARG, "GetAttributePod(RO)");
            CHECK(((get_pod_t)SLOT(rect, EL_GET_POD))(rect, L"x", 13, &len_v, sizeof len_v) == S_OK &&
                  len_v.value == 12.5f && len_v.units == 0, "GetAttributePod(valid)");

            IUnknown_Release((IUnknown *)rect);
        }

        /* FindElementById & Deserialize */
        typedef HRESULT (WINAPI *find_id_t)(void *, const WCHAR *, void **);
        CHECK(((find_id_t)SLOT(doc, DOC_FIND_ID))(doc, L"x", (void **)ro) == E_POINTER, "FindElementById(RO)");
        void *f_out = (void *)(uintptr_t)0xdeadbeefu;
        CHECK(((find_id_t)SLOT(doc, DOC_FIND_ID))(doc, NULL, &f_out) == E_INVALIDARG && f_out == NULL,
              "FindElementById(NULL id) clears out");

        typedef HRESULT (WINAPI *deser_t)(void *, IStream *, void **);
        CHECK(((deser_t)SLOT(doc, DOC_DESERIALIZE))(doc, NULL, (void **)ro) == E_POINTER, "Deserialize(RO)");
        void *d_out = (void *)(uintptr_t)0xdeadbeefu;
        CHECK(((deser_t)SLOT(doc, DOC_DESERIALIZE))(doc, NULL, &d_out) == E_INVALIDARG && d_out == NULL,
              "Deserialize(NULL stream) clears out");

        /* CreatePaint, CreateStrokeDashArray, CreatePointCollection, CreatePathData + Clone + CreatePathGeometry */
        typedef HRESULT (WINAPI *create_paint_t)(void *, UINT32, const D2D1_COLOR_F *, const WCHAR *, void **);
        typedef HRESULT (WINAPI *create_dashes_t)(void *, const SVG_LENGTH_T *, UINT32, void **);
        typedef HRESULT (WINAPI *create_points_t)(void *, const D2D1_POINT_2F *, UINT32, void **);
        typedef HRESULT (WINAPI *create_path_t)(void *, const FLOAT *, UINT32, const UINT32 *, UINT32, void **);
        typedef HRESULT (WINAPI *clone_t)(void *, void **);
        typedef HRESULT (WINAPI *path_geom_t)(void *, UINT32, void **);

        D2D1_COLOR_F col = { 1.f, 0.f, 0.f, 1.f };
        CHECK(((create_paint_t)SLOT(doc, DOC_CREATE_PAINT))(doc, 1, &col, NULL, (void **)ro) == E_POINTER, "CreatePaint(RO)");
        void *paint = NULL;
        CHECK(((create_paint_t)SLOT(doc, DOC_CREATE_PAINT))(doc, 1, &col, NULL, &paint) == S_OK && paint != NULL, "CreatePaint(valid)");
        if (paint) {
            check_qi_fault_safety(paint, &kIID_ID2D1SvgPaint, "SvgPaint");
            CHECK(((clone_t)SLOT(paint, ATTR_CLONE))(paint, (void **)ro) == E_POINTER, "Paint::Clone(RO)");
            void *pclone = NULL;
            CHECK(((clone_t)SLOT(paint, ATTR_CLONE))(paint, &pclone) == S_OK && pclone != NULL, "Paint::Clone(valid)");
            if (pclone) IUnknown_Release((IUnknown *)pclone);
            IUnknown_Release((IUnknown *)paint);
        }

        CHECK(((create_dashes_t)SLOT(doc, DOC_CREATE_DASHES))(doc, NULL, 0, (void **)ro) == E_POINTER, "CreateDashes(RO)");
        void *dsh = (void *)(uintptr_t)0xdeadbeefu;
        CHECK(((create_dashes_t)SLOT(doc, DOC_CREATE_DASHES))(doc, NULL, 1, &dsh) == E_INVALIDARG && dsh == NULL,
              "CreateDashes(bad) clears out");

        CHECK(((create_points_t)SLOT(doc, DOC_CREATE_POINTS))(doc, NULL, 0, (void **)ro) == E_POINTER, "CreatePoints(RO)");
        void *pts = (void *)(uintptr_t)0xdeadbeefu;
        CHECK(((create_points_t)SLOT(doc, DOC_CREATE_POINTS))(doc, NULL, 1, &pts) == E_INVALIDARG && pts == NULL,
              "CreatePoints(bad) clears out");

        CHECK(((create_path_t)SLOT(doc, DOC_CREATE_PATH))(doc, NULL, 0, NULL, 0, (void **)ro) == E_POINTER, "CreatePathData(RO)");
        FLOAT segs[4] = { 0.f, 0.f, 10.f, 10.f };
        UINT32 cmds[2] = { 1 /* M */, 3 /* L */ };
        void *pdata = NULL;
        CHECK(((create_path_t)SLOT(doc, DOC_CREATE_PATH))(doc, segs, 4, cmds, 2, &pdata) == S_OK && pdata != NULL, "CreatePathData(valid)");
        if (pdata) {
            CHECK(((path_geom_t)SLOT(pdata, PATH_CREATE_GEOM))(pdata, 0, (void **)ro) == E_POINTER, "PathData::CreatePathGeometry(RO)");
            void *pg_out = (void *)(uintptr_t)0xdeadbeefu;
            CHECK(((path_geom_t)SLOT(pdata, PATH_CREATE_GEOM))(pdata, 99, &pg_out) == E_INVALIDARG && pg_out == NULL,
                  "PathData::CreatePathGeometry(bad fill) clears out");
            CHECK(((path_geom_t)SLOT(pdata, PATH_CREATE_GEOM))(pdata, 0, &pg_out) == S_OK && pg_out != NULL,
                  "PathData::CreatePathGeometry(valid)");
            if (pg_out) IUnknown_Release((IUnknown *)pg_out);
            IUnknown_Release((IUnknown *)pdata);
        }

        IUnknown_Release((IUnknown *)root);
    }
    IUnknown_Release((IUnknown *)doc);
}

/* Minimal guest ID2D1CommandSink for CommandList::Stream replay verification */
typedef struct {
    void **lpVtbl;
    LONG refs;
    int begin_n, end_n, fill_n, push_layer_n, pop_layer_n;
} TestCmdSink;

static HRESULT WINAPI tcs_qi(void *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &IID_IUnknown)) { *out = iface; IUnknown_AddRef((IUnknown *)iface); return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI tcs_addref(void *iface) { return (ULONG)InterlockedIncrement(&((TestCmdSink *)iface)->refs); }
static ULONG WINAPI tcs_release(void *iface) { return (ULONG)InterlockedDecrement(&((TestCmdSink *)iface)->refs); }
static HRESULT WINAPI tcs_begin(void *iface) { ((TestCmdSink *)iface)->begin_n++; return S_OK; }
static HRESULT WINAPI tcs_end(void *iface) { ((TestCmdSink *)iface)->end_n++; return S_OK; }
static HRESULT WINAPI tcs_u32(void *i, UINT32 a) { (void)i; (void)a; return S_OK; }
static HRESULT WINAPI tcs_tags(void *i, D2D1_TAG a, D2D1_TAG b) { (void)i; (void)a; (void)b; return S_OK; }
static HRESULT WINAPI tcs_ptr(void *i, const void *p) { (void)i; (void)p; return S_OK; }
static HRESULT WINAPI tcs_glyphs(void *i, D2D1_POINT_2F o, const void *r, const void *d, void *b, UINT32 m)
{ (void)i; (void)o; (void)r; (void)d; (void)b; (void)m; return S_OK; }
static HRESULT WINAPI tcs_line(void *i, D2D1_POINT_2F a, D2D1_POINT_2F b, void *br, FLOAT w, void *s)
{ (void)i; (void)a; (void)b; (void)br; (void)w; (void)s; return S_OK; }
static HRESULT WINAPI tcs_geom(void *i, void *g, void *b, FLOAT w, void *s)
{ (void)i; (void)g; (void)b; (void)w; (void)s; return S_OK; }
static HRESULT WINAPI tcs_rect(void *i, const D2D1_RECT_F *r, void *b, FLOAT w, void *s)
{ (void)i; (void)r; (void)b; (void)w; (void)s; return S_OK; }
static HRESULT WINAPI tcs_bmp(void *i, void *bm, const D2D1_RECT_F *d, FLOAT op, UINT32 m, const D2D1_RECT_F *s, const void *p)
{ (void)i; (void)bm; (void)d; (void)op; (void)m; (void)s; (void)p; return S_OK; }
static HRESULT WINAPI tcs_img(void *i, void *im, const D2D1_POINT_2F *o, const D2D1_RECT_F *r, UINT32 m, UINT32 c)
{ (void)i; (void)im; (void)o; (void)r; (void)m; (void)c; return S_OK; }
static HRESULT WINAPI tcs_mf(void *i, void *m, const D2D1_POINT_2F *o) { (void)i; (void)m; (void)o; return S_OK; }
static HRESULT WINAPI tcs_mesh(void *i, void *m, void *b) { (void)i; (void)m; (void)b; return S_OK; }
static HRESULT WINAPI tcs_opmask(void *i, void *m, void *b, const D2D1_RECT_F *d, const D2D1_RECT_F *s)
{ (void)i; (void)m; (void)b; (void)d; (void)s; return S_OK; }
static HRESULT WINAPI tcs_fgeom(void *i, void *g, void *b, void *o) { (void)i; (void)g; (void)b; (void)o; return S_OK; }
static HRESULT WINAPI tcs_frect(void *iface, const D2D1_RECT_F *r, void *b)
{ (void)r; (void)b; ((TestCmdSink *)iface)->fill_n++; return S_OK; }
static HRESULT WINAPI tcs_pclip(void *i, const D2D1_RECT_F *r, UINT32 a) { (void)i; (void)r; (void)a; return S_OK; }
static HRESULT WINAPI tcs_player(void *iface, const void *p, void *l)
{ (void)p; (void)l; ((TestCmdSink *)iface)->push_layer_n++; return S_OK; }
static HRESULT WINAPI tcs_popclip(void *i) { (void)i; return S_OK; }
static HRESULT WINAPI tcs_poplayer(void *iface) { ((TestCmdSink *)iface)->pop_layer_n++; return S_OK; }

static void test_d2d1_list(ID2D1DeviceContext *dc, BYTE *noacc, BYTE *ro)
{
    typedef HRESULT (WINAPI *cl_stream_t)(ID2D1CommandList *, void *);
    typedef HRESULT (WINAPI *cl_close_t)(ID2D1CommandList *);

    ID2D1SolidColorBrush *br = NULL;
    D2D1_COLOR_F red = { 1.f, 0.f, 0.f, 1.f };
    CHECK(ID2D1RenderTarget_CreateSolidColorBrush((ID2D1RenderTarget *)dc, &red, NULL, &br) == S_OK && br != NULL,
          "CreateSolidColorBrush for list");
    if (!br) return;

    /* 1. CommandList::glyphs fault-safe read of NOACCESS DWRITE_GLYPH_RUN */
    ID2D1CommandList *cl_bad = NULL;
    CHECK(ID2D1DeviceContext_CreateCommandList(dc, &cl_bad) == S_OK && cl_bad != NULL, "CreateCommandList(bad run)");
    if (cl_bad) {
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl_bad);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        D2D1_POINT_2F org = { 5.f, 5.f };
        ID2D1RenderTarget_DrawGlyphRun((ID2D1RenderTarget *)dc, org, (const DWRITE_GLYPH_RUN *)noacc, (ID2D1Brush *)br, DWRITE_MEASURING_MODE_NATURAL);
        HRESULT end_hr = ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL);
        HRESULT close_hr = ((cl_close_t)SLOT(cl_bad, 5))(cl_bad);
        CHECK(end_hr == E_INVALIDARG || close_hr == E_INVALIDARG,
              "CommandList::glyphs(NOACCESS run) no crash end=%#lx close=%#lx",
              (unsigned long)end_hr, (unsigned long)close_hr);
        ID2D1DeviceContext_SetTarget(dc, NULL);
        IUnknown_Release((IUnknown *)cl_bad);
    }

    /* 2. CommandList happy path + PushLayer + list_bounds fault-safe out + Stream */
    ID2D1CommandList *cl = NULL;
    CHECK(ID2D1DeviceContext_CreateCommandList(dc, &cl) == S_OK && cl != NULL, "CreateCommandList(valid)");
    if (cl) {
        ID2D1DeviceContext_SetTarget(dc, (ID2D1Image *)cl);
        ID2D1RenderTarget_BeginDraw((ID2D1RenderTarget *)dc);
        D2D1_LAYER_PARAMETERS lp;
        memset(&lp, 0xA5, sizeof lp);
        lp.contentBounds.left = 0.f; lp.contentBounds.top = 0.f;
        lp.contentBounds.right = 100.f; lp.contentBounds.bottom = 100.f;
        lp.geometricMask = NULL;
        lp.maskAntialiasMode = D2D1_ANTIALIAS_MODE_PER_PRIMITIVE;
        lp.maskTransform._11 = 1.f; lp.maskTransform._12 = 0.f;
        lp.maskTransform._21 = 0.f; lp.maskTransform._22 = 1.f;
        lp.maskTransform._31 = 0.f; lp.maskTransform._32 = 0.f;
        lp.opacity = 0.5f;
        lp.opacityBrush = NULL;
        lp.layerOptions = D2D1_LAYER_OPTIONS_NONE;
        ID2D1RenderTarget_PushLayer((ID2D1RenderTarget *)dc, &lp, NULL);
        D2D1_RECT_F fr = { 10.f, 15.f, 40.f, 55.f };
        ID2D1RenderTarget_FillRectangle((ID2D1RenderTarget *)dc, &fr, (ID2D1Brush *)br);
        ID2D1RenderTarget_PopLayer((ID2D1RenderTarget *)dc);
        CHECK(ID2D1RenderTarget_EndDraw((ID2D1RenderTarget *)dc, NULL, NULL) == S_OK, "list EndDraw");
        CHECK(((cl_close_t)SLOT(cl, 5))(cl) == S_OK, "list Close");
        ID2D1DeviceContext_SetTarget(dc, NULL);

        CHECK(ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)cl, (D2D1_RECT_F *)ro) == E_INVALIDARG,
              "GetImageLocalBounds(RO)");
        CHECK(ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)cl, (D2D1_RECT_F *)noacc) == E_INVALIDARG,
              "GetImageLocalBounds(NOACCESS)");
        D2D1_RECT_F lb = { 0 };
        CHECK(ID2D1DeviceContext_GetImageLocalBounds(dc, (ID2D1Image *)cl, &lb) == S_OK &&
              fabsf(lb.left - 10.f) < 0.5f && fabsf(lb.right - 40.f) < 0.5f &&
              fabsf(lb.top - 15.f) < 0.5f && fabsf(lb.bottom - 55.f) < 0.5f,
              "GetImageLocalBounds(valid) (%g,%g,%g,%g)", lb.left, lb.top, lb.right, lb.bottom);

        CHECK(((cl_stream_t)SLOT(cl, 4))(cl, NULL) == E_INVALIDARG, "CommandList::Stream(NULL)");
        CHECK(((cl_stream_t)SLOT(cl, 4))(cl, (void *)noacc) == E_INVALIDARG, "CommandList::Stream(NOACCESS)");

        void *vt[28] = {
            (void *)tcs_qi, (void *)tcs_addref, (void *)tcs_release,
            (void *)tcs_begin, (void *)tcs_end,
            (void *)tcs_u32, (void *)tcs_tags, (void *)tcs_u32, (void *)tcs_ptr, (void *)tcs_ptr,
            (void *)tcs_u32, (void *)tcs_u32, (void *)tcs_ptr,
            (void *)tcs_glyphs, (void *)tcs_line, (void *)tcs_geom, (void *)tcs_rect,
            (void *)tcs_bmp, (void *)tcs_img, (void *)tcs_mf,
            (void *)tcs_mesh, (void *)tcs_opmask, (void *)tcs_fgeom, (void *)tcs_frect,
            (void *)tcs_pclip, (void *)tcs_player, (void *)tcs_popclip, (void *)tcs_poplayer
        };
        TestCmdSink sink = { vt, 1, 0, 0, 0, 0, 0 };
        CHECK(((cl_stream_t)SLOT(cl, 4))(cl, &sink) == S_OK &&
              sink.begin_n == 1 && sink.end_n == 1 && sink.fill_n == 1 &&
              sink.push_layer_n == 1 && sink.pop_layer_n == 1,
              "CommandList::Stream(valid) b=%d e=%d f=%d pl=%d pop=%d",
              sink.begin_n, sink.end_n, sink.fill_n, sink.push_layer_n, sink.pop_layer_n);

        IUnknown_Release((IUnknown *)cl);
    }

    IUnknown_Release((IUnknown *)br);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    DWORD oldp = 0;
    CHECK(two && ro && VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp), "guard pages");
    BYTE *noacc = two + 4096;

    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibraryA(d2d1.dll)");
    typedef HRESULT (WINAPI *pD2D1CreateFactory)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    pD2D1CreateFactory fnCreate = hd2d ? (pD2D1CreateFactory)GetProcAddress(hd2d, "D2D1CreateFactory") : NULL;
    CHECK(fnCreate != NULL, "GetProcAddress(D2D1CreateFactory)");

    ID2D1Factory1 *fac = NULL;
    if (fnCreate) {
        CHECK(fnCreate(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&fac) == S_OK && fac != NULL,
              "D2D1CreateFactory(MT)");
    }
    if (fac) {
        test_d2d1_geom(fac, noacc, ro, noacc);

        /* WIC render target for SVG + CommandList tests */
        IWICImagingFactory *wic = NULL;
        IWICBitmap *wbmp = NULL;
        ID2D1RenderTarget *rt = NULL;
        if (SUCCEEDED(CoCreateInstance(&kCLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                       &kIID_IWICImagingFactory, (void **)&wic)) && wic) {
            if (SUCCEEDED(IWICImagingFactory_CreateBitmap(wic, 64, 64, &kGUID_WICPixelFormat32bppPBGRA,
                                                          WICBitmapCacheOnLoad, &wbmp)) && wbmp) {
                D2D1_RENDER_TARGET_PROPERTIES rtp;
                memset(&rtp, 0, sizeof rtp);
                rtp.type = D2D1_RENDER_TARGET_TYPE_DEFAULT;
                rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
                rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
                HRESULT hr = ID2D1Factory_CreateWicBitmapRenderTarget((ID2D1Factory *)fac, wbmp, &rtp, &rt);
                if (hr == (HRESULT)0x8899000Bu /* D2DERR_NO_HARDWARE_DEVICE */) {
                    printf("skip svg/list: no DXVK d3d11.dll\n");
                } else {
                    CHECK(hr == S_OK && rt != NULL, "CreateWicBitmapRenderTarget hr=%#lx", (unsigned long)hr);
                }
            }
        }
        if (rt) {
            void *dc5 = NULL;
            ID2D1DeviceContext *dc = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)rt, &kIID_ID2D1DeviceContext5, &dc5)) && dc5) {
                test_d2d1_svg(dc5, fac, noacc, ro);
                IUnknown_Release((IUnknown *)dc5);
            }
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)rt, &kIID_ID2D1DeviceContext, (void **)&dc)) && dc) {
                test_d2d1_list(dc, noacc, ro);
                IUnknown_Release((IUnknown *)dc);
            }
            IUnknown_Release((IUnknown *)rt);
        }
        if (wbmp) IUnknown_Release((IUnknown *)wbmp);
        if (wic) IUnknown_Release((IUnknown *)wic);
        IUnknown_Release((IUnknown *)fac);
    }

    if (hd2d) FreeLibrary(hd2d);
    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(two, 0, MEM_RELEASE);
    CoUninitialize();

    printf("pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H89_P3_COM45_1440 OK\n");
    return g_fail ? 1 : 0;
}
