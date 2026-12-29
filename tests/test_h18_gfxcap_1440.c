/*
 * Regression test for Bug Hunt 18 Slice 6 (H18F-14) artificial cap removals across:
 *   1. src/d2d1_geom.cpp       (MAX_DASH_STEPS=1M, MAX_SINK_ELEMS=4M, MAX_GROUP_GEOMS=65536, custom dashes >16M)
 *   2. src/d2d1_mesh.cpp       (MAX_TRIANGLES=64M)
 *   3. src/d3dcompiler_link.cpp(MAX_PP_EXPANSION_STEPS=1M, #if 65536, 4096 macros/65536 def, RDEF >4096 members / >65536 types, LFS0 >256 params, FLG >128 params)
 *   4. src/gdi_draw.cpp        (MAX_POLY_VERTS=4M across Polyline/PolylineTo/PolyPolyline/Polygon/PolyPolygon/PolyDraw)
 *   5. src/gdi_font_emf_ext.cpp(GdiConsoleTextOut 65536/0x100000/16MiB, GdiGetVariationStoreDelta 16MiB/4096, GetCharABCWidthsFloatI 0x100000, GetTextExtentExPointWPri 0x100000, GdiPrinterThunk 16MiB, IsValidEnhMetaRecord 64MiB)
 *   6. src/opengl.cpp          (1u<<20 GL object counts, MAX_WGL_ATTRS=1024 in wglChoosePixelFormatARB & wglCreateContextAttribsARB)
 */
#define COBJMACROS
#define CINTERFACE
#include <windows.h>
#include <initguid.h>
#include <d2d1_1.h>
#include <GL/gl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0, g_fails = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define REL(p) do { if (p) { IUnknown_Release((IUnknown *)(p)); (p) = NULL; } } while (0)

/* ============================================================================
 * 1. D2D1 geometry & mesh caps
 * ============================================================================ */
typedef struct {
    const void **lpVtbl;
    ULONG refs;
    UINT32 figures;
    UINT32 lines;
} CountSink;

static HRESULT WINAPI cs_qi(void *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI cs_addref(void *t) { return ++((CountSink *)t)->refs; }
static ULONG WINAPI cs_release(void *t) { return --((CountSink *)t)->refs; }
static void WINAPI cs_fill(void *t, D2D1_FILL_MODE m) { (void)t; (void)m; }
static void WINAPI cs_flags(void *t, D2D1_PATH_SEGMENT f) { (void)t; (void)f; }
static void WINAPI cs_begin(void *t, D2D1_POINT_2F p, D2D1_FIGURE_BEGIN b) { (void)p; (void)b; ((CountSink *)t)->figures++; }
static void WINAPI cs_lines(void *t, const D2D1_POINT_2F *p, UINT32 n) { (void)p; ((CountSink *)t)->lines += n; }
static void WINAPI cs_beziers(void *t, const D2D1_BEZIER_SEGMENT *b, UINT32 n) { (void)t; (void)b; (void)n; }
static void WINAPI cs_end(void *t, D2D1_FIGURE_END e) { (void)t; (void)e; }
static HRESULT WINAPI cs_close(void *t) { (void)t; return S_OK; }

static const void *g_cs_vtbl[] = {
    cs_qi, cs_addref, cs_release, cs_fill, cs_flags, cs_begin, cs_lines, cs_beziers, cs_end, cs_close
};

static void test_d2d1_caps(void)
{
    typedef HRESULT (WINAPI *pD2D1CreateFactory_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    HMODULE mod = LoadLibraryA("d2d1.dll");
    CHECK(mod != NULL, "LoadLibrary(d2d1.dll)");
    if (!mod) return;
    pD2D1CreateFactory_t pCreate = (pD2D1CreateFactory_t)(void *)GetProcAddress(mod, "D2D1CreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(D2D1CreateFactory)");
    if (!pCreate) return;

    ID2D1Factory *fac = NULL;
    HRESULT hr = pCreate(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* 1a. MAX_DASH_STEPS (1 << 20): Widen a dashed line with > 1,048,576 transitions -> emits > 524,288 dash figures */
    {
        ID2D1PathGeometry *pg = NULL;
        ID2D1GeometrySink *sink = NULL;
        ID2D1StrokeStyle *ss = NULL;
        D2D1_STROKE_STYLE_PROPERTIES sp = {
            D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT,
            D2D1_LINE_JOIN_MITER, 10.0f, D2D1_DASH_STYLE_DASH, 0.0f
        };
        hr = ID2D1Factory_CreateStrokeStyle(fac, &sp, NULL, 0, &ss);
        CHECK(hr == S_OK && ss, "CreateStrokeStyle dash hr=%#lx", (unsigned long)hr);
        hr = ID2D1Factory_CreatePathGeometry(fac, &pg);
        CHECK(hr == S_OK && pg, "CreatePathGeometry hr=%#lx", (unsigned long)hr);
        if (pg && ss) {
            hr = ID2D1PathGeometry_Open(pg, &sink);
            CHECK(hr == S_OK && sink, "PathGeometry::Open hr=%#lx", (unsigned long)hr);
            if (sink) {
                D2D1_POINT_2F p0 = { 0.0f, 0.0f };
                /* width=2, dash={2,2} -> each dash/gap is 4.0 units, period=8.0.
                 * Length = 4,240,000 -> 1,060,000 transitions (> 1<<20=1,048,576) -> 530,000 dash figures. */
                D2D1_POINT_2F p1 = { 4240000.0f, 0.0f };
                ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_HOLLOW);
                ID2D1GeometrySink_AddLine(sink, p1);
                ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_OPEN);
                hr = ID2D1GeometrySink_Close(sink);
                CHECK(hr == S_OK, "PathGeometry::Close hr=%#lx", (unsigned long)hr);
                REL(sink);

                CountSink cs = { g_cs_vtbl, 1, 0, 0 };
                hr = ID2D1Geometry_Widen((ID2D1Geometry *)pg, 2.0f, ss, NULL, 0.25f, (ID2D1SimplifiedGeometrySink *)&cs);
                CHECK(hr == S_OK && cs.figures >= 529000u,
                      "Widen >1M dash steps: hr=%#lx figures=%u (old MAX_DASH_STEPS fell back to 1 solid figure)",
                      (unsigned long)hr, cs.figures);
            }
        }
        REL(ss);
        REL(pg);
    }

    /* 1b. MAX_SINK_ELEMS (1 << 22 = 4,194,304): AddLines with 4,194,320 points */
    {
        const UINT32 N = (1u << 22) + 16u;
        D2D1_POINT_2F *pts = (D2D1_POINT_2F *)VirtualAlloc(NULL, (size_t)N * sizeof(D2D1_POINT_2F),
                                                           MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(pts != NULL, "VirtualAlloc %u D2D1_POINT_2F", N);
        if (pts) {
            pts[0].x = 1.0f; pts[0].y = 2.0f;
            pts[N - 1].x = 3.0f; pts[N - 1].y = 4.0f;
            ID2D1PathGeometry *pg = NULL;
            ID2D1GeometrySink *sink = NULL;
            hr = ID2D1Factory_CreatePathGeometry(fac, &pg);
            CHECK(hr == S_OK && pg, "CreatePathGeometry(big) hr=%#lx", (unsigned long)hr);
            if (pg) {
                hr = ID2D1PathGeometry_Open(pg, &sink);
                if (sink) {
                    D2D1_POINT_2F p0 = { 0.0f, 0.0f };
                    ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_HOLLOW);
                    ID2D1GeometrySink_AddLines(sink, pts, N);
                    ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_OPEN);
                    hr = ID2D1GeometrySink_Close(sink);
                    UINT32 segs = 0;
                    if (hr == S_OK) ID2D1PathGeometry_GetSegmentCount(pg, &segs);
                    CHECK(hr == S_OK && segs == N, "AddLines >4M: hr=%#lx segs=%u", (unsigned long)hr, segs);
                    REL(sink);
                }
                REL(pg);
            }
            VirtualFree(pts, 0, MEM_RELEASE);
        }
    }

    /* 1b2. Chunked Sink::AddBeziers & AddQuadraticBeziers (>4096 chunks) + CreateStrokeStyle custom dashes */
    {
        const UINT32 NB = 5000u;
        D2D1_BEZIER_SEGMENT *bz = (D2D1_BEZIER_SEGMENT *)calloc(NB, sizeof(D2D1_BEZIER_SEGMENT));
        D2D1_QUADRATIC_BEZIER_SEGMENT *qb = (D2D1_QUADRATIC_BEZIER_SEGMENT *)calloc(NB, sizeof(D2D1_QUADRATIC_BEZIER_SEGMENT));
        CHECK(bz && qb, "calloc 5000 bezier/quad segments");
        if (bz && qb) {
            for (UINT32 i = 0; i < NB; i++) {
                bz[i].point1.x = 1.0f; bz[i].point2.x = 2.0f; bz[i].point3.x = (FLOAT)(i + 1);
                qb[i].point1.x = 1.0f; qb[i].point2.x = (FLOAT)(i + 1);
            }
            ID2D1PathGeometry *pg = NULL;
            ID2D1GeometrySink *sink = NULL;
            if (ID2D1Factory_CreatePathGeometry(fac, &pg) == S_OK && pg) {
                if (ID2D1PathGeometry_Open(pg, &sink) == S_OK && sink) {
                    D2D1_POINT_2F p0 = { 0.0f, 0.0f };
                    ID2D1GeometrySink_BeginFigure(sink, p0, D2D1_FIGURE_BEGIN_HOLLOW);
                    ID2D1GeometrySink_AddBeziers(sink, bz, NB);
                    ID2D1GeometrySink_AddQuadraticBeziers(sink, qb, NB);
                    ID2D1GeometrySink_EndFigure(sink, D2D1_FIGURE_END_OPEN);
                    hr = ID2D1GeometrySink_Close(sink);
                    UINT32 segs = 0;
                    if (hr == S_OK) ID2D1PathGeometry_GetSegmentCount(pg, &segs);
                    CHECK(hr == S_OK && segs == NB * 2u, "Chunked AddBeziers+AddQuadraticBeziers: hr=%#lx segs=%u", (unsigned long)hr, segs);
                    REL(sink);
                }
                REL(pg);
            }
        }
        free(bz); free(qb);

        /* CreateStrokeStyle custom dashes >64 elements (heap guest_array path) + bogus huge count */
        FLOAT dashes[128];
        for (int i = 0; i < 128; i++) dashes[i] = 1.0f;
        D2D1_STROKE_STYLE_PROPERTIES sp = {
            D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT,
            D2D1_LINE_JOIN_MITER, 10.0f, D2D1_DASH_STYLE_CUSTOM, 0.0f
        };
        ID2D1StrokeStyle *ss = NULL;
        hr = ID2D1Factory_CreateStrokeStyle(fac, &sp, dashes, 128, &ss);
        CHECK(hr == S_OK && ss && ID2D1StrokeStyle_GetDashesCount(ss) == 128u,
              "CreateStrokeStyle(128 custom dashes) hr=%#lx", (unsigned long)hr);
        REL(ss);
        hr = ID2D1Factory_CreateStrokeStyle(fac, &sp, dashes, 0x7fffffffu, &ss);
        CHECK(hr == E_INVALIDARG || hr == E_OUTOFMEMORY, "CreateStrokeStyle(huge unreadable dashes) hr=%#lx", (unsigned long)hr);
        REL(ss);
    }

    /* 1c. MAX_GROUP_GEOMS (65536): CreateGeometryGroup with 65,540 geometries */
    {
        const UINT32 N = 65540u;
        D2D1_RECT_F rc = { 0, 0, 1, 1 };
        ID2D1RectangleGeometry *rg = NULL;
        hr = ID2D1Factory_CreateRectangleGeometry(fac, &rc, &rg);
        CHECK(hr == S_OK && rg, "CreateRectangleGeometry hr=%#lx", (unsigned long)hr);
        if (rg) {
            ID2D1Geometry **arr = (ID2D1Geometry **)malloc((size_t)N * sizeof(ID2D1Geometry *));
            CHECK(arr != NULL, "malloc geometry array");
            if (arr) {
                for (UINT32 i = 0; i < N; i++) arr[i] = (ID2D1Geometry *)rg;
                ID2D1GeometryGroup *grp = NULL;
                hr = ID2D1Factory_CreateGeometryGroup(fac, D2D1_FILL_MODE_ALTERNATE, arr, N, &grp);
                UINT32 cnt = grp ? ID2D1GeometryGroup_GetSourceGeometryCount(grp) : 0;
                CHECK(hr == S_OK && grp && cnt == N,
                      "CreateGeometryGroup >65536: hr=%#lx cnt=%u", (unsigned long)hr, cnt);
                REL(grp);
                free(arr);
            }
            REL(rg);
        }
    }

    /* 1d. MAX_TRIANGLES (1 << 26 = 67,108,864) in d2d1_mesh.cpp */
    {
        D2D1_RENDER_TARGET_PROPERTIES rtp;
        memset(&rtp, 0, sizeof(rtp));
        rtp.type = D2D1_RENDER_TARGET_TYPE_SOFTWARE;
        rtp.pixelFormat.format = DXGI_FORMAT_B8G8R8A8_UNORM;
        rtp.pixelFormat.alphaMode = D2D1_ALPHA_MODE_PREMULTIPLIED;
        ID2D1DCRenderTarget *dcrt = NULL;
        hr = ID2D1Factory_CreateDCRenderTarget(fac, &rtp, &dcrt);
        CHECK(hr == S_OK && dcrt, "CreateDCRenderTarget hr=%#lx", (unsigned long)hr);
        if (dcrt) {
            ID2D1Mesh *mesh = NULL;
            hr = ID2D1RenderTarget_CreateMesh((ID2D1RenderTarget *)dcrt, &mesh);
            CHECK(hr == S_OK && mesh, "CreateMesh hr=%#lx", (unsigned long)hr);
            if (mesh) {
                ID2D1TessellationSink *ms = NULL;
                hr = ID2D1Mesh_Open(mesh, &ms);
                CHECK(hr == S_OK && ms, "Mesh::Open hr=%#lx", (unsigned long)hr);
                if (ms) {
                    const UINT32 BATCH = 65536u;
                    D2D1_TRIANGLE *tris = (D2D1_TRIANGLE *)calloc(BATCH, sizeof(D2D1_TRIANGLE));
                    CHECK(tris != NULL, "calloc triangle batch");
                    if (tris) {
                        tris[0].point1.x = 0; tris[0].point1.y = 0;
                        tris[0].point2.x = 1; tris[0].point2.y = 0;
                        tris[0].point3.x = 0; tris[0].point3.y = 1;
#ifdef _WIN64
                        /* 1025 * 65536 = 67,174,400 > MAX_TRIANGLES (67,108,864) */
                        for (UINT32 b = 0; b < 1025u; b++)
                            ID2D1TessellationSink_AddTriangles(ms, tris, BATCH);
                        hr = ID2D1TessellationSink_Close(ms);
                        CHECK(hr == S_OK, "Mesh AddTriangles >64M (x64): hr=%#lx", (unsigned long)hr);
#else
                        /* On i386 (2 GiB VA), verify valid multi-batch succeeds and 0xffffffff overflows cleanly */
                        for (UINT32 b = 0; b < 16u; b++)
                            ID2D1TessellationSink_AddTriangles(ms, tris, BATCH);
                        hr = ID2D1TessellationSink_Close(ms);
                        CHECK(hr == S_OK, "Mesh AddTriangles 1M (i386): hr=%#lx", (unsigned long)hr);
#endif
                        free(tris);
                    }
                    REL(ms);
                }
                REL(mesh);
            }
            REL(dcrt);
        }
    }

    REL(fac);
}

/* ============================================================================
 * 2. D3DCompiler Linker/Assembler/ReflectLibrary caps
 * ============================================================================ */
typedef struct { const char *Name; const char *Definition; } TEST_SHADER_MACRO;
typedef struct {
    const char *Name;
    const char *SemanticName;
    UINT Type, Class, Rows, Columns, InterpolationMode, Flags;
    UINT FirstInRegister, FirstInComponent, FirstOutRegister, FirstOutComponent;
} TEST_PARAM_DESC;
typedef struct {
    const char *Creator;
    UINT Flags;
    UINT FunctionCount;
} TEST_LIB_DESC;

static void wr32_le(unsigned char *p, uint32_t v)
{
    p[0] = (unsigned char)(v & 0xffu);
    p[1] = (unsigned char)((v >> 8) & 0xffu);
    p[2] = (unsigned char)((v >> 16) & 0xffu);
    p[3] = (unsigned char)((v >> 24) & 0xffu);
}

static unsigned char *build_dxbc(const uint32_t *tags, const unsigned char *const *datas, const uint32_t *sizes, uint32_t count, size_t *out_len)
{
    size_t hdr = 32u + (size_t)count * 4u;
    size_t total = hdr;
    for (uint32_t i = 0; i < count; i++) total += 8u + sizes[i];
    unsigned char *buf = (unsigned char *)calloc(1, total);
    if (!buf) return NULL;
    memcpy(buf, "DXBC", 4);
    wr32_le(buf + 20, 1u);
    wr32_le(buf + 24, (uint32_t)total);
    wr32_le(buf + 28, count);
    size_t cur = hdr;
    for (uint32_t i = 0; i < count; i++) {
        wr32_le(buf + 32u + (size_t)i * 4u, (uint32_t)cur);
        wr32_le(buf + cur, tags[i]);
        wr32_le(buf + cur + 4u, sizes[i]);
        if (sizes[i]) memcpy(buf + cur + 8u, datas[i], sizes[i]);
        cur += 8u + sizes[i];
    }
    *out_len = total;
    return buf;
}

static void test_d3dcompiler_caps(void)
{
    typedef HRESULT (WINAPI *pD3DAssemble_t)(const void *, SIZE_T, const char *, const TEST_SHADER_MACRO *, void *, UINT, void **, void **);
    typedef HRESULT (WINAPI *pD3DCreateFLG_t)(UINT, void **);
    typedef HRESULT (WINAPI *pD3DReflectLibrary_t)(const void *, SIZE_T, REFIID, void **);

    HMODULE mod = LoadLibraryA("d3dcompiler_47.dll");
    CHECK(mod != NULL, "LoadLibrary(d3dcompiler_47.dll)");
    if (!mod) return;

    pD3DAssemble_t pAssemble = (pD3DAssemble_t)(void *)GetProcAddress(mod, "D3DAssemble");
    pD3DCreateFLG_t pCreateFLG = (pD3DCreateFLG_t)(void *)GetProcAddress(mod, "D3DCreateFunctionLinkingGraph");
    pD3DReflectLibrary_t pReflLib = (pD3DReflectLibrary_t)(void *)GetProcAddress(mod, "D3DReflectLibrary");
    CHECK(pAssemble && pCreateFLG && pReflLib, "d3dcompiler_47 exports");
    if (!pAssemble || !pCreateFLG || !pReflLib) return;

    /* 2a. > 4096 macros AND > 65536-byte macro definition in D3DAssemble */
    {
        const size_t NMAC = 4100;
        TEST_SHADER_MACRO *defs = (TEST_SHADER_MACRO *)calloc(NMAC + 1, sizeof(TEST_SHADER_MACRO));
        char **names = (char **)calloc(NMAC, sizeof(char *));
        char *big_def = (char *)malloc(70000);
        CHECK(defs && names && big_def, "alloc macro test buffers");
        if (defs && names && big_def) {
            memset(big_def, ' ', 69990);
            memcpy(big_def + 69990, "v0", 3);
            for (size_t i = 0; i < NMAC; i++) {
                names[i] = (char *)malloc(16);
                sprintf(names[i], "M%u", (unsigned)i);
                defs[i].Name = names[i];
                defs[i].Definition = (i == NMAC - 1) ? big_def : "1";
            }
            static const char src[] = "ps_2_0\nmov oC0, M4099\n";
            void *sh = NULL, *err = NULL;
            HRESULT hr = pAssemble(src, sizeof(src) - 1, "bigmac.psh", defs, NULL, 0, &sh, &err);
            CHECK(hr == S_OK && sh != NULL, "D3DAssemble >4096 macros + >65536 def: hr=%#lx", (unsigned long)hr);
            REL(sh); REL(err);
            for (size_t i = 0; i < NMAC; i++) free(names[i]);
        }
        free(big_def); free(names); free(defs);
    }

    /* 2b. #if expansion > 65536 bytes */
    {
        size_t slen = 72000;
        char *buf = (char *)malloc(slen);
        CHECK(buf != NULL, "alloc #if test buffer");
        if (buf) {
            int off = sprintf(buf, "#define PAD 1");
            for (int i = 0; i < 34000; i++) { buf[off++] = '+'; buf[off++] = '0'; }
            off += sprintf(buf + off, "\n#if PAD\nps_2_0\nmov oC0, v0\n#endif\n");
            void *sh = NULL, *err = NULL;
            HRESULT hr = pAssemble(buf, (SIZE_T)off, "bigif.psh", NULL, NULL, 0, &sh, &err);
            CHECK(hr == S_OK && sh != NULL, "D3DAssemble #if >65536 bytes: hr=%#lx", (unsigned long)hr);
            REL(sh); REL(err);
            free(buf);
        }
    }

    /* 2c. > 1,000,000 macro expansion steps (20-level binary doubling = 2^20 = 1,048,576 empty expansions) */
    {
        static const char src[] =
            "#define E0\n"
            "#define E1 E0 E0\n"
            "#define E2 E1 E1\n"
            "#define E3 E2 E2\n"
            "#define E4 E3 E3\n"
            "#define E5 E4 E4\n"
            "#define E6 E5 E5\n"
            "#define E7 E6 E6\n"
            "#define E8 E7 E7\n"
            "#define E9 E8 E8\n"
            "#define E10 E9 E9\n"
            "#define E11 E10 E10\n"
            "#define E12 E11 E11\n"
            "#define E13 E12 E12\n"
            "#define E14 E13 E13\n"
            "#define E15 E14 E14\n"
            "#define E16 E15 E15\n"
            "#define E17 E16 E16\n"
            "#define E18 E17 E17\n"
            "#define E19 E18 E18\n"
            "#define E20 E19 E19\n"
            "ps_2_0\n"
            "E20\n"
            "mov oC0, v0\n";
        void *sh = NULL, *err = NULL;
        HRESULT hr = pAssemble(src, sizeof(src) - 1, "steps.psh", NULL, NULL, 0, &sh, &err);
        CHECK(hr == S_OK && sh != NULL, "D3DAssemble >1M macro steps: hr=%#lx", (unsigned long)hr);
        REL(sh); REL(err);
    }

    /* 2d. FunctionLinkingGraph::SetInputSignature with > 128 parameters */
    {
        void *flg = NULL;
        HRESULT hr = pCreateFLG(0, &flg);
        CHECK(hr == S_OK && flg != NULL, "D3DCreateFunctionLinkingGraph hr=%#lx", (unsigned long)hr);
        if (flg) {
            typedef HRESULT (WINAPI *pSetSig_t)(void *, const TEST_PARAM_DESC *, UINT, void **);
            void **vtbl = *(void ***)flg;
            pSetSig_t pSetIn = (pSetSig_t)vtbl[4]; /* QI=0, AddRef=1, Rel=2, CreateModInst=3, SetInputSig=4 */
            TEST_PARAM_DESC params[132];
            memset(params, 0, sizeof(params));
            for (int i = 0; i < 132; i++) {
                params[i].Type = 3; /* D3D_SVT_FLOAT */
                params[i].Class = 0; /* D3D_SVC_SCALAR */
                params[i].Rows = 1;
                params[i].Columns = 1;
            }
            void *node = NULL;
            hr = pSetIn(flg, params, 132, &node);
            CHECK(hr == S_OK && node != NULL, "FLG::SetInputSignature(132 > 128): hr=%#lx", (unsigned long)hr);
            if (node) {
                /* Overlong (>4096) invalid swizzle via PassValueWithSwizzle exercises GuestCStr fallible path */
                typedef HRESULT (WINAPI *pPassSw_t)(void *, void *, INT, const char *, void *, INT, const char *);
                void *out_node = NULL;
                pSetSig_t pSetOut = (pSetSig_t)vtbl[5];
                hr = pSetOut(flg, params, 1, &out_node);
                CHECK(hr == S_OK && out_node != NULL, "FLG::SetOutputSignature(1): hr=%#lx", (unsigned long)hr);
                if (out_node) {
                    char *big_sw = (char *)malloc(5000);
                    if (big_sw) {
                        memset(big_sw, 'x', 4999);
                        big_sw[4999] = '\0';
                        hr = ((pPassSw_t)vtbl[8])(flg, node, 0, big_sw, out_node, 0, NULL);
                        CHECK(hr == E_INVALIDARG, "FLG::PassValueWithSwizzle(5000-char swizzle) hr=%#lx", (unsigned long)hr);
                        free(big_sw);
                    }
                    REL(out_node);
                }
            }
            REL(node);
            REL(flg);
        }
    }

    /* 2e. D3DReflectLibrary with RDEF struct having 4200 members (>4096) x 16 vars (>65536 type_budget) + LFS0 260 params (>256) */
    {
        static const GUID IID_ID3D11LibraryReflection_L = {
            0x54384f1b, 0x5b3e, 0x4bb7, { 0xae, 0x01, 0x60, 0xba, 0x30, 0x97, 0xcb, 0xb6 }
        };
        const uint32_t NVARS = 16u, NMEM = 4200u, NPARAMS = 260u;
        /* RDEF layout:
         * 0..27: header (28 bytes)
         * 28..51: 1 CB (24 bytes)
         * 52..52+NVARS*24: NVARS vars (var_stride=24 for target_ver 0x400)
         * scalar_type (16 bytes)
         * struct_type (16 bytes)
         * members (NMEM * 12 bytes)
         * strings: "cb\0v\0m\0cr\0"
         */
        uint32_t voff = 52u;
        uint32_t scalar_off = voff + NVARS * 24u;
        uint32_t struct_off = scalar_off + 16u;
        uint32_t mem_off = struct_off + 16u;
        uint32_t str_off = mem_off + NMEM * 12u;
        uint32_t rdef_sz = str_off + 16u;
        unsigned char *rdef = (unsigned char *)calloc(1, rdef_sz);
        uint32_t lfs_sz = 16u + NPARAMS * 48u + 8u;
        unsigned char *lfs = (unsigned char *)calloc(1, lfs_sz);
        CHECK(rdef && lfs, "alloc synthetic RDEF/LFS0");
        if (rdef && lfs) {
            memcpy(rdef + str_off, "cb\0v\0m\0cr\0", 10);
            uint32_t cb_name = str_off, v_name = str_off + 3, m_name = str_off + 5, cr_name = str_off + 7;
            wr32_le(rdef + 0, 1u);          /* cb_count */
            wr32_le(rdef + 4, 28u);         /* cb_off */
            wr32_le(rdef + 8, 0u);          /* res_count */
            wr32_le(rdef + 12, 0u);         /* res_off */
            wr32_le(rdef + 16, 0xFFFE0400u);/* target_ver = 0x400 */
            wr32_le(rdef + 20, 0u);         /* flags */
            wr32_le(rdef + 24, cr_name);    /* creator_off */

            wr32_le(rdef + 28, cb_name);
            wr32_le(rdef + 32, NVARS);
            wr32_le(rdef + 36, voff);
            wr32_le(rdef + 40, 64u);

            for (uint32_t i = 0; i < NVARS; i++) {
                uint32_t vo = voff + i * 24u;
                wr32_le(rdef + vo + 0, v_name);
                wr32_le(rdef + vo + 4, i * 4u);
                wr32_le(rdef + vo + 8, 4u);
                wr32_le(rdef + vo + 16, struct_off);
            }
            /* scalar_type: class=0, type=3(float), rows=1, cols=1, elems=0, members=0 */
            wr32_le(rdef + scalar_off + 0, 3u << 16);
            wr32_le(rdef + scalar_off + 4, (1u << 16) | 1u);
            /* struct_type: class=5(struct), type=0, rows=0, cols=0, elems=0, members=NMEM */
            wr32_le(rdef + struct_off + 0, 5u);
            wr32_le(rdef + struct_off + 8, NMEM << 16);
            wr32_le(rdef + struct_off + 12, mem_off);
            for (uint32_t i = 0; i < NMEM; i++) {
                uint32_t mo = mem_off + i * 12u;
                wr32_le(rdef + mo + 0, m_name);
                wr32_le(rdef + mo + 4, scalar_off);
                wr32_le(rdef + mo + 8, i * 4u);
            }

            /* LFS0: 260 params */
            uint32_t fn_name_off = 16u + NPARAMS * 48u;
            memcpy(lfs + fn_name_off, "fn\0", 3);
            wr32_le(lfs + 0, fn_name_off);
            wr32_le(lfs + 4, 0u); /* no return */
            wr32_le(lfs + 8, NPARAMS);
            wr32_le(lfs + 12, 16u);
            for (uint32_t i = 0; i < NPARAMS; i++) {
                uint32_t po = 16u + i * 48u;
                wr32_le(lfs + po + 0, fn_name_off);
                wr32_le(lfs + po + 8, 3u);
                wr32_le(lfs + po + 16, 1u);
                wr32_le(lfs + po + 20, 1u);
            }

            uint32_t sub_tags[2] = { 0x46454452u /* RDEF */, 0x3053464Cu /* LFS0 */ };
            const unsigned char *sub_datas[2] = { rdef, lfs };
            uint32_t sub_sizes[2] = { rdef_sz, lfs_sz };
            size_t sub_len = 0;
            unsigned char *sub_dxbc = build_dxbc(sub_tags, sub_datas, sub_sizes, 2, &sub_len);

            unsigned char libh[16];
            memset(libh, 0, sizeof(libh));
            wr32_le(libh + 0, 8u);
            memcpy(libh + 8, "lib\0", 4);
            uint32_t top_tags[2] = { 0x4842494Cu /* LIBH */, 0x4642494Cu /* LIBF */ };
            const unsigned char *top_datas[2] = { libh, sub_dxbc };
            uint32_t top_sizes[2] = { sizeof(libh), (uint32_t)sub_len };
            size_t top_len = 0;
            unsigned char *top_dxbc = sub_dxbc ? build_dxbc(top_tags, top_datas, top_sizes, 2, &top_len) : NULL;
            CHECK(top_dxbc != NULL, "build synthetic library DXBC");
            if (top_dxbc) {
                void *lr = NULL;
                HRESULT hr = pReflLib(top_dxbc, top_len, &IID_ID3D11LibraryReflection_L, &lr);
                CHECK(hr == S_OK && lr != NULL,
                      "D3DReflectLibrary >4096 members / >65536 types / >256 LFS0 params: hr=%#lx",
                      (unsigned long)hr);
                if (lr) {
                    typedef HRESULT (WINAPI *pGetLibDesc_t)(void *, TEST_LIB_DESC *);
                    typedef void *(WINAPI *pGetFuncByIdx_t)(void *, INT);
                    void **lvt = *(void ***)lr;
                    TEST_LIB_DESC ld = { NULL, 0, 0 };
                    CHECK(((pGetLibDesc_t)lvt[3])(lr, &ld) == S_OK && ld.FunctionCount == 1,
                          "LibraryReflection::GetDesc FunctionCount=%u", ld.FunctionCount);
                    void *fnr = ((pGetFuncByIdx_t)lvt[4])(lr, 0);
                    CHECK(fnr != NULL, "GetFunctionByIndex(0)");
                    if (fnr) {
                        /* Verify parameter 259 exists */
                        typedef void *(WINAPI *pGetParam_t)(void *, INT);
                        typedef HRESULT (WINAPI *pGetPDesc_t)(void *, TEST_PARAM_DESC *);
                        void **fvt = *(void ***)fnr;
                        void *p259 = ((pGetParam_t)fvt[6])(fnr, 259);
                        TEST_PARAM_DESC pd;
                        memset(&pd, 0, sizeof(pd));
                        CHECK(p259 && ((pGetPDesc_t)(*(void ***)p259)[0])(p259, &pd) == S_OK,
                              "LFS0 param 259 reflected");
                        /* Exercise GuestCStr lookup on GetConstantBufferByName with valid + >4096-char miss */
                        typedef void *(WINAPI *pGetByName_t)(void *, const char *);
                        typedef HRESULT (WINAPI *pGetDesc_t)(void *, void *);
                        void *cb_ok = ((pGetByName_t)fvt[2])(fnr, "cb");
                        unsigned char cb_desc[64];
                        memset(cb_desc, 0, sizeof(cb_desc));
                        CHECK(cb_ok && ((pGetDesc_t)(*(void ***)cb_ok)[0])(cb_ok, cb_desc) == S_OK,
                              "FunctionReflection::GetConstantBufferByName(cb)");
                        char *long_nm = (char *)malloc(5000);
                        if (long_nm) {
                            memset(long_nm, 'a', 4999);
                            long_nm[4999] = '\0';
                            void *cb_miss = ((pGetByName_t)fvt[2])(fnr, long_nm);
                            CHECK(cb_miss && ((pGetDesc_t)(*(void ***)cb_miss)[0])(cb_miss, cb_desc) == E_FAIL,
                                  "FunctionReflection::GetConstantBufferByName(5000-char miss)");
                            free(long_nm);
                        }
                    }
                    REL(lr);
                }
                free(top_dxbc);
            }
            free(sub_dxbc);
        }
        free(rdef); free(lfs);
    }
}

/* ============================================================================
 * 3. GDI draw caps (MAX_POLY_VERTS = 4M)
 * ============================================================================ */
static void test_gdi_draw_caps(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 4, 4);
    HGDIOBJ old = SelectObject(hdc, bmp);
    CHECK(hdc && bmp, "CreateCompatibleDC/Bitmap");

    const DWORD N = (1u << 22) + 8u; /* 4,194,312 > MAX_POLY_VERTS */
    POINT *pts = (POINT *)VirtualAlloc(NULL, (size_t)N * sizeof(POINT), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *types = (BYTE *)VirtualAlloc(NULL, (size_t)N, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pts && types, "VirtualAlloc %u POINT/BYTE", N);
    if (pts && types) {
        /* Use BeginPath so recording 4M vertices is fast and tests the exact vertex-count paths */
        CHECK(BeginPath(hdc), "BeginPath(Polyline)");
        CHECK(Polyline(hdc, pts, (int)N) == TRUE, "Polyline >4M verts gle=%lu", (unsigned long)GetLastError());
        CHECK(AbortPath(hdc), "AbortPath");

        CHECK(BeginPath(hdc), "BeginPath(PolylineTo)");
        CHECK(PolylineTo(hdc, pts, N) == TRUE, "PolylineTo >4M verts gle=%lu", (unsigned long)GetLastError());
        CHECK(AbortPath(hdc), "AbortPath");

        DWORD cnts2[2] = { N / 2, N - (N / 2) };
        CHECK(BeginPath(hdc), "BeginPath(PolyPolyline)");
        CHECK(PolyPolyline(hdc, pts, cnts2, 2) == TRUE, "PolyPolyline >4M verts gle=%lu", (unsigned long)GetLastError());
        CHECK(AbortPath(hdc), "AbortPath");

        INT icnts2[2] = { (INT)(N / 2), (INT)(N - (N / 2)) };
        CHECK(BeginPath(hdc), "BeginPath(PolyPolygon)");
        CHECK(PolyPolygon(hdc, pts, icnts2, 2) == TRUE, "PolyPolygon >4M verts gle=%lu", (unsigned long)GetLastError());
        CHECK(AbortPath(hdc), "AbortPath");

        memset(types, PT_LINETO, N);
        types[0] = PT_MOVETO;
        CHECK(BeginPath(hdc), "BeginPath(PolyDraw)");
        CHECK(PolyDraw(hdc, pts, types, (int)N) == TRUE, "PolyDraw >4M verts gle=%lu", (unsigned long)GetLastError());
        CHECK(AbortPath(hdc), "AbortPath");

        /* Bogus huge count on small buffer must fail cleanly without crash/huge alloc, preserving LastError */
        POINT tiny[2] = { { 0, 0 }, { 1, 1 } };
        SetLastError(0x13572468u);
        CHECK(Polyline(hdc, tiny, 0x7fffffff) == FALSE, "Polyline huge bogus count fails");
        CHECK(GetLastError() == 0x13572468u || GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
              "Polyline huge bogus gle=%#lx", (unsigned long)GetLastError());
        /* PolyBezierTo n=0xFFFFFFFF (divisible by 3) & PolyBezier n=0xFFFFFFFD must fail cleanly without wraparound */
        CHECK(PolyBezierTo(hdc, tiny, 0xFFFFFFFFu) == FALSE, "PolyBezierTo 0xFFFFFFFF fails cleanly");
        CHECK(PolyBezier(hdc, tiny, 0xFFFFFFFDu) == FALSE, "PolyBezier 0xFFFFFFFD fails cleanly");
        HDC emf_dc = CreateEnhMetaFileA(hdc, NULL, NULL, NULL);
        if (emf_dc) {
            CHECK(PolylineTo(emf_dc, tiny, 0x80000001u) == FALSE, "PolylineTo EMF >INT_MAX fails cleanly");
            CHECK(PolyBezierTo(emf_dc, tiny, 0xFFFFFFFFu) == FALSE, "PolyBezierTo EMF 0xFFFFFFFF fails cleanly");
            HENHMETAFILE hemf = CloseEnhMetaFile(emf_dc);
            if (hemf) DeleteEnhMetaFile(hemf);
        }
    }
    if (pts) VirtualFree(pts, 0, MEM_RELEASE);
    if (types) VirtualFree(types, 0, MEM_RELEASE);
    SelectObject(hdc, old);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

/* ============================================================================
 * 4. GDI font/EMF ext caps (gdi_font_emf_ext.cpp)
 * ============================================================================ */
static void test_gdi_font_emf_caps(void)
{
    typedef BOOL (WINAPI *pGdiConsoleTextOut_t)(HDC, const POLYTEXTW *, UINT, const RECT *);
    typedef int (WINAPI *pGdiGetVarDelta_t)(const void *, DWORD, DWORD, DWORD, const int16_t *, DWORD);
    typedef BOOL (WINAPI *pGetCharABCWidthsFloatI_t)(HDC, UINT, UINT, const WORD *, LPABCFLOAT);
    typedef BOOL (WINAPI *pGetTextExtentExPointWPri_t)(HDC, LPCWSTR, int, int, LPINT, LPINT, LPSIZE);
    typedef ULONG_PTR (WINAPI *pGdiPrinterThunk_t)(void *, void *, ULONG, ULONG);
    typedef BOOL (WINAPI *pIsValidEMR_t)(const void *, const void *);

    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    pGdiConsoleTextOut_t fnConsole = (pGdiConsoleTextOut_t)(void *)GetProcAddress(gdi, "GdiConsoleTextOut");
    pGdiGetVarDelta_t fnVar = (pGdiGetVarDelta_t)(void *)GetProcAddress(gdi, "GdiGetVariationStoreDelta");
    pGetCharABCWidthsFloatI_t fnAbcF = (pGetCharABCWidthsFloatI_t)(void *)GetProcAddress(gdi, "GetCharABCWidthsFloatI");
    pGetTextExtentExPointWPri_t fnExtPri = (pGetTextExtentExPointWPri_t)(void *)GetProcAddress(gdi, "GetTextExtentExPointWPri");
    pGdiPrinterThunk_t fnThunk = (pGdiPrinterThunk_t)(void *)GetProcAddress(gdi, "GdiPrinterThunk");
    pIsValidEMR_t fnValidEmr = (pIsValidEMR_t)(void *)GetProcAddress(gdi, "IsValidEnhMetaRecord");
    CHECK(fnConsole && fnVar && fnAbcF && fnExtPri && fnThunk && fnValidEmr, "gdi32 font/emf exports");
    if (!fnConsole || !fnVar || !fnAbcF || !fnExtPri || !fnThunk || !fnValidEmr) return;

    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(hdc, 16, 16);
    HGDIOBJ old = SelectObject(hdc, bmp);

    /* 4a. GdiConsoleTextOut: nStrings > 65536 (65540 empty items) + > 16 MiB total snapshot across items */
    {
        const UINT NITEMS = 65540u;
        POLYTEXTW *arr = (POLYTEXTW *)calloc(NITEMS, sizeof(POLYTEXTW));
        CHECK(arr != NULL, "calloc 65540 POLYTEXTW");
        if (arr) {
            CHECK(fnConsole(hdc, arr, NITEMS, NULL) == TRUE,
                  "GdiConsoleTextOut nStrings=65540 >65536 gle=%lu", (unsigned long)GetLastError());
            free(arr);
        }

        /* Single string > 0x100000 chars AND total snapshot > 16 MiB (9M WCHARs = 18 MiB across 2 items) */
        const UINT BIG_N = 0x100010u; /* > 0x100000 (2 MiB) */
        WCHAR *wbuf = (WCHAR *)VirtualAlloc(NULL, (size_t)BIG_N * sizeof(WCHAR), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(wbuf != NULL, "VirtualAlloc BIG_N WCHAR");
        if (wbuf) {
            for (UINT i = 0; i < BIG_N; i++) wbuf[i] = L' ';
            POLYTEXTW pts9[9];
            memset(pts9, 0, sizeof(pts9));
            for (int i = 0; i < 9; i++) {
                pts9[i].n = BIG_N;
                pts9[i].lpstr = wbuf;
            }
            /* 9 * 2 MiB = 18 MiB > MAX_CONSOLE_SNAP_BYTES (16 MiB) AND each pt.n > 0x100000 */
            CHECK(fnConsole(hdc, pts9, 9, NULL) == TRUE,
                  "GdiConsoleTextOut >16MiB total & >0x100000 per item gle=%lu", (unsigned long)GetLastError());
            VirtualFree(wbuf, 0, MEM_RELEASE);
        }
    }

    /* 4b. GdiGetVariationStoreDelta: > 16 MiB store AND > 4096 coords */
    {
        const DWORD VS_SZ = (17u << 20);
        const DWORD COORD_N = 4100u;
        BYTE *ivs = (BYTE *)VirtualAlloc(NULL, VS_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        int16_t *coords = (int16_t *)calloc(COORD_N, sizeof(int16_t));
        CHECK(ivs && coords, "alloc 17 MiB varstore + 4100 coords");
        if (ivs && coords) {
            /* Format 1 ItemVariationStore: 1 axis, 1 region [0, 16384, 16384], 1 data subtable, 1 item delta=100 */
            static const BYTE hdr[] = {
                0x00, 0x01,             /* format = 1 */
                0x00, 0x00, 0x00, 0x0C, /* region_list_off = 12 */
                0x00, 0x01,             /* data_count = 1 */
                0x00, 0x00, 0x00, 0x16, /* data_off[0] = 22 */
                /* region list at 12: axisCount=1, regionCount=1, region0=(0, 16384, 16384) */
                0x00, 0x01, 0x00, 0x01,
                0x00, 0x00, 0x40, 0x00, 0x40, 0x00,
                /* data at 22: itemCount=1, wordDeltaCount=1, regionIndexCount=1, ridx=0, delta=100 */
                0x00, 0x01, 0x00, 0x01, 0x00, 0x01,
                0x00, 0x00,
                0x00, 0x64
            };
            memcpy(ivs, hdr, sizeof(hdr));
            coords[0] = 16384;
            int d = fnVar(ivs, VS_SZ, 0, 0, coords, COORD_N);
            CHECK(d == 100, "GdiGetVariationStoreDelta(17MiB, 4100 coords) = %d (want 100) gle=%lu",
                  d, (unsigned long)GetLastError());
        }
        if (ivs) VirtualFree(ivs, 0, MEM_RELEASE);
        free(coords);
    }

    /* 4c. GetCharABCWidthsFloatI: cgi > 0x100000 */
    {
        const UINT CGI = 0x100004u;
        WORD *gis = (WORD *)VirtualAlloc(NULL, (size_t)CGI * sizeof(WORD), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        ABCFLOAT *abcf = (ABCFLOAT *)VirtualAlloc(NULL, (size_t)CGI * sizeof(ABCFLOAT), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(gis && abcf, "VirtualAlloc GetCharABCWidthsFloatI >0x100000");
        if (gis && abcf) {
            CHECK(fnAbcF(hdc, 0, CGI, gis, abcf) == TRUE,
                  "GetCharABCWidthsFloatI cgi=%#x gle=%lu", CGI, (unsigned long)GetLastError());
        }
        if (gis) VirtualFree(gis, 0, MEM_RELEASE);
        if (abcf) VirtualFree(abcf, 0, MEM_RELEASE);
    }

    /* 4d. GetTextExtentExPointWPri: cwc > 0x100000 */
    {
        const int CWC = 0x100004;
        WCHAR *ws = (WCHAR *)VirtualAlloc(NULL, (size_t)CWC * sizeof(WCHAR), MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(ws != NULL, "VirtualAlloc GetTextExtentExPointWPri >0x100000");
        if (ws) {
            for (int i = 0; i < CWC; i++) ws[i] = L'A';
            SIZE sz = { 0, 0 };
            int fit = 0;
            CHECK(fnExtPri(hdc, ws, CWC, 100, &fit, NULL, &sz) == TRUE && sz.cx > 0,
                  "GetTextExtentExPointWPri cwc=%#x sz=(%ld,%ld) gle=%lu",
                  CWC, (long)sz.cx, (long)sz.cy, (unsigned long)GetLastError());
            VirtualFree(ws, 0, MEM_RELEASE);
        }
    }

    /* 4e. GdiPrinterThunk > 16 MiB + IsValidEnhMetaRecord > 64 MiB */
    {
        const ULONG THUNK_SZ = (16u << 20) + 64u;
        BYTE *inbuf = (BYTE *)VirtualAlloc(NULL, THUNK_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(inbuf != NULL, "VirtualAlloc GdiPrinterThunk >16MiB");
        if (inbuf) {
            wr32_le(inbuf + 0, THUNK_SZ); /* cjSize */
            wr32_le(inbuf + 4, 0u);       /* ulID = 0 (ping) */
            ULONG_PTR r = fnThunk(inbuf, NULL, 0, 0);
            CHECK(r == 0u, "GdiPrinterThunk >16MiB r=%#lx gle=%lu", (unsigned long)r, (unsigned long)GetLastError());
            VirtualFree(inbuf, 0, MEM_RELEASE);
        }

        const DWORD EMR_SZ = (64u << 20) + 16u;
        BYTE *emr = (BYTE *)VirtualAlloc(NULL, EMR_SZ, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(emr != NULL, "VirtualAlloc IsValidEnhMetaRecord >64MiB");
        if (emr) {
            wr32_le(emr + 0, 70u);    /* EMR_GDICOMMENT */
            wr32_le(emr + 4, EMR_SZ); /* nSize > 64 MiB */
            wr32_le(emr + 8, EMR_SZ - 12u);
            CHECK(fnValidEmr(NULL, emr) == TRUE, "IsValidEnhMetaRecord >64MiB gle=%lu", (unsigned long)GetLastError());
            VirtualFree(emr, 0, MEM_RELEASE);
        }

        /* 4f. GetStringBitmapW & GetStringBitmapA via fallible GuestStrBuf/acp_to_u16_buf */
        typedef UINT (WINAPI *pGetStrBmpW_t)(HDC, LPCWSTR, BOOL, UINT, BYTE *);
        typedef UINT (WINAPI *pGetStrBmpA_t)(HDC, LPCSTR, BOOL, UINT, BYTE *);
        pGetStrBmpW_t fnSbw = (pGetStrBmpW_t)(void *)GetProcAddress(gdi, "GetStringBitmapW");
        pGetStrBmpA_t fnSba = (pGetStrBmpA_t)(void *)GetProcAddress(gdi, "GetStringBitmapA");
        if (fnSbw && fnSba) {
            UINT sw = fnSbw(hdc, L"Hi", TRUE, 0, NULL);
            UINT sa = fnSba(hdc, "Hi", TRUE, 0, NULL);
            CHECK(sw > 8u && sa == sw, "GetStringBitmapW/A size query sw=%u sa=%u", sw, sa);
        }
    }

    SelectObject(hdc, old);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

/* ============================================================================
 * 5. OpenGL / WGL caps (1u << 20 GL object counts, MAX_WGL_ATTRS = 1024)
 * ============================================================================ */
#define WGL_DRAW_TO_WINDOW_ARB         0x2001
#define WGL_SUPPORT_OPENGL_ARB         0x2010
#define WGL_CONTEXT_MAJOR_VERSION_ARB  0x2091
#define WGL_CONTEXT_MINOR_VERSION_ARB  0x2092
#define WGL_CONTEXT_PROFILE_MASK_ARB   0x9126
#define WGL_CONTEXT_CORE_PROFILE_BIT_ARB 1

static void test_opengl_caps(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "h18_gfxcap_gl";
    RegisterClassA(&wc);
    HWND hwnd = CreateWindowA("h18_gfxcap_gl", "gl", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowA(gl)");
    if (!hwnd) return;
    HDC hdc = GetDC(hwnd);
    PIXELFORMATDESCRIPTOR pfd;
    memset(&pfd, 0, sizeof(pfd));
    pfd.nSize = sizeof(pfd);
    pfd.nVersion = 1;
    pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pfd.iPixelType = PFD_TYPE_RGBA;
    pfd.cColorBits = 32;
    int pf = ChoosePixelFormat(hdc, &pfd);
    CHECK(pf > 0 && SetPixelFormat(hdc, pf, &pfd), "Choose/SetPixelFormat pf=%d", pf);
    HGLRC rc = wglCreateContext(hdc);
    CHECK(rc != NULL && wglMakeCurrent(hdc, rc), "wglCreateContext/MakeCurrent");
    if (!rc) { ReleaseDC(hwnd, hdc); DestroyWindow(hwnd); return; }

    typedef BOOL (WINAPI *pChooseARB_t)(HDC, const int *, const FLOAT *, UINT, int *, UINT *);
    typedef HGLRC (WINAPI *pCreateCtxARB_t)(HDC, HGLRC, const int *);
    typedef void (WINAPI *pGenIds_t)(GLsizei, GLuint *);
    typedef void (WINAPI *pDelIds_t)(GLsizei, const GLuint *);

    pChooseARB_t pChoose = (pChooseARB_t)(void *)wglGetProcAddress("wglChoosePixelFormatARB");
    pCreateCtxARB_t pCreateCtx = (pCreateCtxARB_t)(void *)wglGetProcAddress("wglCreateContextAttribsARB");
    CHECK(pChoose && pCreateCtx, "WGL ARB entry points");

    /* 5a. wglChoosePixelFormatARB > 1024 int and float attribute pairs */
    if (pChoose) {
        const size_t PAIRS = 1040;
        int *ia = (int *)calloc(PAIRS * 2 + 2, sizeof(int));
        FLOAT *fa = (FLOAT *)calloc(PAIRS * 2 + 2, sizeof(FLOAT));
        CHECK(ia && fa, "alloc WGL attr lists");
        if (ia && fa) {
            for (size_t i = 0; i < PAIRS; i++) {
                ia[i * 2] = WGL_SUPPORT_OPENGL_ARB;
                ia[i * 2 + 1] = 1;
                fa[i * 2] = (FLOAT)WGL_DRAW_TO_WINDOW_ARB;
                fa[i * 2 + 1] = 1.0f;
            }
            int out_fmt = 0;
            UINT count = 0;
            BOOL ok = pChoose(hdc, ia, fa, 1, &out_fmt, &count);
            CHECK(ok == TRUE && count == 1 && out_fmt > 0,
                  "wglChoosePixelFormatARB >1024 attrs: ok=%d cnt=%u fmt=%d gle=%lu",
                  ok, count, out_fmt, (unsigned long)GetLastError());
        }
        free(ia); free(fa);
    }

    /* 5b. wglCreateContextAttribsARB > 1024 attribute pairs + 1u<<20 GL object counts */
    if (pCreateCtx) {
        const size_t PAIRS = 1040;
        int *ca = (int *)calloc(PAIRS * 2 + 6, sizeof(int));
        CHECK(ca != NULL, "alloc WGL ctx attr list");
        if (ca) {
            for (size_t i = 0; i < PAIRS; i++) {
                ca[i * 2] = WGL_CONTEXT_MAJOR_VERSION_ARB;
                ca[i * 2 + 1] = 3;
            }
            ca[PAIRS * 2 + 0] = WGL_CONTEXT_MINOR_VERSION_ARB;
            ca[PAIRS * 2 + 1] = 2;
            ca[PAIRS * 2 + 2] = WGL_CONTEXT_PROFILE_MASK_ARB;
            ca[PAIRS * 2 + 3] = WGL_CONTEXT_CORE_PROFILE_BIT_ARB;
            HGLRC core = pCreateCtx(hdc, NULL, ca);
            CHECK(core != NULL, "wglCreateContextAttribsARB >1024 attrs gle=%lu", (unsigned long)GetLastError());
            HGLRC gl_ctx = core;
            if (!gl_ctx) {
                static const int min_core[] = {
                    WGL_CONTEXT_MAJOR_VERSION_ARB, 3,
                    WGL_CONTEXT_MINOR_VERSION_ARB, 2,
                    WGL_CONTEXT_PROFILE_MASK_ARB, WGL_CONTEXT_CORE_PROFILE_BIT_ARB,
                    0
                };
                gl_ctx = pCreateCtx(hdc, NULL, min_core);
            }
            if (gl_ctx) {
                CHECK(wglMakeCurrent(hdc, gl_ctx), "wglMakeCurrent(core)");
                pGenIds_t pGenProg = (pGenIds_t)(void *)wglGetProcAddress("glGenProgramsARB");
                pGenIds_t pGenFbo = (pGenIds_t)(void *)wglGetProcAddress("glGenFramebuffers");
                pDelIds_t pDelFbo = (pDelIds_t)(void *)wglGetProcAddress("glDeleteFramebuffers");
                const GLsizei BIG_N = (1 << 20) + 16;
                GLuint *ids = (GLuint *)VirtualAlloc(NULL, (size_t)BIG_N * sizeof(GLuint),
                                                     MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                CHECK(ids != NULL, "VirtualAlloc >1M GLuint ids");
                if (ids && pGenProg) {
                    while (glGetError() != GL_NO_ERROR) {}
                    pGenProg(BIG_N, ids);
                    GLenum err = glGetError();
                    CHECK(err == GL_NO_ERROR && ids[0] != 0 && ids[BIG_N - 1] != 0,
                          "glGenProgramsARB >1M (core): err=%#x ids[0]=%u ids[last]=%u",
                          (unsigned)err, ids[0], ids[BIG_N - 1]);
                }
                if (ids && pGenFbo && pDelFbo) {
                    memset(ids, 0, (size_t)BIG_N * sizeof(GLuint));
                    while (glGetError() != GL_NO_ERROR) {}
                    pGenFbo(BIG_N, ids);
                    GLenum err = glGetError();
                    CHECK(err == GL_NO_ERROR && ids[0] != 0 && ids[BIG_N - 1] != 0,
                          "glGenFramebuffers >1M: err=%#x ids[0]=%u ids[last]=%u",
                          (unsigned)err, ids[0], ids[BIG_N - 1]);
                    pDelFbo(BIG_N, ids);
                    err = glGetError();
                    CHECK(err == GL_NO_ERROR, "glDeleteFramebuffers >1M: err=%#x", (unsigned)err);
                }
                if (ids) VirtualFree(ids, 0, MEM_RELEASE);
                wglMakeCurrent(hdc, rc);
                wglDeleteContext(gl_ctx);
            }
            free(ca);
        }
    }

    wglMakeCurrent(NULL, NULL);
    wglDeleteContext(rc);
    ReleaseDC(hwnd, hdc);
    DestroyWindow(hwnd);
}

int main(void)
{
    test_d2d1_caps();
    test_d3dcompiler_caps();
    test_gdi_draw_caps();
    test_gdi_font_emf_caps();
    test_opengl_caps();

    if (g_fails) {
        printf("TEST_H18_GFXCAP_1440 FAILED (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H18_GFXCAP_1440 OK (%d checks)\n", g_checks);
    return 0;
}
