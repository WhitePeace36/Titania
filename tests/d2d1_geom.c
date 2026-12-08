/* Direct2D's geometry operations (src/d2d1_clip.cpp, src/d2d1_geom.cpp): CombineWithGeometry and Outline into
 * sinks the program implements itself, CompareWithGeometry, Tessellate; meshes, drawn on DXVK's D3D11 and read
 * back (not with "d2d1_geom.exe nogpu"). Results are checked by area, bounds and point containment. */
#define COBJMACROS
#define CINTERFACE
#include <stdio.h>
#include <math.h>
#include <float.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi.h>
#include <d2d1_1.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define G(x) ((ID2D1Geometry *)(x))
#define REL(x) IUnknown_Release((IUnknown *)(x))
typedef D2D1_POINT_2F P;

static ID2D1Factory *factory, *factory2;

/* ---- the program's own sink: records the figures and checks the order of the calls ---- */
enum { MAX_PTS = 1 << 18, MAX_FIGS = 1 << 14 };
static P pts[MAX_PTS];
static int fig[MAX_FIGS + 1], nfig;          /* figure i: pts[fig[i]] .. pts[fig[i + 1]] */
static int calls, modes, closes, in_figure, order_ok;
static D2D1_FILL_MODE got_mode;

static HRESULT WINAPI sink_qi(void *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI sink_ref(void *t) { (void)t; return 1; }
static void WINAPI sink_mode(void *t, D2D1_FILL_MODE m) { (void)t; calls++; modes++; got_mode = m; if (nfig || in_figure) order_ok = 0; }
static void WINAPI sink_flags(void *t, D2D1_PATH_SEGMENT f) { (void)t; (void)f; calls++; }
static void WINAPI sink_begin(void *t, P p, D2D1_FIGURE_BEGIN b)
{
    (void)t; calls++;
    if (in_figure || modes != 1 || b != D2D1_FIGURE_BEGIN_FILLED || nfig == MAX_FIGS) { order_ok = 0; return; }
    in_figure = 1;
    fig[nfig + 1] = fig[nfig];
    pts[fig[nfig + 1]++] = p;
}
static void WINAPI sink_lines(void *t, const P *p, UINT32 n)
{
    (void)t; calls++;
    if (!in_figure || fig[nfig + 1] + n > MAX_PTS) { order_ok = 0; return; }
    memcpy(pts + fig[nfig + 1], p, n * sizeof *p);
    fig[nfig + 1] += n;
}
static void WINAPI sink_beziers(void *t, const D2D1_BEZIER_SEGMENT *b, UINT32 n) { (void)t; (void)b; (void)n; calls++; order_ok = 0; }
static void WINAPI sink_end(void *t, D2D1_FIGURE_END e)
{
    (void)t; calls++;
    if (!in_figure || e != D2D1_FIGURE_END_CLOSED) order_ok = 0;
    in_figure = 0;
    nfig++;
}
static HRESULT WINAPI sink_close(void *t) { (void)t; calls++; closes++; return S_OK; }
static const void *sink_vt[] = { sink_qi, sink_ref, sink_ref, sink_mode, sink_flags, sink_begin, sink_lines, sink_beziers, sink_end, sink_close };
static const void **sink_obj = sink_vt;
static ID2D1SimplifiedGeometrySink *new_sink(void)
{
    nfig = calls = modes = closes = in_figure = 0;
    fig[0] = 0;
    order_ok = 1;
    return (ID2D1SimplifiedGeometrySink *)&sink_obj;
}

/* winding number around p, and the distance to the nearest edge */
static int winding(const P *q, int n, double px, double py, double *dist)
{
    int w = 0;
    for (int i = 0; i < n; i++) {
        double ax = q[i].x, ay = q[i].y, bx = q[(i + 1) % n].x, by = q[(i + 1) % n].y, dx = bx - ax, dy = by - ay;
        double l = dx * dx + dy * dy, k = l > 0 ? ((px - ax) * dx + (py - ay) * dy) / l : 0;
        k = k < 0 ? 0 : k > 1 ? 1 : k;
        double d = hypot(ax + dx * k - px, ay + dy * k - py), c = dx * (py - ay) - dy * (px - ax);
        if (d < *dist) *dist = d;
        if (ay <= py) w += by > py && c > 0;
        else w -= by <= py && c < 0;
    }
    return w;
}
static int got_winding(double x, double y)
{
    double d = 1e30;
    int w = 0;
    for (int i = 0; i < nfig; i++) w += winding(pts + fig[i], fig[i + 1] - fig[i], x, y, &d);
    return w;
}
static double got_area(void)
{
    double a = 0;
    for (int f = 0; f < nfig; f++)
        for (int i = fig[f], e = fig[f + 1]; i < e; i++) {
            P p = pts[i], q = pts[i + 1 < e ? i + 1 : fig[f]];
            a += (double)p.x * q.y - (double)q.x * p.y;
        }
    return fabs(a) / 2;
}
static int got_bounds(float l, float t, float r, float b)
{
    float x0 = FLT_MAX, y0 = FLT_MAX, x1 = -FLT_MAX, y1 = -FLT_MAX;
    for (int i = 0; i < fig[nfig]; i++) { x0 = fminf(x0, pts[i].x); y0 = fminf(y0, pts[i].y); x1 = fmaxf(x1, pts[i].x); y1 = fmaxf(y1, pts[i].y); }
    return fabsf(x0 - l) < .01f && fabsf(y0 - t) < .01f && fabsf(x1 - r) < .01f && fabsf(y1 - b) < .01f;
}
#define ok_result(hr, figures, area, tol) do { double a_ = got_area(); \
    ok((hr) == S_OK && order_ok && modes == 1 && !closes && !in_figure && nfig == (figures) && fabs(a_ - (area)) <= (tol), \
       "%#lx, %d figures, area %f, order %d, modes %d, closes %d", (long)(hr), nfig, a_, order_ok, modes, closes); } while (0)
#define ok_fails(call, want) do { new_sink(); HRESULT h_ = (call); \
    ok(h_ == (want) && !calls, "%#lx instead of %#lx, %d calls of the sink", (long)h_, (long)(want), calls); } while (0)

/* ---- geometries ---- */
static ID2D1Geometry *rect(float l, float t, float r, float b)
{
    D2D1_RECT_F rc = { l, t, r, b };
    ID2D1RectangleGeometry *g = NULL;
    HRESULT hr = ID2D1Factory_CreateRectangleGeometry(factory, &rc, &g);
    ok(hr == S_OK && g, "rectangle: %#lx", hr);
    return G(g);
}
static ID2D1Geometry *ellipse(float x, float y, float rx, float ry)
{
    D2D1_ELLIPSE e = { { x, y }, rx, ry };
    ID2D1EllipseGeometry *g = NULL;
    HRESULT hr = ID2D1Factory_CreateEllipseGeometry(factory, &e, &g);
    ok(hr == S_OK && g, "ellipse: %#lx", hr);
    return G(g);
}
/* figures of n[i] points each, n ends with 0 */
static ID2D1Geometry *path(D2D1_FILL_MODE mode, D2D1_FIGURE_BEGIN begin, D2D1_FIGURE_END end, const P *p, const int *n)
{
    ID2D1PathGeometry *g = NULL;
    ID2D1GeometrySink *s = NULL;
    ID2D1Factory_CreatePathGeometry(factory, &g);
    HRESULT hr = ID2D1PathGeometry_Open(g, &s);
    ID2D1GeometrySink_SetFillMode(s, mode);
    for (; *n; p += *n++) {
        ID2D1GeometrySink_BeginFigure(s, p[0], begin);
        if (*n > 1) ID2D1GeometrySink_AddLines(s, p + 1, *n - 1);
        ID2D1GeometrySink_EndFigure(s, end);
    }
    hr = ID2D1GeometrySink_Close(s);
    ok(hr == S_OK, "path: %#lx", hr);
    REL(s);
    return G(g);
}
static ID2D1Geometry *star(int n, int step, float r, D2D1_FILL_MODE mode)
{
    P *p = malloc(n * sizeof *p);
    for (int i = 0; i < n; i++) { double a = 2 * M_PI * (i * step % n) / n; p[i] = (P){ (float)(r * cos(a)), (float)(r * sin(a)) }; }
    ID2D1Geometry *g = path(mode, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, p, (int[]){ n, 0 });
    free(p);
    return g;
}
static HRESULT combine(ID2D1Geometry *a, ID2D1Geometry *b, D2D1_COMBINE_MODE m, const D2D1_MATRIX_3X2_F *xf)
{
    return a->lpVtbl->CombineWithGeometry(a, b, m, xf, 0.1f, new_sink());
}
static HRESULT outline(ID2D1Geometry *a, const D2D1_MATRIX_3X2_F *xf) { return a->lpVtbl->Outline(a, xf, 0.1f, new_sink()); }

/* ---- an object of the program's that claims to be a geometry: only its IUnknown may be called ---- */
static int foreign_refs = 1;
static HRESULT WINAPI foreign_qi(void *t, REFIID iid, void **out)
{
    if (!IsEqualGUID(iid, &IID_IUnknown) && !IsEqualGUID(iid, &IID_ID2D1Geometry)) { *out = NULL; return E_NOINTERFACE; }
    foreign_refs++;
    *out = t;
    return S_OK;
}
static ULONG WINAPI foreign_addref(void *t) { (void)t; return ++foreign_refs; }
static ULONG WINAPI foreign_release(void *t) { (void)t; return --foreign_refs; }
static void WINAPI foreign_call(void *t) { (void)t; ok(0, "a method of a foreign geometry was called"); ExitProcess(1); }
#define F4 foreign_call, foreign_call, foreign_call, foreign_call
static const void *foreign_vt[] = { foreign_qi, foreign_addref, foreign_release, F4, F4, F4, F4 };
static const void **foreign_obj = foreign_vt;

/* one that says S_OK to everything and gives nothing */
static HRESULT WINAPI liar_qi(void *t, REFIID iid, void **out) { (void)t; (void)iid; *out = NULL; return S_OK; }
static const void *liar_vt[] = { liar_qi, foreign_addref, foreign_release, F4, F4, F4, F4 };
static const void **liar_obj = liar_vt;

static ID2D1Geometry *open_path(void)
{
    ID2D1PathGeometry *g = NULL;
    ID2D1Factory_CreatePathGeometry(factory, &g);
    return G(g);
}

static void test_combine(void)
{
    static const D2D1_MATRIX_3X2_F shift = { 1, 0, 0, 1, 5, 5 }, half = { .5f, 0, 0, .5f, 0, 0 };
    ID2D1Geometry *a = rect(0, 0, 10, 10), *b = rect(5, 5, 15, 15), *c = rect(10, 0, 20, 10), *d = rect(10, 10, 20, 20), *e = rect(2, 2, 8, 8);
    HRESULT hr = combine(a, b, D2D1_COMBINE_MODE_UNION, NULL);
    ok_result(hr, 1, 175, .001);
    ok(got_bounds(0, 0, 15, 15) && fig[1] == 8, "union: %d points", fig[1]);
    ok(got_winding(7, 7) == -1, "the outermost figures are counterclockwise: %d", got_winding(7, 7));
    ok(got_winding(1, 1) && got_winding(14, 14) && !got_winding(1, 14) && !got_winding(14, 1), "union: points");
    hr = combine(a, b, D2D1_COMBINE_MODE_INTERSECT, NULL);
    ok_result(hr, 1, 25, .001);
    ok(got_bounds(5, 5, 10, 10), "intersection: bounds");
    hr = combine(a, b, D2D1_COMBINE_MODE_XOR, NULL);
    ok_result(hr, 2, 150, .001);
    ok(!got_winding(7, 7) && got_winding(1, 1) && got_winding(14, 14), "xor: points");
    hr = combine(a, b, D2D1_COMBINE_MODE_EXCLUDE, NULL);
    ok_result(hr, 1, 75, .001);
    ok(got_bounds(0, 0, 10, 10) && !got_winding(7, 7), "exclude: points");
    /* the transform is the other geometry's */
    hr = combine(a, a, D2D1_COMBINE_MODE_INTERSECT, &shift);
    ok_result(hr, 1, 25, .001);
    hr = combine(b, a, D2D1_COMBINE_MODE_EXCLUDE, &half);
    ok_result(hr, 1, 100, .001);
    /* the same geometry twice */
    hr = combine(a, a, D2D1_COMBINE_MODE_UNION, NULL);
    ok_result(hr, 1, 100, .001);
    hr = combine(a, a, D2D1_COMBINE_MODE_XOR, NULL);
    ok_result(hr, 0, 0, 0);
    /* a shared edge, a shared corner */
    hr = combine(a, c, D2D1_COMBINE_MODE_UNION, NULL);
    ok_result(hr, 1, 200, .001);
    ok(fig[1] == 4, "shared edge: %d points", fig[1]);
    hr = combine(a, c, D2D1_COMBINE_MODE_INTERSECT, NULL);
    ok_result(hr, 0, 0, 0);
    hr = combine(a, d, D2D1_COMBINE_MODE_UNION, NULL);
    ok_result(hr, 2, 200, .001);
    hr = combine(a, d, D2D1_COMBINE_MODE_INTERSECT, NULL);
    ok_result(hr, 0, 0, 0);
    /* a hole */
    hr = combine(a, e, D2D1_COMBINE_MODE_EXCLUDE, NULL);
    ok_result(hr, 2, 64, .001);
    ok(!got_winding(5, 5) && got_winding(1, 5), "hole: points");

    /* into Direct2D's own sink, and on from there */
    ID2D1PathGeometry *ring = (ID2D1PathGeometry *)open_path();
    ID2D1GeometrySink *s = NULL;
    BOOL in = TRUE;
    ID2D1PathGeometry_Open(ring, &s);
    hr = a->lpVtbl->CombineWithGeometry(a, e, D2D1_COMBINE_MODE_EXCLUDE, NULL, .1f, (ID2D1SimplifiedGeometrySink *)s);
    ok(hr == S_OK, "into a path: %#lx", hr);
    hr = ID2D1GeometrySink_Close(s);
    ok(hr == S_OK, "the caller closes the path: %#lx", hr);
    REL(s);
    hr = ID2D1Geometry_FillContainsPoint(G(ring), ((P){ 5, 5 }), NULL, .1f, &in);
    ok(hr == S_OK && !in, "the hole in the path: %#lx %d", hr, in);
    hr = combine(G(ring), e, D2D1_COMBINE_MODE_UNION, NULL);
    ok_result(hr, 1, 100, .001);

    /* curves: the lens of two circles of radius 100, 100 apart */
    ID2D1Geometry *c1 = ellipse(0, 0, 100, 100), *c2 = ellipse(100, 0, 100, 100);
    double lens = 2 * 1e4 * acos(.5) - 50 * sqrt(3e4);
    hr = combine(c1, c2, D2D1_COMBINE_MODE_INTERSECT, NULL);
    ok_result(hr, 1, lens, 30);
    int coarse = fig[1];
    hr = c1->lpVtbl->CombineWithGeometry(c1, c2, D2D1_COMBINE_MODE_INTERSECT, NULL, .001f, new_sink());
    ok_result(hr, 1, lens, 8);   /* a circle of four Beziers is 0.03 % too big */
    ok(fig[1] > coarse, "a smaller tolerance gives more points: %d, %d", fig[1], coarse);

    /* extreme numbers */
    ID2D1Geometry *all = rect(-FLT_MAX, -FLT_MAX, FLT_MAX, FLT_MAX), *far_ = rect(1e9f, 1e9f, 2e9f, 2e9f), *nan_ = rect(0, 0, NAN, 5), *inf = rect(0, 0, INFINITY, 5);
    hr = combine(all, c1, D2D1_COMBINE_MODE_INTERSECT, NULL);
    ok_result(hr, 1, M_PI * 1e4, 100);
    hr = combine(all, c1, D2D1_COMBINE_MODE_EXCLUDE, NULL);
    ok(hr == S_OK && nfig == 2 && got_winding(101, 0) && !got_winding(99, 0) && got_winding(1e30, 1e30), "everything but a circle: %#lx, %d figures", hr, nfig);
    hr = combine(a, far_, D2D1_COMBINE_MODE_UNION, NULL);
    ok(hr == S_OK && nfig == 2 && got_winding(5, 5) && got_winding(1.5e9, 1.5e9), "far apart: %#lx, %d figures", hr, nfig);
    D2D1_MATRIX_3X2_F bad = { 1, 0, 0, 1, NAN, 0 }, big = { 1e30f, 0, 0, 1e30f, 0, 0 }, flat = { 0, 0, 0, 0, 3, 3 };
    ok_fails(combine(a, nan_, D2D1_COMBINE_MODE_UNION, NULL), D2DERR_BAD_NUMBER);
    ok_fails(combine(inf, a, D2D1_COMBINE_MODE_UNION, NULL), D2DERR_BAD_NUMBER);
    ok_fails(combine(a, a, D2D1_COMBINE_MODE_UNION, &bad), D2DERR_BAD_NUMBER);
    ok_fails(combine(a, far_, D2D1_COMBINE_MODE_UNION, &big), D2DERR_BAD_NUMBER);   /* overflows */
    hr = combine(a, a, D2D1_COMBINE_MODE_EXCLUDE, &flat);   /* nothing left of the other one */
    ok_result(hr, 1, 100, .001);
    hr = a->lpVtbl->CombineWithGeometry(a, b, D2D1_COMBINE_MODE_UNION, NULL, NAN, new_sink());
    ok_result(hr, 1, 175, .001);

    /* misuse */
    ID2D1Geometry *open = open_path(), *other = NULL;
    D2D1_RECT_F rc = { 0, 0, 1, 1 };
    ID2D1Factory_CreateRectangleGeometry(factory2, &rc, (ID2D1RectangleGeometry **)&other);
    ok_fails(combine(a, NULL, D2D1_COMBINE_MODE_UNION, NULL), E_INVALIDARG);
    ok_fails(combine(a, b, 4, NULL), E_INVALIDARG);
    ok_fails(a->lpVtbl->CombineWithGeometry(a, b, D2D1_COMBINE_MODE_UNION, NULL, .1f, NULL), E_INVALIDARG);
    ok_fails(combine(a, open, D2D1_COMBINE_MODE_UNION, NULL), D2DERR_WRONG_STATE);
    ok_fails(combine(open, a, D2D1_COMBINE_MODE_UNION, NULL), D2DERR_WRONG_STATE);
    ok_fails(combine(a, other, D2D1_COMBINE_MODE_UNION, NULL), D2DERR_WRONG_FACTORY);
    ok_fails(combine(a, (ID2D1Geometry *)&foreign_obj, D2D1_COMBINE_MODE_UNION, NULL), E_INVALIDARG);
    ok_fails(combine(a, (ID2D1Geometry *)&liar_obj, D2D1_COMBINE_MODE_UNION, NULL), E_INVALIDARG);
    ok(foreign_refs == 1, "the foreign object has %d references", foreign_refs);

    ID2D1Geometry *done[] = { a, b, c, d, e, G(ring), c1, c2, all, far_, nan_, inf, open, other };
    for (int i = 0; i < (int)ARRAYSIZE(done); i++) ok(REL(done[i]) == 0, "geometry %d is still referenced", i);
}

static void test_outline(void)
{
    static const D2D1_MATRIX_3X2_F twice = { 2, 0, 0, 2, 7, 0 };
    /* a pentagram: its middle is a hole with the alternate rule */
    double rin = 10 * cos(2 * M_PI / 5) / cos(M_PI / 5), all = 10 * 10 * rin * sin(M_PI / 5) / 2, mid = 5 * rin * rin * sin(2 * M_PI / 5) / 2;
    ID2D1Geometry *g = star(5, 2, 10, D2D1_FILL_MODE_WINDING);
    HRESULT hr = outline(g, NULL);
    ok_result(hr, 1, all, .01);
    ok(fig[1] == 10 && got_winding(0, 0), "star: %d points", fig[1]);
    hr = outline(g, &twice);
    ok_result(hr, 1, all * 4, .04);
    ok(got_winding(7, 0) && !got_winding(-12, 0), "star: transform");
    ok_fails(g->lpVtbl->Outline(g, NULL, .1f, NULL), E_INVALIDARG);
    REL(g);
    g = star(5, 2, 10, D2D1_FILL_MODE_ALTERNATE);
    hr = outline(g, NULL);
    ok(hr == S_OK && fabs(got_area() - (all - mid)) < .01 && !got_winding(0, 0) && order_ok, "alternate star: %#lx, area %f", hr, got_area());
    REL(g);

    /* a square inside a square, the same way round: a hole only with the alternate rule */
    static const P sq[8] = { { 0, 0 }, { 10, 0 }, { 10, 10 }, { 0, 10 }, { 2, 2 }, { 8, 2 }, { 8, 8 }, { 2, 8 } };
    for (int mode = 0; mode < 2; mode++) {
        g = path(mode, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_OPEN, sq, (int[]){ 4, 4, 0 });   /* open figures fill like closed ones */
        hr = outline(g, NULL);
        ok_result(hr, mode ? 1 : 2, mode ? 100 : 64, .001);
        REL(g);
    }
    /* hollow figures, lines and points have no area; nor has an empty path */
    g = path(D2D1_FILL_MODE_WINDING, D2D1_FIGURE_BEGIN_HOLLOW, D2D1_FIGURE_END_CLOSED, sq, (int[]){ 4, 0 });
    hr = outline(g, NULL);
    ok_result(hr, 0, 0, 0);
    REL(g);
    static const P flat[6] = { { 0, 0 }, { 10, 10 }, { 5, 5 }, { 1, 1 }, { 1, 1 }, { 3, 3 } };
    g = path(D2D1_FILL_MODE_WINDING, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, flat, (int[]){ 3, 1, 2, 0 });
    hr = outline(g, NULL);
    ok_result(hr, 0, 0, 0);
    REL(g);
    g = path(D2D1_FILL_MODE_WINDING, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, flat, (int[]){ 0 });
    hr = outline(g, NULL);
    ok_result(hr, 0, 0, 0);
    REL(g);
    g = open_path();
    ok_fails(outline(g, NULL), D2DERR_WRONG_STATE);
    REL(g);
    /* a hole that touches the border in a corner */
    static const P touch[7] = { { 0, 0 }, { 10, 0 }, { 10, 10 }, { 0, 10 }, { 0, 0 }, { 5, 2 }, { 2, 5 } };
    g = path(D2D1_FILL_MODE_ALTERNATE, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, touch, (int[]){ 4, 3, 0 });
    hr = outline(g, NULL);
    ok_result(hr, 2, 100 - 10.5, .001);
    REL(g);
    /* millions of crossings: an error after a short time */
    g = star(5001, 2500, 100, D2D1_FILL_MODE_WINDING);
    DWORD t = GetTickCount();
    ok_fails(outline(g, NULL), E_OUTOFMEMORY);
    ok(GetTickCount() - t < 20000, "too many crossings: %lu ms", GetTickCount() - t);
    REL(g);
}

static void relation(int line, ID2D1Geometry *a, ID2D1Geometry *b, const D2D1_MATRIX_3X2_F *xf, HRESULT want_hr, int want)
{
    D2D1_GEOMETRY_RELATION r = 99;
    HRESULT hr = a->lpVtbl->CompareWithGeometry(a, b, xf, .1f, &r);
    ok(hr == want_hr && (int)r == want, "line %d: %#lx, relation %d instead of %d", line, hr, r, want);
}
#define ok_rel(a, b, xf, want) relation(__LINE__, a, b, xf, S_OK, D2D1_GEOMETRY_RELATION_##want)
#define ok_rel_fails(a, b, hr) relation(__LINE__, a, b, NULL, hr, D2D1_GEOMETRY_RELATION_UNKNOWN)
/* long, thin areas are no rounding errors (they were dropped with S_OK) */
static void test_bands(void)
{
    static const D2D1_RECT_F band[] = { { -FLT_MAX, 0, FLT_MAX, 10 }, { -1e9f, 0, 1e9f, 100 }, { -1e8f, 0, 1e8f, 20 }, { 0, -1e9f, 100, 1e9f } };
    ID2D1Geometry *far_ = rect(0, 5000, 10, 5010);
    for (int i = 0; i < (int)ARRAYSIZE(band); i++) {
        D2D1_RECT_F r = band[i];
        ID2D1Geometry *g = rect(r.left, r.top, r.right, r.bottom);
        double area = ((double)r.right - r.left) * ((double)r.bottom - r.top);
        HRESULT hr = outline(g, NULL);
        ok_result(hr, 1, area, area * 1e-6);
        hr = combine(g, far_, D2D1_COMBINE_MODE_UNION, NULL);
        ok(hr == S_OK && got_winding(5, 5) && got_winding(5, 5005), "band %d, union: %#lx, %d figures", i, hr, nfig);
        REL(g);
    }
    REL(far_);
    ID2D1Geometry *part = rect(0, -5, 100, 5), *wide = rect(-1e9f, 0, 1e9f, 100);
    ok_rel(part, wide, NULL, OVERLAP);
    ok_rel(wide, part, NULL, OVERLAP);
    ok_rel(wide, wide, NULL, IS_CONTAINED);
    REL(part); REL(wide);
    /* but the rounding of a turned edge is: 90 degrees as D2D1MakeRotateMatrix gives them, back onto the same square */
    static const D2D1_MATRIX_3X2_F turn = { -4.37113883e-8f, 1, -1, -4.37113883e-8f, 100, 0 };
    ID2D1Geometry *square = rect(0, 0, 100, 100);
    ok_rel(square, square, &turn, IS_CONTAINED);
    REL(square);
}
static void test_compare(void)
{
    static const D2D1_MATRIX_3X2_F half = { .5f, 0, 0, .5f, 0, 0 }, twice = { 2, 0, 0, 2, 0, 0 }, turn = { 0, 1, -1, 0, 0, 0 }, away = { 1, 0, 0, 1, 500, 0 };
    ID2D1Geometry *a = rect(0, 0, 10, 10), *b = rect(5, 5, 15, 15), *edge = rect(10, 0, 20, 10), *corner = rect(10, 10, 20, 20), *in = rect(0, 0, 5, 10);
    ok_rel(a, b, NULL, OVERLAP);
    ok_rel(a, edge, NULL, DISJOINT);
    ok_rel(a, corner, NULL, DISJOINT);
    ok_rel(a, a, &away, DISJOINT);
    ok_rel(a, in, NULL, CONTAINS);       /* also with common edges */
    ok_rel(in, a, NULL, IS_CONTAINED);
    ok_rel(a, a, NULL, IS_CONTAINED);
    ok_rel(a, a, &half, CONTAINS);
    ok_rel(a, a, &twice, IS_CONTAINED);
    /* curves: a circle against itself, turned (the points differ by rounding), smaller and bigger, and its box */
    ID2D1Geometry *c = ellipse(0, 0, 100, 100), *box = rect(-100, -100, 100, 100);
    ok_rel(c, c, NULL, IS_CONTAINED);
    ok_rel(c, c, &turn, IS_CONTAINED);
    ok_rel(c, c, &half, CONTAINS);
    ok_rel(c, c, &twice, IS_CONTAINED);
    ok_rel(c, box, NULL, IS_CONTAINED);
    ok_rel(box, c, NULL, CONTAINS);
    ok_rel(box, c, &turn, CONTAINS);
    /* inside a hole is outside; crossing without a corner inside the other */
    static const P ring[8] = { { 0, 0 }, { 10, 0 }, { 10, 10 }, { 0, 10 }, { 2, 2 }, { 8, 2 }, { 8, 8 }, { 2, 8 } };
    ID2D1Geometry *r = path(D2D1_FILL_MODE_ALTERNATE, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, ring, (int[]){ 4, 4, 0 });
    ID2D1Geometry *hole = rect(2, 2, 8, 8), *wide = rect(-5, 4, 15, 6), *all = rect(-FLT_MAX, -FLT_MAX, FLT_MAX, FLT_MAX);
    ok_rel(r, hole, NULL, DISJOINT);
    ok_rel(r, wide, NULL, OVERLAP);
    ok_rel(a, wide, NULL, OVERLAP);
    ok_rel(r, a, NULL, IS_CONTAINED);
    ok_rel(a, all, NULL, IS_CONTAINED);
    ok_rel(all, r, NULL, CONTAINS);
    /* nothing overlaps an empty geometry */
    ID2D1Geometry *none = path(D2D1_FILL_MODE_ALTERNATE, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, ring, (int[]){ 0 });
    ok_rel(a, none, NULL, DISJOINT);
    ok_rel(none, a, NULL, DISJOINT);

    ID2D1Geometry *open = open_path(), *other = NULL, *nan_ = rect(0, NAN, 5, 5);
    D2D1_RECT_F rc = { 0, 0, 1, 1 };
    ID2D1Factory_CreateRectangleGeometry(factory2, &rc, (ID2D1RectangleGeometry **)&other);
    ok_rel_fails(a, NULL, E_INVALIDARG);
    ok_rel_fails(a, open, D2DERR_WRONG_STATE);
    ok_rel_fails(open, a, D2DERR_WRONG_STATE);
    ok_rel_fails(a, other, D2DERR_WRONG_FACTORY);
    ok_rel_fails(a, (ID2D1Geometry *)&foreign_obj, E_INVALIDARG);
    ok_rel_fails(a, nan_, D2DERR_BAD_NUMBER);
    HRESULT hr = a->lpVtbl->CompareWithGeometry(a, b, NULL, .1f, NULL);
    ok(hr == E_INVALIDARG, "no relation: %#lx", hr);
    ID2D1Geometry *done[] = { a, b, edge, corner, in, c, box, r, hole, wide, all, none, open, other, nan_ };
    for (int i = 0; i < (int)ARRAYSIZE(done); i++) ok(REL(done[i]) == 0, "geometry %d is still referenced", i);
}

/* ---- triangles ---- */
static D2D1_TRIANGLE *tris;
static int ntri, tri_calls;
static void WINAPI tess_add(void *t, const D2D1_TRIANGLE *p, UINT32 n)
{
    (void)t; tri_calls++;
    tris = realloc(tris, (ntri + n) * sizeof *tris);
    memcpy(tris + ntri, p, n * sizeof *p);
    ntri += n;
}
static HRESULT WINAPI tess_close(void *t) { (void)t; tri_calls++; closes++; return S_OK; }
static const void *tess_vt[] = { sink_qi, sink_ref, sink_ref, tess_add, tess_close };
static const void **tess_obj = tess_vt;
static HRESULT tessellate(ID2D1Geometry *g, const D2D1_MATRIX_3X2_F *xf)
{
    ntri = tri_calls = closes = 0;
    return g->lpVtbl->Tessellate(g, xf, .1f, (ID2D1TessellationSink *)&tess_obj);
}
static double tri_area(void)
{
    double a = 0;
    for (int i = 0; i < ntri; i++) {
        P p = tris[i].point1, q = tris[i].point2, r = tris[i].point3;
        a += fabs(((double)q.x - p.x) * ((double)r.y - p.y) - ((double)q.y - p.y) * ((double)r.x - p.x)) / 2;
    }
    return a;
}
/* as Microsoft documents them; y points down */
static int all_clockwise(void)
{
    for (int i = 0; i < ntri; i++) {
        P p = tris[i].point1, q = tris[i].point2, r = tris[i].point3;
        if (!(((double)q.x - p.x) * ((double)r.y - p.y) > ((double)q.y - p.y) * ((double)r.x - p.x))) return 0;
    }
    return 1;
}
/* how many triangles cover a point */
static int tri_cover(double x, double y)
{
    int n = 0;
    double d = 1e30;
    for (int i = 0; i < ntri; i++) n += winding(&tris[i].point1, 3, x, y, &d) != 0;
    return n;
}
#define ok_tris(hr, count, area, tol) do { double a_ = tri_area(); \
    ok((hr) == S_OK && !closes && all_clockwise() && ((count) < 0 || ntri == (count)) && fabs(a_ - (area)) <= (tol), \
       "%#lx, %d triangles, area %f, closes %d", (long)(hr), ntri, a_, closes); } while (0)
static void test_tessellate(void)
{
    static const D2D1_MATRIX_3X2_F twice = { 2, 0, 0, 2, 100, 0 };
    ID2D1Geometry *g = rect(0, 0, 10, 10);
    HRESULT hr = tessellate(g, NULL);
    ok_tris(hr, 2, 100, .001);
    hr = tessellate(g, &twice);
    ok_tris(hr, 2, 400, .001);
    ok(tri_cover(105, 13) == 1 && !tri_cover(5, 3), "transform");
    ok(g->lpVtbl->Tessellate(g, NULL, .1f, NULL) == E_INVALIDARG, "no sink");
    REL(g);
    g = ellipse(0, 0, 100, 50);
    hr = tessellate(g, NULL);
    ok_tris(hr, -1, M_PI * 5000, 50);
    REL(g);
    /* a square with two holes, one touching the border and the other hole */
    static const P holes[12] = { { 0, 0 }, { 20, 0 }, { 20, 20 }, { 0, 20 }, { 0, 10 }, { 5, 5 }, { 10, 10 }, { 5, 15 }, { 10, 10 }, { 15, 5 }, { 18, 10 }, { 15, 15 } };
    g = path(D2D1_FILL_MODE_ALTERNATE, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, holes, (int[]){ 4, 4, 4, 0 });
    hr = tessellate(g, NULL);
    ok_tris(hr, -1, 400 - 50 - 40, .001);
    ok(!tri_cover(5, 10.5) && !tri_cover(14, 10.5) && tri_cover(10, 3) == 1 && tri_cover(10, 17) == 1, "holes");
    REL(g);
    g = star(101, 50, 100, D2D1_FILL_MODE_WINDING);
    outline(g, NULL);
    hr = tessellate(g, NULL);
    ok_tris(hr, -1, got_area(), .1);
    REL(g);
    /* nothing to fill: no triangles */
    g = path(D2D1_FILL_MODE_WINDING, D2D1_FIGURE_BEGIN_HOLLOW, D2D1_FIGURE_END_CLOSED, holes, (int[]){ 4, 0 });
    hr = tessellate(g, NULL);
    ok_tris(hr, 0, 0, 0);
    ok(!tri_calls, "%d calls without triangles", tri_calls);
    REL(g);
    g = open_path();
    hr = tessellate(g, NULL);
    ok(hr == D2DERR_WRONG_STATE && !tri_calls, "open path: %#lx", hr);
    REL(g);
    g = rect(0, 0, INFINITY, 1);
    hr = tessellate(g, NULL);
    ok(hr == D2DERR_BAD_NUMBER && !tri_calls, "infinite: %#lx", hr);
    REL(g);
}

/* ---- ComputeArea ---- */
static void area_is(int line, ID2D1Geometry *g, const D2D1_MATRIX_3X2_F *xf, double want, double tol)
{
    FLOAT a = -1;
    HRESULT hr = ID2D1Geometry_ComputeArea(g, xf, .1f, &a);
    ok(hr == S_OK && fabs(a - want) <= tol, "line %d: %#lx, area %f instead of %f", line, hr, a, want);
}
#define ok_area(g, xf, want, tol) area_is(__LINE__, g, xf, want, tol)
static void area_fails(int line, ID2D1Geometry *g, HRESULT want)
{
    FLOAT a = 123;
    HRESULT hr = ID2D1Geometry_ComputeArea(g, NULL, .1f, &a);
    ok(hr == want && a == 123, "line %d: %#lx instead of %#lx, area %f", line, hr, want, a);
}
#define ok_area_fails(g, hr) area_fails(__LINE__, g, hr)
static void test_area(void)
{
    static const D2D1_MATRIX_3X2_F mirror = { -2, 0, 0, 3, 5, 5 };
    /* two figures that overlap, the alternate rule: what Windows gives (Wine's test) */
    static const P two[9] = { { 0, 0 }, { 100, 0 }, { 100, 100 }, { 0, 100 }, { 50, 50 }, { -100, -100 }, { 60, 40 }, { -100, 100 }, { -50, 0 } };
    ID2D1Geometry *g = path(D2D1_FILL_MODE_ALTERNATE, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, two, (int[]){ 5, 4, 0 });
    ok_area(g, NULL, 17019.48, .01);
    ok_area(g, &mirror, 17019.48 * 6, .1);
    REL(g);
    /* a square in a square, the same way round and the other way */
    static const P sq[2][8] = { { { 0, 0 }, { 10, 0 }, { 10, 10 }, { 0, 10 }, { 2, 2 }, { 8, 2 }, { 8, 8 }, { 2, 8 } },
                                { { 0, 0 }, { 10, 0 }, { 10, 10 }, { 0, 10 }, { 2, 8 }, { 8, 8 }, { 8, 2 }, { 2, 2 } } };
    for (int i = 0; i < 4; i++) {
        g = path(i & 1, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, sq[i >> 1], (int[]){ 4, 4, 0 });
        ok_area(g, NULL, i == 1 ? 100 : 64, .001);
        REL(g);
    }
    /* a group of two overlapping rectangles */
    ID2D1Geometry *r[2] = { rect(0, 0, 10, 10), rect(5, 5, 15, 15) };
    for (int mode = 0; mode < 2; mode++) {
        ID2D1GeometryGroup *gg = NULL;
        ID2D1Factory_CreateGeometryGroup(factory, mode, r, 2, &gg);
        ok_area(G(gg), NULL, mode ? 175 : 150, .001);
        REL(gg);
    }
    /* simple shapes, also transformed, inside out and flat */
    ID2D1TransformedGeometry *t = NULL;
    ID2D1Factory_CreateTransformedGeometry(factory, r[0], &mirror, &t);
    ok_area(G(t), NULL, 600, .001);
    ok_area(r[0], &mirror, 600, .001);
    REL(t);
    g = rect(50, 0, 40, 100); ok_area(g, NULL, 1000, .001); REL(g);
    g = rect(5, 0, 5, 100); ok_area(g, NULL, 0, 0); REL(g);
    g = ellipse(1, 2, 100, 50); ok_area(g, NULL, M_PI * 5000, 30); REL(g);
    /* no number to give: an error, the caller's value stays */
    g = open_path(); ok_area_fails(g, D2DERR_WRONG_STATE); REL(g);
    g = rect(0, 0, NAN, 1); ok_area_fails(g, D2DERR_BAD_NUMBER); REL(g);
    static const P nan_[3] = { { 0, 0 }, { NAN, 0 }, { 5, 5 } };
    g = path(D2D1_FILL_MODE_WINDING, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, nan_, (int[]){ 3, 0 });
    ok_area_fails(g, D2DERR_BAD_NUMBER);
    REL(g);
    g = star(5001, 2500, 100, D2D1_FILL_MODE_WINDING); ok_area_fails(g, E_OUTOFMEMORY); REL(g);
    ok(ID2D1Geometry_ComputeArea(r[0], NULL, .1f, NULL) == E_INVALIDARG, "no area");
    REL(r[0]); REL(r[1]);
}

/* ---- GetWidenedBounds, StrokeContainsPoint and Widen with the stroke transform types and caps ---- */
static void test_widened(void)
{
    static const D2D1_MATRIX_3X2_F twice = { 2, 0, 0, 2, 0, 0 };
    static const P line[2] = { { 0, 0 }, { 10, 0 } }, diagonal[2] = { { 0, 0 }, { 10, 10 } };
    ID2D1Factory1 *f1 = NULL;
    HRESULT hr = IUnknown_QueryInterface((IUnknown *)factory, &IID_ID2D1Factory1, (void **)&f1);
    ok(hr == S_OK && f1, "Factory1: %#lx", hr);
    if (!f1) return;
    ID2D1Geometry *g = path(0, D2D1_FIGURE_BEGIN_HOLLOW, D2D1_FIGURE_END_OPEN, line, (int[]){ 2, 0 });
    for (int type = 0; type < 3; type++) {
        static const float half[3] = { 8, 4, .5f };   /* 8 wide and twice as big, 8 wide, one wide */
        D2D1_STROKE_STYLE_PROPERTIES1 p = { D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT, D2D1_LINE_JOIN_MITER, 10, D2D1_DASH_STYLE_SOLID, 0, type };
        ID2D1StrokeStyle1 *s = NULL;
        D2D1_RECT_F b = { 0 };
        BOOL in = FALSE, out = TRUE;
        float h = half[type];
        hr = f1->lpVtbl->CreateStrokeStyle(f1, &p, NULL, 0, &s);
        ok(hr == S_OK && s, "stroke style %d: %#lx", type, hr);
        hr = g->lpVtbl->GetWidenedBounds(g, 8, (ID2D1StrokeStyle *)s, &twice, .1f, &b);
        ok(hr == S_OK && fabsf(b.left) < .01f && fabsf(b.right - 20) < .01f && fabsf(b.top + h) < .01f && fabsf(b.bottom - h) < .01f,
           "type %d: %#lx, %f %f %f %f", type, hr, b.left, b.top, b.right, b.bottom);
        g->lpVtbl->StrokeContainsPoint(g, (P){ 10, h - .2f }, 8, (ID2D1StrokeStyle *)s, &twice, .1f, &in);
        g->lpVtbl->StrokeContainsPoint(g, (P){ 10, h + .2f }, 8, (ID2D1StrokeStyle *)s, &twice, .1f, &out);
        ok(in && !out, "type %d: contains %d %d", type, in, out);
        hr = g->lpVtbl->Widen(g, 8, (ID2D1StrokeStyle *)s, &twice, .1f, new_sink());
        ok(hr == S_OK && got_bounds(0, -h, 20, h), "type %d: Widen: %#lx", type, hr);
        REL(s);
    }
    REL(g);
    /* square caps on a diagonal line: their corners are sqrt 2 times the half width from its ends */
    g = path(0, D2D1_FIGURE_BEGIN_HOLLOW, D2D1_FIGURE_END_OPEN, diagonal, (int[]){ 2, 0 });
    D2D1_STROKE_STYLE_PROPERTIES p = { D2D1_CAP_STYLE_SQUARE, D2D1_CAP_STYLE_SQUARE, D2D1_CAP_STYLE_FLAT, D2D1_LINE_JOIN_MITER, 10, D2D1_DASH_STYLE_SOLID, 0 };
    ID2D1StrokeStyle *s = NULL;
    D2D1_RECT_F b = { 0 };
    ID2D1Factory_CreateStrokeStyle(factory, &p, NULL, 0, &s);
    hr = g->lpVtbl->GetWidenedBounds(g, 4, s, NULL, .1f, &b);
    float h = 2 * sqrtf(2);
    ok(hr == S_OK && fabsf(b.left + h) < .01f && fabsf(b.top + h) < .01f && fabsf(b.right - 10 - h) < .01f && fabsf(b.bottom - 10 - h) < .01f,
       "square caps: %#lx, %f %f %f %f", hr, b.left, b.top, b.right, b.bottom);
    REL(s); REL(g); REL(f1);
}

/* Widen gives the outlines that are drawn. Their signed areas add up to the stroke's only if nothing is covered twice;
 * the antialiased edge pixels of every bend, round join and round cap were too dark when they did not */
static void widen_is(int line, ID2D1Geometry *g, float width, D2D1_CAP_STYLE cap, D2D1_LINE_JOIN join, int figures, double area, double tol)
{
    D2D1_STROKE_STYLE_PROPERTIES p = { cap, cap, cap, join, 10, D2D1_DASH_STYLE_SOLID, 0 };
    ID2D1StrokeStyle *s = NULL;
    ID2D1Factory_CreateStrokeStyle(factory, &p, NULL, 0, &s);
    HRESULT hr = g->lpVtbl->Widen(g, width, s, NULL, .001f, new_sink());
    ok(hr == S_OK && order_ok && nfig == figures && fabs(got_area() - area) <= tol, "line %d: %#lx, %d figures, area %f instead of %f", line, hr, nfig, got_area(), area);
    REL(s);
}
#define ok_widen(g, width, cap, join, figures, area, tol) widen_is(__LINE__, g, width, cap, join, figures, area, tol)
static void test_stroke_outline(void)
{
    static const P bend[3] = { { 0, 0 }, { 50, 0 }, { 50, 50 } }, back[3] = { { 0, 0 }, { 50, 0 }, { 20, 0 } };
    ID2D1Geometry *g = rect(0, 0, 100, 50);
    ok_widen(g, 4, D2D1_CAP_STYLE_FLAT, D2D1_LINE_JOIN_MITER, 2, 1200, .01);
    REL(g);
    g = path(0, D2D1_FIGURE_BEGIN_HOLLOW, D2D1_FIGURE_END_OPEN, bend, (int[]){ 3, 0 });
    ok_widen(g, 4, D2D1_CAP_STYLE_FLAT, D2D1_LINE_JOIN_MITER, 1, 400, .01);
    ok_widen(g, 4, D2D1_CAP_STYLE_FLAT, D2D1_LINE_JOIN_BEVEL, 1, 398, .01);
    ok_widen(g, 4, D2D1_CAP_STYLE_FLAT, D2D1_LINE_JOIN_ROUND, 1, 396 + M_PI, .05);
    ok_widen(g, 4, D2D1_CAP_STYLE_ROUND, D2D1_LINE_JOIN_ROUND, 1, 396 + 5 * M_PI, .1);
    ok_widen(g, 4, D2D1_CAP_STYLE_SQUARE, D2D1_LINE_JOIN_MITER, 1, 416, .01);
    ok_widen(g, 4, D2D1_CAP_STYLE_TRIANGLE, D2D1_LINE_JOIN_MITER, 1, 408, .01);
    REL(g);
    /* straight back: the round join is at the far end, and nothing is cancelled out */
    g = path(0, D2D1_FIGURE_BEGIN_HOLLOW, D2D1_FIGURE_END_OPEN, back, (int[]){ 3, 0 });
    ok_widen(g, 10, D2D1_CAP_STYLE_FLAT, D2D1_LINE_JOIN_ROUND, 1, 800 + 12.5 * M_PI, .1);
    ok(got_winding(10, 3) && got_winding(30, 3) && got_winding(30, -3) && got_winding(48, 3) && got_winding(48, -3) && got_winding(54, .5) && !got_winding(56, 0),
       "straight back: %d %d %d %d", got_winding(10, 3), got_winding(30, 3), got_winding(48, -3), got_winding(54, .5));
    REL(g);
}

/* ---- random polygons, the results sampled at points ---- */
static unsigned seed = 12345;
static unsigned rnd(void) { seed ^= seed << 13; seed ^= seed >> 17; seed ^= seed << 5; return seed; }
typedef struct { P p[40]; int n[4], mode; ID2D1Geometry *g; } Random;
static void random_geometry(Random *r, int coarse)
{
    int k = 0, figs = 1 + rnd() % 3;
    r->mode = rnd() & 1;
    memset(r->n, 0, sizeof r->n);
    for (int f = 0; f < figs; f++) {
        r->n[f] = 1 + rnd() % 12;
        /* on a coarse grid most points, edges and corners coincide */
        for (int i = 0; i < r->n[f]; i++, k++)
            r->p[k] = coarse ? (P){ (float)(rnd() % 7) * 10, (float)(rnd() % 7) * 10 } : (P){ (float)(rnd() % 60000) / 1000, (float)(rnd() % 60000) / 1000 };
    }
    r->g = path(r->mode, D2D1_FIGURE_BEGIN_FILLED, D2D1_FIGURE_END_CLOSED, r->p, r->n);
}
static int random_contains(const Random *r, double x, double y, double *d)
{
    int w = 0, k = 0;
    for (int f = 0; r->n[f]; k += r->n[f++]) w += winding(r->p + k, r->n[f], x, y, d);
    return r->mode ? w != 0 : w & 1;
}
static void test_random(void)
{
    int bad = 0, samples = 0;
    for (int it = 0; it < 3000 && bad < 5; it++) {
        Random a, b;
        random_geometry(&a, it & 1);
        random_geometry(&b, it & 1);
        int mode = rnd() % 5;   /* 4: Outline */
        HRESULT hr = mode < 4 ? combine(a.g, b.g, mode, NULL) : outline(a.g, NULL);
        if (hr != S_OK || !order_ok || closes) { bad++; printf("case %d: %#lx, order %d\n", it, hr, order_ok); }
        double area = got_area();
        if (mode == 4) {
            hr = tessellate(a.g, NULL);
            if (hr != S_OK || !all_clockwise() || fabs(tri_area() - area) > .01) { bad++; printf("case %d: %#lx, the triangles have %f, the outline %f\n", it, hr, tri_area(), area); }
        }
        for (int i = 0; i < 50; i++) {
            double x = (rnd() % 7000) / 100. - 5, y = (rnd() % 7000) / 100. - 5, d = 1e30;
            int ia = random_contains(&a, x, y, &d), ib = random_contains(&b, x, y, &d), w = got_winding(x, y);
            if (d < 1e-3) continue;
            int want = mode == 0 ? ia || ib : mode == 1 ? ia && ib : mode == 2 ? ia != ib : mode == 3 ? ia && !ib : ia;
            samples++;
            /* 0 outside and one turn counterclockwise inside: right with both fill modes */
            if (w != -want || (mode == 4 && tri_cover(x, y) != want)) { bad++; printf("case %d, mode %d: winding %d at %f,%f instead of %d\n", it, mode, w, x, y, want); break; }
        }
        REL(a.g);
        REL(b.g);
    }
    ok(!bad && samples > 100000, "random: %d bad, %d samples", bad, samples);
}

/* Widen of random lines. With round joins and caps a point is inside exactly when it is nearer to the line than half
 * the width (if no segment is shorter than that); the other styles cover at least every segment and end where the
 * longest miter (limit 3) does: it is cut straight, the corners of the cut are sqrt(3 * 3 + 1) half widths away */
static void test_random_strokes(void)
{
    int bad = 0, inside = 0, outside = 0;
    for (int it = 0; it < 1500 && bad < 5; it++) {
        P p[12];
        int n = 2 + rnd() % 9, closed = n > 2 && rnd() % 2, round = it & 1;
        float hw = 1 + (rnd() % 500) / 100.f;
        for (int i = 0; i < n;) {
            p[i] = (P){ (float)(rnd() % 60000) / 1000, (float)(rnd() % 60000) / 1000 };
            if ((!i || hypotf(p[i].x - p[i - 1].x, p[i].y - p[i - 1].y) > hw) && (i < n - 1 || hypotf(p[i].x - p[0].x, p[i].y - p[0].y) > hw)) i++;
        }
        D2D1_LINE_JOIN join = round ? D2D1_LINE_JOIN_ROUND : rnd() % 2 ? D2D1_LINE_JOIN_BEVEL : D2D1_LINE_JOIN_MITER;
        D2D1_CAP_STYLE cap = round ? D2D1_CAP_STYLE_ROUND : D2D1_CAP_STYLE_FLAT;
        D2D1_STROKE_STYLE_PROPERTIES sp = { cap, cap, cap, join, 3, D2D1_DASH_STYLE_SOLID, 0 };
        ID2D1StrokeStyle *s = NULL;
        ID2D1Factory_CreateStrokeStyle(factory, &sp, NULL, 0, &s);
        ID2D1Geometry *g = path(0, D2D1_FIGURE_BEGIN_HOLLOW, closed ? D2D1_FIGURE_END_CLOSED : D2D1_FIGURE_END_OPEN, p, (int[]){ n, 0 });
        HRESULT hr = g->lpVtbl->Widen(g, 2 * hw, s, NULL, .001f, new_sink());
        if (hr != S_OK || !order_ok) { bad++; printf("stroke %d: %#lx, order %d\n", it, hr, order_ok); }
        for (int i = 0; i < 60; i++) {
            double x = (rnd() % 8000) / 100. - 10, y = (rnd() % 8000) / 100. - 10, d = 1e30;
            int beside = 0, w = got_winding(x, y);   /* beside: in the rectangle around a segment */
            for (int k = 0; k < (closed ? n : n - 1); k++) {
                P seg[2] = { p[k], p[(k + 1) % n] };
                double dx = seg[1].x - seg[0].x, dy = seg[1].y - seg[0].y, l = hypot(dx, dy), one = 1e30;
                double along = ((x - seg[0].x) * dx + (y - seg[0].y) * dy) / l;
                winding(seg, 2, x, y, &one);
                d = fmin(d, one);
                beside |= along > .01 && along < l - .01 && one < hw - .01;
            }
            int in = round ? d < hw - .01 : beside, out = d > hw * (round ? 1 : 3.163) + .01;
            inside += in; outside += out;
            if ((in && !w) || (out && w)) { bad++; printf("stroke %d: winding %d at %f,%f, %f from the line, half width %f, join %d\n", it, w, x, y, d, hw, join); break; }
        }
        REL(g); REL(s);
    }
    ok(!bad && inside > 10000 && outside > 10000, "random strokes: %d bad, %d inside, %d outside", bad, inside, outside);
}

/* ---- meshes ---- */
#define W 64
static ID3D11Device *dev;
static ID3D11DeviceContext *ctx;
static DWORD pix[W][W];
static ID2D1RenderTarget *target(ID2D1Factory *f, ID3D11Texture2D **tex)
{
    D3D11_TEXTURE2D_DESC d = { W, W, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET | D3D11_BIND_SHADER_RESOURCE, 0, 0 };
    D2D1_RENDER_TARGET_PROPERTIES p = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 96, 96, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_FEATURE_LEVEL_DEFAULT };
    IDXGISurface *surf = NULL;
    ID2D1RenderTarget *rt = NULL;
    ID3D11Device_CreateTexture2D(dev, &d, NULL, tex);
    ID3D11Texture2D_QueryInterface(*tex, &IID_IDXGISurface, (void **)&surf);
    HRESULT hr = ID2D1Factory_CreateDxgiSurfaceRenderTarget(f, surf, &p, &rt);
    ok(hr == S_OK && rt, "target: %#lx", hr);
    REL(surf);
    return rt;
}
static void readback(ID3D11Texture2D *t)
{
    D3D11_TEXTURE2D_DESC d = { W, W, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ, 0 };
    ID3D11Texture2D *s = NULL;
    D3D11_MAPPED_SUBRESOURCE m;
    ID3D11Device_CreateTexture2D(dev, &d, NULL, &s);
    ID3D11DeviceContext_CopyResource(ctx, (ID3D11Resource *)s, (ID3D11Resource *)t);
    memset(pix, 0, sizeof pix);
    HRESULT hr = ID3D11DeviceContext_Map(ctx, (ID3D11Resource *)s, 0, D3D11_MAP_READ, 0, &m);
    ok(hr == S_OK, "read back: %#lx", hr);
    if (SUCCEEDED(hr)) {
        for (int y = 0; y < W; y++) memcpy(pix[y], (BYTE *)m.pData + y * m.RowPitch, W * 4);
        ID3D11DeviceContext_Unmap(ctx, (ID3D11Resource *)s, 0);
    }
    REL(s);
}
static int red(int x, int y) { return pix[y][x] >> 16 & 0xff; }
static ID2D1Mesh *mesh(ID2D1RenderTarget *rt, const D2D1_TRIANGLE *t, int n)
{
    ID2D1Mesh *m = NULL;
    ID2D1TessellationSink *s = NULL;
    HRESULT hr = rt->lpVtbl->CreateMesh(rt, &m);
    ok(hr == S_OK && m, "CreateMesh: %#lx", hr);
    m->lpVtbl->Open(m, &s);
    if (n) s->lpVtbl->AddTriangles(s, t, n);
    hr = s->lpVtbl->Close(s);
    ok(hr == S_OK, "mesh: %#lx", hr);
    REL(s);
    return m;
}
/* one FillMesh between BeginDraw and EndDraw on black; EndDraw's result */
static HRESULT draw(ID2D1RenderTarget *rt, ID2D1Mesh *m, ID2D1Brush *b, D2D1_ANTIALIAS_MODE aa)
{
    D2D1_COLOR_F black = { 0, 0, 0, 1 };
    ID2D1RenderTarget_SetAntialiasMode(rt, aa);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_Clear(rt, &black);
    rt->lpVtbl->FillMesh(rt, m, b);
    return ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
}
static int has_iface(void *obj, REFIID iid)
{
    IUnknown *u = NULL;
    HRESULT hr = IUnknown_QueryInterface((IUnknown *)obj, iid, (void **)&u);
    if (u) REL(u);
    ok(u ? hr == S_OK : hr == E_NOINTERFACE, "QueryInterface: %#lx %p", hr, u);
    return u != NULL;
}
static void test_mesh_object(ID2D1RenderTarget *rt)
{
    ID2D1Mesh *m = NULL;
    ID2D1TessellationSink *s = NULL, *s2 = (void *)1;
    ID2D1Factory *f = NULL;
    HRESULT hr = rt->lpVtbl->CreateMesh(rt, &m);
    ok(hr == S_OK && m, "CreateMesh: %#lx", hr);
    if (!m) return;
    ok(has_iface(m, &IID_ID2D1Resource) && has_iface(m, &IID_ID2D1Mesh) && !has_iface(m, &IID_ID2D1TessellationSink), "the mesh's interfaces");
    ID2D1Resource_GetFactory((ID2D1Resource *)m, &f);
    ok(f == factory, "the mesh's factory");
    REL(f);
    hr = m->lpVtbl->Open(m, &s);
    ok(hr == S_OK && s, "Open: %#lx", hr);
    ok(has_iface(s, &IID_ID2D1TessellationSink) && !has_iface(s, &IID_ID2D1Mesh), "the sink's interfaces");
    hr = m->lpVtbl->Open(m, &s2);
    ok(hr == D2DERR_WRONG_STATE && !s2, "Open twice: %#lx %p", hr, s2);
    hr = s->lpVtbl->Close(s);
    ok(hr == S_OK, "Close without triangles: %#lx", hr);
    hr = s->lpVtbl->Close(s);
    ok(hr == D2DERR_WRONG_STATE, "Close twice: %#lx", hr);
    REL(s);
    s2 = (void *)1;
    hr = m->lpVtbl->Open(m, &s2);
    ok(hr == D2DERR_WRONG_STATE && !s2, "Open after Close: %#lx %p", hr, s2);
    ok(REL(m) == 0, "the mesh is still referenced");
}
/* a brush of the program's around a real one, which releases the last reference to the mesh being drawn */
static ID2D1Mesh *victim;
static ID2D1Brush *inner;
static int victim_refs = -1;
static HRESULT WINAPI evil_qi(void *t, REFIID iid, void **out)
{
    (void)t;
    if (victim) victim_refs = REL(victim);
    victim = NULL;
    return IUnknown_QueryInterface((IUnknown *)inner, iid, out);
}
static const void *evil_vt[] = { evil_qi, foreign_addref, foreign_release, F4, F4 };
static const void **evil_obj = evil_vt;
static void test_mesh(void)
{
    /* a square of two triangles that turn opposite ways */
    static const D2D1_TRIANGLE square[2] = { { { 10, 10 }, { 30, 10 }, { 30, 30 } }, { { 10, 10 }, { 10, 30 }, { 30, 30 } } };
    static const D2D1_TRIANGLE overlap[2] = { { { 10, 10 }, { 50, 10 }, { 10, 50 } }, { { 10, 10 }, { 30, 10 }, { 10, 30 } } };
    static const D2D1_TRIANGLE odd[4] = { { { NAN, 0 }, { 60, 0 }, { 60, 60 } }, { { 0, 0 }, { INFINITY, 0 }, { 60, 60 } }, { { 5, 5 }, { 5, 5 }, { 40, 40 } },
                                          { { -1e30f, -1e30f }, { 1e30f, -1e30f }, { 0, 20 } } };
    ID3D11Texture2D *tex = NULL, *tex2 = NULL;
    ID2D1RenderTarget *rt = target(factory, &tex), *rt2 = target(factory2, &tex2);
    if (!rt || !rt2) return;
    test_mesh_object(rt);
    ID2D1SolidColorBrush *full = NULL, *half = NULL;
    D2D1_COLOR_F c = { 1, 0, 0, 1 }, black = { 0, 0, 0, 1 };
    ID2D1RenderTarget_CreateSolidColorBrush(rt, &c, NULL, &full);
    c.a = .5f;
    ID2D1RenderTarget_CreateSolidColorBrush(rt, &c, NULL, &half);
    ID2D1Brush *F = (ID2D1Brush *)full, *H = (ID2D1Brush *)half;

    ID2D1Mesh *m = mesh(rt, square, 2);
    HRESULT hr = draw(rt, m, H, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == S_OK, "FillMesh: %#lx", hr);
    readback(tex);
    int wrong = 0;   /* every pixel once, also on the common edge */
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) wrong += abs(red(x, y) - (x >= 10 && x < 30 && y >= 10 && y < 30 ? 128 : 0)) > 1;
    ok(!wrong, "square: %d wrong pixels", wrong);
    /* transform, DPI and clip */
    D2D1_MATRIX_3X2_F shift = { 1, 0, 0, 1, -5, 0 }, identity = { 1, 0, 0, 1, 0, 0 };
    D2D1_RECT_F clip = { 0, 0, 20, 64 };
    ID2D1RenderTarget_SetTransform(rt, &shift);
    ID2D1RenderTarget_SetDpi(rt, 192, 192);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_Clear(rt, &black);
    ID2D1RenderTarget_PushAxisAlignedClip(rt, &clip, D2D1_ANTIALIAS_MODE_ALIASED);
    rt->lpVtbl->FillMesh(rt, m, F);
    ID2D1RenderTarget_PopAxisAlignedClip(rt);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    ID2D1RenderTarget_SetTransform(rt, &identity);
    ID2D1RenderTarget_SetDpi(rt, 96, 96);
    readback(tex);
    wrong = 0;   /* 5..25 x 10..30 up to x = 15 (the clip moves with the transform), twice as big */
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) wrong += red(x, y) != (x >= 10 && x < 30 && y >= 20 && y < 60 ? 255 : 0);
    ok(hr == S_OK && !wrong, "transform and clip: %#lx, %d wrong pixels", hr, wrong);

    /* not aliased, no mesh, a foreign object, no brush, the mesh of another factory: EndDraw's error, nothing drawn */
    hr = draw(rt, m, F, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    ok(hr == D2DERR_WRONG_STATE, "antialiased: %#lx", hr);
    readback(tex);
    ok(!red(20, 20), "antialiased: drawn");
    hr = draw(rt, NULL, F, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == E_INVALIDARG, "no mesh: %#lx", hr);
    hr = draw(rt, (ID2D1Mesh *)&foreign_obj, F, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == E_INVALIDARG && foreign_refs == 1, "foreign mesh: %#lx, %d references", hr, foreign_refs);
    hr = draw(rt, (ID2D1Mesh *)&liar_obj, F, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == E_INVALIDARG, "QueryInterface without an object: %#lx", hr);
    hr = draw(rt, m, NULL, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == E_INVALIDARG, "no brush: %#lx", hr);
    ID2D1Mesh *m2 = mesh(rt2, square, 2);
    hr = draw(rt, m2, F, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == D2DERR_WRONG_FACTORY, "another factory's mesh: %#lx", hr);
    REL(m2);
    /* not closed: new, open, its sink released */
    ID2D1TessellationSink *s = NULL;
    rt->lpVtbl->CreateMesh(rt, &m2);
    hr = draw(rt, m2, F, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == D2DERR_WRONG_STATE, "new mesh: %#lx", hr);
    m2->lpVtbl->Open(m2, &s);
    s->lpVtbl->AddTriangles(s, square, 2);
    hr = draw(rt, m2, F, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == D2DERR_WRONG_STATE, "open mesh: %#lx", hr);
    REL(s);
    hr = draw(rt, m2, F, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == D2DERR_WRONG_STATE, "mesh never closed: %#lx", hr);
    hr = m2->lpVtbl->Open(m2, &s);
    ok(hr == D2DERR_WRONG_STATE && !s, "Open after that: %#lx", hr);
    REL(m2);
    REL(m);
    victim = mesh(rt, square, 2);
    inner = F;
    hr = draw(rt, victim, (ID2D1Brush *)&evil_obj, D2D1_ANTIALIAS_MODE_ALIASED);
    readback(tex);
    ok(hr == S_OK && victim_refs == 1 && red(20, 20) == 255, "mesh released while it is drawn: %#lx, %d references, %d", hr, victim_refs, red(20, 20));
    /* more triangles than any process has: Close fails, and the mesh cannot be drawn */
    rt->lpVtbl->CreateMesh(rt, &m);
    m->lpVtbl->Open(m, &s);
    s->lpVtbl->AddTriangles(s, square, 2);
    s->lpVtbl->AddTriangles(s, square, 0xffffffff);
    hr = s->lpVtbl->Close(s);
    ok(hr == E_OUTOFMEMORY, "4 billion triangles: %#lx", hr);
    hr = s->lpVtbl->Close(s);
    ok(hr == D2DERR_WRONG_STATE, "Close after that: %#lx", hr);
    REL(s);
    hr = draw(rt, m, F, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == D2DERR_WRONG_STATE, "draw after that: %#lx", hr);
    REL(m);

    /* every triangle is drawn for itself */
    m = mesh(rt, overlap, 2);
    hr = draw(rt, m, H, D2D1_ANTIALIAS_MODE_ALIASED);
    readback(tex);
    ok(hr == S_OK && abs(red(15, 15) - 191) <= 2 && abs(red(35, 15) - 128) <= 1 && !red(45, 45), "overlap: %#lx, %d %d %d", hr, red(15, 15), red(35, 15), red(45, 45));
    REL(m);
    /* numbers that are none, no area, far outside; no triangles at all */
    m = mesh(rt, odd, 4);
    hr = draw(rt, m, F, D2D1_ANTIALIAS_MODE_ALIASED);
    readback(tex);
    ok(hr == S_OK && !red(50, 40) && !red(30, 30) && red(1, 1) == 255, "odd triangles: %#lx, %d %d %d", hr, red(50, 40), red(30, 30), red(1, 1));
    REL(m);
    m = mesh(rt, NULL, 0);
    hr = draw(rt, m, F, D2D1_ANTIALIAS_MODE_ALIASED);
    ok(hr == S_OK, "empty mesh: %#lx", hr);
    REL(m);

    /* a tessellated ring covers the same pixels as the geometry itself, each once */
    static DWORD want[W][W];
    ID2D1Geometry *out = ellipse(32, 32, 29.3f, 25.1f), *in = ellipse(30, 31, 12.2f, 15.7f);
    ID2D1PathGeometry *ring = (ID2D1PathGeometry *)open_path();
    ID2D1GeometrySink *gs = NULL;
    ID2D1PathGeometry_Open(ring, &gs);
    out->lpVtbl->CombineWithGeometry(out, in, D2D1_COMBINE_MODE_EXCLUDE, NULL, .1f, (ID2D1SimplifiedGeometrySink *)gs);
    ID2D1GeometrySink_Close(gs);
    REL(gs);
    rt->lpVtbl->CreateMesh(rt, &m);
    m->lpVtbl->Open(m, &s);
    hr = G(ring)->lpVtbl->Tessellate(G(ring), NULL, .1f, s);
    ok(hr == S_OK && s->lpVtbl->Close(s) == S_OK, "Tessellate into a mesh: %#lx", hr);
    REL(s);
    ID2D1RenderTarget_BeginDraw(rt);
    ID2D1RenderTarget_Clear(rt, &black);
    ID2D1RenderTarget_FillGeometry(rt, G(ring), H, NULL);
    hr = ID2D1RenderTarget_EndDraw(rt, NULL, NULL);
    readback(tex);
    memcpy(want, pix, sizeof pix);
    ok(hr == S_OK && red(5, 32) && !red(30, 31), "the ring as a geometry: %#lx", hr);
    hr = draw(rt, m, H, D2D1_ANTIALIAS_MODE_ALIASED);
    readback(tex);
    wrong = 0;
    for (int y = 0; y < W; y++) for (int x = 0; x < W; x++) wrong += pix[y][x] != want[y][x];
    ok(hr == S_OK && wrong <= 2, "the ring as a mesh: %#lx, %d other pixels", hr, wrong);   /* a centre may lie on the rounded outline */
    void *done[] = { m, out, in, ring, full, half, rt, rt2, tex, tex2 };
    for (int i = 0; i < (int)ARRAYSIZE(done); i++) REL(done[i]);
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&factory);
    ok(hr == S_OK && factory, "factory: %#lx", hr);
    hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory, NULL, (void **)&factory2);
    ok(hr == S_OK && factory2, "second factory: %#lx", hr);
    if (!factory || !factory2) { printf("D2D1 GEOM FAIL (no factory)\n"); return 1; }
    test_combine();
    test_outline();
    test_compare();
    test_bands();
    test_tessellate();
    test_area();
    test_widened();
    test_stroke_outline();
    test_random();
    test_random_strokes();
    if (argc < 2 || strcmp(argv[1], "nogpu")) {
        /* not linked: "nogpu" has to run without a d3d11.dll */
        PFN_D3D11_CREATE_DEVICE create = (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(LoadLibraryA("d3d11.dll"), "D3D11CreateDevice");
        hr = create ? create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx) : E_FAIL;
        ok(hr == S_OK, "D3D11CreateDevice: %#lx", hr);
        if (SUCCEEDED(hr)) {
            test_mesh();
            REL(ctx);
            REL(dev);
        }
    }
    REL(factory2);
    REL(factory);
    printf("%d checks, %d failures\n%s\n", checks, failures, failures ? "D2D1 GEOM FAIL" : "D2D1 GEOM OK");
    return failures ? 1 : 0;
}
