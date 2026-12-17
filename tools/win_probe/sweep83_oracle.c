/*
 * sweep83_oracle.c - Sweep Pack 83: GDIPlus-Path-Region/ComCtl32-ListView-Groups/Kernel32-Fiber-Job-Atom/
 *                    DWrite-TextLayout/ComCtl32-Bars Fuzzer #49
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.gdip_path   (200 steps): gdiplus flat API paths on three carried slots (line/arc/bezier/polygon/string,
 *                                    close/start figure, reverse, clone, fill mode), flatten/widen/warp on clones,
 *                                    world bounds and visible points, regions (path/rect combine in every mode,
 *                                    region from path, infinite/empty) with scan counts and bounds. Points and
 *                                    bounds are logged quantized; string outlines only as "grew".
 *   2. fuzz.lv_groups   (200 steps): comctl32 v6 (activation context from a temp manifest) hidden LVS_REPORT ListView:
 *                                    group view enable, insert/get/set/has/remove/remove-all groups, group state flags
 *                                    (collapsed/collapsible/hidden/noheader), items with group ids, move-to-group,
 *                                    group rects (as non-empty flags), group item counts, metrics, hit tests at item
 *                                    centres, LVM_SORTITEMS and LVM_SORTGROUPS with pack comparators
 *   3. fuzz.k32_afj     (200 steps): kernel32 fibers (ConvertThreadToFiberEx/CreateFiberEx/SwitchToFiber/DeleteFiber/
 *                                    ConvertFiberToThread) with per-fiber FLS, FLS alloc/set/get/free with a counting
 *                                    callback, job objects (basic/extended limits, UI restrictions, accounting) with
 *                                    suspended child processes of this exe assigned (never this process),
 *                                    IsProcessInJob, global atoms (PID-padded names, never logged), local atoms and
 *                                    integer atoms (MAKEINTATOM, "#n", short buffers, bad values)
 *   4. fuzz.dw_layout   (200 steps): dwrite IDWriteTextLayout/1/2 on two carried layouts: max width/height, word
 *                                    wrapping, reading/flow direction, trimming (+ellipsis sign), line spacing,
 *                                    character spacing, pair kerning, font fallback, GetMetrics/GetLineMetrics/
 *                                    GetClusterMetrics/DetermineMinWidth, HitTestPoint/TextPosition/TextRange and
 *                                    IDWriteFontCollection::FindFamilyName. Only counts, positions, flags and
 *                                    font-independent invariants are logged, never glyph widths.
 *   5. fuzz.cc_bars     (200 steps): comctl32 v6 tooltip (add/get/update/enum/delete tools, max tip width, delay),
 *                                    toolbar (add buttons/strings, get/enable/check/hide/delete, command-to-index,
 *                                    button text), status bar (parts, text, simple mode), up-down with a buddy edit
 *                                    (range/pos/base, buddy text) and trackbar (range/pos/tics/page size)
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, atom values, temp paths, pixels, DPI, screen sizes or the current time.
 * No step hands an invalid pointer to a carried object (an access violation there can corrupt the heap for later
 * steps): misuse is limited to bad counts, sizes, flags, ids and indices.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


static uint64_t g_rng = 0x5357383353574545ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

/* Each step reseeds from (domain seed, step): a result that differs from Windows changes later slot
 * state at most, never the random inputs of later steps. */
static void step_seed(uint64_t dom, int step)
{
    g_rng = dom ^ ((uint64_t)(step + 1) * 0x9E3779B97F4A7C15ULL);
    if (!g_rng) g_rng = 1;
    (void)rng_next();
    (void)rng_next();
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

static uint32_t fnv_acc(uint32_t h, const void *p, size_t n)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) { h ^= b[i]; h *= 16777619u; }
    return h;
}

static uint32_t wfnv(const WCHAR *s) { return s ? fnv_acc(2166136261u, s, wcslen(s) * sizeof(WCHAR)) : 0; }

/* Round to an integer after scaling: float results are logged only quantized. */
static long qn(double x, double s)
{
    double y = x * s;
    if (y != y) return -2147483647L;
    if (y > 2e9) return 2000000000L;
    if (y < -2e9) return -2000000000L;
    return (long)(y < 0 ? y - 0.5 : y + 0.5);
}

/* Per-step guard: an exception the API leaves unhandled becomes an "exc:<code>" row instead of ending
 * the pack. Only error-severity system codes are caught. MSVC (the Windows CI build) uses SEH; MinGW
 * uses a first-chance VEH + longjmp limited to the main thread. */
static int step_catch(DWORD c)
{
    return (c & 0xE0000000u) == 0xC0000000u && c != EXCEPTION_STACK_OVERFLOW;
}

static void step_exc(const char *key, DWORD code)
{
    char v[24];
    snprintf(v, sizeof(v), "exc:%08lX", (unsigned long)code);
    emit(key, v, "0", "-");
}

#ifdef _MSC_VER
#define STEP_TRY __try { for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } } __except (step_catch(GetExceptionCode()) ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) \
    { step_exc(k, GetExceptionCode()); }
#else
static volatile LONG g_step_armed;
static volatile DWORD g_step_code;
static DWORD g_main_tid;
static jmp_buf g_step_jb;

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (!g_step_armed || !step_catch(c) || GetCurrentThreadId() != g_main_tid) return EXCEPTION_CONTINUE_SEARCH;
    g_step_armed = 0;
    g_step_code = c;
    longjmp(g_step_jb, 1);
}
#define STEP_TRY if (setjmp(g_step_jb) == 0) { g_step_armed = 1; for (int once_ = 1; once_; once_ = 0) {
#define STEP_END(k) } g_step_armed = 0; } else step_exc(k, g_step_code);
#endif

/* Typed function pointers are filled through memcpy so no FARPROC cast warnings appear. */
#define LOAD(mod, fn) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), #fn) : NULL; \
                           memcpy(&p_##fn, &fp_, sizeof(fp_)); } while (0)

#define H(x) ((unsigned long)(x))

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }
static HRESULT com_qi(void *o, const GUID *iid, void **out) { *out = NULL; return VCALL(o, 0, PFN_QI)(o, iid, out); }



/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for tag names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F) ? (char)s[i] : '?';
    o[i] = 0;
}

/* =========================================================================
 * DOMAIN 1: gdiplus paths (line/arc/bezier/polygon/string/warp/widen/flatten) and regions (200 steps)
 * ========================================================================= */
typedef struct { float X, Y; } SW_PTF;
typedef struct { float X, Y, W, H; } SW_RF;
typedef struct { UINT32 ver; void *cb; BOOL nothread, nocodecs; } SW_GPIN;

static int (WINAPI *p_GdiplusStartup)(ULONG_PTR *, const SW_GPIN *, void *);
static void (WINAPI *p_GdiplusShutdown)(ULONG_PTR);
static int (WINAPI *p_GdipCreateMatrix2)(float, float, float, float, float, float, void **);
static int (WINAPI *p_GdipDeleteMatrix)(void *);
static int (WINAPI *p_GdipCreatePath)(int, void **);
static int (WINAPI *p_GdipDeletePath)(void *);
static int (WINAPI *p_GdipResetPath)(void *);
static int (WINAPI *p_GdipClonePath)(void *, void **);
static int (WINAPI *p_GdipAddPathLine)(void *, float, float, float, float);
static int (WINAPI *p_GdipAddPathArc)(void *, float, float, float, float, float, float);
static int (WINAPI *p_GdipAddPathBezier)(void *, float, float, float, float, float, float, float, float);
static int (WINAPI *p_GdipAddPathPolygon)(void *, const SW_PTF *, int);
static int (WINAPI *p_GdipAddPathString)(void *, const WCHAR *, int, const void *, int, float, const SW_RF *, const void *);
static int (WINAPI *p_GdipClosePathFigure)(void *);
static int (WINAPI *p_GdipStartPathFigure)(void *);
static int (WINAPI *p_GdipGetPointCount)(void *, int *);
static int (WINAPI *p_GdipGetPathTypes)(void *, BYTE *, int);
static int (WINAPI *p_GdipGetPathPoints)(void *, SW_PTF *, int);
static int (WINAPI *p_GdipGetPathFillMode)(void *, int *);
static int (WINAPI *p_GdipSetPathFillMode)(void *, int);
static int (WINAPI *p_GdipReversePath)(void *);
static int (WINAPI *p_GdipFlattenPath)(void *, void *, float);
static int (WINAPI *p_GdipWidenPath)(void *, void *, void *, float);
static int (WINAPI *p_GdipWarpPath)(void *, void *, const SW_PTF *, int, float, float, float, float, int, float);
static int (WINAPI *p_GdipIsVisiblePathPoint)(void *, float, float, void *, BOOL *);
static int (WINAPI *p_GdipGetPathWorldBounds)(void *, SW_RF *, const void *, const void *);
static int (WINAPI *p_GdipCreateRegion)(void **);
static int (WINAPI *p_GdipCreateRegionPath)(void *, void **);
static int (WINAPI *p_GdipDeleteRegion)(void *);
static int (WINAPI *p_GdipSetInfinite)(void *);
static int (WINAPI *p_GdipSetEmpty)(void *);
static int (WINAPI *p_GdipCombineRegionRect)(void *, const SW_RF *, int);
static int (WINAPI *p_GdipCombineRegionPath)(void *, void *, int);
static int (WINAPI *p_GdipGetRegionScansCount)(void *, UINT *, void *);
static int (WINAPI *p_GdipGetRegionBounds)(void *, void *, SW_RF *);
static int (WINAPI *p_GdipIsEmptyRegion)(void *, void *, BOOL *);
static int (WINAPI *p_GdipIsVisibleRegionPoint)(void *, float, float, void *, BOOL *);
static int (WINAPI *p_GdipCreatePen1)(DWORD, float, int, void **);
static int (WINAPI *p_GdipDeletePen)(void *);
static int (WINAPI *p_GdipCreateFontFamilyFromName)(const WCHAR *, void *, void **);
static int (WINAPI *p_GdipDeleteFontFamily)(void *);
static int (WINAPI *p_GdipCreateBitmapFromScan0)(int, int, int, int, BYTE *, void **);
static int (WINAPI *p_GdipGetImageGraphicsContext)(void *, void **);
static int (WINAPI *p_GdipDeleteGraphics)(void *);
static int (WINAPI *p_GdipDisposeImage)(void *);

static const float kGpC[8] = { 0.0f, 4.0f, 10.0f, 25.5f, -6.0f, 40.0f, 13.25f, 2.0f };
static const float kGpWH[6] = { 20.0f, 8.0f, 0.0f, -5.0f, 33.0f, 1.5f };
static const float kGpAng[8] = { 0.0f, 45.0f, 90.0f, 180.0f, -90.0f, 270.0f, 360.0f, -720.0f };
/* Flatness stays positive: zero/negative tolerances can run away on some implementations. */
static const float kGpFlat[4] = { 0.25f, 1.0f, 4.0f, 0.1f };
static const SW_PTF kGpPoly[6] = { { 0, 0 }, { 30, 0 }, { 30, 20 }, { 10, 35 }, { -5, 12 }, { 30, 0 } };
static const SW_RF kGpRect[6] = { { 0, 0, 10, 10 }, { 5, 5, 20, 12 }, { -5, -5, 30, 4 }, { 2, 2, 0, 0 },
                                  { 100, 100, 1, 1 }, { 0, 0, -4, 6 } };
static const SW_RF kGpLayout[3] = { { 0, 0, 0, 0 }, { 0, 0, 100, 40 }, { 5, 5, 10, 10 } };
static const WCHAR *const kGpText[4] = { L"Ab", L"", L"x y\tz", L"\x00C4g" };
static const SW_PTF kGpWarp[4] = { { 0, 0 }, { 60, 5 }, { -4, 50 }, { 70, 70 } };

static struct { ULONG_PTR tok; void *path[3], *mx[2], *rg[2], *idm, *pen, *fam, *bmp, *gr; } S1;

static int path_n(void *p)
{
    int n = -1;
    p_GdipGetPointCount(p, &n);
    return n;
}

static int rf_str(char *o, size_t n, const SW_RF *r)
{
    return snprintf(o, n, "%ld,%ld,%ld,%ld", qn(r->X, 10.0), qn(r->Y, 10.0), qn(r->W, 10.0), qn(r->H, 10.0));
}

/* Hash of the point types and the points quantized to 1/10: arc/bezier/warp math, not raw floats. */
static int path_sig(void *p, char *o, size_t on)
{
    int n = path_n(p), st1 = -1, st2 = -1;
    uint32_t h1 = 2166136261u, h2 = 2166136261u;
    if (n > 0 && n <= 4096) {
        BYTE *ty = (BYTE *)malloc((size_t)n);
        SW_PTF *pt = (SW_PTF *)malloc((size_t)n * sizeof(SW_PTF));
        if (ty && pt) {
            st1 = p_GdipGetPathTypes(p, ty, n);
            st2 = p_GdipGetPathPoints(p, pt, n);
            if (st1 == 0) h1 = fnv_acc(h1, ty, (size_t)n);
            for (int i = 0; st2 == 0 && i < n; i++) {
                long q[2];
                q[0] = qn(pt[i].X, 10.0);
                q[1] = qn(pt[i].Y, 10.0);
                h2 = fnv_acc(h2, q, sizeof(q));
            }
        }
        free(ty);
        free(pt);
    }
    return snprintf(o, on, "n%d,t%d:%08lX,p%d:%08lX", n, st1, H(h1), st2, H(h2));
}

static void rg_info(void *rg, char *o, size_t on)
{
    UINT sc = 0x5A5A;
    BOOL e = -1;
    SW_RF r = { 0, 0, 0, 0 };
    char bs[64];
    int s1 = p_GdipGetRegionScansCount(rg, &sc, S1.idm);
    int s2 = p_GdipIsEmptyRegion(rg, S1.gr, &e);
    int s3 = p_GdipGetRegionBounds(rg, S1.gr, &r);
    rf_str(bs, sizeof(bs), &r);
    snprintf(o, on, "scans%d:%lu|empty%d:%d|bounds%d:%s", s1, H(s1 == 0 ? sc : 0), s2, e, s3, bs);
}

static void gp_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    uint32_t j = a % 3, i = (a >> 2) & 1;
    void *p = S1.path[j], *rg = S1.rg[i], *mx = S1.mx[i];
    char sg[96] = "-", bs[64] = "-", ri[128] = "-";
    int s = 0;
    if (path_n(p) > 600) p_GdipResetPath(p);
    if (op <= 4) {
        float x = kGpC[b % 8], y = kGpC[(b >> 3) % 8], w = kGpWH[c % 6], h = kGpWH[(c >> 3) % 6];
        int n0 = path_n(p);
        if (op == 0) s = p_GdipAddPathLine(p, x, y, x + w, y + h);
        else if (op == 1) s = p_GdipAddPathArc(p, x, y, w, h, kGpAng[d % 8], kGpAng[(d >> 3) % 8]);
        else if (op == 2) s = p_GdipAddPathBezier(p, x, y, x + w, y, x, y + h, x + w, y + h);
        else if (op == 3) {
            int n = (int)(d % 7) - 1; /* -1..5: fewer than 3 points is invalid */
            s = p_GdipAddPathPolygon(p, kGpPoly + ((d >> 3) & 1), n);
            snprintf(bs, sizeof(bs), "n%d", n);
        } else {
            static const float kEm[4] = { 12.0f, 0.0f, -5.0f, 30.0f };
            uint32_t t = d % 4;
            int len = (c & 0x100) ? -1 : (int)wcslen(kGpText[t]) - (int)((c >> 9) & 1);
            if (!S1.fam) { snprintf(v, vn, "path%lu:str:nofam", H(j)); return; }
            s = p_GdipAddPathString(p, kGpText[t], len, S1.fam, (int)((d >> 2) % 5), kEm[(d >> 5) % 4],
                                    &kGpLayout[(d >> 7) % 3], NULL);
            /* outlines are font data: log only whether the path grew */
            snprintf(v, vn, "path%lu:str:t%lu,l%d,st%lu,em%lu,r%lu:%d:grew%d", H(j), H(t), len, H((d >> 2) % 5),
                     H((d >> 5) % 4), H((d >> 7) % 3), s, path_n(p) > n0);
            return;
        }
        path_sig(p, sg, sizeof(sg));
        snprintf(v, vn, "path%lu:%s:%s:%d:%s", H(j), op == 0 ? "line" : op == 1 ? "arc" : op == 2 ? "bez" : "poly", bs, s, sg);
    } else if (op == 5) {
        s = (b & 1) ? p_GdipClosePathFigure(p) : p_GdipStartPathFigure(p);
        path_sig(p, sg, sizeof(sg));
        snprintf(v, vn, "path%lu:%s:%d:%s", H(j), (b & 1) ? "close" : "start", s, sg);
    } else if (op == 6) {
        s = p_GdipReversePath(p);
        path_sig(p, sg, sizeof(sg));
        snprintf(v, vn, "path%lu:rev:%d:%s", H(j), s, sg);
    } else if (op == 7) {
        uint32_t dst = (j + 1 + (b & 1)) % 3;
        void *cl = NULL;
        char s2[96];
        s = p_GdipClonePath(p, &cl);
        if (cl) { p_GdipDeletePath(S1.path[dst]); S1.path[dst] = cl; }
        path_sig(p, sg, sizeof(sg));
        if (cl) path_sig(cl, s2, sizeof(s2)); else snprintf(s2, sizeof(s2), "-");
        snprintf(v, vn, "path%lu:clone->%lu:%d:same%d:%s", H(j), H(dst), s, cl ? !strcmp(sg, s2) : -1, sg);
    } else if (op <= 10) {
        void *tmp = NULL;
        SW_RF r = { 0, 0, 0, 0 };
        int sc = p_GdipClonePath(p, &tmp), sb;
        float fl = kGpFlat[d % 4];
        /* Work on a clone so flattening/widening/warping never compounds across steps. */
        if (!tmp) { snprintf(v, vn, "path%lu:clone:%d", H(j), sc); return; }
        if (op == 8) s = p_GdipFlattenPath(tmp, (b & 1) ? mx : NULL, fl);
        else if (op == 9) s = p_GdipWidenPath(tmp, S1.pen, (b & 1) ? mx : NULL, fl);
        else {
            int n = (int)(c % 4) + 2; /* 2..5: only 3 and 4 destination points are valid */
            const SW_RF *src = &kGpRect[(c >> 2) % 3];
            s = p_GdipWarpPath(tmp, (b & 1) ? mx : NULL, kGpWarp, n > 4 ? 4 : n, src->X, src->Y, src->W, src->H,
                               (int)((b >> 1) & 1), fl);
            snprintf(bs, sizeof(bs), "n%d,r%lu,m%lu", n > 4 ? 4 : n, H((c >> 2) % 3), H((b >> 1) & 1));
        }
        sb = p_GdipGetPathWorldBounds(tmp, &r, NULL, NULL);
        char rs[64];
        rf_str(rs, sizeof(rs), &r);
        if (op == 8) path_sig(tmp, sg, sizeof(sg)); else snprintf(sg, sizeof(sg), "n%d", path_n(tmp)); /* widen/warp: count only */
        snprintf(v, vn, "path%lu:%s:%s,m%lu,f%lu:%d:%s:%d:%s", H(j), op == 8 ? "flat" : op == 9 ? "widen" : "warp", bs,
                 H(b & 1), H(d % 4), s, sg, sb, rs);
        p_GdipDeletePath(tmp);
    } else if (op == 11) {
        BOOL in = -1;
        SW_RF r = { 0, 0, 0, 0 };
        float x = (float)(b % 45) - 2.0f, y = (float)(c % 45) - 2.0f;
        s = p_GdipIsVisiblePathPoint(p, x, y, (d & 1) ? S1.gr : NULL, &in);
        int sb = p_GdipGetPathWorldBounds(p, &r, (d & 2) ? mx : NULL, (d & 4) ? S1.pen : NULL);
        rf_str(bs, sizeof(bs), &r);
        snprintf(v, vn, "path%lu:vis:%ld,%ld,g%lu:%d,%d:n%d|wb:m%lu,p%lu:%d:%s", H(j), (long)x, (long)y, H(d & 1), s, in,
                 path_n(p), H((d >> 1) & 1), H((d >> 2) & 1), sb, bs);
    } else if (op == 12) {
        int mode = (int)(d % 7); /* 6 is not a CombineMode */
        BOOL vis = -1;
        if (mode == 6) {
            /* invalid enum only on a throwaway region: carried regions never see it */
            void *tr = NULL;
            int s0 = p_GdipCreateRegion(&tr);
            s = tr ? p_GdipCombineRegionPath(tr, p, mode) : -1;
            if (tr) p_GdipDeleteRegion(tr);
            snprintf(v, vn, "rgtmp:path%lu:m6:%d:%d", H(j), s0, s);
            return;
        }
        s = p_GdipCombineRegionPath(rg, p, mode);
        int s2 = p_GdipIsVisibleRegionPoint(rg, (float)(c % 40), (float)((c >> 6) % 40), S1.gr, &vis);
        rg_info(rg, ri, sizeof(ri));
        snprintf(v, vn, "rg%lu:path%lu:m%d:%d|vis%d:%d|%s", H(i), H(j), mode, s, s2, vis, ri);
    } else if (op == 13) {
        uint32_t k = b % 8;
        if (k == 6) s = p_GdipSetInfinite(rg);
        else if (k == 7) s = p_GdipSetEmpty(rg);
        else s = p_GdipCombineRegionRect(rg, &kGpRect[c % 6], (int)(d % 6));
        rg_info(rg, ri, sizeof(ri));
        snprintf(v, vn, "rg%lu:%s:r%lu,m%lu:%d|%s", H(i), k == 6 ? "inf" : k == 7 ? "empty" : "rect", H(c % 6), H(d % 6), s, ri);
    } else if (op == 14) {
        void *nr = NULL;
        s = p_GdipCreateRegionPath(p, &nr);
        if (nr) { p_GdipDeleteRegion(S1.rg[i]); S1.rg[i] = nr; rg_info(nr, ri, sizeof(ri)); }
        snprintf(v, vn, "rg%lu:frompath%lu:%d:n%d|%s", H(i), H(j), s, path_n(p), ri);
    } else {
        int fm0 = -1, fm1 = -1, mode = (int)(b % 3); /* 2 is not a FillMode */
        int s1 = p_GdipGetPathFillMode(p, &fm0);
        s = p_GdipSetPathFillMode(p, mode);
        p_GdipGetPathFillMode(p, &fm1);
        void *nm = NULL;
        int s3 = p_GdipCreateMatrix2(kGpC[c % 8] / 10.0f + 1.0f, kGpC[(c >> 3) % 8] / 20.0f, kGpC[d % 8] / 20.0f,
                                     (d & 0x100) ? 0.0f : 1.5f, kGpC[(d >> 3) % 8], 3.0f, &nm);
        if (nm) { p_GdipDeleteMatrix(S1.mx[i]); S1.mx[i] = nm; }
        snprintf(v, vn, "path%lu:fill:%d,%d->%d:%d,%d|mx%lu:%d", H(j), s1, fm0, mode, s, fm1, H(i), s3);
    }
}

static void fuzz_gdip_path(void)
{
    const uint64_t seed = 0x8301A7B3C5D70001ULL;
    HMODULE m = LoadLibraryA("gdiplus.dll");
    LOAD(m, GdiplusStartup); LOAD(m, GdiplusShutdown); LOAD(m, GdipCreateMatrix2); LOAD(m, GdipDeleteMatrix);
    LOAD(m, GdipCreatePath); LOAD(m, GdipDeletePath); LOAD(m, GdipResetPath); LOAD(m, GdipClonePath);
    LOAD(m, GdipAddPathLine); LOAD(m, GdipAddPathArc); LOAD(m, GdipAddPathBezier); LOAD(m, GdipAddPathPolygon);
    LOAD(m, GdipAddPathString); LOAD(m, GdipClosePathFigure); LOAD(m, GdipStartPathFigure); LOAD(m, GdipGetPointCount);
    LOAD(m, GdipGetPathTypes); LOAD(m, GdipGetPathPoints); LOAD(m, GdipGetPathFillMode); LOAD(m, GdipSetPathFillMode);
    LOAD(m, GdipReversePath); LOAD(m, GdipFlattenPath); LOAD(m, GdipWidenPath); LOAD(m, GdipWarpPath);
    LOAD(m, GdipIsVisiblePathPoint); LOAD(m, GdipGetPathWorldBounds); LOAD(m, GdipCreateRegion);
    LOAD(m, GdipCreateRegionPath); LOAD(m, GdipDeleteRegion); LOAD(m, GdipSetInfinite); LOAD(m, GdipSetEmpty);
    LOAD(m, GdipCombineRegionRect); LOAD(m, GdipCombineRegionPath); LOAD(m, GdipGetRegionScansCount);
    LOAD(m, GdipGetRegionBounds); LOAD(m, GdipIsEmptyRegion); LOAD(m, GdipIsVisibleRegionPoint); LOAD(m, GdipCreatePen1);
    LOAD(m, GdipDeletePen); LOAD(m, GdipCreateFontFamilyFromName); LOAD(m, GdipDeleteFontFamily);
    LOAD(m, GdipCreateBitmapFromScan0); LOAD(m, GdipGetImageGraphicsContext); LOAD(m, GdipDeleteGraphics);
    LOAD(m, GdipDisposeImage);
    int ok = p_GdiplusStartup && p_GdiplusShutdown && p_GdipCreateMatrix2 && p_GdipDeleteMatrix && p_GdipCreatePath &&
             p_GdipDeletePath && p_GdipResetPath && p_GdipClonePath && p_GdipAddPathLine && p_GdipAddPathArc &&
             p_GdipAddPathBezier && p_GdipAddPathPolygon && p_GdipAddPathString && p_GdipClosePathFigure &&
             p_GdipStartPathFigure && p_GdipGetPointCount && p_GdipGetPathTypes && p_GdipGetPathPoints &&
             p_GdipGetPathFillMode && p_GdipSetPathFillMode && p_GdipReversePath && p_GdipFlattenPath && p_GdipWidenPath &&
             p_GdipWarpPath && p_GdipIsVisiblePathPoint && p_GdipGetPathWorldBounds && p_GdipCreateRegion &&
             p_GdipCreateRegionPath && p_GdipDeleteRegion && p_GdipSetInfinite && p_GdipSetEmpty &&
             p_GdipCombineRegionRect && p_GdipCombineRegionPath && p_GdipGetRegionScansCount && p_GdipGetRegionBounds &&
             p_GdipIsEmptyRegion && p_GdipIsVisibleRegionPoint && p_GdipCreatePen1 && p_GdipDeletePen &&
             p_GdipCreateFontFamilyFromName && p_GdipDeleteFontFamily && p_GdipCreateBitmapFromScan0 &&
             p_GdipGetImageGraphicsContext && p_GdipDeleteGraphics && p_GdipDisposeImage;
    memset(&S1, 0, sizeof(S1));
    if (ok) {
        SW_GPIN in = { 1, NULL, FALSE, TRUE };
        ok = p_GdiplusStartup(&S1.tok, &in, NULL) == 0;
    }
    if (ok) {
        for (int i = 0; i < 3; i++) p_GdipCreatePath(i & 1, &S1.path[i]);
        for (int i = 0; i < 2; i++) {
            p_GdipCreateMatrix2(1, 0, 0, 1, (float)(3 * i), 0, &S1.mx[i]);
            p_GdipCreateRegion(&S1.rg[i]);
        }
        p_GdipCreateMatrix2(1, 0, 0, 1, 0, 0, &S1.idm);
        p_GdipCreatePen1(0xFF102030u, 3.0f, 0 /* UnitWorld */, &S1.pen);
        p_GdipCreateFontFamilyFromName(L"Arial", NULL, &S1.fam); /* absent font: string ops log "nofam" */
        p_GdipCreateBitmapFromScan0(32, 32, 0, 0x26200A /* 32bppARGB */, NULL, &S1.bmp);
        if (S1.bmp) p_GdipGetImageGraphicsContext(S1.bmp, &S1.gr);
        ok = S1.path[0] && S1.path[1] && S1.path[2] && S1.mx[0] && S1.mx[1] && S1.rg[0] && S1.rg[1] && S1.idm &&
             S1.pen && S1.gr;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.gdip_path.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        gp_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S1.tok) {
        for (int i = 0; i < 3; i++) if (S1.path[i]) p_GdipDeletePath(S1.path[i]);
        for (int i = 0; i < 2; i++) {
            if (S1.mx[i]) p_GdipDeleteMatrix(S1.mx[i]);
            if (S1.rg[i]) p_GdipDeleteRegion(S1.rg[i]);
        }
        if (S1.idm) p_GdipDeleteMatrix(S1.idm);
        if (S1.pen) p_GdipDeletePen(S1.pen);
        if (S1.fam) p_GdipDeleteFontFamily(S1.fam);
        if (S1.gr) p_GdipDeleteGraphics(S1.gr);
        if (S1.bmp) p_GdipDisposeImage(S1.bmp);
        p_GdiplusShutdown(S1.tok);
    }
}

/* =========================================================================
 * Shared by domains 2 and 5: user32 entry points and a comctl32 v6 activation context
 * ========================================================================= */
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
static int (WINAPI *p_GetWindowTextW)(HWND, LPWSTR, int);
static BOOL (WINAPI *p_InitCommonControlsEx)(const INITCOMMONCONTROLSEX *);

static const char kCc6Manifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
    "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
    "</dependentAssembly></dependency>\r\n</assembly>\r\n";

static struct { HANDLE ctx; ULONG_PTR cookie; int act; WCHAR man[MAX_PATH]; } G6;

/* comctl32 v6 needs an activation context while its windows are created; without one v5 answers and the
 * first row of the domain says so ("cc5"). The manifest path carries the PID and is never logged. */
static int cc6_begin(DWORD icc)
{
    HMODULE u = LoadLibraryA("user32.dll"), cc;
    DWORD n, wr = 0;
    WCHAR dir[MAX_PATH + 1];
    LOAD(u, CreateWindowExW); LOAD(u, DestroyWindow); LOAD(u, SendMessageW); LOAD(u, GetWindowTextW);
    G6.act = 0;
    G6.ctx = INVALID_HANDLE_VALUE;
    n = GetTempPathW(MAX_PATH, dir);
    if (n && n < MAX_PATH - 40) {
        _snwprintf(G6.man, MAX_PATH, L"%lssw83_%lu_cc6.manifest", dir, (unsigned long)GetCurrentProcessId());
        G6.man[MAX_PATH - 1] = 0;
        HANDLE h = CreateFileW(G6.man, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (h != INVALID_HANDLE_VALUE) {
            BOOL w = WriteFile(h, kCc6Manifest, (DWORD)strlen(kCc6Manifest), &wr, NULL);
            CloseHandle(h);
            if (w && wr == strlen(kCc6Manifest)) {
                ACTCTXW ac;
                memset(&ac, 0, sizeof(ac));
                ac.cbSize = sizeof(ac);
                ac.lpSource = G6.man;
                G6.ctx = CreateActCtxW(&ac);
                if (G6.ctx != INVALID_HANDLE_VALUE) G6.act = ActivateActCtx(G6.ctx, &G6.cookie) != 0;
            }
        }
    }
    cc = LoadLibraryA("comctl32.dll");
    LOAD(cc, InitCommonControlsEx);
    if (p_InitCommonControlsEx) {
        INITCOMMONCONTROLSEX ic;
        ic.dwSize = sizeof(ic);
        ic.dwICC = icc;
        p_InitCommonControlsEx(&ic);
    }
    return p_CreateWindowExW && p_DestroyWindow && p_SendMessageW && p_GetWindowTextW && p_InitCommonControlsEx;
}

static void cc6_end(void)
{
    if (G6.act) DeactivateActCtx(0, G6.cookie);
    if (G6.ctx != INVALID_HANDLE_VALUE) ReleaseActCtx(G6.ctx);
    if (G6.man[0]) DeleteFileW(G6.man);
    memset(&G6, 0, sizeof(G6));
}

/* =========================================================================
 * DOMAIN 2: comctl32 v6 ListView groups (200 steps)
 * ========================================================================= */
static const int kLvId[8] = { 1, 2, 3, 7, 100, 0, -1, -2 };
static const WCHAR *const kLvHdr[4] = { L"Alpha", L"", L"Gamma group header text", L"\x00DC" L"ber" };
/* LVGS_FOCUSED/SUBSETLINKFOCUSED depend on focus: masked from every logged state. */
#define LV_STMASK (~(UINT)0x90)

static struct { HWND lv; } S2;

#define SM(m, w, l) p_SendMessageW(S2.lv, (m), (WPARAM)(w), (LPARAM)(l))

static int CALLBACK lv_item_cmp(LPARAM a, LPARAM b, LPARAM dir)
{
    int r = a < b ? -1 : a > b;
    return dir ? -r : r;
}

static int CALLBACK lv_group_cmp(int a, int b, void *dir)
{
    int r = a < b ? -1 : a > b;
    return dir ? -r : r;
}

/* Group ids in index order, as a hash plus the count. */
static void lv_group_order(char *o, size_t on)
{
    long n = (long)SM(LVM_GETGROUPCOUNT, 0, 0);
    uint32_t h = 2166136261u;
    for (long i = 0; i < n && i < 64; i++) {
        LVGROUP g;
        memset(&g, 0, sizeof(g));
        g.cbSize = sizeof(g);
        g.mask = LVGF_GROUPID;
        g.iGroupId = -99;
        SM(LVM_GETGROUPINFOBYINDEX, i, &g);
        h = fnv_acc(h, &g.iGroupId, sizeof(g.iGroupId));
    }
    snprintf(o, on, "g%ld:%08lX", n, H(h));
}

static void lv_item_order(char *o, size_t on)
{
    long n = (long)SM(LVM_GETITEMCOUNT, 0, 0);
    uint32_t h = 2166136261u;
    for (long i = 0; i < n && i < 64; i++) {
        LVITEMW it;
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_PARAM | LVIF_GROUPID;
        it.iItem = (int)i;
        SM(LVM_GETITEMW, 0, &it);
        long rec[2];
        rec[0] = (long)it.lParam;
        rec[1] = it.iGroupId;
        h = fnv_acc(h, rec, sizeof(rec));
    }
    snprintf(o, on, "i%ld:%08lX", n, H(h));
}

static void lv_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    LVGROUP g;
    WCHAR buf[64];
    char os[48];
    int id = kLvId[a % 8];
    UINT cb = (b & 0xC0) == 0xC0 ? (UINT)(offsetof(LVGROUP, uAlign) + sizeof(UINT)) /* V5 size */
            : (b & 0xC0) == 0x80 && op != 2 ? 0 : (UINT)sizeof(LVGROUP);
    memset(&g, 0, sizeof(g));
    g.cbSize = cb;
    if (op == 0) {
        long r = (long)SM(LVM_ENABLEGROUPVIEW, b & 1, 0);
        snprintf(v, vn, "enable:%lu:%ld:%ld", H(b & 1), r, (long)SM(LVM_ISGROUPVIEWENABLED, 0, 0));
    } else if (op == 1) {
        static const UINT kSt[6] = { 0, LVGS_COLLAPSIBLE, LVGS_COLLAPSIBLE | LVGS_COLLAPSED, LVGS_HIDDEN, LVGS_NOHEADER,
                                     LVGS_COLLAPSED };
        if ((long)SM(LVM_GETGROUPCOUNT, 0, 0) >= 12) SM(LVM_REMOVEALLGROUPS, 0, 0);
        g.mask = LVGF_HEADER | LVGF_GROUPID | ((c & 1) ? LVGF_STATE : 0) | ((c & 2) ? LVGF_ALIGN : 0);
        g.pszHeader = (LPWSTR)kLvHdr[b % 4];
        g.iGroupId = id;
        g.stateMask = LVGS_COLLAPSIBLE | LVGS_COLLAPSED | LVGS_HIDDEN | LVGS_NOHEADER;
        g.state = kSt[d % 6];
        g.uAlign = (c & 4) ? LVGA_HEADER_CENTER : LVGA_HEADER_LEFT;
        int at = (int)((d >> 3) % 6) - 1;
        long r = (long)SM(LVM_INSERTGROUP, at, &g);
        snprintf(v, vn, "insgrp:id%d,at%d,cb%lu,m%lX,st%lX:%ld:cnt%ld", id, at, H(cb), H(g.mask), H(g.state), r,
                 (long)SM(LVM_GETGROUPCOUNT, 0, 0));
    } else if (op == 2 || op == 11) {
        memset(buf, 0, sizeof(buf));
        g.mask = LVGF_HEADER | LVGF_GROUPID | LVGF_STATE | LVGF_ALIGN;
        g.pszHeader = buf;
        g.cchHeader = (c & 1) ? 4 : 64;
        g.stateMask = (UINT)~0u;
        long r = op == 2 ? (long)SM(LVM_GETGROUPINFO, id, &g) : (long)SM(LVM_GETGROUPINFOBYINDEX, (int)(c % 6) - 1, &g);
        buf[63] = 0;
        snprintf(v, vn, "%s:%d,c%lu,cb%lu:%ld:id%d,st%lX,al%lX,h%08lX", op == 2 ? "getgrp" : "grpbyidx",
                 op == 2 ? id : (int)(c % 6) - 1, H(g.cchHeader), H(cb), r, g.iGroupId, H(g.state & LV_STMASK),
                 H(g.uAlign), H(r >= 0 ? wfnv(buf) : 0));
    } else if (op == 3) {
        static const UINT kSt[8] = { 0, LVGS_COLLAPSIBLE, LVGS_NOHEADER, LVGS_COLLAPSIBLE | LVGS_COLLAPSED, LVGS_HIDDEN,
                                     LVGS_HIDDEN | LVGS_COLLAPSIBLE, LVGS_COLLAPSED, LVGS_NOHEADER | LVGS_COLLAPSIBLE };
        g.mask = ((b & 1) ? LVGF_HEADER : 0) | LVGF_STATE | ((b & 2) ? LVGF_ALIGN : 0) | ((b & 4) ? LVGF_GROUPID : 0);
        g.pszHeader = (LPWSTR)kLvHdr[c % 4];
        g.stateMask = LVGS_COLLAPSIBLE | LVGS_COLLAPSED | LVGS_NOHEADER | LVGS_HIDDEN;
        g.state = kSt[d % 8];
        g.uAlign = LVGA_HEADER_RIGHT;
        g.iGroupId = kLvId[(d >> 4) % 8];
        long r = (long)SM(LVM_SETGROUPINFO, id, &g);
        snprintf(v, vn, "setgrp:%d,m%lX,cb%lu,nid%d,st%lX:%ld:st%lX", id, H(g.mask), H(cb), g.iGroupId, H(g.state), r,
                 H((UINT)SM(LVM_GETGROUPSTATE, r >= 0 ? (int)r : id, LVGS_COLLAPSIBLE | LVGS_COLLAPSED | LVGS_NOHEADER |
                                                                     LVGS_HIDDEN) & LV_STMASK));
    } else if (op == 4) {
        snprintf(v, vn, "hasgrp:%d:%ld", id, (long)SM(LVM_HASGROUP, id, 0));
    } else if (op == 5 || op == 6) {
        long r = op == 5 || (b % 4) ? (long)SM(LVM_REMOVEGROUP, id, 0) : (long)SM(LVM_REMOVEALLGROUPS, 0, 0);
        lv_item_order(os, sizeof(os));
        snprintf(v, vn, "%s:%d:%ld:cnt%ld:%s", op == 5 || (b % 4) ? "rmgrp" : "rmall", id, r,
                 (long)SM(LVM_GETGROUPCOUNT, 0, 0), os);
    } else if (op == 7) {
        LVITEMW it;
        if ((long)SM(LVM_GETITEMCOUNT, 0, 0) >= 40) SM(LVM_DELETEALLITEMS, 0, 0);
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_TEXT | LVIF_PARAM | ((b & 1) ? LVIF_GROUPID : 0);
        it.iItem = (int)(c % 50);
        it.pszText = (LPWSTR)kLvHdr[d % 4];
        it.lParam = (LPARAM)((d >> 2) % 23);
        it.iGroupId = id;
        long r = (long)SM(LVM_INSERTITEMW, 0, &it);
        snprintf(v, vn, "insitem:g%d,m%lX,p%ld:%ld:items%ld", id, H(it.mask), (long)it.lParam, r,
                 (long)SM(LVM_GETITEMCOUNT, 0, 0));
    } else if (op == 8 || op == 9 || op == 12) {
        LVITEMW it;
        long n = (long)SM(LVM_GETITEMCOUNT, 0, 0), r1 = 0;
        int idx = n ? (int)(c % (uint32_t)(n + 1)) : (int)(c % 2);
        memset(&it, 0, sizeof(it));
        if (op == 9) {
            it.mask = LVIF_GROUPID;
            it.iItem = idx;
            it.iGroupId = id;
            r1 = (long)SM(LVM_SETITEMW, 0, &it);
        } else if (op == 12) {
            r1 = (long)SM(LVM_MOVEITEMTOGROUP, idx, id);
        }
        memset(buf, 0, sizeof(buf));
        it.mask = LVIF_GROUPID | LVIF_TEXT;
        it.iItem = idx;
        it.iGroupId = -77;
        it.pszText = buf;
        it.cchTextMax = 64;
        long r = (long)SM(LVM_GETITEMW, 0, &it);
        buf[63] = 0;
        snprintf(v, vn, "%s:%d/%ld,g%d:%ld:%ld:gid%d,h%08lX", op == 8 ? "getitem" : op == 9 ? "setitem" : "moveitem", idx, n,
                 id, r1, r, it.iGroupId, H(r ? wfnv(buf) : 0));
    } else if (op == 10) {
        LVGROUPMETRICS gm, gg;
        memset(&gm, 0, sizeof(gm));
        memset(&gg, 0, sizeof(gg));
        gm.cbSize = gg.cbSize = sizeof(gm);
        gm.mask = (b & 1 ? LVGMF_BORDERSIZE : 0) | (b & 2 ? LVGMF_BORDERCOLOR : 0) | (b & 4 ? LVGMF_TEXTCOLOR : 0);
        gm.Left = c % 9; gm.Top = (c >> 4) % 9; gm.Right = d % 9; gm.Bottom = (d >> 4) % 9;
        gm.crLeft = gm.crTop = gm.crRight = gm.crBottom = RGB(c & 0xFF, d & 0xFF, 7);
        gm.crHeader = RGB(1, 2, 3);
        gm.crFooter = RGB(4, 5, 6);
        SM(LVM_SETGROUPMETRICS, 0, &gm);
        gg.mask = LVGMF_BORDERSIZE | LVGMF_BORDERCOLOR | LVGMF_TEXTCOLOR;
        SM(LVM_GETGROUPMETRICS, 0, &gg);
        snprintf(v, vn, "metrics:m%lX:%lu,%lu,%lu,%lu:%06lX,%06lX,%06lX|state%d:%lX", H(gm.mask), H(gg.Left), H(gg.Top),
                 H(gg.Right), H(gg.Bottom), H(gg.crLeft), H(gg.crHeader), H(gg.crFooter), id,
                 H((UINT)SM(LVM_GETGROUPSTATE, id, (UINT)~0u) & LV_STMASK));
    } else if (op == 13) {
        static const LONG kPart[4] = { LVGGR_GROUP, LVGGR_HEADER, LVGGR_LABEL, LVGGR_SUBSETLINK };
        RECT rc;
        rc.left = rc.right = rc.bottom = 0;
        rc.top = kPart[b % 4];
        long r = (long)SM(LVM_GETGROUPRECT, id, &rc);
        /* pixel extents depend on fonts and DPI: only emptiness is logged */
        snprintf(v, vn, "grprect:%d,p%lu:%ld:w%d,h%d", id, H(b % 4), r, r ? rc.right > rc.left : -1, r ? rc.bottom > rc.top : -1);
    } else if (op == 14) {
        LVHITTESTINFO ht;
        RECT rc;
        long n = (long)SM(LVM_GETITEMCOUNT, 0, 0), ri = 0, r;
        int idx = n ? (int)(c % (uint32_t)n) : 0;
        memset(&ht, 0, sizeof(ht));
        if (n && !(b & 1)) {
            rc.left = LVIR_BOUNDS;
            rc.top = rc.right = rc.bottom = 0;
            ri = (long)SM(LVM_GETITEMRECT, idx, &rc);
            ht.pt.x = (rc.left + rc.right) / 2;
            ht.pt.y = (rc.top + rc.bottom) / 2;
        } else {
            ht.pt.x = -50;
            ht.pt.y = -50;
        }
        ht.iGroup = -99;
        r = (long)SM(LVM_HITTEST, -1, &ht);
        snprintf(v, vn, "hit:%d/%ld,c%lu:ir%ld:%ld:same%d,fl%lX,it%d", idx, n, H(b & 1), ri, r, r == idx,
                 H(ht.flags & (LVHT_ONITEM | LVHT_NOWHERE | LVHT_ABOVE | LVHT_TOLEFT)), ht.iItem);
    } else if (op == 15) {
        long r = (long)SM(LVM_SORTITEMS, b & 1, lv_item_cmp);
        lv_item_order(os, sizeof(os));
        snprintf(v, vn, "sortitems:d%lu:%ld:%s", H(b & 1), r, os);
    } else if (op == 16) {
        long r = (long)SM(LVM_SORTGROUPS, lv_group_cmp, (b & 1) ? (void *)1 : NULL);
        lv_group_order(os, sizeof(os));
        snprintf(v, vn, "sortgroups:d%lu:%ld:%s", H(b & 1), r, os);
    } else {
        g.cbSize = sizeof(g);
        g.mask = LVGF_ITEMS | LVGF_GROUPID;
        g.iFirstItem = -5;
        g.cItems = 0x5A5A;
        long r = (long)SM(LVM_GETGROUPINFO, id, &g);
        snprintf(v, vn, "grpitems:%d:%ld:first%d,n%lu", id, r, r >= 0 ? g.iFirstItem : -9, H(r >= 0 ? g.cItems : 0));
    }
}

static void fuzz_lv_groups(void)
{
    const uint64_t seed = 0x8302C0C7A1E66001ULL;
    memset(&S2, 0, sizeof(S2));
    int ok = cc6_begin(ICC_LISTVIEW_CLASSES);
    if (ok) {
        LVCOLUMNW col;
        S2.lv = p_CreateWindowExW(0, L"SysListView32", L"sw83", WS_POPUP | LVS_REPORT, 0, 0, 240, 160, NULL, NULL,
                                  GetModuleHandleW(NULL), NULL);
        ok = S2.lv != NULL;
        if (ok) {
            memset(&col, 0, sizeof(col));
            col.mask = LVCF_TEXT | LVCF_WIDTH;
            col.cx = 100;
            col.pszText = (LPWSTR)L"Name";
            SM(LVM_INSERTCOLUMNW, 0, &col);
        }
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.lv_groups.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(18), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        lv_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", step ? "-" : G6.act ? "cc6" : "cc5");
        STEP_END(k)
    }
    if (S2.lv) p_DestroyWindow(S2.lv);
    cc6_end();
}
#undef SM

/* =========================================================================
 * DOMAIN 3: kernel32 fibers + FLS, job objects with suspended children, global/local/integer atoms (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_IsProcessInJob)(HANDLE, HANDLE, PBOOL);

static struct {
    LPVOID mainf, fib[3];
    int is_fiber;
    DWORD fls[2];
    int fls_on[2];
    HANDLE job[2];
    HANDLE child[2];
    WCHAR exe[MAX_PATH];
    int exe_ok;
    ATOM gatom[4], latom[4];
    int grefs[4], lrefs[4];
    WCHAR gname[4][40];
    /* written by the fiber routine */
    volatile int f_data, f_self, f_fls, f_runs;
} S3;
static volatile LONG g_fls_cb_n, g_fls_cb_sum;

static void WINAPI fls_cb(PVOID p)
{
    InterlockedIncrement(&g_fls_cb_n);
    InterlockedExchangeAdd(&g_fls_cb_sum, (LONG)(ULONG_PTR)p & 0xFFFF);
}

/* Fiber routine: records what it sees, then hands control back to the main fiber. Never returns. */
static void WINAPI fiber_main(LPVOID param)
{
    for (;;) {
        S3.f_data = (int)(INT_PTR)GetFiberData();
        S3.f_self = GetCurrentFiber() == S3.fib[(INT_PTR)param - 1];
        S3.f_fls = S3.fls_on[0] ? (int)(INT_PTR)FlsGetValue(S3.fls[0]) : -1;
        if (S3.fls_on[0]) FlsSetValue(S3.fls[0], (PVOID)(INT_PTR)(0x100 + (INT_PTR)param));
        S3.f_runs++;
        SwitchToFiber(S3.mainf);
    }
}

static void job_basic(JOBOBJECT_BASIC_LIMIT_INFORMATION *bi, uint32_t b, uint32_t c, uint32_t d)
{
    static const DWORD kLim[8] = { JOB_OBJECT_LIMIT_WORKINGSET, JOB_OBJECT_LIMIT_PROCESS_TIME, JOB_OBJECT_LIMIT_JOB_TIME,
                                   JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_AFFINITY,
                                   JOB_OBJECT_LIMIT_PRIORITY_CLASS, JOB_OBJECT_LIMIT_PRESERVE_JOB_TIME,
                                   JOB_OBJECT_LIMIT_SCHEDULING_CLASS };
    static const DWORD kPri[4] = { IDLE_PRIORITY_CLASS, BELOW_NORMAL_PRIORITY_CLASS, NORMAL_PRIORITY_CLASS, 0x12345 };
    memset(bi, 0, sizeof(*bi));
    bi->LimitFlags = kLim[b % 8] | ((c & 1) ? kLim[(c >> 1) % 8] : 0) | (d % 8 == 0 ? JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE : 0) |
                     (d % 16 == 1 ? 0x80000000u : 0);
    bi->PerProcessUserTimeLimit.QuadPart = 100000000LL;
    bi->PerJobUserTimeLimit.QuadPart = 200000000LL;
    bi->MinimumWorkingSetSize = (d & 0x20) ? 0x800000 : 0x100000;
    bi->MaximumWorkingSetSize = 0x400000;
    bi->ActiveProcessLimit = 1 + (c >> 4) % 3;
    bi->Affinity = 1;
    bi->PriorityClass = kPri[(c >> 6) % 4];
    bi->SchedulingClass = (c >> 8) % 11;
}

static void job_acct(HANDLE job, char *o, size_t on)
{
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ai;
    memset(&ai, 0, sizeof(ai));
    if (!job) { snprintf(o, on, "none"); return; }
    BOOL q = QueryInformationJobObject(job, JobObjectBasicAccountingInformation, &ai, sizeof(ai), NULL);
    snprintf(o, on, "q%d:tp%lu,ap%lu", q, H(ai.TotalProcesses), H(ai.ActiveProcesses));
}

/* A suspended copy of this exe: it never runs a single instruction of the program and is terminated by the pack. */
static HANDLE spawn_child(DWORD *err)
{
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    WCHAR cmd[32];
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    wcscpy(cmd, L"sw83child");
    SetLastError(0);
    if (!S3.exe_ok || !CreateProcessW(S3.exe, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NO_WINDOW, NULL, NULL,
                                      &si, &pi)) {
        *err = GetLastError();
        return NULL;
    }
    CloseHandle(pi.hThread);
    *err = 0;
    return pi.hProcess;
}

static void kill_child(int i)
{
    if (!S3.child[i]) return;
    TerminateProcess(S3.child[i], 0x83);
    WaitForSingleObject(S3.child[i], 10000);
    CloseHandle(S3.child[i]);
    S3.child[i] = NULL;
}

static void afj_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    uint32_t s = a % 3;
    if (op == 0) {
        static const DWORD kFl[3] = { 0, FIBER_FLAG_FLOAT_SWITCH, 0x2 };
        DWORD fl = kFl[b % 3];
        SetLastError(0);
        LPVOID f = ConvertThreadToFiberEx((LPVOID)(INT_PTR)0x83, fl);
        DWORD e = GetLastError();
        if (f) { S3.mainf = f; S3.is_fiber = 1; }
        snprintf(v, vn, "tofiber:fl%lX:%d:%lu:data%d,cur%d", H(fl), f != NULL, H(f ? 0 : e),
                 S3.is_fiber ? (int)(INT_PTR)GetFiberData() : -1, S3.is_fiber ? GetCurrentFiber() == S3.mainf : -1);
    } else if (op == 1 || op == 2) {
        static const SIZE_T kCommit[3] = { 0, 4096, 65536 }, kRes[3] = { 0, 65536, 1 };
        static const DWORD kFl[3] = { 0, FIBER_FLAG_FLOAT_SWITCH, 0x4 };
        int created = 0;
        DWORD e = 0;
        if (op == 1) {
            if (S3.fib[s]) { DeleteFiber(S3.fib[s]); S3.fib[s] = NULL; }
            SetLastError(0);
            S3.fib[s] = CreateFiberEx(kCommit[b % 3], kRes[(b >> 2) % 3], kFl[(b >> 4) % 3], fiber_main, (LPVOID)(INT_PTR)(s + 1));
            e = GetLastError();
            created = S3.fib[s] != NULL;
        }
        if (!S3.fib[s] || !S3.is_fiber) {
            snprintf(v, vn, "fiber%lu:%s:c%lu,r%lu,f%lu:%d:%lu:%s", H(s), op == 1 ? "create" : "switch", H(b % 3),
                     H((b >> 2) % 3), H((b >> 4) % 3), created, H(created ? 0 : e), S3.fib[s] ? "nofib" : "none");
            return;
        }
        S3.f_data = S3.f_self = S3.f_fls = -5;
        int runs0 = S3.f_runs;
        SwitchToFiber(S3.fib[s]);
        snprintf(v, vn, "fiber%lu:%s:%d:ran%d:data%d,self%d,fls%X:back%d,main_fls%X", H(s), op == 1 ? "create" : "switch",
                 created || op == 2, S3.f_runs - runs0, S3.f_data, S3.f_self, (unsigned)S3.f_fls,
                 GetCurrentFiber() == S3.mainf, S3.fls_on[0] ? (unsigned)(INT_PTR)FlsGetValue(S3.fls[0]) : 0xFFFFu);
    } else if (op == 3) {
        LONG n0 = g_fls_cb_n, s0 = g_fls_cb_sum;
        int had = S3.fib[s] != NULL;
        if (had) { DeleteFiber(S3.fib[s]); S3.fib[s] = NULL; }
        snprintf(v, vn, "fiber%lu:delete:%d:cb%ld,sum%lX", H(s), had, (long)(g_fls_cb_n - n0), H(g_fls_cb_sum - s0));
    } else if (op == 4) {
        SetLastError(0);
        BOOL ok = ConvertFiberToThread();
        DWORD e = GetLastError();
        if (ok) { S3.is_fiber = 0; S3.mainf = NULL; }
        snprintf(v, vn, "tothread:%d:%lu", ok, H(ok ? 0 : e));
    } else if (op == 5) {
        uint32_t var = b % 5, fs = c & 1;
        LONG n0 = g_fls_cb_n, s0 = g_fls_cb_sum;
        BOOL ok = TRUE;
        DWORD e = 0, val = 0;
        SetLastError(0);
        if (var == 0) {
            if (S3.fls_on[fs]) { snprintf(v, vn, "fls%lu:alloc:busy", H(fs)); return; }
            DWORD ix = FlsAlloc(d & 1 ? fls_cb : NULL);
            ok = ix != FLS_OUT_OF_INDEXES;
            e = GetLastError();
            if (ok) { S3.fls[fs] = ix; S3.fls_on[fs] = 1; }
        } else if (!S3.fls_on[fs] && var != 4) {
            snprintf(v, vn, "fls%lu:v%lu:none", H(fs), H(var));
            return;
        } else if (var == 1) {
            ok = FlsSetValue(S3.fls[fs], (d % 4) ? (PVOID)(INT_PTR)(1 + d % 1000) : NULL);
            e = GetLastError();
        } else if (var == 2) {
            val = (DWORD)(ULONG_PTR)FlsGetValue(S3.fls[fs]);
            e = GetLastError();
        } else if (var == 3) {
            ok = FlsFree(S3.fls[fs]);
            e = GetLastError();
            if (ok) S3.fls_on[fs] = 0;
        } else {
            static const DWORD kBadIx[3] = { FLS_OUT_OF_INDEXES, 0x7FFF, 4096 };
            DWORD ix = kBadIx[d % 3];
            BOOL o1 = FlsSetValue(ix, (PVOID)1);
            DWORD e1 = GetLastError();
            SetLastError(0);
            PVOID g = FlsGetValue(ix);
            DWORD e2 = GetLastError();
            SetLastError(0);
            BOOL o3 = FlsFree(ix);
            DWORD e3 = GetLastError();
            snprintf(v, vn, "fls:bad%lu:set%d,%lu:get%d,%lu:free%d,%lu", H(d % 3), o1, H(e1), g != NULL, H(e2), o3, H(e3));
            return;
        }
        snprintf(v, vn, "fls%lu:v%lu:%d:%lu:val%lu:cb%ld,sum%lX", H(fs), H(var), ok, H(ok ? (var == 2 ? e : 0) : e), H(val),
                 (long)(g_fls_cb_n - n0), H(g_fls_cb_sum - s0));
    } else if (op == 6 || op == 7) {
        uint32_t j = a & 1;
        if (op == 6 && (!S3.job[j] || (b & 0x100))) {
            if (S3.job[j]) {
                JOBOBJECT_BASIC_LIMIT_INFORMATION bi;
                BOOL in[2] = { FALSE, FALSE };
                memset(&bi, 0, sizeof(bi));
                QueryInformationJobObject(S3.job[j], JobObjectBasicLimitInformation, &bi, sizeof(bi), NULL);
                for (int i = 0; i < 2; i++) if (S3.child[i]) p_IsProcessInJob(S3.child[i], S3.job[j], &in[i]);
                CloseHandle(S3.job[j]);
                S3.job[j] = NULL;
                for (int i = 0; i < 2; i++)
                    if (in[i] && (bi.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)) WaitForSingleObject(S3.child[i], 5000);
            }
            S3.job[j] = CreateJobObjectW(NULL, NULL);
        }
        if (!S3.job[j]) { snprintf(v, vn, "job%lu:none", H(j)); return; }
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION xi, qx;
        DWORD ret = 0;
        memset(&xi, 0, sizeof(xi));
        job_basic(&xi.BasicLimitInformation, b, c, d);
        if (op == 7) {
            static const DWORD kX[4] = { JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_JOB_MEMORY,
                                         JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_BREAKAWAY_OK };
            xi.BasicLimitInformation.LimitFlags |= kX[(d >> 5) % 4];
            xi.ProcessMemoryLimit = (SIZE_T)64 << 20;
            xi.JobMemoryLimit = (d & 0x400) ? 0 : (SIZE_T)256 << 20;
        }
        DWORD len = op == 6 ? (DWORD)sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION) : (DWORD)sizeof(xi);
        if ((a >> 4) % 8 == 0) len -= 4;
        SetLastError(0);
        BOOL ok = SetInformationJobObject(S3.job[j], op == 6 ? JobObjectBasicLimitInformation
                                                             : JobObjectExtendedLimitInformation, &xi, len);
        DWORD e = GetLastError();
        memset(&qx, 0, sizeof(qx));
        BOOL q = QueryInformationJobObject(S3.job[j], JobObjectExtendedLimitInformation, &qx, sizeof(qx), &ret);
        const JOBOBJECT_BASIC_LIMIT_INFORMATION *g = &qx.BasicLimitInformation;
        snprintf(v, vn, "job%lu:%s:fl%lX,short%d:%d:%lu|q%d,r%d:fl%lX,ap%lu,pc%lX,sc%lu,ws%lu/%lu,pm%lu,jm%lu", H(j),
                 op == 6 ? "basic" : "ext", H(xi.BasicLimitInformation.LimitFlags), (a >> 4) % 8 == 0, ok, H(ok ? 0 : e), q,
                 ret == sizeof(qx), H(g->LimitFlags), H(g->ActiveProcessLimit), H(g->PriorityClass), H(g->SchedulingClass),
                 H(g->MinimumWorkingSetSize >> 16), H(g->MaximumWorkingSetSize >> 16), H(qx.ProcessMemoryLimit >> 20),
                 H(qx.JobMemoryLimit >> 20));
    } else if (op == 8) {
        uint32_t j = a & 1;
        JOBOBJECT_BASIC_UI_RESTRICTIONS ui, qu;
        DWORD ret = 0x5A5A;
        if (!S3.job[j]) S3.job[j] = CreateJobObjectW(NULL, NULL);
        if (!S3.job[j]) { snprintf(v, vn, "jobui%lu:none", H(j)); return; }
        ui.UIRestrictionsClass = (b & 0x200) ? 0x100 | (b & 0xFF) : (b & 0xFF); /* 0x100 is not a UI limit */
        DWORD len = (c & 7) == 0 ? 2 : (DWORD)sizeof(ui);
        SetLastError(0);
        BOOL ok = SetInformationJobObject(S3.job[j], JobObjectBasicUIRestrictions, &ui, len);
        DWORD e = GetLastError();
        qu.UIRestrictionsClass = 0xDEAD;
        BOOL q = QueryInformationJobObject(S3.job[j], JobObjectBasicUIRestrictions, &qu, sizeof(qu), &ret);
        snprintf(v, vn, "jobui%lu:%lX,l%lu:%d:%lu|q%d:%lX,r%lu", H(j), H(ui.UIRestrictionsClass), H(len), ok, H(ok ? 0 : e), q,
                 H(qu.UIRestrictionsClass), H(ret));
    } else if (op == 9) {
        uint32_t j = a & 1, var = b % 4;
        BYTE buf[sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) + 16];
        DWORD ret = 0x5A5A;
        HANDLE h = S3.job[j];
        if (!h) { snprintf(v, vn, "jobq%lu:none", H(j)); return; }
        int cls = var == 0 ? 3 /* BasicProcessIdList */ : var == 1 ? 2 : var == 2 ? (int)((c % 2) ? 0 : 100) : 9;
        DWORD len = var == 3 ? (DWORD)sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) - 8 - (c % 2) * 100
                  : var == 0 ? (DWORD)sizeof(DWORD) * 2 + (DWORD)sizeof(ULONG_PTR) * (DWORD)(c % 3) : (DWORD)sizeof(buf);
        memset(buf, 0, sizeof(buf));
        SetLastError(0);
        BOOL ok = QueryInformationJobObject(h, (JOBOBJECTINFOCLASS)cls, buf, len, (d & 1) ? &ret : NULL);
        DWORD e = GetLastError();
        if (var == 0) {
            DWORD na, nl;
            memcpy(&na, buf, sizeof(na));
            memcpy(&nl, buf + sizeof(DWORD), sizeof(nl));
            /* the PIDs themselves are never logged, only the counts */
            snprintf(v, vn, "jobq%lu:pids,l%lu:%d:%lu:assigned%lu,listed%lu", H(j), H(len), ok, H(ok ? 0 : e), H(na), H(nl));
        } else {
            snprintf(v, vn, "jobq%lu:cls%d,l%lu,r%d:%d:%lu:ret%s", H(j), cls, H(len), (d & 1) != 0, ok, H(ok ? 0 : e),
                     !(d & 1) ? "-" : ret == 0x5A5A ? "keep" : ret == len ? "len" : ret == 0 ? "0" : "other");
        }
    } else if (op == 10) {
        uint32_t j = a & 1, ci = (b >> 1) & 1;
        DWORD se = 0;
        char a0[40], a1[40];
        if (!S3.job[j]) S3.job[j] = CreateJobObjectW(NULL, NULL);
        /* a child the job machinery killed earlier is replaced */
        if (S3.child[ci] && WaitForSingleObject(S3.child[ci], 0) == WAIT_OBJECT_0) kill_child((int)ci);
        if (!S3.child[ci]) S3.child[ci] = spawn_child(&se);
        if (!S3.job[j] || !S3.child[ci]) { snprintf(v, vn, "assign%lu:c%lu:nochild:%lu", H(j), H(ci), H(se)); return; }
        SetLastError(0);
        BOOL ok = AssignProcessToJobObject(S3.job[j], S3.child[ci]);
        DWORD e = GetLastError();
        /* over the active-process limit Windows terminates the child: wait for it so later rows never race */
        DWORD w = WaitForSingleObject(S3.child[ci], !ok && e == ERROR_NOT_ENOUGH_QUOTA ? 5000 : 0);
        BOOL in0 = -1, in1 = -1, self = -1;
        BOOL r0 = p_IsProcessInJob(S3.child[ci], S3.job[j], &in0);
        BOOL r1 = S3.job[j ^ 1] ? p_IsProcessInJob(S3.child[ci], S3.job[j ^ 1], &in1) : -1;
        BOOL r2 = p_IsProcessInJob(GetCurrentProcess(), S3.job[j], &self);
        job_acct(S3.job[j], a0, sizeof(a0));
        job_acct(S3.job[j ^ 1], a1, sizeof(a1));
        snprintf(v, vn, "assign%lu:c%lu:%d:%lu|in%d,%d|other%d,%d|self%d,%d|alive%d|%s|%s", H(j), H(ci), ok, H(ok ? 0 : e), r0,
                 in0, r1, in1, r2, self, w == WAIT_TIMEOUT, a0, a1);
    } else if (op == 11) {
        uint32_t ci = b & 1, j = a & 1;
        char a0[40];
        int had = S3.child[ci] != NULL;
        if (c & 1) {
            kill_child((int)ci);
        } else if (S3.job[j]) {
            JOBOBJECT_BASIC_LIMIT_INFORMATION bi;
            BOOL in[2] = { FALSE, FALSE };
            memset(&bi, 0, sizeof(bi));
            QueryInformationJobObject(S3.job[j], JobObjectBasicLimitInformation, &bi, sizeof(bi), NULL);
            for (int i = 0; i < 2; i++) if (S3.child[i]) p_IsProcessInJob(S3.child[i], S3.job[j], &in[i]);
            CloseHandle(S3.job[j]);
            S3.job[j] = NULL;
            /* KILL_ON_JOB_CLOSE terminates members asynchronously: wait for them so later rows never race */
            for (int i = 0; i < 2; i++)
                if (in[i] && (bi.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)) WaitForSingleObject(S3.child[i], 5000);
        }
        job_acct(S3.job[j ^ 1], a0, sizeof(a0));
        snprintf(v, vn, "%s:c%lu,j%lu:had%d|other:%s|alive%d", (c & 1) ? "killchild" : "closejob", H(ci), H(j), had, a0,
                 S3.child[ci] ? WaitForSingleObject(S3.child[ci], 0) == WAIT_TIMEOUT : -1);
    } else if (op == 12) {
        uint32_t t = b % 4, var = c % 4;
        WCHAR buf[64];
        SetLastError(0);
        if (var == 0) {
            ATOM at = GlobalAddAtomW(S3.gname[t]);
            DWORD e = GetLastError();
            int same = S3.gatom[t] ? at == S3.gatom[t] : -1;
            if (at) { S3.gatom[t] = at; S3.grefs[t]++; }
            snprintf(v, vn, "gadd%lu:%d:%lu:same%d,str%d,refs%d", H(t), at != 0, H(at ? 0 : e), same, at >= 0xC000, S3.grefs[t]);
        } else if (var == 1) {
            ATOM at = GlobalFindAtomW(S3.gname[t]);
            DWORD e = GetLastError();
            snprintf(v, vn, "gfind%lu:%d:%lu:same%d,refs%d", H(t), at != 0, H(at ? 0 : e), S3.gatom[t] ? at == S3.gatom[t] : -1,
                     S3.grefs[t]);
        } else if (var == 2) {
            static const int kN[4] = { 64, 4, 1, 0 };
            int n = kN[d % 4];
            if (!S3.gatom[t]) { snprintf(v, vn, "gname%lu:none", H(t)); return; }
            wmemset(buf, L'#', 64);
            UINT r = GlobalGetAtomNameW(S3.gatom[t], buf, n);
            DWORD e = GetLastError();
            buf[63] = 0;
            /* names carry the zero-padded PID: compare, never print */
            snprintf(v, vn, "gname%lu:n%d:%lu:%lu:eq%d,b0%04X", H(t), n, H(r), H(r ? 0 : e),
                     r == wcslen(S3.gname[t]) && !wcsncmp(buf, S3.gname[t], r), (unsigned)buf[0]);
        } else {
            if (!S3.gatom[t]) { snprintf(v, vn, "gdel%lu:none", H(t)); return; }
            ATOM r = GlobalDeleteAtom(S3.gatom[t]);
            DWORD e = GetLastError();
            if (r == 0 && S3.grefs[t] > 0 && --S3.grefs[t] == 0) S3.gatom[t] = 0;
            snprintf(v, vn, "gdel%lu:%d:%lu:refs%d,find%d", H(t), r, H(r ? e : 0), S3.grefs[t], GlobalFindAtomW(S3.gname[t]) != 0);
        }
    } else if (op == 13) {
        static const WCHAR *const kLn[4] = { L"SW83.Local.A", L"sw83.local.a", L"SW83 Local B", L"#4660" };
        uint32_t t = b % 4, var = c % 4;
        WCHAR buf[64];
        SetLastError(0);
        if (var == 0) {
            ATOM at = AddAtomW(kLn[t]);
            DWORD e = GetLastError();
            int same = S3.latom[t] ? at == S3.latom[t] : -1;
            if (at) { S3.latom[t] = at; S3.lrefs[t]++; }
            /* names 0 and 1 differ only in case: atoms are case-insensitive */
            snprintf(v, vn, "ladd%lu:%d:%lu:same%d,eq01%d,str%d,int%lu,refs%d", H(t), at != 0, H(at ? 0 : e), same,
                     S3.latom[0] && S3.latom[1] ? S3.latom[0] == S3.latom[1] : -1, at >= 0xC000, H(at < 0xC000 ? at : 0),
                     S3.lrefs[t]);
        } else if (var == 1) {
            ATOM at = FindAtomW(kLn[t]);
            DWORD e = GetLastError();
            snprintf(v, vn, "lfind%lu:%d:%lu:same%d", H(t), at != 0, H(at ? 0 : e), S3.latom[t] ? at == S3.latom[t] : -1);
        } else if (var == 2) {
            static const int kN[4] = { 64, 5, 2, 1 };
            int n = kN[d % 4];
            if (!S3.latom[t]) { snprintf(v, vn, "lname%lu:none", H(t)); return; }
            wmemset(buf, L'#', 64);
            UINT r = GetAtomNameW(S3.latom[t], buf, n);
            DWORD e = GetLastError();
            buf[63] = 0;
            char an[24];
            w2a(buf, r < 20 ? r : 20, an, sizeof(an));
            snprintf(v, vn, "lname%lu:n%d:%lu:%lu:%s", H(t), n, H(r), H(r ? 0 : e), an);
        } else {
            if (!S3.latom[t]) { snprintf(v, vn, "ldel%lu:none", H(t)); return; }
            ATOM r = DeleteAtom(S3.latom[t]);
            DWORD e = GetLastError();
            int gone = 0;
            if (r == 0 && S3.lrefs[t] > 0 && --S3.lrefs[t] == 0) { S3.latom[t] = 0; gone = 1; }
            snprintf(v, vn, "ldel%lu:%d:%lu:refs%d,gone%d,find%d", H(t), r, H(r ? e : 0), S3.lrefs[t], gone,
                     FindAtomW(kLn[t]) != 0);
        }
    } else {
        /* integer atoms and misuse: MAKEINTATOM values, "#n" strings, overlong names, bad atoms */
        static const WORD kInt[6] = { 1, 0x1234, 0xBFFF, 0, 0xC000, 0xFFFF };
        static const WCHAR *const kStr[5] = { L"#0", L"#49151", L"#49152", L"#65536", L"#12a" };
        uint32_t var = b % 5;
        WCHAR buf[300];
        char an[24];
        SetLastError(0);
        if (var == 0 || var == 1) {
            WORD iv = kInt[c % 6];
            LPCWSTR ia = (LPCWSTR)(ULONG_PTR)iv; /* MAKEINTATOM is the ANSI flavour without UNICODE */
            ATOM at = var ? AddAtomW(ia) : GlobalAddAtomW(ia);
            DWORD e = GetLastError();
            UINT r = 0;
            buf[0] = 0;
            if (at) r = var ? GetAtomNameW(at, buf, 16) : GlobalGetAtomNameW(at, buf, 16);
            w2a(buf, r < 16 ? r : 16, an, sizeof(an));
            ATOM dr = at ? (var ? DeleteAtom(at) : GlobalDeleteAtom(at)) : 0;
            snprintf(v, vn, "%cint:%lX:%lX:%lu:name%lu:%s:del%d", var ? 'l' : 'g', H(iv), H(at), H(at ? 0 : e), H(r), an, dr);
        } else if (var == 2) {
            const WCHAR *sv = kStr[c % 5];
            ATOM at = (d & 1) ? GlobalAddAtomW(sv) : AddAtomW(sv);
            DWORD e = GetLastError();
            int isint = at && at < 0xC000;
            if (at && !isint) { if (d & 1) GlobalDeleteAtom(at); else DeleteAtom(at); }
            snprintf(v, vn, "%cnum:%lu:%d:%lu:int%d:%lX", (d & 1) ? 'g' : 'l', H(c % 5), at != 0, H(at ? 0 : e), isint,
                     H(isint ? at : 0));
        } else if (var == 3) {
            int len = 254 + (int)(c % 4); /* 255 is the longest legal atom name */
            wmemset(buf, L'q', 299);
            buf[len] = 0;
            ATOM at = (d & 1) ? GlobalAddAtomW(buf) : AddAtomW(buf);
            DWORD e = GetLastError();
            if (at) { if (d & 1) GlobalDeleteAtom(at); else DeleteAtom(at); }
            snprintf(v, vn, "%clong:%d:%d:%lu", (d & 1) ? 'g' : 'l', len, at != 0, H(at ? 0 : e));
        } else {
            /* only the zero atom: any other value may be a live atom of another component */
            static const int kN[3] = { 64, 1, 0 };
            int n = kN[c % 3];
            UINT r1 = GetAtomNameW(0, buf, n);
            DWORD e1 = GetLastError();
            SetLastError(0);
            UINT r2 = GlobalGetAtomNameW(0, buf, n);
            DWORD e2 = GetLastError();
            SetLastError(0);
            ATOM r3 = (d & 1) ? DeleteAtom(0) : GlobalDeleteAtom(0);
            DWORD e3 = GetLastError();
            snprintf(v, vn, "atom0:n%d:%lu,%lu:%lu,%lu:%c%d,%lu", n, H(r1), H(e1), H(r2), H(e2), (d & 1) ? 'l' : 'g', r3, H(e3));
        }
    }
}

static void fuzz_k32_afj(void)
{
    const uint64_t seed = 0x8303AF1B70A70001ULL;
    HMODULE k = GetModuleHandleW(L"kernel32.dll");
    LOAD(k, IsProcessInJob);
    memset(&S3, 0, sizeof(S3));
    int ok = p_IsProcessInJob != NULL;
    DWORD n = GetModuleFileNameW(NULL, S3.exe, MAX_PATH);
    S3.exe_ok = n > 0 && n < MAX_PATH;
    for (int t = 0; t < 4; t++) {
        _snwprintf(S3.gname[t], 40, L"SW83.Global.%d.%010lu", t, (unsigned long)GetCurrentProcessId());
        S3.gname[t][39] = 0;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k3[40], v[256];
        snprintf(k3, sizeof(k3), "fuzz.k32_afj.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(15), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k3, "noapi", "0", "-"); continue; }
        afj_step(op, a, b, c, d, v, sizeof(v));
        emit(k3, v, "0", "-");
        STEP_END(k3)
    }
    for (int i = 0; i < 3; i++) if (S3.fib[i]) DeleteFiber(S3.fib[i]);
    if (S3.is_fiber) ConvertFiberToThread();
    for (int i = 0; i < 2; i++) {
        if (S3.fls_on[i]) FlsFree(S3.fls[i]);
        kill_child(i);
        if (S3.job[i]) CloseHandle(S3.job[i]);
    }
    /* global atoms outlive the process in the window station: drop every reference the pack took */
    for (int t = 0; t < 4; t++) while (S3.grefs[t]-- > 0) GlobalDeleteAtom(S3.gatom[t]);
    for (int t = 0; t < 4; t++) while (S3.lrefs[t]-- > 0) DeleteAtom(S3.latom[t]);
}

/* =========================================================================
 * DOMAIN 4: dwrite IDWriteTextLayout/1/2 state, metrics and hit testing (200 steps)
 * ========================================================================= */
static const GUID SW_IID_DWFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID SW_IID_DWFactory2 = { 0x0439fc60, 0xca44, 0x4994, { 0x8d, 0xee, 0x3a, 0x9a, 0xf7, 0xb7, 0x32, 0xec } };
static const GUID SW_IID_DWLayout1 = { 0x9064d822, 0x80a7, 0x465c, { 0xa9, 0x86, 0xdf, 0x65, 0xf7, 0x8b, 0x8f, 0xeb } };
static const GUID SW_IID_DWLayout2 = { 0x1093c18f, 0x8d5e, 0x43f0, { 0xb0, 0x64, 0x09, 0x17, 0x31, 0x1b, 0x52, 0x5e } };

typedef struct { UINT32 start, length; } SW_DWRANGE;
typedef struct { int granularity; UINT32 delimiter, delimiterCount; } SW_DWTRIM;
typedef struct { float left, top, width, widthTrail, height, layoutWidth, layoutHeight; UINT32 maxBidi, lineCount; } SW_DWTM;
typedef struct { UINT32 length, trailingWhitespaceLength, newlineLength; float height, baseline; BOOL isTrimmed; } SW_DWLM;
typedef struct { float width; UINT16 length, bits; } SW_DWCM;
typedef struct { UINT32 textPosition, length; float left, top, width, height; UINT32 bidiLevel; BOOL isText, isTrimmed; } SW_DWHT;

/* vtable slots (checked against the MinGW dwrite_2.h C bindings) */
enum {
    DWF_SYSCOLL = 3, DWF_FORMAT = 15, DWF_LAYOUT = 18, DWF_ELLIPSIS = 20, DWF2_FALLBACK = 26,
    DWL_SETWRAP = 5, DWL_SETREAD = 6, DWL_SETFLOW = 7, DWL_SETTRIM = 9, DWL_SETLS = 10, DWL_GETWRAP = 13,
    DWL_GETREAD = 14, DWL_GETFLOW = 15, DWL_GETTRIM = 17, DWL_GETLS = 18, DWL_SETMAXW = 28, DWL_SETMAXH = 29,
    DWL_GETMAXW = 42, DWL_GETMAXH = 43, DWL_LINEM = 59, DWL_METRICS = 60, DWL_CLUSTERM = 62, DWL_MINW = 63,
    DWL_HITPT = 64, DWL_HITPOS = 65, DWL_HITRANGE = 66, DWL1_SETKERN = 67, DWL1_GETKERN = 68, DWL1_SETSP = 69,
    DWL1_GETSP = 70, DWL2_SETFB = 78, DWL2_GETFB = 79, DWC_FIND = 5
};

static HRESULT (WINAPI *p_DWriteCreateFactory)(int, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwSysColl)(void *, void **, BOOL);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwMakeFormat)(void *, const WCHAR *, void *, int, int, int, FLOAT, const WCHAR *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwMakeLayout)(void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwEllipsis)(void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwGetPtr)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwSetPtr)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwSetEnum)(void *, int);
typedef int (STDMETHODCALLTYPE *PFN_DwGetEnum)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwSetF)(void *, FLOAT);
typedef FLOAT (STDMETHODCALLTYPE *PFN_DwGetF)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwSetTrim)(void *, const SW_DWTRIM *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwGetTrim)(void *, SW_DWTRIM *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwSetLS)(void *, int, FLOAT, FLOAT);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwGetLS)(void *, int *, FLOAT *, FLOAT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwLineM)(void *, SW_DWLM *, UINT32, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwMetrics)(void *, SW_DWTM *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwClusterM)(void *, SW_DWCM *, UINT32, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwMinW)(void *, FLOAT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwHitPt)(void *, FLOAT, FLOAT, BOOL *, BOOL *, SW_DWHT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwHitPos)(void *, UINT32, BOOL, FLOAT *, FLOAT *, SW_DWHT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwHitRange)(void *, UINT32, UINT32, FLOAT, FLOAT, SW_DWHT *, UINT32, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwSetKern)(void *, BOOL, SW_DWRANGE);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwGetKern)(void *, UINT32, BOOL *, SW_DWRANGE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwSetSp)(void *, FLOAT, FLOAT, FLOAT, SW_DWRANGE);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwGetSp)(void *, UINT32, FLOAT *, FLOAT *, FLOAT *, SW_DWRANGE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwFind)(void *, const WCHAR *, UINT32 *, BOOL *);

static const WCHAR *const kDwText[6] = {
    L"Hello world, this is a wrapping test", L"abc", L"",
    L"\x05E9\x05DC\x05D5\x05DD abc 12", L"a\r\nb\tc  d\x2029" L"e", L"AV WA To Ty"
};
static const float kDwMax[8] = { 300.0f, 40.0f, 0.0f, -5.0f, 1.0e6f, 77.5f, 8.0f, 150.0f };

static struct {
    void *fac, *fac2, *fmt, *coll, *fb, *sign;
    void *lay[2], *lay1[2], *lay2[2];
    UINT32 len[2];
} S4;

static void dw_drop(int i)
{
    com_clear(&S4.lay2[i]);
    com_clear(&S4.lay1[i]);
    com_clear(&S4.lay[i]);
    S4.len[i] = 0;
}

static HRESULT dw_make(int i, uint32_t t, int cut, float mw, float mh)
{
    void *l = NULL;
    UINT32 n = (UINT32)wcslen(kDwText[t]);
    if (cut && n) n--;
    HRESULT hr = VCALL(S4.fac, DWF_LAYOUT, PFN_DwMakeLayout)(S4.fac, kDwText[t], n, S4.fmt, mw, mh, &l);
    if (l) {
        dw_drop(i);
        S4.lay[i] = l;
        S4.len[i] = n;
        com_qi(l, &SW_IID_DWLayout1, &S4.lay1[i]);
        com_qi(l, &SW_IID_DWLayout2, &S4.lay2[i]);
    }
    return hr;
}

/* Metrics summary: HRESULT, line count and whether the text fits the box. Glyph widths are never logged. */
static void dw_tm(void *l, char *o, size_t on)
{
    SW_DWTM tm;
    memset(&tm, 0, sizeof(tm));
    HRESULT hr = VCALL(l, DWL_METRICS, PFN_DwMetrics)(l, &tm);
    snprintf(o, on, "tm%08lX:lines%lu,bidi%lu,fitw%d", H(hr), H(SUCCEEDED(hr) ? tm.lineCount : 0),
             H(SUCCEEDED(hr) ? tm.maxBidi : 0), SUCCEEDED(hr) ? tm.width <= tm.layoutWidth + 0.01f : -1);
}

static void dw_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    int i = (int)(a & 1);
    void *l = S4.lay[i], *l1 = S4.lay1[i], *l2 = S4.lay2[i];
    UINT32 len = S4.len[i];
    char tm[64];
    HRESULT hr;
    if (op == 0 || !l) {
        uint32_t t = b % 6;
        hr = dw_make(i, t, (int)((b >> 3) & 1), kDwMax[c % 8], kDwMax[(c >> 3) % 8]);
        l = S4.lay[i];
        if (l) dw_tm(l, tm, sizeof(tm)); else snprintf(tm, sizeof(tm), "-");
        snprintf(v, vn, "lay%d:new:t%lu,cut%lu,w%lu,h%lu:%08lX:l1%d,l2%d:%s", i, H(t), H((b >> 3) & 1), H(c % 8),
                 H((c >> 3) % 8), H(hr), S4.lay1[i] != NULL, S4.lay2[i] != NULL, tm);
    } else if (op == 1) {
        float w = kDwMax[b % 8], h = kDwMax[c % 8];
        HRESULT h1 = VCALL(l, DWL_SETMAXW, PFN_DwSetF)(l, w), h2 = VCALL(l, DWL_SETMAXH, PFN_DwSetF)(l, h);
        dw_tm(l, tm, sizeof(tm));
        snprintf(v, vn, "lay%d:max:%lu,%lu:%08lX,%08lX:%ld,%ld:%s", i, H(b % 8), H(c % 8), H(h1), H(h2),
                 qn(VCALL(l, DWL_GETMAXW, PFN_DwGetF)(l), 10.0), qn(VCALL(l, DWL_GETMAXH, PFN_DwGetF)(l), 10.0), tm);
    } else if (op == 2) {
        int ww = (int)(b % 6); /* 5 is not a DWRITE_WORD_WRAPPING */
        hr = VCALL(l, DWL_SETWRAP, PFN_DwSetEnum)(l, ww);
        dw_tm(l, tm, sizeof(tm));
        snprintf(v, vn, "lay%d:wrap:%d:%08lX:%d:%s", i, ww, H(hr), VCALL(l, DWL_GETWRAP, PFN_DwGetEnum)(l), tm);
    } else if (op == 3) {
        int rd = (int)(b % 5), fd = (int)(c % 5); /* 4 is valid for neither */
        HRESULT h1 = (d & 1) ? VCALL(l, DWL_SETREAD, PFN_DwSetEnum)(l, rd) : S_FALSE;
        HRESULT h2 = (d & 2) ? VCALL(l, DWL_SETFLOW, PFN_DwSetEnum)(l, fd) : S_FALSE;
        dw_tm(l, tm, sizeof(tm));
        snprintf(v, vn, "lay%d:dir:r%d,f%d:%08lX,%08lX:%d,%d:%s", i, rd, fd, H(h1), H(h2), VCALL(l, DWL_GETREAD, PFN_DwGetEnum)(l),
                 VCALL(l, DWL_GETFLOW, PFN_DwGetEnum)(l), tm);
    } else if (op == 4) {
        static const UINT32 kDelim[3] = { 0, '/', ' ' };
        SW_DWTRIM t, g;
        void *gs = NULL;
        t.granularity = (int)(b % 4); /* 3 is not a DWRITE_TRIMMING_GRANULARITY */
        t.delimiter = kDelim[c % 3];
        t.delimiterCount = (c >> 2) % 3;
        hr = VCALL(l, DWL_SETTRIM, PFN_DwSetTrim)(l, &t, (d & 1) ? S4.sign : NULL);
        memset(&g, 0, sizeof(g));
        HRESULT h2 = VCALL(l, DWL_GETTRIM, PFN_DwGetTrim)(l, &g, &gs);
        int same = gs ? gs == S4.sign : -1;
        com_rel(gs);
        dw_tm(l, tm, sizeof(tm));
        snprintf(v, vn, "lay%d:trim:g%d,d%lu,n%lu,s%lu:%08lX|%08lX:%d,%lu,%lu,sign%d:%s", i, t.granularity, H(t.delimiter),
                 H(t.delimiterCount), H(d & 1), H(hr), H(h2), g.granularity, H(g.delimiter), H(g.delimiterCount), same, tm);
    } else if (op == 5) {
        static const float kSp[4] = { 10.0f, 0.0f, -1.0f, 24.5f }, kBase[3] = { 8.0f, 0.0f, -2.0f };
        int m = (int)(b % 4); /* 3 is not a DWRITE_LINE_SPACING_METHOD */
        int gm = -1;
        float gsp = -9, gb = -9;
        hr = VCALL(l, DWL_SETLS, PFN_DwSetLS)(l, m, kSp[c % 4], kBase[d % 3]);
        HRESULT h2 = VCALL(l, DWL_GETLS, PFN_DwGetLS)(l, &gm, &gsp, &gb);
        dw_tm(l, tm, sizeof(tm));
        snprintf(v, vn, "lay%d:ls:m%d,s%lu,b%lu:%08lX|%08lX:%d,%ld,%ld:%s", i, m, H(c % 4), H(d % 3), H(hr), H(h2), gm,
                 qn(gsp, 10.0), qn(gb, 10.0), tm);
    } else if (op == 6) {
        static const float kLead[4] = { 0.0f, 2.5f, -1.0f, 10.0f }, kMin[3] = { 0.0f, 3.0f, -1.0f };
        SW_DWRANGE r = { b % 6, 1 + (b >> 3) % 40 }, gr = { 77, 77 };
        float gl = -9, gt = -9, gm = -9;
        if (!l1) { snprintf(v, vn, "lay%d:spacing:nol1", i); return; }
        hr = VCALL(l1, DWL1_SETSP, PFN_DwSetSp)(l1, kLead[c % 4], kLead[(c >> 2) % 4], kMin[d % 3], r);
        UINT32 pos = (d >> 2) % 8;
        HRESULT h2 = VCALL(l1, DWL1_GETSP, PFN_DwGetSp)(l1, pos, &gl, &gt, &gm, &gr);
        dw_tm(l, tm, sizeof(tm));
        snprintf(v, vn, "lay%d:spacing:%lu+%lu,l%lu,t%lu,m%lu:%08lX|p%lu:%08lX:%ld,%ld,%ld:%lu+%lu:%s", i, H(r.start), H(r.length),
                 H(c % 4), H((c >> 2) % 4), H(d % 3), H(hr), H(pos), H(h2), qn(gl, 10.0), qn(gt, 10.0), qn(gm, 10.0),
                 H(gr.start), H(gr.length), tm);
    } else if (op == 7) {
        SW_DWRANGE r = { b % 5, (b >> 3) % 12 }, gr = { 77, 77 };
        BOOL on = -1;
        if (!l1) { snprintf(v, vn, "lay%d:kern:nol1", i); return; }
        hr = VCALL(l1, DWL1_SETKERN, PFN_DwSetKern)(l1, (BOOL)(c & 1), r);
        UINT32 pos = (d >> 2) % 8;
        HRESULT h2 = VCALL(l1, DWL1_GETKERN, PFN_DwGetKern)(l1, pos, &on, &gr);
        snprintf(v, vn, "lay%d:kern:%lu,%lu+%lu:%08lX|p%lu:%08lX:%d:%lu+%lu", i, H(c & 1), H(r.start), H(r.length), H(hr), H(pos),
                 H(h2), on, H(gr.start), H(gr.length));
    } else if (op == 8) {
        SW_DWLM lm[8];
        UINT32 n0 = 0x5A5A, n1 = 0x5A5A, cap = (UINT32)(b % 3) * 4; /* 0, 4 or 8 slots */
        uint32_t hsh = 2166136261u;
        HRESULT h0 = VCALL(l, DWL_LINEM, PFN_DwLineM)(l, NULL, 0, &n0);
        memset(lm, 0, sizeof(lm));
        hr = VCALL(l, DWL_LINEM, PFN_DwLineM)(l, lm, cap, &n1);
        for (UINT32 k = 0; SUCCEEDED(hr) && k < n1 && k < 8; k++) {
            UINT32 rec[4];
            rec[0] = lm[k].length;
            rec[1] = lm[k].trailingWhitespaceLength;
            rec[2] = lm[k].newlineLength;
            rec[3] = (UINT32)lm[k].isTrimmed;
            hsh = fnv_acc(hsh, rec, sizeof(rec));
        }
        snprintf(v, vn, "lay%d:lines:%08lX:%lu|cap%lu:%08lX:%lu:%08lX", i, H(h0), H(n0), H(cap), H(hr), H(n1), H(hsh));
    } else if (op == 9) {
        SW_DWCM cm[64];
        UINT32 n0 = 0x5A5A, n1 = 0x5A5A, sum = 0;
        uint32_t hsh = 2166136261u;
        HRESULT h0 = VCALL(l, DWL_CLUSTERM, PFN_DwClusterM)(l, NULL, 0, &n0);
        UINT32 cap = (b & 1) ? 64 : 2;
        memset(cm, 0, sizeof(cm));
        hr = VCALL(l, DWL_CLUSTERM, PFN_DwClusterM)(l, cm, cap, &n1);
        for (UINT32 k = 0; SUCCEEDED(hr) && k < n1 && k < 64; k++) {
            UINT16 rec[2];
            rec[0] = cm[k].length;
            rec[1] = (UINT16)(cm[k].bits & 0x1F);
            sum += cm[k].length;
            hsh = fnv_acc(hsh, rec, sizeof(rec));
        }
        snprintf(v, vn, "lay%d:clusters:%08lX:%lu|cap%lu:%08lX:%lu:sum%lu/%lu:%08lX", i, H(h0), H(n0), H(cap), H(hr), H(n1),
                 H(sum), H(len), H(hsh));
    } else if (op == 10) {
        float mw = -9;
        SW_DWTM t;
        memset(&t, 0, sizeof(t));
        hr = VCALL(l, DWL_MINW, PFN_DwMinW)(l, &mw);
        HRESULT h2 = VCALL(l, DWL_METRICS, PFN_DwMetrics)(l, &t);
        snprintf(v, vn, "lay%d:minw:%08lX:pos%d,zero%d,lewidth%d", i, H(hr), SUCCEEDED(hr) ? mw > 0 : -1,
                 SUCCEEDED(hr) ? mw == 0.0f : -1, SUCCEEDED(hr) && SUCCEEDED(h2) ? mw <= t.widthTrail + 0.01f : -1);
    } else if (op == 11 || op == 12) {
        /* Position -> point -> position: the round trip is font independent. */
        UINT32 pos = len ? (UINT32)(b % (len + 2)) : (UINT32)(b % 2);
        BOOL tr = (BOOL)(c & 1), t2 = -1, in2 = -1;
        float x = -1, y = -1;
        SW_DWHT m, m2;
        memset(&m, 0, sizeof(m));
        memset(&m2, 0, sizeof(m2));
        hr = VCALL(l, DWL_HITPOS, PFN_DwHitPos)(l, pos, tr, &x, &y, &m);
        HRESULT h2 = E_FAIL;
        if (SUCCEEDED(hr) && op == 12) {
            float px = x + (tr ? -0.25f : 0.25f) * (m.width > 1.0f ? 1.0f : 0.0f), py = y + m.height / 2;
            h2 = VCALL(l, DWL_HITPT, PFN_DwHitPt)(l, px, py, &t2, &in2, &m2);
        }
        snprintf(v, vn, "lay%d:hitpos:%lu,tr%d:%08lX:p%lu,n%lu,txt%d,trim%d,bidi%lu,w%d|pt%08lX:p%lu,n%lu,tr%d,in%d", i, H(pos), tr,
                 H(hr), H(m.textPosition), H(m.length), m.isText, m.isTrimmed, H(m.bidiLevel), m.width > 0, H(h2),
                 H(m2.textPosition), H(m2.length), t2, in2);
    } else if (op == 13) {
        SW_DWHT m[16];
        UINT32 n0 = 0x5A5A, n1 = 0x5A5A, pos = len ? (UINT32)(b % (len + 1)) : 0, rl = (c % 3 == 0) ? 0 : 1 + c % 20;
        uint32_t hsh = 2166136261u;
        HRESULT h0 = VCALL(l, DWL_HITRANGE, PFN_DwHitRange)(l, pos, rl, 0.0f, 0.0f, NULL, 0, &n0);
        memset(m, 0, sizeof(m));
        UINT32 cap = (d & 1) ? 16 : 1;
        hr = VCALL(l, DWL_HITRANGE, PFN_DwHitRange)(l, pos, rl, 5.0f, -3.0f, m, cap, &n1);
        for (UINT32 k = 0; SUCCEEDED(hr) && k < n1 && k < 16; k++) {
            UINT32 rec[4];
            rec[0] = m[k].textPosition;
            rec[1] = m[k].length;
            rec[2] = m[k].bidiLevel;
            rec[3] = (UINT32)m[k].isText | ((UINT32)m[k].isTrimmed << 1);
            hsh = fnv_acc(hsh, rec, sizeof(rec));
        }
        snprintf(v, vn, "lay%d:hitrange:%lu+%lu:%08lX:%lu|cap%lu:%08lX:%lu:%08lX", i, H(pos), H(rl), H(h0), H(n0), H(cap), H(hr),
                 H(n1), H(hsh));
    } else if (op == 14) {
        static const float kPt[4][2] = { { -1.0e4f, -1.0e4f }, { 1.0e5f, 1.0e5f }, { -3.0f, 1.0e5f }, { 1.0e5f, -2.0f } };
        BOOL tr = -1, in = -1;
        SW_DWHT m;
        memset(&m, 0, sizeof(m));
        hr = VCALL(l, DWL_HITPT, PFN_DwHitPt)(l, kPt[b % 4][0], kPt[b % 4][1], &tr, &in, &m);
        snprintf(v, vn, "lay%d:hitpt:%lu:%08lX:tr%d,in%d,p%lu/%lu,n%lu,txt%d", i, H(b % 4), H(hr), tr, in, H(m.textPosition), H(len),
                 H(m.length), m.isText);
    } else {
        static const WCHAR *const kFam[4] = { L"Arial", L"arial", L"SW83 Missing Family", L"" };
        UINT32 ix = 0x5A5A;
        BOOL ex = -1;
        void *gfb = NULL;
        HRESULT hf = S4.coll ? VCALL(S4.coll, DWC_FIND, PFN_DwFind)(S4.coll, kFam[b % 4], &ix, &ex) : E_POINTER;
        HRESULT hs = S_FALSE, hg = S_FALSE;
        if (l2) {
            if (c & 1) hs = VCALL(l2, DWL2_SETFB, PFN_DwSetPtr)(l2, (c & 2) ? S4.fb : NULL);
            hg = VCALL(l2, DWL2_GETFB, PFN_DwGetPtr)(l2, &gfb);
        }
        int same = gfb ? gfb == S4.fb : 0;
        com_rel(gfb);
        /* the family index depends on the installed fonts: only "found" is logged */
        snprintf(v, vn, "lay%d:font:%lu:%08lX:ex%d,idx%d|fb:%lu:%08lX|%08lX:set%d,sys%d", i, H(b % 4), H(hf), ex,
                 ex == TRUE ? 1 : ix == 0xFFFFFFFFu ? -1 : 0, H(c & 3), H(hs), H(hg), gfb != NULL, same);
    }
}

static void fuzz_dw_layout(void)
{
    const uint64_t seed = 0x8304D7A1E0C50001ULL;
    HMODULE m = LoadLibraryA("dwrite.dll");
    LOAD(m, DWriteCreateFactory);
    memset(&S4, 0, sizeof(S4));
    int ok = 0;
    char stage[48] = "noapi";
    if (p_DWriteCreateFactory) {
        int st = 1;
        HRESULT hr = p_DWriteCreateFactory(1 /* ISOLATED */, &SW_IID_DWFactory, &S4.fac);
        if (SUCCEEDED(hr)) {
            st++;
            hr = VCALL(S4.fac, DWF_FORMAT, PFN_DwMakeFormat)(S4.fac, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &S4.fmt);
        }
        if (SUCCEEDED(hr)) {
            st++;
            VCALL(S4.fac, DWF_SYSCOLL, PFN_DwSysColl)(S4.fac, &S4.coll, FALSE);
            VCALL(S4.fac, DWF_ELLIPSIS, PFN_DwEllipsis)(S4.fac, S4.fmt, &S4.sign);
            if (SUCCEEDED(com_qi(S4.fac, &SW_IID_DWFactory2, &S4.fac2)) && S4.fac2)
                VCALL(S4.fac2, DWF2_FALLBACK, PFN_DwGetPtr)(S4.fac2, &S4.fb);
            hr = dw_make(0, 0, 0, 300.0f, 100.0f);
        }
        if (SUCCEEDED(hr)) { st++; hr = dw_make(1, 3, 0, 120.0f, 60.0f); }
        ok = SUCCEEDED(hr) && S4.lay[0] && S4.lay[1];
        snprintf(stage, sizeof(stage), "nodw:%d:%08lX", st, H(hr));
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[320];
        snprintf(k, sizeof(k), "fuzz.dw_layout.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        dw_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    dw_drop(0);
    dw_drop(1);
    com_clear(&S4.sign);
    com_clear(&S4.fb);
    com_clear(&S4.coll);
    com_clear(&S4.fmt);
    com_clear(&S4.fac2);
    com_clear(&S4.fac);
}

/* =========================================================================
 * DOMAIN 5: comctl32 v6 tooltip, toolbar, status bar, up-down (+ buddy edit) and trackbar (200 steps)
 * ========================================================================= */
static struct { HWND top, tt, tb, sb, ud, ed, tk; int tb_str0; } S5;

#define SMW(h, m, w, l) p_SendMessageW((h), (m), (WPARAM)(w), (LPARAM)(l))

static const WCHAR *const kTipText[5] = { L"Tip one", L"", L"Second tool tip text", L"\x00E9t\x00E9", L"x" };

static void tt_init(TTTOOLINFOW *ti, UINT cb, UINT_PTR id, WCHAR *buf)
{
    memset(ti, 0, sizeof(*ti));
    ti->cbSize = cb;
    ti->hwnd = S5.top;
    ti->uId = id;
    ti->lpszText = buf;
}

/* TTM_GETTOOLINFO/TTM_ENUMTOOLS copy the tool text into lpszText without a size: the buffer is always large. */
static void tt_desc(const TTTOOLINFOW *ti, long r, const WCHAR *buf, char *o, size_t on)
{
    snprintf(o, on, "%ld:id%lu,fl%lX,rc%ld.%ld.%ld.%ld,h%08lX", r, H(r ? (unsigned long)ti->uId : 0), H(r ? ti->uFlags : 0),
             r ? (long)ti->rect.left : 0L, r ? (long)ti->rect.top : 0L, r ? (long)ti->rect.right : 0L,
             r ? (long)ti->rect.bottom : 0L, H(r ? wfnv(buf) : 0));
}

static void tb_desc(int idx, char *o, size_t on)
{
    TBBUTTON bt;
    memset(&bt, 0, sizeof(bt));
    bt.idCommand = -7;
    long r = (long)SMW(S5.tb, TB_GETBUTTON, idx, &bt);
    /* iString is a string-pool index or a pointer: pointers are logged as "p" */
    if (r) snprintf(o, on, "b%d:1:cmd%d,st%02X,sy%02X,img%d,s%s%ld", idx, bt.idCommand, bt.fsState, bt.fsStyle, bt.iBitmap,
                    bt.iString > 0xFFFF ? "p" : "", bt.iString > 0xFFFF ? 0L : (long)bt.iString);
    else snprintf(o, on, "b%d:0", idx);
}

static void ud_desc(char *o, size_t on)
{
    int lo = -1, hi = -1;
    BOOL err = -1;
    WCHAR t[32];
    char ta[32];
    SMW(S5.ud, UDM_GETRANGE32, &lo, &hi);
    long pos = (long)SMW(S5.ud, UDM_GETPOS32, 0, &err);
    t[0] = 0;
    int n = S5.ed ? p_GetWindowTextW(S5.ed, t, 32) : -1;
    w2a(t, 31, ta, sizeof(ta));
    snprintf(o, on, "rng%d..%d,pos%ld,err%d,base%ld,buddy%d:%s", lo, hi, pos, err, (long)SMW(S5.ud, UDM_GETBASE, 0, 0), n, ta);
}

static void tk_desc(char *o, size_t on)
{
    snprintf(o, on, "rng%ld..%ld,pos%ld,tics%ld,page%ld,line%ld", (long)SMW(S5.tk, TBM_GETRANGEMIN, 0, 0),
             (long)SMW(S5.tk, TBM_GETRANGEMAX, 0, 0), (long)SMW(S5.tk, TBM_GETPOS, 0, 0), (long)SMW(S5.tk, TBM_GETNUMTICS, 0, 0),
             (long)SMW(S5.tk, TBM_GETPAGESIZE, 0, 0), (long)SMW(S5.tk, TBM_GETLINESIZE, 0, 0));
}

static void bars_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static WCHAR buf[1024];
    char ds[160];
    TTTOOLINFOW ti;
    UINT cb = (a & 3) == 0 ? (UINT)TTTOOLINFOW_V2_SIZE : (a & 3) == 1 ? 12u /* too small */ : (UINT)sizeof(TTTOOLINFOW);
    UINT_PTR tid = 1 + (b % 5);
    buf[0] = 0;
    if (op == 0) {
        static const UINT kFl[4] = { 0, TTF_CENTERTIP, TTF_RTLREADING, TTF_ABSOLUTE | TTF_TRACK };
        tt_init(&ti, cb, tid, (LPWSTR)kTipText[c % 5]);
        ti.uFlags = kFl[d % 4];
        ti.rect.left = (LONG)(c % 50);
        ti.rect.top = (LONG)(d % 30);
        ti.rect.right = ti.rect.left + 20;
        ti.rect.bottom = ti.rect.top + 10;
        long r = (long)SMW(S5.tt, TTM_ADDTOOLW, 0, &ti);
        snprintf(v, vn, "tt:add:id%lu,cb%lu,fl%lX,t%lu:%ld:cnt%ld", H(tid), H(cb), H(ti.uFlags), H(c % 5), r,
                 (long)SMW(S5.tt, TTM_GETTOOLCOUNT, 0, 0));
    } else if (op == 1) {
        tt_init(&ti, cb, tid, buf);
        long r = (long)SMW(S5.tt, TTM_GETTOOLINFOW, 0, &ti);
        tt_desc(&ti, r, buf, ds, sizeof(ds));
        snprintf(v, vn, "tt:get:id%lu,cb%lu:%s", H(tid), H(cb), ds);
    } else if (op == 2) {
        tt_init(&ti, cb, tid, (LPWSTR)kTipText[c % 5]);
        SMW(S5.tt, TTM_UPDATETIPTEXTW, 0, &ti);
        tt_init(&ti, (UINT)sizeof(TTTOOLINFOW), tid, buf);
        UINT cap = (d & 1) ? 1024 : 4;
        SMW(S5.tt, TTM_GETTEXTW, cap, &ti);
        buf[1023] = 0;
        snprintf(v, vn, "tt:upd:id%lu,cb%lu,t%lu:cap%lu:len%lu,h%08lX", H(tid), H(cb), H(c % 5), H(cap), H((unsigned long)wcslen(buf)),
                 H(wfnv(buf)));
    } else if (op == 3) {
        tt_init(&ti, cb, tid, NULL);
        SMW(S5.tt, TTM_DELTOOLW, 0, &ti);
        snprintf(v, vn, "tt:del:id%lu,cb%lu:cnt%ld", H(tid), H(cb), (long)SMW(S5.tt, TTM_GETTOOLCOUNT, 0, 0));
    } else if (op == 4) {
        static const int kW[5] = { -1, 0, 100, 300, 7 };
        long prev = (long)SMW(S5.tt, TTM_SETMAXTIPWIDTH, 0, kW[c % 5]);
        static const int kDelay[4] = { TTDT_AUTOPOP, TTDT_INITIAL, TTDT_RESHOW, TTDT_AUTOMATIC };
        int which = kDelay[d % 4];
        SMW(S5.tt, TTM_SETDELAYTIME, which, (d & 4) ? -1 : (int)(50 + (d >> 3) % 900));
        long dt = which == TTDT_AUTOMATIC ? -9 : (long)SMW(S5.tt, TTM_GETDELAYTIME, which, 0);
        snprintf(v, vn, "tt:maxw:%d:prev%ld,now%ld|delay%d,%s:%ld", kW[c % 5], prev, (long)SMW(S5.tt, TTM_GETMAXTIPWIDTH, 0, 0),
                 which, (d & 4) ? "def" : "set", (d & 4) ? (dt > 0) : dt);
    } else if (op == 5) {
        long n = (long)SMW(S5.tt, TTM_GETTOOLCOUNT, 0, 0);
        int idx = (int)(c % 7) - 1;
        tt_init(&ti, cb, 0, buf);
        long r = (long)SMW(S5.tt, TTM_ENUMTOOLSW, idx, &ti);
        tt_desc(&ti, r, buf, ds, sizeof(ds));
        snprintf(v, vn, "tt:enum:%d/%ld,cb%lu:%s", idx, n, H(cb), ds);
    } else if (op == 6) {
        static const BYTE kSty[4] = { BTNS_BUTTON, BTNS_CHECK, BTNS_SEP, BTNS_CHECKGROUP };
        static const BYTE kSt[4] = { TBSTATE_ENABLED, 0, TBSTATE_ENABLED | TBSTATE_CHECKED, TBSTATE_HIDDEN | TBSTATE_ENABLED };
        static const WCHAR *const kBt[3] = { L"Open", L"", L"Save &As" };
        TBBUTTON bt[3];
        int n = (int)(c % 4); /* 0 buttons is legal and adds nothing */
        if ((long)SMW(S5.tb, TB_BUTTONCOUNT, 0, 0) > 24) {
            while ((long)SMW(S5.tb, TB_BUTTONCOUNT, 0, 0) > 0 && SMW(S5.tb, TB_DELETEBUTTON, 0, 0)) {}
        }
        memset(bt, 0, sizeof(bt));
        for (int k = 0; k < 3; k++) {
            bt[k].iBitmap = I_IMAGENONE;
            bt[k].idCommand = 100 + (int)((d >> (2 * k)) % 8);
            bt[k].fsState = kSt[(d >> (k + 6)) % 4];
            bt[k].fsStyle = kSty[(c >> (2 * k + 2)) % 4];
            /* string-pool index, -1 (none) or a static string */
            uint32_t sk = (b >> (2 * k)) % 3;
            bt[k].iString = sk == 0 ? (INT_PTR)S5.tb_str0 + (INT_PTR)k : sk == 1 ? -1 : (INT_PTR)kBt[k];
        }
        long r = (long)SMW(S5.tb, TB_ADDBUTTONSW, n, bt);
        long cnt = (long)SMW(S5.tb, TB_BUTTONCOUNT, 0, 0);
        tb_desc((int)cnt - 1, ds, sizeof(ds));
        snprintf(v, vn, "tb:add:n%d:%ld:cnt%ld:%s", n, r, cnt, ds);
    } else if (op == 7) {
        long cnt = (long)SMW(S5.tb, TB_BUTTONCOUNT, 0, 0);
        int idx = (int)(c % (uint32_t)(cnt + 2)) - 1;
        tb_desc(idx, ds, sizeof(ds));
        snprintf(v, vn, "tb:get:%d/%ld:%s", idx, cnt, ds);
    } else if (op == 8) {
        int cmd = 100 + (int)(c % 9), f = (int)(d & 1);
        uint32_t k = b % 4;
        UINT msg = k == 0 ? TB_ENABLEBUTTON : k == 1 ? TB_CHECKBUTTON : k == 2 ? TB_HIDEBUTTON : TB_PRESSBUTTON;
        long r = (long)SMW(S5.tb, msg, cmd, MAKELONG(f, 0));
        snprintf(v, vn, "tb:%s:%d,%d:%ld:st%ld,en%ld,ck%ld,hid%ld", k == 0 ? "enable" : k == 1 ? "check" : k == 2 ? "hide" : "press",
                 cmd, f, r, (long)SMW(S5.tb, TB_GETSTATE, cmd, 0), (long)SMW(S5.tb, TB_ISBUTTONENABLED, cmd, 0),
                 (long)SMW(S5.tb, TB_ISBUTTONCHECKED, cmd, 0), (long)SMW(S5.tb, TB_ISBUTTONHIDDEN, cmd, 0));
    } else if (op == 9) {
        int cmd = 100 + (int)(c % 9);
        long ix = (long)SMW(S5.tb, TB_COMMANDTOINDEX, cmd, 0);
        long n0 = (long)SMW(S5.tb, TB_GETBUTTONTEXTW, cmd, NULL);
        long n1 = (long)SMW(S5.tb, TB_GETBUTTONTEXTW, cmd, buf);
        buf[1023] = 0;
        snprintf(v, vn, "tb:text:%d:ix%ld:len%ld,%ld:h%08lX", cmd, ix, n0, n1, H(n1 > 0 ? wfnv(buf) : 0));
    } else if (op == 10) {
        long r;
        if (b & 1) {
            static const WCHAR kPool[] = L"Alpha\0Beta\0\0";
            r = (long)SMW(S5.tb, TB_ADDSTRINGW, 0, kPool);
            snprintf(v, vn, "tb:addstr:%ld:cnt%ld", r, (long)SMW(S5.tb, TB_BUTTONCOUNT, 0, 0));
        } else {
            long cnt = (long)SMW(S5.tb, TB_BUTTONCOUNT, 0, 0);
            int idx = (int)(c % (uint32_t)(cnt + 2)) - 1;
            r = (long)SMW(S5.tb, TB_DELETEBUTTON, idx, 0);
            snprintf(v, vn, "tb:del:%d/%ld:%ld:cnt%ld", idx, cnt, r, (long)SMW(S5.tb, TB_BUTTONCOUNT, 0, 0));
        }
    } else if (op == 11) {
        static const int kN[6] = { 0, 1, 3, 5, 256, 257 };
        static int edges[260];
        int got[8], n = kN[c % 6], q = (int)(d % 9);
        /* 256 is the documented maximum; the array covers 257 so a reader past the limit stays deterministic */
        for (int k = 0; k < 260; k++) edges[k] = k == 2 ? -1 : 40 + 25 * k + (int)(c % 7);
        for (int k = 0; k < 8; k++) got[k] = -9;
        long r = (long)SMW(S5.sb, SB_SETPARTS, n, edges);
        long g = (long)SMW(S5.sb, SB_GETPARTS, q, got);
        snprintf(v, vn, "sb:parts:n%d:%ld|q%d:%ld:%d,%d,%d,%d,%d", n, r, q, g, got[0], got[1], got[2], got[3], got[4]);
    } else if (op == 12) {
        static const UINT kFl[4] = { 0, SBT_NOBORDERS, SBT_POPOUT, SBT_RTLREADING };
        if (c % 5 == 4) {
            long r = (long)SMW(S5.sb, SB_SIMPLE, d & 1, 0);
            snprintf(v, vn, "sb:simple:%lu:%ld:is%ld", H(d & 1), r, (long)SMW(S5.sb, SB_ISSIMPLE, 0, 0));
            return;
        }
        int part = (c & 0x100) ? 255 : (int)((c >> 3) % 6);
        UINT fl = kFl[(c >> 6) % 4];
        long r = (long)SMW(S5.sb, SB_SETTEXTW, (WPARAM)part | fl, kTipText[d % 5]);
        long ln = (long)SMW(S5.sb, SB_GETTEXTLENGTHW, part, 0);
        long gt = (long)SMW(S5.sb, SB_GETTEXTW, part, buf);
        buf[1023] = 0;
        snprintf(v, vn, "sb:text:p%d,fl%lX,t%lu:%ld:len%ld,fl%lX:%ld,%lX:h%08lX", part, H(fl), H(d % 5), r, (long)(ln & 0xFFFF),
                 H((unsigned long)ln >> 16), (long)(gt & 0xFFFF), H((unsigned long)gt >> 16), H(gt ? wfnv(buf) : 0));
    } else if (op == 13) {
        static const int kLo[5] = { 0, -10, 100, -2147483647 - 1, 5 }, kHi[5] = { 100, 10, 0, 2147483647, 5 };
        static const int kPos[6] = { 50, -20, 1000, 0, 7, -2147483647 };
        if (b & 1) SMW(S5.ud, UDM_SETRANGE32, kLo[c % 5], kHi[(c >> 3) % 5]);
        long prev = (long)SMW(S5.ud, UDM_SETPOS32, 0, kPos[d % 6]);
        ud_desc(ds, sizeof(ds));
        snprintf(v, vn, "ud:r%lu,%lu,%lu,p%lu:prev%ld:%s", H(b & 1), H(c % 5), H((c >> 3) % 5), H(d % 6), prev, ds);
    } else if (op == 14) {
        static const int kBase[4] = { 10, 16, 3, 0 };
        long r = (long)SMW(S5.ud, UDM_SETBASE, kBase[c % 4], 0);
        if (d & 1) SMW(S5.ud, UDM_SETPOS32, 0, (int)(d % 300) - 20);
        ud_desc(ds, sizeof(ds));
        snprintf(v, vn, "ud:base%d:%ld:%s", kBase[c % 4], r, ds);
    } else {
        uint32_t k = b % 5;
        long r = 0;
        if (k == 0) r = (long)SMW(S5.tk, TBM_SETRANGE, FALSE, MAKELONG((c % 20), 10 + (d % 200)));
        else if (k == 1) r = (long)SMW(S5.tk, (c & 1) ? TBM_SETRANGEMIN : TBM_SETRANGEMAX, FALSE, (int)(d % 300) - 50);
        else if (k == 2) r = (long)SMW(S5.tk, TBM_SETPOS, FALSE, (int)(d % 400) - 100);
        else if (k == 3) r = (c & 7) ? (long)SMW(S5.tk, TBM_SETTIC, 0, (int)(d % 250) - 10) : (SMW(S5.tk, TBM_CLEARTICS, FALSE, 0), -2);
        else r = (long)SMW(S5.tk, (c & 1) ? TBM_SETPAGESIZE : TBM_SETLINESIZE, 0, (int)(d % 40) - 5);
        tk_desc(ds, sizeof(ds));
        snprintf(v, vn, "tk:%lu:%ld:%s", H(k), r, ds);
    }
}

static void fuzz_cc_bars(void)
{
    const uint64_t seed = 0x8305BA25CC000001ULL;
    memset(&S5, 0, sizeof(S5));
    int ok = cc6_begin(ICC_BAR_CLASSES | ICC_UPDOWN_CLASS | ICC_TAB_CLASSES | ICC_WIN95_CLASSES);
    if (ok) {
        HINSTANCE hi = GetModuleHandleW(NULL);
        /* hidden owner; STATIC needs no class registration and ignores the controls' notifications */
        S5.top = p_CreateWindowExW(0, L"STATIC", L"sw83", WS_POPUP, 0, 0, 400, 300, NULL, NULL, hi, NULL);
        if (S5.top) {
            S5.tt = p_CreateWindowExW(0, L"tooltips_class32", NULL, WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX, 0, 0, 0, 0, S5.top,
                                      NULL, hi, NULL);
            S5.tb = p_CreateWindowExW(0, L"ToolbarWindow32", NULL, WS_CHILD | TBSTYLE_LIST | CCS_NORESIZE | CCS_NOPARENTALIGN |
                                      CCS_NODIVIDER, 0, 0, 300, 30, S5.top, (HMENU)(INT_PTR)11, hi, NULL);
            S5.sb = p_CreateWindowExW(0, L"msctls_statusbar32", NULL, WS_CHILD | CCS_NOPARENTALIGN | CCS_NORESIZE, 0, 250, 400, 20,
                                      S5.top, (HMENU)(INT_PTR)12, hi, NULL);
            S5.ed = p_CreateWindowExW(0, L"EDIT", L"", WS_CHILD | ES_LEFT, 10, 100, 80, 20, S5.top, (HMENU)(INT_PTR)13, hi, NULL);
            S5.ud = p_CreateWindowExW(0, L"msctls_updown32", NULL, WS_CHILD | UDS_SETBUDDYINT | UDS_NOTHOUSANDS, 90, 100, 16, 20,
                                      S5.top, (HMENU)(INT_PTR)14, hi, NULL);
            S5.tk = p_CreateWindowExW(0, L"msctls_trackbar32", NULL, WS_CHILD | TBS_AUTOTICKS, 10, 150, 200, 30, S5.top,
                                      (HMENU)(INT_PTR)15, hi, NULL);
        }
        ok = S5.top && S5.tt && S5.tb && S5.sb && S5.ed && S5.ud && S5.tk;
        if (ok) {
            static const WCHAR kPool0[] = L"First\0Second\0Third\0\0";
            SMW(S5.tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
            S5.tb_str0 = (int)SMW(S5.tb, TB_ADDSTRINGW, 0, kPool0);
            SMW(S5.ud, UDM_SETBUDDY, S5.ed, 0);
        }
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[320];
        snprintf(k, sizeof(k), "fuzz.cc_bars.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(17), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        bars_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", step ? "-" : G6.act ? "cc6" : "cc5");
        STEP_END(k)
    }
    if (S5.tt) p_DestroyWindow(S5.tt);
    if (S5.top) p_DestroyWindow(S5.top); /* destroys the child controls */
    cc6_end();
}
#undef SMW

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    printf("# sweep83_oracle: 5 stateful GDIPlus-Path-Region/ComCtl32-ListView-Groups/Kernel32-Fiber-Job-Atom/"
           "DWrite-TextLayout/ComCtl32-Bars fuzzers x 200 steps = 1000 transitions\n");
    fuzz_gdip_path();
    fuzz_lv_groups();
    fuzz_k32_afj();
    fuzz_dw_layout();
    fuzz_cc_bars();
    fflush(stdout);
    return 0;
}
