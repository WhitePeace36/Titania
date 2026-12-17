/*
 * sweep79_oracle.c - Sweep Pack 79: DWrite-Vertical/D2D1-Ink-Sprite/GDIPlus-Path-Matrix/ComCtl32-ListView-Groups/
 *                    Kernel32-ActCtx-Fiber-Job Fuzzer #45
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.dw_vert     (200 steps): dwrite IDWriteTextAnalyzer1::AnalyzeVerticalGlyphOrientation (+ AnalyzeBidi) over
 *                                    mixed Latin/CJK/digit/punctuation/Arabic/emoji/Hangul text through a pack-owned
 *                                    IDWriteTextAnalysisSource1 (reading direction, vertical orientation and bidi
 *                                    level per run) and IDWriteTextAnalysisSink1 (every SetGlyphOrientation run is
 *                                    recorded), GetGlyphOrientationTransform (Analyzer1 and Analyzer2 with origin,
 *                                    matrix x1000), IDWriteTextFormat1 vertical orientation/optical alignment/last line
 *                                    wrapping, reading vs flow direction conflicts on CreateTextLayout
 *   2. fuzz.d2d_ink_sp  (200 steps): d2d1 ID2D1Factory4 on a WARP d3d11 device (ID2D1Device2, ID2D1DeviceContext3):
 *                                    ID2D1InkStyle nib shape/transform, ID2D1Ink segments (add/remove past the end,
 *                                    set/get ranges, set-at-end on empty ink, bounds x10, StreamAsGeometry figure and
 *                                    segment counts), ID2D1SpriteBatch add/set/get/clear (NULL rects, stride 0, out of
 *                                    range), DrawInk/DrawSpriteBatch into a command list under both antialias modes.
 *                                    Only HRESULTs, counts, nib data and quantized geometry are logged, never pixels.
 *   3. fuzz.gdip_path   (200 steps): gdiplus flat API matrices (create/multiply/invert/transform points/translate/
 *                                    scale/rotate), paths (line/arc/bezier/close/flatten/widen/visible point/bounds),
 *                                    regions (rect/path combine in all modes, empty/equal/visible/bounds), pen width and
 *                                    solid brush colour, against a CPU bitmap graphics
 *   4. fuzz.lv_groups   (200 steps): comctl32 v6 (activation context from a temp manifest) hidden LVS_REPORT ListView:
 *                                    group view enable, insert/get/set/has/remove/remove-all groups, items with group
 *                                    ids, group metrics, group state and info by index
 *   5. fuzz.k32_afj     (200 steps): kernel32 activation contexts from temp manifests (create/activate/deactivate incl.
 *                                    force-early/current/addref/release/zombify/query), fibers (convert/create/switch/
 *                                    data/delete/convert back, per-fiber FLS and actctx), FLS alloc/set/get/free with a
 *                                    counting callback, unassigned job objects (basic/extended limits, accounting,
 *                                    bad lengths and classes)
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, temp paths, pixels, DPI, screen sizes or the current time.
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


static uint64_t g_rng = 0x5357373953574545ULL;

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
static int guid_is(const GUID *a, const GUID *b) { return !memcmp(a, b, sizeof(GUID)); }

static const GUID SW_IID_IUnknown = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

/* 2x3 float matrix: DWRITE_MATRIX and D2D1_MATRIX_3X2_F share this layout. */
typedef struct { float m11, m12, m21, m22, dx, dy; } SW_MAT;

static int mat_str(char *o, size_t n, const SW_MAT *m, double s)
{
    return snprintf(o, n, "%ld,%ld,%ld,%ld,%ld,%ld", qn(m->m11, s), qn(m->m12, s), qn(m->m21, s), qn(m->m22, s),
                    qn(m->dx, s), qn(m->dy, s));
}

/* Temp manifests for domains 4 and 5. The path carries the PID and is never logged. */
static int write_temp(WCHAR *path, const WCHAR *tag, const char *text)
{
    WCHAR dir[MAX_PATH + 1];
    DWORD n = GetTempPathW(MAX_PATH, dir), wr = 0;
    if (!n || n >= MAX_PATH - 40) return 0;
    _snwprintf(path, MAX_PATH, L"%lssw79_%lu_%ls.manifest", dir, (unsigned long)GetCurrentProcessId(), tag);
    path[MAX_PATH - 1] = 0;
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    BOOL ok = WriteFile(h, text, (DWORD)strlen(text), &wr, NULL);
    CloseHandle(h);
    return ok && wr == strlen(text);
}

static HANDLE (WINAPI *p_CreateActCtxW)(ACTCTXW *);
static BOOL (WINAPI *p_ActivateActCtx)(HANDLE, ULONG_PTR *);
static BOOL (WINAPI *p_DeactivateActCtx)(DWORD, ULONG_PTR);
static void (WINAPI *p_ReleaseActCtx)(HANDLE);
static void load_actctx(void)
{
    HMODULE k = GetModuleHandleW(L"kernel32.dll");
    LOAD(k, CreateActCtxW); LOAD(k, ActivateActCtx); LOAD(k, DeactivateActCtx); LOAD(k, ReleaseActCtx);
}

/* =========================================================================
 * DOMAIN 1: dwrite vertical glyph orientation, orientation transforms, IDWriteTextFormat1 (200 steps)
 * ========================================================================= */
static const GUID SW_IID_DWFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
static const GUID SW_IID_DWAnalyzer1 = { 0x80dad800, 0xe21f, 0x4e83, { 0x96, 0xce, 0xbf, 0xcc, 0xe5, 0x00, 0xdb, 0x7c } };
static const GUID SW_IID_DWAnalyzer2 = { 0x553a9ff3, 0x5693, 0x4df7, { 0xb5, 0x2b, 0x74, 0x80, 0x6f, 0x7f, 0x2e, 0xb9 } };
static const GUID SW_IID_DWFormat1 = { 0x5f174b49, 0x0d8b, 0x4cfb, { 0x8b, 0xca, 0xf1, 0xcc, 0xe9, 0xd0, 0x6c, 0x67 } };
static const GUID SW_IID_DWSource = { 0x688e1a58, 0x5094, 0x47c8, { 0xad, 0xc8, 0xfb, 0xce, 0xa6, 0x0a, 0xe9, 0x2b } };
static const GUID SW_IID_DWSource1 = { 0x639cfad8, 0x0fb4, 0x4b21, { 0xa5, 0x8a, 0x06, 0x79, 0x20, 0x12, 0x00, 0x09 } };
static const GUID SW_IID_DWSink = { 0x5810cd44, 0x0ca0, 0x4701, { 0xb3, 0xfa, 0xbe, 0xc5, 0x18, 0x2a, 0xe4, 0xf6 } };
static const GUID SW_IID_DWSink1 = { 0xb0d941a0, 0x85e7, 0x4d8b, { 0x9f, 0xd3, 0x5c, 0xed, 0x99, 0x34, 0x48, 0x2a } };

static HRESULT (WINAPI *p_DWriteCreateFactory)(int, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwMakeAnalyzer)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwMakeFormat)(void *, const WCHAR *, void *, int, int, int, FLOAT, const WCHAR *,
                                                      void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwMakeLayout)(void *, const WCHAR *, UINT32, void *, FLOAT, FLOAT, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwAnalyze)(void *, void *, UINT32, UINT32, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwOrient1)(void *, int, BOOL, SW_MAT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DwOrient2)(void *, int, BOOL, FLOAT, FLOAT, SW_MAT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetEnum)(void *, int);
typedef int (STDMETHODCALLTYPE *PFN_GetEnum)(void *);
/* vtable slots: IDWriteFactory, IDWriteTextAnalyzer1/2, IDWriteTextFormat(1) */
enum { DWF_FORMAT = 15, DWF_LAYOUT = 18, DWF_ANALYZER = 21, DWA_BIDI = 4, DWA_VERT = 12, DWA_ORIENT1 = 13,
       DWA_ORIENT2 = 19, DWT_SETRD = 6, DWT_SETFD = 7, DWT_GETRD = 14, DWT_GETFD = 15, DWT_SETVGO = 28,
       DWT_GETVGO = 29, DWT_SETLLW = 30, DWT_GETLLW = 31, DWT_SETOPT = 32, DWT_GETOPT = 33 };

/* Latin, CJK, mixed, Arabic + digits, emoji (surrogates), CJK punctuation, full-width/katakana, Hangul. */
static const WCHAR *const kDwText[8] = {
    L"Hello, World 123", L"\x4E00\x4E8C\x4E09\x3001\x56DB", L"AB\x4E00" L"12\x3002" L"x",
    L"\x0627\x0644\x0639\x0631\x0628\x064A 45", L"A\xD83D\xDE00" L"B\xD83D\xDC4D", L"(\x300C" L"x\x300D" L"!?\x2014" L"...",
    L"\xFF11\xFF12\x30A2\x30FC\x30C8", L"\xAC00\xB098 ab" };
static const float kDwOrigin[4] = { 0.0f, 10.0f, -5.5f, 100.25f };

/* Pack-owned analysis source: the run starting at split flips orientation and bidi level. */
typedef struct { const void *const *vtbl; const WCHAR *txt; UINT32 n, split; int rd, vgo; UINT8 bidi; } SW_SRC;

static ULONG STDMETHODCALLTYPE stat_addref(void *t) { (void)t; return 2; }
static ULONG STDMETHODCALLTYPE stat_release(void *t) { (void)t; return 1; }
static HRESULT STDMETHODCALLTYPE src_qi(void *t, const GUID *riid, void **ppv)
{
    *ppv = guid_is(riid, &SW_IID_IUnknown) || guid_is(riid, &SW_IID_DWSource) || guid_is(riid, &SW_IID_DWSource1) ? t : NULL;
    return *ppv ? S_OK : E_NOINTERFACE;
}
static UINT32 src_run(const SW_SRC *s, UINT32 pos)
{
    if (pos >= s->n) return 0;
    return pos < s->split ? s->split - pos : s->n - pos;
}
static HRESULT STDMETHODCALLTYPE src_text_at(void *t, UINT32 pos, const WCHAR **txt, UINT32 *len)
{
    SW_SRC *s = (SW_SRC *)t;
    *txt = pos < s->n ? s->txt + pos : NULL;
    *len = pos < s->n ? s->n - pos : 0;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_text_before(void *t, UINT32 pos, const WCHAR **txt, UINT32 *len)
{
    SW_SRC *s = (SW_SRC *)t;
    *txt = pos && pos <= s->n ? s->txt : NULL;
    *len = pos && pos <= s->n ? pos : 0;
    return S_OK;
}
static int STDMETHODCALLTYPE src_dir(void *t) { return ((SW_SRC *)t)->rd; }
static HRESULT STDMETHODCALLTYPE src_locale(void *t, UINT32 pos, UINT32 *len, const WCHAR **name)
{
    *len = src_run((SW_SRC *)t, pos);
    *name = L"en-us";
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_numsub(void *t, UINT32 pos, UINT32 *len, void **sub)
{
    *len = src_run((SW_SRC *)t, pos);
    *sub = NULL;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE src_vert(void *t, UINT32 pos, UINT32 *len, int *o, UINT8 *bidi)
{
    SW_SRC *s = (SW_SRC *)t;
    int hi = pos >= s->split;
    *len = src_run(s, pos);
    *o = s->vgo ^ hi;
    *bidi = (UINT8)(s->bidi ^ hi);
    return S_OK;
}
static const void *const g_src_vtbl[9] = { (const void *)src_qi, (const void *)stat_addref, (const void *)stat_release,
                                           (const void *)src_text_at, (const void *)src_text_before, (const void *)src_dir,
                                           (const void *)src_locale, (const void *)src_numsub, (const void *)src_vert };

/* Pack-owned sink: every orientation and bidi run is hashed; the first orientation run is kept verbatim. */
static struct { int n, nb; uint32_t h, hb, first[6]; } g_sk;

static HRESULT STDMETHODCALLTYPE sink_qi(void *t, const GUID *riid, void **ppv)
{
    *ppv = guid_is(riid, &SW_IID_IUnknown) || guid_is(riid, &SW_IID_DWSink) || guid_is(riid, &SW_IID_DWSink1) ? t : NULL;
    return *ppv ? S_OK : E_NOINTERFACE;
}
static HRESULT STDMETHODCALLTYPE sink_ignore(void *t, UINT32 p, UINT32 l, const void *x)
{
    (void)t; (void)p; (void)l; (void)x;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_bidi(void *t, UINT32 p, UINT32 l, UINT8 ex, UINT8 res)
{
    uint32_t r[4] = { p, l, ex, res };
    (void)t;
    g_sk.nb++;
    g_sk.hb = fnv_acc(g_sk.hb, r, sizeof(r));
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE sink_orient(void *t, UINT32 p, UINT32 l, int ang, UINT8 lvl, BOOL side, BOOL rtl)
{
    uint32_t r[6] = { p, l, (uint32_t)ang, lvl, side != 0, rtl != 0 };
    (void)t;
    if (!g_sk.n) memcpy(g_sk.first, r, sizeof(r));
    g_sk.n++;
    g_sk.h = fnv_acc(g_sk.h, r, sizeof(r));
    return S_OK;
}
static const void *const g_sink_vtbl[8] = { (const void *)sink_qi, (const void *)stat_addref, (const void *)stat_release,
                                            (const void *)sink_ignore, (const void *)sink_ignore, (const void *)sink_bidi,
                                            (const void *)sink_ignore, (const void *)sink_orient };

static struct { void *fac, *an1, *an2, *fmt, *fmt1; SW_SRC src; COM_OBJ sink; } S1;

static void *dw_format(const WCHAR *fam, int weight, int stretch, float size, const WCHAR *loc, HRESULT *hr)
{
    void *f = NULL;
    *hr = VCALL(S1.fac, DWF_FORMAT, PFN_DwMakeFormat)(S1.fac, fam, NULL, weight, 0, stretch, size, loc, &f);
    return SUCCEEDED(*hr) ? f : NULL;
}

static void dw_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    if (op <= 2) {
        const WCHAR *t = kDwText[a % 8];
        UINT32 n = (UINT32)wcslen(t), pos = 0, len = n;
        uint32_t r = d % 5;
        S1.src.txt = t;
        S1.src.n = n;
        S1.src.rd = (int)(b % 4);
        S1.src.vgo = (int)((b >> 2) & 1);
        S1.src.bidi = (UINT8)((b >> 3) & 1);
        S1.src.split = c % (n + 2);
        if (r == 1) { pos = 1; len = n - 1; }
        else if (r == 2) len = n / 2;
        else if (r == 3) len = 0;
        else if (r == 4) { pos = n; len = 2; }
        memset(&g_sk, 0, sizeof(g_sk));
        g_sk.h = g_sk.hb = 2166136261u;
        HRESULT hr = VCALL(S1.an1, DWA_VERT, PFN_DwAnalyze)(S1.an1, &S1.src, pos, len, &S1.sink);
        HRESULT hb = op == 2 ? VCALL(S1.an1, DWA_BIDI, PFN_DwAnalyze)(S1.an1, &S1.src, pos, len, &S1.sink) : 0;
        snprintf(v, vn, "vert:t%lu,rd%d,o%d,b%d,s%lu,r%lu:%08lX:n%d:%lu/%lu/%lu/%lu/%lu/%lu:%08lX|bidi:%08lX:n%d:%08lX",
                 H(a % 8), S1.src.rd, S1.src.vgo, S1.src.bidi, H(S1.src.split), H(r), H(hr), g_sk.n, H(g_sk.first[0]),
                 H(g_sk.first[1]), H(g_sk.first[2]), H(g_sk.first[3]), H(g_sk.first[4]), H(g_sk.first[5]), H(g_sk.h),
                 H(hb), g_sk.nb, H(g_sk.hb));
    } else if (op <= 4) {
        SW_MAT m;
        int ang = (int)(a % 5), side = (int)(b & 1);
        HRESULT hr;
        char ms[96] = "-";
        memset(&m, 0, sizeof(m));
        if (op == 3) hr = VCALL(S1.an1, DWA_ORIENT1, PFN_DwOrient1)(S1.an1, ang, side, &m);
        else if (S1.an2) hr = VCALL(S1.an2, DWA_ORIENT2, PFN_DwOrient2)(S1.an2, ang, side, kDwOrigin[c % 4], kDwOrigin[d % 4], &m);
        else { snprintf(v, vn, "orient2:noan2"); return; }
        if (SUCCEEDED(hr)) mat_str(ms, sizeof(ms), &m, 1000.0);
        snprintf(v, vn, "orient%lu:a%d,s%d,o%lu/%lu:%08lX:%s", H(op - 2), ang, side, H(op == 4 ? c % 4 : 0),
                 H(op == 4 ? d % 4 : 0), H(hr), ms);
    } else if (op == 5) {
        void *f = S1.fmt1;
        if (!f) { snprintf(v, vn, "fmt1:none"); return; }
        HRESULT h1 = VCALL(f, DWT_SETVGO, PFN_SetEnum)(f, (int)(a % 3));
        HRESULT h2 = VCALL(f, DWT_SETOPT, PFN_SetEnum)(f, (int)(b % 3));
        HRESULT h3 = VCALL(f, DWT_SETLLW, PFN_SetEnum)(f, (int)(c % 3));
        snprintf(v, vn, "fmt1:v%lu,o%lu,l%lu:%08lX,%08lX,%08lX:%d,%d,%d", H(a % 3), H(b % 3), H(c % 3), H(h1), H(h2), H(h3),
                 VCALL(f, DWT_GETVGO, PFN_GetEnum)(f), VCALL(f, DWT_GETOPT, PFN_GetEnum)(f),
                 VCALL(f, DWT_GETLLW, PFN_GetEnum)(f));
    } else if (op == 6) {
        void *f = S1.fmt, *lay = NULL;
        const WCHAR *t = kDwText[c % 8];
        HRESULT h1 = VCALL(f, DWT_SETRD, PFN_SetEnum)(f, (int)(a % 5));
        HRESULT h2 = VCALL(f, DWT_SETFD, PFN_SetEnum)(f, (int)(b % 5));
        int rd = VCALL(f, DWT_GETRD, PFN_GetEnum)(f), fd = VCALL(f, DWT_GETFD, PFN_GetEnum)(f);
        HRESULT hl = VCALL(S1.fac, DWF_LAYOUT, PFN_DwMakeLayout)(S1.fac, t, (UINT32)wcslen(t), f, 100.0f, 100.0f, &lay);
        HRESULT h3 = 0, h4 = 0;
        int lrd = -1, lfd = -1;
        if (SUCCEEDED(hl) && lay) {
            /* The layout is an IDWriteTextFormat too: a conflicting change must fail on it. */
            h3 = VCALL(lay, DWT_SETRD, PFN_SetEnum)(lay, (int)(d % 4));
            h4 = VCALL(lay, DWT_SETFD, PFN_SetEnum)(lay, (int)((d >> 2) % 4));
            lrd = VCALL(lay, DWT_GETRD, PFN_GetEnum)(lay);
            lfd = VCALL(lay, DWT_GETFD, PFN_GetEnum)(lay);
        }
        com_rel(lay);
        snprintf(v, vn, "dir:r%lu,f%lu:%08lX,%08lX:%d,%d|layout:t%lu:%08lX|set:r%lu,f%lu:%08lX,%08lX:%d,%d", H(a % 5),
                 H(b % 5), H(h1), H(h2), rd, fd, H(c % 8), H(hl), H(d % 4), H((d >> 2) % 4), H(h3), H(h4), lrd, lfd);
    } else {
        static const WCHAR *const kFam[4] = { L"Arial", L"", L"NoSuchFamily79", L"Segoe UI" };
        static const float kSz[4] = { 12.0f, 0.0f, -1.0f, 100000.0f };
        static const WCHAR *const kLoc[3] = { L"en-us", L"", L"ja-jp" };
        static const int kWt[3] = { 400, 0, 1000 }, kSt[3] = { 5, 0, 10 };
        HRESULT hr, hq = 0;
        void *f = dw_format(kFam[a % 4], kWt[b % 3], kSt[c % 3], kSz[(b >> 2) % 4], kLoc[d % 3], &hr), *f1 = NULL;
        int g[5] = { -1, -1, -1, -1, -1 };
        if (f) {
            hq = com_qi(f, &SW_IID_DWFormat1, &f1);
            if (f1) {
                g[0] = VCALL(f1, DWT_GETVGO, PFN_GetEnum)(f1);
                g[1] = VCALL(f1, DWT_GETOPT, PFN_GetEnum)(f1);
                g[2] = VCALL(f1, DWT_GETLLW, PFN_GetEnum)(f1);
            }
            g[3] = VCALL(f, DWT_GETRD, PFN_GetEnum)(f);
            g[4] = VCALL(f, DWT_GETFD, PFN_GetEnum)(f);
        }
        com_rel(f1);
        com_rel(f);
        snprintf(v, vn, "newfmt:f%lu,w%d,st%d,sz%lu,l%lu:%08lX:qi%08lX:%d,%d,%d,%d,%d", H(a % 4), kWt[b % 3], kSt[c % 3],
                 H((b >> 2) % 4), H(d % 3), H(hr), H(hq), g[0], g[1], g[2], g[3], g[4]);
    }
}

static void fuzz_dw_vert(void)
{
    const uint64_t seed = 0x7901DA7A57EED001ULL;
    HMODULE m = LoadLibraryA("dwrite.dll");
    LOAD(m, DWriteCreateFactory);
    memset(&S1, 0, sizeof(S1));
    S1.src.vtbl = g_src_vtbl;
    S1.sink.vtbl = (const void **)g_sink_vtbl;
    int ok = 0;
    char stage[48] = "noapi";
    if (p_DWriteCreateFactory) {
        void *an = NULL, *f = NULL;
        int st = 1;
        HRESULT hr = p_DWriteCreateFactory(0 /* SHARED */, &SW_IID_DWFactory, &S1.fac);
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S1.fac, DWF_ANALYZER, PFN_DwMakeAnalyzer)(S1.fac, &an); }
        if (SUCCEEDED(hr)) { st++; hr = com_qi(an, &SW_IID_DWAnalyzer1, &S1.an1); }
        if (SUCCEEDED(hr)) { st++; com_qi(an, &SW_IID_DWAnalyzer2, &S1.an2); f = dw_format(L"Arial", 400, 5, 16.0f, L"en-us", &hr); }
        if (SUCCEEDED(hr)) { st++; S1.fmt = f; com_qi(f, &SW_IID_DWFormat1, &S1.fmt1); } /* fmt1 absent: op 5 rows say so */
        com_rel(an);
        ok = SUCCEEDED(hr) && S1.an1 && S1.fmt;
        snprintf(stage, sizeof(stage), "nodw:%d:%08lX", st, H(hr));
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.dw_vert.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(8), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        dw_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    com_clear(&S1.fmt1);
    com_clear(&S1.fmt);
    com_clear(&S1.an2);
    com_clear(&S1.an1);
    com_clear(&S1.fac);
}

/* =========================================================================
 * DOMAIN 2: d2d1 ink, ink style, sprite batch, command list drawing on WARP (200 steps)
 * ========================================================================= */
static const GUID SW_IID_D2DFactory4 = { 0xbd4ec2d2, 0x0662, 0x4bee, { 0xba, 0x8e, 0x6f, 0x29, 0xf0, 0x32, 0xe0, 0x96 } };
static const GUID SW_IID_D2DDC3 = { 0x235a7496, 0x8351, 0x414c, { 0xbc, 0xd4, 0x66, 0x72, 0xab, 0x2d, 0x8e, 0x00 } };
static const GUID SW_IID_DXGIDevice = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };

typedef struct { float x, y, radius; } SW_INKPT;
typedef struct { SW_INKPT p1, p2, p3; } SW_INKSEG;
typedef struct { int nib; SW_MAT tr; } SW_INKPROPS;
typedef struct { float l, t, r, b; } SW_RECTF;
typedef struct { UINT32 l, t, r, b; } SW_RECTU;
typedef struct { float r, g, b, a; } SW_COLF;
typedef struct { UINT32 w, h; } SW_SIZEU;
typedef struct { int fmt, alpha; float dpix, dpiy; int opts; void *cc; } SW_BMPPROPS1;

static HRESULT (WINAPI *p_D2D1CreateFactory)(int, const GUID *, const void *, void **);
static HRESULT (WINAPI *p_D3D11CreateDevice)(void *, int, HMODULE, UINT, const int *, UINT, UINT, void **, int *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Make1)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeDevice)(void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeDC)(void *, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeBrush)(void *, const SW_COLF *, const void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeBitmap)(void *, SW_SIZEU, const void *, UINT32, const SW_BMPPROPS1 *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeInk)(void *, const SW_INKPT *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeInkStyle)(void *, const SW_INKPROPS *, void **);
typedef void (STDMETHODCALLTYPE *PFN_D2DDrawInk)(void *, void *, void *, void *);
typedef void (STDMETHODCALLTYPE *PFN_D2DDrawSprites)(void *, void *, UINT32, UINT32, void *, int, int);
typedef void (STDMETHODCALLTYPE *PFN_SetPtr)(void *, void *);
typedef void (STDMETHODCALLTYPE *PFN_Void)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Hr)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EndDraw)(void *, UINT64 *, UINT64 *);
typedef void (STDMETHODCALLTYPE *PFN_SetMat)(void *, const SW_MAT *);
typedef void (STDMETHODCALLTYPE *PFN_GetMat)(void *, SW_MAT *);
typedef void (STDMETHODCALLTYPE *PFN_SetPt)(void *, const SW_INKPT *);
typedef SW_INKPT *(STDMETHODCALLTYPE *PFN_GetPt)(void *, SW_INKPT *); /* struct return: hidden pointer after this */
typedef HRESULT (STDMETHODCALLTYPE *PFN_InkAdd)(void *, const SW_INKSEG *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_U32)(void *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_InkSet)(void *, UINT32, const SW_INKSEG *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_InkSetEnd)(void *, const SW_INKSEG *);
typedef UINT32 (STDMETHODCALLTYPE *PFN_Count)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_InkGet)(void *, UINT32, SW_INKSEG *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_InkStream)(void *, void *, const SW_MAT *, FLOAT, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_InkBounds)(void *, void *, const SW_MAT *, SW_RECTF *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SpAdd)(void *, UINT32, const SW_RECTF *, const SW_RECTU *, const SW_COLF *,
                                               const SW_MAT *, UINT32, UINT32, UINT32, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SpSet)(void *, UINT32, UINT32, const SW_RECTF *, const SW_RECTU *, const SW_COLF *,
                                               const SW_MAT *, UINT32, UINT32, UINT32, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SpGet)(void *, UINT32, UINT32, SW_RECTF *, SW_RECTU *, SW_COLF *, SW_MAT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_U32Out)(void *, UINT32 *);
typedef int (STDMETHODCALLTYPE *PFN_GetInt)(void *);
typedef void (STDMETHODCALLTYPE *PFN_SetInt)(void *, int);
/* vtable slots: ID2D1Factory(3), ID2D1Device2, ID2D1DeviceContext(2/3), ID2D1Ink, ID2D1InkStyle, ID2D1SpriteBatch */
enum { F_PATHGEOM = 10, F3_DEVICE = 28, DV2_DC = 12, RT_BRUSH = 8, RT_SETAA = 32, RT_GETAA = 33, RT_BEGIN = 48,
       RT_END = 49, DC_BITMAP = 57, DC_CMDLIST = 67, DC_TARGET = 74, DC2_INK = 95, DC2_INKSTYLE = 96, DC2_DRAWINK = 102,
       DC3_SPRITES = 106, DC3_DRAWSPRITES = 107, CL_CLOSE = 5, PG_OPEN = 17, PG_SEGS = 19, PG_FIGS = 20, GS_CLOSE = 9,
       IS_SETTR = 4, IS_GETTR = 5, IS_SETNIB = 6, IS_GETNIB = 7, INK_SETSTART = 4, INK_GETSTART = 5, INK_ADD = 6,
       INK_REMOVE = 7, INK_SET = 8, INK_SETEND = 9, INK_COUNT = 10, INK_GET = 11, INK_STREAM = 12, INK_BOUNDS = 13,
       SP_ADD = 4, SP_SET = 5, SP_GET = 6, SP_COUNT = 7, SP_CLEAR = 8 };

static const SW_MAT kNibMat[5] = { { 1, 0, 0, 1, 0, 0 }, { 2, 0, 0, 0.5f, 0, 0 }, { 0, 1, -1, 0, 0, 0 },
                                   { 0, 0, 0, 0, 0, 0 }, { 1, 0.5f, 0, 1, 3, -2 } };

static struct { void *dev, *dxgi, *fac, *dev2, *dc2, *dc3, *brush, *bmp, *style[2], *ink[2], *batch; } S2;

static void mk_segs(SW_INKSEG *s, int n, uint32_t seed)
{
    uint32_t x = seed * 2654435761u + 77u;
    for (int i = 0; i < n; i++) {
        float *f = &s[i].p1.x;
        for (int j = 0; j < 9; j++) {
            x = x * 1103515245u + 12345u;
            f[j] = (j % 3 == 2) ? (float)((x >> 16) % 5) : (float)((int)((x >> 16) % 129) - 64);
        }
    }
}

static UINT32 ink_n(void *ink) { return VCALL(ink, INK_COUNT, PFN_Count)(ink); }

static uint32_t segs_hash(const SW_INKSEG *s, UINT32 n)
{
    uint32_t h = 2166136261u;
    for (UINT32 i = 0; i < n; i++) {
        const float *f = &s[i].p1.x;
        for (int j = 0; j < 9; j++) { long q = qn(f[j], 100.0); h = fnv_acc(h, &q, sizeof(q)); }
    }
    return h;
}

static void sprites_mk(SW_RECTF *r, SW_RECTU *u, SW_COLF *c, SW_MAT *m, int n, uint32_t s)
{
    for (int i = 0; i < n; i++) {
        float o = (float)((s + (uint32_t)i * 7u) % 32);
        r[i].l = o; r[i].t = o / 2; r[i].r = o + 4; r[i].b = o / 2 + 6;
        u[i].l = (UINT32)i; u[i].t = 0; u[i].r = (UINT32)i + 2; u[i].b = 3;
        c[i].r = 0.25f * (float)(i & 3); c[i].g = 0.5f; c[i].b = 1.0f; c[i].a = 0.75f;
        m[i] = kNibMat[(s + (uint32_t)i) % 5];
    }
}

static void d2d_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    uint32_t si = a & 1, ii = (a >> 1) & 1;
    void *ink = S2.ink[ii], *st = S2.style[si];
    if (op == 0 || op == 1) {
        HRESULT hr = 0;
        if (op == 0) {
            SW_INKPROPS pr;
            pr.nib = (int)(b % 3);
            pr.tr = kNibMat[c % 5];
            com_clear(&S2.style[si]);
            hr = VCALL(S2.dc2, DC2_INKSTYLE, PFN_D2DMakeInkStyle)(S2.dc2, d & 1 ? NULL : &pr, &S2.style[si]);
            st = S2.style[si];
        } else if (st) {
            VCALL(st, IS_SETTR, PFN_SetMat)(st, &kNibMat[c % 5]);
            VCALL(st, IS_SETNIB, PFN_SetInt)(st, (int)(b % 3));
        }
        SW_MAT m;
        char ms[96] = "-";
        int nib = -1;
        if (st) {
            memset(&m, 0, sizeof(m));
            VCALL(st, IS_GETTR, PFN_GetMat)(st, &m);
            mat_str(ms, sizeof(ms), &m, 1000.0);
            nib = VCALL(st, IS_GETNIB, PFN_GetInt)(st);
        }
        snprintf(v, vn, "style%lu:%s:n%lu,m%lu,p%lu:%08lX:nib%d:%s", H(si), op ? "set" : "new", H(b % 3), H(c % 5),
                 H(op ? 1 : !(d & 1)), H(hr), nib, ms);
        return;
    }
    if (op == 2 || op == 3) {
        SW_INKPT p = { (float)((int)(b % 200) - 50), (float)((int)(c % 200) - 50), (float)((int)(d % 9) - 1) }, g;
        HRESULT hr = 0;
        if (op == 2) {
            com_clear(&S2.ink[ii]);
            hr = VCALL(S2.dc2, DC2_INK, PFN_D2DMakeInk)(S2.dc2, &p, &S2.ink[ii]);
            ink = S2.ink[ii];
        } else if (ink) VCALL(ink, INK_SETSTART, PFN_SetPt)(ink, &p);
        if (!ink) { snprintf(v, vn, "ink%lu:%s:%08lX:none", H(ii), op == 2 ? "new" : "start", H(hr)); return; }
        memset(&g, 0, sizeof(g));
        VCALL(ink, INK_GETSTART, PFN_GetPt)(ink, &g);
        snprintf(v, vn, "ink%lu:%s:%08lX:n%lu:%ld,%ld,%ld", H(ii), op == 2 ? "new" : "start", H(hr), H(ink_n(ink)),
                 qn(g.x, 100.0), qn(g.y, 100.0), qn(g.radius, 100.0));
        return;
    }
    if (op <= 8 && !ink) { snprintf(v, vn, "ink%lu:op%lu:none", H(ii), H(op)); return; }
    if (op == 4) {
        SW_INKSEG s[6];
        UINT32 n = b % 6;
        mk_segs(s, 6, c);
        if (ink_n(ink) > 48) VCALL(ink, INK_REMOVE, PFN_U32)(ink, ink_n(ink));
        HRESULT hr = VCALL(ink, INK_ADD, PFN_InkAdd)(ink, n || (d & 1) ? s : NULL, n);
        snprintf(v, vn, "ink%lu:add:%lu,%d:%08lX:n%lu", H(ii), H(n), n || (d & 1), H(hr), H(ink_n(ink)));
    } else if (op == 5) {
        UINT32 n0 = ink_n(ink), n = b % 4 == 3 ? n0 + 1 + c % 3 : b % 4;
        HRESULT hr = VCALL(ink, INK_REMOVE, PFN_U32)(ink, n);
        snprintf(v, vn, "ink%lu:rm:%lu/%lu:%08lX:n%lu", H(ii), H(n), H(n0), H(hr), H(ink_n(ink)));
    } else if (op == 6) {
        SW_INKSEG s[4], g[4];
        UINT32 n0 = ink_n(ink), st0 = b % (n0 + 2), n = 1 + c % 3, gs = d % (n0 + 2), gn = 1 + (d >> 4) % 3;
        mk_segs(s, 4, a ^ c);
        memset(g, 0, sizeof(g));
        HRESULT h1 = VCALL(ink, INK_SET, PFN_InkSet)(ink, st0, s, n);
        HRESULT h2 = VCALL(ink, INK_GET, PFN_InkGet)(ink, gs, g, gn);
        snprintf(v, vn, "ink%lu:setget:%lu+%lu/%lu:%08lX|%lu+%lu:%08lX:%08lX:n%lu", H(ii), H(st0), H(n), H(n0), H(h1),
                 H(gs), H(gn), H(h2), H(SUCCEEDED(h2) ? segs_hash(g, gn) : 0), H(ink_n(ink)));
    } else if (op == 7) {
        SW_INKSEG s;
        UINT32 n0 = ink_n(ink);
        mk_segs(&s, 1, b);
        if (c % 3 == 0 && n0) VCALL(ink, INK_REMOVE, PFN_U32)(ink, n0); /* set-at-end on empty ink */
        UINT32 n1 = ink_n(ink);
        HRESULT hr = VCALL(ink, INK_SETEND, PFN_InkSetEnd)(ink, &s);
        snprintf(v, vn, "ink%lu:setend:%lu->%lu:%08lX:n%lu", H(ii), H(n0), H(n1), H(hr), H(ink_n(ink)));
    } else if (op == 8) {
        static const SW_MAT kScale2 = { 2, 0, 0, 2, 0, 0 };
        SW_RECTF r = { 0, 0, 0, 0 };
        void *sty = b & 1 ? st : NULL, *pg = NULL, *sink = NULL;
        const SW_MAT *wt = b & 2 ? &kScale2 : NULL;
        HRESULT h1 = VCALL(ink, INK_BOUNDS, PFN_InkBounds)(ink, sty, wt, &r), h2 = E_FAIL, h3 = E_FAIL;
        UINT32 segs = 0, figs = 0;
        if (SUCCEEDED(VCALL(S2.fac, F_PATHGEOM, PFN_Make1)(S2.fac, &pg)) && pg &&
            SUCCEEDED(VCALL(pg, PG_OPEN, PFN_Make1)(pg, &sink)) && sink) {
            h2 = VCALL(ink, INK_STREAM, PFN_InkStream)(ink, sty, wt, 0.25f, sink);
            h3 = VCALL(sink, GS_CLOSE, PFN_Hr)(sink);
            if (SUCCEEDED(h3)) {
                VCALL(pg, PG_SEGS, PFN_U32Out)(pg, &segs);
                VCALL(pg, PG_FIGS, PFN_U32Out)(pg, &figs);
            }
        }
        com_rel(sink);
        com_rel(pg);
        snprintf(v, vn, "ink%lu:bounds:s%d,w%d:%08lX:%ld,%ld,%ld,%ld|stream:%08lX,%08lX:f%lu,s%lu:n%lu", H(ii), sty != NULL,
                 wt != NULL, H(h1), qn(r.l, 10.0), qn(r.t, 10.0), qn(r.r, 10.0), qn(r.b, 10.0), H(h2), H(h3), H(figs),
                 H(segs), H(ink_n(ink)));
    } else if (op <= 11) {
        HRESULT hr = 0;
        if (!S2.batch) hr = VCALL(S2.dc3, DC3_SPRITES, PFN_Make1)(S2.dc3, &S2.batch);
        if (!S2.batch) { snprintf(v, vn, "sprites:new:%08lX", H(hr)); return; }
        void *sb = S2.batch;
        SW_RECTF r[4];
        SW_RECTU u[4];
        SW_COLF col[4];
        SW_MAT m[4];
        UINT32 n0 = VCALL(sb, SP_COUNT, PFN_Count)(sb);
        sprites_mk(r, u, col, m, 4, c);
        if (op == 9) {
            uint32_t var = b % 6, n = var == 0 ? 1 + c % 4 : var == 1 ? 1 : var == 2 ? 3 : var == 3 ? 0 : var == 4 ? 2 : 3;
            if (n0 > 64) VCALL(sb, SP_CLEAR, PFN_Void)(sb);
            if (var == 1) hr = VCALL(sb, SP_ADD, PFN_SpAdd)(sb, n, NULL, u, col, m, 0, sizeof(SW_RECTU), sizeof(SW_COLF), sizeof(SW_MAT));
            else if (var == 2) hr = VCALL(sb, SP_ADD, PFN_SpAdd)(sb, n, r, NULL, NULL, NULL, 0, 0, 0, 0);
            else if (var == 4) hr = VCALL(sb, SP_ADD, PFN_SpAdd)(sb, n, r, u, col, m, sizeof(SW_RECTF), sizeof(SW_RECTU),
                                                             sizeof(SW_COLF), sizeof(SW_MAT));
            else if (var == 5) hr = VCALL(sb, SP_ADD, PFN_SpAdd)(sb, n, r, NULL, col, NULL, sizeof(SW_RECTF), 0, 0, 0);
            else hr = VCALL(sb, SP_ADD, PFN_SpAdd)(sb, n, r, NULL, NULL, NULL, sizeof(SW_RECTF), 0, 0, 0);
            snprintf(v, vn, "sprites:add:v%lu,n%lu:%08lX:%lu->%lu", H(var), H(n), H(hr), H(n0 > 64 ? 0 : n0),
                     H(VCALL(sb, SP_COUNT, PFN_Count)(sb)));
        } else if (op == 10) {
            SW_RECTF gr[3];
            SW_RECTU gu[3];
            SW_COLF gc[3];
            SW_MAT gm[3];
            UINT32 st0 = b % (n0 + 3), n = 1 + c % 3, gs = d % (n0 + 2), gn = 1 + (d >> 4) % 3;
            memset(gr, 0, sizeof(gr)); memset(gu, 0, sizeof(gu)); memset(gc, 0, sizeof(gc)); memset(gm, 0, sizeof(gm));
            HRESULT h1 = VCALL(sb, SP_SET, PFN_SpSet)(sb, st0, n, r, b & 8 ? u : NULL, col, NULL, sizeof(SW_RECTF),
                                                     sizeof(SW_RECTU), sizeof(SW_COLF), 0);
            HRESULT h2 = VCALL(sb, SP_GET, PFN_SpGet)(sb, gs, gn, gr, d & 0x100 ? NULL : gu, gc, gm);
            uint32_t h = 2166136261u;
            if (SUCCEEDED(h2)) {
                for (UINT32 i = 0; i < gn; i++) {
                    long q[14] = { qn(gr[i].l, 10.0), qn(gr[i].t, 10.0), qn(gr[i].r, 10.0), qn(gr[i].b, 10.0),
                                   (long)gu[i].l, (long)gu[i].r, qn(gc[i].r, 100.0), qn(gc[i].a, 100.0),
                                   qn(gm[i].m11, 100.0), qn(gm[i].m12, 100.0), qn(gm[i].m21, 100.0), qn(gm[i].m22, 100.0),
                                   qn(gm[i].dx, 100.0), qn(gm[i].dy, 100.0) };
                    h = fnv_acc(h, q, sizeof(q));
                }
            }
            snprintf(v, vn, "sprites:set:%lu+%lu/%lu,u%d:%08lX|get:%lu+%lu,u%d:%08lX:%08lX", H(st0), H(n), H(n0),
                     (b & 8) != 0, H(h1), H(gs), H(gn), !(d & 0x100), H(h2), H(SUCCEEDED(h2) ? h : 0));
        } else {
            if (b % 3 == 0) VCALL(sb, SP_CLEAR, PFN_Void)(sb);
            snprintf(v, vn, "sprites:%s:%lu->%lu", b % 3 == 0 ? "clear" : "count", H(n0), H(VCALL(sb, SP_COUNT, PFN_Count)(sb)));
        }
    } else {
        void *cl = NULL;
        int aa = (int)(a & 1) ? 1 /* ALIASED */ : 0 /* PER_PRIMITIVE */, gaa = -1, di = 0, ds = 0;
        UINT32 spn = S2.batch ? VCALL(S2.batch, SP_COUNT, PFN_Count)(S2.batch) : 0, dn = 0;
        HRESULT h0 = VCALL(S2.dc2, DC_CMDLIST, PFN_Make1)(S2.dc2, &cl), h1 = E_FAIL, h2 = E_FAIL;
        if (cl) {
            VCALL(S2.dc2, DC_TARGET, PFN_SetPtr)(S2.dc2, cl);
            VCALL(S2.dc2, RT_BEGIN, PFN_Void)(S2.dc2);
            VCALL(S2.dc2, RT_SETAA, PFN_SetInt)(S2.dc2, aa);
            gaa = VCALL(S2.dc2, RT_GETAA, PFN_GetInt)(S2.dc2);
            if ((b & 1) && S2.ink[c & 1]) {
                di = 1;
                VCALL(S2.dc3, DC2_DRAWINK, PFN_D2DDrawInk)(S2.dc3, S2.ink[c & 1], S2.brush, (b & 4) ? S2.style[0] : NULL);
            }
            if ((b & 2) && S2.batch) {
                ds = 1;
                dn = d % 3 == 0 ? spn : d % 3 == 1 ? spn + 1 : (spn ? 1 : 0);
                VCALL(S2.dc3, DC3_DRAWSPRITES, PFN_D2DDrawSprites)(S2.dc3, S2.batch, 0, dn, S2.bmp, (int)((d >> 2) & 1),
                                                                   (int)((d >> 3) & 1));
            }
            h1 = VCALL(S2.dc2, RT_END, PFN_EndDraw)(S2.dc2, NULL, NULL);
            VCALL(S2.dc2, DC_TARGET, PFN_SetPtr)(S2.dc2, NULL);
            h2 = VCALL(cl, CL_CLOSE, PFN_Hr)(cl);
        }
        com_rel(cl);
        snprintf(v, vn, "draw:aa%d,ink%d,sp%d(%lu/%lu):%08lX:end%08lX:close%08lX:aa%d", aa, di, ds, H(dn), H(spn), H(h0),
                 H(h1), H(h2), gaa);
    }
}

static void fuzz_d2d_ink_sp(void)
{
    const uint64_t seed = 0x7902D2D1A4C5B001ULL;
    HMODULE md = LoadLibraryA("d2d1.dll"), m3 = LoadLibraryA("d3d11.dll");
    char stage[48];
    LOAD(md, D2D1CreateFactory);
    LOAD(m3, D3D11CreateDevice);
    memset(&S2, 0, sizeof(S2));
    snprintf(stage, sizeof(stage), "noapi:%d%d", p_D2D1CreateFactory != NULL, p_D3D11CreateDevice != NULL);
    int ok = 0;
    if (p_D2D1CreateFactory && p_D3D11CreateDevice) {
        static const BYTE kPx[8 * 8 * 4] = { 0x10, 0x20, 0x30, 0xFF };
        SW_COLF bc = { 0.2f, 0.4f, 0.6f, 1.0f };
        SW_SIZEU sz = { 8, 8 };
        SW_BMPPROPS1 bp = { 87 /* B8G8R8A8_UNORM */, 1 /* PREMULTIPLIED */, 96.0f, 96.0f, 0, NULL };
        HRESULT hr = p_D3D11CreateDevice(NULL, 5 /* WARP */, NULL, 0x20 /* BGRA_SUPPORT */, NULL, 0, 7, &S2.dev, NULL, NULL);
        int st = 1;
        if (SUCCEEDED(hr)) { st++; hr = com_qi(S2.dev, &SW_IID_DXGIDevice, &S2.dxgi); }
        if (SUCCEEDED(hr)) { st++; hr = p_D2D1CreateFactory(0 /* SINGLE_THREADED */, &SW_IID_D2DFactory4, NULL, &S2.fac); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S2.fac, F3_DEVICE, PFN_D2DMakeDevice)(S2.fac, S2.dxgi, &S2.dev2); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S2.dev2, DV2_DC, PFN_D2DMakeDC)(S2.dev2, 0, &S2.dc2); }
        if (SUCCEEDED(hr)) { st++; hr = com_qi(S2.dc2, &SW_IID_D2DDC3, &S2.dc3); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S2.dc2, RT_BRUSH, PFN_D2DMakeBrush)(S2.dc2, &bc, NULL, &S2.brush); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S2.dc2, DC_BITMAP, PFN_D2DMakeBitmap)(S2.dc2, sz, kPx, 32, &bp, &S2.bmp); }
        ok = SUCCEEDED(hr) && S2.bmp;
        snprintf(stage, sizeof(stage), "nodev:%d:%08lX", st, H(hr));
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.d2d_ink_sp.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(13), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        d2d_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    com_clear(&S2.batch);
    for (int i = 0; i < 2; i++) { com_clear(&S2.ink[i]); com_clear(&S2.style[i]); }
    com_clear(&S2.bmp);
    com_clear(&S2.brush);
    com_clear(&S2.dc3);
    com_clear(&S2.dc2);
    com_clear(&S2.dev2);
    com_clear(&S2.fac);
    com_clear(&S2.dxgi);
    com_clear(&S2.dev);
}

/* =========================================================================
 * DOMAIN 3: gdiplus matrices, paths, regions, pens and brushes (200 steps)
 * ========================================================================= */
typedef struct { float X, Y; } SW_PTF;
typedef struct { float X, Y, W, H; } SW_RF;
typedef struct { UINT32 ver; void *cb; BOOL nothread, nocodecs; } SW_GPIN;

static int (WINAPI *p_GdiplusStartup)(ULONG_PTR *, const SW_GPIN *, void *);
static void (WINAPI *p_GdiplusShutdown)(ULONG_PTR);
static int (WINAPI *p_GdipCreateMatrix2)(float, float, float, float, float, float, void **);
static int (WINAPI *p_GdipDeleteMatrix)(void *);
static int (WINAPI *p_GdipGetMatrixElements)(const void *, float *);
static int (WINAPI *p_GdipMultiplyMatrix)(void *, void *, int);
static int (WINAPI *p_GdipInvertMatrix)(void *);
static int (WINAPI *p_GdipIsMatrixInvertible)(const void *, BOOL *);
static int (WINAPI *p_GdipTransformMatrixPoints)(void *, SW_PTF *, int);
static int (WINAPI *p_GdipTranslateMatrix)(void *, float, float, int);
static int (WINAPI *p_GdipScaleMatrix)(void *, float, float, int);
static int (WINAPI *p_GdipRotateMatrix)(void *, float, int);
static int (WINAPI *p_GdipCreatePath)(int, void **);
static int (WINAPI *p_GdipDeletePath)(void *);
static int (WINAPI *p_GdipResetPath)(void *);
static int (WINAPI *p_GdipClonePath)(void *, void **);
static int (WINAPI *p_GdipAddPathLine)(void *, float, float, float, float);
static int (WINAPI *p_GdipAddPathArc)(void *, float, float, float, float, float, float);
static int (WINAPI *p_GdipAddPathBezier)(void *, float, float, float, float, float, float, float, float);
static int (WINAPI *p_GdipClosePathFigure)(void *);
static int (WINAPI *p_GdipStartPathFigure)(void *);
static int (WINAPI *p_GdipGetPointCount)(void *, int *);
static int (WINAPI *p_GdipFlattenPath)(void *, void *, float);
static int (WINAPI *p_GdipWidenPath)(void *, void *, void *, float);
static int (WINAPI *p_GdipIsVisiblePathPoint)(void *, float, float, void *, BOOL *);
static int (WINAPI *p_GdipGetPathWorldBounds)(void *, SW_RF *, const void *, const void *);
static int (WINAPI *p_GdipCreateRegion)(void **);
static int (WINAPI *p_GdipDeleteRegion)(void *);
static int (WINAPI *p_GdipSetInfinite)(void *);
static int (WINAPI *p_GdipSetEmpty)(void *);
static int (WINAPI *p_GdipCombineRegionRect)(void *, const SW_RF *, int);
static int (WINAPI *p_GdipCombineRegionPath)(void *, void *, int);
static int (WINAPI *p_GdipIsEmptyRegion)(void *, void *, BOOL *);
static int (WINAPI *p_GdipIsEqualRegion)(void *, void *, void *, BOOL *);
static int (WINAPI *p_GdipIsVisibleRegionPoint)(void *, float, float, void *, BOOL *);
static int (WINAPI *p_GdipGetRegionBounds)(void *, void *, SW_RF *);
static int (WINAPI *p_GdipCreatePen1)(DWORD, float, int, void **);
static int (WINAPI *p_GdipDeletePen)(void *);
static int (WINAPI *p_GdipSetPenWidth)(void *, float);
static int (WINAPI *p_GdipGetPenWidth)(void *, float *);
static int (WINAPI *p_GdipCreateSolidFill)(DWORD, void **);
static int (WINAPI *p_GdipSetSolidFillColor)(void *, DWORD);
static int (WINAPI *p_GdipGetSolidFillColor)(void *, DWORD *);
static int (WINAPI *p_GdipDeleteBrush)(void *);
static int (WINAPI *p_GdipCreateBitmapFromScan0)(int, int, int, int, BYTE *, void **);
static int (WINAPI *p_GdipGetImageGraphicsContext)(void *, void **);
static int (WINAPI *p_GdipDeleteGraphics)(void *);
static int (WINAPI *p_GdipDisposeImage)(void *);

static const float kGpVal[8] = { 1.0f, 0.0f, 2.0f, -1.0f, 0.5f, 3.0f, -2.5f, 10.0f };
static const SW_RF kGpRect[6] = { { 0, 0, 10, 10 }, { 5, 5, 10, 10 }, { -5, -5, 30, 4 }, { 2, 2, 0, 0 },
                                  { 100, 100, 1, 1 }, { 0, 0, -4, 6 } };

static struct { ULONG_PTR tok; void *mx[2], *path[2], *rg[2], *pen, *brush, *bmp, *gr; } S3;

static int mx_str(char *o, size_t n, void *mx)
{
    float e[6] = { 0, 0, 0, 0, 0, 0 };
    int s = p_GdipGetMatrixElements(mx, e);
    return snprintf(o, n, "%d:%ld,%ld,%ld,%ld,%ld,%ld", s, qn(e[0], 1000.0), qn(e[1], 1000.0), qn(e[2], 1000.0),
                    qn(e[3], 1000.0), qn(e[4], 1000.0), qn(e[5], 1000.0));
}

static int path_n(void *p)
{
    int n = -1;
    p_GdipGetPointCount(p, &n);
    return n;
}

static int rf_str(char *o, size_t n, const SW_RF *r)
{
    return snprintf(o, n, "%ld,%ld,%ld,%ld", qn(r->X, 100.0), qn(r->Y, 100.0), qn(r->W, 100.0), qn(r->H, 100.0));
}

static void gp_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    uint32_t i = a & 1, j = (a >> 1) & 1;
    void *mx = S3.mx[i], *p = S3.path[j], *rg = S3.rg[i];
    char ms[128] = "-", bs[64] = "-";
    int s = 0;
    if (op == 0) {
        void *nm = NULL;
        s = p_GdipCreateMatrix2(kGpVal[b % 8], kGpVal[(b >> 3) % 8], kGpVal[c % 8], kGpVal[(c >> 3) % 8], kGpVal[d % 8],
                                kGpVal[(d >> 3) % 8], &nm);
        if (nm) { p_GdipDeleteMatrix(S3.mx[i]); S3.mx[i] = nm; mx_str(ms, sizeof(ms), nm); }
        snprintf(v, vn, "mx%lu:new:%d:%s", H(i), s, ms);
    } else if (op == 1) {
        s = p_GdipMultiplyMatrix(mx, S3.mx[i ^ 1], (int)(b % 3));
        mx_str(ms, sizeof(ms), mx);
        snprintf(v, vn, "mx%lu:mul:o%lu:%d:%s", H(i), H(b % 3), s, ms);
    } else if (op == 2) {
        BOOL inv = -1;
        int s1 = p_GdipIsMatrixInvertible(mx, &inv);
        s = p_GdipInvertMatrix(mx);
        mx_str(ms, sizeof(ms), mx);
        snprintf(v, vn, "mx%lu:inv:%d,%d:%d:%s", H(i), s1, inv, s, ms);
    } else if (op == 3) {
        SW_PTF pt[3] = { { kGpVal[b % 8], kGpVal[(b >> 3) % 8] }, { (float)(c % 50), -(float)(c % 7) }, { 0.25f, 4.0f } };
        int n = (int)(d % 5) - 1; /* -1 and 0 are invalid counts */
        s = p_GdipTransformMatrixPoints(mx, pt, n);
        snprintf(v, vn, "mx%lu:pts:n%d:%d:%ld,%ld,%ld,%ld,%ld,%ld", H(i), n, s, qn(pt[0].X, 1000.0), qn(pt[0].Y, 1000.0),
                 qn(pt[1].X, 1000.0), qn(pt[1].Y, 1000.0), qn(pt[2].X, 1000.0), qn(pt[2].Y, 1000.0));
    } else if (op == 4) {
        uint32_t k = b % 3;
        int ord = (int)(c % 3);
        s = k == 0 ? p_GdipTranslateMatrix(mx, kGpVal[d % 8], kGpVal[(d >> 3) % 8], ord)
          : k == 1 ? p_GdipScaleMatrix(mx, kGpVal[d % 8], kGpVal[(d >> 3) % 8], ord)
                   : p_GdipRotateMatrix(mx, (float)((d % 8) * 45), ord);
        mx_str(ms, sizeof(ms), mx);
        snprintf(v, vn, "mx%lu:%s:o%d:%d:%s", H(i), k == 0 ? "tr" : k == 1 ? "sc" : "rot", ord, s, ms);
    } else if (op <= 8) {
        if (path_n(p) > 300) p_GdipResetPath(p);
        float x = (float)(b % 40), y = (float)(c % 40), w = (float)((int)(d % 24) - 4), hh = (float)((int)((d >> 5) % 24) - 4);
        if (op == 5) s = p_GdipAddPathLine(p, x, y, x + w, y + hh);
        else if (op == 6) s = p_GdipAddPathArc(p, x, y, w, hh, (float)((b >> 6) % 8 * 45), (float)((int)((c >> 6) % 9) * 90 - 360));
        else if (op == 7) s = p_GdipAddPathBezier(p, x, y, x + w, y, x, y + hh, x + w, y + hh);
        else s = (b & 1) ? p_GdipClosePathFigure(p) : p_GdipStartPathFigure(p);
        snprintf(v, vn, "path%lu:%s:%d:n%d", H(j), op == 5 ? "line" : op == 6 ? "arc" : op == 7 ? "bez" : (b & 1) ? "close" : "start",
                 s, path_n(p));
    } else if (op == 9 || op == 10) {
        static const float kFlat[4] = { 0.25f, 1.0f, 0.0f, -1.0f };
        void *tmp = NULL;
        SW_RF r = { 0, 0, 0, 0 };
        int sb, sc = p_GdipClonePath(p, &tmp);
        /* Work on a clone so flattening/widening never compounds across steps. */
        if (tmp) {
            s = op == 9 ? p_GdipFlattenPath(tmp, b & 1 ? mx : NULL, kFlat[d % 4])
                        : p_GdipWidenPath(tmp, b & 1 ? S3.pen : NULL, b & 2 ? mx : NULL, kFlat[d % 4]);
            sb = p_GdipGetPathWorldBounds(tmp, &r, NULL, NULL);
            rf_str(bs, sizeof(bs), &r);
            snprintf(v, vn, "path%lu:%s:m%lu,f%lu:%d:n%d->%d:%d:%s", H(j), op == 9 ? "flat" : "widen", H(b & 3), H(d % 4), s,
                     path_n(p), path_n(tmp), sb, bs);
            p_GdipDeletePath(tmp);
        } else snprintf(v, vn, "path%lu:clone:%d", H(j), sc);
    } else if (op == 11) {
        BOOL in = -1;
        SW_RF r = { 0, 0, 0, 0 };
        s = p_GdipIsVisiblePathPoint(p, (float)(b % 40), (float)(c % 40), d & 1 ? S3.gr : NULL, &in);
        int sb = p_GdipGetPathWorldBounds(p, &r, d & 2 ? mx : NULL, NULL);
        rf_str(bs, sizeof(bs), &r);
        snprintf(v, vn, "path%lu:vis:%lu,%lu,g%lu:%d,%d:n%d:%d:%s", H(j), H(b % 40), H(c % 40), H(d & 1), s, in, path_n(p), sb, bs);
    } else if (op == 12) {
        BOOL e = -1;
        SW_RF r = { 0, 0, 0, 0 };
        uint32_t k = b % 8;
        if (k == 6) s = p_GdipSetInfinite(rg);
        else if (k == 7) s = p_GdipSetEmpty(rg);
        else s = p_GdipCombineRegionRect(rg, &kGpRect[c % 6], (int)(d % 7));
        int s2 = p_GdipIsEmptyRegion(rg, d & 8 ? NULL : S3.gr, &e);
        int s3 = p_GdipGetRegionBounds(rg, S3.gr, &r);
        rf_str(bs, sizeof(bs), &r);
        snprintf(v, vn, "rg%lu:%s:r%lu,m%lu:%d|empty:%d,%d|bounds:%d:%s", H(i), k == 6 ? "inf" : k == 7 ? "empty" : "rect",
                 H(c % 6), H(d % 7), s, s2, e, s3, bs);
    } else if (op == 13) {
        BOOL eq = -1, vis = -1;
        s = p_GdipCombineRegionPath(rg, p, (int)(d % 7));
        int s2 = p_GdipIsEqualRegion(rg, S3.rg[i ^ 1], b & 1 ? NULL : S3.gr, &eq);
        int s3 = p_GdipIsVisibleRegionPoint(rg, (float)(c % 40), (float)((c >> 6) % 40), b & 2 ? NULL : S3.gr, &vis);
        snprintf(v, vn, "rg%lu:path%lu:m%lu:%d|eq:%d,%d|vis:%lu,%lu:%d,%d", H(i), H(j), H(d % 7), s, s2, eq, H(c % 40),
                 H((c >> 6) % 40), s3, vis);
    } else {
        static const float kW[4] = { 1.0f, 0.0f, -3.0f, 7.5f };
        float w = -9;
        DWORD col = 0;
        int s1 = p_GdipSetPenWidth(S3.pen, kW[b % 4]), s2 = p_GdipGetPenWidth(S3.pen, &w);
        int s3 = p_GdipSetSolidFillColor(S3.brush, 0xFF000000u | (c * 2654435761u >> 8)), s4 = p_GdipGetSolidFillColor(S3.brush, &col);
        snprintf(v, vn, "pen:%lu:%d,%d:%ld|brush:%d,%d:%08lX", H(b % 4), s1, s2, qn(w, 100.0), s3, s4, H(col));
    }
}

static void fuzz_gdip_path(void)
{
    const uint64_t seed = 0x7903D1B9A7F00001ULL;
    HMODULE m = LoadLibraryA("gdiplus.dll");
    LOAD(m, GdiplusStartup); LOAD(m, GdiplusShutdown); LOAD(m, GdipCreateMatrix2); LOAD(m, GdipDeleteMatrix);
    LOAD(m, GdipGetMatrixElements); LOAD(m, GdipMultiplyMatrix); LOAD(m, GdipInvertMatrix); LOAD(m, GdipIsMatrixInvertible);
    LOAD(m, GdipTransformMatrixPoints); LOAD(m, GdipTranslateMatrix); LOAD(m, GdipScaleMatrix); LOAD(m, GdipRotateMatrix);
    LOAD(m, GdipCreatePath); LOAD(m, GdipDeletePath); LOAD(m, GdipResetPath); LOAD(m, GdipClonePath); LOAD(m, GdipAddPathLine); LOAD(m, GdipAddPathArc);
    LOAD(m, GdipAddPathBezier); LOAD(m, GdipClosePathFigure); LOAD(m, GdipStartPathFigure); LOAD(m, GdipGetPointCount);
    LOAD(m, GdipFlattenPath); LOAD(m, GdipWidenPath); LOAD(m, GdipIsVisiblePathPoint); LOAD(m, GdipGetPathWorldBounds);
    LOAD(m, GdipCreateRegion); LOAD(m, GdipDeleteRegion); LOAD(m, GdipSetInfinite); LOAD(m, GdipSetEmpty);
    LOAD(m, GdipCombineRegionRect); LOAD(m, GdipCombineRegionPath); LOAD(m, GdipIsEmptyRegion); LOAD(m, GdipIsEqualRegion);
    LOAD(m, GdipIsVisibleRegionPoint); LOAD(m, GdipGetRegionBounds); LOAD(m, GdipCreatePen1); LOAD(m, GdipDeletePen);
    LOAD(m, GdipSetPenWidth); LOAD(m, GdipGetPenWidth); LOAD(m, GdipCreateSolidFill); LOAD(m, GdipSetSolidFillColor);
    LOAD(m, GdipGetSolidFillColor); LOAD(m, GdipDeleteBrush); LOAD(m, GdipCreateBitmapFromScan0);
    LOAD(m, GdipGetImageGraphicsContext); LOAD(m, GdipDeleteGraphics); LOAD(m, GdipDisposeImage);
    int ok = p_GdiplusStartup && p_GdiplusShutdown && p_GdipCreateMatrix2 && p_GdipDeleteMatrix && p_GdipGetMatrixElements &&
             p_GdipMultiplyMatrix && p_GdipInvertMatrix && p_GdipIsMatrixInvertible && p_GdipTransformMatrixPoints &&
             p_GdipTranslateMatrix && p_GdipScaleMatrix && p_GdipRotateMatrix && p_GdipCreatePath && p_GdipDeletePath &&
             p_GdipResetPath && p_GdipClonePath && p_GdipAddPathLine && p_GdipAddPathArc && p_GdipAddPathBezier && p_GdipClosePathFigure &&
             p_GdipStartPathFigure && p_GdipGetPointCount && p_GdipFlattenPath && p_GdipWidenPath &&
             p_GdipIsVisiblePathPoint && p_GdipGetPathWorldBounds && p_GdipCreateRegion && p_GdipDeleteRegion &&
             p_GdipSetInfinite && p_GdipSetEmpty && p_GdipCombineRegionRect && p_GdipCombineRegionPath &&
             p_GdipIsEmptyRegion && p_GdipIsEqualRegion && p_GdipIsVisibleRegionPoint && p_GdipGetRegionBounds &&
             p_GdipCreatePen1 && p_GdipDeletePen && p_GdipSetPenWidth && p_GdipGetPenWidth && p_GdipCreateSolidFill &&
             p_GdipSetSolidFillColor && p_GdipGetSolidFillColor && p_GdipDeleteBrush && p_GdipCreateBitmapFromScan0 &&
             p_GdipGetImageGraphicsContext && p_GdipDeleteGraphics && p_GdipDisposeImage;
    memset(&S3, 0, sizeof(S3));
    if (ok) {
        SW_GPIN in = { 1, NULL, FALSE, TRUE };
        ok = p_GdiplusStartup(&S3.tok, &in, NULL) == 0;
    }
    if (ok) {
        for (int i = 0; i < 2; i++) {
            p_GdipCreateMatrix2(1, 0, 0, 1, (float)i, 0, &S3.mx[i]);
            p_GdipCreatePath(i, &S3.path[i]);
            p_GdipCreateRegion(&S3.rg[i]);
        }
        p_GdipCreatePen1(0xFF102030u, 2.0f, 0 /* UnitWorld */, &S3.pen);
        p_GdipCreateSolidFill(0xFF405060u, &S3.brush);
        p_GdipCreateBitmapFromScan0(32, 32, 0, 0x26200A /* 32bppARGB */, NULL, &S3.bmp);
        if (S3.bmp) p_GdipGetImageGraphicsContext(S3.bmp, &S3.gr);
        ok = S3.mx[0] && S3.mx[1] && S3.path[0] && S3.path[1] && S3.rg[0] && S3.rg[1] && S3.pen && S3.brush && S3.gr;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.gdip_path.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(15), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        gp_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S3.tok) {
        for (int i = 0; i < 2; i++) {
            if (S3.mx[i]) p_GdipDeleteMatrix(S3.mx[i]);
            if (S3.path[i]) p_GdipDeletePath(S3.path[i]);
            if (S3.rg[i]) p_GdipDeleteRegion(S3.rg[i]);
        }
        if (S3.pen) p_GdipDeletePen(S3.pen);
        if (S3.brush) p_GdipDeleteBrush(S3.brush);
        if (S3.gr) p_GdipDeleteGraphics(S3.gr);
        if (S3.bmp) p_GdipDisposeImage(S3.bmp);
        p_GdiplusShutdown(S3.tok);
    }
}

/* =========================================================================
 * DOMAIN 4: comctl32 v6 ListView groups (200 steps)
 * ========================================================================= */
typedef BOOL (WINAPI *PFN_InitCCEx)(const INITCOMMONCONTROLSEX *);
static HWND (WINAPI *p_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
static BOOL (WINAPI *p_DestroyWindow)(HWND);
static LRESULT (WINAPI *p_SendMessageW)(HWND, UINT, WPARAM, LPARAM);

static const char kCc6Manifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<dependency><dependentAssembly><assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
    "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>"
    "</dependentAssembly></dependency>\r\n</assembly>\r\n";

static const int kLvId[8] = { 1, 2, 3, 7, 100, 0, -1, -2 };
static const WCHAR *const kLvHdr[4] = { L"Alpha", L"", L"Gamma group header text", L"\x00DC" L"ber" };
/* LVGS_FOCUSED/SUBSETLINKFOCUSED depend on focus: masked from every logged state. */
#define LV_STMASK (~(UINT)0x90)

static struct { HWND lv; HANDLE ctx; ULONG_PTR cookie; int act; WCHAR man[MAX_PATH]; } S4;

#define SM(m, w, l) p_SendMessageW(S4.lv, (m), (WPARAM)(w), (LPARAM)(l))

static void lv_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    LVGROUP g;
    WCHAR buf[64];
    int id = kLvId[a % 8];
    UINT cb = (b & 0xC0) == 0xC0 ? (UINT)(offsetof(LVGROUP, uAlign) + sizeof(UINT)) /* V5 size */
            : (b & 0xC0) == 0x80 && op != 2 ? 0 : (UINT)sizeof(LVGROUP);
    memset(&g, 0, sizeof(g));
    g.cbSize = cb;
    if (op == 0) {
        long r = (long)SM(LVM_ENABLEGROUPVIEW, b & 1, 0);
        snprintf(v, vn, "enable:%lu:%ld:%ld", H(b & 1), r, (long)SM(LVM_ISGROUPVIEWENABLED, 0, 0));
    } else if (op == 1) {
        if ((long)SM(LVM_GETGROUPCOUNT, 0, 0) >= 12) SM(LVM_REMOVEALLGROUPS, 0, 0);
        g.mask = LVGF_HEADER | LVGF_GROUPID | ((c & 1) ? LVGF_STATE : 0) | ((c & 2) ? LVGF_ALIGN : 0);
        g.pszHeader = (LPWSTR)kLvHdr[b % 4];
        g.iGroupId = id;
        g.stateMask = LVGS_COLLAPSIBLE | LVGS_COLLAPSED | LVGS_HIDDEN;
        g.state = (UINT)((d % 4) == 0 ? 0 : (d % 4) == 1 ? LVGS_COLLAPSIBLE : (d % 4) == 2 ? (LVGS_COLLAPSIBLE | LVGS_COLLAPSED)
                                                                                       : LVGS_HIDDEN);
        g.uAlign = (c & 4) ? LVGA_HEADER_CENTER : LVGA_HEADER_LEFT;
        int at = (int)((d >> 3) % 6) - 1;
        long r = (long)SM(LVM_INSERTGROUP, at, &g);
        snprintf(v, vn, "insgrp:id%d,at%d,cb%lu,m%lX:%ld:cnt%ld", id, at, H(cb), H(g.mask), r, (long)SM(LVM_GETGROUPCOUNT, 0, 0));
    } else if (op == 2 || op == 11) {
        buf[0] = 0;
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
        g.mask = ((b & 1) ? LVGF_HEADER : 0) | LVGF_STATE | ((b & 2) ? LVGF_ALIGN : 0) | ((b & 4) ? LVGF_GROUPID : 0);
        g.pszHeader = (LPWSTR)kLvHdr[c % 4];
        g.stateMask = LVGS_COLLAPSIBLE | LVGS_COLLAPSED | LVGS_NOHEADER;
        g.state = (UINT)(d % 8 == 0 ? 0 : d % 8 == 1 ? LVGS_COLLAPSIBLE : d % 8 == 2 ? LVGS_NOHEADER : LVGS_COLLAPSIBLE | LVGS_COLLAPSED);
        g.uAlign = LVGA_HEADER_RIGHT;
        g.iGroupId = kLvId[(d >> 4) % 8];
        long r = (long)SM(LVM_SETGROUPINFO, id, &g);
        snprintf(v, vn, "setgrp:%d,m%lX,cb%lu,nid%d:%ld:st%lX", id, H(g.mask), H(cb), g.iGroupId, r,
                 H((UINT)SM(LVM_GETGROUPSTATE, r >= 0 ? (int)r : id, LVGS_COLLAPSIBLE | LVGS_COLLAPSED | LVGS_NOHEADER) & LV_STMASK));
    } else if (op == 4) {
        snprintf(v, vn, "hasgrp:%d:%ld", id, (long)SM(LVM_HASGROUP, id, 0));
    } else if (op == 5 || op == 6) {
        long r = op == 5 || (b % 4) ? (long)SM(LVM_REMOVEGROUP, id, 0) : (long)SM(LVM_REMOVEALLGROUPS, 0, 0);
        snprintf(v, vn, "%s:%d:%ld:cnt%ld:items%ld", op == 5 || (b % 4) ? "rmgrp" : "rmall", id, r,
                 (long)SM(LVM_GETGROUPCOUNT, 0, 0), (long)SM(LVM_GETITEMCOUNT, 0, 0));
    } else if (op == 7) {
        LVITEMW it;
        if ((long)SM(LVM_GETITEMCOUNT, 0, 0) >= 40) SM(LVM_DELETEALLITEMS, 0, 0);
        memset(&it, 0, sizeof(it));
        it.mask = LVIF_TEXT | ((b & 1) ? LVIF_GROUPID : 0);
        it.iItem = (int)(c % 50);
        it.pszText = (LPWSTR)kLvHdr[d % 4];
        it.iGroupId = id;
        long r = (long)SM(LVM_INSERTITEMW, 0, &it);
        snprintf(v, vn, "insitem:g%d,m%lX:%ld:items%ld", id, H(it.mask), r, (long)SM(LVM_GETITEMCOUNT, 0, 0));
    } else if (op == 8 || op == 9) {
        LVITEMW it;
        long n = (long)SM(LVM_GETITEMCOUNT, 0, 0), r1 = 0;
        int idx = n ? (int)(c % (uint32_t)(n + 1)) : (int)(c % 2);
        memset(&it, 0, sizeof(it));
        if (op == 9) {
            it.mask = LVIF_GROUPID;
            it.iItem = idx;
            it.iGroupId = id;
            r1 = (long)SM(LVM_SETITEMW, 0, &it);
        }
        buf[0] = 0;
        it.mask = LVIF_GROUPID | LVIF_TEXT;
        it.iItem = idx;
        it.iGroupId = -77;
        it.pszText = buf;
        it.cchTextMax = 64;
        long r = (long)SM(LVM_GETITEMW, 0, &it);
        buf[63] = 0;
        snprintf(v, vn, "%s:%d/%ld,g%d:%ld:%ld:gid%d,h%08lX", op == 8 ? "getitem" : "setitem", idx, n, id, r1, r, it.iGroupId,
                 H(r ? wfnv(buf) : 0));
    } else {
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
    }
}

static void fuzz_lv_groups(void)
{
    const uint64_t seed = 0x7904C0C7A1E66001ULL;
    HMODULE u = LoadLibraryA("user32.dll"), cc = NULL;
    PFN_InitCCEx pInit = NULL;
    int cc6 = 0;
    memset(&S4, 0, sizeof(S4));
    S4.ctx = INVALID_HANDLE_VALUE;
    LOAD(u, CreateWindowExW); LOAD(u, DestroyWindow); LOAD(u, SendMessageW);
    load_actctx();
    /* comctl32 v6 (groups) needs an activation context; without one v5 answers and the rows show it. */
    if (p_CreateActCtxW && p_ActivateActCtx && write_temp(S4.man, L"cc6", kCc6Manifest)) {
        ACTCTXW ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = S4.man;
        S4.ctx = p_CreateActCtxW(&ac);
        if (S4.ctx != INVALID_HANDLE_VALUE) cc6 = S4.act = p_ActivateActCtx(S4.ctx, &S4.cookie) != 0;
    }
    cc = LoadLibraryA("comctl32.dll");
    if (cc) { FARPROC fp = GetProcAddress(cc, "InitCommonControlsEx"); memcpy(&pInit, &fp, sizeof(fp)); }
    int ok = p_CreateWindowExW && p_DestroyWindow && p_SendMessageW && pInit;
    if (ok) {
        INITCOMMONCONTROLSEX ic = { sizeof(ic), ICC_LISTVIEW_CLASSES };
        LVCOLUMNW col;
        pInit(&ic);
        S4.lv = p_CreateWindowExW(0, L"SysListView32", L"sw79", WS_POPUP | LVS_REPORT, 0, 0, 240, 160, NULL, NULL,
                                  GetModuleHandleW(NULL), NULL);
        ok = S4.lv != NULL;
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
        uint32_t op = rng_u32(12), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        lv_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", step ? "-" : cc6 ? "cc6" : "cc5");
        STEP_END(k)
    }
    if (S4.lv) p_DestroyWindow(S4.lv);
    if (S4.act && p_DeactivateActCtx) p_DeactivateActCtx(0, S4.cookie);
    if (S4.ctx != INVALID_HANDLE_VALUE && p_ReleaseActCtx) p_ReleaseActCtx(S4.ctx);
    if (S4.man[0]) DeleteFileW(S4.man);
}

/* =========================================================================
 * DOMAIN 5: kernel32 activation contexts, fibers, FLS, job objects (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_GetCurrentActCtx)(HANDLE *);
static void (WINAPI *p_AddRefActCtx)(HANDLE);
static BOOL (WINAPI *p_ZombifyActCtx)(HANDLE);
static BOOL (WINAPI *p_QueryActCtxW)(DWORD, HANDLE, PVOID, ULONG, PVOID, SIZE_T, SIZE_T *);
static LPVOID (WINAPI *p_ConvertThreadToFiber)(LPVOID);
static LPVOID (WINAPI *p_ConvertThreadToFiberEx)(LPVOID, DWORD);
static BOOL (WINAPI *p_ConvertFiberToThread)(void);
static LPVOID (WINAPI *p_CreateFiber)(SIZE_T, LPFIBER_START_ROUTINE, LPVOID);
static void (WINAPI *p_SwitchToFiber)(LPVOID);
static void (WINAPI *p_DeleteFiber)(LPVOID);
static DWORD (WINAPI *p_FlsAlloc)(PFLS_CALLBACK_FUNCTION);
static BOOL (WINAPI *p_FlsFree)(DWORD);
static PVOID (WINAPI *p_FlsGetValue)(DWORD);
static BOOL (WINAPI *p_FlsSetValue)(DWORD, PVOID);
static HANDLE (WINAPI *p_CreateJobObjectW)(LPSECURITY_ATTRIBUTES, LPCWSTR);
static BOOL (WINAPI *p_SetInformationJobObject)(HANDLE, int, LPVOID, DWORD);
static BOOL (WINAPI *p_QueryInformationJobObject)(HANDLE, int, LPVOID, DWORD, LPDWORD);

static const char kGoodManifest[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
    "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
    "<assemblyIdentity type=\"win32\" name=\"SW79.Probe.App\" version=\"1.2.3.4\"/>\r\n</assembly>\r\n";
static const char kBadManifest[] = "<?xml version=\"1.0\"?>\r\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" "
                                   "manifestVersion=\"1.0\"><assemblyIdentity name=\r\n";

static struct {
    WCHAR good[MAX_PATH], bad[MAX_PATH], miss[MAX_PATH], dir[MAX_PATH + 1];
    HANDLE ctx[3];
    int refs[3], zomb[3];
    ULONG_PTR ck[4];
    int ckslot[4], depth;
    LPVOID mainf, fib[3];
    volatile int is_fiber;
    DWORD fls[2];
    int fls_on[2];
    HANDLE job[2];
    HANDLE ev;
    /* written by the fiber routine */
    volatile int f_data, f_self, f_fls, f_ctx, f_runs;
} S5;
static volatile LONG g_fls_cb_n, g_fls_cb_sum;

static void WINAPI fls_cb(PVOID p)
{
    InterlockedIncrement(&g_fls_cb_n);
    InterlockedExchangeAdd(&g_fls_cb_sum, (LONG)(ULONG_PTR)p & 0xFFFF);
}

/* 0 = NULL, 1..3 = pack slot, -1 = any other context. */
static int ctx_index(HANDLE h)
{
    if (!h) return 0;
    for (int i = 0; i < 3; i++) if (S5.ctx[i] && h == S5.ctx[i]) return i + 1;
    return -1;
}

static int cur_ctx_index(void)
{
    HANDLE h = NULL;
    if (!p_GetCurrentActCtx(&h)) return -9;
    int r = ctx_index(h);
    if (h) p_ReleaseActCtx(h);
    return r;
}

/* Fiber routine: records what it sees, then hands control back to the current main fiber. Never returns. */
static void WINAPI fiber_main(LPVOID param)
{
    for (;;) {
        S5.f_data = (int)(INT_PTR)GetFiberData();
        S5.f_self = GetCurrentFiber() == S5.fib[(INT_PTR)param - 1];
        S5.f_fls = S5.fls_on[0] ? (int)(INT_PTR)p_FlsGetValue(S5.fls[0]) : -1;
        if (S5.fls_on[0]) p_FlsSetValue(S5.fls[0], (PVOID)(INT_PTR)(0x100 + (INT_PTR)param));
        S5.f_ctx = cur_ctx_index();
        S5.f_runs++;
        p_SwitchToFiber(S5.mainf);
    }
}

static int ctx_in_stack(int s)
{
    for (int i = 0; i < S5.depth; i++) if (S5.ckslot[i] == s) return 1;
    return 0;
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
    bi->ActiveProcessLimit = 1 + (c >> 4) % 4;
    bi->Affinity = 1;
    bi->PriorityClass = kPri[(c >> 6) % 4];
    bi->SchedulingClass = (c >> 8) % 11;
}

static void afj_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    uint32_t s = a % 3;
    if (op == 0) {
        static const char *const kV[6] = { "good", "dir", "bad", "missing", "cb0", "nosrc" };
        uint32_t var = b % 6;
        ACTCTXW ac;
        if (ctx_in_stack((int)s)) { snprintf(v, vn, "ctx%lu:create:busy", H(s)); return; }
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = var == 4 ? 0 : sizeof(ac);
        ac.lpSource = var == 2 ? S5.bad : var == 3 ? S5.miss : var == 5 ? NULL : S5.good;
        if (var == 1) { ac.dwFlags = ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID; ac.lpAssemblyDirectory = S5.dir; }
        SetLastError(0xDEADBEEF);
        HANDLE h = p_CreateActCtxW(&ac);
        DWORD e = GetLastError();
        int ok = h != INVALID_HANDLE_VALUE && h != NULL;
        if (ok) {
            while (S5.ctx[s] && S5.refs[s]-- > 0) p_ReleaseActCtx(S5.ctx[s]);
            S5.ctx[s] = h;
            S5.refs[s] = 1;
            S5.zomb[s] = 0;
        }
        snprintf(v, vn, "ctx%lu:create:%s:%d:%lu", H(s), kV[var], ok, H(ok ? 0 : e));
    } else if (op == 1) {
        ULONG_PTR ck = 0;
        int null_ctx = (b % 4) == 3;
        if (S5.depth >= 4 || (!null_ctx && (!S5.ctx[s] || S5.zomb[s]))) {
            snprintf(v, vn, "ctx%lu:activate:skip:d%d", H(s), S5.depth);
            return;
        }
        SetLastError(0);
        BOOL ok = p_ActivateActCtx(null_ctx ? NULL : S5.ctx[s], &ck);
        DWORD e = GetLastError();
        if (ok) { S5.ck[S5.depth] = ck; S5.ckslot[S5.depth++] = null_ctx ? -1 : (int)s; }
        snprintf(v, vn, "ctx%lu:activate:%s:%d:%lu:d%d:cur%d", H(s), null_ctx ? "null" : "slot", ok, H(ok ? 0 : e), S5.depth,
                 cur_ctx_index());
    } else if (op == 2) {
        uint32_t var = b % 4;
        BOOL ok;
        DWORD e;
        int pop = 0;
        SetLastError(0);
        if (!S5.depth || var == 3) {
            /* cookie 0 or a cookie that was never handed out */
            ok = p_DeactivateActCtx(var == 3 ? DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION : 0, var == 3 ? 0x5779A5A5u : 0);
            e = GetLastError();
        } else if (var == 2 && S5.depth >= 2) {
            pop = 2;
            ok = p_DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, S5.ck[S5.depth - 2]);
            e = GetLastError();
        } else {
            pop = 1;
            ok = p_DeactivateActCtx(0, S5.ck[S5.depth - 1]);
            e = GetLastError();
        }
        if (ok) S5.depth -= pop;
        snprintf(v, vn, "deact:v%lu,p%d:%d:%lu:d%d:cur%d", H(var), pop, ok, H(ok ? 0 : e), S5.depth, cur_ctx_index());
    } else if (op == 3) {
        HANDLE h = (HANDLE)(ULONG_PTR)1;
        SetLastError(0);
        BOOL ok = p_GetCurrentActCtx(&h);
        DWORD e = GetLastError();
        int idx = ok ? ctx_index(h) : -9;
        if (ok && h) p_ReleaseActCtx(h);
        snprintf(v, vn, "getcur:%d:%lu:idx%d:d%d:top%d", ok, H(ok ? 0 : e), idx, S5.depth,
                 S5.depth ? S5.ckslot[S5.depth - 1] + 1 : 0);
    } else if (op == 4) {
        ACTIVATION_CONTEXT_BASIC_INFORMATION bi;
        SIZE_T got = 0;
        if (!S5.ctx[s]) { snprintf(v, vn, "ctx%lu:ref:none", H(s)); return; }
        if (b & 1) { p_AddRefActCtx(S5.ctx[s]); S5.refs[s]++; }
        else if (S5.refs[s] > 1) { p_ReleaseActCtx(S5.ctx[s]); S5.refs[s]--; }
        p_AddRefActCtx(NULL);
        p_ReleaseActCtx(NULL);
        memset(&bi, 0, sizeof(bi));
        SetLastError(0);
        BOOL ok = p_QueryActCtxW(0, S5.ctx[s], NULL, 1 /* ActivationContextBasicInformation */, &bi, sizeof(bi), &got);
        DWORD e = GetLastError();
        snprintf(v, vn, "ctx%lu:%s:refs%d:query:%d:%lu:self%d,fl%lX,got%d", H(s), (b & 1) ? "addref" : "release", S5.refs[s],
                 ok, H(ok ? 0 : e), bi.hActCtx == S5.ctx[s], H(bi.dwFlags), got == sizeof(bi));
    } else if (op == 5) {
        if (!S5.ctx[s]) { snprintf(v, vn, "ctx%lu:zombify:none", H(s)); return; }
        SetLastError(0);
        BOOL ok = p_ZombifyActCtx(S5.ctx[s]);
        DWORD e = GetLastError();
        if (ok) S5.zomb[s] = 1;
        snprintf(v, vn, "ctx%lu:zombify:%d:%lu:cur%d", H(s), ok, H(ok ? 0 : e), cur_ctx_index());
    } else if (op == 6) {
        int ex = (b & 1) && p_ConvertThreadToFiberEx;
        SetLastError(0);
        LPVOID f = ex ? p_ConvertThreadToFiberEx((LPVOID)(INT_PTR)0x79, FIBER_FLAG_FLOAT_SWITCH)
                      : p_ConvertThreadToFiber((LPVOID)(INT_PTR)0x79);
        DWORD e = GetLastError();
        if (f) { S5.mainf = f; S5.is_fiber = 1; }
        snprintf(v, vn, "tofiber:%s:%d:%lu:data%d", ex ? "ex" : "plain", f != NULL, H(f ? 0 : e),
                 S5.is_fiber ? (int)(INT_PTR)GetFiberData() : -1);
    } else if (op == 7 || op == 8) {
        static const SIZE_T kStk[3] = { 0, 65536, 1 };
        int created = 0;
        DWORD e = 0;
        if (op == 7) {
            if (S5.fib[s]) { p_DeleteFiber(S5.fib[s]); S5.fib[s] = NULL; }
            SetLastError(0);
            S5.fib[s] = p_CreateFiber(kStk[b % 3], fiber_main, (LPVOID)(INT_PTR)(s + 1));
            e = GetLastError();
            created = S5.fib[s] != NULL;
        }
        if (!S5.fib[s] || !S5.is_fiber) {
            snprintf(v, vn, "fiber%lu:%s:%d:%lu:%s", H(s), op == 7 ? "create" : "switch", created, H(created ? 0 : e),
                     S5.fib[s] ? "nofib" : "none");
            return;
        }
        S5.f_data = S5.f_self = S5.f_fls = S5.f_ctx = -5;
        int runs0 = S5.f_runs;
        p_SwitchToFiber(S5.fib[s]);
        snprintf(v, vn, "fiber%lu:%s:%d:ran%d:data%d,self%d,fls%X,ctx%d:back%d,main_fls%X", H(s), op == 7 ? "create" : "switch",
                 created || op == 8, S5.f_runs - runs0, S5.f_data, S5.f_self, (unsigned)S5.f_fls, S5.f_ctx,
                 GetCurrentFiber() == S5.mainf,
                 S5.fls_on[0] ? (unsigned)(INT_PTR)p_FlsGetValue(S5.fls[0]) : 0xFFFFu);
    } else if (op == 9) {
        LONG n0 = g_fls_cb_n, s0 = g_fls_cb_sum;
        int had = S5.fib[s] != NULL;
        if (had) { p_DeleteFiber(S5.fib[s]); S5.fib[s] = NULL; }
        snprintf(v, vn, "fiber%lu:delete:%d:cb%ld,sum%lX", H(s), had, (long)(g_fls_cb_n - n0), H(g_fls_cb_sum - s0));
    } else if (op == 10) {
        SetLastError(0);
        BOOL ok = p_ConvertFiberToThread();
        DWORD e = GetLastError();
        if (ok) { S5.is_fiber = 0; S5.mainf = NULL; }
        snprintf(v, vn, "tothread:%d:%lu", ok, H(ok ? 0 : e));
    } else if (op == 11) {
        uint32_t var = b % 5, fs = c & 1;
        LONG n0 = g_fls_cb_n, s0 = g_fls_cb_sum;
        BOOL ok = TRUE;
        DWORD e = 0, val = 0;
        SetLastError(0);
        if (var == 0) {
            if (S5.fls_on[fs]) { snprintf(v, vn, "fls%lu:alloc:busy", H(fs)); return; }
            DWORD ix = p_FlsAlloc(d & 1 ? fls_cb : NULL);
            ok = ix != FLS_OUT_OF_INDEXES;
            e = GetLastError();
            if (ok) { S5.fls[fs] = ix; S5.fls_on[fs] = 1; }
        } else if (!S5.fls_on[fs] && var != 4) {
            snprintf(v, vn, "fls%lu:v%lu:none", H(fs), H(var));
            return;
        } else if (var == 1) {
            ok = p_FlsSetValue(S5.fls[fs], (d % 4) ? (PVOID)(INT_PTR)(1 + d % 1000) : NULL);
            e = GetLastError();
        } else if (var == 2) {
            val = (DWORD)(ULONG_PTR)p_FlsGetValue(S5.fls[fs]);
            e = GetLastError();
        } else if (var == 3) {
            ok = p_FlsFree(S5.fls[fs]);
            e = GetLastError();
            if (ok) S5.fls_on[fs] = 0;
        } else {
            static const DWORD kBadIx[3] = { FLS_OUT_OF_INDEXES, 0x7FFF, 4096 };
            DWORD ix = kBadIx[d % 3];
            BOOL o1 = p_FlsSetValue(ix, (PVOID)1);
            DWORD e1 = GetLastError();
            SetLastError(0);
            PVOID g = p_FlsGetValue(ix);
            DWORD e2 = GetLastError();
            SetLastError(0);
            BOOL o3 = p_FlsFree(ix);
            DWORD e3 = GetLastError();
            snprintf(v, vn, "fls:bad%lu:set%d,%lu:get%d,%lu:free%d,%lu", H(d % 3), o1, H(e1), g != NULL, H(e2), o3, H(e3));
            return;
        }
        snprintf(v, vn, "fls%lu:v%lu:%d:%lu:val%lu:cb%ld,sum%lX", H(fs), H(var), ok, H(ok ? (var == 2 ? e : 0) : e), H(val),
                 (long)(g_fls_cb_n - n0), H(g_fls_cb_sum - s0));
    } else if (op == 12 || op == 13) {
        uint32_t j = a & 1;
        if (op == 12 && (!S5.job[j] || (b & 0x100))) {
            if (S5.job[j]) CloseHandle(S5.job[j]);
            S5.job[j] = p_CreateJobObjectW(NULL, NULL);
        }
        if (!S5.job[j]) { snprintf(v, vn, "job%lu:none", H(j)); return; }
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION xi, qx;
        DWORD ret = 0;
        memset(&xi, 0, sizeof(xi));
        job_basic(&xi.BasicLimitInformation, b, c, d);
        if (op == 13) {
            static const DWORD kX[4] = { JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_LIMIT_JOB_MEMORY,
                                         JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION, JOB_OBJECT_LIMIT_BREAKAWAY_OK };
            xi.BasicLimitInformation.LimitFlags |= kX[(d >> 5) % 4];
            xi.ProcessMemoryLimit = (SIZE_T)64 << 20;
            xi.JobMemoryLimit = (d & 0x400) ? 0 : (SIZE_T)128 << 20;
        }
        DWORD len = op == 12 ? (DWORD)sizeof(JOBOBJECT_BASIC_LIMIT_INFORMATION) : (DWORD)sizeof(xi);
        if ((a >> 4) % 8 == 0) len -= 4;
        SetLastError(0);
        BOOL ok = p_SetInformationJobObject(S5.job[j], op == 12 ? 2 : 9, &xi, len);
        DWORD e = GetLastError();
        memset(&qx, 0, sizeof(qx));
        BOOL q = p_QueryInformationJobObject(S5.job[j], 9, &qx, sizeof(qx), &ret);
        const JOBOBJECT_BASIC_LIMIT_INFORMATION *g = &qx.BasicLimitInformation;
        snprintf(v, vn, "job%lu:%s:fl%lX,len%d:%d:%lu|q%d,r%d:fl%lX,ap%lu,pc%lX,sc%lu,ws%lu/%lu,pm%lu,jm%lu", H(j),
                 op == 12 ? "basic" : "ext", H(xi.BasicLimitInformation.LimitFlags), (a >> 4) % 8 == 0, ok, H(ok ? 0 : e), q,
                 ret == sizeof(qx), H(g->LimitFlags), H(g->ActiveProcessLimit), H(g->PriorityClass), H(g->SchedulingClass),
                 H(g->MinimumWorkingSetSize >> 16), H(g->MaximumWorkingSetSize >> 16), H(qx.ProcessMemoryLimit >> 20),
                 H(qx.JobMemoryLimit >> 20));
    } else {
        uint32_t j = a & 1, var = b % 5;
        BYTE buf[sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) + 16];
        DWORD ret = 0x5A5A;
        HANDLE h = var == 4 ? S5.ev : S5.job[j];
        if (!h) { snprintf(v, vn, "jobq%lu:none", H(j)); return; }
        int cls = var == 0 ? 1 /* BasicAccounting */ : var == 1 ? 2 : var == 2 ? (int)((c % 2) ? 0 : 100) : 9;
        DWORD len = var == 3 ? (DWORD)sizeof(JOBOBJECT_EXTENDED_LIMIT_INFORMATION) - 8 - (c % 2) * 100
                  : var == 0 ? (DWORD)sizeof(JOBOBJECT_BASIC_ACCOUNTING_INFORMATION) : (DWORD)sizeof(buf);
        memset(buf, 0, sizeof(buf));
        SetLastError(0);
        BOOL ok = p_QueryInformationJobObject(h, cls, buf, len, (d & 1) ? &ret : NULL);
        DWORD e = GetLastError();
        if (var == 0 && ok) {
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION ai;
            memcpy(&ai, buf, sizeof(ai));
            snprintf(v, vn, "jobq%lu:acct:%d:tp%lu,ap%lu,tt%lu", H(j), ok, H(ai.TotalProcesses), H(ai.ActiveProcesses),
                     H(ai.TotalTerminatedProcesses));
        } else {
            snprintf(v, vn, "jobq%lu:v%lu,cls%d,r%d:%d:%lu:ret%s", H(j), H(var), cls, (d & 1) != 0, ok, H(ok ? 0 : e),
                     !(d & 1) ? "-" : ret == 0x5A5A ? "keep" : ret == len ? "len" : ret == 0 ? "0" : "other");
        }
    }
}

static void fuzz_k32_afj(void)
{
    const uint64_t seed = 0x7905AFC7F1B3B001ULL;
    HMODULE k = GetModuleHandleW(L"kernel32.dll");
    load_actctx();
    LOAD(k, GetCurrentActCtx); LOAD(k, AddRefActCtx); LOAD(k, ZombifyActCtx); LOAD(k, QueryActCtxW);
    LOAD(k, ConvertThreadToFiber); LOAD(k, ConvertThreadToFiberEx); LOAD(k, ConvertFiberToThread); LOAD(k, CreateFiber);
    LOAD(k, SwitchToFiber); LOAD(k, DeleteFiber); LOAD(k, FlsAlloc); LOAD(k, FlsFree); LOAD(k, FlsGetValue);
    LOAD(k, FlsSetValue); LOAD(k, CreateJobObjectW); LOAD(k, SetInformationJobObject); LOAD(k, QueryInformationJobObject);
    int ok = p_CreateActCtxW && p_ActivateActCtx && p_DeactivateActCtx && p_ReleaseActCtx && p_GetCurrentActCtx &&
             p_AddRefActCtx && p_ZombifyActCtx && p_QueryActCtxW && p_ConvertThreadToFiber && p_ConvertFiberToThread &&
             p_CreateFiber && p_SwitchToFiber && p_DeleteFiber && p_FlsAlloc && p_FlsFree && p_FlsGetValue &&
             p_FlsSetValue && p_CreateJobObjectW && p_SetInformationJobObject && p_QueryInformationJobObject;
    memset(&S5, 0, sizeof(S5));
    if (ok) {
        DWORD n = GetTempPathW(MAX_PATH, S5.dir);
        ok = n && n < MAX_PATH && write_temp(S5.good, L"good", kGoodManifest) && write_temp(S5.bad, L"bad", kBadManifest);
        /* A file that does not exist inside an existing directory: ERROR_FILE_NOT_FOUND everywhere. */
        if (ok) { wcscpy(S5.miss, S5.good); wcscpy(S5.miss + wcslen(S5.miss) - 13, L"miss.manifest"); }
        S5.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    }
    if (ok) {
        /* Slot 0 starts with a live context so early activate/zombify steps have something to act on. */
        ACTCTXW ac;
        memset(&ac, 0, sizeof(ac));
        ac.cbSize = sizeof(ac);
        ac.lpSource = S5.good;
        HANDLE h = p_CreateActCtxW(&ac);
        if (h != INVALID_HANDLE_VALUE && h) { S5.ctx[0] = h; S5.refs[0] = 1; }
    }

    for (volatile int step = 0; step < 200; step++) {
        char k5[40], v[256];
        snprintf(k5, sizeof(k5), "fuzz.k32_afj.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(15), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k5, "noapi", "0", "-"); continue; }
        afj_step(op, a, b, c, d, v, sizeof(v));
        emit(k5, v, "0", "-");
        STEP_END(k5)
    }
    if (ok) {
        while (S5.depth > 0) p_DeactivateActCtx(DEACTIVATE_ACTCTX_FLAG_FORCE_EARLY_DEACTIVATION, S5.ck[--S5.depth]);
        for (int i = 0; i < 3; i++) {
            if (S5.fib[i]) p_DeleteFiber(S5.fib[i]);
            while (S5.ctx[i] && S5.refs[i]-- > 0) p_ReleaseActCtx(S5.ctx[i]);
        }
        if (S5.is_fiber) p_ConvertFiberToThread();
        for (int i = 0; i < 2; i++) {
            if (S5.fls_on[i]) p_FlsFree(S5.fls[i]);
            if (S5.job[i]) CloseHandle(S5.job[i]);
        }
    }
    if (S5.ev) CloseHandle(S5.ev);
    if (S5.good[0]) DeleteFileW(S5.good);
    if (S5.bad[0]) DeleteFileW(S5.bad);
}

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
    printf("# sweep79_oracle: 5 stateful DWrite-Vertical/D2D1-Ink-Sprite/GDIPlus-Path-Matrix/ComCtl32-ListView-Groups/"
           "Kernel32-ActCtx-Fiber-Job fuzzers x 200 steps = 1000 transitions\n");
    fuzz_dw_vert();
    fuzz_d2d_ink_sp();
    fuzz_gdip_path();
    fuzz_lv_groups();
    fuzz_k32_afj();
    fflush(stdout);
    return 0;
}
