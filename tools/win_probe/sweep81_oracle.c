/*
 * sweep81_oracle.c - Sweep Pack 81: D2D1-SVG/Kernel32-VM-DirWatch/MSVCRT-MBCS-Fmt/WinINet-Cookie-URL/
 *                    GDI-Font-Metafile Fuzzer #47
 *
 * Five stateful domains (200 x 5 = 1,000 steps):
 *   1. fuzz.d2d_svg     (200 steps): d2d1 ID2D1DeviceContext5 on a WARP d3d11 device: CreateSvgDocument (NULL stream,
 *                                    valid/malformed/unknown-element/non-svg-root/empty XML, odd viewports), viewport
 *                                    set/get, GetRoot/FindElementById, CreateChild/Append/InsertBefore/Remove/Replace
 *                                    on carried element slots, string/POD/attribute-object SetAttributeValue and
 *                                    GetAttributeValue (paint, dash array, points, path data), specified attributes,
 *                                    Serialize/Deserialize round trips and DrawSvgDocument into a bitmap target.
 *                                    Only HRESULTs, counts, tag names, quantized values and serialized hashes are
 *                                    logged, never pixels.
 *   2. fuzz.k32_vm_dw   (200 steps): kernel32/ntdll VirtualAlloc at unaligned and below-64K addresses (base and range
 *                                    relative to the request), VirtualQuery/VirtualProtect/VirtualFree on carried
 *                                    regions, NtAllocate/Query/FreeVirtualMemory edge cases, and synchronous
 *                                    ReadDirectoryChangesW on a quiet temp directory cancelled from a helper thread
 *                                    by CancelIoEx(h, NULL) or CancelSynchronousIo (bounded: never hangs)
 *   3. fuzz.crt_mbcs    (200 steps): msvcrt and ucrtbase _setmbcp (932/936/65001/SBCS/invalid) with _mbslen,
 *                                    _mbsnbcnt, _mbsnccnt, _mbschr, _mbsrchr, _mbsstr, _mbspbrk, _mbscmp, _mbsicmp,
 *                                    _mbsncmp, _ismbblead, _ismbbtrail, _mbsnextc, _mbsinc, _mbsdec over Shift-JIS,
 *                                    GBK and UTF-8 strings incl. trailing lone lead bytes (results as offsets + errno)
 *   4. fuzz.inet_cook   (200 steps): wininet session cookies on a fake host (InternetSetCookieW/ExW, InternetGetCookie
 *                                    W/ExW with CR/LF names and values, /a vs /ab paths, short buffers), IsDomainLegal-
 *                                    CookieDomainW/A, urlmon CreateUri + IUri GetPropertyBSTR/Length/GetPort/GetHostType,
 *                                    CoInternetCombineUrlEx and CoInternetParseIUri on carried IUri slots
 *   5. fuzz.gdi_font2   (200 steps): gdi32 CreateFontIndirectW + GetObjectW (short/long buffers), GetFontData (head
 *                                    table, out-of-range offsets), GetGlyphOutlineW (formats, NULL/singular matrices),
 *                                    GetKerningPairsW, GetTextExtentExPointW (maxExtent 0/-1, NULL outs),
 *                                    GetCharacterPlacementW (flags, bad struct size) and font records in an EMF.
 *                                    Host fonts differ, so only return classes, error codes and font-independent
 *                                    values are logged, never glyph bitmaps or metrics.
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress). Every step reseeds from
 * (domain seed, step) and draws all random inputs before any API call. Domain state lives in statics (longjmp-safe).
 * A missing DLL or export logs "noapi" rows so the pack always emits exactly 1,000 rows. Only deterministic fields
 * are logged: never pointers, handles, PIDs, temp paths, pixels, DPI, screen sizes, font metrics or the current time.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


static uint64_t g_rng = 0x5357383153574545ULL;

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


static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for tag names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F) ? (char)s[i] : '?';
    o[i] = 0;
}

/* =========================================================================
 * DOMAIN 1: d2d1 SVG documents on a WARP device context (ID2D1DeviceContext5) (200 steps)
 * ========================================================================= */
static const GUID SW_IID_D2DFactory4 = { 0xbd4ec2d2, 0x0662, 0x4bee, { 0xba, 0x8e, 0x6f, 0x29, 0xf0, 0x32, 0xe0, 0x96 } };
static const GUID SW_IID_DXGIDevice = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID SW_IID_D2DDC5 = { 0x7836d248, 0x68cc, 0x4df6, { 0xb9, 0xe8, 0xde, 0x99, 0x1b, 0xf6, 0x2e, 0xb7 } };
static const GUID SW_IID_SvgPaint = { 0xd59bab0a, 0x68a2, 0x455b, { 0xa5, 0xdc, 0x9e, 0xb2, 0x85, 0x4e, 0x24, 0x90 } };
static const GUID SW_IID_SvgDash = { 0xf1c0ca52, 0x92a3, 0x4f00, { 0xb4, 0xce, 0xf3, 0x56, 0x91, 0xef, 0xd9, 0xd9 } };
static const GUID SW_IID_SvgPoints = { 0x9dbe4c0d, 0x3572, 0x4dd9, { 0x98, 0x25, 0x55, 0x30, 0x81, 0x3b, 0xb7, 0x12 } };
static const GUID SW_IID_SvgPath = { 0xc095e4f4, 0xbb98, 0x43d6, { 0x97, 0x45, 0x4d, 0x1b, 0x84, 0xec, 0x98, 0x88 } };

typedef struct { float w, h; } SW_SIZEF;
typedef struct { float r, g, b, a; } SW_COLF;
typedef struct { UINT32 w, h; } SW_SIZEU;
typedef struct { int fmt, alpha; float dpix, dpiy; int opts; void *cc; } SW_BMPPROPS1;
typedef struct { float x, y; } SW_PT2F;
typedef struct { float value; int units; } SW_SVGLEN;

static HRESULT (WINAPI *p_D2D1CreateFactory)(int, const GUID *, const void *, void **);
static HRESULT (WINAPI *p_D3D11CreateDevice)(void *, int, HMODULE, UINT, const int *, UINT, UINT, void **, int *, void **);
static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeDevice)(void *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeDC)(void *, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_D2DMakeBitmap)(void *, SW_SIZEU, const void *, UINT32, const SW_BMPPROPS1 *, void **);
typedef void (STDMETHODCALLTYPE *PFN_SetPtr)(void *, void *);
typedef void (STDMETHODCALLTYPE *PFN_Void)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EndDraw)(void *, UINT64 *, UINT64 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MakeSvg)(void *, void *, SW_SIZEF, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetSize)(void *, SW_SIZEF);
typedef SW_SIZEF *(STDMETHODCALLTYPE *PFN_GetSize)(void *, SW_SIZEF *); /* struct return: hidden pointer after this */
typedef void (STDMETHODCALLTYPE *PFN_GetPtr)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_FindId)(void *, const WCHAR *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrPtrPtr)(void *, void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrPtr)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MakePaint)(void *, int, const SW_COLF *, const WCHAR *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MakeDash)(void *, const SW_SVGLEN *, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MakePoints)(void *, const SW_PT2F *, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MakePath)(void *, const float *, UINT32, const int *, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetWStr)(void *, WCHAR *, UINT32);
typedef UINT32 (STDMETHODCALLTYPE *PFN_U32Get)(void *);
typedef BOOL (STDMETHODCALLTYPE *PFN_BoolGet)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MakeChild)(void *, const WCHAR *, void **);
typedef BOOL (STDMETHODCALLTYPE *PFN_IsSpec)(void *, const WCHAR *, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SpecName)(void *, UINT32, WCHAR *, UINT32, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RemAttr)(void *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetAttrObj)(void *, const WCHAR *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetAttrPod)(void *, const WCHAR *, int, const void *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetAttrStr)(void *, const WCHAR *, int, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetAttrObj)(void *, const WCHAR *, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetAttrPod)(void *, const WCHAR *, int, void *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetAttrStr)(void *, const WCHAR *, int, WCHAR *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetAttrLen)(void *, const WCHAR *, int, UINT32 *);
typedef int (STDMETHODCALLTYPE *PFN_IntGet)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmIo)(void *, void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);

/* vtable slots. ID2D1DeviceContext5 follows DeviceContext4 (108..114). ID2D1SvgElement overloads are laid out the
 * way MSVC builds them (each overload group at its first declaration, in reverse declaration order):
 * SetAttributeValue(attribute 27, POD 28, string 29), GetAttributeValue(riid 30, POD 31, string 32), length 33. */
enum { F3_DEVICE = 28, DV2_DC = 12, RT_BEGIN = 48, RT_END = 49, DC_BITMAP = 57, DC_TARGET = 74, DC5_SVGDOC = 115,
       DC5_DRAWSVG = 116, DOC_SETVP = 4, DOC_GETVP = 5, DOC_GETROOT = 7, DOC_FINDID = 8, DOC_SERIAL = 9, DOC_DESER = 10,
       DOC_PAINT = 11, DOC_DASH = 12, DOC_POINTS = 13, DOC_PATH = 14, EL_TAG = 5, EL_TAGLEN = 6, EL_PARENT = 8,
       EL_HASKIDS = 9, EL_FIRST = 10, EL_NEXT = 13, EL_INSERT = 14, EL_APPEND = 15, EL_REPLACE = 16, EL_REMOVE = 17,
       EL_CREATE = 18, EL_ISSPEC = 19, EL_SPECN = 20, EL_SPECNAME = 21, EL_REMATTR = 23, EL_SETOBJ = 27, EL_SETPOD = 28,
       EL_SETSTR = 29, EL_GETOBJ = 30, EL_GETPOD = 31, EL_GETSTR = 32, EL_GETLEN = 33, PAINT_TYPE = 7,
       POINTS_COUNT = 9, PATH_SEGS = 9, PATH_CMDS = 13, DASH_COUNT = 11, STM_READ = 3, STM_WRITE = 4, STM_SEEK = 5 };

#define SVG_NS "xmlns='http://www.w3.org/2000/svg'"
static const char *const kSvgSrc[6] = {
    NULL,
    "<svg " SVG_NS " width='64' height='64' viewBox='0 0 64 64'><g id='g1' fill='#ff0000'><rect id='r1' x='1' y='2' "
    "width='10' height='20'/><circle id='c1' cx='5' cy='5' r='3'/></g><path id='p1' d='M0 0 L10 10 Z'/>"
    "<polyline id='l1' points='0,0 4,4 8,0'/></svg>",
    "<svg " SVG_NS "><foo id='f1' bar='1'><rect id='r1' width='2' height='2'/></foo><rect id='r2' zork='2' width='1' "
    "height='1'/></svg>",
    "<svg " SVG_NS "><rect id='r1' width='1'</svg>",
    "<rect " SVG_NS " width='1' height='1'/>",
    "",
};
static const char *const kSvgFrag[6] = {
    "<rect id='d1' width='3' height='4'/>", "<g " SVG_NS "><circle r='2'/></g>", "<rect", "",
    "<svg " SVG_NS " width='5'/>", "<unknown a='1'/>",
};
static const SW_SIZEF kVp[5] = { { 64, 64 }, { 0, 0 }, { -5, 10 }, { 1e6f, 1 }, { 100.5f, 0.25f } };
static const WCHAR *const kSvgIds[6] = { L"g1", L"r1", L"c1", L"p1", L"nope", L"" };
static const WCHAR *const kSvgTags[8] = { L"rect", L"circle", L"g", L"path", L"text", L"bogus", L"svg", L"" };
static const WCHAR *const kAttrNames[8] = { L"id", L"fill", L"width", L"class", L"bogus-attr", L"x", L"transform", L"d" };
static const WCHAR *const kAttrVals[8] = { L"r9", L"#00ff00", L"12.5", L"abc", L"", L"none", L"url(#g1)",
                                           L"translate(1,2)" };
/* POD attribute cases: name, D2D1_SVG_ATTRIBUTE_POD_TYPE, value size in bytes. */
static const struct { const WCHAR *name; int type; UINT32 size; } kPod[12] = {
    { L"width", 0, 4 }, { L"fill", 1, 16 }, { L"fill-rule", 2, 4 }, { L"display", 3, 4 }, { L"overflow", 4, 4 },
    { L"stroke-linecap", 5, 4 }, { L"transform", 8, 24 }, { L"viewBox", 12, 16 }, { L"x", 13, 8 },
    { L"opacity", 0, 4 }, { L"fill", 0, 4 }, { L"width", 1, 16 },
};

static struct { void *dev, *dxgi, *fac, *dev2, *dc, *dc5, *bmp, *doc, *el[4], *at[4]; } S1;

static void svg_reset(void)
{
    for (int i = 0; i < 4; i++) { com_clear(&S1.el[i]); com_clear(&S1.at[i]); }
    com_clear(&S1.doc);
}

/* Memory stream holding n bytes of text, positioned at 0. */
static void *mem_stream(const char *s, size_t n)
{
    void *stm = NULL;
    LARGE_INTEGER z;
    z.QuadPart = 0;
    if (!p_CreateStreamOnHGlobal || FAILED(p_CreateStreamOnHGlobal(NULL, TRUE, &stm)) || !stm) return NULL;
    if (n) VCALL(stm, STM_WRITE, PFN_StmIo)(stm, (void *)s, (ULONG)n, NULL);
    VCALL(stm, STM_SEEK, PFN_StmSeek)(stm, z, 0 /* SET */, NULL);
    return stm;
}

static void el_tag(void *el, char *o, size_t on)
{
    WCHAR t[32];
    if (!el) { snprintf(o, on, "-"); return; }
    memset(t, 0, sizeof(t));
    HRESULT hr = VCALL(el, EL_TAG, PFN_GetWStr)(el, t, 32);
    if (FAILED(hr)) { snprintf(o, on, "e%08lX", H(hr)); return; }
    w2a(t, 32, o, on);
}

static int el_kids(void *el)
{
    void *c = NULL, *n;
    int k = 0;
    if (!el) return -1;
    VCALL(el, EL_FIRST, PFN_GetPtr)(el, &c);
    while (c && k < 64) {
        k++;
        n = NULL;
        if (FAILED(VCALL(el, EL_NEXT, PFN_HrPtrPtr)(el, c, &n))) n = NULL;
        com_rel(c);
        c = n;
    }
    com_rel(c);
    return k;
}

static void *svg_root(void)
{
    void *r = NULL;
    if (S1.doc) VCALL(S1.doc, DOC_GETROOT, PFN_GetPtr)(S1.doc, &r);
    return r;
}

static void svg_vp(char *o, size_t on)
{
    SW_SIZEF s = { -1, -1 };
    VCALL(S1.doc, DOC_GETVP, PFN_GetSize)(S1.doc, &s);
    snprintf(o, on, "%ld,%ld", qn(s.w, 100), qn(s.h, 100));
}

/* Target element: a held slot, else the root (returned AddRef'd either way). */
static void *svg_pick(uint32_t sel)
{
    void *e = S1.el[sel % 4];
    if (e) { VCALL(e, 1, PFN_U32Get)(e); return e; } /* AddRef */
    return svg_root();
}

static void svg_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char t1[40], t2[40];
    uint32_t slot = a % 4;
    if (op == 0) {
        const char *src = kSvgSrc[b % 6];
        const SW_SIZEF vp = kVp[c % 5];
        void *stm = src ? mem_stream(src, strlen(src)) : NULL;
        svg_reset();
        HRESULT hr = VCALL(S1.dc5, DC5_SVGDOC, PFN_MakeSvg)(S1.dc5, stm, vp, &S1.doc);
        com_rel(stm);
        if (FAILED(hr) || !S1.doc) { S1.doc = NULL; snprintf(v, vn, "doc:s%lu,v%lu:%08lX", H(b % 6), H(c % 5), H(hr)); return; }
        void *r = svg_root();
        el_tag(r, t1, sizeof(t1));
        svg_vp(t2, sizeof(t2));
        snprintf(v, vn, "doc:s%lu,v%lu:%08lX:root=%s,k%d:vp=%s", H(b % 6), H(c % 5), H(hr), t1, el_kids(r), t2);
        com_rel(r);
        return;
    }
    if (!S1.doc) { snprintf(v, vn, "nodoc:op%lu", H(op)); return; }
    void *e = NULL;
    if (op == 6 || op == 7 || op == 8 || op == 11) {
        e = svg_pick(c);
        if (!e) { snprintf(v, vn, "noel:op%lu", H(op)); return; }
    }
    if (op == 1) {
        SW_SIZEF vp = kVp[b % 5];
        HRESULT hr = VCALL(S1.doc, DOC_SETVP, PFN_SetSize)(S1.doc, vp);
        svg_vp(t1, sizeof(t1));
        snprintf(v, vn, "setvp:v%lu:%08lX:%s", H(b % 5), H(hr), t1);
    } else if (op == 2) {
        com_clear(&S1.el[slot]);
        S1.el[slot] = svg_root();
        void *e = S1.el[slot];
        el_tag(e, t1, sizeof(t1));
        snprintf(v, vn, "root:%u:%s:hk%d,k%d,na%lu", slot, t1, e ? VCALL(e, EL_HASKIDS, PFN_BoolGet)(e) : -1, el_kids(e),
                 H(e ? VCALL(e, EL_SPECN, PFN_U32Get)(e) : 0));
    } else if (op == 3) {
        void *e = NULL, *p = NULL;
        HRESULT hr = VCALL(S1.doc, DOC_FINDID, PFN_FindId)(S1.doc, kSvgIds[b % 6], &e);
        com_clear(&S1.el[slot]);
        S1.el[slot] = SUCCEEDED(hr) ? e : NULL;
        if (FAILED(hr)) com_rel(e);
        el_tag(S1.el[slot], t1, sizeof(t1));
        if (S1.el[slot]) VCALL(S1.el[slot], EL_PARENT, PFN_GetPtr)(S1.el[slot], &p);
        el_tag(p, t2, sizeof(t2));
        com_rel(p);
        snprintf(v, vn, "find:%lu:%08lX:%s:par=%s", H(b % 6), H(hr), t1, t2);
    } else if (op == 4) {
        void *par = svg_pick(c), *e = NULL;
        HRESULT hr = par ? VCALL(par, EL_CREATE, PFN_MakeChild)(par, kSvgTags[b % 8], &e) : E_POINTER;
        if (FAILED(hr)) { com_rel(e); e = NULL; }
        el_tag(e, t1, sizeof(t1));
        el_tag(par, t2, sizeof(t2));
        snprintf(v, vn, "child:%lu:%08lX:%s:par=%s,k%d", H(b % 8), H(hr), t1, t2, el_kids(par));
        com_clear(&S1.el[slot]);
        S1.el[slot] = e;
        com_rel(par);
    } else if (op == 5) {
        uint32_t sub = b % 4;
        void *par = svg_pick(c), *nw = S1.el[d % 4], *ref = S1.el[(d >> 2) % 4];
        HRESULT hr = E_POINTER;
        if (par && nw) {
            if (sub == 0) hr = VCALL(par, EL_APPEND, PFN_HrPtr)(par, nw);
            else if (sub == 1) hr = VCALL(par, EL_INSERT, PFN_HrPtrPtr)(par, nw, (d & 16) ? NULL : ref);
            else if (sub == 2) hr = VCALL(par, EL_REMOVE, PFN_HrPtr)(par, nw);
            else if (ref) hr = VCALL(par, EL_REPLACE, PFN_HrPtrPtr)(par, nw, ref);
        }
        el_tag(par, t1, sizeof(t1));
        snprintf(v, vn, "tree:%lu:n%lu,r%lu,%d%d:%08lX:par=%s,k%d", H(sub), H(d % 4), H((d >> 2) % 4), nw != NULL,
                 ref != NULL, H(hr), t1, el_kids(par));
        com_rel(par);
    } else if (op == 6) {
        const WCHAR *nm = kAttrNames[b % 8];
        int ty = (int)(d % 3);
        UINT32 len = 0xFFFF, cap = (d >> 2) % 3 == 0 ? 1 : (d >> 2) % 3 == 1 ? 3 : 64;
        WCHAR out[64];
        memset(out, 0, sizeof(out));
        HRESULT h1 = VCALL(e, EL_SETSTR, PFN_SetAttrStr)(e, nm, ty, kAttrVals[(b >> 3) % 8]);
        HRESULT h2 = VCALL(e, EL_GETLEN, PFN_GetAttrLen)(e, nm, ty, &len);
        HRESULT h3 = VCALL(e, EL_GETSTR, PFN_GetAttrStr)(e, nm, ty, out, cap);
        BOOL inh = 7;
        BOOL sp = VCALL(e, EL_ISSPEC, PFN_IsSpec)(e, nm, &inh);
        w2a(out, 64, t1, 24);
        snprintf(v, vn, "astr:n%lu,v%lu,t%d,c%lu:%08lX:%08lX:l%lu:%08lX:'%s':sp%d,%d", H(b % 8), H((b >> 3) % 8), ty,
                 H(cap), H(h1), H(h2), H(len), H(h3), SUCCEEDED(h3) ? t1 : "", sp, inh);
        com_rel(e);
    } else if (op == 7) {
        uint32_t pi = b % 12, sz = kPod[pi].size;
        UINT32 setsz = (d % 4 == 0) ? sz - 1 : (d % 4 == 1) ? 0 : sz;
        float in[8], out[8]; /* the Get with size + 4 must never write past the buffer */
        for (int i = 0; i < 8; i++) { in[i] = (float)((int)((b >> (i + 4)) % 9) - 2) * 0.5f; out[i] = -77.0f; }
        if (kPod[pi].type >= 2 && kPod[pi].type <= 5) { int ev = (int)((b >> 4) % 4); memcpy(in, &ev, 4); }
        if (kPod[pi].type == 13) { int un = (int)((b >> 6) % 3); memcpy(&in[1], &un, 4); }
        HRESULT h1 = VCALL(e, EL_SETPOD, PFN_SetAttrPod)(e, kPod[pi].name, kPod[pi].type, in, setsz);
        HRESULT h2 = VCALL(e, EL_GETPOD, PFN_GetAttrPod)(e, kPod[pi].name, kPod[pi].type, out, sz);
        HRESULT h3 = VCALL(e, EL_GETPOD, PFN_GetAttrPod)(e, kPod[pi].name, kPod[pi].type, out, sz + 4);
        uint32_t h = 2166136261u;
        for (uint32_t i = 0; i < sz / 4; i++) {
            long q;
            if (kPod[pi].type >= 2 && kPod[pi].type <= 5) { int iv; memcpy(&iv, &out[i], 4); q = iv; }
            else q = qn(out[i], 100);
            h = fnv_acc(h, &q, sizeof(q));
        }
        snprintf(v, vn, "apod:%lu,s%lu:%08lX:%08lX:%08lX:h%08lX", H(pi), H(setsz), H(h1), H(h2), H(h3),
                 H(SUCCEEDED(h2) ? h : 0));
        com_rel(e);
    } else if (op == 8) {
        static const WCHAR *const kObjAttr[4] = { L"fill", L"stroke-dasharray", L"points", L"d" };
        static const GUID *const kObjIid[4] = { &SW_IID_SvgPaint, &SW_IID_SvgDash, &SW_IID_SvgPoints, &SW_IID_SvgPath };
        static const int kPaintTy[4] = { 0, 1, 3, 9 };
        static const SW_SVGLEN kDash[3] = { { 2, 0 }, { 3, 1 }, { -1, 0 } };
        static const SW_PT2F kPts[4] = { { 0, 0 }, { 4, 4 }, { 8, 0 }, { -1.5f, 2.5f } };
        static const float kSeg[6] = { 0, 0, 10, 10, 5, 0 };
        static const int kCmd[2][3] = { { 1, 3, 0 }, { 1, 99, 0 } };
        uint32_t sub = b % 4;
        void *o = NULL, *g = NULL;
        HRESULT h1;
        SW_COLF col = { 0.25f, 0.5f, 1.0f, 1.0f };
        if (sub == 0) h1 = VCALL(S1.doc, DOC_PAINT, PFN_MakePaint)(S1.doc, kPaintTy[(d >> 1) % 4], &col, (d & 1) ? L"g1" : NULL, &o);
        else if (sub == 1) h1 = VCALL(S1.doc, DOC_DASH, PFN_MakeDash)(S1.doc, (d >> 1) % 4 ? kDash : NULL, (d >> 1) % 4, &o);
        else if (sub == 2) h1 = VCALL(S1.doc, DOC_POINTS, PFN_MakePoints)(S1.doc, kPts, (d >> 1) % 5, &o);
        else h1 = VCALL(S1.doc, DOC_PATH, PFN_MakePath)(S1.doc, kSeg, (d >> 1) % 7, kCmd[d & 1], (d >> 4) % 4, &o);
        if (FAILED(h1)) { com_rel(o); o = NULL; }
        com_clear(&S1.at[sub]);
        S1.at[sub] = o;
        const WCHAR *nm = (d & 32) ? L"width" : kObjAttr[sub];
        HRESULT h2 = o ? VCALL(e, EL_SETOBJ, PFN_SetAttrObj)(e, nm, o) : E_POINTER;
        HRESULT h3 = VCALL(e, EL_GETOBJ, PFN_GetAttrObj)(e, nm, kObjIid[sub], &g);
        long cnt = -1, cnt2 = -1;
        if (SUCCEEDED(h3) && g) {
            if (sub == 0) cnt = VCALL(g, PAINT_TYPE, PFN_IntGet)(g);
            else if (sub == 1) cnt = (long)VCALL(g, DASH_COUNT, PFN_U32Get)(g);
            else if (sub == 2) cnt = (long)VCALL(g, POINTS_COUNT, PFN_U32Get)(g);
            else { cnt = (long)VCALL(g, PATH_SEGS, PFN_U32Get)(g); cnt2 = (long)VCALL(g, PATH_CMDS, PFN_U32Get)(g); }
        }
        snprintf(v, vn, "aobj:%lu,d%lu:%08lX:%08lX:%08lX:c%ld,%ld,same%d", H(sub), H(d % 64), H(h1), H(h2), H(h3), cnt,
                 cnt2, g != NULL && g == o);
        com_rel(g);
        com_rel(e);
    } else if (op == 9) {
        void *stm = mem_stream(NULL, 0), *sub = NULL, *se = (c & 1) ? S1.el[d % 4] : NULL;
        ULARGE_INTEGER pos;
        LARGE_INTEGER z;
        char buf[2048];
        ULONG rd = 0;
        z.QuadPart = 0;
        pos.QuadPart = 0;
        if (!stm) { snprintf(v, vn, "ser:nostream"); return; }
        HRESULT h1 = VCALL(S1.doc, DOC_SERIAL, PFN_HrPtrPtr)(S1.doc, stm, se);
        VCALL(stm, STM_SEEK, PFN_StmSeek)(stm, z, 1 /* CUR */, &pos);
        VCALL(stm, STM_SEEK, PFN_StmSeek)(stm, z, 0 /* SET */, NULL);
        VCALL(stm, STM_READ, PFN_StmIo)(stm, buf, sizeof(buf), &rd);
        VCALL(stm, STM_SEEK, PFN_StmSeek)(stm, z, 0 /* SET */, NULL);
        HRESULT h2 = VCALL(S1.doc, DOC_DESER, PFN_HrPtrPtr)(S1.doc, stm, &sub);
        el_tag(SUCCEEDED(h2) ? sub : NULL, t1, sizeof(t1));
        snprintf(v, vn, "ser:e%d:%08lX:n%lu,h%08lX:%08lX:%s,k%d", se != NULL, H(h1), H((unsigned long)pos.QuadPart),
                 H(afnv(buf, rd)), H(h2), t1, SUCCEEDED(h2) ? el_kids(sub) : -1);
        com_rel(sub);
        com_rel(stm);
    } else if (op == 10) {
        const char *src = kSvgFrag[b % 6];
        void *stm = mem_stream(src, strlen(src)), *sub = NULL, *r = NULL;
        HRESULT h1 = stm ? VCALL(S1.doc, DOC_DESER, PFN_HrPtrPtr)(S1.doc, stm, &sub) : E_OUTOFMEMORY, h2 = S_FALSE;
        com_rel(stm);
        if (FAILED(h1)) { com_rel(sub); sub = NULL; }
        if (sub && (c & 1) && (r = svg_root()) != NULL) h2 = VCALL(r, EL_APPEND, PFN_HrPtr)(r, sub);
        el_tag(sub, t1, sizeof(t1));
        snprintf(v, vn, "deser:%lu:%08lX:%s:app%08lX,rk%d", H(b % 6), H(h1), t1, H(h2), r ? el_kids(r) : -1);
        com_rel(r);
        com_clear(&S1.el[slot]);
        S1.el[slot] = sub;
    } else {
        uint32_t sub = b % 3;
        if (sub == 0) {
            UINT32 n = VCALL(e, EL_SPECN, PFN_U32Get)(e);
            uint32_t h = 2166136261u;
            HRESULT hr = S_OK;
            for (UINT32 i = 0; i < n + 1 && i < 16; i++) {
                WCHAR nm[48];
                BOOL inh = 5;
                memset(nm, 0, sizeof(nm));
                hr = VCALL(e, EL_SPECNAME, PFN_SpecName)(e, i, nm, 48, &inh);
                if (SUCCEEDED(hr)) { h = fnv_acc(h, nm, wcslen(nm) * sizeof(WCHAR)); h = fnv_acc(h, &inh, sizeof(inh)); }
            }
            snprintf(v, vn, "specs:n%lu:h%08lX:last%08lX", H(n), H(h), H(hr));
        } else if (sub == 1) {
            const WCHAR *nm = kAttrNames[d % 8];
            HRESULT hr = VCALL(e, EL_REMATTR, PFN_RemAttr)(e, nm);
            snprintf(v, vn, "remattr:%lu:%08lX:sp%d,n%lu", H(d % 8), H(hr), VCALL(e, EL_ISSPEC, PFN_IsSpec)(e, nm, NULL),
                     H(VCALL(e, EL_SPECN, PFN_U32Get)(e)));
        } else {
            UINT64 t1v = 0, t2v = 0;
            VCALL(S1.dc, RT_BEGIN, PFN_Void)(S1.dc);
            VCALL(S1.dc5, DC5_DRAWSVG, PFN_SetPtr)(S1.dc5, S1.doc);
            HRESULT hr = VCALL(S1.dc, RT_END, PFN_EndDraw)(S1.dc, &t1v, &t2v);
            snprintf(v, vn, "draw:%08lX", H(hr));
        }
        com_rel(e);
    }
}

static void fuzz_d2d_svg(void)
{
    const uint64_t seed = 0x8101D2D15A6C0001ULL;
    HMODULE md = LoadLibraryA("d2d1.dll"), m3 = LoadLibraryA("d3d11.dll"), mo = LoadLibraryA("ole32.dll");
    char stage[48];
    LOAD(md, D2D1CreateFactory);
    LOAD(m3, D3D11CreateDevice);
    LOAD(mo, CreateStreamOnHGlobal);
    memset(&S1, 0, sizeof(S1));
    snprintf(stage, sizeof(stage), "noapi:%d%d%d", p_D2D1CreateFactory != NULL, p_D3D11CreateDevice != NULL,
             p_CreateStreamOnHGlobal != NULL);
    int ok = 0;
    if (p_D2D1CreateFactory && p_D3D11CreateDevice && p_CreateStreamOnHGlobal) {
        SW_SIZEU sz = { 64, 64 };
        SW_BMPPROPS1 bp = { 87 /* B8G8R8A8_UNORM */, 1 /* PREMULTIPLIED */, 96.0f, 96.0f, 1 /* TARGET */, NULL };
        HRESULT hr = p_D3D11CreateDevice(NULL, 5 /* WARP */, NULL, 0x20 /* BGRA_SUPPORT */, NULL, 0, 7, &S1.dev, NULL, NULL);
        int st = 1;
        if (SUCCEEDED(hr)) { st++; hr = com_qi(S1.dev, &SW_IID_DXGIDevice, &S1.dxgi); }
        if (SUCCEEDED(hr)) { st++; hr = p_D2D1CreateFactory(0 /* SINGLE_THREADED */, &SW_IID_D2DFactory4, NULL, &S1.fac); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S1.fac, F3_DEVICE, PFN_D2DMakeDevice)(S1.fac, S1.dxgi, &S1.dev2); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S1.dev2, DV2_DC, PFN_D2DMakeDC)(S1.dev2, 0, &S1.dc); }
        if (SUCCEEDED(hr)) { st++; hr = com_qi(S1.dc, &SW_IID_D2DDC5, &S1.dc5); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S1.dc, DC_BITMAP, PFN_D2DMakeBitmap)(S1.dc, sz, NULL, 0, &bp, &S1.bmp); }
        if (SUCCEEDED(hr)) VCALL(S1.dc, DC_TARGET, PFN_SetPtr)(S1.dc, S1.bmp);
        ok = SUCCEEDED(hr) && S1.bmp;
        snprintf(stage, sizeof(stage), "nodev:%d:%08lX", st, H(hr));
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.d2d_svg.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(12), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        if (step < 2) op = 0; /* start from a document */
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        svg_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S1.dc) VCALL(S1.dc, DC_TARGET, PFN_SetPtr)(S1.dc, NULL);
    svg_reset();
    com_clear(&S1.bmp);
    com_clear(&S1.dc5);
    com_clear(&S1.dc);
    com_clear(&S1.dev2);
    com_clear(&S1.fac);
    com_clear(&S1.dxgi);
    com_clear(&S1.dev);
}

/* =========================================================================
 * DOMAIN 2: kernel32/ntdll VirtualAlloc unaligned/low addresses + synchronous ReadDirectoryChangesW cancel (200 steps)
 * ========================================================================= */
typedef LONG SW_NTSTATUS;
static SW_NTSTATUS (WINAPI *p_NtAllocateVirtualMemory)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
static SW_NTSTATUS (WINAPI *p_NtFreeVirtualMemory)(HANDLE, void **, SIZE_T *, ULONG);
static SW_NTSTATUS (WINAPI *p_NtQueryVirtualMemory)(HANDLE, void *, int, void *, SIZE_T, SIZE_T *);
static BOOL (WINAPI *p_CancelSynchronousIo)(HANDLE);
static BOOL (WINAPI *p_CancelIoEx)(HANDLE, LPOVERLAPPED);

/* Fixed request addresses: below 64K, unaligned inside the usual free low range, KUSER_SHARED_DATA, and 0. */
static const ULONG_PTR kVaAddr[8] = { 0x1000, 0xFFFF, 0x10008000, 0x10001234, 0x20000000, 0x2000F001, 0, 0x7FFE0000 };
static const SIZE_T kVaSize[5] = { 0x1000, 1, 0x10000, 0x12345, 0 };
/* No MEM_RESET at fixed addresses: it could discard another allocation's data (op 5 resets only our slot). */
static const DWORD kVaType[6] = { MEM_RESERVE, MEM_RESERVE | MEM_COMMIT, MEM_COMMIT, MEM_RESERVE | MEM_TOP_DOWN,
                                  MEM_RESET_UNDO, 0x1 };
static const DWORD kVaProt[8] = { PAGE_READWRITE, PAGE_NOACCESS, PAGE_EXECUTE_READ, 0, PAGE_READWRITE | PAGE_GUARD,
                                  PAGE_READONLY | PAGE_NOCACHE, PAGE_WRITECOPY, 0x7 };
static const SIZE_T kVaOff[6] = { 0, 0x1000, 0x1234, 0xFFFF, 0x10000, 0x12FFF };

static struct {
    BYTE *base[4];
    SIZE_T size[4];
    WCHAR dir[MAX_PATH];
    int dir_ok;
    HANDLE thr, hdir;
    volatile LONG done, cancel_ok, esc;
    volatile DWORD cancel_err;
    int mode;
} S2;

static void va_drop(int i)
{
    if (S2.base[i]) VirtualFree(S2.base[i], 0, MEM_RELEASE);
    S2.base[i] = NULL;
    S2.size[i] = 0;
}

/* VirtualQuery summary; addresses relative to the slot base (never absolute). */
static int vq_str(const void *addr, const BYTE *rel, char *o, size_t on)
{
    MEMORY_BASIC_INFORMATION mbi;
    memset(&mbi, 0, sizeof(mbi));
    SIZE_T r = VirtualQuery(addr, &mbi, sizeof(mbi));
    if (!r) return snprintf(o, on, "q0:%lu", H(GetLastError()));
    /* Free regions and foreign queries: their extent depends on the address-space layout. */
    if (!rel || mbi.State == MEM_FREE) return snprintf(o, on, "st%lX,pr%lX,ty%lX", H(mbi.State), H(mbi.Protect), H(mbi.Type));
    return snprintf(o, on, "st%lX,pr%lX,ty%lX,ap%lX,rs%lX,bo%ld,ab%ld", H(mbi.State), H(mbi.Protect), H(mbi.Type),
                    H(mbi.AllocationProtect), H(mbi.RegionSize), (long)((BYTE *)mbi.BaseAddress - rel),
                    (long)((BYTE *)mbi.AllocationBase - rel));
}

static DWORD WINAPI dw_helper(LPVOID p)
{
    DWORD t0 = GetTickCount();
    (void)p;
    while (!S2.done) {
        Sleep(4);
        DWORD el = GetTickCount() - t0;
        if (el > 100 && !S2.esc) S2.esc = 1;          /* the chosen cancel never took: fall back to CancelIoEx */
        if (el > 400 && S2.esc == 1) {                /* nothing cancels it: wake it with a directory change */
            WCHAR f[MAX_PATH + 16];
            _snwprintf(f, MAX_PATH + 16, L"%ls\\wake.tmp", S2.dir);
            f[MAX_PATH + 15] = 0;
            HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
            S2.esc = 2;
        }
        BOOL r = (S2.mode == 1 && !S2.esc) ? p_CancelSynchronousIo(S2.thr) : p_CancelIoEx(S2.hdir, NULL);
        DWORD e = GetLastError();
        if (r) { S2.cancel_ok = 1; break; }
        if (e != ERROR_NOT_FOUND && !S2.cancel_err) S2.cancel_err = e;
    }
    return 0;
}

/* Synchronous ReadDirectoryChangesW on a quiet directory; a helper thread cancels it (or it fails at once). */
static void dw_case(uint32_t var, uint32_t sub, char *v, size_t vn)
{
    static DWORD buf[0x4000]; /* 64 KB: the largest length a case passes must be backed by real memory */
    WCHAR f[MAX_PATH + 16];
    DWORD filter = FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_DIR_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE;
    DWORD cb = sizeof(buf), got = 0xFFFF;
    BYTE *bp = (BYTE *)buf;
    _snwprintf(f, MAX_PATH + 16, L"%ls\\file.tmp", S2.dir);
    f[MAX_PATH + 15] = 0;
    if (var == 4) {
        HANDLE c = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (c != INVALID_HANDLE_VALUE) CloseHandle(c);
        S2.hdir = CreateFileW(f, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                              OPEN_EXISTING, 0, NULL);
    } else {
        S2.hdir = CreateFileW(S2.dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                              OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    }
    if (S2.hdir == INVALID_HANDLE_VALUE) { snprintf(v, vn, "rdcw:v%lu:open%lu", H(var), H(GetLastError())); return; }
    if (var == 2) filter = 0;
    if (var == 3) bp += 2;
    if (var == 5) cb = 0;
    if (var == 6) cb = 0x10000;
    if (var == 7) filter |= 0x80000000u;
    S2.done = 0; S2.cancel_ok = 0; S2.esc = 0; S2.cancel_err = 0;
    S2.mode = (var == 1 || var == 6) ? 1 : 0;
    HANDLE t = CreateThread(NULL, 0, dw_helper, NULL, 0, NULL);
    SetLastError(0);
    BOOL r = t ? ReadDirectoryChangesW(S2.hdir, bp, cb, sub & 1, filter, &got, NULL, NULL) : FALSE;
    DWORD e = GetLastError();
    S2.done = 1;
    if (t) { WaitForSingleObject(t, INFINITE); CloseHandle(t); }
    SetLastError(0);
    BOOL r2 = p_CancelIoEx(S2.hdir, NULL);
    DWORD e2 = GetLastError();
    CloseHandle(S2.hdir);
    S2.hdir = NULL;
    DeleteFileW(f);
    _snwprintf(f, MAX_PATH + 16, L"%ls\\wake.tmp", S2.dir);
    f[MAX_PATH + 15] = 0;
    DeleteFileW(f);
    snprintf(v, vn, "rdcw:v%lu,s%lu:%d:%lu:b%lu:cx%d,%lu,wake%d:after%d,%lu", H(var), H(sub & 1), r, H(r ? 0 : e),
             H(r ? got : 0), (int)S2.cancel_ok, H(S2.cancel_err), S2.esc == 2, r2, H(e2));
}

static void vm_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char q[96];
    int slot = (int)(a % 4);
    BYTE *base = S2.base[slot];
    if (op == 0 || op == 7) {
        /* op 7 keeps to valid requests at the unaligned/free addresses so slots get populated */
        uint32_t ai = op == 7 ? 2 + b % 5 : b % 8, si = op == 7 ? 2 + c % 2 : c % 5;
        ULONG_PTR ad = kVaAddr[ai];
        SIZE_T sz = kVaSize[si];
        DWORD ty = op == 7 ? kVaType[(c >> 3) % 2] : kVaType[(c >> 3) % 6], pr = op == 7 ? PAGE_READWRITE : kVaProt[d % 8];
        va_drop(slot);
        SetLastError(0);
        BYTE *r = (BYTE *)VirtualAlloc((void *)ad, sz, ty, pr);
        DWORD e = GetLastError();
        if (!r) { snprintf(v, vn, "alloc:a%lu,s%lu,t%lX,p%lX:0:%lu", H(ai), H(si), H(ty), H(pr), H(e)); return; }
        if (ty == MEM_RESET_UNDO) { snprintf(v, vn, "alloc:a%lu,s%lu,t%lX,p%lX:reset", H(ai), H(si), H(ty), H(pr)); return; }
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof(mbi));
        VirtualQuery(r, &mbi, sizeof(mbi));
        if (mbi.AllocationBase != r) { /* committed inside another slot's reservation: that slot owns it */
            snprintf(v, vn, "alloc:a%lu,s%lu,t%lX,p%lX:1:inner", H(ai), H(si), H(ty), H(pr));
            return;
        }
        S2.base[slot] = r;
        S2.size[slot] = sz;
        vq_str(r, r, q, sizeof(q));
        if (ad) snprintf(v, vn, "alloc:a%lu,s%lu,t%lX,p%lX:1:off%ld:%s", H(ai), H(si), H(ty), H(pr),
                         (long)((ULONG_PTR)r - ad), q);
        else snprintf(v, vn, "alloc:a%lu,s%lu,t%lX,p%lX:1:al%d:%s", H(ai), H(si), H(ty), H(pr),
                      ((ULONG_PTR)r & 0xFFFF) == 0, q);
    } else if (op == 1) {
        SIZE_T off = kVaOff[b % 6];
        if (!base) { vq_str((void *)(ULONG_PTR)0x30000000u, NULL, q, sizeof(q)); snprintf(v, vn, "query:empty:%s", q); return; }
        vq_str(base + off, base, q, sizeof(q));
        snprintf(v, vn, "query:%d,o%lX:%s", slot, H(off), q);
    } else if (op == 2) {
        static const SIZE_T kCs[3] = { 1, 0x2000, 0x20000 };
        if (!base) { snprintf(v, vn, "commit:empty"); return; }
        SIZE_T off = (b & 1) ? 0x1234 : 0xFFFF;
        DWORD pr = kVaProt[d % 8];
        SetLastError(0);
        BYTE *r = (BYTE *)VirtualAlloc(base + off, kCs[c % 3], MEM_COMMIT, pr);
        DWORD e = GetLastError();
        vq_str(base + off, base, q, sizeof(q));
        snprintf(v, vn, "commit:o%lX,s%lu,p%lX:%ld:%lu:%s", H(off), H(c % 3), H(pr), r ? (long)(r - base) : -1L,
                 H(r ? 0 : e), q);
    } else if (op == 3) {
        if (!base) { snprintf(v, vn, "protect:empty"); return; }
        SIZE_T off = kVaOff[b % 6];
        DWORD pr = kVaProt[d % 8], old = 0xFFFF;
        SetLastError(0);
        BOOL r = VirtualProtect(base + off, (c & 1) ? 0x1000 : 1, pr, (c & 2) ? NULL : &old);
        DWORD e = GetLastError();
        snprintf(v, vn, "protect:o%lX,p%lX,n%d:%d:%lu:old%lX", H(off), H(pr), (c & 2) != 0, r, H(r ? 0 : e), H(old));
    } else if (op == 4) {
        static const DWORD kFt[5] = { MEM_RELEASE, MEM_DECOMMIT, MEM_RELEASE, MEM_DECOMMIT | MEM_RELEASE, MEM_RELEASE };
        uint32_t fv = b % 5;
        if (!base) { SetLastError(0); BOOL r = VirtualFree(NULL, 0, MEM_RELEASE); snprintf(v, vn, "free:empty:%d:%lu", r, H(GetLastError())); return; }
        BYTE *ad = (fv == 2) ? base + 0x1000 : base;
        SIZE_T sz = (fv == 1) ? 0x1000 : (fv == 4) ? 0x1000 : 0;
        SetLastError(0);
        BOOL r = VirtualFree(ad, sz, kFt[fv]);
        DWORD e = GetLastError();
        vq_str(base, base, q, sizeof(q));
        if (r && (kFt[fv] & MEM_RELEASE)) { S2.base[slot] = NULL; S2.size[slot] = 0; snprintf(q, sizeof(q), "gone"); }
        snprintf(v, vn, "free:%lu:%d:%lu:%s", H(fv), r, H(r ? 0 : e), q);
    } else if (op == 5) {
        uint32_t mv = b % 6;
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T r = 0;
        void *pr = NULL;
        BOOL br = FALSE;
        DWORD old = 0;
        SetLastError(0);
        if (mv == 0) r = VirtualQuery(base ? base : (void *)&mbi, &mbi, 0);
        else if (mv == 1) r = VirtualQuery((void *)(ULONG_PTR)(sizeof(void *) == 8 ? (ULONG_PTR)0x7FFFFFFF0000ull : 0xFFFF0000u), &mbi, sizeof(mbi));
        else if (mv == 2) pr = VirtualAlloc(NULL, 0, MEM_RESERVE, PAGE_READWRITE);
        else if (mv == 3) { /* protect a region this step just released: never someone else's memory */
            void *f = VirtualAlloc(NULL, 0x1000, MEM_RESERVE, PAGE_READWRITE);
            if (f) VirtualFree(f, 0, MEM_RELEASE);
            SetLastError(0);
            br = f ? VirtualProtect(f, 0x1000, PAGE_READONLY, &old) : FALSE;
        }
        else if (mv == 4) pr = base ? VirtualAlloc(base, 0x1000, MEM_RESET, PAGE_NOACCESS) : NULL;
        else pr = base ? VirtualAlloc(base, 0x1000, MEM_RESET_UNDO, PAGE_READWRITE) : NULL;
        DWORD e = GetLastError();
        if (pr && mv == 2) VirtualFree(pr, 0, MEM_RELEASE);
        snprintf(v, vn, "edge:%lu:b%d:%lu,%d,%ld,%d:%lu", H(mv), base != NULL, H((unsigned long)r), br,
                 pr ? (long)((BYTE *)pr - base) : -1L, (int)(mv >= 4 && base), H(e));
    } else if (op == 6) {
        if (!S2.dir_ok) { snprintf(v, vn, "rdcw:nodir"); return; }
        dw_case(b % 8, c, v, vn);
    } else {
        static const ULONG_PTR kNtAddr[4] = { 0x1000, 0xFFFF, 0x10000, 0 };
        static const ULONG_PTR kZb[5] = { 0, 1, 21, 22, 31 };
        uint32_t nv = b % 3;
        if (nv == 0) {
            void *ad = (void *)kNtAddr[c % 4];
            SIZE_T sz = 0x1000;
            ULONG_PTR zb = kZb[d % 5];
            SW_NTSTATUS s = p_NtAllocateVirtualMemory(GetCurrentProcess(), &ad, zb, &sz, MEM_RESERVE, PAGE_READWRITE);
            int low = s >= 0 && zb && ((ULONG_PTR)ad >> (32 - (zb > 31 ? 31 : zb))) == 0;
            if (s >= 0 && ad) { SIZE_T z = 0; p_NtFreeVirtualMemory(GetCurrentProcess(), &ad, &z, MEM_RELEASE); }
            snprintf(v, vn, "ntalloc:a%lu,z%lu:%08lX:sz%lX,low%d", H(c % 4), H(zb), H(s), H(s >= 0 ? sz : 0), low);
        } else if (nv == 1) {
            MEMORY_BASIC_INFORMATION mbi;
            SIZE_T ret = 0xFFFF, len = (c & 1) ? sizeof(mbi) - 1 : (c & 2) ? 0 : sizeof(mbi);
            SW_NTSTATUS s = p_NtQueryVirtualMemory(GetCurrentProcess(), base ? (void *)base : (void *)&mbi,
                                                   (int)((d % 3) == 2 ? 77 : 0), &mbi, len, &ret);
            snprintf(v, vn, "ntquery:c%lu,l%lu:%08lX:r%lu", H(d % 3), H(c % 4), H(s), H(s >= 0 ? (unsigned long)ret : 0));
        } else {
            void *ad = base;
            SIZE_T sz = (c & 1) ? 0x1000 : 0;
            ULONG ft = (d % 3) == 0 ? 0x1234 : (d % 3) == 1 ? MEM_DECOMMIT : MEM_DECOMMIT | MEM_RELEASE;
            SW_NTSTATUS s = base ? p_NtFreeVirtualMemory(GetCurrentProcess(), &ad, &sz, ft) : (SW_NTSTATUS)-1;
            snprintf(v, vn, "ntfree:b%d,s%lu,t%lX:%08lX:ad%ld,sz%lX", base != NULL, H(c & 1), H(ft), H(s),
                     (s >= 0 && ad) ? (long)((BYTE *)ad - base) : -1L, H(s >= 0 ? sz : 0));
        }
    }
}

static void fuzz_k32_vm_dw(void)
{
    const uint64_t seed = 0x8102B32F4D1A0001ULL;
    HMODULE k = GetModuleHandleW(L"kernel32.dll"), n = GetModuleHandleW(L"ntdll.dll");
    LOAD(n, NtAllocateVirtualMemory); LOAD(n, NtFreeVirtualMemory); LOAD(n, NtQueryVirtualMemory);
    LOAD(k, CancelSynchronousIo); LOAD(k, CancelIoEx);
    int ok = p_NtAllocateVirtualMemory && p_NtFreeVirtualMemory && p_NtQueryVirtualMemory && p_CancelSynchronousIo &&
             p_CancelIoEx;
    memset(&S2, 0, sizeof(S2));
    WCHAR tmp[MAX_PATH];
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    if (tn && tn < MAX_PATH - 40) {
        _snwprintf(S2.dir, MAX_PATH, L"%lssw81dw_%lu", tmp, (unsigned long)GetCurrentProcessId());
        S2.dir[MAX_PATH - 1] = 0;
        S2.dir_ok = CreateDirectoryW(S2.dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS;
    }
    if (!DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &S2.thr, 0, FALSE,
                         DUPLICATE_SAME_ACCESS))
        S2.thr = NULL;
    if (!S2.thr) S2.dir_ok = 0;

    for (volatile int step = 0; step < 200; step++) {
        char k2[40], v[256];
        snprintf(k2, sizeof(k2), "fuzz.k32_vm_dw.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(9), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k2, "noapi", "0", "-"); continue; }
        vm_step(op, a, b, c, d, v, sizeof(v));
        emit(k2, v, "0", "-");
        STEP_END(k2)
    }
    for (int i = 0; i < 4; i++) va_drop(i);
    if (S2.dir_ok) RemoveDirectoryW(S2.dir);
    if (S2.thr) CloseHandle(S2.thr);
}

/* =========================================================================
 * DOMAIN 3: msvcrt/ucrtbase MBCS string functions under Shift-JIS, GBK, UTF-8 and SBCS code pages (200 steps)
 * ========================================================================= */
typedef const unsigned char *SW_US;
typedef void (__cdecl *SW_IPH)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);
typedef struct {
    int (__cdecl *setmbcp)(int);
    int (__cdecl *getmbcp)(void);
    size_t (__cdecl *mbslen)(SW_US);
    size_t (__cdecl *mbsnbcnt)(SW_US, size_t);
    size_t (__cdecl *mbsnccnt)(SW_US, size_t);
    unsigned char *(__cdecl *mbschr)(SW_US, unsigned int);
    unsigned char *(__cdecl *mbsrchr)(SW_US, unsigned int);
    unsigned char *(__cdecl *mbsstr)(SW_US, SW_US);
    unsigned char *(__cdecl *mbspbrk)(SW_US, SW_US);
    int (__cdecl *mbscmp)(SW_US, SW_US);
    int (__cdecl *mbsicmp)(SW_US, SW_US);
    int (__cdecl *mbsncmp)(SW_US, SW_US, size_t);
    int (__cdecl *ismbblead)(unsigned int);
    int (__cdecl *ismbbtrail)(unsigned int);
    unsigned int (__cdecl *mbsnextc)(SW_US);
    unsigned char *(__cdecl *mbsinc)(SW_US);
    unsigned char *(__cdecl *mbsdec)(SW_US, SW_US);
    int *(__cdecl *errno_)(void);
    SW_IPH (__cdecl *setiph)(SW_IPH);
} SW_CRT;

static SW_CRT S3[2];

#define CRTLD(c, m, f, nm) do { FARPROC fp_ = (m) ? GetProcAddress((m), nm) : NULL; memcpy(&(c)->f, &fp_, sizeof(fp_)); } while (0)

/* A parameter the CRT rejects must return an error, not end the process (ucrtbase's default handler fail-fasts). */
static void __cdecl sw_iph(const wchar_t *e, const wchar_t *f, const wchar_t *fi, unsigned l, uintptr_t r)
{
    (void)e; (void)f; (void)fi; (void)l; (void)r;
}

static int crt_load(SW_CRT *c, const char *dll)
{
    HMODULE m = LoadLibraryA(dll);
    CRTLD(c, m, setmbcp, "_setmbcp"); CRTLD(c, m, getmbcp, "_getmbcp"); CRTLD(c, m, mbslen, "_mbslen");
    CRTLD(c, m, mbsnbcnt, "_mbsnbcnt"); CRTLD(c, m, mbsnccnt, "_mbsnccnt"); CRTLD(c, m, mbschr, "_mbschr");
    CRTLD(c, m, mbsrchr, "_mbsrchr"); CRTLD(c, m, mbsstr, "_mbsstr"); CRTLD(c, m, mbspbrk, "_mbspbrk");
    CRTLD(c, m, mbscmp, "_mbscmp"); CRTLD(c, m, mbsicmp, "_mbsicmp"); CRTLD(c, m, mbsncmp, "_mbsncmp");
    CRTLD(c, m, ismbblead, "_ismbblead"); CRTLD(c, m, ismbbtrail, "_ismbbtrail"); CRTLD(c, m, mbsnextc, "_mbsnextc");
    CRTLD(c, m, mbsinc, "_mbsinc"); CRTLD(c, m, mbsdec, "_mbsdec"); CRTLD(c, m, errno_, "_errno");
    CRTLD(c, m, setiph, "_set_invalid_parameter_handler");
    if (!c->setmbcp || !c->getmbcp || !c->mbslen || !c->mbsnbcnt || !c->mbsnccnt || !c->mbschr || !c->mbsrchr ||
        !c->mbsstr || !c->mbspbrk || !c->mbscmp || !c->mbsicmp || !c->mbsncmp || !c->ismbblead || !c->ismbbtrail ||
        !c->mbsnextc || !c->mbsinc || !c->mbsdec || !c->errno_ || !c->setiph)
        return 0;
    c->setiph(sw_iph);
    c->setmbcp(932);
    return 1;
}

/* Byte strings: ASCII, Shift-JIS (incl. trail byte 0x5C), GBK, UTF-8, trailing and lone lead bytes. */
static const char *const kMbs[10] = {
    "abc", "\x82\xa0\x82\xa2x", "a\x81", "\x81\x40\x81\x5c\x5c", "\xc4\xe3\xba\xc3!", "\xe3\x81\x82z", "", "\x81",
    "AbC\x82\x60", "\xa4\x40\x41\x81\x7f",
};
static const int kMbcp[8] = { 932, 936, 65001, 0, 1252, 949, 12345, 950 };
static const unsigned int kMbCh[8] = { 'a', 'x', 0, 0x82a2, 0x81, 0x5c, 0xc4e3, 0x8140 };
static const unsigned int kMbByte[13] = { 0x41, 0x81, 0x9F, 0xA0, 0xE0, 0xFC, 0xFE, 0x40, 0x7F, 0x80, 0x5C, 0x181, 0xFF };
static const size_t kMbN[6] = { 0, 1, 2, 3, 5, 100 };

static long mb_off(const unsigned char *p, const unsigned char *base)
{
    if (!p) return -1;
    if (p < base || p > base + 40) return -999;
    return (long)(p - base);
}

/* Sign of a comparison; _NLSCMPERROR (INT_MAX) stays visible as 9. */
static int cmp_norm(int r) { return r == 0x7FFFFFFF ? 9 : r < 0 ? -1 : r > 0; }

static void mbcs_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    SW_CRT *m = &S3[a & 1];
    unsigned char s1[48], s2[48];
    uint32_t i1 = b % 10, i2 = c % 10;
    memset(s1, 0, sizeof(s1));
    memset(s2, 0, sizeof(s2));
    memcpy(s1, kMbs[i1], strlen(kMbs[i1]));
    memcpy(s2, kMbs[i2], strlen(kMbs[i2]));
    int cp = m->getmbcp();
    int n = 0;
    *m->errno_() = 0;
    if (op == 0) {
        int r = m->setmbcp(kMbcp[d % 8]);
        int e = *m->errno_();
        snprintf(v, vn, "c%lu:cp%d:setmbcp(%d)=%d:e%d:now%d", H(a & 1), cp, kMbcp[d % 8], r, e, m->getmbcp());
        return;
    }
    n = snprintf(v, vn, "c%lu:cp%d:s%lu,%lu:", H(a & 1), cp, H(i1), H(i2));
    char *o = v + n;
    size_t on = vn - (size_t)n;
    size_t len = strlen((const char *)s1), k = len ? d % (len + 1) : 0;
    switch (op) {
    case 1: { size_t r = m->mbslen(s1); snprintf(o, on, "len=%lu", H(r)); break; }
    case 2: { size_t r = m->mbsnbcnt(s1, kMbN[d % 6]); snprintf(o, on, "nbcnt(%lu)=%lu", H(kMbN[d % 6]), H(r)); break; }
    case 3: { size_t r = m->mbsnccnt(s1, kMbN[d % 6]); snprintf(o, on, "nccnt(%lu)=%lu", H(kMbN[d % 6]), H(r)); break; }
    case 4: snprintf(o, on, "chr(%X)=%ld", kMbCh[d % 8], mb_off(m->mbschr(s1, kMbCh[d % 8]), s1)); break;
    case 5: snprintf(o, on, "rchr(%X)=%ld", kMbCh[d % 8], mb_off(m->mbsrchr(s1, kMbCh[d % 8]), s1)); break;
    case 6:
        if (d % 7 == 0) snprintf(o, on, "str(null)=%ld", mb_off(m->mbsstr(s1, NULL), s1));
        else { size_t l2 = strlen((const char *)s2); snprintf(o, on, "str@%lu=%ld", H(l2 ? d % (l2 + 1) : 0), mb_off(m->mbsstr(s1, s2 + (l2 ? d % (l2 + 1) : 0)), s1)); }
        break;
    case 7: snprintf(o, on, "pbrk=%ld", mb_off(m->mbspbrk(s1, s2), s1)); break;
    case 8:
        if (d % 7 == 0) snprintf(o, on, "cmp(null)=%d", cmp_norm(m->mbscmp(NULL, s2)));
        else snprintf(o, on, "cmp=%d", cmp_norm(m->mbscmp(s1, s2)));
        break;
    case 9: snprintf(o, on, "icmp=%d", cmp_norm(m->mbsicmp(s1, s2))); break;
    case 10: snprintf(o, on, "ncmp(%lu)=%d", H(kMbN[d % 6]), cmp_norm(m->mbsncmp(s1, s2, kMbN[d % 6]))); break;
    case 11: snprintf(o, on, "lead(%X)=%d", kMbByte[d % 13], m->ismbblead(kMbByte[d % 13]) != 0); break;
    case 12: snprintf(o, on, "trail(%X)=%d", kMbByte[d % 13], m->ismbbtrail(kMbByte[d % 13]) != 0); break;
    case 13: snprintf(o, on, "nextc@%lu=%X", H(k), m->mbsnextc(s1 + k)); break;
    case 14: snprintf(o, on, "inc@%lu=%ld", H(k), mb_off(m->mbsinc(s1 + k), s1)); break;
    default: snprintf(o, on, "dec@%lu=%ld", H(k), mb_off(m->mbsdec(s1, s1 + k), s1)); break;
    }
    n = (int)strlen(v);
    if ((size_t)n + 8 < vn) snprintf(v + n, vn - (size_t)n, ":e%d", *m->errno_());
}

static void fuzz_crt_mbcs(void)
{
    const uint64_t seed = 0x8103C47B5E2D0001ULL;
    memset(S3, 0, sizeof(S3));
    int ok0 = crt_load(&S3[0], "msvcrt.dll"), ok1 = crt_load(&S3[1], "ucrtbase.dll");

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.crt_mbcs.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(16), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!((a & 1) ? ok1 : ok0)) { emit(k, (a & 1) ? "noapi:ucrtbase" : "noapi:msvcrt", "0", "-"); continue; }
        mbcs_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (ok0) S3[0].setmbcp(-3 /* _MB_CP_ANSI */);
    if (ok1) S3[1].setmbcp(-3);
}

/* =========================================================================
 * DOMAIN 4: wininet offline session cookies + urlmon IUri/CoInternetCombineUrlEx/CoInternetParseIUri (200 steps)
 * ========================================================================= */
static BOOL (WINAPI *p_InternetSetCookieW)(LPCWSTR, LPCWSTR, LPCWSTR);
static DWORD (WINAPI *p_InternetSetCookieExW)(LPCWSTR, LPCWSTR, LPCWSTR, DWORD, DWORD_PTR);
static BOOL (WINAPI *p_InternetGetCookieW)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD);
static BOOL (WINAPI *p_InternetGetCookieExW)(LPCWSTR, LPCWSTR, LPWSTR, LPDWORD, DWORD, LPVOID);
static BOOL (WINAPI *p_IsDomainLegalCookieDomainW)(LPCWSTR, LPCWSTR);
static BOOL (WINAPI *p_IsDomainLegalCookieDomainA)(LPCSTR, LPCSTR);
static HRESULT (WINAPI *p_CreateUri)(LPCWSTR, DWORD, DWORD_PTR, void **);
static HRESULT (WINAPI *p_CoInternetCombineUrlEx)(void *, LPCWSTR, DWORD, void **, DWORD_PTR);
static HRESULT (WINAPI *p_CoInternetParseIUri)(void *, int, DWORD, LPWSTR, DWORD, DWORD *, DWORD_PTR);
static void (WINAPI *p_SysFreeString)(WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_UriPropB)(void *, int, WCHAR **, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_UriPropL)(void *, int, DWORD *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_UriDw)(void *, DWORD *);
enum { URI_PROPB = 3, URI_PROPL = 4, URI_HOSTTYPE = 22, URI_PORT = 23 };

/* Fake host only: session cookies (no future expiry) never reach the persistent store. */
static const WCHAR *const kCkUrl[10] = {
    L"http://sw81.example/a", L"http://sw81.example/ab", L"http://sw81.example/a/b/c", L"https://sw81.example/",
    L"http://www.sw81.example/", L"http://sw81.example:8080/a", L"ftp://sw81.example/", L"notaurl", L"", NULL,
};
static const WCHAR *const kCkName[6] = { NULL, L"a", L"b\r\nc", L"sw81", L"", L"x;y" };
static const WCHAR *const kCkData[8] = {
    L"1", L"v; path=/a", L"v2; path=/ab", L"q; domain=.sw81.example", L"z\r\nInjected: 1", L"", L"=",
    L"w; expires=Thu, 01-Jan-1970 00:00:01 GMT",
};
static const DWORD kCkFlags[5] = { 0, 0x2000 /* HTTPONLY */, 0x10 /* THIRD_PARTY */, 0x80000 /* NON_SCRIPT */, 0x40000000 };
static const WCHAR *const kDom[8][2] = {
    { L"example.com", L"www.example.com" }, { L"com", L"example.com" }, { L"co.uk", L"example.co.uk" },
    { L".example.com", L"www.example.com" }, { L"", L"x" }, { L"example.com", L"example.com" },
    { L"other.org", L"www.example.com" }, { L"www.example.com", L"example.com" },
};
static const WCHAR *const kUri[11] = {
    L"http://user:pw@Sw81.Example:80/a/./b/../c?q=1#frag", L"https://[::1]:443/x", L"file:///C:/dir/f.txt",
    L"mailto:a@b.c", L"http://192.168.0.1:65536/", L"rel/path?x", L"http://xn--bcher-kva.example/",
    L"http://ex ample.com/", L"javascript:alert(1)", L"", L"*:foo",
};
static const DWORD kUriFlags[7] = { 0, 0x1, 0x10, 0x110, 0x4, 0x8, 0x200 };
static const WCHAR *const kRel[8] = { L"../x", L"?q", L"#f", L"//other.example/p", L"http://abs.example/", L"",
                                      L"a b", L"/root" };
static const DWORD kCombFlags[5] = { 0, 0x08000000, 0x00010000, 0x02000000, 0x1 };
static const int kParseAct[16] = { 1, 2, 4, 5, 6, 7, 8, 9, 12, 13, 14, 15, 16, 18, 19, 99 };

static struct { void *uri[4]; } S4;

static void ck_log(BOOL r, DWORD e, DWORD len, const WCHAR *buf, char *o, size_t on)
{
    char t[48];
    w2a(r ? buf : NULL, 64, t, sizeof(t));
    snprintf(o, on, "%d:%lu:l%lu:h%08lX:'%s'", r, H(r ? 0 : e), H(len), H(r && buf ? wfnv(buf) : 0), t);
}

static void inet_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    WCHAR buf[512];
    char t[48];
    uint32_t slot = a % 4;
    memset(buf, 0, sizeof(buf));
    if (op <= 1) {
        uint32_t ui = b % 10, ni = c % 6, di = d % 8;
        SetLastError(0);
        BOOL r = p_InternetSetCookieW(kCkUrl[ui], kCkName[ni], kCkData[di]);
        snprintf(v, vn, "set:u%lu,n%lu,d%lu:%d:%lu", H(ui), H(ni), H(di), r, H(r ? 0 : GetLastError()));
    } else if (op == 2) {
        uint32_t ui = b % 10, ni = c % 6, di = d % 8, fi = (d >> 3) % 5;
        SetLastError(0);
        DWORD r = p_InternetSetCookieExW(kCkUrl[ui], kCkName[ni], kCkData[di], kCkFlags[fi], 0);
        snprintf(v, vn, "setex:u%lu,n%lu,d%lu,f%lX:%lu:%lu", H(ui), H(ni), H(di), H(kCkFlags[fi]), H(r),
                 H(r ? 0 : GetLastError()));
    } else if (op == 3 || op == 4) {
        static const DWORD kCap[4] = { 0, 1, 8, 512 };
        uint32_t ui = b % 10, ni = c % 6, ci = d % 4;
        DWORD len = kCap[ci];
        SetLastError(0);
        BOOL r = p_InternetGetCookieW(kCkUrl[ui], kCkName[ni], ci ? buf : NULL, &len);
        DWORD e = GetLastError();
        int n = snprintf(v, vn, "get:u%lu,n%lu,c%lu:", H(ui), H(ni), H(ci));
        ck_log(r, e, len, ci ? buf : NULL, v + n, vn - (size_t)n);
    } else if (op == 5) {
        uint32_t ui = b % 10, fi = c % 5;
        DWORD len = 512;
        SetLastError(0);
        BOOL r = p_InternetGetCookieExW(kCkUrl[ui], (d & 1) ? L"a" : NULL, buf, &len, kCkFlags[fi], NULL);
        DWORD e = GetLastError();
        int n = snprintf(v, vn, "getex:u%lu,n%lu,f%lX:", H(ui), H(d & 1), H(kCkFlags[fi]));
        ck_log(r, e, len, buf, v + n, vn - (size_t)n);
    } else if (op == 6) {
        uint32_t di = b % 8;
        char a1[32], a2[32];
        w2a(kDom[di][0], 32, a1, sizeof(a1));
        w2a(kDom[di][1], 32, a2, sizeof(a2));
        SetLastError(0);
        BOOL rw = p_IsDomainLegalCookieDomainW ? p_IsDomainLegalCookieDomainW(kDom[di][0], kDom[di][1]) : -1;
        DWORD ew = GetLastError();
        SetLastError(0);
        BOOL ra = p_IsDomainLegalCookieDomainA ? p_IsDomainLegalCookieDomainA(a1, a2) : -1;
        DWORD ea = GetLastError();
        snprintf(v, vn, "legal:%lu:w%d,%lu:a%d,%lu", H(di), rw, H(rw == 1 ? 0 : ew), ra, H(ra == 1 ? 0 : ea));
    } else if (op == 7) {
        uint32_t ui = b % 11, fi = c % 7, pi = d % 17;
        void *u = NULL;
        WCHAR *bs = NULL;
        DWORD port = 0xFFFF, ht = 0xFFFF, pl = 0xFFFF;
        HRESULT h1 = p_CreateUri(kUri[ui], kUriFlags[fi], 0, &u), h2 = E_FAIL, h3 = E_FAIL, h4 = E_FAIL, h5 = E_FAIL;
        if (FAILED(h1)) { com_rel(u); u = NULL; }
        if (u) {
            h2 = VCALL(u, URI_PROPB, PFN_UriPropB)(u, (int)pi, &bs, (d & 32) ? 0x1 : 0);
            h3 = VCALL(u, URI_PROPL, PFN_UriPropL)(u, (int)pi, &pl, 0);
            h4 = VCALL(u, URI_PORT, PFN_UriDw)(u, &port);
            h5 = VCALL(u, URI_HOSTTYPE, PFN_UriDw)(u, &ht);
        }
        w2a(SUCCEEDED(h2) ? bs : NULL, 64, t, 40);
        snprintf(v, vn, "uri:u%lu,f%lX,p%lu:%08lX:%08lX:'%s':%08lX,l%lu:port%08lX,%lu:ht%08lX,%lu", H(ui), H(kUriFlags[fi]),
                 H(pi), H(h1), H(h2), t, H(h3), H(SUCCEEDED(h3) ? pl : 0), H(h4), H(SUCCEEDED(h4) ? port : 0), H(h5),
                 H(SUCCEEDED(h5) ? ht : 0));
        if (bs) p_SysFreeString(bs);
        com_clear(&S4.uri[slot]);
        S4.uri[slot] = u;
    } else if (op == 8) {
        void *base = S4.uri[slot], *out = NULL;
        WCHAR *bs = NULL;
        uint32_t ri = b % 8, fi = c % 5;
        HRESULT h1 = p_CoInternetCombineUrlEx(base, kRel[ri], kCombFlags[fi], &out, 0), h2 = E_FAIL;
        if (FAILED(h1)) { com_rel(out); out = NULL; }
        if (out) h2 = VCALL(out, URI_PROPB, PFN_UriPropB)(out, 0 /* ABSOLUTE_URI */, &bs, 0);
        w2a(SUCCEEDED(h2) ? bs : NULL, 64, t, 40);
        snprintf(v, vn, "combine:b%d,r%lu,f%lX:%08lX:%08lX:'%s'", base != NULL, H(ri), H(kCombFlags[fi]), H(h1), H(h2), t);
        if (bs) p_SysFreeString(bs);
        if (out && (d & 1)) { com_clear(&S4.uri[(slot + 1) % 4]); S4.uri[(slot + 1) % 4] = out; out = NULL; }
        com_rel(out);
    } else {
        static const DWORD kPc[3] = { 0, 4, 512 };
        void *u = S4.uri[slot];
        int act = kParseAct[b % 16];
        DWORD cap = kPc[c % 3], cch = 0xFFFF;
        HRESULT hr = p_CoInternetParseIUri(u, act, 0, cap ? buf : NULL, cap, &cch, 0);
        w2a(SUCCEEDED(hr) && cap ? buf : NULL, 64, t, 40);
        snprintf(v, vn, "parse:u%d,a%d,c%lu:%08lX:cch%lu:'%s'", u != NULL, act, H(cap), H(hr), H(cch), t);
    }
}

static void fuzz_inet_cook(void)
{
    const uint64_t seed = 0x8104C00C1E5A0001ULL;
    HMODULE mw = LoadLibraryA("wininet.dll"), mu = LoadLibraryA("urlmon.dll"), mo = LoadLibraryA("oleaut32.dll");
    FARPROC fp;
    LOAD(mw, InternetSetCookieW); LOAD(mw, InternetSetCookieExW); LOAD(mw, InternetGetCookieW);
    LOAD(mw, InternetGetCookieExW); LOAD(mw, IsDomainLegalCookieDomainW); LOAD(mw, IsDomainLegalCookieDomainA);
    if (!p_IsDomainLegalCookieDomainA && mw) { /* older exports spell it with a lower-case l */
        fp = GetProcAddress(mw, "IsDomainlegalCookieDomainA");
        memcpy(&p_IsDomainLegalCookieDomainA, &fp, sizeof(fp));
    }
    LOAD(mu, CreateUri); LOAD(mu, CoInternetCombineUrlEx); LOAD(mu, CoInternetParseIUri);
    LOAD(mo, SysFreeString);
    int ok = p_InternetSetCookieW && p_InternetSetCookieExW && p_InternetGetCookieW && p_InternetGetCookieExW &&
             p_CreateUri && p_CoInternetCombineUrlEx && p_CoInternetParseIUri && p_SysFreeString;
    memset(&S4, 0, sizeof(S4));

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[320];
        snprintf(k, sizeof(k), "fuzz.inet_cook.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(10), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        inet_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    for (int i = 0; i < 4; i++) com_clear(&S4.uri[i]);
}

/* =========================================================================
 * DOMAIN 5: gdi32 font objects, GetFontData/GetGlyphOutlineW/GetKerningPairsW/GetTextExtentExPointW/
 *           GetCharacterPlacementW argument handling and font records in an enhanced metafile (200 steps)
 * Host fonts differ (Windows Arial vs a Linux substitute), so only return classes, error codes, font-independent
 * relations and structural values are logged, never glyph bitmaps, widths or metrics.
 * ========================================================================= */
static HDC (WINAPI *p_CreateCompatibleDC)(HDC);
static BOOL (WINAPI *p_DeleteDC)(HDC);
static HFONT (WINAPI *p_CreateFontIndirectW)(const LOGFONTW *);
static int (WINAPI *p_GetObjectW)(HANDLE, int, LPVOID);
static HGDIOBJ (WINAPI *p_SelectObject)(HDC, HGDIOBJ);
static BOOL (WINAPI *p_DeleteObject)(HGDIOBJ);
static HGDIOBJ (WINAPI *p_GetStockObject)(int);
static DWORD (WINAPI *p_GetFontData)(HDC, DWORD, DWORD, LPVOID, DWORD);
static DWORD (WINAPI *p_GetGlyphOutlineW)(HDC, UINT, UINT, LPGLYPHMETRICS, DWORD, LPVOID, const MAT2 *);
static DWORD (WINAPI *p_GetKerningPairsW)(HDC, DWORD, LPKERNINGPAIR);
static BOOL (WINAPI *p_GetTextExtentExPointW)(HDC, LPCWSTR, int, int, LPINT, LPINT, LPSIZE);
static DWORD (WINAPI *p_GetCharacterPlacementW)(HDC, LPCWSTR, int, int, LPGCP_RESULTSW, DWORD);
static HDC (WINAPI *p_CreateEnhMetaFileW)(HDC, LPCWSTR, const RECT *, LPCWSTR);
static HENHMETAFILE (WINAPI *p_CloseEnhMetaFile)(HDC);
static UINT (WINAPI *p_GetEnhMetaFileBits)(HENHMETAFILE, UINT, LPBYTE);
static BOOL (WINAPI *p_DeleteEnhMetaFile)(HENHMETAFILE);
static BOOL (WINAPI *p_ExtTextOutW)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *);

static const WCHAR *const kFace[5] = { L"Arial", L"Courier New", L"", L"SW81 No Such Font",
                                       L"ABCDEFGHIJKLMNOPQRSTUVWXYZ012345" /* 32 chars, unterminated in LOGFONTW */ };
static const LONG kFh[5] = { -16, 0, 12, -2147483647L, 100000 };
static const LONG kFw[5] = { 0, 400, 700, 1000, 2000 };
static const BYTE kFcs[4] = { ANSI_CHARSET, DEFAULT_CHARSET, SYMBOL_CHARSET, OEM_CHARSET };
static const LONG kFesc[3] = { 0, 900, -3600 };
static const int kStock[4] = { SYSTEM_FONT, DEFAULT_GUI_FONT, ANSI_FIXED_FONT, OEM_FIXED_FONT };
static const WCHAR *const kGtxt[4] = { L"Hello", L"", L"a b\tc", L"\x4E00\x4E8C x" };

static struct { HDC dc; HFONT font[3]; } S5;

static void mk_lf(LOGFONTW *lf, uint32_t b, uint32_t c)
{
    memset(lf, 0, sizeof(*lf));
    lf->lfHeight = kFh[b % 5];
    lf->lfWeight = kFw[(b >> 3) % 5];
    lf->lfItalic = (BYTE)((b >> 6) & 1);
    lf->lfCharSet = kFcs[(c >> 2) % 4];
    lf->lfEscapement = lf->lfOrientation = kFesc[(c >> 4) % 3];
    const WCHAR *f = kFace[c % 5];
    size_t n = wcslen(f);
    memcpy(lf->lfFaceName, f, (n > LF_FACESIZE ? LF_FACESIZE : n) * sizeof(WCHAR));
}

static HFONT font_pick(uint32_t sel, int *kind)
{
    *kind = (int)(sel % 6);
    if (*kind < 3) return S5.font[*kind];
    return (HFONT)p_GetStockObject(kStock[(*kind - 3) + ((sel >> 3) & 1)]);
}

static const char *dw_class(DWORD r) { return r == GDI_ERROR ? "err" : r == 0 ? "zero" : "pos"; }

static void gdi_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    HDC dc = S5.dc;
    int kind = 0;
    if (op == 0) {
        LOGFONTW lf, got;
        uint32_t slot = a % 3;
        mk_lf(&lf, b, c);
        SetLastError(0);
        HFONT f = (d & 7) == 7 ? p_CreateFontIndirectW(NULL) : p_CreateFontIndirectW(&lf);
        DWORD e = GetLastError();
        memset(&got, 0xCC, sizeof(got));
        int r = f ? p_GetObjectW(f, sizeof(got), &got) : -1;
        if (f) { /* the new font replaces the slot and becomes the DC's font */
            p_SelectObject(dc, p_GetStockObject(SYSTEM_FONT));
            if (S5.font[slot]) p_DeleteObject(S5.font[slot]);
            S5.font[slot] = f;
            p_SelectObject(dc, f);
        }
        snprintf(v, vn, "create:%lu:b%lu,c%lu,n%d:%d:%lu:obj%d:eq%d:h%ld,w%ld,cs%u,face%08lX", H(slot), H(b % 128),
                 H(c % 64), (d & 7) == 7, f != NULL, H(f ? 0 : e), r, r > 0 && !memcmp(&got, &lf, sizeof(lf)),
                 r > 0 ? got.lfHeight : 0, r > 0 ? got.lfWeight : 0, r > 0 ? got.lfCharSet : 0,
                 H(r > 0 ? fnv_acc(2166136261u, got.lfFaceName, sizeof(got.lfFaceName)) : 0));
    } else if (op == 1) {
        static const int kCb[6] = { 0, (int)sizeof(LOGFONTW), (int)sizeof(LOGFONTW) - 1, 1, (int)sizeof(LOGFONTW) + 8,
                                    (int)sizeof(LOGFONTA) };
        BYTE buf[sizeof(LOGFONTW) + 16];
        HFONT f = (b % 7 == 6) ? NULL : font_pick(b, &kind);
        int cb = kCb[c % 6];
        memset(buf, 0xCC, sizeof(buf));
        SetLastError(0);
        int r = p_GetObjectW(f, cb, cb ? buf : NULL);
        DWORD e = GetLastError();
        int tail = 0;
        for (size_t i = (size_t)(cb > 0 ? cb : 0); i < sizeof(buf); i++) tail += buf[i] != 0xCC;
        snprintf(v, vn, "getobj:k%d,f%d,cb%d:%d:%lu:tail%d", f ? kind : -1, f != NULL, cb, r, H(r ? 0 : e), tail);
    } else if (op == 2) {
        HFONT f = font_pick(b, &kind);
        HGDIOBJ prev = f ? p_SelectObject(dc, f) : NULL;
        snprintf(v, vn, "select:k%d:f%d:prev%d", kind, f != NULL, prev != NULL);
    } else if (op == 3) {
        static const DWORD kTab[4] = { 0, 0x64616568 /* 'head' */, 0x7A7A7A7A /* 'zzzz' */, 0x70616D63 /* 'cmap' */ };
        static const DWORD kOff[6] = { 0, 12, 54, 53, 0x7FFFFFFF, 0xFFFFFFFF };
        static const DWORD kCb[4] = { 0, 4, 2, 64 };
        BYTE buf[64];
        DWORD tab = kTab[b % 4], off = kOff[c % 6], cb = kCb[d % 4];
        memset(buf, 0, sizeof(buf));
        SetLastError(0);
        DWORD r = p_GetFontData(dc, tab, off, cb ? buf : NULL, cb);
        DWORD e = GetLastError();
        /* Exact sizes and bytes only where every TrueType font agrees: the 54-byte 'head' table, its version and
         * magic, and the sfnt version at file offset 0. */
        int exact = tab == 0x64616568 || (tab == 0 && off == 0 && cb && cb <= 4);
        unsigned long word = (r != GDI_ERROR && r >= 2 && cb >= 2 && exact && (tab == 0 || off == 0 || off == 12))
                                 ? (unsigned long)(buf[0] << 8 | buf[1]) : 0;
        if (exact) snprintf(v, vn, "fontdata:t%lu,o%lX,c%lu:%lu:%lu:w%04lX", H(b % 4), H(off), H(cb), H(r),
                            H(r == GDI_ERROR ? e : 0), word);
        else snprintf(v, vn, "fontdata:t%lu,o%lX,c%lu:%s:%lu", H(b % 4), H(off), H(cb), dw_class(r),
                      H(r == GDI_ERROR ? e : 0));
    } else if (op == 4) {
        static const UINT kCh[5] = { 'A', ' ', 0x4E00, 0xFFFF, 'g' };
        static const UINT kFmt[7] = { GGO_METRICS, GGO_BITMAP, GGO_NATIVE, GGO_GRAY8_BITMAP, 7,
                                      GGO_GLYPH_INDEX | GGO_METRICS, GGO_UNHINTED | GGO_NATIVE };
        MAT2 mats[4];
        memset(mats, 0, sizeof(mats));
        mats[0].eM11.value = 1; mats[0].eM22.value = 1;
        mats[3].eM11.value = 2; mats[3].eM22.value = 2;
        uint32_t mi = d % 4;
        const MAT2 *m = mi == 1 ? NULL : &mats[mi];
        GLYPHMETRICS gm;
        BYTE buf[4];
        UINT ch = kCh[b % 5], fmt = kFmt[c % 7];
        int sb = (d >> 2) & 1;
        SetLastError(0);
        DWORD r = p_GetGlyphOutlineW(dc, ch, fmt, &gm, sb ? sizeof(buf) : 0, sb ? buf : NULL, m);
        DWORD e = GetLastError();
        snprintf(v, vn, "glyph:ch%lX,f%lX,m%lu,b%d:%s:%lu", H(ch), H(fmt), H(mi), sb, dw_class(r), H(r == GDI_ERROR ? e : 0));
    } else if (op == 5) {
        KERNINGPAIR kp[2];
        uint32_t kv = b % 3;
        if (kv == 0) {
            SetLastError(0);
            DWORD r = p_GetKerningPairsW(NULL, 0, NULL);
            snprintf(v, vn, "kern:null:%lu:%lu", H(r), H(GetLastError()));
        } else {
            DWORD q = p_GetKerningPairsW(dc, 0, NULL);
            DWORD r5 = p_GetKerningPairsW(dc, 5, NULL);
            DWORD r1 = p_GetKerningPairsW(dc, 1, kp);
            snprintf(v, vn, "kern:dc:same%d:one%d", r5 == q, r1 <= 1 && (r1 == 0) == (q == 0));
        }
    } else if (op == 6) {
        static const int kMax[4] = { 0, -1, 1, 0x7FFFFFFF };
        const WCHAR *s = kGtxt[b % 4];
        int sl = (int)wcslen(s), li = (int)(c % 4);
        int len = li == 0 ? sl : li == 1 ? 0 : li == 2 ? -1 : (sl < 3 ? sl : 3);
        int mx = kMax[d % 4], fit = -7, dx[16];
        SIZE sz = { -7, -7 };
        int ov = (d >> 2) % 3;
        for (int i = 0; i < 16; i++) dx[i] = -7;
        SetLastError(0);
        BOOL r = ov == 0 ? p_GetTextExtentExPointW(dc, (d & 32) ? NULL : s, len, mx, &fit, dx, &sz)
               : ov == 1 ? p_GetTextExtentExPointW(dc, s, len, mx, NULL, NULL, NULL)
                         : p_GetTextExtentExPointW(dc, s, len, mx, &fit, NULL, &sz);
        DWORD e = GetLastError();
        int mono = 1;
        for (int i = 1; i < len && i < 16 && ov == 0; i++) mono &= dx[i] >= dx[i - 1];
        snprintf(v, vn, "extent:s%lu,l%d,m%d,o%d,n%d:%d:%lu:fit%d:cx0%d:mono%d", H(b % 4), len, mx, ov,
                 ov == 0 && (d & 32) != 0, r, H(r ? 0 : e), r && ov != 1 ? fit : -9, r && ov != 1 ? sz.cx == 0 : -1,
                 r ? mono : -1);
    } else if (op == 7) {
        static const DWORD kGf[8] = { 0, GCP_REORDER, GCP_LIGATE, GCP_GLYPHSHAPE, GCP_USEKERNING, GCP_MAXEXTENT,
                                      GCP_CLASSIN, 0x40000000 };
        const WCHAR *s = kGtxt[b % 4];
        int sl = (int)wcslen(s), cnt = (c % 3) == 0 ? sl : (int)(c % 3) - 1;
        WCHAR outs[64];
        UINT order[64];
        int caret[64];
        int dx[64];
        char cls[64];
        WCHAR gl[64];
        GCP_RESULTSW res;
        memset(&res, 0, sizeof(res));
        memset(order, 0xFF, sizeof(order));
        memset(outs, 0, sizeof(outs));
        memset(cls, 0, sizeof(cls));
        res.lStructSize = (d & 8) ? 0 : sizeof(res);
        res.lpOutString = outs; res.lpOrder = order; res.lpDx = dx; res.lpCaretPos = caret; res.lpClass = cls;
        res.lpGlyphs = gl; res.nGlyphs = 64;
        DWORD fl = kGf[d % 8];
        int mx = (d & 16) ? 0x7FFFFFF : 0;
        SetLastError(0);
        DWORD r = p_GetCharacterPlacementW(dc, s, cnt, mx, (d & 32) ? NULL : &res, fl);
        DWORD e = GetLastError();
        uint32_t oh = 2166136261u;
        for (int i = 0; i < cnt && i < 64; i++) oh = fnv_acc(oh, &order[i], sizeof(order[i]));
        snprintf(v, vn, "gcp:s%lu,c%d,f%lX,m%d,z%d,n%d:%d:%lu:g%u,fit%d:ord%08lX:out%08lX", H(b % 4), cnt, H(fl),
                 mx != 0, (d & 8) != 0, (d & 32) != 0, r != 0, H(r ? 0 : e), r && !(d & 32) ? res.nGlyphs : 0,
                 r && !(d & 32) ? res.nMaxFit : -1, H(r && !(d & 32) ? oh : 0),
                 H(r && !(d & 32) ? fnv_acc(2166136261u, outs, (size_t)(cnt > 0 && cnt < 64 ? cnt : 0) * sizeof(WCHAR)) : 0));
    } else if (op == 8) {
        HDC md = p_CreateEnhMetaFileW(NULL, NULL, NULL, L"sw81\0emf\0");
        if (!md) { snprintf(v, vn, "emf:nodc:%lu", H(GetLastError())); return; }
        HFONT f = font_pick(b, &kind);
        HGDIOBJ prev = f ? p_SelectObject(md, f) : NULL;
        BOOL t = p_ExtTextOutW(md, 1, 2, (c & 1) ? ETO_GLYPH_INDEX : 0, NULL, L"Hi", 2, NULL);
        HENHMETAFILE em = p_CloseEnhMetaFile(md);
        static BYTE bits[8192];
        UINT n = em ? p_GetEnhMetaFileBits(em, sizeof(bits), bits) : 0;
        uint32_t th = 2166136261u;
        int recs = 0;
        long fh = 0, fw = 0;
        unsigned long nd = 0, nh = 0, nr = 0, face = 0;
        for (UINT off = 0; n <= sizeof(bits) && off + 8 <= n && recs < 64; recs++) {
            DWORD ty, sz;
            memcpy(&ty, bits + off, 4);
            memcpy(&sz, bits + off + 4, 4);
            if (sz < 8 || sz > n - off) break;
            th = fnv_acc(th, &ty, 4);
            if (ty == EMR_HEADER && sz >= 88) {
                DWORD x;
                memcpy(&x, bits + off + 52, 4); nr = x;          /* nRecords */
                memcpy(&x, bits + off + 56, 4); nh = x & 0xFFFF; /* nHandles (WORD) */
                memcpy(&x, bits + off + 60, 4); nd = x;          /* nDescription */
            } else if (ty == EMR_EXTCREATEFONTINDIRECTW && sz >= 12 + sizeof(LOGFONTW)) {
                LOGFONTW lf;
                memcpy(&lf, bits + off + 12, sizeof(lf));
                fh = lf.lfHeight; fw = lf.lfWeight;
                face = fnv_acc(2166136261u, lf.lfFaceName, sizeof(lf.lfFaceName));
            }
            off += sz;
        }
        if (em) p_DeleteEnhMetaFile(em);
        (void)prev;
        snprintf(v, vn, "emf:k%d,gi%lu:t%d:bits%d:r%d,%08lX:nr%lu,nd%lu,nh%lu:font%ld,%ld,%08lX", kind, H(c & 1), t,
                 n > 0, recs, H(th), nr, nd, nh, fh, fw, face);
    } else {
        uint32_t mv = b % 5;
        SetLastError(0);
        DWORD r = 0;
        if (mv == 0) r = p_GetFontData(NULL, 0, 0, NULL, 0);
        else if (mv == 1) { MAT2 m; GLYPHMETRICS gm; memset(&m, 0, sizeof(m)); m.eM11.value = m.eM22.value = 1;
                            r = p_GetGlyphOutlineW(NULL, 'A', GGO_METRICS, &gm, 0, NULL, &m); }
        else if (mv == 2) { SIZE sz; r = (DWORD)p_GetTextExtentExPointW(NULL, L"ab", 2, 0, NULL, NULL, &sz); }
        else if (mv == 3) r = p_GetCharacterPlacementW(NULL, L"ab", 2, 0, NULL, 0);
        else { MAT2 m; memset(&m, 0, sizeof(m)); m.eM11.value = m.eM22.value = 1;
               r = p_GetGlyphOutlineW(dc, 'A', GGO_METRICS, NULL, 0, NULL, &m); }
        snprintf(v, vn, "misuse:%lu:%s:%lu", H(mv), dw_class(r), H(GetLastError()));
    }
}

static void fuzz_gdi_font2(void)
{
    const uint64_t seed = 0x8105F0E7A5C30001ULL;
    HMODULE g = LoadLibraryA("gdi32.dll");
    LOAD(g, CreateCompatibleDC); LOAD(g, DeleteDC); LOAD(g, CreateFontIndirectW); LOAD(g, GetObjectW);
    LOAD(g, SelectObject); LOAD(g, DeleteObject); LOAD(g, GetStockObject); LOAD(g, GetFontData);
    LOAD(g, GetGlyphOutlineW); LOAD(g, GetKerningPairsW); LOAD(g, GetTextExtentExPointW); LOAD(g, GetCharacterPlacementW);
    LOAD(g, CreateEnhMetaFileW); LOAD(g, CloseEnhMetaFile); LOAD(g, GetEnhMetaFileBits); LOAD(g, DeleteEnhMetaFile);
    LOAD(g, ExtTextOutW);
    int ok = p_CreateCompatibleDC && p_DeleteDC && p_CreateFontIndirectW && p_GetObjectW && p_SelectObject &&
             p_DeleteObject && p_GetStockObject && p_GetFontData && p_GetGlyphOutlineW && p_GetKerningPairsW &&
             p_GetTextExtentExPointW && p_GetCharacterPlacementW && p_CreateEnhMetaFileW && p_CloseEnhMetaFile &&
             p_GetEnhMetaFileBits && p_DeleteEnhMetaFile && p_ExtTextOutW;
    memset(&S5, 0, sizeof(S5));
    if (ok) {
        static const WCHAR *const kInit[3] = { L"Arial", L"Courier New", L"" };
        S5.dc = p_CreateCompatibleDC(NULL);
        for (int i = 0; i < 3; i++) {
            LOGFONTW lf;
            memset(&lf, 0, sizeof(lf));
            lf.lfHeight = -16 + 3 * i;
            lf.lfWeight = 400;
            memcpy(lf.lfFaceName, kInit[i], wcslen(kInit[i]) * sizeof(WCHAR));
            S5.font[i] = p_CreateFontIndirectW(&lf);
        }
        if (S5.dc && S5.font[0]) p_SelectObject(S5.dc, S5.font[0]);
        ok = S5.dc != NULL;
    }

    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[256];
        snprintf(k, sizeof(k), "fuzz.gdi_font2.%03d", step);
        step_seed(seed, step);
        uint32_t op = rng_u32(10), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, "noapi", "0", "-"); continue; }
        gdi_step(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
    if (S5.dc) { p_SelectObject(S5.dc, p_GetStockObject(SYSTEM_FONT)); p_DeleteDC(S5.dc); }
    for (int i = 0; i < 3; i++) if (S5.font[i]) p_DeleteObject(S5.font[i]);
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
    printf("# sweep81_oracle: 5 stateful D2D1-SVG/Kernel32-VM-DirWatch/MSVCRT-MBCS-Fmt/WinINet-Cookie-URL/"
           "GDI-Font-Metafile fuzzers x 200 steps = 1000 transitions\n");
    fuzz_d2d_svg();
    fuzz_k32_vm_dw();
    fuzz_crt_mbcs();
    fuzz_inet_cook();
    fuzz_gdi_font2();
    fflush(stdout);
    return 0;
}
