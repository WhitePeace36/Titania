/*
 * sweep87_oracle.c - Sweep Pack 87: D2D-WIC-RenderTarget/DirectWrite-Layout-Glyphs/WIC-Codecs-Transforms/MF-Core-Pipeline/
 *                    CNG-Crypt32-DPAPI Fuzzer #53
 *
 * Five stateful domains (200 x 5 = 1,000 steps), all software paths (no GPU, no window, no network):
 *   1. fuzz.d2d_warp    (200 steps): Direct2D on a WIC bitmap render target (D2D1_RENDER_TARGET_TYPE_SOFTWARE, 16x16
 *                                    PBGRA): Clear, Fill/DrawRectangle, FillEllipse, FillRoundedRectangle, DrawLine,
 *                                    SetTransform/GetTransform (translate/scale/rotate/skew/mirror), PushAxisAlignedClip and
 *                                    PushLayer (balanced and unbalanced), solid and linear gradient brushes, path geometries
 *                                    (fill modes, open/closed figures, misuse while open) with GetBounds/ComputeArea/
 *                                    ComputeLength/Fill-/StrokeContainsPoint/CompareWithGeometry, stroke styles, DPI,
 *                                    IsSupported, EndDraw/Flush state errors and cross-factory resources. Drawing is
 *                                    aliased on integer coordinates, so the FNV-1a hashes read back through
 *                                    IWICBitmap::Lock are exact; gradients log quantized samples only.
 *   2. fuzz.dw_render   (200 steps): DirectWrite system font collection (FindFamilyName, GetFirstMatchingFont, font and
 *                                    face metrics, HasCharacter), GetGlyphIndices, GetDesignGlyphMetrics,
 *                                    GetGdiCompatible(Glyph)Metrics, TryGetFontTable, text formats (invalid sizes/stretch/
 *                                    alignment), text layouts (line/cluster metrics, HitTestPoint/TextPosition/TextRange,
 *                                    range formatting, DetermineMinWidth), the GDI interop bitmap render target
 *                                    (DrawGlyphRun black box + DIB hash) and glyph run analysis (alpha texture bounds and
 *                                    textures, short buffers, invalid rendering modes) for Arial/Segoe UI/Consolas
 *   3. fuzz.wic_codec   (200 steps): WIC encoders (BMP/PNG/TIFF/GIF, ICO has none) into HGLOBAL streams with pixel format
 *                                    negotiation, decoding back (also bit-flipped and truncated copies, synthetic ICO files,
 *                                    garbage headers), IWICFormatConverter (CanConvert, dithers, palettes, re-Initialize),
 *                                    FlipRotator, Clipper, Scaler, CopyPixels rect/stride/size edge cases, IWICPalette
 *                                    (predefined/custom/from bitmap), bitmap locks and palettes, encoder state errors
 *   4. fuzz.mf_pipe     (200 steps): Media Foundation attribute stores (typed set/get, string/blob buffers, Compare, Copy,
 *                                    LockStore), media types (IsEqual flags, WAVEFORMATEX round trips), memory and aligned
 *                                    buffers, samples (buffers, times, contiguous copies), collections, stream and
 *                                    presentation descriptors (type handlers, selection, Clone), topologies and node
 *                                    connections, async results, media events and event queues (never blocking)
 *   5. fuzz.crypt_cng   (200 steps): BCrypt SHA-1/256/384/512 (split data, DuplicateHash, wrong output sizes), HMAC
 *                                    (one-shot, reusable), PBKDF2, AES-CBC/ECB (padding, IV update, wrong key/IV/length,
 *                                    short output) and AES-GCM (tag/nonce sizes, tag/AAD/ciphertext tampering), provider
 *                                    properties and opening, BCryptGenRandom, CryptBinaryToStringW/CryptStringToBinaryW,
 *                                    CertStrToNameW/CertNameToStrW and CryptProtectData/CryptUnprotectData (entropy,
 *                                    UI_FORBIDDEN, LOCAL_MACHINE, tampered blobs)
 *
 * Static imports: ONLY kernel32.dll + CRT (all other DLLs via LoadLibraryA/GetProcAddress, COM methods by vtable slot,
 * slots and struct sizes checked against the widl C headers). Every step reseeds from (domain seed, step) and draws all
 * random inputs before any API call. Domain state lives in statics (longjmp-safe). A missing DLL or export logs "no*"
 * rows so the pack always emits exactly 1,000 rows. Only deterministic fields are logged: never pointers, handles,
 * random bytes, DPAPI blobs, compressed encoder sizes, font collection sizes or the current time. Nothing is written
 * outside memory.
 */

#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <propidl.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>


static uint64_t g_rng = 0x5357383753574545ULL;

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
#define LOADORD(mod, var, ord) do { FARPROC fp_ = (mod) ? GetProcAddress((mod), (LPCSTR)(ULONG_PTR)(ord)) : NULL; \
                                    memcpy(&(var), &fp_, sizeof(fp_)); } while (0)

typedef struct { const void **vtbl; } COM_OBJ;
#define VCALL(o, idx, ty) ((ty)(((COM_OBJ *)(o))->vtbl[(idx)]))
typedef HRESULT (STDMETHODCALLTYPE *PFN_QI)(void *, const GUID *, void **);
typedef ULONG (STDMETHODCALLTYPE *PFN_Release)(void *);
static void com_rel(void *o) { if (o) VCALL(o, 2, PFN_Release)(o); }
static void com_clear(void **o) { com_rel(*o); *o = NULL; }

static uint32_t afnv(const void *p, size_t n) { return fnv_acc(2166136261u, p, n); }

/* Round to an integer after scaling: float results are logged only quantized. */
static long qn(double x, double s)
{
    double y = x * s;
    if (y != y) return -2147483647L;
    if (y > 2e9) return 2000000000L;
    if (y < -2e9) return -2000000000L;
    return (long)(y < 0 ? y - 0.5 : y + 0.5);
}

/* Printable ASCII copy of a wide string (non-ASCII becomes '?'), for tag names and short values. */
static void w2a(const WCHAR *s, size_t n, char *o, size_t on)
{
    size_t i = 0;
    for (; s && i < n && s[i] && i + 1 < on; i++) o[i] = (s[i] >= 0x20 && s[i] < 0x7F) ? (char)s[i] : '?';
    o[i] = 0;
}

static const GUID SW_IID_Unknown = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0, 0, 0, 0, 0, 0, 0x46 } };

static HRESULT (WINAPI *p_CoInitializeEx)(void *, DWORD);
static void (WINAPI *p_CoUninitialize)(void);

typedef void (*SW_STEPFN)(uint32_t, uint32_t, uint32_t, uint32_t, uint32_t, char *, size_t);

/* The pack's only setjmp/__try loop. Step functions are reached through a pointer, so no domain setup is inlined
 * into the frame longjmp returns to. */
static void run_domain(const char *dom, uint64_t seed, uint32_t nops, int ok, const char *stage, SW_STEPFN fn)
{
    for (volatile int step = 0; step < 200; step++) {
        char k[40], v[320];
        snprintf(k, sizeof(k), "fuzz.%s.%03d", dom, step);
        step_seed(seed, step);
        /* volatile: live across setjmp */
        volatile uint32_t op = rng_u32(nops), a = rng_u32(65536), b = rng_u32(65536), c = rng_u32(65536), d = rng_u32(65536);
        STEP_TRY
        if (!ok) { emit(k, stage, "0", "-"); continue; }
        fn(op, a, b, c, d, v, sizeof(v));
        emit(k, v, "0", "-");
        STEP_END(k)
    }
}

/* =========================================================================
 * DOMAIN 1: Direct2D on a software WIC bitmap render target (200 steps)
 * ========================================================================= */
static const GUID SW_IID_D2DFactory = { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID SW_CLSID_WICFactory = { 0xcacaf262, 0x9370, 0x4615, { 0xa1, 0x3b, 0x9f, 0x55, 0x39, 0xda, 0x4c, 0x0a } };
static const GUID SW_IID_WICFactory = { 0xec5ec8a9, 0xc395, 0x4314, { 0x9c, 0x77, 0x54, 0xd7, 0xa9, 0x35, 0xff, 0x70 } };
/* WIC pixel formats {6fddc324-4e03-4bfe-b185-3d77768dc9xx} differ only in the last byte */
static GUID wic_fmt(BYTE last)
{
    GUID g = { 0x6fddc324, 0x4e03, 0x4bfe, { 0xb1, 0x85, 0x3d, 0x77, 0x76, 0x8d, 0xc9, 0x00 } };
    g.Data4[7] = last;
    return g;
}

typedef struct { float x, y; } SW_PT2F;
typedef struct { float w, h; } SW_SIZEF;
typedef struct { float l, t, r, b; } SW_RECTF;
typedef struct { float r, g, b, a; } SW_COLF;
typedef struct { float m[6]; } SW_MAT32;
typedef struct { SW_RECTF rc; float rx, ry; } SW_RRECT;
typedef struct { SW_PT2F c; float rx, ry; } SW_ELL;
typedef struct { float pos; SW_COLF col; } SW_GSTOP;
typedef struct { SW_PT2F s, e; } SW_LGPROPS;
typedef struct { float opacity; SW_MAT32 xf; } SW_BRPROPS;
typedef struct { int type, fmt, alpha; float dpix, dpiy; int usage, minlevel; } SW_RTPROPS;
typedef struct { int start_cap, end_cap, dash_cap, line_join; float miter; int dash_style; float dash_offset; } SW_SSPROPS;
typedef struct { SW_RECTF bounds; void *mask; int mask_aa; SW_MAT32 xf; float opacity; void *obrush; int opts; } SW_LAYERP;
typedef struct { INT X, Y, Width, Height; } SW_WICRECT;
typedef char sw_assert_rtp[sizeof(SW_RTPROPS) == 28 ? 1 : -1];
typedef char sw_assert_ssp[sizeof(SW_SSPROPS) == 28 ? 1 : -1];
typedef char sw_assert_lay[sizeof(SW_LAYERP) == (sizeof(void *) == 8 ? 72 : 60) ? 1 : -1];
typedef char sw_assert_brp[sizeof(SW_BRPROPS) == 28 ? 1 : -1];

typedef void (STDMETHODCALLTYPE *PFN_Void)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Hr)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EndDraw)(void *, UINT64 *, UINT64 *);
typedef void (STDMETHODCALLTYPE *PFN_Clear)(void *, const SW_COLF *);
typedef void (STDMETHODCALLTYPE *PFN_Xf)(void *, SW_MAT32 *);
typedef void (STDMETHODCALLTYPE *PFN_FillRect)(void *, const SW_RECTF *, void *);
typedef void (STDMETHODCALLTYPE *PFN_DrawRect)(void *, const SW_RECTF *, void *, float, void *);
typedef void (STDMETHODCALLTYPE *PFN_FillRR)(void *, const SW_RRECT *, void *);
typedef void (STDMETHODCALLTYPE *PFN_FillEll)(void *, const SW_ELL *, void *);
typedef void (STDMETHODCALLTYPE *PFN_DrawLine)(void *, SW_PT2F, SW_PT2F, void *, float, void *);
typedef void (STDMETHODCALLTYPE *PFN_DrawGeo)(void *, void *, void *, float, void *);
typedef void (STDMETHODCALLTYPE *PFN_FillGeo)(void *, void *, void *, void *);
typedef void (STDMETHODCALLTYPE *PFN_SetInt)(void *, int);
typedef int (STDMETHODCALLTYPE *PFN_GetInt)(void *);
typedef void (STDMETHODCALLTYPE *PFN_PushLayer)(void *, const SW_LAYERP *, void *);
typedef void (STDMETHODCALLTYPE *PFN_PushClip)(void *, const SW_RECTF *, int);
typedef void (STDMETHODCALLTYPE *PFN_SetDpi)(void *, float, float);
typedef void (STDMETHODCALLTYPE *PFN_GetDpi)(void *, float *, float *);
typedef BOOL (STDMETHODCALLTYPE *PFN_IsSup)(void *, const SW_RTPROPS *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Solid)(void *, const SW_COLF *, const SW_BRPROPS *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GStops)(void *, const SW_GSTOP *, UINT32, int, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Linear)(void *, const SW_LGPROPS *, const SW_BRPROPS *, void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Layer)(void *, const SW_SIZEF *, void **);
typedef void (STDMETHODCALLTYPE *PFN_SetF)(void *, float);
typedef float (STDMETHODCALLTYPE *PFN_GetF)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GeoBounds)(void *, const SW_MAT32 *, SW_RECTF *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StrokeHit)(void *, SW_PT2F, float, void *, const SW_MAT32 *, float, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_FillHit)(void *, SW_PT2F, const SW_MAT32 *, float, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GeoCmp)(void *, void *, const SW_MAT32 *, float, int *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GeoMeasure)(void *, const SW_MAT32 *, float, float *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutPtr)(void *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutU32)(void *, UINT32 *);
typedef void (STDMETHODCALLTYPE *PFN_BeginFig)(void *, SW_PT2F, int);
typedef void (STDMETHODCALLTYPE *PFN_AddLines)(void *, const SW_PT2F *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RectGeo)(void *, const SW_RECTF *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EllGeo)(void *, const SW_ELL *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Stroke)(void *, const SW_SSPROPS *, const float *, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicRT)(void *, void *, const SW_RTPROPS *, void **);
typedef void (STDMETHODCALLTYPE *PFN_GetDashes)(void *, float *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicBitmap)(void *, UINT, UINT, const GUID *, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WicLock)(void *, const SW_WICRECT *, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LockData)(void *, UINT *, BYTE **);

/* vtable slots (checked against the widl C headers): ID2D1Factory 5..13, ID2D1RenderTarget 8..56, ID2D1Brush 4/6,
 * ID2D1Geometry 4..14, ID2D1PathGeometry 17..20, ID2D1GeometrySink 3..10, ID2D1StrokeStyle 4..12,
 * IWICImagingFactory CreateBitmap 17, IWICBitmap Lock 8, IWICBitmapLock GetStride 4 / GetDataPointer 5. */
enum { F_RECTGEO = 5, F_ELLGEO = 7, F_PATHGEO = 10, F_STROKE = 11, F_WICRT = 13,
       RT_SOLID = 8, RT_GSTOPS = 9, RT_LINEAR = 10, RT_LAYER = 13, RT_DRAWLINE = 15, RT_DRAWRECT = 16, RT_FILLRECT = 17,
       RT_FILLRRECT = 19, RT_FILLELL = 21, RT_DRAWGEO = 22, RT_FILLGEO = 23, RT_SETXF = 30, RT_GETXF = 31, RT_SETAA = 32,
       RT_GETAA = 33, RT_PUSHLAYER = 40, RT_POPLAYER = 41, RT_FLUSH = 42, RT_PUSHCLIP = 45, RT_POPCLIP = 46, RT_CLEAR = 47,
       RT_BEGIN = 48, RT_END = 49, RT_SETDPI = 51, RT_GETDPI = 52, RT_MAXBMP = 55, RT_ISSUP = 56,
       BR_SETOP = 4, BR_GETOP = 6, GEO_BOUNDS = 4, GEO_STROKEHIT = 6, GEO_FILLHIT = 7, GEO_CMP = 8, GEO_AREA = 13,
       GEO_LEN = 14, PG_OPEN = 17, PG_SEGS = 19, PG_FIGS = 20, GS_FILLMODE = 3, GS_BEGINFIG = 5, GS_ADDLINES = 6,
       GS_ENDFIG = 8, GS_CLOSE = 9, SS_START = 4, SS_END = 5, SS_DASHCAP = 6, SS_MITER = 7, SS_JOIN = 8, SS_DOFF = 9,
       SS_DSTYLE = 10, SS_DCOUNT = 11, SS_DASHES = 12, WF_BITMAP = 17, WB_LOCK = 8, WL_STRIDE = 4, WL_DATA = 5 };

static HRESULT (WINAPI *p_D2D1CreateFactory)(int, const GUID *, const void *, void **);
static HRESULT (WINAPI *p_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);

static struct {
    void *wic, *fac, *bmp, *rt, *fac2, *bmp2, *rt2;
    void *path[2];
    void *ss;
    int drawing;
} S1;

static const SW_MAT32 kIdent = { { 1.0f, 0.0f, 0.0f, 1.0f, 0.0f, 0.0f } };
static const SW_COLF kCol[5] = { { 0.0f, 0.0f, 0.0f, 0.0f }, { 1.0f, 0.0f, 0.0f, 1.0f }, { 0.0f, 0.6f, 0.2f, 1.0f },
                                 { 0.2f, 0.4f, 1.0f, 1.0f }, { 1.0f, 1.0f, 1.0f, 1.0f } };

static void *wic_bitmap(void *wic, BYTE fmt_last, UINT w, UINT h, HRESULT *hr)
{
    void *b = NULL;
    GUID f = wic_fmt(fmt_last);
    *hr = VCALL(wic, WF_BITMAP, PFN_WicBitmap)(wic, w, h, &f, 1 /* CacheOnLoad */, &b);
    return SUCCEEDED(*hr) ? b : NULL;
}

/* FNV-1a of a 32bpp WIC bitmap's 16x16 pixels (read lock) and the number of non-zero alpha pixels. */
static void wic_hash16(void *bmp, char *o, size_t on)
{
    SW_WICRECT rc = { 0, 0, 16, 16 };
    void *lk = NULL;
    UINT stride = 0, size = 0;
    BYTE *p = NULL;
    HRESULT hr = VCALL(bmp, WB_LOCK, PFN_WicLock)(bmp, &rc, 1 /* READ */, &lk);
    if (SUCCEEDED(hr)) hr = VCALL(lk, WL_STRIDE, PFN_OutU32)(lk, &stride);
    if (SUCCEEDED(hr)) hr = VCALL(lk, WL_DATA, PFN_LockData)(lk, &size, &p);
    if (FAILED(hr) || !p || stride < 64 || size < stride * 15 + 64) {
        snprintf(o, on, "lock%08lX", H(hr));
    } else {
        uint32_t h = 2166136261u;
        int cov = 0;
        for (int y = 0; y < 16; y++) {
            h = fnv_acc(h, p + (size_t)y * stride, 64);
            for (int x = 0; x < 16; x++) cov += p[(size_t)y * stride + x * 4 + 3] != 0;
        }
        snprintf(o, on, "%08lX,c%d", H(h), cov);
    }
    com_rel(lk);
}

static void d2_begin(const SW_COLF *bg)
{
    SW_MAT32 id = kIdent;
    VCALL(S1.rt, RT_BEGIN, PFN_Void)(S1.rt);
    S1.drawing = 1;
    VCALL(S1.rt, RT_SETXF, PFN_Xf)(S1.rt, &id);
    VCALL(S1.rt, RT_SETAA, PFN_SetInt)(S1.rt, 1 /* ALIASED */);
    VCALL(S1.rt, RT_CLEAR, PFN_Clear)(S1.rt, bg);
}

/* EndDraw, then the read-back hash: "e<hr>:<hash>". */
static void d2_end(char *o, size_t on)
{
    UINT64 t1 = 0, t2 = 0;
    char hb[40];
    HRESULT hr = VCALL(S1.rt, RT_END, PFN_EndDraw)(S1.rt, &t1, &t2);
    S1.drawing = 0;
    wic_hash16(S1.bmp, hb, sizeof(hb));
    snprintf(o, on, "e%08lX:%s", H(hr), hb);
}

static void *d2_solid(void *rt, int ci, HRESULT *hr)
{
    void *b = NULL;
    *hr = VCALL(rt, RT_SOLID, PFN_Solid)(rt, &kCol[ci % 5], NULL, &b);
    return SUCCEEDED(*hr) ? b : NULL;
}

static SW_RECTF irect(uint32_t b)
{
    SW_RECTF r;
    r.l = (float)(b % 8);
    r.t = (float)((b >> 3) % 8);
    r.r = r.l + 1.0f + (float)((b >> 6) % 8);
    r.b = r.t + 1.0f + (float)((b >> 9) % 8);
    return r;
}

/* Integer polygons (up to two figures) with test points that lie at least 1 DIP from every edge. */
typedef struct { int nfig, n[2]; SW_PT2F v[2][8]; SW_PT2F in[3]; } SW_SHAPE;
static const SW_SHAPE kShape[6] = {
    { 1, { 4, 0 }, { { { 2, 2 }, { 12, 2 }, { 12, 12 }, { 2, 12 } } }, { { 7, 7 }, { 14, 7 }, { 1, 1 } } },
    { 1, { 3, 0 }, { { { 2, 2 }, { 14, 2 }, { 2, 14 } } }, { { 4, 4 }, { 10, 10 }, { 3, 11 } } },
    { 1, { 6, 0 }, { { { 2, 2 }, { 6, 2 }, { 6, 10 }, { 14, 10 }, { 14, 14 }, { 2, 14 } } }, { { 4, 6 }, { 10, 6 }, { 10, 12 } } },
    { 2, { 4, 4 }, { { { 2, 2 }, { 10, 2 }, { 10, 10 }, { 2, 10 } }, { { 6, 6 }, { 14, 6 }, { 14, 14 }, { 6, 14 } } },
      { { 8, 8 }, { 4, 4 }, { 12, 4 } } },
    { 1, { 7, 0 }, { { { 2, 7 }, { 9, 2 }, { 9, 5 }, { 14, 5 }, { 14, 9 }, { 9, 9 }, { 9, 12 } } }, { { 11, 7 }, { 11, 3 }, { 5, 7 } } },
    { 1, { 2, 0 }, { { { 2, 2 }, { 10, 2 } } }, { { 6, 6 }, { 6, 12 }, { 15, 15 } } },
};

static void d2_path(int slot, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    const SW_SHAPE *sh = &kShape[a % 6];
    void *sink = NULL;
    SW_RECTF bd;
    float area = -1, len = -1;
    char misuse[24] = "-";
    com_clear(&S1.path[slot]);
    HRESULT hc = VCALL(S1.fac, F_PATHGEO, PFN_OutPtr)(S1.fac, &S1.path[slot]);
    if (FAILED(hc)) { snprintf(v, vn, "path:%u:create%08lX", a % 6, H(hc)); return; }
    HRESULT ho = VCALL(S1.path[slot], PG_OPEN, PFN_OutPtr)(S1.path[slot], &sink);
    if (SUCCEEDED(ho)) {
        VCALL(sink, GS_FILLMODE, PFN_SetInt)(sink, (int)(b & 1)); /* ALTERNATE / WINDING */
        for (int f = 0; f < sh->nfig; f++) {
            VCALL(sink, GS_BEGINFIG, PFN_BeginFig)(sink, sh->v[f][0], 0 /* FILLED */);
            VCALL(sink, GS_ADDLINES, PFN_AddLines)(sink, &sh->v[f][1], (UINT32)(sh->n[f] - 1));
            VCALL(sink, GS_ENDFIG, PFN_SetInt)(sink, (c & 1) ? 0 /* OPEN */ : 1 /* CLOSED */);
        }
        if (d % 5 == 0) {
            /* geometry queries and a second Open while the sink is still open */
            void *s2 = NULL;
            HRESULT hq = VCALL(S1.path[slot], GEO_BOUNDS, PFN_GeoBounds)(S1.path[slot], NULL, &bd);
            HRESULT h2 = VCALL(S1.path[slot], PG_OPEN, PFN_OutPtr)(S1.path[slot], &s2);
            snprintf(misuse, sizeof(misuse), "%08lX,%08lX", H(hq), H(h2));
            com_rel(s2);
        }
        HRESULT hcl = VCALL(sink, GS_CLOSE, PFN_Hr)(sink);
        HRESULT hcl2 = (d & 8) ? VCALL(sink, GS_CLOSE, PFN_Hr)(sink) : 0;
        com_rel(sink);
        UINT32 nf = 0xDEAD, ns = 0xDEAD;
        VCALL(S1.path[slot], PG_FIGS, PFN_OutU32)(S1.path[slot], &nf);
        VCALL(S1.path[slot], PG_SEGS, PFN_OutU32)(S1.path[slot], &ns);
        memset(&bd, 0, sizeof(bd));
        HRESULT hb = VCALL(S1.path[slot], GEO_BOUNDS, PFN_GeoBounds)(S1.path[slot], (d & 2) ? &kIdent : NULL, &bd);
        HRESULT ha = VCALL(S1.path[slot], GEO_AREA, PFN_GeoMeasure)(S1.path[slot], NULL, 0.25f, &area);
        HRESULT hl = VCALL(S1.path[slot], GEO_LEN, PFN_GeoMeasure)(S1.path[slot], NULL, 0.25f, &len);
        int hit = 0;
        for (int i = 0; i < 3; i++) {
            BOOL in = 2;
            VCALL(S1.path[slot], GEO_FILLHIT, PFN_FillHit)(S1.path[slot], sh->in[i], NULL, 0.25f, &in);
            hit |= (in ? 1 : 0) << i;
        }
        SW_PT2F mid, pfar;
        BOOL s1 = 2, s2b = 2;
        mid.x = (sh->v[0][0].x + sh->v[0][1].x) / 2;
        mid.y = (sh->v[0][0].y + sh->v[0][1].y) / 2;
        pfar.x = pfar.y = 15.5f;
        VCALL(S1.path[slot], GEO_STROKEHIT, PFN_StrokeHit)(S1.path[slot], mid, 2.0f, S1.ss, NULL, 0.25f, &s1);
        VCALL(S1.path[slot], GEO_STROKEHIT, PFN_StrokeHit)(S1.path[slot], pfar, 2.0f, NULL, NULL, 0.25f, &s2b);
        snprintf(v, vn, "path:%u,fm%lu,open%lu:%08lX:%s:cl%08lX,%08lX:f%lu,s%lu:b%08lX,%ld,%ld,%ld,%ld:a%08lX,%ld:l%08lX,%ld:"
                 "hit%d:st%d%d", a % 6, H(b & 1), H(c & 1), H(ho), misuse, H(hcl), H(hcl2), H(nf), H(ns), H(hb),
                 qn(bd.l, 4), qn(bd.t, 4), qn(bd.r, 4), qn(bd.b, 4), H(ha), qn(area, 4), H(hl), qn(len, 4), hit, s1 != 0,
                 s2b != 0);
    } else {
        snprintf(v, vn, "path:%u:open%08lX", a % 6, H(ho));
    }
}

static void d2_stroke(uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static const float kMiter[4] = { 1.0f, 4.0f, 10.0f, 0.5f };
    static const float kDash[4] = { 2.0f, 1.0f, 3.0f, 0.5f };
    SW_SSPROPS p;
    p.start_cap = (int)(a % 4);
    p.end_cap = (int)((a >> 2) % 4);
    p.dash_cap = (int)((a >> 4) % 5); /* 4: invalid */
    p.line_join = (int)((a >> 7) % 4);
    p.miter = kMiter[(a >> 9) % 4];
    p.dash_style = (int)(b % 7); /* 5: CUSTOM, 6: invalid */
    p.dash_offset = (float)((int)((b >> 3) % 5) - 2);
    UINT32 nd = (UINT32)((c % 3) * 2);
    const float *ds = (c & 8) ? NULL : kDash;
    void *ss = NULL;
    HRESULT hr = VCALL(S1.fac, F_STROKE, PFN_Stroke)(S1.fac, &p, ds, nd, &ss);
    if (FAILED(hr)) { snprintf(v, vn, "stroke:%d%d%d%d,m%ld,ds%d,n%lu,%d:%08lX", p.start_cap, p.end_cap, p.dash_cap,
                               p.line_join, qn(p.miter, 2), p.dash_style, H(nd), ds != NULL, H(hr)); return; }
    float got[4] = { -1, -1, -1, -1 };
    UINT32 cnt = (UINT32)VCALL(ss, SS_DCOUNT, PFN_GetInt)(ss);
    if (cnt && cnt <= 4) VCALL(ss, SS_DASHES, PFN_GetDashes)(ss, got, cnt);
    snprintf(v, vn, "stroke:%d%d%d%d,m%ld,ds%d,n%lu,%d:0:%d%d%d%d,m%ld,o%ld,st%d,cnt%lu:%ld,%ld,%ld,%ld", p.start_cap, p.end_cap,
             p.dash_cap, p.line_join, qn(p.miter, 2), p.dash_style, H(nd), ds != NULL,
             VCALL(ss, SS_START, PFN_GetInt)(ss), VCALL(ss, SS_END, PFN_GetInt)(ss), VCALL(ss, SS_DASHCAP, PFN_GetInt)(ss),
             VCALL(ss, SS_JOIN, PFN_GetInt)(ss), qn(VCALL(ss, SS_MITER, PFN_GetF)(ss), 2), qn(VCALL(ss, SS_DOFF, PFN_GetF)(ss), 2),
             VCALL(ss, SS_DSTYLE, PFN_GetInt)(ss), H(cnt), qn(got[0], 2), qn(got[1], 2), qn(got[2], 2), qn(got[3], 2));
    com_rel(S1.ss);
    S1.ss = ss;
}

static void d2_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char e[64];
    HRESULT hb = 0;
    if (S1.drawing) {
        /* a step that faulted inside BeginDraw: close the frame before the next one */
        UINT64 t1 = 0, t2 = 0;
        VCALL(S1.rt, RT_END, PFN_EndDraw)(S1.rt, &t1, &t2);
        S1.drawing = 0;
    }
    if (op == 0 || op == 1 || op == 2) {
        void *br = d2_solid(S1.rt, (int)(c % 4) + 1, &hb);
        if (!br) { snprintf(v, vn, "brush%08lX", H(hb)); return; }
        d2_begin(&kCol[a % 5]);
        SW_RECTF r = irect(b);
        if (op == 0) {
            VCALL(S1.rt, RT_FILLRECT, PFN_FillRect)(S1.rt, &r, br);
        } else if (op == 1) {
            float w = (float)(1 + d % 3);
            SW_RECTF h;
            h.l = r.l + 0.5f; h.t = r.t + 0.5f; h.r = r.r + 0.5f; h.b = r.b + 0.5f;
            VCALL(S1.rt, RT_DRAWRECT, PFN_DrawRect)(S1.rt, &h, br, w, (d & 4) ? S1.ss : NULL);
            if (d & 8) {
                SW_PT2F p0, p1;
                p0.x = 0.5f; p0.y = 15.5f; p1.x = 15.5f; p1.y = 15.5f;
                VCALL(S1.rt, RT_DRAWLINE, PFN_DrawLine)(S1.rt, p0, p1, br, 1.0f, NULL);
            }
        } else if (d & 1) {
            SW_ELL el;
            el.c.x = 8.0f; el.c.y = 8.0f;
            el.rx = (float)(1 + (b >> 12) % 7); el.ry = (float)(1 + (d >> 4) % 7);
            VCALL(S1.rt, RT_FILLELL, PFN_FillEll)(S1.rt, &el, br);
        } else {
            SW_RRECT rr;
            rr.rc = r;
            rr.rx = rr.ry = (float)((d >> 4) % 4);
            VCALL(S1.rt, RT_FILLRRECT, PFN_FillRR)(S1.rt, &rr, br);
        }
        d2_end(e, sizeof(e));
        com_rel(br);
        snprintf(v, vn, "%s:bg%u,c%u,r%ld,%ld,%ld,%ld,d%lu:%s", op == 0 ? "fill" : op == 1 ? "rect" : (d & 1) ? "ell" : "rrect",
                 a % 5, c % 4 + 1, qn(r.l, 1), qn(r.t, 1), qn(r.r, 1), qn(r.b, 1), H(d & 15), e);
    } else if (op == 3) {
        static const SW_MAT32 kXf[6] = { { { 1, 0, 0, 1, 0, 0 } }, { { 1, 0, 0, 1, 3, 2 } }, { { 2, 0, 0, 1, 0, 0 } },
                                         { { 0, 1, -1, 0, 16, 0 } }, { { 1, 0, 0.5f, 1, 0, 0 } }, { { -1, 0, 0, 1, 16, 0 } } };
        int k = (int)(a % 6);
        SW_MAT32 set = kXf[k], got;
        void *br = d2_solid(S1.rt, 1 + (int)(c % 4), &hb);
        if (!br) { snprintf(v, vn, "brush%08lX", H(hb)); return; }
        d2_begin(&kCol[0]);
        VCALL(S1.rt, RT_SETXF, PFN_Xf)(S1.rt, &set);
        memset(&got, 0, sizeof(got));
        VCALL(S1.rt, RT_GETXF, PFN_Xf)(S1.rt, &got);
        SW_RECTF r;
        r.l = 2; r.t = 2; r.r = (float)(4 + b % 4); r.b = (float)(4 + (b >> 2) % 4);
        VCALL(S1.rt, RT_FILLRECT, PFN_FillRect)(S1.rt, &r, br);
        d2_end(e, sizeof(e));
        com_rel(br);
        snprintf(v, vn, "xf:%d,r%ld,%ld:get%d:%s", k, qn(r.r, 1), qn(r.b, 1), !memcmp(&got, &set, sizeof(set)), e);
    } else if (op == 4) {
        void *br = d2_solid(S1.rt, 1 + (int)(c % 4), &hb);
        if (!br) { snprintf(v, vn, "brush%08lX", H(hb)); return; }
        SW_RECTF clip = irect(b), all = { 0, 0, 16, 16 }, inner = { 4, 4, 12, 12 };
        int k = (int)(a % 4), aa = (int)(d & 1);
        d2_begin(&kCol[0]);
        if (k != 2) VCALL(S1.rt, RT_PUSHCLIP, PFN_PushClip)(S1.rt, &clip, aa);
        if (k == 3) VCALL(S1.rt, RT_PUSHCLIP, PFN_PushClip)(S1.rt, &inner, aa);
        VCALL(S1.rt, RT_FILLRECT, PFN_FillRect)(S1.rt, &all, br);
        if (k == 3) VCALL(S1.rt, RT_POPCLIP, PFN_Void)(S1.rt);
        if (k != 1) VCALL(S1.rt, RT_POPCLIP, PFN_Void)(S1.rt);
        d2_end(e, sizeof(e));
        com_rel(br);
        snprintf(v, vn, "clip:%d,aa%d,r%ld,%ld,%ld,%ld:%s", k, aa, qn(clip.l, 1), qn(clip.t, 1), qn(clip.r, 1), qn(clip.b, 1), e);
    } else if (op == 5) {
        static const float kOp[3] = { 1.0f, 0.6f, 0.0f };
        void *br = d2_solid(S1.rt, 1 + (int)(c % 4), &hb), *layer = NULL;
        if (!br) { snprintf(v, vn, "brush%08lX", H(hb)); return; }
        SW_SIZEF sz = { 16.0f, 16.0f };
        HRESULT hl = (a & 1) ? VCALL(S1.rt, RT_LAYER, PFN_Layer)(S1.rt, (a & 2) ? &sz : NULL, &layer) : S_FALSE;
        SW_LAYERP lp;
        SW_RECTF all = { 0, 0, 16, 16 };
        memset(&lp, 0, sizeof(lp));
        lp.bounds = (b & 4) ? irect(d) : all;
        lp.mask_aa = 1;
        lp.xf = kIdent;
        lp.opacity = kOp[b % 3];
        d2_begin(&kCol[(c >> 4) % 2 ? 4 : 0]);
        VCALL(S1.rt, RT_PUSHLAYER, PFN_PushLayer)(S1.rt, &lp, layer);
        VCALL(S1.rt, RT_FILLRECT, PFN_FillRect)(S1.rt, &all, br);
        if (!(d & 0x100)) VCALL(S1.rt, RT_POPLAYER, PFN_Void)(S1.rt);
        d2_end(e, sizeof(e));
        com_rel(layer);
        com_rel(br);
        snprintf(v, vn, "layer:l%lu,%08lX,op%ld,bd%d,pop%d:%s", H(a & 3), H(hl), qn(lp.opacity, 10), (b & 4) != 0,
                 !(d & 0x100), e);
    } else if (op == 6) {
        SW_GSTOP st[3];
        static const SW_PT2F kEnd[3] = { { 16, 0 }, { 0, 16 }, { 0, 0 } };
        void *gc = NULL, *lb = NULL;
        int n = (int)(a % 4); /* 0 stops: invalid */
        for (int i = 0; i < 3; i++) {
            st[i].pos = (a & 4) ? 1.0f - 0.5f * (float)i : 0.5f * (float)i;
            st[i].col = kCol[(b + (uint32_t)i) % 5];
        }
        HRESULT hg = VCALL(S1.rt, RT_GSTOPS, PFN_GStops)(S1.rt, n ? st : NULL, (UINT32)n, (int)(c & 1), (int)((c >> 1) % 3), &gc);
        HRESULT hlb = E_FAIL;
        char px[96] = "-";
        if (SUCCEEDED(hg)) {
            SW_LGPROPS lg;
            SW_RECTF all = { 0, 0, 16, 16 };
            lg.s.x = lg.s.y = 0;
            lg.e = kEnd[d % 3];
            hlb = VCALL(S1.rt, RT_LINEAR, PFN_Linear)(S1.rt, &lg, NULL, gc, &lb);
            if (SUCCEEDED(hlb)) {
                SW_WICRECT rc = { 0, 8, 16, 1 };
                BYTE row[64];
                void *lk = NULL;
                d2_begin(&kCol[0]);
                VCALL(S1.rt, RT_FILLRECT, PFN_FillRect)(S1.rt, &all, lb);
                d2_end(e, sizeof(e));
                memset(row, 0, sizeof(row));
                /* quantized samples and channel monotonicity: exact interpolation is renderer-specific */
                HRESULT hk = VCALL(S1.bmp, WB_LOCK, PFN_WicLock)(S1.bmp, &rc, 1, &lk);
                UINT sz = 0;
                BYTE *p = NULL;
                if (SUCCEEDED(hk)) hk = VCALL(lk, WL_DATA, PFN_LockData)(lk, &sz, &p);
                if (SUCCEEDED(hk) && p && sz >= 64) memcpy(row, p, 64);
                com_rel(lk);
                int mono = 0;
                for (int ch = 0; ch < 3; ch++) {
                    int up = 1, dn = 1;
                    for (int x = 1; x < 16; x++) { up &= row[x * 4 + ch] >= row[(x - 1) * 4 + ch]; dn &= row[x * 4 + ch] <= row[(x - 1) * 4 + ch]; }
                    mono = mono * 4 + up * 2 + dn;
                }
                snprintf(px, sizeof(px), "%s:%02X%02X%02X,%02X%02X%02X:m%d", e, row[0] >> 4, row[1] >> 4, row[2] >> 4,
                         row[60] >> 4, row[61] >> 4, row[62] >> 4, mono);
            }
        }
        com_rel(lb);
        com_rel(gc);
        snprintf(v, vn, "grad:n%d,rev%lu,g%lu,x%lu,e%lu:%08lX:%08lX:%s", n, H((a >> 2) & 1), H(c & 1), H((c >> 1) % 3),
                 H(d % 3), H(hg), H(hlb), px);
    } else if (op == 7) {
        d2_path((int)(d >> 16) & 1, a, b, c, d, v, vn);
    } else if (op == 8) {
        void *g = S1.path[a & 1], *own = NULL;
        HRESULT hg = 0;
        if (!g || (b & 3) == 0) {
            SW_RECTF r = irect(c);
            SW_ELL el;
            el.c.x = 8; el.c.y = 8; el.rx = 5; el.ry = 3;
            hg = (b & 4) ? VCALL(S1.fac, F_ELLGEO, PFN_EllGeo)(S1.fac, &el, &own) : VCALL(S1.fac, F_RECTGEO, PFN_RectGeo)(S1.fac, &r, &own);
            g = own;
        }
        void *br = g ? d2_solid(S1.rt, 1 + (int)(d % 4), &hb) : NULL;
        if (!br) { snprintf(v, vn, "fillgeo:%08lX,%08lX", H(hg), H(hb)); com_rel(own); return; }
        int rel = -1;
        HRESULT hc = S1.path[0] ? VCALL(g, GEO_CMP, PFN_GeoCmp)(g, S1.path[0], NULL, 0.25f, &rel) : S_FALSE;
        d2_begin(&kCol[0]);
        if (d & 0x10) VCALL(S1.rt, RT_DRAWGEO, PFN_DrawGeo)(S1.rt, g, br, (float)(1 + (d >> 5) % 2), S1.ss);
        else VCALL(S1.rt, RT_FILLGEO, PFN_FillGeo)(S1.rt, g, br, NULL);
        d2_end(e, sizeof(e));
        com_rel(br);
        snprintf(v, vn, "fillgeo:%s,%s:cmp%08lX,%d:%s", own ? ((b & 4) ? "ell" : "rect") : "path", (d & 0x10) ? "draw" : "fill",
                 H(hc), rel, e);
        com_rel(own);
    } else if (op == 9) {
        d2_stroke(a, b, c, v, vn);
    } else if (op == 10) {
        static const float kDpi[5] = { 96.0f, 192.0f, 0.0f, -1.0f, 48.0f };
        float x0 = -1, y0 = -1, x1 = -1, y1 = -1;
        int k = (int)(a % 5);
        VCALL(S1.rt, RT_GETDPI, PFN_GetDpi)(S1.rt, &x0, &y0);
        VCALL(S1.rt, RT_SETDPI, PFN_SetDpi)(S1.rt, kDpi[k], kDpi[(a >> 3) % 5]);
        VCALL(S1.rt, RT_GETDPI, PFN_GetDpi)(S1.rt, &x1, &y1);
        VCALL(S1.rt, RT_SETDPI, PFN_SetDpi)(S1.rt, 96.0f, 96.0f);
        UINT32 mx = (UINT32)VCALL(S1.rt, RT_MAXBMP, PFN_GetInt)(S1.rt);
        SW_RTPROPS pr;
        memset(&pr, 0, sizeof(pr));
        pr.type = (int)(b % 3);
        pr.fmt = (b & 4) ? 87 : (b & 8) ? 28 : 0;
        pr.alpha = (int)((b >> 4) % 4);
        pr.usage = (int)((b >> 6) % 4);
        BOOL sup = VCALL(S1.rt, RT_ISSUP, PFN_IsSup)(S1.rt, &pr);
        int aa0 = VCALL(S1.rt, RT_GETAA, PFN_GetInt)(S1.rt);
        VCALL(S1.rt, RT_SETAA, PFN_SetInt)(S1.rt, (int)(c % 2));
        int aa1 = VCALL(S1.rt, RT_GETAA, PFN_GetInt)(S1.rt);
        void *br = d2_solid(S1.rt, 1, &hb);
        long op0 = -1, op1 = -1;
        if (br) {
            static const float kBo[4] = { 0.5f, 2.0f, -1.0f, 0.0f };
            op0 = qn(VCALL(br, BR_GETOP, PFN_GetF)(br), 100);
            VCALL(br, BR_SETOP, PFN_SetF)(br, kBo[d % 4]);
            op1 = qn(VCALL(br, BR_GETOP, PFN_GetF)(br), 100);
            com_rel(br);
        }
        snprintf(v, vn, "state:dpi%ld,%ld>%ld,%ld:set%d,%lu:max%d:sup%lu,%d,%d,%d:%d:aa%d,%d:op%ld,%ld", qn(x0, 1), qn(y0, 1),
                 qn(x1, 1), qn(y1, 1), k, H((a >> 3) % 5), mx >= 4096, H(b & 0xFF), pr.type, pr.alpha, pr.usage, sup != 0, aa0,
                 aa1, op0, op1);
    } else {
        int k = (int)(a % 5);
        UINT64 t1 = 0, t2 = 0;
        HRESULT h1 = S_FALSE, h2 = S_FALSE, h3 = S_FALSE;
        if (k == 0) {
            h1 = VCALL(S1.rt, RT_END, PFN_EndDraw)(S1.rt, &t1, &t2); /* without BeginDraw */
        } else if (k == 1) {
            VCALL(S1.rt, RT_BEGIN, PFN_Void)(S1.rt);
            VCALL(S1.rt, RT_BEGIN, PFN_Void)(S1.rt);
            S1.drawing = 1;
            h1 = VCALL(S1.rt, RT_END, PFN_EndDraw)(S1.rt, &t1, &t2);
            h2 = VCALL(S1.rt, RT_END, PFN_EndDraw)(S1.rt, &t1, &t2);
            S1.drawing = 0;
        } else if (k == 2) {
            h1 = VCALL(S1.rt, RT_FLUSH, PFN_EndDraw)(S1.rt, &t1, &t2); /* outside BeginDraw */
            d2_begin(&kCol[1]);
            h2 = VCALL(S1.rt, RT_FLUSH, PFN_EndDraw)(S1.rt, &t1, &t2);
            h3 = VCALL(S1.rt, RT_END, PFN_EndDraw)(S1.rt, &t1, &t2);
            S1.drawing = 0;
        } else if (k == 3 && S1.rt2) {
            /* a brush of another factory's target on this target */
            void *br = d2_solid(S1.rt2, 2, &h1);
            if (br) {
                SW_RECTF all = { 0, 0, 16, 16 };
                d2_begin(&kCol[0]);
                VCALL(S1.rt, RT_FILLRECT, PFN_FillRect)(S1.rt, &all, br);
                h2 = VCALL(S1.rt, RT_END, PFN_EndDraw)(S1.rt, &t1, &t2);
                S1.drawing = 0;
                com_rel(br);
            }
        } else if (k == 4) {
            /* the target bitmap is write-locked while EndDraw flushes into it */
            SW_WICRECT rc = { 0, 0, 16, 16 };
            void *lk = NULL;
            h1 = VCALL(S1.bmp, WB_LOCK, PFN_WicLock)(S1.bmp, &rc, 2 /* WRITE */, &lk);
            d2_begin(&kCol[3]);
            h2 = VCALL(S1.rt, RT_END, PFN_EndDraw)(S1.rt, &t1, &t2);
            S1.drawing = 0;
            com_rel(lk);
        }
        wic_hash16(S1.bmp, e, sizeof(e));
        snprintf(v, vn, "err:%d:%08lX,%08lX,%08lX:%s", k, H(h1), H(h2), H(h3), e);
    }
}

static void fuzz_d2d_warp(void)
{
    const uint64_t seed = 0x8701D2D0A0B0C001ULL;
    HMODULE md = LoadLibraryA("d2d1.dll"), mo = LoadLibraryA("ole32.dll");
    char stage[48] = "noapi";
    int ok = 0;
    LOAD(md, D2D1CreateFactory);
    LOAD(mo, CoCreateInstance);
    memset(&S1, 0, sizeof(S1));
    if (p_D2D1CreateFactory && p_CoCreateInstance) {
        SW_RTPROPS rp;
        int st = 1;
        HRESULT hr = p_CoCreateInstance(&SW_CLSID_WICFactory, NULL, 1 /* INPROC_SERVER */, &SW_IID_WICFactory, &S1.wic);
        memset(&rp, 0, sizeof(rp));
        rp.type = 1; /* SOFTWARE */
        rp.fmt = 87; /* B8G8R8A8_UNORM */
        rp.alpha = 1; /* PREMULTIPLIED */
        rp.dpix = rp.dpiy = 96.0f;
        if (SUCCEEDED(hr)) { st++; hr = p_D2D1CreateFactory(0 /* SINGLE_THREADED */, &SW_IID_D2DFactory, NULL, &S1.fac); }
        if (SUCCEEDED(hr)) { st++; S1.bmp = wic_bitmap(S1.wic, 0x10 /* 32bppPBGRA */, 16, 16, &hr); }
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S1.fac, F_WICRT, PFN_WicRT)(S1.fac, S1.bmp, &rp, &S1.rt); }
        ok = SUCCEEDED(hr) && S1.rt;
        snprintf(stage, sizeof(stage), "nodev:%d:%08lX", st, H(hr));
        /* a second factory and target for cross-factory resources (optional) */
        if (ok && SUCCEEDED(p_D2D1CreateFactory(0, &SW_IID_D2DFactory, NULL, &S1.fac2)) &&
            (S1.bmp2 = wic_bitmap(S1.wic, 0x10, 8, 8, &hr)) != NULL)
            VCALL(S1.fac2, F_WICRT, PFN_WicRT)(S1.fac2, S1.bmp2, &rp, &S1.rt2);
    }

    run_domain("d2d_warp", seed, 12, ok, stage, d2_step);
    com_clear(&S1.ss);
    com_clear(&S1.path[0]);
    com_clear(&S1.path[1]);
    com_clear(&S1.rt2);
    com_clear(&S1.bmp2);
    com_clear(&S1.fac2);
    com_clear(&S1.rt);
    com_clear(&S1.bmp);
    com_clear(&S1.fac);
    com_clear(&S1.wic);
}

/* =========================================================================
 * DOMAIN 2: DirectWrite fonts, glyph metrics, text layout hit-testing and glyph rendering (200 steps)
 * ========================================================================= */
static const GUID SW_IID_DWFactory = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };

typedef struct { UINT16 upem, ascent, descent; INT16 gap; UINT16 cap, xh; INT16 ulpos; UINT16 ulth; INT16 stpos; UINT16 stth; } SW_FONTMET;
typedef struct { INT32 lsb; UINT32 adv; INT32 rsb, tsb; UINT32 advh; INT32 bsb, vorg; } SW_GLYPHMET;
typedef struct { float left, top, width, wtrail, height, lw, lh; UINT32 bidi, lines; } SW_TEXTMET;
typedef struct { UINT32 len, trail, nl; float height, base; BOOL trimmed; } SW_LINEMET;
typedef struct { float width; UINT16 len, flags; } SW_CLUSTMET;
typedef struct { UINT32 pos, len; float left, top, width, height; UINT32 bidi; BOOL text, trimmed; } SW_HITMET;
typedef struct { UINT32 start, len; } SW_TRANGE;
typedef struct { void *face; float em; UINT32 count; const UINT16 *idx; const float *adv; const void *off; BOOL sideways; UINT32 bidi; } SW_GRUN;
typedef char sw_assert_fm[sizeof(SW_FONTMET) == 20 ? 1 : -1];
typedef char sw_assert_gm[sizeof(SW_GLYPHMET) == 28 ? 1 : -1];
typedef char sw_assert_tm[sizeof(SW_TEXTMET) == 36 ? 1 : -1];
typedef char sw_assert_lm[sizeof(SW_LINEMET) == 24 ? 1 : -1];
typedef char sw_assert_cm[sizeof(SW_CLUSTMET) == 8 ? 1 : -1];
typedef char sw_assert_hm[sizeof(SW_HITMET) == 36 ? 1 : -1];
typedef char sw_assert_gr[sizeof(SW_GRUN) == (sizeof(void *) == 8 ? 48 : 32) ? 1 : -1];

typedef HRESULT (STDMETHODCALLTYPE *PFN_FindFam)(void *, const WCHAR *, UINT32 *, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_IdxPtr)(void *, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_FirstMatch)(void *, int, int, int, void **);
typedef void (STDMETHODCALLTYPE *PFN_FontMet)(void *, SW_FONTMET *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HasChar)(void *, UINT32, BOOL *);
typedef UINT16 (STDMETHODCALLTYPE *PFN_GetU16)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DesignMet)(void *, const UINT16 *, UINT32, SW_GLYPHMET *, BOOL);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GlyphIdx)(void *, const UINT32 *, UINT32, UINT16 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Table)(void *, UINT32, const void **, UINT32 *, void **, BOOL *);
typedef void (STDMETHODCALLTYPE *PFN_SetPtr)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GdiMet)(void *, float, float, const SW_MAT32 *, SW_FONTMET *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GdiGlyphMet)(void *, float, float, const SW_MAT32 *, BOOL, const UINT16 *, UINT32,
                                                     SW_GLYPHMET *, BOOL);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SysColl)(void *, void **, BOOL);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CustomRp)(void *, float, float, float, int, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TextFormat)(void *, const WCHAR *, void *, int, int, int, float, const WCHAR *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TextLayout)(void *, const WCHAR *, UINT32, void *, float, float, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RunAnalysis)(void *, const SW_GRUN *, float, const SW_MAT32 *, int, int, float, float, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrInt)(void *, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrF)(void *, float);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetStr)(void *, WCHAR *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RangeInt)(void *, int, SW_TRANGE);
typedef HRESULT (STDMETHODCALLTYPE *PFN_RangeF)(void *, float, SW_TRANGE);
typedef HRESULT (STDMETHODCALLTYPE *PFN_LineMet)(void *, SW_LINEMET *, UINT32, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TextMet)(void *, SW_TEXTMET *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_ClustMet)(void *, SW_CLUSTMET *, UINT32, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutF)(void *, float *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HitPt)(void *, float, float, BOOL *, BOOL *, SW_HITMET *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HitPos)(void *, UINT32, BOOL, float *, float *, SW_HITMET *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HitRange)(void *, UINT32, UINT32, float, float, SW_HITMET *, UINT32, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BmpRT)(void *, HDC, UINT32, UINT32, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_DrawRun)(void *, float, float, int, const SW_GRUN *, void *, COLORREF, RECT *);
typedef HDC (STDMETHODCALLTYPE *PFN_GetDC)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetSize)(void *, SIZE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Resize)(void *, UINT32, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_TexBounds)(void *, int, RECT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AlphaTex)(void *, int, const RECT *, BYTE *, UINT32);

/* IDWriteFactory 3..23, IDWriteFontCollection 3..5, IDWriteFontList/Family 4/7, IDWriteFont 4..13, IDWriteFontFace 3..17,
 * IDWriteTextFormat 3..27, IDWriteTextLayout 28..66, IDWriteGdiInterop 7, IDWriteBitmapRenderTarget 3..10,
 * IDWriteGlyphRunAnalysis 3/4, IDWriteRenderingParams 3/7 (checked against the widl C headers). */
enum { DF_SYSCOLL = 3, DF_CUSTOMRP = 12, DF_FORMAT = 15, DF_GDI = 17, DF_LAYOUT = 18, DF_ANALYSIS = 23,
       FC_COUNT = 3, FC_FAMILY = 4, FC_FIND = 5, FL_COUNT = 4, FF_MATCH = 7,
       FN_WEIGHT = 4, FN_STRETCH = 5, FN_STYLE = 6, FN_SYMBOL = 7, FN_SIMS = 10, FN_METRICS = 11, FN_HASCHAR = 12, FN_FACE = 13,
       FA_TYPE = 3, FA_INDEX = 5, FA_SIMS = 6, FA_METRICS = 8, FA_GLYPHS = 9, FA_DESIGN = 10, FA_INDICES = 11, FA_TABLE = 12,
       FA_RELTABLE = 13, FA_GDIMET = 16, FA_GDIGLYPH = 17,
       TF_SETALIGN = 3, TF_SETWRAP = 5, TF_GETALIGN = 11, TF_GETWRAP = 13, TF_FAMLEN = 20, TF_FAMILY = 21, TF_SIZE = 25,
       TF_LOCALE = 27, TL_SETMAXW = 28, TL_WEIGHT = 32, TL_FSIZE = 35, TL_UNDERLINE = 36, TL_GETMAXW = 42, TL_LINES = 59,
       TL_METRICS = 60, TL_CLUSTERS = 62, TL_MINW = 63, TL_HITPT = 64, TL_HITPOS = 65, TL_HITRANGE = 66,
       GI_BMPRT = 7, BR_DRAWRUN = 3, BR_GETDC = 4, BR_GETPPD = 5, BR_SETPPD = 6, BR_GETSIZE = 9, BR_RESIZE = 10,
       GA_BOUNDS = 3, GA_TEXTURE = 4, RP_GAMMA = 3, RP_MODE = 7 };

static HRESULT (WINAPI *p_DWriteCreateFactory)(int, const GUID *, void **);
static HGDIOBJ (WINAPI *p_GetCurrentObject)(HDC, UINT);
static int (WINAPI *p_GetObjectW)(HANDLE, int, LPVOID);

static const WCHAR *const kFam[8] = { L"Arial", L"Segoe UI", L"Consolas", L"arial", L"Times New Roman", L"NoSuchFont_sw87",
                                      L"", L"Courier New" };
static const WCHAR *const kTxt[6] = { L"Hello World", L"Hello\nWorld\r\nx", L"", L"abc def ghi jkl mno pqr",
                                      L"\x05e9\x05dc\x05d5\x05dd abc", L"a\x0301" L"e\x0300 fi" };
static const UINT32 kCp[8] = { 'A', 'g', ' ', 0x20AC, 0x4E00, 0x1F600, 0xFFFF, 0x110000 };

static struct {
    void *f, *coll, *face[3], *fmt, *lay, *gdi, *brt, *rp;
    int lay_txt;
} S2;

static uint32_t met_hash(const SW_FONTMET *m) { return afnv(m, sizeof(*m)); }

static void *dw_face(const WCHAR *name, int weight, int style, char *o, size_t on)
{
    UINT32 idx = 0xDEAD;
    BOOL ex = 2;
    void *fam = NULL, *font = NULL, *face = NULL;
    HRESULT hr = VCALL(S2.coll, FC_FIND, PFN_FindFam)(S2.coll, name, &idx, &ex);
    if (SUCCEEDED(hr) && ex) hr = VCALL(S2.coll, FC_FAMILY, PFN_IdxPtr)(S2.coll, idx, &fam);
    if (SUCCEEDED(hr) && fam) hr = VCALL(fam, FF_MATCH, PFN_FirstMatch)(fam, weight, 5 /* NORMAL */, style, &font);
    if (o) {
        if (font) {
            SW_FONTMET m;
            BOOL has = 2;
            memset(&m, 0, sizeof(m));
            VCALL(font, FN_METRICS, PFN_FontMet)(font, &m);
            VCALL(font, FN_HASCHAR, PFN_HasChar)(font, 0x20AC, &has);
            snprintf(o, on, "ex%d:fl%d:w%d,s%d,st%d,sim%d,sym%d:upem%u,a%u,d%u,g%d,cap%u,x%u:%08lX:euro%d", ex != 0,
                     (int)VCALL(fam, FL_COUNT, PFN_GetInt)(fam) > 0, VCALL(font, FN_WEIGHT, PFN_GetInt)(font),
                     VCALL(font, FN_STYLE, PFN_GetInt)(font), VCALL(font, FN_STRETCH, PFN_GetInt)(font),
                     VCALL(font, FN_SIMS, PFN_GetInt)(font), VCALL(font, FN_SYMBOL, PFN_GetInt)(font) != 0, m.upem, m.ascent,
                     m.descent, m.gap, m.cap, m.xh, H(met_hash(&m)), has != 0);
        } else {
            snprintf(o, on, "ex%d:%08lX", ex == 2 ? -1 : ex != 0, H(hr));
        }
    }
    if (font) VCALL(font, FN_FACE, PFN_OutPtr)(font, &face);
    com_rel(font);
    com_rel(fam);
    return face;
}

static int dw_indices(void *face, uint32_t sel, UINT16 *idx, int n)
{
    UINT32 cp[4];
    for (int i = 0; i < n; i++) cp[i] = kCp[(sel >> (i * 3)) % 8];
    memset(idx, 0xEE, sizeof(UINT16) * (size_t)n);
    return (int)VCALL(face, FA_INDICES, PFN_GlyphIdx)(face, cp, (UINT32)n, idx);
}

static void dw_lay_metrics(char *o, size_t on)
{
    SW_TEXTMET m;
    memset(&m, 0, sizeof(m));
    HRESULT hr = VCALL(S2.lay, TL_METRICS, PFN_TextMet)(S2.lay, &m);
    snprintf(o, on, "m%08lX,%ld,%ld,%ld,%ld,%ld,b%lu,n%lu", H(hr), qn(m.left, 64), qn(m.top, 64), qn(m.width, 64), qn(m.wtrail, 64),
             qn(m.height, 64), H(m.bidi), H(m.lines));
}

/* Glyph run over "Ag1" (or the missing glyph) in face slot k. */
static void dw_run(SW_GRUN *run, UINT16 *idx, int k, float em)
{
    static const UINT32 cp[3] = { 'A', 'g', '1' };
    memset(run, 0, sizeof(*run));
    memset(idx, 0, sizeof(UINT16) * 3);
    run->face = S2.face[k];
    if (run->face) VCALL(run->face, FA_INDICES, PFN_GlyphIdx)(run->face, cp, 3, idx);
    run->em = em;
    run->count = 3;
    run->idx = idx;
}

static void dw_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const int kWeight[4] = { 100, 400, 700, 950 };
    static const float kEm[4] = { 12.0f, 16.0f, 9.5f, 0.0f };
    static const SW_MAT32 kScale2 = { { 2, 0, 0, 2, 0, 0 } };
    char t[200];
    if (op == 0) {
        void *f = dw_face(kFam[a % 8], kWeight[b % 4], (int)((b >> 2) % 3), t, sizeof(t));
        void *bad = NULL;
        UINT32 n = (UINT32)VCALL(S2.coll, FC_COUNT, PFN_GetInt)(S2.coll);
        HRESULT hb = VCALL(S2.coll, FC_FAMILY, PFN_IdxPtr)(S2.coll, n + (c % 3), &bad);
        com_rel(bad);
        com_rel(f);
        snprintf(v, vn, "find:%u,w%d,s%lu:%s:oob%08lX,%d", a % 8, kWeight[b % 4], H((b >> 2) % 3), t, H(hb), bad != NULL);
    } else if (op == 1) {
        void *face = S2.face[a % 3];
        if (!face) { snprintf(v, vn, "glyph:%u:noface", a % 3); return; }
        UINT16 idx[4];
        SW_GLYPHMET gm[4];
        HRESULT hi = dw_indices(face, b, idx, 4);
        if (c & 1) idx[3] = 0xFFFF; /* beyond the glyph count */
        memset(gm, 0, sizeof(gm));
        HRESULT hm = VCALL(face, FA_DESIGN, PFN_DesignMet)(face, idx, (UINT32)(1 + d % 4), gm, (BOOL)((c >> 1) & 1));
        SW_FONTMET fm;
        memset(&fm, 0, sizeof(fm));
        VCALL(face, FA_METRICS, PFN_FontMet)(face, &fm);
        snprintf(v, vn, "glyph:%u,cp%lu,n%lu,sw%lu,oob%lu:%08lX:%u,%u,%u,%u:%08lX:adv%lu,lsb%ld,vo%ld:%08lX:t%d,i%lu,sim%d,g%u:%08lX",
                 a % 3, H(b & 0xFFF), H(1 + d % 4), H((c >> 1) & 1), H(c & 1), H(hi), idx[0], idx[1], idx[2], idx[3], H(hm),
                 H(gm[0].adv), (long)gm[0].lsb, (long)gm[0].vorg, H(afnv(gm, sizeof(gm))), VCALL(face, FA_TYPE, PFN_GetInt)(face),
                 H(VCALL(face, FA_INDEX, PFN_GetInt)(face)), VCALL(face, FA_SIMS, PFN_GetInt)(face),
                 VCALL(face, FA_GLYPHS, PFN_GetU16)(face) > 100, H(met_hash(&fm)));
    } else if (op == 2) {
        void *face = S2.face[a % 3];
        if (!face) { snprintf(v, vn, "gdimet:%u:noface", a % 3); return; }
        static const float kPpd[3] = { 1.0f, 1.25f, 0.0f };
        UINT16 idx[3];
        SW_GLYPHMET gm[3];
        SW_FONTMET fm;
        float em = kEm[b % 4], ppd = kPpd[(b >> 2) % 3];
        const SW_MAT32 *xf = (c & 1) ? &kScale2 : NULL;
        dw_indices(face, d, idx, 3);
        memset(gm, 0, sizeof(gm));
        memset(&fm, 0, sizeof(fm));
        HRESULT h1 = VCALL(face, FA_GDIMET, PFN_GdiMet)(face, em, ppd, xf, &fm);
        HRESULT h2 = VCALL(face, FA_GDIGLYPH, PFN_GdiGlyphMet)(face, em, ppd, xf, (BOOL)((c >> 1) & 1), idx, 3, gm, (BOOL)((c >> 2) & 1));
        snprintf(v, vn, "gdimet:%u,em%ld,ppd%ld,xf%lu,nat%lu,sw%lu:%08lX:u%u,a%u,d%u,g%d:%08lX:adv%lu,%lu,%lu:%08lX", a % 3,
                 qn(em, 2), qn(ppd, 4), H(c & 1), H((c >> 1) & 1), H((c >> 2) & 1), H(h1), fm.upem, fm.ascent, fm.descent, fm.gap,
                 H(h2), H(gm[0].adv), H(gm[1].adv), H(gm[2].adv), H(afnv(gm, sizeof(gm))));
    } else if (op == 3) {
        static const UINT32 kTag[7] = { 0x64616568 /* head */, 0x61656868 /* hhea */, 0x322F534F /* OS/2 */, 0x70616D63 /* cmap */,
                                        0x656D616E /* name */, 0x45504F4E /* NOPE */, 0 };
        void *face = S2.face[a % 3];
        if (!face) { snprintf(v, vn, "table:%u:noface", a % 3); return; }
        int k = (int)(b % 7);
        const BYTE *data = NULL;
        UINT32 size = 0xDEAD;
        void *ctx = NULL;
        BOOL ex = 2;
        HRESULT hr = VCALL(face, FA_TABLE, PFN_Table)(face, kTag[k], (const void **)&data, &size, &ctx, &ex);
        unsigned upem = 0, magic = 0, ver = 0;
        if (SUCCEEDED(hr) && ex && data && size >= 20) {
            ver = (unsigned)(data[0] << 8 | data[1]);
            if (k == 0 && size >= 54) {
                magic = (unsigned)data[12] << 24 | (unsigned)data[13] << 16 | (unsigned)data[14] << 8 | data[15];
                upem = (unsigned)(data[18] << 8 | data[19]);
            }
        }
        if (ctx) VCALL(face, FA_RELTABLE, PFN_SetPtr)(face, ctx);
        snprintf(v, vn, "table:%u,%d:%08lX:ex%d,sz%d,v%X:%08X,%u", a % 3, k, H(hr), ex == 2 ? -1 : ex != 0, size != 0 && size != 0xDEAD,
                 ver, magic, upem);
    } else if (op == 4) {
        static const float kSz[4] = { 12.0f, 0.0f, -1.0f, 72.0f };
        static const WCHAR *const kLoc[3] = { L"en-us", L"", L"de-DE" };
        void *fmt = NULL;
        int stretch = (int)((b >> 4) % 10);
        HRESULT hr = VCALL(S2.f, DF_FORMAT, PFN_TextFormat)(S2.f, kFam[a % 8], NULL, kWeight[b % 4], (int)((b >> 2) % 3), stretch,
                                                            kSz[c % 4], kLoc[(c >> 2) % 3], &fmt);
        if (FAILED(hr) || !fmt) {
            snprintf(v, vn, "format:%u,w%d,st%d,sz%ld,loc%lu:%08lX", a % 8, kWeight[b % 4], stretch, qn(kSz[c % 4], 1),
                     H((c >> 2) % 3), H(hr));
            return;
        }
        WCHAR fam[64], loc[32];
        char fa[64], la[32];
        UINT32 fl = (UINT32)VCALL(fmt, TF_FAMLEN, PFN_GetInt)(fmt);
        HRESULT hf = VCALL(fmt, TF_FAMILY, PFN_GetStr)(fmt, fam, (d & 1) || fl >= 64 ? 64 : fl); /* fl: no room for the terminator */
        HRESULT hl = VCALL(fmt, TF_LOCALE, PFN_GetStr)(fmt, loc, 32);
        if (FAILED(hf)) fam[0] = 0;
        if (FAILED(hl)) loc[0] = 0;
        w2a(fam, 64, fa, sizeof(fa));
        w2a(loc, 32, la, sizeof(la));
        HRESULT ha = VCALL(fmt, TF_SETALIGN, PFN_HrInt)(fmt, (int)((d >> 1) % 5));
        HRESULT hw = VCALL(fmt, TF_SETWRAP, PFN_HrInt)(fmt, (int)((d >> 4) % 6));
        snprintf(v, vn, "format:%u,w%d,st%d,sz%ld,loc%lu:0:fl%lu,%08lX,%s:%08lX,%s:sz%ld:al%08lX,%d:wr%08lX,%d", a % 8,
                 kWeight[b % 4], stretch, qn(kSz[c % 4], 1), H((c >> 2) % 3), H(fl), H(hf), fa, H(hl), la,
                 qn(VCALL(fmt, TF_SIZE, PFN_GetF)(fmt), 4), H(ha), VCALL(fmt, TF_GETALIGN, PFN_GetInt)(fmt), H(hw),
                 VCALL(fmt, TF_GETWRAP, PFN_GetInt)(fmt));
        com_rel(S2.fmt);
        S2.fmt = fmt;
    } else if (op == 5) {
        static const float kMaxW[4] = { 100.0f, 30.0f, 0.0f, 1000.0f };
        int k = (int)(a % 6);
        UINT32 len = (b & 7) == 0 ? 0 : (UINT32)wcslen(kTxt[k]);
        void *lay = NULL;
        HRESULT hr = VCALL(S2.f, DF_LAYOUT, PFN_TextLayout)(S2.f, kTxt[k], len, S2.fmt, kMaxW[c % 4], 100.0f, &lay);
        if (FAILED(hr) || !lay) { snprintf(v, vn, "layout:%d,n%lu,w%ld:%08lX", k, H(len), qn(kMaxW[c % 4], 1), H(hr)); return; }
        com_rel(S2.lay);
        S2.lay = lay;
        S2.lay_txt = len ? k : 2;
        SW_LINEMET lm[8];
        UINT32 nl = 0xDEAD, nl0 = 0xDEAD;
        memset(lm, 0, sizeof(lm));
        HRESULT h0 = VCALL(lay, TL_LINES, PFN_LineMet)(lay, lm, 0, &nl0);
        HRESULT h1 = VCALL(lay, TL_LINES, PFN_LineMet)(lay, lm, 8, &nl);
        uint32_t lh = 2166136261u;
        for (UINT32 i = 0; SUCCEEDED(h1) && i < nl && i < 8; i++) {
            UINT32 f[4] = { lm[i].len, lm[i].trail, lm[i].nl, (UINT32)lm[i].trimmed };
            lh = fnv_acc(lh, f, sizeof(f));
        }
        dw_lay_metrics(t, sizeof(t));
        snprintf(v, vn, "layout:%d,n%lu,w%ld:0:%s:l0%08lX,%lu:l%08lX,%lu,%08lX", k, H(len), qn(kMaxW[c % 4], 1), t, H(h0), H(nl0),
                 H(h1), H(nl), H(lh));
    } else if (op >= 6 && op <= 10 && !S2.lay) {
        snprintf(v, vn, "nolayout");
    } else if (op == 6) {
        static const UINT32 kMax[3] = { 0, 2, 64 };
        static SW_CLUSTMET cm[64];
        UINT32 n = 0xDEAD, mx = kMax[a % 3];
        memset(cm, 0, sizeof(cm));
        HRESULT hr = VCALL(S2.lay, TL_CLUSTERS, PFN_ClustMet)(S2.lay, mx ? cm : NULL, mx, &n);
        uint32_t h = 2166136261u;
        for (UINT32 i = 0; SUCCEEDED(hr) && i < n && i < mx; i++) {
            UINT32 f[2] = { cm[i].len, (UINT32)(cm[i].flags & 0x1F) };
            h = fnv_acc(h, f, sizeof(f));
        }
        snprintf(v, vn, "cluster:t%d,max%lu:%08lX:n%lu:%08lX:w0%ld", S2.lay_txt, H(mx), H(hr), H(n), H(h),
                 SUCCEEDED(hr) && n && mx ? qn(cm[0].width, 64) : -1);
    } else if (op == 7) {
        BOOL tr = 2, in = 2;
        SW_HITMET m;
        float x = (float)((int)(a % 140) - 20), y = (float)((int)(b % 90) - 10);
        memset(&m, 0, sizeof(m));
        HRESULT hr = VCALL(S2.lay, TL_HITPT, PFN_HitPt)(S2.lay, x, y, &tr, &in, &m);
        snprintf(v, vn, "hitpt:t%d,%ld,%ld:%08lX:tr%d,in%d:p%lu,l%lu,%ld,%ld,%ld,%ld,b%lu,tx%d", S2.lay_txt, qn(x, 1), qn(y, 1), H(hr),
                 tr != 0, in != 0, H(m.pos), H(m.len), qn(m.left, 64), qn(m.top, 64), qn(m.width, 64), qn(m.height, 64), H(m.bidi),
                 m.text != 0);
    } else if (op == 8) {
        UINT32 len = (UINT32)wcslen(kTxt[S2.lay_txt]), pos = a % (len + 3);
        float x = -1, y = -1;
        SW_HITMET m;
        memset(&m, 0, sizeof(m));
        HRESULT hr = VCALL(S2.lay, TL_HITPOS, PFN_HitPos)(S2.lay, pos, (BOOL)(b & 1), &x, &y, &m);
        snprintf(v, vn, "hitpos:t%d,p%lu,tr%lu:%08lX:%ld,%ld:p%lu,l%lu,w%ld,b%lu", S2.lay_txt, H(pos), H(b & 1), H(hr), qn(x, 64),
                 qn(y, 64), H(m.pos), H(m.len), qn(m.width, 64), H(m.bidi));
    } else if (op == 9) {
        static const UINT32 kMax[3] = { 0, 1, 16 };
        SW_HITMET m[16];
        UINT32 len = (UINT32)wcslen(kTxt[S2.lay_txt]), pos = a % (len + 2), n = b % (len + 3), cnt = 0xDEAD, mx = kMax[c % 3];
        memset(m, 0, sizeof(m));
        HRESULT hr = VCALL(S2.lay, TL_HITRANGE, PFN_HitRange)(S2.lay, pos, n, (float)(d % 5), 0.0f, mx ? m : NULL, mx, &cnt);
        uint32_t h = 2166136261u;
        for (UINT32 i = 0; SUCCEEDED(hr) && i < cnt && i < mx; i++) {
            long f[5] = { (long)m[i].pos, (long)m[i].len, qn(m[i].left, 64), qn(m[i].width, 64), qn(m[i].height, 64) };
            h = fnv_acc(h, f, sizeof(f));
        }
        snprintf(v, vn, "hitrange:t%d,p%lu,n%lu,max%lu,x%lu:%08lX:c%lu:%08lX", S2.lay_txt, H(pos), H(n), H(mx), H(d % 5), H(hr), H(cnt), H(h));
    } else if (op == 10) {
        static const float kFs[4] = { 24.0f, 8.0f, 0.0f, -2.0f };
        static const float kMw[4] = { 50.0f, 0.0f, -1.0f, 200.0f };
        SW_TRANGE r;
        r.start = a % 8;
        r.len = (a >> 3) % 2 ? 0xFFFFFFFFu : (a >> 4) % 6;
        HRESULT h1 = VCALL(S2.lay, TL_WEIGHT, PFN_RangeInt)(S2.lay, kWeight[b % 4] - ((b & 4) ? 1000 : 0), r);
        HRESULT h2 = VCALL(S2.lay, TL_FSIZE, PFN_RangeF)(S2.lay, kFs[c % 4], r);
        HRESULT h3 = VCALL(S2.lay, TL_UNDERLINE, PFN_RangeInt)(S2.lay, (int)((c >> 2) & 1), r);
        HRESULT h4 = VCALL(S2.lay, TL_SETMAXW, PFN_HrF)(S2.lay, kMw[d % 4]);
        float mw = VCALL(S2.lay, TL_GETMAXW, PFN_GetF)(S2.lay), minw = -1;
        HRESULT h5 = VCALL(S2.lay, TL_MINW, PFN_OutF)(S2.lay, &minw);
        dw_lay_metrics(t, sizeof(t));
        snprintf(v, vn, "fmtrange:t%d,r%lu+%lu:%08lX,%08lX,%08lX,%08lX:mw%ld:%08lX,%ld:%s", S2.lay_txt, H(r.start), H(r.len), H(h1),
                 H(h2), H(h3), H(h4), qn(mw, 1), H(h5), qn(minw, 64), t);
    } else if (op == 11) {
        if (!S2.brt) { snprintf(v, vn, "gdirt:none"); return; }
        static const float kPpd[3] = { 1.0f, 1.5f, 0.0f };
        SW_GRUN run;
        UINT16 idx[3];
        RECT bb = { -1, -1, -1, -1 };
        int k = (int)(a % 3);
        dw_run(&run, idx, k, (b & 1) ? 14.0f : 20.0f);
        HRESULT hp = VCALL(S2.brt, BR_SETPPD, PFN_HrF)(S2.brt, kPpd[(b >> 1) % 3]);
        float ppd = VCALL(S2.brt, BR_GETPPD, PFN_GetF)(S2.brt);
        VCALL(S2.brt, BR_SETPPD, PFN_HrF)(S2.brt, 1.0f);
        SIZE sz = { -1, -1 };
        HRESULT hz = VCALL(S2.brt, BR_RESIZE, PFN_Resize)(S2.brt, (c & 3) == 0 ? 0 : 48, 24);
        VCALL(S2.brt, BR_GETSIZE, PFN_GetSize)(S2.brt, &sz);
        if ((c & 3) == 0) VCALL(S2.brt, BR_RESIZE, PFN_Resize)(S2.brt, 48, 24);
        HDC dc = VCALL(S2.brt, BR_GETDC, PFN_GetDC)(S2.brt);
        DIBSECTION ds;
        memset(&ds, 0, sizeof(ds));
        HGDIOBJ bm = dc ? p_GetCurrentObject(dc, OBJ_BITMAP) : NULL;
        int okb = bm && p_GetObjectW(bm, sizeof(ds), &ds) == (int)sizeof(ds) && ds.dsBm.bmBits && ds.dsBm.bmWidth == 48 &&
                  ds.dsBm.bmHeight == 24 && ds.dsBm.bmBitsPixel == 32;
        if (okb) memset(ds.dsBm.bmBits, 0, (size_t)ds.dsBm.bmWidthBytes * 24);
        HRESULT hr = run.face ? VCALL(S2.brt, BR_DRAWRUN, PFN_DrawRun)(S2.brt, 2.0f, 18.0f, (int)((c >> 2) % 3), &run,
                                                                     (d & 1) ? S2.rp : NULL, RGB(255, 255, 255), &bb)
                              : E_POINTER;
        uint32_t h = 0;
        int lit = 0;
        if (okb) {
            const BYTE *p = (const BYTE *)ds.dsBm.bmBits;
            h = fnv_acc(2166136261u, p, (size_t)ds.dsBm.bmWidthBytes * 24);
            for (int i = 0; i < 48 * 24; i++) lit += (p[i * 4] | p[i * 4 + 1] | p[i * 4 + 2]) != 0;
        }
        snprintf(v, vn, "gdirt:%d,em%d,mm%lu,rp%lu:ppd%08lX,%ld:rs%08lX,%ld,%ld:dib%d:%08lX:bb%ld,%ld,%ld,%ld:lit%d:%08lX", k,
                 (b & 1) ? 14 : 20, H((c >> 2) % 3), H(d & 1), H(hp), qn(ppd, 4), H(hz), (long)sz.cx, (long)sz.cy, okb, H(hr),
                 (long)bb.left, (long)bb.top, (long)bb.right, (long)bb.bottom, lit > 0, H(h));
    } else {
        static const int kMode[6] = { 1 /* ALIASED */, 4 /* NATURAL */, 5 /* NATURAL_SYMMETRIC */, 2 /* GDI_CLASSIC */,
                                      0 /* DEFAULT: invalid here */, 6 /* OUTLINE: invalid here */ };
        static BYTE tex[16384];
        SW_GRUN run;
        UINT16 idx[3];
        void *an = NULL;
        int k = (int)(a % 3), mode = kMode[b % 6], mm = (int)((b >> 3) % 3);
        dw_run(&run, idx, k, (c & 1) ? 16.0f : 11.0f);
        if (!run.face) { snprintf(v, vn, "analysis:%d:noface", k); return; }
        HRESULT hr = VCALL(S2.f, DF_ANALYSIS, PFN_RunAnalysis)(S2.f, &run, 1.0f, (c & 2) ? &kScale2 : NULL, mode, mm,
                                                               (float)(d % 3), 20.0f, &an);
        if (FAILED(hr) || !an) { snprintf(v, vn, "analysis:%d,m%d,mm%d:%08lX", k, mode, mm, H(hr)); return; }
        int tt = (int)((d >> 2) & 1);
        RECT rb = { -1, -1, -1, -1 };
        HRESULT hb = VCALL(an, GA_BOUNDS, PFN_TexBounds)(an, tt, &rb);
        long w = rb.right - rb.left, hgt = rb.bottom - rb.top;
        UINT32 need = SUCCEEDED(hb) && w > 0 && hgt > 0 ? (UINT32)(w * hgt * (tt ? 3 : 1)) : 0;
        UINT32 give = (d & 0x10) && need ? need - 1 : need;
        HRESULT ht = S_FALSE;
        uint32_t h = 0;
        if (need && need <= sizeof(tex)) {
            memset(tex, 0xCD, give);
            ht = VCALL(an, GA_TEXTURE, PFN_AlphaTex)(an, tt, &rb, tex, give);
            if (SUCCEEDED(ht)) h = afnv(tex, give);
        }
        com_rel(an);
        snprintf(v, vn, "analysis:%d,m%d,mm%d,xf%lu,tt%d:0:%08lX:%ld,%ld,%ld,%ld:tex%lu,%08lX:%08lX", k, mode, mm, H((c >> 1) & 1), tt, H(hb),
                 (long)rb.left, (long)rb.top, (long)rb.right, (long)rb.bottom, H(give < need), H(ht), H(h));
    }
}

static void fuzz_dw_render(void)
{
    const uint64_t seed = 0x8702D3E1F0A0B002ULL;
    HMODULE mw = LoadLibraryA("dwrite.dll"), mg = LoadLibraryA("gdi32.dll");
    char stage[48] = "noapi";
    int ok = 0;
    LOAD(mw, DWriteCreateFactory);
    LOAD(mg, GetCurrentObject);
    LOAD(mg, GetObjectW);
    memset(&S2, 0, sizeof(S2));
    if (p_DWriteCreateFactory && p_GetCurrentObject && p_GetObjectW) {
        HRESULT hr = p_DWriteCreateFactory(0 /* SHARED */, &SW_IID_DWFactory, &S2.f);
        int st = 1;
        if (SUCCEEDED(hr)) { st++; hr = VCALL(S2.f, DF_SYSCOLL, PFN_SysColl)(S2.f, &S2.coll, FALSE); }
        if (SUCCEEDED(hr)) {
            st++;
            for (int i = 0; i < 3; i++) S2.face[i] = dw_face(kFam[i], 400, 0, NULL, 0);
            hr = VCALL(S2.f, DF_FORMAT, PFN_TextFormat)(S2.f, L"Arial", NULL, 400, 0, 5, 16.0f, L"en-us", &S2.fmt);
        }
        if (SUCCEEDED(hr)) {
            st++;
            hr = VCALL(S2.f, DF_LAYOUT, PFN_TextLayout)(S2.f, kTxt[0], (UINT32)wcslen(kTxt[0]), S2.fmt, 100.0f, 100.0f, &S2.lay);
        }
        if (SUCCEEDED(hr)) {
            /* optional: GDI interop target and custom rendering params */
            if (SUCCEEDED(VCALL(S2.f, DF_GDI, PFN_OutPtr)(S2.f, &S2.gdi)))
                VCALL(S2.gdi, GI_BMPRT, PFN_BmpRT)(S2.gdi, NULL, 48, 24, &S2.brt);
            VCALL(S2.f, DF_CUSTOMRP, PFN_CustomRp)(S2.f, 1.8f, 0.5f, 0.0f, 0 /* FLAT */, 1 /* ALIASED */, &S2.rp);
        }
        ok = SUCCEEDED(hr) && S2.fmt;
        snprintf(stage, sizeof(stage), "nodw:%d:%08lX", st, H(hr));
    }

    run_domain("dw_render", seed, 13, ok, stage, dw_step);
    com_clear(&S2.lay);
    com_clear(&S2.fmt);
    com_clear(&S2.rp);
    com_clear(&S2.brt);
    com_clear(&S2.gdi);
    for (int i = 0; i < 3; i++) com_clear(&S2.face[i]);
    com_clear(&S2.coll);
    com_clear(&S2.f);
}

/* =========================================================================
 * DOMAIN 3: WIC codecs, converters, transforms and palettes over in-memory streams (200 steps)
 * ========================================================================= */
static const GUID SW_CONT_BMP = { 0x0af1d87e, 0xfcfe, 0x4188, { 0xbd, 0xeb, 0xa7, 0x90, 0x64, 0x71, 0xcb, 0xe3 } };
static const GUID SW_CONT_PNG = { 0x1b7cfaf4, 0x713f, 0x473c, { 0xbb, 0xcd, 0x61, 0x37, 0x42, 0x5f, 0xae, 0xaf } };
static const GUID SW_CONT_ICO = { 0xa3a860c4, 0x338f, 0x4c17, { 0x91, 0x9a, 0xfb, 0xa4, 0xb5, 0x62, 0x8f, 0x21 } };
static const GUID SW_CONT_TIFF = { 0x163bcc30, 0xe2e9, 0x4f0b, { 0x96, 0x1d, 0xa3, 0xe9, 0xfd, 0xb7, 0x88, 0xa3 } };
static const GUID SW_CONT_GIF = { 0x1f8a5601, 0x7d4d, 0x4cbd, { 0x9c, 0x82, 0x1b, 0xc8, 0xd4, 0xee, 0xb9, 0xa5 } };
static const GUID SW_FMT_RGBA = { 0xf5c7ad2d, 0x6a8d, 0x43dd, { 0xa7, 0xa8, 0xa2, 0x99, 0x35, 0x26, 0x1a, 0xe9 } };

typedef HRESULT (STDMETHODCALLTYPE *PFN_DecStream)(void *, void *, const GUID *, int, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MkEnc)(void *, const GUID *, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_FromMem)(void *, UINT, UINT, const GUID *, UINT, UINT, BYTE *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WSize)(void *, UINT *, UINT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutGuid)(void *, GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_HrPtr)(void *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CopyPx)(void *, const SW_WICRECT *, UINT, UINT, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_EncInit)(void *, void *, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_NewFrame)(void *, void **, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetSize)(void *, UINT, UINT);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetRes)(void *, double, double);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WritePx)(void *, UINT, UINT, UINT, BYTE *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WriteSrc)(void *, void *, SW_WICRECT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_ConvInit)(void *, void *, const GUID *, int, void *, double, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_CanConv)(void *, const GUID *, const GUID *, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_ScaleInit)(void *, void *, UINT, UINT, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_ClipInit)(void *, void *, const SW_WICRECT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PtrInt)(void *, void *, int);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PalPre)(void *, int, BOOL);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PalCustom)(void *, UINT32 *, UINT);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PalBmp)(void *, void *, UINT, BOOL);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutInt)(void *, int *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_PalColors)(void *, UINT, UINT32 *, UINT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutBool)(void *, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmIo)(void *, void *, ULONG, ULONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_StmSeek)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);

/* IWICImagingFactory 4..20, IWICBitmapSource 3..7, IWICBitmap 8/9, IWICBitmapEncoder 3..11, IWICBitmapFrameEncode 3..12,
 * IWICBitmapDecoder 5..13, IWICFormatConverter 8/9, Scaler/Clipper/FlipRotator Initialize 8, IWICPalette 3..12,
 * IStream Read 3 / Write 4 / Seek 5. */
enum { WF_DECSTREAM = 4, WF_ENCODER = 8, WF_PALETTE = 9, WF_CONVERTER = 10, WF_SCALER = 11, WF_CLIPPER = 12, WF_FLIPROT = 13,
       WF_FROMMEM = 20, BS_SIZE = 3, BS_FORMAT = 4, BS_COPYPAL = 6, BS_COPYPX = 7, WB_SETPAL = 9, WL_SIZE = 3,
       EN_INIT = 3, EN_CONT = 4, EN_SETPAL = 7, EN_NEWFRAME = 10, EN_COMMIT = 11,
       FE_INIT = 3, FE_SIZE = 4, FE_RES = 5, FE_FORMAT = 6, FE_SETPAL = 8, FE_WRITEPX = 10, FE_WRITESRC = 11, FE_COMMIT = 12,
       DE_CONT = 5, DE_COPYPAL = 7, DE_FRAMES = 12, DE_FRAME = 13, CV_INIT = 8, CV_CAN = 9, XF_INIT = 8,
       PL_PRE = 3, PL_CUSTOM = 4, PL_BMP = 5, PL_TYPE = 7, PL_COUNT = 8, PL_COLORS = 9, PL_BW = 10, PL_GRAY = 11, PL_ALPHA = 12,
       ST_READ = 3, ST_WRITE = 4, ST_SEEK = 5 };

static HRESULT (WINAPI *p_CreateStreamOnHGlobal)(HGLOBAL, BOOL, void **);

static struct {
    void *wic, *src, *pal;
    BYTE px[8 * 6 * 4];
    BYTE enc[2][8192];
    ULONG enc_n[2];
    int enc_cont[2];
    BYTE buf[65536];
} S3;

/* last byte of the {6fddc324-...} pixel formats, or 0xFF for 32bppRGBA */
static const BYTE kFmtByte[10] = { 0x0f, 0x10, 0x0d, 0x0c, 0x08, 0x04, 0xFF, 0x05, 0x0e, 0x0b };

static GUID fmt_guid(int k) { return kFmtByte[k] == 0xFF ? SW_FMT_RGBA : wic_fmt(kFmtByte[k]); }

/* short name of a pixel format and its bits per pixel (0: unknown) */
static void fmt_name(const GUID *g, char *o, size_t on, UINT *bpp)
{
    static const BYTE kBpp[0x17] = { 0, 1, 2, 4, 8, 1, 2, 4, 8, 16, 16, 16, 24, 24, 32, 32, 32, 32, 0, 0, 0, 48, 64 };
    GUID base = wic_fmt(g->Data4[7]);
    *bpp = 0;
    if (!memcmp(g, &SW_FMT_RGBA, sizeof(GUID))) { snprintf(o, on, "RGBA"); *bpp = 32; }
    else if (!memcmp(g, &base, sizeof(GUID))) { snprintf(o, on, "f%02X", g->Data4[7]); *bpp = g->Data4[7] < 0x17 ? kBpp[g->Data4[7]] : 0; }
    else snprintf(o, on, "o%08lX", H(g->Data1));
}

static const char *cont_name(const GUID *g)
{
    return !memcmp(g, &SW_CONT_BMP, sizeof(GUID)) ? "bmp" : !memcmp(g, &SW_CONT_PNG, sizeof(GUID)) ? "png" :
           !memcmp(g, &SW_CONT_ICO, sizeof(GUID)) ? "ico" : !memcmp(g, &SW_CONT_TIFF, sizeof(GUID)) ? "tiff" :
           !memcmp(g, &SW_CONT_GIF, sizeof(GUID)) ? "gif" : "other";
}

/* "<w>x<h>,<fmt>:<copy hr>,<hash>" of a bitmap source; full rect, tightly packed DWORD-aligned rows. */
static void src_desc(void *s, char *o, size_t on)
{
    UINT w = 0, h = 0, bpp = 0;
    GUID f;
    char fn[16];
    memset(&f, 0, sizeof(f));
    HRESULT h1 = VCALL(s, BS_SIZE, PFN_WSize)(s, &w, &h);
    HRESULT h2 = VCALL(s, BS_FORMAT, PFN_OutGuid)(s, &f);
    fmt_name(&f, fn, sizeof(fn), &bpp);
    if (FAILED(h1) || FAILED(h2) || !bpp || w > 64 || h > 64) { snprintf(o, on, "%08lX,%08lX,%ux%u,%s", H(h1), H(h2), w, h, fn); return; }
    UINT stride = ((w * bpp + 31) / 32) * 4;
    memset(S3.buf, 0xCD, stride * h);
    HRESULT hc = VCALL(s, BS_COPYPX, PFN_CopyPx)(s, NULL, stride, stride * h, S3.buf);
    snprintf(o, on, "%ux%u,%s:%08lX,%08lX", w, h, fn, H(hc), SUCCEEDED(hc) ? H(afnv(S3.buf, stride * h)) : 0UL);
}

static void *mem_stream(const BYTE *p, ULONG n)
{
    void *st = NULL;
    ULONG done = 0;
    LARGE_INTEGER z;
    if (FAILED(p_CreateStreamOnHGlobal(NULL, TRUE, &st))) return NULL;
    if (n) VCALL(st, ST_WRITE, PFN_StmIo)(st, (void *)p, n, &done);
    z.QuadPart = 0;
    VCALL(st, ST_SEEK, PFN_StmSeek)(st, z, STREAM_SEEK_SET, NULL);
    return st;
}

static void *wic_make(int slot)
{
    void *o = NULL;
    VCALL(S3.wic, slot, PFN_OutPtr)(S3.wic, &o);
    return o;
}

static void wic_encode(uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    static const GUID *const kCont[5] = { &SW_CONT_BMP, &SW_CONT_PNG, &SW_CONT_TIFF, &SW_CONT_GIF, &SW_CONT_ICO };
    int ck = (int)(a % 5), slot = (int)((a >> 3) & 1), fk = (int)(b % 6);
    void *enc = NULL, *fr = NULL, *bag = NULL, *st = NULL;
    HRESULT he = VCALL(S3.wic, WF_ENCODER, PFN_MkEnc)(S3.wic, kCont[ck], NULL, &enc);
    if (FAILED(he)) { snprintf(v, vn, "encode:%s:%08lX", cont_name(kCont[ck]), H(he)); return; }
    st = mem_stream(NULL, 0);
    HRESULT hi = VCALL(enc, EN_INIT, PFN_EncInit)(enc, st, 2 /* NoCache */);
    HRESULT hn = VCALL(enc, EN_NEWFRAME, PFN_NewFrame)(enc, &fr, (c & 1) ? NULL : &bag);
    HRESULT hfi = E_FAIL, hs = E_FAIL, hf = E_FAIL, hw = E_FAIL, hc = E_FAIL, hp = S_FALSE;
    GUID want = fmt_guid(fk), got = want;
    char gn[16];
    UINT bpp = 0;
    if (SUCCEEDED(hn)) {
        hfi = VCALL(fr, FE_INIT, PFN_HrPtr)(fr, bag);
        hs = VCALL(fr, FE_SIZE, PFN_SetSize)(fr, 8, 6);
        VCALL(fr, FE_RES, PFN_SetRes)(fr, 96.0, 96.0);
        hf = VCALL(fr, FE_FORMAT, PFN_OutGuid)(fr, &got);
        fmt_name(&got, gn, sizeof(gn), &bpp);
        if (bpp && bpp <= 8 && S3.pal && (c & 2)) hp = VCALL(fr, FE_SETPAL, PFN_HrPtr)(fr, S3.pal);
        if (!memcmp(&got, &want, sizeof(GUID)) && fk == 0 && (c & 4)) hw = VCALL(fr, FE_WRITEPX, PFN_WritePx)(fr, 6, 32, sizeof(S3.px), S3.px);
        else hw = VCALL(fr, FE_WRITESRC, PFN_WriteSrc)(fr, S3.src, NULL);
        hc = VCALL(fr, FE_COMMIT, PFN_Hr)(fr);
    } else {
        fmt_name(&got, gn, sizeof(gn), &bpp);
    }
    HRESULT hec = VCALL(enc, EN_COMMIT, PFN_Hr)(enc);
    ULARGE_INTEGER pos;
    LARGE_INTEGER z;
    ULONG got_n = 0;
    z.QuadPart = 0;
    pos.QuadPart = 0;
    VCALL(st, ST_SEEK, PFN_StmSeek)(st, z, STREAM_SEEK_END, &pos);
    if (SUCCEEDED(hec) && pos.QuadPart > 0 && pos.QuadPart <= sizeof(S3.enc[0])) {
        VCALL(st, ST_SEEK, PFN_StmSeek)(st, z, STREAM_SEEK_SET, NULL);
        VCALL(st, ST_READ, PFN_StmIo)(st, S3.enc[slot], (ULONG)pos.QuadPart, &got_n);
        S3.enc_n[slot] = got_n;
        S3.enc_cont[slot] = ck;
    }
    com_rel(bag);
    com_rel(fr);
    com_rel(enc);
    com_rel(st);
    /* only BMP sizes are logged exactly: compressed sizes depend on the codec build */
    snprintf(v, vn, "encode:%s,s%d,want%d,bag%d:%08lX,%08lX,%08lX,%08lX,%08lX:got%s:pal%08lX:w%08lX,c%08lX,ec%08lX:n%lu", cont_name(kCont[ck]),
             slot, fk, !(c & 1), H(hi), H(hn), H(hfi), H(hs), H(hf), gn, H(hp), H(hw), H(hc), H(hec),
             ck == 0 ? H(pos.QuadPart) : H(pos.QuadPart > 0));
}

static void wic_decode(const BYTE *p, ULONG n, uint32_t b, char *v, size_t vn, const char *tag)
{
    void *st = mem_stream(p, n), *dec = NULL, *fr = NULL;
    if (!st) { snprintf(v, vn, "%s:nostream", tag); return; }
    HRESULT hd = VCALL(S3.wic, WF_DECSTREAM, PFN_DecStream)(S3.wic, st, NULL, (int)(b & 1), &dec);
    if (FAILED(hd)) { snprintf(v, vn, "%s:n%lu:%08lX", tag, H(n), H(hd)); com_rel(st); return; }
    GUID cf;
    UINT nf = 0xDEAD;
    char d[96];
    memset(&cf, 0, sizeof(cf));
    HRESULT hc = VCALL(dec, DE_CONT, PFN_OutGuid)(dec, &cf);
    HRESULT hn = VCALL(dec, DE_FRAMES, PFN_OutU32)(dec, &nf);
    UINT idx = (b & 6) == 6 ? nf : 0;
    HRESULT hf = VCALL(dec, DE_FRAME, PFN_IdxPtr)(dec, idx, &fr);
    if (SUCCEEDED(hf) && fr) src_desc(fr, d, sizeof(d));
    else snprintf(d, sizeof(d), "-");
    com_rel(fr);
    com_rel(dec);
    com_rel(st);
    snprintf(v, vn, "%s:n%lu:0:%08lX,%s:%08lX,%lu:f%lu:%08lX:%s", tag, H(n), H(hc), cont_name(&cf), H(hn), H(nf), H(idx), H(hf), d);
}

/* A 4x4 32bpp icon (ICONDIR + entry + BITMAPINFOHEADER + XOR + AND), with header variants. */
static ULONG ico_build(BYTE *p, uint32_t k)
{
    ULONG n = 6 + 16 + 40 + 64 + 16;
    memset(p, 0, n);
    p[2] = (BYTE)(k % 4 == 1 ? 2 : k % 4 == 2 ? 3 : 1); /* type: icon, cursor, invalid */
    p[4] = (BYTE)(k % 4 == 3 ? 0 : 1);                   /* count */
    BYTE *e = p + 6;
    e[0] = 4; e[1] = 4; e[4] = 1; e[6] = 32;
    ULONG sz = 40 + 64 + 16, off = 22;
    memcpy(e + 8, &sz, 4);
    memcpy(e + 12, &off, 4);
    BYTE *bi = p + 22;
    LONG w = 4, h = 8;
    bi[0] = 40;
    memcpy(bi + 4, &w, 4);
    memcpy(bi + 8, &h, 4);
    bi[12] = 1;
    bi[14] = 32;
    for (int i = 0; i < 16; i++) {
        BYTE *q = p + 62 + i * 4;
        q[0] = (BYTE)(i * 16); q[1] = (BYTE)(255 - i * 16); q[2] = (BYTE)(i * 7); q[3] = (BYTE)((i & 1) ? 255 : 128);
    }
    p[126] = 0x50; /* AND mask row 0 */
    if ((k >> 2) % 3 == 1) return n - 20; /* truncated image data */
    if ((k >> 2) % 3 == 2) { ULONG bad = 4000; memcpy(e + 12, &bad, 4); } /* offset past the end */
    return n;
}

static void wic_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s[120];
    if (op == 0) {
        wic_encode(a, b, c, v, vn);
    } else if (op == 1) {
        int slot = (int)(a & 1);
        static BYTE tmp[8192];
        ULONG n = S3.enc_n[slot];
        if (!n) { snprintf(v, vn, "decode:%d:empty", slot); return; }
        memcpy(tmp, S3.enc[slot], n);
        if ((c & 3) == 0) tmp[d % n] ^= (BYTE)(1u << (d >> 13 & 7)); /* one flipped bit */
        if ((c & 3) == 1) n = n / 2; /* truncated */
        char tag[24];
        snprintf(tag, sizeof(tag), "decode%d,%d", slot, (int)(c & 3));
        wic_decode(tmp, n, b, v, vn, tag);
    } else if (op == 2) {
        static BYTE ico[160];
        ULONG n = ico_build(ico, a);
        char tag[24];
        snprintf(tag, sizeof(tag), "ico%lu,%lu", H(a % 4), H((a >> 2) % 3));
        wic_decode(ico, n, b, v, vn, tag);
    } else if (op == 3) {
        static const int kDither[3] = { 0, 1 /* Ordered4x4 */, 8 /* ErrorDiffusion */ };
        static const int kPt[3] = { 0 /* Custom */, 9 /* FixedHalftone256 */, 1 /* MedianCut */ };
        int dk = (int)(b % 10);
        GUID dst = fmt_guid(dk), srcf = fmt_guid(0);
        void *cv = wic_make(WF_CONVERTER);
        if (!cv) { snprintf(v, vn, "convert:nocv"); return; }
        BOOL can = 2;
        HRESULT hk = VCALL(cv, CV_CAN, PFN_CanConv)(cv, &srcf, &dst, &can);
        int dith = kDither[c % 3], pt = kPt[(c >> 2) % 3];
        void *pal = (c & 0x20) ? S3.pal : NULL;
        HRESULT hi = VCALL(cv, CV_INIT, PFN_ConvInit)(cv, S3.src, &dst, dith, pal, (d & 1) ? 50.0 : 0.0, pt);
        HRESULT h2 = (d & 2) ? VCALL(cv, CV_INIT, PFN_ConvInit)(cv, S3.src, &dst, 0, NULL, 0.0, 0) : S_FALSE;
        if (SUCCEEDED(hi)) src_desc(cv, s, sizeof(s));
        else snprintf(s, sizeof(s), "-");
        com_rel(cv);
        snprintf(v, vn, "convert:%d,di%d,pt%d,pal%d,th%lu:can%08lX,%d:%08lX,%08lX:%s", dk, dith, pt, pal != NULL, H(d & 1), H(hk),
                 can == 2 ? -1 : can != 0, H(hi), H(h2), s);
    } else if (op == 4) {
        static const int kXo[8] = { 0, 1, 2, 3, 8, 16, 9, 5 };
        void *fl = wic_make(WF_FLIPROT);
        if (!fl) { snprintf(v, vn, "flip:none"); return; }
        int k = kXo[a % 8];
        HRESULT hi = VCALL(fl, XF_INIT, PFN_PtrInt)(fl, (b & 7) ? S3.src : NULL, k);
        if (SUCCEEDED(hi)) src_desc(fl, s, sizeof(s));
        else snprintf(s, sizeof(s), "-");
        com_rel(fl);
        snprintf(v, vn, "flip:%d,src%d:%08lX:%s", k, (b & 7) != 0, H(hi), s);
    } else if (op == 5) {
        static const SW_WICRECT kRc[6] = { { 0, 0, 8, 6 }, { 1, 1, 3, 2 }, { 6, 4, 4, 4 }, { -1, 0, 2, 2 }, { 0, 0, 0, 0 }, { 7, 5, 1, 1 } };
        void *cl = wic_make(WF_CLIPPER);
        if (!cl) { snprintf(v, vn, "clip:none"); return; }
        int k = (int)(a % 6);
        HRESULT hi = VCALL(cl, XF_INIT, PFN_ClipInit)(cl, S3.src, (b & 7) ? &kRc[k] : NULL);
        if (SUCCEEDED(hi)) src_desc(cl, s, sizeof(s));
        else snprintf(s, sizeof(s), "-");
        com_rel(cl);
        snprintf(v, vn, "clip:%d,r%d:%08lX:%s", k, (b & 7) != 0, H(hi), s);
    } else if (op == 6) {
        void *sc = wic_make(WF_SCALER);
        if (!sc) { snprintf(v, vn, "scale:none"); return; }
        UINT w = a % 17, h = b % 13;
        int mode = (int)(c % 6); /* 5: invalid */
        HRESULT hi = VCALL(sc, XF_INIT, PFN_ScaleInit)(sc, S3.src, w, h, mode);
        if (SUCCEEDED(hi)) src_desc(sc, s, sizeof(s));
        else snprintf(s, sizeof(s), "-");
        com_rel(sc);
        snprintf(v, vn, "scale:%ux%u,m%d:%08lX:%s", w, h, mode, H(hi), s);
    } else if (op == 7) {
        static const SW_WICRECT kRc[7] = { { 0, 0, 8, 6 }, { 2, 1, 3, 3 }, { 7, 5, 2, 2 }, { -1, 0, 1, 1 }, { 0, 0, 0, 1 },
                                           { 0, 5, 8, 1 }, { 8, 0, 1, 1 } };
        int k = (int)(a % 8);
        const SW_WICRECT *rc = k < 7 ? &kRc[k] : NULL;
        UINT w = rc ? (UINT)(rc->Width > 0 ? rc->Width : 1) : 8, h = rc ? (UINT)(rc->Height > 0 ? rc->Height : 1) : 6;
        UINT stride = w * 4;
        int sk = (int)(b % 4);
        if (sk == 1) stride -= 1;
        else if (sk == 2) stride += 12;
        UINT size = stride * h;
        int zk = (int)(c % 4);
        if (zk == 1) size -= 1;
        else if (zk == 2) size = 0;
        memset(S3.buf, 0xCD, 4096);
        HRESULT hr = VCALL(S3.src, BS_COPYPX, PFN_CopyPx)(S3.src, rc, stride, size, zk == 3 ? NULL : S3.buf);
        snprintf(v, vn, "copypix:%d,st%d,sz%d:%08lX:%08lX", k, sk, zk, H(hr), SUCCEEDED(hr) ? H(afnv(S3.buf, stride * h + 16)) : 0UL);
    } else if (op == 8) {
        static const int kPt[6] = { 2, 3, 9, 10, 12, 0 };
        void *pal = wic_make(WF_PALETTE);
        if (!pal) { snprintf(v, vn, "palette:none"); return; }
        int how = (int)(a % 3), pt = kPt[b % 6];
        HRESULT hi;
        if (how == 0) {
            hi = VCALL(pal, PL_PRE, PFN_PalPre)(pal, pt, (BOOL)(c & 1));
        } else if (how == 1) {
            UINT32 cols[4] = { 0xFF000000u, 0xFFFFFFFFu, 0x80FF0000u, 0xFF00FF00u };
            hi = VCALL(pal, PL_CUSTOM, PFN_PalCustom)(pal, (c & 8) ? NULL : cols, (UINT)(c % 5));
        } else {
            hi = VCALL(pal, PL_BMP, PFN_PalBmp)(pal, S3.src, (UINT)(c % 18), (BOOL)((c >> 5) & 1));
        }
        int type = -1;
        UINT n = 0xDEAD, got = 0xDEAD;
        BOOL bw = 2, gr = 2, al = 2;
        static UINT32 cols[256];
        memset(cols, 0, sizeof(cols));
        HRESULT ht = VCALL(pal, PL_TYPE, PFN_OutInt)(pal, &type);
        HRESULT hn = VCALL(pal, PL_COUNT, PFN_OutU32)(pal, &n);
        HRESULT hc = VCALL(pal, PL_COLORS, PFN_PalColors)(pal, (d & 1) ? 2 : 256, cols, &got);
        VCALL(pal, PL_BW, PFN_OutBool)(pal, &bw);
        VCALL(pal, PL_GRAY, PFN_OutBool)(pal, &gr);
        VCALL(pal, PL_ALPHA, PFN_OutBool)(pal, &al);
        snprintf(v, vn, "palette:%d,pt%d,c%lu:%08lX:t%08lX,%d:n%08lX,%lu:g%08lX,%lu,%08lX:bw%d,gr%d,al%d", how, pt, H(c % 18), H(hi), H(ht),
                 type, H(hn), H(n), H(hc), H(got), H(afnv(cols, sizeof(cols))), bw, gr, al);
        if (SUCCEEDED(hi) && SUCCEEDED(hn) && n > 0) { com_rel(S3.pal); S3.pal = pal; }
        else com_rel(pal);
    } else if (op == 9) {
        static const SW_WICRECT kRc[4] = { { 0, 0, 8, 6 }, { 2, 2, 2, 2 }, { 6, 0, 4, 1 }, { 0, 0, 0, 0 } };
        void *l1 = NULL, *l2 = NULL;
        int k = (int)(a % 4);
        DWORD f1 = (b & 1) ? 2 /* WRITE */ : 1 /* READ */, f2 = (b & 2) ? 2 : 1;
        HRESULT h1 = VCALL(S3.src, WB_LOCK, PFN_WicLock)(S3.src, &kRc[k], (c & 7) == 0 ? 0 : f1, &l1);
        HRESULT h2 = VCALL(S3.src, WB_LOCK, PFN_WicLock)(S3.src, &kRc[0], f2, &l2);
        UINT st = 0xDEAD, w = 0, h = 0, sz = 0;
        BYTE *p = NULL;
        if (l1) {
            VCALL(l1, WL_STRIDE, PFN_OutU32)(l1, &st);
            VCALL(l1, WL_SIZE, PFN_WSize)(l1, &w, &h);
            VCALL(l1, WL_DATA, PFN_LockData)(l1, &sz, &p);
        }
        com_rel(l2);
        com_rel(l1);
        snprintf(v, vn, "lock:%d,f%lu,%lu,z%d:%08lX,%08lX:st%lu,%ux%u,sz%u,p%d", k, H(f1), H(f2), (c & 7) == 0, H(h1), H(h2), H(st), w,
                 h, sz, p != NULL);
    } else if (op == 10) {
        GUID f = wic_fmt((a & 1) ? 0x04 : 0x0f);
        void *bm = NULL, *pal2 = wic_make(WF_PALETTE);
        HRESULT hb = VCALL(S3.wic, WF_BITMAP, PFN_WicBitmap)(S3.wic, 4, 4, &f, 1, &bm);
        HRESULT hs = S_FALSE, hc = S_FALSE, h0 = S_FALSE;
        UINT n = 0xDEAD;
        if (bm && pal2) {
            h0 = VCALL(bm, BS_COPYPAL, PFN_HrPtr)(bm, pal2); /* before any palette is set */
            if (S3.pal && (b & 3)) hs = VCALL(bm, WB_SETPAL, PFN_HrPtr)(bm, S3.pal);
            hc = VCALL(bm, BS_COPYPAL, PFN_HrPtr)(bm, pal2);
            VCALL(pal2, PL_COUNT, PFN_OutU32)(pal2, &n);
        }
        com_rel(pal2);
        com_rel(bm);
        snprintf(v, vn, "bmppal:%s:%08lX:c0%08lX:set%08lX:c%08lX,n%lu", (a & 1) ? "i8" : "bgra", H(hb), H(h0), H(hs), H(hc),
                 SUCCEEDED(hc) ? H(n) : 0UL);
    } else if (op == 11) {
        void *sc = wic_make(WF_SCALER), *fl = wic_make(WF_FLIPROT), *cv = wic_make(WF_CONVERTER);
        HRESULT h1 = E_FAIL, h2 = E_FAIL, h3 = E_FAIL;
        if (sc && fl && cv) {
            h1 = VCALL(sc, XF_INIT, PFN_ScaleInit)(sc, S3.src, 4 + a % 5, 3 + b % 4, 0 /* NearestNeighbor */);
            h2 = VCALL(fl, XF_INIT, PFN_PtrInt)(fl, sc, (int)(c % 4));
            GUID dst = fmt_guid((int)(d % 5));
            h3 = VCALL(cv, CV_INIT, PFN_ConvInit)(cv, fl, &dst, 0, NULL, 0.0, 0);
        }
        if (SUCCEEDED(h3)) src_desc(cv, s, sizeof(s));
        else snprintf(s, sizeof(s), "-");
        com_rel(cv);
        com_rel(fl);
        com_rel(sc);
        snprintf(v, vn, "chain:%lu,%lu,r%lu,f%lu:%08lX,%08lX,%08lX:%s", H(4 + a % 5), H(3 + b % 4), H(c % 4), H(d % 5), H(h1), H(h2), H(h3), s);
    } else if (op == 12) {
        static const BYTE kPng[8] = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A };
        static const BYTE kBmp[14] = { 'B', 'M', 0x40, 0, 0, 0, 0, 0, 0, 0, 0x36, 0, 0, 0 };
        static const BYTE kGif[6] = { 'G', 'I', 'F', '8', '9', 'a' };
        BYTE junk[16];
        int k = (int)(a % 5);
        for (int i = 0; i < 16; i++) junk[i] = (BYTE)(b * 31 + (uint32_t)i * 97);
        const BYTE *p = k == 0 ? NULL : k == 1 ? junk : k == 2 ? kPng : k == 3 ? kBmp : kGif;
        ULONG n = k == 0 ? 0 : k == 1 ? 16 : k == 2 ? 8 : k == 3 ? 14 : 6;
        char tag[16];
        snprintf(tag, sizeof(tag), "bad%d", k);
        wic_decode(p, n, c, v, vn, tag);
    } else {
        int k = (int)(a % 5);
        void *enc = NULL, *fr = NULL, *st = mem_stream(NULL, 0);
        HRESULT h1 = S_FALSE, h2 = S_FALSE, h3 = S_FALSE, h4 = S_FALSE;
        HRESULT he = VCALL(S3.wic, WF_ENCODER, PFN_MkEnc)(S3.wic, (b & 1) ? &SW_CONT_PNG : &SW_CONT_BMP, NULL, &enc);
        if (SUCCEEDED(he) && st) {
            if (k == 0) {
                h1 = VCALL(enc, EN_NEWFRAME, PFN_NewFrame)(enc, &fr, NULL); /* before Initialize */
                h2 = VCALL(enc, EN_COMMIT, PFN_Hr)(enc);
            } else {
                h1 = VCALL(enc, EN_INIT, PFN_EncInit)(enc, st, 2);
                if (k == 1) {
                    h2 = VCALL(enc, EN_INIT, PFN_EncInit)(enc, st, 2);
                    h3 = VCALL(enc, EN_COMMIT, PFN_Hr)(enc); /* no frame */
                } else {
                    h2 = VCALL(enc, EN_NEWFRAME, PFN_NewFrame)(enc, &fr, NULL);
                    if (fr) {
                        VCALL(fr, FE_INIT, PFN_HrPtr)(fr, NULL);
                        if (k == 2) {
                            h3 = VCALL(fr, FE_WRITEPX, PFN_WritePx)(fr, 1, 32, 32, S3.px); /* before SetSize */
                            h4 = VCALL(fr, FE_COMMIT, PFN_Hr)(fr);
                        } else if (k == 3) {
                            h3 = VCALL(fr, FE_SIZE, PFN_SetSize)(fr, (c & 1) ? 0 : 8, (c & 2) ? 0 : 6);
                            h4 = VCALL(enc, EN_COMMIT, PFN_Hr)(enc); /* frame not committed */
                        } else {
                            GUID f = wic_fmt(0x0f);
                            VCALL(fr, FE_SIZE, PFN_SetSize)(fr, 8, 6);
                            VCALL(fr, FE_FORMAT, PFN_OutGuid)(fr, &f);
                            h3 = VCALL(fr, FE_WRITEPX, PFN_WritePx)(fr, 6, (c & 1) ? 16 : 32, 192, S3.px); /* short stride */
                            h4 = VCALL(fr, FE_WRITEPX, PFN_WritePx)(fr, 1, 32, 32, S3.px); /* one row past the height */
                        }
                    }
                }
            }
        }
        com_rel(fr);
        com_rel(enc);
        com_rel(st);
        snprintf(v, vn, "encerr:%d,%s:%08lX:%08lX,%08lX,%08lX,%08lX", k, (b & 1) ? "png" : "bmp", H(he), H(h1), H(h2), H(h3), H(h4));
    }
}

static void fuzz_wic_codec(void)
{
    const uint64_t seed = 0x8703C0DEC0DE0003ULL;
    HMODULE mo = LoadLibraryA("ole32.dll");
    char stage[48] = "noapi";
    int ok = 0;
    LOAD(mo, CoCreateInstance);
    LOAD(mo, CreateStreamOnHGlobal);
    memset(&S3, 0, sizeof(S3));
    for (int y = 0; y < 6; y++)
        for (int x = 0; x < 8; x++) {
            BYTE *p = S3.px + (y * 8 + x) * 4;
            p[0] = (BYTE)(x * 36);
            p[1] = (BYTE)(y * 51);
            p[2] = (BYTE)((x + y) & 1 ? 200 : 40);
            p[3] = (BYTE)(x < 6 ? 255 : 128);
        }
    if (p_CoCreateInstance && p_CreateStreamOnHGlobal) {
        GUID f = wic_fmt(0x0f);
        HRESULT hr = p_CoCreateInstance(&SW_CLSID_WICFactory, NULL, 1, &SW_IID_WICFactory, &S3.wic);
        if (SUCCEEDED(hr)) hr = VCALL(S3.wic, WF_FROMMEM, PFN_FromMem)(S3.wic, 8, 6, &f, 32, sizeof(S3.px), S3.px, &S3.src);
        ok = SUCCEEDED(hr) && S3.src;
        snprintf(stage, sizeof(stage), "nowic:%08lX", H(hr));
    }

    run_domain("wic_codec", seed, 14, ok, stage, wic_step);
    com_clear(&S3.pal);
    com_clear(&S3.src);
    com_clear(&S3.wic);
}

/* =========================================================================
 * DOMAIN 4: Media Foundation core objects: attributes, media types, buffers, samples, collections, descriptors,
 *           topologies, async results and event queues (200 steps)
 * ========================================================================= */
#define SW_MFTYPE(n) { (n), 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } }
static const GUID SW_MT_MAJOR = { 0x48eba18e, 0xf8c9, 0x4687, { 0xbf, 0x11, 0x0a, 0x74, 0xc9, 0xf9, 0x6a, 0x8f } };
static const GUID SW_MT_SUBTYPE = { 0xf7e34c9a, 0x42e8, 0x4714, { 0xb7, 0x4b, 0xcb, 0x29, 0xd7, 0x2c, 0x35, 0xe5 } };
static const GUID SW_MT_CHANNELS = { 0x37e48bf5, 0x645e, 0x4c5b, { 0x89, 0xde, 0xad, 0xa9, 0xe2, 0x9b, 0x69, 0x6a } };
static const GUID SW_MT_RATE = { 0x5faeeae7, 0x0290, 0x4c31, { 0x9e, 0x8a, 0xc5, 0x34, 0xf6, 0x8d, 0x9d, 0xba } };
static const GUID SW_MT_AVGBYTES = { 0x1aab75c8, 0xcfef, 0x451c, { 0xab, 0x95, 0xac, 0x03, 0x4b, 0x8e, 0x17, 0x31 } };
static const GUID SW_MT_ALIGN = { 0x322de230, 0x9eeb, 0x43bd, { 0xab, 0x7a, 0xff, 0x41, 0x22, 0x51, 0x54, 0x1d } };
static const GUID SW_MT_BITS = { 0xf2deb57f, 0x40fa, 0x4764, { 0xaa, 0x33, 0xed, 0x4f, 0x2d, 0x1f, 0xf6, 0x69 } };
static const GUID SW_MT_FRAMESIZE = { 0x1652c33d, 0xd6b2, 0x4012, { 0xb8, 0x34, 0x72, 0x03, 0x08, 0x49, 0xa3, 0x7d } };
static const GUID SW_MT_INDEP = { 0xc9173739, 0x5e56, 0x461c, { 0xb7, 0x13, 0x46, 0xfb, 0x99, 0x5c, 0xb9, 0x5f } };
static const GUID SW_MFT_AUDIO = { 0x73647561, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID SW_MFT_VIDEO = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID kMfSub[4] = { SW_MFTYPE(1) /* PCM */, SW_MFTYPE(3) /* Float */, SW_MFTYPE(22) /* RGB32 */,
                                SW_MFTYPE(0x3231564E) /* NV12 */ };
static const GUID SW_GUID_NULL = { 0, 0, 0, { 0, 0, 0, 0, 0, 0, 0, 0 } };

#pragma pack(push, 1)
typedef struct { WORD tag, ch; DWORD rate, avg; WORD align, bits, cb; } SW_WFX;
typedef struct { SW_WFX f; WORD valid; DWORD mask; GUID sub; } SW_WFXE;
#pragma pack(pop)
typedef char sw_assert_wfx[sizeof(SW_WFX) == 18 ? 1 : -1];
typedef char sw_assert_wfxe[sizeof(SW_WFXE) == 40 ? 1 : -1];

typedef HRESULT (STDMETHODCALLTYPE *PFN_AtKey)(void *, const GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetType)(void *, const GUID *, int *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetU32)(void *, const GUID *, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetU64)(void *, const GUID *, UINT64 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetDbl)(void *, const GUID *, double *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetGuid)(void *, const GUID *, GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetStr)(void *, const GUID *, WCHAR *, UINT32, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetBlob)(void *, const GUID *, UINT8 *, UINT32, UINT32 *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtGetUnk)(void *, const GUID *, const GUID *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetU32)(void *, const GUID *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetU64)(void *, const GUID *, UINT64);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetDbl)(void *, const GUID *, double);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetGuid)(void *, const GUID *, const GUID *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetStr)(void *, const GUID *, const WCHAR *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetBlob)(void *, const GUID *, const UINT8 *, UINT32);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtSetUnk)(void *, const GUID *, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtByIndex)(void *, UINT32, GUID *, PROPVARIANT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtCompare)(void *, void *, int, BOOL *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_MtIsEqual)(void *, void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_BufLock)(void *, BYTE **, DWORD *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutDword)(void *, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetDword)(void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutI64)(void *, LONGLONG *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SetI64)(void *, LONGLONG);
typedef HRESULT (STDMETHODCALLTYPE *PFN_IdxOut2)(void *, DWORD, void **, DWORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_SdByIdx)(void *, DWORD, BOOL *, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutWord)(void *, WORD *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_WordPtr)(void *, WORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_Connect)(void *, DWORD, void *, DWORD);
typedef HRESULT (STDMETHODCALLTYPE *PFN_IdxIns)(void *, DWORD, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_GetEvent)(void *, DWORD, void **);
typedef HRESULT (STDMETHODCALLTYPE *PFN_QVar)(void *, DWORD, const GUID *, HRESULT, const PROPVARIANT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_QUnk)(void *, DWORD, const GUID *, HRESULT, void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutVar)(void *, PROPVARIANT *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_OutHr)(void *, HRESULT *);
typedef void *(STDMETHODCALLTYPE *PFN_GetPtrRet)(void *);
typedef HRESULT (STDMETHODCALLTYPE *PFN_AtCmpItem)(void *, const GUID *, const PROPVARIANT *, BOOL *);

/* IMFAttributes 4..32 (+ IMFMediaType 33..35, IMFSample 33..46, IMFStreamDescriptor 33/34, IMFPresentationDescriptor
 * 33..37, IMFTopology 34..42, IMFTopologyNode 33..43, IMFMediaEvent 33..36), IMFMediaBuffer 3..7, IMFCollection 3..8,
 * IMFMediaTypeHandler 3..8, IMFAsyncResult 3..7, IMFMediaEventQueue 3..9. */
enum { AT_TYPE = 4, AT_CMPITEM = 5, AT_CMP = 6, AT_U32 = 7, AT_U64 = 8, AT_DBL = 9, AT_GUID = 10, AT_STRLEN = 11, AT_STR = 12,
       AT_BLOBSZ = 14, AT_BLOB = 15, AT_UNK = 17, AT_DEL = 19, AT_DELALL = 20, AT_SU32 = 21, AT_SU64 = 22, AT_SDBL = 23,
       AT_SGUID = 24, AT_SSTR = 25, AT_SBLOB = 26, AT_SUNK = 27, AT_LOCK = 28, AT_UNLOCK = 29, AT_COUNT = 30, AT_BYIDX = 31,
       AT_COPY = 32, MT_MAJOR = 33, MT_COMPR = 34, MT_EQUAL = 35, MB_LOCK = 3, MB_UNLOCK = 4, MB_CUR = 5, MB_SETCUR = 6,
       MB_MAX = 7, SA_FLAGS = 33, SA_SFLAGS = 34, SA_TIME = 35, SA_STIME = 36, SA_DUR = 37, SA_SDUR = 38, SA_NBUF = 39,
       SA_BUF = 40, SA_CONTIG = 41, SA_ADD = 42, SA_REMOVE = 43, SA_REMOVEALL = 44, SA_TOTAL = 45, SA_COPYTO = 46,
       CO_COUNT = 3, CO_GET = 4, CO_ADD = 5, CO_REMOVE = 6, CO_INSERT = 7, CO_REMOVEALL = 8, SD_ID = 33, SD_HANDLER = 34,
       TH_SUPPORTED = 3, TH_COUNT = 4, TH_BYIDX = 5, TH_SETCUR = 6, TH_GETCUR = 7, TH_MAJOR = 8, PD_COUNT = 33, PD_BYIDX = 34,
       PD_SELECT = 35, PD_DESELECT = 36, PD_CLONE = 37, TP_ADD = 34, TP_REMOVE = 35, TP_COUNT = 36, TP_GET = 37, TP_CLEAR = 38,
       TP_SRCCOLL = 41, TN_SETOBJ = 33, TN_GETOBJ = 34, TN_TYPE = 35, TN_NIN = 38, TN_NOUT = 39, TN_CONNECT = 40,
       TN_DISCONNECT = 41, TN_INPUT = 42, TN_OUTPUT = 43, AS_STATE = 3, AS_STATUS = 4, AS_SETSTATUS = 5, AS_OBJECT = 6,
       AS_STATENOREF = 7, EV_TYPE = 33, EV_EXT = 34, EV_STATUS = 35, EV_VALUE = 36, EQ_GET = 3, EQ_QUEUE = 6, EQ_QVAR = 7,
       EQ_QUNK = 8, EQ_SHUTDOWN = 9 };

static HRESULT (WINAPI *p_MFStartup)(ULONG, DWORD);
static HRESULT (WINAPI *p_MFShutdown)(void);
static HRESULT (WINAPI *p_MFCreateAttributes)(void **, UINT32);
static HRESULT (WINAPI *p_MFCreateMediaType)(void **);
static HRESULT (WINAPI *p_MFInitMediaTypeFromWaveFormatEx)(void *, const SW_WFX *, UINT32);
static HRESULT (WINAPI *p_MFCreateWaveFormatExFromMFMediaType)(void *, SW_WFX **, UINT32 *, UINT32);
static HRESULT (WINAPI *p_MFCreateMemoryBuffer)(DWORD, void **);
static HRESULT (WINAPI *p_MFCreateAlignedMemoryBuffer)(DWORD, DWORD, void **);
static HRESULT (WINAPI *p_MFCreateSample)(void **);
static HRESULT (WINAPI *p_MFCreateCollection)(void **);
static HRESULT (WINAPI *p_MFCreateStreamDescriptor)(DWORD, DWORD, void **, void **);
static HRESULT (WINAPI *p_MFCreatePresentationDescriptor)(DWORD, void **, void **);
static HRESULT (WINAPI *p_MFCreateTopology)(void **);
static HRESULT (WINAPI *p_MFCreateTopologyNode)(int, void **);
static HRESULT (WINAPI *p_MFCreateAsyncResult)(void *, void *, void *, void **);
static HRESULT (WINAPI *p_MFCreateMediaEvent)(DWORD, const GUID *, HRESULT, const PROPVARIANT *, void **);
static HRESULT (WINAPI *p_MFCreateEventQueue)(void **);
static void (WINAPI *p_CoTaskMemFree)(void *);
static HRESULT (WINAPI *p_PropVariantClear)(PROPVARIANT *);

static struct {
    void *attr, *mt[2], *buf[2], *sample, *coll, *sd[2], *pd, *topo, *node[3], *eq;
    int eq_n, eq_shut;
} S4;

/* item keys of the pack's own attribute stores */
static GUID mf_key(int k)
{
    GUID g = { 0x87a7a000, 0x0087, 0x4087, { 0x87, 0x00, 0x53, 0x57, 0x38, 0x37, 0x00, 0x00 } };
    g.Data4[7] = (BYTE)k;
    return g;
}

static void mf_mtype_desc(void *mt, char *o, size_t on)
{
    UINT32 ch = 0, rate = 0, bits = 0, al = 0, avg = 0;
    GUID maj, sub;
    BOOL comp = 2;
    memset(&maj, 0, sizeof(maj));
    memset(&sub, 0, sizeof(sub));
    HRESULT hm = VCALL(mt, MT_MAJOR, PFN_OutGuid)(mt, &maj);
    VCALL(mt, AT_GUID, PFN_AtGetGuid)(mt, &SW_MT_SUBTYPE, &sub);
    VCALL(mt, AT_U32, PFN_AtGetU32)(mt, &SW_MT_CHANNELS, &ch);
    VCALL(mt, AT_U32, PFN_AtGetU32)(mt, &SW_MT_RATE, &rate);
    VCALL(mt, AT_U32, PFN_AtGetU32)(mt, &SW_MT_BITS, &bits);
    VCALL(mt, AT_U32, PFN_AtGetU32)(mt, &SW_MT_ALIGN, &al);
    VCALL(mt, AT_U32, PFN_AtGetU32)(mt, &SW_MT_AVGBYTES, &avg);
    HRESULT hc = VCALL(mt, MT_COMPR, PFN_OutBool)(mt, &comp);
    UINT32 n = 0;
    VCALL(mt, AT_COUNT, PFN_OutU32)(mt, &n);
    snprintf(o, on, "maj%08lX,%08lX,sub%08lX:ch%lu,r%lu,b%lu,al%lu,avg%lu:cmp%08lX,%d:n%lu", H(hm), H(maj.Data1), H(sub.Data1), H(ch),
             H(rate), H(bits), H(al), H(avg), H(hc), comp == 2 ? -1 : comp != 0, H(n));
}

static void mf_attr_step(uint32_t a, uint32_t b, uint32_t c, char *v, size_t vn)
{
    void *at = S4.attr;
    int k = (int)(a % 6), mode = (int)(b % 8);
    GUID key = mf_key(k);
    HRESULT hr = S_FALSE;
    char r[96] = "-";
    if (mode == 0) {
        /* set: the value kind follows the key so later gets see a stable type */
        static const UINT8 blob[5] = { 1, 2, 3, 4, 5 };
        if (k == 0) hr = VCALL(at, AT_SU32, PFN_AtSetU32)(at, &key, c);
        else if (k == 1) hr = VCALL(at, AT_SU64, PFN_AtSetU64)(at, &key, ((UINT64)c << 32) | 0x87);
        else if (k == 2) hr = VCALL(at, AT_SDBL, PFN_AtSetDbl)(at, &key, (double)c / 8.0);
        else if (k == 3) hr = VCALL(at, AT_SGUID, PFN_AtSetGuid)(at, &key, &kMfSub[c % 4]);
        else if (k == 4) hr = VCALL(at, AT_SSTR, PFN_AtSetStr)(at, &key, (c & 1) ? L"sw87 string" : L"");
        else hr = VCALL(at, AT_SBLOB, PFN_AtSetBlob)(at, &key, blob, (UINT32)(c % 6));
    } else if (mode == 1) {
        int t = -1;
        UINT32 u = 0xDEAD;
        UINT64 q = 0xDEAD;
        double dv = -1;
        hr = VCALL(at, AT_TYPE, PFN_AtGetType)(at, &key, &t);
        HRESULT h1 = VCALL(at, AT_U32, PFN_AtGetU32)(at, &key, &u);
        HRESULT h2 = VCALL(at, AT_U64, PFN_AtGetU64)(at, &key, &q);
        HRESULT h3 = VCALL(at, AT_DBL, PFN_AtGetDbl)(at, &key, &dv);
        snprintf(r, sizeof(r), "t%d:%08lX,%lu:%08lX,%08lX:%08lX,%ld", t, H(h1), SUCCEEDED(h1) ? H(u) : 0UL, H(h2),
                 SUCCEEDED(h2) ? H(q >> 32) : 0UL, H(h3), SUCCEEDED(h3) ? qn(dv, 8) : 0);
    } else if (mode == 2) {
        WCHAR s[16];
        UINT32 len = 0xDEAD, len2 = 0xDEAD, bs = 0xDEAD, got = 0xDEAD;
        UINT8 bl[8];
        char sa[16];
        static const UINT32 kCap[3] = { 4, 12, 16 };
        memset(s, 0, sizeof(s));
        memset(bl, 0, sizeof(bl));
        hr = VCALL(at, AT_STRLEN, PFN_AtGetU32)(at, &key, &len);
        HRESULT h1 = VCALL(at, AT_STR, PFN_AtGetStr)(at, &key, s, kCap[c % 3], &len2);
        HRESULT h2 = VCALL(at, AT_BLOBSZ, PFN_AtGetU32)(at, &key, &bs);
        HRESULT h3 = VCALL(at, AT_BLOB, PFN_AtGetBlob)(at, &key, bl, (UINT32)((c >> 2) % 8), &got);
        w2a(s, 16, sa, sizeof(sa));
        snprintf(r, sizeof(r), "len%lu:%08lX,%lu,%s:%08lX,%lu:%08lX,%lu,%02X%02X", SUCCEEDED(hr) ? H(len) : 0UL, H(h1),
                 SUCCEEDED(h1) ? H(len2) : 0UL, SUCCEEDED(h1) ? sa : "-", H(h2), SUCCEEDED(h2) ? H(bs) : 0UL, H(h3),
                 SUCCEEDED(h3) ? H(got) : 0UL, bl[0], bl[1]);
    } else if (mode == 3) {
        hr = VCALL(at, AT_DEL, PFN_AtKey)(at, &key);
    } else if (mode == 4) {
        UINT32 n = 0xDEAD;
        GUID g;
        PROPVARIANT pv;
        uint32_t h = 2166136261u;
        hr = VCALL(at, AT_COUNT, PFN_OutU32)(at, &n);
        for (UINT32 i = 0; SUCCEEDED(hr) && i <= n && i < 8; i++) {
            PropVariantInit(&pv);
            HRESULT hi = VCALL(at, AT_BYIDX, PFN_AtByIndex)(at, i, &g, &pv);
            VARTYPE vt = pv.vt;
            h = fnv_acc(fnv_acc(h, &hi, 4), &vt, 2);
            if (SUCCEEDED(hi)) h = fnv_acc(h, &g.Data4[7], 1);
            p_PropVariantClear(&pv);
        }
        snprintf(r, sizeof(r), "n%lu,%08lX", H(n), H(h));
    } else if (mode == 5) {
        void *cp = NULL;
        BOOL m1 = 2, m2 = 2, m3 = 2;
        hr = p_MFCreateAttributes(&cp, 0);
        if (SUCCEEDED(hr)) {
            HRESULT hc = VCALL(at, AT_COPY, PFN_HrPtr)(at, cp);
            if (c & 1) VCALL(cp, AT_SU32, PFN_AtSetU32)(cp, &key, 7);
            VCALL(at, AT_CMP, PFN_AtCompare)(at, cp, 0 /* OUR_ITEMS */, &m1);
            VCALL(at, AT_CMP, PFN_AtCompare)(at, cp, 3 /* ALL_ITEMS */, &m2);
            HRESULT hx = VCALL(at, AT_CMP, PFN_AtCompare)(at, cp, 9 /* invalid */, &m3);
            snprintf(r, sizeof(r), "cp%08lX:%d%d:%08lX", H(hc), m1 != 0, m2 != 0, H(hx));
        }
        com_rel(cp);
    } else if (mode == 6) {
        hr = VCALL(at, AT_LOCK, PFN_Hr)(at);
        HRESULT h1 = VCALL(at, AT_SU32, PFN_AtSetU32)(at, &key, 5); /* same thread: the lock is recursive */
        HRESULT h2 = VCALL(at, AT_UNLOCK, PFN_Hr)(at);
        snprintf(r, sizeof(r), "%08lX,%08lX", H(h1), H(h2));
    } else {
        PROPVARIANT pv;
        BOOL same = 2;
        PropVariantInit(&pv);
        pv.vt = VT_UI4;
        pv.ulVal = c;
        hr = (c & 3) == 0 ? VCALL(at, AT_DELALL, PFN_Hr)(at) : VCALL(at, AT_CMPITEM, PFN_AtCmpItem)(at, &key, &pv, &same);
        snprintf(r, sizeof(r), "same%d", same == 2 ? -1 : same != 0);
    }
    snprintf(v, vn, "attr:%d,m%d,c%lu:%08lX:%s", k, mode, H(c & 0xFF), H(hr), r);
}

static void mf_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    char s[160];
    if (op == 0) {
        mf_attr_step(a, b, c, v, vn);
    } else if (op == 1) {
        int slot = (int)(a & 1);
        void *mt = NULL;
        HRESULT hr = p_MFCreateMediaType(&mt);
        if (FAILED(hr)) { snprintf(v, vn, "mtype:%08lX", H(hr)); return; }
        int sub = (int)(b % 4), maj = (int)((b >> 2) % 3);
        if (maj < 2) VCALL(mt, AT_SGUID, PFN_AtSetGuid)(mt, &SW_MT_MAJOR, maj ? &SW_MFT_VIDEO : &SW_MFT_AUDIO);
        VCALL(mt, AT_SGUID, PFN_AtSetGuid)(mt, &SW_MT_SUBTYPE, &kMfSub[sub]);
        if (c & 1) VCALL(mt, AT_SU32, PFN_AtSetU32)(mt, &SW_MT_CHANNELS, 1 + c % 3);
        if (c & 2) VCALL(mt, AT_SU64, PFN_AtSetU64)(mt, &SW_MT_FRAMESIZE, ((UINT64)64 << 32) | 48);
        if (c & 4) VCALL(mt, AT_SU32, PFN_AtSetU32)(mt, &SW_MT_INDEP, 1);
        mf_mtype_desc(mt, s, sizeof(s));
        DWORD fl = 0xDEAD, fl2 = 0xDEAD;
        HRESULT he = S4.mt[1 - slot] ? VCALL(mt, MT_EQUAL, PFN_MtIsEqual)(mt, S4.mt[1 - slot], &fl) : S_FALSE;
        HRESULT hn = VCALL(mt, MT_EQUAL, PFN_MtIsEqual)(mt, NULL, &fl2);
        com_rel(S4.mt[slot]);
        S4.mt[slot] = mt;
        snprintf(v, vn, "mtype:%d,maj%d,sub%d,c%lu:%s:eq%08lX,%lX:null%08lX,%lX", slot, maj, sub, H(c & 7), s, H(he), H(fl), H(hn), H(fl2));
    } else if (op == 2) {
        SW_WFXE w;
        void *mt = NULL;
        int k = (int)(a % 6);
        memset(&w, 0, sizeof(w));
        w.f.tag = k == 1 ? 3 /* IEEE_FLOAT */ : k == 2 ? 0xFFFE /* EXTENSIBLE */ : 1 /* PCM */;
        w.f.ch = (WORD)(k == 1 ? 1 : 2);
        w.f.rate = k == 1 ? 48000 : 44100;
        w.f.bits = (WORD)(k == 1 ? 32 : k == 5 ? 8 : 16);
        w.f.align = (WORD)(k == 3 ? 0 : w.f.ch * w.f.bits / 8);
        w.f.avg = w.f.rate * w.f.align;
        w.f.cb = (WORD)(k == 2 ? 22 : k == 4 ? 200 : 0);
        w.valid = 16;
        w.mask = 3;
        w.sub = kMfSub[(b & 1) ? 1 : 0];
        UINT32 size = k == 2 ? (UINT32)sizeof(SW_WFXE) : k == 4 ? (UINT32)sizeof(SW_WFX) + 4 : (UINT32)sizeof(SW_WFX);
        if (b & 2) size -= 2;
        HRESULT hc = p_MFCreateMediaType(&mt);
        HRESULT hi = SUCCEEDED(hc) ? p_MFInitMediaTypeFromWaveFormatEx(mt, &w.f, size) : hc;
        SW_WFX *out = NULL;
        UINT32 osz = 0;
        UINT32 flags = (UINT32)(c % 3);
        if (SUCCEEDED(hc)) mf_mtype_desc(mt, s, sizeof(s));
        else snprintf(s, sizeof(s), "-");
        HRESULT hw = SUCCEEDED(hi) ? p_MFCreateWaveFormatExFromMFMediaType(mt, &out, &osz, flags) : S_FALSE;
        char o2[64] = "-";
        if (SUCCEEDED(hw) && out && osz >= sizeof(SW_WFX)) {
            snprintf(o2, sizeof(o2), "sz%lu,t%X,ch%u,r%lu,al%u,b%u,cb%u", H(osz), out->tag, out->ch, H(out->rate), out->align, out->bits, out->cb);
        }
        if (out) p_CoTaskMemFree(out);
        com_rel(mt);
        snprintf(v, vn, "wfx:%d,sz%lu,fl%lu:%08lX:%s:%08lX:%s", k, H(size), H(flags), H(hi), s, H(hw), o2);
    } else if (op == 3) {
        static const DWORD kLen[4] = { 0, 16, 4096, 1 };
        static const DWORD kAl[5] = { 0, 15, 31, 63, 3 };
        int slot = (int)(a & 1);
        DWORD len = kLen[(a >> 1) % 4], al = kAl[b % 5];
        void *bf = NULL;
        HRESULT hc = (c & 1) ? p_MFCreateAlignedMemoryBuffer(len, al, &bf) : p_MFCreateMemoryBuffer(len, &bf);
        if (FAILED(hc) || !bf) { snprintf(v, vn, "buffer:%d,l%lu,al%lu,%lu:%08lX", slot, H(len), H((c & 1) ? al : 0), H(c & 1), H(hc)); return; }
        BYTE *p = NULL, *p2 = NULL;
        DWORD mx = 0xDEAD, cur = 0xDEAD, mx2 = 0xDEAD, cur2 = 0xDEAD;
        HRESULT hl = VCALL(bf, MB_LOCK, PFN_BufLock)(bf, &p, &mx, &cur);
        int aligned = p ? (((ULONG_PTR)p & ((c & 1) ? al : 0)) == 0) : -1;
        if (SUCCEEDED(hl) && p) for (DWORD i = 0; i < mx && i < 64; i++) p[i] = (BYTE)(i * 3 + slot);
        HRESULT hl2 = (d & 1) ? VCALL(bf, MB_LOCK, PFN_BufLock)(bf, &p2, &mx2, &cur2) : S_FALSE;
        HRESULT hu = VCALL(bf, MB_UNLOCK, PFN_Hr)(bf);
        HRESULT hu2 = VCALL(bf, MB_UNLOCK, PFN_Hr)(bf); /* one more than locked unless the lock was taken twice */
        HRESULT hs = VCALL(bf, MB_SETCUR, PFN_SetDword)(bf, (d & 2) ? len + 1 : (len < 64 ? len : 64));
        DWORD gc = 0xDEAD, gm = 0xDEAD;
        VCALL(bf, MB_CUR, PFN_OutDword)(bf, &gc);
        VCALL(bf, MB_MAX, PFN_OutDword)(bf, &gm);
        com_rel(S4.buf[slot]);
        S4.buf[slot] = bf;
        snprintf(v, vn, "buffer:%d,l%lu,al%lu,%lu:0:lk%08lX,mx%lu,cur%lu,al%d:lk2%08lX,%d:u%08lX,%08lX:set%08lX:cur%lu,max%lu", slot,
                 H(len), H((c & 1) ? al : 0), H(c & 1), H(hl), H(mx), H(cur), aligned, H(hl2), p2 == p, H(hu), H(hu2), H(hs), H(gc), H(gm));
    } else if (op == 4) {
        void *sa = S4.sample;
        int k = (int)(a % 7);
        HRESULT hr = S_FALSE;
        char r[96] = "-";
        if (k == 0) {
            hr = S4.buf[b & 1] ? VCALL(sa, SA_ADD, PFN_HrPtr)(sa, S4.buf[b & 1]) : VCALL(sa, SA_ADD, PFN_HrPtr)(sa, NULL);
        } else if (k == 1) {
            DWORD n = 0xDEAD, tot = 0xDEAD;
            hr = VCALL(sa, SA_NBUF, PFN_OutDword)(sa, &n);
            HRESULT ht = VCALL(sa, SA_TOTAL, PFN_OutDword)(sa, &tot);
            void *bf = NULL;
            HRESULT hb = VCALL(sa, SA_BUF, PFN_IdxPtr)(sa, (UINT32)(c % 4), &bf);
            snprintf(r, sizeof(r), "n%lu:%08lX,%lu:%08lX,%d", H(n), H(ht), H(tot), H(hb), bf ? (bf == S4.buf[0] ? 0 : bf == S4.buf[1] ? 1 : 2) : -1);
            com_rel(bf);
        } else if (k == 2) {
            void *cb = NULL;
            hr = VCALL(sa, SA_CONTIG, PFN_OutPtr)(sa, &cb);
            if (SUCCEEDED(hr) && cb) {
                BYTE *p = NULL;
                DWORD mx = 0, cur = 0;
                HRESULT hl = VCALL(cb, MB_LOCK, PFN_BufLock)(cb, &p, &mx, &cur);
                snprintf(r, sizeof(r), "cur%lu:%08lX", H(cur), SUCCEEDED(hl) && p ? H(afnv(p, cur < 256 ? cur : 256)) : 0UL);
                if (SUCCEEDED(hl)) VCALL(cb, MB_UNLOCK, PFN_Hr)(cb);
            }
            com_rel(cb);
        } else if (k == 3) {
            hr = (c & 1) ? VCALL(sa, SA_REMOVEALL, PFN_Hr)(sa) : VCALL(sa, SA_REMOVE, PFN_SetDword)(sa, c % 4);
        } else if (k == 4) {
            LONGLONG t = -7, du = -7;
            HRESULT h0 = VCALL(sa, SA_TIME, PFN_OutI64)(sa, &t);
            if (c & 1) VCALL(sa, SA_STIME, PFN_SetI64)(sa, (LONGLONG)(c >> 1) * 10000 - 50000);
            if (c & 2) VCALL(sa, SA_SDUR, PFN_SetI64)(sa, (LONGLONG)(c >> 4));
            hr = VCALL(sa, SA_TIME, PFN_OutI64)(sa, &t);
            HRESULT hd = VCALL(sa, SA_DUR, PFN_OutI64)(sa, &du);
            snprintf(r, sizeof(r), "t0%08lX:%ld:%08lX,%ld", H(h0), SUCCEEDED(hr) ? (long)t : -1L, H(hd), SUCCEEDED(hd) ? (long)du : -1L);
        } else if (k == 5) {
            DWORD f = 0xDEAD;
            VCALL(sa, SA_SFLAGS, PFN_SetDword)(sa, c);
            hr = VCALL(sa, SA_FLAGS, PFN_OutDword)(sa, &f);
            snprintf(r, sizeof(r), "f%lX", H(f));
        } else {
            void *dst = NULL;
            DWORD tot = 0;
            VCALL(sa, SA_TOTAL, PFN_OutDword)(sa, &tot);
            HRESULT hc = p_MFCreateMemoryBuffer((c & 1) && tot ? tot - 1 : tot + 8, &dst);
            hr = SUCCEEDED(hc) ? VCALL(sa, SA_COPYTO, PFN_HrPtr)(sa, dst) : hc;
            DWORD cur = 0xDEAD;
            if (dst) VCALL(dst, MB_CUR, PFN_OutDword)(dst, &cur);
            snprintf(r, sizeof(r), "tot%lu,cur%lu", H(tot), H(cur));
            com_rel(dst);
        }
        snprintf(v, vn, "sample:%d,c%lu:%08lX:%s", k, H(c & 0xF), H(hr), r);
    } else if (op == 5) {
        int k = (int)(a % 5);
        HRESULT hr = S_FALSE;
        DWORD n = 0xDEAD;
        void *e = NULL;
        if (k == 0) hr = VCALL(S4.coll, CO_ADD, PFN_HrPtr)(S4.coll, (b & 1) ? S4.attr : NULL);
        else if (k == 1) hr = VCALL(S4.coll, CO_GET, PFN_IdxPtr)(S4.coll, (UINT32)(b % 5), &e);
        else if (k == 2) hr = VCALL(S4.coll, CO_INSERT, PFN_IdxIns)(S4.coll, (DWORD)(b % 6), S4.attr);
        else if (k == 3) hr = VCALL(S4.coll, CO_REMOVE, PFN_IdxPtr)(S4.coll, (UINT32)(b % 5), &e);
        else hr = (b & 3) == 0 ? VCALL(S4.coll, CO_REMOVEALL, PFN_Hr)(S4.coll) : S_FALSE;
        VCALL(S4.coll, CO_COUNT, PFN_OutDword)(S4.coll, &n);
        snprintf(v, vn, "coll:%d,%lu:%08lX:e%d:n%lu", k, H(b % 6), H(hr), e ? (e == S4.attr ? 1 : 2) : 0, H(n));
        com_rel(e);
    } else if (op == 6) {
        int slot = (int)(a & 1);
        DWORD cnt = (DWORD)(b % 3), id = (DWORD)(c % 4);
        void *types[2], *sd = NULL;
        types[0] = S4.mt[0];
        types[1] = S4.mt[1];
        if ((cnt >= 1 && !types[0]) || (cnt == 2 && !types[1])) cnt = 0;
        HRESULT hr = p_MFCreateStreamDescriptor(id, cnt, cnt ? types : NULL, &sd);
        if (FAILED(hr) || !sd) { snprintf(v, vn, "sd:%d,n%lu,id%lu:%08lX", slot, H(cnt), H(id), H(hr)); return; }
        DWORD gid = 0xDEAD, tc = 0xDEAD;
        void *th = NULL, *t1 = NULL, *cur = NULL;
        GUID maj;
        memset(&maj, 0, sizeof(maj));
        VCALL(sd, SD_ID, PFN_OutDword)(sd, &gid);
        HRESULT hh = VCALL(sd, SD_HANDLER, PFN_OutPtr)(sd, &th);
        HRESULT h1 = S_FALSE, h2 = S_FALSE, h3 = S_FALSE, h4 = S_FALSE, h5 = S_FALSE;
        if (th) {
            VCALL(th, TH_COUNT, PFN_OutDword)(th, &tc);
            h1 = VCALL(th, TH_MAJOR, PFN_OutGuid)(th, &maj);
            h2 = VCALL(th, TH_BYIDX, PFN_IdxPtr)(th, (UINT32)(d % 3), &t1);
            h3 = VCALL(th, TH_GETCUR, PFN_OutPtr)(th, &cur);
            com_clear(&cur);
            if (t1) h4 = VCALL(th, TH_SETCUR, PFN_HrPtr)(th, t1);
            if (t1) h5 = VCALL(th, TH_GETCUR, PFN_OutPtr)(th, &cur);
        }
        int same = cur && cur == t1;
        com_rel(cur);
        com_rel(t1);
        com_rel(th);
        com_rel(S4.sd[slot]);
        S4.sd[slot] = sd;
        snprintf(v, vn, "sd:%d,n%lu,id%lu:0:id%lu:%08lX:tc%lu,maj%08lX,%08lX:idx%lu,%08lX:cur%08lX:set%08lX,%08lX,%d", slot, H(cnt), H(id),
                 H(gid), H(hh), H(tc), H(h1), H(maj.Data1), H(d % 3), H(h2), H(h3), H(h4), H(h5), same);
    } else if (op == 7) {
        DWORD cnt = (DWORD)(a % 3);
        void *sds[2], *pd = NULL;
        sds[0] = S4.sd[0];
        sds[1] = S4.sd[1];
        if ((cnt >= 1 && !sds[0]) || (cnt == 2 && !sds[1])) cnt = 0;
        HRESULT hr = (b & 7) ? p_MFCreatePresentationDescriptor(cnt, cnt ? sds : NULL, &pd) : S_FALSE;
        if (hr == S_OK && pd) { com_rel(S4.pd); S4.pd = pd; }
        else com_rel(pd);
        if (!S4.pd) { snprintf(v, vn, "pd:n%lu:%08lX:nopd", H(cnt), H(hr)); return; }
        DWORD n = 0xDEAD, idx = (DWORD)(c % 3);
        BOOL sel = 2;
        void *sd = NULL, *cl = NULL;
        HRESULT hs = (d & 1) ? VCALL(S4.pd, PD_SELECT, PFN_SetDword)(S4.pd, idx) : VCALL(S4.pd, PD_DESELECT, PFN_SetDword)(S4.pd, idx);
        VCALL(S4.pd, PD_COUNT, PFN_OutDword)(S4.pd, &n);
        HRESULT hb = VCALL(S4.pd, PD_BYIDX, PFN_SdByIdx)(S4.pd, idx, &sel, &sd);
        HRESULT hc = VCALL(S4.pd, PD_CLONE, PFN_OutPtr)(S4.pd, &cl);
        BOOL sel2 = 2;
        void *sd2 = NULL;
        if (cl) VCALL(cl, PD_BYIDX, PFN_SdByIdx)(cl, idx, &sel2, &sd2);
        snprintf(v, vn, "pd:n%lu:%08lX:sel%lu,%lu:%08lX:n%lu:%08lX,%d,%d:clone%08lX,%d,%d", H(cnt), H(hr), H(d & 1), H(idx), H(hs), H(n), H(hb),
                 sel == 2 ? -1 : sel != 0, sd ? (sd == S4.sd[0] ? 0 : sd == S4.sd[1] ? 1 : 2) : -1, H(hc), sel2 == 2 ? -1 : sel2 != 0,
                 sd2 && sd2 == sd);
        com_rel(sd2);
        com_rel(cl);
        com_rel(sd);
    } else if (op == 8) {
        int slot = (int)(a % 3), type = (int)(b % 5); /* 4: invalid */
        void *nd = NULL;
        HRESULT hc = (c & 3) ? p_MFCreateTopologyNode(type, &nd) : S_FALSE;
        HRESULT ha = S_FALSE, hr = S_FALSE;
        if (nd) {
            com_rel(S4.node[slot]);
            S4.node[slot] = nd;
            ha = VCALL(S4.topo, TP_ADD, PFN_HrPtr)(S4.topo, nd);
            if (d & 1) ha = VCALL(S4.topo, TP_ADD, PFN_HrPtr)(S4.topo, nd); /* the same node twice */
        } else if ((c & 3) == 0) {
            if (d & 1) hr = VCALL(S4.topo, TP_CLEAR, PFN_Hr)(S4.topo);
            else if (S4.node[slot]) hr = VCALL(S4.topo, TP_REMOVE, PFN_HrPtr)(S4.topo, S4.node[slot]);
        }
        WORD n = 0xDEAD;
        void *got = NULL, *sc = NULL;
        VCALL(S4.topo, TP_COUNT, PFN_OutWord)(S4.topo, &n);
        HRESULT hg = VCALL(S4.topo, TP_GET, PFN_WordPtr)(S4.topo, (WORD)(d % 4), &got);
        HRESULT hs = VCALL(S4.topo, TP_SRCCOLL, PFN_OutPtr)(S4.topo, &sc);
        DWORD sn = 0xDEAD;
        if (sc) VCALL(sc, CO_COUNT, PFN_OutDword)(sc, &sn);
        int t = -1;
        if (got) VCALL(got, TN_TYPE, PFN_OutInt)(got, &t);
        snprintf(v, vn, "topo:%d,t%d,c%lu:%08lX,%08lX,%08lX:n%u:get%lu,%08lX,%d:src%08lX,%lu", slot, type, H(c & 3), H(hc), H(ha), H(hr), n,
                 H(d % 4), H(hg), t, H(hs), H(sn));
        com_rel(sc);
        com_rel(got);
    } else if (op == 9) {
        int i = (int)(a % 3), j = (int)(b % 3);
        void *n1 = S4.node[i], *n2 = S4.node[j];
        if (!n1 || !n2) { snprintf(v, vn, "connect:%d,%d:nonode", i, j); return; }
        DWORD oi = (DWORD)(c % 3), ii = (DWORD)((c >> 2) % 3);
        HRESULT hc = (d & 3) ? VCALL(n1, TN_CONNECT, PFN_Connect)(n1, oi, n2, ii) : VCALL(n1, TN_DISCONNECT, PFN_SetDword)(n1, oi);
        DWORD no = 0xDEAD, ni = 0xDEAD, gi = 0xDEAD;
        void *down = NULL;
        VCALL(n1, TN_NOUT, PFN_OutDword)(n1, &no);
        VCALL(n2, TN_NIN, PFN_OutDword)(n2, &ni);
        HRESULT ho = VCALL(n1, TN_OUTPUT, PFN_IdxOut2)(n1, oi, &down, &gi);
        snprintf(v, vn, "connect:%d>%d,o%lu,i%lu,%s:%08lX:out%lu,in%lu:%08lX,%d,%lu", i, j, H(oi), H(ii), (d & 3) ? "con" : "dis", H(hc),
                 H(no), H(ni), H(ho), down ? (down == n2 ? 1 : 2) : 0, SUCCEEDED(ho) ? H(gi) : 0UL);
        com_rel(down);
    } else if (op == 10) {
        void *ar = NULL;
        void *obj = (a & 1) ? S4.attr : NULL, *state = (a & 2) ? S4.coll : NULL;
        HRESULT hc = p_MFCreateAsyncResult(obj, NULL, state, &ar);
        if (FAILED(hc) || !ar) { snprintf(v, vn, "async:%lu:%08lX", H(a & 3), H(hc)); return; }
        HRESULT s0 = VCALL(ar, AS_STATUS, PFN_Hr)(ar);
        HRESULT hs = VCALL(ar, AS_SETSTATUS, PFN_SetDword)(ar, (b & 1) ? (DWORD)E_FAIL : (DWORD)0xC00D36B2u);
        HRESULT s1 = VCALL(ar, AS_STATUS, PFN_Hr)(ar);
        void *o = NULL, *st = NULL;
        HRESULT ho = VCALL(ar, AS_OBJECT, PFN_OutPtr)(ar, &o);
        HRESULT hst = VCALL(ar, AS_STATE, PFN_OutPtr)(ar, &st);
        void *nr = VCALL(ar, AS_STATENOREF, PFN_GetPtrRet)(ar);
        snprintf(v, vn, "async:%lu:0:%08lX,%08lX,%08lX:obj%08lX,%d:st%08lX,%d,%d", H(a & 3), H(s0), H(hs), H(s1), H(ho), o == S4.attr && o,
                 H(hst), st == S4.coll && st, nr == state);
        com_rel(st);
        com_rel(o);
        com_rel(ar);
    } else if (op == 11) {
        static const DWORD kEt[4] = { 0 /* MEUnknown */, 1 /* MEError */, 103 /* MESessionStarted */, 0xFFFF };
        PROPVARIANT pv, out;
        void *ev = NULL;
        int vk = (int)(b % 4);
        PropVariantInit(&pv);
        PropVariantInit(&out);
        if (vk == 1) { pv.vt = VT_UI4; pv.ulVal = 42; }
        else if (vk == 2) { pv.vt = VT_UI8; pv.uhVal.QuadPart = 0x8700000001ULL; }
        else if (vk == 3) { pv.vt = VT_LPWSTR; pv.pwszVal = (LPWSTR)L"sw87"; }
        DWORD et = kEt[a % 4];
        HRESULT st = (c & 1) ? E_FAIL : S_OK;
        HRESULT hc = p_MFCreateMediaEvent(et, (c & 2) ? &kMfSub[0] : NULL, st, (c & 4) ? NULL : &pv, &ev);
        if (FAILED(hc) || !ev) { snprintf(v, vn, "event:%lu,v%d:%08lX", H(et), vk, H(hc)); return; }
        DWORD gt = 0xDEAD;
        GUID ext;
        HRESULT gs = 0x7777;
        memset(&ext, 0xAA, sizeof(ext));
        VCALL(ev, EV_TYPE, PFN_OutDword)(ev, &gt);
        HRESULT he = VCALL(ev, EV_EXT, PFN_OutGuid)(ev, &ext);
        VCALL(ev, EV_STATUS, PFN_OutHr)(ev, &gs);
        HRESULT hv = VCALL(ev, EV_VALUE, PFN_OutVar)(ev, &out);
        char val[24] = "-";
        if (SUCCEEDED(hv) && out.vt == VT_UI4) snprintf(val, sizeof(val), "%lu", H(out.ulVal));
        else if (SUCCEEDED(hv) && out.vt == VT_UI8) snprintf(val, sizeof(val), "%lX", H(out.uhVal.QuadPart >> 8));
        else if (SUCCEEDED(hv) && out.vt == VT_LPWSTR && out.pwszVal) w2a(out.pwszVal, 8, val, sizeof(val));
        int strcopy = out.vt == VT_LPWSTR && out.pwszVal != pv.pwszVal;
        VARTYPE ovt = out.vt; /* PropVariantClear zeroes it */
        p_PropVariantClear(&out);
        HRESULT hq = S_FALSE;
        if (S4.eq && !S4.eq_shut && (d & 1)) {
            hq = VCALL(S4.eq, EQ_QUEUE, PFN_HrPtr)(S4.eq, ev);
            if (SUCCEEDED(hq)) S4.eq_n++;
        }
        com_rel(ev);
        snprintf(v, vn, "event:%lu,v%d,c%lu:0:t%lu:ext%08lX,%08lX:st%08lX:val%08lX,%d,%s,%d:q%08lX,%d", H(et), vk, H(c & 7), H(gt), H(he),
                 H(ext.Data1), H(gs), H(hv), ovt, val, strcopy, H(hq), S4.eq_n);
    } else if (op == 12) {
        if (!S4.eq || (S4.eq_shut && (a % 7) == 0)) {
            com_clear(&S4.eq);
            HRESULT hc = p_MFCreateEventQueue(&S4.eq);
            S4.eq_n = 0;
            S4.eq_shut = 0;
            snprintf(v, vn, "queue:new:%08lX", H(hc));
            return;
        }
        int k = (int)(b % 6);
        HRESULT hr = S_FALSE;
        DWORD gt = 0xDEAD;
        if (k <= 1) {
            void *ev = NULL;
            /* never a blocking GetEvent: a queue that loses an event must not hang the pack */
            hr = VCALL(S4.eq, EQ_GET, PFN_GetEvent)(S4.eq, 1 /* NO_WAIT */, &ev);
            if (SUCCEEDED(hr) && ev) { S4.eq_n--; VCALL(ev, EV_TYPE, PFN_OutDword)(ev, &gt); }
            com_rel(ev);
        } else if (k == 2) {
            PROPVARIANT pv;
            PropVariantInit(&pv);
            pv.vt = VT_I4;
            pv.lVal = -87;
            hr = VCALL(S4.eq, EQ_QVAR, PFN_QVar)(S4.eq, 200 + (c % 3), &SW_GUID_NULL, (c & 4) ? E_FAIL : S_OK, (c & 8) ? NULL : &pv);
            if (SUCCEEDED(hr)) S4.eq_n++;
        } else if (k == 3) {
            hr = VCALL(S4.eq, EQ_QUNK, PFN_QUnk)(S4.eq, 300, &SW_GUID_NULL, S_OK, (c & 1) ? S4.attr : NULL);
            if (SUCCEEDED(hr)) S4.eq_n++;
        } else if (k == 4) {
            hr = VCALL(S4.eq, EQ_QUEUE, PFN_HrPtr)(S4.eq, NULL);
        } else if ((c % 5) == 0) {
            hr = VCALL(S4.eq, EQ_SHUTDOWN, PFN_Hr)(S4.eq);
            S4.eq_shut = 1;
        }
        snprintf(v, vn, "queue:%d,c%lu:%08lX:t%lu:n%d,sh%d", k, H(c & 0xF), H(hr), H(gt), S4.eq_n, S4.eq_shut);
    } else {
        void *at = NULL;
        int k = (int)(a % 6);
        HRESULT hc = p_MFCreateAttributes(&at, (UINT32)(b % 4));
        if (FAILED(hc) || !at) { snprintf(v, vn, "attrerr:%08lX", H(hc)); return; }
        GUID key = mf_key(9);
        HRESULT h1 = S_FALSE, h2 = S_FALSE;
        if (k == 0) {
            UINT32 u = 0xDEAD;
            h1 = VCALL(at, AT_U32, PFN_AtGetU32)(at, &key, &u); /* missing */
            h2 = VCALL(at, AT_STRLEN, PFN_AtGetU32)(at, &key, &u);
        } else if (k == 1) {
            UINT32 u = 0xDEAD;
            VCALL(at, AT_SSTR, PFN_AtSetStr)(at, &key, L"x");
            h1 = VCALL(at, AT_U32, PFN_AtGetU32)(at, &key, &u); /* wrong type */
            h2 = VCALL(at, AT_BLOBSZ, PFN_AtGetU32)(at, &key, &u);
        } else if (k == 2) {
            GUID g;
            PROPVARIANT pv;
            PropVariantInit(&pv);
            h1 = VCALL(at, AT_BYIDX, PFN_AtByIndex)(at, (UINT32)(c % 3), &g, &pv);
            p_PropVariantClear(&pv);
            h2 = VCALL(at, AT_SBLOB, PFN_AtSetBlob)(at, &key, NULL, 0);
        } else if (k == 3) {
            void *u = NULL;
            VCALL(at, AT_SUNK, PFN_AtSetUnk)(at, &key, (c & 1) ? S4.coll : NULL);
            h1 = VCALL(at, AT_UNK, PFN_AtGetUnk)(at, &key, &SW_IID_Unknown, &u);
            h2 = u == S4.coll && u ? S_OK : S_FALSE;
            com_rel(u);
        } else if (k == 4) {
            double dv = -1;
            VCALL(at, AT_SU64, PFN_AtSetU64)(at, &key, 5);
            h1 = VCALL(at, AT_DBL, PFN_AtGetDbl)(at, &key, &dv);
            h2 = VCALL(at, AT_SDBL, PFN_AtSetDbl)(at, &key, -0.0);
        } else {
            WCHAR s[4];
            UINT32 len = 0xDEAD;
            VCALL(at, AT_SSTR, PFN_AtSetStr)(at, &key, L"abcd");
            h1 = VCALL(at, AT_STR, PFN_AtGetStr)(at, &key, s, 4, &len); /* no room for the terminator */
            h2 = VCALL(at, AT_STR, PFN_AtGetStr)(at, &key, s, 0, &len);
        }
        com_rel(at);
        snprintf(v, vn, "attrerr:%d,n%lu:%08lX,%08lX", k, H(b % 4), H(h1), H(h2));
    }
}

static void fuzz_mf_pipe(void)
{
    const uint64_t seed = 0x8704F11E0000A004ULL;
    HMODULE mp = LoadLibraryA("mfplat.dll"), mf = LoadLibraryA("mf.dll"), mo = LoadLibraryA("ole32.dll");
    char stage[48] = "noapi";
    int ok = 0, started = 0;
    LOAD(mp, MFStartup); LOAD(mp, MFShutdown); LOAD(mp, MFCreateAttributes); LOAD(mp, MFCreateMediaType);
    LOAD(mp, MFInitMediaTypeFromWaveFormatEx); LOAD(mp, MFCreateWaveFormatExFromMFMediaType); LOAD(mp, MFCreateMemoryBuffer);
    LOAD(mp, MFCreateAlignedMemoryBuffer); LOAD(mp, MFCreateSample); LOAD(mp, MFCreateCollection);
    LOAD(mp, MFCreateStreamDescriptor); LOAD(mp, MFCreatePresentationDescriptor); LOAD(mp, MFCreateAsyncResult);
    LOAD(mp, MFCreateMediaEvent); LOAD(mp, MFCreateEventQueue);
    LOAD(mf, MFCreateTopology); LOAD(mf, MFCreateTopologyNode);
    LOAD(mo, CoTaskMemFree); LOAD(mo, PropVariantClear);
    memset(&S4, 0, sizeof(S4));
    if (p_MFStartup && p_MFShutdown && p_MFCreateAttributes && p_MFCreateMediaType && p_MFInitMediaTypeFromWaveFormatEx &&
        p_MFCreateWaveFormatExFromMFMediaType && p_MFCreateMemoryBuffer && p_MFCreateAlignedMemoryBuffer && p_MFCreateSample &&
        p_MFCreateCollection && p_MFCreateStreamDescriptor && p_MFCreatePresentationDescriptor && p_MFCreateAsyncResult &&
        p_MFCreateMediaEvent && p_MFCreateEventQueue && p_MFCreateTopology && p_MFCreateTopologyNode && p_CoTaskMemFree &&
        p_PropVariantClear) {
        HRESULT hr = p_MFStartup(0x00020070 /* MF_VERSION */, 0 /* MFSTARTUP_FULL */);
        started = SUCCEEDED(hr);
        if (started) hr = p_MFCreateAttributes(&S4.attr, 4);
        if (SUCCEEDED(hr)) hr = p_MFCreateSample(&S4.sample);
        if (SUCCEEDED(hr)) hr = p_MFCreateCollection(&S4.coll);
        if (SUCCEEDED(hr)) hr = p_MFCreateTopology(&S4.topo);
        if (SUCCEEDED(hr)) hr = p_MFCreateEventQueue(&S4.eq);
        ok = SUCCEEDED(hr);
        snprintf(stage, sizeof(stage), "nomf:%08lX", H(hr));
    }

    run_domain("mf_pipe", seed, 14, ok, stage, mf_step);
    if (S4.eq && !S4.eq_shut) VCALL(S4.eq, EQ_SHUTDOWN, PFN_Hr)(S4.eq);
    com_clear(&S4.eq);
    if (S4.topo) VCALL(S4.topo, TP_CLEAR, PFN_Hr)(S4.topo);
    for (int i = 0; i < 3; i++) com_clear(&S4.node[i]);
    com_clear(&S4.topo);
    com_clear(&S4.pd);
    for (int i = 0; i < 2; i++) { com_clear(&S4.sd[i]); com_clear(&S4.buf[i]); com_clear(&S4.mt[i]); }
    if (S4.coll) VCALL(S4.coll, CO_REMOVEALL, PFN_Hr)(S4.coll);
    com_clear(&S4.coll);
    com_clear(&S4.sample);
    com_clear(&S4.attr);
    if (started) p_MFShutdown();
}

/* =========================================================================
 * DOMAIN 5: CNG hashes, HMAC, PBKDF2, AES-CBC/ECB/GCM and crypt32 string, X.500 name and DPAPI conversions (200 steps)
 * ========================================================================= */
static NTSTATUS (WINAPI *p_BCryptOpenAlgorithmProvider)(BCRYPT_ALG_HANDLE *, LPCWSTR, LPCWSTR, ULONG);
static NTSTATUS (WINAPI *p_BCryptCloseAlgorithmProvider)(BCRYPT_ALG_HANDLE, ULONG);
static NTSTATUS (WINAPI *p_BCryptGetProperty)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG *, ULONG);
static NTSTATUS (WINAPI *p_BCryptSetProperty)(BCRYPT_HANDLE, LPCWSTR, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptCreateHash)(BCRYPT_ALG_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptHashData)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptFinishHash)(BCRYPT_HASH_HANDLE, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptDestroyHash)(BCRYPT_HASH_HANDLE);
static NTSTATUS (WINAPI *p_BCryptDuplicateHash)(BCRYPT_HASH_HANDLE, BCRYPT_HASH_HANDLE *, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptHash)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, PUCHAR, ULONG);
static NTSTATUS (WINAPI *p_BCryptDeriveKeyPBKDF2)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, PUCHAR, ULONG, ULONGLONG, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptGenerateSymmetricKey)(BCRYPT_ALG_HANDLE, BCRYPT_KEY_HANDLE *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
static NTSTATUS (WINAPI *p_BCryptEncrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static NTSTATUS (WINAPI *p_BCryptDecrypt)(BCRYPT_KEY_HANDLE, PUCHAR, ULONG, VOID *, PUCHAR, ULONG, PUCHAR, ULONG, ULONG *, ULONG);
static NTSTATUS (WINAPI *p_BCryptDestroyKey)(BCRYPT_KEY_HANDLE);
static NTSTATUS (WINAPI *p_BCryptGenRandom)(BCRYPT_ALG_HANDLE, PUCHAR, ULONG, ULONG);
static BOOL (WINAPI *p_CryptBinaryToStringW)(const BYTE *, DWORD, DWORD, LPWSTR, DWORD *);
static BOOL (WINAPI *p_CryptStringToBinaryW)(LPCWSTR, DWORD, DWORD, BYTE *, DWORD *, DWORD *, DWORD *);
static BOOL (WINAPI *p_CertStrToNameW)(DWORD, LPCWSTR, DWORD, void *, BYTE *, DWORD *, LPCWSTR *);
static DWORD (WINAPI *p_CertNameToStrW)(DWORD, CERT_NAME_BLOB *, DWORD, LPWSTR, DWORD);
static BOOL (WINAPI *p_CryptProtectData)(DATA_BLOB *, LPCWSTR, DATA_BLOB *, PVOID, CRYPTPROTECT_PROMPTSTRUCT *, DWORD, DATA_BLOB *);
static BOOL (WINAPI *p_CryptUnprotectData)(DATA_BLOB *, LPWSTR *, DATA_BLOB *, PVOID, CRYPTPROTECT_PROMPTSTRUCT *, DWORD, DATA_BLOB *);

#define SW_HMAC_FLAG 0x00000008
#define SW_REUSABLE 0x00000020

static struct {
    BCRYPT_ALG_HANDLE hash[4], hmac, hmac1, aes[3];
    BYTE data[1100];
    BYTE out[2048], out2[2048];
} S5;

static const WCHAR *const kHashAlg[4] = { L"SHA1", L"SHA256", L"SHA384", L"SHA512" };

/* digest: length, first four bytes and an FNV over all of them */
static void dg(const BYTE *p, ULONG n, char *o, size_t on)
{
    if (!n) { snprintf(o, on, "-"); return; }
    snprintf(o, on, "%lu,%02X%02X%02X%02X,%08lX", H(n), p[0], n > 1 ? p[1] : 0, n > 2 ? p[2] : 0, n > 3 ? p[3] : 0, H(afnv(p, n)));
}

static ULONG prop_u32(BCRYPT_HANDLE h, LPCWSTR name)
{
    ULONG v = 0xDEAD, got = 0;
    if (!h || p_BCryptGetProperty(h, name, (PUCHAR)&v, sizeof(v), &got, 0) < 0) return 0xDEAD;
    return v;
}

static BCRYPT_KEY_HANDLE aes_key(int mode, ULONG klen, NTSTATUS *st)
{
    BCRYPT_KEY_HANDLE k = NULL;
    BYTE secret[33];
    for (int i = 0; i < 33; i++) secret[i] = (BYTE)(0x87 + i * 13);
    *st = p_BCryptGenerateSymmetricKey(S5.aes[mode], &k, NULL, 0, secret, klen, 0);
    return *st >= 0 ? k : NULL;
}

static void cng_step(uint32_t op, uint32_t a, uint32_t b, uint32_t c, uint32_t d, char *v, size_t vn)
{
    static const ULONG kLen[7] = { 0, 1, 3, 55, 56, 64, 1000 };
    char s1[48], s2[48];
    if (op == 0 || op == 2) {
        int k = (int)(a % 4);
        ULONG len = kLen[b % 7], cut = len ? (ULONG)(c % (len + 1)) : 0;
        ULONG dl = prop_u32(S5.hash[k], L"HashDigestLength");
        ULONG want = dl == 0xDEAD ? 0 : dl + ((d & 3) == 0 ? 1 : 0); /* one byte too many: invalid */
        BCRYPT_HASH_HANDLE h = NULL, h2 = NULL;
        NTSTATUS sc = p_BCryptCreateHash(S5.hash[k], &h, NULL, 0, NULL, 0, 0), s0 = 0, s1h = 0, sf = -1, sd = 0, sf2 = -1;
        if (sc >= 0) {
            s0 = p_BCryptHashData(h, S5.data, cut, 0);
            if (op == 2) {
                sd = p_BCryptDuplicateHash(h, &h2, NULL, 0, 0);
                if (sd >= 0) {
                    p_BCryptHashData(h2, (PUCHAR)"tail", 4, 0);
                    sf2 = p_BCryptFinishHash(h2, S5.out2, dl == 0xDEAD ? 0 : dl, 0);
                }
            }
            s1h = p_BCryptHashData(h, S5.data + cut, len - cut, 0);
            sf = p_BCryptFinishHash(h, S5.out, want, 0);
            p_BCryptDestroyHash(h);
            if (h2) p_BCryptDestroyHash(h2);
        }
        if (sf >= 0) dg(S5.out, want, s1, sizeof(s1)); else snprintf(s1, sizeof(s1), "-");
        if (sf2 >= 0) dg(S5.out2, dl, s2, sizeof(s2)); else snprintf(s2, sizeof(s2), "-");
        snprintf(v, vn, "%s:%d,n%lu,cut%lu,out%lu:dl%lu,bl%lu:%08lX,%08lX,%08lX:%08lX:%s:dup%08lX,%08lX:%s", op == 0 ? "hash" : "dup", k,
                 H(len), H(cut), H(want), H(dl), H(prop_u32(S5.hash[k], L"HashBlockLength")), H(sc), H(s0), H(s1h), H(sf), s1, H(sd),
                 H(sf2), s2);
    } else if (op == 1) {
        static const ULONG kKey[4] = { 0, 16, 64, 100 };
        ULONG kl = kKey[a % 4], len = kLen[b % 7];
        BYTE key[100];
        for (ULONG i = 0; i < kl; i++) key[i] = (BYTE)(i ^ 0x5C);
        NTSTATUS s0 = -1, sf = -1, sf2 = -1;
        int how = (int)(c % 3);
        if (how == 0 && p_BCryptHash) {
            s0 = p_BCryptHash(S5.hmac, key, kl, S5.data, len, S5.out, 32);
            sf = s0;
        } else {
            BCRYPT_HASH_HANDLE h = NULL;
            s0 = p_BCryptCreateHash(S5.hmac, &h, NULL, 0, key, kl, how == 2 ? SW_REUSABLE : 0);
            if (s0 >= 0) {
                p_BCryptHashData(h, S5.data, len, 0);
                sf = p_BCryptFinishHash(h, S5.out, 32, 0);
                sf2 = p_BCryptFinishHash(h, S5.out2, 32, 0); /* reusable: HMAC of nothing; otherwise invalid */
                p_BCryptDestroyHash(h);
            }
        }
        if (sf >= 0) dg(S5.out, 32, s1, sizeof(s1)); else snprintf(s1, sizeof(s1), "-");
        if (sf2 >= 0) dg(S5.out2, 32, s2, sizeof(s2)); else snprintf(s2, sizeof(s2), "-");
        snprintf(v, vn, "hmac:k%lu,n%lu,%d:%08lX,%08lX:%s:%08lX:%s", H(kl), H(len), how, H(s0), H(sf), s1, H(sf2), s2);
    } else if (op == 3) {
        static const ULONGLONG kIt[4] = { 1, 2, 1000, 0 };
        static const ULONG kOut[4] = { 16, 32, 33, 0 };
        ULONGLONG it = kIt[a % 4];
        ULONG ol = kOut[b % 4], pl = (ULONG)(c % 9), sl = (ULONG)((c >> 4) % 17);
        BCRYPT_ALG_HANDLE prf = (d & 1) ? S5.hmac1 : S5.hmac;
        memset(S5.out, 0, 64);
        NTSTATUS st = p_BCryptDeriveKeyPBKDF2(prf, (PUCHAR)"password", pl, (PUCHAR)"NaCl-sw87-salt!!", sl, it, ol ? S5.out : NULL, ol, 0);
        if (st >= 0) dg(S5.out, ol, s1, sizeof(s1)); else snprintf(s1, sizeof(s1), "-");
        snprintf(v, vn, "pbkdf2:%s,it%lu,out%lu,p%lu,s%lu:%08lX:%s", (d & 1) ? "sha1" : "sha256", H(it), H(ol), H(pl), H(sl), H(st), s1);
    } else if (op == 4 || op == 5) {
        static const ULONG kKl[4] = { 16, 32, 24, 15 };
        static const ULONG kPl[5] = { 0, 15, 16, 31, 32 };
        int mode = (int)(a % 2); /* CBC, ECB */
        ULONG kl = kKl[(a >> 1) % 4], pl = kPl[b % 5], flags = (c & 1) ? BCRYPT_BLOCK_PADDING : 0, need = 0xDEAD, got = 0xDEAD;
        NTSTATUS sk;
        BCRYPT_KEY_HANDLE key = aes_key(mode, kl, &sk);
        if (!key) { snprintf(v, vn, "%s:%s,k%lu:%08lX", op == 4 ? "aes" : "aeserr", mode ? "ecb" : "cbc", H(kl), H(sk)); return; }
        BYTE iv[16], iv0[16];
        for (int i = 0; i < 16; i++) iv[i] = iv0[i] = (BYTE)(i * 7);
        NTSTATUS sq = p_BCryptEncrypt(key, S5.data, pl, NULL, mode ? NULL : iv, mode ? 0 : 16, NULL, 0, &need, flags);
        NTSTATUS se = p_BCryptEncrypt(key, S5.data, pl, NULL, mode ? NULL : iv, mode ? 0 : 16, S5.out, sizeof(S5.out), &got, flags);
        int ivchg = memcmp(iv, iv0, 16) != 0;
        if (se >= 0) dg(S5.out, got, s1, sizeof(s1)); else snprintf(s1, sizeof(s1), "-");
        NTSTATUS sd = -1;
        ULONG dlen = 0xDEAD, clen = se >= 0 ? got : 0;
        int k = op == 5 ? (int)(d % 5) : 0;
        if (op == 5 && k == 0 && clen) S5.out[clen - 1] ^= 0x01; /* corrupt the last block: padding check */
        BYTE *ivp = mode ? NULL : iv0;
        ULONG ivl = mode ? 0 : (op == 5 && k == 1 ? 8 : 16);
        ULONG inl = op == 5 && k == 2 && clen ? clen - 1 : clen;
        ULONG outl = op == 5 && k == 3 ? clen / 2 : sizeof(S5.out2); /* too small */
        BCRYPT_KEY_HANDLE dk = key, other = NULL;
        if (op == 5 && k == 4) { NTSTATUS so; other = aes_key(mode, kl == 16 ? 32 : 16, &so); if (other) dk = other; }
        for (int i = 0; i < 16; i++) iv0[i] = (BYTE)(i * 7);
        if (se >= 0) sd = p_BCryptDecrypt(dk, S5.out, inl, NULL, ivp, ivl, S5.out2, outl, &dlen, flags);
        int same = sd >= 0 && dlen == pl && !memcmp(S5.out2, S5.data, pl);
        if (other) p_BCryptDestroyKey(other);
        p_BCryptDestroyKey(key);
        snprintf(v, vn, "%s:%s,k%lu,n%lu,pad%lu,%d:q%08lX,%lu:e%08lX:%s:iv%d:d%08lX,%lu,%d", op == 4 ? "aes" : "aeserr", mode ? "ecb" : "cbc",
                 H(kl), H(pl), H(c & 1), k, H(sq), H(need), H(se), s1, ivchg, H(sd), sd >= 0 ? H(dlen) : 0UL, same);
    } else if (op == 6) {
        static const ULONG kTag[4] = { 16, 12, 17, 4 };
        static const ULONG kNonce[3] = { 12, 16, 0 };
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO ai;
        BYTE nonce[16], aad[13], tag[20];
        ULONG pl = kLen[b % 6], tl = kTag[a % 4], nl = kNonce[(a >> 2) % 3], al = (ULONG)((c >> 3) % 14), got = 0xDEAD, dlen = 0xDEAD;
        NTSTATUS sk;
        BCRYPT_KEY_HANDLE key = aes_key(2, (c & 1) ? 32 : 16, &sk);
        if (!key) { snprintf(v, vn, "gcm:%08lX", H(sk)); return; }
        for (int i = 0; i < 16; i++) nonce[i] = (BYTE)(0xA0 + i);
        for (int i = 0; i < 13; i++) aad[i] = (BYTE)(i * 5);
        memset(tag, 0, sizeof(tag));
        BCRYPT_INIT_AUTH_MODE_INFO(ai);
        ai.pbNonce = nonce;
        ai.cbNonce = nl;
        ai.pbAuthData = al ? aad : NULL;
        ai.cbAuthData = al;
        ai.pbTag = tag;
        ai.cbTag = tl;
        NTSTATUS se = p_BCryptEncrypt(key, S5.data, pl, &ai, NULL, 0, S5.out, sizeof(S5.out), &got, 0);
        if (se >= 0) dg(S5.out, got, s1, sizeof(s1)); else snprintf(s1, sizeof(s1), "-");
        dg(tag, se >= 0 ? tl : 0, s2, sizeof(s2));
        int k = (int)(d % 4);
        if (k == 1) tag[0] ^= 0x80;
        if (k == 2 && al) aad[0] ^= 0x01;
        if (k == 3 && got && got != 0xDEAD) S5.out[0] ^= 0x01;
        NTSTATUS sd = se >= 0 ? p_BCryptDecrypt(key, S5.out, got, &ai, NULL, 0, S5.out2, sizeof(S5.out2), &dlen, 0) : -1;
        int same = sd >= 0 && dlen == pl && !memcmp(S5.out2, S5.data, pl);
        p_BCryptDestroyKey(key);
        snprintf(v, vn, "gcm:k%lu,n%lu,t%lu,no%lu,aad%lu,%d:%08lX:%s:tag%s:d%08lX,%d", H((c & 1) ? 32 : 16), H(pl), H(tl), H(nl), H(al), k,
                 H(se), s1, s2, H(sd), same);
    } else if (op == 7) {
        static const WCHAR *const kProp[7] = { L"BlockLength", L"KeyLengths", L"ChainingMode", L"AuthTagLength", L"HashDigestLength",
                                               L"NoSuchProperty", L"AlgorithmName" };
        int pk = (int)(a % 7), hk = (int)(b % 4);
        BCRYPT_HANDLE h = hk == 0 ? (BCRYPT_HANDLE)S5.aes[c % 3] : hk == 1 ? (BCRYPT_HANDLE)S5.hash[c % 4] : hk == 2 ? (BCRYPT_HANDLE)S5.hmac : NULL;
        BYTE buf[64];
        ULONG got = 0xDEAD, cap = (d & 3) == 0 ? 2 : sizeof(buf);
        memset(buf, 0, sizeof(buf));
        NTSTATUS st = p_BCryptGetProperty(h, kProp[pk], buf, cap, &got, 0);
        NTSTATUS sq = p_BCryptGetProperty(h, kProp[pk], NULL, 0, &got, 0);
        char val[40] = "-";
        if (st >= 0 && (pk == 2 || pk == 6)) w2a((const WCHAR *)buf, 20, val, sizeof(val));
        else if (st >= 0) snprintf(val, sizeof(val), "%08lX", H(afnv(buf, got < 64 ? got : 64)));
        NTSTATUS ss = S_OK;
        if (hk == 0 && (d & 4)) ss = p_BCryptSetProperty(h, L"ChainingMode", (PUCHAR)L"ChainingModeNope", sizeof(L"ChainingModeNope"), 0);
        snprintf(v, vn, "prop:%d,h%d,cap%lu:%08lX:%08lX,%lu:%s:set%08lX", pk, hk, H(cap), H(st), H(sq), H(got), val, H(ss));
    } else if (op == 8) {
        static const WCHAR *const kAlg[8] = { L"SHA256", L"MD5", L"AES", L"RSA", L"NOPE", L"sha256", L"3DES", L"RC4" };
        static const WCHAR *const kImpl[3] = { NULL, L"Microsoft Primitive Provider", L"Bogus Provider" };
        static const ULONG kFl[3] = { 0, SW_HMAC_FLAG, 0x1000 };
        BCRYPT_ALG_HANDLE h = NULL;
        int ak = (int)(a % 8), ik = (int)(b % 3), fk = (int)(c % 3);
        NTSTATUS st = p_BCryptOpenAlgorithmProvider(&h, kAlg[ak], kImpl[ik], kFl[fk]);
        NTSTATUS sc = h ? p_BCryptCloseAlgorithmProvider(h, 0) : -1;
        NTSTATUS sc2 = (d & 7) == 0 ? p_BCryptCloseAlgorithmProvider(NULL, 0) : 0;
        snprintf(v, vn, "open:%d,%d,%d:%08lX:%08lX:%08lX", ak, ik, fk, H(st), H(sc), H(sc2));
    } else if (op == 9) {
        static const DWORD kFl[9] = { 1, 0, 4, 5, 12, 0x40000001u, 0x80000004u, 11, 2 };
        static WCHAR str[4096];
        int fk = (int)(a % 9);
        ULONG len = kLen[b % 6];
        DWORD cch = 0, cch2;
        SetLastError(0);
        BOOL r1 = p_CryptBinaryToStringW(S5.data, len, kFl[fk], NULL, &cch);
        DWORD e1 = GetLastError();
        cch2 = (c & 1) && cch > 1 ? cch - 1 : cch;
        memset(str, 0, sizeof(str));
        SetLastError(0);
        BOOL r2 = r1 && cch2 < 4096 ? p_CryptBinaryToStringW(S5.data, len, kFl[fk], str, &cch2) : FALSE;
        DWORD e2 = GetLastError();
        char head[24];
        w2a(str, 12, head, sizeof(head));
        snprintf(v, vn, "b2s:%lX,n%lu,short%lu:%d,%lu,e%lu:%d,%lu,e%lu:%08lX:%s", H(kFl[fk]), H(len), H(c & 1), r1 != 0, H(cch), H(r1 ? 0 : e1),
                 r2 != 0, H(cch2), H(r2 ? 0 : e2), r2 ? H(afnv(str, (size_t)cch2 * 2)) : 0UL, r2 ? head : "-");
    } else if (op == 10) {
        static const WCHAR *const kStr[7] = { L"AQIDBAUGBwg=", L"AQID\r\nBAUG BwgJ", L"-----BEGIN CERTIFICATE-----\r\nAQIDBA==\r\n-----END CERTIFICATE-----\r\n",
                                              L"01 02 0a ff", L"!!!", L"", L"0102030" };
        static const DWORD kFl[7] = { 1, 0, 4, 6, 8, 7, 12 };
        int sk = (int)(a % 7), fk = (int)(b % 7);
        DWORD cb = 0xDEAD, skip = 0xDEAD, fo = 0xDEAD, cch = (c & 1) ? (DWORD)wcslen(kStr[sk]) : 0;
        SetLastError(0);
        BOOL r1 = p_CryptStringToBinaryW(kStr[sk], cch, kFl[fk], NULL, &cb, &skip, &fo);
        DWORD e1 = GetLastError();
        BYTE bin[64];
        DWORD cb2 = r1 && cb <= sizeof(bin) ? ((c & 2) && cb ? cb - 1 : cb) : 0;
        memset(bin, 0, sizeof(bin));
        SetLastError(0);
        BOOL r2 = r1 ? p_CryptStringToBinaryW(kStr[sk], cch, kFl[fk], bin, &cb2, NULL, NULL) : FALSE;
        DWORD e2 = GetLastError();
        snprintf(v, vn, "s2b:%d,%lX,cch%lu:%d,%lu,sk%lu,fo%lX,e%lu:%d,%lu,e%lu:%08lX", sk, H(kFl[fk]), H(cch), r1 != 0, H(cb), H(skip), H(fo),
                 H(r1 ? 0 : e1), r2 != 0, H(cb2), H(r2 ? 0 : e2), r2 ? H(afnv(bin, cb2 < 64 ? cb2 : 64)) : 0UL);
    } else if (op == 11) {
        static const WCHAR *const kX[7] = { L"CN=Test, O=Org, C=US", L"CN=\"a,b\"", L"E=x@y.z;CN=n", L"CN=", L"BAD=1", L"OU=a+CN=b",
                                            L"2.5.4.3=oid name" };
        static const DWORD kType[4] = { 3, 3 | 0x40000000u /* SEMICOLON */, 3 | 0x00020000u /* NO_PLUS */, 1 };
        static const DWORD kOut[4] = { 1, 2, 3, 3 | 0x02000000u /* REVERSE */ };
        int xk = (int)(a % 7), tk = (int)(b % 4);
        BYTE enc[256];
        DWORD cb = 0xDEAD;
        LPCWSTR err = NULL;
        SetLastError(0);
        BOOL r1 = p_CertStrToNameW(X509_ASN_ENCODING, kX[xk], kType[tk], NULL, NULL, &cb, &err);
        DWORD e1 = GetLastError();
        long eoff = err ? (long)(err - kX[xk]) : -1;
        DWORD cb2 = cb <= sizeof(enc) ? cb : 0;
        BOOL r2 = r1 && cb2 ? p_CertStrToNameW(X509_ASN_ENCODING, kX[xk], kType[tk], NULL, enc, &cb2, NULL) : FALSE;
        char outs[64] = "-";
        DWORD n = 0, n2 = 0;
        if (r2) {
            CERT_NAME_BLOB blob;
            WCHAR w[128];
            w[0] = 0;
            blob.cbData = cb2;
            blob.pbData = enc;
            n = p_CertNameToStrW(X509_ASN_ENCODING, &blob, kOut[c % 4], NULL, 0);
            n2 = p_CertNameToStrW(X509_ASN_ENCODING, &blob, kOut[c % 4], w, (d & 1) ? 5 : 128);
            w2a(w, 128, outs, sizeof(outs));
        }
        snprintf(v, vn, "x500:%d,%lX:%d,%lu,e%lu,off%ld:%d,%08lX:out%lX,%lu,%lu:%s", xk, H(kType[tk]), r1 != 0, r1 ? H(cb) : 0UL, H(r1 ? 0 : e1),
                 r1 ? -1 : eoff, r2 != 0, r2 ? H(afnv(enc, cb2)) : 0UL, H(kOut[c % 4]), H(n), H(n2), outs);
    } else if (op == 12) {
        DATA_BLOB in, ent, ent2, out, plain;
        LPWSTR desc = NULL;
        BYTE e1b[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }, e2b[8] = { 1, 2, 3, 4, 5, 6, 7, 9 };
        DWORD fl = 0x1 /* UI_FORBIDDEN */ | ((a & 1) ? 0x4 /* LOCAL_MACHINE */ : 0);
        in.cbData = (DWORD)kLen[b % 6];
        in.pbData = S5.data;
        ent.cbData = 8; ent.pbData = e1b;
        ent2.cbData = 8; ent2.pbData = e2b;
        memset(&out, 0, sizeof(out));
        memset(&plain, 0, sizeof(plain));
        SetLastError(0);
        BOOL r1 = p_CryptProtectData(&in, (c & 1) ? L"sw87 desc" : NULL, (c & 2) ? &ent : NULL, NULL, NULL, fl, &out);
        DWORD er1 = GetLastError();
        int k = (int)(d % 4); /* 0: same entropy, 1: other entropy, 2: none, 3: corrupted blob */
        if (r1 && k == 3 && out.cbData > 40) out.pbData[out.cbData / 2] ^= 0x40;
        SetLastError(0);
        BOOL r2 = r1 ? p_CryptUnprotectData(&out, &desc, k == 1 ? &ent2 : k == 2 ? NULL : ((c & 2) ? &ent : NULL), NULL, NULL, 0x1, &plain) : FALSE;
        DWORD er2 = GetLastError();
        char da[16] = "-";
        if (desc) w2a(desc, 12, da, sizeof(da));
        int same = r2 && plain.cbData == in.cbData && (!in.cbData || !memcmp(plain.pbData, in.pbData, in.cbData));
        if (out.pbData) LocalFree(out.pbData);
        if (plain.pbData) LocalFree(plain.pbData);
        if (desc) LocalFree(desc);
        snprintf(v, vn, "dpapi:n%lu,fl%lX,d%lu,e%lu,%d:%d,e%lu:%d,e%lX,%d:%s", H(in.cbData), H(fl), H(c & 1), H((c >> 1) & 1), k, r1 != 0,
                 H(r1 ? 0 : er1), r2 != 0, H(r2 ? 0 : er2), same, da);
    } else {
        static BYTE rnd[256];
        ULONG len = (ULONG)(a % 5) * 64;
        int k = (int)(b % 4);
        NTSTATUS st;
        memset(rnd, 0, sizeof(rnd));
        if (k == 0) st = p_BCryptGenRandom(NULL, rnd, len, 0x2 /* SYSTEM_PREFERRED_RNG */);
        else if (k == 1) st = p_BCryptGenRandom(NULL, rnd, len, 0);
        else if (k == 2) st = p_BCryptGenRandom(S5.aes[0], rnd, len, 0); /* not an RNG provider */
        else st = p_BCryptGenRandom(NULL, len ? NULL : rnd, len, 0x2);
        int nz = 0;
        for (ULONG i = 0; i < len; i++) nz |= rnd[i];
        snprintf(v, vn, "rng:%d,n%lu:%08lX:nz%d", k, H(len), H(st), len >= 64 && st >= 0 ? nz != 0 : -1);
    }
}

static void fuzz_crypt_cng(void)
{
    const uint64_t seed = 0x8705C0A0B1C2D005ULL;
    HMODULE mb = LoadLibraryA("bcrypt.dll"), mc = LoadLibraryA("crypt32.dll");
    char stage[48] = "noapi";
    int ok = 0;
    LOAD(mb, BCryptOpenAlgorithmProvider); LOAD(mb, BCryptCloseAlgorithmProvider); LOAD(mb, BCryptGetProperty);
    LOAD(mb, BCryptSetProperty); LOAD(mb, BCryptCreateHash); LOAD(mb, BCryptHashData); LOAD(mb, BCryptFinishHash);
    LOAD(mb, BCryptDestroyHash); LOAD(mb, BCryptDuplicateHash); LOAD(mb, BCryptHash); LOAD(mb, BCryptDeriveKeyPBKDF2);
    LOAD(mb, BCryptGenerateSymmetricKey); LOAD(mb, BCryptEncrypt); LOAD(mb, BCryptDecrypt); LOAD(mb, BCryptDestroyKey);
    LOAD(mb, BCryptGenRandom);
    LOAD(mc, CryptBinaryToStringW); LOAD(mc, CryptStringToBinaryW); LOAD(mc, CertStrToNameW); LOAD(mc, CertNameToStrW);
    LOAD(mc, CryptProtectData); LOAD(mc, CryptUnprotectData);
    memset(&S5, 0, sizeof(S5));
    for (int i = 0; i < (int)sizeof(S5.data); i++) S5.data[i] = (BYTE)(i * 131 + (i >> 3));
    if (p_BCryptOpenAlgorithmProvider && p_BCryptCloseAlgorithmProvider && p_BCryptGetProperty && p_BCryptSetProperty &&
        p_BCryptCreateHash && p_BCryptHashData && p_BCryptFinishHash && p_BCryptDestroyHash && p_BCryptDuplicateHash &&
        p_BCryptDeriveKeyPBKDF2 && p_BCryptGenerateSymmetricKey && p_BCryptEncrypt && p_BCryptDecrypt && p_BCryptDestroyKey &&
        p_BCryptGenRandom && p_CryptBinaryToStringW && p_CryptStringToBinaryW && p_CertStrToNameW && p_CertNameToStrW &&
        p_CryptProtectData && p_CryptUnprotectData) {
        static const WCHAR *const kMode[3] = { L"ChainingModeCBC", L"ChainingModeECB", L"ChainingModeGCM" };
        NTSTATUS st = 0;
        int n = 0;
        for (int i = 0; i < 4 && st >= 0; i++, n++) st = p_BCryptOpenAlgorithmProvider(&S5.hash[i], kHashAlg[i], NULL, 0);
        if (st >= 0) { n++; st = p_BCryptOpenAlgorithmProvider(&S5.hmac, L"SHA256", NULL, SW_HMAC_FLAG); }
        if (st >= 0) { n++; st = p_BCryptOpenAlgorithmProvider(&S5.hmac1, L"SHA1", NULL, SW_HMAC_FLAG); }
        for (int i = 0; i < 3 && st >= 0; i++, n++) {
            st = p_BCryptOpenAlgorithmProvider(&S5.aes[i], L"AES", NULL, 0);
            if (st >= 0) st = p_BCryptSetProperty(S5.aes[i], L"ChainingMode", (PUCHAR)kMode[i], (ULONG)((wcslen(kMode[i]) + 1) * 2), 0);
        }
        ok = st >= 0;
        snprintf(stage, sizeof(stage), "nocng:%d:%08lX", n, H(st));
    }

    run_domain("crypt_cng", seed, 14, ok, stage, cng_step);
    for (int i = 0; i < 4; i++) if (S5.hash[i]) p_BCryptCloseAlgorithmProvider(S5.hash[i], 0);
    for (int i = 0; i < 3; i++) if (S5.aes[i]) p_BCryptCloseAlgorithmProvider(S5.aes[i], 0);
    if (S5.hmac) p_BCryptCloseAlgorithmProvider(S5.hmac, 0);
    if (S5.hmac1) p_BCryptCloseAlgorithmProvider(S5.hmac1, 0);
}

int main(void)
{
    typedef HRESULT (WINAPI *PFN_WerSetFlags)(DWORD);
    PFN_WerSetFlags pWer = NULL;
    FARPROC fp = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags");
    HMODULE mo = LoadLibraryA("ole32.dll");
    int com = 0;
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash must never lose buffered rows */
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    memcpy(&pWer, &fp, sizeof(fp));
    if (pWer) pWer(0x20 /* WER_FAULT_REPORTING_NO_UI */);
#ifndef _MSC_VER
    g_main_tid = GetCurrentThreadId();
    AddVectoredExceptionHandler(1, step_veh);
#endif
    LOAD(mo, CoInitializeEx);
    LOAD(mo, CoUninitialize);
    if (p_CoInitializeEx && p_CoUninitialize) com = SUCCEEDED(p_CoInitializeEx(NULL, 2 /* COINIT_APARTMENTTHREADED */));
    printf("# sweep87_oracle: 5 stateful D2D-WIC-RenderTarget/DirectWrite-Layout-Glyphs/WIC-Codecs-Transforms/MF-Core-Pipeline/"
           "CNG-Crypt32-DPAPI fuzzers x 200 steps = 1000 transitions\n");
    fuzz_d2d_warp();
    fuzz_dw_render();
    fuzz_wic_codec();
    fuzz_mf_pipe();
    fuzz_crypt_cng();
    if (com) p_CoUninitialize();
    fflush(stdout);
    return 0;
}
